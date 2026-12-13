import 'dart:math';
import 'dart:convert';
import 'dart:async';
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:jwt_decoder/jwt_decoder.dart';
import 'package:http/http.dart' as http;
import 'package:url_launcher/url_launcher.dart';
import 'package:liblogin_native/liblogin_native.dart';
import 'package:nanoid/nanoid.dart';
import 'package:logger/logger.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';

import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/browser_session.dart';
import 'package:liblogin/src/fusionauth_client.dart';
import 'package:liblogin/src/login_config.dart';
import 'package:liblogin/src/session_health.dart';
import 'package:liblogin/src/sign_in_log.dart';

// Wrapper for JwtDecoder to allow mocking
class JwtDecoderWrapper {
  bool isExpired(String token) => JwtDecoder.isExpired(token);
  Map<String, dynamic> decode(String token) => JwtDecoder.decode(token);
}

// Wrapper for SignInWithApple to allow mocking
class AppleSignInWrapper {
  Future<AuthorizationCredentialAppleID> getCredential() {
    return SignInWithApple.getAppleIDCredential(
      scopes: [
        AppleIDAuthorizationScopes.email,
        AppleIDAuthorizationScopes.fullName,
      ],
    );
  }
}

// Wrapper for google_sign_in to allow mocking.
//
// Uses the google_sign_in v7 API (`GoogleSignIn.instance`, `initialize`,
// `authenticate`). [initialize] must be called exactly once before
// [authenticate]; this wrapper handles that lazily on the first call.
class GoogleSignInWrapper {
  final GoogleSignIn _googleSignIn;

  /// FusionAuth's Google **web** client ID, forwarded to
  /// [GoogleSignIn.initialize] as `serverClientId` so the issued `id_token`
  /// carries the audience FusionAuth expects. See
  /// [LoginConfig.googleServerClientId].
  final String? serverClientId;

  /// Platform (iOS) OAuth client ID, forwarded as `clientId`. Usually null and
  /// supplied via native config instead. See [LoginConfig.googleIosClientId].
  final String? clientId;

  bool _initialized = false;

  GoogleSignInWrapper({
    GoogleSignIn? googleSignIn,
    this.serverClientId,
    this.clientId,
  }) : _googleSignIn = googleSignIn ?? GoogleSignIn.instance;

  Future<void> _ensureInitialized() async {
    if (_initialized) return;
    await _googleSignIn.initialize(
      clientId: clientId,
      serverClientId: serverClientId,
    );
    _initialized = true;
  }

  /// Triggers the native Google account sheet and returns the resulting
  /// `id_token`, or null if Google returned no id token.
  ///
  /// Throws a [GoogleSignInException] (e.g. with
  /// [GoogleSignInExceptionCode.canceled] when the user dismisses the sheet),
  /// which callers are expected to handle.
  Future<String?> getIdToken() async {
    await _ensureInitialized();
    final account = await _googleSignIn.authenticate();
    return account.authentication.idToken;
  }
}

class AuthService {
  final LoginConfig _config;
  final FlutterSecureStorage _secureStorage;
  late final FusionAuthClient _fusionAuthClient;
  final http.Client _httpClient;
  final JwtDecoderWrapper _jwtDecoder;

  static const String _deviceIDKey = 'deviceID';
  static const String _accessTokenKey = 'accessToken';
  static const String _idTokenKey = 'idToken';
  static const String _refreshTokenKey = 'refreshToken';
  static const String _userIDKey = 'userID';
  static const String _emailKey = 'email';
  static const String _lastLoginCredentialsKey = 'lastLoginCredentials';

  /// Every line starts `[liblogin:AuthService]`. See [SignInLog] for what may
  /// go in a line and how the app chooses what is kept.
  final Logger log = SignInLog('AuthService');

  String? _currentAccessToken;
  String? _currentIdToken;
  String? _currentRefreshToken;
  String? _currentDeviceID;
  dynamic _currentLastLoginCredentials;
  String? _currentEmail;
  // Stored with the session, so the account stays known when the access token
  // is missing or unreadable.
  String? _currentUserID;

  final StreamController<SignInResult> _signInResultController =
      StreamController<SignInResult>.broadcast();

  /// Reports sign-in outcomes to listeners that did not start the attempt.
  ///
  /// - Every [SignInSucceeded], from any flow, so the session (AuthBloc) picks
  ///   up the new tokens.
  /// - [SignInFailed] and [SignInCancelled] only from the browser redirect
  ///   flow, which finishes long after [initiateGoogleLogin] has returned and
  ///   so has no caller to hand its result to.
  ///
  /// The direct flows ([login], [signUp], [initiateGoogleNativeLogin],
  /// [initiateAppleLogin]) return their failure or cancel to the caller
  /// instead, so a failure is reported exactly once.
  Stream<SignInResult> get signInResults => _signInResultController.stream;

  static const String _genericSignInFailure = "Couldn't sign in. Try again.";
  static const String _portInUseFailure =
      "Another program is using the sign-in port. Close it and try again.";
  static const String _timedOutFailure =
      "Sign-in took too long and was stopped. Try again.";

  static const String _networkFailure =
      "Couldn't reach the sign-in server. Check your connection and try again.";
  static const String _genericRecoveryFailure =
      "Couldn't send the reset email. Try again.";

  final StreamController<String> _accessTokenController =
      StreamController<String>.broadcast();

  /// Emits every time a new access token is obtained — initial login, signup,
  /// IdP/redirect exchange, and (critically) the silent background refresh
  /// driven by [_scheduleTokenRefresh].
  ///
  /// Consumers that cache the token (API clients, socket auth) MUST listen to
  /// this rather than reading [currentAccessToken] once at login. Without it a
  /// long-lived process keeps using the token it was handed at startup, which
  /// begins failing with 401 as soon as that token expires — even though this
  /// service has already refreshed it behind the scenes.
  Stream<String> get accessTokenStream => _accessTokenController.stream;

  final StreamController<RefreshOutcome> _refreshOutcomeController =
      StreamController<RefreshOutcome>.broadcast();

  /// The outcome of every refresh, including the silent timer-driven ones, so
  /// an app learns the login was refused without having asked.
  Stream<RefreshOutcome> get refreshOutcomes =>
      _refreshOutcomeController.stream;

  /// The current session's latest refresh outcome, null when it has had none.
  /// Lets a listener that arrives late know what it missed.
  RefreshOutcome? get lastRefreshOutcome => _lastRefreshOutcome;
  RefreshOutcome? _lastRefreshOutcome;

  String? get currentAccessToken => _currentAccessToken;
  String? get currentIdToken => _currentIdToken;

  /// The signed-in account's email, for showing who is signed in. Taken from
  /// the login response's user, or from an id token's `email` claim, and kept
  /// across restarts; null until a sign-in has said it. The access token does
  /// not carry it.
  String? get currentEmail => _currentEmail;
  dynamic get lastLoginCredentials => _currentLastLoginCredentials;

  /// Read-only access to the [LoginConfig] used to construct this service.
  /// Useful for widgets that need to introspect optional provider IDs without
  /// duplicating config plumbing.
  LoginConfig get config => _config;

  /// The session's claims. A missing or unreadable access token still answers
  /// with the stored user id, so the account stays known until a refresh.
  DecodedAccessToken? get decodedAccessToken {
    final token = _currentAccessToken;
    if (token != null) {
      try {
        return DecodedAccessToken.fromJson(_jwtDecoder.decode(token));
      } catch (e) {
        log.w('Stored access token is unreadable: ${e.runtimeType}');
      }
    }
    final userID = _currentUserID;
    return userID == null ? null : DecodedAccessToken(sub: userID);
  }

  /// The account the current tokens belong to, or null when none is known.
  String? get _currentSubject {
    final token = _currentAccessToken;
    if (token != null) {
      try {
        final sub = _jwtDecoder.decode(token)['sub'];
        if (sub is String) return sub;
      } catch (_) {
        // An unreadable token says nothing. The stored id still does.
      }
    }
    return _currentUserID;
  }

  Timer? _refreshTokenTimer;

  /// Set only in browser mode ([LoginConfig.browserSession]): the cookie
  /// session's three calls. Null for every other app.
  final BrowserSessionClient? _browser;

  /// Browser mode: when the server said to renew next. Stands in for the
  /// access token's expiry, which the page never sees.
  DateTime? _browserRenewAt;

  /// One overall limit for a refresh, whichever routes it tries.
  static const Duration refreshBudget = Duration(seconds: 20);

  /// A limit on a form sign-in, so a stalled connection cannot hold the form.
  static const Duration _signInTimeLimit = Duration(seconds: 20);

  // The one refresh running now. Every entry point shares it.
  Future<RefreshOutcome>? _refreshInFlight;

  // Bumped by sign-in, log out and a session restore. A refresh that started
  // under an older value stores and publishes nothing.
  int _authGeneration = 0;

  // Token writes run one at a time, so a refresh landing mid sign-in cannot
  // leave one account's keys mixed with another's.
  Future<void>? _tokenWrites;

  Future<T> _serialised<T>(Future<T> Function() body) {
    final previous = _tokenWrites;
    final result = previous == null ? body() : previous.then((_) => body());
    final tail = result.then<void>((_) {}, onError: (Object _) {});
    _tokenWrites = tail;
    tail.whenComplete(() {
      if (identical(_tokenWrites, tail)) _tokenWrites = null;
    });
    return result;
  }

  void _bumpAuthGeneration() {
    _authGeneration++;
    _refreshInFlight = null;
    _lastRefreshOutcome = null;
  }

  /// Call before an app moves another account's tokens into the slot itself,
  /// then call [restoreSession]. A refresh still running stores nothing, so it
  /// cannot write the old account's tokens over the new ones.
  Future<void> beginSessionChange() async {
    _bumpAuthGeneration();
    _refreshTokenTimer?.cancel();
    _refreshRetryTimer?.cancel();
    _nextRefreshRetryDelay = _initialRefreshRetryDelay;
    await _tokenWrites;
  }

  // Bumped when the person backs out of signing in. An attempt that started
  // under an older value stores nothing and answers [SignInCancelled].
  int _signInAttempt = 0;
  bool _browserAttemptPending = false;
  bool _dropNextRedirect = false;
  String? _pendingState;

  // Self-healing retry for the proactive refresh. When a scheduled refresh
  // fails (transient network error, device was Dozing at fire time, …) we do
  // NOT give up — a single missed refresh would otherwise leave the token
  // permanently stale for the life of the process. Instead we re-arm a bounded,
  // exponential backoff and keep trying until one succeeds. Reset on success
  // (via [_scheduleTokenRefresh]) and cancelled in [dispose]/[logout].
  Timer? _refreshRetryTimer;
  static const Duration _initialRefreshRetryDelay = Duration(seconds: 30);
  static const Duration _maxRefreshRetryDelay = Duration(minutes: 5);
  Duration _nextRefreshRetryDelay = _initialRefreshRetryDelay;

  final LibloginNative _libloginNative;
  final AppleSignInWrapper _appleSignIn;
  final GoogleSignInWrapper _googleSignIn;

  // Called after a failed save, before trying once more: lets the app
  // reconnect to its password store (on Linux, drop libsecret's cached
  // session).
  final Future<void> Function()? _repairStorage;

  // Answers whether the password store is really locked, without raising
  // its unlock prompt: true locked, false open, null unknown. Tells a real
  // lock from a lost connection, which the Linux plugin reports the same way.
  final Future<bool?> Function()? _storageLocked;

  // Set when a save failed because the store is locked. Saves then wait for
  // the person (retrySave) or for the store to open, so renewals never raise
  // the unlock prompt again.
  bool _waitingForUnlock = false;

  // Lives outside secure storage: set by log out, cleared only by a complete
  // save of a newer sign-in. While set, stored tokens are never restored.
  final SignOutMarker? _signOutMarker;

  final ValueNotifier<SaveState> _saveState = ValueNotifier(
    const SaveState.saved(),
  );

  /// Whether the session in memory is also saved on the device. A failed save
  /// never costs the session: the app keeps working, and it is retried.
  ValueListenable<SaveState> get saveState => _saveState;

  SessionFailure? _lastFailure;

  /// The newest failure not yet put right by a later success of the same
  /// step: a renewal, a save, a delete, or reading the store at start-up.
  /// Its message is a known string, safe to show.
  SessionFailure? get lastFailure => _lastFailure;

  /// When the next renewal is tried after a failed one, or null when none is
  /// waiting. For "Trying again in N s".
  DateTime? get nextRenewalAttempt =>
      _refreshRetryTimer?.isActive == true ? _nextRenewalAttempt : null;
  DateTime? _nextRenewalAttempt;

  final SessionEventLog _events = SessionEventLog();

  /// Every renewal, save, delete and failed start-up read, as it happens.
  Stream<SessionEvent> get events => _events.stream;

  /// The last 20 of [events], oldest first.
  List<SessionEvent> get recentEvents => _events.recent;

  Timer? _saveRetryTimer;
  static const Duration _initialSaveRetryDelay = Duration(seconds: 30);
  static const Duration _maxSaveRetryDelay = Duration(minutes: 5);
  Duration _nextSaveRetryDelay = _initialSaveRetryDelay;
  int _saveFailedAttempts = 0;
  DateTime? _unsavedSince;

  /// How long a sign-in waits for its save before reporting success anyway.
  /// The session is already in use; only the report waits.
  static const Duration _signInSaveWait = Duration(seconds: 5);

  void _record(SessionStep step, String result, [SessionFailure? failure]) {
    final event = SessionEvent(
      time: DateTime.now(),
      step: step,
      result: result,
      errorType: failure?.errorType,
      message: failure?.message,
    );
    log.i('Session ${event.toString()}');
    _events.add(event);
  }

  void _clearFailure(SessionStep step) {
    if (_lastFailure?.step == step) _lastFailure = null;
  }

  AuthService({
    required LoginConfig config,
    FlutterSecureStorage? secureStorage,
    http.Client? httpClient,
    JwtDecoderWrapper? jwtDecoder,
    FusionAuthClient? fusionAuthClient,
    LibloginNative? libloginNative,
    AppleSignInWrapper? appleSignIn,
    GoogleSignInWrapper? googleSignIn,
    Future<void> Function()? repairStorage,
    Future<bool?> Function()? storageLocked,
    SignOutMarker? signOutMarker,
  }) : _config = config,
       _repairStorage = repairStorage,
       _storageLocked = storageLocked,
       _signOutMarker = signOutMarker,
       _secureStorage = secureStorage ?? const FlutterSecureStorage(),
       _httpClient = httpClient ?? http.Client(),
       _jwtDecoder = jwtDecoder ?? JwtDecoderWrapper(),
       _fusionAuthClient =
           fusionAuthClient ??
           FusionAuthClient(
             config: config,
             httpClient: httpClient ?? http.Client(),
           ),
       _libloginNative = libloginNative ?? LibloginNative(),
       _appleSignIn = appleSignIn ?? AppleSignInWrapper(),
       _googleSignIn =
           googleSignIn ??
           GoogleSignInWrapper(
             serverClientId: config.googleServerClientId,
             clientId: config.googleIosClientId,
           ),
       _browser = config.browserSession
           ? BrowserSessionClient(
               origin: config.signupOrigin,
               client: httpClient ?? http.Client(),
             )
           : null {
    // The website signs people in, so a browser-mode page never receives a
    // sign-in hand-back.
    if (_browser != null) {
      log.d('Browser mode: the session is held in cookies by the server');
      return;
    }
    // A desktop app gets the browser back on a listener on this machine,
    // opened on the port and path of the return address. An address it cannot
    // serve is refused here, not five minutes into a sign-in.
    if (!kIsWeb &&
        (defaultTargetPlatform == TargetPlatform.linux ||
            defaultTargetPlatform == TargetPlatform.windows)) {
      final problem = LoginConfig.desktopRedirectProblem(
        config.loginRedirectURI,
      );
      if (problem != null) {
        throw ArgumentError.value(
          config.loginRedirectURI,
          'LoginConfig.loginRedirectURI',
          'Not usable as the sign-in return address on desktop: $problem',
        );
      }
    }
    log.d('Listening for the browser hand-back');
    _libloginNative.setAuthRedirectHandler((url) => _handleAuthRedirect(url));
  }

  /// Returns whether the sign-in succeeded; the browser's success page waits
  /// on this. The URL carries the code and state, so it is never logged.
  Future<bool> _handleAuthRedirect(String urlString) async {
    return _processAuthRedirect(Uri.parse(urlString));
  }

  /// Reads what the device keeps between runs. Never throws: a store that
  /// cannot be read is reported on [lastFailure] (step start-up read).
  Future<void> init() async {
    if (_browser != null) {
      await _serialised(_eraseBrowserLeftovers);
      return;
    }
    try {
      _currentDeviceID = await _secureStorage.read(key: _deviceIDKey);
    } catch (e) {
      _startupReadFailed(e);
    }
    if (_currentDeviceID == null) {
      _currentDeviceID = nanoid();
      try {
        await _secureStorage.write(key: _deviceIDKey, value: _currentDeviceID);
      } catch (e) {
        // Saved again with the session.
        log.w('Could not save the device id: ${e.runtimeType}');
      }
    }
    if (await _signedOutBefore()) return;
    try {
      _currentIdToken = await _secureStorage.read(key: _idTokenKey);
      _currentEmail = await _secureStorage.read(key: _emailKey);
      await _loadLastLoginCredentials();
    } catch (e) {
      _startupReadFailed(e);
    }
  }

  void _startupReadFailed(Object error) {
    final failure = FailureClassifier.storage(error, SessionStep.startupRead);
    _lastFailure = failure;
    _record(SessionStep.startupRead, 'failed', failure);
  }

  Future<bool> _signedOutBefore() async {
    final marker = _signOutMarker;
    if (marker == null) return false;
    try {
      return await marker.isSet();
    } catch (e) {
      log.w('Could not read the sign-out marker: ${e.runtimeType}');
      return false;
    }
  }

  Future<void> _loadLastLoginCredentials() async {
    _currentLastLoginCredentials = await _secureStorage.read(
      key: _lastLoginCredentialsKey,
    );
    if (_currentLastLoginCredentials != null) {
      try {
        _currentLastLoginCredentials = json.decode(
          _currentLastLoginCredentials,
        );
      } catch (e) {
        // Not JSON, keep as string
      }
    }
  }

  void dispose() {
    _signInResultController.close();
    _accessTokenController.close();
    _refreshOutcomeController.close();
    _refreshTokenTimer?.cancel();
    _refreshRetryTimer?.cancel();
    _saveRetryTimer?.cancel();
    _events.close();
  }

  /// Publish a newly-obtained access token to [accessTokenStream].
  ///
  /// Guarded because a scheduled refresh can land after [dispose] — adding to
  /// a closed controller throws.
  void _publishAccessToken(String token) {
    if (_accessTokenController.isClosed) return;
    _accessTokenController.add(token);
  }

  void _publishSignInResult(SignInResult result) {
    if (_signInResultController.isClosed) return;
    _signInResultController.add(result);
  }

  /// Turns a sign-in error into a message the user can be shown.
  ///
  /// [serverWritesForUsers] is true only for the sign-in server's own
  /// `/login/*` endpoints, whose 4xx answers are hand-written sentences
  /// ("Invalid email or password", "A user already exists with this email").
  /// FusionAuth's endpoints answer with JSON for programs, so they never pass
  /// their body through.
  static String _userFacingFailure(
    Object error, {
    required bool serverWritesForUsers,
    String fallback = _genericSignInFailure,
  }) {
    if (error is TimeoutException || error is http.ClientException) {
      return _networkFailure;
    }
    if (serverWritesForUsers &&
        error is AuthServerException &&
        error.statusCode >= 400 &&
        error.statusCode < 500) {
      final text = error.body.trim();
      final looksLikeASentence =
          text.isNotEmpty &&
          text.length <= 200 &&
          !text.startsWith('{') &&
          !text.startsWith('[') &&
          !text.startsWith('<');
      if (looksLikeASentence) return text;
    }
    return fallback;
  }

  Future<bool> _processAuthRedirect(Uri uri) async {
    final attempt = _signInAttempt;
    _browserAttemptPending = false;
    final expectedState = _pendingState;
    _pendingState = null;
    log.d('Hand-back received at ${SignInLog.addressOnly(uri)}');
    if (_dropNextRedirect) {
      _dropNextRedirect = false;
      log.i('Dropping a browser sign-in the user already backed out of');
      return false;
    }
    if (expectedState == null) {
      log.w('Hand-back refused: no browser sign-in is waiting');
      return false;
    }
    if (uri.queryParameters['state'] != expectedState) {
      log.w('Hand-back refused: its state is not this attempt');
      return false;
    }
    try {
      final String? code = uri.queryParameters['code'];
      if (code == null) {
        final error = uri.queryParameters['error'];
        switch (error) {
          case 'access_denied':
            // The person declined at the provider or closed the consent.
            log.i('Sign-in redirect reports the user cancelled');
            _publishSignInResult(const SignInCancelled());
          case 'timeout':
            log.w('Browser sign-in timed out: nothing came back');
            _publishSignInResult(const SignInFailed(_timedOutFailure));
          default:
            // The error is a short code from the sign-in server; cut it in
            // case it is not.
            final code = '$error';
            log.w(
              'Hand-back carried an error '
              '(${code.length > 40 ? code.substring(0, 40) : code})',
            );
            _publishSignInResult(const SignInFailed(_genericSignInFailure));
        }
        return false;
      }

      // Kept in memory only, so a broken store cannot stop a sign-in.
      final verifier = codeVerifier;
      if (verifier == null) {
        log.w('Sign-in redirect arrived with no attempt in progress');
        _publishSignInResult(const SignInFailed(_genericSignInFailure));
        return false;
      }
      log.d('Hand-back accepted, asking the sign-in server for the session');
      final tokens = await _fusionAuthClient.exchangeAuthorizationCode(
        code,
        verifier,
      );
      codeVerifier = null;
      if (attempt != _signInAttempt) {
        log.i('Dropping a browser sign-in the user already backed out of');
        return false;
      }
      await _replaceSessionWithTokens(tokens);
      log.i('Browser sign-in finished, session stored');
      _publishSignInResult(const SignInSucceeded());
      return true;
    } catch (e) {
      log.e('Failed to handle auth redirect: ${e.runtimeType}');
      _publishSignInResult(
        SignInFailed(_userFacingFailure(e, serverWritesForUsers: false)),
      );
      return false;
    }
  }

  /// The app's description of this device for a sign-in, as the server's
  /// `metaData.device` JSON. Null when the app gives none or describing fails:
  /// a sign-in never fails because the device could not be named.
  Future<Map<String, String>?> _describeDevice() async {
    final describe = _config.describeDevice;
    if (describe == null) return null;
    try {
      return (await describe())?.toJson();
    } catch (e) {
      log.w('Could not describe this device for sign-in: ${e.runtimeType}');
      return null;
    }
  }

  /// Email and password sign-in. Never throws: a failure comes back as
  /// [SignInFailed] carrying a message safe to show.
  /// Browser mode has no sign-in of its own: the website signs people in and
  /// the server keeps the session. A call here is a wiring mistake in the app.
  void _refuseInBrowserMode() {
    if (_browser != null) {
      throw UnsupportedError(
        'Browser mode: the website signs people in, not the web app',
      );
    }
  }

  Future<SignInResult> login(String username, String password) async {
    _refuseInBrowserMode();
    final attempt = _signInAttempt;
    log.d('Password sign-in started for ${SignInLog.shortEmail(username)}');
    try {
      final device = await _describeDevice();
      final response = await _fusionAuthClient
          .login(
            username: username,
            password: password,
            scope: 'openid email offline_access',
            device: device ?? const {},
            // Never the stored credential blob: the server's /login/login
            // lets the blob override the typed email and password, so a typed
            // sign-in would land in whatever account the blob holds.
          )
          .timeout(_signInTimeLimit);
      if (attempt != _signInAttempt) return const SignInCancelled();
      await _storeLoginResponse(response);
      log.d('Password sign-in finished, session stored');
      _publishSignInResult(const SignInSucceeded());
      return const SignInSucceeded();
    } catch (e, stackTrace) {
      log.e('Login failed', error: e, stackTrace: stackTrace);
      return SignInFailed(_userFacingFailure(e, serverWritesForUsers: true));
    }
  }

  /// Registers, then signs in. Never throws. The server asks new users to
  /// verify their email, so the follow-up sign-in usually fails with the
  /// server's "Please verify your email" sentence, which is passed through.
  Future<SignInResult> signUp(String username, String password) async {
    _refuseInBrowserMode();
    try {
      final response = await _httpClient.post(
        Uri.parse('${_config.signupOrigin}/login/register'),
        headers: {'content-type': 'application/json'},
        body: json.encode({
          'email': username,
          'password': password,
          'clientID': _config.loginClientID,
        }),
      );
      if (response.statusCode != 200) {
        throw AuthServerException(response.statusCode, response.body);
      }
    } catch (e, stackTrace) {
      log.e('Sign up failed', error: e, stackTrace: stackTrace);
      return SignInFailed(_userFacingFailure(e, serverWritesForUsers: true));
    }
    return login(username, password);
  }

  String? codeVerifier;

  /// Opens the browser sign-in page and returns whether it opened. The
  /// outcome of the sign-in itself arrives later on [signInResults].
  Future<bool> initiateGoogleLogin() {
    _refuseInBrowserMode();
    return _initiateSocialLogin(
      idpHint: _config.googleIdentityProviderID,
      providerLabel: 'Google',
    );
  }

  /// Initiates native Sign in with Apple using [AppleSignInWrapper], then
  /// exchanges the resulting identity token with FusionAuth's IdP login API.
  ///
  /// Returns [SignInCancelled] when the user dismisses the Apple sheet and
  /// [SignInFailed] for anything else that goes wrong, including Apple
  /// returning no identity token. Only success is also published on
  /// [signInResults].
  ///
  /// Throws a [StateError] if [LoginConfig.appleIdentityProviderID] is not set.
  Future<SignInResult> initiateAppleLogin() async {
    _refuseInBrowserMode();
    final appleIdpID = _config.appleIdentityProviderID;
    if (appleIdpID == null) {
      throw StateError(
        'appleIdentityProviderID is not configured on LoginConfig. '
        'Set it before calling initiateAppleLogin().',
      );
    }
    final appleBundleID = _config.appleBundleID;
    if (appleBundleID == null) {
      throw StateError(
        'appleBundleID is not configured on LoginConfig. '
        'Set it (typically the iOS/macOS bundle identifier) before calling '
        'initiateAppleLogin().',
      );
    }
    final attempt = _signInAttempt;
    try {
      final credential = await _appleSignIn.getCredential();
      final identityToken = credential.identityToken;
      if (identityToken == null) {
        log.w('Apple sign in returned null identity token');
        return const SignInFailed(_genericSignInFailure);
      }
      try {
        final claims = _jwtDecoder.decode(identityToken);
        log.d(
          'Apple answered: aud=${claims['aud']} iss=${claims['iss']} '
          'email=${SignInLog.shortEmail(claims['email'])} '
          'iat=${claims['iat']} exp=${claims['exp']}',
        );
      } catch (e) {
        log.w('Could not read what Apple answered: ${e.runtimeType}');
      }
      log.d(
        'Asking the sign-in server to accept the Apple sign-in: '
        'identityProviderId=$appleIdpID redirectUri=$appleBundleID',
      );
      final tokens = await _fusionAuthClient.appleIdpLogin(
        identityToken: identityToken,
        authorizationCode: credential.authorizationCode,
        identityProviderId: appleIdpID,
        redirectUri: appleBundleID,
        device: await _describeDevice(),
      );
      if (attempt != _signInAttempt) return const SignInCancelled();
      await _replaceSessionWithTokens(tokens);
      _publishSignInResult(const SignInSucceeded());
      return const SignInSucceeded();
    } on SignInWithAppleAuthorizationException catch (e) {
      if (e.code == AuthorizationErrorCode.canceled) {
        log.i('Apple sign in cancelled by user');
        return const SignInCancelled();
      }
      log.e('Apple sign in failed: ${e.message}');
      return const SignInFailed(_genericSignInFailure);
    } catch (e, stackTrace) {
      log.e('Apple sign in failed', error: e, stackTrace: stackTrace);
      return SignInFailed(_userFacingFailure(e, serverWritesForUsers: false));
    }
  }

  /// Initiates native Google Sign-In using [GoogleSignInWrapper], then
  /// exchanges the resulting `id_token` with FusionAuth's IdP login API.
  ///
  /// Structural mirror of [initiateAppleLogin]: [SignInCancelled] when the
  /// user dismisses the Google sheet, [SignInFailed] for anything else
  /// (including a missing id_token), and only success is also published on
  /// [signInResults].
  ///
  /// Throws a [StateError] if [LoginConfig.googleIdentityProviderID] is empty.
  Future<SignInResult> initiateGoogleNativeLogin() async {
    _refuseInBrowserMode();
    final googleIdpID = _config.googleIdentityProviderID;
    if (googleIdpID.isEmpty) {
      throw StateError(
        'googleIdentityProviderID is not configured on LoginConfig. '
        'Set it before calling initiateGoogleNativeLogin().',
      );
    }
    final attempt = _signInAttempt;
    try {
      final idToken = await _googleSignIn.getIdToken();
      if (idToken == null) {
        log.w('Google sign in returned null id token');
        return const SignInFailed(_genericSignInFailure);
      }
      try {
        final claims = _jwtDecoder.decode(idToken);
        log.d(
          'Google answered: aud=${claims['aud']} iss=${claims['iss']} '
          'email=${SignInLog.shortEmail(claims['email'])} '
          'iat=${claims['iat']} exp=${claims['exp']}',
        );
      } catch (e) {
        log.w('Could not read what Google answered: ${e.runtimeType}');
      }
      log.d(
        'Asking the sign-in server to accept the Google sign-in: '
        'identityProviderId=$googleIdpID',
      );
      final tokens = await _fusionAuthClient.googleIdpLogin(
        idToken: idToken,
        identityProviderId: googleIdpID,
        device: await _describeDevice(),
      );
      if (attempt != _signInAttempt) return const SignInCancelled();
      await _replaceSessionWithTokens(tokens);
      _publishSignInResult(const SignInSucceeded());
      return const SignInSucceeded();
    } on GoogleSignInException catch (e) {
      if (e.code == GoogleSignInExceptionCode.canceled) {
        log.i('Google sign in cancelled by user');
        return const SignInCancelled();
      }
      log.e('Google sign in failed: ${e.code} ${e.description}');
      return const SignInFailed(_genericSignInFailure);
    } catch (e, stackTrace) {
      log.e('Google sign in failed', error: e, stackTrace: stackTrace);
      return SignInFailed(_userFacingFailure(e, serverWritesForUsers: false));
    }
  }

  Future<bool> _initiateSocialLogin({
    required String idpHint,
    required String providerLabel,
  }) async {
    _browserAttemptPending = true;
    _dropNextRedirect = false;
    try {
      codeVerifier = AuthService.generateCodeVerifier();
      final codeChallenge = AuthService.generateCodeChallenge(codeVerifier!);

      final state = AuthService.generateCodeVerifier();
      _pendingState = state;

      final String origin = _config.loginDomain.contains('://')
          ? _config.loginDomain
          : 'https://${_config.loginDomain}';
      final device = await _describeDevice();
      log.d(
        '$providerLabel browser sign-in started, to come back at '
        '${SignInLog.addressOnly(Uri.parse(_config.loginRedirectURI))}',
      );

      final Uri authUri = Uri.parse('$origin/oauth2/authorize').replace(
        queryParameters: {
          if (device != null) 'metaData.device.name': device['name']!,
          if (device != null) 'metaData.device.type': device['type']!,
          'client_id': _config.loginClientID,
          'redirect_uri': _config.loginRedirectURI,
          'response_type': 'code',
          'scope': 'openid email profile offline_access',
          'code_challenge': codeChallenge,
          'code_challenge_method': 'S256',
          'state': state,
          // Always offer the account chooser: a browser already signed in to
          // one Google account must not silently reuse it.
          'prompt': 'select_account',
          'tenantId': _config.loginTenantID,
          'idp_hint': idpHint,
        },
      );

      // Delegate the platform-specific login flow to the plugin
      final bool launched = await _libloginNative.login(
        authUri: authUri,
        redirectUri: _config.loginRedirectURI,
      );

      // Never the whole address: its query carries the state and challenge.
      if (launched) {
        log.d('Browser opened at ${SignInLog.addressOnly(authUri)}');
      } else {
        log.w('Could not open ${SignInLog.addressOnly(authUri)}');
      }
      return launched;
    } on PortInUse {
      log.w('The sign-in port is already in use');
      _browserAttemptPending = false;
      _pendingState = null;
      _publishSignInResult(const SignInFailed(_portInUseFailure));
      return false;
    } catch (e) {
      log.e('Failed to initiate $providerLabel login: ${e.runtimeType}');
      return false;
    }
  }

  static String generateCodeVerifier() {
    final secureRandom = List<int>.generate(32, (i) => 0);
    final random = Random.secure();
    for (int i = 0; i < secureRandom.length; i++) {
      secureRandom[i] = random.nextInt(256);
    }
    return base64Url.encode(secureRandom).replaceAll('=', '');
  }

  static String generateCodeChallenge(String codeVerifier) {
    final sha256Digest = sha256.convert(utf8.encode(codeVerifier));
    return base64Url.encode(sha256Digest.bytes).replaceAll('=', '');
  }

  /// Asks the server to email a password reset link. Returns null on success,
  /// otherwise a message safe to show the user. Never throws.
  Future<String?> recoverPassword(String email) async {
    _refuseInBrowserMode();
    try {
      final response = await _httpClient.post(
        Uri.parse('${_config.signupOrigin}/login/forgot-password'),
        headers: {'content-type': 'application/json'},
        body: json.encode({'email': email}),
      );
      if (response.statusCode != 200) {
        throw AuthServerException(response.statusCode, response.body);
      }
      log.i('Password reset asked for ${SignInLog.shortEmail(email)}');
      return null;
    } catch (e, stackTrace) {
      log.e('Password recovery failed', error: e, stackTrace: stackTrace);
      return _userFacingFailure(
        e,
        serverWritesForUsers: true,
        fallback: _genericRecoveryFailure,
      );
    }
  }

  /// The person backed out of signing in. Whatever is still running stores
  /// nothing, and a browser redirect that arrives later is dropped.
  void cancelPendingSignIn() {
    log.d(
      'Sign-in cancelled by the app'
      '${_browserAttemptPending ? ', a late browser hand-back is dropped' : ''}',
    );
    _signInAttempt++;
    if (_browserAttemptPending) _dropNextRedirect = true;
    // Dropping the state closes the door on a redirect that comes later.
    _pendingState = null;
  }

  /// Full sign-out: the sign-in server revokes the refresh token (best effort,
  /// so being offline never blocks signing out), local storage is cleared, and
  /// the browser's FusionAuth session is ended so the next Google sign-in
  /// shows the account chooser instead of reusing this account.
  Future<void> signOut() async {
    log.d('Signing out');
    // Browser mode: the server's log-out ends the session and its cookies, and
    // the website's own sign-in pages hold no separate session to end.
    if (_browser != null) return logout();
    final refreshToken = _currentRefreshToken;
    if (refreshToken != null) {
      try {
        await _fusionAuthClient
            .revokeRefreshToken(refreshToken)
            .timeout(const Duration(seconds: 10));
      } catch (e) {
        log.w('Could not revoke the refresh token: ${e.runtimeType}');
      }
    }
    await logout();
    try {
      final origin = _config.loginDomain.contains('://')
          ? _config.loginDomain
          : 'https://${_config.loginDomain}';
      await launchUrl(
        Uri.parse(
          '$origin/oauth2/logout',
        ).replace(queryParameters: {'client_id': _config.loginClientID}),
        mode: LaunchMode.externalApplication,
      );
    } catch (e) {
      log.w('Could not open the browser sign-out page: ${e.runtimeType}');
    }
  }

  /// Forgets the session in this process at once, then marks the device as
  /// signed out and deletes the stored session as well as it can. Never
  /// throws: a failed delete is reported on [lastFailure], and the marker keeps
  /// the left-over tokens from being restored.
  ///
  /// Browser mode: asks the server first to end the session, which is the only
  /// way to clear cookies the page cannot read. That call is best effort and
  /// limited to 10 seconds, so being offline never blocks signing out.
  Future<void> logout() async {
    final browser = _browser;
    if (browser != null) {
      _refreshTokenTimer?.cancel();
      _refreshRetryTimer?.cancel();
      final ended = await browser.logout().timeout(
        const Duration(seconds: 10),
        onTimeout: () => false,
      );
      if (!ended) log.w('The server did not confirm the log out');
      _browserRenewAt = null;
    }
    _bumpAuthGeneration();
    _refreshTokenTimer?.cancel();
    _refreshRetryTimer?.cancel();
    _nextRefreshRetryDelay = _initialRefreshRetryDelay;
    _forgetInMemory();
    _lastFailure = null;
    try {
      await _signOutMarker?.set();
    } catch (e) {
      log.w('Could not set the sign-out marker: ${e.runtimeType}');
    }
    await _serialised(_eraseStored);
  }

  void _forgetInMemory() {
    _currentAccessToken = null;
    _currentEmail = null;
    _currentIdToken = null;
    _currentRefreshToken = null;
    _currentLastLoginCredentials = null;
    _currentUserID = null;
    _resetSaveState();
  }

  void _resetSaveState() {
    _saveRetryTimer?.cancel();
    _saveRetryTimer = null;
    _nextSaveRetryDelay = _initialSaveRetryDelay;
    _saveFailedAttempts = 0;
    _unsavedSince = null;
    _waitingForUnlock = false;
    _saveState.value = const SaveState.saved();
  }

  static const List<String> _sessionKeys = [
    _accessTokenKey,
    _idTokenKey,
    _refreshTokenKey,
    _userIDKey,
    _emailKey,
    _lastLoginCredentialsKey,
  ];

  /// Deletes every session key it can. Answers whether all went.
  Future<bool> _eraseStored() async {
    SessionFailure? failure;
    for (final key in _sessionKeys) {
      try {
        await _secureStorage.delete(key: key);
      } catch (e) {
        failure ??= FailureClassifier.storage(e, SessionStep.delete);
      }
    }
    if (failure != null) {
      _lastFailure = failure;
      _record(SessionStep.delete, 'failed', failure);
      return false;
    }
    _clearFailure(SessionStep.delete);
    _record(SessionStep.delete, 'ok');
    return true;
  }

  /// Keys that hold a token or a sign-in blob. A web page's storage is open to
  /// every script on it, so browser mode keeps none of these.
  static const List<String> _secretKeys = [
    _accessTokenKey,
    _idTokenKey,
    _refreshTokenKey,
    _lastLoginCredentialsKey,
  ];

  /// Browser mode: deletes tokens an older version of the web app stored. The
  /// account id and email are not secret and stay.
  Future<void> _eraseBrowserLeftovers() async {
    for (final key in _secretKeys) {
      try {
        await _secureStorage.delete(key: key);
      } catch (e) {
        log.w('Could not erase a stored token: ${e.runtimeType}');
      }
    }
  }

  Future<void> _storeLoginResponse(LoginResponse response) async {
    // A password login's token always names its user. Read it before touching
    // the slot, so a bad response leaves the old session whole.
    final userID = _jwtDecoder.decode(response.accessToken)['sub'] as String;
    await _replaceSession(
      accessToken: response.accessToken,
      idToken: response.idToken,
      refreshToken: response.refreshToken,
      lastLoginCredentials: response.lastLoginCredentials,
      userID: userID,
      email: response.user?['email'] as String? ?? _emailOf(response.idToken),
    );
  }

  Future<void> _replaceSessionWithTokens(TokenResponse tokens) {
    return _replaceSession(
      accessToken: tokens.accessToken,
      idToken: tokens.idToken,
      refreshToken: tokens.refreshToken,
      lastLoginCredentials: tokens.lastLoginCredentials,
      userID:
          tokens.userID ??
          _jwtDecoder.decode(tokens.accessToken)['sub'] as String?,
      email: tokens.email ?? _emailOf(tokens.idToken),
    );
  }

  /// A sign-in replaces the whole token slot: a key the new session lacks is
  /// deleted, so the old account's credentials cannot renew under the new one.
  ///
  /// The new session is in use before anything is saved, and a failed save
  /// never undoes it (see [saveState]).
  Future<void> _replaceSession({
    required String accessToken,
    required String? idToken,
    required String? refreshToken,
    required dynamic lastLoginCredentials,
    required String? userID,
    required String? email,
  }) async {
    _bumpAuthGeneration();
    _resetSaveState();
    _lastFailure = null;
    _currentAccessToken = accessToken;
    _currentIdToken = idToken;
    _currentRefreshToken = refreshToken;
    _currentLastLoginCredentials = lastLoginCredentials;
    _currentUserID = userID;
    final cleanEmail = email?.trim();
    _currentEmail = cleanEmail == null || cleanEmail.isEmpty
        ? null
        : cleanEmail;

    _scheduleTokenRefresh();
    _publishAccessToken(accessToken);

    await _queueSave(
      _authGeneration,
    ).timeout(_signInSaveWait, onTimeout: () => false);
  }

  /// The `email` claim of [idToken], or null.
  String? _emailOf(String? idToken) {
    if (idToken == null) return null;
    try {
      final email = _jwtDecoder.decode(idToken)['email'];
      return email is String ? email : null;
    } catch (_) {
      return null;
    }
  }

  /// Takes a renewal's tokens into memory, schedules the next renewal and
  /// publishes. Saving is queued separately and cannot undo this.
  void _adoptTokens(TokenResponse tokens) {
    _currentAccessToken = tokens.accessToken;
    // A renewal usually has no id token; the one from the sign-in stays.
    if (tokens.idToken != null) _currentIdToken = tokens.idToken;
    // Only adopt a refresh token when the response actually carries one. A
    // refresh response may omit it, and nulling a good in-memory refresh token
    // would strand the next refresh on the wrong route.
    if (tokens.refreshToken != null) {
      _currentRefreshToken = tokens.refreshToken;
    }
    // Keep whatever lastLoginCredentials the server sends back. The backend
    // reissues the blob but nothing in it rotates, so an older copy still works.
    if (tokens.lastLoginCredentials != null) {
      _currentLastLoginCredentials = tokens.lastLoginCredentials;
    }
    String? userID = tokens.userID;
    if (userID == null) {
      try {
        userID = _jwtDecoder.decode(tokens.accessToken)['sub'] as String?;
      } catch (_) {
        // The stored id stays.
      }
    }
    if (userID != null) _currentUserID = userID;
    final email = tokens.email ?? _emailOf(tokens.idToken);
    if (email != null && email.trim().isNotEmpty) _currentEmail = email.trim();

    _scheduleTokenRefresh();
    _publishAccessToken(tokens.accessToken);
  }

  /// Saves the session held in memory, after any save already running.
  Future<bool> _queueSave(
    int generation, {
    bool repairFirst = false,
    bool byPerson = false,
  }) => _serialised(
    () => _saveNow(generation, repairFirst: repairFirst, byPerson: byPerson),
  );

  /// Tries to save the current session again now, for a person pressing "Try
  /// again". Answers whether it is saved. This is the only retry a locked
  /// store gets, since it may raise the unlock prompt.
  Future<bool> retrySave() async {
    if (_saveState.value.saved) return true;
    _saveRetryTimer?.cancel();
    _saveRetryTimer = null;
    return _queueSave(_authGeneration, byPerson: true);
  }

  bool get _hasSession => _currentAccessToken != null || _currentUserID != null;

  Future<bool> _saveNow(
    int generation, {
    bool repairFirst = false,
    bool byPerson = false,
  }) async {
    if (generation != _authGeneration) return false;
    if (!_hasSession) return true;
    // A locked store is written again only when the person asks or once it
    // is open: each write would raise its unlock prompt.
    if (_waitingForUnlock && !byPerson) {
      if (await _isLocked() != false) return false;
      if (generation != _authGeneration) return false;
    }
    if (repairFirst) await _repair();
    SessionFailure failure;
    try {
      await _writeSession(generation);
      return _saved(generation);
    } on _Superseded {
      return false;
    } catch (e) {
      failure = FailureClassifier.storage(e, SessionStep.save);
    }
    _saveFailedAttempts++;
    _record(SessionStep.save, _resultOf(failure), failure);

    // Repair once even when the store looks locked: the Linux plugin reports
    // "Failed to unlock the keyring" for any failure, including a connection
    // left over from a password store that restarted unlocked. A store that
    // says it really is locked is not written again: that would raise a
    // second unlock prompt for the same save.
    if (_repairStorage != null) {
      await _repair();
    }
    final reallyLocked =
        _repairStorage != null &&
        failure.kind == FailureKind.storageLocked &&
        await _isLocked() == true;
    if (_repairStorage != null && !reallyLocked) {
      try {
        await _writeSession(generation);
        return _saved(generation);
      } on _Superseded {
        return false;
      } catch (e) {
        failure = FailureClassifier.storage(e, SessionStep.save);
      }
      _saveFailedAttempts++;
      _record(SessionStep.save, _resultOf(failure), failure);
    }
    if (generation != _authGeneration) return false;

    // A locked store waits for the person: retrying on our own would raise
    // its unlock prompt again and again.
    _waitingForUnlock = failure.kind == FailureKind.storageLocked;
    DateTime? nextRetry;
    _saveRetryTimer?.cancel();
    _saveRetryTimer = null;
    if (failure.kind != FailureKind.storageLocked) {
      final delay = _nextSaveRetryDelay;
      nextRetry = DateTime.now().add(delay);
      _saveRetryTimer = Timer(delay, () {
        _saveRetryTimer = null;
        if (generation == _authGeneration) {
          unawaited(_queueSave(generation, repairFirst: true));
        }
      });
      final nextMs = delay.inMilliseconds * 2;
      _nextSaveRetryDelay = nextMs >= _maxSaveRetryDelay.inMilliseconds
          ? _maxSaveRetryDelay
          : Duration(milliseconds: nextMs);
    }
    _lastFailure = failure;
    _saveState.value = SaveState.unsaved(
      since: _unsavedSince ??= failure.time,
      failure: failure,
      failedAttempts: _saveFailedAttempts,
      nextRetry: nextRetry,
    );
    log.w(
      'The session is in use but not saved (${failure.message}); '
      '${nextRetry == null ? 'waiting for the user' : 'retrying'}',
    );
    return false;
  }

  Future<void> _repair() async {
    final repair = _repairStorage;
    if (repair == null) return;
    try {
      await repair();
      _record(SessionStep.save, 'repaired');
    } catch (e) {
      log.w('Repairing the password store failed: ${e.runtimeType}');
    }
  }

  /// Whether the store is really locked, or null when that cannot be told.
  Future<bool?> _isLocked() async {
    final probe = _storageLocked;
    if (probe == null) return null;
    try {
      return await probe();
    } catch (e) {
      log.w('Checking the password store lock failed: ${e.runtimeType}');
      return null;
    }
  }

  static String _resultOf(SessionFailure failure) =>
      failure.kind == FailureKind.storageLocked ? 'locked' : 'failed';

  bool _saved(int generation) {
    if (generation != _authGeneration) return false;
    final wasUnsaved = !_saveState.value.saved;
    _resetSaveState();
    _clearFailure(SessionStep.save);
    _record(SessionStep.save, 'ok');
    if (wasUnsaved) log.i('The session is saved again');
    final marker = _signOutMarker;
    if (marker != null) {
      unawaited(
        marker.clear().catchError((Object e) {
          log.w('Could not clear the sign-out marker: ${e.runtimeType}');
        }),
      );
    }
    return true;
  }

  /// Writes the whole session held in memory, checking before each key that
  /// no sign-in or log out has replaced it.
  Future<void> _writeSession(int generation) async {
    final credentials = _currentLastLoginCredentials;
    final entries = <(String, String?)>[
      (_accessTokenKey, _currentAccessToken),
      (_idTokenKey, _currentIdToken),
      (_refreshTokenKey, _currentRefreshToken),
      (
        _lastLoginCredentialsKey,
        credentials == null || credentials is String
            ? credentials as String?
            : json.encode(credentials),
      ),
      (_userIDKey, _currentUserID),
      (_emailKey, _currentEmail),
    ];
    for (final (key, value) in entries) {
      if (generation != _authGeneration) throw const _Superseded();
      await _writeOrDelete(key, value);
    }
    final deviceID = _currentDeviceID;
    if (deviceID != null && generation == _authGeneration) {
      await _secureStorage.write(key: _deviceIDKey, value: deviceID);
    }
  }

  Future<void> _writeOrDelete(String key, String? value) {
    return value == null
        ? _secureStorage.delete(key: key)
        : _secureStorage.write(key: key, value: value);
  }

  void _scheduleTokenRefresh() {
    _refreshTokenTimer?.cancel();
    _refreshRetryTimer?.cancel();

    if (_browser != null) {
      _scheduleBrowserRenewal();
      return;
    }

    if (_currentAccessToken == null) {
      return;
    }

    try {
      final decodedToken = _jwtDecoder.decode(_currentAccessToken!);
      final exp = decodedToken['exp'] as int;
      final expirationDateTime = DateTime.fromMillisecondsSinceEpoch(
        exp * 1000,
      );
      final now = DateTime.now();

      final refreshTime = expirationDateTime.subtract(
        const Duration(minutes: 15),
      );
      final durationUntilRefresh = refreshTime.difference(now);

      if (durationUntilRefresh.isNegative) {
        if (_refreshInFlight != null) {
          // A token that looks due as it arrives (a short-lived token, or a
          // clock that is ahead) cannot be renewed by the run delivering it,
          // which would skip the attempt and leave nothing armed. Retry later.
          log.w('A new access token already looks due; retrying later.');
          _scheduleRefreshRetry();
        } else {
          log.i(
            'Access token already expired or close to expiration. Attempting immediate refresh.',
          );
          _attemptTokenRefresh();
        }
      } else {
        // A fresh, valid token: a future outage starts from the short delay.
        _nextRefreshRetryDelay = _initialRefreshRetryDelay;
        log.i(
          'Scheduling token refresh in ${durationUntilRefresh.inMinutes} minutes.',
        );
        _refreshTokenTimer = Timer(durationUntilRefresh, () {
          log.i('Scheduled token refresh triggered.');
          _attemptTokenRefresh();
        });
      }
    } catch (e) {
      log.e('Error scheduling token refresh: ${e.runtimeType}');
    }
  }

  /// Browser mode: renews 15 minutes before the time the server named, or
  /// halfway there for a shorter session, so a short-lived session cannot
  /// renew in a tight loop.
  void _scheduleBrowserRenewal() {
    final renewAt = _browserRenewAt;
    if (renewAt == null) return;
    final left = renewAt.difference(DateTime.now());
    if (left <= Duration.zero) {
      // The server just named a time already past: a clock far ahead. Retry
      // on the usual backoff instead of at once.
      log.w('The renewal time is already past; retrying later.');
      _scheduleRefreshRetry();
      return;
    }
    const early = Duration(minutes: 15);
    final wait = left > early * 2 ? left - early : left ~/ 2;
    _nextRefreshRetryDelay = _initialRefreshRetryDelay;
    log.i('Scheduling session renewal in ${wait.inMinutes} minutes.');
    _refreshTokenTimer = Timer(wait, () {
      log.i('Scheduled session renewal triggered.');
      _attemptTokenRefresh();
    });
  }

  /// Refreshes now, whatever the token's age, sharing one run with every other
  /// entry point. Never throws, never deletes, and answers within
  /// [refreshBudget]. Reads the tokens [restoreSession] or a sign-in loaded.
  Future<RefreshOutcome> refreshNow() {
    final running = _refreshInFlight;
    if (running != null) return running;
    final run = _budgetedRefresh(_authGeneration);
    _refreshInFlight = run;
    run.whenComplete(() {
      if (identical(_refreshInFlight, run)) _refreshInFlight = null;
    });
    return run;
  }

  Future<RefreshOutcome> _budgetedRefresh(int generation) async {
    RefreshOutcome outcome;
    try {
      // A reply that lands after the limit is still stored if the session has
      // not changed: nothing rotates, so it is simply a good token.
      outcome = await _refreshOnce(generation).timeout(refreshBudget);
    } catch (e) {
      log.w('Token refresh got no usable answer: ${e.runtimeType}');
      outcome = RefreshOutcome.unreachable;
      if (generation == _authGeneration) {
        _lastFailure = FailureClassifier.renewal(e);
      }
    }
    log.i('Token refresh finished: ${outcome.name}');
    if (outcome != RefreshOutcome.superseded) {
      _lastRefreshOutcome = outcome;
      if (outcome == RefreshOutcome.renewed) {
        _record(SessionStep.renew, 'ok');
      } else {
        final failure = _lastFailure?.step == SessionStep.renew
            ? _lastFailure
            : null;
        _record(SessionStep.renew, outcome.name, failure);
      }
    }
    if (!_refreshOutcomeController.isClosed) {
      _refreshOutcomeController.add(outcome);
    }
    return outcome;
  }

  /// Only `invalid_grant` from `/oauth2/token` proves a login is dead.
  static bool _isRefusal(AuthServerException e) {
    if (e.statusCode != 400) return false;
    try {
      final body = json.decode(e.body);
      return body is Map && body['error'] == 'invalid_grant';
    } catch (_) {
      return false;
    }
  }

  Future<RefreshOutcome> _refreshOnce(int generation) async {
    if (_browser != null) return _renewBrowserSession(generation);
    bool stale() => generation != _authGeneration;
    final refreshToken = _currentRefreshToken;
    final credentials = _currentLastLoginCredentials;
    final expectedSubject = _currentSubject;

    TokenResponse? tokens;
    var failure = RefreshOutcome.noPath;
    SessionFailure? why;
    if (refreshToken != null) {
      try {
        tokens = await _fusionAuthClient.oauthRefreshTokenGrant(refreshToken);
      } on AuthServerException catch (e) {
        if (_isRefusal(e)) {
          if (stale()) return RefreshOutcome.superseded;
          _lastFailure = SessionFailure(
            kind: FailureKind.server,
            step: SessionStep.renew,
            errorType: 'invalid_grant',
            message: 'the sign-in server ended this sign-in',
            time: DateTime.now(),
          );
          return RefreshOutcome.refused;
        }
        log.w('OAuth refresh failed with HTTP ${e.statusCode}');
        failure = RefreshOutcome.unreachable;
        why = FailureClassifier.renewal(e);
      } catch (e) {
        log.w('OAuth refresh failed: ${e.runtimeType}');
        failure = RefreshOutcome.unreachable;
        why = FailureClassifier.renewal(e);
      }
    }
    // The server-side route renews logins with no refresh token, and still
    // covers a confidential client, which FusionAuth answers with
    // invalid_client on the route above.
    if (tokens == null && credentials != null && !stale()) {
      try {
        tokens = await _fusionAuthClient.refreshTokenGrant(credentials);
      } on AuthServerException catch (e) {
        log.w('Server-side refresh failed with HTTP ${e.statusCode}');
        // 400 is what this route says for a dead login and an outage alike.
        if (e.statusCode != 400) failure = RefreshOutcome.unreachable;
        why = FailureClassifier.renewal(e);
      } catch (e) {
        log.w('Server-side refresh failed: ${e.runtimeType}');
        failure = RefreshOutcome.unreachable;
        why = FailureClassifier.renewal(e);
      }
    }
    if (stale()) return RefreshOutcome.superseded;
    final received = tokens;
    if (received == null) {
      _lastFailure =
          why ??
          SessionFailure(
            kind: FailureKind.internal,
            step: SessionStep.renew,
            errorType: 'none',
            message: 'nothing on this device can renew the sign-in',
            time: DateTime.now(),
          );
      return failure;
    }

    String? subject;
    try {
      subject =
          received.userID ??
          _jwtDecoder.decode(received.accessToken)['sub'] as String?;
    } catch (_) {
      subject = null;
    }
    if (subject != null &&
        expectedSubject != null &&
        subject != expectedSubject) {
      log.e('[INTEGRITY] Discarded a refresh for a different account');
      _lastFailure = SessionFailure(
        kind: FailureKind.internal,
        step: SessionStep.renew,
        errorType: 'wrong account',
        message: 'the renewal was for another account',
        time: DateTime.now(),
      );
      return RefreshOutcome.unreachable;
    }
    // Used at once, saved after: a failed save never costs the new token.
    // Deliberately NOT signalling signInResults: a silent refresh is not a
    // completed sign-in, and publishing SignInSucceeded for it makes AuthBloc
    // bounce every listener through AuthLoading.
    _clearFailure(SessionStep.renew);
    _adoptTokens(received);
    unawaited(_queueSave(generation));
    return RefreshOutcome.renewed;
  }

  /// Browser mode's renewal: the server renews the cookies and names the
  /// account. Nothing here holds a token.
  Future<RefreshOutcome> _renewBrowserSession(int generation) async {
    final answer = await _browser!.renew();
    if (generation != _authGeneration) return RefreshOutcome.superseded;
    switch (answer) {
      case BrowserRenewed(:final userID, :final email, :final renewAt):
        final expected = _currentUserID;
        if (expected != null && expected != userID) {
          // The cookies are shared by every tab of the site: another tab
          // signed in to a different account. This tab's session is over.
          log.w('The browser session now belongs to another account');
          _lastFailure = SessionFailure(
            kind: FailureKind.server,
            step: SessionStep.renew,
            errorType: 'another account',
            message: 'this browser is now signed in to another account',
            time: DateTime.now(),
          );
          return RefreshOutcome.refused;
        }
        _clearFailure(SessionStep.renew);
        _currentUserID = userID;
        if (email != null) _currentEmail = email;
        _browserRenewAt = renewAt;
        _scheduleTokenRefresh();
        // Stores the account id and email only: browser mode holds no token.
        unawaited(_queueSave(generation));
        return RefreshOutcome.renewed;
      case BrowserSignedOut():
        _lastFailure = SessionFailure(
          kind: FailureKind.server,
          step: SessionStep.renew,
          errorType: '401',
          message: 'the server ended this sign-in',
          time: DateTime.now(),
        );
        return RefreshOutcome.refused;
      case BrowserUnreachable(:final reason):
        log.w('Session renewal got no usable answer: $reason');
        _lastFailure = SessionFailure(
          kind: FailureKind.server,
          step: SessionStep.renew,
          errorType: reason,
          message: 'the server could not renew the sign-in',
          time: DateTime.now(),
        );
        return RefreshOutcome.unreachable;
    }
  }

  Future<void> _attemptTokenRefresh() async {
    if (_refreshInFlight != null) {
      log.d('Refresh already in progress. Skipping.');
      return;
    }
    log.i('Attempting proactive token refresh...');
    final hadCredentials =
        _currentRefreshToken != null || _currentLastLoginCredentials != null;
    final outcome = await refreshNow();
    switch (outcome) {
      case RefreshOutcome.renewed || RefreshOutcome.superseded:
        // _adoptTokens rescheduled, or the new session armed its own timer.
        break;
      case RefreshOutcome.refused:
        log.w('The login was refused. Proactive refresh stops here.');
      case RefreshOutcome.noPath when !hadCredentials:
        log.w('No refresh credentials available for proactive refresh.');
      case RefreshOutcome.unreachable || RefreshOutcome.noPath:
        // Do NOT give up: a single missed refresh would strand the token stale
        // for the rest of the process. On success, _adoptTokens ->
        // _scheduleTokenRefresh resets this state.
        _scheduleRefreshRetry();
    }
  }

  /// Re-arms a proactive-refresh attempt after a failure, using an
  /// exponential-ish backoff capped at [_maxRefreshRetryDelay]. Cancels any
  /// existing retry timer first so we never leak concurrent timers.
  void _scheduleRefreshRetry() {
    _refreshRetryTimer?.cancel();

    final Duration delay = _nextRefreshRetryDelay;
    log.w(
      'Scheduling proactive token refresh retry in ${delay.inSeconds} seconds.',
    );
    _nextRenewalAttempt = DateTime.now().add(delay);
    _refreshRetryTimer = Timer(delay, () {
      _nextRenewalAttempt = null;
      log.i('Retrying proactive token refresh.');
      _attemptTokenRefresh();
    });

    // Escalate for the next failure, capped.
    final int nextMs = delay.inMilliseconds * 2;
    _nextRefreshRetryDelay = nextMs >= _maxRefreshRetryDelay.inMilliseconds
        ? _maxRefreshRetryDelay
        : Duration(milliseconds: nextMs);
  }

  /// Loads the stored session with no network, and reports whether one exists.
  /// A session is any stored tokens that name an account: an expired access
  /// token is still a session, and so is a missing or unreadable one with a
  /// stored user id. Renewal runs behind this and reports on [refreshOutcomes].
  ///
  /// Never deletes a session, never waits on the server and never throws. A
  /// device marked signed out restores nothing and erases what it can. A store
  /// that cannot be read answers false with [lastFailure] at the start-up read
  /// step, which is not the same as signed out.
  ///
  /// A session in use but not yet saved is kept, not swapped for the older
  /// stored one: saving it is retried instead.
  Future<bool> restoreSession() async {
    if (_browser != null) return _restoreBrowserSession();
    if (!_saveState.value.saved && _hasSession) {
      unawaited(retrySave());
      return true;
    }
    await beginSessionChange();
    _forgetInMemory();
    _lastFailure = null;
    if (await _signedOutBefore()) {
      await _serialised(_eraseStored);
      return false;
    }
    try {
      _currentAccessToken = await _secureStorage.read(key: _accessTokenKey);
      _currentIdToken = await _secureStorage.read(key: _idTokenKey);
      _currentRefreshToken = await _secureStorage.read(key: _refreshTokenKey);
      _currentUserID = await _secureStorage.read(key: _userIDKey);
      _currentEmail = await _secureStorage.read(key: _emailKey);
      await _loadLastLoginCredentials();
    } catch (e) {
      _forgetInMemory();
      _startupReadFailed(e);
      return false;
    }

    if (_currentSubject == null) return false;

    var readable = false;
    if (_currentAccessToken != null) {
      try {
        _jwtDecoder.decode(_currentAccessToken!);
        readable = true;
      } catch (_) {
        // Handled below: an unreadable token is renewed like a missing one.
      }
    }
    if (readable) {
      _scheduleTokenRefresh();
    } else {
      unawaited(_attemptTokenRefresh());
    }
    return true;
  }

  /// Browser mode's start check. Unlike the app's, it asks the server, within
  /// [refreshBudget]: only the server knows whose session the cookies hold.
  ///
  /// - Renewed: that account is signed in. True.
  /// - Refused (401, or another account's session): false. The server has
  ///   cleared its session cookies; the website signs the person in again.
  /// - No answer (offline): the account this browser last renewed for, if
  ///   any, so the planner still opens offline. Renewal keeps retrying, and a
  ///   later refusal arrives on [refreshOutcomes].
  ///
  /// A sign-out marker is not consulted: the server's cookie is the truth
  /// here, and the website may have signed the person in since.
  Future<bool> _restoreBrowserSession() async {
    await beginSessionChange();
    _forgetInMemory();
    _browserRenewAt = null;
    _lastFailure = null;
    String? lastUserID;
    String? lastEmail;
    try {
      lastUserID = await _secureStorage.read(key: _userIDKey);
      lastEmail = await _secureStorage.read(key: _emailKey);
    } catch (e) {
      log.w('Could not read the last account: ${e.runtimeType}');
    }
    // Compared against nothing: the account this browser last saw may since
    // have signed out on the website and another signed in.
    final outcome = await refreshNow();
    switch (outcome) {
      case RefreshOutcome.renewed:
        return true;
      case RefreshOutcome.unreachable || RefreshOutcome.noPath:
        if (lastUserID == null) return false;
        _currentUserID = lastUserID;
        _currentEmail = lastEmail;
        _scheduleRefreshRetry();
        return true;
      case RefreshOutcome.refused || RefreshOutcome.superseded:
        return false;
    }
  }

  /// Picks up tokens another tab or process stored, with no network. Answers
  /// whether the stored session differed from the one held here.
  ///
  /// Browser mode stores no tokens, so there is nothing to pick up: false.
  Future<bool> adoptStoredSessionIfChanged() async {
    if (_browser != null) return false;
    final String? access;
    final String? refresh;
    try {
      access = await _secureStorage.read(key: _accessTokenKey);
      refresh = await _secureStorage.read(key: _refreshTokenKey);
    } catch (e) {
      log.w('Could not read the stored session: ${e.runtimeType}');
      return false;
    }
    if (access == _currentAccessToken && refresh == _currentRefreshToken) {
      return false;
    }
    if (!_saveState.value.saved) return false;
    await restoreSession();
    return true;
  }

  /// The same as [restoreSession]: never deletes, never waits on the server.
  /// An expired sign-in stays and renews when it can.
  Future<bool> checkLoginStatus() => restoreSession();
}

class _Superseded implements Exception {
  const _Superseded();
}
