// The library's log lines: every one carries the library's tag in its own
// text, a sign-in reports its steps, and no line holds a secret or a whole
// email.

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/login_config.dart';
import 'package:liblogin/src/sign_in_log.dart';
import 'package:logger/logger.dart';
import 'package:mockito/mockito.dart';

import 'auth_service_test.mocks.dart';

const _returnAddress = 'http://127.0.0.1:43943/oauth2/callback';
const _email = 'someone.private@example.com';

void main() {
  final lines = <LogEvent>[];
  void listen(LogEvent event) => lines.add(event);

  late MockLibloginNative native;
  late MockClient httpClient;
  late MockJwtDecoderWrapper jwtDecoder;
  late MockGoogleSignInWrapper googleSignIn;
  late AuthService service;

  /// The function the helper hands the browser's answer to.
  late Function(String) handBack;

  List<String> texts() => [for (final line in lines) '${line.message}'];
  bool has(Level level, String part) => lines.any(
    (line) => line.level == level && '${line.message}'.contains(part),
  );

  setUp(() {
    lines.clear();
    Logger.addLogListener(listen);
    native = MockLibloginNative();
    httpClient = MockClient();
    jwtDecoder = MockJwtDecoderWrapper();
    googleSignIn = MockGoogleSignInWrapper();
    when(native.setAuthRedirectHandler(any)).thenAnswer((_) async {});
    service = AuthService(
      config: LoginConfig(
        loginDomain: 'login.example.com',
        signupOrigin: 'https://signup.example.com',
        loginTenantID: 'some-tenant-id',
        loginClientID: 'some-client-id',
        loginRedirectURI: _returnAddress,
        googleIdentityProviderID: 'google-idp',
      ),
      secureStorage: MockFlutterSecureStorage(),
      httpClient: httpClient,
      jwtDecoder: jwtDecoder,
      fusionAuthClient: MockFusionAuthClient(),
      libloginNative: native,
      appleSignIn: MockAppleSignInWrapper(),
      googleSignIn: googleSignIn,
    );
    handBack =
        verify(native.setAuthRedirectHandler(captureAny)).captured.single
            as Function(String);
  });

  tearDown(() => Logger.removeLogListener(listen));

  /// Starts a browser sign-in and gives back the address the browser was
  /// sent to.
  Future<Uri> startBrowserSignIn() async {
    when(
      native.login(
        authUri: anyNamed('authUri'),
        redirectUri: anyNamed('redirectUri'),
      ),
    ).thenAnswer((_) async => true);
    expect(await service.initiateGoogleLogin(), isTrue);
    return verify(
          native.login(
            authUri: captureAnyNamed('authUri'),
            redirectUri: anyNamed('redirectUri'),
          ),
        ).captured.single
        as Uri;
  }

  test('every line starts with the library tag, in the text itself', () async {
    await startBrowserSignIn();
    service.cancelPendingSignIn();
    expect(lines, isNotEmpty);
    for (final text in texts()) {
      expect(text, startsWith('[liblogin:AuthService] '));
    }
  });

  test('the library sets no filter and no output of its own', () {
    // So the app's defaults decide what is kept.
    final before = Logger.defaultFilter;
    var asked = 0;
    Logger.defaultFilter = () {
      asked++;
      return ProductionFilter();
    };
    addTearDown(() => Logger.defaultFilter = before);
    SignInLog('test').d('a step');
    expect(asked, 1);
  });

  test('a browser sign-in reports its steps as detail lines', () async {
    final sentTo = await startBrowserSignIn();
    final state = sentTo.queryParameters['state']!;

    expect(has(Level.debug, 'Google browser sign-in started'), isTrue);
    expect(has(Level.debug, 'to come back at $_returnAddress'), isTrue);
    expect(
      has(Level.debug, 'Browser opened at https://login.example.com'),
      isTrue,
    );

    await handBack('$_returnAddress?code=one-time-code&state=not-the-state');
    expect(has(Level.debug, 'Hand-back received at $_returnAddress'), isTrue);
    expect(has(Level.warning, 'Hand-back refused'), isTrue);

    // The refused one used the attempt up: a second sign-in, then a decline.
    final again = await startBrowserSignIn();
    final secondState = again.queryParameters['state']!;
    await handBack('$_returnAddress?error=access_denied&state=$secondState');
    expect(has(Level.info, 'the user cancelled'), isTrue);

    for (final text in texts()) {
      expect(text, isNot(contains(state)));
      expect(text, isNot(contains(secondState)));
      expect(text, isNot(contains('one-time-code')));
      expect(text, isNot(contains(sentTo.queryParameters['code_challenge']!)));
      expect(text, isNot(contains('?')));
    }
  });

  test('a hand-back with nothing waiting says so', () async {
    await handBack('$_returnAddress?code=one-time-code&state=whatever');
    expect(has(Level.warning, 'no browser sign-in is waiting'), isTrue);
    expect(texts().join('\n'), isNot(contains('one-time-code')));
    expect(texts().join('\n'), isNot(contains('whatever')));
  });

  test('backing out and a browser that timed out are reported', () async {
    final sentTo = await startBrowserSignIn();
    await handBack(
      '$_returnAddress?error=timeout&state=${sentTo.queryParameters['state']}',
    );
    expect(has(Level.warning, 'timed out'), isTrue);

    service.cancelPendingSignIn();
    expect(has(Level.debug, 'Sign-in cancelled by the app'), isTrue);
  });

  test('a Google sign-in on the phone never logs the whole email', () async {
    when(googleSignIn.getIdToken()).thenAnswer((_) async => 'the-id-token');
    when(jwtDecoder.decode('the-id-token')).thenReturn({
      'aud': 'some-audience',
      'iss': 'https://accounts.google.com',
      'sub': '1234567890',
      'email': _email,
      'iat': 1,
      'exp': 2,
    });

    await service.initiateGoogleNativeLogin();

    expect(has(Level.debug, 'email=s***@example.com'), isTrue);
    for (final text in texts()) {
      expect(text, isNot(contains(_email)));
      expect(text, isNot(contains('the-id-token')));
    }
  });

  test('a password reset never logs the whole email', () async {
    when(
      httpClient.post(
        any,
        headers: anyNamed('headers'),
        body: anyNamed('body'),
      ),
    ).thenAnswer((_) async => http.Response('', 200));

    expect(await service.recoverPassword(_email), isNull);

    expect(has(Level.info, 's***@example.com'), isTrue);
    expect(texts().join('\n'), isNot(contains(_email)));
  });

  test('a password sign-in never logs the email or the password', () async {
    await service.login(_email, 'the-password');
    expect(has(Level.debug, 'Password sign-in started for s***@'), isTrue);
    for (final text in texts()) {
      expect(text, isNot(contains(_email)));
      expect(text, isNot(contains('the-password')));
    }
  });

  group('shortening', () {
    test('an email keeps its first letter and its domain', () {
      expect(SignInLog.shortEmail('guru@example.com'), 'g***@example.com');
      expect(SignInLog.shortEmail('a@b.co'), 'a***@b.co');
    });

    test('what is not an email is not echoed', () {
      expect(SignInLog.shortEmail(null), '(no email)');
      expect(SignInLog.shortEmail(42), '(no email)');
      expect(SignInLog.shortEmail('not an email'), '(no email)');
      expect(SignInLog.shortEmail('@example.com'), '(no email)');
      expect(SignInLog.shortEmail('someone@'), '(no email)');
    });

    test('an address loses its query and fragment', () {
      expect(
        SignInLog.addressOnly(
          Uri.parse('http://127.0.0.1:43943/oauth2/callback?code=c&state=s#f'),
        ),
        'http://127.0.0.1:43943/oauth2/callback',
      );
      expect(
        SignInLog.addressOnly(
          Uri.parse('https://login.example.com/oauth2/authorize?state=s'),
        ),
        'https://login.example.com/oauth2/authorize',
      );
      expect(
        SignInLog.addressOnly(
          Uri.parse('com.example.app://login-callback?code=c'),
        ),
        'com.example.app://login-callback',
      );
    });
  });
}
