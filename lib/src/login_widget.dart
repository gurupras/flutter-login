import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:flutter_login/flutter_login.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:liblogin/src/auth_bloc/auth_bloc.dart';
import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/login_page_exit.dart';

/// Returned by a social-provider callback when the user cancelled.
///
/// flutter_login reads `null` as "signed in" and any other string as an error
/// to show, so a cancel needs a string of its own that
/// [LoginProvider.errorsToExcludeFromErrorMessage] keeps silent.
const String _signInCancelled = 'liblogin:sign-in-cancelled';

/// Shown when the external browser could not be launched for the web OAuth
/// flow.
const String _couldNotOpenSignIn = "Couldn't open the sign-in page. Try again.";

/// What a flutter_login provider callback returns for a finished attempt: null
/// for success, the failure message to show, or the silent cancel marker.
String? _formReply(SignInResult result) => switch (result) {
  SignInSucceeded() => null,
  SignInCancelled() => _signInCancelled,
  SignInFailed(:final message) => message,
};

/// The same for the email form, which has no silent-error list: it would show
/// the cancel marker as text. A form attempt is only ever cancelled by leaving
/// the page, so there is nothing left to tell anyone.
String? _emailFormReply(SignInResult result) =>
    result is SignInCancelled ? null : _formReply(result);

class LoginPage extends StatelessWidget {
  final String title;
  final bool enableEmailPassword;
  final List<LoginProvider>? socialProviders;
  final List<TermOfService> termsOfService;

  /// Forwarded to [FlutterLogin.logo]. Accepts an asset path [String] or an
  /// [ImageProvider]; null hides the logo (FlutterLogin's default).
  final Object? logo;

  /// Forwarded to [FlutterLogin.messages]. Lets consumers customise prompt
  /// strings such as the "Or sign in with..." providers title.
  final LoginMessages? messages;

  /// Forwarded to [FlutterLogin.theme].
  final LoginTheme? theme;

  /// Forwarded to [FlutterLogin.headerWidget] — rendered above the auth card.
  final Widget? headerWidget;

  /// Forwarded to [FlutterLogin.footer] — rendered below the auth card.
  final String? footer;

  /// Forwarded to [FlutterLogin.hideProvidersTitle].
  final bool hideProvidersTitle;

  /// Forwarded to [FlutterLogin.savedEmail], to start the form on a known
  /// account.
  final String savedEmail;

  /// The way back out, when the page was opened over another page: one top
  /// bar in the platform's own form ([LoginPageExitBar]). Null when the page
  /// is the only way forward.
  final LoginPageExit? exit;

  const LoginPage({
    super.key,
    this.title = 'App',
    this.enableEmailPassword = true,
    this.socialProviders,
    this.termsOfService = const <TermOfService>[],
    this.logo,
    this.messages,
    this.theme,
    this.headerWidget,
    this.footer,
    this.hideProvidersTitle = false,
    this.savedEmail = '',
    this.exit,
  }) : assert(
         // A null [socialProviders] means "use the built-in defaults", which
         // always include Google, so it can never strand the user on a login
         // page with no way in. Only an explicitly empty list can do that, and
         // that is what this guards against — requiring non-null here would
         // force callers who just want the defaults to restate them.
         // ignore: prefer_is_not_empty — `isNotEmpty` is not const-evaluable,
         // and this assert runs in a const constructor.
         enableEmailPassword ||
             socialProviders == null ||
             socialProviders.length > 0,
         'socialProviders must be non-empty when email/password login is '
         'disabled. Pass null to use the default providers instead.',
       ),
       assert(
         logo == null || logo is String || logo is ImageProvider,
         'logo must be a String (asset path) or an ImageProvider.',
       );

  List<LoginProvider> _resolveProviders(BuildContext context) {
    if (socialProviders != null) return socialProviders!;
    // AuthBloc is the canonical provider downstream consumers register, and
    // it holds an [AuthService] reference. Route through it so we don't
    // assume an independent Provider<AuthService> exists in the widget tree.
    final authService = context.read<AuthBloc>().authService;
    // Prefer the native google_sign_in sheet on iOS/Android; fall back to the
    // web OAuth flow everywhere else (web/desktop) or when the consumer opts
    // out via LoginConfig.useNativeGoogle. Resolved out here rather than inside
    // the callback because it also decides whether the button may animate.
    final useNativeGoogle =
        authService.config.useNativeGoogle &&
        !kIsWeb &&
        (defaultTargetPlatform == TargetPlatform.iOS ||
            defaultTargetPlatform == TargetPlatform.android);
    final providers = <LoginProvider>[
      LoginProvider(
        // A full Google row keeps the brand and action together; native-only
        // animation preserves the upstream web-flow completion behavior.
        button: Buttons.google,
        // An icon routes every provider through flutter_login's one row
        // button, so all of them share its size. The package's own Google
        // button is taller than its Apple one.
        iconWidget: SvgPicture.asset(
          'assets/logos/google.svg',
          package: 'flutter_login',
          width: 20,
          height: 20,
        ),
        label: 'Continue with Google',
        animated: useNativeGoogle,
        errorsToExcludeFromErrorMessage: const [_signInCancelled],
        callback: () async {
          if (useNativeGoogle) {
            return _formReply(await authService.initiateGoogleNativeLogin());
          }
          // The browser flow finishes later; its outcome is shown by
          // _RedirectFailureMessenger, not through this return value. A start
          // that already published why it failed (the callback port is taken)
          // must not be covered by a second, vaguer message here.
          var explained = false;
          final results = authService.signInResults.listen((result) {
            if (result is SignInFailed) explained = true;
          });
          final launched = await authService.initiateGoogleLogin();
          unawaited(results.cancel());
          return launched || explained ? null : _couldNotOpenSignIn;
        },
      ),
    ];
    if (authService.config.appleIdentityProviderID != null) {
      // Apple's button is black with a white logo and label in every theme.
      // On a dark card flutter_login keeps the row's outline, so its edge
      // still shows.
      providers.add(
        LoginProvider(
          button: Buttons.apple,
          backgroundColor: Colors.black,
          foregroundColor: Colors.white,
          // The Apple glyph fills only about 13x16 of its 20px box, so at the
          // row's icon size it reads smaller than the full-box Google logo.
          // Scaling it up makes its height match.
          iconWidget: const _AppleLogo(),
          label: 'Continue with Apple',
          // Sign in with Apple is native and resolves fully inside the
          // callback, so success here is real and the post-login transition is
          // truthful. A cancelled or failed attempt must still report failure
          // rather than null, or flutter_login animates away regardless.
          errorsToExcludeFromErrorMessage: const [_signInCancelled],
          callback: () async =>
              _formReply(await authService.initiateAppleLogin()),
        ),
      );
    }
    return providers;
  }

  @override
  Widget build(BuildContext context) {
    final authService = context.read<AuthBloc>().authService;
    final way = exit;
    return _RedirectFailureMessenger(
      authService: authService,
      child: FlutterLogin(
        title: title,
        logo: logo,
        messages: messages,
        theme: theme,
        headerWidget: headerWidget,
        footer: footer,
        hideProvidersTitle: hideProvidersTitle,
        savedEmail: savedEmail,
        hideUserNamePasswordLogin: !enableEmailPassword,
        loginProviders: _resolveProviders(context),
        termsOfService: termsOfService,
        // Each attempt resolves inside its callback, so flutter_login shows a
        // failure in its own error banner. The session state is untouched
        // unless the attempt succeeds.
        onLogin: (loginData) async => _emailFormReply(
          await authService.login(loginData.name, loginData.password),
        ),
        onSignup: (signupData) async => _emailFormReply(
          await authService.signUp(signupData.name!, signupData.password!),
        ),
        onRecoverPassword: authService.recoverPassword,
        topBar: way == null
            ? null
            : LoginPageExitBar(exit: way, platform: Theme.of(context).platform),
      ),
    );
  }
}

/// The Apple glyph at a size that matches the Google logo's visual weight.
/// It takes its colour from the row, which sets it against the row's fill.
class _AppleLogo extends StatelessWidget {
  const _AppleLogo();

  @override
  Widget build(BuildContext context) {
    return Transform.scale(
      scale: 1.25,
      child: const Icon(Icons.apple, size: 20),
    );
  }
}

/// Shows a failed browser sign-in. That flow returns to the app through a
/// redirect long after the Google button's callback has finished, so no
/// flutter_login callback is left to report it.
class _RedirectFailureMessenger extends StatefulWidget {
  final AuthService authService;
  final Widget child;

  const _RedirectFailureMessenger({
    required this.authService,
    required this.child,
  });

  @override
  State<_RedirectFailureMessenger> createState() =>
      _RedirectFailureMessengerState();
}

class _RedirectFailureMessengerState extends State<_RedirectFailureMessenger> {
  StreamSubscription<SignInResult>? _subscription;

  @override
  void initState() {
    super.initState();
    _subscribe();
  }

  @override
  void didUpdateWidget(_RedirectFailureMessenger oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.authService != widget.authService) {
      _subscription?.cancel();
      _subscribe();
    }
  }

  void _subscribe() {
    _subscription = widget.authService.signInResults.listen((result) {
      if (result is! SignInFailed || !mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(result.message),
          backgroundColor: Theme.of(context).colorScheme.error,
        ),
      );
    });
  }

  @override
  void dispose() {
    _subscription?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
