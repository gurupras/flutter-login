import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:flutter_login/flutter_login.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:liblogin/liblogin.dart';
import 'package:mockito/mockito.dart';

import 'auth_bloc/auth_bloc_test.mocks.dart';

void main() {
  late MockAuthService mockAuthService;
  late AuthBloc authBloc;
  late StreamController<SignInResult> signInResults;

  // Mockito cannot invent a value of a sealed type for an unstubbed call.
  provideDummy<SignInResult>(const SignInCancelled());

  LoginConfig buildConfig({
    String? appleIdentityProviderID,
    bool useNativeGoogle = true,
  }) {
    return LoginConfig(
      loginDomain: 'example.com',
      signupOrigin: 'https://signup.example.com',
      loginTenantID: 'tenant',
      loginClientID: 'client',
      loginRedirectURI: 'app://callback',
      googleIdentityProviderID: 'google-idp',
      appleIdentityProviderID: appleIdentityProviderID,
      useNativeGoogle: useNativeGoogle,
    );
  }

  void stubAuthService({
    String? appleIdentityProviderID,
    bool useNativeGoogle = true,
  }) {
    when(
      mockAuthService.signInResults,
    ).thenAnswer((_) => signInResults.stream);
    when(
      mockAuthService.accessTokenStream,
    ).thenAnswer((_) => const Stream.empty());
    when(mockAuthService.config).thenReturn(
      buildConfig(
        appleIdentityProviderID: appleIdentityProviderID,
        useNativeGoogle: useNativeGoogle,
      ),
    );
  }

  setUp(() {
    signInResults = StreamController<SignInResult>.broadcast();
    mockAuthService = MockAuthService();
    stubAuthService();
    authBloc = AuthBloc(authService: mockAuthService);
  });

  tearDown(() async {
    await authBloc.close();
    await signInResults.close();
  });

  Widget wrap(Widget child, {Brightness brightness = Brightness.light}) {
    return MaterialApp(
      theme: ThemeData(brightness: brightness),
      home: BlocProvider<AuthBloc>.value(value: authBloc, child: child),
    );
  }

  /// Captures the [FlutterLogin] widget and disposes the tree so flutter_login's
  /// animation timers don't leak past the test boundary.
  Future<FlutterLogin> capture(WidgetTester tester, Widget child) async {
    await tester.pumpWidget(wrap(child));
    final captured = tester.widget<FlutterLogin>(find.byType(FlutterLogin));
    await tester.pumpWidget(const SizedBox.shrink());
    // Drain any timers flutter_login scheduled during initState before the
    // tree was torn down.
    await tester.pump(const Duration(seconds: 30));
    return captured;
  }

  testWidgets(
    'renders email/password form by default and includes default Google provider',
    (tester) async {
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      expect(flutterLogin.hideUserNamePasswordLogin, isFalse);
      expect(flutterLogin.loginProviders.length, 1);
      expect(flutterLogin.loginProviders.first.label, 'Continue with Google');
      expect(flutterLogin.loginProviders.first.button, Buttons.google);
    },
  );

  testWidgets(
    'appends an Apple provider when appleIdentityProviderID is configured',
    (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      expect(flutterLogin.loginProviders.map((p) => p.label), [
        'Continue with Google',
        'Continue with Apple',
      ]);
      expect(flutterLogin.loginProviders.last.button, Buttons.apple);
    },
  );

  // Apple's button is black with a white logo and label in both themes
  // (owner, 2026-12-12). On a dark card it keeps an outline so it shows.
  for (final (brightness, background, foreground) in const [
    (Brightness.light, Colors.black, Colors.white),
    (Brightness.dark, Colors.black, Colors.white),
  ]) {
    testWidgets('the Apple row colours in the ${brightness.name} theme, and '
        'the Google row keeps its own', (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      await tester.pumpWidget(
        wrap(const LoginPage(title: 'Test App'), brightness: brightness),
      );
      await tester.pump(const Duration(seconds: 5));

      final providers = tester
          .widget<FlutterLogin>(find.byType(FlutterLogin))
          .loginProviders;
      expect(providers.last.backgroundColor, background);
      expect(providers.last.foregroundColor, foreground);
      expect(providers.first.backgroundColor, isNull);
      expect(providers.first.foregroundColor, isNull);

      // As drawn: the row's fill, its logo and its label.
      final row = tester.widget<Material>(
        find
            .ancestor(
              of: find.text('Continue with Apple'),
              matching: find.byType(Material),
            )
            .first,
      );
      expect(row.color, background);
      final outline = (row.shape! as RoundedRectangleBorder).side;
      if (brightness == Brightness.dark) {
        final theme = Theme.of(tester.element(find.byType(FlutterLogin)));
        expect(outline.style, BorderStyle.solid);
        expect(outline.color, theme.colorScheme.outline);
      } else {
        expect(outline, BorderSide.none);
      }
      final logo = tester.element(find.byIcon(Icons.apple));
      expect(IconTheme.of(logo).color, foreground);
      final label = tester.widget<Text>(find.text('Continue with Apple'));
      expect(label.style!.color, foreground);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 30));
    });
  }

  testWidgets('the Google and Apple buttons are the same size', (tester) async {
    stubAuthService(appleIdentityProviderID: 'apple-idp');
    await tester.pumpWidget(wrap(const LoginPage(title: 'Test App')));
    await tester.pump(const Duration(seconds: 5));

    Size buttonSize(String label) => tester.getSize(
      find.ancestor(
        of: find.text(label),
        matching: find.byType(MaterialButton),
      ),
    );
    expect(
      buttonSize('Continue with Google'),
      buttonSize('Continue with Apple'),
    );

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 30));
  });

  testWidgets('the Google and Apple icons share a column and so do the labels', (
    tester,
  ) async {
    stubAuthService(appleIdentityProviderID: 'apple-idp');
    for (final width in const [320.0, 420.0, 808.0]) {
      tester.view.physicalSize = Size(width, 1127);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(wrap(const LoginPage(title: 'Test App')));
      await tester.pump(const Duration(seconds: 5));

      final googleIcon = tester.getRect(find.byType(SvgPicture));
      final appleIcon = tester.getRect(find.byIcon(Icons.apple));
      expect(
        googleIcon.left,
        moreOrLessEquals(appleIcon.left, epsilon: 0.01),
        reason: 'icons share a left edge at $width wide',
      );
      expect(googleIcon.size, appleIcon.size);
      expect(
        tester.getTopLeft(find.text('Continue with Google')).dx,
        moreOrLessEquals(
          tester.getTopLeft(find.text('Continue with Apple')).dx,
          epsilon: 0.01,
        ),
        reason: 'labels share a left edge at $width wide',
      );
      expect(
        googleIcon.center.dy,
        moreOrLessEquals(
          tester.getCenter(find.text('Continue with Google')).dy,
          epsilon: 1,
        ),
      );

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 30));
    }
  });

  testWidgets('omits the Apple provider when appleIdentityProviderID is null', (
    tester,
  ) async {
    // Default stub from setUp already leaves appleIdentityProviderID null.
    final flutterLogin = await capture(
      tester,
      const LoginPage(title: 'Test App'),
    );
    expect(
      flutterLogin.loginProviders.any((p) => p.label == 'Continue with Apple'),
      isFalse,
    );
  });

  testWidgets(
    'forwards hideUserNamePasswordLogin when enableEmailPassword is false',
    (tester) async {
      final flutterLogin = await capture(
        tester,
        LoginPage(
          title: 'Test App',
          enableEmailPassword: false,
          socialProviders: [
            LoginProvider(
              icon: Icons.login,
              label: 'Custom',
              callback: () async => null,
            ),
          ],
        ),
      );
      expect(flutterLogin.hideUserNamePasswordLogin, isTrue);
      expect(flutterLogin.loginProviders.single.label, 'Custom');
    },
  );

  testWidgets('uses caller-supplied socialProviders when provided', (
    tester,
  ) async {
    final flutterLogin = await capture(
      tester,
      LoginPage(
        title: 'Test App',
        socialProviders: [
          LoginProvider(
            icon: Icons.apple,
            label: 'Apple',
            callback: () async => null,
          ),
          LoginProvider(
            icon: Icons.code,
            label: 'GitHub',
            callback: () async => null,
          ),
        ],
      ),
    );
    expect(flutterLogin.loginProviders.map((p) => p.label), [
      'Apple',
      'GitHub',
    ]);
  });

  testWidgets('forwards termsOfService to FlutterLogin', (tester) async {
    final tos = TermOfService(id: 'tos', mandatory: true, text: 'Terms');
    final flutterLogin = await capture(
      tester,
      LoginPage(
        title: 'Test App',
        enableEmailPassword: false,
        socialProviders: [
          LoginProvider(
            icon: Icons.login,
            label: 'Provider',
            callback: () async => null,
          ),
        ],
        termsOfService: [tos],
      ),
    );
    expect(flutterLogin.termsOfService, [tos]);
  });

  testWidgets(
    'default Google provider uses native flow on mobile when useNativeGoogle is true',
    (tester) async {
      when(
        mockAuthService.initiateGoogleNativeLogin(),
      ).thenAnswer((_) async => const SignInSucceeded());
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      final google = flutterLogin.loginProviders.firstWhere(
        (p) => p.label == 'Continue with Google',
      );
      await google.callback();
      verify(mockAuthService.initiateGoogleNativeLogin()).called(1);
      verifyNever(mockAuthService.initiateGoogleLogin());
    },
  );

  testWidgets(
    'default Google provider uses web flow when useNativeGoogle is false',
    (tester) async {
      stubAuthService(useNativeGoogle: false);
      when(mockAuthService.initiateGoogleLogin()).thenAnswer((_) async => true);
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      final google = flutterLogin.loginProviders.firstWhere(
        (p) => p.label == 'Continue with Google',
      );
      await google.callback();
      verify(mockAuthService.initiateGoogleLogin()).called(1);
      verifyNever(mockAuthService.initiateGoogleNativeLogin());
    },
  );

  group('default provider callbacks report completion honestly', () {
    // flutter_login reads a null callback return as "the user is signed in" and
    // runs its post-login transition on it. These tests pin the contract that
    // keeps that transition from firing on a sign-in that has not happened.
    //
    // Widget tests report a mobile defaultTargetPlatform, so the default stub
    // (useNativeGoogle: true) exercises the native path; the web path has to be
    // opted into explicitly.

    Future<LoginProvider> providerNamed(
      WidgetTester tester,
      String label,
    ) async {
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      return flutterLogin.loginProviders.firstWhere((p) => p.label == label);
    }

    testWidgets(
      'the native Google button may animate — it resolves in-callback',
      (tester) async {
        final google = await providerNamed(tester, 'Continue with Google');
        expect(google.animated, isTrue);
      },
    );

    testWidgets(
      'the web Google button does not animate — it resolves out of band',
      (tester) async {
        stubAuthService(useNativeGoogle: false);
        final google = await providerNamed(tester, 'Continue with Google');
        expect(google.animated, isFalse);
      },
    );

    testWidgets('native Google reports no error when sign-in succeeds', (
      tester,
    ) async {
      when(
        mockAuthService.initiateGoogleNativeLogin(),
      ).thenAnswer((_) async => const SignInSucceeded());
      final google = await providerNamed(tester, 'Continue with Google');
      expect(await google.callback(), isNull);
    });

    testWidgets('native Google stays silent when cancelled', (tester) async {
      when(
        mockAuthService.initiateGoogleNativeLogin(),
      ).thenAnswer((_) async => const SignInCancelled());
      final google = await providerNamed(tester, 'Continue with Google');
      final error = await google.callback();
      // Non-null so flutter_login does not animate the user into the app...
      expect(error, isNotNull);
      // ...but excluded so a deliberate cancel does not raise a toast.
      expect(google.errorsToExcludeFromErrorMessage, contains(error));
    });

    testWidgets('native Google shows the message when sign-in fails', (
      tester,
    ) async {
      when(
        mockAuthService.initiateGoogleNativeLogin(),
      ).thenAnswer((_) async => const SignInFailed("Couldn't sign in. Try again."));
      final google = await providerNamed(tester, 'Continue with Google');
      final error = await google.callback();
      expect(error, "Couldn't sign in. Try again.");
      expect(google.errorsToExcludeFromErrorMessage, isNot(contains(error)));
    });

    testWidgets('web Google reports no error once the browser is launched', (
      tester,
    ) async {
      stubAuthService(useNativeGoogle: false);
      when(mockAuthService.initiateGoogleLogin()).thenAnswer((_) async => true);
      final google = await providerNamed(tester, 'Continue with Google');
      expect(await google.callback(), isNull);
    });

    testWidgets('web Google surfaces an error when the browser cannot launch', (
      tester,
    ) async {
      stubAuthService(useNativeGoogle: false);
      when(
        mockAuthService.initiateGoogleLogin(),
      ).thenAnswer((_) async => false);
      final google = await providerNamed(tester, 'Continue with Google');
      final error = await google.callback();
      expect(error, isNotNull);
      // A genuine failure the user must see, so it is not suppressed.
      expect(google.errorsToExcludeFromErrorMessage, isNot(contains(error)));
    });

    testWidgets('web Google leaves a published failure as the only message', (
      tester,
    ) async {
      stubAuthService(useNativeGoogle: false);
      when(mockAuthService.initiateGoogleLogin()).thenAnswer((_) async {
        signInResults.add(const SignInFailed('The port is taken.'));
        return false;
      });
      final google = await providerNamed(tester, 'Continue with Google');
      expect(await google.callback(), isNull);
    });

    testWidgets('Apple reports no error when sign-in succeeds', (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      when(
        mockAuthService.initiateAppleLogin(),
      ).thenAnswer((_) async => const SignInSucceeded());
      final apple = await providerNamed(tester, 'Continue with Apple');
      expect(await apple.callback(), isNull);
    });

    testWidgets('Apple stays silent when cancelled', (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      when(
        mockAuthService.initiateAppleLogin(),
      ).thenAnswer((_) async => const SignInCancelled());
      final apple = await providerNamed(tester, 'Continue with Apple');
      final error = await apple.callback();
      expect(error, isNotNull);
      expect(apple.errorsToExcludeFromErrorMessage, contains(error));
    });

    testWidgets('Apple shows the message when sign-in fails', (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      when(
        mockAuthService.initiateAppleLogin(),
      ).thenAnswer((_) async => const SignInFailed("Couldn't sign in. Try again."));
      final apple = await providerNamed(tester, 'Continue with Apple');
      final error = await apple.callback();
      expect(error, "Couldn't sign in. Try again.");
      expect(apple.errorsToExcludeFromErrorMessage, isNot(contains(error)));
    });
  });

  group('email and password', () {
    testWidgets('a wrong password comes back as the message to show', (
      tester,
    ) async {
      when(
        mockAuthService.login('a@b.c', 'pw'),
      ).thenAnswer((_) async => const SignInFailed('Invalid email or password'));
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      expect(
        await flutterLogin.onLogin(const LoginData(name: 'a@b.c', password: 'pw')),
        'Invalid email or password',
      );
    });

    testWidgets('a successful sign-in reports no error', (tester) async {
      when(
        mockAuthService.login('a@b.c', 'pw'),
      ).thenAnswer((_) async => const SignInSucceeded());
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      expect(
        await flutterLogin.onLogin(const LoginData(name: 'a@b.c', password: 'pw')),
        isNull,
      );
    });

    testWidgets('a refused sign-up comes back as the message to show', (
      tester,
    ) async {
      when(mockAuthService.signUp('a@b.c', 'pw')).thenAnswer(
        (_) async =>
            const SignInFailed('A user already exists with this email'),
      );
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      expect(
        await flutterLogin.onSignup!(const SignupData.fromSignupForm(
          name: 'a@b.c',
          password: 'pw',
        )),
        'A user already exists with this email',
      );
    });

    testWidgets('a failed sign-in leaves the session state alone', (
      tester,
    ) async {
      when(
        mockAuthService.login('a@b.c', 'pw'),
      ).thenAnswer((_) async => const SignInFailed('Invalid email or password'));
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App'),
      );
      final before = authBloc.state;
      await flutterLogin.onLogin(const LoginData(name: 'a@b.c', password: 'pw'));
      await tester.pump();
      expect(authBloc.state, before);
    });
  });

  group('browser sign-in that finishes later', () {
    Future<void> pumpPage(WidgetTester tester) async {
      stubAuthService(useNativeGoogle: false);
      await tester.pumpWidget(
        wrap(const Scaffold(body: LoginPage(title: 'Test App'))),
      );
    }

    Future<void> tearDownPage(WidgetTester tester) async {
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 30));
    }

    testWidgets('a failed exchange shows the message on the login page', (
      tester,
    ) async {
      await pumpPage(tester);
      final before = authBloc.state;

      signInResults.add(const SignInFailed("Couldn't sign in. Try again."));
      await tester.pump();
      await tester.pump();

      expect(find.text("Couldn't sign in. Try again."), findsOneWidget);
      expect(find.byType(LoginPage), findsOneWidget);
      expect(authBloc.state, before);
      await tearDownPage(tester);
    });

    testWidgets('a cancel shows nothing', (tester) async {
      await pumpPage(tester);

      signInResults.add(const SignInCancelled());
      await tester.pump();
      await tester.pump();

      expect(find.byType(SnackBar), findsNothing);
      await tearDownPage(tester);
    });
  });

  test('asserts that an explicitly empty socialProviders list is rejected when '
      'email/password is disabled', () {
    expect(
      () => LoginPage(enableEmailPassword: false, socialProviders: const []),
      throwsA(isA<AssertionError>()),
    );
  });

  test(
    'allows a null socialProviders with email/password disabled — the default '
    'providers are non-empty, so the page is still reachable',
    () {
      expect(() => const LoginPage(enableEmailPassword: false), returnsNormally);
    },
  );

  testWidgets(
    'falls back to the default providers when email/password is disabled and '
    'no socialProviders are given',
    (tester) async {
      stubAuthService(appleIdentityProviderID: 'apple-idp');
      final flutterLogin = await capture(
        tester,
        const LoginPage(title: 'Test App', enableEmailPassword: false),
      );
      expect(flutterLogin.hideUserNamePasswordLogin, isTrue);
      expect(flutterLogin.loginProviders.map((p) => p.label), [
        'Continue with Google',
        'Continue with Apple',
      ]);
    },
  );

  group('the way back out', () {
    const rose = Color(0xFF964655);

    /// The page as an app with a rose (light) or near-black (dark) page
    /// colour shows it, on [platform].
    Future<void> pumpExit(
      WidgetTester tester,
      LoginPageExit? exit, {
      required TargetPlatform platform,
      Brightness brightness = Brightness.light,
    }) async {
      final dark = brightness == Brightness.dark;
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData(
            platform: platform,
            brightness: brightness,
            colorScheme: dark
                ? const ColorScheme.dark(
                    primary: Color(0xFFD4899A),
                    surface: Color(0xFF221518),
                  )
                : const ColorScheme.light(primary: rose),
          ),
          home: BlocProvider<AuthBloc>.value(
            value: authBloc,
            child: LoginPage(title: 'Test App', exit: exit),
          ),
        ),
      );
      await tester.pump(const Duration(seconds: 2));
    }

    Future<void> drain(WidgetTester tester) async {
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 30));
    }

    double luminanceContrast(Color a, Color b) {
      final la = a.computeLuminance();
      final lb = b.computeLuminance();
      final hi = la > lb ? la : lb;
      final lo = la > lb ? lb : la;
      return (hi + 0.05) / (lo + 0.05);
    }

    testWidgets('no exit, no bar', (tester) async {
      await pumpExit(tester, null, platform: TargetPlatform.android);
      expect(find.byType(LoginPageExitBar), findsNothing);
      await drain(tester);
    });

    for (final platform in [TargetPlatform.iOS, TargetPlatform.macOS]) {
      testWidgets('back on $platform: a chevron and the previous page name '
          'at the top left, the title centred', (tester) async {
        var pressed = 0;
        await pumpExit(
          tester,
          LoginPageExit.back(
            onPressed: () => pressed++,
            previousPageTitle: 'Accounts',
            pageTitle: 'Sign in',
          ),
          platform: platform,
        );
        expect(find.byIcon(Icons.arrow_back_ios_new), findsOneWidget);
        expect(find.byIcon(Icons.arrow_back), findsNothing);
        expect(find.byIcon(Icons.close), findsNothing);
        final word = tester.getRect(find.text('Accounts'));
        expect(word.left, lessThan(60));
        expect(word.top, lessThan(44));
        final title = tester.getRect(find.text('Sign in'));
        final width = tester.getSize(find.byType(LoginPage)).width;
        expect(title.center.dx, moreOrLessEquals(width / 2, epsilon: 1));

        await tester.tap(find.text('Accounts'));
        expect(pressed, 1);
        await drain(tester);
      });

      testWidgets('cancel on $platform: the word Cancel at the top left, '
          'no chevron', (tester) async {
        var pressed = 0;
        await pumpExit(
          tester,
          LoginPageExit.cancel(onPressed: () => pressed++, pageTitle: 'Sign in'),
          platform: platform,
        );
        expect(find.byIcon(Icons.arrow_back_ios_new), findsNothing);
        expect(find.byIcon(Icons.close), findsNothing);
        final word = tester.getRect(find.text('Cancel'));
        expect(word.left, lessThan(40));
        expect(word.top, lessThan(44));

        await tester.tap(find.text('Cancel'));
        expect(pressed, 1);
        await drain(tester);
      });
    }

    for (final platform in [
      TargetPlatform.android,
      TargetPlatform.linux,
      TargetPlatform.windows,
    ]) {
      testWidgets('back on $platform: an arrow with the title beside it', (
        tester,
      ) async {
        var pressed = 0;
        await pumpExit(
          tester,
          LoginPageExit.back(
            onPressed: () => pressed++,
            previousPageTitle: 'Accounts',
            pageTitle: 'Sign in',
          ),
          platform: platform,
        );
        expect(find.byIcon(Icons.arrow_back), findsOneWidget);
        expect(find.byIcon(Icons.close), findsNothing);
        expect(find.byIcon(Icons.arrow_back_ios_new), findsNothing);
        // The previous page's name is an Apple convention only.
        expect(find.text('Accounts'), findsNothing);
        expect(find.byTooltip('Back'), findsOneWidget);
        final arrow = tester.getRect(find.byIcon(Icons.arrow_back));
        final title = tester.getRect(find.text('Sign in'));
        expect(title.left, greaterThan(arrow.right));
        expect(title.left, lessThan(100));

        await tester.tap(find.byIcon(Icons.arrow_back));
        expect(pressed, 1);
        await drain(tester);
      });

      testWidgets('cancel on $platform: a close X, no word Cancel', (
        tester,
      ) async {
        var pressed = 0;
        await pumpExit(
          tester,
          LoginPageExit.cancel(onPressed: () => pressed++, pageTitle: 'Sign in'),
          platform: platform,
        );
        expect(find.byIcon(Icons.close), findsOneWidget);
        expect(find.byIcon(Icons.arrow_back), findsNothing);
        expect(find.text('Cancel'), findsNothing);
        expect(find.byTooltip('Close'), findsOneWidget);

        await tester.tap(find.byIcon(Icons.close));
        expect(pressed, 1);
        await drain(tester);
      });
    }

    for (final brightness in Brightness.values) {
      testWidgets('the control reads on the page in the $brightness theme', (
        tester,
      ) async {
        await pumpExit(
          tester,
          LoginPageExit.cancel(onPressed: () {}, pageTitle: 'Sign in'),
          platform: TargetPlatform.android,
          brightness: brightness,
        );
        final context = tester.element(find.byIcon(Icons.close));
        final color = IconTheme.of(context).color!;
        // What the page is painted with, top to bottom.
        final merged = Theme.of(context);
        for (final page in [merged.primaryColor, merged.primaryColorDark]) {
          expect(
            luminanceContrast(color, page),
            greaterThanOrEqualTo(4.5),
            reason: '$color on $page',
          );
        }
        final title = tester.widget<Text>(find.text('Sign in'));
        expect(title.style!.color, color);
        await drain(tester);
      });
    }

    testWidgets('the control is big enough to tap on every platform', (
      tester,
    ) async {
      for (final platform in [TargetPlatform.iOS, TargetPlatform.android]) {
        await pumpExit(
          tester,
          LoginPageExit.cancel(onPressed: () {}),
          platform: platform,
        );
        final control = platform == TargetPlatform.iOS
            ? find.byType(TextButton)
            : find.byType(IconButton);
        final size = tester.getSize(
          find.descendant(
            of: find.byType(LoginPageExitBar),
            matching: control,
          ),
        );
        expect(size.width, greaterThanOrEqualTo(44));
        expect(size.height, greaterThanOrEqualTo(44));
        await drain(tester);
      }
    });

    testWidgets('the logo, title and card start below the bar', (tester) async {
      await pumpExit(
        tester,
        LoginPageExit.cancel(onPressed: () {}, pageTitle: 'Sign in'),
        platform: TargetPlatform.android,
      );
      final bar = tester.getRect(find.byType(LoginPageExitBar));
      expect(tester.getRect(find.text('Test App')).top, greaterThan(bar.bottom));
      await drain(tester);
    });
  });
}
