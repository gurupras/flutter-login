import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/session_health.dart';
import 'package:equatable/equatable.dart';

part 'auth_event.dart';
part 'auth_state.dart';

class AuthBloc extends Bloc<AuthEvent, AuthState> {
  final AuthService authService;

  /// Decide "signed in" from the tokens on the device, with no network wait,
  /// and leave renewal to run behind it ([AuthService.restoreSession]). Off, a
  /// status check keeps going through [AuthService.checkLoginStatus].
  final bool offlineFirst;

  StreamSubscription<SignInResult>? _signInResultSubscription;
  StreamSubscription<String>? _accessTokenSubscription;

  AuthBloc({required this.authService, this.offlineFirst = false})
    : super(AuthInitial()) {
    // Only a success changes the session. A failed or cancelled attempt is
    // shown on the login page and must not move the session state, or a
    // consumer that treats AuthError as "signed out" reacts as if it were a
    // logout.
    _signInResultSubscription = authService.signInResults.listen((result) {
      if (result is SignInSucceeded) {
        add(AuthSignedIn());
      }
    });

    // Keep the emitted AuthAuthenticated in step with the service's current
    // token. AuthService refreshes silently on a timer ahead of expiry; without
    // this the bloc keeps advertising the token it emitted at login, and every
    // consumer that cached that token starts getting 401s once it expires.
    _accessTokenSubscription = authService.accessTokenStream.listen((_) {
      add(AuthTokenRefreshed());
    });

    // A sign-in is already in memory and in use. Reading it back from the
    // store would lose it whenever the store is broken.
    on<AuthSignedIn>((event, emit) {
      final token = authService.currentAccessToken;
      final decoded = authService.decodedAccessToken;
      if (token == null || decoded == null) {
        emit(AuthUnauthenticated());
        return;
      }
      emit(AuthAuthenticated(
        accessToken: token,
        idToken: authService.currentIdToken,
        decodedAccessToken: decoded,
      ));
    });

    on<AuthTokenRefreshed>((event, emit) {
      // Deliberately no AuthLoading — a silent background refresh must not
      // knock the app back into a loading state. AuthAuthenticated compares by
      // props (accessToken included), so an unchanged token is a no-op emit.
      final token = authService.currentAccessToken;
      final decoded = authService.decodedAccessToken;
      if (token == null || decoded == null) return;
      emit(AuthAuthenticated(
        accessToken: token,
        idToken: authService.currentIdToken,
        decodedAccessToken: decoded,
      ));
    });

    // Log out always ends the session here; a delete that failed is on
    // [AuthService.lastFailure] and the sign-out marker keeps it from coming
    // back.
    on<AuthLogout>((event, emit) async {
      try {
        await authService.logout();
      } catch (_) {
        // logout() does not throw; a stand-in may.
      }
      emit(AuthUnauthenticated());
    });

    on<AuthCheckStatus>((event, emit) async {
      try {
        emit(AuthLoading());
        final isAuthenticated = offlineFirst
            ? await authService.restoreSession()
            : await authService.checkLoginStatus();
        // With offlineFirst, a session can be known by its stored user id
        // while the access token is missing, until a refresh brings one.
        if (isAuthenticated &&
            (offlineFirst || authService.currentAccessToken != null)) {
          emit(AuthAuthenticated(
            accessToken: authService.currentAccessToken ?? '',
            idToken: authService.currentIdToken,
            decodedAccessToken: authService.decodedAccessToken!,
          ));
        } else if (authService.lastFailure?.step == SessionStep.startupRead) {
          // A store that cannot be read is not a sign-out: the session may
          // still be in it. Showing the sign-in page would invite a second
          // sign-in that cannot be saved either.
          emit(AuthError(message: authService.lastFailure!.message));
        } else {
          emit(AuthUnauthenticated());
        }
      } catch (e) {
        emit(AuthError(message: e.toString()));
      }
    });
  }

  @override
  Future<void> close() async {
    await _signInResultSubscription?.cancel();
    await _accessTokenSubscription?.cancel();
    authService.dispose();
    return super.close();
  }
}
