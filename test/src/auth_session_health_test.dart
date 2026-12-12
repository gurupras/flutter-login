import 'dart:io';
import 'dart:async';

import 'package:fake_async/fake_async.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:liblogin/src/auth_bloc/auth_bloc.dart';
import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/login_config.dart';
import 'package:liblogin/src/session_health.dart';
import 'package:mockito/mockito.dart';

import 'auth_service_test.mocks.dart';
import 'failing_storage.dart';

/// A token is its own claims: `<sub>:<seconds from now>`.
class _Jwt extends Fake implements JwtDecoderWrapper {
  @override
  Map<String, dynamic> decode(String token) {
    final parts = token.split(':');
    if (parts.length != 2) throw const FormatException('not a token');
    final exp =
        DateTime.now()
            .add(Duration(seconds: int.parse(parts[1])))
            .millisecondsSinceEpoch ~/
        1000;
    return {'sub': parts[0], 'exp': exp};
  }

  @override
  bool isExpired(String token) =>
      (decode(token)['exp'] as int) * 1000 <
      DateTime.now().millisecondsSinceEpoch;
}

const _tenDays = 864000;
const _halfHour = 1800;
const _expired = -3600;

TokenResponse _tokens(String sub, {int life = _tenDays, String? refresh}) =>
    TokenResponse(
      accessToken: '$sub:$life',
      expiresIn: life,
      tokenType: 'Bearer',
      refreshToken: refresh,
    );

final _config = LoginConfig(
  loginDomain: 'example.com',
  signupOrigin: 'https://signup.example.com',
  loginTenantID: 'tenant',
  loginClientID: 'client',
  loginRedirectURI: 'https://example.com/callback',
  googleIdentityProviderID: 'google-idp',
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FailingStorage storage;
  late MockFusionAuthClient client;
  late MockLibloginNative native;
  late MemorySignOutMarker marker;
  late int repairs;
  late int lockChecks;
  bool? reallyLocked;
  late AuthService service;

  AuthService build() {
    final s = AuthService(
      config: _config,
      secureStorage: storage,
      httpClient: MockClient(),
      jwtDecoder: _Jwt(),
      fusionAuthClient: client,
      libloginNative: native,
      appleSignIn: MockAppleSignInWrapper(),
      googleSignIn: MockGoogleSignInWrapper(),
      repairStorage: () async {
        repairs++;
        storage.onRepair?.call();
      },
      storageLocked: () async {
        lockChecks++;
        return reallyLocked;
      },
      signOutMarker: marker,
    );
    return s;
  }

  setUp(() {
    storage = FailingStorage();
    client = MockFusionAuthClient();
    native = MockLibloginNative();
    marker = MemorySignOutMarker();
    repairs = 0;
    lockChecks = 0;
    reallyLocked = null;
    when(native.setAuthRedirectHandler(any)).thenAnswer((_) async {});
    service = build();
  });

  tearDown(() => service.dispose());

  void storeSession({
    String access = 'a:$_tenDays',
    String? refresh = 'refresh-a',
    String? credentials,
  }) {
    storage.values['accessToken'] = access;
    if (refresh != null) storage.values['refreshToken'] = refresh;
    storage.values['userID'] = 'a';
    if (credentials != null) {
      storage.values['lastLoginCredentials'] = credentials;
    }
  }

  void loginAnswers(String sub) {
    when(
      client.login(
        username: anyNamed('username'),
        password: anyNamed('password'),
        scope: anyNamed('scope'),
        device: anyNamed('device'),
        lastLoginCredentials: anyNamed('lastLoginCredentials'),
      ),
    ).thenAnswer(
      (_) async => LoginResponse.fromJson({
        'access_token': '$sub:$_tenDays',
        'refresh_token': 'refresh-$sub',
        'expires_in': _tenDays,
        'token_type': 'Bearer',
      }),
    );
  }

  group('a renewal whose save fails', () {
    test('is published and used, and renewal is scheduled again', () {
      fakeAsync((fa) {
        storeSession(access: 'a:$_halfHour');
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.broken;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _halfHour));
        final published = <String>[];
        service.accessTokenStream.listen(published.add);

        RefreshOutcome? outcome;
        service.refreshNow().then((o) => outcome = o);
        fa.flushMicrotasks();

        expect(outcome, RefreshOutcome.renewed);
        expect(published, ['a:$_halfHour']);
        expect(service.currentAccessToken, 'a:$_halfHour');
        expect(service.saveState.value.saved, isFalse);
        expect(service.saveState.value.failure?.kind, FailureKind.storage);
        expect(repairs, 1, reason: 'one repair before the immediate retry');

        // A half-hour token renews 15 minutes before it ends.
        fa.elapse(const Duration(minutes: 15, seconds: 1));
        verify(client.oauthRefreshTokenGrant(any)).called(2);
      });
    });

    test('retries with a repair, and a later success saves it all', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.broken;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));

        service.refreshNow();
        fa.flushMicrotasks();
        expect(service.saveState.value.nextRetry, isNotNull);

        storage.writeFault = StorageFault.none;
        fa.elapse(const Duration(seconds: 31));

        expect(service.saveState.value.saved, isTrue);
        expect(storage.values['accessToken'], 'a:${_tenDays - 1}');
        expect(repairs, 2);
      });
    });

    test('a stale connection that reads as locked is repaired once', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        // The Linux plugin says "Failed to unlock the keyring" after the
        // keyring restarted unlocked; a fresh connection then works.
        storage.writeFault = StorageFault.locked;
        final before = repairs;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));
        storage.onRepair = () => storage.writeFault = StorageFault.none;

        service.refreshNow();
        fa.flushMicrotasks();

        expect(repairs, before + 1);
        expect(service.saveState.value.saved, isTrue);
        expect(storage.values['accessToken'], 'a:${_tenDays - 1}');
      });
    });

    test('a locked store is repaired once, then waits for the person', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.locked;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));

        service.refreshNow();
        fa.flushMicrotasks();
        final writes = storage.writes;

        expect(
          service.saveState.value.failure?.kind,
          FailureKind.storageLocked,
        );
        expect(service.saveState.value.nextRetry, isNull);
        fa.elapse(const Duration(minutes: 30));
        expect(storage.writes, writes);
        expect(repairs, 1);

        // Only the person asking tries again.
        storage.writeFault = StorageFault.none;
        bool? saved;
        service.retrySave().then((s) => saved = s);
        fa.flushMicrotasks();
        expect(saved, isTrue);
        expect(service.saveState.value.saved, isTrue);
      });
    });

    test('a really locked store is written once per failure, not twice', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.locked;
        reallyLocked = true;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));
        final before = storage.writes;

        service.refreshNow();
        fa.flushMicrotasks();

        // One write, so one unlock prompt; the repair does not try again.
        expect(storage.writes, before + 1);
        expect(
          service.saveState.value.failure?.kind,
          FailureKind.storageLocked,
        );
        expect(service.saveState.value.nextRetry, isNull);
      });
    });

    test('renewals while the store is locked raise no prompt', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.locked;
        reallyLocked = true;
        var life = _tenDays - 1;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: life--));
        service.refreshNow();
        fa.flushMicrotasks();
        final writes = storage.writes;

        for (var i = 0; i < 4; i++) {
          service.refreshNow();
          fa.flushMicrotasks();
        }

        expect(storage.writes, writes);
        expect(service.saveState.value.saved, isFalse);
        expect(lockChecks, greaterThan(0));

        // Unlocked elsewhere (the prompt of another app, or Seahorse): the
        // next renewal saves without the person pressing anything.
        reallyLocked = false;
        storage.writeFault = StorageFault.none;
        service.refreshNow();
        fa.flushMicrotasks();
        expect(service.saveState.value.saved, isTrue);
        expect(storage.values['accessToken'], startsWith('a:'));
      });
    });

    test('Try again writes a locked store, so its prompt can open', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.locked;
        reallyLocked = true;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));
        service.refreshNow();
        fa.flushMicrotasks();
        final writes = storage.writes;

        // The person unlocks at the prompt Try again opens.
        storage.writeFault = StorageFault.none;
        bool? saved;
        service.retrySave().then((s) => saved = s);
        fa.flushMicrotasks();

        expect(storage.writes, greaterThan(writes));
        expect(saved, isTrue);
      });
    });

    test('a lost connection that reads as locked is still repaired', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.locked;
        reallyLocked = false;
        storage.onRepair = () => storage.writeFault = StorageFault.none;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));

        service.refreshNow();
        fa.flushMicrotasks();

        expect(service.saveState.value.saved, isTrue);
      });
    });

    test('the failure message is a known string, not the platform text', () {
      fakeAsync((fa) {
        storeSession();
        service.restoreSession();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.broken;
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: _tenDays - 1));

        service.refreshNow();
        fa.flushMicrotasks();

        final failure = service.saveState.value.failure!;
        expect(failure.message, 'the password store session was lost');
        expect(failure.step, SessionStep.save);
        expect(
          service.recentEvents.map((e) => '${e.step.name} ${e.result}'),
          containsAllInOrder(['renew ok', 'save failed']),
        );
      });
    });
  });

  group('signing in with a failing store', () {
    test('the bloc holds the new token', () async {
      storage.allFault = StorageFault.broken;
      loginAnswers('b');
      final bloc = AuthBloc(authService: service);
      final states = <AuthState>[];
      final sub = bloc.stream.listen(states.add);

      expect(
        await service.login('b@example.com', 'pw'),
        isA<SignInSucceeded>(),
      );
      await pumpEventQueue();

      expect(states.last, isA<AuthAuthenticated>());
      expect((states.last as AuthAuthenticated).accessToken, 'b:$_tenDays');
      expect(service.saveState.value.saved, isFalse);
      await sub.cancel();
      await bloc.close();
      service = build(); // the bloc disposed the old one
    });

    test('the browser sign-in works with a store that always throws', () async {
      storage.allFault = StorageFault.broken;
      when(
        native.login(
          authUri: anyNamed('authUri'),
          redirectUri: anyNamed('redirectUri'),
        ),
      ).thenAnswer((_) async => true);
      when(
        client.exchangeAuthorizationCode(any, any),
      ).thenAnswer((_) async => _tokens('b', refresh: 'refresh-b'));
      final handler =
          verify(native.setAuthRedirectHandler(captureAny)).captured.single
              as Future<bool> Function(String);

      expect(await service.initiateGoogleLogin(), isTrue);
      final authUri =
          verify(
                native.login(
                  authUri: captureAnyNamed('authUri'),
                  redirectUri: anyNamed('redirectUri'),
                ),
              ).captured.single
              as Uri;
      final state = authUri.queryParameters['state'];

      expect(
        await handler('https://example.com/callback?code=c&state=$state'),
        isTrue,
      );
      expect(service.currentAccessToken, 'b:$_tenDays');
      final verifier =
          verify(
                client.exchangeAuthorizationCode('c', captureAny),
              ).captured.single
              as String;
      expect(
        AuthService.generateCodeChallenge(verifier),
        authUri.queryParameters['code_challenge'],
      );
    });
  });

  group('starting up', () {
    test('offline with an expired email sign-in keeps it', () async {
      storeSession(access: 'a:$_expired', refresh: null, credentials: 'blob');
      when(client.refreshTokenGrant(any)).thenThrow(
        http.ClientException("Failed host lookup: 'signup.example.com'"),
      );

      expect(await service.checkLoginStatus(), isTrue);
      await pumpEventQueue();

      expect(storage.values['lastLoginCredentials'], 'blob');
      expect(storage.values['accessToken'], 'a:$_expired');
      expect(service.lastFailure?.kind, FailureKind.network);
      expect(service.lastFailure?.step, SessionStep.renew);
    });

    test('a refused connection is the server, not the network', () async {
      storeSession(access: 'a:$_tenDays');
      await service.restoreSession();
      when(
        client.oauthRefreshTokenGrant(any),
      ).thenThrow(http.ClientException('Connection refused'));

      expect(await service.refreshNow(), RefreshOutcome.unreachable);
      expect(service.lastFailure?.kind, FailureKind.server);
    });

    test('an unreadable store is reported, not taken as signed out', () async {
      storeSession();
      storage.readFault = StorageFault.broken;

      expect(await service.restoreSession(), isFalse);
      expect(service.lastFailure?.step, SessionStep.startupRead);
      expect(service.lastFailure?.kind, FailureKind.storage);
    });

    test(
      'the bloc does not say signed out when the store cannot be read',
      () async {
        storeSession();
        storage.readFault = StorageFault.broken;
        final bloc = AuthBloc(authService: service);
        final states = <AuthState>[];
        final sub = bloc.stream.listen(states.add);

        bloc.add(AuthCheckStatus());
        await pumpEventQueue();

        expect(states.whereType<AuthUnauthenticated>(), isEmpty);
        expect(states.last, isA<AuthError>());
        await sub.cancel();
        await bloc.close();
        service = build();
      },
    );

    test('init survives an unreadable store', () async {
      storage.allFault = StorageFault.broken;
      await service.init();
      expect(service.lastFailure?.step, SessionStep.startupRead);
    });
  });

  group('signing out', () {
    test(
      'a save queued before sign-out neither rewrites it nor clears the marker',
      () async {
        loginAnswers('b');
        storage.writeGate = Completer<void>();

        final signIn = service.login('b@example.com', 'pw');
        await storage.writeWaiting.future;
        final signOut = service.logout();
        expect(service.currentAccessToken, isNull, reason: 'memory goes first');
        storage.writeGate!.complete();
        await signIn;
        await signOut;
        await pumpEventQueue();

        expect(marker.value, isTrue);
        expect(storage.values['refreshToken'], isNull);
        expect(storage.values['userID'], isNull);
      },
    );

    test(
      'a failed delete still signs out, and a restart stays signed out',
      () async {
        storeSession();
        await service.restoreSession();
        storage.deleteFault = StorageFault.broken;

        await service.logout();

        expect(service.currentAccessToken, isNull);
        expect(storage.values['accessToken'], 'a:$_tenDays');
        expect(service.lastFailure?.step, SessionStep.delete);

        service.dispose();
        service = build();
        await service.init();
        expect(await service.restoreSession(), isFalse);
        expect(await service.checkLoginStatus(), isFalse);
        expect(service.currentAccessToken, isNull);
      },
    );

    test(
      'the marker is erased only by a complete save of a new sign-in',
      () async {
        storeSession();
        await service.restoreSession();
        await service.logout();
        expect(marker.value, isTrue);

        loginAnswers('b');
        storage.writeFault = StorageFault.broken;
        await service.login('b@example.com', 'pw');
        expect(marker.value, isTrue);

        storage.writeFault = StorageFault.none;
        expect(await service.retrySave(), isTrue);
        expect(marker.value, isFalse);
      },
    );

    test('sign-out cancels the save retry', () {
      fakeAsync((fa) {
        loginAnswers('b');
        storage.writeFault = StorageFault.broken;
        service.login('b@example.com', 'pw');
        fa.flushMicrotasks();
        expect(service.saveState.value.nextRetry, isNotNull);

        service.logout();
        fa.flushMicrotasks();
        storage.writeFault = StorageFault.none;
        final writes = storage.writes;
        fa.elapse(const Duration(minutes: 10));

        expect(storage.writes, writes);
        expect(service.saveState.value.saved, isTrue);
        expect(storage.values['accessToken'], isNull);
      });
    });
  });

  group('the renewal timer', () {
    test('is re-armed when a fresh token already looks due', () {
      fakeAsync((fa) {
        // A clock far ahead makes every new token look due at once.
        storeSession(access: 'a:60');
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenAnswer((_) async => _tokens('a', life: 60));

        service.restoreSession();
        fa.flushMicrotasks();
        verify(client.oauthRefreshTokenGrant(any)).called(1);

        fa.elapse(const Duration(minutes: 2));
        verify(client.oauthRefreshTokenGrant(any)).called(greaterThan(0));
      });
    });

    test('a failed renewal says when it is tried again', () {
      fakeAsync((fa) {
        storeSession(access: 'a:-60');
        when(
          client.oauthRefreshTokenGrant(any),
        ).thenThrow(const SocketException('Failed host lookup'));

        expect(service.nextRenewalAttempt, isNull);
        service.restoreSession();
        fa.elapse(const Duration(seconds: 1));
        expect(service.lastFailure?.step, SessionStep.renew);
        expect(service.nextRenewalAttempt, isNotNull);
        // The sign-in is kept while it cannot be renewed.
        expect(service.currentAccessToken, isNotNull);
      });
    });
  });
}
