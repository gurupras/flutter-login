import 'dart:async';
import 'dart:convert';

import 'package:fake_async/fake_async.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_testing;
import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/login_config.dart';
import 'package:liblogin/src/session_health.dart';
import 'package:mockito/mockito.dart';

import 'auth_service_test.mocks.dart';

/// Keeps what it is given and records every write, so a test can prove no
/// token was ever stored.
class _RecordingStorage extends Fake implements FlutterSecureStorage {
  final Map<String, String> values = {};
  final List<(String, String?)> writes = [];

  @override
  Future<String?> read({
    required String key,
    AndroidOptions? aOptions,
    AppleOptions? iOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async => values[key];

  @override
  Future<void> write({
    required String key,
    required String? value,
    AndroidOptions? aOptions,
    AppleOptions? iOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    writes.add((key, value));
    if (value == null) {
      values.remove(key);
    } else {
      values[key] = value;
    }
  }

  @override
  Future<void> delete({
    required String key,
    AndroidOptions? aOptions,
    AppleOptions? iOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    values.remove(key);
  }
}

const _origin = 'https://site.example';
const _secretKeys = [
  'accessToken',
  'idToken',
  'refreshToken',
  'lastLoginCredentials',
];

/// The website's server, as the page sees it: answers by route, and records
/// every request.
class _Server {
  final List<http.Request> requests = [];
  final List<http.Response Function()> renewals = [];
  http.Response Function() logout = () => http.Response('', 204);

  http.Response alive(String userID, {String? email, Duration? life}) =>
      http.Response(
        json.encode({
          'userId': userID,
          'email': email,
          'renewAt': DateTime.now()
              .add(life ?? const Duration(hours: 1))
              .millisecondsSinceEpoch,
        }),
        200,
      );

  late final http.Client client = http_testing.MockClient((request) async {
    requests.add(request);
    switch (request.url.path) {
      case '/login/session/renew':
        if (renewals.isEmpty) throw StateError('no renewal answer queued');
        final answer = renewals.removeAt(0)();
        return answer;
      case '/login/logout':
        return logout();
    }
    return http.Response('not found', 404);
  });

  Iterable<http.Request> to(String path) =>
      requests.where((r) => r.url.path == path);
}

void main() {
  late _RecordingStorage storage;
  late _Server server;
  late MockFusionAuthClient fusionAuth;
  late MockLibloginNative native;
  late AuthService service;

  AuthService build({bool browserSession = true}) => AuthService(
    config: LoginConfig(
      loginDomain: 'login.example',
      signupOrigin: _origin,
      loginTenantID: 'tenant',
      loginClientID: 'client',
      loginRedirectURI: 'https://site.example/oauth2/callback',
      googleIdentityProviderID: 'google-idp',
      browserSession: browserSession,
    ),
    secureStorage: storage,
    httpClient: server.client,
    fusionAuthClient: fusionAuth,
    libloginNative: native,
    appleSignIn: MockAppleSignInWrapper(),
    googleSignIn: MockGoogleSignInWrapper(),
  );

  setUp(() {
    storage = _RecordingStorage();
    server = _Server();
    fusionAuth = MockFusionAuthClient();
    native = MockLibloginNative();
    service = build();
  });

  tearDown(() {
    // Whatever a test did, no token reached storage and the token routes of
    // the installed apps were never used.
    for (final (key, value) in storage.writes) {
      expect(
        _secretKeys.contains(key) && value != null,
        isFalse,
        reason: 'browser mode stored a token under $key',
      );
    }
    verifyZeroInteractions(fusionAuth);
    for (final request in server.requests) {
      expect(request.method, 'POST');
      expect(request.headers['X-Session-Kind'], 'browser');
      expect(request.headers.containsKey('Authorization'), isFalse);
    }
  });

  test('is off unless an app asks for it', () {
    final config = LoginConfig(
      loginDomain: 'login.example',
      signupOrigin: _origin,
      loginTenantID: 'tenant',
      loginClientID: 'client',
      loginRedirectURI: 'https://site.example/oauth2/callback',
      googleIdentityProviderID: 'google-idp',
    );
    expect(config.browserSession, isFalse);
  });

  test('listens for no sign-in hand-back: the website signs people in', () {
    verifyNever(native.setAuthRedirectHandler(any));
  });

  test(
    'start-up erases tokens an older web app stored, and keeps the account',
    () async {
      storage.values.addAll({
        'accessToken': 'old-access',
        'idToken': 'old-id',
        'refreshToken': 'old-refresh',
        'lastLoginCredentials': 'old-blob',
        'userID': 'user-a',
        'email': 'a@example.com',
      });
      await service.init();
      expect(storage.values, {'userID': 'user-a', 'email': 'a@example.com'});
      expect(server.requests, isEmpty);
    },
  );

  group('the start check', () {
    test('asks the server whose session it is and holds no token', () async {
      server.renewals.add(() => server.alive('user-a', email: 'a@example.com'));
      expect(await service.restoreSession(), isTrue);
      expect(
        server.to('/login/session/renew').single.url.toString(),
        '$_origin/login/session/renew',
      );
      expect(service.decodedAccessToken?.sub, 'user-a');
      expect(service.currentEmail, 'a@example.com');
      expect(service.currentAccessToken, isNull);
      expect(service.currentIdToken, isNull);
      expect(service.lastRefreshOutcome, RefreshOutcome.renewed);
      await pumpEventQueue();
      expect(storage.values, {'userID': 'user-a', 'email': 'a@example.com'});
    });

    test('a session the server ended answers signed out', () async {
      final outcomes = <RefreshOutcome>[];
      service.refreshOutcomes.listen(outcomes.add);
      server.renewals.add(() => http.Response('{"error":"Signed out"}', 401));
      expect(await service.restoreSession(), isFalse);
      await pumpEventQueue();
      expect(outcomes, [RefreshOutcome.refused]);
      expect(service.decodedAccessToken, isNull);
    });

    test(
      'offline, the account this browser last renewed for still opens',
      () async {
        storage.values.addAll({'userID': 'user-a', 'email': 'a@example.com'});
        server.renewals.add(() => throw http.ClientException('offline'));
        expect(await service.restoreSession(), isTrue);
        expect(service.decodedAccessToken?.sub, 'user-a');
        expect(service.currentEmail, 'a@example.com');
        expect(service.lastRefreshOutcome, RefreshOutcome.unreachable);
      },
    );

    test('offline with no account seen before answers signed out', () async {
      server.renewals.add(() => http.Response('down', 502));
      expect(await service.restoreSession(), isFalse);
    });

    test('an answer without the account is no answer', () async {
      storage.values.addAll({'userID': 'user-a'});
      server.renewals.add(() => http.Response('{"renewAt": 1}', 200));
      expect(await service.restoreSession(), isTrue);
      expect(service.lastRefreshOutcome, RefreshOutcome.unreachable);
    });

    test(
      'opens whichever account the website signed in, not the last one seen',
      () async {
        // Signed out of A on the website and into B: starting must not refuse B
        // for not being A, or the page would bounce back to the website forever.
        storage.values.addAll({'userID': 'user-a', 'email': 'a@example.com'});
        server.renewals.add(
          () => server.alive('user-b', email: 'b@example.com'),
        );
        expect(await service.restoreSession(), isTrue);
        expect(service.decodedAccessToken?.sub, 'user-b');
        await pumpEventQueue();
        expect(storage.values, {'userID': 'user-b', 'email': 'b@example.com'});
      },
    );

    test(
      'a sign-out marker from an earlier log out does not hide a new session',
      () async {
        final marker = MemorySignOutMarker()..value = true;
        service = AuthService(
          config: service.config,
          secureStorage: storage,
          httpClient: server.client,
          fusionAuthClient: fusionAuth,
          libloginNative: native,
          appleSignIn: MockAppleSignInWrapper(),
          googleSignIn: MockGoogleSignInWrapper(),
          signOutMarker: marker,
        );
        server.renewals.add(() => server.alive('user-a'));
        expect(await service.restoreSession(), isTrue);
        await pumpEventQueue();
        expect(marker.value, isFalse);
      },
    );
  });

  group('renewal while open', () {
    test(
      'renews ahead of the time the server named, halfway for a short session',
      () {
        fakeAsync((async) {
          server.renewals.add(
            () => server.alive('user-a', life: const Duration(minutes: 2)),
          );
          late bool restored;
          service.restoreSession().then((v) => restored = v);
          async.flushMicrotasks();
          expect(restored, isTrue);

          server.renewals.add(
            () => server.alive('user-a', life: const Duration(minutes: 2)),
          );
          async.elapse(const Duration(seconds: 59));
          expect(server.to('/login/session/renew').length, 1);
          async.elapse(const Duration(seconds: 2));
          expect(server.to('/login/session/renew').length, 2);
          expect(service.lastRefreshOutcome, RefreshOutcome.renewed);
          service.dispose();
        });
      },
    );

    test('a long session renews 15 minutes before its time', () {
      fakeAsync((async) {
        server.renewals.add(() => server.alive('user-a'));
        service.restoreSession();
        async.flushMicrotasks();
        server.renewals.add(() => server.alive('user-a'));
        async.elapse(const Duration(minutes: 44));
        expect(server.to('/login/session/renew').length, 1);
        async.elapse(const Duration(minutes: 2));
        expect(server.to('/login/session/renew').length, 2);
        service.dispose();
      });
    });

    test(
      'a session that ends while open is reported once and not renewed again',
      () {
        fakeAsync((async) {
          final outcomes = <RefreshOutcome>[];
          service.refreshOutcomes.listen(outcomes.add);
          server.renewals.add(
            () => server.alive('user-a', life: const Duration(minutes: 2)),
          );
          service.restoreSession();
          async.flushMicrotasks();
          server.renewals.add(
            () => http.Response('{"error":"Signed out"}', 401),
          );
          async.elapse(const Duration(minutes: 30));
          expect(outcomes, [RefreshOutcome.renewed, RefreshOutcome.refused]);
          expect(server.to('/login/session/renew').length, 2);
          service.dispose();
        });
      },
    );

    test('another tab signing in to a different account ends this one', () {
      fakeAsync((async) {
        final outcomes = <RefreshOutcome>[];
        service.refreshOutcomes.listen(outcomes.add);
        server.renewals.add(
          () => server.alive('user-a', life: const Duration(minutes: 2)),
        );
        service.restoreSession();
        async.flushMicrotasks();
        server.renewals.add(() => server.alive('user-b'));
        async.elapse(const Duration(minutes: 1, seconds: 1));
        expect(outcomes.last, RefreshOutcome.refused);
        expect(service.decodedAccessToken?.sub, 'user-a');
        service.dispose();
      });
    });

    test('no answer retries on the usual backoff', () {
      fakeAsync((async) {
        server.renewals.add(
          () => server.alive('user-a', life: const Duration(minutes: 2)),
        );
        service.restoreSession();
        async.flushMicrotasks();
        server.renewals.add(() => http.Response('down', 503));
        server.renewals.add(() => server.alive('user-a'));
        async.elapse(const Duration(minutes: 1, seconds: 1));
        expect(service.lastRefreshOutcome, RefreshOutcome.unreachable);
        async.elapse(const Duration(seconds: 31));
        expect(service.lastRefreshOutcome, RefreshOutcome.renewed);
        expect(server.to('/login/session/renew').length, 3);
        service.dispose();
      });
    });
  });

  group('log out', () {
    test(
      'asks the server to end the session, then forgets the account here',
      () async {
        server.renewals.add(
          () => server.alive('user-a', email: 'a@example.com'),
        );
        await service.restoreSession();
        await pumpEventQueue();
        await service.logout();
        expect(server.to('/login/logout').length, 1);
        expect(
          server.to('/login/logout').single.url.toString(),
          '$_origin/login/logout',
        );
        expect(service.decodedAccessToken, isNull);
        expect(service.currentEmail, isNull);
        expect(storage.values, isEmpty);
      },
    );

    test('offline, still forgets the account here', () async {
      storage.values.addAll({'userID': 'user-a'});
      server.logout = () => throw http.ClientException('offline');
      await service.logout();
      expect(storage.values, isEmpty);
    });

    test(
      'signing out is the same log out, with no sign-in page opened',
      () async {
        await service.signOut();
        expect(server.to('/login/logout').length, 1);
      },
    );
  });

  test('offers no sign-in of its own', () async {
    await expectLater(
      service.login('a@example.com', 'pw'),
      throwsUnsupportedError,
    );
    await expectLater(
      service.signUp('a@example.com', 'pw'),
      throwsUnsupportedError,
    );
    expect(() => service.initiateGoogleLogin(), throwsUnsupportedError);
    await expectLater(service.initiateAppleLogin(), throwsUnsupportedError);
    await expectLater(
      service.initiateGoogleNativeLogin(),
      throwsUnsupportedError,
    );
    await expectLater(
      service.recoverPassword('a@example.com'),
      throwsUnsupportedError,
    );
    expect(server.requests, isEmpty);
  });

  test('picks up nothing from storage: there are no tokens to share', () async {
    storage.values['accessToken'] = 'planted';
    expect(await service.adoptStoredSessionIfChanged(), isFalse);
  });
}
