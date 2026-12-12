// The return address of a desktop app is the whole set-up of its local
// listener, so one it cannot serve is refused when the library is set up.
// Phones and the web use other kinds of address and are left alone.

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:liblogin/src/auth_service.dart';
import 'package:liblogin/src/login_config.dart';
import 'package:mockito/mockito.dart';

import 'auth_service_test.mocks.dart';

LoginConfig _config(String returnAddress) => LoginConfig(
  loginDomain: 'example.com',
  signupOrigin: 'https://signup.example.com',
  loginTenantID: 'some-tenant-id',
  loginClientID: 'some-client-id',
  loginRedirectURI: returnAddress,
  googleIdentityProviderID: 'google-idp',
);

AuthService _setUp(String returnAddress) {
  final native = MockLibloginNative();
  when(native.setAuthRedirectHandler(any)).thenAnswer((_) async {});
  return AuthService(
    config: _config(returnAddress),
    secureStorage: MockFlutterSecureStorage(),
    httpClient: MockClient(),
    jwtDecoder: MockJwtDecoderWrapper(),
    fusionAuthClient: MockFusionAuthClient(),
    libloginNative: native,
    appleSignIn: MockAppleSignInWrapper(),
    googleSignIn: MockGoogleSignInWrapper(),
  );
}

const _good = [
  'http://127.0.0.1:43943/oauth2/callback',
  'http://127.0.0.1:43951/oauth-callback',
  'http://localhost:43943/oauth2/callback',
  'http://127.0.0.1:43943',
];

const _bad = {
  'https://127.0.0.1:43943/oauth2/callback': 'http://',
  'com.example.app://login-callback': 'http://',
  'http://example.com:43943/oauth2/callback': 'this machine',
  'http://192.168.1.5:43943/oauth2/callback': 'this machine',
  'http://127.0.0.1/oauth2/callback': 'port',
  'http://localhost/oauth2/callback': 'port',
};

void main() {
  tearDown(() => debugDefaultTargetPlatformOverride = null);

  group('what counts as a desktop return address', () {
    for (final address in _good) {
      test('$address is fine', () {
        expect(LoginConfig.desktopRedirectProblem(address), isNull);
      });
    }
    _bad.forEach((address, why) {
      test('$address is refused, and says why', () {
        expect(LoginConfig.desktopRedirectProblem(address), contains(why));
      });
    });
  });

  for (final desktop in [TargetPlatform.linux, TargetPlatform.windows]) {
    group('set-up on ${desktop.name}', () {
      for (final address in _good) {
        test('accepts $address', () {
          debugDefaultTargetPlatformOverride = desktop;
          expect(() => _setUp(address), returnsNormally);
        });
      }
      _bad.forEach((address, why) {
        test('fails at once for $address, naming the setting', () {
          debugDefaultTargetPlatformOverride = desktop;
          expect(
            () => _setUp(address),
            throwsA(
              isA<ArgumentError>()
                  .having((e) => e.name, 'setting', contains('loginRedirectURI'))
                  .having((e) => '${e.message}', 'reason', contains(why)),
            ),
          );
        });
      });
    });
  }

  for (final other in [
    TargetPlatform.android,
    TargetPlatform.iOS,
    TargetPlatform.macOS,
  ]) {
    test('set-up on ${other.name} takes its own kind of address', () {
      debugDefaultTargetPlatformOverride = other;
      expect(() => _setUp('com.example.app://login-callback'), returnsNormally);
      expect(() => _setUp('https://example.com/auth.html'), returnsNormally);
    });
  }
}
