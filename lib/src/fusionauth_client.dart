import 'dart:convert';
import 'package:http/http.dart' as http;
import 'package:liblogin/src/auth_models.dart';
import 'package:liblogin/src/login_config.dart';

class FusionAuthClient {
  final String domain;
  final String signupOrigin;
  final String clientID;
  final String tenantID;
  final String redirectUri;
  final http.Client _client;

  FusionAuthClient({required LoginConfig config, http.Client? httpClient})
    : domain = config.loginDomain,
      signupOrigin = config.signupOrigin,
      clientID = config.loginClientID,
      tenantID = config.loginTenantID,
      redirectUri = config.loginRedirectURI,
      _client = httpClient ?? http.Client();

  String get _origin => domain.contains('://') ? domain : 'https://$domain';

  String? _getCredentialsString(dynamic lastLoginCredentials) {
    if (lastLoginCredentials == null) {
      return null;
    }
    if (lastLoginCredentials is Map &&
        lastLoginCredentials.containsKey('data')) {
      return lastLoginCredentials['data'] as String?;
    }
    if (lastLoginCredentials is String) {
      return lastLoginCredentials;
    }
    return json.encode(lastLoginCredentials);
  }

  Future<LoginResponse> login({
    required String username,
    required String password,
    String? scope,
    Map<String, dynamic> device = const {},
    dynamic lastLoginCredentials,
  }) async {
    final body = {
      'username': username,
      'password': password,
      'clientID': clientID,
      if (scope != null) 'scope': scope,
      'device': device,
      if (lastLoginCredentials != null)
        'lastLoginCredentials': _getCredentialsString(lastLoginCredentials),
    };

    final result = await _client.post(
      Uri.parse('$signupOrigin/login/login'),
      headers: {'content-type': 'application/json'},
      body: json.encode(body),
    );

    if (result.statusCode == 200) {
      final response = json.decode(result.body);
      return LoginResponse.fromJson(response);
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  Future<TokenResponse> oauthRefreshTokenGrant(String refreshToken) async {
    final result = await _client.post(
      Uri.parse('$_origin/oauth2/token'),
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: {
        'client_id': clientID,
        'grant_type': 'refresh_token',
        'refresh_token': refreshToken,
      },
    );

    if (result.statusCode == 200) {
      final response = json.decode(result.body);
      return TokenResponse.fromJson(response);
    }
    // A public client (client authentication "not required when using PKCE")
    // is answered invalid_client on the route above. FusionAuth's own refresh
    // endpoint takes the refresh token alone, so renewal falls back to it.
    if (_isInvalidClient(result)) return _jwtRefresh(refreshToken);
    throw AuthServerException(result.statusCode, result.body);
  }

  static bool _isInvalidClient(http.Response r) {
    if (r.statusCode != 400 && r.statusCode != 401) return false;
    try {
      final body = json.decode(r.body);
      return body is Map && body['error'] == 'invalid_client';
    } catch (_) {
      return false;
    }
  }

  Future<TokenResponse> _jwtRefresh(String refreshToken) async {
    final result = await _client.post(
      Uri.parse('$_origin/api/jwt/refresh'),
      headers: {'content-type': 'application/json'},
      body: json.encode({'refreshToken': refreshToken}),
    );
    if (result.statusCode != 200) {
      // This endpoint words a dead refresh token as 404; map it to the
      // invalid_grant the caller treats as "this login is over".
      if (result.statusCode == 404) {
        throw AuthServerException(400, '{"error":"invalid_grant"}');
      }
      throw AuthServerException(result.statusCode, result.body);
    }
    final response = json.decode(result.body) as Map<String, dynamic>;
    return TokenResponse(
      accessToken: response['token'] as String,
      expiresIn: (response['expiresIn'] as int?) ?? 0,
      refreshToken: (response['refreshToken'] as String?) ?? refreshToken,
      tokenType: 'Bearer',
    );
  }

  /// Revokes [refreshToken] server-side (the sign-in server holds the key).
  Future<void> revokeRefreshToken(String refreshToken) async {
    final result = await _client.post(
      Uri.parse('$signupOrigin/login/logout'),
      headers: {'content-type': 'application/json'},
      body: json.encode({'refreshToken': refreshToken}),
    );
    if (result.statusCode != 200 && result.statusCode != 204) {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  Future<TokenResponse> resourceOwnerPasswordCredentialsGrant(
    String username,
    String password,
  ) async {
    final result = await _client.post(
      Uri.parse('$_origin/oauth2/token'),
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: {
        'client_id': clientID,
        'grant_type': 'password',
        'username': username,
        'password': password,
        'scope': 'openid email offline_access',
      },
    );

    if (result.statusCode == 200) {
      final response = json.decode(result.body);
      return TokenResponse.fromJson(response);
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  Future<TokenResponse> refreshTokenGrant(dynamic lastLoginCredentials) async {
    final body = {
      'lastLoginCredentials': _getCredentialsString(lastLoginCredentials),
      'clientID': clientID,
      'includeRefreshToken': true,
    };

    final result = await _client.post(
      Uri.parse('$signupOrigin/login/refresh-tokens'),
      headers: {'content-type': 'application/json'},
      body: json.encode(body),
    );

    if (result.statusCode == 200) {
      final response = json.decode(result.body);
      return TokenResponse.fromJson(response);
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  Future<TokenResponse> appleIdpLogin({
    required String identityToken,
    required String authorizationCode,
    required String identityProviderId,
    required String redirectUri,
    Map<String, String>? device,
  }) async {
    final result = await _client.post(
      Uri.parse('$_origin/api/identity-provider/login'),
      headers: {'content-type': 'application/json'},
      body: json.encode({
        'applicationId': clientID,
        'identityProviderId': identityProviderId,
        'data': {
          'id_token': identityToken,
          'code': authorizationCode,
          'redirect_uri': redirectUri,
          'isNativeApp': 'true',
        },
        if (device != null) 'metaData': {'device': device},
      }),
    );
    if (result.statusCode == 200) {
      final response = json.decode(result.body) as Map<String, dynamic>;
      // FusionAuth IdP login returns `token` and `refreshToken` (camelCase),
      // not the `access_token` / `refresh_token` form used by /oauth2/token.
      return TokenResponse(
        accessToken: response['token'] as String,
        expiresIn: (response['expiresIn'] as int?) ?? 0,
        idToken: response['id_token'] as String?,
        refreshToken: response['refreshToken'] as String?,
        tokenType: (response['tokenType'] as String?) ?? 'Bearer',
        userID: response['userId'] as String?,
        email: (response['user'] as Map<String, dynamic>?)?['email'] as String?,
      );
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  /// Completes a native Google Sign-In by posting the Google `id_token` to
  /// FusionAuth's "Complete the Google Login" endpoint
  /// (`POST /api/identity-provider/login`).
  ///
  /// Mirrors [appleIdpLogin]; the Google variant only needs `data.token`
  /// (the id_token). FusionAuth validates the token's audience against the
  /// client ID configured on its Google IdP — see
  /// [LoginConfig.googleServerClientId].
  Future<TokenResponse> googleIdpLogin({
    required String idToken,
    required String identityProviderId,
    Map<String, String>? device,
  }) async {
    final result = await _client.post(
      Uri.parse('$_origin/api/identity-provider/login'),
      headers: {'content-type': 'application/json'},
      body: json.encode({
        'applicationId': clientID,
        'identityProviderId': identityProviderId,
        'data': {'token': idToken},
        if (device != null) 'metaData': {'device': device},
      }),
    );
    if (result.statusCode == 200) {
      final response = json.decode(result.body) as Map<String, dynamic>;
      // FusionAuth IdP login returns `token` and `refreshToken` (camelCase),
      // not the `access_token` / `refresh_token` form used by /oauth2/token.
      return TokenResponse(
        accessToken: response['token'] as String,
        expiresIn: (response['expiresIn'] as int?) ?? 0,
        idToken: response['id_token'] as String?,
        refreshToken: response['refreshToken'] as String?,
        tokenType: (response['tokenType'] as String?) ?? 'Bearer',
        userID: response['userId'] as String?,
        email: (response['user'] as Map<String, dynamic>?)?['email'] as String?,
      );
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }

  Future<TokenResponse> exchangeAuthorizationCode(
    String code,
    String codeVerifier,
  ) async {
    final result = await _client.post(
      Uri.parse('$_origin/oauth2/token'),
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: {
        'client_id': clientID,
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirectUri,
        'code_verifier': codeVerifier,
      },
    );

    if (result.statusCode == 200) {
      final response = json.decode(result.body);
      return TokenResponse.fromJson(response);
    } else {
      throw AuthServerException(result.statusCode, result.body);
    }
  }
}
