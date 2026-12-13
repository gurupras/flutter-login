import 'dart:convert';

import 'package:http/http.dart' as http;

/// The server's answer to a renewal of a cookie session.
sealed class BrowserRenewal {
  const BrowserRenewal();
}

/// The session is alive. The cookies were renewed by the server; the page
/// learns only whose session it is and when to renew next.
class BrowserRenewed extends BrowserRenewal {
  const BrowserRenewed({
    required this.userID,
    required this.email,
    required this.renewAt,
  });

  final String userID;
  final String? email;
  final DateTime renewAt;
}

/// The server ended the session (401): only signing in again helps. The
/// server has already cleared the session cookies.
class BrowserSignedOut extends BrowserRenewal {
  const BrowserSignedOut();
}

/// No answer that says anything about the session: offline, a timeout, a 5xx,
/// a refusal of the request itself, or a body the server should not send.
class BrowserUnreachable extends BrowserRenewal {
  const BrowserUnreachable(this.reason);

  /// For the log only. Never holds a cookie or a body.
  final String reason;
}

/// The two calls a web app makes about its cookie session. Holds nothing:
/// the cookies stay with the browser, out of reach of this code.
class BrowserSessionClient {
  BrowserSessionClient({required String origin, required http.Client client})
    : _origin = origin,
      _client = client;

  final String _origin;
  final http.Client _client;

  static const Map<String, String> _headers = {'X-Session-Kind': 'browser'};

  Uri _route(String path) => Uri.parse('$_origin/login/$path');

  /// Renews the session. Never throws.
  Future<BrowserRenewal> renew() async {
    final http.Response response;
    try {
      response = await _client.post(_route('session/renew'), headers: _headers);
    } catch (e) {
      return BrowserUnreachable(e.runtimeType.toString());
    }
    if (response.statusCode == 401) return const BrowserSignedOut();
    if (response.statusCode != 200) {
      return BrowserUnreachable('HTTP ${response.statusCode}');
    }
    try {
      final body = json.decode(response.body);
      final userID = body['userId'];
      final email = body['email'];
      final renewAt = body['renewAt'];
      if (userID is! String || userID.isEmpty || renewAt is! num) {
        return const BrowserUnreachable('an answer without the account');
      }
      return BrowserRenewed(
        userID: userID,
        email: email is String ? email : null,
        renewAt: DateTime.fromMillisecondsSinceEpoch(renewAt.toInt()),
      );
    } catch (_) {
      return const BrowserUnreachable('an answer that is not the account');
    }
  }

  /// Ends the session on the server, which clears its cookies. Answers whether
  /// the server confirmed it. Never throws.
  Future<bool> logout() async {
    try {
      final response = await _client.post(_route('logout'), headers: _headers);
      return response.statusCode == 204 || response.statusCode == 200;
    } catch (_) {
      return false;
    }
  }
}
