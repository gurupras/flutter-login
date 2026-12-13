/// The kind of device a sign-in comes from, as FusionAuth's
/// `metaData.device.type` names it.
enum LoginDeviceType {
  mobile('MOBILE'),
  tablet('TABLET'),
  desktop('DESKTOP'),
  browser('BROWSER');

  const LoginDeviceType(this.wire);

  /// The value sent to the server.
  final String wire;
}

/// How a sign-in names the device it comes from, so a list of the account's
/// sessions can show "Pixel 8" instead of "Unknown device". Stored by
/// FusionAuth on the session's refresh token (`metaData.device`).
class LoginDevice {
  const LoginDevice({required this.name, required this.type});

  /// Shown to the person, e.g. "Pixel 8" or "Chrome on Windows".
  final String name;
  final LoginDeviceType type;

  Map<String, String> toJson() => {'name': name, 'type': type.wire};
}

class LoginConfig {
  final String loginDomain;
  final String signupOrigin;
  final String loginTenantID;
  final String loginClientID;

  /// Where the sign-in server sends the browser back. On Linux and Windows
  /// this one address is the whole set-up of the local listener: it answers
  /// exactly this port and path on this machine and nothing else, so register
  /// this same address with your sign-in server. There it must be `http`, to
  /// `127.0.0.1` or `localhost`, with a port ([desktopRedirectProblem]).
  final String loginRedirectURI;
  final String googleIdentityProviderID;

  /// FusionAuth IdP UUID for Apple Sign-In. When provided, the default login
  /// page renders an Apple button alongside Google. Optional — omit to hide
  /// Apple from the built-in providers list.
  final String? appleIdentityProviderID;

  /// iOS/macOS bundle identifier registered as the Apple "Configured
  /// application" on the FusionAuth Apple IdP. Sent as `data.redirect_uri`
  /// when completing native Apple Sign-In: Apple's token endpoint requires
  /// `redirect_uri` to match a registered client identifier, and for native
  /// flows that identifier is the bundle ID itself (Apple doesn't use a URL
  /// for native apps). Required when [appleIdentityProviderID] is set.
  final String? appleBundleID;

  /// OAuth **web** client ID that FusionAuth's Google Identity Provider is
  /// configured with. Passed to `google_sign_in` as its `serverClientId` so
  /// that the native `id_token` is issued with `aud` set to this web client ID
  /// instead of the platform (iOS/Android) client ID.
  ///
  /// This is the recommended way to make FusionAuth accept the native token:
  /// FusionAuth validates the token's `aud` against the client ID configured on
  /// its Google IdP (typically the web client). If you instead register the
  /// native client IDs directly on the FusionAuth Google IdP, you may leave
  /// this null. See the README "Native Google Sign-In" section.
  final String? googleServerClientId;

  /// iOS OAuth client ID for Google Sign-In. Optional — on iOS this is normally
  /// supplied via `Info.plist` (`GIDClientID` + the reversed-client-id URL
  /// scheme). Provide it here only if you prefer to configure the client ID
  /// programmatically rather than through the plist.
  final String? googleIosClientId;

  /// When true (the default), the built-in Google provider button uses the
  /// native `google_sign_in` flow ([AuthService.initiateGoogleNativeLogin]) on
  /// iOS/Android and transparently falls back to the web OAuth flow
  /// ([AuthService.initiateGoogleLogin]) on every other platform (web,
  /// desktop). Set to false to always use the web flow.
  final bool useNativeGoogle;

  final String? appID; // Optional, for device ID generation if needed

  /// Names this device on every sign-in (email, browser, native Google and
  /// Apple). Optional; null or a failure sends no device, which the server
  /// shows as an unknown device. Never called for a token refresh, which is
  /// not a sign-in and creates no session.
  final Future<LoginDevice?> Function()? describeDevice;

  /// A web app whose website signs people in, with the session held by the
  /// server in cookies the page cannot read. Off by default; every other app
  /// leaves it off and nothing below changes for it.
  ///
  /// When on, [AuthService] never holds or stores a token and offers no
  /// sign-in of its own: [AuthService.restoreSession] asks
  /// `[signupOrigin]/login/session/renew` whose session this is, renewal calls
  /// the same address, and [AuthService.logout] calls `/login/logout`. Each
  /// request carries `X-Session-Kind: browser`, so the server answers with
  /// cookies, not tokens. [signupOrigin] must be the page's own address: the
  /// cookies are sent only to it.
  final bool browserSession;

  LoginConfig({
    required this.loginDomain,
    required this.signupOrigin,
    required this.loginTenantID,
    required this.loginClientID,
    required this.loginRedirectURI,
    required this.googleIdentityProviderID,
    this.appleIdentityProviderID,
    this.appleBundleID,
    this.googleServerClientId,
    this.googleIosClientId,
    this.useNativeGoogle = true,
    this.appID,
    this.describeDevice,
    this.browserSession = false,
  });

  /// What is wrong with [address] as the return address of a Linux or Windows
  /// app, in plain words, or null when the local listener can serve it.
  /// Phones and the web use other kinds of address and are never checked.
  static String? desktopRedirectProblem(String address) {
    final uri = Uri.tryParse(address);
    if (uri == null) return 'it is not an address';
    if (uri.scheme != 'http') {
      return 'it must start with http://, because the app listens on this '
          'machine without a certificate';
    }
    if (uri.host != '127.0.0.1' && uri.host != 'localhost') {
      return 'it must point at this machine, 127.0.0.1 or localhost';
    }
    if (!uri.hasPort) {
      return 'it must name a port, for example http://127.0.0.1:43943/callback';
    }
    return null;
  }
}
