## 0.24.1 (2026-12-13)

- Dropped the `flutter_vector_icons` dependency. Nothing in the library used
  it, and it made every app ship its 19 icon font files (about 5 MB on the
  web). The widgetbook keeps its own dependency.

## 0.24.0 (2026-12-13)

- New `LoginConfig.browserSession`, off by default: for a web app whose website
  signs people in and whose server keeps the session in cookies the page cannot
  read. When on, `AuthService` holds and stores no token, and erases tokens an
  older version left in page storage. `restoreSession` renews once through
  `signupOrigin/login/session/renew` and opens the account the server names,
  or offline the account last renewed for. Renewal is scheduled from the
  server's renewal time. `logout` and `signOut` call `/login/logout`. Every
  sign-in method throws `UnsupportedError`. Needs @gurupras/login-backend 0.17.0
  with `login.browserSession` configured. Apps that leave it off see no change.

## 0.23.0 (2026-12-12)

- The default Apple button is black with a white logo and label, in light and
  dark themes. On a dark card it keeps the thin outline the Google button has,
  so its edge still shows. The Google button is unchanged. Needs flutter_login's
  `LoginProvider.backgroundColor` and `foregroundColor`.
- A sign-in or renewal is used at once and saved after. A save that fails no
  longer loses the session: it is retried (after `repairStorage`, if given) with
  a growing delay, and `saveState` says it is not saved. A locked store is
  never retried or repaired on its own; `retrySave()` is for a person pressing
  "Try again".
- New `storageLocked` probe on `AuthService`: a callback that says whether the
  store really is locked. Platform storage plugins report every failure as a
  lock, so without it a broken connection to the store (repaired once, then
  retried) is held back like a locked one, and a really locked store is
  repaired for nothing. Null or an unknown answer means "not locked".
- `checkLoginStatus()` is now `restoreSession()`: it never deletes a session
  and never waits on the server. Starting offline keeps the sign-in.
- `logout()` forgets the session in memory first and never throws. With a
  `signOutMarker`, tokens a failed delete left behind are never restored.
- A store that cannot be read at start-up is `lastFailure` (step
  `startupRead`); `AuthBloc` shows it as `AuthError`, not a sign-out. `init()`
  no longer throws.
- The browser sign-in keeps its PKCE verifier in memory, not in the store.
- `AuthBloc` publishes a finished sign-in from memory instead of reading it
  back from the store.
- New: `lastFailure`, `events` / `recentEvents` (every renewal, save and
  delete, with known safe messages), `FailureClassifier`, and
  `nextRenewalAttempt` (when a failed renewal is tried again).
- A token that already looks due when it arrives re-arms a renewal retry
  instead of leaving nothing scheduled.
- Breaking: `LoginPage.leading` is replaced by `LoginPage.exit`, a
  `LoginPageExit.back` or `LoginPageExit.cancel` the opener chooses. The page
  draws it as one top bar in the platform's form (`LoginPageExitBar`): chevron
  and previous page name or "Cancel" on Apple platforms, arrow or close X
  elsewhere. Needs flutter_login's `topBar`.
- Desktop (Linux, Windows): `loginRedirectURI` is the local listener's only
  setting. It answers exactly that port and path, so register that same
  address with your sign-in server. Needs the liblogin_native after 0.6.0,
  which fixed its listener to `/oauth-callback` whatever the address said.
- Desktop: `AuthService` now throws an `ArgumentError` naming
  `LoginConfig.loginRedirectURI` when that address is not `http`, not to
  `127.0.0.1` or `localhost`, or has no port, instead of a sign-in that times
  out. Phones, macOS and the web are not checked.
- Logging: every message now starts `[liblogin:AuthService]` in its own text
  (it was a printer prefix, which `Logger.addLogListener` never saw), and the
  logger passes no filter or output, so the app chooses what is kept with
  `Logger.defaultFilter` and `Logger.defaultOutput`. Each step of a sign-in
  is a debug line: started, browser opened, hand-back received, refused and
  why, accepted, cancelled, timed out, finished. Problems stay warnings and
  errors.
- Logging leaks closed: Google and Apple sign-ins and password reset wrote
  the full email, and a browser that would not open wrote the whole sign-in
  address with its state. Emails are now cut to `g***@example.com`, addresses
  lose their query, and caught errors are named by type only.

## 0.22.1

- Fix: with the sign-in callback port taken, the login form said "Couldn't
  open the sign-in page" instead of naming the port.

## 0.22.0

- Browser sign-in checks the `state` it sent, and ignores a redirect that
  does not carry it. Cancel and a 5-minute timeout end the attempt with a
  clear message, as does a taken callback port. Needs liblogin_native 0.6.0.
- The sign-in sends `prompt=select_account` and asks for the `profile` scope.
- Renewal falls back to `/api/jwt/refresh` when `/oauth2/token` answers
  `invalid_client` (public clients that do not need a secret with PKCE).
- `AuthService.signOut()` revokes the refresh token on the server
  (`POST /login/logout`, needs login-backend 0.13+), clears the local session,
  and opens the browser logout. A failed revoke never blocks the local sign-out.

## 0.21.0

- `LoginConfig.describeDevice` names the device on every sign-in: email
  (`device`), browser (`metaData.device.*` on `/oauth2/authorize`), native
  Google and Apple (`metaData.device`). A session list can then show
  "Pixel 8" instead of an unknown device. Optional; a failure to describe
  never fails the sign-in.
- Fix: email and password sign-in no longer sends the stored
  `lastLoginCredentials`. The server lets that blob override the typed email
  and password, so a typed sign-in could land in the previous account or
  ignore a changed password.

## 0.20.1

- The default Apple button reads "Continue with Apple", one of the labels
  Apple's guidelines allow, matching "Continue with Google".

## 0.20.0

Additive. `checkLoginStatus` and the default `AuthBloc` are unchanged.

- `restoreSession()`: loads the stored session with no network and deletes
  nothing. `AuthBloc(offlineFirst: true)` uses it for status checks.
- `refreshNow()`: a forced refresh shared by every entry point, limited to 20
  seconds, answering `RefreshOutcome`. Only `invalid_grant` from `/oauth2/token`
  counts as refused. `refreshOutcomes` and `lastRefreshOutcome` report it.
- The proactive refresh stops retrying on a refusal.
- A refresh that outlives a sign-in or log out stores nothing. A refresh naming
  another account is discarded.
- A sign-in replaces the whole token slot, so the old account's keys cannot
  survive under the new one.
- `cancelPendingSignIn()` drops a running attempt and a later browser redirect.
  The email form has a 20 second limit and no longer shows a raw cancel string.
- `LoginPage` gains `leading` and `savedEmail`.
- The default Google and Apple buttons are the same size. Both use
  flutter_login's row button, with the bundled Google logo and the Material
  Apple icon. `flutter_svg` is now a direct dependency.
- `beginSessionChange()` and `adoptStoredSessionIfChanged()` for apps that move
  tokens themselves or share storage between tabs.

## 0.19.1

* **New: `AuthService.currentEmail`.** The signed-in account's email, so an app
  can show who is signed in. The access token does not carry it under
  FusionAuth's Strict scope handling. It comes from the `user` that the
  password and native Apple or Google sign-ins return, or from the browser
  sign-in's id token `email` claim. It is kept in secure storage across
  restarts, survives refreshes, and is cleared on logout. `TokenResponse` gains
  `email` for the native sign-ins.
  A session signed in before 0.19.1 has no email until its next sign-in.

## 0.19.0

* **Fix: a failed sign-in now tells the user.** When the browser sign-in's code
  exchange failed, `AuthService` sent `false` and nothing reacted, so the user
  stayed on the login page with no message. `false` also stood for "the user
  cancelled", so no listener could tell a failure from a cancel.
* **Breaking:** every sign-in reports a `SignInResult`, one of
  `SignInSucceeded`, `SignInCancelled` or `SignInFailed(message)`. The message
  is always safe to show. The sign-in server's own wording passes through, for
  example "Invalid email or password". A network error says the server could
  not be reached. Anything else says "Couldn't sign in. Try again."
  * `authRedirectStream` (`Stream<bool>`) is replaced by `signInResults`. It
    carries every success, plus the failure or cancel of the browser flow,
    which has no caller to return to.
  * `login`, `signUp`, `initiateGoogleNativeLogin` and `initiateAppleLogin`
    return `Future<SignInResult>` and never throw. `recoverPassword` returns
    `Future<String?>`: null on success, otherwise the message to show.
  * `FusionAuthClient` throws `AuthServerException(statusCode, body)` instead
    of the bare body.
  * `AuthLogin`, `AuthSignUp`, `AuthRecoverPassword` and
    `AuthRecoverPasswordSuccess` are removed. A sign-in attempt is not a
    session event. A failed attempt used to emit `AuthError`, which an app
    reads as "signed out". Now `AuthBloc` changes state only when a sign-in
    succeeds.
* `LoginPage` shows email, phone Google and Apple failures in the login form's
  own error banner, and a failed browser sign-in in a snackbar. A cancel stays
  silent. It no longer snackbars `AuthError`, whose text was a raw exception.

## 0.18.2

* **Fix: background token refresh falls back to the server-side refresh.** A
  native-form login stores both a refresh token and `lastLoginCredentials`. The
  proactive refresh only tried FusionAuth's public refresh-token grant whenever
  a refresh token existed, and a confidential client rejects that grant with
  `invalid_client`. Every scheduled refresh and retry failed the same way, and
  the access token expired in place, so an app left open for about an hour
  started getting 401s. The proactive refresh now falls back to
  `/login/refresh-tokens` with `lastLoginCredentials`, as `checkLoginStatus`
  already did at startup. If both paths fail, the retry backoff still applies.

## 0.15.0

* **Fix: refreshed access tokens now reach consumers.** `AuthService` refreshes
  the access token silently on a timer 15 min before expiry, but the new token
  never left the service — `AuthBloc` kept emitting the token it produced at
  login, so anything that cached it (API clients, socket auth) went on using a
  token that had since expired. Every authenticated request then failed with
  401 until the app was restarted. Long-lived sessions were the visible case:
  an app open for more than an hour would start failing all authenticated calls.
  * New `AuthService.accessTokenStream` — emits on every new access token
    (login, signup, IdP exchange, and background refresh), published from the
    single point all token writes pass through. **Consumers that cache the
    token should listen to this instead of reading `currentAccessToken` once.**
  * New `AuthTokenRefreshed` event; `AuthBloc` subscribes to
    `accessTokenStream` and re-emits `AuthAuthenticated` with the current
    token. No `AuthLoading` is emitted — a background refresh no longer bounces
    listeners through a loading state.
  * A background refresh no longer signals `authRedirectStream`. It is a silent
    refresh, not a completed redirect; routing it there made `AuthBloc` re-run
    `AuthCheckStatus` (with an `AuthLoading` transition and a redundant
    secure-storage round-trip) roughly once an hour. Redirect/IdP flows still
    signal it as before.
  * `AuthBloc.close()` now cancels its stream subscriptions (previously leaked).

## 0.14.0

* **Native Google Sign-In.** The built-in Google provider now uses the native
  `google_sign_in` account sheet on iOS/Android and posts the resulting
  `id_token` directly to FusionAuth's "Complete the Google Login" IdP endpoint
  (`POST /api/identity-provider/login`) — no browser hop. Falls back to the
  existing browser-OAuth flow (`initiateGoogleLogin()`) on web/desktop or when
  `useNativeGoogle` is false. Mirrors the existing native Apple flow.
  * New `AuthService.initiateGoogleNativeLogin()`.
  * New `GoogleSignInWrapper` (injectable, for testing).
  * New `FusionAuthClient.googleIdpLogin(...)`.
  * New `LoginConfig` fields: `googleServerClientId`, `googleIosClientId`,
    and `useNativeGoogle` (default `true`).
  * Pinned `google_sign_in: ^7.2.0` (v7 API).
  * See the README "Native Google Sign-In" section for the required consumer
    setup (Google Cloud Console client IDs, `Info.plist`, FusionAuth Google IdP
    audience) and the `id_token` audience gotcha.
* Added a Widgetbook app under `widgetbook/` for previewing `LoginPage`
  configurations.

## 0.0.1

* TODO: Describe initial release.
