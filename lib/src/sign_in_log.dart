import 'package:logger/logger.dart';

/// A log whose every message starts `[liblogin:<part>]`, in the message text
/// itself, because a listener added with `Logger.addLogListener` is handed
/// the text and not what a printer adds.
///
/// It passes no filter and no output of its own, so the app decides what is
/// kept by setting the logger package's defaults (`Logger.defaultFilter`,
/// `Logger.defaultOutput`) before it builds the sign-in service. With the
/// package's own defaults, debug lines show only in debug builds.
///
/// Each step of a sign-in is a debug line, a problem is a warning or an
/// error. Never put a token, one-time code, state value, password or the
/// query of an address in a line, and write an email with [shortEmail].
class SignInLog extends Logger {
  SignInLog(this.part) : super(printer: PrettyPrinter(methodCount: 0));

  /// What follows `liblogin:` in the tag, for example `AuthService`.
  final String part;

  @override
  void log(
    Level level,
    dynamic message, {
    DateTime? time,
    Object? error,
    StackTrace? stackTrace,
  }) => super.log(
    level,
    '[liblogin:$part] $message',
    time: time,
    error: error,
    stackTrace: stackTrace,
  );

  /// An email cut to its first letter and its domain, `g***@example.com`.
  /// Anything that is not an email comes back as `(no email)`.
  static String shortEmail(Object? email) {
    if (email is! String) return '(no email)';
    final at = email.lastIndexOf('@');
    if (at < 1 || at == email.length - 1) return '(no email)';
    return '${email[0]}***${email.substring(at)}';
  }

  /// An address without its query or fragment, where a code or state rides.
  static String addressOnly(Uri address) {
    final port = address.hasPort ? ':${address.port}' : '';
    return '${address.scheme}://${address.host}$port${address.path}';
  }
}
