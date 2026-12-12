import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'package:liblogin/src/auth_models.dart';

/// Where a session problem is.
enum FailureKind {
  /// This device has no route, or a name could not be looked up.
  network,

  /// The sign-in server did not answer well: refused or timed-out connection,
  /// TLS failure, or any HTTP answer that is not a success.
  server,

  /// The device's secure storage failed.
  storage,

  /// The device's secure storage is locked and the unlock was not given.
  /// Nothing retries this on its own, so no prompt loops.
  storageLocked,

  /// Anything else, including a reply for another account.
  internal,
}

/// The step of the session's life that failed.
enum SessionStep { startupRead, renew, save, delete }

/// What went wrong, in words that are safe to show and copy. [message] is
/// always one of a few known strings, never a platform's own text.
@immutable
class SessionFailure {
  final FailureKind kind;
  final SessionStep step;

  /// The error's type, such as `PlatformException` or `ClientException`.
  final String errorType;
  final String message;
  final DateTime time;

  const SessionFailure({
    required this.kind,
    required this.step,
    required this.errorType,
    required this.message,
    required this.time,
  });

  @override
  String toString() =>
      'SessionFailure(${kind.name}, ${step.name}, $errorType: $message)';
}

/// Whether the session held in memory is also on the device.
@immutable
class SaveState {
  /// True when storage holds the current session (or there is none to hold).
  final bool saved;

  /// When saving first failed, for an unsaved session.
  final DateTime? since;

  /// The latest save failure, for an unsaved session.
  final SessionFailure? failure;

  /// Failed attempts since the session was last saved, repairs included.
  final int failedAttempts;

  /// When the next automatic attempt runs; null when none is planned (a
  /// locked store is never retried on its own).
  final DateTime? nextRetry;

  const SaveState.saved()
    : saved = true,
      since = null,
      failure = null,
      failedAttempts = 0,
      nextRetry = null;

  const SaveState.unsaved({
    required DateTime this.since,
    required SessionFailure this.failure,
    required this.failedAttempts,
    this.nextRetry,
  }) : saved = false;

  @override
  bool operator ==(Object other) =>
      other is SaveState &&
      other.saved == saved &&
      other.since == since &&
      other.failure == failure &&
      other.failedAttempts == failedAttempts &&
      other.nextRetry == nextRetry;

  @override
  int get hashCode =>
      Object.hash(saved, since, failure, failedAttempts, nextRetry);

  @override
  String toString() => saved
      ? 'SaveState.saved'
      : 'SaveState.unsaved(${failure?.kind.name}, tries $failedAttempts)';
}

/// One renewal, save, delete or start-up read, for a short history.
@immutable
class SessionEvent {
  final DateTime time;
  final SessionStep step;

  /// What happened: `ok`, `failed`, `locked`, `refused`, `unreachable`,
  /// `noPath`, `repaired`, `skipped`.
  final String result;

  /// The error's type when it failed.
  final String? errorType;

  /// A known string describing the failure, never a platform's own text.
  final String? message;

  const SessionEvent({
    required this.time,
    required this.step,
    required this.result,
    this.errorType,
    this.message,
  });

  @override
  String toString() {
    final buffer = StringBuffer('${step.name} $result');
    if (errorType != null) buffer.write(' $errorType');
    if (message != null) buffer.write(': $message');
    return buffer.toString();
  }
}

/// Says "this device signed out" somewhere other than secure storage, so a
/// sign-in whose saved tokens could not be deleted is not restored later.
abstract class SignOutMarker {
  Future<void> set();
  Future<void> clear();
  Future<bool> isSet();
}

/// A [SignOutMarker] that lasts as long as the process, for tests.
class MemorySignOutMarker implements SignOutMarker {
  bool value = false;

  @override
  Future<void> set() async => value = true;

  @override
  Future<void> clear() async => value = false;

  @override
  Future<bool> isSet() async => value;
}

/// The last [capacity] events, oldest first.
class SessionEventLog {
  static const int capacity = 20;

  final List<SessionEvent> _ring = [];
  final StreamController<SessionEvent> _controller =
      StreamController<SessionEvent>.broadcast();

  Stream<SessionEvent> get stream => _controller.stream;
  List<SessionEvent> get recent => List.unmodifiable(_ring);

  void add(SessionEvent event) {
    _ring.add(event);
    if (_ring.length > capacity) _ring.removeAt(0);
    if (!_controller.isClosed) _controller.add(event);
  }

  void close() => _controller.close();
}

/// Sorts errors into [SessionFailure]s with known messages only.
class FailureClassifier {
  const FailureClassifier._();

  /// A secure-storage error. Platform text is matched, never kept: the Linux
  /// plugin's message can point at freed memory, and others may name paths.
  static SessionFailure storage(Object error, SessionStep step) {
    final text = _platformText(error).toLowerCase();
    final now = DateTime.now();
    String type = error.runtimeType.toString();
    if (_isLocked(text)) {
      return SessionFailure(
        kind: FailureKind.storageLocked,
        step: step,
        errorType: type,
        message: 'the password store is locked',
        time: now,
      );
    }
    final String message;
    if (text.contains('session') && text.contains('not exist') ||
        text.contains('nosession')) {
      message = 'the password store session was lost';
    } else if (text.contains('serviceunknown') ||
        text.contains('was not provided') ||
        text.contains('org.freedesktop.secrets') ||
        text.contains('dbus') ||
        text.contains('d-bus')) {
      message = 'the password store is not running';
    } else if (text.contains('-25300') || text.contains('not found')) {
      message = 'the saved item was not found';
    } else if (text.contains('-34018') || text.contains('entitlement')) {
      message = 'the app may not use the password store';
    } else if (text.contains('decrypt') ||
        text.contains('bad padding') ||
        text.contains('badpadding') ||
        text.contains('corrupt')) {
      message = 'the saved sign-in cannot be decrypted';
    } else {
      message = 'the password store failed';
    }
    return SessionFailure(
      kind: FailureKind.storage,
      step: step,
      errorType: type,
      message: message,
      time: now,
    );
  }

  static bool _isLocked(String text) =>
      text.contains('unlock') ||
      text.contains('locked') ||
      text.contains('-25308') || // errSecInteractionNotAllowed
      text.contains('-128') || // errSecUserCanceled
      text.contains('user canceled') ||
      text.contains('interaction not allowed');

  static String _platformText(Object error) {
    if (error is PlatformException) {
      return '${error.code} ${error.message ?? ''}';
    }
    return error.toString();
  }

  /// A renewal error.
  static SessionFailure renewal(Object error) {
    final now = DateTime.now();
    final type = error.runtimeType.toString();
    if (error is AuthServerException) {
      final code = error.statusCode;
      return SessionFailure(
        kind: FailureKind.server,
        step: SessionStep.renew,
        errorType: 'HTTP $code',
        message: code >= 500
            ? 'the sign-in server had an error'
            : 'the sign-in server did not accept the renewal',
        time: now,
      );
    }
    if (error is TimeoutException) {
      return SessionFailure(
        kind: FailureKind.server,
        step: SessionStep.renew,
        errorType: type,
        message: 'the sign-in server did not answer in time',
        time: now,
      );
    }
    if (error is http.ClientException || _looksLikeSocket(type)) {
      final text = error.toString().toLowerCase();
      if (text.contains('failed host lookup') ||
          text.contains('no address associated') ||
          text.contains('name or service not known') ||
          text.contains('nodename nor servname') ||
          text.contains('temporary failure in name resolution')) {
        return SessionFailure(
          kind: FailureKind.network,
          step: SessionStep.renew,
          errorType: type,
          message: 'the server name could not be looked up',
          time: now,
        );
      }
      if (text.contains('network is unreachable') ||
          text.contains('no route to host') ||
          text.contains('errno = 101') ||
          text.contains('errno = 113') ||
          text.contains('errno = 51') ||
          text.contains('errno = 65')) {
        return SessionFailure(
          kind: FailureKind.network,
          step: SessionStep.renew,
          errorType: type,
          message: 'this device has no network route',
          time: now,
        );
      }
      if (text.contains('refused')) {
        return SessionFailure(
          kind: FailureKind.server,
          step: SessionStep.renew,
          errorType: type,
          message: 'the sign-in server refused the connection',
          time: now,
        );
      }
      if (text.contains('handshake') ||
          text.contains('certificate') ||
          text.contains('tls')) {
        return SessionFailure(
          kind: FailureKind.server,
          step: SessionStep.renew,
          errorType: type,
          message: 'the secure connection to the sign-in server failed',
          time: now,
        );
      }
      return SessionFailure(
        kind: FailureKind.server,
        step: SessionStep.renew,
        errorType: type,
        message: 'the connection to the sign-in server failed',
        time: now,
      );
    }
    if (error is FormatException) {
      return SessionFailure(
        kind: FailureKind.server,
        step: SessionStep.renew,
        errorType: type,
        message: 'the sign-in server sent an unreadable answer',
        time: now,
      );
    }
    return SessionFailure(
      kind: FailureKind.internal,
      step: SessionStep.renew,
      errorType: type,
      message: 'renewal failed unexpectedly',
      time: now,
    );
  }

  static bool _looksLikeSocket(String type) =>
      type.contains('SocketException') || type.contains('HandshakeException');
}
