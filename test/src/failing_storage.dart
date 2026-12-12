import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

/// What a [FailingStorage] does on one kind of operation.
enum StorageFault {
  /// Works.
  none,

  /// Throws the way the Linux plugin does after the keyring restarted.
  broken,

  /// Throws the way a locked store does when its unlock prompt is dismissed.
  locked,
}

/// Secure storage kept in memory that can be made to fail, per operation, the
/// way the real platform stores fail.
class FailingStorage extends Fake implements FlutterSecureStorage {
  final Map<String, String> values = {};

  StorageFault readFault = StorageFault.none;
  StorageFault writeFault = StorageFault.none;
  StorageFault deleteFault = StorageFault.none;

  /// Run when the service repairs its store connection.
  void Function()? onRepair;

  /// How many calls of each kind were made, failed or not.
  int reads = 0;
  int writes = 0;
  int deletes = 0;

  /// When set, every write waits for it first, so a test can act mid-save.
  Completer<void>? writeGate;

  /// Completes when a write is waiting on [writeGate].
  Completer<void> writeWaiting = Completer<void>();

  /// Fails every operation in the same way.
  set allFault(StorageFault fault) {
    readFault = fault;
    writeFault = fault;
    deleteFault = fault;
  }

  static Never _throw(StorageFault fault) {
    switch (fault) {
      case StorageFault.locked:
        throw PlatformException(
          code: 'Libsecret error',
          message: 'Failed to unlock the keyring: Cancelled',
        );
      case StorageFault.broken:
      case StorageFault.none:
        throw PlatformException(
          code: 'Libsecret error',
          message:
              'Failed to store: The session wrapping the secret does not exist',
        );
    }
  }

  @override
  Future<String?> read({
    required String key,
    AndroidOptions? aOptions,
    AppleOptions? iOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    reads++;
    if (readFault != StorageFault.none) _throw(readFault);
    return values[key];
  }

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
    writes++;
    final gate = writeGate;
    if (gate != null) {
      if (!writeWaiting.isCompleted) writeWaiting.complete();
      await gate.future;
    }
    if (writeFault != StorageFault.none) _throw(writeFault);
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
    deletes++;
    if (deleteFault != StorageFault.none) _throw(deleteFault);
    values.remove(key);
  }
}
