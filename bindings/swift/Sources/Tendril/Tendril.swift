import CTendril
import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Network)
import Network
#endif

public enum TendrilError: Error, Equatable, Sendable {
  case wouldBlock
  case eof
  case invalidArgument(String)
  case closed
  case ffi(code: Int32, message: String)
  /// The host proved it knows this device and refuses to serve it. A Wire v2 connect throws it
  /// at once. After a Wire v1 connect, and after a v2 refusal that lands once the session is
  /// up, `sendData`, `rekey` and `close` throw it and `pollEvent` delivers a `closed` event
  /// that `TendrilRefusal(closedEventJson:)` turns into the same value.
  case refused(TendrilRefusal)
  /// A meeting call failed with a stable core code such as `meeting_relay_unsupported`,
  /// `meeting_not_found`, `pairing_code_invalid` or `invalid_pairing_uri`. A failure with no
  /// stable code is `ffi` or `invalidArgument`, and a wait that times out is `wouldBlock`.
  case meeting(code: String)
  /// A groups-v2 call failed with a stable core code such as `group_equivocation`,
  /// `group_member_revoked`, `group_manifest_too_large` or `group_bundle_too_large`. A failure
  /// with no stable code is `ffi` or `invalidArgument`; timeouts are `wouldBlock`, close wakeup
  /// is `eof`, and peer refusals are `refused`.
  case groupV2(code: String, message: String)
  /// A pairing, enrollment or confirmation failed with a stable core code, such as
  /// `pairing_auth_failed` (a wrong, expired, used or burned code, not told apart),
  /// `pairing_code_invalid` (a malformed code, refused before any dial), `pairing_code_burned`,
  /// `pairing_sas_mismatch`, `pairing_sas_required`, `peer_not_found` or `storage`; more may be
  /// added. A failure with no stable code is `ffi` or `invalidArgument`, a refusal is `refused`
  /// and an accept that times out is `wouldBlock`.
  case pairing(code: String, message: String)
  /// `TendrilSession.grant` failed with a stable core code: `peer_revoked`, `peer_pending`,
  /// `peer_not_found` (not on the roster, or known only as a host under a custom host id: pair it
  /// as a device), `invalid_capability`, `invalid_timestamp` (a lifetime of 0), `frame_too_large`
  /// (more than 32 KiB of grant JSON), `storage`, `closed` or `session_closed` (the session has
  /// ended), `timeout` or `io` (the write failed); more may be added. After `closed`,
  /// `session_closed`, `timeout` and `io` the grant can be saved on the host without having
  /// reached the client: grant again on the next session. A call on a freed session is `closed`,
  /// the case without a code, and a dialed session or bad JSON is `ffi`.
  case grant(code: String, message: String)
  /// A byte stream call failed with a stable core code: `stream_unsupported`,
  /// `stream_not_negotiated`, `stream_already_open`, `stream_session` (also `sendData` on a session
  /// that carries a stream), `stream_invalid_config`, `stream_open_timeout`, `stream_denied`,
  /// `stream_busy`, `stream_reset`, `stream_timeout`, `stream_closed`, `stream_protocol` or
  /// `peer_revoked`; more may be added. A new connection can help after `stream_open_timeout`,
  /// `stream_busy` (wait first), `stream_reset` and `stream_timeout`. A refusal is `refused`.
  case stream(code: String, message: String)
  /// A share-link call failed with a stable core code: `invalid_share_uri`,
  /// `share_capability_disallowed`, `share_not_found`, `share_limit_reached`, `share_expired`,
  /// `share_claim_limit_reached` or `share_device_kicked`. A refusal is `refused`.
  case share(code: String, message: String)
}

/// A failed native call with its stable code, `""` when the C ABI gave none. `TendrilError.ffi`
/// does not carry one.
internal struct TendrilCodedFailure: Error {
  let code: String
  let error: TendrilError
}

/// Why a host refused this device. Read the app guidance on each case.
public enum TendrilRefusal: Equatable, Sendable {
  /// The host blocks this device key permanently (close code 4001, `refused_revoked`).
  /// Retrying cannot help and re-pairing needs a new device identity: offer to forget the host.
  case revoked
  /// The host has not confirmed this device yet (close code 4004, `refused_pending`). Retry with
  /// backoff. `TendrilConnection` stops there: call `retry()` once the host has confirmed.
  case pending
  /// Another refusal (`refused`), with its close code in 4400...4499. The code is 0 when the
  /// refusal came from a failed call, which reports only the reason.
  case other(UInt16)

  /// The close code of the refusal on the wire.
  public var closeCode: UInt16 {
    switch self {
    case .revoked: return UInt16(TENDRIL_CLOSE_PEER_REVOKED)
    case .pending: return UInt16(TENDRIL_CLOSE_PEER_PENDING)
    case .other(let code): return code
    }
  }

  /// The stable machine code `tendril_last_error_code` reports: `refused_revoked`,
  /// `refused_pending` or `refused`.
  public var code: String {
    switch self {
    case .revoked: return "refused_revoked"
    case .pending: return "refused_pending"
    case .other: return "refused"
    }
  }

  /// Maps a stable last-error code to a refusal, nil for any other code.
  internal init?(code: String) {
    switch code {
    case "refused_revoked": self = .revoked
    case "refused_pending": self = .pending
    case "refused": self = .other(0)
    default: return nil
    }
  }

  /// The refusal a `closed` session event carries, nil for any other event and for a close
  /// that is no refusal. Only sessions this endpoint dialed report one.
  public init?(closedEventJson json: String) {
    guard
      let any = try? JSONSerialization.jsonObject(with: Data(json.utf8)),
      let event = any as? [String: Any],
      event["event"] as? String == "closed",
      let refusal = event["refusal"] as? String
    else {
      return nil
    }
    switch refusal {
    case "revoked": self = .revoked
    case "pending": self = .pending
    case "other":
      let code = (event["code"] as? NSNumber).flatMap { UInt16(exactly: $0.intValue) } ?? 0
      self = .other(code)
    default: return nil
    }
  }
}

extension TendrilRefusal: CustomStringConvertible {
  public var description: String {
    switch self {
    case .revoked: return "refused by peer (revoked)"
    case .pending: return "refused by peer (pending)"
    case .other(let code): return "refused by peer (other, close code \(code))"
    }
  }
}

public enum TendrilRuntimeProfile: String, Sendable, Equatable {
  case `default` = "default"
  case `extension` = "extension"
}

public enum TendrilPowerProfile: String, Sendable, Equatable {
  case standard = "standard"
  case lowPower = "low_power"
}

public struct TendrilEndpointOptions: Sendable {
  public var runtimeProfile: TendrilRuntimeProfile
  public var clientOnly: Bool
  public var mldsaSigner: (any TendrilMlDsa65Provider)?
  public var useHardwareMlDsaIfAvailable: Bool
  public var powerProfile: TendrilPowerProfile?

  public init(
    runtimeProfile: TendrilRuntimeProfile = .default,
    clientOnly: Bool = false,
    mldsaSigner: (any TendrilMlDsa65Provider)? = nil,
    useHardwareMlDsaIfAvailable: Bool = false,
    powerProfile: TendrilPowerProfile? = nil
  ) {
    self.runtimeProfile = runtimeProfile
    self.clientOnly = clientOnly
    self.mldsaSigner = mldsaSigner
    self.useHardwareMlDsaIfAvailable = useHardwareMlDsaIfAvailable
    self.powerProfile = powerProfile
  }

  public static let extensionClientOnly = TendrilEndpointOptions(
    runtimeProfile: .extension,
    clientOnly: true,
    powerProfile: .lowPower
  )

  public static let lowPowerHost = TendrilEndpointOptions(
    runtimeProfile: .default,
    clientOnly: false,
    powerProfile: .lowPower
  )
}

private struct SealedEndpointOptionsPayload: Encodable {
  let runtimeProfile: String
  let clientOnly: Bool
  let powerProfile: String?

  enum CodingKeys: String, CodingKey {
    case runtimeProfile = "runtime_profile"
    case clientOnly = "client_only"
    case powerProfile = "power_profile"
  }
}

internal func encodeSealedEndpointOptionsJson(_ options: TendrilEndpointOptions) throws -> String {
  let payload = SealedEndpointOptionsPayload(
    runtimeProfile: options.runtimeProfile.rawValue,
    clientOnly: options.clientOnly,
    powerProfile: options.powerProfile?.rawValue
  )
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  let data = try encoder.encode(payload)
  return String(decoding: data, as: UTF8.self)
}

internal final class TendrilExpiringActivityState<T>: @unchecked Sendable {
  private let lock = NSLock()
  private var started = false
  private var finished = false
  private var expiredBeforeStart = false
  private var result: Result<T, Error>?
  private let sem = DispatchSemaphore(value: 0)
  private let onExpire: (@Sendable () -> Void)?

  init(onExpire: (@Sendable () -> Void)? = nil) {
    self.onExpire = onExpire
  }

  func handleEvent(expired: Bool, _ body: () throws -> T) {
    if expired {
      var triggerExpire = false
      var signalNow = false
      lock.lock()
      if !finished {
        if started {
          triggerExpire = true
        } else {
          expiredBeforeStart = true
          finished = true
          result = .failure(TendrilError.closed)
          signalNow = true
        }
      }
      lock.unlock()
      if triggerExpire {
        onExpire?()
      } else if signalNow {
        onExpire?()
        sem.signal()
      }
      return
    }

    lock.lock()
    if finished || started || expiredBeforeStart {
      lock.unlock()
      return
    }
    started = true
    lock.unlock()

    let outcome = Result<T, Error>(catching: body)

    lock.lock()
    if !finished {
      result = outcome
      finished = true
      sem.signal()
    }
    lock.unlock()
  }

  func wait() throws -> T {
    sem.wait()
    lock.lock()
    let outcome = result
    lock.unlock()
    guard let outcome else {
      throw TendrilError.closed
    }
    return try outcome.get()
  }
}

private let tendrilExpiringCloseQueue = DispatchQueue(
  label: "dev.tendril.expiring-close",
  qos: .userInitiated
)

internal func withExpiringStateActivity<T>(
  reason: String = "dev.tendril.state-lock",
  onExpire: (@Sendable () -> Void)? = nil,
  _ body: @escaping @Sendable () throws -> T
) throws -> T {
  #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
  let coordinator = TendrilExpiringActivityState<T>(onExpire: onExpire)
  ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
    coordinator.handleEvent(expired: expired, body)
  }
  return try coordinator.wait()
  #else
  _ = (reason, onExpire)
  return try body()
  #endif
}

internal func withExpiringActivityGuard<T>(
  active: Bool,
  allowExpireClose: Bool = false,
  onAsyncClose: (@Sendable () -> Void)? = nil,
  _ body: @escaping @Sendable () throws -> T
) throws -> T {
  guard active else {
    return try body()
  }
  let onExpire: (@Sendable () -> Void)?
  if allowExpireClose, let onAsyncClose {
    onExpire = {
      tendrilExpiringCloseQueue.async(execute: onAsyncClose)
    }
  } else {
    onExpire = nil
  }
  return try withExpiringStateActivity(onExpire: onExpire, body)
}

/// Copies the last FFI error text, or its stable code when `code` is true. The error state is
/// thread-local: read it on the thread of the failing FFI call, before any other call.
private func readLastFfi(code: Bool) -> String {
  func read(_ ptr: UnsafeMutableBufferPointer<CChar>) -> Int {
    Int(code ? tendril_last_error_code(ptr.baseAddress, ptr.count) : tendril_last_error(ptr.baseAddress, ptr.count))
  }
  var buf = [CChar](repeating: 0, count: 512)
  let needed = buf.withUnsafeMutableBufferPointer { read($0) }
  if needed <= 1 {
    return ""
  }
  if needed <= buf.count {
    return String(cString: buf)
  }
  var larger = [CChar](repeating: 0, count: needed)
  _ = larger.withUnsafeMutableBufferPointer { read($0) }
  return String(cString: larger)
}

internal func lastFfiError() -> String { readLastFfi(code: false) }

internal func lastFfiErrorCode() -> String { readLastFfi(code: true) }

internal func ffiError(_ code: Int32, fallback: String) -> TendrilError {
  if code == TENDRIL_WOULD_BLOCK.rawValue {
    return .wouldBlock
  }
  if code == TENDRIL_EOF.rawValue {
    return .eof
  }
  // Both reads happen back to back on the failing thread; every other FFI call clears them.
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if let refusal = TendrilRefusal(code: stableCode) {
    return .refused(refusal)
  }
  if stableCode.hasPrefix("stream_") {
    return .stream(code: stableCode, message: msg)
  }
  return .ffi(code: code, message: msg.isEmpty ? fallback : msg)
}

/// `ffiError` for the meeting calls: a failure with a stable core code is `.meeting(code:)`.
private func meetingError(_ code: Int32, fallback: String) -> TendrilError {
  if code == TENDRIL_WOULD_BLOCK.rawValue {
    return .wouldBlock
  }
  if code == TENDRIL_EOF.rawValue {
    return .eof
  }
  // Both reads happen back to back on the failing thread; every other FFI call clears them.
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if !stableCode.isEmpty {
    return .meeting(code: stableCode)
  }
  return .ffi(code: code, message: msg.isEmpty ? fallback : msg)
}

/// `ffiError` for the pairing, enrollment and confirm calls: a failure with a stable core code
/// that is no refusal is `.pairing(code:message:)`.
private func pairingError(_ code: Int32, fallback: String) -> TendrilError {
  if code == TENDRIL_WOULD_BLOCK.rawValue {
    return .wouldBlock
  }
  if code == TENDRIL_EOF.rawValue {
    return .eof
  }
  // Both reads happen back to back on the failing thread; every other FFI call clears them.
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if let refusal = TendrilRefusal(code: stableCode) {
    return .refused(refusal)
  }
  let message = msg.isEmpty ? fallback : msg
  if !stableCode.isEmpty {
    return .pairing(code: stableCode, message: message)
  }
  return .ffi(code: code, message: message)
}

/// `ffiError` for `TendrilSession.grant`: a failure with a stable core code that is no refusal
/// is `.grant(code:message:)`.
private func grantError(_ code: Int32, fallback: String) -> TendrilError {
  // Both reads happen back to back on the failing thread; every other FFI call clears them.
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if let refusal = TendrilRefusal(code: stableCode) {
    return .refused(refusal)
  }
  let message = msg.isEmpty ? fallback : msg
  if !stableCode.isEmpty {
    return .grant(code: stableCode, message: message)
  }
  return .ffi(code: code, message: message)
}

/// `ffiError` for groups-v2 calls: preserves `.wouldBlock`, `.eof`, and `.refused`, and maps
/// any other failure with a stable core code to `.groupV2(code:message:)`.
internal func groupV2Error(_ code: Int32, fallback: String) -> TendrilError {
  if code == TENDRIL_WOULD_BLOCK.rawValue {
    return .wouldBlock
  }
  if code == TENDRIL_EOF.rawValue {
    return .eof
  }
  // Both reads happen back to back on the failing thread; every other FFI call clears them.
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if let refusal = TendrilRefusal(code: stableCode) {
    return .refused(refusal)
  }
  let message = msg.isEmpty ? fallback : msg
  if !stableCode.isEmpty {
    return .groupV2(code: stableCode, message: message)
  }
  return .ffi(code: code, message: message)
}

/// `ffiError` for share-link calls: preserves `.refused` and `.stream`, and maps any other
/// failure with a stable core code to `.share(code:message:)`.
private func shareError(_ code: Int32, fallback: String) -> TendrilError {
  let msg = lastFfiError()
  let stableCode = lastFfiErrorCode()
  if let refusal = TendrilRefusal(code: stableCode) {
    return .refused(refusal)
  }
  let message = msg.isEmpty ? fallback : msg
  if stableCode.hasPrefix("stream_") {
    return .stream(code: stableCode, message: message)
  }
  if !stableCode.isEmpty {
    return .share(code: stableCode, message: message)
  }
  return .ffi(code: code, message: message)
}

internal func takeOutCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
  guard let ptr else {
    return ""
  }
  defer { tendril_string_free(ptr) }
  return String(cString: ptr)
}

internal func withValidatedCString<R>(
  _ value: String,
  name: String,
  _ body: (UnsafePointer<CChar>) throws -> R
) throws -> R {
  guard !value.utf8.contains(0) else {
    throw TendrilError.invalidArgument("\(name) contains interior NUL byte")
  }
  return try value.withCString(body)
}

internal func withOptionalValidatedCString<R>(
  _ value: String?,
  name: String,
  _ body: (UnsafePointer<CChar>?) throws -> R
) throws -> R {
  guard let value else {
    return try body(nil)
  }
  return try withValidatedCString(value, name: name) { try body($0) }
}

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
import Security

internal final class SealedSwiftStateStore: @unchecked Sendable {
  private static let identityFile = "identity.sealed"
  private static let rosterFile = "roster.sealed"
  private static let bootstrapLockFile = ".identity.lock"
  private static let runtimeFiles = ["rt-roster.sealed", "rt-groups.sealed"]
  private static let identityAad = Data("tendril.identity.v1".utf8)
  private static let rosterAad = Data("tendril.roster.v1".utf8)

  private let lock = NSLock()
  private let dirUrl: URL
  internal let keychain: TendrilKeychainStore
  private let writeObserver: (@Sendable (String, Data) throws -> Void)?
  private let syncDirObserver: (@Sendable () throws -> Void)?
  private var pendingV2Commit = false

  init(
    dirPath: String,
    keychain: TendrilKeychainStore,
    writeObserver: (@Sendable (String, Data) throws -> Void)? = nil,
    syncDirObserver: (@Sendable () throws -> Void)? = nil
  ) throws {
    self.dirUrl = URL(fileURLWithPath: dirPath, isDirectory: true)
    self.keychain = keychain
    self.writeObserver = writeObserver
    self.syncDirObserver = syncDirObserver
    let fm = FileManager.default
    var isDir: ObjCBool = false
    if fm.fileExists(atPath: dirUrl.path, isDirectory: &isDir) {
      let attrs = try fm.attributesOfItem(atPath: dirUrl.path)
      if let fileType = attrs[.type] as? FileAttributeType, fileType == .typeSymbolicLink {
        throw TendrilError.invalidArgument("stateDir must not be a symlink")
      }
      guard isDir.boolValue else {
        throw TendrilError.invalidArgument("stateDir must be a directory")
      }
    } else {
      var createAttrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
      #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
      createAttrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
      #endif
      try fm.createDirectory(
        at: dirUrl,
        withIntermediateDirectories: true,
        attributes: createAttrs
      )
    }
    try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dirUrl.path)
    #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
    try Self.applyClassCProtection(toDirectory: dirUrl)
    #endif
    // Restoring an older runtime state file would roll back group membership and revocations,
    // so the directory never enters a backup.
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var url = dirUrl
    try url.setResourceValues(values)
  }

  #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
  internal static func applyClassCProtection(toDirectory dirUrl: URL) throws {
    let fm = FileManager.default
    try fm.setAttributes(
      [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
      ofItemAtPath: dirUrl.path
    )
    try applyClassCProtectionToExistingFiles(in: dirUrl)
  }

  internal static func applyClassCProtectionToExistingFiles(in dirUrl: URL) throws {
    let fm = FileManager.default
    let items = try fm.contentsOfDirectory(
      at: dirUrl,
      includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
      options: []
    )
    for item in items {
      let attrs = try fm.attributesOfItem(atPath: item.path)
      guard let fileType = attrs[.type] as? FileAttributeType, fileType == .typeRegular else {
        continue
      }
      try fm.setAttributes(
        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: item.path
      )
    }
  }
  #endif

  private func readSealed(
    fileName: String,
    aad: Data,
    upgradeIfNeeded: Bool = false,
    deferCommit: Bool = false
  ) throws -> (json: String?, upgradedToV2: Bool) {
    let url = dirUrl.appendingPathComponent(fileName, isDirectory: false)
    let fm = FileManager.default
    guard fm.fileExists(atPath: url.path) else {
      return (nil, false)
    }
    let attrs = try fm.attributesOfItem(atPath: url.path)
    if let fileType = attrs[.type] as? FileAttributeType, fileType == .typeSymbolicLink {
      throw TendrilError.invalidArgument("\(fileName) must not be a symlink")
    }
    let sealed = try Data(contentsOf: url)
    var plain: Data
    let upgradedToV2: Bool
    if upgradeIfNeeded && sealed.first == TendrilKeychainStore.formatVersionV1 {
      let (maybeUpgraded, didUpgrade, decodedPlain) = try keychain.beginUpgradeV1ToV2(
        sealed,
        authenticating: aad
      )
      plain = decodedPlain
      do {
        if didUpgrade {
          try writeSealedBytes(fileName: fileName, sealed: maybeUpgraded)
          if deferCommit {
            pendingV2Commit = true
          } else {
            try keychain.commitV2Custody()
            pendingV2Commit = false
          }
        }
      } catch {
        if !plain.isEmpty {
          plain.resetBytes(in: 0..<plain.count)
        }
        throw error
      }
      upgradedToV2 = didUpgrade
    } else {
      let isV2 = (sealed.first == TendrilKeychainStore.formatVersionV2)
      plain = try keychain.openStateWithoutCommit(sealed, authenticating: aad)
      if isV2 {
        if deferCommit {
          pendingV2Commit = true
        } else {
          do {
            try syncDirectory()
            try keychain.commitV2Custody()
            pendingV2Commit = false
          } catch {
            if !plain.isEmpty {
              plain.resetBytes(in: 0..<plain.count)
            }
            throw error
          }
        }
      }
      upgradedToV2 = isV2
    }
    defer { plain.resetBytes(in: 0..<plain.count) }
    guard let s = String(data: plain, encoding: .utf8) else {
      throw TendrilKeychainError.invalidData
    }
    return (s, upgradedToV2)
  }

  private func writeSealed(
    fileName: String,
    json: String,
    aad: Data,
    deferCommit: Bool = false
  ) throws {
    var plain = Data(json.utf8)
    let sealed = try {
      defer { plain.resetBytes(in: 0..<plain.count) }
      return try keychain.sealStateWithoutCommit(plain, authenticating: aad)
    }()
    try writeSealedBytes(fileName: fileName, sealed: sealed)
    if sealed.first == TendrilKeychainStore.formatVersionV2 {
      if deferCommit {
        pendingV2Commit = true
      } else {
        try keychain.commitV2Custody()
        pendingV2Commit = false
      }
    }
  }

  private func syncDirectory() throws {
    try syncDirObserver?()
    #if canImport(Darwin)
    let fd = Darwin.open(dirUrl.path, O_RDONLY | O_CLOEXEC)
    guard fd >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    defer { _ = Darwin.close(fd) }
    if Darwin.fcntl(fd, F_FULLFSYNC) != 0 {
      let syncErr = errno
      if syncErr == ENOTSUP || syncErr == EINVAL || syncErr == ENOTTY {
        guard Darwin.fsync(fd) == 0 else {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
      } else {
        throw POSIXError(POSIXErrorCode(rawValue: syncErr) ?? .EIO)
      }
    }
    #endif
  }

  private func writeSealedBytes(fileName: String, sealed: Data) throws {
    try writeObserver?(fileName, sealed)
    let target = dirUrl.appendingPathComponent(fileName, isDirectory: false)
    let tmp = dirUrl.appendingPathComponent(".\(fileName).\(UUID().uuidString).tmp")
    let fm = FileManager.default
    do {
      var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
      #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
      attrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
      #endif
      guard fm.createFile(atPath: tmp.path, contents: sealed, attributes: attrs) else {
        throw TendrilKeychainError.invalidData
      }
      let handle = try FileHandle(forWritingTo: tmp)
      defer { try? handle.close() }
      try handle.synchronize()
      if fm.fileExists(atPath: target.path) {
        _ = try fm.replaceItemAt(target, withItemAt: tmp)
      } else {
        try fm.moveItem(at: tmp, to: target)
      }
      #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
      try fm.setAttributes(
        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: target.path
      )
      #endif
      try syncDirectory()
    } catch {
      try? fm.removeItem(at: tmp)
      throw error
    }
  }

  func loadIdentityJson(deferCommit: Bool = false) throws -> String? {
    lock.lock()
    defer { lock.unlock() }
    let shouldDefer = deferCommit || legacyRosterNeedsMigration()
    return try readSealed(
      fileName: Self.identityFile,
      aad: Self.identityAad,
      upgradeIfNeeded: true,
      deferCommit: shouldDefer
    ).json
  }

  func saveIdentityJson(_ json: String, deferCommit: Bool = false) throws {
    lock.lock()
    defer { lock.unlock() }
    let shouldDefer = deferCommit || legacyRosterNeedsMigration()
    try writeSealed(
      fileName: Self.identityFile,
      json: json,
      aad: Self.identityAad,
      deferCommit: shouldDefer
    )
  }

  /// Reads the pre-runtime binding roster, kept only to seed a directory once.
  func loadRosterJson(upgradeIfNeeded: Bool = false, deferCommit: Bool = false) throws -> String? {
    lock.lock()
    defer { lock.unlock() }
    return try readSealed(
      fileName: Self.rosterFile,
      aad: Self.rosterAad,
      upgradeIfNeeded: upgradeIfNeeded,
      deferCommit: deferCommit
    ).json
  }

  func commitV2CustodyIfNeeded() throws {
    lock.lock()
    defer { lock.unlock() }
    let identityUrl = dirUrl.appendingPathComponent(Self.identityFile, isDirectory: false)
    let identityExists = FileManager.default.fileExists(atPath: identityUrl.path)
    let identityIsV2: Bool
    if identityExists {
      let attrs = try FileManager.default.attributesOfItem(atPath: identityUrl.path)
      if let fileType = attrs[.type] as? FileAttributeType, fileType == .typeSymbolicLink {
        throw TendrilError.invalidArgument("\(Self.identityFile) must not be a symlink")
      }
      identityIsV2 = (try Data(contentsOf: identityUrl).first) == TendrilKeychainStore.formatVersionV2
    } else {
      identityIsV2 = false
    }
    if identityIsV2 || (pendingV2Commit && !identityExists) {
      try syncDirectory()
      try keychain.commitV2Custody()
      pendingV2Commit = false
    } else if identityExists && !identityIsV2 {
      pendingV2Commit = false
    }
  }

  func hasIdentityFile() -> Bool {
    FileManager.default.fileExists(
      atPath: dirUrl.appendingPathComponent(Self.identityFile, isDirectory: false).path
    )
  }

  /// Whether the legacy roster still needs migrating: it exists and the runtime has no state.
  func legacyRosterNeedsMigration() -> Bool {
    let fm = FileManager.default
    let path = { (name: String) in self.dirUrl.appendingPathComponent(name, isDirectory: false).path }
    return fm.fileExists(atPath: path(Self.rosterFile))
      && !Self.runtimeFiles.contains { fm.fileExists(atPath: path($0)) }
  }

  /// Deletes the pre-runtime binding roster, if any, without reading it. A concurrent delete is
  /// not an error.
  func deleteLegacyRoster() throws {
    lock.lock()
    defer { lock.unlock() }
    let path = dirUrl.appendingPathComponent(Self.rosterFile, isDirectory: false).path
    if Darwin.unlink(path) == 0 {
      try syncDirectory()
    } else if errno != ENOENT {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
  }

  /// Runs `body` holding an exclusive `flock` on `.identity.lock`, which serializes identity
  /// bootstrap across threads (each call opens its own descriptor) and processes.
  func withBootstrapLock<T>(_ body: () throws -> T) throws -> T {
    let path = dirUrl.appendingPathComponent(Self.bootstrapLockFile, isDirectory: false).path
    let fd = Darwin.open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    defer { _ = Darwin.close(fd) }
    while flock(fd, LOCK_EX) != 0 {
      guard errno == EINTR else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
    }
    do {
      let result = try body()
      #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
      try Self.applyClassCProtectionToExistingFiles(in: dirUrl)
      #endif
      return result
    } catch {
      #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
      try? Self.applyClassCProtectionToExistingFiles(in: dirUrl)
      #endif
      throw error
    }
  }
}
#endif

/// Settings of `TendrilEndpoint.openMeeting`. The defaults sign with the endpoint identity and
/// issue a code that lives 900 s.
public struct TendrilMeetingOptions: Sendable, Equatable {
  /// The relay host to bind the meeting to; `nil` takes the host of the relay URL.
  public var expectedHost: String?
  /// Code lifetime in seconds, 1 to 900; `nil` means 900.
  public var ttlSecs: UInt64?
  /// A dedicated 32-byte Ed25519 issuer seed for a relay that allowlists a key other than the
  /// endpoint's. `nil` signs with the endpoint identity. The binding wipes the `Data` it builds
  /// from the seed, but Swift `String` copies of it (the base64 form and the options JSON) cannot
  /// be wiped, so the seed outlives the call in memory.
  public var issuerSeed: Data?
  /// Refuses a relay that admits `register` without a ticket.
  public var requireRelayAdmission: Bool

  public init(
    expectedHost: String? = nil,
    ttlSecs: UInt64? = nil,
    issuerSeed: Data? = nil,
    requireRelayAdmission: Bool = false
  ) {
    self.expectedHost = expectedHost
    self.ttlSecs = ttlSecs
    self.issuerSeed = issuerSeed
    self.requireRelayAdmission = requireRelayAdmission
  }
}

/// How the relay admitted the registrations of a meeting.
public enum TendrilMeetingAdmission: String, Sendable, Equatable, Decodable {
  /// Every registration presented a ticket.
  case ticket
  /// At least one registration was admitted without a ticket.
  case open
}

/// A meeting whose every epoch is registered and whose code is ready to show.
public struct TendrilMeeting: Sendable, Equatable, Decodable {
  public let meetingId: String
  public let code: String
  public let issuedAt: UInt64
  public let expiresAt: UInt64
  public let epochs: [UInt64]
  public let admission: TendrilMeetingAdmission
}

/// An event of a meeting from `TendrilEndpoint.waitMeeting`. `failed` and `expired` end the
/// meeting.
public enum TendrilMeetingEvent: Sendable, Equatable {
  /// A client paired and is recorded `pending`. Confirm it with `confirmPeer(peerId:sas:)`: the
  /// SAS is required.
  case paired(peerId: String, sas: String)
  /// The meeting failed: `relay_unsupported`, `quota_exhausted`, `relay_full`, `relay_error`,
  /// `admission_required`, `displaced`, `decoy_cap` or `code_spent`.
  case failed(reason: String)
  case expired
}

/// Settings of `TendrilEndpoint.pairMeeting`.
public struct TendrilMeetingPairOptions: Sendable, Equatable {
  /// The relay host to verify and salt with; `nil` takes the host of the relay URL.
  public var expectedHost: String?
  /// The labels of this device on the host; `nil` uses `ffi-device` and `ffi`.
  public var name: String?
  public var kind: String?

  public init(expectedHost: String? = nil, name: String? = nil, kind: String? = nil) {
    self.expectedHost = expectedHost
    self.name = name
    self.kind = kind
  }
}

/// The host a meeting pairing recorded.
public struct TendrilMeetingPairResult: Sendable, Equatable, Decodable {
  public enum State: String, Sendable, Equatable, Decodable {
    /// A new host claim. It needs the SAS to confirm.
    case pending
    /// A host that was already confirmed under the same keys.
    case active
  }

  public let hostId: String
  public let hostDeviceId: String
  public let sas: String
  public let state: State
}

private func encodeMeetingOptionsJson(_ options: TendrilMeetingOptions) throws -> String {
  var raw: [String: Any] = [:]
  if let host = options.expectedHost, !host.isEmpty {
    raw["expected_host"] = host
  }
  if let ttl = options.ttlSecs {
    raw["ttl_secs"] = ttl
  }
  if let seed = options.issuerSeed {
    guard seed.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte issuerSeed")
    }
    raw["issuer_seed_b64"] = seed.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
  if options.requireRelayAdmission {
    raw["require_relay_admission"] = true
  }
  // Best effort: the options JSON carries the issuer seed, so zero the intermediate `Data`. The
  // base64 `String`, the `raw` dictionary and the returned `String` are immutable Swift values
  // that cannot be wiped and stay in memory until the allocator reuses them.
  var data = try JSONSerialization.data(withJSONObject: raw, options: [.sortedKeys])
  defer { data.resetBytes(in: 0..<data.count) }
  return String(decoding: data, as: UTF8.self)
}

private func encodeMeetingPairOptionsJson(_ options: TendrilMeetingPairOptions) throws -> String {
  var raw: [String: Any] = [:]
  if let host = options.expectedHost, !host.isEmpty {
    raw["expected_host"] = host
  }
  if let name = options.name, !name.isEmpty {
    raw["name"] = name
  }
  if let kind = options.kind, !kind.isEmpty {
    raw["kind"] = kind
  }
  let data = try JSONSerialization.data(withJSONObject: raw, options: [.sortedKeys])
  return String(decoding: data, as: UTF8.self)
}

private struct MeetingEventPayload: Decodable {
  let event: String
  let peerId: String?
  let sas: String?
  let reason: String?
}

private func decodeMeetingJson<T: Decodable>(_ json: String, as type: T.Type) throws -> T {
  let decoder = JSONDecoder()
  decoder.keyDecodingStrategy = .convertFromSnakeCase
  do {
    return try decoder.decode(T.self, from: Data(json.utf8))
  } catch {
    throw TendrilError.ffi(code: TENDRIL_ERR_INTERNAL.rawValue, message: "unexpected meeting result")
  }
}

public enum TendrilCrypto {
  /// The 32-byte mailbox public key of a meeting epoch for a typed `code` and a bare `relayHost`
  /// (not a URL). It is a diagnostic and vector helper: it runs one 19 MiB Argon2id pass, so it
  /// blocks for about 50 to 150 ms. Only the public key leaves the core.
  public static func meetingMailboxPub(code: String, relayHost: String, epoch: UInt64) throws -> Data {
    try meetingMailboxPub(code: code, relay: relayHost, relayName: "relayHost", epoch: epoch, forUrl: false)
  }

  /// `meetingMailboxPub` for a `ws://` or `wss://` relay URL, whose host is canonicalized as the
  /// core reads it.
  public static func meetingMailboxPub(code: String, relayUrl: String, epoch: UInt64) throws -> Data {
    try meetingMailboxPub(code: code, relay: relayUrl, relayName: "relayUrl", epoch: epoch, forUrl: true)
  }

  private static func meetingMailboxPub(
    code: String,
    relay: String,
    relayName: String,
    epoch: UInt64,
    forUrl: Bool
  ) throws -> Data {
    var out = [UInt8](repeating: 0, count: 32)
    let rc = try withValidatedCString(code, name: "code") { cCode in
      try withValidatedCString(relay, name: relayName) { cRelay in
        out.withUnsafeMutableBufferPointer { buf in
          forUrl
            ? tendril_meeting_mailbox_pub_for_url(cCode, cRelay, epoch, buf.baseAddress)
            : tendril_meeting_mailbox_pub(cCode, cRelay, epoch, buf.baseAddress)
        }
      }
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw meetingError(rc, fallback: "tendril_meeting_mailbox_pub failed")
    }
    return Data(out)
  }

  public static func deviceId(staticPub: Data) throws -> String {
    guard staticPub.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte staticPub")
    }
    var out: UnsafeMutablePointer<CChar>?
    let rc = staticPub.withUnsafeBytes { raw in
      tendril_device_id(raw.bindMemory(to: UInt8.self).baseAddress, &out)
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_device_id failed")
    }
    return takeOutCString(out)
  }

  public static func fingerprintHost(staticPub: Data) throws -> String {
    guard staticPub.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte staticPub")
    }
    var out: UnsafeMutablePointer<CChar>?
    let rc = staticPub.withUnsafeBytes { raw in
      tendril_fingerprint_host(raw.bindMemory(to: UInt8.self).baseAddress, &out)
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_fingerprint_host failed")
    }
    return takeOutCString(out)
  }

  public static func fingerprintDevice(staticPub: Data) throws -> String {
    guard staticPub.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte staticPub")
    }
    var out: UnsafeMutablePointer<CChar>?
    let rc = staticPub.withUnsafeBytes { raw in
      tendril_fingerprint_device(raw.bindMemory(to: UInt8.self).baseAddress, &out)
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_fingerprint_device failed")
    }
    return takeOutCString(out)
  }

  public static func pairingSas(handshakeHash: Data) throws -> String {
    guard handshakeHash.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte handshakeHash")
    }
    var out: UnsafeMutablePointer<CChar>?
    let rc = handshakeHash.withUnsafeBytes { raw in
      tendril_pairing_sas(raw.bindMemory(to: UInt8.self).baseAddress, &out)
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_pairing_sas failed")
    }
    return takeOutCString(out)
  }

  public static func computeCodeMac(code: String, handshakeHash: Data) throws -> Data {
    guard handshakeHash.count == 32 else {
      throw TendrilError.invalidArgument("expected 32-byte handshakeHash")
    }
    var mac = Data(count: 32)
    let rc = try withValidatedCString(code, name: "code") { cCode in
      handshakeHash.withUnsafeBytes { hhRaw in
        mac.withUnsafeMutableBytes { macRaw in
          tendril_compute_code_mac(
            cCode,
            hhRaw.bindMemory(to: UInt8.self).baseAddress,
            macRaw.bindMemory(to: UInt8.self).baseAddress
          )
        }
      }
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_compute_code_mac failed")
    }
    return mac
  }

  public static func verifyRotationChainJson(
    pinnedSigningB64: String,
    pinnedStaticB64: String,
    pinnedSeq: UInt64,
    chainJson: String,
    curStaticB64: String,
    curSigningB64: String
  ) throws -> UInt64 {
    var finalSeq: UInt64 = 0
    let rc = try withValidatedCString(pinnedSigningB64, name: "pinnedSigningB64") { cPsig in
      try withValidatedCString(pinnedStaticB64, name: "pinnedStaticB64") { cPstat in
        try withValidatedCString(chainJson, name: "chainJson") { cChain in
          try withValidatedCString(curStaticB64, name: "curStaticB64") { cCstat in
            try withValidatedCString(curSigningB64, name: "curSigningB64") { cCsig in
              tendril_verify_rotation_chain_json(
                cPsig, cPstat, pinnedSeq, cChain, cCstat, cCsig, &finalSeq
              )
            }
          }
        }
      }
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_verify_rotation_chain_json failed")
    }
    return finalSeq
  }

  public static func verifyGrantJson(
    grantJson: String,
    issuerKeysJson: String,
    expectedSubject: String,
    expectedRootIssuer: String,
    requestedCap: String,
    nowUnix: UInt64,
    crlJson: String? = nil
  ) throws -> Bool {
    var allowed: UInt8 = 0
    let rc: Int32 = try withValidatedCString(grantJson, name: "grantJson") { cGrant in
      try withValidatedCString(issuerKeysJson, name: "issuerKeysJson") { cKeys in
        try withValidatedCString(expectedSubject, name: "expectedSubject") { cSubj in
          try withValidatedCString(expectedRootIssuer, name: "expectedRootIssuer") { cRoot in
            try withValidatedCString(requestedCap, name: "requestedCap") { cCap in
              try withOptionalValidatedCString(crlJson, name: "crlJson") { cCrl in
                tendril_verify_grant_json(
                  cGrant, cKeys, cSubj, cRoot, cCap, nowUnix, cCrl, &allowed
                )
              }
            }
          }
        }
      }
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_verify_grant_json failed")
    }
    return allowed == 1
  }

  public static func verifyWakeTag(
    secret: Data,
    tagB64: String,
    nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
  ) throws -> Bool {
    guard secret.count == Int(TENDRIL_KEY_LEN) else {
      throw TendrilError.invalidArgument("expected \(TENDRIL_KEY_LEN)-byte wake secret")
    }
    var matched: UInt8 = 0
    let rc: Int32 = try withValidatedCString(tagB64, name: "tagB64") { cTag in
      secret.withUnsafeBytes { raw in
        tendril_verify_wake_tag(
          raw.bindMemory(to: UInt8.self).baseAddress,
          cTag,
          nowUnixSecs,
          &matched
        )
      }
    }
    guard rc == TENDRIL_OK.rawValue else {
      throw ffiError(rc, fallback: "tendril_verify_wake_tag failed")
    }
    return matched == 1
  }
}

/// A Tendril endpoint. With a `stateDir`, the identity is sealed by the Keychain in
/// `identity.sealed` and the runtime persists roster and group state itself in `rt-roster.sealed`
/// and `rt-groups.sealed`, sealed under a key derived from that identity.
public final class TendrilEndpoint: @unchecked Sendable {
  private let cond = NSCondition()
  private var handle: OpaquePointer?
  private var activeCalls: Int = 0
  private var closing: Bool = false
  internal let hasSealedStore: Bool
  internal let isExtensionProfile: Bool
  /// Guards `pathMonitor`, `pathRefreshes` and `monitorClosed`. A monitor is swapped in or out
  /// with this lock held, and `start()` and `cancel()` run outside it. `close()` sets
  /// `monitorClosed` under it, so no monitor survives a close, and a monitor that was cancelled
  /// before it started refuses to start.
  private let monitorLock = NSLock()
  private var pathMonitor: TendrilPathMonitor?
  private var pathRefreshes = 0
  private var monitorClosed = false
  /// Last full transport configuration sent, as top-level JSON values. The C ABI replaces the
  /// whole configuration per call, so `configureRoutes` and `configureP2p` merge into this cache. Held across the
  /// FFI call to serialize configuration. The cache holds relay tickets and secrets, so
  /// `close()` clears it; Swift cannot zeroize the freed strings, so they linger until reused.
  private let configLock = NSLock()
  private var transportConfig: [String: Any] = [:]

  #if canImport(CryptoKit) && canImport(Security)
  public init(
    stateDir: String? = nil,
    hostId: String? = nil,
    keychainStore: TendrilKeychainStore? = nil,
    options: TendrilEndpointOptions = TendrilEndpointOptions()
  ) throws {
    self.isExtensionProfile = options.runtimeProfile == .extension
    if let stateDir, !stateDir.isEmpty {
      self.hasSealedStore = true
      let store = try SealedSwiftStateStore(
        dirPath: stateDir,
        keychain: keychainStore ?? TendrilKeychainStore()
      )
      self.handle = try withExpiringStateActivity {
        try store.withBootstrapLock {
          try Self.openSealed(store, stateDir: stateDir, hostId: hostId, options: options)
        }
      }
    } else {
      if options.runtimeProfile != .default || options.clientOnly || options.mldsaSigner != nil {
        throw TendrilError.invalidArgument("TendrilEndpointOptions require a non-empty stateDir")
      }
      self.hasSealedStore = false
      let raw = try withOptionalValidatedCString(hostId, name: "hostId") { cHost in
        tendril_endpoint_new_from_state(nil, nil, cHost)
      }
      guard let raw else {
        throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_endpoint_new_from_state failed")
      }
      self.handle = raw
      if let powerProfile = options.powerProfile {
        do {
          try configurePower(powerProfile: powerProfile)
        } catch {
          close()
          throw error
        }
      }
    }
  }
  #else
  public init(
    stateDir: String? = nil,
    hostId: String? = nil,
    options: TendrilEndpointOptions = TendrilEndpointOptions()
  ) throws {
    self.isExtensionProfile = options.runtimeProfile == .extension
    if options.runtimeProfile != .default || options.clientOnly || options.mldsaSigner != nil {
      guard let stateDir, !stateDir.isEmpty else {
        throw TendrilError.invalidArgument("TendrilEndpointOptions require a non-empty stateDir")
      }
      self.hasSealedStore = true
      let optionsJson = try encodeSealedEndpointOptionsJson(options)
      self.handle = try Self.newSealedWithOptions(
        stateDir, nil, nil, hostId, optionsJson, options.mldsaSigner
      )
    } else {
      self.hasSealedStore = (stateDir != nil && !stateDir!.isEmpty)
      let raw = try withOptionalValidatedCString(stateDir, name: "stateDir") { cd in
        try withOptionalValidatedCString(hostId, name: "hostId") { ch in
          tendril_endpoint_new(cd, ch)
        }
      }
      guard let raw else {
        throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_endpoint_new failed")
      }
      self.handle = raw
      if let powerProfile = options.powerProfile {
        do {
          try configurePower(powerProfile: powerProfile)
        } catch {
          close()
          throw error
        }
      }
    }
  }
  #endif

  private static func newSealedWithOptions(
    _ stateDir: String,
    _ identityJson: String?,
    _ rosterJson: String?,
    _ hostId: String?,
    _ optionsJson: String?,
    _ mldsaSigner: (any TendrilMlDsa65Provider)?
  ) throws -> OpaquePointer {
    let raw: OpaquePointer? = try withValidatedCString(stateDir, name: "stateDir") { cDir in
      try withOptionalValidatedCString(identityJson, name: "identityJson") { cId in
        try withOptionalValidatedCString(rosterJson, name: "rosterJson") { cRoster in
          try withOptionalValidatedCString(hostId, name: "hostId") { cHost in
            try withOptionalValidatedCString(optionsJson, name: "optionsJson") { cOpts in
              guard let mldsaSigner else {
                return tendril_endpoint_new_sealed_with_options(
                  cDir, cId, cRoster, cHost, cOpts, nil
                )
              }
              let bridge = CTendrilMlDsa65Bridge(provider: mldsaSigner)
              return try bridge.withCSigner { cSignerPtr, markTransferred -> OpaquePointer? in
                markTransferred()
                return tendril_endpoint_new_sealed_with_options(
                  cDir, cId, cRoster, cHost, cOpts, cSignerPtr
                )
              }
            }
          }
        }
      }
    }
    guard let raw else {
      throw ffiError(
        TENDRIL_ERR_INTERNAL.rawValue,
        fallback: "tendril_endpoint_new_sealed_with_options failed"
      )
    }
    return raw
  }

  #if canImport(CryptoKit) && canImport(Security)
  private static func resolveHardwareMlDsa65Signer(
    forExistingIdentity identity: String?,
    keychain: TendrilKeychainStore,
    options: TendrilEndpointOptions
  ) throws -> (any TendrilMlDsa65Provider)? {
    if let explicit = options.mldsaSigner {
      return explicit
    }
    if let identity {
      let parsed = try? JSONSerialization.jsonObject(with: Data(identity.utf8)) as? [String: Any]
      let version = (parsed?["version"] as? NSNumber)?.intValue
      guard version == 2 else {
        return nil
      }
      #if compiler(>=6.2)
      if #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *),
        keychain.allowsHardwareMlDsaCustody
      {
        return try SecureEnclaveMlDsa65Provider.loadExisting(configuration: keychain.configuration)
      }
      #endif
      return nil
    }
    guard options.useHardwareMlDsaIfAvailable, keychain.allowsHardwareMlDsaCustody else {
      return nil
    }
    #if compiler(>=6.2)
    if #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *),
      SecureEnclave.isAvailable
    {
      do {
        return try SecureEnclaveMlDsa65Provider(configuration: keychain.configuration)
      } catch {
        if keychain.configuration.custody == .secureEnclaveRequired
          || keychain.configuration.accessGroup != nil
          || !TendrilKeychainStore.isFallbackEntitlementOrAvailabilityError(error)
        {
          throw error
        }
        return nil
      }
    }
    #endif
    return nil
  }

  /// Saves a generated identity before any runtime state exists under it, then opens with it.
  /// The reopen syncs the directory, so `identity.sealed` is durable before the first runtime
  /// write, and seeds the runtime roster from a legacy `roster.sealed` only when needed.
  private static func openSealed(
    _ store: SealedSwiftStateStore,
    stateDir: String,
    hostId: String?,
    options: TendrilEndpointOptions
  ) throws -> OpaquePointer {
    let optionsJson = try encodeSealedEndpointOptionsJson(options)
    // Upgrade/read legacy roster.sealed and identity.sealed unconditionally with deferred v2
    // commitment so .sep-v2-committed persists only after writeSealedBytes directory sync,
    // runtime storage initialization, and legacy roster unlink+sync all succeed. If
    // identity.sealed is missing, an orphaned roster.sealed cannot belong to a freshly
    // generated identity and is discarded unread by deleteLegacyRoster() without seeding.
    let needsLegacyRoster = store.hasIdentityFile() && store.legacyRosterNeedsMigration()
    let seed: String? = needsLegacyRoster
      ? try store.loadRosterJson(upgradeIfNeeded: true, deferCommit: true)
      : nil
    var identity = try store.loadIdentityJson(deferCommit: true)
    let mldsaSigner = try resolveHardwareMlDsa65Signer(
      forExistingIdentity: identity,
      keychain: store.keychain,
      options: options
    )
    if identity == nil {
      let fresh = try newSealedWithOptions(
        stateDir, nil, nil, hostId, optionsJson, mldsaSigner
      )
      defer { tendril_endpoint_free(fresh) }
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_endpoint_export_identity_json(fresh, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_export_identity_json failed")
      }
      let generated = takeOutCString(out)
      try store.saveIdentityJson(generated, deferCommit: true)
      identity = generated
    }
    let raw = try newSealedWithOptions(
      stateDir, identity, seed, hostId, optionsJson, mldsaSigner
    )
    do {
      try store.deleteLegacyRoster()
      try store.commitV2CustodyIfNeeded()
    } catch {
      tendril_endpoint_free(raw)
      throw error
    }
    return raw
  }
  #endif

  internal func withExpiringStateActivityIfNeeded<T>(
    allowExpireClose: Bool = false,
    _ body: @escaping @Sendable () throws -> T
  ) throws -> T {
    try withExpiringActivityGuard(
      active: hasSealedStore && (!allowExpireClose || isExtensionProfile),
      allowExpireClose: allowExpireClose && isExtensionProfile,
      onAsyncClose: { [weak self] in self?.close() },
      body
    )
  }

  deinit {
    close()
  }

  public func close() {
    closePathMonitoring()
    configLock.lock()
    transportConfig = [:]
    configLock.unlock()
    cond.lock()
    guard let h = handle else {
      cond.unlock()
      return
    }
    let firstCloser = !closing
    closing = true
    if firstCloser {
      activeCalls += 1
    }
    cond.unlock()

    if firstCloser {
      _ = tendril_endpoint_close(h)
      cond.lock()
      activeCalls -= 1
      cond.broadcast()
    } else {
      cond.lock()
    }

    while activeCalls > 0 {
      cond.wait()
    }
    if let toFree = handle {
      handle = nil
      cond.unlock()
      tendril_endpoint_free(toFree)
    } else {
      cond.unlock()
    }
  }

  internal func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
    cond.lock()
    guard !closing, let h = handle else {
      cond.unlock()
      throw TendrilError.closed
    }
    activeCalls += 1
    cond.unlock()
    defer {
      cond.lock()
      activeCalls -= 1
      if activeCalls == 0 {
        cond.broadcast()
      }
      cond.unlock()
    }
    return try body(h)
  }

  public func infoJson() throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_endpoint_info_json(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_info_json failed")
      }
      return takeOutCString(out)
    }
  }

  public func serveDirect(listenAddr: String = "127.0.0.1:0") throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withValidatedCString(listenAddr, name: "listenAddr") { cAddr in
        tendril_endpoint_serve_direct(h, cAddr, &out)
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_serve_direct failed")
      }
      return takeOutCString(out)
    }
  }

  public func serveRelay(relayUrl: String, expectedHost: String? = nil) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withValidatedCString(relayUrl, name: "relayUrl") { cUrl in
        try withOptionalValidatedCString(expectedHost, name: "expectedHost") { cHost in
          tendril_endpoint_serve_relay(h, cUrl, cHost, &out)
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_serve_relay failed")
      }
      return takeOutCString(out)
    }
  }

  /// Replaces the whole transport configuration. `configureRoutes` and `configureP2p` merge into
  /// the last one sent.
  public func configureTransportsJSON(_ transportConfigJson: String) throws {
    configLock.lock()
    defer { configLock.unlock() }
    try configureTransportsLocked(transportConfigJson)
  }

  /// Sends `transportConfigJson` and caches it on success. `configLock` must be held.
  private func configureTransportsLocked(_ transportConfigJson: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(transportConfigJson, name: "transportConfigJson") { cCfg in
          tendril_endpoint_configure_transports_json(h, cCfg)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_configure_transports_json failed")
        }
      }
    }
    let parsed = try? JSONSerialization.jsonObject(with: Data(transportConfigJson.utf8))
    transportConfig = parsed as? [String: Any] ?? [:]
  }

  public func mintRelayTicket(
    relayHost: String,
    role: String? = nil,
    targetPubOrWildcard: String? = nil,
    ttlSecs: UInt64 = 300
  ) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withValidatedCString(relayHost, name: "relayHost") { cHost in
        try withOptionalValidatedCString(role, name: "role") { cRole in
          try withOptionalValidatedCString(targetPubOrWildcard, name: "targetPubOrWildcard") { cTarget in
            tendril_endpoint_mint_relay_ticket(h, cHost, cRole, cTarget, ttlSecs, &out)
          }
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_mint_relay_ticket failed")
      }
      return takeOutCString(out)
    }
  }

  /// Registers blinded `/v2/relay` epoch mailboxes for `peerIdOpt` (active, non-CRL-revoked
  /// peers only), or starts the dynamic roster supervisor for eligible `Active` and `Pending`
  /// peers when `nil` (0-peer startup succeeds after validating `relayUrl` and `expectedHost`).
  public func serveRelayV2(
    relayUrl: String,
    expectedHost: String? = nil,
    peerIdOpt: String? = nil
  ) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withValidatedCString(relayUrl, name: "relayUrl") { cUrl in
        try withOptionalValidatedCString(expectedHost, name: "expectedHost") { cHost in
          try withOptionalValidatedCString(peerIdOpt, name: "peerIdOpt") { cPeer in
            tendril_endpoint_serve_relay_v2(h, cUrl, cHost, cPeer, &out)
          }
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_serve_relay_v2 failed")
      }
      return takeOutCString(out)
    }
  }

  public func serveP2p(relayMode: String? = nil) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withOptionalValidatedCString(relayMode, name: "relayMode") { cMode in
        tendril_endpoint_serve_p2p(h, cMode, &out)
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_serve_p2p failed")
      }
      return takeOutCString(out)
    }
  }

  public func serveP2pV2(relayMode: String? = nil, peerId: String? = nil) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withOptionalValidatedCString(relayMode, name: "relayMode") { cMode in
        try withOptionalValidatedCString(peerId, name: "peerId") { cPeer in
          tendril_endpoint_serve_p2p_v2(h, cMode, cPeer, &out)
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_serve_p2p_v2 failed")
      }
      return takeOutCString(out)
    }
  }

  public func issueCode(kind: String = "remote") throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(kind, name: "kind") { cKind in
          tendril_endpoint_issue_code(h, cKind, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_issue_code failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func pairInitiate(
    endpoint: String,
    relayHost: String? = nil,
    code: String,
    deviceName: String,
    deviceKind: String = "ios"
  ) throws -> String {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(endpoint, name: "endpoint") { cEp in
          try withOptionalValidatedCString(relayHost, name: "relayHost") { cRh in
            try withValidatedCString(code, name: "code") { cCode in
              try withValidatedCString(deviceName, name: "deviceName") { cName in
                try withValidatedCString(deviceKind, name: "deviceKind") { cKind in
                  tendril_endpoint_pair_initiate(h, cEp, cRh, cCode, cName, cKind, &out)
                }
              }
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_pair_initiate failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Waits up to `timeoutMs` for a pairing that succeeds and throws `.wouldBlock` when the time
  /// is used up. A bad attempt (wrong code, bad frame, hang-up) does not end the call. Use one
  /// long call: with several at once, any of them may take the result. After
  /// `.pairing(code: "storage", message:)` the pairing may exist: read `peers()`. The code is
  /// `pairing_code_burned` once failed guesses left no live code.
  public func pairAccept(timeoutMs: UInt64) throws -> String {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_endpoint_pair_accept(h, timeoutMs, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_pair_accept failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func pairV2Initiate(
    endpoint: String,
    relayHost: String? = nil,
    code: String,
    deviceName: String,
    deviceKind: String = "ios",
    pinnedHostJson: String? = nil
  ) throws -> String {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(endpoint, name: "endpoint") { cEp in
          try withOptionalValidatedCString(relayHost, name: "relayHost") { cRh in
            try withValidatedCString(code, name: "code") { cCode in
              try withValidatedCString(deviceName, name: "deviceName") { cName in
                try withValidatedCString(deviceKind, name: "deviceKind") { cKind in
                  try withOptionalValidatedCString(pinnedHostJson, name: "pinnedHostJson") { cPinned in
                    tendril_endpoint_pair_v2_initiate(h, cEp, cRh, cCode, cName, cKind, cPinned, &out)
                  }
                }
              }
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_pair_v2_initiate failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// `pairAccept` for Wire v2 PAKE pairing: make one long call. A wrong guess burns no code, so
  /// it never fails with `pairing_code_burned`.
  public func pairV2Accept(timeoutMs: UInt64) throws -> String {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_endpoint_pair_v2_accept(h, timeoutMs, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_pair_v2_accept failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Issues a typed meeting code and registers its mailboxes on the relay at `relayUrl`. It
  /// blocks until the relay admitted every registration, so call it off the main thread. Failures
  /// throw `TendrilError.meeting(code:)`.
  public func openMeeting(relayUrl: String, options: TendrilMeetingOptions? = nil) throws -> TendrilMeeting {
    let optionsJson = try options.map { try encodeMeetingOptionsJson($0) }
    let json: String = try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(relayUrl, name: "relayUrl") { cRelay in
          try withOptionalValidatedCString(optionsJson, name: "options") { cOptions in
            tendril_endpoint_meeting_open(h, cRelay, cOptions, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw meetingError(rc, fallback: "tendril_endpoint_meeting_open failed")
        }
        return takeOutCString(out)
      }
    }
    return try decodeMeetingJson(json, as: TendrilMeeting.self)
  }

  /// Waits up to `timeoutMs` for the next event of a meeting and throws `.wouldBlock` when none
  /// arrives. A `failed` or `expired` event ends the meeting, and later calls throw
  /// `.meeting(code: "meeting_not_found")`.
  public func waitMeeting(_ meeting: TendrilMeeting, timeoutMs: UInt64) throws -> TendrilMeetingEvent {
    try waitMeeting(id: meeting.meetingId, timeoutMs: timeoutMs)
  }

  public func waitMeeting(id: String, timeoutMs: UInt64) throws -> TendrilMeetingEvent {
    let json: String = try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(id, name: "meetingId") { cId in
          tendril_endpoint_meeting_wait(h, cId, timeoutMs, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw meetingError(rc, fallback: "tendril_endpoint_meeting_wait failed")
        }
        return takeOutCString(out)
      }
    }
    let payload = try decodeMeetingJson(json, as: MeetingEventPayload.self)
    switch payload.event {
    case "paired":
      return .paired(peerId: payload.peerId ?? "", sas: payload.sas ?? "")
    case "failed":
      return .failed(reason: payload.reason ?? "")
    case "expired":
      return .expired
    default:
      throw TendrilError.ffi(code: TENDRIL_ERR_INTERNAL.rawValue, message: "unexpected meeting event")
    }
  }

  /// Releases a meeting and burns an unused code. An unknown or ended meeting is a no-op.
  public func closeMeeting(_ meeting: TendrilMeeting) throws {
    try closeMeeting(id: meeting.meetingId)
  }

  public func closeMeeting(id: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(id, name: "meetingId") { cId in
          tendril_endpoint_meeting_close(h, cId)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw meetingError(rc, fallback: "tendril_endpoint_meeting_close failed")
        }
      }
    }
  }

  /// Pairs with the host of a typed meeting `code` over the relay at `relayUrl`. It blocks until
  /// the pairing completes or fails, so call it off the main thread. The host is recorded
  /// unconfirmed: confirm it with `confirmPeer(peerId:sas:)` and the SAS.
  public func pairMeeting(
    relayUrl: String,
    code: String,
    options: TendrilMeetingPairOptions? = nil
  ) throws -> TendrilMeetingPairResult {
    let optionsJson = try options.map { try encodeMeetingPairOptionsJson($0) }
    let json: String = try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(relayUrl, name: "relayUrl") { cRelay in
          try withValidatedCString(code, name: "code") { cCode in
            try withOptionalValidatedCString(optionsJson, name: "options") { cOptions in
              tendril_endpoint_pair_meeting(h, cRelay, cCode, cOptions, &out)
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw meetingError(rc, fallback: "tendril_endpoint_pair_meeting failed")
        }
        return takeOutCString(out)
      }
    }
    return try decodeMeetingJson(json, as: TendrilMeetingPairResult.self)
  }

  /// Promotes a pending peer. A wrong SAS is `.pairing` with code `pairing_sas_mismatch`, and a
  /// missing one that is needed `pairing_sas_required`.
  public func confirmPeer(peerId: String, sas: String? = nil) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(sas, name: "sas") { cSas in
            tendril_endpoint_confirm_peer(h, cPeer, cSas)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_confirm_peer failed")
        }
      }
    }
  }

  /// The roster's peers as a JSON array ordered by `peer_id`, the key to pass to connect,
  /// confirm and revoke. Each row has `peer_id`, `device_id`, `name`, `kind`, `direction`
  /// (`host` when `kind == "host"`, `device` otherwise; reflects stored `kind`, not an
  /// authenticated host-pin check), `state` (`pending`, `active` or `revoked`), `fingerprint`,
  /// `min_wire_version`, `has_routes`, `unlinked_key_hint` and `shared_signing_key_peers`.
  /// `name` and `kind` are chosen by the peer: treat them as untrusted display text.
  /// `shared_signing_key_peers` lists other non-manifest-pinned `peer_id`s (sorted) sharing the
  /// same signing key with a different static key, and `unlinked_key_hint` is `true` when that
  /// list is non-empty: a hint, not proof that they are one device (revoking one still revokes
  /// the other).
  public func peers() throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_endpoint_peers(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_peers failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Signs and stores a grant for `peerId` without sending it. Use it for a grant that you hand
  /// over by other means; on an open session use `TendrilSession.grant`.
  public func mintGrant(peerId: String, capsJson: String, ttlSecs: UInt64 = 3600) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withValidatedCString(capsJson, name: "capsJson") { cCaps in
            tendril_endpoint_mint_grant(h, cPeer, cCaps, ttlSecs, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_mint_grant failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Revokes `peerId` and clears its grants. A `nil` `notify` follows the endpoint refusal
  /// policy, which records a refusal notice, so the peer gets an authenticated refusal on its
  /// next session attempt. `notify: false` revokes silently and `true` records a notice when the policy TTL allows.
  public func revokePeer(peerId: String, notify: Bool? = nil) throws {
    let options = notify.map { "{\"notify\":\($0)}" }
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(options, name: "options") { cOptions in
            tendril_endpoint_revoke_peer_with_options(h, cPeer, cOptions)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_revoke_peer_with_options failed")
        }
      }
    }
  }

  /// Revokes `peerId` like `revokePeer` and returns what else that revoked: every other peer and
  /// trust anchor that was usable before and shares a key with `peerId`. A JSON array of
  /// `{"id", "name", "kind", "reason"}`, empty when there is none: `kind` is `peer` or
  /// `trust_anchor`, `reason` is `same_static_key` or `same_signing_key`. `name` is chosen by the
  /// peer: treat it as untrusted display text.
  public func revokePeerListing(peerId: String, notify: Bool? = nil) throws -> String {
    let options = notify.map { "{\"notify\":\($0)}" }
    return try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(options, name: "options") { cOptions in
            tendril_endpoint_revoke_peer_listing(h, cPeer, cOptions, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_revoke_peer_listing failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Sets and persists the host refusal policy. `pending` refuses unconfirmed peers with close
  /// code 4004. `revokedNoticeTtlSecs` is the lifetime of a notice recorded at revocation, and 0
  /// records none.
  public func setRefusalPolicy(pending: Bool, revokedNoticeTtlSecs: UInt64) throws {
    let policy = "{\"pending\":\(pending),\"revoked_notice_ttl_secs\":\(revokedNoticeTtlSecs)}"
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(policy, name: "policy") { cPolicy in
          tendril_endpoint_set_refusal_policy_json(h, cPolicy)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_set_refusal_policy_json failed")
        }
      }
    }
  }

  /// Drops the refusal notice of `peerId`, which stays revoked. Throws for an unknown peer.
  public func clearRefusalNotice(_ peerId: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          tendril_endpoint_clear_refusal_notice(h, cPeer)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_clear_refusal_notice failed")
        }
      }
    }
  }

  /// Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
  /// Host-side entries are refused even when `force` is `true`; hosts revoked for a rotation
  /// fork throw `.pairing` with code `rotation_fork_detected` unless `force` is `true`.
  public func forgetHost(_ hostId: String, force: Bool = false) throws {
    let options = force ? "{\"force\":true}" : nil
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(hostId, name: "hostId") { cHost in
          try withOptionalValidatedCString(options, name: "options") { cOptions in
            tendril_endpoint_forget_host(h, cHost, cOptions)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_forget_host failed")
        }
      }
    }
  }

  public func addTrustAnchor(anchorId: String, signingPub: Data) throws {
    guard signingPub.count == Int(TENDRIL_SIGNING_PUB_LEN) else {
      throw TendrilError.invalidArgument(
        "signingPub must be \(TENDRIL_SIGNING_PUB_LEN) bytes"
      )
    }
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(anchorId, name: "anchorId") { cAnchor in
          signingPub.withUnsafeBytes { keyRaw in
            tendril_endpoint_add_trust_anchor(
              h, cAnchor, keyRaw.bindMemory(to: UInt8.self).baseAddress, signingPub.count
            )
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_add_trust_anchor failed")
        }
      }
    }
  }

  public func revokeTrustAnchor(anchorId: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(anchorId, name: "anchorId") { cAnchor in
          tendril_endpoint_revoke_trust_anchor(h, cAnchor)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_revoke_trust_anchor failed")
        }
      }
    }
  }

  public func mintEnrollmentToken(
    targetHostId: String,
    subject: String? = nil,
    ttlSecs: UInt64 = 900
  ) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(targetHostId, name: "targetHostId") { cTarget in
          try withOptionalValidatedCString(subject, name: "subject") { cSubj in
            tendril_endpoint_mint_enrollment_token(h, cTarget, cSubj, ttlSecs, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_mint_enrollment_token failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func enrollInitiate(
    endpoint: String,
    relayHost: String? = nil,
    hostId: String,
    hostStaticPub: Data,
    hostSigningPub: Data,
    hostRotationSeq: UInt64 = 0,
    tokenJson: String,
    name: String = "ios-machine",
    kind: String = "machine"
  ) throws -> String {
    guard hostStaticPub.count == Int(TENDRIL_KEY_LEN) else {
      throw TendrilError.invalidArgument("hostStaticPub must be \(TENDRIL_KEY_LEN) bytes")
    }
    guard hostSigningPub.count == Int(TENDRIL_SIGNING_PUB_LEN)
      || hostSigningPub.count == Int(TENDRIL_SIGNING_HASH_LEN)
    else {
      throw TendrilError.invalidArgument(
        "hostSigningPub must be \(TENDRIL_SIGNING_PUB_LEN) or \(TENDRIL_SIGNING_HASH_LEN) bytes"
      )
    }
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(endpoint, name: "endpoint") { cEp in
          try withOptionalValidatedCString(relayHost, name: "relayHost") { cRh in
            try withValidatedCString(hostId, name: "hostId") { cHost in
              try withValidatedCString(tokenJson, name: "tokenJson") { cToken in
                try withValidatedCString(name, name: "name") { cName in
                  try withValidatedCString(kind, name: "kind") { cKind in
                    hostStaticPub.withUnsafeBytes { stRaw in
                      hostSigningPub.withUnsafeBytes { sgRaw in
                        tendril_endpoint_enroll_initiate(
                          h,
                          cEp,
                          cRh,
                          cHost,
                          stRaw.bindMemory(to: UInt8.self).baseAddress,
                          sgRaw.bindMemory(to: UInt8.self).baseAddress,
                          hostSigningPub.count,
                          hostRotationSeq,
                          cToken,
                          cName,
                          cKind,
                          &out
                        )
                      }
                    }
                  }
                }
              }
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "tendril_endpoint_enroll_initiate failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Opens a Wire v1 session. A `nil` or empty `endpoint` dials the peer's stored routes; a
  /// non-empty one is an explicit operator endpoint, dialed alone. A `nil` `grantJson` presents
  /// the grant kept from the host, if there is a usable one (see `TendrilSession.grant`).
  public func connect(
    endpoint: String? = nil,
    relayHost: String? = nil,
    targetHostId: String,
    grantJson: String? = nil
  ) throws -> TendrilSession {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        let raw = try withOptionalValidatedCString(endpoint, name: "endpoint") { cEp in
          try withOptionalValidatedCString(relayHost, name: "relayHost") { cRh in
            try withValidatedCString(targetHostId, name: "targetHostId") { cTarget in
              try withOptionalValidatedCString(grantJson, name: "grantJson") { cGrant in
                tendril_session_connect(h, cEp, cRh, cTarget, cGrant)
              }
            }
          }
        }
        guard let raw else {
          throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_session_connect failed")
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }

  // MARK: Pairing URIs and routes

  /// Issues a single-use pairing URI built from the announced route set. Hints come only from
  /// the announced set (served listeners, `advertisedEndpoints` and, with `advertise: auto`,
  /// enumerated addresses). Returns `{"uri", "code_kind", "dropped", "uri_len", "qr_version_m",
  /// "route_seq", "expires_at"}` as JSON. `includeExp` defaults to `false` until 1.0.
  public func issuePairingUri(
    kind: String? = nil,
    hostName: String? = nil,
    signRoutes: Bool? = nil,
    includeExp: Bool? = nil
  ) throws -> String {
    let options = try transportOptionsJSON([
      "kind": kind,
      "host_name": hostName,
      "sign_routes": signRoutes,
      "include_exp": includeExp,
    ])
    return try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withOptionalValidatedCString(options, name: "options") { cOpts in
          tendril_endpoint_issue_pairing_uri(h, cOpts, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_issue_pairing_uri failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Pairs from a scanned Wire v1 pairing URI by racing its hints. `routePolicy` is
  /// `"all_signed"` (default), `"committed_only"` or `"none"`; `saveRoute` stores the committed
  /// route of an unsigned URI; `endpoint` is dialed alone and stored as an operator route.
  public func pairUri(
    _ pairingUri: String,
    name: String? = nil,
    deviceKind: String? = "ios",
    routePolicy: String? = nil,
    saveRoute: Bool? = nil,
    endpoint: String? = nil,
    code: String? = nil
  ) throws -> String {
    try pairUriCall(
      "tendril_endpoint_pair_uri", .v1, pairingUri, name, deviceKind,
      routePolicy, saveRoute, endpoint, code)
  }

  /// Pairs from a scanned pairing URI over Wire v2, one rung at a time. Options as `pairUri`.
  public func pairV2Uri(
    _ pairingUri: String,
    name: String? = nil,
    deviceKind: String? = "ios",
    routePolicy: String? = nil,
    saveRoute: Bool? = nil,
    endpoint: String? = nil,
    code: String? = nil
  ) throws -> String {
    try pairUriCall(
      "tendril_endpoint_pair_v2_uri", .v2, pairingUri, name, deviceKind,
      routePolicy, saveRoute, endpoint, code)
  }

  private enum PairUriWire: Sendable {
    case v1
    case v2
  }

  private func pairUriCall(
    _ fnName: String,
    _ wire: PairUriWire,
    _ pairingUri: String,
    _ name: String?,
    _ deviceKind: String?,
    _ routePolicy: String?,
    _ saveRoute: Bool?,
    _ endpoint: String?,
    _ code: String?
  ) throws -> String {
    let options = try transportOptionsJSON([
      "route_policy": routePolicy, "save_route": saveRoute, "endpoint": endpoint, "code": code,
    ])
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(pairingUri, name: "pairingUri") { cUri in
          try withOptionalValidatedCString(name, name: "name") { cName in
            try withOptionalValidatedCString(deviceKind, name: "deviceKind") { cKind in
              try withOptionalValidatedCString(options, name: "options") { cOpts in
                switch wire {
                case .v1:
                  return tendril_endpoint_pair_uri(h, cUri, cName, cKind, cOpts, &out)
                case .v2:
                  return tendril_endpoint_pair_v2_uri(h, cUri, cName, cKind, cOpts, &out)
                }
              }
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw pairingError(rc, fallback: "\(fnName) failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Opens a session with options. `wire` is 1 or 2; a `nil` `endpoint` dials the stored routes;
  /// a `recoveryUri` (fresh pairing URI of the peer) has its keys checked before `msg3`, and a
  /// signed one replaces the signed routes when newer or with `replaceRoutes`. `relayHost` is the
  /// expected relay host of an explicit `endpoint` (the Iroh relay mode for `iroh://`).
  ///
  /// A `nil` `grantJson` presents the grant kept from the host. `skipHeldGrant` leaves it out and
  /// stored: set it when a 0.5 host ends every session right after the connect.
  ///
  /// `stream` asks for a session with one byte stream and no messages: see
  /// `TendrilSession.openStream`. A host that does not accept streams makes the connect throw
  /// `.stream` with the code `stream_unsupported`.
  public func connectWithOptions(
    targetHostId: String,
    wire: Int = 1,
    grantJson: String? = nil,
    endpoint: String? = nil,
    recoveryUri: String? = nil,
    replaceRoutes: Bool? = nil,
    routePolicy: String? = nil,
    relayHost: String? = nil,
    idleTimeoutMs: UInt64? = nil,
    skipHeldGrant: Bool = false,
    stream: Bool = false
  ) throws -> TendrilSession {
    do {
      return try connectReportingCode(
        targetHostId: targetHostId,
        wire: wire,
        grantJson: grantJson,
        endpoint: endpoint,
        recoveryUri: recoveryUri,
        replaceRoutes: replaceRoutes,
        routePolicy: routePolicy,
        relayHost: relayHost,
        idleTimeoutMs: idleTimeoutMs,
        skipHeldGrant: skipHeldGrant,
        stream: stream)
    } catch let failed as TendrilCodedFailure {
      throw failed.error
    }
  }

  /// `connectWithOptions`, with a failed native call thrown as `TendrilCodedFailure`.
  internal func connectReportingCode(
    targetHostId: String,
    wire: Int,
    grantJson: String?,
    endpoint: String?,
    recoveryUri: String?,
    replaceRoutes: Bool?,
    routePolicy: String?,
    relayHost: String?,
    idleTimeoutMs: UInt64?,
    skipHeldGrant: Bool,
    stream: Bool
  ) throws -> TendrilSession {
    var fields: [String: Any?] = [
      "wire": wire, "endpoint": endpoint, "recovery_uri": recoveryUri,
      "replace_routes": replaceRoutes, "route_policy": routePolicy, "relay_host": relayHost,
      "idle_timeout_ms": idleTimeoutMs,
    ]
    if let grantJson {
      guard let obj = try? JSONSerialization.jsonObject(with: Data(grantJson.utf8)) else {
        throw TendrilError.invalidArgument("grantJson is not valid JSON")
      }
      fields["grant"] = obj
    }
    if skipHeldGrant {
      fields["skip_held_grant"] = true
    }
    if stream {
      fields["stream"] = true
    }
    let options = try transportOptionsJSON(fields)
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        let raw = try withValidatedCString(targetHostId, name: "targetHostId") { cTarget in
          try withOptionalValidatedCString(options, name: "options") { cOpts in
            tendril_session_connect_with_options(h, cTarget, cOpts)
          }
        }
        guard let raw else {
          let error = ffiError(
            TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_session_connect_with_options failed")
          // Reading the message left the code in place.
          throw TendrilCodedFailure(code: lastFfiErrorCode(), error: error)
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }

  /// Waits up to `timeoutMs` for host confirmation (`refused_pending`) on Wire v2. Retries
  /// `refused_pending`, uncommitted wakeable misses, and `host_key_unverified` within the `11 s`
  /// decoy window; stops immediately on non-pending refusals, security/local errors, close, or
  /// deadline.
  public func awaitHostConfirmation(
    targetHostId: String,
    timeoutMs: UInt64,
    grantJson: String? = nil,
    endpoint: String? = nil,
    recoveryUri: String? = nil,
    replaceRoutes: Bool? = nil,
    routePolicy: String? = nil,
    relayHost: String? = nil,
    idleTimeoutMs: UInt64? = nil,
    skipHeldGrant: Bool = false,
    stream: Bool = false
  ) throws -> TendrilSession {
    guard timeoutMs > 0 else {
      throw TendrilError.invalidArgument("timeoutMs must be >= 1")
    }
    var fields: [String: Any?] = [
      "wire": 2, "endpoint": endpoint, "recovery_uri": recoveryUri,
      "replace_routes": replaceRoutes, "route_policy": routePolicy, "relay_host": relayHost,
      "idle_timeout_ms": idleTimeoutMs,
    ]
    if let grantJson {
      guard let obj = try? JSONSerialization.jsonObject(with: Data(grantJson.utf8)) else {
        throw TendrilError.invalidArgument("grantJson is not valid JSON")
      }
      fields["grant"] = obj
    }
    if skipHeldGrant {
      fields["skip_held_grant"] = true
    }
    if stream {
      fields["stream"] = true
    }
    let options = try transportOptionsJSON(fields)
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        let raw = try withValidatedCString(targetHostId, name: "targetHostId") { cTarget in
          try withOptionalValidatedCString(options, name: "options") { cOpts in
            tendril_session_await_host_confirmation(h, cTarget, timeoutMs, cOpts)
          }
        }
        guard let raw else {
          throw ffiError(
            TENDRIL_ERR_INTERNAL.rawValue,
            fallback: "tendril_session_await_host_confirmation failed")
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }

  /// Replaces the operator routes of `peerId` with `routes` (at most six endpoint strings). One
  /// bad entry rejects the list and nothing is written.
  public func setPeerRoutes(peerId: String, routes: [String]) throws {
    for route in routes where route.utf8.contains(0) {
      throw TendrilError.invalidArgument("routes contains interior NUL byte")
    }
    let data = try JSONSerialization.data(withJSONObject: routes)
    let json = String(decoding: data, as: UTF8.self)
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withValidatedCString(json, name: "routes") { cRoutes in
            tendril_endpoint_set_peer_routes(h, cPeer, cRoutes)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_set_peer_routes failed")
        }
      }
    }
  }

  /// Stored routes of `peerId` as JSON: `{"routes": [{"hint", "source"}], "route_meta":
  /// {"seq", "issued_at", "origin"} | null, "last_route_set": {"outcome", "seq"} | null}`.
  public func peerRoutes(peerId: String) throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
        tendril_endpoint_peer_routes(h, cPeer, &out)
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_peer_routes failed")
      }
      return takeOutCString(out)
    }
  }

  /// Clears stored routes of `peerId`. `source` is `nil` or `"operator"` (operator routes),
  /// `"signed"`, `"committed"` or `"all"`. The route metadata is kept.
  public func clearPeerRoutes(peerId: String, source: String? = nil) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(source, name: "source") { cSource in
            tendril_endpoint_clear_peer_routes(h, cPeer, cSource)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_clear_peer_routes failed")
        }
      }
    }
  }

  /// Applies a fresh signed pairing URI to the paired host whose keys it carries, offline.
  /// Returns `{"peer_id", "applied", "reason", "route_seq"}` as JSON.
  public func applyRouteUri(
    _ pairingUri: String,
    replaceRoutes: Bool? = nil,
    routePolicy: String? = nil
  ) throws -> String {
    let options = try transportOptionsJSON(["replace_routes": replaceRoutes, "route_policy": routePolicy])
    return try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(pairingUri, name: "pairingUri") { cUri in
          try withOptionalValidatedCString(options, name: "options") { cOpts in
            tendril_endpoint_apply_route_uri(h, cUri, cOpts, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_apply_route_uri failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Re-scans the host's addresses and republishes the announced route set. `nil` enumerates
  /// the interfaces natively; a snapshot is the complete network list
  /// `{"networks": [{"id", "iface", "if_index", "transports", "addrs"}]}`. Returns
  /// `{"route_seq", "changed"}` as JSON.
  @discardableResult
  public func refreshRoutes(snapshotJson: String? = nil) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withOptionalValidatedCString(snapshotJson, name: "snapshotJson") { cSnap in
          tendril_endpoint_refresh_routes(h, cSnap, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_endpoint_refresh_routes failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Sets the route and session keys of the transport configuration. `advertise` is `"auto"` or
  /// `"explicit"`, `routePolicy` is `"all_signed"`, `"committed_only"` or `"none"`, and
  /// `relayAuthOrigins` are `scheme://host[:port]` origins that may receive relay admission
  /// material. `sessionWriteTimeoutMs` (`session_write_timeout_ms`, 1000 to 120000, default
  /// 30000) limits one write on a session opened after the call; a write that exceeds it ends the
  /// write side. Only the arguments passed change; every other key of the last transport
  /// configuration sent (relay credentials, P2P, wake) is kept.
  public func configureRoutes(
    advertisedEndpoints: [String]? = nil,
    relayAuthOrigins: [String]? = nil,
    advertise: String? = nil,
    routePolicy: String? = nil,
    signRoutes: Bool? = nil,
    sessionWriteTimeoutMs: UInt64? = nil
  ) throws {
    try mergeTransportConfig([
      "advertised_endpoints": advertisedEndpoints, "relay_auth_origins": relayAuthOrigins,
      "advertise": advertise, "route_policy": routePolicy, "sign_routes": signRoutes,
      "session_write_timeout_ms": sessionWriteTimeoutMs,
    ])
  }

  /// Sets the network keys of the P2P transport configuration. `portMapping` (`p2p_port_mapping`,
  /// defaulting to `true` on macOS listeners and `false` on iOS listeners and all dialers) set
  /// to `false` stops a P2P endpoint from probing the router for a UPnP, NAT-PMP or PCP mapping.
  /// `bindAddrs` (`p2p_bind_addrs`) holds at most one IPv4 and one IPv6 socket address such as
  /// `"0.0.0.0:0"` and `"[::]:0"`; an empty list means every interface. `ephemeral`
  /// (`p2p_ephemeral`) uses an ephemeral node key and disables `Pkarr` publishing on Day-1
  /// `serveP2p` unless `p2p_pkarr` is also enabled. An invalid entry throws an error naming
  /// `p2p_bind_addrs`. Only the arguments passed change; every other key of the last transport
  /// configuration sent is kept.
  public func configureP2p(
    portMapping: Bool? = nil,
    bindAddrs: [String]? = nil,
    ephemeral: Bool? = nil
  ) throws {
    try mergeTransportConfig([
      "p2p_port_mapping": portMapping,
      "p2p_bind_addrs": bindAddrs,
      "p2p_ephemeral": ephemeral,
    ])
  }

  /// Sets `power_profile` and `wake_retry_max_delay_ms`, keeping every other key of the last full
  /// transport configuration sent.
  public func configurePower(
    powerProfile: TendrilPowerProfile? = nil,
    wakeRetryMaxDelayMs: UInt64? = nil
  ) throws {
    try mergeTransportConfig([
      "power_profile": powerProfile?.rawValue,
      "wake_retry_max_delay_ms": wakeRetryMaxDelayMs,
    ])
  }

  /// Sets which byte stream sessions this host accepts, keeping every other key of the last full
  /// transport configuration sent; a `nil` keeps the current value. `acceptStreams` (default
  /// `false`) lets accepts take stream sessions from the clients that ask for one; a host with it
  /// on cannot serve 0.1.0 clients. `maxStreams` (1 to 4096, default 64) limits the stream
  /// sessions open at once and `maxStreamsPerPeer` (1 to `maxStreams`, default 8) those of one
  /// peer: a client over a limit reads `stream_busy` and the accept fails.
  public func configureStreams(
    acceptStreams: Bool? = nil,
    maxStreams: UInt32? = nil,
    maxStreamsPerPeer: UInt32? = nil
  ) throws {
    try mergeTransportConfig([
      "accept_streams": acceptStreams,
      "max_streams": maxStreams,
      "max_streams_per_peer": maxStreamsPerPeer,
    ])
  }

  /// Merges `fields` into the last full transport configuration and sends the result.
  private func mergeTransportConfig(_ fields: [String: Any?]) throws {
    let changes = try transportOptions(fields)
    configLock.lock()
    defer { configLock.unlock() }
    let merged = transportConfig.merging(changes) { _, new in new }
    let data = try JSONSerialization.data(withJSONObject: merged, options: [.sortedKeys])
    try configureTransportsLocked(String(decoding: data, as: UTF8.self))
  }

  private func transportOptions(_ fields: [String: Any?]) throws -> [String: Any] {
    var obj: [String: Any] = [:]
    for (key, value) in fields {
      guard let value else { continue }
      if let s = value as? String, s.utf8.contains(0) {
        throw TendrilError.invalidArgument("\(key) contains interior NUL byte")
      }
      if let list = value as? [String], list.contains(where: { $0.utf8.contains(0) }) {
        throw TendrilError.invalidArgument("\(key) contains interior NUL byte")
      }
      obj[key] = value
    }
    return obj
  }

  private func transportOptionsJSON(_ fields: [String: Any?]) throws -> String? {
    let obj = try transportOptions(fields)
    if obj.isEmpty {
      return nil
    }
    let data = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    return String(decoding: data, as: UTF8.self)
  }

  // MARK: Path monitoring

  /// Starts an `NWPathMonitor` that calls `refreshRoutes()` on every path update, so the
  /// announced route set follows the host's network changes. Calling it again replaces the
  /// monitor. `close()` stops it. The first update marks the endpoint as a route host.
  /// Throws `TendrilError.closed` on a closed endpoint. On platforms without `Network` this is a
  /// documented no-op, and `isPathMonitoring` stays false.
  public func startPathMonitoring(queue: DispatchQueue = DispatchQueue(label: "dev.tendril.path")) throws {
    #if canImport(Network)
    let monitor = TendrilPathMonitor(queue: queue) { [weak self] in
      guard let self, (try? self.refreshRoutes()) != nil else { return }
      self.monitorLock.lock()
      self.pathRefreshes += 1
      self.monitorLock.unlock()
    }
    monitorLock.lock()
    guard !monitorClosed else {
      monitorLock.unlock()
      throw TendrilError.closed
    }
    let previous = pathMonitor
    pathMonitor = monitor
    monitorLock.unlock()
    // Started and cancelled outside the lock; a monitor cancelled meanwhile refuses to start.
    if monitor.start() {
      try? setExternalPathMonitor(true)
    }
    previous?.cancel()
    #endif
  }

  public func stopPathMonitoring() {
    monitorLock.lock()
    let monitor = pathMonitor
    pathMonitor = nil
    monitorLock.unlock()
    monitor?.cancel()
    if monitor != nil {
      try? setExternalPathMonitor(false)
    }
  }

  /// Notifies the runtime announcer whether an external OS path monitor owns interface changes,
  /// suppressing periodic background route polling while active.
  public func setExternalPathMonitor(_ active: Bool) throws {
    try withHandle { h in
      let rc = tendril_endpoint_set_external_path_monitor(h, active ? 1 : 0)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_endpoint_set_external_path_monitor failed")
      }
    }
  }

  /// Marks the monitor lifecycle closed and cancels the running monitor.
  private func closePathMonitoring() {
    monitorLock.lock()
    monitorClosed = true
    let monitor = pathMonitor
    pathMonitor = nil
    monitorLock.unlock()
    monitor?.cancel()
  }

  /// Runs the monitor's path-update handler once, as an `NWPathMonitor` update would.
  internal func firePathUpdate() {
    monitorLock.lock()
    let monitor = pathMonitor
    monitorLock.unlock()
    monitor?.fire()
  }

  /// Path updates that refreshed the routes so far.
  internal var pathRefreshCount: Int {
    monitorLock.lock()
    defer { monitorLock.unlock() }
    return pathRefreshes
  }

  /// True when the installed monitor, if any, has been cancelled.
  internal var pathMonitorIsCancelled: Bool {
    monitorLock.lock()
    defer { monitorLock.unlock() }
    return pathMonitor?.isCancelled ?? false
  }

  /// Number of cached transport configuration keys; zero after `close()`.
  internal var cachedTransportKeyCount: Int {
    configLock.lock()
    defer { configLock.unlock() }
    return transportConfig.count
  }

  /// Cached value of one transport configuration key, if set.
  internal func cachedTransportValue(_ key: String) -> Any? {
    configLock.lock()
    defer { configLock.unlock() }
    return transportConfig[key]
  }

  /// True while a path monitor is running.
  public var isPathMonitoring: Bool {
    monitorLock.lock()
    defer { monitorLock.unlock() }
    return pathMonitor != nil
  }

  public func acceptSession(timeoutMs: UInt64) throws -> TendrilSession {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        guard let raw = tendril_session_accept(h, timeoutMs) else {
          throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_session_accept failed")
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }

  /// Opens a Wire v2 session. A `nil` or empty `endpoint` dials the peer's stored routes.
  public func connectV2(
    endpoint: String? = nil,
    relayHost: String? = nil,
    targetHostId: String,
    grantJson: String? = nil
  ) throws -> TendrilSession {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        let raw = try withOptionalValidatedCString(endpoint, name: "endpoint") { cEp in
          try withOptionalValidatedCString(relayHost, name: "relayHost") { cRh in
            try withValidatedCString(targetHostId, name: "targetHostId") { cTarget in
              try withOptionalValidatedCString(grantJson, name: "grantJson") { cGrant in
                tendril_session_connect_v2(h, cEp, cRh, cTarget, cGrant)
              }
            }
          }
        }
        guard let raw else {
          throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_session_connect_v2 failed")
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }

  public func acceptV2(timeoutMs: UInt64) throws -> TendrilSession {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        guard let raw = tendril_session_accept_v2(h, timeoutMs) else {
          throw ffiError(TENDRIL_ERR_INTERNAL.rawValue, fallback: "tendril_session_accept_v2 failed")
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }
}

/// Calls `onChange` for every `NWPathMonitor` path update, on `queue`.
internal final class TendrilPathMonitor: @unchecked Sendable {
  #if canImport(Network)
  private let monitor = NWPathMonitor()
  #endif
  private let queue: DispatchQueue
  private let onChange: @Sendable () -> Void
  private let lock = NSLock()
  private var cancelled = false

  init(queue: DispatchQueue, onChange: @escaping @Sendable () -> Void) {
    self.queue = queue
    self.onChange = onChange
  }

  /// Starts the monitor unless it was cancelled first. Returns whether it started.
  @discardableResult
  func start() -> Bool {
    #if canImport(Network)
    if isCancelled {
      return false
    }
    monitor.pathUpdateHandler = { [weak self] _ in
      self?.fire()
    }
    monitor.start(queue: queue)
    return true
    #else
    return false
    #endif
  }

  var isCancelled: Bool {
    lock.lock()
    defer { lock.unlock() }
    return cancelled
  }

  func fire() {
    lock.lock()
    let live = !cancelled
    lock.unlock()
    if live {
      onChange()
    }
  }

  func cancel() {
    lock.lock()
    cancelled = true
    lock.unlock()
    #if canImport(Network)
    monitor.cancel()
    #endif
  }
}

/// Privacy-preserving route descriptor for a live session.
/// Never carries any remote address, port, hostname, endpoint URL, hint, or ICE candidate.
public struct TendrilSessionRoute: Codable, Equatable, Sendable {
  public let provider: String
  public let pathClass: String
  public let upgraded: Bool

  public init(provider: String, pathClass: String, upgraded: Bool) {
    self.provider = provider
    self.pathClass = pathClass
    self.upgraded = upgraded
  }

  private enum CodingKeys: String, CodingKey {
    case provider
    case pathClass = "path_class"
    case upgraded
  }
}

public final class TendrilSession: @unchecked Sendable {
  private let cond = NSCondition()
  private var handle: OpaquePointer?
  private var activeCalls: Int = 0
  private var closing: Bool = false
  internal let hasSealedStore: Bool
  internal let isExtensionProfile: Bool

  internal init(
    handle: OpaquePointer,
    hasSealedStore: Bool = false,
    isExtensionProfile: Bool = false
  ) {
    self.handle = handle
    self.hasSealedStore = hasSealedStore
    self.isExtensionProfile = isExtensionProfile
  }

  private func withExpiringStateActivityIfNeeded<T>(
    allowExpireClose: Bool = false,
    _ body: @escaping @Sendable () throws -> T
  ) throws -> T {
    try withExpiringActivityGuard(
      active: hasSealedStore && (!allowExpireClose || isExtensionProfile),
      allowExpireClose: allowExpireClose && isExtensionProfile,
      onAsyncClose: { [weak self] in self?.free() },
      body
    )
  }

  deinit {
    free()
  }

  public func free() {
    cond.lock()
    guard let h = handle else {
      cond.unlock()
      return
    }
    let firstCloser = !closing
    closing = true
    if firstCloser {
      activeCalls += 1
    }
    cond.unlock()

    if firstCloser {
      _ = tendril_session_shutdown(h)
      cond.lock()
      activeCalls -= 1
      cond.broadcast()
    } else {
      cond.lock()
    }

    while activeCalls > 0 {
      cond.wait()
    }
    if let toFree = handle {
      handle = nil
      cond.unlock()
      tendril_session_free(toFree)
    } else {
      cond.unlock()
    }
  }

  internal func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
    cond.lock()
    guard !closing, let h = handle else {
      cond.unlock()
      throw TendrilError.closed
    }
    activeCalls += 1
    cond.unlock()
    defer {
      cond.lock()
      activeCalls -= 1
      if activeCalls == 0 {
        cond.broadcast()
      }
      cond.unlock()
    }
    return try body(h)
  }

  /// Authenticated roster peer identifier of this session. Evaluate capabilities separately via `authorize(_:)`.
  public func peerId() throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_session_peer_id(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_peer_id failed")
      }
      return takeOutCString(out)
    }
  }

  public func sendData(_ data: Data) throws {
    try withHandle { h in
      let rc = data.withUnsafeBytes { raw in
        tendril_session_send_data(h, raw.bindMemory(to: UInt8.self).baseAddress, data.count)
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_send_data failed")
      }
    }
  }

  /// Whether the session carries a byte stream in place of messages: the client connected with
  /// `stream: true` and the host accepts streams (`TendrilEndpoint.configureStreams`).
  public func isStream() throws -> Bool {
    try withHandle { h in
      let rc = tendril_session_is_stream(h)
      guard rc >= 0 else {
        throw ffiError(rc, fallback: "tendril_session_is_stream failed")
      }
      return rc == 1
    }
  }

  /// Opens the byte stream of a stream session, once, on both sides. It blocks until the peer has
  /// opened its side too, at most `timeoutMs` (1000 to 60000); `free()` from another thread ends
  /// the wait. Close the stream before the session: `free()` ends an open stream as
  /// `TendrilByteStream.abort` does.
  public func openStream(
    options: TendrilStreamOptions = TendrilStreamOptions(),
    timeoutMs: UInt64 = 10_000
  ) throws -> TendrilByteStream {
    let json = try options.json()
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: OpaquePointer?
        let rc = try withOptionalValidatedCString(json, name: "options") { cOpts in
          tendril_session_open_stream(h, cOpts, timeoutMs, &out)
        }
        guard rc == TENDRIL_OK.rawValue, let out else {
          throw streamError(rc, fallback: "tendril_session_open_stream failed")
        }
        return TendrilByteStream(handle: out, session: self)
      }
    }
  }

  public func pollEvent(timeoutMs: UInt64) throws -> String {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_session_poll_event(h, timeoutMs, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_session_poll_event failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Mints a grant of `capsJson` (a JSON array of strings) for the peer of an accepted session,
  /// valid for `ttlSecs`, saves it, makes it the grant of this session and sends it. Returns the
  /// grant JSON. `authorize` allows the capabilities as soon as it returns. The client gets a
  /// `grant_updated` event, keeps the grant by itself and presents it on its later connects, so
  /// nothing is copied by hand.
  ///
  /// A host grants in its accept loop, with the capabilities chosen by the peer id:
  ///
  /// ```swift
  /// if let caps = policy[try session.peerId()], try !session.authorize("notes.sync") {
  ///   _ = try session.grant(capsJson: caps)
  /// }
  /// ```
  ///
  /// Only an accepted session grants. `authorize` on a dialed session says what that client may
  /// ask the host for: never use it to decide what the host may do.
  ///
  /// A new grant replaces the one of the session, but replacing is not revoking: a client can
  /// present an earlier grant until it expires, its nonce is revoked or the peer is revoked. Use
  /// short lifetimes. After the expiry the session stays open and `authorize` denies: grant again
  /// to restore access.
  ///
  /// The call can block for the session write limit (30 s by default). `free()` from another
  /// thread ends it. A failure with a stable code is `TendrilError.grant(code:message:)`.
  public func grant(capsJson: String, ttlSecs: UInt64 = 3600) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(capsJson, name: "capsJson") { cCaps in
          tendril_session_grant(h, cCaps, ttlSecs, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw grantError(rc, fallback: "tendril_session_grant failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Default-deny check of capability text such as `shell.exec`. The text is matched as it is,
  /// with no path rules: check a path with `authorizePath(_:path:)`.
  public func authorize(_ requestedCap: String) throws -> Bool {
    try withHandle { h in
      var allowed: UInt8 = 0
      let rc = try withValidatedCString(requestedCap, name: "requestedCap") { cCap in
        tendril_session_authorize(h, cCap, &allowed)
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_authorize failed")
      }
      return allowed == 1
    }
  }

  /// Default-deny check of `action` (such as `fs.read`, with no `:`) on an absolute `path`
  /// against the grant of the session. A `.` or `..` segment, `//`, `*`, a backslash, a space or
  /// a non-ASCII character is refused: percent-encode such names with uppercase hex and leave
  /// `A-Z a-z 0-9 - . _ ~` and `/` as they are
  /// ([spec/grants-v1.md](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)).
  ///
  /// The text is never decoded, so the grant and the check need one encoder, also across
  /// languages: JavaScript's `encodeURIComponent` on each path segment, joined with `/`. In Swift
  /// (not `.urlPathAllowed`, which leaves other characters raw):
  ///
  /// ```swift
  /// let unreserved = CharacterSet(
  ///   charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~'()")
  /// let encoded = path.unicodeScalars
  ///   .split(separator: "/", omittingEmptySubsequences: false)
  ///   .map { String($0).addingPercentEncoding(withAllowedCharacters: unreserved)! }
  ///   .joined(separator: "/")
  /// ```
  ///
  /// A name with `*` has no accepted form. Nothing normalizes Unicode, so an NFC and an NFD name
  /// differ. Decode the checked text itself, exactly once, after the check, with
  /// `removingPercentEncoding`, and never parse it as a URL.
  public func authorizePath(_ action: String, path: String) throws -> Bool {
    try withHandle { h in
      var allowed: UInt8 = 0
      let rc = try withValidatedCString(action, name: "action") { cAction in
        try withValidatedCString(path, name: "path") { cPath in
          tendril_session_authorize_path(h, cAction, cPath, &allowed)
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_authorize_path failed")
      }
      return allowed == 1
    }
  }

  /// The path provider of the session: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`,
  /// and more may be added. It is not the network: `p2p` may still pass through a relay.
  public func path() throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_session_path(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_path failed")
      }
      return takeOutCString(out)
    }
  }

  /// Privacy-preserving JSON route descriptor
  /// `{"provider", "path_class": "lan"|"remote", "upgraded"}` with no remote address.
  public func routeJson() throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_session_route_json(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_session_route_json failed")
      }
      return takeOutCString(out)
    }
  }

  /// Decoded privacy-preserving route descriptor for this session.
  public func route() throws -> TendrilSessionRoute {
    let raw = try routeJson()
    return try JSONDecoder().decode(TendrilSessionRoute.self, from: Data(raw.utf8))
  }

  public func rekey() throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = tendril_session_rekey(h)
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_session_rekey failed")
        }
      }
    }
  }

  public func close(code: UInt16 = 1000, reason: String = "") throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(reason, name: "reason") { cReason in
          tendril_session_close(h, code, cReason)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_session_close failed")
        }
      }
    }
  }
}

extension TendrilEndpoint {
  internal func manifestCall(
    _ name: String,
    _ call: @escaping @Sendable (OpaquePointer, inout UnsafeMutablePointer<CChar>?) throws -> Int32
  ) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try call(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "\(name) failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Creates a group rooted at this endpoint and returns the signed manifest JSON. Group APIs need a
  /// `stateDir`; an endpoint without one throws an invalid-argument error. `endpointsJson` is nil or
  /// a JSON array of strings.
  public func groupCreate(name: String, minWireVersion: UInt8 = 1, endpointsJson: String? = nil) throws -> String {
    try manifestCall("tendril_group_create") { h, out in
      try withValidatedCString(name, name: "name") { cName in
        try withOptionalValidatedCString(endpointsJson, name: "endpointsJson") { cEndpoints in
          tendril_group_create(h, cName, minWireVersion, cEndpoints, &out)
        }
      }
    }
  }

  public func groupAddMember(
    groupId: String,
    peerId: String,
    capsJson: String? = nil,
    endpointsJson: String? = nil
  ) throws -> String {
    try manifestCall("tendril_group_add_member") { h, out in
      try withValidatedCString(groupId, name: "groupId") { cGroup in
        try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(capsJson, name: "capsJson") { cCaps in
            try withOptionalValidatedCString(endpointsJson, name: "endpointsJson") { cEndpoints in
              tendril_group_add_member(h, cGroup, cPeer, cCaps, cEndpoints, &out)
            }
          }
        }
      }
    }
  }

  public func groupRemoveMember(groupId: String, peerId: String) throws -> String {
    try manifestCall("tendril_group_remove_member") { h, out in
      try withValidatedCString(groupId, name: "groupId") { cGroup in
        try withValidatedCString(peerId, name: "peerId") { cPeer in
          tendril_group_remove_member(h, cGroup, cPeer, &out)
        }
      }
    }
  }

  /// Ingests a manifest received from the authenticated peer `senderPeerId`; returns its group id.
  public func groupIngestManifest(manifestJson: String, senderPeerId: String) throws -> String {
    try manifestCall("tendril_group_ingest_manifest") { h, out in
      try withValidatedCString(manifestJson, name: "manifestJson") { cManifest in
        try withValidatedCString(senderPeerId, name: "senderPeerId") { cSender in
          tendril_group_ingest_manifest(h, cManifest, cSender, &out)
        }
      }
    }
  }

  /// Opens the group pool. A non-nil `listenAddr` also binds a direct listener the group serves (see
  /// `TendrilGroup.localEndpoint()`). Configure transports before the first call. Call `serveRelay`
  /// before the first call too: the hub leaves the relay hosts served that way to the endpoint only
  /// for calls that returned before it, and a later `serveRelay` on a relay host in the member's own
  /// entry competes with the group.
  public func openGroup(groupId: String, listenAddr: String? = nil) throws -> TendrilGroup {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var raw: OpaquePointer?
        let rc = try withValidatedCString(groupId, name: "groupId") { cGroup in
          try withOptionalValidatedCString(listenAddr, name: "listenAddr") { cListen in
            tendril_group_open(h, cGroup, cListen, &raw)
          }
        }
        guard rc == TENDRIL_OK.rawValue, let raw else {
          throw ffiError(rc, fallback: "tendril_group_open failed")
        }
        return TendrilGroup(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }
}

public final class TendrilGroup: @unchecked Sendable {
  private let cond = NSCondition()
  private var handle: OpaquePointer?
  private var activeCalls: Int = 0
  private var closing: Bool = false
  internal let hasSealedStore: Bool
  internal let isExtensionProfile: Bool

  internal init(
    handle: OpaquePointer,
    hasSealedStore: Bool = false,
    isExtensionProfile: Bool = false
  ) {
    self.handle = handle
    self.hasSealedStore = hasSealedStore
    self.isExtensionProfile = isExtensionProfile
  }

  internal func withExpiringStateActivityIfNeeded<T>(
    allowExpireClose: Bool = false,
    _ body: @escaping @Sendable () throws -> T
  ) throws -> T {
    try withExpiringActivityGuard(
      active: hasSealedStore && (!allowExpireClose || isExtensionProfile),
      allowExpireClose: allowExpireClose && isExtensionProfile,
      onAsyncClose: { [weak self] in self?.close() },
      body
    )
  }

  deinit {
    close()
  }

  /// Closes the group handle and frees it. Idempotent; a `pollEvent` already waiting returns promptly
  /// and throws `.eof`.
  public func close() {
    cond.lock()
    guard let h = handle else {
      cond.unlock()
      return
    }
    let firstCloser = !closing
    closing = true
    if firstCloser {
      activeCalls += 1
    }
    cond.unlock()

    if firstCloser {
      _ = tendril_group_close(h)
      cond.lock()
      activeCalls -= 1
      cond.broadcast()
    } else {
      cond.lock()
    }

    while activeCalls > 0 {
      cond.wait()
    }
    if let toFree = handle {
      handle = nil
      cond.unlock()
      tendril_group_free(toFree)
    } else {
      cond.unlock()
    }
  }

  internal func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
    cond.lock()
    guard !closing, let h = handle else {
      cond.unlock()
      throw TendrilError.closed
    }
    activeCalls += 1
    cond.unlock()
    defer {
      cond.lock()
      activeCalls -= 1
      if activeCalls == 0 {
        cond.broadcast()
      }
      cond.unlock()
    }
    return try body(h)
  }

  /// Sends `data` to every reachable member and returns the `{delivered, offline, failed}` JSON.
  /// A nil `requiredCap` uses the group's default send capability.
  public func broadcast(_ data: Data, requiredCap: String? = nil) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withOptionalValidatedCString(requiredCap, name: "requiredCap") { cCap in
          data.withUnsafeBytes { raw in
            tendril_group_broadcast(h, cCap, raw.bindMemory(to: UInt8.self).baseAddress, data.count, &out)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_group_broadcast failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Pushes the stored manifest (and, for an admin, the rendezvous key) to members and returns the
  /// report JSON. Wire v2 groups need it; the runtime refuses non-admins.
  public func sync() throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_group_sync(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_group_sync failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// The endpoint bound by `listenAddr` at open time, or nil when none was requested.
  public func localEndpoint() throws -> String? {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_group_local_endpoint(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_group_local_endpoint failed")
      }
      guard out != nil else {
        return nil
      }
      return takeOutCString(out)
    }
  }

  /// Waits up to `timeoutMs` for the next event JSON (`app_data`, `manifest_updated`,
  /// `member_joined`, `member_revoked`, `audit`) and returns nil on timeout. Throws `.eof` once the
  /// pool is closed or the handle is closed while the call is waiting.
  public func pollEvent(timeoutMs: UInt64) throws -> String? {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_group_poll_event(h, timeoutMs, &out)
        if rc == TENDRIL_WOULD_BLOCK.rawValue {
          return nil
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw ffiError(rc, fallback: "tendril_group_poll_event failed")
        }
        return takeOutCString(out)
      }
    }
  }

  /// Throws unless `peerId` currently holds `cap` in the group.
  public func authorizePeer(_ peerId: String, cap: String) throws {
    try withHandle { h in
      let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
        try withValidatedCString(cap, name: "cap") { cCap in
          tendril_group_authorize_peer(h, cPeer, cCap)
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw ffiError(rc, fallback: "tendril_group_authorize_peer failed")
      }
    }
  }
}

// MARK: Revocable Share Links

/// Redacted view of a parsed `tendril://share` URI (strictly omits `sk`).
public struct ShareUriInfo: Codable, Equatable, Sendable {
  public let v: UInt8
  public let host: String
  public let sid: String
  public let k: String
  public let sh: String
  public let id: String?
  public let seq: UInt64?
  public let aud: String
  public let sub: String?
  public let rp: String?
  public let ep: [String]
  public let exp: UInt64?
  public let rq: UInt64
  public let rs: String

  private enum CodingKeys: String, CodingKey {
    case v, host, sid, k, sh, id, seq, aud, sub, rp, ep, exp, rq, rs
  }
}

/// Hint dropped while building a signed share URI.
public struct ShareDroppedHint: Codable, Equatable, Sendable {
  public let hint: String
  public let reason: String
}

/// Options for `TendrilEndpoint.issueShareUri(_:)`.
public struct IssueShareOptions: Codable, Equatable, Sendable {
  public var caps: [String]
  public var label: String?
  public var ttlSecs: UInt64?
  public var audience: String?
  public var maxDevices: UInt8?
  public var subjectB64: String?
  public var maxConcurrent: UInt16?
  public var hostName: String?
  public var advertiseLocal: Bool

  public init(
    caps: [String],
    label: String? = nil,
    ttlSecs: UInt64? = nil,
    audience: String? = nil,
    maxDevices: UInt8? = nil,
    subjectB64: String? = nil,
    maxConcurrent: UInt16? = nil,
    hostName: String? = nil,
    advertiseLocal: Bool = false
  ) {
    self.caps = caps
    self.label = label
    self.ttlSecs = ttlSecs
    self.audience = audience
    self.maxDevices = maxDevices
    self.subjectB64 = subjectB64
    self.maxConcurrent = maxConcurrent
    self.hostName = hostName
    self.advertiseLocal = advertiseLocal
  }

  private enum CodingKeys: String, CodingKey {
    case caps
    case label
    case ttlSecs = "ttl_secs"
    case audience
    case maxDevices = "max_devices"
    case subjectB64 = "subject_b64"
    case maxConcurrent = "max_concurrent"
    case hostName = "host_name"
    case advertiseLocal = "advertise_local"
  }
}

/// Result of `TendrilEndpoint.issueShareUri(_:)`.
public struct IssuedShareUri: Codable, Equatable, Sendable {
  public let shareId: String
  public let uri: String
  public let uriLen: Int
  public let qrVersionM: UInt8
  public let routeSeq: UInt64
  public let expiresAt: UInt64?
  public let audience: String
  public let caps: [String]
  public let dropped: [ShareDroppedHint]

  private enum CodingKeys: String, CodingKey {
    case shareId = "share_id"
    case uri
    case uriLen = "uri_len"
    case qrVersionM = "qr_version_m"
    case routeSeq = "route_seq"
    case expiresAt = "expires_at"
    case audience
    case caps
    case dropped
  }
}

/// Redacted summary of a device that claimed a slot on a `claim` share.
public struct ClaimedShareDevice: Codable, Equatable, Sendable {
  public let deviceId: String
  public let name: String?
  public let claimedAt: UInt64
  public let kicked: Bool

  private enum CodingKeys: String, CodingKey {
    case deviceId = "device_id"
    case name
    case claimedAt = "claimed_at"
    case kicked
  }
}

/// Redacted summary of a host share link (never includes `sk` or `transport_seed`).
public struct ShareSummary: Codable, Equatable, Sendable {
  public let shareId: String
  public let label: String?
  public let audience: String
  public let subjectB64: String?
  public let caps: [String]
  public let createdAt: UInt64
  public let expiresAt: UInt64?
  public let maxDevices: UInt8?
  public let maxConcurrent: UInt16
  public let p2pMode: String
  public let claimedDevices: [ClaimedShareDevice]

  private enum CodingKeys: String, CodingKey {
    case shareId = "share_id"
    case label
    case audience
    case subjectB64 = "subject_b64"
    case caps
    case createdAt = "created_at"
    case expiresAt = "expires_at"
    case maxDevices = "max_devices"
    case maxConcurrent = "max_concurrent"
    case p2pMode = "p2p_mode"
    case claimedDevices = "claimed_devices"
  }
}

/// Options for `TendrilEndpoint.connectShare(_:options:)`.
public struct ConnectShareOptions: Codable, Equatable, Sendable {
  public var endpoint: String?
  public var name: String?
  public var stream: Bool?
  public var anchorSigningPubB64: String?
  public var anchorGrantJson: String?
  public var idleTimeoutMs: UInt64?
  public var ephemeralIdentity: Bool?

  public init(
    endpoint: String? = nil,
    name: String? = nil,
    stream: Bool? = nil,
    anchorSigningPubB64: String? = nil,
    anchorGrantJson: String? = nil,
    idleTimeoutMs: UInt64? = nil,
    ephemeralIdentity: Bool? = nil
  ) {
    self.endpoint = endpoint
    self.name = name
    self.stream = stream
    self.anchorSigningPubB64 = anchorSigningPubB64
    self.anchorGrantJson = anchorGrantJson
    self.idleTimeoutMs = idleTimeoutMs
    self.ephemeralIdentity = ephemeralIdentity
  }

  private enum CodingKeys: String, CodingKey {
    case endpoint
    case name
    case stream
    case anchorSigningPubB64 = "anchor_signing_pub_b64"
    case anchorGrantJson = "anchor_grant_json"
    case idleTimeoutMs = "idle_timeout_ms"
    case ephemeralIdentity = "ephemeral_identity"
  }
}

private func encodeShareOptionsJson<T: Encodable>(_ value: T) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  var data = try encoder.encode(value)
  defer { data.resetBytes(in: 0..<data.count) }
  return String(decoding: data, as: UTF8.self)
}

private func decodeShareJson<T: Decodable>(_ json: String, as type: T.Type) throws -> T {
  do {
    return try JSONDecoder().decode(T.self, from: Data(json.utf8))
  } catch {
    throw TendrilError.ffi(code: TENDRIL_ERR_INTERNAL.rawValue, message: "unexpected share result")
  }
}

/// Parses a signed `tendril://share` URI (or `#` fragment wrapper) and returns its redacted
/// fields without `sk`.
public func parseShareUri(_ uri: String) throws -> ShareUriInfo {
  let json: String = try withValidatedCString(uri, name: "uri") { cUri in
    var out: UnsafeMutablePointer<CChar>?
    let rc = tendril_parse_share_uri_json(cUri, &out)
    guard rc == TENDRIL_OK.rawValue else {
      throw shareError(rc, fallback: "tendril_parse_share_uri_json failed")
    }
    return takeOutCString(out)
  }
  return try decodeShareJson(json, as: ShareUriInfo.self)
}

extension TendrilEndpoint {
  /// Creates and persists a revocable share link and returns its signed URI.
  public func issueShareUri(_ options: IssueShareOptions) throws -> IssuedShareUri {
    let optionsJson = try encodeShareOptionsJson(options)
    let json: String = try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withValidatedCString(optionsJson, name: "options") { cOpts in
          tendril_endpoint_issue_share_uri(h, cOpts, &out)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw shareError(rc, fallback: "tendril_endpoint_issue_share_uri failed")
        }
        return takeOutCString(out)
      }
    }
    return try decodeShareJson(json, as: IssuedShareUri.self)
  }

  /// Lists redacted summaries of all live share links without `sk` or `transport_seed`.
  public func listShares() throws -> [ShareSummary] {
    let json: String = try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_endpoint_list_shares_json(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw shareError(rc, fallback: "tendril_endpoint_list_shares_json failed")
        }
        return takeOutCString(out)
      }
    }
    return try decodeShareJson(json, as: [ShareSummary].self)
  }

  /// Immediately withdraws `shareId` and tears down its isolated listeners.
  public func withdrawShare(_ shareId: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(shareId, name: "shareId") { cSid in
          tendril_endpoint_withdraw_share(h, cSid)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw shareError(rc, fallback: "tendril_endpoint_withdraw_share failed")
        }
      }
    }
  }

  /// Marks `deviceId` as kicked on claim share `shareId` without revoking paired peers.
  public func kickShareDevice(_ shareId: String, _ deviceId: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(shareId, name: "shareId") { cSid in
          try withValidatedCString(deviceId, name: "deviceId") { cDev in
            tendril_endpoint_kick_share_device(h, cSid, cDev)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw shareError(rc, fallback: "tendril_endpoint_kick_share_device failed")
        }
      }
    }
  }

  /// Connects to a signed `tendril://share` URI without reading or mutating the roster.
  public func connectShare(
    _ shareUri: String,
    options: ConnectShareOptions? = nil
  ) throws -> TendrilSession {
    let optionsJson = try options.map { try encodeShareOptionsJson($0) }
    return try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        let raw = try withValidatedCString(shareUri, name: "shareUri") { cUri in
          try withOptionalValidatedCString(optionsJson, name: "options") { cOpts in
            tendril_session_connect_share(h, cUri, cOpts)
          }
        }
        guard let raw else {
          throw shareError(
            TENDRIL_ERR_INTERNAL.rawValue,
            fallback: "tendril_session_connect_share failed"
          )
        }
        return TendrilSession(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }
}
