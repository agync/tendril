import CTendril
import Foundation
#if canImport(Network)
import Network
#endif

/// The least time between the starts of two attempts, whatever the application calls.
private let minGapMs: Int64 = 1_000

/// What a `TendrilConnection` connects with (see `TendrilEndpoint.connectWithOptions`) and how it
/// retries: `retryInitialMs`, doubled up to `retryMaxMs` and multiplied by a random 0.5 to 1.0,
/// and never less than a second from one start to the next. `stream_busy` starts at
/// `busyRetryInitialMs`. The attempt count starts again once a session has lasted
/// `stableAfterMs`.
///
/// Set `skipHeldGrant` when the host drops each session right after the connect because of the
/// grant kept from it, as a 0.5 host does once it has revoked that grant.
public struct TendrilConnectionOptions: Sendable, Equatable {
  public var wire: Int
  public var grantJson: String?
  public var skipHeldGrant: Bool
  public var routePolicy: String?
  public var relayHost: String?
  public var endpoint: String?
  public var stream: Bool
  public var idleTimeoutMs: UInt64?
  public var retryInitialMs: UInt32
  public var retryMaxMs: UInt32
  public var busyRetryInitialMs: UInt32
  public var stableAfterMs: UInt32

  public init(
    wire: Int = 1,
    grantJson: String? = nil,
    skipHeldGrant: Bool = false,
    routePolicy: String? = nil,
    relayHost: String? = nil,
    endpoint: String? = nil,
    stream: Bool = false,
    idleTimeoutMs: UInt64? = nil,
    retryInitialMs: UInt32 = 1_000,
    retryMaxMs: UInt32 = 60_000,
    busyRetryInitialMs: UInt32 = 5_000,
    stableAfterMs: UInt32 = 30_000
  ) {
    self.wire = wire
    self.grantJson = grantJson
    self.skipHeldGrant = skipHeldGrant
    self.routePolicy = routePolicy
    self.relayHost = relayHost
    self.endpoint = endpoint
    self.stream = stream
    self.idleTimeoutMs = idleTimeoutMs
    self.retryInitialMs = retryInitialMs
    self.retryMaxMs = retryMaxMs
    self.busyRetryInitialMs = busyRetryInitialMs
    self.stableAfterMs = stableAfterMs
  }

  /// `grantJson`, a blank one as none.
  internal var grant: String? {
    grantJson?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? grantJson : nil
  }

  /// Refuses what no connect could use.
  internal func check() throws {
    func require(_ ok: Bool, _ message: String) throws {
      if !ok { throw TendrilError.invalidArgument(message) }
    }
    try require(wire == 1 || wire == 2, "wire must be 1 or 2")
    try require(idleTimeoutMs != 0, "idleTimeoutMs must be at least 1")
    try require(retryInitialMs >= 1 && busyRetryInitialMs >= 1, "a retry time must be at least 1")
    try require(retryMaxMs >= retryInitialMs, "retryMaxMs must not be below retryInitialMs")
    if let grant {
      let object = try? JSONSerialization.jsonObject(with: Data(grant.utf8))
      try require(object is [String: Any], "grantJson must be one JSON object")
    }
  }
}

/// The state of a `TendrilConnection`, for the UI.
public enum TendrilConnectionState: Equatable, Sendable {
  /// No session, and none is being made.
  case idle
  case connecting(attempt: Int)
  /// There is a session. A dead path shows only once the application reports it.
  case connected
  /// The next attempt comes in `retryInMs`, or when the network is back if it is `nil`. `code`
  /// is why: the stable code of the failure, else `connect_failed`, `session_lost` or
  /// `no_network`.
  case waiting(retryInMs: UInt64?, code: String)
  /// No more attempts until `retry()`. `refusal` is set for a refusal.
  case gaveUp(code: String, refusal: TendrilRefusal?)
  case closed
}

/// Why an attempt or a session ended, and whether another attempt can help.
internal struct ConnectionFailure: Equatable {
  var code: String
  var refusal: TendrilRefusal?
  var giveUp: Bool
}

private let giveUpCodes: Set<String> = [
  "endpoint_closed",
  "incomplete_pin",
  "invalid_argument",
  "invalid_pairing_uri",
  "peer_not_found",
  "peer_revoked",
  "stream_already_open",
  "stream_denied",
  "stream_invalid_config",
  "stream_not_negotiated",
  "stream_protocol",
  "stream_session",
  "stream_unsupported",
  "version_downgrade",
]

/// Gives up only for a mistake this device made itself, or the authenticated answer of the host.
/// What someone on the path can cause is retried, so one bad answer does not stop the connection.
///
/// | code | where the C ABI produces it | then |
/// |---|---|---|
/// | `endpoint_closed` (the binding) | before the dial | give up |
/// | `invalid_argument`: options or a grant it cannot read (no code) | before the dial | give up |
/// | `invalid_pairing_uri`: a bad endpoint string or relay key | this device's endpoint string | give up |
/// | `peer_not_found`, `peer_revoked`, `incomplete_pin` | this device's roster | give up |
/// | `version_downgrade`: Wire v1 asked of a host pinned to v2 | this device's roster | give up |
/// | `peer_pending` | this device's roster, until a confirmation | retry |
/// | `refused*`, the final `stream_*` codes | the authenticated host | give up |
/// | `noise`, `invalid_signature`, `protocol_violation`, `protocol`, `io`, any other | after the dial, or either side of it | retry |
internal func classifyFailure(_ error: (any Error)?, fallback: String) -> ConnectionFailure {
  var cause = error
  var reported = ""
  if let failed = cause as? TendrilCodedFailure {
    reported = failed.code
    cause = failed.error
  }
  if let write = cause as? TendrilStreamWriteError {
    cause = write.underlying
  }
  let code: String
  switch cause as? TendrilError {
  case .refused(let refusal)?:
    return ConnectionFailure(code: refusal.code, refusal: refusal, giveUp: true)
  case .stream(let stable, _)?, .grant(let stable, _)?, .pairing(let stable, _)?:
    code = stable
  default:
    code = reported.isEmpty ? fallback : reported
  }
  let refusal = TendrilRefusal(code: code)
  return ConnectionFailure(
    code: code, refusal: refusal, giveUp: refusal != nil || giveUpCodes.contains(code))
}

/// The fallback of `classifyFailure` for a failed connect, where an error without a code can be
/// about the options. From a call on a session the same error is the application's own.
private func connectFallback(_ error: any Error) -> String {
  switch ((error as? TendrilCodedFailure)?.error ?? error) as? TendrilError {
  case .invalidArgument(_)?:
    return "invalid_argument"
  case .ffi(_, let message)? where message.hasPrefix("invalid options_json: "):
    return "invalid_argument"
  default:
    return "connect_failed"
  }
}

/// The clock, the random source and the queues of a connection.
internal protocol ConnectionRuntime: Sendable {
  func nowMs() -> Int64
  /// From 0 up to 1.
  func random() -> Double
  /// Runs `task` on the queue that connects.
  func connectThread(_ task: @escaping @Sendable () -> Void)
  func after(_ delayMs: Int64, _ task: @escaping @Sendable () -> Void)
  /// Runs `task` on the queue of the listener, in the order of the calls.
  func deliver(_ task: @escaping @Sendable () -> Void)
}

internal struct QueueRuntime: ConnectionRuntime {
  private let connects = DispatchQueue(label: "dev.tendril.connection.connect")
  private let states = DispatchQueue(label: "dev.tendril.connection.state")

  func nowMs() -> Int64 {
    Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
  }

  func random() -> Double {
    Double.random(in: 0..<1)
  }

  func connectThread(_ task: @escaping @Sendable () -> Void) {
    connects.async(execute: task)
  }

  func after(_ delayMs: Int64, _ task: @escaping @Sendable () -> Void) {
    connects.asyncAfter(deadline: .now() + .milliseconds(Int(delayMs)), execute: task)
  }

  func deliver(_ task: @escaping @Sendable () -> Void) {
    states.async(execute: task)
  }
}

/// The cancellation flag of one `sessionAsync` call, guarded by the condition of its connection.
internal final class ConnectionCaller: @unchecked Sendable {
  var cancelled = false
}

/// The state machine of `TendrilConnection`, for any kind of session.
internal final class ConnectionCore<Session: AnyObject & Sendable>: @unchecked Sendable {
  /// The outcome of the next attempt, which the callers of `session` share.
  private final class Pending {
    var waiters = 0
    var done = false
    var session: Session?
    var error: (any Error)?
  }

  private let options: TendrilConnectionOptions
  private let runtime: any ConnectionRuntime
  private let connect: @Sendable () throws -> Session
  private let release: @Sendable (Session) -> Void

  // Guarded by cond. No call into the binding or the application holds it.
  private let cond = NSCondition()
  private var current = TendrilConnectionState.idle
  private var live: Session?
  private var pending: Pending?
  private var gaveUp: TendrilConnectionState?
  private var gaveUpError: (any Error)?
  private var wanted = false
  private var once = false
  private var connecting = false
  private var discard = false
  private var closed = false
  private var available = true
  private var network: String?
  private var otherNetworks = 0
  private var freshStarts = 0
  private var closingPauses = 0
  private var failures = 0
  /// The number of the attempt that runs.
  private var running = 0
  private var lastCode = "connect_failed"
  private var connectedAt: Int64 = 0
  private var attemptAt: Int64?
  private var notBefore: Int64 = 0
  /// How far `session` may cut the wait for a retry.
  private var soonest: Int64 = 0
  private var timerId = 0
  /// When the armed timer is due, `nil` when none is.
  private var timerAt: Int64?
  private var waitMs: Int64 = 0

  // Confined to the delivery queue of the runtime.
  private var listener: (@Sendable (TendrilConnectionState) -> Void)?
  private var delivered = TendrilConnectionState.idle
  private var streams: [UUID: AsyncStream<TendrilConnectionState>.Continuation] = [:]

  /// Runs `sessionAsync` calls, which block while they wait.
  private let asyncCalls = DispatchQueue(label: "dev.tendril.connection.wait", attributes: .concurrent)

  init(
    options: TendrilConnectionOptions,
    runtime: any ConnectionRuntime,
    connect: @escaping @Sendable () throws -> Session,
    release: @escaping @Sendable (Session) -> Void,
    listener: (@Sendable (TendrilConnectionState) -> Void)?
  ) {
    self.options = options
    self.runtime = runtime
    self.connect = connect
    self.release = release
    self.listener = listener
  }

  var state: TendrilConnectionState {
    locked { current }
  }

  var liveSession: Session? {
    locked { live }
  }

  var waiting: Int {
    locked { pending?.waiters ?? 0 }
  }

  func states() -> AsyncStream<TendrilConnectionState> {
    AsyncStream { continuation in
      let id = UUID()
      continuation.onTermination = { [weak self] _ in
        guard let self else { return }
        self.runtime.deliver { self.streams[id] = nil }
      }
      self.runtime.deliver {
        continuation.yield(self.delivered)
        if self.delivered == .closed {
          continuation.finish()
        } else {
          self.streams[id] = continuation
        }
      }
    }
  }

  func session(timeoutMs: UInt64, caller: ConnectionCaller = ConnectionCaller()) throws -> Session {
    let deadline =
      timeoutMs == UInt64.max
      ? Date.distantFuture : Date(timeIntervalSinceNow: Double(timeoutMs) / 1000)
    cond.lock()
    defer { cond.unlock() }
    let pausesBefore = closingPauses
    // A session can end before its caller wakes: then the wait goes on.
    while true {
      if closed { throw TendrilError.closed }
      if caller.cancelled || closingPauses != pausesBefore { throw CancellationError() }
      if let live { return live }
      if let gaveUpError { throw gaveUpError }
      discard = false
      let wait = pending ?? Pending()
      pending = wait
      wait.waiters += 1
      // Runs at the end of this pass, before the unlock.
      defer {
        if !wait.done {
          wait.waiters -= 1
          settle()
        }
      }
      notBefore = min(notBefore, soonest)
      settle()
      while !wait.done {
        if caller.cancelled { throw CancellationError() }
        if Date() >= deadline { throw TendrilError.wouldBlock }
        _ = cond.wait(until: deadline)
      }
      if let error = wait.error { throw error }
    }
  }

  func sessionAsync(timeoutMs: UInt64) async throws -> Session {
    let caller = ConnectionCaller()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation {
        (continuation: CheckedContinuation<Session, Error>) in
        self.asyncCalls.async {
          continuation.resume(
            with: Result { try self.session(timeoutMs: timeoutMs, caller: caller) })
        }
      }
    } onCancel: {
      self.locked {
        caller.cancelled = true
        self.cond.broadcast()
      }
    }
  }

  func resume() {
    locked {
      if closed { return }
      // Again while resumed changes nothing: the wait and its count stay.
      if !wanted { startAfresh() }
      wanted = true
      discard = false
      settle()
    }
  }

  func pause(closeSession: Bool) {
    if let old = locked({ pauseLocked(closeSession: closeSession) }) { release(old) }
  }

  /// `pause` under the lock: the session for the caller to release.
  func pauseLocked(closeSession: Bool) -> Session? {
    if closed { return nil }
    wanted = false
    once = false
    var old: Session?
    if closeSession {
      old = takeLive()
      closingPauses += 1
      discard = connecting
      finish(nil, CancellationError())
    }
    settle()
    return old
  }

  func networkChanged(available: Bool, network: String?) {
    let dead: Session? = locked {
      if closed { return nil }
      let back = available && !self.available
      self.available = available
      var dead: Session?
      if available {
        let other = network != nil && self.network != nil && network != self.network
        // A report without a network forgets the last one, unless a session or a connect is on it.
        if network != nil || (live == nil && !connecting) { self.network = network }
        if other {
          otherNetworks += 1
          dead = takeLive()
        }
        if back || other { startAfresh() }
      }
      settle()
      return dead
    }
    if let dead { release(dead) }
  }

  func lost(_ session: Session, error: (any Error)?) {
    if locked({ lostLocked(session, error: error) }) { release(session) }
  }

  /// `lost` under the lock: true when the caller has to release the session.
  func lostLocked(_ session: Session, error: (any Error)?) -> Bool {
    if live !== session { return false }
    _ = takeLive()
    let failure = classifyFailure(error, fallback: "session_lost")
    let ended = TendrilError.ffi(
      code: TENDRIL_ERR_CLOSED.rawValue, message: "the session ended: \(failure.code)")
    failed(failure, error ?? ended)
    settle()
    return true
  }

  func retry() {
    locked {
      if closed { return }
      gaveUp = nil
      gaveUpError = nil
      discard = false
      failures = 0
      once = live == nil && !connecting
      notBefore = runtime.nowMs()
      settle()
    }
  }

  func close() {
    if let old = locked({ closeLocked() }) { release(old) }
  }

  /// `close` under the lock: the session for the caller to release.
  func closeLocked() -> Session? {
    if closed { return nil }
    closed = true
    let old = live
    live = nil
    finish(nil, TendrilError.closed)
    settle()
    return old
  }

  private func locked<T>(_ body: () throws -> T) rethrows -> T {
    cond.lock()
    defer { cond.unlock() }
    return try body()
  }

  /// Takes the live session out, for the caller to release.
  private func takeLive() -> Session? {
    guard let old = live else { return nil }
    live = nil
    if runtime.nowMs() - connectedAt >= Int64(options.stableAfterMs) { failures = 0 }
    lastCode = "session_lost"
    return old
  }

  /// After a resume or a change of the network: at once, and the count starts again.
  private func startAfresh() {
    failures = 0
    freshStarts += 1
    notBefore = runtime.nowMs()
  }

  private func needed() -> Bool {
    wanted || once || (pending?.waiters ?? 0) > 0
  }

  /// After every change: starts or schedules the attempt that is due, then publishes.
  private func settle() {
    let due = !closed && needed() && available && !connecting && live == nil && gaveUp == nil
    // The one place that plans a start.
    let start = attemptAt.map { max(notBefore, $0 + minGapMs) } ?? notBefore
    let wait = start - runtime.nowMs()
    if !due || wait <= 0 {
      timerAt = nil
      timerId += 1
      if due {
        once = false
        connecting = true
        running = failures + 1
        let network = otherNetworks
        let fresh = freshStarts
        runtime.connectThread { [weak self] in
          self?.attempt(network, fresh)
        }
      }
    } else if timerAt != start {
      timerId += 1
      timerAt = start
      waitMs = wait
      let id = timerId
      runtime.after(wait) { [weak self] in
        self?.onTimer(id)
      }
    }
    publish()
  }

  private func onTimer(_ id: Int) {
    locked {
      if id != timerId { return }
      timerAt = nil
      notBefore = runtime.nowMs()
      settle()
    }
  }

  private func attempt(_ networkAtStart: Int, _ freshAtStart: Int) {
    let gone: Bool = locked {
      if closed { return true }
      // Taken here: the queue that connects can be late.
      attemptAt = runtime.nowMs()
      return false
    }
    if gone { return }
    let result = Result { try connect() }
    let unwanted: Session? = locked {
      connecting = false
      var unwanted: Session?
      switch result {
      case .success(let made):
        if closed || discard || otherNetworks != networkAtStart {
          unwanted = made
          lastCode = "session_lost"
          notBefore = runtime.nowMs()
        } else {
          live = made
          connectedAt = runtime.nowMs()
          finish(made, nil)
        }
      case .failure(let cause):
        if closed { break }
        // Callers get the error of the binding, not the carrier of its code.
        let error = (cause as? TendrilCodedFailure)?.error ?? cause
        // A network that left or changed, or a resume: the waiting callers get the next attempt.
        let changedUnder = !available || freshStarts != freshAtStart
        failed(
          classifyFailure(cause, fallback: connectFallback(cause)), error,
          keepWaiters: changedUnder)
        if freshStarts != freshAtStart {
          failures = 0
          notBefore = runtime.nowMs()
        }
      }
      discard = false
      settle()
      return unwanted
    }
    if let unwanted { release(unwanted) }
  }

  private func failed(
    _ failure: ConnectionFailure, _ error: any Error, keepWaiters: Bool = false
  ) {
    failures += 1
    lastCode = failure.code
    if failure.giveUp || !keepWaiters { finish(nil, error) }
    if failure.giveUp {
      gaveUp = .gaveUp(code: failure.code, refusal: failure.refusal)
      gaveUpError = error
    } else {
      let first =
        failure.code == "stream_busy" ? options.busyRetryInitialMs : options.retryInitialMs
      let full = min(Double(options.retryMaxMs), Double(first) * pow(2.0, Double(failures - 1)))
      let now = runtime.nowMs()
      notBefore = now + jittered(full)
      soonest = now + max(minGapMs, jittered(1_000 * Double(min(failures, 10))))
    }
  }

  private func jittered(_ ms: Double) -> Int64 {
    Int64(ms * (0.5 + runtime.random() / 2))
  }

  private func finish(_ session: Session?, _ error: (any Error)?) {
    guard let wait = pending else { return }
    pending = nil
    wait.session = session
    wait.error = error
    wait.done = true
    cond.broadcast()
  }

  private func publish() {
    let next: TendrilConnectionState
    if closed {
      next = .closed
    } else if live != nil {
      next = .connected
    } else if connecting {
      next = .connecting(attempt: running)
    } else if let gaveUp {
      next = gaveUp
    } else if !needed() {
      next = .idle
    } else if !available {
      next = .waiting(retryInMs: nil, code: "no_network")
    } else {
      next = .waiting(retryInMs: UInt64(max(waitMs, 0)), code: lastCode)
    }
    if next == current { return }
    current = next
    runtime.deliver {
      self.delivered = next
      self.listener?(next)
      for stream in self.streams.values {
        stream.yield(next)
        if next == .closed { stream.finish() }
      }
      if next == .closed {
        self.streams = [:]
        // The listener often holds the connection: let both go.
        self.listener = nil
      }
    }
  }
}

/// Keeps a session to one host: it connects again on use, after a loss the application reports,
/// on a network change and on resume. It never resumes an old session and never repeats the
/// application's work: every session is a new one.
///
/// Two attempts never start less than a second apart, whatever is called.
///
/// The session belongs to the connection: do not free it, report a failed call with `lost`. The
/// endpoint stays the application's: close the connection before it. Every method may be called
/// from any thread, also from the listener and from a consumer of `states()`.
///
/// A suspended app has no connection: call `pause()` when it goes away and `resume()` when it is
/// back. A `resume()` without a `pause()` before it changes nothing.
public final class TendrilConnection: Sendable {
  private let core: ConnectionCore<TendrilSession>

  /// `onState` gets each new state in order, on a queue of this connection. The connection holds
  /// it until `close()`, so it must not hold the owner of the connection strongly.
  ///
  /// Throws `TendrilError.invalidArgument` for options that no connect could use.
  public init(
    endpoint: TendrilEndpoint,
    targetHostId: String,
    options: TendrilConnectionOptions = TendrilConnectionOptions(),
    onState: (@Sendable (TendrilConnectionState) -> Void)? = nil
  ) throws {
    try options.check()
    core = ConnectionCore(
      options: options,
      runtime: QueueRuntime(),
      connect: {
        do {
          return try endpoint.connectReportingCode(
            targetHostId: targetHostId,
            wire: options.wire,
            grantJson: options.grant,
            endpoint: options.endpoint,
            recoveryUri: nil,
            replaceRoutes: nil,
            routePolicy: options.routePolicy,
            relayHost: options.relayHost,
            idleTimeoutMs: options.idleTimeoutMs,
            skipHeldGrant: options.skipHeldGrant,
            stream: options.stream
          )
        } catch TendrilError.closed {
          throw TendrilCodedFailure(code: "endpoint_closed", error: .closed)
        }
      },
      release: { $0.free() },
      listener: onState
    )
  }

  deinit {
    core.close()
  }

  public var state: TendrilConnectionState {
    core.state
  }

  /// The live session, or `nil`. It never connects and leaves a wait for a retry alone.
  public var liveSession: TendrilSession? {
    core.liveSession
  }

  /// The current state and then every new one, ending after `closed`.
  public func states() -> AsyncStream<TendrilConnectionState> {
    core.states()
  }

  /// The live session, else connects and waits for it. Callers at the same time share one
  /// connect. After `timeoutMs` this throws `TendrilError.wouldBlock` and the attempt goes on. A
  /// wait for a retry is cut short: after n failures in a row to n seconds at the earliest, at
  /// most 10, times a random 0.5 to 1.0 and never under one. It is for an action of the user: a
  /// worker waits for `connected`.
  ///
  /// Throws what the connect threw, after `gaveUp` that error again without a connect, and
  /// `CancellationError` if `pause(closeSession: true)` ends the wait. Blocks: do not call it on
  /// the cooperative pool, use `sessionAsync` there.
  public func session(timeoutMs: UInt64 = 30_000) throws -> TendrilSession {
    try core.session(timeoutMs: timeoutMs)
  }

  /// `session` for a task. A cancelled task stops waiting, the attempt goes on.
  public func sessionAsync(timeoutMs: UInt64 = 30_000) async throws -> TendrilSession {
    try await core.sessionAsync(timeoutMs: timeoutMs)
  }

  /// The app is in front or in use: keep a session, and connect again by itself after a loss. It
  /// changes nothing on a connection that is resumed already, so `pause` when the app goes away.
  public func resume() {
    core.resume()
  }

  /// Connect no more by itself. The live session stays until it breaks, or ends now with
  /// `closeSession`, which also drops a connect that is running.
  public func pause(closeSession: Bool = false) {
    core.pause(closeSession: closeSession)
  }

  /// Reports the default network. Without one there are no attempts. With one again, or with
  /// another one, an attempt starts at once. Another `network` than the last one also ends the
  /// live session, which is on a dead path. `TendrilNetworkMonitor` calls this.
  public func networkChanged(available: Bool, network: String? = nil) {
    core.networkChanged(available: available, network: network)
  }

  /// A call on `session` failed with `error`, or the session ended (`nil`). Ignored unless it is
  /// the current session. Closes it and decides by the code whether to connect again. Pass a
  /// refusal from a `closed` event as `TendrilRefusal(closedEventJson:).map(TendrilError.refused)`.
  public func lost(_ session: TendrilSession, error: (any Error)? = nil) {
    core.lost(session, error: error)
  }

  /// The user tries again after `gaveUp`. A paused connection makes one attempt: resume it to
  /// keep trying.
  public func retry() {
    core.retry()
  }

  /// Ends everything and closes the session. It does not wait for a running connect, whose
  /// session is closed when it arrives; `TendrilEndpoint.close` does wait for it.
  public func close() {
    core.close()
  }
}

#if canImport(Network)
/// Optional: reports the path of an `NWPathMonitor` to a `TendrilConnection` between `start()`
/// and `stop()`.
///
/// A network is told from another by the preferred interface (type and name) and the kind of the
/// local endpoint, which a monitor's path usually leaves out. iOS does not tell which Wi-Fi
/// network an interface is on, so a move between two of them that keeps the interface is not seen
/// as another network: the call that fails on the old session has to be reported with `lost`.
public final class TendrilNetworkMonitor: @unchecked Sendable {
  private let connection: TendrilConnection
  private let queue = DispatchQueue(label: "dev.tendril.connection.path")
  private let lock = NSLock()
  private var monitor: NWPathMonitor?

  public init(connection: TendrilConnection) {
    self.connection = connection
  }

  deinit {
    stop()
  }

  public func start() {
    lock.lock()
    defer { lock.unlock() }
    guard monitor == nil else { return }
    let next = NWPathMonitor()
    next.pathUpdateHandler = { [connection] path in
      connection.networkChanged(
        available: path.status == .satisfied, network: Self.identity(of: path))
    }
    next.start(queue: queue)
    monitor = next
  }

  public func stop() {
    lock.lock()
    let old = monitor
    monitor = nil
    lock.unlock()
    guard let old else { return }
    old.cancel()
    // Nothing reports the network any more, so do not hold the connection back. After the updates
    // that are already queued.
    queue.async { [connection] in
      connection.networkChanged(available: true)
    }
  }

  private static func identity(of path: NWPath) -> String? {
    guard let interface = path.availableInterfaces.first else { return nil }
    let local: String
    switch path.localEndpoint {
    case .hostPort(let host, _)?:
      switch host {
      case .ipv4: local = "ipv4"
      case .ipv6: local = "ipv6"
      default: local = "name"
      }
    case nil: local = "none"
    default: local = "other"
    }
    return "\(interface.type):\(interface.name):\(local)"
  }
}
#endif
