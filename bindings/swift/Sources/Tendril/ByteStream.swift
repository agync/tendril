import CTendril
import Foundation

/// Options of `TendrilSession.openStream`. A `nil` keeps the default, and a value out of its
/// bounds fails with `stream_invalid_config`.
public struct TendrilStreamOptions: Sendable, Equatable {
  /// The most bytes the peer sends ahead of what was read here, 64 KiB to 16 MiB (default 1 MiB).
  public var window: UInt32?
  /// The same limit for this side's writes (default 16 MiB).
  public var maxSendWindow: UInt32?
  /// A capability the grant of the session must allow, checked at the open and every second.
  public var requiredCap: String?
  /// The PING interval, 1000 to 3600000, or 0 for off. By default an accepted stream sends one
  /// every 60 s and a dialed one none.
  public var keepaliveMs: UInt64?

  public init(
    window: UInt32? = nil,
    maxSendWindow: UInt32? = nil,
    requiredCap: String? = nil,
    keepaliveMs: UInt64? = nil
  ) {
    self.window = window
    self.maxSendWindow = maxSendWindow
    self.requiredCap = requiredCap
    self.keepaliveMs = keepaliveMs
  }

  internal func json() throws -> String? {
    var fields: [String: Any] = [:]
    if let window { fields["window"] = window }
    if let maxSendWindow { fields["max_send_window"] = maxSendWindow }
    if let requiredCap { fields["required_cap"] = requiredCap }
    if let keepaliveMs { fields["keepalive_ms"] = keepaliveMs }
    if fields.isEmpty {
      return nil
    }
    let data = try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])
    return String(decoding: data, as: UTF8.self)
  }
}

/// A write of a `TendrilByteStream` that did not finish. Go on after `bytesAccepted` bytes.
/// Accepted is not delivered.
public struct TendrilStreamWriteError: Error, Sendable {
  public let bytesAccepted: Int
  /// `TendrilError.wouldBlock` after the time limit, a `CancellationError` after the task of
  /// `writeAsync` was cancelled, else the failure of the stream.
  public let underlying: any Error
}

/// `ffiError` for the stream calls: a failure with a stable core code that is no refusal is
/// `.stream(code:message:)`.
internal func streamError(_ code: Int32, fallback: String) -> TendrilError {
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
  if !stableCode.isEmpty {
    return .stream(code: stableCode, message: msg)
  }
  if code == TENDRIL_ERR_INVALID_ARG.rawValue {
    return .invalidArgument(msg.isEmpty ? fallback : msg)
  }
  return .ffi(code: code, message: msg.isEmpty ? fallback : msg)
}

private func streamClosedError() -> TendrilError {
  .stream(code: "stream_closed", message: "the stream is closed")
}

/// One direction of a stream: one call at a time, so that a cancellation reaches its own call.
private final class StreamTurn: @unchecked Sendable {
  let cond = NSCondition()
  let which: Int32
  // Guarded by cond.
  var holder: StreamCall?
  var busy = false

  init(which: Int32) {
    self.which = which
  }
}

/// The cancellation flag of one async call, guarded by the condition of its turn.
private final class StreamCall: @unchecked Sendable {
  var cancelled = false
}

/// The end of a time limit in nanoseconds of uptime, `nil` for none.
private func streamDeadline(_ timeoutMs: UInt64) -> UInt64? {
  let now = DispatchTime.now().uptimeNanoseconds
  if timeoutMs >= (UInt64.max - now) / 1_000_000 {
    return nil
  }
  return now + timeoutMs * 1_000_000
}

/// The time left in whole milliseconds, rounded up: `UInt64.max` without a limit.
private func streamTimeLeft(_ deadline: UInt64?) -> UInt64 {
  guard let deadline else { return UInt64.max }
  let now = DispatchTime.now().uptimeNanoseconds
  return deadline <= now ? 0 : (deadline - now + 999_999) / 1_000_000
}

/// The byte stream of a session, full-duplex and flow-controlled. Open it with
/// `TendrilSession.openStream`. One read and one write run side by side, and every method may be
/// called from any thread. A time limit or a cancellation leaves the stream as it was: no byte is
/// lost, repeated or reordered.
///
/// The blocking calls block their thread: do not use them on the cooperative pool of Swift
/// concurrency, use `readAsync`, `writeAsync` and `closeAsync` there. Each waiting async call holds
/// a thread of its own, so it holds up no other call and no dispatch queue. That thread is the cost:
/// a pool of idle streams should wait in as few reads as possible.
///
/// End every stream with `close` or `abort`: a stream that is only released may lose bytes the peer
/// has not read. It keeps its session alive. `TendrilSession.free()` ends it as `abort` does.
/// `close` ends it cleanly: after a failure of your own that left the data incomplete, call `abort`,
/// or the peer takes the part for the whole.
public final class TendrilByteStream: @unchecked Sendable {
  /// The most bytes one `read` returns.
  private static let maxRead = 1 << 20

  private let session: TendrilSession
  // Guarded by cond. The handle is freed only when no call is running, and no call starts once
  // closed is set, except the abort.
  private let cond = NSCondition()
  private var handle: OpaquePointer?
  private var activeCalls = 0
  private var closed = false
  private var closeStarted = false
  private var closeDone = false
  private var closeFailure: TendrilError?

  private let readTurn = StreamTurn(which: TENDRIL_STREAM_CANCEL_READ)
  private let writeTurn = StreamTurn(which: TENDRIL_STREAM_CANCEL_WRITE)

  internal init(handle: OpaquePointer, session: TendrilSession) {
    self.handle = handle
    self.session = session
  }

  deinit {
    if let handle {
      tendril_stream_free(handle)
    }
  }

  // MARK: - Blocking calls

  /// Waits for at least one byte and returns at most `maxLength` (and at most 1 MiB). Throws
  /// `TendrilError.eof` once the peer has ended its side and everything was read,
  /// `TendrilError.wouldBlock` after `timeoutMs` (0 does not wait), and
  /// `TendrilError.stream` when the stream failed or was closed. A cut connection is never `eof`.
  public func read(maxLength: Int, timeoutMs: UInt64 = UInt64.max) throws -> Data {
    try read(maxLength: maxLength, timeoutMs: timeoutMs, call: nil)
  }

  /// Writes all of `data` into the local send buffer, which is not delivery: a `close` that returns
  /// proves only that the peer has read or discarded it, and only an answer of the peer's
  /// application proves that it read it. Every failure is a
  /// `TendrilStreamWriteError` with the count that was accepted, also the end of `timeoutMs`.
  public func write(_ data: Data, timeoutMs: UInt64 = UInt64.max) throws {
    try write(data, timeoutMs: timeoutMs, call: nil)
  }

  /// Ends the write side: every accepted byte still leaves and the peer then reads the end.
  /// Reading goes on. A write that is running fails with `stream_closed`. Does not wait.
  public func shutdownWrite() throws {
    let h = try acquire()
    defer { release() }
    let rc = tendril_stream_shutdown_write(h)
    guard rc == TENDRIL_OK.rawValue else {
      throw streamError(rc, fallback: "tendril_stream_shutdown_write failed")
    }
  }

  /// Ends both sides, drops unread input and waits for `lingerMs` (at most 120000) until the peer
  /// has read or discarded everything and has ended its side too. Returning means that it has.
  ///
  /// The write side ends as with `shutdownWrite`: the peer reads a clean end. After a failure of
  /// your own that left the data incomplete, call `abort` instead, also from a `defer`.
  /// After the wait the stream is aborted and this throws `stream_timeout`; `abort` from another
  /// thread ends the wait. A stream that failed before throws that failure. Running reads and
  /// writes fail with `stream_closed`. A second close waits for the first and ends the same way;
  /// after `abort` it does nothing.
  public func close(lingerMs: UInt64 = 10_000) throws {
    cond.lock()
    guard !closed, let h = handle else {
      while closeStarted && !closeDone {
        cond.wait()
      }
      let failure = closeFailure
      cond.unlock()
      if let failure {
        throw failure
      }
      return
    }
    closed = true
    closeStarted = true
    activeCalls += 1
    cond.unlock()
    wake(readTurn)
    wake(writeTurn)

    let rc = tendril_stream_close(h, lingerMs)
    let failure: TendrilError? =
      rc == TENDRIL_OK.rawValue ? nil : streamError(rc, fallback: "tendril_stream_close failed")
    release()
    retire()

    cond.lock()
    closeFailure = failure
    closeDone = true
    cond.broadcast()
    cond.unlock()
    if let failure {
      throw failure
    }
  }

  /// Ends the stream at once in both directions. Bytes that the peer has not read are lost, and
  /// its calls fail with `stream_reset`. Running reads and writes here fail with `stream_closed`.
  public func abort() {
    cond.lock()
    closed = true
    let h = handle
    if h != nil {
      activeCalls += 1
    }
    cond.unlock()
    if let h {
      _ = tendril_stream_abort(h)
      release()
    }
    wake(readTurn)
    wake(writeTurn)
    retire()
  }

  // MARK: - Async calls

  /// `read` on a thread of its own. Cancelling the task ends the wait with a
  /// `CancellationError`; bytes that were already taken are returned instead, so none is lost.
  public func readAsync(maxLength: Int, timeoutMs: UInt64 = UInt64.max) async throws -> Data {
    try await offload("dev.tendril.stream.read", readTurn) { call in
      try self.read(maxLength: maxLength, timeoutMs: timeoutMs, call: call)
    }
  }

  /// `write` on a thread of its own. Cancelling the task ends the wait with a
  /// `TendrilStreamWriteError`, as every failed write: its `underlying` is a `CancellationError`, so
  /// `catch is CancellationError` does not match it.
  public func writeAsync(_ data: Data, timeoutMs: UInt64 = UInt64.max) async throws {
    try await offload("dev.tendril.stream.write", writeTurn) { call in
      try self.write(data, timeoutMs: timeoutMs, call: call)
    }
  }

  /// `close` on a thread of its own. Cancelling the task does not end it: `abort` does.
  public func closeAsync(lingerMs: UInt64 = 10_000) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      Self.startThread("dev.tendril.stream.close") {
        continuation.resume(with: Result { try self.close(lingerMs: lingerMs) })
      }
    }
  }

  /// Runs a blocking call on a new thread: on a dispatch queue it would hold a worker of the shared
  /// pool, of which there are few, for as long as it waits.
  private static func startThread(_ name: String, _ body: @escaping @Sendable () -> Void) {
    let thread = Thread(block: body)
    thread.name = name
    thread.start()
  }

  private func offload<T: Sendable>(
    _ name: String,
    _ turn: StreamTurn,
    _ body: @escaping @Sendable (StreamCall) throws -> T
  ) async throws -> T {
    let call = StreamCall()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
        Self.startThread(name) {
          continuation.resume(with: Result { try body(call) })
        }
      }
    } onCancel: {
      self.cancel(call, turn)
    }
  }

  // MARK: - Internals

  private func read(maxLength: Int, timeoutMs: UInt64, call: StreamCall?) throws -> Data {
    guard maxLength >= 0 else {
      throw TendrilError.invalidArgument("maxLength must not be negative")
    }
    let deadline = streamDeadline(timeoutMs)
    try takeTurn(readTurn, deadline: deadline, call: call)
    defer { giveTurn(readTurn) }
    let h = try acquire()
    defer { release() }
    var buf = [UInt8](repeating: 0, count: min(maxLength, Self.maxRead))
    var calls = 0
    while true {
      if isCancelled(call, readTurn) {
        throw CancellationError()
      }
      let left = streamTimeLeft(deadline)
      // One call is always made. A poll makes a second one, as a cancellation that was meant for
      // an earlier call can end the first.
      if left == 0 && calls >= (timeoutMs == 0 ? 2 : 1) {
        throw TendrilError.wouldBlock
      }
      calls += 1
      var count = 0
      let rc = buf.withUnsafeMutableBufferPointer { raw in
        tendril_stream_read(h, raw.baseAddress, raw.count, left, &count)
      }
      if rc == TENDRIL_WOULD_BLOCK.rawValue {
        continue
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw streamError(rc, fallback: "tendril_stream_read failed")
      }
      return Data(buf[0..<count])
    }
  }

  private func write(_ data: Data, timeoutMs: UInt64, call: StreamCall?) throws {
    var total = 0
    do {
      let deadline = streamDeadline(timeoutMs)
      try takeTurn(writeTurn, deadline: deadline, call: call)
      defer { giveTurn(writeTurn) }
      let h = try acquire()
      defer { release() }
      try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Void in
        let base = raw.bindMemory(to: UInt8.self).baseAddress
        var calls = 0
        while true {
          if isCancelled(call, writeTurn) {
            throw CancellationError()
          }
          let left = streamTimeLeft(deadline)
          if left == 0 && calls >= (timeoutMs == 0 ? 2 : 1) {
            throw TendrilError.wouldBlock
          }
          calls += 1
          var count = 0
          let rc = tendril_stream_write(
            h, base.map { $0 + total }, raw.count - total, left, &count)
          total += count
          if rc == TENDRIL_OK.rawValue {
            return
          }
          if rc != TENDRIL_WOULD_BLOCK.rawValue {
            throw streamError(rc, fallback: "tendril_stream_write failed")
          }
        }
      }
    } catch {
      throw TendrilStreamWriteError(bytesAccepted: total, underlying: error)
    }
  }

  private var isClosed: Bool {
    cond.lock()
    defer { cond.unlock() }
    return closed
  }

  /// Counts a call on the handle. Internal for the tests, as is `release`.
  internal func acquire() throws -> OpaquePointer {
    cond.lock()
    defer { cond.unlock() }
    guard !closed, let h = handle else {
      throw streamClosedError()
    }
    activeCalls += 1
    return h
  }

  internal func release() {
    cond.lock()
    activeCalls -= 1
    if activeCalls == 0 {
      cond.broadcast()
    }
    cond.unlock()
  }

  /// Waits for the running calls and frees the handle.
  private func retire() {
    cond.lock()
    while activeCalls > 0 {
      cond.wait()
    }
    let h = handle
    handle = nil
    cond.unlock()
    if let h {
      tendril_stream_free(h)
    }
  }

  private func takeTurn(_ turn: StreamTurn, deadline: UInt64?, call: StreamCall?) throws {
    turn.cond.lock()
    defer { turn.cond.unlock() }
    while true {
      if call?.cancelled == true {
        throw CancellationError()
      }
      if isClosed {
        throw streamClosedError()
      }
      if !turn.busy {
        break
      }
      let left = streamTimeLeft(deadline)
      if left == 0 {
        throw TendrilError.wouldBlock
      }
      if deadline == nil {
        turn.cond.wait()
      } else {
        _ = turn.cond.wait(until: Date(timeIntervalSinceNow: Double(left) / 1000))
      }
    }
    turn.busy = true
    turn.holder = call
  }

  private func giveTurn(_ turn: StreamTurn) {
    turn.cond.lock()
    turn.busy = false
    turn.holder = nil
    turn.cond.broadcast()
    turn.cond.unlock()
  }

  private func wake(_ turn: StreamTurn) {
    turn.cond.lock()
    turn.cond.broadcast()
    turn.cond.unlock()
  }

  private func isCancelled(_ call: StreamCall?, _ turn: StreamTurn) -> Bool {
    guard let call else { return false }
    turn.cond.lock()
    defer { turn.cond.unlock() }
    return call.cancelled
  }

  /// Ends a waiting call. The C cancel ends the running FFI call, else the next one; a call that
  /// was not meant sees that it was not cancelled and goes on.
  private func cancel(_ call: StreamCall, _ turn: StreamTurn) {
    turn.cond.lock()
    defer { turn.cond.unlock() }
    call.cancelled = true
    if turn.holder === call, let h = try? acquire() {
      _ = tendril_stream_cancel(h, turn.which)
      release()
    }
    turn.cond.broadcast()
  }
}
