import Dispatch
import Foundation
import Testing
@testable import Tendril

#if canImport(CryptoKit)
import CryptoKit
#endif

private final class FakeSession: Sendable {}

private struct Unreachable: Error, Equatable {
  var tag = 0
}

/// A clock that moves only when told, and queues that run only when told.
private final class ManualRuntime: ConnectionRuntime, @unchecked Sendable {
  private let lock = NSLock()
  private var now: Int64 = 0
  private var connects: [@Sendable () -> Void] = []
  private var states: [@Sendable () -> Void] = []
  private var timers: [(at: Int64, task: @Sendable () -> Void)] = []
  var jitter = 1.0
  /// Runs inside the connection's lock, on the thread that changed the state.
  private var delivering: (() -> Void)?

  private func locked<T>(_ body: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return body()
  }

  var queuedConnects: Int { locked { connects.count } }

  func nowMs() -> Int64 { locked { now } }

  func random() -> Double { jitter }

  func connectThread(_ task: @escaping @Sendable () -> Void) {
    locked { connects.append(task) }
  }

  func after(_ delayMs: Int64, _ task: @escaping @Sendable () -> Void) {
    locked { timers.append((at: now + delayMs, task: task)) }
  }

  func deliver(_ task: @escaping @Sendable () -> Void) {
    let hook: (() -> Void)? = locked {
      states.append(task)
      let hook = delivering
      delivering = nil
      return hook
    }
    hook?()
  }

  /// Runs `body` at the next change of state.
  func atNextDelivery(_ body: @escaping () -> Void) {
    locked { delivering = body }
  }

  /// Time that passes while something runs.
  func tick(_ ms: Int64) {
    locked { now += ms }
  }

  func run() {
    while true {
      let next: (@Sendable () -> Void)? = locked {
        if !states.isEmpty { return states.removeFirst() }
        return connects.isEmpty ? nil : connects.removeFirst()
      }
      guard let next else { return }
      next()
    }
  }

  /// Also runs the timers that the connection no longer waits for, which do nothing.
  func advance(_ ms: Int64) {
    run()
    let end = nowMs() + ms
    while true {
      let due: (@Sendable () -> Void)? = locked {
        guard
          let index = timers.indices.filter({ timers[$0].at <= end })
            .min(by: { timers[$0].at < timers[$1].at })
        else { return nil }
        let timer = timers.remove(at: index)
        now = max(now, timer.at)
        return timer.task
      }
      guard let due else { break }
      due()
      run()
    }
    locked { now = max(now, end) }
    run()
  }
}

/// The values a test and the closures of a connection share.
private final class Record: @unchecked Sendable {
  private let lock = NSLock()
  private var failures: [(any Error)?] = []
  private var startTimes: [Int64] = []
  private var duration: Int64 = 0
  private var madeSessions: [FakeSession] = []
  private var releasedSessions: [FakeSession] = []
  private var seen: [TendrilConnectionState] = []
  private var connectCount = 0
  private var during: (() -> Void)?

  private func locked<T>(_ body: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return body()
  }

  var made: [FakeSession] { locked { madeSessions } }
  var released: [FakeSession] { locked { releasedSessions } }
  var states: [TendrilConnectionState] { locked { seen } }
  var connects: Int { locked { connectCount } }

  var starts: [Int64] { locked { startTimes } }
  /// How long a connect takes.
  var takesMs: Int64 {
    get { locked { duration } }
    set { locked { duration = newValue } }
  }

  func started(at ms: Int64) {
    locked { startTimes.append(ms) }
  }

  /// The next connect makes a session, after the failures queued before.
  func succeed() {
    locked { failures.append(nil) }
  }

  func duringConnect(_ body: @escaping () -> Void) {
    locked { during = body }
  }

  func fail(_ times: Int, _ error: any Error = Unreachable()) {
    locked { failures += Array(repeating: error as (any Error)?, count: times) }
  }

  func connect() throws -> FakeSession {
    let hook: (() -> Void)? = locked {
      connectCount += 1
      let hook = during
      during = nil
      return hook
    }
    hook?()
    return try locked { () -> Result<FakeSession, any Error> in
      if !failures.isEmpty, let error = failures.removeFirst() { return .failure(error) }
      let session = FakeSession()
      madeSessions.append(session)
      return .success(session)
    }.get()
  }

  func release(_ session: FakeSession) {
    locked { releasedSessions.append(session) }
  }

  func observe(_ state: TendrilConnectionState) {
    locked { seen.append(state) }
  }
}

/// Runs `body` on a thread of its own, as `session` blocks.
private final class Call<T: Sendable>: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Result<T, Error>?
  private let done = DispatchSemaphore(value: 0)

  init(_ body: @escaping @Sendable () throws -> T) {
    Thread {
      let result = Result { try body() }
      self.lock.lock()
      self.value = result
      self.lock.unlock()
      self.done.signal()
    }.start()
  }

  var finished: Bool {
    lock.lock()
    defer { lock.unlock() }
    return value != nil
  }

  func result() throws -> Result<T, Error> {
    let waited = done.wait(timeout: .now() + 10)
    try #require(waited == .success, "the call did not return")
    done.signal()
    lock.lock()
    defer { lock.unlock() }
    return try #require(value)
  }

  func get() throws -> T {
    try result().get()
  }

  func error() throws -> any Error {
    switch try result() {
    case .success:
      throw Unreachable(tag: -1)
    case .failure(let error):
      return error
    }
  }
}

private func waitUntil(_ what: Comment, _ done: () -> Bool) throws {
  let end = Date(timeIntervalSinceNow: 30)
  while !done() {
    try #require(Date() < end, what)
    Thread.sleep(forTimeInterval: 0.01)
  }
}

private struct Fixture {
  let runtime = ManualRuntime()
  let record = Record()
  let connection: ConnectionCore<FakeSession>

  init(_ options: TendrilConnectionOptions = TendrilConnectionOptions()) {
    let record = self.record
    let runtime = self.runtime
    connection = ConnectionCore(
      options: options,
      runtime: runtime,
      connect: {
        record.started(at: runtime.nowMs())
        runtime.tick(record.takesMs)
        return try record.connect()
      },
      release: { record.release($0) },
      listener: { record.observe($0) }
    )
  }

  var state: TendrilConnectionState { connection.state }

  /// A connected session of a resumed connection.
  func up() throws -> FakeSession {
    connection.resume()
    runtime.run()
    return try #require(record.made.last)
  }

  /// Calls `session` on a thread of its own and returns once it waits.
  func call(timeoutMs: UInt64 = 10_000) throws -> Call<FakeSession> {
    let before = connection.waiting
    let call = Call { [connection] in try connection.session(timeoutMs: timeoutMs) }
    try waitUntil("session() did not start to wait") {
      connection.waiting != before || call.finished
    }
    return call
  }
}

/// An error that ends the retries, with its code and its refusal.
private struct Final {
  var error: any Error
  var code: String
  var refusal: TendrilRefusal?

  var state: TendrilConnectionState { .gaveUp(code: code, refusal: refusal) }
}

private func stream(_ code: String) -> TendrilError {
  .stream(code: code, message: "x")
}

/// A failed connect as the binding reports it.
private func coded(_ code: String) -> TendrilCodedFailure {
  TendrilCodedFailure(code: code, error: .ffi(code: -7, message: "x"))
}

private let finals: [Final] = [
  Final(error: TendrilError.refused(.revoked), code: "refused_revoked", refusal: .revoked),
  Final(error: TendrilError.refused(.pending), code: "refused_pending", refusal: .pending),
  Final(error: TendrilError.refused(.other(4400)), code: "refused", refusal: .other(4400)),
  Final(error: stream("refused_revoked"), code: "refused_revoked", refusal: .revoked),
  Final(error: stream("peer_revoked"), code: "peer_revoked"),
  Final(error: stream("stream_denied"), code: "stream_denied"),
  Final(error: stream("stream_unsupported"), code: "stream_unsupported"),
  Final(error: stream("stream_protocol"), code: "stream_protocol"),
  Final(error: stream("stream_invalid_config"), code: "stream_invalid_config"),
  Final(error: stream("stream_not_negotiated"), code: "stream_not_negotiated"),
  Final(error: stream("stream_already_open"), code: "stream_already_open"),
  Final(error: stream("stream_session"), code: "stream_session"),
  Final(
    error: TendrilStreamWriteError(bytesAccepted: 0, underlying: stream("stream_denied")),
    code: "stream_denied"),
  Final(error: TendrilError.grant(code: "peer_revoked", message: "x"), code: "peer_revoked"),
  // The local roster asks for Wire v2.
  Final(error: coded("version_downgrade"), code: "version_downgrade"),
  Final(error: coded("invalid_pairing_uri"), code: "invalid_pairing_uri"),
  Final(error: coded("incomplete_pin"), code: "incomplete_pin"),
  Final(error: coded("peer_revoked"), code: "peer_revoked"),
  Final(error: coded("peer_not_found"), code: "peer_not_found"),
  Final(error: coded("endpoint_closed"), code: "endpoint_closed"),
]

/// Errors of a connect only: from `lost` they can be the application's own.
private let finalsForAConnect: [Final] = [
  Final(error: TendrilError.invalidArgument("x"), code: "invalid_argument"),
  // The C ABI gives no code for options it cannot read.
  Final(
    error: TendrilCodedFailure(
      code: "", error: .ffi(code: -7, message: "invalid options_json: invalid JSON")),
    code: "invalid_argument"),
]

private func startGaps(_ f: Fixture) -> [Int64] {
  let starts = f.record.starts
  return zip(starts, starts.dropFirst()).map { $1 - $0 }
}

private func gapsUnderSessionCalls(jitter: Double, attempts: Int) -> [Int64] {
  let f = Fixture()
  f.runtime.jitter = jitter
  f.record.fail(attempts)
  f.connection.resume()
  f.runtime.run()
  for _ in 0..<1_000 where f.record.connects < attempts {
    _ = try? f.connection.session(timeoutMs: 0)
    f.runtime.advance(100)
  }
  return startGaps(f)
}

/// Runs `end` after the session of a waiting caller is made and before the caller wakes. `end`
/// runs inside the lock of the connection.
private func endBeforeTheCallerWakes(_ f: Fixture, _ end: @escaping () -> Void) throws
  -> Call<FakeSession>
{
  let call = try f.call()
  f.runtime.atNextDelivery(end)
  f.runtime.run()
  return call
}

private func waits(_ f: Fixture, attempts: Int) throws -> [UInt64] {
  f.record.fail(attempts)
  f.connection.resume()
  f.runtime.run()
  var all: [UInt64] = []
  for attempt in 0..<attempts {
    guard case .waiting(let wait?, _) = f.state else {
      throw Unreachable(tag: attempt)
    }
    f.runtime.advance(Int64(wait) - 1)
    #expect(f.record.connects == attempt + 1)
    if attempt + 1 < attempts { f.runtime.advance(1) }
    all.append(wait)
  }
  return all
}

private func isConnecting(_ state: TendrilConnectionState) -> Bool {
  if case .connecting = state { return true }
  return false
}

@Suite
struct ConnectionTests {
  @Test func sessionConnectsOnceAndReturnsTheLiveSession() throws {
    let f = Fixture()
    #expect(f.state == .idle)
    let call = try f.call()
    f.runtime.run()
    let made = try #require(f.record.made.first)
    #expect(try call.get() === made)
    #expect(try f.connection.session(timeoutMs: 0) === made)
    #expect(f.record.connects == 1)
    #expect(f.record.states == [.connecting(attempt: 1), .connected])
  }

  @Test func callersAtTheSameTimeShareOneConnect() throws {
    let f = Fixture()
    let calls = try (0..<8).map { _ in try f.call() }
    #expect(f.connection.waiting == 8)
    #expect(f.runtime.queuedConnects == 1)
    f.runtime.run()
    for call in calls {
      #expect(try call.get() === f.record.made[0])
    }
    #expect(f.record.connects == 1)
  }

  @Test func aCallThatTimesOutLeavesTheAttemptRunning() throws {
    let f = Fixture()
    #expect(throws: TendrilError.wouldBlock) { try f.connection.session(timeoutMs: 20) }
    #expect(f.state == .connecting(attempt: 1))
    f.runtime.run()
    #expect(f.state == .connected)
  }

  @Test func aCallerGetsTheErrorOfItsAttempt() throws {
    let f = Fixture()
    f.record.fail(1, Unreachable(tag: 7))
    let call = try f.call()
    f.runtime.run()
    #expect(try call.error() as? Unreachable == Unreachable(tag: 7))
    #expect(f.state == .idle)
    f.runtime.advance(600_000)
    #expect(f.record.connects == 1)
  }

  @Test func aCancelledTaskStopsWaiting() async throws {
    let f = Fixture()
    let connection = f.connection
    let task = Task { try await connection.sessionAsync(timeoutMs: 60_000) }
    // Not waitUntil: that blocks a thread that the task can need to start.
    let end = Date(timeIntervalSinceNow: 30)
    while connection.waiting != 1 {
      try #require(Date() < end, "sessionAsync did not start to wait")
      try await Task.sleep(nanoseconds: 10_000_000)
    }
    task.cancel()
    await #expect(throws: CancellationError.self) { _ = try await task.value }
    #expect(connection.waiting == 0)
    f.runtime.run()
    #expect(f.state == .connected)
  }

  @Test func aResumedConnectionConnectsAgainAfterALoss() throws {
    let f = Fixture()
    let first = try f.up()
    f.connection.lost(first, error: Unreachable())
    f.runtime.run()
    #expect(f.record.released.count == 1 && f.record.released[0] === first)
    #expect(f.state == .waiting(retryInMs: 1_000, code: "session_lost"))
    f.runtime.advance(1_000)
    #expect(f.state == .connected)
    #expect(try f.connection.session(timeoutMs: 0) !== first)
  }

  @Test func withoutResumeALossDoesNotConnect() throws {
    let f = Fixture()
    let call = try f.call()
    f.runtime.run()
    f.connection.lost(try call.get(), error: nil)
    f.runtime.advance(600_000)
    #expect(f.state == .idle)
    #expect(f.record.connects == 1)
  }

  @Test func lostWithAnOldSessionIsIgnored() throws {
    let f = Fixture()
    let first = try f.up()
    f.connection.lost(first, error: nil)
    f.runtime.advance(1_000)
    f.connection.lost(first, error: TendrilError.refused(.revoked))
    #expect(f.state == .connected)
    #expect(f.record.released.count == 1)
  }

  @Test func pauseCancelsAWaitingRetry() {
    let f = Fixture()
    f.record.fail(1)
    f.connection.resume()
    f.runtime.run()
    f.connection.pause(closeSession: false)
    f.runtime.advance(600_000)
    #expect(f.state == .idle)
    #expect(f.record.connects == 1)
  }

  @Test func pauseKeepsTheLiveSessionUntilItBreaks() throws {
    let f = Fixture()
    let session = try f.up()
    f.connection.pause(closeSession: false)
    #expect(f.state == .connected)
    #expect(f.record.released.isEmpty)
    f.connection.lost(session, error: nil)
    f.runtime.advance(600_000)
    #expect(f.state == .idle)
    #expect(f.record.connects == 1)
  }

  @Test func pauseCanCloseTheLiveSession() throws {
    let f = Fixture()
    let session = try f.up()
    f.connection.pause(closeSession: true)
    f.runtime.advance(600_000)
    #expect(f.record.released.count == 1 && f.record.released[0] === session)
    #expect(f.state == .idle)
    #expect(f.record.connects == 1)
  }

  @Test func pauseDuringAConnectKeepsItsSession() throws {
    let f = Fixture()
    f.record.duringConnect { [connection = f.connection] in connection.pause(closeSession: false) }
    _ = try f.up()
    #expect(f.state == .connected)
  }

  @Test func pauseWithCloseDuringAConnectDropsItsSession() throws {
    let f = Fixture()
    let call = try f.call()
    f.record.duringConnect { [connection = f.connection] in connection.pause(closeSession: true) }
    f.runtime.run()
    #expect(try call.error() is CancellationError)
    #expect(f.record.released.count == 1)
    #expect(f.state == .idle)
  }

  @Test func aResumeAfterSuchAPauseKeepsTheSession() throws {
    let f = Fixture()
    f.record.duringConnect { [connection = f.connection] in
      connection.pause(closeSession: true)
      connection.resume()
    }
    _ = try f.up()
    #expect(f.state == .connected)
    #expect(f.record.released.isEmpty)
  }

  @Test func noSecondConnectStartsWhileOneRuns() throws {
    let f = Fixture()
    let queued = Box()
    f.record.duringConnect { [connection = f.connection, runtime = f.runtime] in
      connection.resume()
      connection.retry()
      connection.networkChanged(available: false, network: nil)
      connection.networkChanged(available: true, network: nil)
      queued.queued = runtime.queuedConnects
    }
    _ = try f.up()
    #expect(queued.queued == 0)
    #expect(f.record.connects == 1)
  }

  @Test func closeDuringAConnectDropsItsSession() {
    let f = Fixture()
    f.record.duringConnect { [connection = f.connection] in connection.close() }
    f.connection.resume()
    f.runtime.run()
    #expect(f.record.made.count == 1 && f.record.released.count == 1)
    #expect(f.state == .closed)
    #expect(f.record.states.last == .closed)
  }

  @Test func closeDuringAWaitCancelsTheRetry() {
    let f = Fixture()
    f.record.fail(1)
    f.connection.resume()
    f.runtime.run()
    f.connection.close()
    f.runtime.advance(600_000)
    #expect(f.record.connects == 1)
    #expect(f.state == .closed)
    #expect(throws: TendrilError.closed) { try f.connection.session(timeoutMs: 0) }
  }

  @Test func closeEndsTheSessionOnceAndSilencesEveryCall() throws {
    let f = Fixture()
    let session = try f.up()
    f.connection.close()
    f.connection.close()
    f.connection.resume()
    f.connection.retry()
    f.connection.networkChanged(available: true, network: "cell")
    f.connection.pause(closeSession: true)
    f.connection.lost(session, error: nil)
    f.runtime.advance(600_000)
    #expect(f.record.released.count == 1)
    #expect(f.record.connects == 1)
    #expect(f.record.states == [.connecting(attempt: 1), .connected, .closed])
  }

  @Test func closeReleasesAWaitingCaller() throws {
    let f = Fixture()
    let call = try f.call()
    f.connection.close()
    #expect(try call.error() as? TendrilError == .closed)
    // The connect that was queued does not run after close.
    f.runtime.run()
    #expect(f.record.connects == 0)
  }

  @Test func withoutANetworkThereAreNoAttempts() {
    let f = Fixture()
    f.connection.networkChanged(available: false, network: nil)
    f.connection.resume()
    f.runtime.advance(600_000)
    #expect(f.record.connects == 0)
    #expect(f.state == .waiting(retryInMs: nil, code: "no_network"))
    f.connection.networkChanged(available: true, network: nil)
    f.runtime.run()
    #expect(f.state == .connected)
  }

  @Test func aNetworkThatIsBackStartsAtOnceAndResetsTheWait() {
    let f = Fixture()
    f.record.fail(4)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.connection.networkChanged(available: false, network: nil)
    f.runtime.run()
    f.connection.networkChanged(available: true, network: nil)
    f.runtime.advance(1_000)
    #expect(f.record.connects == 4)
    #expect(f.state == .waiting(retryInMs: 1_000, code: "connect_failed"))
  }

  @Test func onlyAnotherNetworkEndsTheLiveSession() throws {
    let f = Fixture()
    f.connection.networkChanged(available: true, network: "wifi")
    let session = try f.up()
    f.connection.networkChanged(available: true, network: "wifi")
    f.connection.networkChanged(available: true, network: nil)
    f.connection.networkChanged(available: false, network: nil)
    f.connection.networkChanged(available: true, network: "wifi")
    #expect(f.record.released.isEmpty)
    f.connection.networkChanged(available: false, network: nil)
    f.connection.networkChanged(available: true, network: "cell")
    f.runtime.advance(1_000)
    #expect(f.record.released.count == 1 && f.record.released[0] === session)
    #expect(f.state == .connected)
    #expect(f.record.connects == 2)
  }

  @Test func anotherNetworkWhilePausedOnlyEndsTheSession() throws {
    let f = Fixture()
    f.connection.networkChanged(available: true, network: "wifi")
    _ = try f.up()
    f.connection.pause(closeSession: false)
    f.connection.networkChanged(available: true, network: "cell")
    f.runtime.advance(600_000)
    #expect(f.state == .idle)
    #expect(f.record.connects == 1)
  }

  @Test func aFailureWhileTheNetworkWentAndCameIsRetriedAtOnce() throws {
    let f = Fixture()
    f.record.fail(1)
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: false, network: nil)
      connection.networkChanged(available: true, network: nil)
    }
    f.connection.resume()
    f.runtime.advance(1_000)
    #expect(f.record.connects == 2)
    #expect(f.state == .connected)
  }

  @Test func aFailureAfterTheNetworkWentWaitsForIt() {
    let f = Fixture()
    f.record.fail(1)
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: false, network: nil)
    }
    f.connection.resume()
    f.runtime.advance(600_000)
    #expect(f.record.connects == 1)
    #expect(f.state == .waiting(retryInMs: nil, code: "no_network"))
  }

  @Test func aSessionMadeWhileTheNetworkChangedIsDropped() throws {
    let f = Fixture()
    f.connection.networkChanged(available: true, network: "wifi")
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: true, network: "cell")
    }
    f.connection.resume()
    f.runtime.advance(1_000)
    #expect(f.record.connects == 2)
    #expect(f.record.released.count == 1 && f.record.released[0] === f.record.made[0])
    #expect(try f.connection.session(timeoutMs: 0) === f.record.made[1])
  }

  @Test func theWaitDoublesToAMinute() throws {
    #expect(
      try waits(Fixture(), attempts: 8)
        == [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000])
  }

  @Test func theWaitIsBetweenHalfAndAllOfItsStep() throws {
    let f = Fixture()
    f.runtime.jitter = 0
    // The first step would be half a second: the second between two starts holds it.
    #expect(try waits(f, attempts: 3) == [1_000, 1_000, 2_000])
  }

  @Test func sessionsThatDoNotLastAreNotHammered() throws {
    let f = Fixture()
    var session = try f.up()
    for wait in [UInt64(1_000), 2_000, 4_000] {
      f.runtime.advance(29_999)
      f.connection.lost(session, error: nil)
      #expect(f.state == .waiting(retryInMs: wait, code: "session_lost"))
      f.runtime.advance(Int64(wait))
      session = try #require(f.record.made.last)
    }
    f.runtime.advance(30_000)
    f.connection.lost(session, error: nil)
    #expect(f.state == .waiting(retryInMs: 1_000, code: "session_lost"))
  }

  @Test func aBusyHostStartsAtFiveSeconds() throws {
    let f = Fixture()
    f.connection.lost(try f.up(), error: stream("stream_busy"))
    #expect(f.state == .waiting(retryInMs: 5_000, code: "stream_busy"))
  }

  @Test func aFinalErrorOfAConnectEndsTheRetries() throws {
    for last in finals + finalsForAConnect {
      let f = Fixture()
      f.record.fail(1, last.error)
      f.connection.resume()
      f.runtime.advance(600_000)
      #expect(f.state == last.state)
      f.connection.resume()
      f.connection.networkChanged(available: false, network: nil)
      f.connection.networkChanged(available: true, network: nil)
      #expect(throws: (any Error).self) { try f.connection.session(timeoutMs: 0) }
      f.runtime.advance(600_000)
      #expect(f.record.connects == 1, "\(last.code)")
      f.connection.retry()
      f.runtime.advance(1_000)
      #expect(f.state == .connected)
    }
  }

  @Test func aFinalErrorOfALostSessionEndsTheRetries() throws {
    for last in finals {
      let f = Fixture()
      let session = try f.up()
      f.connection.lost(session, error: last.error)
      f.runtime.advance(600_000)
      #expect(f.state == last.state)
      #expect(f.record.released.count == 1)
      #expect(f.record.connects == 1, "\(last.code)")
    }
  }

  @Test func everyOtherErrorIsRetried() {
    let cases: [(any Error, String)] = [
      (Unreachable(), "connect_failed"),
      (TendrilError.ffi(code: -5, message: "io"), "connect_failed"),
      (TendrilError.closed, "connect_failed"),
      (coded(""), "connect_failed"),
      (coded("peer_pending"), "peer_pending"),
      // What someone on the path can cause.
      (coded("noise"), "noise"),
      (coded("invalid_signature"), "invalid_signature"),
      (coded("protocol_violation"), "protocol_violation"),
      (coded("host_key_unverified"), "host_key_unverified"),
      (coded("protocol"), "protocol"),
      (coded("io"), "io"),
      (coded("closed"), "closed"),
      (stream("stream_reset"), "stream_reset"),
      (stream("stream_timeout"), "stream_timeout"),
      (stream("stream_open_timeout"), "stream_open_timeout"),
      (stream("stream_closed"), "stream_closed"),
      (stream("something_new"), "something_new"),
      (TendrilError.grant(code: "closed", message: "x"), "closed"),
    ]
    for (error, code) in cases {
      let f = Fixture()
      f.record.fail(1, error)
      f.connection.resume()
      f.runtime.run()
      #expect(f.state == .waiting(retryInMs: 1_000, code: code))
      f.runtime.advance(1_000)
      #expect(f.state == .connected)
    }
  }

  @Test func aCallerGetsTheErrorOfTheBindingNotItsCarrier() throws {
    let f = Fixture()
    f.record.fail(1, coded("io"))
    let call = try f.call()
    f.runtime.run()
    #expect(try call.error() as? TendrilError == .ffi(code: -7, message: "x"))
  }

  @Test func retryConnectsOnceWithoutResume() {
    let f = Fixture()
    f.record.fail(2, TendrilError.refused(.pending))
    f.connection.resume()
    f.runtime.run()
    f.connection.pause(closeSession: false)
    f.connection.retry()
    f.runtime.advance(600_000)
    #expect(f.record.connects == 2)
    f.connection.retry()
    f.runtime.advance(600_000)
    #expect(f.record.connects == 3)
    #expect(f.state == .connected)
  }

  @Test func startsAreASecondApartWhateverIsCalled() {
    let f = Fixture()
    f.record.takesMs = 5
    // Three failures and a session, over and over.
    for _ in 0..<200 {
      f.record.fail(3)
      f.record.succeed()
    }
    for i in 0..<800 {
      switch i % 8 {
      case 0: f.connection.resume()
      case 1: f.connection.retry()
      case 2: f.connection.networkChanged(available: false, network: nil)
      case 3: f.connection.networkChanged(available: true, network: nil)
      case 4: f.connection.networkChanged(available: true, network: "net\(i % 3)")
      case 5: _ = try? f.connection.session(timeoutMs: 0)
      case 6:
        if let last = f.record.made.last { f.connection.lost(last, error: nil) }
      default: f.connection.pause(closeSession: i % 16 == 7)
      }
      f.runtime.advance(i % 5 == 0 ? 300 : 7)
    }
    let gaps = startGaps(f)
    #expect(f.record.connects > 10)
    #expect(gaps.allSatisfy({ $0 >= 1_000 }), "\(gaps)")
  }

  @Test func aSecondResumeDoesNotStartTheWaitAgain() {
    let f = Fixture()
    f.record.fail(4)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.connection.resume()
    f.runtime.advance(3_999)
    #expect(f.record.connects == 3)
    f.runtime.advance(1)
    #expect(f.record.connects == 4)
    #expect(f.state == .waiting(retryInMs: 8_000, code: "connect_failed"))
  }

  @Test func retryInALoopKeepsTheSecond() {
    let f = Fixture()
    f.record.fail(3, TendrilError.refused(.pending))
    f.connection.resume()
    f.runtime.run()
    for _ in 0..<3 {
      f.connection.retry()
      f.runtime.run()
    }
    #expect(f.record.connects == 1)
    f.runtime.advance(1_000)
    #expect(f.record.connects == 2)
  }

  @Test func sessionCutsAWaitToASecondForEachFailureUpToTen() {
    #expect(
      gapsUnderSessionCalls(jitter: 1, attempts: 12)
        == [1_000, 2_000, 3_000, 4_000, 5_000, 6_000, 7_000, 8_000, 9_000, 10_000, 10_000])
    // Half of it with the lowest draw, and never under a second.
    #expect(
      gapsUnderSessionCalls(jitter: 0, attempts: 6) == [1_000, 1_000, 1_500, 2_000, 2_500])
  }

  @Test func aCallerIsNotGivenASessionThatWasLostBeforeItWoke() throws {
    let f = Fixture()
    let call = try endBeforeTheCallerWakes(f) { [connection = f.connection, record = f.record] in
      _ = connection.lostLocked(record.made[0], error: nil)
    }
    try waitUntil("the call did not wait again") { f.connection.waiting > 0 || call.finished }
    f.runtime.advance(1_000)
    let got = try call.get()
    #expect(f.record.made.count == 2 && got === f.record.made.last)
  }

  @Test func aCallerIsNotGivenASessionThatCloseEndedBeforeItWoke() throws {
    let f = Fixture()
    let call = try endBeforeTheCallerWakes(f) { [connection = f.connection] in
      _ = connection.closeLocked()
    }
    #expect(try call.error() as? TendrilError == .closed)
  }

  @Test func aCallerIsNotGivenASessionThatAPauseEndedBeforeItWoke() throws {
    let f = Fixture()
    let call = try endBeforeTheCallerWakes(f) { [connection = f.connection] in
      _ = connection.pauseLocked(closeSession: true)
    }
    #expect(try call.error() is CancellationError)
    f.runtime.advance(600_000)
    #expect(f.record.connects == 1)
  }

  @Test func anErrorOfTheApplicationsOwnDoesNotGiveUp() throws {
    for last in finalsForAConnect {
      let f = Fixture()
      f.connection.lost(try f.up(), error: last.error)
      #expect(f.state == .waiting(retryInMs: 1_000, code: "session_lost"))
    }
  }

  @Test func aWaitingCallerOutlivesAnAttemptThatAnotherNetworkBroke() throws {
    let f = Fixture()
    f.connection.networkChanged(available: true, network: "wifi")
    f.record.fail(1)
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: true, network: "cell")
    }
    let call = try f.call()
    f.runtime.advance(1_000)
    let got = try call.get()
    #expect(got === f.record.made.first)
  }

  @Test func aWaitingCallerOutlivesAnAttemptThatTheNetworkLeft() throws {
    let f = Fixture()
    f.record.fail(1)
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: false, network: nil)
    }
    let call = try f.call()
    f.runtime.advance(600_000)
    f.connection.networkChanged(available: true, network: nil)
    f.runtime.advance(1_000)
    let got = try call.get()
    #expect(got === f.record.made.first)
  }

  @Test func aSessionEndedByAPauseAfterALongLifeStartsTheCountAgain() throws {
    let f = Fixture()
    f.record.fail(3)
    f.connection.resume()
    f.runtime.advance(7_000)
    #expect(f.state == .connected)
    f.runtime.advance(30_000)
    f.connection.pause(closeSession: true)
    f.record.fail(1)
    let call = try f.call()
    f.runtime.run()
    _ = try call.error()
    #expect(f.record.states.filter(isConnecting).last == .connecting(attempt: 1))
  }

  @Test func aConnectThatStartsLateStillKeepsTheSecond() {
    let f = Fixture()
    f.runtime.jitter = 0
    f.record.fail(2)
    f.connection.resume()
    // The worker starts late.
    f.runtime.tick(200)
    f.runtime.advance(1_000)
    #expect(f.record.starts == [200, 1_200])
  }

  @Test func aNetworkFromBeforeAPauseIsForgotten() throws {
    let f = Fixture()
    f.connection.networkChanged(available: true, network: "wifi")
    _ = try f.up()
    f.connection.pause(closeSession: true)
    f.connection.networkChanged(available: true, network: nil)
    f.runtime.advance(60_000)
    f.record.duringConnect { [connection = f.connection] in
      connection.networkChanged(available: true, network: "cell")
    }
    f.connection.resume()
    f.runtime.advance(60_000)
    #expect(f.record.connects == 2)
    #expect(try f.connection.session(timeoutMs: 0) === f.record.made.last)
  }

  @Test func theLiveSessionIsReadWithoutAConnect() throws {
    let f = Fixture()
    let session = try f.up()
    #expect(f.connection.liveSession === session)
    // Past the second between two starts, so a connect would start at once.
    f.runtime.advance(60_000)
    f.connection.pause(closeSession: true)
    let gone = f.connection.liveSession == nil
    #expect(gone)
    f.runtime.advance(600_000)
    #expect(f.record.connects == 1)
  }

  @Test func aRunningAttemptKeepsItsNumber() {
    let f = Fixture()
    f.record.fail(3)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.record.duringConnect { [connection = f.connection] in connection.retry() }
    f.runtime.advance(4_000)
    let attempts = f.record.states.compactMap { state -> Int? in
      if case .connecting(let attempt) = state { return attempt }
      return nil
    }
    #expect(attempts == [1, 2, 3, 4])
  }

  @Test func optionsRefuseWhatNoConnectCouldUse() throws {
    let bad = [
      TendrilConnectionOptions(wire: 3),
      TendrilConnectionOptions(idleTimeoutMs: 0),
      TendrilConnectionOptions(retryInitialMs: 0),
      TendrilConnectionOptions(busyRetryInitialMs: 0),
      TendrilConnectionOptions(retryMaxMs: 0),
      TendrilConnectionOptions(grantJson: "not json"),
      TendrilConnectionOptions(grantJson: "[]"),
    ]
    for options in bad {
      #expect(throws: TendrilError.self) { try options.check() }
    }
    try TendrilConnectionOptions(grantJson: "{}").check()
    // A blank grant is none.
    let blank = TendrilConnectionOptions(grantJson: " \n")
    try blank.check()
    #expect(blank.grant == nil)
    let endpoint = try TendrilEndpoint(hostId: "swift-connection-options")
    defer { endpoint.close() }
    #expect(throws: TendrilError.self) {
      _ = try TendrilConnection(
        endpoint: endpoint, targetHostId: "nobody", options: TendrilConnectionOptions(wire: 3))
    }
  }

  @Test func theListenerAndTheStreamSeeEveryStateInOrder() async {
    let f = Fixture()
    var states = f.connection.states().makeAsyncIterator()
    f.record.fail(1)
    f.connection.resume()
    f.runtime.advance(1_000)
    f.connection.close()
    f.runtime.run()
    let want: [TendrilConnectionState] = [
      .connecting(attempt: 1),
      .waiting(retryInMs: 1_000, code: "connect_failed"),
      .connecting(attempt: 2),
      .connected,
      .closed,
    ]
    #expect(f.record.states == want)
    var got: [TendrilConnectionState] = []
    while let state = await states.next() {
      got.append(state)
    }
    #expect(got == [.idle] + want)
  }

  @Test func theListenerMayCallEveryMethodOnRealQueues() throws {
    let closed = DispatchSemaphore(value: 0)
    let script = Record()
    script.fail(1)
    let box = Box()
    let connection = ConnectionCore<FakeSession>(
      options: TendrilConnectionOptions(retryInitialMs: 10),
      runtime: QueueRuntime(),
      connect: {
        Thread.sleep(forTimeInterval: 0.02)
        return try script.connect()
      },
      release: { _ in },
      listener: { state in
        guard let live = box.connection else { return }
        _ = live.state
        switch state {
        case .connecting(let attempt) where attempt > 1 && box.connected == 0:
          _ = try? live.session(timeoutMs: 5_000)
        case .connected:
          box.connected += 1
          guard box.connected == 1, let session = try? live.session(timeoutMs: 0) else {
            return
          }
          live.lost(session, error: nil)
          live.pause(closeSession: false)
          live.resume()
          live.networkChanged(available: false, network: nil)
          live.networkChanged(available: true, network: nil)
          _ = try? live.session(timeoutMs: 5_000)
          live.retry()
          live.pause(closeSession: true)
          live.close()
        case .closed:
          closed.signal()
        default:
          break
        }
      }
    )
    box.connection = connection
    connection.resume()
    #expect(closed.wait(timeout: .now() + 20) == .success, "a call did not return")
    box.connection = nil
  }

  @Test func manyThreadsNeverMakeTwoConnectsAtOnce() throws {
    let count = Running()
    let connection = ConnectionCore<FakeSession>(
      options: TendrilConnectionOptions(retryInitialMs: 1),
      runtime: QueueRuntime(),
      connect: {
        count.enter()
        Thread.sleep(forTimeInterval: 0.001)
        count.leave()
        return FakeSession()
      },
      release: { _ in },
      listener: nil
    )
    let calls = (0..<4).map { worker in
      Call { () -> Bool in
        for i in 0..<200 {
          switch (i + worker) % 5 {
          case 0: connection.resume()
          case 1:
            if let session = try? connection.session(timeoutMs: 5) {
              connection.lost(session, error: nil)
            }
          case 2: connection.networkChanged(available: true, network: "net\(i % 3)")
          case 3: connection.pause(closeSession: i % 2 == 0)
          default: connection.retry()
          }
        }
        return true
      }
    }
    for call in calls {
      #expect(try call.get())
    }
    connection.close()
    #expect(count.most == 1)
  }
}

/// Shared by the listener, which runs on one queue, and the test.
private final class Box: @unchecked Sendable {
  var connection: ConnectionCore<FakeSession>?
  var connected = 0
  var queued = -1
}

private final class Running: @unchecked Sendable {
  private let lock = NSLock()
  private var now = 0
  private var peak = 0

  var most: Int {
    lock.lock()
    defer { lock.unlock() }
    return peak
  }

  func enter() {
    lock.lock()
    now += 1
    peak = max(peak, now)
    lock.unlock()
  }

  func leave() {
    lock.lock()
    now -= 1
    lock.unlock()
  }
}

#if os(macOS) || os(Linux)

private func object(_ json: String) throws -> [String: Any] {
  try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
}

/// A host on loopback that echoes what it gets and can stop and start again on its address.
private final class Host: @unchecked Sendable {
  private let lock = NSLock()
  private let dir = FileManager.default.temporaryDirectory
    .appendingPathComponent("tendril-connection-\(UUID().uuidString)")
  private let hostId = "swift-connection-host"
  #if canImport(CryptoKit) && canImport(Security)
  private let key = SymmetricKey(size: .bits256)
  #endif
  let wire: Int
  let streams: Bool
  private(set) var endpoint: TendrilEndpoint!
  private(set) var address = "127.0.0.1:0"
  private var running = false
  private var sessions: [TendrilSession] = []
  private var workers: [Call<Bool>] = []

  init(wire: Int, streams: Bool = false) throws {
    self.wire = wire
    self.streams = streams
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try open()
  }

  private func open() throws {
    #if canImport(CryptoKit) && canImport(Security)
    let key = self.key
    let keychain = TendrilKeychainStore(
      service: "dev.tendril.state.test", account: dir.lastPathComponent
    ) { key }
    endpoint = try TendrilEndpoint(stateDir: dir.path, hostId: hostId, keychainStore: keychain)
    #else
    endpoint = try TendrilEndpoint(stateDir: dir.path, hostId: hostId)
    #endif
    if streams {
      try endpoint.configureStreams(acceptStreams: true)
    }
    address = try endpoint.serveDirect(listenAddr: address)
  }

  private var isRunning: Bool {
    lock.lock()
    defer { lock.unlock() }
    return running
  }

  /// Pairs `client` by a typed code, both sides confirmed, and returns the host id.
  func pair(_ client: TendrilEndpoint) throws -> String {
    let code = try endpoint.issueCode(kind: "lan")
    let accept = Call { [endpoint = endpoint!, wire] in
      try wire == 2 ? endpoint.pairV2Accept(timeoutMs: 15_000) : endpoint.pairAccept(timeoutMs: 15_000)
    }
    let paired = try object(
      wire == 2
        ? client.pairV2Initiate(endpoint: address, code: code, deviceName: "phone")
        : client.pairInitiate(endpoint: address, code: code, deviceName: "phone"))
    let asked = try object(accept.get())
    try endpoint.confirmPeer(
      peerId: try #require(asked["device_id"] as? String), sas: asked["sas"] as? String)
    let id = try #require(paired["host_id"] as? String)
    try client.confirmPeer(peerId: id, sas: paired["sas"] as? String)
    return id
  }

  func accept() {
    lock.lock()
    running = true
    lock.unlock()
    let acceptor = Call { [self, endpoint = endpoint!, wire] () -> Bool in
      while isRunning {
        // A timeout, a refused client or a foreign connection: accept the next one.
        guard
          let session = try? wire == 2
            ? endpoint.acceptV2(timeoutMs: 200) : endpoint.acceptSession(timeoutMs: 200)
        else { continue }
        // A host closes a session once it has ended.
        let server = Call { [self] () -> Bool in
          try? serve(session)
          session.free()
          return true
        }
        lock.lock()
        sessions.append(session)
        workers.append(server)
        lock.unlock()
      }
      return true
    }
    lock.lock()
    workers.append(acceptor)
    lock.unlock()
  }

  private func serve(_ session: TendrilSession) throws {
    if try session.isStream() {
      let stream = try session.openStream()
      defer { stream.abort() }
      while true {
        try stream.write(try stream.read(maxLength: 64, timeoutMs: UInt64.max))
      }
    }
    while isRunning {
      guard let json = try next(session) else { return }
      let event = try object(json)
      if event["event"] as? String == "closed" { return }
      if event["event"] as? String == "data", let text = event["data_b64"] as? String {
        try session.sendData(try #require(decodeBase64Url(text)))
      }
    }
  }

  /// The sessions accepted since the last start, the newest last.
  var accepted: [TendrilSession] {
    lock.lock()
    defer { lock.unlock() }
    return sessions
  }

  /// Ends the live sessions.
  func drop() {
    lock.lock()
    let open = sessions
    sessions = []
    lock.unlock()
    for session in open {
      session.free()
    }
  }

  func stop() throws {
    lock.lock()
    running = false
    let joined = workers
    workers = []
    lock.unlock()
    drop()
    for worker in joined {
      _ = try worker.get()
    }
    endpoint.close()
  }

  func restart() throws {
    try open()
    accept()
  }

  func close() {
    try? stop()
    try? FileManager.default.removeItem(at: dir)
  }
}

/// The next event, empty when there is none yet, `nil` once the session has ended.
private func next(_ session: TendrilSession) throws -> String? {
  do {
    return try session.pollEvent(timeoutMs: 200)
  } catch TendrilError.wouldBlock {
    return "{}"
  } catch TendrilError.eof {
    return nil
  }
}

private func decodeBase64Url(_ text: String) -> Data? {
  var base64 = text.replacingOccurrences(of: "-", with: "+")
    .replacingOccurrences(of: "_", with: "/")
  while base64.count % 4 != 0 {
    base64 += "="
  }
  return Data(base64Encoded: base64)
}

/// Reads events until the session ends; the refusal it ended with, else `nil`.
private func end(_ session: TendrilSession) throws -> (any Error)? {
  for _ in 0..<50 {
    let json: String?
    do {
      json = try next(session)
    } catch {
      return error
    }
    guard let json else { return nil }
    if try object(json)["event"] as? String == "closed" {
      return TendrilRefusal(closedEventJson: json).map(TendrilError.refused)
    }
  }
  Issue.record("the session did not end")
  return nil
}

private func echo(_ session: TendrilSession) throws {
  try session.sendData(Data("ping".utf8))
  for _ in 0..<50 {
    let event = try object(try #require(try next(session)))
    if event["event"] as? String == "data", let text = event["data_b64"] as? String {
      #expect(decodeBase64Url(text) == Data("ping".utf8))
      return
    }
  }
  Issue.record("no echo")
}

private func echo(_ stream: TendrilByteStream) throws {
  try stream.write(Data("ping".utf8))
  var got = Data()
  while got.count < 4 {
    got.append(try stream.read(maxLength: 4 - got.count, timeoutMs: 10_000))
  }
  #expect(got == Data("ping".utf8))
}

private func options(_ host: Host, stream: Bool = false) -> TendrilConnectionOptions {
  TendrilConnectionOptions(
    wire: host.wire,
    endpoint: host.address,
    stream: stream,
    retryInitialMs: 200,
    retryMaxMs: 1_000
  )
}

@Suite(.serialized)
struct ConnectionHostTests {
  @Test(arguments: [1, 2])
  func aRestartAndThenARevoke(wire: Int) throws {
    let host = try Host(wire: wire)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    let seen = Record()
    let connection = try TendrilConnection(
      endpoint: client, targetHostId: hostId, options: options(host),
      onState: { seen.observe($0) })
    defer { connection.close() }
    connection.resume()
    let first = try connection.session()
    try echo(first)

    try host.stop()
    connection.lost(first, error: try end(first))
    try waitUntil("no retry while the host is down") {
      seen.states.filter(isConnecting).count >= 3
    }
    try host.restart()
    try waitUntil("the session did not come back") { connection.state == .connected }
    var session = try connection.session()
    #expect(session !== first)
    try echo(session)

    let id = try #require(try object(client.infoJson())["device_id"] as? String)
    try host.endpoint.revokePeer(peerId: id)
    // The revoke ends the session at its next poll. The host drops it as well.
    host.drop()
    // The application's loop: a session that ended goes to lost() with its refusal. A v1
    // connect still succeeds, and the refusal comes on the session.
    for _ in 0..<5 {
      if case .gaveUp = connection.state { break }
      connection.lost(session, error: try end(session))
      if let next = try? connection.session(timeoutMs: 10_000) {
        session = next
      }
    }
    #expect(connection.state == .gaveUp(code: "refused_revoked", refusal: .revoked))
    let attempts = seen.states.filter(isConnecting).count
    #expect(throws: (any Error).self) { try connection.session() }
    Thread.sleep(forTimeInterval: 1.5)
    #expect(seen.states.filter(isConnecting).count == attempts)
  }

  @Test func aStreamSessionComesBackAfterARestart() throws {
    let host = try Host(wire: 1, streams: true)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    let connection = try TendrilConnection(
      endpoint: client, targetHostId: hostId, options: options(host, stream: true))
    defer { connection.close() }
    connection.resume()
    let first = try connection.session()
    let stream = try first.openStream()
    try echo(stream)

    try host.stop()
    var failure: (any Error)?
    do {
      _ = try stream.read(maxLength: 1, timeoutMs: 10_000)
    } catch {
      failure = error
    }
    stream.abort()
    connection.lost(first, error: failure)
    try host.restart()
    try waitUntil("the session did not come back") { connection.state == .connected }
    let second = try connection.session()
    #expect(second !== first)
    let next = try second.openStream()
    defer { next.abort() }
    try echo(next)
  }

  @Test func aHostWithoutStreamsAndAnUnknownHostAreFinal() throws {
    let host = try Host(wire: 1)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    func gaveUp(
      _ endpoint: TendrilEndpoint, _ target: String, _ stream: Bool, _ code: String
    ) throws {
      let connection = try TendrilConnection(
        endpoint: endpoint, targetHostId: target, options: options(host, stream: stream))
      defer { connection.close() }
      #expect(throws: (any Error).self) { try connection.session() }
      #expect(connection.state == .gaveUp(code: code, refusal: nil))
    }
    try gaveUp(client, hostId, true, "stream_unsupported")
    try gaveUp(client, "nobody", false, "peer_not_found")
    try client.revokePeer(peerId: hostId)
    try gaveUp(client, hostId, false, "peer_revoked")
    let closed = try TendrilEndpoint(hostId: "swift-connection-closed")
    closed.close()
    try gaveUp(closed, hostId, false, "endpoint_closed")
  }

  @Test func aMistakeOfThisDeviceIsFinal() throws {
    let host = try Host(wire: 1)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    func gaveUp(_ options: TendrilConnectionOptions, _ code: String) throws {
      let connection = try TendrilConnection(
        endpoint: client, targetHostId: hostId, options: options)
      defer { connection.close() }
      #expect(throws: (any Error).self) { try connection.session() }
      #expect(connection.state == .gaveUp(code: code, refusal: nil))
    }
    try gaveUp(TendrilConnectionOptions(endpoint: "not an endpoint"), "invalid_pairing_uri")
    try gaveUp(
      TendrilConnectionOptions(grantJson: #"{"no":"grant"}"#, endpoint: host.address),
      "invalid_argument")
    // Paired over Wire v1: there is no secret for Wire v2.
    try gaveUp(TendrilConnectionOptions(wire: 2, endpoint: host.address), "incomplete_pin")
  }

  @Test func aHostPairedOverWireV2NeedsWire2() throws {
    let host = try Host(wire: 2)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    let connection = try TendrilConnection(
      endpoint: client, targetHostId: hostId,
      options: TendrilConnectionOptions(wire: 1, endpoint: host.address))
    defer { connection.close() }
    #expect(throws: (any Error).self) { try connection.session() }
    #expect(connection.state == .gaveUp(code: "version_downgrade", refusal: nil))
  }

  @Test func skipHeldGrantReachesTheConnect() throws {
    let host = try Host(wire: 1)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    host.accept()
    func connect(skip: Bool, _ use: (TendrilSession, TendrilSession) throws -> Void) throws {
      let before = host.accepted.count
      var chosen = options(host)
      chosen.skipHeldGrant = skip
      let connection = try TendrilConnection(
        endpoint: client, targetHostId: hostId, options: chosen)
      defer { connection.close() }
      let mine = try connection.session()
      try waitUntil("the host did not accept") { host.accepted.count > before }
      // An echo: the host has read what the connect sent.
      try echo(mine)
      try use(mine, try #require(host.accepted.last))
    }
    try connect(skip: false) { mine, theirs in
      _ = try theirs.grant(capsJson: #"["notes.sync"]"#)
      try waitUntil("no grant came") {
        (try? next(mine))?.contains("grant_updated") == true
      }
    }
    try connect(skip: false) { _, theirs in
      let allowed = try theirs.authorize("notes.sync")
      #expect(allowed)
    }
    try connect(skip: true) { _, theirs in
      let allowed = try theirs.authorize("notes.sync")
      #expect(!allowed)
    }
  }

  @Test func aBadAnswerFromTheNetworkIsRetried() throws {
    let host = try Host(wire: 1)
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-connection-client")
    defer { client.close() }
    let hostId = try host.pair(client)
    // Nothing answers on a port that was just given back, so the dial fails on the network.
    let address = host.address
    try host.stop()
    let connection = try TendrilConnection(
      endpoint: client, targetHostId: hostId,
      options: TendrilConnectionOptions(endpoint: address))
    defer { connection.close() }
    connection.resume()
    try waitUntil("no failed attempt") {
      if case .waiting = connection.state { return true }
      return false
    }
    guard case .waiting(_, let code) = connection.state else { return }
    #expect(code != "connect_failed")
  }
}

#endif
