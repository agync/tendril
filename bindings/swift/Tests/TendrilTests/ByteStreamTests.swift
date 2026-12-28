import Dispatch
import Foundation
import Testing
@testable import Tendril

#if os(macOS) || os(Linux)

/// Runs `body` on a thread of its own, as every call here blocks.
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

  func result(seconds: Double = 60) throws -> Result<T, Error> {
    let waited = done.wait(timeout: .now() + seconds)
    try #require(waited == .success, "the call did not return")
    done.signal()
    lock.lock()
    defer { lock.unlock() }
    return try #require(value)
  }

  func get() throws -> T {
    try result().get()
  }
}

private final class StreamOutcome: @unchecked Sendable {
  private let lock = NSLock()
  private var value = "not finished"

  func set(_ newValue: String) {
    lock.lock()
    defer { lock.unlock() }
    value = newValue
  }

  func get() -> String {
    lock.lock()
    defer { lock.unlock() }
    return value
  }
}

private func streamCode(_ error: any Error) -> String {
  if let write = error as? TendrilStreamWriteError {
    return streamCode(write.underlying)
  }
  if let tendril = error as? TendrilError, case .stream(let code, _) = tendril {
    return code
  }
  return "\(error)"
}

private func code(_ body: () throws -> Void) -> String {
  do {
    try body()
  } catch {
    return streamCode(error)
  }
  return "ok"
}

private func expectCode(_ want: String, _ body: () throws -> Void) {
  let got = code(body)
  #expect(got == want)
}

private func pattern(_ count: Int, seed: UInt64) -> Data {
  var state = seed &* 0x9E37_79B9_7F4A_7C15 | 1
  var bytes = [UInt8](repeating: 0, count: count)
  for index in bytes.indices {
    state ^= state << 13
    state ^= state >> 7
    state ^= state << 17
    bytes[index] = UInt8(truncatingIfNeeded: state >> 24)
  }
  return Data(bytes)
}

private func readAll(_ stream: TendrilByteStream) throws -> Data {
  var got = Data()
  while true {
    do {
      got.append(try stream.read(maxLength: 65_536, timeoutMs: 30_000))
    } catch TendrilError.eof {
      return got
    }
  }
}

private func readAllAsync(_ stream: TendrilByteStream) async throws -> Data {
  var got = Data()
  while true {
    do {
      got.append(try await stream.readAsync(maxLength: 65_536, timeoutMs: 30_000))
    } catch TendrilError.eof {
      return got
    }
  }
}

private func object(_ json: String) throws -> [String: Any] {
  try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
}

/// A host that accepts streams and a confirmed client, paired over loopback.
private struct StreamPeers: Sendable {
  let host: TendrilEndpoint
  let client: TendrilEndpoint
  let hostId: String
  let peerId: String
  let wire: Int

  init(wire: Int) throws {
    let hostId = "swift-stream-host-\(UUID().uuidString.prefix(8).lowercased())"
    let host = try TendrilEndpoint(hostId: hostId)
    let client = try TendrilEndpoint(hostId: "swift-stream-client")
    _ = try host.serveDirect(listenAddr: "127.0.0.1:0")
    let uri = try #require(try object(host.issuePairingUri())["uri"] as? String)
    let accept = Call {
      try wire == 2 ? host.pairV2Accept(timeoutMs: 15_000) : host.pairAccept(timeoutMs: 15_000)
    }
    _ =
      wire == 2
      ? try client.pairV2Uri(uri, name: "swift-stream")
      : try client.pairUri(uri, name: "swift-stream")
    let paired = try object(accept.get())
    let peerId = try #require(paired["device_id"] as? String)
    try host.confirmPeer(peerId: peerId, sas: paired["sas"] as? String)
    try host.configureStreams(acceptStreams: true, maxStreamsPerPeer: 64)
    self.host = host
    self.client = client
    self.hostId = hostId
    self.peerId = peerId
    self.wire = wire
  }

  func close() {
    host.close()
    client.close()
  }

  /// Returns a client and a host session.
  func sessions(grant: String? = nil, stream: Bool = true) throws -> (TendrilSession, TendrilSession)
  {
    let accept = Call { [host, wire] in
      try wire == 2 ? host.acceptV2(timeoutMs: 10_000) : host.acceptSession(timeoutMs: 10_000)
    }
    let dialed = try client.connectWithOptions(
      targetHostId: hostId, wire: wire, grantJson: grant, stream: stream)
    return (dialed, try accept.get())
  }

  /// Returns the client and the host stream.
  func streams(
    _ clientOptions: TendrilStreamOptions = TendrilStreamOptions(),
    _ hostOptions: TendrilStreamOptions = TendrilStreamOptions()
  ) throws -> (TendrilByteStream, TendrilByteStream) {
    let (dialed, accepted) = try sessions()
    return try openBoth(dialed, accepted, clientOptions, hostOptions)
  }
}

private func openBoth(
  _ dialed: TendrilSession,
  _ accepted: TendrilSession,
  _ clientOptions: TendrilStreamOptions = TendrilStreamOptions(),
  _ hostOptions: TendrilStreamOptions = TendrilStreamOptions()
) throws -> (TendrilByteStream, TendrilByteStream) {
  let host = Call { try accepted.openStream(options: hostOptions) }
  let client = try dialed.openStream(options: clientOptions)
  return (client, try host.get())
}

private func closeBoth(_ first: TendrilByteStream, _ second: TendrilByteStream) throws {
  let other = Call { try second.close() }
  try first.close()
  try other.get()
}

@Suite(.serialized)
struct ByteStreamTests {
  @Test(arguments: [1, 2])
  func carriesBulkBothWays(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let (c, h) = try p.streams()
    let up = pattern(8 << 20, seed: 1)
    let down = pattern(8 << 20, seed: 2)
    let sendUp = Call {
      try c.write(up)
      try c.shutdownWrite()
    }
    let sendDown = Call {
      try h.write(down)
      try h.shutdownWrite()
    }
    let atHost = Call { try readAll(h) }
    #expect(try readAll(c) == down)
    #expect(try atHost.get() == up)
    try sendUp.get()
    try sendDown.get()
    try closeBoth(c, h)
  }

  @Test(arguments: [1, 2])
  func halfCloseAndCallsAfterClose(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let (dialed, accepted) = try p.sessions()
    #expect(try dialed.isStream())
    #expect(try accepted.isStream())
    expectCode("stream_session") { try dialed.sendData(Data([1])) }
    expectCode("stream_invalid_config") {
      _ = try dialed.openStream(options: TendrilStreamOptions(window: 1))
    }
    let (c, h) = try openBoth(dialed, accepted)
    expectCode("stream_already_open") { _ = try dialed.openStream() }

    try c.write(Data("request".utf8))
    try c.shutdownWrite()
    expectCode("stream_closed") { try c.write(Data([1])) }
    #expect(try readAll(h) == Data("request".utf8))
    try h.write(Data("answer".utf8))
    try h.shutdownWrite()
    #expect(try readAll(c) == Data("answer".utf8))
    #expect(throws: TendrilError.eof) { try c.read(maxLength: 1) }
    try closeBoth(c, h)
    expectCode("stream_closed") { _ = try c.read(maxLength: 1) }
    expectCode("stream_closed") { try c.write(Data([1])) }
    expectCode("stream_closed") { try c.shutdownWrite() }
    try c.close()
    c.abort()
    try c.close()

    let (messages, host) = try p.sessions(stream: false)
    #expect(try !messages.isStream())
    expectCode("stream_not_negotiated") { _ = try messages.openStream() }
    messages.free()
    host.free()
  }

  /// Reads and writes end at random time limits, and every byte arrives once and in order.
  @Test(arguments: [1, 2])
  func timeLimitsLoseNoByte(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let (c, h) = try p.streams(TendrilStreamOptions(), TendrilStreamOptions(window: 65_536))
    let data = pattern(3 << 20, seed: 3)
    let writer = Call { () -> Int in
      var offset = 0
      var timeouts = 0
      while offset < data.count {
        let size = min(Int.random(in: 1...200_000), data.count - offset)
        do {
          try c.write(
            data.subdata(in: offset..<offset + size), timeoutMs: UInt64.random(in: 0...3))
          offset += size
        } catch let error as TendrilStreamWriteError {
          guard error.underlying as? TendrilError == .wouldBlock else { throw error }
          offset += error.bytesAccepted
          timeouts += 1
        }
      }
      try c.shutdownWrite()
      return timeouts
    }
    var got = Data()
    var readTimeouts = 0
    let end = Date(timeIntervalSinceNow: 60)
    while Date() < end {
      do {
        got.append(
          try h.read(maxLength: Int.random(in: 1...40_000), timeoutMs: UInt64.random(in: 0...3)))
      } catch TendrilError.wouldBlock {
        readTimeouts += 1
      } catch TendrilError.eof {
        break
      }
      if Int.random(in: 0..<20) == 0 {
        Thread.sleep(forTimeInterval: 0.005)
      }
    }
    #expect(got == data)
    #expect(try writer.get() > 0)
    #expect(readTimeouts > 0)
    h.abort()
    c.abort()
  }

  /// The count of a write that a time limit or a close ends is what the peer gets.
  @Test(arguments: [1, 2])
  func writeCountsWhatWasAccepted(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let data = pattern(8 << 20, seed: 6)
    for close in [false, true] {
      let (c, h) = try p.streams()
      let writer = Call { () -> Int in
        do {
          try c.write(data, timeoutMs: close ? UInt64.max : 500)
        } catch let error as TendrilStreamWriteError {
          let want = close ? "stream_closed" : "\(TendrilError.wouldBlock)"
          #expect(streamCode(error) == want)
          return error.bytesAccepted
        }
        return data.count
      }
      var closer: Call<Void>?
      if close {
        Thread.sleep(forTimeInterval: 0.5)
        closer = Call { try c.close() }
      }
      let accepted = try writer.get()
      #expect(accepted > 0 && accepted < data.count)
      if !close {
        try c.shutdownWrite()
      }
      #expect(try readAll(h) == data.prefix(accepted))
      if let closer {
        try h.close()
        try closer.get()
      } else {
        try closeBoth(c, h)
      }
    }
  }

  @Test(arguments: [1, 2])
  func closeAndAbortEndBlockedCalls(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    for abort in [false, true] {
      let (c, h) = try p.streams()
      let reader = Call { code { _ = try c.read(maxLength: 16) } }
      let writer = Call { code { try c.write(Data(count: 8 << 20)) } }
      Thread.sleep(forTimeInterval: 0.3)
      #expect(!reader.finished && !writer.finished)
      if abort {
        c.abort()
      } else {
        // The peer never reads, so nothing can be delivered.
        expectCode("stream_timeout") { try c.close(lingerMs: 300) }
        expectCode("stream_timeout") { try c.close() }
      }
      #expect(try reader.get() == "stream_closed")
      #expect(try writer.get() == "stream_closed")
      expectCode("stream_reset") { _ = try readAll(h) }
      h.abort()
    }

    let (c, h) = try p.streams()
    let closers = (0..<2).map { _ -> Call<String> in Call { code { try c.close(lingerMs: 60_000) } } }
    Thread.sleep(forTimeInterval: 0.3)
    c.abort()
    for closer in closers {
      #expect(try closer.get() == "stream_closed")
    }
    h.abort()
  }

  /// Close and abort free the handle only after the last running call returned.
  @Test(arguments: [1, 2])
  func freeWaitsForRunningCalls(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    for abort in [false, true] {
      let (c, h) = try p.streams()
      _ = try c.acquire()
      let end = Call { () -> Void in
        if abort {
          c.abort()
        } else {
          _ = code { try c.close(lingerMs: 100) }
        }
      }
      Thread.sleep(forTimeInterval: 0.5)
      #expect(!end.finished)
      c.release()
      try end.get()
      h.abort()
    }
  }

  /// Every method beside close and abort, for the free of the handle.
  @Test(arguments: [1, 2])
  func closeRacesEveryCall(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    for _ in 0..<12 {
      let (c, h) = try p.streams()
      let bodies: [@Sendable () throws -> Void] = [
        { _ = try c.read(maxLength: 1024, timeoutMs: UInt64.random(in: 0...2)) },
        { _ = try c.read(maxLength: 1024) },
        { try c.write(Data(count: 200_000)) },
        { try c.write(Data(count: 10), timeoutMs: 1) },
        { try c.shutdownWrite() },
        { _ = try h.read(maxLength: 1024) },
        { try h.write(Data(count: 1024)) },
      ]
      let stop = DispatchSemaphore(value: 0)
      let calls = bodies.map { body -> Call<Void> in
        Call { () -> Void in
          while stop.wait(timeout: .now()) != .success {
            _ = code(body)
          }
          stop.signal()
        }
      }
      Thread.sleep(forTimeInterval: Double.random(in: 0...0.02))
      let ends = [
        Call { _ = code { try c.close(lingerMs: 20) } },
        Call { c.abort() },
        Call { _ = code { try c.close(lingerMs: 20) } },
      ]
      for end in ends {
        try end.get()
      }
      stop.signal()
      h.abort()
      for call in calls {
        try call.get()
      }
    }
  }

  @Test(arguments: [1, 2])
  func requiredCapabilityAndRevoke(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let gate = TendrilStreamOptions(requiredCap: "stream.test")
    let (dialed, accepted) = try p.sessions()
    let denied = Call { code { _ = try accepted.openStream(options: gate) } }
    expectCode("stream_denied") { _ = try dialed.openStream() }
    #expect(try denied.get() == "stream_denied")

    let grant = try p.host.mintGrant(
      peerId: p.peerId, capsJson: "[\"stream.test\"]", ttlSecs: 3600)
    let (granted, host) = try p.sessions(grant: grant)
    let (c, h) = try openBoth(granted, host, TendrilStreamOptions(), gate)
    try c.write(Data([1]))
    #expect(try h.read(maxLength: 1) == Data([1]))

    let hostRead = Call { code { _ = try h.read(maxLength: 1) } }
    let clientRead = Call { code { _ = try c.read(maxLength: 1) } }
    Thread.sleep(forTimeInterval: 0.2)
    try p.host.revokePeer(peerId: p.peerId)
    #expect(try hostRead.get() == "peer_revoked")
    let atClient = try clientRead.get()
    #expect(atClient == "stream_reset" || atClient.hasPrefix("refused"))
    c.abort()
    h.abort()
  }

  @Test(arguments: [1, 2])
  func openEndsWithItsSessionAndAHostCanRefuseStreams(wire: Int) throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let (dialed, accepted) = try p.sessions()
    let open = Call { code { _ = try dialed.openStream(timeoutMs: 60_000) } }
    Thread.sleep(forTimeInterval: 0.3)
    #expect(!open.finished)
    dialed.free()
    #expect(try open.get() != "ok")
    accepted.free()

    try p.host.configureStreams(acceptStreams: false)
    expectCode("stream_unsupported") { _ = try p.sessions() }
  }

  /// A waiting async call must not hold a thread that the calls of other streams need. 80 is more
  /// than the worker threads of the shared dispatch pool.
  @Test
  func idleReadsLeaveRoomForOtherCalls() throws {
    let p = try StreamPeers(wire: 1)
    defer { p.close() }
    try p.host.configureStreams(maxStreams: 128, maxStreamsPerPeer: 128)
    var streams: [(TendrilByteStream, TendrilByteStream)] = []
    // Ends the reads, also those that did not start.
    defer {
      for (c, h) in streams {
        c.abort()
        h.abort()
      }
    }
    for _ in 0..<81 {
      // The host takes 4 new sessions a second from one peer after a burst.
      Thread.sleep(forTimeInterval: 0.3)
      streams.append(try p.streams())
    }
    for (c, _) in streams.dropFirst() {
      Task.detached {
        _ = try? await c.readAsync(maxLength: 1, timeoutMs: 120_000)
      }
    }
    Thread.sleep(forTimeInterval: 2)

    let (c, h) = streams[0]
    let outcome = StreamOutcome()
    let done = DispatchSemaphore(value: 0)
    Task.detached {
      do {
        try await c.writeAsync(Data("x".utf8))
        try await c.closeAsync()
        outcome.set("ok")
      } catch {
        outcome.set("\(error)")
      }
      done.signal()
    }
    let peer = Call { () -> Void in
      _ = try h.read(maxLength: 1, timeoutMs: 30_000)
      try h.close()
    }
    let waited = done.wait(timeout: .now() + 20)
    #expect(waited == .success, "writeAsync and closeAsync did not finish beside 80 waiting reads")
    #expect(outcome.get() == "ok")
    if waited == .success {
      try peer.get()
    }
  }

  @Test(arguments: [1, 2])
  func cancellationEndsAWaitingCallAndLosesNoByte(wire: Int) async throws {
    let p = try StreamPeers(wire: wire)
    defer { p.close() }
    let (c, h) = try p.streams()

    // A read that runs, and one that waits for its turn behind it.
    let running = Task { try await h.readAsync(maxLength: 16) }
    try await Task.sleep(for: .milliseconds(200))
    let waiting = Task { try await h.readAsync(maxLength: 16) }
    try await Task.sleep(for: .milliseconds(200))
    waiting.cancel()
    await #expect(throws: CancellationError.self) { try await waiting.value }
    running.cancel()
    await #expect(throws: CancellationError.self) { try await running.value }
    try await c.writeAsync(Data("x".utf8))
    #expect(try await h.readAsync(maxLength: 16) == Data("x".utf8))

    // Reads are cancelled at random while data flows.
    let data = pattern(1 << 20, seed: 9)
    let writer = Task {
      try await c.writeAsync(data)
      try c.shutdownWrite()
    }
    var got = Data()
    while true {
      let read = Task { try await h.readAsync(maxLength: 4096) }
      if Bool.random() {
        await Task.yield()
        read.cancel()
      }
      do {
        got.append(try await read.value)
      } catch is CancellationError {
        continue
      } catch TendrilError.eof {
        break
      }
    }
    try await writer.value
    #expect(got == data)

    // A cancelled write reports what was accepted, and the peer gets exactly that.
    let big = pattern(8 << 20, seed: 10)
    let blocked = Task { () -> Int in
      do {
        try await h.writeAsync(big)
      } catch let error as TendrilStreamWriteError {
        #expect(error.underlying is CancellationError)
        return error.bytesAccepted
      }
      return big.count
    }
    try await Task.sleep(for: .milliseconds(500))
    blocked.cancel()
    let accepted = try await blocked.value
    #expect(accepted > 0 && accepted < big.count)
    try h.shutdownWrite()
    #expect(try await readAllAsync(c) == big.prefix(accepted))
    let other = Task { try await h.closeAsync() }
    try await c.closeAsync()
    try await other.value
  }
}

#endif
