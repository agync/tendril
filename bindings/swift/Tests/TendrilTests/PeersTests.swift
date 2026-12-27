import Dispatch
import Foundation
import Testing
@testable import Tendril

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
#endif

#if os(macOS) || os(Linux)

/// Well formed, so it reaches the host and is refused there.
private let wrongCode = "TND-0000-0000"

private final class Outcome: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Result<String, Error>?
  private let done = DispatchSemaphore(value: 0)

  /// Runs `body` on a thread of its own, as every call here blocks.
  init(_ body: @escaping @Sendable () throws -> String) {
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

  func wait(seconds: Double = 30) throws -> Result<String, Error> {
    let waited = done.wait(timeout: .now() + seconds)
    try #require(waited == .success, "the call did not return")
    done.signal()
    lock.lock()
    defer { lock.unlock() }
    return try #require(value)
  }
}

private func object(_ json: String) throws -> [String: Any] {
  try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
}

private func peerRows(_ endpoint: TendrilEndpoint) throws -> [[String: Any]] {
  let json = try endpoint.peers()
  return try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]])
}

private func pairingCode(_ body: () throws -> Void) -> String {
  do {
    try body()
  } catch TendrilError.pairing(let code, _) {
    return code
  } catch {
    Issue.record("expected a pairing error, got \(error)")
  }
  return ""
}

private struct Paired {
  let address: String
  let peerId: String
  let hostId: String
  let sas: String
}

/// Pairs `client` with `host` by typed code over one accept call. Neither side is confirmed.
private func pairByCode(_ host: TendrilEndpoint, _ client: TendrilEndpoint) throws -> Paired {
  let address = try host.serveDirect(listenAddr: "127.0.0.1:0")
  let code = try host.issueCode(kind: "lan")
  let accept = Outcome { try host.pairAccept(timeoutMs: 30_000) }
  let initiated = try object(
    client.pairInitiate(endpoint: address, code: code, deviceName: "swift-phone"))
  let accepted = try object(accept.wait().get())
  return Paired(
    address: address,
    peerId: try #require(accepted["device_id"] as? String),
    hostId: try #require(initiated["host_id"] as? String),
    sas: try #require(initiated["sas"] as? String))
}

@Suite
struct PeersTests {
  @Test
  func peersListsStatesAcrossConfirmAndRevoke() throws {
    let host = try TendrilEndpoint(hostId: "swift-peers-host")
    let client = try TendrilEndpoint(hostId: "swift-peers-client")
    defer {
      host.close()
      client.close()
    }
    #expect(try peerRows(host).isEmpty)
    let paired = try pairByCode(host, client)

    let pending = try #require(try peerRows(host).first)
    #expect(pending["peer_id"] as? String == paired.peerId)
    #expect(pending["state"] as? String == "pending")
    #expect(pending["name"] as? String == "swift-phone")
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    #expect(try peerRows(host).first?["state"] as? String == "active")
    try host.revokePeer(peerId: paired.peerId)
    #expect(try peerRows(host).first?["state"] as? String == "revoked")
  }

  #if canImport(CryptoKit) && canImport(Security)
  @Test
  func peersSurviveAReopen() throws {
    let dir = FileManager.default.temporaryDirectory
      .appendingPathComponent("tendril-swift-peers-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let key = SymmetricKey(size: .bits256)
    let keychain = TendrilKeychainStore(
      service: "dev.tendril.state.test", account: "peers-\(UUID().uuidString)"
    ) { key }
    let client = try TendrilEndpoint(hostId: "swift-reopen-client")
    defer { client.close() }

    let host = try TendrilEndpoint(
      stateDir: dir.path, hostId: "swift-reopen-host", keychainStore: keychain)
    let paired = try pairByCode(host, client)
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    try host.revokePeer(peerId: paired.peerId)
    host.close()

    let reopened = try TendrilEndpoint(
      stateDir: dir.path, hostId: "swift-reopen-host", keychainStore: keychain)
    defer { reopened.close() }
    let row = try #require(try peerRows(reopened).first)
    #expect(row["peer_id"] as? String == paired.peerId)
    #expect(row["state"] as? String == "revoked")
  }
  #endif

  @Test
  func sessionWriteLimitIsRefusedOutsideItsRange() throws {
    let ep = try TendrilEndpoint(hostId: "swift-limit-host")
    defer { ep.close() }
    for ms: UInt64 in [1000, 120_000] {
      try ep.configureRoutes(sessionWriteTimeoutMs: ms)
    }
    for ms: UInt64 in [999, 120_001] {
      #expect(throws: TendrilError.self) { try ep.configureRoutes(sessionWriteTimeoutMs: ms) }
    }
    // A refused value is not kept for the next merge.
    #expect(ep.cachedTransportValue("session_write_timeout_ms") as? Int == 120_000)
    try ep.configureRoutes(routePolicy: "committed_only")
  }

  /// The documented encoder: JavaScript's `encodeURIComponent` on each segment.
  private func encodePath(_ path: String) -> String {
    let unreserved = CharacterSet(
      charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~'()")
    return path.unicodeScalars
      .split(separator: "/", omittingEmptySubsequences: false)
      .map { String($0).addingPercentEncoding(withAllowedCharacters: unreserved)! }
      .joined(separator: "/")
  }

  /// Names every binding encodes to the same text.
  private let sharedPaths = [
    ("/docs/a&b (1)+\u{e9}?#%'!~", "/docs/a%26b%20(1)%2B%C3%A9%3F%23%25'!~"),
    ("/docs/e\u{301}", "/docs/e%CC%81"),
  ]

  @Test
  func sessionReportsItsPathAndChecksScopedPaths() throws {
    let host = try TendrilEndpoint(hostId: "swift-path-host")
    let client = try TendrilEndpoint(hostId: "swift-path-client")
    defer {
      host.close()
      client.close()
    }
    let paired = try pairByCode(host, client)
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    try client.confirmPeer(peerId: paired.hostId, sas: paired.sas)

    let name = "/docs/Summer 2026 ~ \u{e9}t\u{e9} (1)+?#%.txt"
    let encoded = encodePath(name)
    #expect(encoded.removingPercentEncoding == name)
    for (input, text) in sharedPaths {
      #expect(encodePath(input) == text)
      #expect(text.removingPercentEncoding == input)
    }
    for other in ["/docs/a+b c", "/docs/what?", "/docs/#1", "/docs/100%", "/docs/\u{e9}t\u{e9}"] {
      #expect(encodePath(other).removingPercentEncoding == other)
    }
    let caps = try JSONSerialization.data(
      withJSONObject: ["fs.read:/photos/*", "fs.read:\(encoded)"]
        + sharedPaths.map { "fs.read:\($0.1)" })
    let grant = try host.mintGrant(
      peerId: paired.peerId, capsJson: String(decoding: caps, as: UTF8.self))

    final class Accepted: @unchecked Sendable { var session: TendrilSession? }
    let accepted = Accepted()
    let accept = Outcome {
      accepted.session = try host.acceptSession(timeoutMs: 10_000)
      return ""
    }
    let dialed = try client.connect(
      endpoint: paired.address, targetHostId: paired.hostId, grantJson: grant)
    defer { dialed.free() }
    _ = try accept.wait().get()
    let session = try #require(accepted.session)
    defer { session.free() }

    #expect(try dialed.path() == "direct")
    #expect(try session.path() == "direct")
    #expect(try session.authorizePath("fs.read", path: "/photos/a.jpg"))
    #expect(try session.authorizePath("fs.read", path: encoded))
    for (_, text) in sharedPaths {
      #expect(try session.authorizePath("fs.read", path: text))
    }
    for (action, path) in [
      ("fs.read", name),
      ("fs.write", "/photos/a.jpg"),
      ("fs.read", "/music/a.mp3"),
      ("fs.read", "/photos/../etc/passwd"),
      ("fs.read", "/photos/%2e%2e/x"),
      ("fs.read", "/photos/%c3%a9"),
      ("fs.read", "/photos/%"),
      ("fs.read", "/photos/..?x"),
      ("fs.read", "/photos/..#x"),
    ] {
      let allowed = try session.authorizePath(action, path: path)
      #expect(!allowed, "\(action) \(path)")
    }
  }

  @Test
  func pairingFailuresCarryStableCodes() throws {
    let host = try TendrilEndpoint(hostId: "swift-codes-host")
    let client = try TendrilEndpoint(hostId: "swift-codes-client")
    defer {
      host.close()
      client.close()
    }
    // A malformed code is refused before any dial: nothing listens on this address.
    let malformed = pairingCode {
      _ = try client.pairInitiate(endpoint: "127.0.0.1:9", code: "nonsense", deviceName: "s")
    }
    #expect(malformed == "pairing_code_invalid")
    let malformedV2 = pairingCode {
      _ = try client.pairV2Initiate(endpoint: "127.0.0.1:9", code: "nonsense", deviceName: "s")
    }
    #expect(malformedV2 == "pairing_code_invalid")

    let paired = try pairByCode(host, client)
    let mismatch = pairingCode {
      try host.confirmPeer(peerId: paired.peerId, sas: "0000 0000 0000 0000")
    }
    #expect(mismatch == "pairing_sas_mismatch")
    let missing = pairingCode { try host.confirmPeer(peerId: paired.peerId) }
    #expect(missing == "pairing_sas_required")
    let unknown = pairingCode { try host.confirmPeer(peerId: "dev_0000000000000000") }
    #expect(unknown == "peer_not_found")
  }

  @Test
  func oneAcceptCallOutlivesAWrongCode() throws {
    let host = try TendrilEndpoint(hostId: "swift-wrong-host")
    let client = try TendrilEndpoint(hostId: "swift-wrong-client")
    defer {
      host.close()
      client.close()
    }
    let address = try host.serveDirect(listenAddr: "127.0.0.1:0")
    let code = try host.issueCode(kind: "lan")
    let accept = Outcome { try host.pairAccept(timeoutMs: 30_000) }
    let wrong = pairingCode {
      _ = try client.pairInitiate(endpoint: address, code: wrongCode, deviceName: "s")
    }
    #expect(wrong == "pairing_auth_failed")
    #expect(!accept.finished, "a wrong code ended the accept call")
    let initiated = try object(
      client.pairInitiate(endpoint: address, code: code, deviceName: "s"))
    let accepted = try object(accept.wait().get())
    #expect(accepted["sas"] as? String == initiated["sas"] as? String)
  }

  @Test
  func closeEndsAWaitingAccept() throws {
    let host = try TendrilEndpoint(hostId: "swift-close-host")
    _ = try host.serveDirect(listenAddr: "127.0.0.1:0")
    let accept = Outcome { try host.pairAccept(timeoutMs: 60_000) }
    Thread.sleep(forTimeInterval: 0.2)
    host.close()
    let result = try accept.wait()
    #expect(throws: TendrilError.self) { _ = try result.get() }
  }

  @Test
  func freeEndsAWaitingPoll() throws {
    let host = try TendrilEndpoint(hostId: "swift-poll-host")
    let client = try TendrilEndpoint(hostId: "swift-poll-client")
    defer {
      host.close()
      client.close()
    }
    let paired = try pairByCode(host, client)
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    try client.confirmPeer(peerId: paired.hostId, sas: paired.sas)

    let accept = Outcome {
      let session = try host.acceptSession(timeoutMs: 10_000)
      Thread.sleep(forTimeInterval: 2)
      session.free()
      return ""
    }
    let dialed = try client.connect(endpoint: paired.address, targetHostId: paired.hostId)
    let poll = Outcome {
      while true {
        _ = try dialed.pollEvent(timeoutMs: 60_000)
      }
    }
    Thread.sleep(forTimeInterval: 0.2)
    dialed.free()
    let result = try poll.wait()
    #expect(throws: TendrilError.self) { _ = try result.get() }
    _ = try accept.wait()
  }
}

#endif
