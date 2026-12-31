import CTendril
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
    #expect(pending["direction"] as? String == "device")
    #expect(pending["unlinked_key_hint"] as? Bool == false)
    #expect(pending["shared_signing_key_peers"] as? [String] == [])
    #expect(pending["name"] as? String == "swift-phone")
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    try client.confirmPeer(peerId: paired.hostId, sas: paired.sas)
    let clientHostRow = try #require(try peerRows(client).first)
    #expect(clientHostRow["direction"] as? String == "host")
    #expect(clientHostRow["unlinked_key_hint"] as? Bool == false)
    #expect(clientHostRow["shared_signing_key_peers"] as? [String] == [])
    #expect(try peerRows(host).first?["state"] as? String == "active")
    try host.revokePeer(peerId: paired.peerId)
    #expect(try peerRows(host).first?["state"] as? String == "revoked")
  }

  @Test
  func peersFlagsSharedSigningKeyHint() throws {
    let hostPtr = try #require("swift-hint-host".withCString { tendril_endpoint_new(nil, $0) })
    defer {
      tendril_endpoint_close(hostPtr)
      tendril_endpoint_free(hostPtr)
    }
    var epOut: UnsafeMutablePointer<CChar>?
    #expect(
      "127.0.0.1:0".withCString { tendril_endpoint_serve_direct(hostPtr, $0, &epOut) }
        == TENDRIL_OK.rawValue)
    let address = String(cString: try #require(epOut))
    tendril_string_free(epOut)

    let hostAddr = UInt(bitPattern: hostPtr)
    var peerIds: [String] = []
    for label in ["a", "b", "c"] {
      let client = try TendrilEndpoint(hostId: "swift-hint-\(label)")
      defer { client.close() }
      var codeOut: UnsafeMutablePointer<CChar>?
      #expect(
        "lan".withCString { tendril_endpoint_issue_code(hostPtr, $0, &codeOut) }
          == TENDRIL_OK.rawValue)
      let code = String(cString: try #require(codeOut))
      tendril_string_free(codeOut)

      var acceptDone = false
      let accept = Outcome {
        let ptr = OpaquePointer(bitPattern: hostAddr)!
        var accOut: UnsafeMutablePointer<CChar>?
        let rc = tendril_endpoint_pair_accept(ptr, 30_000, &accOut)
        guard rc == TENDRIL_OK.rawValue, let accOut else {
          throw TendrilError.ffi(code: rc, message: "tendril_endpoint_pair_accept failed")
        }
        defer { tendril_string_free(accOut) }
        return String(cString: accOut)
      }
      defer {
        if !acceptDone {
          tendril_endpoint_close(hostPtr)
          _ = try? accept.wait()
        }
      }
      let initiated = try object(
        client.pairInitiate(endpoint: address, code: code, deviceName: "swift-\(label)"))
      let acceptResult = try accept.wait()
      acceptDone = true
      let accepted = try object(acceptResult.get())
      let peerId = try #require(accepted["device_id"] as? String)
      let sas = try #require(initiated["sas"] as? String)
      #expect(
        peerId.withCString { cPeer in
          sas.withCString { cSas in tendril_endpoint_confirm_peer(hostPtr, cPeer, cSas) }
        } == TENDRIL_OK.rawValue)
      peerIds.append(peerId)
    }

    var rosterOut: UnsafeMutablePointer<CChar>?
    #expect(tendril_endpoint_export_roster_json(hostPtr, &rosterOut) == TENDRIL_OK.rawValue)
    let rosterJson = String(cString: try #require(rosterOut))
    tendril_string_free(rosterOut)

    var doc = try object(rosterJson)
    var entries = try #require(doc["entries"] as? [String: Any])
    let idA = peerIds[0]
    let idB = peerIds[1]
    let idC = peerIds[2]
    let entryA = try #require(entries[idA] as? [String: Any])
    var entryB = try #require(entries[idB] as? [String: Any])
    entryB["signing_pub"] = entryA["signing_pub"]
    entries[idB] = entryB
    doc["entries"] = entries
    let modifiedData = try JSONSerialization.data(withJSONObject: doc)
    let modifiedJson = String(decoding: modifiedData, as: UTF8.self)

    let loaded = try #require(
      modifiedJson.withCString { cRoster in
        "swift-hint-host".withCString { cHost in
          tendril_endpoint_new_from_state(nil, cRoster, cHost)
        }
      })
    defer {
      tendril_endpoint_close(loaded)
      tendril_endpoint_free(loaded)
    }
    var peersOut: UnsafeMutablePointer<CChar>?
    #expect(tendril_endpoint_peers(loaded, &peersOut) == TENDRIL_OK.rawValue)
    let peersJson = String(cString: try #require(peersOut))
    tendril_string_free(peersOut)
    let rows = try #require(
      try JSONSerialization.jsonObject(with: Data(peersJson.utf8)) as? [[String: Any]])
    let rowFor: (String) throws -> [String: Any] = { id in
      try #require(rows.first { ($0["peer_id"] as? String) == id })
    }
    #expect(try rowFor(idA)["unlinked_key_hint"] as? Bool == true)
    #expect(try rowFor(idA)["shared_signing_key_peers"] as? [String] == [idB])
    #expect(try rowFor(idB)["unlinked_key_hint"] as? Bool == true)
    #expect(try rowFor(idB)["shared_signing_key_peers"] as? [String] == [idA])
    #expect(try rowFor(idC)["unlinked_key_hint"] as? Bool == false)
    #expect(try rowFor(idC)["shared_signing_key_peers"] as? [String] == [])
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
    let expectedRoute = TendrilSessionRoute(provider: "direct", pathClass: "lan", upgraded: false)
    #expect(try dialed.route() == expectedRoute)
    #expect(try session.route() == expectedRoute)
    #expect(try !dialed.routeJson().contains("127.0.0.1"))
    #expect(try !session.routeJson().contains("127.0.0.1"))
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

private let photoCaps = #"["fs.read:/photos/*"]"#

private func grantCode(_ body: () throws -> Void) -> String {
  do {
    try body()
  } catch TendrilError.grant(let code, _) {
    return code
  } catch {
    Issue.record("expected a grant error, got \(error)")
  }
  return ""
}

/// A host and a client paired and confirmed on both sides, with nothing granted.
private struct GrantPair {
  let host: TendrilEndpoint
  let client: TendrilEndpoint
  let paired: Paired

  init() throws {
    host = try TendrilEndpoint(hostId: "swift-grant-host")
    client = try TendrilEndpoint(hostId: "swift-grant-client")
    paired = try pairByCode(host, client)
    try host.confirmPeer(peerId: paired.peerId, sas: paired.sas)
    try client.confirmPeer(peerId: paired.hostId, sas: paired.sas)
  }

  /// Opens a session that names no grant.
  func connect(skip: Bool = false) throws -> (client: TendrilSession, host: TendrilSession) {
    final class Accepted: @unchecked Sendable { var session: TendrilSession? }
    let accepted = Accepted()
    let host = host
    let accept = Outcome {
      accepted.session = try host.acceptSession(timeoutMs: 10_000)
      return ""
    }
    let dialed = try client.connectWithOptions(
      targetHostId: paired.hostId, endpoint: paired.address, skipHeldGrant: skip)
    _ = try accept.wait().get()
    return (dialed, try #require(accepted.session))
  }

  func close() {
    host.close()
    client.close()
  }
}

@Suite
struct GrantTests {
  private func allows(_ session: TendrilSession) throws -> Bool {
    try session.authorizePath("fs.read", path: "/photos/a.jpg")
  }

  @Test
  func aGrantOnAnOpenSessionIsKeptByTheClient() throws {
    let pair = try GrantPair()
    defer { pair.close() }
    let first = try pair.connect()
    #expect(try !allows(first.host))
    let grant = try first.host.grant(capsJson: photoCaps)
    #expect(grant.contains(pair.paired.peerId))
    #expect(try allows(first.host))
    let event = try object(first.client.pollEvent(timeoutMs: 10_000))
    #expect(event["event"] as? String == "grant_updated")
    try first.client.close()
    first.client.free()
    first.host.free()

    for skip in [false, true, false] {
      let again = try pair.connect(skip: skip)
      #expect(try allows(again.host) == !skip, "skip \(skip)")
      again.client.free()
      again.host.free()
    }
  }

  @Test
  func grantFailuresCarryStableCodes() throws {
    let pair = try GrantPair()
    defer { pair.close() }
    let (dialed, accepted) = try pair.connect()
    defer {
      dialed.free()
      accepted.free()
    }
    // A dialed session grants nothing, and it is not a coded failure.
    #expect {
      _ = try dialed.grant(capsJson: photoCaps)
    } throws: { error in
      if case TendrilError.ffi = error { return true }
      return false
    }
    let zero = grantCode { _ = try accepted.grant(capsJson: photoCaps, ttlSecs: 0) }
    #expect(zero == "invalid_timestamp")
    let bad = grantCode { _ = try accepted.grant(capsJson: #"["no spaces"]"#) }
    #expect(bad == "invalid_capability")
    try pair.host.revokePeer(peerId: pair.paired.peerId)
    let revoked = grantCode { _ = try accepted.grant(capsJson: photoCaps) }
    #expect(revoked == "peer_revoked")

    accepted.free()
    #expect(throws: TendrilError.closed) { _ = try accepted.grant(capsJson: photoCaps) }
  }

  @Test
  func anEndedSessionIsToldApartFromARevokedPeer() throws {
    let pair = try GrantPair()
    defer { pair.close() }
    let (dialed, accepted) = try pair.connect()
    defer {
      dialed.free()
      accepted.free()
    }
    try accepted.close()
    let ended = grantCode { _ = try accepted.grant(capsJson: photoCaps) }
    #expect(["closed", "session_closed"].contains(ended))
  }

  @Test
  func freeEndsABlockedGrant() throws {
    let pair = try GrantPair()
    defer { pair.close() }
    // The client never polls, so writes to it fill the path and then hold the writer.
    let (dialed, accepted) = try pair.connect()
    defer { dialed.free() }
    final class Written: @unchecked Sendable {
      private let lock = NSLock()
      private var value = 0
      func add() {
        lock.lock()
        value += 1
        lock.unlock()
      }
      var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return value
      }
    }
    let written = Written()
    let writer = Outcome {
      let chunk = Data(count: 60_000)
      while written.count < 4096 {
        try accepted.sendData(chunk)
        written.add()
      }
      return ""
    }
    var before = -1
    while before != written.count {
      before = written.count
      Thread.sleep(forTimeInterval: 1)
    }
    #expect(!writer.finished, "every write to a peer that reads nothing went through")
    let granting = Outcome { try accepted.grant(capsJson: photoCaps) }
    Thread.sleep(forTimeInterval: 1)
    #expect(!granting.finished, "the grant did not wait for the writer")
    accepted.free()
    let result = try granting.wait()
    // Without the free it fails with `timeout`, by the write limit of 30 s.
    let code = grantCode { _ = try result.get() }
    #expect(code == "closed")
    _ = try writer.wait()
  }
}

#endif
