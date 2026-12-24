import CryptoKit
import Foundation
import XCTest

@testable import Tendril

final class GroupV2Tests: XCTestCase {
  private final class ErrorBox: @unchecked Sendable {
    var error: Error?
  }

  private func assertGroupV2Code(
    _ expectedCode: String,
    _ body: () throws -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
  ) {
    XCTAssertThrowsError(try body(), file: file, line: line) { error in
      guard case TendrilError.groupV2(let code, _) = error else {
        XCTFail("expected TendrilError.groupV2(\(expectedCode)), got \(error)", file: file, line: line)
        return
      }
      XCTAssertEqual(code, expectedCode, file: file, line: line)
    }
  }

  private func rfc3339(offsetSecs: TimeInterval) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    return formatter.string(from: Date().addingTimeInterval(offsetSecs))
  }

  func testInitSinglePinsCloseAndDeriveGenesis() throws {
    let dir = FileManager.default.temporaryDirectory
      .appendingPathComponent("tendril-swift-group-v2-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let otherDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("tendril-swift-group-v2-peer-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: otherDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: otherDir) }

    let key = SymmetricKey(size: .bits256)
    let kc = TendrilKeychainStore(service: "dev.tendril.state.test", account: "group-v2") { key }

    let ep = try TendrilEndpoint(stateDir: dir.path, keychainStore: kc)
    defer { ep.close() }
    let peer = try TendrilEndpoint(stateDir: otherDir.path, keychainStore: kc)
    defer { peer.close() }

    let infoData = try XCTUnwrap(ep.infoJson().data(using: .utf8))
    let info = try XCTUnwrap(JSONSerialization.jsonObject(with: infoData) as? [String: Any])
    let deviceId = try XCTUnwrap(info["device_id"] as? String)
    let staticPub = try XCTUnwrap(info["static_pub"] as? String)
    let signingPub = try XCTUnwrap(info["signing_pub"] as? String)
    let signingPubHash = try XCTUnwrap(info["signing_pub_hash"] as? String)
    let relayPub = try XCTUnwrap(info["relay_pub"] as? String)

    let peerInfoData = try XCTUnwrap(peer.infoJson().data(using: .utf8))
    let peerInfo = try XCTUnwrap(JSONSerialization.jsonObject(with: peerInfoData) as? [String: Any])
    let peerDeviceId = try XCTUnwrap(peerInfo["device_id"] as? String)

    let salt = Data(repeating: 7, count: 16).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    let anchor: [String: Any] = [
      "v": 2,
      "salt": salt,
      "threshold": 1,
      "initial_roots": [
        [
          "device_id": deviceId,
          "signing_pub_hash": signingPubHash,
          "votes": 1,
        ]
      ],
    ]
    let anchorData = try JSONSerialization.data(withJSONObject: anchor)
    let anchorJson = try XCTUnwrap(String(data: anchorData, encoding: .utf8))
    let derivedJson = try tendrilGroupV2DeriveGenesis(genesisAnchorJson: anchorJson)
    XCTAssertTrue(derivedJson.contains("grp_"))
    let derivedData = try XCTUnwrap(derivedJson.data(using: .utf8))
    let derived = try XCTUnwrap(JSONSerialization.jsonObject(with: derivedData) as? [String: Any])
    let derivedGid = try XCTUnwrap(derived["group_id"] as? String)
    let derivedGh = try XCTUnwrap(derived["genesis_hash"] as? String)

    // Oversize manifest proposal error code.
    assertGroupV2Code("group_manifest_too_large") {
      _ = try tendrilGroupV2AssembleManifest(
        proposalJson: String(repeating: " ", count: 256 * 1024 + 1),
        sharesJson: "[]"
      )
    }

    // R12 equivocation guard returns typed group_equivocation code.
    _ = try ep.groupV2RegisterPinnedGenesis(genesisHashB64: derivedGh)
    var proposal: [String: Any] = [
      "v": 2,
      "group_id": derivedGid,
      "genesis_hash": derivedGh,
      "name": "swift-eq",
      "seq": 1,
      "root_epoch": 1,
      "rv_seq": 0,
      "min_wire_version": 1,
      "ts": rfc3339(offsetSecs: 0),
      "expires_at": rfc3339(offsetSecs: 3600),
      "sig_scheme": "hybrid-ed25519-mldsa65-v1",
      "threshold": 1,
      "roots": [["device_id": deviceId, "votes": 1]],
      "genesis": anchor,
      "root_signing_pubs": [deviceId: signingPub],
      "members": [
        [
          "device_id": deviceId,
          "static_pub": staticPub,
          "name": "root",
          "mode": "root",
          "signing_pub_hash": signingPubHash,
          "relay_pub": relayPub,
          "endpoints": [String](),
          "caps": ["group.send:\(derivedGid)", "group.recv:\(derivedGid)"],
        ]
      ],
      "revoked_members": [String](),
    ]
    let propJson = try XCTUnwrap(
      String(data: JSONSerialization.data(withJSONObject: proposal), encoding: .utf8)
    )
    assertGroupV2Code("group_bundle_too_large") {
      _ = try tendrilGroupV2AssembleManifest(
        proposalJson: propJson,
        sharesJson: String(repeating: " ", count: 2 * 1024 * 1024 + 1)
      )
    }
    _ = try ep.groupV2PrepareAndSignManifest(proposalJson: propJson)
    proposal["name"] = "swift-eq-fork"
    let forkJson = try XCTUnwrap(
      String(data: JSONSerialization.data(withJSONObject: proposal), encoding: .utf8)
    )
    assertGroupV2Code("group_equivocation") {
      _ = try ep.groupV2PrepareAndSignManifest(proposalJson: forkJson)
    }

    let m1Json = try ep.groupV2InitSingle(name: "swift-v2", minWireVersion: 2, ttlSecs: 3600)
    XCTAssertFalse(m1Json.contains("group_rendezvous_key"))
    XCTAssertFalse(m1Json.contains("edge_bootstrap_key"))
    let m1Data = try XCTUnwrap(m1Json.data(using: .utf8))
    let m1 = try XCTUnwrap(JSONSerialization.jsonObject(with: m1Data) as? [String: Any])
    let gid = try XCTUnwrap(m1["group_id"] as? String)
    let gh = try XCTUnwrap(m1["genesis_hash"] as? String)

    let listJson = try ep.groupV2ListJson()
    XCTAssertTrue(listJson.contains(gid))

    assertGroupV2Code("group_unauthorized") {
      try ep.groupV2Forget(groupId: gid)
    }

    let g = try ep.openGroupV2(groupId: gid, listenAddr: nil, meshRoutesEdges: false)
    XCTAssertNil(try g.localEndpoint())
    let pinsJson = try g.verifiedMemberPinsJson()
    XCTAssertTrue(pinsJson.contains(deviceId))
    XCTAssertNil(try g.pollEvent(timeoutMs: 0))

    // Revoking a device via CRL yields typed group_member_revoked on authorizePeer.
    let crlUnsigned: [String: Any] = [
      "v": 2,
      "group_id": gid,
      "genesis_hash": gh,
      "root_epoch": 1,
      "seq": 1,
      "revoked_devices": [peerDeviceId],
      "revoked_nonces": [String](),
      "ts": rfc3339(offsetSecs: 2),
    ]
    let crlUnsignedJson = try XCTUnwrap(
      String(data: JSONSerialization.data(withJSONObject: crlUnsigned), encoding: .utf8)
    )
    let crlShare = try ep.groupV2SignCrl(crlUnsignedJson: crlUnsignedJson)
    let crlJson = try tendrilGroupV2AssembleCrl(
      crlUnsignedJson: crlUnsignedJson,
      sharesJson: "[\(crlShare)]"
    )
    _ = try ep.groupV2IngestCrl(crlJson: crlJson)
    assertGroupV2Code("group_member_revoked") {
      try g.authorizePeer(peerDeviceId, cap: "group.send:\(gid)")
    }

    // Parked pollEvent wakes with TendrilError.eof when close() is called.
    let done = DispatchSemaphore(value: 0)
    let pollBox = ErrorBox()
    DispatchQueue.global().async {
      do {
        for _ in 0..<16 {
          _ = try g.pollEvent(timeoutMs: 30_000)
        }
      } catch {
        pollBox.error = error
      }
      done.signal()
    }
    Thread.sleep(forTimeInterval: 0.15)
    g.close()
    XCTAssertEqual(done.wait(timeout: .now() + 2), .success)
    if case TendrilError.eof? = pollBox.error {
      // expected
    } else {
      XCTFail("expected TendrilError.eof on close wakeup, got \(String(describing: pollBox.error))")
    }

    g.close()
    XCTAssertThrowsError(try g.sync()) { error in
      XCTAssertEqual(error as? TendrilError, .closed)
    }
  }
}
