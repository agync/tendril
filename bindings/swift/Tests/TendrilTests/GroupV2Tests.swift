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

  private func b64url(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private func parseObject(_ json: String) throws -> [String: Any] {
    let data = try XCTUnwrap(json.data(using: .utf8))
    return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
  }

  private func encodeJson(_ object: Any) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: object)
    return try XCTUnwrap(String(data: data, encoding: .utf8))
  }

  func testRemoveMemberSingleRootAndMultiRoot() throws {
    let fm = FileManager.default
    let d1 = fm.temporaryDirectory.appendingPathComponent("tendril-swift-rm1-\(UUID().uuidString)")
    let d2 = fm.temporaryDirectory.appendingPathComponent("tendril-swift-rm2-\(UUID().uuidString)")
    let dm = fm.temporaryDirectory.appendingPathComponent("tendril-swift-rmm-\(UUID().uuidString)")
    for d in [d1, d2, dm] {
      try fm.createDirectory(at: d, withIntermediateDirectories: true)
    }
    defer {
      for d in [d1, d2, dm] {
        try? fm.removeItem(at: d)
      }
    }

    let key = SymmetricKey(size: .bits256)
    let kc = TendrilKeychainStore(service: "dev.tendril.state.test", account: "group-v2-rm") { key }
    let r1 = try TendrilEndpoint(stateDir: d1.path, keychainStore: kc)
    defer { r1.close() }
    let r2 = try TendrilEndpoint(stateDir: d2.path, keychainStore: kc)
    defer { r2.close() }
    let member = try TendrilEndpoint(stateDir: dm.path, keychainStore: kc)
    defer { member.close() }

    let i1 = try parseObject(r1.infoJson())
    let i2 = try parseObject(r2.infoJson())
    let im = try parseObject(member.infoJson())
    let r1Id = try XCTUnwrap(i1["device_id"] as? String)
    let r1SigningPub = try XCTUnwrap(i1["signing_pub"] as? String)
    let r2Id = try XCTUnwrap(i2["device_id"] as? String)
    let r2SigningPub = try XCTUnwrap(i2["signing_pub"] as? String)
    let memberId = try XCTUnwrap(im["device_id"] as? String)
    let memberStaticPub = try XCTUnwrap(im["static_pub"] as? String)
    let memberSigningPubHash = try XCTUnwrap(im["signing_pub_hash"] as? String)
    let memberRelayPub = try XCTUnwrap(im["relay_pub"] as? String)

    // 1. Single-root wire_v2: add mesh member at seq=2, remove at seq=3 with rv_seq 1->2.
    let m1 = try parseObject(r1.groupV2InitSingle(name: "swift-rm-v2", minWireVersion: 2, ttlSecs: 86_400))
    let gid = try XCTUnwrap(m1["group_id"] as? String)
    let oldRvHash = try XCTUnwrap(m1["rendezvous_key_hash"] as? String)
    let oldEdgeHash = try XCTUnwrap(m1["edge_bootstrap_hash"] as? String)

    var m2Body = m1
    m2Body.removeValue(forKey: "sigs")
    m2Body.removeValue(forKey: "genesis")
    m2Body.removeValue(forKey: "root_signing_pubs")
    m2Body["seq"] = 2
    var members = try XCTUnwrap(m1["members"] as? [[String: Any]])
    members.append([
      "device_id": memberId,
      "static_pub": memberStaticPub,
      "name": "mesh",
      "mode": "mesh",
      "signing_pub_hash": memberSigningPubHash,
      "relay_pub": memberRelayPub,
      "endpoints": [String](),
      "caps": ["group.send:\(gid)", "group.recv:\(gid)"],
    ])
    members.sort { ($0["device_id"] as? String ?? "") < ($1["device_id"] as? String ?? "") }
    m2Body["members"] = members
    let m2BodyJson = try encodeJson(m2Body)
    let addShare = try r1.groupV2PrepareAndSignManifest(proposalJson: m2BodyJson)
    let m2Signed = try tendrilGroupV2AssembleManifest(
      proposalJson: m2BodyJson,
      sharesJson: "[\(addShare)]"
    )
    _ = try r1.groupV2IngestManifest(manifestJson: m2Signed)

    let rmRaw = try r1.groupV2RemoveMember(groupId: gid, peerId: memberId, ttlSecs: 3600)
    XCTAssertFalse(rmRaw.contains("group_rendezvous_key"))
    XCTAssertFalse(rmRaw.contains("edge_bootstrap_key"))
    let rm = try parseObject(rmRaw)
    XCTAssertEqual(rm["status"] as? String, "signed")
    let manifest = try XCTUnwrap(rm["manifest"] as? [String: Any])
    XCTAssertEqual((manifest["seq"] as? NSNumber)?.intValue, 3)
    XCTAssertEqual((manifest["rv_seq"] as? NSNumber)?.intValue, 2)
    XCTAssertNotEqual(manifest["rendezvous_key_hash"] as? String, oldRvHash)
    XCTAssertNotEqual(manifest["edge_bootstrap_hash"] as? String, oldEdgeHash)
    XCTAssertEqual(manifest["revoked_members"] as? [String], [memberId])

    assertGroupV2Code("group_member_revoked") {
      _ = try r1.groupV2RemoveMember(groupId: gid, peerId: memberId, ttlSecs: 3600)
    }
    assertGroupV2Code("group_unauthorized") {
      _ = try r1.groupV2RemoveMember(groupId: gid, peerId: r1Id, ttlSecs: 3600)
    }
    assertGroupV2Code("peer_not_found") {
      _ = try r1.groupV2RemoveMember(groupId: gid, peerId: "dev_0000000000000000", ttlSecs: 3600)
    }
    assertGroupV2Code("group_not_found") {
      _ = try r1.groupV2RemoveMember(groupId: "grp_missing", peerId: memberId, ttlSecs: 3600)
    }
    assertGroupV2Code("invalid_group_manifest") {
      _ = try r1.groupV2RemoveMember(groupId: gid, peerId: memberId, ttlSecs: 0)
    }

    // 2. Multi-root 2-of-2: wire_v1 returns signable proposal; wire_v2 fails closed.
    func makeCouncil(saltByte: UInt8, wire: Int) throws -> String {
      var initRoots: [[String: Any]] = try [i1, i2].map { info in
        let devId = try XCTUnwrap(info["device_id"] as? String)
        let sigHash = try XCTUnwrap(info["signing_pub_hash"] as? String)
        return [
          "device_id": devId,
          "signing_pub_hash": sigHash,
          "votes": 1,
        ]
      }
      initRoots.sort { ($0["device_id"] as? String ?? "") < ($1["device_id"] as? String ?? "") }
      let anchor: [String: Any] = [
        "v": 2,
        "salt": b64url(Data(repeating: saltByte, count: 16)),
        "threshold": 2,
        "initial_roots": initRoots,
      ]
      let anchorJson = try encodeJson(anchor)
      let derived = try parseObject(tendrilGroupV2DeriveGenesis(genesisAnchorJson: anchorJson))
      let cGid = try XCTUnwrap(derived["group_id"] as? String)
      let cGh = try XCTUnwrap(derived["genesis_hash"] as? String)
      let caps = ["group.send:\(cGid)", "group.recv:\(cGid)"]
      var roots: [[String: Any]] = try [i1, i2].map { info in
        let devId = try XCTUnwrap(info["device_id"] as? String)
        return ["device_id": devId, "votes": 1]
      }
      roots.sort { ($0["device_id"] as? String ?? "") < ($1["device_id"] as? String ?? "") }
      let spec: [([String: Any], String, String)] = [(i1, "r1", "root"), (i2, "r2", "root"), (im, "mesh", "mesh")]
      var cMembers: [[String: Any]] = try spec.map { info, name, mode in
        let devId = try XCTUnwrap(info["device_id"] as? String)
        let stPub = try XCTUnwrap(info["static_pub"] as? String)
        let sigHash = try XCTUnwrap(info["signing_pub_hash"] as? String)
        let relPub = try XCTUnwrap(info["relay_pub"] as? String)
        return [
          "device_id": devId,
          "static_pub": stPub,
          "name": name,
          "mode": mode,
          "signing_pub_hash": sigHash,
          "relay_pub": relPub,
          "endpoints": [String](),
          "caps": caps,
        ]
      }
      cMembers.sort { ($0["device_id"] as? String ?? "") < ($1["device_id"] as? String ?? "") }
      var body: [String: Any] = [
        "v": 2,
        "group_id": cGid,
        "genesis_hash": cGh,
        "name": "swift-rm-council-v\(wire)",
        "seq": 1,
        "root_epoch": 1,
        "rv_seq": wire == 1 ? 0 : 1,
        "min_wire_version": wire,
        "ts": rfc3339(offsetSecs: 0),
        "expires_at": rfc3339(offsetSecs: 86_400),
        "sig_scheme": "hybrid-ed25519-mldsa65-v1",
        "threshold": 2,
        "roots": roots,
        "genesis": anchor,
        "root_signing_pubs": [
          r1Id: r1SigningPub,
          r2Id: r2SigningPub,
        ],
        "members": cMembers,
        "revoked_members": [String](),
      ]
      if wire == 2 {
        body["rendezvous_key_hash"] = b64url(Data(repeating: 0x11, count: 32))
        body["edge_bootstrap_hash"] = b64url(Data(repeating: 0x22, count: 32))
      }
      let bodyJson = try encodeJson(body)
      _ = try r1.groupV2RegisterPinnedGenesis(genesisHashB64: cGh)
      _ = try r2.groupV2RegisterPinnedGenesis(genesisHashB64: cGh)
      let s1 = try r1.groupV2PrepareAndSignManifest(proposalJson: bodyJson)
      let s2 = try r2.groupV2PrepareAndSignManifest(proposalJson: bodyJson)
      let signed = try tendrilGroupV2AssembleManifest(
        proposalJson: bodyJson,
        sharesJson: "[\(s1),\(s2)]"
      )
      _ = try r1.groupV2IngestManifest(manifestJson: signed)
      _ = try r2.groupV2IngestManifest(manifestJson: signed)
      return cGid
    }

    let c1Gid = try makeCouncil(saltByte: 0x41, wire: 1)
    let propRaw = try r1.groupV2RemoveMember(groupId: c1Gid, peerId: memberId, ttlSecs: 3600)
    XCTAssertFalse(propRaw.contains("group_rendezvous_key"))
    let propWrap = try parseObject(propRaw)
    XCTAssertEqual(propWrap["status"] as? String, "proposal")
    let proposal = try XCTUnwrap(propWrap["proposal"] as? [String: Any])
    XCTAssertEqual((proposal["seq"] as? NSNumber)?.intValue, 2)
    XCTAssertEqual((proposal["rv_seq"] as? NSNumber)?.intValue, 0)
    XCTAssertEqual(proposal["revoked_members"] as? [String], [memberId])
    let propJson = try encodeJson(proposal)
    let ps1 = try r1.groupV2PrepareAndSignManifest(proposalJson: propJson)
    let ps2 = try r2.groupV2PrepareAndSignManifest(proposalJson: propJson)
    let m2Council = try tendrilGroupV2AssembleManifest(
      proposalJson: propJson,
      sharesJson: "[\(ps1),\(ps2)]"
    )
    let ingested = try parseObject(r1.groupV2IngestManifest(manifestJson: m2Council))
    XCTAssertEqual((ingested["seq"] as? NSNumber)?.intValue, 2)

    let c2Gid = try makeCouncil(saltByte: 0x42, wire: 2)
    assertGroupV2Code("group_unauthorized") {
      _ = try r1.groupV2RemoveMember(groupId: c2Gid, peerId: memberId, ttlSecs: 3600)
    }
  }
}
