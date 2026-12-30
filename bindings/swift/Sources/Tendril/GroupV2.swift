import CTendril
import Foundation

/// Sender authentication context values for `TendrilEndpoint.groupV2IngestLocalGrant`.
public enum TendrilGroupV2SenderKind: UInt8, Sendable {
  case groupBound = 0
  case groupBoundRoutedMesh = 1
  case unboundPaired = 2
}

/// Derives `group_id` and base64url `genesis_hash` from a `GenesisAnchor` JSON object.
public func tendrilGroupV2DeriveGenesis(genesisAnchorJson: String) throws -> String {
  var out: UnsafeMutablePointer<CChar>?
  let rc = try withValidatedCString(genesisAnchorJson, name: "genesisAnchorJson") { cAnchor in
    tendril_group_v2_derive_genesis_json(cAnchor, &out)
  }
  guard rc == TENDRIL_OK.rawValue else {
    throw groupV2Error(rc, fallback: "tendril_group_v2_derive_genesis_json failed")
  }
  return takeOutCString(out)
}

/// Assembles a signed `GroupManifestV2` wire JSON from a proposal and signature shares JSON.
public func tendrilGroupV2AssembleManifest(
  proposalJson: String,
  sharesJson: String
) throws -> String {
  var out: UnsafeMutablePointer<CChar>?
  let rc = try withValidatedCString(proposalJson, name: "proposalJson") { cProp in
    try withValidatedCString(sharesJson, name: "sharesJson") { cShares in
      tendril_group_v2_assemble_manifest(cProp, cShares, &out)
    }
  }
  guard rc == TENDRIL_OK.rawValue else {
    throw groupV2Error(rc, fallback: "tendril_group_v2_assemble_manifest failed")
  }
  return takeOutCString(out)
}

/// Assembles a signed `QuorumGrant` wire JSON from an unsigned grant and signature shares JSON.
public func tendrilGroupV2AssembleGrant(
  grantUnsignedJson: String,
  sharesJson: String
) throws -> String {
  var out: UnsafeMutablePointer<CChar>?
  let rc = try withValidatedCString(grantUnsignedJson, name: "grantUnsignedJson") { cGrant in
    try withValidatedCString(sharesJson, name: "sharesJson") { cShares in
      tendril_group_v2_assemble_grant(cGrant, cShares, &out)
    }
  }
  guard rc == TENDRIL_OK.rawValue else {
    throw groupV2Error(rc, fallback: "tendril_group_v2_assemble_grant failed")
  }
  return takeOutCString(out)
}

/// Assembles a signed `QuorumRevocationList` wire JSON from an unsigned CRL and signature shares.
public func tendrilGroupV2AssembleCrl(
  crlUnsignedJson: String,
  sharesJson: String
) throws -> String {
  var out: UnsafeMutablePointer<CChar>?
  let rc = try withValidatedCString(crlUnsignedJson, name: "crlUnsignedJson") { cCrl in
    try withValidatedCString(sharesJson, name: "sharesJson") { cShares in
      tendril_group_v2_assemble_crl(cCrl, cShares, &out)
    }
  }
  guard rc == TENDRIL_OK.rawValue else {
    throw groupV2Error(rc, fallback: "tendril_group_v2_assemble_crl failed")
  }
  return takeOutCString(out)
}

extension TendrilEndpoint {
  private func groupV2ManifestCall(
    _ name: String,
    _ call: @escaping @Sendable (OpaquePointer, inout UnsafeMutablePointer<CChar>?) throws -> Int32
  ) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try call(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "\(name) failed")
        }
        return takeOutCString(out)
      }
    }
  }
  public func groupV2InitSingle(
    name: String,
    minWireVersion: UInt8 = 2,
    endpointsJson: String? = nil,
    ttlSecs: UInt64 = 2_592_000
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_init_single") { h, out in
      try withValidatedCString(name, name: "name") { cName in
        try withOptionalValidatedCString(endpointsJson, name: "endpointsJson") { cEndpoints in
          tendril_group_v2_init_single(h, cName, minWireVersion, cEndpoints, ttlSecs, &out)
        }
      }
    }
  }

  public func groupV2RemoveMember(
    groupId: String,
    peerId: String,
    ttlSecs: UInt64 = 2_592_000,
    supersedeSigned: Bool = false
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_remove_member") { h, out in
      try withValidatedCString(groupId, name: "groupId") { cGroup in
        try withValidatedCString(peerId, name: "peerId") { cPeer in
          tendril_group_v2_remove_member(
            h,
            cGroup,
            cPeer,
            ttlSecs,
            supersedeSigned ? 1 : 0,
            &out
          )
        }
      }
    }
  }

  public func groupV2ValidateProposal(
    proposalJson: String,
    preSignedSharesJson: String? = nil
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_validate_proposal") { h, out in
      try withValidatedCString(proposalJson, name: "proposalJson") { cProp in
        try withOptionalValidatedCString(preSignedSharesJson, name: "preSignedSharesJson") {
          cPre in
          tendril_group_v2_validate_proposal(h, cProp, cPre, &out)
        }
      }
    }
  }

  public func groupV2PrepareAndSignManifest(
    proposalJson: String,
    preSignedSharesJson: String? = nil
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_prepare_and_sign_manifest") { h, out in
      try withValidatedCString(proposalJson, name: "proposalJson") { cProp in
        try withOptionalValidatedCString(preSignedSharesJson, name: "preSignedSharesJson") {
          cPre in
          tendril_group_v2_prepare_and_sign_manifest(h, cProp, cPre, &out)
        }
      }
    }
  }

  public func groupV2SignGrant(grantUnsignedJson: String) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_sign_grant") { h, out in
      try withValidatedCString(grantUnsignedJson, name: "grantUnsignedJson") { cGrant in
        tendril_group_v2_sign_grant(h, cGrant, &out)
      }
    }
  }

  public func groupV2SignCrl(crlUnsignedJson: String) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_sign_crl") { h, out in
      try withValidatedCString(crlUnsignedJson, name: "crlUnsignedJson") { cCrl in
        tendril_group_v2_sign_crl(h, cCrl, &out)
      }
    }
  }

  public func groupV2RegisterPinnedGenesis(
    genesisHashB64: String,
    checkpointEpoch: UInt64 = 0,
    checkpointHashB64: String? = nil
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_register_pinned_genesis") { h, out in
      try withValidatedCString(genesisHashB64, name: "genesisHashB64") { cGenesis in
        try withOptionalValidatedCString(checkpointHashB64, name: "checkpointHashB64") { cCp in
          tendril_group_v2_register_pinned_genesis(h, cGenesis, checkpointEpoch, cCp, &out)
        }
      }
    }
  }

  public func groupV2IngestManifest(
    manifestJson: String,
    boundGroupId: String? = nil,
    pairedSenderId: String? = nil
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_ingest_manifest") { h, out in
      try withValidatedCString(manifestJson, name: "manifestJson") { cManifest in
        try withOptionalValidatedCString(boundGroupId, name: "boundGroupId") { cBound in
          try withOptionalValidatedCString(pairedSenderId, name: "pairedSenderId") { cSender in
            tendril_group_v2_ingest_manifest(h, cManifest, cBound, cSender, &out)
          }
        }
      }
    }
  }

  public func groupV2IngestEpochBatch(
    batchJson: String,
    boundGroupId: String? = nil,
    pairedSenderId: String? = nil
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_ingest_epoch_batch") { h, out in
      try withValidatedCString(batchJson, name: "batchJson") { cBatch in
        try withOptionalValidatedCString(boundGroupId, name: "boundGroupId") { cBound in
          try withOptionalValidatedCString(pairedSenderId, name: "pairedSenderId") { cSender in
            tendril_group_v2_ingest_epoch_batch(h, cBatch, cBound, cSender, &out)
          }
        }
      }
    }
  }

  public func groupV2IngestCrl(crlJson: String) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_ingest_crl") { h, out in
      try withValidatedCString(crlJson, name: "crlJson") { cCrl in
        tendril_group_v2_ingest_crl(h, cCrl, &out)
      }
    }
  }

  public func groupV2IngestLocalGrant(
    grantJson: String,
    senderPeerId: String,
    senderKind: TendrilGroupV2SenderKind
  ) throws -> String {
    try groupV2ManifestCall("tendril_group_v2_ingest_local_grant") { h, out in
      try withValidatedCString(grantJson, name: "grantJson") { cGrant in
        try withValidatedCString(senderPeerId, name: "senderPeerId") { cSender in
          tendril_group_v2_ingest_local_grant(h, cGrant, cSender, senderKind.rawValue, &out)
        }
      }
    }
  }

  public func groupV2Forget(groupId: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(groupId, name: "groupId") { cGroup in
          tendril_group_v2_forget(h, cGroup)
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_forget failed")
        }
      }
    }
  }

  public func groupV2ListJson() throws -> String {
    try groupV2ManifestCall("tendril_group_v2_list_json") { h, out in
      tendril_group_v2_list_json(h, &out)
    }
  }

  public func openGroupV2(
    groupId: String,
    listenAddr: String? = nil,
    meshRoutesEdges: Bool = false
  ) throws -> TendrilGroupV2 {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var raw: OpaquePointer?
        let rc = try withValidatedCString(groupId, name: "groupId") { cGroup in
          try withOptionalValidatedCString(listenAddr, name: "listenAddr") { cListen in
            tendril_group_v2_open(h, cGroup, cListen, meshRoutesEdges ? 1 : 0, &raw)
          }
        }
        guard rc == TENDRIL_OK.rawValue, let raw else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_open failed")
        }
        return TendrilGroupV2(
          handle: raw,
          hasSealedStore: self.hasSealedStore,
          isExtensionProfile: self.isExtensionProfile
        )
      }
    }
  }
}

public final class TendrilGroupV2: @unchecked Sendable {
  private let cond = NSCondition()
  private var handle: OpaquePointer?
  private var activeCalls: Int = 0
  private var closing: Bool = false
  private let hasSealedStore: Bool
  private let isExtensionProfile: Bool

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
      onAsyncClose: { [weak self] in self?.close() },
      body
    )
  }

  deinit {
    close()
  }

  /// Closes the group v2 handle's sessions and frees it. Idempotent; wakes parked `pollEvent`.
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
      _ = tendril_group_v2_close(h)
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
      tendril_group_v2_free(toFree)
    } else {
      cond.unlock()
    }
  }

  private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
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

  public func localEndpoint() throws -> String? {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_group_v2_local_endpoint(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw groupV2Error(rc, fallback: "tendril_group_v2_local_endpoint failed")
      }
      guard out != nil else {
        return nil
      }
      return takeOutCString(out)
    }
  }

  public func setMeshRoutesEdges(_ enabled: Bool) throws {
    try withHandle { h in
      let rc = tendril_group_v2_set_mesh_routes_edges(h, enabled ? 1 : 0)
      guard rc == TENDRIL_OK.rawValue else {
        throw groupV2Error(rc, fallback: "tendril_group_v2_set_mesh_routes_edges failed")
      }
    }
  }

  public func verifiedMemberPinsJson() throws -> String {
    try withHandle { h in
      var out: UnsafeMutablePointer<CChar>?
      let rc = tendril_group_v2_verified_member_pins_json(h, &out)
      guard rc == TENDRIL_OK.rawValue else {
        throw groupV2Error(rc, fallback: "tendril_group_v2_verified_member_pins_json failed")
      }
      return takeOutCString(out)
    }
  }

  public func sync() throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_group_v2_sync(h, &out)
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_sync failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func sendTo(peerId: String, data: Data, requiredCap: String? = nil) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withOptionalValidatedCString(requiredCap, name: "requiredCap") { cCap in
            data.withUnsafeBytes { raw in
              tendril_group_v2_send_to(
                h,
                cPeer,
                cCap,
                raw.bindMemory(to: UInt8.self).baseAddress,
                data.count
              )
            }
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_send_to failed")
        }
      }
    }
  }

  public func broadcast(_ data: Data, requiredCap: String? = nil) throws -> String {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = try withOptionalValidatedCString(requiredCap, name: "requiredCap") { cCap in
          data.withUnsafeBytes { raw in
            tendril_group_v2_broadcast(
              h,
              cCap,
              raw.bindMemory(to: UInt8.self).baseAddress,
              data.count,
              &out
            )
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_broadcast failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func pushQuorumGrant(peerId: String, grantJson: String) throws {
    try withExpiringStateActivityIfNeeded {
      try self.withHandle { h in
        let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
          try withValidatedCString(grantJson, name: "grantJson") { cGrant in
            tendril_group_v2_push_quorum_grant(h, cPeer, cGrant)
          }
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_push_quorum_grant failed")
        }
      }
    }
  }

  public func pollEvent(timeoutMs: UInt64) throws -> String? {
    try withExpiringStateActivityIfNeeded(allowExpireClose: true) {
      try self.withHandle { h in
        var out: UnsafeMutablePointer<CChar>?
        let rc = tendril_group_v2_poll_event(h, timeoutMs, &out)
        if rc == TENDRIL_WOULD_BLOCK.rawValue {
          return nil
        }
        guard rc == TENDRIL_OK.rawValue else {
          throw groupV2Error(rc, fallback: "tendril_group_v2_poll_event failed")
        }
        return takeOutCString(out)
      }
    }
  }

  public func authorizePeer(_ peerId: String, cap: String) throws {
    try withHandle { h in
      let rc = try withValidatedCString(peerId, name: "peerId") { cPeer in
        try withValidatedCString(cap, name: "cap") { cCap in
          tendril_group_v2_authorize_peer(h, cPeer, cCap)
        }
      }
      guard rc == TENDRIL_OK.rawValue else {
        throw groupV2Error(rc, fallback: "tendril_group_v2_authorize_peer failed")
      }
    }
  }
}
