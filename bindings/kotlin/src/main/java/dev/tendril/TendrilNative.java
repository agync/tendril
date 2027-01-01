package dev.tendril;

final class TendrilNative {
  static {
    System.loadLibrary("tendril_jni");
  }

  private TendrilNative() {}

  public static native String deviceId(byte[] staticPub);

  public static native String fingerprintHost(byte[] staticPub);

  public static native String fingerprintDevice(byte[] staticPub);

  public static native String pairingSas(byte[] handshakeHash);

  public static native byte[] computeCodeMac(String code, byte[] handshakeHash);

  public static native long verifyRotationChainJson(
      String pinnedSigningB64,
      String pinnedStaticB64,
      long pinnedSeq,
      String chainJson,
      String curStaticB64,
      String curSigningB64);

  public static native boolean verifyGrantJson(
      String grantJson,
      String issuerKeysJson,
      String expectedSubject,
      String expectedRootIssuer,
      String requestedCap,
      long nowUnix,
      String crlJson);

  public static native long endpointNew(String stateDir, String hostId);

  public static native long endpointNewFromState(
      String identityJson, String rosterJson, String hostId);

  public static native long endpointNewSealed(
      String stateDir, String identityJson, String rosterJson, String hostId);

  public static native long endpointNewSealedWithOptions(
      String stateDir, String identityJson, String rosterJson, String hostId, String optionsJson);

  public static native void endpointClose(long ptr);

  public static native void endpointFree(long ptr);

  public static native String endpointExportIdentityJson(long ptr);

  public static native String endpointExportRosterJson(long ptr);

  public static native String endpointInfoJson(long ptr);

  public static native String endpointServeDirect(long ptr, String listenAddr);

  public static native String endpointServeRelay(
      long ptr, String relayUrl, String expectedHost);

  public static native void endpointConfigureTransportsJson(
      long ptr, String transportConfigJson);

  public static native String endpointMintRelayTicket(
      long ptr, String relayHost, String role, String targetPubOrWildcard, long ttlSecs);

  public static native String endpointServeRelayV2(
      long ptr, String relayUrl, String expectedHost, String peerIdOpt);

  public static native String endpointServeP2p(long ptr, String relayMode);

  public static native String endpointServeP2pV2(long ptr, String relayMode, String peerIdOpt);

  public static native String endpointIssueCode(long ptr, String kind);

  public static native String endpointPairInitiate(
      long ptr, String endpoint, String relayHost, String code, String name, String kind);

  public static native String endpointPairAccept(long ptr, long timeoutMs);

  public static native String endpointPairV2Initiate(
      long ptr,
      String endpoint,
      String relayHost,
      String code,
      String name,
      String kind,
      String pinnedHostJson);

  public static native String endpointPairV2Accept(long ptr, long timeoutMs);

  /**
   * Opens a meeting on the relay and returns its JSON: {@code meeting_id}, {@code code}, {@code
   * issued_at}, {@code expires_at}, {@code epochs} and {@code admission}. Blocks until every epoch
   * is registered. {@code optionsJson} may be null. Throws {@link TendrilMeetingException}.
   */
  public static native String endpointMeetingOpen(long ptr, String relayUrl, String optionsJson);

  /**
   * Waits for the next meeting event and returns its JSON ({@code paired}, {@code failed} or
   * {@code expired}), or {@code {"status":"would_block"}} when {@code timeoutMs} passes first.
   */
  public static native String endpointMeetingWait(long ptr, String meetingId, long timeoutMs);

  /** Releases a meeting. An unknown or ended meeting is a no-op. */
  public static native void endpointMeetingClose(long ptr, String meetingId);

  /**
   * Pairs with the host of a typed meeting code and returns {@code host_id}, {@code
   * host_device_id}, {@code sas} and {@code state}. Blocks. {@code optionsJson} may be null.
   */
  public static native String endpointPairMeeting(
      long ptr, String relayUrl, String code, String optionsJson);

  /**
   * The 32-byte mailbox public key of a meeting epoch for a typed code and a bare relay host. A
   * diagnostic and vector helper that blocks for one Argon2id pass; the secret key never leaves the
   * core.
   */
  public static native byte[] meetingMailboxPub(String code, String relayHost, long epoch);

  /** {@link #meetingMailboxPub} for a {@code ws://} or {@code wss://} relay URL. */
  public static native byte[] meetingMailboxPubForUrl(String code, String relayUrl, long epoch);

  public static native void endpointConfirmPeer(long ptr, String peerId, String sas);

  public static native String endpointPeers(long ptr);

  public static native String endpointMintGrant(
      long ptr, String peerId, String capsJson, long ttlSecs);

  public static native void endpointRevokePeer(long ptr, String peerId);

  public static native void endpointRevokePeerWithOptions(
      long ptr, String peerId, String optionsJson);

  public static native String endpointRevokePeerListing(
      long ptr, String peerId, String optionsJson);

  public static native void endpointSetRefusalPolicyJson(long ptr, String policyJson);

  public static native void endpointClearRefusalNotice(long ptr, String peerId);

  public static native void endpointForgetHost(long ptr, String hostId, String optionsJson);

  public static native void endpointAddTrustAnchor(
      long ptr, String anchorId, byte[] signingPub);

  public static native void endpointRevokeTrustAnchor(long ptr, String anchorId);

  public static native String endpointMintEnrollmentToken(
      long ptr, String targetHostId, String subject, long ttlSecs);

  public static native String endpointEnrollInitiate(
      long ptr,
      String endpoint,
      String relayHost,
      String hostId,
      byte[] hostStaticPub,
      byte[] hostSigningPub,
      long hostRotationSeq,
      String tokenJson,
      String name,
      String kind);

  public static native String endpointIssuePairingUri(long ptr, String optionsJson);

  public static native String endpointPairUri(
      long ptr, String pairingUri, String name, String kind, String optionsJson);

  public static native String endpointPairV2Uri(
      long ptr, String pairingUri, String name, String kind, String optionsJson);

  public static native void endpointSetPeerRoutes(long ptr, String peerId, String routesJson);

  public static native String endpointPeerRoutes(long ptr, String peerId);

  public static native void endpointClearPeerRoutes(long ptr, String peerId, String source);

  public static native String endpointApplyRouteUri(long ptr, String pairingUri, String optionsJson);

  public static native String endpointRefreshRoutes(long ptr, String snapshotJson);

  public static native void endpointSetExternalPathMonitor(long ptr, boolean active);

  public static native String parseShareUriJson(String uri);

  public static native String issueShareUri(long epPtr, String optionsJson);

  public static native String listSharesJson(long epPtr);

  public static native void withdrawShare(long epPtr, String shareId);

  public static native void kickShareDevice(long epPtr, String shareId, String deviceId);

  public static native long connectShare(long epPtr, String shareUri, String optionsJsonOpt);

  public static native long sessionConnectWithOptions(
      long epPtr, String targetHostId, String optionsJson);

  public static native long sessionAwaitHostConfirmation(
      long epPtr, String targetHostId, long timeoutMs, String optionsJson);

  public static native long sessionConnect(
      long epPtr, String endpoint, String relayHost, String targetHostId, String grantJson);

  public static native long sessionAccept(long epPtr, long timeoutMs);

  public static native long sessionConnectV2(
      long epPtr, String endpoint, String relayHost, String targetHostId, String grantJson);

  public static native long sessionAcceptV2(long epPtr, long timeoutMs);

  public static native void sessionShutdown(long ptr);

  public static native String sessionExportRosterJson(long ptr);

  public static native String sessionPeerId(long ptr);

  public static native void sessionFree(long ptr);

  public static native void sessionSendData(long ptr, byte[] data);

  public static native String sessionPollEvent(long ptr, long timeoutMs);

  public static native boolean sessionAuthorize(long ptr, String cap);

  public static native String sessionPath(long ptr);

  public static native String sessionRouteJson(long ptr);

  public static native boolean sessionAuthorizePath(long ptr, String action, String path);

  /**
   * Grants on an accepted session and returns the grant JSON. Blocks up to the session write limit;
   * {@link #sessionShutdown} from another thread ends it. Throws {@link TendrilGrantException}.
   */
  public static native String sessionGrant(long ptr, String capsJson, long ttlSecs);

  public static native void sessionRekey(long ptr);

  public static native void sessionClose(long ptr, int code, String reason);

  /** Whether the session carries one byte stream in place of messages. */
  public static native boolean sessionIsStream(long ptr);

  /**
   * Opens the byte stream of a stream session and returns its pointer, which {@link
   * TendrilByteStream} owns. Blocks up to {@code timeoutMs}; {@link #sessionShutdown} from another
   * thread ends it.
   */
  public static native long sessionOpenStream(long ptr, String optionsJson, long timeoutMs)
      throws java.io.IOException;

  // The stream calls take a pointer of sessionOpenStream. Every one but streamFree may run beside
  // another, and streamFree needs that no other call is running or will start: TendrilByteStream
  // keeps that rule. A timeoutMs of -1 waits for ever.

  /** Reads into {@code buf}; returns 0 (count in {@code count[0]}), 1 (time limit) or 2 (end). */
  public static native int streamRead(
      long ptr, byte[] buf, int off, int len, long timeoutMs, int[] count)
      throws java.io.IOException;

  /**
   * Writes at most 64 KiB of {@code data}; returns 0 (all of that part accepted) or 1 (time
   * limit). {@code count[0]} is the accepted count, also when this throws.
   */
  public static native int streamWrite(
      long ptr, byte[] data, int off, int len, long timeoutMs, int[] count)
      throws java.io.IOException;

  public static native void streamShutdownWrite(long ptr) throws java.io.IOException;

  public static native void streamClose(long ptr, long lingerMs) throws java.io.IOException;

  public static native void streamAbort(long ptr);

  public static native void streamFree(long ptr);

  public static native String groupCreate(
      long epPtr, String name, int minWireVersion, String endpointsJson);

  public static native String groupAddMember(
      long epPtr, String groupId, String peerId, String capsJson, String endpointsJson);

  public static native String groupRemoveMember(long epPtr, String groupId, String peerId);

  public static native String groupIngestManifest(
      long epPtr, String manifestJson, String senderPeerId);

  public static native long groupOpen(long epPtr, String groupId, String listenAddr);

  public static native String groupLocalEndpoint(long ptr);

  public static native String groupSync(long ptr);

  public static native String groupBroadcast(long ptr, String requiredCap, byte[] data);

  public static native String groupPollEvent(long ptr, long timeoutMs);

  public static native void groupAuthorizePeer(long ptr, String peerId, String cap);

  public static native void groupClose(long ptr);

  public static native void groupFree(long ptr);

  public static native String groupV2DeriveGenesisJson(String genesisAnchorJson);

  public static native String groupV2InitSingle(
      long epPtr, String name, int minWireVersion, String endpointsJson, long ttlSecs);

  public static native String groupV2RemoveMember(
      long epPtr, String groupId, String peerId, long ttlSecs, boolean supersedeSigned);

  public static native String groupV2ValidateProposal(
      long epPtr, String proposalJson, String preSignedSharesJson);

  public static native String groupV2PrepareAndSignManifest(
      long epPtr, String proposalJson, String preSignedSharesJson);

  public static native String groupV2AssembleManifest(String proposalJson, String sharesJson);

  public static native String groupV2SignGrant(long epPtr, String grantUnsignedJson);

  public static native String groupV2AssembleGrant(String grantUnsignedJson, String sharesJson);

  public static native String groupV2SignCrl(long epPtr, String crlUnsignedJson);

  public static native String groupV2AssembleCrl(String crlUnsignedJson, String sharesJson);

  public static native String groupV2RegisterPinnedGenesis(
      long epPtr, String genesisHashB64, long checkpointEpoch, String checkpointHashB64);

  public static native String groupV2IngestManifest(
      long epPtr, String manifestJson, String boundGroupId, String pairedSenderId);

  public static native String groupV2IngestEpochBatch(
      long epPtr, String batchJson, String boundGroupId, String pairedSenderId);

  public static native String groupV2IngestCrl(long epPtr, String crlJson);

  public static native String groupV2IngestLocalGrant(
      long epPtr, String grantJson, String senderPeerId, int senderKind);

  public static native void groupV2Forget(long epPtr, String groupId);

  public static native String groupV2ListJson(long epPtr);

  public static native long groupV2Open(
      long epPtr, String groupId, String listenAddr, boolean meshRoutesEdges);

  public static native String groupV2LocalEndpoint(long ptr);

  public static native void groupV2SetMeshRoutesEdges(long ptr, boolean enabled);

  public static native String groupV2VerifiedMemberPinsJson(long ptr);

  public static native String groupV2Sync(long ptr);

  public static native void groupV2SendTo(
      long ptr, String peerId, String requiredCap, byte[] data);

  public static native String groupV2Broadcast(long ptr, String requiredCap, byte[] data);

  public static native void groupV2PushQuorumGrant(long ptr, String peerId, String grantJson);

  public static native String groupV2PollEvent(long ptr, long timeoutMs);

  public static native void groupV2AuthorizePeer(long ptr, String peerId, String cap);

  public static native void groupV2Close(long ptr);

  public static native void groupV2Free(long ptr);
}
