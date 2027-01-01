package dev.tendril

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TendrilClientUnitTest {
  @Test
  fun pairingExceptionKeepsItsCodeAndStaysAnIllegalState() {
    val err: IllegalStateException = TendrilPairingException("pairing_auth_failed", "refused")
    assertEquals("pairing_auth_failed", (err as TendrilPairingException).code)
    assertEquals("refused", err.message)
  }

  // Neither call reaches the native library, which a unit test does not load.
  @Test
  fun grantRefusesANegativeLifetimeAndAClosedSession() {
    val closed = TendrilSession(0L)
    assertThrows(IllegalArgumentException::class.java) { closed.grant("[]", -1) }
    val err = assertThrows(TendrilGrantException::class.java) { closed.grant("[]") }
    assertEquals("closed", err.code)
    val asState: IllegalStateException = err
    assertEquals("TendrilSession is closed", asState.message)
  }

  @Test
  fun peersAndPathCallsAreExposed() {
    val endpoint = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    assertTrue(endpoint.contains("peers"))
    val session = TendrilSession::class.java.declaredMethods.map { it.name }.toSet()
    assertTrue(session.containsAll(listOf("path", "authorizePath")))
    // With the write limit, and still without it for Java callers.
    val arities =
      TendrilEndpoint::class.java.declaredMethods
        .filter { it.name == "configureRoutes" }
        .map { it.parameterTypes.size }
    assertTrue(arities.containsAll(listOf(5, 6)))
  }

  @Test
  fun configureRoutesSendsTheKeysOfItsArguments() {
    assertEquals(emptyMap<String, Any>(), routeKeys())
    assertEquals(
      mapOf<String, Any>("session_write_timeout_ms" to 5000L),
      routeKeys(sessionWriteTimeoutMs = 5000),
    )
    // Zero is sent, so the library refuses it.
    assertEquals(
      mapOf<String, Any>("route_policy" to "none", "session_write_timeout_ms" to 0L),
      routeKeys(routePolicy = RoutePolicy.NONE, sessionWriteTimeoutMs = 0),
    )
  }

  /** The encoder of the `authorizePath` documentation. */
  private fun encodeCheckedPath(path: String): String =
    path.split("/").joinToString("/") { segment ->
      java.net.URLEncoder.encode(segment, "UTF-8")
        .replace("+", "%20").replace("%21", "!").replace("%27", "'")
        .replace("%28", "(").replace("%29", ")").replace("%7E", "~")
    }

  @Test
  fun documentedPathEncoderWritesTheSharedForm() {
    assertEquals(
      "/docs/a%26b%20(1)%2B%C3%A9%3F%23%25'!~",
      encodeCheckedPath("/docs/a&b (1)+\u00e9?#%'!~"),
    )
    assertEquals("/docs/e%CC%81", encodeCheckedPath("/docs/e\u0301"))
    assertEquals("/docs/a/", encodeCheckedPath("/docs/a/"))
  }

  @Test
  fun keystoreCipherRejectsShortPayload() {
    val cipher = KeystoreStateCipher("tendril.unit.test.v1")
    val err =
      runCatching { cipher.decrypt(byteArrayOf(1, 2, 3)) }
        .exceptionOrNull()
    assertTrue(err is IllegalArgumentException)
    assertEquals("sealed payload too short", err?.message)
  }

  @Test
  fun keystoreCipherRejectsUnsupportedVersion() {
    val cipher = KeystoreStateCipher("tendril.unit.test.v1")
    val bad = ByteArray(32) { 99 }
    val err =
      runCatching { cipher.decrypt(bad) }
        .exceptionOrNull()
    assertTrue(err is IllegalArgumentException)
    assertEquals("unsupported sealed version: 99", err?.message)
  }

  @Test
  fun sealedStateStoreRejectsNonDirectoryAndMissingFilesReturnNull() {
    val tmpDir = Files.createTempDirectory("tendril-unit-state-")
    try {
      val store = SealedStateStore(tmpDir.toString(), KeystoreStateCipher("tendril.unit.test.v1"))
      assertNull(store.loadIdentityJson())
      assertNull(store.loadRosterJson())

      val regularFile = Files.createTempFile(tmpDir, "not-a-dir-", ".txt")
      val dirErr =
        runCatching { SealedStateStore(regularFile.toString(), KeystoreStateCipher("tendril.unit.test.v1")) }
          .exceptionOrNull()
      assertTrue(dirErr is IllegalArgumentException)
      assertEquals("stateDir must be a private directory", dirErr?.message)

      val fakeSealedDir = tmpDir.resolve("identity.sealed")
      Files.createDirectory(fakeSealedDir)
      val fileErr =
        runCatching { store.loadIdentityJson() }
          .exceptionOrNull()
      assertTrue(fileErr is IllegalArgumentException)
      assertEquals("sealed state file 'identity.sealed' must be a regular file", fileErr?.message)
    } finally {
      tmpDir.toFile().deleteRecursively()
    }
  }

  @Test
  fun tendrilEndpointAndNativeExposeWaveDV2Methods() {
    val epMethods = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    val expectedEp =
      listOf(
        "configureTransportsJson",
        "mintRelayTicket",
        "serveRelayV2",
        "pairV2Initiate",
        "pairV2Accept",
        "connectV2",
        "acceptV2",
        "awaitHostConfirmation",
      )
    for (name in expectedEp) {
      assertTrue("missing TendrilEndpoint.$name", epMethods.contains(name))
    }

    val nativeMethods = TendrilNative::class.java.declaredMethods.map { it.name }.toSet()
    val expectedNative =
      listOf(
        "endpointConfigureTransportsJson",
        "endpointMintRelayTicket",
        "endpointServeRelayV2",
        "endpointPairV2Initiate",
        "endpointPairV2Accept",
        "sessionConnectV2",
        "sessionAcceptV2",
        "sessionAwaitHostConfirmation",
      )
    for (name in expectedNative) {
      assertTrue("missing TendrilNative.$name", nativeMethods.contains(name))
    }
  }

  @Test
  fun tendrilEndpointAndNativeExposeMeetingMethods() {
    val epMethods = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    for (name in listOf("openMeeting", "waitMeeting", "closeMeeting", "pairMeeting")) {
      assertTrue("missing TendrilEndpoint.$name", epMethods.contains(name))
    }

    val nativeMethods = TendrilNative::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "endpointMeetingOpen",
        "endpointMeetingWait",
        "endpointMeetingClose",
        "endpointPairMeeting",
        "meetingMailboxPub",
        "meetingMailboxPubForUrl",
      )) {
      assertTrue("missing TendrilNative.$name", nativeMethods.contains(name))
    }

    val failure = TendrilMeetingException("meeting_not_found", "no such meeting")
    assertEquals("meeting_not_found", failure.code)
    assertEquals("no such meeting", failure.message)
  }

  @Test
  fun tendrilEndpointGroupAndNativeExposeGroupMethods() {
    val epMethods = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "groupCreate",
        "groupAddMember",
        "groupRemoveMember",
        "groupIngestManifest",
        "openGroup",
      )) {
      assertTrue("missing TendrilEndpoint.$name", epMethods.contains(name))
    }

    val groupMethods = TendrilGroup::class.java.declaredMethods.map { it.name }.toSet()
    for (name in listOf("broadcast", "sync", "localEndpoint", "pollEvent", "authorizePeer", "close")) {
      assertTrue("missing TendrilGroup.$name", groupMethods.contains(name))
    }

    val nativeMethods = TendrilNative::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "groupCreate",
        "groupAddMember",
        "groupRemoveMember",
        "groupIngestManifest",
        "groupOpen",
        "groupLocalEndpoint",
        "groupSync",
        "groupBroadcast",
        "groupPollEvent",
        "groupAuthorizePeer",
        "groupClose",
        "groupFree",
        "endpointNewSealed",
        "endpointNewSealedWithOptions",
        "endpointSetExternalPathMonitor",
      )) {
      assertTrue("missing TendrilNative.$name", nativeMethods.contains(name))
    }
  }

  @Test
  fun tendrilEndpointGroupV2AndNativeExposeGroupV2Methods() {
    val epMethods = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "groupV2InitSingle",
        "groupV2RemoveMember",
        "groupV2ValidateProposal",
        "groupV2PrepareAndSignManifest",
        "groupV2SignGrant",
        "groupV2SignCrl",
        "groupV2RegisterPinnedGenesis",
        "groupV2IngestManifest",
        "groupV2IngestEpochBatch",
        "groupV2IngestCrl",
        "groupV2IngestLocalGrant",
        "groupV2Forget",
        "groupV2ListJson",
        "openGroupV2",
      )) {
      assertTrue("missing TendrilEndpoint.$name", epMethods.contains(name))
    }

    val groupV2Methods = TendrilGroupV2::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "localEndpoint",
        "setMeshRoutesEdges",
        "verifiedMemberPinsJson",
        "sync",
        "sendTo",
        "broadcast",
        "pushQuorumGrant",
        "pollEvent",
        "authorizePeer",
        "close",
      )) {
      assertTrue("missing TendrilGroupV2.$name", groupV2Methods.contains(name))
    }

    val nativeMethods = TendrilNative::class.java.declaredMethods.map { it.name }.toSet()
    for (name in
      listOf(
        "groupV2DeriveGenesisJson",
        "groupV2InitSingle",
        "groupV2RemoveMember",
        "groupV2ValidateProposal",
        "groupV2PrepareAndSignManifest",
        "groupV2AssembleManifest",
        "groupV2SignGrant",
        "groupV2AssembleGrant",
        "groupV2SignCrl",
        "groupV2AssembleCrl",
        "groupV2RegisterPinnedGenesis",
        "groupV2IngestManifest",
        "groupV2IngestEpochBatch",
        "groupV2IngestCrl",
        "groupV2IngestLocalGrant",
        "groupV2Forget",
        "groupV2ListJson",
        "groupV2Open",
        "groupV2LocalEndpoint",
        "groupV2SetMeshRoutesEdges",
        "groupV2VerifiedMemberPinsJson",
        "groupV2Sync",
        "groupV2SendTo",
        "groupV2Broadcast",
        "groupV2PushQuorumGrant",
        "groupV2PollEvent",
        "groupV2AuthorizePeer",
        "groupV2Close",
        "groupV2Free",
      )) {
      assertTrue("missing TendrilNative.$name", nativeMethods.contains(name))
    }

    val failure = TendrilGroupV2Exception("group_equivocation", "conflicting proposal")
    assertEquals("group_equivocation", failure.code)
    assertEquals("conflicting proposal", failure.message)
    assertTrue(failure is IllegalStateException)
  }

  @Test
  fun tendrilSessionAndNativeExposePeerId() {
    val sessionMethods = TendrilSession::class.java.declaredMethods.map { it.name }.toSet()
    assertTrue("missing TendrilSession.peerId", sessionMethods.contains("peerId"))

    val nativeMethods = TendrilNative::class.java.declaredMethods.map { it.name }.toSet()
    assertTrue("missing TendrilNative.sessionPeerId", nativeMethods.contains("sessionPeerId"))
  }

  @Test
  fun powerProfileOptionsAndCanonicalNetworkSnapshotAreDeterministic() {
    val epMethods = TendrilEndpoint::class.java.declaredMethods.map { it.name }.toSet()
    assertTrue("missing TendrilEndpoint.configurePower", epMethods.contains("configurePower"))
    assertTrue(
      "missing TendrilEndpoint.setExternalPathMonitor",
      epMethods.contains("setExternalPathMonitor"),
    )

    assertNull(TendrilEndpointOptions().toJson())
    assertEquals(
      "{\"runtime_profile\":\"extension\",\"client_only\":true,\"power_profile\":\"low_power\"}",
      TendrilEndpointOptions.MOBILE_CLIENT.toJson(),
    )
    assertEquals(
      "{\"runtime_profile\":\"default\",\"client_only\":false,\"power_profile\":\"low_power\"}",
      TendrilEndpointOptions.LOW_POWER_HOST.toJson(),
    )

    val a =
      listOf(
        SnapshotNetwork(
          id = "n2",
          iface = "wlan0",
          ifIndex = 4,
          transports = listOf("wifi", "bluetooth"),
          addrs = listOf("192.168.1.9/24", "10.0.0.2/8"),
        ),
        SnapshotNetwork(
          id = "n1",
          iface = "tun0",
          ifIndex = 2,
          transports = listOf("vpn", "wifi"),
          addrs = listOf("100.101.1.2/32"),
        ),
      )
    val b =
      listOf(
        SnapshotNetwork(
          id = "n1",
          iface = "tun0",
          ifIndex = 2,
          transports = listOf("wifi", "vpn"),
          addrs = listOf("100.101.1.2/32"),
        ),
        SnapshotNetwork(
          id = "n2",
          iface = "wlan0",
          ifIndex = 4,
          transports = listOf("bluetooth", "wifi"),
          addrs = listOf("10.0.0.2/8", "192.168.1.9/24"),
        ),
      )
    assertEquals(NetworkSnapshots.toJson(a), NetworkSnapshots.toJson(b))
  }
}
