package dev.tendril

import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** Route policy applied to signed route material (`all_signed` is the default). */
enum class RoutePolicy(internal val wire: String) {
  ALL_SIGNED("all_signed"),
  COMMITTED_ONLY("committed_only"),
  NONE("none"),
}

/** Whether a host advertises enumerated LAN and overlay addresses (`auto`, the default). */
enum class Advertise(internal val wire: String) {
  AUTO("auto"),
  EXPLICIT("explicit"),
}

/** Which stored routes [TendrilEndpoint.clearPeerRoutes] removes. */
enum class RouteSource(internal val wire: String) {
  OPERATOR("operator"),
  SIGNED("signed"),
  COMMITTED("committed"),
  ALL("all"),
}

/** A pre-encoded JSON value embedded as is. */
internal class RawJson(val json: String)

private fun jsonQuote(value: String): String {
  val sb = StringBuilder(value.length + 2).append('"')
  for (c in value) {
    when {
      c == '"' -> sb.append("\\\"")
      c == '\\' -> sb.append("\\\\")
      c < ' ' -> sb.append(String.format(Locale.ROOT, "\\u%04x", c.code))
      else -> sb.append(c)
    }
  }
  return sb.append('"').toString()
}

/**
 * The `grant` option for [grantJson]: null for null or blank input, otherwise the text itself when
 * it is exactly one complete, strictly valid JSON object (RFC 8259: no trailing commas, unquoted
 * keys, single quotes, comments, control characters or trailing tokens). Anything else throws
 * [IllegalArgumentException], so a crafted grant cannot add keys to the options object and the
 * native parser never sees text this check would not accept.
 */
internal fun grantOption(grantJson: String?): RawJson? {
  val text = grantJson?.trim()?.takeIf { it.isNotEmpty() } ?: return null
  require(StrictJson(text).isSingleObject()) { "grantJson must be one JSON object" }
  return RawJson(text)
}

/** A strict RFC 8259 validator: accepts exactly one object and nothing else. */
private class StrictJson(private val s: String) {
  private var i = 0

  fun isSingleObject(): Boolean =
    try {
      s.startsWith("{") && value(0) && i == s.length
    } catch (_: IndexOutOfBoundsException) {
      false
    }

  private fun ws() {
    while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
  }

  private fun value(depth: Int): Boolean {
    if (depth > 128) return false
    ws()
    val ok =
      when (s[i]) {
        '{' -> obj(depth)
        '[' -> arr(depth)
        '"' -> str()
        't' -> lit("true")
        'f' -> lit("false")
        'n' -> lit("null")
        else -> num()
      }
    if (ok) ws()
    return ok
  }

  private fun lit(word: String): Boolean {
    if (!s.startsWith(word, i)) return false
    i += word.length
    return true
  }

  private fun obj(depth: Int): Boolean {
    i++
    ws()
    if (s[i] == '}') {
      i++
      return true
    }
    while (true) {
      ws()
      if (s[i] != '"' || !str()) return false
      ws()
      if (s[i++] != ':') return false
      if (!value(depth + 1)) return false
      when (s[i++]) {
        ',' -> continue
        '}' -> return true
        else -> return false
      }
    }
  }

  private fun arr(depth: Int): Boolean {
    i++
    ws()
    if (s[i] == ']') {
      i++
      return true
    }
    while (true) {
      if (!value(depth + 1)) return false
      when (s[i++]) {
        ',' -> continue
        ']' -> return true
        else -> return false
      }
    }
  }

  private fun str(): Boolean {
    i++
    while (true) {
      val c = s[i++]
      when {
        c == '"' -> return true
        c < ' ' -> return false
        c == '\\' ->
          when (s[i++]) {
            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> {}
            'u' -> {
              repeat(4) { if (Character.digit(s[i++], 16) < 0) return false }
            }
            else -> return false
          }
      }
    }
  }

  private fun digits(): Boolean {
    val start = i
    while (i < s.length && s[i] in '0'..'9') i++
    return i > start
  }

  private fun num(): Boolean {
    if (s[i] == '-') i++
    if (s[i] == '0') i++ else if (!digits()) return false
    if (i < s.length && s[i] == '.') {
      i++
      if (!digits()) return false
    }
    if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
      i++
      if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
      if (!digits()) return false
    }
    return true
  }
}

/** The transport keys [TendrilEndpoint.configureRoutes] sends; a null argument is left out. */
internal fun routeKeys(
  advertisedEndpoints: List<String>? = null,
  relayAuthOrigins: List<String>? = null,
  advertise: Advertise? = null,
  routePolicy: RoutePolicy? = null,
  signRoutes: Boolean? = null,
  sessionWriteTimeoutMs: Long? = null,
): Map<String, Any> =
  listOf(
      "advertised_endpoints" to advertisedEndpoints,
      "relay_auth_origins" to relayAuthOrigins,
      "advertise" to advertise?.wire,
      "route_policy" to routePolicy?.wire,
      "sign_routes" to signRoutes,
      "session_write_timeout_ms" to sessionWriteTimeoutMs,
    )
    .mapNotNull { (k, v) -> v?.let { k to it } }
    .toMap()

/**
 * The last full transport configuration a binding sent. The C ABI replaces the whole
 * configuration on every call, so [merge] layers keys over this cache and sends the result. The
 * cache changes only after the send succeeds.
 *
 * The cache holds the configuration as plain JVM objects, secrets included (`relay_auth_secret`,
 * `p2p_api_secret`, `wake_secret_b64`, `relay_ticket`). The JVM cannot zeroize them, so the
 * endpoint [clear]s the cache on close and the copy lives no longer than the endpoint.
 */
internal class TransportConfigCache {
  private val lock = Any()
  private var config: JSONObject? = null

  /** The cached configuration as JSON, or null when none was sent. */
  fun current(): String? = synchronized(lock) { config?.toString() }

  /** Sends [json] as the whole configuration through [send] and caches it on success. */
  fun replace(json: String, send: (String) -> Unit) =
    synchronized(lock) {
      // Parse before sending: text the cache cannot hold must not reach the native side, or a
      // later merge would silently drop the keys it carried.
      val parsed =
        try {
          JSONObject(json)
        } catch (e: JSONException) {
          throw IllegalArgumentException("transport configuration must be one JSON object", e)
        }
      send(json)
      config = parsed
    }

  /** Drops the cached configuration (and the secrets in it). */
  fun clear() = synchronized(lock) { config = null }

  /** Sends the cached configuration with [keys] set over it, and caches that on success. */
  fun merge(keys: Map<String, Any>, send: (String) -> Unit) =
    synchronized(lock) {
      val merged = JSONObject(config?.toString() ?: "{}")
      for ((k, v) in keys) {
        merged.put(k, if (v is Iterable<*>) JSONArray(v.toList()) else v)
      }
      send(merged.toString())
      config = merged
    }
}

private fun jsonValue(value: Any): String =
  when (value) {
    is String -> jsonQuote(value)
    is Boolean,
    is Number -> value.toString()
    is RawJson -> value.json
    is Iterable<*> -> value.joinToString(",", "[", "]") { jsonValue(requireNotNull(it)) }
    else -> throw IllegalArgumentException("unsupported json value: ${value::class.java.name}")
  }

/** Encodes the non-null [fields] as a JSON object, or null when every field is null. */
internal fun optionsJson(vararg fields: Pair<String, Any?>): String? {
  val present = fields.filter { it.second != null }
  if (present.isEmpty()) return null
  return present.joinToString(",", "{", "}") { (k, v) -> "${jsonQuote(k)}:${jsonValue(v!!)}" }
}

internal class SealedStateStore(dirPath: String, private val cipher: KeystoreStateCipher) {
  companion object {
    private const val IDENTITY_FILE = "identity.sealed"
    private const val ROSTER_FILE = "roster.sealed"
    private const val BOOTSTRAP_LOCK_FILE = ".identity.lock"
    private val RUNTIME_FILES = listOf("rt-roster.sealed", "rt-groups.sealed")
    private val bootstrapMonitors = ConcurrentHashMap<String, Any>()
    private val IDENTITY_AAD = "tendril.identity.v1".toByteArray(Charsets.UTF_8)
    private val ROSTER_AAD = "tendril.roster.v1".toByteArray(Charsets.UTF_8)
    private val DIR_PERMS = PosixFilePermissions.fromString("rwx------")
    private val FILE_PERMS = PosixFilePermissions.fromString("rw-------")
  }

  private val ioLock = Any()
  private val root = File(dirPath)

  init {
    val rootPath = root.toPath()
    if (Files.exists(rootPath)) {
      require(!Files.isSymbolicLink(rootPath) && Files.isDirectory(rootPath)) {
        "stateDir must be a private directory"
      }
    } else {
      Files.createDirectories(rootPath)
    }
    try {
      Files.setPosixFilePermissions(rootPath, DIR_PERMS)
    } catch (_: UnsupportedOperationException) {}
  }

  private fun readSealed(name: String, aad: ByteArray): String? {
    val file = File(root, name)
    val path = file.toPath()
    if (!Files.exists(path)) {
      return null
    }
    require(!Files.isSymbolicLink(path) && Files.isRegularFile(path)) {
      "sealed state file '$name' must be a regular file"
    }
    val sealed = Files.readAllBytes(path)
    val plain = cipher.decrypt(sealed, aad)
    return try {
      String(plain, Charsets.UTF_8)
    } finally {
      plain.fill(0)
    }
  }

  private fun writeSealed(name: String, json: String, aad: ByteArray) {
    val plain = json.toByteArray(Charsets.UTF_8)
    val sealed =
      try {
        cipher.encrypt(plain, aad)
      } finally {
        plain.fill(0)
      }
    val target = File(root, name).toPath()
    val tmp = Files.createTempFile(root.toPath(), ".tmp-", ".sealed")
    try {
      try {
        Files.setPosixFilePermissions(tmp, FILE_PERMS)
      } catch (_: UnsupportedOperationException) {}
      FileOutputStream(tmp.toFile()).use { out ->
        out.write(sealed)
        out.fd.sync()
      }
      try {
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
      } catch (_: AtomicMoveNotSupportedException) {
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING)
      }
    } finally {
      sealed.fill(0)
      try {
        Files.deleteIfExists(tmp)
      } catch (_: Throwable) {}
    }
  }

  fun loadIdentityJson(): String? = synchronized(ioLock) { readSealed(IDENTITY_FILE, IDENTITY_AAD) }

  fun saveIdentityJson(json: String) =
    synchronized(ioLock) { writeSealed(IDENTITY_FILE, json, IDENTITY_AAD) }

  /**
   * Runs [block] holding the directory's identity bootstrap lock: a JVM monitor per directory
   * (a second `FileChannel.lock` in one JVM throws instead of waiting) plus an exclusive file lock
   * on `.identity.lock` for other processes.
   */
  fun <T> withBootstrapLock(block: () -> T): T {
    val monitor = bootstrapMonitors.computeIfAbsent(root.canonicalPath) { Any() }
    synchronized(monitor) {
      val path = File(root, BOOTSTRAP_LOCK_FILE).toPath()
      FileChannel.open(
          path,
          StandardOpenOption.CREATE,
          StandardOpenOption.WRITE,
          LinkOption.NOFOLLOW_LINKS,
        )
        .use { channel ->
          try {
            Files.setPosixFilePermissions(path, FILE_PERMS)
          } catch (_: UnsupportedOperationException) {}
          val lock = channel.lock()
          try {
            return block()
          } finally {
            lock.release()
          }
        }
    }
  }

  /** Whether the legacy roster still needs migrating: it exists and the runtime has no state. */
  fun legacyRosterNeedsMigration(): Boolean =
    File(root, ROSTER_FILE).exists() && RUNTIME_FILES.none { File(root, it).exists() }

  /** Reads the pre-runtime binding roster, kept only to seed a directory once. */
  fun loadRosterJson(): String? = synchronized(ioLock) { readSealed(ROSTER_FILE, ROSTER_AAD) }

  /** Deletes the pre-runtime binding roster, if any, without reading it. */
  fun deleteLegacyRoster() =
    synchronized(ioLock) { Files.deleteIfExists(File(root, ROSTER_FILE).toPath()) }
}

enum class PowerProfile(internal val wire: String) {
  STANDARD("standard"),
  LOW_POWER("low_power"),
}

enum class RuntimeProfile(internal val wire: String) {
  DEFAULT("default"),
  EXTENSION("extension"),
}

data class TendrilEndpointOptions(
  val runtimeProfile: RuntimeProfile = RuntimeProfile.DEFAULT,
  val clientOnly: Boolean = false,
  val powerProfile: PowerProfile? = null,
) {
  internal fun toJson(): String? {
    if (runtimeProfile == RuntimeProfile.DEFAULT && !clientOnly && powerProfile == null) {
      return null
    }
    return optionsJson(
      "runtime_profile" to runtimeProfile.wire,
      "client_only" to clientOnly,
      "power_profile" to powerProfile?.wire,
    )
  }

  companion object {
    @JvmField
    val MOBILE_CLIENT =
      TendrilEndpointOptions(
        runtimeProfile = RuntimeProfile.EXTENSION,
        clientOnly = true,
        powerProfile = PowerProfile.LOW_POWER,
      )

    @JvmField
    val LOW_POWER_HOST =
      TendrilEndpointOptions(
        runtimeProfile = RuntimeProfile.DEFAULT,
        clientOnly = false,
        powerProfile = PowerProfile.LOW_POWER,
      )
  }
}

/**
 * A Tendril endpoint. With a [stateDir], the identity is sealed by [KeystoreStateCipher] in
 * `identity.sealed` and the runtime persists roster and group state itself in `rt-roster.sealed`
 * and `rt-groups.sealed`, sealed under a key derived from that identity.
 */
class TendrilEndpoint private constructor(handle: Long) : Closeable {
  private val lock = ReentrantReadWriteLock()
  private var handleValue: Long = handle
  private val transportConfig = TransportConfigCache()

  /** The last full transport configuration sent, as JSON; null before any. */
  internal fun transportConfigJson(): String? = transportConfig.current()

  companion object {
    @JvmStatic
    @JvmOverloads
    fun create(
      stateDir: String? = null,
      hostId: String? = null,
      stateCipher: KeystoreStateCipher? = null,
      options: TendrilEndpointOptions = TendrilEndpointOptions(),
    ): TendrilEndpoint {
      val dir = stateDir?.takeIf { it.isNotEmpty() }
      if (dir == null) {
        if (options.runtimeProfile != RuntimeProfile.DEFAULT || options.clientOnly) {
          throw IllegalArgumentException("TendrilEndpointOptions require a non-empty stateDir")
        }
        val ep = TendrilEndpoint(TendrilNative.endpointNewFromState(null, null, hostId))
        if (options.powerProfile != null) {
          runCatching { ep.configurePower(powerProfile = options.powerProfile) }
            .onFailure {
              ep.close()
              throw it
            }
        }
        return ep
      }
      val store = SealedStateStore(dir, stateCipher ?: KeystoreStateCipher())
      return store.withBootstrapLock {
        TendrilEndpoint(openSealed(store, dir, hostId, options))
      }
    }

    /**
     * Saves a generated identity before any runtime state exists under it, then opens with it.
     * The reopen syncs the directory, so `identity.sealed` is durable before the first runtime
     * write, and seeds the runtime roster from a legacy `roster.sealed` only when needed.
     */
    private fun openSealed(
      store: SealedStateStore,
      dir: String,
      hostId: String?,
      options: TendrilEndpointOptions,
    ): Long {
      val optsJson = options.toJson()
      val identity =
        store.loadIdentityJson()
          ?: run {
            val fresh =
              if (optsJson != null) {
                TendrilNative.endpointNewSealedWithOptions(dir, null, null, hostId, optsJson)
              } else {
                TendrilNative.endpointNewSealed(dir, null, null, hostId)
              }
            val generated =
              try {
                TendrilNative.endpointExportIdentityJson(fresh)
              } finally {
                TendrilNative.endpointFree(fresh)
              }
            store.saveIdentityJson(generated)
            generated
          }
      val seed = if (store.legacyRosterNeedsMigration()) store.loadRosterJson() else null
      val ptr =
        if (optsJson != null) {
          TendrilNative.endpointNewSealedWithOptions(dir, identity, seed, hostId, optsJson)
        } else {
          TendrilNative.endpointNewSealed(dir, identity, seed, hostId)
        }
      try {
        store.deleteLegacyRoster()
      } catch (t: Throwable) {
        TendrilNative.endpointFree(ptr)
        throw t
      }
      return ptr
    }

    @JvmStatic fun deviceId(staticPub: ByteArray): String = TendrilNative.deviceId(staticPub)

    @JvmStatic
    fun fingerprintHost(staticPub: ByteArray): String = TendrilNative.fingerprintHost(staticPub)

    @JvmStatic
    fun fingerprintDevice(staticPub: ByteArray): String = TendrilNative.fingerprintDevice(staticPub)

    @JvmStatic
    fun pairingSas(handshakeHash: ByteArray): String = TendrilNative.pairingSas(handshakeHash)

    @JvmStatic
    fun computeCodeMac(code: String, handshakeHash: ByteArray): ByteArray =
      TendrilNative.computeCodeMac(code, handshakeHash)

    @JvmStatic
    fun verifyRotationChainJson(
      pinnedSigningB64: String,
      pinnedStaticB64: String,
      pinnedSeq: Long,
      chainJson: String,
      curStaticB64: String,
      curSigningB64: String,
    ): Long =
      TendrilNative.verifyRotationChainJson(
        pinnedSigningB64,
        pinnedStaticB64,
        pinnedSeq,
        chainJson,
        curStaticB64,
        curSigningB64,
      )

    @JvmStatic
    fun verifyGrantJson(
      grantJson: String,
      issuerKeysJson: String,
      expectedSubject: String,
      expectedRootIssuer: String,
      requestedCap: String,
      nowUnix: Long,
      crlJson: String? = null,
    ): Boolean =
      TendrilNative.verifyGrantJson(
        grantJson,
        issuerKeysJson,
        expectedSubject,
        expectedRootIssuer,
        requestedCap,
        nowUnix,
        crlJson,
      )
  }

  private inline fun <T> withHandle(fn: (Long) -> T): T =
    lock.read {
      val ptr = handleValue
      if (ptr == 0L) {
        throw TendrilCodedException("endpoint_closed", "TendrilEndpoint is closed")
      }
      fn(ptr)
    }

  fun infoJson(): String = withHandle { TendrilNative.endpointInfoJson(it) }

  fun serveDirect(listenAddr: String = "127.0.0.1:0"): String =
    withHandle { TendrilNative.endpointServeDirect(it, listenAddr) }

  fun serveRelay(relayUrl: String, expectedHost: String? = null): String =
    withHandle { TendrilNative.endpointServeRelay(it, relayUrl, expectedHost) }

  /** Replaces the whole transport configuration; [configureRoutes] merges into what this sets. */
  fun configureTransportsJson(transportConfigJson: String) =
    transportConfig.replace(transportConfigJson) { json ->
      withHandle { TendrilNative.endpointConfigureTransportsJson(it, json) }
    }

  fun mintRelayTicket(
    relayHost: String,
    role: String? = null,
    targetPubOrWildcard: String? = null,
    ttlSecs: Long = 300,
  ): String =
    withHandle {
      TendrilNative.endpointMintRelayTicket(it, relayHost, role, targetPubOrWildcard, ttlSecs)
    }

  fun serveRelayV2(
    relayUrl: String,
    expectedHost: String? = null,
    peerIdOpt: String? = null,
  ): String =
    withHandle { TendrilNative.endpointServeRelayV2(it, relayUrl, expectedHost, peerIdOpt) }

  fun serveP2p(relayMode: String? = null): String =
    withHandle { TendrilNative.endpointServeP2p(it, relayMode) }

  fun serveP2pV2(relayMode: String? = null, peerIdOpt: String? = null): String =
    withHandle { TendrilNative.endpointServeP2pV2(it, relayMode, peerIdOpt) }

  fun issueCode(kind: String = "remote"): String =
    withHandle { TendrilNative.endpointIssueCode(it, kind) }

  fun pairInitiate(
    endpoint: String,
    relayHost: String? = null,
    code: String,
    deviceName: String,
    deviceKind: String = "android",
  ): String =
    withHandle {
      TendrilNative.endpointPairInitiate(it, endpoint, relayHost, code, deviceName, deviceKind)
    }

  /**
   * Waits up to [timeoutMs] for a pairing that succeeds and returns its JSON, or
   * `{"status":"would_block"}` when the time is used up. A bad attempt (wrong code, bad frame,
   * hang-up) does not end the call. Use one long call: with several at once, any of them may take
   * the result. After a [TendrilPairingException] with code `storage` the pairing may exist: read
   * [peers]. Its code is `pairing_code_burned` once failed guesses left no live code.
   */
  fun pairAccept(timeoutMs: Long): String =
    withHandle { TendrilNative.endpointPairAccept(it, timeoutMs) }

  fun pairV2Initiate(
    endpoint: String,
    relayHost: String? = null,
    code: String,
    deviceName: String,
    deviceKind: String = "android",
    pinnedHostJson: String? = null,
  ): String =
    withHandle {
      TendrilNative.endpointPairV2Initiate(
        it,
        endpoint,
        relayHost,
        code,
        deviceName,
        deviceKind,
        pinnedHostJson,
      )
    }

  /**
   * [pairAccept] for Wire v2 PAKE pairing: make one long call. A wrong guess burns no code, so it
   * never fails with `pairing_code_burned`.
   */
  fun pairV2Accept(timeoutMs: Long): String =
    withHandle { TendrilNative.endpointPairV2Accept(it, timeoutMs) }

  /**
   * Opens a meeting on [relayUrl] and returns its JSON (`meeting_id`, `code`, `issued_at`,
   * `expires_at`, `epochs`, `admission`). Blocks until every epoch is registered, so call it off the
   * main thread. [optionsJson] is `null` or `{"expected_host", "ttl_secs", "issuer_seed_b64",
   * "require_relay_admission"}`. Throws [TendrilMeetingException].
   */
  fun openMeeting(relayUrl: String, optionsJson: String? = null): String =
    withHandle { TendrilNative.endpointMeetingOpen(it, relayUrl, optionsJson) }

  /**
   * Waits up to [timeoutMs] for the next event of a meeting. Returns `{"event":"paired",...}`,
   * `{"event":"failed",...}` or `{"event":"expired"}`, and `{"status":"would_block"}` on a timeout.
   * `failed` and `expired` end the meeting.
   */
  fun waitMeeting(meetingId: String, timeoutMs: Long): String =
    withHandle { TendrilNative.endpointMeetingWait(it, meetingId, timeoutMs) }

  fun closeMeeting(meetingId: String) =
    withHandle { TendrilNative.endpointMeetingClose(it, meetingId) }

  /**
   * Pairs with the host of a typed meeting [code] and returns `host_id`, `host_device_id`, `sas` and
   * `state` as JSON. Blocks, so call it off the main thread. [optionsJson] is `null` or
   * `{"expected_host", "name", "kind"}`. The host is recorded unconfirmed: confirm it with
   * [confirmPeer] and the SAS.
   */
  fun pairMeeting(relayUrl: String, code: String, optionsJson: String? = null): String =
    withHandle { TendrilNative.endpointPairMeeting(it, relayUrl, code, optionsJson) }

  /**
   * Promotes a pending peer. A wrong SAS throws [TendrilPairingException] with code
   * `pairing_sas_mismatch`, and a missing one that is needed `pairing_sas_required`.
   */
  fun confirmPeer(peerId: String, sas: String? = null) =
    withHandle { TendrilNative.endpointConfirmPeer(it, peerId, sas) }

  /**
   * The roster's peers as a JSON array ordered by `peer_id`, the key to pass to connect, confirm
   * and revoke. Each row has `peer_id`, `device_id`, `name`, `kind`, `direction` (`host` when
   * `kind == "host"`, `device` otherwise; reflects stored `kind`, not an authenticated host-pin
   * check), `state` (`pending`, `active` or `revoked`), `fingerprint`, `min_wire_version`,
   * `has_routes`, `unlinked_key_hint` and `shared_signing_key_peers`. `name` and `kind` are chosen
   * by the peer: treat them as untrusted display text. `shared_signing_key_peers` lists other
   * non-manifest-pinned `peer_id`s (sorted) sharing the same signing key with a different static
   * key, and `unlinked_key_hint` is `true` when that list is non-empty: a hint, not proof that
   * they are one device (revoking one still revokes the other).
   */
  fun peers(): String = withHandle { TendrilNative.endpointPeers(it) }

  /**
   * Signs and stores a grant for [peerId] without sending it. Use it for a grant that you hand over
   * by other means; on an open session use [TendrilSession.grant].
   */
  fun mintGrant(peerId: String, capsJson: String, ttlSecs: Long = 3600): String =
    withHandle { TendrilNative.endpointMintGrant(it, peerId, capsJson, ttlSecs) }

  /**
   * Revokes the peer. Unless the [setRefusalPolicy] policy records no notice, the peer gets an
   * authenticated refusal ([TendrilRefusedException]) on its next session attempt.
   */
  fun revokePeer(peerId: String) =
    withHandle { TendrilNative.endpointRevokePeer(it, peerId) }

  /**
   * Revokes the peer. [notify] null follows the refusal policy, true records a refusal notice and
   * false revokes silently, so the peer sees an unknown host.
   */
  fun revokePeerWithOptions(peerId: String, notify: Boolean? = null) =
    withHandle {
      TendrilNative.endpointRevokePeerWithOptions(
        it,
        peerId,
        notify?.let { n -> """{"notify":$n}""" },
      )
    }

  /**
   * Revokes the peer like [revokePeerWithOptions] and returns what else that revoked: every other
   * peer and trust anchor that was usable before and shares a key with [peerId]. A JSON array of
   * `{"id", "name", "kind", "reason"}`, empty when there is none: `kind` is `peer` or
   * `trust_anchor`, `reason` is `same_static_key` or `same_signing_key`. `name` is chosen by the
   * peer: treat it as untrusted display text.
   */
  fun revokePeerListing(peerId: String, notify: Boolean? = null): String =
    withHandle {
      TendrilNative.endpointRevokePeerListing(
        it,
        peerId,
        notify?.let { n -> """{"notify":$n}""" },
      )
    }

  /**
   * Sets and persists how this host refuses known peers: [pending] refuses unconfirmed peers with
   * close code 4004, and [revokedNoticeTtlSecs] is how long a revoked peer keeps getting a notice
   * (0 records none). Notices already recorded keep their expiry.
   */
  fun setRefusalPolicy(pending: Boolean = true, revokedNoticeTtlSecs: Long = 2_592_000L) {
    require(revokedNoticeTtlSecs >= 0) { "revokedNoticeTtlSecs must not be negative" }
    withHandle {
      TendrilNative.endpointSetRefusalPolicyJson(
        it,
        """{"pending":$pending,"revoked_notice_ttl_secs":$revokedNoticeTtlSecs}""",
      )
    }
  }

  /** Drops the refusal notice of [peerId], which stays revoked. Throws for an unknown peer. */
  fun clearRefusalNotice(peerId: String) =
    withHandle { TendrilNative.endpointClearRefusalNotice(it, peerId) }

  /**
   * Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
   * Host-side entries are refused even when [force] is true; hosts revoked for a rotation fork
   * throw `TendrilPairingException` with code `rotation_fork_detected` unless [force] is true.
   */
  fun forgetHost(hostId: String, force: Boolean = false) =
    withHandle {
      TendrilNative.endpointForgetHost(
        it,
        hostId,
        if (force) """{"force":true}""" else null,
      )
    }

  fun addTrustAnchor(anchorId: String, signingPub: ByteArray) =
    withHandle { TendrilNative.endpointAddTrustAnchor(it, anchorId, signingPub) }

  fun revokeTrustAnchor(anchorId: String) =
    withHandle { TendrilNative.endpointRevokeTrustAnchor(it, anchorId) }

  fun mintEnrollmentToken(
    targetHostId: String,
    subject: String? = null,
    ttlSecs: Long = 900,
  ): String =
    withHandle { TendrilNative.endpointMintEnrollmentToken(it, targetHostId, subject, ttlSecs) }

  fun enrollInitiate(
    endpoint: String,
    relayHost: String? = null,
    hostId: String,
    hostStaticPub: ByteArray,
    hostSigningPub: ByteArray,
    hostRotationSeq: Long = 0,
    tokenJson: String,
    deviceName: String = "android-machine",
    deviceKind: String = "machine",
  ): String =
    withHandle {
      TendrilNative.endpointEnrollInitiate(
        it,
        endpoint,
        relayHost,
        hostId,
        hostStaticPub,
        hostSigningPub,
        hostRotationSeq,
        tokenJson,
        deviceName,
        deviceKind,
      )
    }

  /**
   * Connects to [targetHostId] over Wire v1. A null or empty [endpoint] dials the peer's stored
   * routes; a non-empty one is an explicit operator endpoint dialed alone. Route sets from the
   * host are ingested under the endpoint's route policy. A null [grantJson] presents the grant kept
   * from the host, if there is a usable one (see [TendrilSession.grant]).
   */
  fun connect(
    endpoint: String? = null,
    relayHost: String? = null,
    targetHostId: String,
    grantJson: String? = null,
  ): TendrilSession =
    withHandle {
      TendrilSession(TendrilNative.sessionConnect(it, endpoint, relayHost, targetHostId, grantJson))
    }

  /**
   * Connects to [targetHostId] with options. [recoveryUri] is a pairing URI whose keys are checked
   * before the session handshake; a signed one replaces the stored `signed` routes when its `rq`
   * is newer, or always with [replaceRoutes]. A null [wire] means Wire v1. [relayHost] is the
   * expected relay host of an explicit [endpoint] (the Iroh relay mode for `iroh://`).
   *
   * A null [grantJson] presents the grant kept from the host. [skipHeldGrant] leaves it out and
   * stored: set it when a 0.5 host ends every session right after the connect.
   *
   * [stream] asks for a session with one byte stream and no messages: see
   * [TendrilSession.openStream]. A host that does not accept streams makes the connect throw a
   * [TendrilStreamStateException] with the code `stream_unsupported`.
   */
  fun connectWithOptions(
    targetHostId: String,
    wire: Int? = null,
    grantJson: String? = null,
    endpoint: String? = null,
    recoveryUri: String? = null,
    replaceRoutes: Boolean? = null,
    routePolicy: RoutePolicy? = null,
    relayHost: String? = null,
    idleTimeoutMs: Long? = null,
    skipHeldGrant: Boolean = false,
    stream: Boolean = false,
  ): TendrilSession {
    val options =
      optionsJson(
        "wire" to wire,
        "grant" to grantOption(grantJson),
        "endpoint" to endpoint,
        "recovery_uri" to recoveryUri,
        "replace_routes" to replaceRoutes,
        "route_policy" to routePolicy?.wire,
        "relay_host" to relayHost,
        "idle_timeout_ms" to idleTimeoutMs,
        "skip_held_grant" to skipHeldGrant.takeIf { it },
        "stream" to stream.takeIf { it },
      )
    return withHandle {
      TendrilSession(TendrilNative.sessionConnectWithOptions(it, targetHostId, options))
    }
  }

  /**
   * Waits up to [timeoutMs] for host confirmation (`refused_pending`) on Wire v2. Retries
   * `refused_pending`, uncommitted wakeable misses, and `host_key_unverified` within the `11 s`
   * decoy window; stops immediately on non-pending refusals, security/local errors, close, or
   * deadline.
   */
  fun awaitHostConfirmation(
    targetHostId: String,
    timeoutMs: Long,
    grantJson: String? = null,
    endpoint: String? = null,
    recoveryUri: String? = null,
    replaceRoutes: Boolean? = null,
    routePolicy: RoutePolicy? = null,
    relayHost: String? = null,
    idleTimeoutMs: Long? = null,
    skipHeldGrant: Boolean = false,
    stream: Boolean = false,
  ): TendrilSession {
    val options =
      optionsJson(
        "wire" to 2,
        "grant" to grantOption(grantJson),
        "endpoint" to endpoint,
        "recovery_uri" to recoveryUri,
        "replace_routes" to replaceRoutes,
        "route_policy" to routePolicy?.wire,
        "relay_host" to relayHost,
        "idle_timeout_ms" to idleTimeoutMs,
        "skip_held_grant" to skipHeldGrant.takeIf { it },
        "stream" to stream.takeIf { it },
      )
    return withHandle {
      TendrilSession(
        TendrilNative.sessionAwaitHostConfirmation(it, targetHostId, timeoutMs, options)
      )
    }
  }

  /**
   * Issues a signed pairing URI from the announced route set and returns
   * `{uri, code_kind, dropped, uri_len, qr_version_m, route_seq, expires_at}`. [kind] is `auto`,
   * `lan` or `remote`. [includeExp] defaults to `false` until 1.0. Add hints through
   * [configureRoutes] `advertisedEndpoints`.
   */
  fun issuePairingUri(
    kind: String? = null,
    hostName: String? = null,
    signRoutes: Boolean? = null,
    includeExp: Boolean? = null,
  ): String {
    val options =
      optionsJson(
        "kind" to kind,
        "host_name" to hostName,
        "sign_routes" to signRoutes,
        "include_exp" to includeExp,
      )
    return withHandle { TendrilNative.endpointIssuePairingUri(it, options) }
  }

  /**
   * Pairs over Wire v1 from a scanned [pairingUri] (the exact scanned string). An [endpoint] is
   * dialed alone and stored as an `operator` route.
   */
  fun pairUri(
    pairingUri: String,
    deviceName: String? = null,
    deviceKind: String? = "android",
    routePolicy: RoutePolicy? = null,
    saveRoute: Boolean? = null,
    endpoint: String? = null,
    code: String? = null,
  ): String {
    val options =
      optionsJson(
        "route_policy" to routePolicy?.wire,
        "save_route" to saveRoute,
        "endpoint" to endpoint,
        "code" to code,
      )
    return withHandle {
      TendrilNative.endpointPairUri(it, pairingUri, deviceName, deviceKind, options)
    }
  }

  /** As [pairUri] over Wire v2: rungs are tried one at a time. */
  fun pairV2Uri(
    pairingUri: String,
    deviceName: String? = null,
    deviceKind: String? = "android",
    routePolicy: RoutePolicy? = null,
    saveRoute: Boolean? = null,
    endpoint: String? = null,
    code: String? = null,
  ): String {
    val options =
      optionsJson(
        "route_policy" to routePolicy?.wire,
        "save_route" to saveRoute,
        "endpoint" to endpoint,
        "code" to code,
      )
    return withHandle {
      TendrilNative.endpointPairV2Uri(it, pairingUri, deviceName, deviceKind, options)
    }
  }

  /** Replaces the `operator` routes of [peerId] (at most six); one bad entry writes nothing. */
  fun setPeerRoutes(peerId: String, routes: List<String>) =
    withHandle { TendrilNative.endpointSetPeerRoutes(it, peerId, jsonValue(routes)) }

  /** Returns `{routes: [{hint, source}], route_meta, last_route_set}` for [peerId]. */
  fun peerRoutes(peerId: String): String =
    withHandle { TendrilNative.endpointPeerRoutes(it, peerId) }

  /** Clears stored routes of [peerId]; a null [source] clears the `operator` routes. */
  fun clearPeerRoutes(peerId: String, source: RouteSource? = null) =
    withHandle { TendrilNative.endpointClearPeerRoutes(it, peerId, source?.wire) }

  /** Applies a fresh signed pairing URI offline to the paired host it names. */
  fun applyRouteUri(
    pairingUri: String,
    replaceRoutes: Boolean? = null,
    routePolicy: RoutePolicy? = null,
  ): String {
    val options =
      optionsJson("replace_routes" to replaceRoutes, "route_policy" to routePolicy?.wire)
    return withHandle { TendrilNative.endpointApplyRouteUri(it, pairingUri, options) }
  }

  /**
   * Re-scans the host's routes and returns `{route_seq, changed}`. [snapshotJson] is null (the
   * runtime reuses the last snapshot on Android) or the complete network snapshot
   * `{"networks": [{id, iface, if_index, transports, addrs}]}`, never a delta.
   * [TendrilForegroundService] builds and passes it from `ConnectivityManager`.
   */
  fun refreshRoutes(snapshotJson: String? = null): String =
    withHandle { TendrilNative.endpointRefreshRoutes(it, snapshotJson) }

  /**
   * Notifies the runtime announcer whether an external OS path monitor owns interface changes,
   * suppressing periodic background route polling while active.
   */
  fun setExternalPathMonitor(active: Boolean) =
    withHandle { TendrilNative.endpointSetExternalPathMonitor(it, active) }

  /**
   * Issues and persists a revocable share link and returns
   * `{share_id, uri, uri_len, qr_version_m, route_seq, expires_at, audience, caps, dropped}`.
   */
  @JvmOverloads
  fun issueShareUri(
    caps: List<String>,
    label: String? = null,
    ttlSecs: Long? = null,
    audience: String? = null,
    maxDevices: Int? = null,
    subjectB64: String? = null,
    maxConcurrent: Int? = null,
    hostName: String? = null,
    advertiseLocal: Boolean? = null,
  ): String {
    if (ttlSecs != null) {
      require(ttlSecs >= 0) { "ttlSecs must not be negative" }
    }
    val options =
      requireNotNull(
        optionsJson(
          "caps" to caps,
          "label" to label,
          "ttl_secs" to ttlSecs,
          "audience" to audience,
          "max_devices" to maxDevices,
          "subject_b64" to subjectB64,
          "max_concurrent" to maxConcurrent,
          "host_name" to hostName,
          "advertise_local" to advertiseLocal,
        )
      )
    return withHandle { TendrilNative.issueShareUri(it, options) }
  }

  /** Lists redacted summaries of all live share links without `sk` or `transport_seed`. */
  fun listShares(): String = withHandle { TendrilNative.listSharesJson(it) }

  /** Immediately withdraws [shareId] and tears down its isolated listeners. */
  fun withdrawShare(shareId: String) =
    withHandle { TendrilNative.withdrawShare(it, shareId) }

  /** Marks [deviceId] as kicked on claim share [shareId] without revoking paired peers. */
  fun kickShareDevice(shareId: String, deviceId: String) =
    withHandle { TendrilNative.kickShareDevice(it, shareId, deviceId) }

  /** Connects to a signed `tendril://share` URI without reading or mutating the roster. */
  @JvmOverloads
  fun connectShare(
    shareUri: String,
    endpoint: String? = null,
    name: String? = null,
    stream: Boolean? = null,
    anchorSigningPubB64: String? = null,
    anchorGrantJson: String? = null,
    idleTimeoutMs: Long? = null,
    ephemeralIdentity: Boolean? = null,
  ): TendrilSession {
    if (idleTimeoutMs != null) {
      require(idleTimeoutMs >= 0) { "idleTimeoutMs must not be negative" }
    }
    val options =
      optionsJson(
        "endpoint" to endpoint,
        "name" to name,
        "stream" to stream,
        "anchor_signing_pub_b64" to anchorSigningPubB64,
        "anchor_grant_json" to anchorGrantJson,
        "idle_timeout_ms" to idleTimeoutMs,
        "ephemeral_identity" to ephemeralIdentity,
      )
    return withHandle { TendrilSession(TendrilNative.connectShare(it, shareUri, options)) }
  }

  /**
   * Sets the pairing-URI, route and session keys of the transport configuration, keeping every
   * other key (relay credentials, P2P, wake) of the last configuration sent.
   * [sessionWriteTimeoutMs] (`session_write_timeout_ms`, 1000 to 120000, default 30000) limits one
   * write on a session opened after the call; a write that exceeds it ends the write side.
   */
  @JvmOverloads
  fun configureRoutes(
    advertisedEndpoints: List<String>? = null,
    relayAuthOrigins: List<String>? = null,
    advertise: Advertise? = null,
    routePolicy: RoutePolicy? = null,
    signRoutes: Boolean? = null,
    sessionWriteTimeoutMs: Long? = null,
  ) {
    val keys =
      routeKeys(
        advertisedEndpoints,
        relayAuthOrigins,
        advertise,
        routePolicy,
        signRoutes,
        sessionWriteTimeoutMs,
      )
    if (keys.isEmpty()) return
    transportConfig.merge(keys) { json ->
      withHandle { TendrilNative.endpointConfigureTransportsJson(it, json) }
    }
  }

  /**
   * Sets the P2P socket keys of the transport configuration, keeping every other key of the last
   * configuration sent. [portMapping] (default `false` on Android listeners and all dialers,
   * `true` on desktop listeners) false stops the endpoint from probing the router for a UPnP,
   * NAT-PMP or PCP mapping. [bindAddrs] is at most one IPv4 and one IPv6 `host:port` such as
   * `0.0.0.0:0` and `[::]:0` (default every interface); a bad entry throws an error naming
   * `p2p_bind_addrs` and leaves the cached configuration unchanged. [ephemeral] uses an ephemeral
   * node key and disables `Pkarr` publishing on Day-1 [serveP2p] unless `p2p_pkarr` is also
   * enabled. Call before [serveP2p] or [serveP2pV2].
   */
  @JvmOverloads
  fun configureP2p(
    portMapping: Boolean? = null,
    bindAddrs: List<String>? = null,
    ephemeral: Boolean? = null,
  ) {
    val keys =
      listOf(
          "p2p_port_mapping" to portMapping,
          "p2p_bind_addrs" to bindAddrs,
          "p2p_ephemeral" to ephemeral,
        )
        .mapNotNull { (k, v) -> v?.let { k to it } }
        .toMap()
    if (keys.isEmpty()) return
    transportConfig.merge(keys) { json ->
      withHandle { TendrilNative.endpointConfigureTransportsJson(it, json) }
    }
  }

  /**
   * Sets [powerProfile] (`power_profile`) and [wakeRetryMaxDelayMs] (`wake_retry_max_delay_ms`),
   * keeping every other key of the last configuration sent.
   */
  fun configurePower(powerProfile: PowerProfile? = null, wakeRetryMaxDelayMs: Long? = null) {
    val keys =
      listOf("power_profile" to powerProfile?.wire, "wake_retry_max_delay_ms" to wakeRetryMaxDelayMs)
        .mapNotNull { (k, v) -> v?.let { k to it } }
        .toMap()
    if (keys.isEmpty()) return
    transportConfig.merge(keys) { json ->
      withHandle { TendrilNative.endpointConfigureTransportsJson(it, json) }
    }
  }

  /**
   * Sets which byte stream sessions this host accepts, keeping every other key of the last
   * configuration sent; a null keeps the current value. [acceptStreams] (default `false`) lets
   * accepts take stream sessions from the clients that ask for one; a host with it on cannot
   * serve 0.1.0 clients. [maxStreams] (1 to 4096, default 64) limits the stream sessions open at
   * once and [maxStreamsPerPeer] (1 to [maxStreams], default 8) those of one peer: a client over a
   * limit reads `stream_busy` and the accept fails.
   */
  @JvmOverloads
  fun configureStreams(
    acceptStreams: Boolean? = null,
    maxStreams: Int? = null,
    maxStreamsPerPeer: Int? = null,
  ) {
    val keys =
      listOf(
          "accept_streams" to acceptStreams,
          "max_streams" to maxStreams,
          "max_streams_per_peer" to maxStreamsPerPeer,
        )
        .mapNotNull { (k, v) -> v?.let { k to it } }
        .toMap()
    if (keys.isEmpty()) return
    transportConfig.merge(keys) { json ->
      withHandle { TendrilNative.endpointConfigureTransportsJson(it, json) }
    }
  }

  fun acceptSession(timeoutMs: Long): TendrilSession =
    withHandle { TendrilSession(TendrilNative.sessionAccept(it, timeoutMs)) }

  fun connectV2(
    endpoint: String? = null,
    relayHost: String? = null,
    targetHostId: String,
    grantJson: String? = null,
  ): TendrilSession =
    withHandle {
      TendrilSession(
        TendrilNative.sessionConnectV2(it, endpoint, relayHost, targetHostId, grantJson)
      )
    }

  fun acceptV2(timeoutMs: Long): TendrilSession =
    withHandle { TendrilSession(TendrilNative.sessionAcceptV2(it, timeoutMs)) }

  /**
   * Creates a group rooted at this endpoint and returns the signed manifest JSON. Group APIs need
   * a [stateDir]; an endpoint without one fails with an invalid-argument error.
   * [endpointsJson] is null or a JSON array of strings.
   */
  fun groupCreate(name: String, minWireVersion: Int = 1, endpointsJson: String? = null): String =
    withHandle { TendrilNative.groupCreate(it, name, minWireVersion, endpointsJson) }

  fun groupAddMember(
    groupId: String,
    peerId: String,
    capsJson: String? = null,
    endpointsJson: String? = null,
  ): String =
    withHandle { TendrilNative.groupAddMember(it, groupId, peerId, capsJson, endpointsJson) }

  fun groupRemoveMember(groupId: String, peerId: String): String =
    withHandle { TendrilNative.groupRemoveMember(it, groupId, peerId) }

  /** Ingests a manifest received from the authenticated peer [senderPeerId]; returns its group id. */
  fun groupIngestManifest(manifestJson: String, senderPeerId: String): String =
    withHandle { TendrilNative.groupIngestManifest(it, manifestJson, senderPeerId) }

  /**
   * Opens the group pool. A non-null [listenAddr] also binds a direct listener the group serves
   * (see [TendrilGroup.localEndpoint]). Configure transports before the first call; afterwards inbound sessions
   * are routed through the group hub and ordinary sessions still arrive through [acceptSession]. Call
   * [serveRelay] before the first call too: the hub leaves the relay hosts served that way to the endpoint only
   * for calls that returned before it, and a later [serveRelay] on a relay host in the member's own entry
   * competes with the group.
   */
  fun openGroup(groupId: String, listenAddr: String? = null): TendrilGroup =
    withHandle { TendrilGroup(TendrilNative.groupOpen(it, groupId, listenAddr)) }

  fun groupV2InitSingle(
    name: String,
    minWireVersion: Int = 2,
    endpointsJson: String? = null,
    ttlSecs: Long = 2_592_000L,
  ): String =
    withHandle {
      TendrilNative.groupV2InitSingle(it, name, minWireVersion, endpointsJson, ttlSecs)
    }

  fun groupV2RemoveMember(
    groupId: String,
    peerId: String,
    ttlSecs: Long = 2_592_000L,
    supersedeSigned: Boolean = false,
  ): String =
    withHandle {
      TendrilNative.groupV2RemoveMember(it, groupId, peerId, ttlSecs, supersedeSigned)
    }

  fun groupV2ValidateProposal(
    proposalJson: String,
    preSignedSharesJson: String? = null,
  ): String =
    withHandle { TendrilNative.groupV2ValidateProposal(it, proposalJson, preSignedSharesJson) }

  fun groupV2PrepareAndSignManifest(
    proposalJson: String,
    preSignedSharesJson: String? = null,
  ): String =
    withHandle {
      TendrilNative.groupV2PrepareAndSignManifest(it, proposalJson, preSignedSharesJson)
    }

  fun groupV2SignGrant(grantUnsignedJson: String): String =
    withHandle { TendrilNative.groupV2SignGrant(it, grantUnsignedJson) }

  fun groupV2SignCrl(crlUnsignedJson: String): String =
    withHandle { TendrilNative.groupV2SignCrl(it, crlUnsignedJson) }

  fun groupV2RegisterPinnedGenesis(
    genesisHashB64: String,
    checkpointEpoch: Long = 0L,
    checkpointHashB64: String? = null,
  ): String =
    withHandle {
      TendrilNative.groupV2RegisterPinnedGenesis(
        it,
        genesisHashB64,
        checkpointEpoch,
        checkpointHashB64,
      )
    }

  fun groupV2IngestManifest(
    manifestJson: String,
    boundGroupId: String? = null,
    pairedSenderId: String? = null,
  ): String =
    withHandle {
      TendrilNative.groupV2IngestManifest(it, manifestJson, boundGroupId, pairedSenderId)
    }

  fun groupV2IngestEpochBatch(
    batchJson: String,
    boundGroupId: String? = null,
    pairedSenderId: String? = null,
  ): String =
    withHandle {
      TendrilNative.groupV2IngestEpochBatch(it, batchJson, boundGroupId, pairedSenderId)
    }

  fun groupV2IngestCrl(crlJson: String): String =
    withHandle { TendrilNative.groupV2IngestCrl(it, crlJson) }

  fun groupV2IngestLocalGrant(
    grantJson: String,
    senderPeerId: String,
    senderKind: Int,
  ): String =
    withHandle {
      TendrilNative.groupV2IngestLocalGrant(it, grantJson, senderPeerId, senderKind)
    }

  fun groupV2Forget(groupId: String) =
    withHandle { TendrilNative.groupV2Forget(it, groupId) }

  fun groupV2ListJson(): String =
    withHandle { TendrilNative.groupV2ListJson(it) }

  fun openGroupV2(
    groupId: String,
    listenAddr: String? = null,
    meshRoutesEdges: Boolean = false,
  ): TendrilGroupV2 =
    withHandle {
      TendrilGroupV2(TendrilNative.groupV2Open(it, groupId, listenAddr, meshRoutesEdges))
    }

  override fun close() {
    lock.read {
      val ptr = handleValue
      if (ptr != 0L) {
        TendrilNative.endpointClose(ptr)
      }
    }
    transportConfig.clear()
    lock.write {
      val ptr = handleValue
      if (ptr != 0L) {
        handleValue = 0L
        TendrilNative.endpointFree(ptr)
      }
    }
  }
}

/**
 * The refusal a `closed` session event carries, or null for any other event. A refused Wire v1
 * connect returns first; [TendrilSession.pollEvent] then delivers this event, and the session's
 * next [TendrilSession.sendData], [TendrilSession.rekey] or [TendrilSession.closeSession] throws the
 * same [TendrilRefusedException]. ([TendrilSession.close] only frees the session.)
 */
fun closedEventRefusal(eventJson: String): TendrilRefusedException? {
  val ev = JSONObject(eventJson)
  if (ev.optString("event") != "closed") return null
  val reason = ev.optString("refusal").takeIf { it.isNotEmpty() && !ev.isNull("refusal") } ?: return null
  if (TendrilRefusedException.Reason.fromWire(reason) == null) return null
  val closeCode =
    when (reason) {
      "revoked" -> TendrilRefusedException.CLOSE_PEER_REVOKED
      "pending" -> TendrilRefusedException.CLOSE_PEER_PENDING
      else -> ev.optInt("code", 0)
    }
  val detail = ev.optString("reason")
  return TendrilRefusedException(
    reason,
    closeCode,
    "refused by peer ($reason)" + if (detail.isNotEmpty()) ": $detail" else "",
  )
}

/**
 * Privacy-preserving route descriptor for a live session.
 * Never carries any remote address, port, hostname, endpoint URL, hint, or ICE candidate.
 */
data class TendrilSessionRoute(
  val provider: String,
  val pathClass: String,
  val upgraded: Boolean,
)

class TendrilSession internal constructor(handle: Long) : Closeable {
  private val lock = ReentrantReadWriteLock()
  private var handleValue: Long = handle

  private inline fun <T> withHandle(fn: (Long) -> T): T =
    lock.read {
      val ptr = handleValue
      check(ptr != 0L) { "TendrilSession is closed" }
      fn(ptr)
    }

  /** Authenticated roster peer identifier of this session. Evaluate capabilities separately via [authorize]. */
  fun peerId(): String =
    withHandle { TendrilNative.sessionPeerId(it) }

  fun sendData(payload: ByteArray) =
    withHandle { TendrilNative.sessionSendData(it, payload) }

  /**
   * Whether the session carries a byte stream in place of messages: the client connected with
   * `stream = true` and the host accepts streams ([TendrilEndpoint.configureStreams]).
   */
  val isStream: Boolean
    get() = withHandle { TendrilNative.sessionIsStream(it) }

  /**
   * Opens the byte stream of a stream session, once, on both sides. It blocks until the peer has
   * opened its side too, at most [openTimeoutMs] (1000 to 60000); [close] from another thread
   * ends the wait.
   *
   * A null keeps the default: [window] is the most bytes the peer sends ahead of what was read
   * here (64 KiB to 16 MiB, default 1 MiB) and [maxSendWindow] the same limit for this side's
   * writes (default 16 MiB). [requiredCap] is a capability the grant of the session must allow,
   * checked at the open and every second. [keepaliveMs] (1000 to 3600000, or 0 for off) is the
   * PING interval: by default an accepted stream sends one every 60 s and a dialed one none.
   *
   * The stream belongs to the caller: close it before the session, as [close] ends an open stream
   * as [TendrilByteStream.abort] does.
   */
  @JvmOverloads
  @Throws(IOException::class)
  fun openStream(
    window: Long? = null,
    maxSendWindow: Long? = null,
    requiredCap: String? = null,
    keepaliveMs: Long? = null,
    openTimeoutMs: Long = 10_000,
  ): TendrilByteStream {
    val options =
      optionsJson(
        "window" to window,
        "max_send_window" to maxSendWindow,
        "required_cap" to requiredCap,
        "keepalive_ms" to keepaliveMs,
      )
    return withHandle { TendrilByteStream.open(it, options, openTimeoutMs) }
  }

  fun pollEvent(timeoutMs: Long): String =
    withHandle { TendrilNative.sessionPollEvent(it, timeoutMs) }

  /**
   * Mints a grant of [capsJson] (a JSON array of strings) for the peer of an accepted session,
   * valid for [ttlSecs], saves it, makes it the grant of this session and sends it. Returns the
   * grant JSON. [authorize] allows the capabilities as soon as it returns. The client gets a
   * `grant_updated` event, keeps the grant by itself and presents it on its later connects, so
   * nothing is copied by hand.
   *
   * A host grants in its accept loop, with the capabilities chosen by the peer id:
   *
   * ```
   * val caps = policy[session.peerId()]
   * if (caps != null && !session.authorize("notes.sync")) session.grant(caps)
   * ```
   *
   * Only an accepted session grants. [authorize] on a dialed session says what that client may ask
   * the host for: never use it to decide what the host may do.
   *
   * A new grant replaces the one of the session, but replacing is not revoking: a client can
   * present an earlier grant until it expires, its nonce is revoked or the peer is revoked. Use
   * short lifetimes. After the expiry the session stays open and `authorize` denies: grant again
   * to restore access.
   *
   * The call can block for the session write limit (30 s by default), so call it off the main
   * thread. [close] from another thread ends it. A failure with a stable code is a
   * [TendrilGrantException]. A negative [ttlSecs] is an [IllegalArgumentException].
   */
  fun grant(capsJson: String, ttlSecs: Long = 3600): String {
    require(ttlSecs >= 0) { "ttlSecs must not be negative" }
    return lock.read {
      val ptr = handleValue
      if (ptr == 0L) throw TendrilGrantException("closed", "TendrilSession is closed")
      TendrilNative.sessionGrant(ptr, capsJson, ttlSecs)
    }
  }

  /**
   * Default-deny check of capability text such as `shell.exec`. The text is matched as it is, with
   * no path rules: check a path with [authorizePath].
   */
  fun authorize(requestedCap: String): Boolean =
    withHandle { TendrilNative.sessionAuthorize(it, requestedCap) }

  /**
   * Default-deny check of [action] (such as `fs.read`, with no `:`) on an absolute [path] against
   * the grant of the session. A `.` or `..` segment, `//`, `*`, a backslash, a space or a
   * non-ASCII character is refused: percent-encode such names with uppercase hex and leave
   * `A-Z a-z 0-9 - . _ ~` and `/` as they are
   * ([spec/grants-v1.md](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)).
   *
   * The text is never decoded, so the grant and the check need one encoder, also across
   * languages: JavaScript's `encodeURIComponent` on each path segment, joined with `/`. In Kotlin:
   *
   * ```
   * path.split("/").joinToString("/") { segment ->
   *   java.net.URLEncoder.encode(segment, "UTF-8")
   *     .replace("+", "%20").replace("%21", "!").replace("%27", "'")
   *     .replace("%28", "(").replace("%29", ")").replace("%7E", "~")
   * }
   * ```
   *
   * A name with `*` has no accepted form. Nothing normalizes Unicode, so an NFC and an NFD name
   * differ. Decode the checked text itself, exactly once, after the check,
   * with `java.net.URLDecoder.decode(encoded.replace("+", "%2B"), "UTF-8")`, and never parse it as
   * a URL: a URL parser cuts at `?` and `#` and can turn a checked name into `..`.
   */
  fun authorizePath(action: String, path: String): Boolean =
    withHandle { TendrilNative.sessionAuthorizePath(it, action, path) }

  /**
   * The path provider of the session: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`,
   * and more may be added. It is not the network: `p2p` may still pass through a relay.
   */
  fun path(): String = withHandle { TendrilNative.sessionPath(it) }

  /**
   * Privacy-preserving JSON route descriptor
   * `{"provider", "path_class": "lan"|"remote", "upgraded"}` with no remote address.
   */
  fun routeJson(): String = withHandle { TendrilNative.sessionRouteJson(it) }

  /** Decoded privacy-preserving route descriptor for this session. */
  fun route(): TendrilSessionRoute {
    val obj = JSONObject(routeJson())
    return TendrilSessionRoute(
      provider = obj.getString("provider"),
      pathClass = obj.getString("path_class"),
      upgraded = obj.getBoolean("upgraded"),
    )
  }

  fun rekey() =
    withHandle { TendrilNative.sessionRekey(it) }

  fun closeSession(code: Int = 1000, reason: String = "") =
    withHandle { TendrilNative.sessionClose(it, code, reason) }

  override fun close() {
    lock.read {
      val ptr = handleValue
      if (ptr != 0L) {
        TendrilNative.sessionShutdown(ptr)
      }
    }
    lock.write {
      val ptr = handleValue
      if (ptr != 0L) {
        handleValue = 0L
        TendrilNative.sessionFree(ptr)
      }
    }
  }
}

class TendrilGroup internal constructor(handle: Long) : Closeable {
  private val lock = ReentrantReadWriteLock()
  private var handleValue: Long = handle

  private inline fun <T> withHandle(fn: (Long) -> T): T =
    lock.read {
      val ptr = handleValue
      check(ptr != 0L) { "TendrilGroup is closed" }
      fn(ptr)
    }

  /** Sends [data] to every reachable member and returns the `{delivered, offline, failed}` JSON. */
  fun broadcast(data: ByteArray, requiredCap: String? = null): String =
    withHandle { TendrilNative.groupBroadcast(it, requiredCap, data) }

  /**
   * Pushes the stored manifest (and, for an admin, the rendezvous key) to members and returns the
   * report JSON. Wire v2 groups need it; the runtime refuses non-admins.
   */
  fun sync(): String = withHandle { TendrilNative.groupSync(it) }

  /** Returns the endpoint bound by `listenAddr` at open time, or null when none was requested. */
  fun localEndpoint(): String? = withHandle { TendrilNative.groupLocalEndpoint(it) }

  /**
   * Waits up to [timeoutMs] for the next event JSON (`app_data`, `manifest_updated`,
   * `member_joined`, `member_revoked`, `audit`) and returns null on timeout. Throws once the pool
   * is closed, and a call parked in the wait throws promptly when [close] is called.
   */
  fun pollEvent(timeoutMs: Long): String? =
    withHandle { TendrilNative.groupPollEvent(it, timeoutMs) }

  /** Throws unless [peerId] currently holds [cap] in the group. */
  fun authorizePeer(peerId: String, cap: String) =
    withHandle { TendrilNative.groupAuthorizePeer(it, peerId, cap) }

  override fun close() {
    lock.read {
      val ptr = handleValue
      if (ptr != 0L) {
        TendrilNative.groupClose(ptr)
      }
    }
    lock.write {
      val ptr = handleValue
      if (ptr != 0L) {
        handleValue = 0L
        TendrilNative.groupFree(ptr)
      }
    }
  }
}

/**
 * Parses a signed `tendril://share` URI (or `#` fragment wrapper) and returns its redacted JSON
 * view without `sk`.
 */
fun parseShareUri(uri: String): String = TendrilNative.parseShareUriJson(uri)

fun groupV2DeriveGenesis(genesisAnchorJson: String): String =
  TendrilNative.groupV2DeriveGenesisJson(genesisAnchorJson)

fun groupV2AssembleManifest(proposalJson: String, sharesJson: String): String =
  TendrilNative.groupV2AssembleManifest(proposalJson, sharesJson)

fun groupV2AssembleGrant(grantUnsignedJson: String, sharesJson: String): String =
  TendrilNative.groupV2AssembleGrant(grantUnsignedJson, sharesJson)

fun groupV2AssembleCrl(crlUnsignedJson: String, sharesJson: String): String =
  TendrilNative.groupV2AssembleCrl(crlUnsignedJson, sharesJson)

class TendrilGroupV2 internal constructor(handle: Long) : Closeable {
  private val lock = ReentrantReadWriteLock()
  private var handleValue: Long = handle

  private inline fun <T> withHandle(fn: (Long) -> T): T =
    lock.read {
      val ptr = handleValue
      check(ptr != 0L) { "TendrilGroupV2 is closed" }
      fn(ptr)
    }

  fun localEndpoint(): String? = withHandle { TendrilNative.groupV2LocalEndpoint(it) }

  fun setMeshRoutesEdges(enabled: Boolean) =
    withHandle { TendrilNative.groupV2SetMeshRoutesEdges(it, enabled) }

  fun verifiedMemberPinsJson(): String =
    withHandle { TendrilNative.groupV2VerifiedMemberPinsJson(it) }

  fun sync(): String = withHandle { TendrilNative.groupV2Sync(it) }

  fun sendTo(peerId: String, data: ByteArray, requiredCap: String? = null) =
    withHandle { TendrilNative.groupV2SendTo(it, peerId, requiredCap, data) }

  fun broadcast(data: ByteArray, requiredCap: String? = null): String =
    withHandle { TendrilNative.groupV2Broadcast(it, requiredCap, data) }

  fun pushQuorumGrant(peerId: String, grantJson: String) =
    withHandle { TendrilNative.groupV2PushQuorumGrant(it, peerId, grantJson) }

  fun pollEvent(timeoutMs: Long): String? =
    withHandle { TendrilNative.groupV2PollEvent(it, timeoutMs) }

  fun authorizePeer(peerId: String, cap: String) =
    withHandle { TendrilNative.groupV2AuthorizePeer(it, peerId, cap) }

  override fun close() {
    lock.read {
      val ptr = handleValue
      if (ptr != 0L) {
        TendrilNative.groupV2Close(ptr)
      }
    }
    lock.write {
      val ptr = handleValue
      if (ptr != 0L) {
        handleValue = 0L
        TendrilNative.groupV2Free(ptr)
      }
    }
  }
}
