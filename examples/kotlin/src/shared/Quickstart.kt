// The client half. The JVM client and the Android app both run this file.
package quickstart

import dev.tendril.TendrilEndpoint
import dev.tendril.TendrilSession
import java.util.Base64
import org.json.JSONObject

const val WAIT_MS = 300_000L

/** The next message of a session, or null once the session has ended. */
fun nextData(session: TendrilSession): ByteArray? {
  while (true) {
    val event = JSONObject(session.pollEvent(WAIT_MS))
    // Only the end of the session and a timeout carry `status` here.
    val status = event.optString("status")
    if (status == "eof" || event.optString("event") == "closed") return null
    check(status != "would_block") { "no message" }
    if (event.optString("event") == "data") {
      return Base64.getUrlDecoder().decode(event.getString("data_b64"))
    }
  }
}

/** The outcome of pairing. [address] is null after a URI, which stores the host's routes. */
data class Paired(val hostId: String, val sas: String, val address: String?)

/** Pairs from a scanned or pasted URI. The host is already confirmed on this side. */
fun pairByUri(client: TendrilEndpoint, uri: String): Paired {
  val paired = JSONObject(client.pairUri(uri))
  return Paired(paired.getString("host_id"), paired.getString("sas"), address = null)
}

/** Pairs from a typed code. The address comes from the host too. */
fun pairByCode(client: TendrilEndpoint, address: String, code: String): Paired {
  val paired = JSONObject(client.pairInitiate(address, code = code, deviceName = "phone"))
  return Paired(paired.getString("host_id"), paired.getString("sas"), address)
}

/** Call once the host has confirmed and both check strings match. Returns the host's reply. */
fun talk(client: TendrilEndpoint, paired: Paired): String {
  // After a typed code this side confirms too, with hostId, not the device id.
  if (paired.address != null) client.confirmPeer(paired.hostId, paired.sas)

  // grant hand-over: begin
  val grant =
    client.connect(endpoint = paired.address, targetHostId = paired.hostId).use { first ->
      val received = checkNotNull(nextData(first)) { "no grant" }.decodeToString()
      first.closeSession()
      received
    }
  // grant hand-over: end

  client
    .connect(endpoint = paired.address, targetHostId = paired.hostId, grantJson = grant)
    .use { session ->
      session.sendData("hello from the client".toByteArray())
      val reply = checkNotNull(nextData(session)) { "no reply" }.decodeToString()
      session.closeSession()
      return reply
    }
}
