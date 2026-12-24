// Host half: show a pairing URI, confirm the client, grant, then talk.
import dev.tendril.TendrilEndpoint
import kotlin.system.exitProcess
import org.json.JSONObject
import quickstart.WAIT_MS
import quickstart.nextData

fun main() {
  // Flush each line, also when the output is a pipe.
  System.setOut(java.io.PrintStream(System.out, true))
  TendrilEndpoint.create(hostId = "laptop").use { host ->
    val address = host.serveDirect(System.getenv("TENDRIL_LISTEN") ?: "0.0.0.0:7000")
    // Show the URI as a QR code. The client scans or pastes it.
    println("URI: ${JSONObject(host.issuePairingUri()).getString("uri")}")
    // Or the client types the code and this host's address.
    println("ADDRESS: $address")
    println("CODE: ${host.issueCode("lan")}")

    val request = JSONObject(host.pairAccept(WAIT_MS))
    val device = request.getString("device_id")
    val sas = request.getString("sas")
    println("SAS: $sas")
    println("Does the client show the same check string? [y/N]")
    if (readlnOrNull() != "y") exitProcess(1)
    host.confirmPeer(device, sas)
    println("CONFIRMED")

    // grant hand-over: begin
    // Minting a grant does not send it. Send it over a first session, which holds no
    // capability. The client keeps it and reconnects presenting it.
    val grant = host.mintGrant(device, """["notes.sync"]""", ttlSecs = 3600)
    host.acceptSession(WAIT_MS).use { first ->
      check(first.peerId() == device) { "another device connected before the one just paired" }
      first.sendData(grant.toByteArray())
      nextData(first) // returns null when the client closes
    }
    // grant hand-over: end

    host.acceptSession(WAIT_MS).use { session ->
      check(session.authorize("notes.sync")) { "the client presented no valid grant" }
      println("authorize(notes.sync): true")
      println("received: ${nextData(session)?.decodeToString()}")
      session.sendData("hello from the host".toByteArray())
      nextData(session)
    }
  }
}
