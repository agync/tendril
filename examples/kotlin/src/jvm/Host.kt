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
    // Grant on the open session: the client keeps the grant and presents it on later connects.
    // Your policy chooses the capabilities by the peer id. Here: the device just paired.
    val policy = mapOf(device to """["notes.sync"]""")
    host.acceptSession(WAIT_MS).use { session ->
      val caps = policy[session.peerId()]
      if (caps != null && !session.authorize("notes.sync")) session.grant(caps, ttlSecs = 3600)
      // grant hand-over: end

      check(session.authorize("notes.sync")) { "this device may not sync notes" }
      println("authorize(notes.sync): true")
      println("received: ${nextData(session)?.decodeToString()}")
      session.sendData("hello from the host".toByteArray())
      nextData(session)
    }
  }
}
