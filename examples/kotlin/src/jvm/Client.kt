// Client half: `client URI`, or `client ADDRESS CODE` for a typed code.
import dev.tendril.TendrilEndpoint
import kotlin.system.exitProcess
import quickstart.pairByCode
import quickstart.pairByUri
import quickstart.talk

fun main(args: Array<String>) {
  // Flush each line, also when the output is a pipe.
  System.setOut(java.io.PrintStream(System.out, true))
  TendrilEndpoint.create(hostId = "phone").use { client ->
    val paired =
      if (args.size == 1) pairByUri(client, args[0]) else pairByCode(client, args[0], args[1])
    println("SAS: ${paired.sas}")
    println("Host confirmed, and both check strings match? [y/N]")
    if (readlnOrNull() != "y") exitProcess(1)
    println("received: ${talk(client, paired)}")
  }
}
