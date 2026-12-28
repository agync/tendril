package dev.tendril

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** A host on loopback that echoes what it gets and can stop and start again on its address. */
private class Host(private val wire: Int, private val streams: Boolean = false) : Closeable {
  private val dir: File = Files.createTempDirectory("tendril-host").toFile()
  private val sessions = CopyOnWriteArrayList<TendrilSession>()
  private val servers = CopyOnWriteArrayList<Thread>()
  private var acceptor: Thread? = null
  @Volatile private var running = false
  lateinit var endpoint: TendrilEndpoint
  var address = "127.0.0.1:0"
    private set

  init {
    open()
  }

  private fun open() {
    endpoint = TendrilEndpoint.create(dir.path, "host", KeystoreStateCipher())
    if (streams) endpoint.configureStreams(acceptStreams = true)
    address = endpoint.serveDirect(address)
  }

  /** Pairs [client] by a typed code, both sides confirmed, and returns the host id. */
  fun pair(client: TendrilEndpoint): String {
    val code = endpoint.issueCode("lan")
    var failure: Throwable? = null
    val accept =
      thread {
        runCatching {
            val asked =
              JSONObject(
                if (wire == 2) endpoint.pairV2Accept(30_000) else endpoint.pairAccept(30_000)
              )
            endpoint.confirmPeer(asked.getString("device_id"), asked.getString("sas"))
          }
          .onFailure { failure = it }
      }
    val paired =
      JSONObject(
        if (wire == 2) client.pairV2Initiate(address, code = code, deviceName = "phone")
        else client.pairInitiate(address, code = code, deviceName = "phone")
      )
    accept.join()
    failure?.let { throw it }
    client.confirmPeer(paired.getString("host_id"), paired.getString("sas"))
    return paired.getString("host_id")
  }

  fun accept() {
    running = true
    acceptor =
      thread {
        while (running) {
          // A timeout, a refused client or a foreign connection: accept the next one.
          val session =
            runCatching {
                if (wire == 2) endpoint.acceptV2(200) else endpoint.acceptSession(200)
              }
              .getOrNull() ?: continue
          sessions.add(session)
          // A host closes a session once it has ended.
          servers.add(thread { session.use { runCatching { serve(it) } } })
        }
      }
  }

  private fun serve(session: TendrilSession) {
    if (session.isStream) {
      session.openStream().use { stream ->
        val buffer = ByteArray(64)
        while (true) {
          val count = stream.inputStream.read(buffer)
          if (count < 0) return
          stream.outputStream.write(buffer, 0, count)
        }
      }
    }
    while (running) {
      val event = JSONObject(session.pollEvent(200))
      if (event.optString("status") == "eof" || event.optString("event") == "closed") return
      if (event.optString("event") == "data") {
        session.sendData(Base64.getUrlDecoder().decode(event.getString("data_b64")))
      }
    }
  }

  /** The sessions accepted since the last start, the newest last. */
  val accepted: List<TendrilSession>
    get() = sessions

  /** Ends the live sessions. */
  fun drop() = sessions.forEach { it.close() }

  fun stop() {
    running = false
    acceptor?.join()
    drop()
    servers.forEach { it.join(10_000) }
    sessions.clear()
    servers.clear()
    endpoint.close()
  }

  fun restart() {
    open()
    accept()
  }

  override fun close() {
    stop()
    dir.deleteRecursively()
  }
}

/** Reads events until the session ends; the refusal it ended with, else null. */
private fun end(session: TendrilSession): Throwable? {
  repeat(50) {
    val json =
      try {
        session.pollEvent(200)
      } catch (e: RuntimeException) {
        return e
      }
    val event = JSONObject(json)
    if (event.optString("event") == "closed") return closedEventRefusal(json)
    if (event.optString("status") == "eof") return null
  }
  fail("the session did not end")
  return null
}

private fun echo(session: TendrilSession) {
  session.sendData("ping".toByteArray())
  repeat(50) {
    val event = JSONObject(session.pollEvent(200))
    if (event.optString("event") == "data") {
      assertEquals("ping", String(Base64.getUrlDecoder().decode(event.getString("data_b64"))))
      return
    }
  }
  fail("no echo")
}

private fun await(what: String, done: () -> Boolean) {
  val until = System.nanoTime() + 30_000_000_000
  while (!done()) {
    if (System.nanoTime() > until) fail(what)
    Thread.sleep(20)
  }
}

class TendrilConnectionHostTest {
  private fun options(host: Host, wire: Int, stream: Boolean = false, skip: Boolean = false) =
    TendrilConnectionOptions(
      wire = wire,
      skipHeldGrant = skip,
      endpoint = host.address,
      stream = stream,
      retryInitialMs = 200,
      retryMaxMs = 1_000,
    )

  @Test fun aRestartAndThenARevokeOnWireV1() = restartThenRevoke(1)

  @Test fun aRestartAndThenARevokeOnWireV2() = restartThenRevoke(2)

  private fun restartThenRevoke(wire: Int) {
    Host(wire).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        val states = CopyOnWriteArrayList<TendrilConnectionState>()
        TendrilConnection(client, hostId, options(host, wire)) { states.add(it) }
          .use { connection ->
            connection.resume()
            val first = connection.session()
            echo(first)

            host.stop()
            connection.lost(first, end(first))
            await("no retry while the host is down") {
              states.count { it is TendrilConnectionState.Connecting } >= 3
            }
            host.restart()
            await("the session did not come back") {
              connection.state == TendrilConnectionState.Connected
            }
            var session = connection.session()
            assertNotSame(first, session)
            echo(session)

            host.endpoint.revokePeer(JSONObject(client.infoJson()).getString("device_id"))
            // The revoke ends the session at its next poll. The host drops it as well.
            host.drop()
            // The application's loop: a session that ended goes to lost() with its refusal. A v1
            // connect still succeeds, and the refusal comes on the session.
            repeat(5) {
              if (connection.state is TendrilConnectionState.GaveUp) return@repeat
              connection.lost(session, end(session))
              runCatching { connection.session(10_000) }.onSuccess { session = it }
            }
            assertEquals(
              TendrilConnectionState.GaveUp(
                "refused_revoked",
                TendrilRefusedException.Reason.REVOKED,
              ),
              connection.state,
            )
            val attempts = states.count { it is TendrilConnectionState.Connecting }
            assertThrows(TendrilRefusedException::class.java) { connection.session() }
            Thread.sleep(1_500)
            assertEquals(attempts, states.count { it is TendrilConnectionState.Connecting })
          }
      }
    }
  }

  @Test
  fun aStreamSessionComesBackAfterARestart() {
    Host(1, streams = true).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        TendrilConnection(client, hostId, options(host, 1, stream = true)).use { connection ->
          connection.resume()
          val first = connection.session()
          val stream = first.openStream()
          fun echo(on: TendrilByteStream) {
            on.outputStream.write("ping".toByteArray())
            val got = ByteArray(4)
            var count = 0
            while (count < 4) count += on.inputStream.read(got, count, 4 - count)
            assertEquals("ping", String(got))
          }
          echo(stream)

          host.stop()
          val error =
            try {
              stream.inputStream.read()
              null
            } catch (e: IOException) {
              e
            }
          stream.abort()
          connection.lost(first, error)
          host.restart()
          await("the session did not come back") {
            connection.state == TendrilConnectionState.Connected
          }
          val second = connection.session()
          assertNotSame(first, second)
          second.openStream().use { echo(it) }
        }
      }
    }
  }

  @Test
  fun aStreamAtAHostWithoutStreamsAndAnUnknownHostAreFinal() {
    Host(1).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        fun gaveUp(target: String, stream: Boolean, code: String) {
          TendrilConnection(client, target, options(host, 1, stream)).use { connection ->
            assertTrue(runCatching { connection.session() }.isFailure)
            assertEquals(TendrilConnectionState.GaveUp(code, null), connection.state)
          }
        }
        gaveUp(hostId, stream = true, code = "stream_unsupported")
        gaveUp("nobody", stream = false, code = "peer_not_found")
        client.revokePeer(hostId)
        gaveUp(hostId, stream = false, code = "peer_revoked")
        val closed = TendrilEndpoint.create()
        closed.close()
        TendrilConnection(closed, hostId, options(host, 1)).use { connection ->
          assertTrue(runCatching { connection.session() }.isFailure)
          assertEquals(TendrilConnectionState.GaveUp("endpoint_closed", null), connection.state)
        }
      }
    }
  }

  @Test
  fun aMistakeOfThisDeviceIsFinal() {
    Host(1).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        fun gaveUp(options: TendrilConnectionOptions, code: String) {
          TendrilConnection(client, hostId, options).use { connection ->
            assertTrue(runCatching { connection.session() }.isFailure)
            assertEquals(TendrilConnectionState.GaveUp(code, null), connection.state)
          }
        }
        gaveUp(TendrilConnectionOptions(endpoint = "not an endpoint"), "invalid_pairing_uri")
        gaveUp(
          TendrilConnectionOptions(endpoint = host.address, grantJson = """{"no":"grant"}"""),
          "invalid_argument",
        )
        // Paired over Wire v1: there is no secret for Wire v2.
        gaveUp(TendrilConnectionOptions(wire = 2, endpoint = host.address), "incomplete_pin")
      }
    }
  }

  @Test
  fun aHostPairedOverWireV2NeedsWire2() {
    Host(2).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        TendrilConnection(client, hostId, options(host, 1)).use { connection ->
          assertTrue(runCatching { connection.session() }.isFailure)
          assertEquals(TendrilConnectionState.GaveUp("version_downgrade", null), connection.state)
        }
      }
    }
  }

  @Test
  fun skipHeldGrantReachesTheConnect() {
    Host(1).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        host.accept()
        fun connect(skip: Boolean, use: (TendrilSession, TendrilSession) -> Unit) {
          val before = host.accepted.size
          TendrilConnection(client, hostId, options(host, 1, skip = skip)).use { connection ->
            val mine = connection.session()
            await("the host did not accept") { host.accepted.size > before }
            // An echo: the host has read what the connect sent.
            echo(mine)
            use(mine, host.accepted.last())
          }
        }
        connect(skip = false) { mine, theirs ->
          theirs.grant("""["notes.sync"]""")
          await("no grant came") {
            JSONObject(mine.pollEvent(200)).optString("event") == "grant_updated"
          }
        }
        connect(skip = false) { _, theirs -> assertTrue(theirs.authorize("notes.sync")) }
        connect(skip = true) { _, theirs -> assertFalse(theirs.authorize("notes.sync")) }
      }
    }
  }

  @Test
  fun aBadAnswerFromTheNetworkIsRetried() {
    Host(1).use { host ->
      TendrilEndpoint.create().use { client ->
        val hostId = host.pair(client)
        // Whoever answers on this address sends bytes that are no handshake.
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { server ->
          val answers =
            thread {
              while (!server.isClosed) {
                runCatching {
                  server.accept().use {
                    it.getOutputStream().write(ByteArray(64) { 0x7f })
                    it.getOutputStream().flush()
                    Thread.sleep(200)
                  }
                }
              }
            }
          val address = "127.0.0.1:${server.localPort}"
          TendrilConnection(client, hostId, TendrilConnectionOptions(endpoint = address)).use {
            connection ->
            connection.resume()
            await("no failed attempt") { connection.state is TendrilConnectionState.Waiting }
            val code = (connection.state as TendrilConnectionState.Waiting).code
            assertNotEquals("connect_failed", code)
          }
          server.close()
          answers.join()
        }
      }
    }
  }
}
