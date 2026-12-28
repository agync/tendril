// The test of TendrilHttp.kt against the Go host fixture (examples/go/http/fixture).
import dev.tendril.TendrilEndpoint
import dev.tendril.TendrilStreamException
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.random.Random
import kotlin.system.exitProcess
import okhttp3.Call
import okhttp3.Callback
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONObject

private class World(fixture: String, vararg flags: String) : AutoCloseable {
  private val state = kotlin.io.path.createTempDirectory("tendril-http-").toFile()
  private val host =
    ProcessBuilder(fixture, *flags)
      .apply { environment()["TENDRIL_STATE"] = File(state, "host").path }
      .redirectError(ProcessBuilder.Redirect.DISCARD)
      .start()
  private val lines: BufferedReader = host.inputStream.bufferedReader()
  val device = TendrilEndpoint.create(hostId = "phone")
  val client: OkHttpClient
  val hostId: String

  init {
    val address = expect("ADDRESS:")
    val uri = expect("URI:")
    hostId = JSONObject(device.pairUri(uri)).getString("host_id")
    expect("PEER:")
    client = tendrilHttp(device, hostId, address)
  }

  private fun expect(marker: String): String {
    while (true) {
      val line = checkNotNull(lines.readLine()) { "the host ended before $marker" }
      if (line.startsWith(marker)) return line.removePrefix(marker).trim()
    }
  }

  fun revoke() {
    host.outputStream.write("revoke\n".toByteArray())
    host.outputStream.flush()
    expect("REVOKED")
  }

  fun get(path: String): Call = client.newCall(Request.Builder().url("http://app$path").build())

  override fun close() {
    client.connectionPool.evictAll()
    device.close()
    host.destroy()
    state.deleteRecursively()
  }
}

private fun digest(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data).toList()

/** Reads [bytes] of a response that does not end. */
private fun Response.skip(bytes: Long) = body.source().skip(bytes)

private fun together(world: World) {
  // One call first: OkHttp dials once for each call that finds no connection.
  world.get("/whoami").execute().use { check(it.code == 200) }
  world.client.dispatcher.maxRequestsPerHost = 20
  val done = CountDownLatch(20)
  val good = AtomicInteger()
  repeat(20) {
    world.get("/together?n=20").enqueue(
      object : Callback {
        override fun onFailure(call: Call, e: IOException) = done.countDown()

        override fun onResponse(call: Call, response: Response) {
          response.use { if (it.body.string() == "together") good.incrementAndGet() }
          done.countDown()
        }
      }
    )
  }
  check(done.await(30, TimeUnit.SECONDS) && good.get() == 20) { "${good.get()} of 20" }
  check(world.client.connectionPool.connectionCount() == 1) { "more than one session" }
}

private fun bodies(world: World) {
  val sent = Random.nextBytes(5 shl 20)
  val request = Request.Builder().url("http://app/echo").post(sent.toRequestBody()).build()
  world.client.newCall(request).execute().use {
    val got = it.body.bytes()
    check(got.size == sent.size && digest(got) == digest(sent)) { "echo: ${got.size} bytes" }
  }
}

private fun cancelOne(world: World) {
  val cancelled = world.get("/endless")
  cancelled.execute().use { first ->
    world.get("/endless").execute().use { other ->
      first.skip(256 shl 10)
      cancelled.cancel()
      check(runCatching { first.body.source().skip(Long.MAX_VALUE) }.exceptionOrNull() is IOException)
      // More than any buffer on the way holds: these bytes are sent after the cancel.
      other.skip(4L shl 20)
    }
  }
  world.get("/whoami").execute().use { check(it.code == 200) }
}

/** A connect to an address that never answers ends with the connect timeout, or a cancel. */
private fun unanswered(world: World) {
  ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { silent ->
    val client = tendrilHttp(world.device, world.hostId, "127.0.0.1:${silent.localPort}")
    val request = Request.Builder().url("http://app/whoami").build()
    fun millis(call: Call): Long {
      val start = System.nanoTime()
      check(runCatching { call.execute().close() }.exceptionOrNull() is IOException)
      return (System.nanoTime() - start) / 1_000_000
    }
    val short = client.newBuilder().connectTimeout(1, TimeUnit.SECONDS).build()
    val timedOut = millis(short.newCall(request))
    check(timedOut < 5_000) { "a connect timeout of 1 s took $timedOut ms" }
    val call = client.newCall(request)
    thread {
      Thread.sleep(500)
      call.cancel()
    }
    val cancelled = millis(call)
    check(cancelled < 5_000) { "a cancel after 0.5 s took $cancelled ms" }
  }
}

private fun refused(world: World) {
  val failure = runCatching { world.get("/whoami").execute().close() }.exceptionOrNull()
  check((failure as? TendrilStreamException)?.code == "stream_denied") { "got $failure" }
}

private fun revoked(world: World) {
  world.get("/endless").execute().use {
    it.skip(256 shl 10)
    world.revoke()
    // A clean end would return here: a cut body must throw.
    val end = runCatching { it.body.source().readAll(okio.blackholeSink()) }
    check(end.exceptionOrNull() is IOException) { "the download looks complete: $end" }
  }
  check(runCatching { world.get("/whoami").execute().close() }.exceptionOrNull() is IOException)
}

fun main(args: Array<String>) {
  val fixture = args.single()
  World(fixture).use {
    together(it)
    bodies(it)
    cancelOne(it)
    unanswered(it)
  }
  World(fixture, "-deny").use(::refused)
  World(fixture).use(::revoked)
  println("http check: ok")
  exitProcess(0)
}
