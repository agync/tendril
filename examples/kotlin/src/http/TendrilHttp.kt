// OkHttp with HTTP/2 over a paired session, for a host that serves its app over Tendril
// (examples/go/http/host). OkHttp is a dependency of this sample, not of Tendril.
import dev.tendril.TendrilByteStream
import dev.tendril.TendrilEndpoint
import dev.tendril.TendrilSession
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import kotlin.concurrent.thread
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Protocol

/** A client for the app of the paired host. The host name in a URL is not used. */
fun tendrilHttp(client: TendrilEndpoint, hostId: String, address: String? = null): OkHttpClient =
  OkHttpClient.Builder()
    .protocols(listOf(Protocol.H2_PRIOR_KNOWLEDGE))
    .proxy(Proxy.NO_PROXY)
    // A placeholder that no socket ever dials: it spares OkHttp a DNS lookup.
    .dns(Dns { name -> listOf(InetAddress.getByAddress(name, byteArrayOf(127, 0, 0, 1))) })
    .socketFactory(
      object : SocketFactory() {
        override fun createSocket(): Socket = TendrilSocket(client, hostId, address)

        // OkHttp makes an unconnected socket and connects it itself.
        override fun createSocket(host: String, port: Int): Socket = unused()
        override fun createSocket(host: InetAddress, port: Int): Socket = unused()
        override fun createSocket(h: String, p: Int, l: InetAddress, lp: Int): Socket = unused()
        override fun createSocket(h: InetAddress, p: Int, l: InetAddress, lp: Int): Socket = unused()
        private fun unused(): Nothing = throw IOException("unused")
      }
    )
    .build()

/**
 * A [Socket] whose connect opens a new session to the host, and its byte stream. A connect timeout
 * and a cancel end the connect at once: the attempt ends on its own thread and drops its session.
 */
private class TendrilSocket(
  private val client: TendrilEndpoint,
  private val hostId: String,
  private val address: String?,
) : Socket() {
  private var session: TendrilSession? = null
  private var stream: TendrilByteStream? = null
  private var remote: SocketAddress? = null
  private var failure: Exception? = null
  private var readTimeout = 0
  @Volatile private var closed = false
  private val settled = CountDownLatch(1)

  override fun connect(endpoint: SocketAddress) = connect(endpoint, 0)

  override fun connect(endpoint: SocketAddress, timeout: Int) {
    thread(isDaemon = true) { dial() }
    if (timeout == 0) {
      settled.await()
    } else if (!settled.await(timeout.toLong(), TimeUnit.MILLISECONDS)) {
      close()
      throw SocketTimeoutException("no session within $timeout ms")
    }
    synchronized(this) {
      if (closed) throw SocketException("closed")
      // OkHttp handles an IOException and nothing else.
      failure?.let { throw it as? IOException ?: IOException(it) }
      remote = endpoint
    }
  }

  private fun dial() {
    try {
      val opened = client.connectWithOptions(hostId, endpoint = address, stream = true)
      synchronized(this) { session = opened }
      if (closed) return release()
      val bytes = opened.openStream(keepaliveMs = 30_000)
      synchronized(this) {
        stream = bytes
        bytes.soTimeout = readTimeout
        if (closed) release()
      }
    } catch (e: Exception) {
      synchronized(this) { failure = e }
      release()
    } finally {
      settled.countDown()
    }
  }

  private fun open() = stream ?: throw IOException("not connected")

  override fun getInputStream() = open().inputStream
  override fun getOutputStream() = open().outputStream
  override fun shutdownOutput() = open().shutdownOutput()

  override fun setSoTimeout(timeout: Int) {
    readTimeout = timeout
    stream?.soTimeout = timeout
  }

  override fun getSoTimeout() = readTimeout
  override fun getInetAddress(): InetAddress = InetAddress.getLoopbackAddress()
  override fun getRemoteSocketAddress() = remote
  override fun isConnected() = remote != null
  override fun isClosed() = closed

  /** Does not wait: OkHttp closes sockets on threads that must not block. */
  override fun close() {
    closed = true
    release()
    settled.countDown()
  }

  @Synchronized
  private fun release() {
    stream?.abort()
    session?.close()
  }
}
