import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import dev.tendril.TendrilConnection
import dev.tendril.TendrilConnectionOptions
import dev.tendril.TendrilConnectionState
import dev.tendril.TendrilNetworkMonitor
import dev.tendril.TendrilSession
import dev.tendril.ThreadedRuntime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TendrilConnectionMonitorTest {
  private val manager = ConnectivityManager()
  private val connection =
    TendrilConnection(
      TendrilConnectionOptions(),
      ThreadedRuntime(),
      { TendrilSession(0L) },
      {},
      null,
    )
  private val monitor = TendrilNetworkMonitor(Context(manager), connection)
  private val noNetwork = TendrilConnectionState.Waiting(null, "no_network")

  @Test
  fun anUpdateThatComesAfterStopIsIgnored() {
    val network = Network()
    manager.activeNetwork = network
    monitor.start()
    val callback = manager.callbacks.single()
    callback.onAvailable(network)
    monitor.stop()
    callback.onLost(network)
    connection.resume()
    assertNotEquals(noNetwork, connection.state)
    connection.close()
  }

  @Test
  fun aStartThatFailsHoldsNothingBack() {
    manager.refuses = true
    assertThrows(SecurityException::class.java) { monitor.start() }
    connection.resume()
    assertNotEquals(noNetwork, connection.state)
    connection.close()
  }

  @Test
  fun aStopThatFailsCanBeCalledAgain() {
    monitor.start()
    manager.refuses = true
    assertThrows(SecurityException::class.java) { monitor.stop() }
    manager.refuses = false
    monitor.stop()
    assertTrue(manager.callbacks.isEmpty())
    connection.resume()
    assertNotEquals(noNetwork, connection.state)
    connection.close()
    assertEquals(TendrilConnectionState.Closed, connection.state)
  }
}
