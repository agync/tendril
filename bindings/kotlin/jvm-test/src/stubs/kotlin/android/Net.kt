// What TendrilNetworkMonitor uses of android.net, with a switch that makes the calls throw.
package android.net

class Network

class ConnectivityManager {
  open class NetworkCallback {
    open fun onAvailable(network: Network) {}

    open fun onLost(network: Network) {}
  }

  var activeNetwork: Network? = null
  var refuses = false
  val callbacks = mutableListOf<NetworkCallback>()

  fun registerDefaultNetworkCallback(callback: NetworkCallback) {
    if (refuses) throw SecurityException("refused")
    callbacks.add(callback)
  }

  fun unregisterNetworkCallback(callback: NetworkCallback) {
    if (refuses) throw SecurityException("refused")
    callbacks.remove(callback)
  }
}
