package dev.tendril

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network

/**
 * Optional: reports the default network of the device to a [TendrilConnection] between [start] and
 * [stop]. The app declares `android.permission.ACCESS_NETWORK_STATE`; the library does not.
 */
@SuppressLint("MissingPermission") // the app declares it
class TendrilNetworkMonitor(context: Context, private val connection: TendrilConnection) {
  private val manager =
    context.applicationContext.getSystemService(ConnectivityManager::class.java)
  private var callback: ConnectivityManager.NetworkCallback? = null

  @Synchronized
  fun start() {
    if (callback != null) return
    val registered =
      object : ConnectivityManager.NetworkCallback() {
        private var current: Network? = null

        // A change of capabilities or of the signal is not another network.
        override fun onAvailable(network: Network) =
          report(this) {
            current = network
            connection.networkChanged(true, network)
          }

        override fun onLost(network: Network) =
          report(this) {
            if (network == current) {
              current = null
              connection.networkChanged(false)
            }
          }
      }
    // Without a default network the callback stays silent.
    val none = manager.activeNetwork == null
    manager.registerDefaultNetworkCallback(registered)
    callback = registered
    if (none) connection.networkChanged(false)
  }

  /** An update can still come after [stop]. */
  @Synchronized
  private fun report(from: ConnectivityManager.NetworkCallback, change: () -> Unit) {
    if (callback === from) change()
  }

  @Synchronized
  fun stop() {
    val registered = callback ?: return
    manager.unregisterNetworkCallback(registered)
    callback = null
    // Nothing reports the network any more, so do not hold the connection back.
    connection.networkChanged(true)
  }
}
