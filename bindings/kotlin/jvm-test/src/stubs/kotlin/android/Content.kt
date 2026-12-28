// What TendrilNetworkMonitor reads of a Context.
package android.content

class Context(private val service: Any) {
  val applicationContext: Context
    get() = this

  fun <T> getSystemService(type: Class<T>): T = type.cast(service)
}
