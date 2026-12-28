package dev.tendril

import java.io.Closeable
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/** The least time between the starts of two attempts, whatever the application calls. */
private const val MIN_GAP_MS = 1_000L

/**
 * What a [TendrilConnection] connects with (see [TendrilEndpoint.connectWithOptions]) and how it
 * retries: [retryInitialMs], doubled up to [retryMaxMs] and multiplied by a random 0.5 to 1.0,
 * and never less than a second from one start to the next. `stream_busy` starts at
 * [busyRetryInitialMs]. The attempt count starts again once a session has lasted [stableAfterMs].
 *
 * Set [skipHeldGrant] when the host drops each session right after the connect because of the
 * grant kept from it, as a 0.5 host does once it has revoked that grant.
 */
class TendrilConnectionOptions(
  val wire: Int? = null,
  val grantJson: String? = null,
  val skipHeldGrant: Boolean = false,
  val routePolicy: RoutePolicy? = null,
  val relayHost: String? = null,
  val endpoint: String? = null,
  val stream: Boolean = false,
  val idleTimeoutMs: Long? = null,
  val retryInitialMs: Long = 1_000,
  val retryMaxMs: Long = 60_000,
  val busyRetryInitialMs: Long = 5_000,
  val stableAfterMs: Long = 30_000,
) {
  init {
    require(wire == null || wire == 1 || wire == 2) { "wire must be 1 or 2" }
    require(idleTimeoutMs == null || idleTimeoutMs >= 1) { "idleTimeoutMs must be at least 1" }
    require(retryInitialMs >= 1 && busyRetryInitialMs >= 1) { "a retry time must be at least 1" }
    require(retryMaxMs >= retryInitialMs) { "retryMaxMs must not be below retryInitialMs" }
    require(stableAfterMs >= 0) { "stableAfterMs must not be negative" }
    grantOption(grantJson)
  }
}

/** The state of a [TendrilConnection], for the UI. */
sealed class TendrilConnectionState {
  /** No session, and none is being made. */
  data object Idle : TendrilConnectionState()

  data class Connecting(val attempt: Int) : TendrilConnectionState()

  /** There is a session. A dead path shows only once the application reports it. */
  data object Connected : TendrilConnectionState()

  /**
   * The next attempt comes in [retryInMs], or when the network is back if [retryInMs] is null.
   * [code] is why: the stable code of the failure, else `connect_failed`, `session_lost` or
   * `no_network`.
   */
  data class Waiting(val retryInMs: Long?, val code: String) : TendrilConnectionState()

  /** No more attempts until [TendrilConnection.retry]. [refusal] is set for a refusal. */
  data class GaveUp(val code: String, val refusal: TendrilRefusedException.Reason?) :
    TendrilConnectionState()

  data object Closed : TendrilConnectionState()
}

/** Why an attempt or a session ended, and whether another attempt can help. */
internal data class ConnectionFailure(
  val code: String,
  val refusal: TendrilRefusedException.Reason?,
  val giveUp: Boolean,
)

private val GIVE_UP_CODES =
  setOf(
    "endpoint_closed",
    "incomplete_pin",
    "invalid_argument",
    "invalid_pairing_uri",
    "peer_not_found",
    "peer_revoked",
    "stream_already_open",
    "stream_denied",
    "stream_invalid_config",
    "stream_not_negotiated",
    "stream_protocol",
    "stream_session",
    "stream_unsupported",
    "version_downgrade",
  )

/**
 * Gives up only for a mistake this device made itself, or the authenticated answer of the host.
 * What someone on the path can cause is retried, so one bad answer does not stop the connection.
 *
 * | code | where the C ABI produces it | then |
 * |---|---|---|
 * | `endpoint_closed` (the binding) | before the dial | give up |
 * | `invalid_argument`: options or a grant it cannot read (no code) | before the dial | give up |
 * | `invalid_pairing_uri`: a bad endpoint string or relay key | this device's endpoint string | give up |
 * | `peer_not_found`, `peer_revoked`, `incomplete_pin` | this device's roster | give up |
 * | `version_downgrade`: Wire v1 asked of a host pinned to v2 | this device's roster | give up |
 * | `peer_pending` | this device's roster, until a confirmation | retry |
 * | `refused*`, the final `stream_*` codes | the authenticated host | give up |
 * | `noise`, `invalid_signature`, `protocol_violation`, `protocol`, `io`, any other | after the dial, or either side of it | retry |
 */
internal fun classifyFailure(error: Throwable?, fallback: String): ConnectionFailure {
  val code =
    when (error) {
      is TendrilRefusedException -> error.code
      is TendrilCodedException -> error.code
      is TendrilStreamStateException -> error.code
      is TendrilStreamException -> error.code
      is TendrilGrantException -> error.code
      else -> fallback
    }
  // A stream call reports a refusal by its code alone.
  val refusal =
    when (code) {
      "refused_revoked" -> TendrilRefusedException.Reason.REVOKED
      "refused_pending" -> TendrilRefusedException.Reason.PENDING
      "refused" -> TendrilRefusedException.Reason.OTHER
      else -> null
    }
  return ConnectionFailure(code, refusal, refusal != null || code in GIVE_UP_CODES)
}

/**
 * The fallback of [classifyFailure] for a failed connect, where an error without a code can be
 * about the options. From a call on a session the same error is the application's own.
 */
private fun connectFallback(error: Throwable): String =
  if (
    error is IllegalArgumentException ||
      error.message?.contains(": invalid options_json: ") == true
  )
    "invalid_argument"
  else "connect_failed"

/** The clock, the random source and the threads of a connection. */
internal interface ConnectionRuntime {
  fun nowMs(): Long

  /** From 0 up to 1. */
  fun random(): Double

  /** Runs [task] on the thread that connects. */
  fun connectThread(task: () -> Unit)

  /** Runs [task] after [delayMs]; the result cancels it. */
  fun after(delayMs: Long, task: () -> Unit): () -> Unit

  /** Runs [task] on the thread of the listener, in the order of the calls. */
  fun deliver(task: () -> Unit)

  fun shutdown()
}

internal class ThreadedRuntime : ConnectionRuntime {
  private fun daemon(name: String) = ThreadFactory { Thread(it, name).apply { isDaemon = true } }

  private val start = System.nanoTime()
  private val connects =
    ScheduledThreadPoolExecutor(1, daemon("tendril-connect")).apply {
      removeOnCancelPolicy = true
      executeExistingDelayedTasksAfterShutdownPolicy = false
    }
  private val states = Executors.newSingleThreadExecutor(daemon("tendril-state"))

  override fun nowMs(): Long = (System.nanoTime() - start) / 1_000_000

  override fun random(): Double = Math.random()

  override fun connectThread(task: () -> Unit) = connects.execute(task)

  override fun after(delayMs: Long, task: () -> Unit): () -> Unit {
    val future = connects.schedule(Runnable { task() }, delayMs, TimeUnit.MILLISECONDS)
    return { future.cancel(false) }
  }

  override fun deliver(task: () -> Unit) = states.execute(task)

  override fun shutdown() {
    connects.shutdown()
    states.shutdown()
  }
}

/**
 * Keeps a session to one host: it connects again on use, after a loss the application reports,
 * on a network change and on resume. It never resumes an old session and never repeats the
 * application's work: every session is a new one.
 *
 * Two attempts never start less than a second apart, whatever is called.
 *
 * The session belongs to the connection: do not close it, report a failed call with [lost]. The
 * [endpoint][TendrilEndpoint] stays the application's: close the connection before it. Every method
 * may be called from any thread, also from the listener.
 *
 * A suspended app has no connection: call [pause] when it goes away and [resume] when it is back.
 * A [resume] without a [pause] before it changes nothing.
 *
 * ```
 * val connection = TendrilConnection(endpoint, hostId) { state -> show(state) }
 * connection.resume()
 * val session = connection.session()
 * ```
 */
class TendrilConnection
internal constructor(
  private val options: TendrilConnectionOptions,
  private val runtime: ConnectionRuntime,
  private val connect: () -> TendrilSession,
  private val release: (TendrilSession) -> Unit,
  private val listener: ((TendrilConnectionState) -> Unit)?,
) : Closeable {
  /** [listener] gets each new state in order, on a background thread of this connection. */
  constructor(
    endpoint: TendrilEndpoint,
    targetHostId: String,
    options: TendrilConnectionOptions = TendrilConnectionOptions(),
    listener: ((TendrilConnectionState) -> Unit)? = null,
  ) : this(
    options,
    ThreadedRuntime(),
    {
      endpoint.connectWithOptions(
        targetHostId,
        wire = options.wire,
        grantJson = options.grantJson,
        skipHeldGrant = options.skipHeldGrant,
        endpoint = options.endpoint,
        routePolicy = options.routePolicy,
        relayHost = options.relayHost,
        idleTimeoutMs = options.idleTimeoutMs,
        stream = options.stream,
      )
    },
    { it.close() },
    listener,
  )

  /** The outcome of the next attempt, which the callers of [session] share. */
  private class Pending {
    var waiters = 0
    var done = false
    var session: TendrilSession? = null
    var error: Throwable? = null
  }

  // Everything below is guarded by lock. No call into the binding or the application holds it.
  private val lock = ReentrantLock()
  private val changed = lock.newCondition()
  private var current: TendrilConnectionState = TendrilConnectionState.Idle
  private var live: TendrilSession? = null
  private var pending: Pending? = null
  private var gaveUp: TendrilConnectionState.GaveUp? = null
  private var gaveUpError: Throwable? = null
  private var wanted = false
  private var once = false
  private var connecting = false
  private var discard = false
  private var closed = false
  private var available = true
  private var network: Any? = null
  private var otherNetworks = 0
  private var freshStarts = 0
  private var closingPauses = 0
  private var failures = 0
  /** The number of the attempt that runs. */
  private var running = 0
  private var lastCode = "connect_failed"
  private var connectedAt = 0L
  private var attemptAt: Long? = null
  private var notBefore = 0L
  /** How far [session] may cut the wait for a retry. */
  private var soonest = 0L
  private var timer: (() -> Unit)? = null
  private var timerId = 0
  private var timerAt = 0L
  private var waitMs = 0L

  val state: TendrilConnectionState
    get() = lock.withLock { current }

  /** The live session, or null. It never connects and leaves a wait for a retry alone. */
  val liveSession: TendrilSession?
    get() = lock.withLock { live }

  internal val waiting: Int
    get() = lock.withLock { pending?.waiters ?: 0 }

  /**
   * The live session, else connects and waits for it. Callers at the same time share one connect.
   * After [timeoutMs] this throws a [TimeoutException] and the attempt goes on. A wait for a retry
   * is cut short: after n failures in a row to n seconds at the earliest, at most 10, times a
   * random 0.5 to 1.0 and never under one.
   *
   * Throws what the connect threw, and after [TendrilConnectionState.GaveUp] that error again
   * without a connect. Blocks, so call it off the main thread. It is for an action of the user: a
   * worker waits for [TendrilConnectionState.Connected].
   */
  @Throws(TimeoutException::class, InterruptedException::class)
  @JvmOverloads
  fun session(timeoutMs: Long = 30_000): TendrilSession {
    require(timeoutMs >= 0) { "timeoutMs must not be negative" }
    var left = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
    lock.withLock {
      val pausesBefore = closingPauses
      // A session can end before its caller wakes: then the wait goes on.
      while (true) {
        check(!closed) { "TendrilConnection is closed" }
        check(closingPauses == pausesBefore) { "TendrilConnection was paused" }
        live?.let { return it }
        gaveUpError?.let { throw it }
        discard = false
        val wait = pending ?: Pending().also { pending = it }
        wait.waiters++
        try {
          notBefore = min(notBefore, soonest)
          settle()
          while (!wait.done) {
            if (left <= 0) throw TimeoutException("no session within $timeoutMs ms")
            left = changed.awaitNanos(left)
          }
        } finally {
          if (!wait.done) {
            wait.waiters--
            settle()
          }
        }
        wait.error?.let { throw it }
      }
    }
  }

  /**
   * The app is in front or in use: keep a session, and connect again by itself after a loss. It
   * changes nothing on a connection that is resumed already, so [pause] when the app goes away.
   */
  fun resume() {
    lock.withLock {
      if (closed) return
      // Again while resumed changes nothing: the wait and its count stay.
      if (!wanted) startAfresh()
      wanted = true
      discard = false
      settle()
    }
  }

  /**
   * Connect no more by itself. The live session stays until it breaks, or ends now with
   * [closeSession], which also drops a connect that is running.
   */
  @JvmOverloads
  fun pause(closeSession: Boolean = false) {
    var old: TendrilSession? = null
    lock.withLock {
      if (closed) return
      wanted = false
      once = false
      if (closeSession) {
        old = takeLive()
        closingPauses++
        discard = connecting
        finish(null, IllegalStateException("TendrilConnection was paused"))
      }
      settle()
    }
    old?.let(release)
  }

  /**
   * Reports the default network. Without one there are no attempts. With one again, or with
   * another one, an attempt starts at once. Another [network] than the last one (compared with
   * `equals`) also ends the live session, which is on a dead path. [TendrilNetworkMonitor] calls
   * this on Android.
   */
  @JvmOverloads
  fun networkChanged(available: Boolean, network: Any? = null) {
    var dead: TendrilSession? = null
    lock.withLock {
      if (closed) return
      val back = available && !this.available
      this.available = available
      if (available) {
        val other = network != null && this.network != null && network != this.network
        // A report without a network forgets the last one, unless a session or a connect is on it.
        if (network != null || (live == null && !connecting)) this.network = network
        if (other) {
          otherNetworks++
          dead = takeLive()
        }
        if (back || other) startAfresh()
      }
      settle()
    }
    dead?.let(release)
  }

  /**
   * A call on [session] failed with [error], or the session ended (null). Ignored unless it is the
   * current session. Closes it and decides by the code whether to connect again. Pass a refusal
   * from a `closed` event with [closedEventRefusal].
   */
  @JvmOverloads
  fun lost(session: TendrilSession, error: Throwable? = null) {
    lock.withLock {
      if (live !== session) return
      takeLive()
      val failure = classifyFailure(error, "session_lost")
      failed(failure, error ?: IllegalStateException("the session ended: ${failure.code}"))
      settle()
    }
    release(session)
  }

  /**
   * The user tries again after [TendrilConnectionState.GaveUp]. A paused connection makes one
   * attempt: resume it to keep trying.
   */
  fun retry() {
    lock.withLock {
      if (closed) return
      gaveUp = null
      gaveUpError = null
      discard = false
      failures = 0
      once = live == null && !connecting
      notBefore = runtime.nowMs()
      settle()
    }
  }

  /**
   * Ends everything and closes the session. It does not wait for a running connect, whose session
   * is closed when it arrives; [TendrilEndpoint.close] does wait for it.
   */
  override fun close() {
    var old: TendrilSession? = null
    lock.withLock {
      if (closed) return
      closed = true
      old = live
      live = null
      finish(null, IllegalStateException("TendrilConnection is closed"))
      settle()
      runtime.shutdown()
    }
    old?.let(release)
  }

  /** Takes the live session out, for the caller to release. */
  private fun takeLive(): TendrilSession? {
    val old = live ?: return null
    live = null
    if (runtime.nowMs() - connectedAt >= options.stableAfterMs) failures = 0
    lastCode = "session_lost"
    return old
  }

  /** After a resume or a change of the network: at once, and the count starts again. */
  private fun startAfresh() {
    failures = 0
    freshStarts++
    notBefore = runtime.nowMs()
  }

  private fun needed() = wanted || once || (pending?.waiters ?: 0) > 0

  /** After every change: starts or schedules the attempt that is due, then publishes. */
  private fun settle() {
    val due = !closed && needed() && available && !connecting && live == null && gaveUp == null
    // The one place that plans a start.
    val start = attemptAt?.let { max(notBefore, it + MIN_GAP_MS) } ?: notBefore
    val wait = start - runtime.nowMs()
    if (!due || wait <= 0) {
      cancelTimer()
      if (due) {
        once = false
        connecting = true
        running = failures + 1
        val network = otherNetworks
        val fresh = freshStarts
        runtime.connectThread { attempt(network, fresh) }
      }
    } else if (timer == null || timerAt != start) {
      cancelTimer()
      timerAt = start
      waitMs = wait
      val id = timerId
      timer = runtime.after(wait) { onTimer(id) }
    }
    publish()
  }

  private fun cancelTimer() {
    timer?.invoke()
    timer = null
    timerId++
  }

  private fun onTimer(id: Int) {
    lock.withLock {
      if (id != timerId) return
      timer = null
      notBefore = runtime.nowMs()
      settle()
    }
  }

  private fun attempt(networkAtStart: Int, freshAtStart: Int) {
    lock.withLock {
      if (closed) return
      // Taken here: the thread that connects can be late.
      attemptAt = runtime.nowMs()
    }
    val result = runCatching(connect)
    val made = result.getOrNull()
    val error = result.exceptionOrNull()
    var unwanted: TendrilSession? = null
    lock.withLock {
      connecting = false
      if (closed) {
        unwanted = made
      } else if (made != null) {
        if (discard || otherNetworks != networkAtStart) {
          unwanted = made
          lastCode = "session_lost"
          notBefore = runtime.nowMs()
        } else {
          live = made
          connectedAt = runtime.nowMs()
          finish(made, null)
        }
      } else {
        // A network that left or changed, or a resume: the waiting callers get the next attempt.
        val changedUnder = !available || freshStarts != freshAtStart
        failed(classifyFailure(error, connectFallback(error!!)), error, changedUnder)
        if (freshStarts != freshAtStart) {
          failures = 0
          notBefore = runtime.nowMs()
        }
      }
      discard = false
      settle()
    }
    unwanted?.let(release)
  }

  private fun failed(failure: ConnectionFailure, error: Throwable, keepWaiters: Boolean = false) {
    failures++
    lastCode = failure.code
    if (failure.giveUp || !keepWaiters) finish(null, error)
    if (failure.giveUp) {
      gaveUp = TendrilConnectionState.GaveUp(failure.code, failure.refusal)
      gaveUpError = error
    } else {
      val first =
        if (failure.code == "stream_busy") options.busyRetryInitialMs else options.retryInitialMs
      val full = min(options.retryMaxMs.toDouble(), first * 2.0.pow(failures - 1))
      val now = runtime.nowMs()
      notBefore = now + jittered(full)
      soonest = now + max(MIN_GAP_MS, jittered(1_000.0 * min(failures, 10)))
    }
  }

  private fun jittered(ms: Double): Long = (ms * (0.5 + runtime.random() / 2)).toLong()

  private fun finish(session: TendrilSession?, error: Throwable?) {
    val wait = pending ?: return
    pending = null
    wait.session = session
    wait.error = error
    wait.done = true
    changed.signalAll()
  }

  private fun publish() {
    val next =
      when {
        closed -> TendrilConnectionState.Closed
        live != null -> TendrilConnectionState.Connected
        connecting -> TendrilConnectionState.Connecting(running)
        gaveUp != null -> gaveUp!!
        !needed() -> TendrilConnectionState.Idle
        !available -> TendrilConnectionState.Waiting(null, "no_network")
        else -> TendrilConnectionState.Waiting(waitMs, lastCode)
      }
    if (next == current) return
    current = next
    listener?.let { runtime.deliver { it(next) } }
  }
}
