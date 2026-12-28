package dev.tendril

import dev.tendril.TendrilConnectionState as State
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A clock that moves only when told, and threads that run only when told. */
private class ManualRuntime : ConnectionRuntime {
  private class Timer(val at: Long, val task: () -> Unit)

  private var now = 0L
  var jitter = 1.0
  /** Runs inside the connection's lock, on the thread that changed the state. */
  var onDeliver: (() -> Unit)? = null
  private val connects = ArrayDeque<() -> Unit>()
  private val states = ArrayDeque<() -> Unit>()
  private val timers = mutableListOf<Timer>()

  @get:Synchronized val queuedConnects: Int get() = connects.size

  @Synchronized override fun nowMs() = now

  override fun random() = jitter

  @Synchronized override fun connectThread(task: () -> Unit) = connects.addLast(task)

  @Synchronized
  override fun after(delayMs: Long, task: () -> Unit): () -> Unit {
    val timer = Timer(now + delayMs, task)
    timers.add(timer)
    return { synchronized(this) { timers.remove(timer) } }
  }

  @Synchronized
  override fun deliver(task: () -> Unit) {
    states.addLast(task)
    onDeliver?.invoke()
  }

  /** Time that passes while something runs. */
  @Synchronized
  fun tick(ms: Long) {
    now += ms
  }

  override fun shutdown() {}

  @Synchronized private fun next() = states.removeFirstOrNull() ?: connects.removeFirstOrNull()

  fun run() {
    while (true) (next() ?: return)()
  }

  fun advance(ms: Long) {
    run()
    val end = nowMs() + ms
    while (true) {
      val due =
        synchronized(this) {
          timers.filter { it.at <= end }.minByOrNull { it.at }?.also {
            timers.remove(it)
            now = maxOf(now, it.at)
          }
        } ?: break
      due.task()
      run()
    }
    synchronized(this) { now = maxOf(now, end) }
    run()
  }
}

private class Fixture(options: TendrilConnectionOptions = TendrilConnectionOptions()) {
  val runtime = ManualRuntime()
  val failures = ArrayDeque<Throwable?>()
  val made = mutableListOf<TendrilSession>()
  val released = mutableListOf<TendrilSession>()
  val states = mutableListOf<State>()
  var connects = 0
  val starts = mutableListOf<Long>()
  var takesMs = 0L
  var duringConnect: (() -> Unit)? = null
  val connection: TendrilConnection =
    TendrilConnection(
      options,
      runtime,
      ::connect,
      { released.add(it) },
      { states.add(it) },
    )

  private fun connect(): TendrilSession {
    connects++
    starts.add(runtime.nowMs())
    runtime.tick(takesMs)
    duringConnect?.also { duringConnect = null }?.invoke()
    failures.removeFirstOrNull()?.let { throw it }
    return TendrilSession(0L).also { made.add(it) }
  }

  fun fail(times: Int, error: Throwable = IllegalStateException("unreachable")) {
    repeat(times) { failures.addLast(error) }
  }

  val state: State get() = connection.state

  /** A connected session of a resumed connection. */
  fun up(): TendrilSession {
    connection.resume()
    runtime.run()
    return made.last()
  }

  /** Calls session() on a thread of its own and returns once it waits. */
  fun call(timeoutMs: Long = 10_000): FutureTask<TendrilSession> {
    val before = connection.waiting
    val task = FutureTask { connection.session(timeoutMs) }
    Thread(task).apply { isDaemon = true }.start()
    val end = System.nanoTime() + 10_000_000_000
    while (connection.waiting == before && !task.isDone) {
      check(System.nanoTime() < end) { "session() did not start to wait" }
      Thread.sleep(1)
    }
    return task
  }
}

private fun FutureTask<TendrilSession>.result(): TendrilSession = get(10, TimeUnit.SECONDS)

private fun FutureTask<TendrilSession>.error(): Throwable =
  assertThrows(java.util.concurrent.ExecutionException::class.java) { result() }.cause!!

class TendrilConnectionTest {
  @Test
  fun sessionConnectsOnceAndReturnsTheLiveSession() {
    val f = Fixture()
    assertEquals(State.Idle, f.state)
    val call = f.call()
    f.runtime.run()
    assertSame(f.made[0], call.result())
    assertSame(f.made[0], f.connection.session(0))
    assertEquals(1, f.connects)
    assertEquals(listOf(State.Connecting(1), State.Connected), f.states)
  }

  @Test
  fun callersAtTheSameTimeShareOneConnect() {
    val f = Fixture()
    val calls = List(8) { f.call() }
    assertEquals(8, f.connection.waiting)
    assertEquals(1, f.runtime.queuedConnects)
    f.runtime.run()
    calls.forEach { assertSame(f.made[0], it.result()) }
    assertEquals(1, f.connects)
  }

  @Test
  fun aCallThatTimesOutLeavesTheAttemptRunning() {
    val f = Fixture()
    assertThrows(TimeoutException::class.java) { f.connection.session(20) }
    assertEquals(State.Connecting(1), f.state)
    f.runtime.run()
    assertEquals(State.Connected, f.state)
    assertSame(f.made[0], f.connection.session(0))
  }

  @Test
  fun aCallerGetsTheErrorOfItsAttempt() {
    val f = Fixture()
    val error = IllegalStateException("unreachable")
    f.fail(1, error)
    val call = f.call()
    f.runtime.run()
    assertSame(error, call.error())
    assertEquals(State.Idle, f.state)
    f.runtime.advance(600_000)
    assertEquals(1, f.connects)
  }

  @Test
  fun aResumedConnectionConnectsAgainAfterALoss() {
    val f = Fixture()
    val first = f.up()
    f.connection.lost(first, IllegalStateException("send failed"))
    f.runtime.run()
    assertEquals(listOf(first), f.released)
    assertEquals(State.Waiting(1_000, "session_lost"), f.state)
    f.runtime.advance(1_000)
    assertEquals(State.Connected, f.state)
    assertNotSame(first, f.connection.session(0))
  }

  @Test
  fun withoutResumeALossDoesNotConnect() {
    val f = Fixture()
    val call = f.call()
    f.runtime.run()
    f.connection.lost(call.result())
    f.runtime.advance(600_000)
    assertEquals(State.Idle, f.state)
    assertEquals(1, f.connects)
  }

  @Test
  fun lostWithAnOldSessionIsIgnored() {
    val f = Fixture()
    val first = f.up()
    f.connection.lost(first)
    f.runtime.advance(1_000)
    f.connection.lost(first, TendrilRefusedException("revoked", 4001, "no"))
    assertEquals(State.Connected, f.state)
    assertEquals(listOf(first), f.released)
  }

  @Test
  fun pauseCancelsAWaitingRetry() {
    val f = Fixture()
    f.fail(1)
    f.connection.resume()
    f.runtime.run()
    f.connection.pause()
    f.runtime.advance(600_000)
    assertEquals(State.Idle, f.state)
    assertEquals(1, f.connects)
  }

  @Test
  fun pauseKeepsTheLiveSessionUntilItBreaks() {
    val f = Fixture()
    val session = f.up()
    f.connection.pause()
    assertEquals(State.Connected, f.state)
    assertTrue(f.released.isEmpty())
    f.connection.lost(session)
    f.runtime.advance(600_000)
    assertEquals(State.Idle, f.state)
    assertEquals(1, f.connects)
  }

  @Test
  fun pauseCanCloseTheLiveSession() {
    val f = Fixture()
    val session = f.up()
    f.connection.pause(closeSession = true)
    f.runtime.advance(600_000)
    assertEquals(listOf(session), f.released)
    assertEquals(State.Idle, f.state)
    assertEquals(1, f.connects)
  }

  @Test
  fun pauseDuringAConnectKeepsItsSession() {
    val f = Fixture()
    f.duringConnect = { f.connection.pause() }
    f.up()
    assertEquals(State.Connected, f.state)
  }

  @Test
  fun pauseWithCloseDuringAConnectDropsItsSession() {
    val f = Fixture()
    val call = f.call()
    f.duringConnect = { f.connection.pause(closeSession = true) }
    f.runtime.run()
    assertEquals("TendrilConnection was paused", call.error().message)
    assertEquals(f.made, f.released)
    assertEquals(State.Idle, f.state)
  }

  @Test
  fun aResumeAfterSuchAPauseKeepsTheSession() {
    val f = Fixture()
    f.duringConnect = {
      f.connection.pause(closeSession = true)
      f.connection.resume()
    }
    f.up()
    assertEquals(State.Connected, f.state)
    assertTrue(f.released.isEmpty())
  }

  @Test
  fun noSecondConnectStartsWhileOneRuns() {
    val f = Fixture()
    var queued = -1
    f.duringConnect = {
      f.connection.resume()
      f.connection.retry()
      f.connection.networkChanged(false)
      f.connection.networkChanged(true)
      queued = f.runtime.queuedConnects
    }
    f.up()
    assertEquals(0, queued)
    assertEquals(1, f.connects)
  }

  @Test
  fun closeDuringAConnectDropsItsSession() {
    val f = Fixture()
    f.duringConnect = { f.connection.close() }
    f.up()
    f.runtime.run()
    assertEquals(f.made, f.released)
    assertEquals(State.Closed, f.state)
    assertEquals(State.Closed, f.states.last())
  }

  @Test
  fun closeDuringAWaitCancelsTheRetry() {
    val f = Fixture()
    f.fail(1)
    f.connection.resume()
    f.runtime.run()
    f.connection.close()
    f.runtime.advance(600_000)
    assertEquals(1, f.connects)
    assertEquals(State.Closed, f.state)
    assertThrows(IllegalStateException::class.java) { f.connection.session(0) }
  }

  @Test
  fun closeEndsTheSessionOnceAndSilencesEveryCall() {
    val f = Fixture()
    val session = f.up()
    f.connection.close()
    f.connection.close()
    f.connection.resume()
    f.connection.retry()
    f.connection.networkChanged(true, "cell")
    f.connection.pause(closeSession = true)
    f.connection.lost(session)
    f.runtime.advance(600_000)
    assertEquals(listOf(session), f.released)
    assertEquals(1, f.connects)
    assertEquals(listOf(State.Connecting(1), State.Connected, State.Closed), f.states)
  }

  @Test
  fun closeReleasesAWaitingCaller() {
    val f = Fixture()
    val call = f.call()
    f.connection.close()
    assertEquals("TendrilConnection is closed", call.error().message)
    // The connect that was queued does not run after close.
    f.runtime.run()
    assertEquals(0, f.connects)
  }

  @Test
  fun withoutANetworkThereAreNoAttempts() {
    val f = Fixture()
    f.connection.networkChanged(false)
    f.connection.resume()
    f.runtime.advance(600_000)
    assertEquals(0, f.connects)
    assertEquals(State.Waiting(null, "no_network"), f.state)
    f.connection.networkChanged(true)
    f.runtime.run()
    assertEquals(State.Connected, f.state)
  }

  @Test
  fun aNetworkThatIsBackStartsAtOnceAndResetsTheWait() {
    val f = Fixture()
    f.fail(4)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.connection.networkChanged(false)
    f.runtime.run()
    f.connection.networkChanged(true)
    f.runtime.advance(1_000)
    assertEquals(4, f.connects)
    assertEquals(State.Waiting(1_000, "connect_failed"), f.state)
  }

  @Test
  fun onlyAnotherNetworkEndsTheLiveSession() {
    val f = Fixture()
    f.connection.networkChanged(true, "wifi")
    val session = f.up()
    f.connection.networkChanged(true, "wifi")
    f.connection.networkChanged(true)
    f.connection.networkChanged(false)
    f.connection.networkChanged(true, "wifi")
    assertTrue(f.released.isEmpty())
    f.connection.networkChanged(false)
    f.connection.networkChanged(true, "cell")
    f.runtime.advance(1_000)
    assertEquals(listOf(session), f.released)
    assertEquals(State.Connected, f.state)
    assertEquals(2, f.connects)
  }

  @Test
  fun anotherNetworkWhilePausedOnlyEndsTheSession() {
    val f = Fixture()
    f.connection.networkChanged(true, "wifi")
    f.up()
    f.connection.pause()
    f.connection.networkChanged(true, "cell")
    f.runtime.advance(600_000)
    assertEquals(State.Idle, f.state)
    assertEquals(1, f.connects)
  }

  @Test
  fun aFailureWhileTheNetworkWentAndCameIsRetriedAtOnce() {
    val f = Fixture()
    f.fail(1)
    f.duringConnect = {
      f.connection.networkChanged(false)
      f.connection.networkChanged(true)
    }
    f.connection.resume()
    f.runtime.advance(1_000)
    assertEquals(2, f.connects)
    assertEquals(State.Connected, f.state)
  }

  @Test
  fun aFailureAfterTheNetworkWentWaitsForIt() {
    val f = Fixture()
    f.fail(1)
    f.duringConnect = { f.connection.networkChanged(false) }
    f.connection.resume()
    f.runtime.advance(600_000)
    assertEquals(1, f.connects)
    assertEquals(State.Waiting(null, "no_network"), f.state)
  }

  @Test
  fun aSessionMadeWhileTheNetworkChangedIsDropped() {
    val f = Fixture()
    f.connection.networkChanged(true, "wifi")
    f.duringConnect = { f.connection.networkChanged(true, "cell") }
    f.connection.resume()
    f.runtime.advance(1_000)
    assertEquals(2, f.connects)
    assertEquals(listOf(f.made[0]), f.released)
    assertSame(f.made[1], f.connection.session(0))
  }

  private fun waits(f: Fixture, attempts: Int): List<Long> {
    f.fail(attempts)
    f.connection.resume()
    f.runtime.run()
    return List(attempts) {
      val wait = (f.state as State.Waiting).retryInMs!!
      f.runtime.advance(wait - 1)
      assertEquals(it + 1, f.connects)
      if (it + 1 < attempts) f.runtime.advance(1)
      wait
    }
  }

  @Test
  fun theWaitDoublesToAMinute() {
    assertEquals(
      listOf(1_000L, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000),
      waits(Fixture(), 8),
    )
  }

  @Test
  fun theWaitIsBetweenHalfAndAllOfItsStep() {
    val f = Fixture()
    f.runtime.jitter = 0.0
    // The first step would be half a second: the second between two starts holds it.
    assertEquals(listOf(1_000L, 1_000, 2_000), waits(f, 3))
  }

  @Test
  fun sessionsThatDoNotLastAreNotHammered() {
    val f = Fixture()
    var session = f.up()
    for (wait in listOf(1_000L, 2_000, 4_000)) {
      f.runtime.advance(29_999)
      f.connection.lost(session)
      assertEquals(State.Waiting(wait, "session_lost"), f.state)
      f.runtime.advance(wait)
      session = f.made.last()
    }
    f.runtime.advance(30_000)
    f.connection.lost(session)
    assertEquals(State.Waiting(1_000, "session_lost"), f.state)
  }

  @Test
  fun aBusyHostStartsAtFiveSeconds() {
    val f = Fixture()
    f.connection.lost(f.up(), TendrilStreamException("stream_busy", "busy"))
    assertEquals(State.Waiting(5_000, "stream_busy"), f.state)
  }

  /** Each error that ends the retries, with its code, its refusal and the roster's answer. */
  private val final =
    listOf(
      Final(TendrilRefusedException("revoked", 4001, "x"), "refused_revoked", "REVOKED"),
      Final(TendrilRefusedException("pending", 4004, "x"), "refused_pending", "PENDING"),
      Final(TendrilRefusedException("other", 4400, "x"), "refused", "OTHER"),
      Final(TendrilStreamException("refused_revoked", "x"), "refused_revoked", "REVOKED"),
      Final(TendrilStreamException("refused_pending", "x"), "refused_pending", "PENDING"),
      Final(TendrilStreamException("refused", "x"), "refused", "OTHER"),
      Final(TendrilStreamException("peer_revoked", "x"), "peer_revoked"),
      Final(TendrilStreamException("stream_denied", "x"), "stream_denied"),
      Final(TendrilStreamStateException("stream_unsupported", "x"), "stream_unsupported"),
      Final(TendrilStreamException("stream_protocol", "x"), "stream_protocol"),
      Final(TendrilStreamException("stream_invalid_config", "x"), "stream_invalid_config"),
      Final(TendrilStreamException("stream_not_negotiated", "x"), "stream_not_negotiated"),
      Final(TendrilStreamException("stream_already_open", "x"), "stream_already_open"),
      Final(TendrilStreamStateException("stream_session", "x"), "stream_session"),
      Final(TendrilGrantException("peer_revoked", "x"), "peer_revoked"),
      // The local roster asks for Wire v2.
      Final(TendrilCodedException("version_downgrade", "x"), "version_downgrade"),
      Final(TendrilCodedException("invalid_pairing_uri", "x"), "invalid_pairing_uri"),
      Final(TendrilCodedException("incomplete_pin", "x"), "incomplete_pin"),
      Final(TendrilCodedException("peer_revoked", "x"), "peer_revoked"),
      Final(TendrilCodedException("peer_not_found", "x"), "peer_not_found"),
      Final(TendrilCodedException("endpoint_closed", "x"), "endpoint_closed"),
    )

  /** Errors of a connect only: from lost() they can be the application's own. */
  private val finalForAConnect =
    listOf(
      Final(IllegalArgumentException("x"), "invalid_argument"),
      // The C ABI gives no code for options it cannot read.
      Final(
        IllegalStateException("tendril ffi error (-7): invalid options_json: invalid JSON"),
        "invalid_argument",
      ),
    )

  private class Final(val error: Exception, val code: String, val refusal: String? = null)

  private fun gaveUp(case: Final) =
    State.GaveUp(case.code, case.refusal?.let { TendrilRefusedException.Reason.valueOf(it) })

  @Test
  fun aFinalErrorOfAConnectEndsTheRetries() {
    for (case in final + finalForAConnect) {
      val f = Fixture()
      f.fail(1, case.error)
      f.connection.resume()
      f.runtime.advance(600_000)
      assertEquals(gaveUp(case), f.state)
      f.connection.resume()
      f.connection.networkChanged(false)
      f.connection.networkChanged(true)
      assertSame(case.error, assertThrows(Exception::class.java) { f.connection.session(0) })
      f.runtime.advance(600_000)
      assertEquals(case.code, 1, f.connects)
      f.connection.retry()
      f.runtime.advance(1_000)
      assertEquals(State.Connected, f.state)
    }
  }

  @Test
  fun aFinalErrorOfALostSessionEndsTheRetries() {
    for (case in final) {
      val f = Fixture()
      val session = f.up()
      f.connection.lost(session, case.error)
      f.runtime.advance(600_000)
      assertEquals(gaveUp(case), f.state)
      assertEquals(listOf(session), f.released)
      assertEquals(case.code, 1, f.connects)
    }
  }

  @Test
  fun everyOtherErrorIsRetried() {
    val cases =
      listOf(
        IllegalStateException("io") to "connect_failed",
        TendrilStreamException("stream_reset", "x") to "stream_reset",
        TendrilStreamException("stream_timeout", "x") to "stream_timeout",
        TendrilStreamException("stream_open_timeout", "x") to "stream_open_timeout",
        TendrilStreamException("stream_closed", "x") to "stream_closed",
        TendrilStreamException("something_new", "x") to "something_new",
        TendrilGrantException("closed", "x") to "closed",
        TendrilCodedException("peer_pending", "x") to "peer_pending",
        // What someone on the path can cause.
        TendrilCodedException("noise", "x") to "noise",
        TendrilCodedException("invalid_signature", "x") to "invalid_signature",
        TendrilCodedException("protocol_violation", "x") to "protocol_violation",
        TendrilCodedException("host_key_unverified", "x") to "host_key_unverified",
        TendrilCodedException("protocol", "x") to "protocol",
        TendrilCodedException("io", "x") to "io",
      )
    for ((error, code) in cases) {
      val f = Fixture()
      f.fail(1, error)
      f.connection.resume()
      f.runtime.run()
      assertEquals(State.Waiting(1_000, code), f.state)
      f.runtime.advance(1_000)
      assertEquals(State.Connected, f.state)
    }
  }

  @Test
  fun retryConnectsOnceWithoutResume() {
    val f = Fixture()
    f.fail(2, TendrilRefusedException("pending", 4004, "x"))
    f.connection.resume()
    f.runtime.run()
    f.connection.pause()
    f.connection.retry()
    f.runtime.advance(600_000)
    assertEquals(2, f.connects)
    f.connection.retry()
    f.runtime.advance(600_000)
    assertEquals(3, f.connects)
    assertEquals(State.Connected, f.state)
  }

  @Test
  fun theListenerSeesEveryStateInOrder() {
    val f = Fixture()
    f.fail(1)
    f.connection.resume()
    f.runtime.advance(1_000)
    assertEquals(
      listOf(
        State.Connecting(1),
        State.Waiting(1_000, "connect_failed"),
        State.Connecting(2),
        State.Connected,
      ),
      f.states,
    )
  }

  @Test
  fun theListenerMayCallEveryMethodOnRealThreads() {
    val closed = CountDownLatch(1)
    val connected = AtomicInteger()
    val failed = AtomicInteger()
    val errors = mutableListOf<Throwable>()
    lateinit var connection: TendrilConnection
    var fail = true
    connection =
      TendrilConnection(
        TendrilConnectionOptions(retryInitialMs = 10),
        ThreadedRuntime(),
        {
          if (fail) {
            fail = false
            throw IllegalStateException("unreachable")
          }
          Thread.sleep(20)
          TendrilSession(0L)
        },
        {},
        { state ->
          runCatching {
              connection.state
              when (state) {
                is State.Waiting -> failed.incrementAndGet()
                // A state delivered late must not call a connection that this listener closed.
                is State.Connecting ->
                  if (state.attempt > 1 && connected.get() == 0) connection.session(5_000)
                State.Connected ->
                  if (connected.incrementAndGet() == 1) {
                    connection.lost(connection.session(0))
                    connection.pause()
                    connection.resume()
                    connection.networkChanged(false)
                    connection.networkChanged(true)
                    connection.session(5_000)
                    connection.retry()
                    connection.pause(closeSession = true)
                    connection.close()
                  }
                State.Closed -> closed.countDown()
                else -> {}
              }
            }
            .onFailure { errors.add(it) }
        },
      )
    connection.resume()
    assertTrue("a call did not return", closed.await(20, TimeUnit.SECONDS))
    assertEquals(emptyList<Throwable>(), errors)
    assertTrue(failed.get() > 0)
  }

  @Test
  fun manyThreadsNeverMakeTwoConnectsAtOnce() {
    val running = AtomicInteger()
    val most = AtomicInteger()
    val connection =
      TendrilConnection(
        TendrilConnectionOptions(retryInitialMs = 1),
        ThreadedRuntime(),
        {
          most.accumulateAndGet(running.incrementAndGet(), ::maxOf)
          Thread.sleep(1)
          running.decrementAndGet()
          TendrilSession(0L)
        },
        {},
        null,
      )
    val threads =
      List(4) { worker ->
        Thread {
          repeat(200) { i ->
            runCatching {
              when ((i + worker) % 5) {
                0 -> connection.resume()
                1 -> connection.lost(connection.session(5))
                2 -> connection.networkChanged(true, "net${i % 3}")
                3 -> connection.pause(closeSession = i % 2 == 0)
                else -> connection.retry()
              }
            }
          }
        }
          .apply { isDaemon = true }
      }
    threads.forEach { it.start() }
    threads.forEach { it.join(30_000) }
    assertTrue("deadlock", threads.none { it.isAlive })
    connection.close()
    assertEquals(1, most.get())
  }

  private fun startGaps(f: Fixture) = f.starts.zipWithNext { a, b -> b - a }

  @Test
  fun startsAreASecondApartWhateverIsCalled() {
    val f = Fixture()
    f.takesMs = 5
    // Three failures and a session, over and over.
    repeat(200) {
      f.fail(3)
      f.failures.addLast(null)
    }
    repeat(800) { i ->
      when (i % 8) {
        0 -> f.connection.resume()
        1 -> f.connection.retry()
        2 -> f.connection.networkChanged(false)
        3 -> f.connection.networkChanged(true)
        4 -> f.connection.networkChanged(true, "net${i % 3}")
        5 -> runCatching { f.connection.session(0) }
        6 -> f.made.lastOrNull()?.let { f.connection.lost(it) }
        else -> f.connection.pause(closeSession = i % 16 == 7)
      }
      f.runtime.advance(if (i % 5 == 0) 300 else 7)
    }
    val gaps = startGaps(f)
    assertTrue("too few attempts: ${f.connects}", f.connects > 10)
    assertTrue("$gaps", gaps.all { it >= 1_000 })
  }

  @Test
  fun aSecondResumeDoesNotStartTheWaitAgain() {
    val f = Fixture()
    f.fail(4)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.connection.resume()
    f.runtime.advance(3_999)
    assertEquals(3, f.connects)
    f.runtime.advance(1)
    assertEquals(4, f.connects)
    assertEquals(State.Waiting(8_000, "connect_failed"), f.state)
  }

  @Test
  fun retryInALoopKeepsTheSecond() {
    val f = Fixture()
    f.fail(3, TendrilRefusedException("pending", 4004, "x"))
    f.connection.resume()
    f.runtime.run()
    repeat(3) {
      f.connection.retry()
      f.runtime.run()
    }
    assertEquals(1, f.connects)
    f.runtime.advance(1_000)
    assertEquals(2, f.connects)
  }

  private fun gapsUnderSessionCalls(jitter: Double, attempts: Int): List<Long> {
    val f = Fixture()
    f.runtime.jitter = jitter
    f.fail(attempts)
    f.connection.resume()
    f.runtime.run()
    repeat(1_000) {
      if (f.connects < attempts) {
        runCatching { f.connection.session(0) }
        f.runtime.advance(100)
      }
    }
    return startGaps(f)
  }

  @Test
  fun sessionCutsAWaitToASecondForEachFailureUpToTen() {
    assertEquals(
      listOf(1_000L, 2_000, 3_000, 4_000, 5_000, 6_000, 7_000, 8_000, 9_000, 10_000, 10_000),
      gapsUnderSessionCalls(1.0, 12),
    )
    // Half of it with the lowest draw, and never under a second.
    assertEquals(listOf(1_000L, 1_000, 1_500, 2_000, 2_500), gapsUnderSessionCalls(0.0, 6))
  }

  /** Runs [end] after the session of a waiting caller is made and before the caller wakes. */
  private fun endBeforeTheCallerWakes(f: Fixture, end: () -> Unit): FutureTask<TendrilSession> {
    val call = f.call()
    f.runtime.onDeliver = {
      if (f.connection.state == State.Connected) {
        f.runtime.onDeliver = null
        end()
      }
    }
    f.runtime.run()
    return call
  }

  @Test
  fun aCallerIsNotGivenASessionThatWasLostBeforeItWoke() {
    val f = Fixture()
    val call = endBeforeTheCallerWakes(f) { f.connection.lost(f.made[0]) }
    val end = System.nanoTime() + 10_000_000_000
    while (f.connection.waiting == 0 && !call.isDone && System.nanoTime() < end) Thread.sleep(1)
    f.runtime.advance(1_000)
    assertSame(f.made.getOrNull(1), call.result())
  }

  @Test
  fun aCallerIsNotGivenASessionThatCloseEndedBeforeItWoke() {
    val f = Fixture()
    val call = endBeforeTheCallerWakes(f) { f.connection.close() }
    assertEquals("TendrilConnection is closed", call.error().message)
  }

  @Test
  fun aCallerIsNotGivenASessionThatAPauseEndedBeforeItWoke() {
    val f = Fixture()
    val call = endBeforeTheCallerWakes(f) { f.connection.pause(closeSession = true) }
    assertEquals("TendrilConnection was paused", call.error().message)
    f.runtime.advance(600_000)
    assertEquals(1, f.connects)
  }

  @Test
  fun anErrorOfTheApplicationsOwnDoesNotGiveUp() {
    for (case in finalForAConnect) {
      val f = Fixture()
      f.connection.lost(f.up(), case.error)
      assertEquals(State.Waiting(1_000, "session_lost"), f.state)
    }
  }

  @Test
  fun aWaitingCallerOutlivesAnAttemptThatAnotherNetworkBroke() {
    val f = Fixture()
    f.connection.networkChanged(true, "wifi")
    f.fail(1)
    f.duringConnect = { f.connection.networkChanged(true, "cell") }
    val call = f.call()
    f.runtime.advance(1_000)
    assertSame(f.made.getOrNull(0), call.result())
  }

  @Test
  fun aWaitingCallerOutlivesAnAttemptThatTheNetworkLeft() {
    val f = Fixture()
    f.fail(1)
    f.duringConnect = { f.connection.networkChanged(false) }
    val call = f.call()
    f.runtime.advance(600_000)
    f.connection.networkChanged(true)
    f.runtime.advance(1_000)
    assertSame(f.made.getOrNull(0), call.result())
  }

  @Test
  fun aSessionEndedByAPauseAfterALongLifeStartsTheCountAgain() {
    val f = Fixture()
    f.fail(3)
    f.connection.resume()
    f.runtime.advance(7_000)
    assertEquals(State.Connected, f.state)
    f.runtime.advance(30_000)
    f.connection.pause(closeSession = true)
    f.fail(1)
    val call = f.call()
    f.runtime.run()
    call.error()
    assertEquals(State.Connecting(1), f.states.filterIsInstance<State.Connecting>().last())
  }

  @Test
  fun aConnectThatStartsLateStillKeepsTheSecond() {
    val f = Fixture()
    f.runtime.jitter = 0.0
    f.fail(2)
    f.connection.resume()
    // The worker starts late.
    f.runtime.tick(200)
    f.runtime.advance(1_000)
    assertEquals(listOf(200L, 1_200), f.starts)
  }

  @Test
  fun aNetworkFromBeforeAPauseIsForgotten() {
    val f = Fixture()
    f.connection.networkChanged(true, "wifi")
    f.up()
    f.connection.pause(closeSession = true)
    f.connection.networkChanged(true)
    f.runtime.advance(60_000)
    f.duringConnect = { f.connection.networkChanged(true, "cell") }
    f.connection.resume()
    f.runtime.advance(60_000)
    assertEquals(2, f.connects)
    assertSame(f.made[1], f.connection.session(0))
  }

  @Test
  fun theLiveSessionIsReadWithoutAConnect() {
    val f = Fixture()
    val session = f.up()
    assertSame(session, f.connection.liveSession)
    // Past the second between two starts, so a connect would start at once.
    f.runtime.advance(60_000)
    f.connection.pause(closeSession = true)
    assertNull(f.connection.liveSession)
    f.runtime.advance(600_000)
    assertEquals(1, f.connects)
  }

  @Test
  fun aRunningAttemptKeepsItsNumber() {
    val f = Fixture()
    f.fail(3)
    f.connection.resume()
    f.runtime.advance(3_000)
    f.duringConnect = { f.connection.retry() }
    f.runtime.advance(4_000)
    assertEquals(
      listOf(1, 2, 3, 4),
      f.states.filterIsInstance<State.Connecting>().map { it.attempt },
    )
  }

  @Test
  fun optionsRefuseWhatNoConnectCouldUse() {
    assertThrows(IllegalArgumentException::class.java) { TendrilConnectionOptions(wire = 3) }
    assertThrows(IllegalArgumentException::class.java) {
      TendrilConnectionOptions(idleTimeoutMs = 0)
    }
    assertThrows(IllegalArgumentException::class.java) {
      TendrilConnectionOptions(retryInitialMs = 0)
    }
    assertThrows(IllegalArgumentException::class.java) {
      TendrilConnectionOptions(grantJson = "not json")
    }
  }
}
