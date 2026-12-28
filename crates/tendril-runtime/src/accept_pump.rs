//! Runs the handshakes of one inbound queue side by side and hands out the finished ones, so a
//! peer that stalls delays nobody else.
//!
//! The accept calls drive it: a stream is taken from the queue only while a call waits and no
//! finished result does. An endpoint that does not accept therefore answers nobody. The
//! handshakes belong to the pump and not to the call that started them, so a call that returns or
//! is dropped loses none. The half-open slots of the router bound how many run.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Notify;
use tokio::task::block_in_place;
use tokio::time::{Instant, sleep, timeout};

use crate::driver::DEFAULT_PRE_AUTH_TIMEOUT;
use crate::pair_accept::{PairAttempt, PairStream};
use crate::rate_limit::HalfOpenGuard;
use crate::router::{InboundQueue, RoutedInbound, recv_routed};

/// How long an accepted session waits for an accept call, as long as an unaccepted stream does.
const SESSION_HOLD: Duration = DEFAULT_PRE_AUTH_TIMEOUT;
/// Sessions from elsewhere that may wait for an accept call ([`AcceptPump::offer`]).
const MAX_OFFERED: usize = 16;
/// The longest one wait for a stream; the call then goes on waiting.
const IDLE_WAIT: Duration = Duration::from_secs(3600);

/// What an accept call got from its [`AcceptPump`].
#[derive(Debug)]
pub enum PumpNext<T, E> {
    Ready(T),
    /// A handshake failed. It may have started in an earlier call.
    Failed(E),
    TimedOut,
    /// The router was closed.
    Closed,
}

/// Runs the handshakes of one [`InboundQueue`]. Each handshake is a future the caller makes, and
/// the pump knows nothing about it. Closing the router ends every call at once and every handshake
/// at its next await, and drops every session that still waits; a pairing that finished is still
/// handed out.
pub struct AcceptPump<T, E> {
    queue: InboundQueue,
    shared: Arc<Shared<T, E>>,
    /// How long a finished result waits for a call. `None` is until the pump is dropped.
    hold: Option<Duration>,
}

/// The pump of one wire's pairing accept calls.
pub type PairPump<T> = AcceptPump<T, PairAttempt<T>>;

/// One pairing accept call. While it exists the pump keeps every attempt that fails for it, also
/// between two of its waits.
pub struct PairCall<'a, T> {
    pump: &'a PairPump<T>,
    _waiting: Waiting<'a, T, PairAttempt<T>>,
}

tokio::task_local! {
    /// Set in the tasks of handshakes. The pump spawns them, so none runs in a `LocalSet`, where
    /// `block_in_place` panics.
    static IN_PUMP: ();
}

/// Runs `check`, which hashes. In a handshake of a pump on a multi-thread runtime the other tasks
/// of this worker move to another thread meanwhile. When the blocking pool has none free, they wait
/// until `check` ends. Anywhere else `check` simply runs.
///
/// Temporary, until the hash no longer runs under the locks of the roster and the codes.
pub(crate) fn check_claim<R>(check: impl FnOnce() -> R) -> R {
    let multi_thread = || Handle::current().runtime_flavor() == RuntimeFlavor::MultiThread;
    if IN_PUMP.try_with(|()| ()).is_ok() && multi_thread() {
        block_in_place(check)
    } else {
        check()
    }
}

struct Shared<T, E> {
    state: Mutex<State<T, E>>,
    /// A handshake ended or a result was offered.
    changed: Notify,
}

struct State<T, E> {
    next_id: u64,
    running: BTreeSet<u64>,
    ready: VecDeque<(u64, T)>,
    /// Kept only while a call waits, so that no later call gets a stale one.
    failed: VecDeque<E>,
    waiting_calls: usize,
}

impl<T, E> Shared<T, E> {
    fn lock(&self) -> MutexGuard<'_, State<T, E>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T, E> State<T, E> {
    const fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

/// One accept call that waits.
struct Waiting<'a, T, E>(&'a Shared<T, E>);

impl<'a, T, E> Waiting<'a, T, E> {
    fn enter(shared: &'a Shared<T, E>) -> Self {
        shared.lock().waiting_calls += 1;
        Self(shared)
    }
}

impl<T, E> Drop for Waiting<'_, T, E> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.waiting_calls -= 1;
        if state.waiting_calls == 0 {
            state.failed.clear();
        }
    }
}

/// One handshake in flight. Dropping it, also in a panic, ends it for the calls that wait.
struct Running<T, E> {
    shared: Arc<Shared<T, E>>,
    id: u64,
}

impl<T, E> Running<T, E> {
    /// Hands over the outcome. Returns whether a result now waits.
    fn finish(self, outcome: Option<Result<T, E>>) -> bool {
        let mut state = self.shared.lock();
        match outcome {
            Some(Ok(done)) => {
                state.ready.push_back((self.id, done));
                return true;
            }
            Some(Err(failed)) if state.waiting_calls > 0 => state.failed.push_back(failed),
            Some(Err(_)) => tracing::debug!("a handshake failed while no accept call waited"),
            None => {}
        }
        false
    }
}

impl<T, E> Drop for Running<T, E> {
    fn drop(&mut self) {
        self.shared.lock().running.remove(&self.id);
        self.shared.changed.notify_waiters();
    }
}

impl<T: Send + 'static, E: Send + 'static> AcceptPump<T, E> {
    /// A pump for sessions. One that no call takes within 10 s is dropped, and its peer sees the
    /// connection end.
    #[must_use]
    pub fn sessions(queue: InboundQueue) -> Self {
        Self::new(queue, Some(SESSION_HOLD))
    }

    fn new(queue: InboundQueue, hold: Option<Duration>) -> Self {
        Self {
            queue,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    next_id: 0,
                    running: BTreeSet::new(),
                    ready: VecDeque::new(),
                    failed: VecDeque::new(),
                    waiting_calls: 0,
                }),
                changed: Notify::new(),
            }),
            hold,
        }
    }

    /// Waits up to `wait` for a finished handshake and starts one with `start` for each stream
    /// that arrives meanwhile. A handshake with nothing to hand out ends with `None`.
    ///
    /// Handshakes that began before the time was used up may still finish, so the call can take
    /// longer by one handshake timeout. Dropping the call loses no result. Call it inside a Tokio
    /// runtime: each handshake runs as its own task.
    pub async fn next<F, Fut>(&self, wait: Duration, mut start: F) -> PumpNext<T, E>
    where
        F: FnMut(RoutedInbound) -> Fut,
        Fut: Future<Output = Option<Result<T, E>>> + Send + 'static,
    {
        self.wait(wait, Some(|inbound| self.run(start(inbound))))
            .await
    }

    /// Waits up to `wait` for a result and starts nothing, for an endpoint whose streams another
    /// task takes and [`Self::offer`]s.
    pub async fn finished(&self, wait: Duration) -> PumpNext<T, E> {
        self.wait(wait, None::<fn(RoutedInbound)>).await
    }

    /// Hands in a session that was accepted elsewhere. It is dropped when 16 results wait.
    pub fn offer(&self, session: T) {
        let id = {
            let mut state = self.shared.lock();
            if state.ready.len() >= MAX_OFFERED {
                drop(state);
                tracing::warn!("session dropped: too many wait for an accept call");
                return;
            }
            let id = state.take_id();
            state.ready.push_back((id, session));
            id
        };
        self.shared.changed.notify_waiters();
        if let Some(hold) = self.hold {
            let (shared, queue) = (Arc::clone(&self.shared), self.queue.clone());
            tokio::spawn(async move { drop_untaken(&shared, &queue, id, hold).await });
        }
    }

    fn run(&self, handshake: impl Future<Output = Option<Result<T, E>>> + Send + 'static) {
        let id = {
            let mut state = self.shared.lock();
            let id = state.take_id();
            state.running.insert(id);
            id
        };
        let running = Running {
            shared: Arc::clone(&self.shared),
            id,
        };
        let (shared, queue, hold) = (Arc::clone(&self.shared), self.queue.clone(), self.hold);
        tokio::spawn(IN_PUMP.scope((), async move {
            let outcome = tokio::select! {
                biased;
                () = queue.closed() => return,
                outcome = handshake => outcome,
            };
            if running.finish(outcome)
                && let Some(hold) = hold
            {
                drop_untaken(&shared, &queue, id, hold).await;
            }
        }));
    }

    async fn wait(
        &self,
        wait: Duration,
        mut begin: Option<impl FnMut(RoutedInbound)>,
    ) -> PumpNext<T, E> {
        let _waiting = Waiting::enter(&self.shared);
        let deadline = Instant::now().checked_add(wait);
        // Handshakes from this one on began after the time was used up.
        let mut too_late = None;
        loop {
            let changed = self.shared.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let closed = self.queue.is_closed();
            // Sessions end with the endpoint. A finished pairing is stored and must be reported.
            if closed && self.hold.is_some() {
                return PumpNext::Closed;
            }
            if let Some(next) = self.take() {
                return next;
            }
            if closed {
                return PumpNext::Closed;
            }
            if let Some(begin) = &mut begin
                && let Ok(Some(inbound)) = recv_routed(&self.queue, Duration::ZERO).await
            {
                begin(inbound);
                continue;
            }
            let left = deadline.map_or(IDLE_WAIT, |d| d.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                let state = self.shared.lock();
                if !state.ready.is_empty() || !state.failed.is_empty() {
                    continue;
                }
                let too_late = *too_late.get_or_insert(state.next_id);
                if begin.is_none() || state.running.first().is_none_or(|id| *id >= too_late) {
                    return PumpNext::TimedOut;
                }
            }
            let nap = if left.is_zero() {
                IDLE_WAIT
            } else {
                left.min(IDLE_WAIT)
            };
            let arrived = async {
                if begin.is_some() {
                    recv_routed(&self.queue, nap).await.ok().flatten()
                } else {
                    let _ = timeout(nap, self.queue.closed()).await;
                    None
                }
            };
            let arrived = tokio::select! {
                () = changed => None,
                arrived = arrived => arrived,
            };
            if let (Some(begin), Some(inbound)) = (&mut begin, arrived) {
                begin(inbound);
            }
        }
    }

    fn take(&self) -> Option<PumpNext<T, E>> {
        let mut state = self.shared.lock();
        if let Some((_, done)) = state.ready.pop_front() {
            return Some(PumpNext::Ready(done));
        }
        state.failed.pop_front().map(PumpNext::Failed)
    }
}

impl<T: Send + 'static> PairPump<T> {
    /// A pump for pairing. A finished pairing waits until a call takes it: its code is spent and
    /// its peer is in the roster.
    #[must_use]
    pub fn pairings(queue: InboundQueue) -> Self {
        Self::new(queue, None)
    }

    /// Begins an accept call. Hold it for the whole [`crate::accept_pair_until`].
    #[must_use]
    pub fn call(&self) -> PairCall<'_, T> {
        PairCall {
            pump: self,
            _waiting: Waiting::enter(&self.shared),
        }
    }

    /// Takes a failure on this host, which ends a call whatever else failed.
    fn take_local(&self) -> Option<PairAttempt<T>> {
        let failed = &mut self.shared.lock().failed;
        let at = failed
            .iter()
            .position(|failed| matches!(failed, PairAttempt::Local(_)))?;
        failed.remove(at)
    }
}

impl<T: Send + 'static> PairCall<'_, T> {
    /// [`AcceptPump::next`] as one attempt of [`crate::accept_pair_until`]. That call's own rules,
    /// such as when burned codes end it, apply to each failed attempt.
    pub async fn next_attempt<F, Fut>(&self, wait: Duration, mut start: F) -> PairAttempt<T>
    where
        F: FnMut(PairStream, HalfOpenGuard) -> Fut,
        Fut: Future<Output = PairAttempt<T>> + Send + 'static,
    {
        let next = self.pump.next(wait, |(stream, guard)| {
            let attempt = start(PairStream::new(stream), guard);
            async move {
                Some(match attempt.await {
                    PairAttempt::Done(done) => Ok(done),
                    failed => Err(failed),
                })
            }
        });
        match next.await {
            PumpNext::Ready(done) => PairAttempt::Done(done),
            PumpNext::Failed(failed @ PairAttempt::Local(_)) => failed,
            PumpNext::Failed(failed) => match self.pump.take_local() {
                Some(local) => {
                    // Another call still has to hear of the one passed over.
                    self.pump.shared.lock().failed.push_front(failed);
                    self.pump.shared.changed.notify_waiters();
                    local
                }
                None => failed,
            },
            PumpNext::TimedOut => PairAttempt::Idle,
            PumpNext::Closed => PairAttempt::ListenerClosed,
        }
    }
}

/// Drops the session `id` when no call took it within `hold`, or when the router closes.
async fn drop_untaken<T, E>(shared: &Shared<T, E>, queue: &InboundQueue, id: u64, hold: Duration) {
    let closed = tokio::select! {
        () = queue.closed() => true,
        () = sleep(hold) => false,
    };
    let untaken = {
        let mut state = shared.lock();
        let at = state.ready.iter().position(|(ready, _)| *ready == id);
        at.and_then(|at| state.ready.remove(at))
    };
    if untaken.is_some() && !closed {
        tracing::warn!("accepted session dropped: no accept call took it in time");
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tendril_core::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};
    use tendril_core::policy::ProviderId;
    use tokio::sync::{Barrier, oneshot};
    use tokio::task::yield_now;

    use super::*;
    use crate::error::RuntimeError;
    use crate::pair_accept::{BurnExit, accept_pair_until, now_unix};
    use crate::provider::IoPathStream;
    use crate::rate_limit::{PreAuthConfig, PreAuthRateLimiter};

    type Outcome = Option<Result<u32, &'static str>>;

    const MS: Duration = Duration::from_millis(1);
    const WAIT: Duration = Duration::from_secs(5);

    /// A pump whose handshakes end when the test says so, in the order their streams arrived.
    struct Rig {
        pump: Arc<AcceptPump<u32, &'static str>>,
        queue: InboundQueue,
        limiter: PreAuthRateLimiter,
        gates: Arc<Mutex<VecDeque<oneshot::Receiver<Outcome>>>>,
        started: Arc<AtomicUsize>,
    }

    impl Rig {
        fn new(make: fn(InboundQueue) -> AcceptPump<u32, &'static str>) -> Self {
            let queue = InboundQueue::new(16, Arc::new(Notify::new()));
            Self {
                pump: Arc::new(make(queue.clone())),
                queue,
                limiter: PreAuthRateLimiter::new(PreAuthConfig::default()),
                gates: Arc::default(),
                started: Arc::default(),
            }
        }

        fn sessions() -> Self {
            Self::new(AcceptPump::sessions)
        }

        fn pairings() -> Self {
            Self::new(|queue| AcceptPump::new(queue, None))
        }

        /// One stream arrives. Its handshake ends with what is sent, or panics if nothing is.
        fn arrive(&self) -> oneshot::Sender<Outcome> {
            let (gate, opened) = oneshot::channel();
            self.gates.lock().unwrap().push_back(opened);
            push_stream(&self.queue, &self.limiter);
            gate
        }

        fn next(
            &self,
            wait: Duration,
        ) -> impl Future<Output = PumpNext<u32, &'static str>> + Send + 'static {
            let pump = Arc::clone(&self.pump);
            let (gates, started) = (Arc::clone(&self.gates), Arc::clone(&self.started));
            async move {
                pump.next(wait, |_| {
                    started.fetch_add(1, Ordering::SeqCst);
                    let gate = gates.lock().unwrap().pop_front().expect("gate");
                    async { gate.await.expect("the test ended the handshake") }
                })
                .await
            }
        }

        fn started(&self) -> usize {
            self.started.load(Ordering::SeqCst)
        }
    }

    fn push_stream(queue: &InboundQueue, limiter: &PreAuthRateLimiter) {
        let (near, _) = tokio::io::duplex(1);
        let stream = IoPathStream::new(ProviderId::Direct, None, WAIT, near);
        let guard = limiter
            .try_acquire_half_open_for_stream(ProviderId::Direct, None, None)
            .expect("slot");
        let expires = Instant::now() + Duration::from_secs(3600);
        assert!(queue.try_push((Box::new(stream), guard), expires));
    }

    /// A pump for pairing with two streams that wait, and its host's codes.
    fn two_pairings() -> (PairPump<u32>, PreAuthRateLimiter, Mutex<PairingManager>) {
        let queue = InboundQueue::new(16, Arc::new(Notify::new()));
        let limiter = PreAuthRateLimiter::new(PreAuthConfig::default());
        for _ in 0..2 {
            push_stream(&queue, &limiter);
        }
        let codes = PairingManager::new(PairingConfig {
            max_failed_attempts: 1,
            ..PairingConfig::default()
        });
        (PairPump::pairings(queue), limiter, Mutex::new(codes))
    }

    fn disk_full() -> PairAttempt<u32> {
        PairAttempt::Local(RuntimeError::Storage("disk full".to_owned()))
    }

    async fn settle() {
        for _ in 0..20 {
            yield_now().await;
        }
    }

    fn ready(next: &PumpNext<u32, &'static str>) -> u32 {
        match next {
            PumpNext::Ready(n) => *n,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_waits_does_not_delay_another() {
        let rig = Rig::sessions();
        let _stalled = rig.arrive();
        let honest = rig.arrive();
        let call = tokio::spawn(rig.next(WAIT));
        settle().await;
        let start = Instant::now();
        honest.send(Some(Ok(2))).unwrap();
        assert_eq!(ready(&call.await.unwrap()), 2);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_starts_unless_a_call_waits() {
        let rig = Rig::sessions();
        let first = rig.arrive();
        settle().await;
        assert_eq!(rig.started(), 0);

        let call = tokio::spawn(rig.next(WAIT));
        settle().await;
        first.send(Some(Ok(1))).unwrap();
        assert_eq!(ready(&call.await.unwrap()), 1);
        let _second = rig.arrive();
        settle().await;
        assert_eq!(rig.started(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_starts_while_a_result_waits() {
        let rig = Rig::sessions();
        rig.pump.offer(7);
        let _later = rig.arrive();
        assert_eq!(ready(&rig.next(WAIT).await), 7);
        assert_eq!(rig.started(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_call_ends_at_its_time() {
        let rig = Rig::sessions();
        for wait in [Duration::ZERO, 300 * MS] {
            let start = Instant::now();
            assert!(matches!(rig.next(wait).await, PumpNext::TimedOut));
            assert_eq!(start.elapsed(), wait);
        }
        let call = tokio::spawn(rig.next(Duration::MAX));
        settle().await;
        let gate = rig.arrive();
        gate.send(Some(Ok(1))).unwrap();
        assert_eq!(ready(&call.await.unwrap()), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_wait_finishes_the_handshake_that_is_queued() {
        let rig = Rig::sessions();
        let gate = rig.arrive();
        let call = tokio::spawn(rig.next(Duration::ZERO));
        sleep(WAIT).await;
        gate.send(Some(Ok(1))).unwrap();
        assert_eq!(ready(&call.await.unwrap()), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_begun_in_time_may_finish_late_but_no_later_one_extends_the_call() {
        let rig = Rig::sessions();
        let in_time = rig.arrive();
        let call = tokio::spawn(rig.next(100 * MS));
        sleep(200 * MS).await;
        assert!(!call.is_finished());
        let late = rig.arrive();
        settle().await;
        assert_eq!(rig.started(), 2, "it runs beside the first");
        in_time.send(None).unwrap();
        assert!(matches!(call.await.unwrap(), PumpNext::TimedOut));

        late.send(Some(Ok(2))).unwrap();
        settle().await;
        assert_eq!(ready(&rig.next(Duration::ZERO).await), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_call_loses_no_result() {
        let rig = Rig::sessions();
        let gate = rig.arrive();
        let call = tokio::spawn(rig.next(WAIT));
        settle().await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        gate.send(Some(Ok(1))).unwrap();
        assert_eq!(ready(&rig.next(WAIT).await), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn two_calls_get_one_result_each() {
        let rig = Rig::sessions();
        let gates = [rig.arrive(), rig.arrive()];
        let calls = [tokio::spawn(rig.next(WAIT)), tokio::spawn(rig.next(WAIT))];
        settle().await;
        for (n, gate) in (1..).zip(gates) {
            gate.send(Some(Ok(n))).unwrap();
        }
        let mut got = Vec::new();
        for call in calls {
            got.push(ready(&call.await.unwrap()));
        }
        got.sort_unstable();
        assert_eq!(got, [1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_reaches_a_waiting_call_and_no_later_one() {
        let rig = Rig::sessions();
        let gates = [rig.arrive(), rig.arrive()];
        let call = tokio::spawn(rig.next(WAIT));
        settle().await;
        for gate in gates {
            gate.send(Some(Err("refused"))).unwrap();
        }
        assert!(matches!(call.await.unwrap(), PumpNext::Failed("refused")));
        settle().await;
        assert!(matches!(rig.next(Duration::ZERO).await, PumpNext::TimedOut));
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_handshake_ends_for_the_waiting_call() {
        let rig = Rig::sessions();
        let call = tokio::spawn(rig.next(100 * MS));
        drop(rig.arrive());
        assert!(matches!(call.await.unwrap(), PumpNext::TimedOut));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_nobody_takes_is_dropped_but_a_pairing_stays() {
        for (rig, stays) in [(Rig::sessions(), false), (Rig::pairings(), true)] {
            let gate = rig.arrive();
            let call = tokio::spawn(rig.next(WAIT));
            settle().await;
            call.abort();
            gate.send(Some(Ok(1))).unwrap();
            sleep(SESSION_HOLD + MS).await;
            let next = rig.next(Duration::ZERO).await;
            assert_eq!(matches!(next, PumpNext::Ready(1)), stays, "{next:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn offered_sessions_are_bounded_and_expire() {
        let rig = Rig::sessions();
        for n in 0..20 {
            rig.pump.offer(n);
        }
        for n in 0..16 {
            assert_eq!(ready(&rig.pump.finished(Duration::ZERO).await), n);
        }
        let start = Instant::now();
        assert!(matches!(
            rig.pump.finished(300 * MS).await,
            PumpNext::TimedOut
        ));
        assert_eq!(start.elapsed(), 300 * MS);

        rig.pump.offer(1);
        sleep(SESSION_HOLD + MS).await;
        assert!(matches!(
            rig.pump.finished(Duration::ZERO).await,
            PumpNext::TimedOut
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn finished_starts_nothing_and_wakes_for_an_offer() {
        let rig = Rig::sessions();
        let _queued = rig.arrive();
        let pump = Arc::clone(&rig.pump);
        let call = tokio::spawn(async move { pump.finished(WAIT).await });
        settle().await;
        rig.pump.offer(3);
        assert_eq!(ready(&call.await.unwrap()), 3);
        assert_eq!(rig.started(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn close_ends_the_call_and_the_handshake_at_once() {
        let rig = Rig::sessions();
        let gate = rig.arrive();
        let call = tokio::spawn(rig.next(WAIT));
        settle().await;
        let start = Instant::now();
        rig.queue.close();
        assert!(matches!(call.await.unwrap(), PumpNext::Closed));
        settle().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(gate.is_closed(), "the handshake was dropped");
        assert!(matches!(rig.next(WAIT).await, PumpNext::Closed));
        assert!(matches!(rig.pump.finished(WAIT).await, PumpNext::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn close_drops_a_session_but_not_a_pairing() {
        for (rig, stays) in [(Rig::sessions(), false), (Rig::pairings(), true)] {
            rig.pump.offer(1);
            rig.queue.close();
            let next = rig.next(WAIT).await;
            assert_eq!(matches!(next, PumpNext::Ready(1)), stays, "{next:?}");
            assert!(matches!(rig.next(WAIT).await, PumpNext::Closed));
        }
    }

    /// Runs one handshake on a runtime with one worker. It checks a claim, which ends once another
    /// task has run or after `patience`; the result says whether that task ran meanwhile.
    fn others_run_during_a_check(runtime: &tokio::runtime::Runtime, patience: Duration) -> bool {
        runtime.block_on(async {
            let rig = Rig::pairings();
            let _gate = rig.arrive();
            let pump = Arc::clone(&rig.pump);
            let call = tokio::spawn(async move {
                pump.next(WAIT, |_| async move {
                    let (ran, wait) = std::sync::mpsc::channel();
                    tokio::spawn(async move { ran.send(()) });
                    let seen = check_claim(|| wait.recv_timeout(patience).is_ok());
                    Some(Ok(u32::from(seen)))
                })
                .await
            });
            ready(&call.await.unwrap()) == 1
        })
    }

    #[test]
    fn a_claim_check_leaves_a_multi_thread_runtime_free() {
        use tokio::runtime::Builder;
        let build = |mut builder: Builder| builder.enable_all().build().unwrap();
        let one_worker = || {
            let mut builder = Builder::new_multi_thread();
            builder.worker_threads(1).max_blocking_threads(1);
            build(builder)
        };
        assert!(others_run_during_a_check(&one_worker(), WAIT));

        // Without a free thread for the other tasks the check runs all the same, and they wait.
        let busy = one_worker();
        let (free, taken) = std::sync::mpsc::channel::<()>();
        let (started, start) = std::sync::mpsc::channel();
        busy.spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = taken.recv();
        });
        start.recv().unwrap();
        assert!(!others_run_during_a_check(&busy, 50 * MS));
        drop(free);

        let current = build(Builder::new_current_thread());
        assert!(!others_run_during_a_check(&current, 50 * MS));
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_that_fails_beside_another_failure_ends_the_call() {
        for wait in [WAIT, Duration::ZERO] {
            let (pump, _limiter, codes) = two_pairings();
            let call = pump.call();
            // Both end before the call wakes, the second one first.
            let both = Arc::new(Barrier::new(2));
            let outcomes = Mutex::new(vec![PairAttempt::PeerFailed("closed"), disk_full()]);
            let accepted = accept_pair_until(wait, &codes, BurnExit::Never, |left| {
                call.next_attempt(left, |_, _| {
                    let both = Arc::clone(&both);
                    let outcome = outcomes.lock().unwrap().pop().expect("two");
                    async move {
                        both.wait().await;
                        outcome
                    }
                })
            });
            let err = accepted.await.expect_err("the store failed");
            assert_eq!(err.code(), "storage");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_passed_over_for_a_store_failure_reaches_another_call() {
        let (pump, _limiter, codes) = two_pairings();
        let issue = PairingCodeKind::Lan2Group;
        codes.lock().unwrap().issue_code(issue, now_unix()).unwrap();
        // Both end before a call wakes, the wrong claim that burns the code first.
        let both = Barrier::new(2);
        let (both, codes) = (Arc::new(both), Arc::new(codes));
        let started = AtomicUsize::new(0);
        let start = Instant::now();
        let accept = async || {
            let call = pump.call();
            let burn_exit = BurnExit::UnlessEnrolling(&|| false);
            let accepted = accept_pair_until(WAIT, &codes, burn_exit, |left| {
                call.next_attempt(left, |_, _| {
                    let (both, codes) = (Arc::clone(&both), Arc::clone(&codes));
                    let burns = started.fetch_add(1, Ordering::SeqCst) == 1;
                    async move {
                        both.wait().await;
                        if !burns {
                            return disk_full();
                        }
                        let (hash, path) = ([0; 32], PairingPathKind::Lan);
                        let mut codes = codes.lock().unwrap();
                        let wrong = codes.verify_claim(&hash, &[0; 32], path, now_unix());
                        assert!(wrong.is_err());
                        PairAttempt::PeerFailed("unauthorized")
                    }
                })
            });
            let err = accepted.await.expect_err("the call ends");
            (err.code(), start.elapsed())
        };
        let (one, other) = tokio::join!(accept(), accept());
        let mut ended = [one, other];
        ended.sort_unstable();
        let at_once = Duration::ZERO;
        assert_eq!(
            ended,
            [("pairing_code_burned", at_once), ("storage", at_once)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_sees_what_fails_between_two_of_its_waits() {
        for (code, burns) in [("storage", false), ("pairing_code_burned", true)] {
            let (pump, _limiter, codes) = two_pairings();
            let issue = PairingCodeKind::Lan2Group;
            codes.lock().unwrap().issue_code(issue, now_unix()).unwrap();
            let call = pump.call();
            // The first stream fails at once, the second one between the first two waits.
            let (end, ended) = oneshot::channel();
            let (end, ended) = (Cell::new(Some(end)), Cell::new(Some(ended)));
            let (waits, started) = (Cell::new(0), Cell::new(0));
            let start = Instant::now();
            let burn_exit = BurnExit::UnlessEnrolling(&|| false);
            let accepted = accept_pair_until(WAIT, &codes, burn_exit, async |left| {
                waits.set(waits.get() + 1);
                if waits.get() == 2 {
                    if burns {
                        let (hash, path) = ([0; 32], PairingPathKind::Lan);
                        let mut codes = codes.lock().unwrap();
                        let wrong = codes.verify_claim(&hash, &[0; 32], path, now_unix());
                        assert!(wrong.is_err());
                    }
                    end.take().unwrap().send(()).unwrap();
                    settle().await;
                }
                call.next_attempt(left, |_, _| {
                    started.set(started.get() + 1);
                    let held = (started.get() == 2).then(|| ended.take().unwrap());
                    async move {
                        match held {
                            None => PairAttempt::PeerFailed("closed"),
                            Some(held) => {
                                held.await.unwrap();
                                if burns {
                                    PairAttempt::PeerFailed("unauthorized")
                                } else {
                                    disk_full()
                                }
                            }
                        }
                    }
                })
                .await
            });
            let err = accepted.await.expect_err("the call ends");
            assert_eq!(err.code(), code);
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }
}
