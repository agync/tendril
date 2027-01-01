//! The byte stream of a split `stream/v1` session (`spec/wire-v1.md` Section 5.5).
//!
//! [`open`] connects a [`ByteStream`] to a session and starts three tasks. The reader polls the
//! session and hands its events to a queue, the writer sends one stream frame at a time, and the
//! guard checks the peer and the capability once a second, also for input that is still unread
//! when the stream is over. A read looks first when a roster changed since the last look. Every end goes through the close job of `session_jobs`; nothing here
//! seals or writes a frame by itself.
//!
//! The lock of [`StreamCell`] comes after `core` and `roster` and is a leaf: nothing else is
//! locked, awaited or woken while it is held.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tendril_core::roster::Roster;
use tendril_core::session::SessionPeer;
use tendril_core::stream::{
    ByteStream, ByteStreamConfig, DEFAULT_STREAM_WINDOW, MAX_STREAM_WINDOW, ReadOutcome, ResetCode,
    StreamError,
};
use tendril_core::v2::ScheduleJitterPolicy;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout, timeout_at};

use crate::announce::{RosterAccess, admission_count, roster_changes};
use crate::driver::{IngestSlot, SessionEvent, current_unix_secs, sleep_until_some};
use crate::error::RuntimeError;
use crate::power::IdleActivity;
use crate::session_jobs::{PollContext, ReadHalf, SessionCore, Shared, Stop};
use crate::store::StateStore;

const DEFAULT_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a stream that is dropped after its shutdown may take to finish.
const DROP_LINGER: Duration = Duration::from_secs(10);
/// How often the guard looks at the store, the peer and the capability.
const GUARD_INTERVAL: Duration = Duration::from_secs(1);
/// The keepalive interval of an accepted stream without another setting.
const ACCEPTED_KEEPALIVE: Duration = Duration::from_secs(60);
/// How much longer than the keepalive interval the peer may stay silent. On a slow link its PONG
/// waits behind a full window.
const KEEPALIVE_GRACE: Duration = Duration::from_secs(10);
/// Session events kept for `next_event`; the oldest one makes room.
const MAX_EVENTS: usize = 64;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Options of `open_stream`. A value out of its bounds makes the open fail with
/// [`StreamError::InvalidConfig`].
#[derive(Debug, Clone)]
pub struct SessionStreamConfig {
    window: u32,
    max_send_window: u32,
    required_cap: Option<String>,
    open_timeout: Duration,
    keepalive: Keepalive,
}

#[derive(Debug, Clone, Copy)]
enum Keepalive {
    /// [`ACCEPTED_KEEPALIVE`] on the side that accepted the session, else none.
    ByRole,
    Off,
    Every(Duration),
}

impl Default for SessionStreamConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_STREAM_WINDOW,
            max_send_window: MAX_STREAM_WINDOW,
            required_cap: None,
            open_timeout: DEFAULT_OPEN_TIMEOUT,
            keepalive: Keepalive::ByRole,
        }
    }
}

impl SessionStreamConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Most bytes the peer may send ahead of what the application has read: 64 KiB to 16 MiB,
    /// 1 MiB by default. One stream buffers no more than this.
    #[must_use]
    pub const fn window(mut self, bytes: u32) -> Self {
        self.window = bytes;
        self
    }

    /// Most bytes this side sends ahead of what the peer has read, whatever window the peer
    /// offers: 64 KiB to 16 MiB, 16 MiB by default.
    #[must_use]
    pub const fn max_send_window(mut self, bytes: u32) -> Self {
        self.max_send_window = bytes;
        self
    }

    /// The capability the session's grant must allow, now and on every 1 s check. Without it the
    /// open fails, or the stream ends, with [`StreamError::Denied`] on both sides.
    /// [`SessionStream::set_required_cap`] sets it later.
    #[must_use]
    pub fn required_cap(mut self, cap: impl Into<String>) -> Self {
        self.required_cap = Some(cap.into());
        self
    }

    /// How long `open_stream` waits, above all for the peer to open its side: 1 to 60 s, 10 s by
    /// default.
    #[must_use]
    pub const fn open_timeout(mut self, limit: Duration) -> Self {
        self.open_timeout = limit;
        self
    }

    /// Sends a PING on this interval, 1 s to 1 h. A peer that sends nothing for the interval plus
    /// 10 s ends the stream with [`StreamError::Timeout`]. On Wire v2 the interval is the longest
    /// one, as the session's jitter shortens it.
    ///
    /// By default the side that accepted the session does this every 60 s, so a peer that lost
    /// its network does not hold one of the endpoint's stream slots for ever. The side that
    /// dialed sends none, to save its battery; it still answers.
    ///
    /// A peer whose process is stopped or asleep cannot answer and counts as gone after the
    /// interval plus 10 s. A host that wants to outlast that sets a longer interval. Time for
    /// which this process itself was stopped does not count as the peer's silence.
    #[must_use]
    pub const fn keepalive(mut self, interval: Duration) -> Self {
        self.keepalive = Keepalive::Every(interval);
        self
    }

    /// Sends no PING, on an accepted session either. A peer that is gone without a word then
    /// keeps the stream, and its slot, until a write fails or the application ends it.
    #[must_use]
    pub const fn without_keepalive(mut self) -> Self {
        self.keepalive = Keepalive::Off;
        self
    }

    fn keepalive_of(&self, accepted: bool) -> Option<Duration> {
        match self.keepalive {
            Keepalive::ByRole => accepted.then_some(ACCEPTED_KEEPALIVE),
            Keepalive::Off => None,
            Keepalive::Every(interval) => Some(interval),
        }
    }

    fn byte_stream(&self, base: ByteStreamConfig) -> Result<ByteStream, StreamError> {
        let (second, minute) = (Duration::from_secs(1), Duration::from_secs(60));
        if !(second..=minute).contains(&self.open_timeout) {
            return Err(StreamError::InvalidConfig("open_timeout"));
        }
        if let Keepalive::Every(keepalive) = self.keepalive
            && !(second..=60 * minute).contains(&keepalive)
        {
            return Err(StreamError::InvalidConfig("keepalive"));
        }
        ByteStream::new(ByteStreamConfig {
            window: self.window,
            max_send_window: self.max_send_window,
            ..base
        })
    }
}

/// How far the stream is. It only moves on; the last two are ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Opening,
    Open,
    Done,
    Failed(StreamError),
}

impl Phase {
    fn of(stream: &ByteStream) -> Self {
        match stream.error() {
            Some(err) => Self::Failed(err),
            None if stream.is_done() => Self::Done,
            None if stream.is_open() => Self::Open,
            None => Self::Opening,
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Opening => 0,
            Self::Open => 1,
            Self::Done | Self::Failed(_) => 2,
        }
    }

    const fn is_over(&self) -> bool {
        matches!(self, Self::Done | Self::Failed(_))
    }
}

struct State {
    stream: ByteStream,
    /// Why the application must not get what the peer sent, whatever ended the stream.
    unreadable: Option<StreamError>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    fn has_left_input(&self) -> bool {
        self.stream.error().is_some() && self.stream.has_buffered_input()
    }
}

/// What a change of the stream causes. Run it when no lock is held.
#[must_use]
pub(crate) struct Wake {
    wakers: [Option<Waker>; 2],
    phase: Phase,
    work: bool,
}

impl Wake {
    pub(crate) fn run(self, cell: &StreamCell) {
        cell.phase.send_if_modified(|phase| {
            let moves_on = phase.rank() < self.phase.rank();
            if moves_on {
                *phase = self.phase;
            }
            moves_on
        });
        if self.work {
            cell.work.notify_one();
        }
        for waker in self.wakers.into_iter().flatten() {
            waker.wake();
        }
    }
}

/// What the writer task does next.
enum Step {
    /// Send the frame in the buffer.
    Frame,
    Ping,
    Rekey,
    /// Both sides are finished: close the session.
    Finish,
    /// The stream failed. Its close is somebody else's job.
    Over,
    Wait,
}

/// The stream of one session, shared by the application's handle and the tasks.
pub(crate) struct StreamCell {
    state: Mutex<State>,
    /// Wakes the writer task.
    work: Notify,
    phase: watch::Sender<Phase>,
    /// Set when the writer task has ended.
    written: watch::Sender<bool>,
    access: RosterAccess,
    required_cap: Mutex<Option<String>>,
    /// [`StreamCell::roster_seen`] at the last look before a read.
    read_at: Mutex<Option<(u64, u64, u64)>>,
    activity: IdleActivity,
    /// The application can end the stream outside the runtime.
    runtime: Handle,
    born: Instant,
    /// When the peer was heard last, in ms since `born`.
    heard_ms: AtomicU64,
    ping_due: AtomicBool,
    rekey_due: AtomicBool,
}

impl StreamCell {
    fn new(
        stream: ByteStream,
        access: RosterAccess,
        required_cap: Option<String>,
        activity: IdleActivity,
    ) -> Self {
        Self {
            state: Mutex::new(State {
                stream,
                unreadable: None,
                reader: None,
                writer: None,
            }),
            work: Notify::new(),
            phase: watch::Sender::new(Phase::Opening),
            written: watch::Sender::new(false),
            access,
            required_cap: Mutex::new(required_cap),
            read_at: Mutex::new(None),
            activity,
            runtime: Handle::current(),
            born: Instant::now(),
            heard_ms: AtomicU64::new(0),
            ping_due: AtomicBool::new(false),
            rekey_due: AtomicBool::new(false),
        }
    }

    pub(crate) const fn access(&self) -> &RosterAccess {
        &self.access
    }

    fn change<R>(&self, change: impl FnOnce(&mut ByteStream) -> R) -> (R, Wake) {
        let mut state = lock(&self.state);
        let changed = change(&mut state.stream);
        let wake = Wake {
            wakers: [state.reader.take(), state.writer.take()],
            phase: Phase::of(&state.stream),
            work: true,
        };
        (changed, wake)
    }

    /// Hands the stream what the session holds for it. The flag tells that this ended it.
    pub(crate) fn drain<R>(&self, drain: impl FnOnce(&mut ByteStream) -> R) -> (bool, Wake) {
        self.change(|stream| {
            let was_live = stream.error().is_none();
            drain(stream);
            was_live && stream.error().is_some()
        })
    }

    pub(crate) fn attach(
        &self,
        attach: impl FnOnce(&mut ByteStream) -> Result<(), StreamError>,
    ) -> Result<(), StreamError> {
        attach(&mut lock(&self.state).stream)
    }

    /// Ends the stream with a local cause; `false` when it was over before.
    pub(crate) fn fail(&self, err: StreamError) -> bool {
        self.end(|stream| stream.fail(err))
    }

    /// [`Self::fail`] for a lost transport: input that the peer finished stays readable.
    fn disconnect(&self, err: StreamError) -> bool {
        self.end(|stream| stream.disconnect(err))
    }

    fn end(&self, end: impl FnOnce(&mut ByteStream)) -> bool {
        let (ended, wake) = self.change(|stream| {
            let live = !Phase::of(stream).is_over();
            end(stream);
            live
        });
        wake.run(self);
        ended
    }

    fn is_over(&self) -> bool {
        Phase::of(&lock(&self.state).stream).is_over()
    }

    /// Waits until the writer task has ended.
    pub(crate) async fn written(&self) {
        let mut written = self.written.subscribe();
        let _ = written.wait_for(|written| *written).await;
    }

    pub(crate) fn error(&self) -> Option<StreamError> {
        lock(&self.state).stream.error()
    }

    /// Whether a stream that failed still has bytes to read: input that the peer finished
    /// before. The end of the input alone is none.
    pub(crate) fn has_left_input(&self) -> bool {
        lock(&self.state).has_left_input()
    }

    /// [`Self::drop_input`], unless nothing is left: an end that is still unread then stays.
    fn drop_left_input(&self, cause: StreamError) {
        self.drop_input_if(cause, State::has_left_input);
    }

    /// Drops what the application has not read. Every read fails with `cause` from now on.
    fn drop_input(&self, cause: StreamError) {
        self.drop_input_if(cause, |_| true);
    }

    fn drop_input_if(&self, cause: StreamError, applies: impl FnOnce(&State) -> bool) {
        let wake = {
            let mut state = lock(&self.state);
            if !applies(&state) {
                return;
            }
            state.unreadable.get_or_insert(cause);
            state.stream.discard_reads();
            Wake {
                wakers: [state.reader.take(), None],
                phase: Phase::of(&state.stream),
                work: true,
            }
        };
        wake.run(self);
    }

    /// Ends the stream for the local side, and drops input that the peer finished before. `false`
    /// when it was over before.
    fn abort(&self) -> bool {
        let ended = self.fail(StreamError::Closed);
        self.drop_left_input(StreamError::Closed);
        ended
    }

    /// Notes that the peer sent something.
    pub(crate) fn heard(&self) {
        let now = u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.heard_ms.store(now, Ordering::Release);
    }

    pub(crate) fn silence(&self) -> Duration {
        let heard = Duration::from_millis(self.heard_ms.load(Ordering::Acquire));
        self.born.elapsed().saturating_sub(heard)
    }

    fn ask(&self, flag: &AtomicBool) {
        flag.store(true, Ordering::Release);
        self.work.notify_one();
    }

    fn next_step(&self, frame: &mut Vec<u8>) -> Step {
        if self.error().is_some() {
            return Step::Over;
        }
        if self.ping_due.swap(false, Ordering::AcqRel) {
            return Step::Ping;
        }
        if self.rekey_due.swap(false, Ordering::AcqRel) {
            return Step::Rekey;
        }
        let mut state = lock(&self.state);
        if state.stream.poll_transmit(frame) {
            // Our OPEN can be the one that opens the stream.
            let wake = Wake {
                wakers: [None, state.writer.take()],
                phase: Phase::of(&state.stream),
                work: false,
            };
            drop(state);
            wake.run(self);
            return Step::Frame;
        }
        match Phase::of(&state.stream) {
            Phase::Done => Step::Finish,
            Phase::Failed(_) => Step::Over,
            Phase::Opening | Phase::Open => Step::Wait,
        }
    }

    fn poll_read(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (read, work) = {
            let mut state = lock(&self.state);
            if let Some(err) = state.unreadable {
                return Poll::Ready(Err(io_error(err)));
            }
            let read = state.stream.read(buf.initialize_unfilled());
            if matches!(read, Ok(ReadOutcome::Pending)) {
                state.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            (read, state.stream.wants_transmit())
        };
        if work {
            self.work.notify_one();
        }
        if let ReadOutcome::Data(n) = read.map_err(io_error)? {
            buf.advance(n);
            self.activity.touch();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write(&self, cx: &Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let (written, work) = {
            let mut state = lock(&self.state);
            let written = state.stream.write(data);
            if written == Ok(0) && !data.is_empty() {
                state.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            (written, state.stream.wants_transmit())
        };
        if work {
            self.work.notify_one();
        }
        Poll::Ready(written.map_err(io_error))
    }

    /// [`roster_count`], and the revision of the roster of this stream: that one moves when
    /// another roster takes its place, however long ago it was changed.
    fn roster_seen(&self, grants: u64) -> (u64, u64, u64) {
        let rev = lock(self.access.roster()).revision();
        (roster_count(), rev, grants)
    }

    /// The error of a stream that failed, for calls that move no bytes.
    fn check(&self) -> io::Result<()> {
        self.error().map_or(Ok(()), |err| Err(io_error(err)))
    }
}

/// Moves with each change of a roster of this process, also one that raises no signal. Both parts
/// only rise, so two equal sums mean that nothing changed in between.
fn roster_count() -> u64 {
    admission_count().wrapping_add(Roster::last_revision())
}

fn io_error(err: StreamError) -> io::Error {
    io::Error::new(err.io_kind(), err)
}

/// Who polls the session for the application's `next_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handover {
    /// `next_event` itself.
    Free,
    /// Still `next_event`: an open checks whether it may go on.
    Claimed,
    /// Nobody: an open waits for the read half.
    Wanted,
    /// The reader task, for good.
    Pumped,
}

#[derive(Default)]
struct Events {
    queue: VecDeque<SessionEvent>,
    /// One `Closed` is reported, whichever side sent the first one.
    closed: bool,
    ended: bool,
    error: Option<RuntimeError>,
}

/// The place of the stream in its session.
pub(crate) struct Attached {
    cell: OnceLock<Arc<StreamCell>>,
    /// Set by a `shutdown` that found the stream. From then on only its end is sealed.
    shut_down: AtomicBool,
    handover: watch::Sender<Handover>,
    events: Mutex<Events>,
    arrived: Notify,
}

impl Default for Attached {
    fn default() -> Self {
        Self {
            cell: OnceLock::new(),
            shut_down: AtomicBool::new(false),
            handover: watch::Sender::new(Handover::Free),
            events: Mutex::default(),
            arrived: Notify::new(),
        }
    }
}

impl Attached {
    pub(crate) fn cell(&self) -> Option<&Arc<StreamCell>> {
        self.cell.get()
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        self.shut_down.load(Ordering::Acquire)
    }

    /// Call it with `core` locked, once the core has taken the stream.
    pub(crate) fn set(&self, cell: &Arc<StreamCell>) {
        let _in_order = lock(&self.events);
        let _ = self.cell.set(Arc::clone(cell));
    }

    /// [`Self::cell`], in one order with [`Self::set`]: a stream that this misses is set by
    /// someone who then sees everything that the caller did before.
    fn cell_in_order(&self) -> Option<&Arc<StreamCell>> {
        let _in_order = lock(&self.events);
        self.cell.get()
    }

    fn claim(&self) -> Result<Claim<'_>, StreamError> {
        let claimed = self.cell.get().is_none()
            && self.handover.send_if_modified(|now| {
                let free = *now == Handover::Free;
                if free {
                    *now = Handover::Claimed;
                }
                free
            });
        if claimed {
            Ok(Claim(self))
        } else {
            Err(StreamError::AlreadyOpen)
        }
    }

    pub(crate) fn push(&self, event: SessionEvent) {
        if matches!(
            event,
            SessionEvent::PongReceived(_) | SessionEvent::Rekeyed { .. }
        ) {
            return;
        }
        {
            let mut events = lock(&self.events);
            if events.ended {
                return;
            }
            if matches!(event, SessionEvent::Closed { .. })
                && std::mem::replace(&mut events.closed, true)
            {
                return;
            }
            if events.queue.len() >= MAX_EVENTS {
                events.queue.pop_front();
            }
            events.queue.push_back(event);
        }
        self.arrived.notify_waiters();
    }

    fn finish(&self, error: Option<RuntimeError>) {
        {
            let mut events = lock(&self.events);
            if !std::mem::replace(&mut events.ended, true) {
                events.error = error;
            }
        }
        self.arrived.notify_waiters();
    }

    async fn next(&self) -> Result<Option<SessionEvent>, RuntimeError> {
        loop {
            let arrived = self.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            {
                let mut events = lock(&self.events);
                if let Some(event) = events.queue.pop_front() {
                    return Ok(Some(event));
                }
                if events.ended {
                    return events.error.take().map_or(Ok(None), Err);
                }
            }
            arrived.await;
        }
    }
}

/// Held by an open. Dropped before the pump has the read half, it gives `next_event` its place
/// back.
struct Claim<'a>(&'a Attached);

impl Claim<'_> {
    /// Asks a parked `next_event` for the read half.
    fn want(&self) {
        self.0.handover.send_replace(Handover::Wanted);
    }

    fn keep(self) {
        self.0.handover.send_replace(Handover::Pumped);
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.handover.send_if_modified(|now| {
            let open = *now != Handover::Pumped;
            if open {
                *now = Handover::Free;
            }
            open
        });
    }
}

/// `next_event` of a stream session. It reads until the stream is opened, then takes what the
/// reader task queues. An open that needs the read half does not end a poll.
pub(crate) async fn next_event<C: SessionCore>(
    shared: &Arc<Shared<C>>,
    reader: &AsyncMutex<ReadHalf>,
    ctx: &PollContext<'_>,
    roster: &Mutex<tendril_core::roster::Roster>,
    mut now_fn: impl FnMut() -> u64,
) -> Result<Option<SessionEvent>, RuntimeError> {
    let attached = &shared.attached;
    let mut handover = attached.handover.subscribe();
    loop {
        let now = *handover.borrow_and_update();
        match now {
            Handover::Pumped => return attached.next().await,
            Handover::Wanted => {
                // The sender lives as long as the session.
                let _ = handover.changed().await;
            }
            Handover::Free | Handover::Claimed => {
                let poll = async {
                    let mut read = reader.lock().await;
                    shared.next_event(&mut read, ctx, roster, &mut now_fn).await
                };
                // A dropped poll loses nothing.
                tokio::select! {
                    biased;
                    _ = handover.changed() => {}
                    polled = poll => return polled,
                }
            }
        }
    }
}

/// What a session gives to [`open`].
pub(crate) struct Opener<C: SessionCore> {
    pub(crate) shared: Arc<Shared<C>>,
    pub(crate) reader: Arc<AsyncMutex<ReadHalf>>,
    pub(crate) activity: IdleActivity,
    pub(crate) ingest: IngestSlot,
    pub(crate) store: Option<StateStore>,
    pub(crate) peer_id: String,
    /// The keepalive jitter of a Wire v2 session.
    pub(crate) jitter: Option<ScheduleJitterPolicy>,
    /// Defaults with the chunk size that the session can seal.
    pub(crate) base: ByteStreamConfig,
    /// The session itself, which the stream keeps open.
    pub(crate) session: Arc<dyn Send + Sync>,
}

/// Opens the stream of a session, once.
pub(crate) async fn open<C: SessionCore>(
    from: Opener<C>,
    access: RosterAccess,
    cfg: SessionStreamConfig,
) -> Result<SessionStream, RuntimeError> {
    let shared = &from.shared;
    if !shared.is_stream() {
        return Err(StreamError::NotNegotiated.into());
    }
    let claim = shared.attached.claim().map_err(|err| {
        let over = shared.attached.cell().is_some_and(|cell| cell.is_over());
        // The session of a stream that is over ends too.
        if over || shared.is_ending() {
            StreamError::Closed
        } else {
            err
        }
    })?;
    let stream = cfg.byte_stream(from.base)?;
    let accepted = matches!(
        lock(&shared.core).peer(),
        Ok(SessionPeer::Device(_) | SessionPeer::Share(_))
    );
    let keepalive = cfg.keepalive_of(accepted);
    let deadline = Instant::now() + cfg.open_timeout;
    let cell = Arc::new(StreamCell::new(
        stream,
        access,
        cfg.required_cap,
        from.activity.clone(),
    ));
    let pump = Arc::new(Pump {
        shared: Arc::clone(shared),
        cell: Arc::clone(&cell),
        keepalive,
        jitter: from.jitter,
    });

    let cap = lock(&cell.required_cap).clone();
    if let Err(err) = pump.look(cap.as_deref()) {
        // Attached all the same: an earlier cause wins, and the peer learns why.
        shared.attach_stream(&cell)?;
        pump.end(err);
        shared.transport_closed().await;
        return Err(err.into());
    }

    claim.want();
    let read = async {
        let mut read = from.reader.lock_owned().await;
        shared.settle_reader(&mut read).await;
        read
    };
    let read = timeout_at(deadline, read)
        .await
        .map_err(|_| StreamError::OpenTimeout)?;
    shared.attach_stream(&cell)?;
    claim.keep();
    if shared.is_shut_down() {
        shut_down(shared);
        shared.reset_stream(ResetCode::Cancelled);
        shared.transport_closed().await;
        return Err(StreamError::Closed.into());
    }
    pump.start(read, from.ingest, from.store);

    let stream = SessionStream {
        cell,
        pump: Arc::clone(&pump) as Arc<dyn Control>,
        peer_id: from.peer_id,
        session: Some(from.session),
    };
    let mut phase = stream.cell.phase.subscribe();
    let opened = timeout_at(
        deadline,
        phase.wait_for(|phase| !matches!(phase, Phase::Opening)),
    )
    .await
    .map(|phase| phase.map_or(Phase::Failed(StreamError::Closed), |phase| *phase));
    match opened {
        Ok(Phase::Failed(err)) => Err(err.into()),
        Ok(_) => {
            // The wait can have been longer than the grant, and an OPEN that is on its way to the
            // peer says nothing about the path.
            cap.map_or_else(|| pump.live(), |cap| pump.require(cap))?;
            Ok(stream)
        }
        Err(_) => {
            pump.end(StreamError::OpenTimeout);
            Err(StreamError::OpenTimeout.into())
        }
    }
}

/// `shutdown` of a session. A stream that is open ends as [`SessionStream::abort`] ends it, and
/// waiting `next_event` calls end. Takes no lock that is held while the roster is locked.
pub(crate) fn shut_down<C: SessionCore>(shared: &Arc<Shared<C>>) {
    let cell = shared.attached.cell().or_else(|| {
        shared.stop(Stop::Shutdown);
        // An open that attaches its stream after this look finds the stop.
        shared.attached.cell_in_order()
    });
    let Some(cell) = cell else {
        return;
    };
    // Before the abort: a task that it wakes reports the close, which no poll should get any more.
    shared.attached.finish(None);
    cell.abort();
    shared.attached.shut_down.store(true, Ordering::Release);
    // The last frames and the CLOSE of a stream that both sides finished still leave.
    if cell.error().is_some() {
        reset_soon(shared, cell);
    }
}

/// Tells the peer about an abort, in a task: the caller can hold the lock of the roster, and a
/// close that already runs waits for it.
fn reset_soon<C: SessionCore>(shared: &Arc<Shared<C>>, cell: &StreamCell) {
    let shared = Arc::clone(shared);
    cell.runtime
        .spawn(async move { shared.reset_stream(ResetCode::Cancelled) });
}

/// The tasks of one open stream, for either wire.
struct Pump<C: SessionCore> {
    shared: Arc<Shared<C>>,
    cell: Arc<StreamCell>,
    keepalive: Option<Duration>,
    jitter: Option<ScheduleJitterPolicy>,
}

/// What the application's handle needs of a [`Pump`].
trait Control: Send + Sync {
    /// Ends a live stream with `err` and tells the peer.
    fn end(&self, err: StreamError);
    /// [`SessionStream::abort`].
    fn abort(&self);
    /// Makes `cap` the capability of the gate. `Ok` only when the grant allows it now and the
    /// stream is live; else the stream ends and gives no more input.
    fn require(&self, cap: String) -> Result<(), StreamError>;
    /// Checks the peer before bytes of it are handed out. Call it with nothing locked.
    fn look_before_read(&self);
    /// Drops `session` when the stream has finished, after `linger` at the latest, and its CLOSE
    /// is sent.
    fn finish_later(self: Arc<Self>, linger: Duration, session: Arc<dyn Send + Sync>);
}

impl<C: SessionCore> Control for Pump<C> {
    fn end(&self, err: StreamError) {
        // Only a missing capability is one for the peer; the rest can work another time.
        let code = match err {
            StreamError::Denied => ResetCode::CapabilityDenied,
            StreamError::Reset => ResetCode::Internal,
            _ => ResetCode::Cancelled,
        };
        if self.cell.fail(err) {
            let _entered = self.cell.runtime.enter();
            self.shared.reset_stream(code);
        }
    }

    fn abort(&self) {
        if self.cell.abort() {
            reset_soon(&self.shared, &self.cell);
        }
    }

    fn require(&self, cap: String) -> Result<(), StreamError> {
        *lock(&self.cell.required_cap) = Some(cap.clone());
        let allowed = {
            let _entered = self.cell.runtime.enter();
            self.look(Some(&cap))
        };
        // The grant can outlive the stream.
        let answer = self.cell.error().map_or(allowed, Err);
        let Err(refused) = answer.and_then(|()| self.live()) else {
            return Ok(());
        };
        self.cell.drop_input(refused);
        self.end(refused);
        Err(refused)
    }

    fn look_before_read(&self) {
        // Read before the look, so a change after it is met by the next read.
        let seen = self.cell.roster_seen(self.shared.grant_changes());
        if *lock(&self.cell.read_at) == Some(seen)
            && !self.shared.peer.is_expired_at(current_unix_secs())
        {
            return;
        }
        let _entered = self.cell.runtime.enter();
        let over = self.cell.is_over();
        self.look_again(over);
        // A stream that ended meanwhile was not looked at for what it left.
        if !over && self.cell.is_over() {
            self.look_again(true);
        }
        *lock(&self.cell.read_at) = Some(seen);
    }

    fn finish_later(self: Arc<Self>, linger: Duration, session: Arc<dyn Send + Sync>) {
        let runtime = self.cell.runtime.clone();
        runtime.spawn(async move {
            let mut phase = self.cell.phase.subscribe();
            if timeout(linger, phase.wait_for(Phase::is_over))
                .await
                .is_err()
            {
                self.end(StreamError::Timeout);
            }
            // The one of an abort can be on its way still.
            if self.cell.error().is_some() {
                self.shared.reset_stream(ResetCode::Cancelled);
            }
            self.cell.written().await;
            self.shared.transport_closed().await;
            drop(session);
        });
    }
}

impl<C: SessionCore> Pump<C> {
    /// Fails for a stream that is over and for a session that is lost, stopping or closing: with
    /// the cause, or with [`StreamError::Closed`] while there is none yet.
    fn live(&self) -> Result<(), StreamError> {
        // Before the phase: what ends the session records the cause first.
        let ending = self.shared.is_ending();
        let phase = Phase::of(&lock(&self.cell.state).stream);
        match phase {
            Phase::Failed(err) => Err(err),
            Phase::Done => Err(StreamError::Closed),
            Phase::Opening | Phase::Open if ending => Err(StreamError::Closed),
            Phase::Opening | Phase::Open => Ok(()),
        }
    }

    /// Looks the peer up, and the capability in its grant. A peer that is not admitted gets its
    /// CLOSE from this; for a missing capability the caller ends the stream.
    fn look(&self, cap: Option<&str>) -> Result<(), StreamError> {
        let roster = self.cell.access.roster();
        self.shared.check_stream(current_unix_secs(), roster, cap)
    }

    /// One look of the guard. A failure ends the stream, or what a stream that is over left to
    /// read.
    fn look_again(&self, over: bool) {
        let cap = lock(&self.cell.required_cap).clone();
        if !over {
            if let Err(err) = self.look(cap.as_deref()) {
                self.end(err);
            }
            return;
        }
        let roster = self.cell.access.roster();
        let left = self
            .shared
            .check_left_input(current_unix_secs(), roster, cap.as_deref());
        if let Err(err) = left {
            self.cell.drop_left_input(err);
        }
    }

    fn start(
        self: &Arc<Self>,
        read: OwnedMutexGuard<ReadHalf>,
        ingest: IngestSlot,
        store: Option<StateStore>,
    ) {
        let reader = ReaderTask(Arc::clone(self));
        tokio::spawn(reader.run(read, ingest, store));
        let writer = WriterTask(Arc::clone(self));
        tokio::spawn(writer.run());
        tokio::spawn(Arc::clone(self).guard());
    }

    async fn guard(self: Arc<Self>) {
        let mut phase = self.cell.phase.subscribe();
        let mut tick = interval_at(Instant::now() + GUARD_INTERVAL, GUARD_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut rosters = roster_changes();
        let mut load: Option<JoinHandle<()>> = None;
        let mut ping_at = self.next_ping();
        loop {
            let over = phase.borrow_and_update().is_over();
            if over && !self.cell.has_left_input() {
                return;
            }
            let tick_due = tokio::select! {
                biased;
                _ = phase.wait_for(Phase::is_over), if !over => continue,
                () = sleep_until_some(ping_at), if !over => {
                    self.cell.ask(&self.cell.ping_due);
                    ping_at = self.next_ping();
                    continue;
                }
                // The reader looks the peer up then too, but it can be busy with a store.
                Ok(()) = rosters.changed() => None,
                () = self.shared.grant_notify.notified() => None,
                due = tick.tick() => Some(due),
            };
            self.look_again(over);
            // After the check: a load replaces what the application changed in memory only. One at
            // a time, and nobody waits for it: a finished one raises the roster signal.
            let access = &self.cell.access;
            let may_load =
                access.store().is_some() && load.as_ref().is_none_or(JoinHandle::is_finished);
            if tick_due.is_some() && may_load {
                let access = access.clone();
                load = Some(tokio::task::spawn_blocking(move || access.follow_store()));
            }
            if over {
                continue;
            }
            if let Some((interval, due)) = self.keepalive.zip(tick_due) {
                if due.elapsed() > KEEPALIVE_GRACE {
                    // This process was stopped: what the peer sent meanwhile is still unread.
                    self.cell.heard();
                    self.cell.ask(&self.cell.ping_due);
                } else if self.cell.silence() > interval + KEEPALIVE_GRACE {
                    self.end(StreamError::Timeout);
                }
            }
            // Each sealed frame brings a due REKEY along. This is for a stream that sends none.
            if self.shared.rekey_is_due() {
                self.cell.ask(&self.cell.rekey_due);
            }
        }
    }

    fn next_ping(&self) -> Option<Instant> {
        let longest = self.keepalive?;
        let delay = self.jitter.as_ref().and_then(|jitter| {
            let longest = u64::try_from(longest.as_millis()).ok()?;
            let middle = longest * 10_000 / (10_000 + u64::from(jitter.ping_jitter_bps));
            let policy = ScheduleJitterPolicy {
                ping_interval_ms: middle.max(1),
                ..*jitter
            };
            policy.next_ping_delay_ms().ok().map(Duration::from_millis)
        });
        Some(Instant::now() + delay.unwrap_or(longest).min(longest))
    }
}

struct ReaderTask<C: SessionCore>(Arc<Pump<C>>);

impl<C: SessionCore> ReaderTask<C> {
    async fn run(
        self,
        mut read: OwnedMutexGuard<ReadHalf>,
        ingest: IngestSlot,
        store: Option<StateStore>,
    ) {
        let Pump { shared, cell, .. } = &*self.0;
        let ctx = PollContext {
            activity: &cell.activity,
            ingest: &ingest,
            store: store.as_ref(),
            #[cfg(feature = "webrtc")]
            webrtc: &Mutex::new(None),
        };
        let error = loop {
            let polled = shared
                .next_event(&mut read, &ctx, cell.access.roster(), current_unix_secs)
                .await;
            match polled {
                Ok(Some(event)) => shared.attached.push(event),
                Ok(None) => break None,
                Err(err) => break Some(err),
            }
        };
        shared.drain_stream();
        shared.attached.finish(error);
    }
}

impl<C: SessionCore> Drop for ReaderTask<C> {
    fn drop(&mut self) {
        self.0.cell.fail(StreamError::Closed);
        self.0.shared.attached.finish(None);
    }
}

struct WriterTask<C: SessionCore>(Arc<Pump<C>>);

impl<C: SessionCore> WriterTask<C> {
    async fn run(self) {
        let Pump { shared, cell, .. } = &*self.0;
        let mut frame = Vec::new();
        loop {
            let sent = match cell.next_step(&mut frame) {
                Step::Frame => {
                    let sent = shared
                        .write_stream_frame(&frame, cell.access.roster())
                        .await;
                    cell.activity.touch();
                    sent
                }
                step @ (Step::Ping | Step::Rekey) => {
                    let sent = if matches!(step, Step::Ping) {
                        shared.write_ping().await
                    } else {
                        shared.write_rekey().await
                    };
                    // The last frames of a finished stream still have to leave.
                    if shared.attached.is_shut_down() {
                        continue;
                    }
                    sent
                }
                Step::Finish => {
                    shared.finish_stream().await;
                    return;
                }
                Step::Over => return,
                Step::Wait => {
                    frame = Vec::new();
                    cell.work.notified().await;
                    continue;
                }
            };
            match sent {
                Ok(()) => {}
                Err(RuntimeError::Timeout(_)) => {
                    cell.disconnect(StreamError::Timeout);
                    return;
                }
                // The reader finds out what the peer said last, and ends the stream.
                Err(_) if shared.is_ending() => return,
                Err(err) => {
                    tracing::debug!(error = %err, "stream frame not sent");
                    self.0.end(StreamError::Reset);
                    return;
                }
            }
        }
    }
}

impl<C: SessionCore> Drop for WriterTask<C> {
    fn drop(&mut self) {
        self.0.cell.written.send_replace(true);
    }
}

/// The byte stream of a session that negotiated `stream/v1`: one per session, full-duplex, with
/// a separate end for each direction.
///
/// - A write returns when its bytes are in a local buffer of 256 KiB. They leave as far as the
///   peer has read what came before. `flush` does not wait for that.
/// - `shutdown` ends the write side: every accepted byte still leaves, then the end of the
///   stream. Reading goes on. It does not wait either.
/// - A read returns 0 only when the peer ended its side. A connection that is cut is an error,
///   never an end.
/// - Bytes are checked when they are read: once the roster no longer admits the peer, a read fails
///   and the rest is dropped. Do not hold the lock of the roster while you read: a read can take it.
/// - An `Ok` of [`Self::close`] means that the peer has read or discarded everything. Only an
///   answer from the peer's application proves that the bytes were used.
///
/// Every call works on a shared reference too: `&SessionStream` implements [`AsyncRead`] and
/// [`AsyncWrite`], so [`Self::abort`], [`Self::close`] and [`Self::set_required_cap`] can run
/// beside a blocked read. Use one reader and one writer at a time: of two calls that wait in the
/// same direction, only the later one is woken.
///
/// An I/O error carries the [`StreamError`] as its source ([`io::Error::get_ref`]); the first
/// cause stays.
///
/// The stream keeps its session open. Dropping it after `shutdown` lets it finish in the
/// background for up to 10 s; dropping it before aborts it. When the stream ends, the session
/// ends too.
pub struct SessionStream {
    cell: Arc<StreamCell>,
    pump: Arc<dyn Control>,
    peer_id: String,
    /// Taken on drop.
    session: Option<Arc<dyn Send + Sync>>,
}

impl fmt::Debug for SessionStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionStream")
            .field("peer_id", &self.peer_id)
            .field("stream", &lock(&self.cell.state).stream)
            .finish_non_exhaustive()
    }
}

impl SessionStream {
    /// Ends the write side, drops unread and later input, and waits until the peer has read or
    /// discarded everything and has ended its side too, for `linger` at most.
    ///
    /// `Ok` means exactly that. It is no proof of delivery: a peer that calls `close` itself
    /// drops what it has not read, and both sides still get `Ok`. After `linger` the stream is
    /// aborted and this fails with [`StreamError::Timeout`], also when only the last frames for
    /// the peer are not written yet; a stream that ended early gives its cause.
    pub async fn close(&self, linger: Duration) -> Result<(), RuntimeError> {
        let ((), wake) = self.cell.change(|stream| {
            stream.shutdown_write();
            stream.discard_reads();
        });
        wake.run(&self.cell);
        let mut phase = self.cell.phase.subscribe();
        let in_time = timeout(linger, async {
            let _ = phase.wait_for(Phase::is_over).await;
            // An application that exits now has sent its last frames.
            self.cell.written().await;
        })
        .await
        .is_ok();
        self.pump.end(StreamError::Timeout);
        match self.cell.error() {
            Some(err) => Err(err.into()),
            None if in_time => Ok(()),
            None => Err(StreamError::Timeout.into()),
        }
    }

    /// Waits until the stream is over, and changes nothing: `Ok` when both sides have finished,
    /// else the first cause.
    ///
    /// Also wakes for a revoke while nobody reads or writes. Any number of callers can wait, also
    /// after the end, and a dropped wait loses nothing. A peer that ends its side does not finish
    /// the stream before this side has read or discarded what it sent.
    pub async fn ended(&self) -> Result<(), RuntimeError> {
        let mut phase = self.cell.phase.subscribe();
        let _ = phase.wait_for(Phase::is_over).await;
        self.cell.error().map_or(Ok(()), |err| Err(err.into()))
    }

    /// Ends the stream at once, in both directions. Never blocks. Local calls then fail with
    /// [`StreamError::Closed`] and the peer's with [`StreamError::Reset`]. A stream that was over
    /// keeps its cause, but what the peer had sent can no longer be read.
    pub fn abort(&self) {
        self.pump.abort();
    }

    /// How many tasks still work for the stream.
    #[cfg(test)]
    pub(crate) fn tasks(&self) -> usize {
        Arc::strong_count(&self.pump) - 1
    }

    /// The authenticated peer: its device id, or its host id on the side that dialed.
    #[must_use]
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Makes `cap` the capability that the session's grant must allow from now on, in place of
    /// [`SessionStreamConfig::required_cap`]. It is checked at once and then every second.
    ///
    /// For a host that reads from the stream what the peer wants, and acts on the answer. `Ok`
    /// means that the stream is live and that the grant allows exactly `cap` now. Otherwise this
    /// fails: with [`StreamError::Denied`], or with the cause of a stream that is over, also
    /// when it ended cleanly. The stream then ends on both sides, and what the peer has sent
    /// can no longer be read. Do not hold the lock of the roster: this takes it.
    pub fn set_required_cap(&self, cap: impl Into<String>) -> Result<(), RuntimeError> {
        self.pump.require(cap.into()).map_err(RuntimeError::from)
    }
}

impl AsyncRead for &SessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.pump.look_before_read();
        self.cell.poll_read(cx, buf)
    }
}

impl AsyncWrite for &SessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.cell.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.cell.check())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ((), wake) = self.cell.change(ByteStream::shutdown_write);
        wake.run(&self.cell);
        Poll::Ready(self.cell.check())
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self).poll_read(cx, buf)
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut &*self).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self).poll_shutdown(cx)
    }
}

/// After `shutdown` the stream finishes in the background, in tasks on the tokio runtime that
/// opened it: for 10 s at most until both sides have finished, else it is aborted, and then until
/// the last frames and the CLOSE are written or their limits have passed. The session stays open
/// for that long. A runtime that stops earlier ends it, and the peer then reads a cut connection.
///
/// Without `shutdown` before it, a drop is [`SessionStream::abort`]. `shutdown` of the session
/// ends a background finish at once and tells the peer.
impl Drop for SessionStream {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        let (unfinished, wake) = self.cell.change(|stream| {
            // Without a shutdown the write side still takes bytes.
            let unfinished = stream.write(&[]).is_ok();
            if !unfinished {
                stream.discard_reads();
            }
            unfinished
        });
        wake.run(&self.cell);
        if unfinished {
            self.abort();
        }
        Arc::clone(&self.pump).finish_later(DROP_LINGER, session);
    }
}
