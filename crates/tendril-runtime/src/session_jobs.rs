//! What a split session shares with the short tasks that work for it.
//!
//! `next_event` only reads. It hands every write, store and close to one of these tasks, so a
//! caller that drops a poll cancels none of them, and a peer that does not read blocks no poll.
//!
//! Locks are taken in the order `reader` -> `writer` -> `core` -> `roster` -> the open stream
//! ([`StreamCell`]) -> `pending_events`, and only `reader` and `writer` are held across an
//! `.await`. A frame is sealed only by code
//! that holds `writer`, and is written before that lock is released. The state of the close is
//! locked before `core`.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use tendril_core::crypto::{HybridSigningPublicKey, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, RevocationList, check_delivered_size};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::SessionRoute;
use tendril_core::refusal::RefusalMode;
use tendril_core::roster::Roster;
use tendril_core::routes::RouteSet;
use tendril_core::session::{
    REKEY_MAX_AGE_MS, RekeyDirection, SessionCloseCode, SessionPeer, StreamClose,
};
use tendril_core::stream::{ByteStream, ResetCode, StreamError, StreamFrame};
#[cfg(feature = "webrtc")]
use tendril_core::wire::PathUpgradeMsg;
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, timeout};

use crate::announce::{RosterAccess, admission_changes, note_admission_change, roster_changes};
use crate::driver::{
    IngestSlot, SessionEvent, clone_runtime_error, current_unix_secs, is_application_event,
    limit_ms, rejected_event, sleep_until_some, write_failed_event, write_protocol_chunks,
};
use crate::error::RuntimeError;
use crate::hand_out::Leftovers;
use crate::held_grant::HeldGrants;
use crate::peer_check::{PeerCheck, Waiting, data_is_next};
use crate::power::IdleActivity;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, PathReader, PathWriter};
#[cfg(feature = "webrtc")]
use crate::providers::webrtc::WebRtcUpgradeHandle;
use crate::session_stream::{Attached, StreamCell, Wake};
use crate::store::StateStore;
use crate::stream_slots::StreamPermit;

type Writer = Box<dyn PathWriter>;

/// How long a poll looks for bytes that have already arrived once the drain time is over.
const LAST_LOOK: Duration = Duration::from_millis(50);
/// How many bytes such polls take from the path at most, so that a peer which sends without a
/// pause cannot hold up the end.
const LAST_LOOK_BYTES: usize = 512 * 1024;

/// How long the end of an open stream waits for a write that is in its way.
const STREAM_END_GRACE: Duration = Duration::from_millis(100);

/// How a session ends for the poll: `None` is a plain end of the event stream.
type End = Option<RuntimeError>;

fn is_grant(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::GrantUpdated(_) | SessionEvent::GrantRejected { .. }
    )
}

fn changes_right(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::GrantUpdated(_)
            | SessionEvent::GrantRejected { .. }
            | SessionEvent::RevocationUpdated { .. }
            | SessionEvent::GroupManifestReceived(_)
            | SessionEvent::GroupRendezvousReceived(_)
            | SessionEvent::GroupBundleReceived(_)
            | SessionEvent::GroupEdgeBootstrapReceived(_)
    )
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sealed records in nonce order and the events they cause. Either every record reaches the
/// writer in this order, or the transport is given up.
#[derive(Default)]
pub(crate) struct Batch {
    pub(crate) records: Vec<Vec<u8>>,
    pub(crate) events: Vec<SessionEvent>,
}

/// A revocation list taken from a session, and whether the peer issued it (rather than this
/// host, whose own list may come back to it).
pub(crate) struct IngestedCrl {
    pub(crate) crl: RevocationList,
    pub(crate) issuer: String,
    pub(crate) issuer_pub: HybridSigningPublicKey,
    pub(crate) received: bool,
}

impl IngestedCrl {
    /// Returns whether the list was taken ([`Roster::ingest_received_crl`]).
    pub(crate) fn apply(&self, roster: &mut Roster) -> Result<bool, CoreError> {
        let crl = self.crl.clone();
        if self.received {
            roster.ingest_received_crl(crl, &self.issuer, &self.issuer_pub)
        } else {
            roster
                .ingest_crl(crl, &self.issuer, &self.issuer_pub)
                .map(|()| true)
        }
    }
}

/// What a core made of the bytes one feed gave it.
#[derive(Default)]
pub(crate) struct Fed {
    pub(crate) events: Vec<SessionEvent>,
    /// Lists for the client route ingest.
    pub(crate) crls: Vec<(String, RevocationList)>,
    /// A list for the session's own store.
    pub(crate) ingested: Option<IngestedCrl>,
    pub(crate) route_sets: Vec<RouteSet>,
    /// The error that ends the session.
    pub(crate) error: Option<RuntimeError>,
}

/// The protocol state of one established session: the Wire v1 machine or the Wire v2 core.
/// It is the only gate before sealing; once closed, every seal fails.
pub(crate) trait SessionCore: Send + 'static {
    /// Splits received bytes into inputs.
    type Framing: Default + Send;
    /// What one [`Self::feed`] takes.
    type Input: Send;
    /// What takes back a grant whose frame was not written.
    type Undo: Send;

    /// The next input, from the first `received` bytes of `buf` when bytes have just arrived,
    /// else from what is held already.
    fn next_input(
        &mut self,
        framing: &mut Self::Framing,
        buf: &[u8],
        received: Option<usize>,
    ) -> Result<Option<Self::Input>, RuntimeError>;

    /// Seals nothing: it queues what a PING is owed and records a close.
    fn feed(
        &mut self,
        input: Self::Input,
        buf: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Fed;

    /// Opens what a session that is over still holds: a frame that was opened before the first feed,
    /// `unfed`, then the whole frames in `framing`, up to a CLOSE or the first that does not open.
    /// Only messages are kept. It reads nothing from the transport.
    fn open_rest(&mut self, _framing: &mut Self::Framing, unfed: Option<Self::Input>) -> Leftovers {
        Leftovers {
            more: unfed.is_some(),
            ..Leftovers::default()
        }
    }

    fn is_closed(&self) -> bool;
    /// Closes without sealing a CLOSE.
    fn mark_closed(&mut self);
    fn owes_pong(&self) -> bool;
    fn seal_pong(&mut self, now_ms: u64) -> Result<Batch, CoreError>;
    /// Whether a feed recorded a close that is not sealed yet. Every other seal then fails.
    fn close_is_pending(&self) -> bool {
        self.pending_close().is_some()
    }
    fn pending_close(&self) -> Option<StreamClose>;
    fn seal_pending_close(&mut self) -> Result<Batch, CoreError>;
    fn seal_close(&mut self, code: u16, reason: &str, now_ms: u64) -> Result<Batch, CoreError>;
    #[cfg(feature = "webrtc")]
    fn seal_path_upgrade(&mut self, msg: &PathUpgradeMsg, now_ms: u64) -> Result<Batch, CoreError>;
    /// The device a host session grants to, by
    /// [`SessionPeer::grant_subject`](tendril_core::session::SessionPeer::grant_subject).
    fn grant_subject(&self) -> Result<&str, CoreError>;
    /// Makes `grant` the session's grant and seals its frame. A refusal changes nothing.
    fn seal_delivery(
        &mut self,
        grant: &Grant,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(Batch, Self::Undo), CoreError>;
    fn undo_delivery(&mut self, undo: Self::Undo);
    /// Checks the peer and the grant without sealing anything; a failure closes the core.
    fn check_authority(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(), CoreError>;
    /// Drops the grant of an open core when it no longer verifies. Unlike
    /// [`Self::check_authority`], it does not check the peer and never closes the core.
    fn drop_failed_grant(&mut self, now_unix: u64, roster: &Roster);
    /// Why a check dropped the grant, once per dropped grant.
    fn take_rejected_grant(&mut self) -> Option<&'static str>;
    /// Seals a REKEY when one is due.
    fn seal_due_rekey(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Batch, CoreError>;
    fn seal_rekey(&mut self, now_ms: u64) -> Result<Batch, CoreError>;
    fn seal_ping(&mut self, cookie: u64, now_ms: u64) -> Result<Batch, CoreError>;
    /// Whether the peer is admitted and the session's grant allows `cap`.
    fn authorize(&self, cap: &str, now_unix: u64, roster: &Roster) -> Result<(), CoreError>;
    /// Whether the session's grant allows `cap` for input that was received while the session was
    /// open, also after the close. It does not check the peer.
    fn check_grant_for_received_input(
        &self,
        cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError>;
    /// Wraps a core error the way this session's role reports it.
    fn runtime_error(&self, err: CoreError) -> RuntimeError;

    /// Whether every DATA payload is a stream frame.
    fn is_stream(&self) -> bool;
    fn peer(&self) -> Result<SessionPeer<'_>, CoreError>;
    /// The mode the session was accepted under.
    fn refusal_mode(&self) -> RefusalMode;
    /// Connects the application's stream, once, and gives it a held OPEN. The error tells why a
    /// stream was over before.
    fn attach_stream(&mut self, stream: &mut ByteStream) -> Result<(), StreamError>;
    /// Moves received payloads, then a recorded end, into the attached stream. A violation
    /// records its close.
    fn drain_stream(&mut self, stream: &mut ByteStream);
    /// Records a local end of the stream. The first cause stays.
    fn fail_stream(&mut self, err: StreamError);
    /// Records that the transport ended without a CLOSE.
    fn disconnect_stream(&mut self);
    /// Records the CLOSE that ends the session. The first one stays.
    fn request_close(&mut self, close: StreamClose);
    /// Seals one stream frame when `roster` still admits the peer, after a due REKEY. When it
    /// does not, this seals nothing and records the close.
    fn seal_stream_frame(
        &mut self,
        frame: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Batch, CoreError>;

    /// Checks the peer, never its grant. When `roster` no longer admits it, this ends an open
    /// stream and records the close, as [`Self::seal_stream_frame`] does.
    fn check_admitted(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        if self.is_closed() || self.close_is_pending() {
            return Ok(());
        }
        let peer = self.peer()?;
        let Err(err) = peer.check_active_at(roster, now_unix) else {
            return Ok(());
        };
        let close = StreamClose {
            code: peer.inactive_close_code(roster, now_unix, self.refusal_mode()),
            reason: "",
        };
        self.fail_stream(StreamError::PeerRevoked);
        self.request_close(close);
        Err(err)
    }
}

/// What the session is told to stop. It only ever rises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stop {
    Run,
    /// A close cuts the write that is in its way. Queued events are still delivered.
    AbortWrite,
    /// Polls end at once and nothing more is sealed, except by a close job.
    Shutdown,
}

const STREAM_OVER: StreamClose = StreamClose {
    code: SessionCloseCode::NORMAL,
    reason: "",
};

/// The records that end a stream session early: RESET `code`, then CLOSE 1000. A peer that
/// `roster` no longer admits gets only its CLOSE. Returns the CLOSE too.
pub(crate) fn seal_stream_reset(
    core: &mut impl SessionCore,
    code: ResetCode,
    now_unix: u64,
    now_ms: u64,
    roster: &Roster,
) -> (Vec<Vec<u8>>, StreamClose) {
    let mut frame = Vec::new();
    StreamFrame::Reset(code).encode_into(&mut frame);
    let reset = core.seal_stream_frame(&frame, now_unix, now_ms, roster);
    core.request_close(STREAM_OVER);
    let close = core.pending_close().unwrap_or(STREAM_OVER);
    let sealed = core.seal_pending_close();
    let records = reset
        .into_iter()
        .chain(sealed)
        .flat_map(|batch| batch.records);
    (records.collect(), close)
}

/// Resolves when an in-memory roster has changed; never without a receiver.
pub(crate) async fn changed<T>(rosters: &mut Option<watch::Receiver<T>>) {
    if let Some(rosters) = rosters
        && rosters.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

async fn stopped(stop: &mut watch::Receiver<Stop>, level: Stop) {
    if stop.wait_for(|now| *now >= level).await.is_err() {
        std::future::pending().await
    }
}

/// A CLOSE for [`Shared::start_close`].
enum CloseFrame {
    /// No CLOSE, only the end of the transport.
    Bare,
    /// The one the core recorded.
    Pending,
    /// A RESET of the open stream, then CLOSE 1000.
    Reset(ResetCode),
    Send {
        code: u16,
        reason: String,
        /// Whether the core's own `Closed` event is delivered.
        report: bool,
    },
}

/// The outcome of a close job. Any number of callers can wait, and a dropped wait loses nothing.
#[derive(Clone)]
struct CloseWait {
    done: watch::Receiver<Option<Result<(), RuntimeError>>>,
    /// Whether an earlier caller started the job.
    joined: bool,
}

impl CloseWait {
    async fn wait(&mut self) -> Result<(), RuntimeError> {
        match self.done.wait_for(Option::is_some).await.as_deref() {
            Ok(Some(Ok(()))) => Ok(()),
            Ok(Some(Err(err))) => Err(clone_runtime_error(err)),
            Ok(None) | Err(_) => Err(RuntimeError::Closed),
        }
    }
}

enum CloseState {
    Open,
    /// A CLOSE is on its way.
    Sending(CloseWait),
    /// The transport is closed without a CLOSE.
    Bare(CloseWait),
    /// Every waiter was told. The transport is closed, unless a blocked write that nobody polls
    /// still holds the writer.
    Done,
}

/// What a close job does once it has the writer.
enum CloseStep {
    /// Writes the last frame, then ends the transport.
    Write {
        batch: Batch,
        report: bool,
        /// Whether this is the CLOSE the job was started for.
        own: bool,
        /// The code and reason to report when a stream was open, also when the peer is gone
        /// already.
        closed: Option<(u16, String)>,
    },
    /// Only ends the transport.
    Bare(RuntimeError),
    /// Leaves a healthy session open: its application asked for a CLOSE that cannot be sealed.
    Reopen(RuntimeError),
}

/// Everything of a split session except its read half.
pub(crate) struct Shared<C: SessionCore> {
    pub(crate) core: Mutex<C>,
    writer: Arc<AsyncMutex<Writer>>,
    /// Received bytes that are no whole input yet, or not fed yet. Locked after the core.
    framing: Mutex<C::Framing>,
    /// An input that a feed did not take, as the session ended just before.
    unfed: Mutex<Option<C::Input>>,
    /// An input failed, so what came with it and after it is lost.
    input_failed: AtomicBool,
    /// A reader has taken an input and has not put its events in `pending_events` (or `unfed`) yet.
    input_in_hand: AtomicBool,
    pending_events: Mutex<VecDeque<SessionEvent>>,
    event_notify: Notify,
    stop: watch::Sender<Stop>,
    write_limit_ms: AtomicU64,
    /// Set by the write that broke the frame stream or the nonce sequence: until when the peer's
    /// last frames are still read.
    drain_until: OnceLock<TokioInstant>,
    /// Whether the one PONG task runs.
    pong_busy: Mutex<bool>,
    close: Mutex<CloseState>,
    /// Set while the frame of a delivered grant is written.
    undo: Mutex<Option<C::Undo>>,
    /// Moves after the session's active grant changes, so a stream read re-checks it.
    grant_changes: AtomicU64,
    pub(crate) grant_notify: Notify,
    /// The grant a client keeps from its host.
    pub(crate) held: HeldGrants,
    /// The failed peer check of a tick.
    unauthorized: OnceLock<CoreError>,
    pub(crate) peer: PeerCheck,
    is_stream: bool,
    /// The slot of an accepted stream session, freed when the session ends.
    stream_permit: Mutex<Option<StreamPermit>>,
    pub(crate) attached: Attached,
    /// When the last outgoing REKEY was written, on the clock of [`Self::elapsed_ms`].
    rekeyed_ms: AtomicU64,
    started_at: Instant,
    #[cfg(test)]
    clock_ahead_ms: AtomicU64,
}

/// What [`Shared::new`] takes over from a session that is split.
pub(crate) struct SplitFrom<C: SessionCore> {
    pub(crate) core: C,
    pub(crate) framing: C::Framing,
    pub(crate) writer: Writer,
    pub(crate) pending_events: VecDeque<SessionEvent>,
    pub(crate) write_limit: Duration,
    /// Set when a write was lost before the split.
    pub(crate) drain_until: Option<TokioInstant>,
    pub(crate) started_at: Instant,
    pub(crate) held: HeldGrants,
    pub(crate) peer: PeerCheck,
    pub(crate) stream_permit: Option<StreamPermit>,
}

impl<C: SessionCore> Shared<C> {
    pub(crate) fn new(from: SplitFrom<C>) -> Self {
        let closed = from.core.is_closed();
        // Polls still deliver what a peer sent that left with its handshake.
        let stop = if closed && !from.peer.has_left_with_handshake() {
            Stop::Shutdown
        } else {
            Stop::Run
        };
        Self {
            is_stream: from.core.is_stream(),
            stream_permit: Mutex::new(from.stream_permit.filter(|_| !closed)),
            core: Mutex::new(from.core),
            framing: Mutex::new(from.framing),
            unfed: Mutex::new(None),
            input_failed: AtomicBool::new(false),
            input_in_hand: AtomicBool::new(false),
            writer: Arc::new(AsyncMutex::new(from.writer)),
            pending_events: Mutex::new(from.pending_events),
            event_notify: Notify::new(),
            stop: watch::Sender::new(stop),
            write_limit_ms: AtomicU64::new(limit_ms(from.write_limit)),
            drain_until: from.drain_until.map_or_else(OnceLock::new, OnceLock::from),
            pong_busy: Mutex::new(false),
            close: Mutex::new(CloseState::Open),
            undo: Mutex::new(None),
            grant_changes: AtomicU64::new(0),
            grant_notify: Notify::new(),
            held: from.held,
            unauthorized: OnceLock::new(),
            peer: from.peer,
            attached: Attached::default(),
            rekeyed_ms: AtomicU64::new(0),
            started_at: from.started_at,
            #[cfg(test)]
            clock_ahead_ms: AtomicU64::new(0),
        }
    }

    pub(crate) fn write_limit(&self) -> Duration {
        Duration::from_millis(self.write_limit_ms.load(Ordering::Acquire))
    }

    pub(crate) fn set_write_limit(&self, limit: Duration) {
        self.write_limit_ms
            .store(limit_ms(limit), Ordering::Release);
    }

    pub(crate) fn grant_changes(&self) -> u64 {
        self.grant_changes.load(Ordering::Acquire)
    }

    fn note_grant_change(&self) {
        self.grant_changes.fetch_add(1, Ordering::Release);
        self.grant_notify.notify_one();
    }

    fn take_rejected_grant(&self, core: &mut C) {
        if let Some(reason) = core.take_rejected_grant() {
            self.note_grant_change();
            self.push_events(rejected_event(Some(reason)));
        }
    }

    pub(crate) fn elapsed_ms(&self) -> u64 {
        let now_ms = limit_ms(self.started_at.elapsed());
        #[cfg(test)]
        let now_ms = now_ms + self.clock_ahead_ms.load(Ordering::Acquire);
        now_ms
    }

    /// Raises the stop signal and wakes parked polls. Works without a receiver.
    pub(crate) fn stop(&self, level: Stop) {
        self.stop.send_if_modified(|now| {
            let raised = *now < level;
            *now = level.max(*now);
            raised
        });
        self.event_notify.notify_waiters();
        if level == Stop::Shutdown {
            self.held.end();
            self.free_stream_slot();
        }
    }

    pub(crate) const fn is_stream(&self) -> bool {
        self.is_stream
    }

    fn free_stream_slot(&self) {
        lock(&self.stream_permit).take();
    }

    /// Application messages do not exist on a stream session.
    pub(crate) fn check_messages(&self) -> Result<(), RuntimeError> {
        if self.is_stream {
            return Err(StreamError::StreamSession.into());
        }
        Ok(())
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        *self.stop.borrow() == Stop::Shutdown
    }

    /// Whether a write failed or was dropped part way.
    pub(crate) fn is_lost(&self) -> bool {
        self.drain_until.get().is_some()
    }

    fn is_past_drain(&self) -> bool {
        let until = self.drain_until.get();
        until.is_some_and(|until| TokioInstant::now() >= *until)
    }

    /// Lets the messages in the frames that a session which is over still holds wait for a poll.
    /// One read at most is held, and the transport is not read.
    pub(crate) fn open_rest(&self) {
        self.try_open_rest();
    }

    /// Opens remaining frames unless a reader holds an input; returns whether one did.
    fn try_open_rest(&self) -> bool {
        if self.is_stream {
            return false;
        }
        let mut core = lock(&self.core);
        if self.input_in_hand.load(Ordering::Acquire) {
            return true;
        }
        let unfed = lock(&self.unfed).take();
        let rest = core.open_rest(&mut lock(&self.framing), unfed);
        if rest.more {
            self.input_failed.store(true, Ordering::Release);
        }
        lock(&self.pending_events).extend(rest.messages.into_iter().map(SessionEvent::AppData));
        false
    }

    /// Nothing that came after an input that failed is opened, as it need not be from the peer.
    fn fail_input(&self) {
        *lock(&self.framing) = C::Framing::default();
        self.input_failed.store(true, Ordering::Release);
    }

    fn keep_unfed(&self, input: C::Input) {
        let prev = lock(&self.unfed).replace(input);
        self.input_in_hand.store(false, Ordering::Release);
        debug_assert!(prev.is_none(), "feed sets aside at most one input");
    }

    /// Takes the messages that wait for a poll, for the owner of a session that is over.
    pub(crate) fn take_waiting_data(&self) -> Leftovers {
        let in_hand = self.try_open_rest();
        let (events, withheld) = {
            let mut events = lock(&self.pending_events);
            let waiting = events.len();
            self.peer.withhold(&mut events);
            let withheld = waiting > events.len();
            (std::mem::take(&mut *events), withheld)
        };
        let mut messages = Vec::new();
        let mut dropped = 0usize;
        let mut blocked = false;
        for event in events {
            match event {
                SessionEvent::AppData(payload) if !blocked => messages.push(payload),
                SessionEvent::AppData(_) => dropped += 1,
                SessionEvent::Closed { .. } => break,
                event if changes_right(&event) => blocked = true,
                _ => {}
            }
        }
        Leftovers {
            messages,
            dropped,
            more: self.input_failed.swap(false, Ordering::AcqRel) || withheld || in_hand,
        }
    }

    /// How many messages wait for a poll.
    #[cfg(test)]
    pub(crate) fn waiting_data(&self) -> usize {
        let events = lock(&self.pending_events);
        let is_data = |event: &&SessionEvent| matches!(event, SessionEvent::AppData(_));
        events.iter().filter(is_data).count()
    }

    #[cfg(test)]
    pub(crate) fn add_waiting_data(&self, data: impl Iterator<Item = Vec<u8>>) {
        lock(&self.pending_events).extend(data.map(SessionEvent::AppData));
    }

    #[cfg(test)]
    pub(crate) fn add_waiting_event(&self, event: SessionEvent) {
        lock(&self.pending_events).push_back(event);
    }

    pub(crate) fn push_events(&self, events: Vec<SessionEvent>) {
        if events.is_empty() {
            return;
        }
        lock(&self.pending_events).extend(events);
        self.event_notify.notify_waiters();
    }

    /// Queues [`SessionEvent::RouteChanged`] unless the session is closing/closed or a
    /// [`SessionEvent::Closed`] event is already queued.
    pub(crate) fn push_route_changed(&self, route: SessionRoute) {
        if !matches!(*lock(&self.close), CloseState::Open) || self.check_writable().is_err() {
            return;
        }
        let core = lock(&self.core);
        if core.is_closed() || core.close_is_pending() {
            return;
        }
        let mut pending = lock(&self.pending_events);
        if pending
            .iter()
            .any(|event| matches!(event, SessionEvent::Closed { .. }))
        {
            return;
        }
        pending.push_back(SessionEvent::RouteChanged(route));
        drop(pending);
        drop(core);
        self.event_notify.notify_waiters();
    }

    /// [`Self::push_events`] for the events of a list that had to be stored first: the session can
    /// have ended meanwhile, and nothing comes after its close.
    fn push_stored_events(&self, events: Vec<SessionEvent>) {
        if events.is_empty() {
            return;
        }
        {
            let mut pending = lock(&self.pending_events);
            let is_close = |event: &SessionEvent| matches!(event, SessionEvent::Closed { .. });
            let at = pending.iter().position(is_close).unwrap_or(pending.len());
            let close = pending.split_off(at);
            pending.extend(events);
            pending.extend(close);
        }
        self.event_notify.notify_waiters();
    }

    fn wrap(&self, core: &C, err: CoreError) -> RuntimeError {
        if self.is_lost() {
            RuntimeError::Closed
        } else {
            core.runtime_error(err)
        }
    }

    /// Nothing may be sealed after a lost write or a stop. Only an answer under the writer lock
    /// allows a seal.
    fn check_writable(&self) -> Result<(), RuntimeError> {
        if self.attached.is_shut_down() {
            return Err(RuntimeError::Closed);
        }
        self.check_running()
    }

    /// [`Self::check_writable`] for a stream frame: the last frames of a stream that both sides
    /// finished still leave after a `shutdown`.
    fn check_frame_writable(&self) -> Result<(), RuntimeError> {
        let finished = |cell: &Arc<StreamCell>| cell.error().is_none();
        if self.attached.cell().is_some_and(finished) {
            self.check_running()
        } else {
            self.check_writable()
        }
    }

    fn check_running(&self) -> Result<(), RuntimeError> {
        if self.is_lost() || *self.stop.borrow() != Stop::Run {
            return Err(RuntimeError::Closed);
        }
        Ok(())
    }

    /// Seals and writes one batch under the writer lock. `authority` runs in between; its error
    /// leaves the session untouched. A peer that the followed roster no longer admits gets its
    /// CLOSE in place of the batch.
    pub(crate) async fn write(
        self: &Arc<Self>,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
        seal: impl FnOnce(&mut C, u64) -> Result<Batch, CoreError>,
    ) -> Result<(), RuntimeError> {
        self.write_if(Self::check_writable, authority, seal).await
    }

    async fn write_if(
        self: &Arc<Self>,
        writable: impl Fn(&Self) -> Result<(), RuntimeError>,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
        seal: impl FnOnce(&mut C, u64) -> Result<Batch, CoreError>,
    ) -> Result<(), RuntimeError> {
        // A blocked send that nobody polls can keep the writer of a session that has ended.
        writable(self)?;
        let mut writer = self.writer.lock().await;
        writable(self)?;
        authority()?;
        let batch = {
            let mut core = lock(&self.core);
            self.peer
                .check_send(&mut *core)
                .and_then(|()| seal(&mut core, self.elapsed_ms()))
                .map_err(|err| (self.wrap(&core, err), core.is_closed()))
        };
        let batch = match batch {
            Ok(batch) => batch,
            Err((err, closed)) => {
                if closed {
                    self.start_close(CloseFrame::Bare);
                } else if lock(&self.core).close_is_pending() {
                    self.start_pending_close();
                }
                return Err(err);
            }
        };
        let lost = LostWrite::armed(self);
        self.write_batch(&mut writer, batch, lost).await
    }

    async fn write_batch(
        &self,
        writer: &mut Writer,
        batch: Batch,
        mut lost: LostWrite<C>,
    ) -> Result<(), RuntimeError> {
        let mut stop = self.stop.subscribe();
        for record in &batch.records {
            write_record(writer, record, self.write_limit(), Some(&mut stop)).await?;
        }
        lost.armed = false;
        lock(&self.undo).take();
        let rekeyed = SessionEvent::Rekeyed {
            direction: RekeyDirection::Outgoing,
        };
        if batch.events.contains(&rekeyed) {
            self.rekeyed_ms.store(self.elapsed_ms(), Ordering::Release);
        }
        self.push_events(batch.events);
        Ok(())
    }

    /// Writes one stream frame, [`Self::write`] with a check of the peer right before the seal.
    /// A peer that `roster` no longer admits gets no frame, only the CLOSE.
    pub(crate) async fn write_stream_frame(
        self: &Arc<Self>,
        frame: &[u8],
        roster: &Mutex<Roster>,
    ) -> Result<(), RuntimeError> {
        let sent = self
            .write_if(
                Self::check_frame_writable,
                || Ok(()),
                |core, now_ms| {
                    core.seal_stream_frame(frame, current_unix_secs(), now_ms, &lock(roster))
                },
            )
            .await;
        if sent.is_err() {
            self.drain_stream();
        }
        sent
    }

    pub(crate) async fn write_ping(self: &Arc<Self>) -> Result<(), RuntimeError> {
        self.write(|| Ok(()), |core, now_ms| core.seal_ping(0, now_ms))
            .await
    }

    /// Whether the outgoing key is old. Every sealed frame replaces it then; this is for a
    /// session that sends nothing.
    pub(crate) fn rekey_is_due(&self) -> bool {
        let rekeyed_ms = self.rekeyed_ms.load(Ordering::Acquire);
        self.elapsed_ms().saturating_sub(rekeyed_ms) >= REKEY_MAX_AGE_MS
    }

    pub(crate) async fn write_rekey(self: &Arc<Self>) -> Result<(), RuntimeError> {
        let seal = |core: &mut C, now_ms| {
            // The wait for the writer can have brought one.
            if self.rekey_is_due() {
                core.seal_rekey(now_ms)
            } else {
                Ok(Batch::default())
            }
        };
        self.write(|| Ok(()), seal).await
    }

    /// Connects `cell` to the session, once. The error is the cause of a stream that was over
    /// before; its CLOSE is then on its way.
    pub(crate) fn attach_stream(
        self: &Arc<Self>,
        cell: &Arc<StreamCell>,
    ) -> Result<(), StreamError> {
        let mut core = lock(&self.core);
        let attached = cell
            .attach(|stream| core.attach_stream(stream))
            .and_then(|()| {
                if core.is_closed() {
                    Err(StreamError::Closed)
                } else {
                    Ok(())
                }
            });
        if attached.is_ok() {
            self.attached.set(cell);
        } else if !core.is_closed() {
            core.request_close(STREAM_OVER);
            drop(core);
            self.start_pending_close();
        }
        attached
    }

    /// Hands the open stream the end that the core recorded for it. Call it with nothing locked.
    pub(crate) fn drain_stream(&self) {
        let Some(cell) = self.attached.cell() else {
            return;
        };
        let (_, wake) = {
            let mut core = lock(&self.core);
            cell.drain(|stream| core.drain_stream(stream))
        };
        wake.run(cell);
    }

    /// [`Self::drain_stream`] after a feed. A RESET of the peer is answered with CLOSE 1000.
    fn drain_fed(&self, core: &mut C) -> Option<Wake> {
        let cell = self.attached.cell()?;
        cell.heard();
        let (ended, wake) = cell.drain(|stream| core.drain_stream(stream));
        if ended && !core.is_closed() && !self.is_lost() {
            core.request_close(STREAM_OVER);
        }
        Some(wake)
    }

    /// Checks the peer of the stream, then `cap` in its grant. With a `cap`, `Ok` means that the
    /// grant of the open session allows it. A peer that is not admitted gets its CLOSE from this.
    /// Waits for nothing.
    pub(crate) fn check_stream(
        self: &Arc<Self>,
        now_unix: u64,
        roster: &Mutex<Roster>,
        cap: Option<&str>,
    ) -> Result<(), StreamError> {
        if self.check_peer(now_unix, roster).is_err() {
            let cause = self.attached.cell().and_then(|cell| cell.error());
            return Err(cause.unwrap_or(StreamError::PeerRevoked));
        }
        let Some(cap) = cap else {
            return Ok(());
        };
        let closed = {
            let mut core = lock(&self.core);
            let roster = lock(roster);
            let verdict = core.authorize(cap, now_unix, &roster);
            if verdict.is_ok() && !core.is_closed() {
                return Ok(());
            }
            // A grant that no longer verifies is dropped and reported, as a tick does it. A tick
            // also checks the peer, and that can end the session without a CLOSE.
            core.drop_failed_grant(now_unix, &roster);
            self.take_rejected_grant(&mut core);
            core.is_closed()
        };
        if !closed {
            return Err(StreamError::Denied);
        }
        self.drain_stream();
        let cause = self.attached.cell().and_then(|cell| cell.error());
        Err(cause.unwrap_or(StreamError::Closed))
    }

    /// Checks the peer, then `cap` in the grant, for input that a stream left behind when it
    /// ended. [`Self::check_stream`] needs an open session. This one changes nothing.
    pub(crate) fn check_left_input(
        &self,
        now_unix: u64,
        roster: &Mutex<Roster>,
        cap: Option<&str>,
    ) -> Result<(), StreamError> {
        let core = lock(&self.core);
        let roster = lock(roster);
        let admitted = core
            .peer()
            .and_then(|peer| peer.check_active_at(&roster, now_unix));
        if admitted.is_err() {
            return Err(StreamError::PeerRevoked);
        }
        let allowed = |cap| {
            core.check_grant_for_received_input(cap, now_unix, &roster)
                .is_ok()
        };
        if cap.is_none_or(allowed) {
            Ok(())
        } else {
            Err(StreamError::Denied)
        }
    }

    /// Tells the peer that this side ended the open stream early, and ends the session.
    pub(crate) fn reset_stream(self: &Arc<Self>, code: ResetCode) {
        self.start_close(CloseFrame::Reset(code));
    }

    /// Ends the session of a stream that both sides finished. Returns when the CLOSE is sent
    /// and a client has stored the grant it holds.
    pub(crate) async fn finish_stream(self: &Arc<Self>) {
        let _ = self.close_now(STREAM_OVER.code, "", false).await;
        self.store_at_end().await;
    }

    /// Whether the session is closed, or something is about to close it.
    pub(crate) fn is_ending(&self) -> bool {
        let closing = !matches!(*lock(&self.close), CloseState::Open);
        let core = lock(&self.core);
        closing || self.check_writable().is_err() || core.is_closed() || core.close_is_pending()
    }

    /// Waits for what an earlier poll left to finish. An end stays in `read`.
    pub(crate) async fn settle_reader(self: &Arc<Self>, read: &mut ReadHalf) {
        let mut stop = self.stop.subscribe();
        read.after.settle(self, &mut stop).await;
    }

    /// Checks the peer without a frame to send or feed, for a roster change. Waits for no write.
    /// On failure the returned job sends the CLOSE; so does one for a CLOSE that was recorded
    /// before.
    fn check_peer(
        self: &Arc<Self>,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) -> Result<(), Option<CloseWait>> {
        let (ends, already_closed) = {
            let mut core = lock(&self.core);
            let checked = self.peer.check(&mut *core, || now_unix, &lock(roster));
            (
                checked.is_err() || core.close_is_pending(),
                core.is_closed(),
            )
        };
        if ends {
            self.drain_stream();
            return Err((!already_closed)
                .then(|| self.start_pending_close())
                .flatten());
        }
        Ok(())
    }

    /// Mints a grant of `caps` for the peer on the latest stored roster and delivers it.
    pub(crate) async fn grant(
        self: &Arc<Self>,
        access: &RosterAccess,
        identity: &EndpointIdentity,
        caps: Vec<String>,
        ttl_secs: u64,
    ) -> Result<Grant, RuntimeError> {
        let subject = lock(&self.core).grant_subject()?.to_owned();
        self.check_open()?;
        let nonce = random_bytes::<16>()?;
        let (roster, issuer) = (access.clone(), identity.clone());
        // On the blocking pool: dropping this future does not stop a mint half way.
        let grant = tokio::task::spawn_blocking(move || {
            let now = current_unix_secs();
            let until = now.saturating_add(ttl_secs);
            roster.update(|r| {
                let grant = r.mint_grant(&issuer, &subject, caps, now, until, nonce)?;
                check_delivered_size(&grant)?;
                Ok(grant)
            })
        })
        .await
        .map_err(|err| RuntimeError::Storage(format!("grant task failed: {err}")))?
        .map_err(|err| match err {
            // An I/O error of the store is no error of the link.
            RuntimeError::Io(err) => RuntimeError::Storage(err.to_string()),
            err => err,
        })?;
        self.deliver_grant(&grant, access.roster()).await?;
        Ok(grant)
    }

    /// Installs `grant` on this host session and sends it, in one step under the writer lock.
    /// When the frame is not written whole, also because this future is dropped, the grant
    /// before it is active again and the session is lost.
    pub(crate) async fn deliver_grant(
        self: &Arc<Self>,
        grant: &Grant,
        roster: &Mutex<Roster>,
    ) -> Result<(), RuntimeError> {
        lock(&self.core).grant_subject()?;
        let sent = self
            .write(
                || self.check_open(),
                |core, now_ms| {
                    let (batch, undo) =
                        core.seal_delivery(grant, current_unix_secs(), now_ms, &lock(roster))?;
                    *lock(&self.undo) = Some(undo);
                    // After the new grant is in force on `core`.
                    self.grant_changes.fetch_add(1, Ordering::Release);
                    Ok(batch)
                },
            )
            .await;
        if sent.is_ok() {
            self.grant_notify.notify_one();
        }
        match sent {
            // This is a host session, so it is closed or a close is pending.
            Err(RuntimeError::Core(CoreError::NotReady(_))) => Err(RuntimeError::Closed),
            sent => sent,
        }
    }

    fn check_open(&self) -> Result<(), RuntimeError> {
        if lock(&self.core).is_closed() {
            return Err(RuntimeError::Closed);
        }
        self.check_writable()
    }

    /// Starts the PONG task unless it runs. Call it after the core has queued the cookie and is
    /// unlocked: the task looks at the queue under `pong_busy` before it ends, so no cookie is
    /// left behind.
    fn start_pongs(self: &Arc<Self>) {
        {
            let mut busy = lock(&self.pong_busy);
            if *busy {
                return;
            }
            *busy = true;
        }
        let task = PongTask {
            shared: Arc::clone(self),
            busy: true,
        };
        tokio::spawn(task.run());
    }

    /// Starts the PONG task for any `0x05 PING` queued before the session was polled (such as
    /// one read with a Wire v1 handshake). Call only after admission checks pass.
    fn flush_owed_pongs(self: &Arc<Self>) {
        if self.is_lost() || self.is_shut_down() {
            return;
        }
        let owes = {
            let core = lock(&self.core);
            core.owes_pong() && !core.is_closed() && !core.close_is_pending()
        };
        if owes {
            self.start_pongs();
        }
    }

    /// Ends the session's transport, once, in a task of its own. Without a CLOSE it is not
    /// waited for. For a CLOSE this returns the running job, which can be an earlier one.
    fn start_close(self: &Arc<Self>, frame: CloseFrame) -> Option<CloseWait> {
        let bare = matches!(frame, CloseFrame::Bare);
        let (done, wait) = watch::channel(None);
        let wait = CloseWait {
            done: wait,
            joined: false,
        };
        {
            let mut state = lock(&self.close);
            match &*state {
                CloseState::Sending(running) => {
                    return (!bare).then(|| CloseWait {
                        joined: true,
                        ..running.clone()
                    });
                }
                CloseState::Bare(_) | CloseState::Done => return None,
                CloseState::Open if bare => *state = CloseState::Bare(wait.clone()),
                CloseState::Open => *state = CloseState::Sending(wait.clone()),
            }
        }
        // After a lost write the core stays open while the peer's last frames are read.
        if bare && !self.is_lost() {
            lock(&self.core).mark_closed();
        }
        self.event_notify.notify_waiters();
        let job = CloseJob {
            shared: Arc::clone(self),
            done: Some(done),
        };
        tokio::spawn(job.run(frame));
        (!bare).then_some(wait)
    }

    /// Starts the close that the core recorded.
    fn start_pending_close(self: &Arc<Self>) -> Option<CloseWait> {
        let close = self.start_close(CloseFrame::Pending);
        if close.is_none() && !self.is_lost() {
            lock(&self.core).mark_closed();
        }
        close
    }

    fn running_close(&self, with_bare: bool) -> Option<CloseWait> {
        match &*lock(&self.close) {
            CloseState::Sending(wait) => Some(wait.clone()),
            CloseState::Bare(wait) if with_bare => Some(wait.clone()),
            _ => None,
        }
    }

    pub(crate) async fn transport_closed(&self) {
        if let Some(mut wait) = self.running_close(true) {
            let _ = wait.wait().await;
        }
    }

    /// [`Self::send_close`] of the application, which also waits for what a client still has to
    /// store. A close that leaves the session open ends nothing.
    pub(crate) async fn close_and_store(
        self: &Arc<Self>,
        code: u16,
        reason: &str,
    ) -> Result<(), RuntimeError> {
        let sent = self.send_close(code, reason, false).await;
        self.store_at_end().await;
        sent
    }

    async fn store_at_end(&self) {
        if self.check_open().is_err() {
            self.held.flush().await;
        }
    }

    /// Sends a CLOSE and ends the transport. After `shutdown` only a `farewell` is still sent.
    /// When another CLOSE is already on its way this waits for that one; a `farewell` then
    /// fails, as its reason is not the one the peer sees.
    pub(crate) async fn send_close(
        self: &Arc<Self>,
        code: u16,
        reason: &str,
        farewell: bool,
    ) -> Result<(), RuntimeError> {
        if !self.attached.is_shut_down() {
            return self.close_now(code, reason, farewell).await;
        }
        // The `shutdown` has given the stream its end already. This only waits for it.
        if let Some(cell) = self.attached.cell() {
            if cell.error().is_some() {
                self.start_close(CloseFrame::Reset(ResetCode::Cancelled));
            } else {
                let _ = timeout(DEFAULT_WRITE_TIMEOUT, cell.written()).await;
            }
            self.transport_closed().await;
        }
        Err(RuntimeError::Closed)
    }

    async fn close_now(
        self: &Arc<Self>,
        code: u16,
        reason: &str,
        farewell: bool,
    ) -> Result<(), RuntimeError> {
        let frame = if self.is_shut_down() && !farewell {
            CloseFrame::Bare
        } else {
            CloseFrame::Send {
                code,
                reason: reason.to_owned(),
                report: true,
            }
        };
        if let Some(mut wait) = self.start_close(frame) {
            wait.wait().await?;
            return if farewell && wait.joined {
                Err(RuntimeError::Closed)
            } else {
                Ok(())
            };
        }
        self.transport_closed().await;
        self.event_notify.notify_waiters();
        let mut core = lock(&self.core);
        if farewell || !core.is_closed() || self.is_shut_down() {
            return Err(RuntimeError::Closed);
        }
        match core.seal_close(code, reason, self.elapsed_ms()) {
            Err(err) => Err(self.wrap(&core, err)),
            Ok(_) => Err(RuntimeError::Closed),
        }
    }

    /// Takes the writer lock to end the session. A write that holds it past `grace` is aborted.
    /// `None` when it holds on for one more limit: nobody polls or drops its future.
    async fn lock_writer_to_close(&self, grace: Duration) -> Option<AsyncMutexGuard<'_, Writer>> {
        if let Ok(writer) = timeout(grace, self.writer.lock()).await {
            return Some(writer);
        }
        self.stop(Stop::AbortWrite);
        timeout(DEFAULT_WRITE_TIMEOUT, self.writer.lock())
            .await
            .ok()
    }

    /// Decides what a close job does, once, with the writer held. Only a healthy session opens
    /// again. Whatever else the session owes is settled by this job: a close that the core
    /// recorded, the drain after a lost write, or the bare end of the transport.
    fn close_step(&self, frame: CloseFrame) -> CloseStep {
        let cell = self.attached.cell();
        // The application wakes as soon as the stream is denied, so its close can come before the
        // RESET that says why. Whichever comes first gives the reason.
        let denied = cell.is_some_and(|cell| cell.error() == Some(StreamError::Denied));
        let frame = match frame {
            CloseFrame::Reset(_)
            | CloseFrame::Send {
                code: SessionCloseCode::NORMAL,
                ..
            } if denied => CloseFrame::Reset(ResetCode::CapabilityDenied),
            frame => frame,
        };
        let mut state = lock(&self.close);
        let mut core = lock(&self.core);
        if self.is_lost() || core.is_closed() {
            return CloseStep::Bare(RuntimeError::Closed);
        }
        let closed = |code, reason: &str| cell.map(|_| (code, reason.to_owned()));
        if let Some(close) = core.pending_close() {
            return match core.seal_pending_close() {
                Ok(batch) => CloseStep::Write {
                    batch,
                    report: false,
                    own: matches!(frame, CloseFrame::Pending),
                    closed: closed(close.code, close.reason),
                },
                Err(err) => CloseStep::Bare(self.wrap(&core, err)),
            };
        }
        if let (CloseFrame::Reset(code), Some(cell)) = (&frame, cell) {
            let (now_unix, now_ms) = (current_unix_secs(), self.elapsed_ms());
            let roster = lock(cell.access().roster());
            let (records, close) = seal_stream_reset(&mut *core, *code, now_unix, now_ms, &roster);
            return CloseStep::Write {
                batch: Batch {
                    records,
                    events: Vec::new(),
                },
                report: false,
                own: true,
                closed: closed(close.code, close.reason),
            };
        }
        let CloseFrame::Send {
            code,
            reason,
            report,
        } = frame
        else {
            return CloseStep::Bare(RuntimeError::Closed);
        };
        match core.seal_close(code, &reason, self.elapsed_ms()) {
            Ok(batch) => CloseStep::Write {
                batch,
                report: report && cell.is_none(),
                own: true,
                closed: closed(code, &reason),
            },
            Err(err) => {
                let err = self.wrap(&core, err);
                if core.is_closed() || self.check_writable().is_err() {
                    CloseStep::Bare(err)
                } else {
                    *state = CloseState::Open;
                    CloseStep::Reopen(err)
                }
            }
        }
    }

    /// Ends the read side after a lost write: reports the `write failed` close unless a CLOSE of
    /// either side has already ended the session.
    fn finish_lost_write(&self) {
        {
            let mut core = lock(&self.core);
            if core.is_closed() {
                return;
            }
            core.disconnect_stream();
            core.mark_closed();
            lock(&self.pending_events).push_back(write_failed_event());
        }
        self.drain_stream();
    }

    /// The path ended without a CLOSE.
    fn input_ended(&self) {
        lock(&self.core).disconnect_stream();
        self.free_stream_slot();
        self.drain_stream();
    }

    /// Checks the peer and the grant, and writes a due REKEY in a task of its own. Never waits
    /// for a write: a busy writer skips the REKEY, and the next frame sealed under that lock
    /// carries it.
    pub(crate) async fn tick(
        self: &Arc<Self>,
        now_unix: u64,
        roster: RosterView<'_>,
    ) -> Result<(), RuntimeError> {
        let writer = Arc::clone(&self.writer)
            .try_lock_owned()
            .ok()
            .filter(|_| self.check_writable().is_ok());
        let checked = {
            let mut core = lock(&self.core);
            let now_ms = self.elapsed_ms();
            let checked = roster.with(|roster| {
                self.peer.check(&mut *core, || now_unix, roster)?;
                if core.close_is_pending() {
                    return Ok(None);
                }
                core.check_authority(now_unix, now_ms, roster)?;
                writer
                    .map(|writer| {
                        core.seal_due_rekey(now_unix, now_ms, roster)
                            .map(|batch| (writer, batch))
                    })
                    .transpose()
            });
            self.take_rejected_grant(&mut core);
            if checked.is_err() {
                // This call reports it, so the poll sees a plain end.
                self.peer.take_refused();
            }
            checked
        };
        match checked {
            Ok(Some((mut writer, batch))) if !batch.records.is_empty() => {
                let shared = Arc::clone(self);
                let lost = LostWrite::armed(self);
                tokio::spawn(async move {
                    if let Err(err) = shared.write_batch(&mut writer, batch, lost).await {
                        tracing::debug!(error = %err, "rekey not written");
                    }
                });
                Ok(())
            }
            Ok(_) => match self.unauthorized.get() {
                Some(err) => Err(err.clone().into()),
                None => Ok(()),
            },
            Err(err) => {
                let _ = self.unauthorized.set(err.clone());
                self.drain_stream();
                let close = if lock(&self.core).close_is_pending() {
                    self.start_pending_close()
                } else {
                    None
                };
                match close {
                    Some(mut close) => {
                        let _ = close.wait().await;
                    }
                    None => self.end_transport().await,
                }
                Err(err.into())
            }
        }
    }

    /// Ends the transport of a session that failed a check. A write that keeps the writer past
    /// one short limit is aborted, also when the caller drops this future.
    pub(crate) async fn end_transport(self: &Arc<Self>) {
        let mut abort = ShutdownOnDrop {
            shared: self,
            armed: true,
        };
        self.start_close(CloseFrame::Bare);
        self.event_notify.notify_waiters();
        self.transport_closed().await;
        abort.armed = false;
    }

    #[cfg(feature = "webrtc")]
    fn start_offer(self: &Arc<Self>, handle: WebRtcUpgradeHandle, upgrade_id: u64, sdp: String) {
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            let mut stop = shared.stop.subscribe();
            let answer = tokio::select! {
                biased;
                () = stopped(&mut stop, Stop::AbortWrite) => return,
                answer = handle.accept_offer(&sdp) => answer,
            };
            let reply = match answer {
                Ok(sdp) => PathUpgradeMsg::Answer {
                    upgrade_id,
                    protocol: tendril_core::UPGRADE_CAP_WEBRTC_V1.to_owned(),
                    sdp,
                },
                Err(err) => PathUpgradeMsg::Reject {
                    upgrade_id,
                    reason: crate::driver::webrtc_reject_reason(&err),
                },
            };
            let sent = shared
                .write(
                    || Ok(()),
                    |core, now_ms| core.seal_path_upgrade(&reply, now_ms),
                )
                .await;
            if let Err(err) = sent {
                tracing::debug!(error = %err, "failed to send auto WebRTC path upgrade reply");
            }
        });
    }

    /// The next event of the session. A caller may drop this future at any time: from "bytes
    /// received" to "results stored in the session" there is no `.await`, and what a task still
    /// has to finish stays in `read`.
    pub(crate) async fn next_event(
        self: &Arc<Self>,
        read: &mut ReadHalf,
        ctx: &PollContext<'_>,
        roster: &Mutex<Roster>,
        now_fn: impl FnMut() -> u64,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        self.next_event_inner(read, ctx, roster, now_fn, None).await
    }

    /// Moves `AppData` payloads into `in_work` under the `pending_events` lock before returning,
    /// leaving the returned `AppData` vec empty.
    pub(crate) async fn next_event_saving_data(
        self: &Arc<Self>,
        read: &mut ReadHalf,
        ctx: &PollContext<'_>,
        roster: &Mutex<Roster>,
        now_fn: impl FnMut() -> u64,
        in_work: &Mutex<Option<Vec<u8>>>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        self.next_event_inner(read, ctx, roster, now_fn, Some(in_work))
            .await
    }

    async fn next_event_inner(
        self: &Arc<Self>,
        read: &mut ReadHalf,
        ctx: &PollContext<'_>,
        roster: &Mutex<Roster>,
        mut now_fn: impl FnMut() -> u64,
        in_work: Option<&Mutex<Option<Vec<u8>>>>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let mut stop = self.stop.subscribe();
        // Subscribed before the first check, so no change is missed.
        let mut rosters = self.is_stream.then(roster_changes);
        let mut check_peer = self.is_stream;
        if self.is_lost() {
            self.start_close(CloseFrame::Bare);
        }
        loop {
            let notified = self.event_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.is_shut_down() || !read.after.settle(self, &mut stop).await {
                return Ok(None);
            }
            // What the client has to store comes before the event of it and before the end.
            let over = read.after.is_ended() || lock(&self.core).is_closed();
            tokio::select! {
                biased;
                () = stopped(&mut stop, Stop::Shutdown) => return Ok(None),
                () = self.held.settle(over) => {}
            }
            if !self.is_stream && read.admissions.has_changed().unwrap_or(false) {
                read.admissions.mark_unchanged();
                if let Err(close) = self.check_peer(now_fn(), roster) {
                    read.after = After::next(close, Some(None));
                    continue;
                }
            }
            if !self.is_stream && self.ends_before_data(now_fn(), roster) {
                read.after = After::next(self.start_pending_close(), Some(None));
                continue;
            }
            if !check_peer {
                self.flush_owed_pongs();
            }
            let event = {
                let mut events = lock(&self.pending_events);
                self.peer.withhold(&mut events);
                let mut popped = events.pop_front();
                if let (Some(slot), Some(SessionEvent::AppData(payload))) = (in_work, &mut popped) {
                    *lock(slot) = Some(std::mem::take(payload));
                }
                popped
            };
            if let Some(event) = event {
                if matches!(event, SessionEvent::Closed { .. }) {
                    self.peer.mark_drained();
                }
                self.delivers(&event, ctx);
                return Ok(Some(event));
            }
            if let Some(end) = read.after.take_end() {
                // A lost write is reported once, also when a recorded close ends the drain.
                if end.is_none() && self.is_lost() && !lock(&self.core).is_closed() {
                    self.finish_lost_write();
                    continue;
                }
                return end.map_or_else(|| self.ended(), Err);
            }
            if lock(&self.core).is_closed() {
                if let Some(close) = self.running_close(false) {
                    read.after = After::Closing { close, end: None };
                    continue;
                }
                // The close can have queued its event since the last look.
                if lock(&self.pending_events).is_empty() {
                    return self.ended();
                }
                continue;
            }

            if std::mem::take(&mut check_peer) {
                if let Err(close) = self.check_peer(now_fn(), roster) {
                    read.after = After::next(close, Some(None));
                    continue;
                }
                self.flush_owed_pongs();
            }

            let mut next = self.next_input(read, None);
            if let Ok(None) = next {
                // A session that lost a write ends with its drain, not with its idle limit.
                let (idle, drain) = match self.drain_until.get() {
                    None => (ctx.activity.deadline(), None),
                    Some(until) => match read.drain_limit(*until) {
                        Some(limit) => (None, Some(limit)),
                        None => {
                            self.finish_lost_write();
                            continue;
                        }
                    },
                };
                let received = tokio::select! {
                    biased;
                    _ = stop.changed() => continue,
                    () = &mut notified => continue,
                    () = changed(&mut rosters) => {
                        check_peer = true;
                        continue;
                    }
                    Ok(()) = read.admissions.changed(), if !self.is_stream => {
                        read.admissions.mark_changed();
                        continue;
                    }
                    () = sleep_until_some(idle) => {
                        if ctx.activity.deadline().is_some_and(|dl| TokioInstant::now() >= dl) {
                            let close = self.start_close(CloseFrame::Send {
                                code: 1000,
                                reason: "idle_timeout".to_owned(),
                                report: false,
                            });
                            read.after = After::next(close, Some(None));
                        }
                        continue;
                    }
                    received = read.reader.recv_chunk(&mut read.recv_buf) => match received {
                        Ok(0) | Err(_) if self.is_lost() => {
                            self.finish_lost_write();
                            continue;
                        }
                        // Our own close can end both directions of the path.
                        Ok(0) | Err(_) if lock(&self.core).is_closed() => continue,
                        Ok(0) => {
                            self.input_ended();
                            read.after = After::Ended(None);
                            continue;
                        }
                        Err(err) => {
                            self.input_ended();
                            read.after = After::Ended(Some(err));
                            continue;
                        }
                        Ok(received) => received,
                    },
                    () = sleep_until_some(drain) => {
                        if read.last_look.is_some() {
                            self.finish_lost_write();
                        }
                        continue;
                    }
                };
                if self.is_past_drain() {
                    read.late_bytes += received;
                }
                next = self.next_input(read, Some(received));
            }
            match next {
                Ok(Some(input)) => self.feed(read, ctx, input, now_fn(), roster),
                Ok(None) => {}
                Err(err) => {
                    self.fail_input();
                    {
                        let mut core = lock(&self.core);
                        if !core.is_closed() {
                            core.mark_closed();
                            read.after = After::Ended(Some(err));
                        }
                    }
                    self.start_close(CloseFrame::Bare);
                }
            }
        }
    }

    /// Looks the peer up when data is the next event. What waits is dropped when the roster no
    /// longer admits the peer. Returns whether this recorded the CLOSE of an open session.
    fn ends_before_data(&self, now_unix: u64, roster: &Mutex<Roster>) -> bool {
        if !data_is_next(&lock(&self.pending_events)) {
            return false;
        }
        let look = {
            let mut core = lock(&self.core);
            self.peer
                .look_at_waiting(&mut *core, || now_unix, &lock(roster))
        };
        self.peer.withhold(&mut lock(&self.pending_events));
        look == Waiting::Ends
    }

    /// The end of the event stream: why the peer is no longer admitted, once, else a plain end.
    fn ended(&self) -> Result<Option<SessionEvent>, RuntimeError> {
        match self.peer.take_refused() {
            Some(err) => Err(lock(&self.core).runtime_error(err)),
            None => Ok(None),
        }
    }

    fn next_input(
        &self,
        read: &ReadHalf,
        received: Option<usize>,
    ) -> Result<Option<C::Input>, RuntimeError> {
        let mut core = lock(&self.core);
        let input = core.next_input(&mut lock(&self.framing), &read.recv_buf, received)?;
        if input.is_some() {
            self.input_in_hand.store(true, Ordering::Release);
        }
        Ok(input)
    }

    /// Runs right before `event` is handed to the application.
    fn delivers(self: &Arc<Self>, event: &SessionEvent, ctx: &PollContext<'_>) {
        if is_application_event(event) {
            ctx.activity.touch();
        }
        #[cfg(feature = "webrtc")]
        if let SessionEvent::PathUpgrade(PathUpgradeMsg::Offer {
            upgrade_id,
            protocol,
            sdp,
        }) = event
            && protocol == tendril_core::UPGRADE_CAP_WEBRTC_V1
        {
            let handle = lock(ctx.webrtc).clone();
            if let Some(handle) = handle {
                self.start_offer(handle, *upgrade_id, sdp.clone());
            }
        }
    }

    /// Takes one input from the read half into the session. Not `async`, so nothing can be
    /// dropped half way. What arrived before another task closed the session is kept for
    /// [`Self::open_rest`].
    fn feed(
        self: &Arc<Self>,
        read: &mut ReadHalf,
        ctx: &PollContext<'_>,
        input: C::Input,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) {
        let now_ms = self.elapsed_ms();
        let mut changed_peers = false;
        let (fed, wake) = {
            let mut core = lock(&self.core);
            if core.is_closed() {
                self.keep_unfed(input);
                return;
            }
            let mut roster = lock(roster);
            let checked = self.peer.check(&mut *core, || now_unix, &roster);
            let fed = if checked.is_err() || core.close_is_pending() {
                self.keep_unfed(input);
                Fed::default()
            } else {
                let before = roster.revision();
                let fed = core.feed(input, &read.recv_buf, now_unix, now_ms, &mut roster);
                // A received list can revoke the peers of other sessions.
                changed_peers = roster.revision() != before;
                if fed.events.iter().any(is_grant) {
                    self.note_grant_change();
                }
                fed
            };
            let is_close = |event: &SessionEvent| matches!(event, SessionEvent::Closed { .. });
            if fed.error.is_some() {
                self.fail_input();
            } else if fed.events.iter().any(is_close) {
                *lock(&self.framing) = C::Framing::default();
            }
            // No CLOSE of ours may come between this error and the end.
            if fed.error.is_some() && !core.close_is_pending() {
                core.mark_closed();
            }
            drop(roster);
            (fed, self.drain_fed(&mut core))
        };
        if changed_peers {
            note_admission_change();
        }
        if let Some((wake, cell)) = wake.zip(self.attached.cell()) {
            wake.run(cell);
        }
        self.keep(read, ctx.ingest, ctx.store, fed);
    }

    /// Stores what one feed returned in the session and starts the jobs it asks for.
    fn keep(
        self: &Arc<Self>,
        read: &mut ReadHalf,
        ingest: &IngestSlot,
        store: Option<&StateStore>,
        fed: Fed,
    ) {
        let (owes_pong, closed, pending) = {
            let core = lock(&self.core);
            (core.owes_pong(), core.is_closed(), core.close_is_pending())
        };
        // Taken only after the core and roster mutexes are released (lock order).
        ingest.note_crls(fed.crls);
        if owes_pong && !closed && !pending && !self.is_lost() {
            self.start_pongs();
        }
        let close = if pending {
            self.start_pending_close()
        } else {
            if closed || fed.error.is_some() {
                // First, or a CLOSE that cannot be sealed could open the session again.
                lock(&self.core).mark_closed();
                self.start_close(CloseFrame::Bare);
            }
            None
        };
        let end = match fed.error {
            Some(err) => Some(Some(err)),
            None => pending.then_some(None),
        };
        let store = store.cloned().zip(fed.ingested);
        self.held.received(&fed.events);
        if store.is_none() && !ingest.has_work(&fed.route_sets) {
            self.push_events(fed.events);
            self.input_in_hand.store(false, Ordering::Release);
            read.after = After::next(close, end);
            return;
        }
        let must_store = store.is_some();
        let job = DiskJob {
            store,
            ingest: ingest.clone(),
            route_sets: fed.route_sets,
        };
        read.after = After::Storing {
            job: tokio::spawn(job.run()),
            must_store,
            events: fed.events,
            close,
            end,
        };
    }
}

/// What a poll borrows from its session.
pub(crate) struct PollContext<'a> {
    pub(crate) activity: &'a IdleActivity,
    pub(crate) ingest: &'a IngestSlot,
    /// Where a received revocation list is stored before its event is delivered.
    pub(crate) store: Option<&'a StateStore>,
    #[cfg(feature = "webrtc")]
    pub(crate) webrtc: &'a Mutex<Option<WebRtcUpgradeHandle>>,
}

/// A roster for [`Shared::tick`], locked only for the check.
pub(crate) enum RosterView<'a> {
    Direct(&'a Roster),
    Locked(&'a Mutex<Roster>),
}

impl RosterView<'_> {
    fn with<R>(self, check: impl FnOnce(&Roster) -> R) -> R {
        match self {
            Self::Direct(roster) => check(roster),
            Self::Locked(roster) => check(&lock(roster)),
        }
    }
}

/// The read half of a session, used by whoever holds its lock.
pub(crate) struct ReadHalf {
    reader: Box<dyn PathReader>,
    recv_buf: Vec<u8>,
    after: After,
    /// Set by the first poll that finds the drain time over: until when it still waits.
    last_look: Option<TokioInstant>,
    /// What polls have received since.
    late_bytes: usize,
    /// For a message session: marked as changed until a poll has checked the peer.
    admissions: watch::Receiver<()>,
}

impl ReadHalf {
    pub(crate) fn new(reader: Box<dyn PathReader>, recv_buf: Vec<u8>) -> Self {
        let mut admissions = admission_changes();
        admissions.mark_changed();
        Self {
            admissions,
            reader,
            recv_buf,
            after: After::Reading,
            last_look: None,
            late_bytes: 0,
        }
    }

    /// Until when a session that lost a write waits for the next bytes, or `None` when it has
    /// taken enough. A poll can come long after `drain_until`, so what the path already holds
    /// by then is still taken.
    fn drain_limit(&mut self, drain_until: TokioInstant) -> Option<TokioInstant> {
        let now = TokioInstant::now();
        if now < drain_until {
            return Some(drain_until);
        }
        let limit = *self.last_look.get_or_insert(now + LAST_LOOK);
        (self.late_bytes < LAST_LOOK_BYTES).then_some(limit)
    }
}

/// What must finish before the next frame is read. The handles are awaited in place and the
/// stage changes only once they are ready, so a dropped poll loses neither.
#[derive(Default)]
enum After {
    #[default]
    Reading,
    Storing {
        job: JoinHandle<Result<(), RuntimeError>>,
        /// Whether the job carries a list this session must store, so a panic is a failure.
        must_store: bool,
        events: Vec<SessionEvent>,
        close: Option<CloseWait>,
        end: Option<End>,
    },
    Closing {
        close: CloseWait,
        end: End,
    },
    Ended(End),
}

impl After {
    fn next(close: Option<CloseWait>, end: Option<End>) -> Self {
        match (close, end) {
            (Some(close), end) => Self::Closing {
                close,
                end: end.flatten(),
            },
            (None, Some(end)) => Self::Ended(end),
            (None, None) => Self::Reading,
        }
    }

    const fn is_ended(&self) -> bool {
        matches!(self, Self::Ended(_))
    }

    fn take_end(&mut self) -> Option<End> {
        match std::mem::take(self) {
            Self::Ended(end) => Some(end),
            other => {
                *self = other;
                None
            }
        }
    }

    /// Waits for the running job and moves to the stage after it. Returns `false` when the
    /// session was shut down first; the stage is then unchanged.
    async fn settle<C: SessionCore>(
        &mut self,
        shared: &Arc<Shared<C>>,
        stop: &mut watch::Receiver<Stop>,
    ) -> bool {
        loop {
            match self {
                Self::Reading | Self::Ended(_) => return true,
                Self::Storing { job, .. } => {
                    let stored = tokio::select! {
                        biased;
                        () = stopped(stop, Stop::Shutdown) => return false,
                        stored = job => stored,
                    };
                    self.stored(shared, stored);
                }
                Self::Closing { close, .. } => {
                    tokio::select! {
                        biased;
                        () = stopped(stop, Stop::Shutdown) => return false,
                        _ = close.wait() => {}
                    }
                    // After a lost write the peer's last frames are still to be read, and a
                    // CLOSE that could not be sealed leaves the session open.
                    let goes_on = {
                        let core = lock(&shared.core);
                        !core.is_closed() && !core.close_is_pending()
                    };
                    if let Self::Closing { end, .. } = std::mem::take(self)
                        && (end.is_some() || !goes_on)
                    {
                        *self = Self::Ended(end);
                    }
                }
            }
        }
    }

    fn stored<C: SessionCore>(
        &mut self,
        shared: &Arc<Shared<C>>,
        stored: Result<Result<(), RuntimeError>, tokio::task::JoinError>,
    ) {
        let Self::Storing {
            must_store,
            events,
            close,
            mut end,
            ..
        } = std::mem::take(self)
        else {
            return;
        };
        let failed = match stored {
            Ok(stored) => stored.err(),
            Err(err) if must_store => Some(RuntimeError::Storage(format!(
                "CRL persist task failed: {err}"
            ))),
            Err(err) => {
                tracing::warn!(%err, "route ingest task failed");
                None
            }
        };
        if let Some(err) = failed {
            // First, or a CLOSE that cannot be sealed could open the session again.
            lock(&shared.core).mark_closed();
            shared.start_close(CloseFrame::Bare);
            shared.fail_input();
            end = Some(Some(err));
        } else {
            shared.push_stored_events(events);
        }
        shared.input_in_hand.store(false, Ordering::Release);
        *self = Self::next(close, end);
    }
}

/// Stores what one feed received. It holds no part of the session, so it can outlive it.
struct DiskJob {
    store: Option<(StateStore, IngestedCrl)>,
    ingest: IngestSlot,
    route_sets: Vec<RouteSet>,
}

impl DiskJob {
    /// Fails only when the session's own store did not take the list; no route set is then
    /// ingested.
    async fn run(self) -> Result<(), RuntimeError> {
        let stored = match self.store {
            Some((store, crl)) => persist_ingested_crl(store, crl).await,
            None => Ok(()),
        };
        let route_sets = if stored.is_ok() {
            self.route_sets
        } else {
            Vec::new()
        };
        self.ingest.run(route_sets).await;
        stored
    }
}

/// Merges an accepted list into the stored roster on the blocking pool. A stored list that is
/// as new is kept.
pub(crate) async fn persist_ingested_crl(
    store: StateStore,
    list: IngestedCrl,
) -> Result<(), RuntimeError> {
    tokio::task::spawn_blocking(move || {
        store.update_roster(|roster| match list.apply(roster) {
            Ok(_) | Err(CoreError::CrlStaleSeq { .. }) => Ok(()),
            Err(err) => Err(err.into()),
        })
    })
    .await
    .map_err(|err| RuntimeError::Storage(format!("CRL persist task failed: {err}")))??;
    Ok(())
}

/// The only sender of PONGs. It answers one cookie per writer lock, so it alternates with
/// waiting senders.
struct PongTask<C: SessionCore> {
    shared: Arc<Shared<C>>,
    busy: bool,
}

impl<C: SessionCore> PongTask<C> {
    async fn run(mut self) {
        while !self.is_done() {
            let sent = self
                .shared
                .write(|| Ok(()), |core, now_ms| core.seal_pong(now_ms))
                .await;
            if let Err(err) = sent {
                tracing::debug!(error = %err, "PONG not sent");
                return;
            }
        }
    }

    fn is_done(&mut self) -> bool {
        let mut busy = lock(&self.shared.pong_busy);
        if lock(&self.shared.core).owes_pong() {
            return false;
        }
        *busy = false;
        self.busy = false;
        true
    }
}

impl<C: SessionCore> Drop for PongTask<C> {
    fn drop(&mut self) {
        if self.busy {
            *lock(&self.shared.pong_busy) = false;
        }
    }
}

/// Runs one close. A close that has started ends the transport however it goes on. The one
/// exception is [`CloseStep::Reopen`].
struct CloseJob<C: SessionCore> {
    shared: Arc<Shared<C>>,
    /// Taken when the waiters are told.
    done: Option<watch::Sender<Option<Result<(), RuntimeError>>>>,
}

impl<C: SessionCore> CloseJob<C> {
    async fn run(mut self, frame: CloseFrame) {
        let shared = Arc::clone(&self.shared);
        let grace = match frame {
            CloseFrame::Reset(_) | CloseFrame::Pending if shared.attached.cell().is_some() => {
                STREAM_END_GRACE
            }
            _ => DEFAULT_WRITE_TIMEOUT,
        };
        let mut writer = match shared.lock_writer_to_close(grace).await {
            Some(writer) => writer,
            None => {
                // The transport can only end when the owner of the blocked write polls or drops
                // it. Until then nothing is sealed, and nobody waits for it.
                lock(&shared.core).mark_closed();
                self.finish(Err(RuntimeError::Closed));
                shared.writer.lock().await
            }
        };
        let result = match shared.close_step(frame) {
            CloseStep::Write {
                batch,
                report,
                own,
                closed,
            } => {
                let sent = Self::write(&shared, &mut writer, batch, report).await;
                let closed = closed.map(|(code, reason)| SessionEvent::Closed { code, reason });
                shared.push_events(closed.into_iter().collect());
                sent.and(if own {
                    Ok(())
                } else {
                    Err(RuntimeError::Closed)
                })
            }
            CloseStep::Bare(err) => Err(err),
            CloseStep::Reopen(err) => {
                self.tell(Err(err));
                return;
            }
        };
        let closed = AssertUnwindSafe(close_writer(writer.as_mut())).catch_unwind();
        if closed.await.is_err() {
            tracing::warn!("the path writer panicked while it closed");
        }
        drop(writer);
        self.finish(result);
    }

    /// Writes the last frame. A panic of the writer counts as a lost write.
    async fn write(
        shared: &Arc<Shared<C>>,
        writer: &mut Writer,
        batch: Batch,
        report: bool,
    ) -> Result<(), RuntimeError> {
        let mut lost = LostWrite::armed(shared);
        let written = AssertUnwindSafe(async {
            for record in &batch.records {
                write_record(writer, record, DEFAULT_WRITE_TIMEOUT, None).await?;
            }
            Ok(())
        });
        written
            .catch_unwind()
            .await
            .unwrap_or(Err(RuntimeError::Closed))?;
        lost.armed = false;
        if report {
            shared.push_events(batch.events);
        }
        Ok(())
    }

    /// Closes the session and tells the waiters, once. After a lost write the core stays open
    /// for the polls that read the peer's last frames.
    fn finish(&mut self, result: Result<(), RuntimeError>) {
        if self.done.is_none() {
            return;
        }
        {
            let mut state = lock(&self.shared.close);
            if !self.shared.is_lost() {
                lock(&self.shared.core).mark_closed();
            }
            *state = CloseState::Done;
        }
        self.shared.free_stream_slot();
        self.tell(result);
    }

    fn tell(&mut self, result: Result<(), RuntimeError>) {
        if let Some(done) = self.done.take() {
            done.send_replace(Some(result));
            self.shared.event_notify.notify_waiters();
        }
    }
}

impl<C: SessionCore> Drop for CloseJob<C> {
    fn drop(&mut self) {
        self.finish(Err(RuntimeError::Closed));
    }
}

/// Held while sealed records are written. Dropped while armed (the write failed, its future was
/// dropped or it panicked) it ends the write side: the frame stream or the nonce sequence is
/// broken, so nothing more may be written. The transport is closed and the peer's last frames
/// are read for one short limit.
struct LostWrite<C: SessionCore> {
    shared: Arc<Shared<C>>,
    runtime: Handle,
    armed: bool,
}

impl<C: SessionCore> LostWrite<C> {
    fn armed(shared: &Arc<Shared<C>>) -> Self {
        Self {
            shared: Arc::clone(shared),
            runtime: Handle::current(),
            armed: true,
        }
    }
}

impl<C: SessionCore> Drop for LostWrite<C> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let undo = lock(&self.shared.undo).take();
        if let Some(undo) = undo {
            lock(&self.shared.core).undo_delivery(undo);
            self.shared.note_grant_change();
        }
        let _ = self
            .shared
            .drain_until
            .set(TokioInstant::now() + DEFAULT_WRITE_TIMEOUT);
        // The caller can drop its future outside the runtime.
        let _entered = self.runtime.enter();
        self.shared.start_close(CloseFrame::Bare);
        // A close that already runs wakes no poll, and a poll must learn of the drain.
        self.shared.event_notify.notify_waiters();
    }
}

/// Shuts a session down when dropped while armed, so that a caller who drops its future cannot
/// leave a blocked write to an unauthorized peer running.
struct ShutdownOnDrop<'a, C: SessionCore> {
    shared: &'a Shared<C>,
    armed: bool,
}

impl<C: SessionCore> Drop for ShutdownOnDrop<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.stop(Stop::Shutdown);
        }
    }
}

/// Writes one sealed record within `limit`. `stop` ends a blocked write at once.
async fn write_record(
    writer: &mut Writer,
    bytes: &[u8],
    limit: Duration,
    stop: Option<&mut watch::Receiver<Stop>>,
) -> Result<(), RuntimeError> {
    let aborted = async {
        match stop {
            Some(stop) => stopped(stop, Stop::AbortWrite).await,
            None => std::future::pending().await,
        }
    };
    writer.set_write_timeout(limit);
    tokio::select! {
        biased;
        res = timeout(limit, write_protocol_chunks(writer.as_mut(), bytes)) => {
            res.unwrap_or(Err(RuntimeError::Timeout("session write timed out")))
        }
        () = aborted => Err(RuntimeError::Closed),
    }
}

/// Closes a session writer without waiting out its write limit.
async fn close_writer(writer: &mut dyn PathWriter) {
    let _ = timeout(DEFAULT_WRITE_TIMEOUT, writer.close()).await;
}

#[cfg(test)]
mod tests;
