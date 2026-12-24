//! Meeting mailboxes from a shared secret (`spec/pairing-v1.md` Section 8).
//!
//! [`MeetingHost`] drives a [`MeetingBook`] against a relay: it registers one mailbox per epoch of
//! a meeting, reveals the code once every epoch is registered, answers each relayed stream with
//! the PAKE responder of that meeting alone, and re-registers after every stream.
//! [`pair_meeting`] is the client: it validates the relay URL, derives the mailbox of the current
//! epoch (and, only after a relay `offline`, of the neighbouring one), dials, and runs the PAKE
//! initiator on the single stream that answers.
//!
//! Locks, in the order they are taken: the roster file lock, then the book. No book lock is held
//! across an `.await` or a socket write, and none across the Argon2id passes of a responder
//! stream. The one exception is [`MeetingHost::open`]: `MeetingBook::open` derives up to three
//! mailboxes (about `0.5 s`) under the book lock on the blocking pool, and every other book call
//! waits for it without blocking a runtime thread.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use tendril_core::crypto::{b64url_encode, device_id, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
pub use tendril_core::meeting::MeetingAdmission;
use tendril_core::meeting::{
    MeetingAction, MeetingBook, MeetingCode, MeetingFailure, MeetingHostConfig, MeetingId,
    MeetingRelayHost, MeetingStreamOutcome, meeting_close_at, meeting_dial_plan,
    meeting_registration_epochs,
};
use tendril_core::pairing::{PairingCodeKind, is_v2_relay_hint};
use tendril_core::relay_auth::{RELAY_PATH, RelayTicket};
use tendril_core::roster::PeerState;
use tendril_core::v2::V2PairOutcome;
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant as TokioInstant;
use tokio::time::{sleep, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::announce::RosterAccess;
use crate::driver::{AttemptError, DEFAULT_PRE_AUTH_TIMEOUT, current_unix_secs};
use crate::error::RuntimeError;
use crate::provider::{PathDialer, PathListener, PathStream};
use crate::providers::egress::{
    EgressContext, EgressDialer, EgressKind, HintSource, HostResolver, SkipReason, SkippedHint,
    check_hint,
};
use crate::providers::relay::{
    FINAL_BIND_ERRORS, REGISTER_REJECTED_PREFIX, RelayClientAuth, RelayDialer, RelayListener,
    RelayListenerConfig, gate_relay_auth,
};
use crate::redact::redact_hint;
use crate::v2_driver::{
    MeetingInitiatorOutcome, MeetingResponderEnv, V2ResponderConfig, V2ResponderState,
    derive_meeting_mailbox_permitted, drive_v2_meeting_initiator, drive_v2_meeting_responder,
};

/// Wait for the Argon2id permit of the meeting responder (`spec` ADR 0006, Q20).
const MEETING_ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(1_000);

/// Longest [`MeetingHost::open`] waits for every epoch to register.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Streams one meeting handles at once. A relay delivers one stream per registration, so more
/// than this means a hostile relay, and the surplus is closed without work.
const MAX_STREAMS_PER_MEETING: usize = 4;

/// How often the host applies the book's deadlines.
const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Re-registration retries after a `rate_limited` refusal that follows a stream
/// (`spec/pairing-v1.md` Section 8.2): the relay still counts the old registration until its
/// bridge has torn down.
const RATE_LIMITED_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_millis(1_000),
    Duration::from_millis(2_000),
    Duration::from_millis(4_000),
];

const RECONNECT_BACKOFF_INITIAL: Duration = Duration::from_millis(250);
const RECONNECT_BACKOFF_CAP: Duration = Duration::from_secs(5);

/// A registration that stayed up this long starts its next reconnect backoff afresh.
const RECONNECT_BACKOFF_RESET: Duration = Duration::from_secs(30);

const MAX_ENDED_MEETINGS: usize = 64;

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Checks that `url` can carry a meeting before any Argon2id derivation or dial.
///
/// It accepts only a fragment-free `ws://` or `wss://` URL on the `/v1/relay` path. Cleartext
/// `ws://` outside loopback needs `allow_insecure_ws`, and a `/v2/relay` URL, a `relay:` or
/// `broker+` prefix, userinfo and a `#key` form are refused. Every refusal is
/// [`CoreError::InvalidPairingUri`].
pub fn validate_meeting_relay_url(url: &str, allow_insecure_ws: bool) -> Result<(), CoreError> {
    let invalid = |why: &str| CoreError::InvalidPairingUri(format!("meeting relay url: {why}"));
    let parsed = crate::providers::validate_ws_url(url, allow_insecure_ws)
        .map_err(|_| invalid("not a usable ws:// or wss:// url"))?;
    if is_v2_relay_hint(url) {
        return Err(invalid("/v2/relay carries no meetings"));
    }
    if parsed.fragment().is_some() {
        return Err(invalid("a fragment names a relay key"));
    }
    if parsed.path() != RELAY_PATH {
        return Err(invalid("path must be /v1/relay"));
    }
    Ok(())
}

/// The Argon2id budget that the meeting hosts of one endpoint share: one permit, so one
/// derivation at a time, with a `1 s` wait for it. It is separate from the budgets of the
/// identity mailbox, LAN and group listeners, so a flood of meeting `msg1` never delays them.
///
/// Clones share the permit. Give every [`MeetingHost`] of an endpoint the same budget, or use
/// [`Self::shared_for`] to get the budget of an identity.
#[derive(Debug, Clone)]
pub struct MeetingBudget {
    state: Arc<V2ResponderState>,
    owner: Option<String>,
}

impl MeetingBudget {
    /// A new budget with its own permit.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(V2ResponderState::with_config(V2ResponderConfig {
                max_concurrent_argon2: 1,
                argon2_acquire_timeout: MEETING_ARGON2_ACQUIRE_TIMEOUT,
                pre_auth_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
                ..V2ResponderConfig::default()
            })),
            owner: None,
        }
    }

    /// The budget of `identity` in this process: every call for the same identity returns a
    /// handle to the same permit while any handle is alive.
    #[must_use]
    pub fn shared_for(identity: &EndpointIdentity) -> Self {
        static BUDGETS: OnceLock<StdMutex<HashMap<String, Weak<V2ResponderState>>>> =
            OnceLock::new();
        let mut budgets = lock(BUDGETS.get_or_init(|| StdMutex::new(HashMap::new())));
        budgets.retain(|_, state| state.strong_count() > 0);
        let key = identity.device_id();
        if let Some(state) = budgets.get(&key).and_then(Weak::upgrade) {
            return Self {
                state,
                owner: Some(key),
            };
        }
        let mut fresh = Self::new();
        budgets.insert(key.clone(), Arc::downgrade(&fresh.state));
        fresh.owner = Some(key);
        fresh
    }

    /// Permits that are free right now.
    #[doc(hidden)]
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.state.available_argon2_permits()
    }

    /// The permit itself, which tests hold to starve the host.
    #[doc(hidden)]
    #[must_use]
    pub fn argon2_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        self.state.argon2_semaphore()
    }
}

impl Default for MeetingBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// Key that signs the delegated meeting tickets.
#[derive(Clone)]
pub enum MeetingIssuer {
    /// The Ed25519 half of the endpoint identity.
    Identity,
    /// A dedicated issuer seed, for a relay that allowlists a key other than the host's own.
    Seed(Zeroizing<[u8; 32]>),
}

impl fmt::Debug for MeetingIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity => f.write_str("MeetingIssuer::Identity"),
            Self::Seed(_) => f.write_str("MeetingIssuer::Seed(<redacted>)"),
        }
    }
}

/// Settings of a [`MeetingHost`].
#[derive(Debug, Clone)]
pub struct MeetingHostOptions {
    pub relay_url: String,
    pub expected_host: Option<String>,
    pub issuer: MeetingIssuer,
    pub config: MeetingHostConfig,
    /// Refuses a relay that admits `register` without a ticket.
    pub require_relay_admission: bool,
    /// Timing of the registration sockets. Standby, `fast_open` and `reconnect` are forced off and
    /// `require_register_auth` follows [`Self::require_relay_admission`], whatever is set here.
    /// A host registers on `ws://` only on loopback.
    pub listener: RelayListenerConfig,
}

impl MeetingHostOptions {
    /// Options for `relay_url` with the identity issuer and the default policy.
    #[must_use]
    pub fn new(relay_url: impl Into<String>) -> Self {
        Self {
            relay_url: relay_url.into(),
            expected_host: None,
            issuer: MeetingIssuer::Identity,
            config: MeetingHostConfig::default(),
            require_relay_admission: false,
            listener: RelayListenerConfig::new(),
        }
    }

    fn registration_config(&self) -> RelayListenerConfig {
        // The meeting book counts a drop and decides whether to register again.
        self.listener
            .without_reconnect()
            .without_standby()
            .with_fast_open(false)
            .with_require_register_auth(self.require_relay_admission)
    }
}

/// A meeting whose every epoch is registered and whose code is ready to show.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedMeeting {
    pub id: MeetingId,
    pub code: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub epochs: Vec<u64>,
    pub admission: MeetingAdmission,
}

impl fmt::Debug for OpenedMeeting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedMeeting")
            .field("id", &self.id)
            .field("code", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("epochs", &self.epochs)
            .field("admission", &self.admission)
            .finish()
    }
}

/// What happened to a meeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeetingEvent {
    /// A client paired. The entry is recorded `pending` with `sas_required`.
    Paired(Box<V2PairOutcome>),
    Failed(MeetingFailure),
    Expired,
}

struct RegRt {
    attempt: u32,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct RegTable {
    current: HashMap<u64, RegRt>,
    closing: HashMap<u64, JoinHandle<()>>,
    reconnect_delay: HashMap<u64, Duration>,
    backoff: HashMap<u64, Backoff>,
}

/// The events of one meeting that no caller has read yet.
///
/// Pushing never blocks and never drops an event, and a reader holds no lock while it waits, so
/// an event pushed while a reader waits, or after the meeting ended, is still delivered.
#[derive(Default)]
struct EventQueue {
    events: StdMutex<VecDeque<MeetingEvent>>,
    pushed: Notify,
}

impl EventQueue {
    fn push(&self, event: MeetingEvent) {
        lock(&self.events).push_back(event);
        self.pushed.notify_waiters();
    }

    fn is_empty(&self) -> bool {
        lock(&self.events).is_empty()
    }

    async fn next(&self, wait: Duration) -> Option<MeetingEvent> {
        let deadline = TokioInstant::now() + wait;
        loop {
            let notified = self.pushed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(event) = lock(&self.events).pop_front() {
                return Some(event);
            }
            if timeout_at(deadline, notified).await.is_err() {
                return lock(&self.events).pop_front();
            }
        }
    }
}

struct MeetingRt {
    expires_at: u64,
    events: Arc<EventQueue>,
    paired: Arc<StdMutex<Option<V2PairOutcome>>>,
    regs: StdMutex<RegTable>,
    streams: StdMutex<JoinSet<()>>,
    reveal: StdMutex<Option<oneshot::Sender<Result<(), MeetingFailure>>>>,
}

impl MeetingRt {
    fn new(expires_at: u64) -> (Arc<Self>, oneshot::Receiver<Result<(), MeetingFailure>>) {
        let (reveal_tx, reveal_rx) = oneshot::channel();
        let rt = Arc::new(Self {
            expires_at,
            events: Arc::new(EventQueue::default()),
            paired: Arc::new(StdMutex::new(None)),
            regs: StdMutex::new(RegTable::default()),
            streams: StdMutex::new(JoinSet::new()),
            reveal: StdMutex::new(None),
        });
        *lock(&rt.reveal) = Some(reveal_tx);
        (rt, reveal_rx)
    }

    fn abort_all(&self) {
        let mut regs = lock(&self.regs);
        for (_, reg) in regs.current.drain() {
            reg.task.abort();
        }
        for (_, task) in regs.closing.drain() {
            task.abort();
        }
        drop(regs);
        lock(&self.streams).abort_all();
    }
}

struct Shared {
    identity: Arc<EndpointIdentity>,
    roster: RosterAccess,
    opts: MeetingHostOptions,
    book: Arc<AsyncMutex<MeetingBook>>,
    budget: MeetingBudget,
    meetings: StdMutex<HashMap<MeetingId, Arc<MeetingRt>>>,
    ended: StdMutex<VecDeque<(MeetingId, Arc<EventQueue>)>>,
    ticker: StdMutex<Option<JoinHandle<()>>>,
}

impl Shared {
    fn issuer_key(&self) -> SigningKey {
        match &self.opts.issuer {
            MeetingIssuer::Identity => self.identity.signing_key().ed25519_signing_key(),
            MeetingIssuer::Seed(seed) => SigningKey::from_bytes(seed),
        }
    }

    fn meeting(&self, id: &MeetingId) -> Option<Arc<MeetingRt>> {
        lock(&self.meetings).get(id).cloned()
    }

    fn remove_meeting(&self, id: &MeetingId) {
        if let Some(rt) = lock(&self.meetings).remove(id) {
            rt.abort_all();
        }
    }

    /// Ends a meeting for good: stops its tasks, queues `terminal` after its unread events, and
    /// moves its event queue to the ended table, so [`MeetingHost::next_event`] can still read
    /// every event. The table holds the queues of the last [`MAX_ENDED_MEETINGS`] meetings; the
    /// one that ends beyond that evicts the oldest queue with whatever it still holds unread.
    fn finish_meeting(&self, id: &MeetingId, terminal: MeetingEvent) {
        let Some(rt) = self.meeting(id) else {
            return;
        };
        rt.abort_all();
        let mut ended = lock(&self.ended);
        if ended.iter().any(|(ended_id, _)| ended_id == id) {
            return;
        }
        rt.events.push(terminal);
        if ended.len() >= MAX_ENDED_MEETINGS {
            ended.pop_front();
        }
        ended.push_back((*id, Arc::clone(&rt.events)));
        drop(ended);
        lock(&self.meetings).remove(id);
    }

    fn event_queue(&self, id: &MeetingId) -> Option<Arc<EventQueue>> {
        if let Some(rt) = self.meeting(id) {
            return Some(Arc::clone(&rt.events));
        }
        lock(&self.ended)
            .iter()
            .find(|(ended_id, _)| ended_id == id)
            .map(|(_, queue)| Arc::clone(queue))
    }

    /// Forgets an ended meeting whose events were all read, so its id is `meeting_not_found`.
    fn prune_ended(&self, id: &MeetingId) {
        lock(&self.ended).retain(|(ended_id, queue)| ended_id != id || !queue.is_empty());
    }

    /// Releases a meeting from a context that cannot await, such as a drop guard.
    fn close_in_background(self: &Arc<Self>, id: MeetingId) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.remove_meeting(&id);
            return;
        };
        let shared = Arc::clone(self);
        runtime.spawn(async move {
            shared.report(|book, now| book.close(&id, now)).await;
            shared.remove_meeting(&id);
        });
    }

    fn ensure_ticker(self: &Arc<Self>) {
        let mut ticker = lock(&self.ticker);
        if ticker.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let weak = Arc::downgrade(self);
        *ticker = Some(tokio::spawn(async move {
            loop {
                sleep(TICK_INTERVAL).await;
                let Some(shared) = weak.upgrade() else {
                    return;
                };
                let actions = shared.book.lock().await.tick(current_unix_secs());
                shared.process_actions(actions);
            }
        }));
    }

    fn process_actions(self: &Arc<Self>, actions: Vec<MeetingAction>) {
        for action in actions {
            match action {
                MeetingAction::Register {
                    id,
                    epoch,
                    attempt,
                    mailbox,
                    ticket,
                } => self.start_registration(id, epoch, attempt, mailbox.signing_key(), ticket),
                MeetingAction::CloseRegistration { id, epoch, attempt } => {
                    if let Some(rt) = self.meeting(&id) {
                        let mut regs = lock(&rt.regs);
                        if regs
                            .current
                            .get(&epoch)
                            .is_some_and(|reg| reg.attempt == attempt)
                            && let Some(reg) = regs.current.remove(&epoch)
                        {
                            reg.task.abort();
                            regs.closing.insert(epoch, reg.task);
                        }
                    }
                }
                MeetingAction::Reveal { id } => {
                    if let Some(rt) = self.meeting(&id)
                        && let Some(tx) = lock(&rt.reveal).take()
                        && tx.send(Ok(())).is_err()
                    {
                        self.close_in_background(id);
                    }
                }
                MeetingAction::Paired { id } => {
                    if let Some(rt) = self.meeting(&id) {
                        let outcome = lock(&rt.paired).take();
                        match outcome {
                            Some(outcome) => {
                                rt.events.push(MeetingEvent::Paired(Box::new(outcome)));
                            }
                            None => {
                                self.finish_meeting(
                                    &id,
                                    MeetingEvent::Failed(MeetingFailure::CodeSpent),
                                );
                                let shared = Arc::clone(self);
                                tokio::spawn(async move {
                                    shared.report(|book, now| book.close(&id, now)).await;
                                });
                            }
                        }
                    }
                }
                MeetingAction::Failed { id, reason } => {
                    if let Some(rt) = self.meeting(&id) {
                        let waiting = lock(&rt.reveal).take();
                        match waiting {
                            Some(tx) => {
                                if tx.send(Err(reason)).is_err() {
                                    self.remove_meeting(&id);
                                }
                                rt.abort_all();
                            }
                            None => self.finish_meeting(&id, MeetingEvent::Failed(reason)),
                        }
                    }
                }
                MeetingAction::Expired { id } => {
                    self.finish_meeting(&id, MeetingEvent::Expired);
                }
            }
        }
    }

    fn start_registration(
        self: &Arc<Self>,
        id: MeetingId,
        epoch: u64,
        attempt: u32,
        key: SigningKey,
        ticket: RelayTicket,
    ) {
        let Some(rt) = self.meeting(&id) else {
            return;
        };
        let mut regs = lock(&rt.regs);
        let previous = regs.closing.remove(&epoch);
        let delay = regs.reconnect_delay.remove(&epoch).unwrap_or_default();
        let shared = Arc::clone(self);
        let task_rt = Arc::clone(&rt);
        let task = tokio::spawn(async move {
            if let Some(previous) = previous {
                let _ = previous.await;
            }
            if !delay.is_zero() {
                sleep(delay).await;
            }
            shared
                .run_registration(task_rt, id, epoch, attempt, key, ticket)
                .await;
        });
        if let Some(old) = regs.current.insert(epoch, RegRt { attempt, task }) {
            old.task.abort();
        }
    }

    async fn report(
        self: &Arc<Self>,
        actions: impl FnOnce(&mut MeetingBook, u64) -> Vec<MeetingAction>,
    ) {
        let mut book = self.book.lock().await;
        let produced = actions(&mut book, current_unix_secs());
        drop(book);
        self.process_actions(produced);
    }

    async fn run_registration(
        self: Arc<Self>,
        rt: Arc<MeetingRt>,
        id: MeetingId,
        epoch: u64,
        attempt: u32,
        key: SigningKey,
        ticket: RelayTicket,
    ) {
        let close_at = meeting_close_at(rt.expires_at, epoch);
        let config = self.opts.registration_config();
        let mut rate_retries = 0usize;
        let mut transport_backoff = Backoff::new();
        let mut listener = loop {
            let bound = RelayListener::bind_with_config(
                self.opts.relay_url.clone(),
                self.opts.expected_host.clone(),
                key.clone(),
                RelayClientAuth::Ticket(ticket.clone()),
                config,
            )
            .await;
            let err = match bound {
                Ok(listener) => break listener,
                Err(err) => err,
            };
            let now = current_unix_secs();
            match classify_bind_error(&err) {
                BindFailure::AdmissionRequired => {
                    self.report(|book, now| book.on_admission_required(&id, epoch, attempt, now))
                        .await;
                    return;
                }
                BindFailure::Refused(code) => {
                    if code == "rate_limited"
                        && attempt > 1
                        && now < close_at
                        && let Some(delay) = RATE_LIMITED_RETRY_DELAYS.get(rate_retries)
                        && self.book.lock().await.window_room(now) > 0
                    {
                        rate_retries += 1;
                        sleep(*delay).await;
                        continue;
                    }
                    self.report(|book, now| {
                        book.on_register_refused(&id, epoch, attempt, &code, now)
                    })
                    .await;
                    return;
                }
                BindFailure::Transport => {
                    if attempt > 1 && now < close_at {
                        sleep(transport_backoff.next_delay()).await;
                        continue;
                    }
                    self.report(|book, now| {
                        book.on_register_refused(&id, epoch, attempt, "relay_error", now)
                    })
                    .await;
                    return;
                }
                BindFailure::Protocol => {
                    self.report(|book, now| {
                        book.on_register_refused(&id, epoch, attempt, "relay_error", now)
                    })
                    .await;
                    return;
                }
            }
        };

        let registered_at = Instant::now();
        let admission = if listener.register_authenticated() {
            MeetingAdmission::Ticket
        } else {
            MeetingAdmission::Open
        };
        self.report(|book, now| book.on_registered(&id, epoch, attempt, admission, now))
            .await;

        loop {
            match listener.accept().await {
                Ok(stream) => self.spawn_stream(&rt, id, epoch, attempt, stream),
                Err(_) => {
                    let replaced = listener.was_replaced();
                    if !replaced {
                        let mut regs = lock(&rt.regs);
                        if registered_at.elapsed() >= RECONNECT_BACKOFF_RESET {
                            regs.backoff.remove(&epoch);
                        }
                        let delay = regs
                            .backoff
                            .entry(epoch)
                            .or_insert_with(Backoff::new)
                            .next_delay();
                        regs.reconnect_delay.insert(epoch, delay);
                    }
                    self.report(|book, now| {
                        if replaced {
                            book.on_replaced(&id, epoch, attempt, now)
                        } else {
                            book.on_transport_drop(&id, epoch, attempt, now)
                        }
                    })
                    .await;
                    return;
                }
            }
        }
    }

    fn spawn_stream(
        self: &Arc<Self>,
        rt: &Arc<MeetingRt>,
        id: MeetingId,
        epoch: u64,
        attempt: u32,
        mut stream: Box<dyn PathStream>,
    ) {
        let mut streams = lock(&rt.streams);
        while streams.try_join_next().is_some() {}
        if streams.len() >= MAX_STREAMS_PER_MEETING {
            let shared = Arc::clone(self);
            streams.spawn(async move {
                let _ = stream.close().await;
                shared
                    .report(|book, now| {
                        book.on_stream_end(
                            &id,
                            epoch,
                            attempt,
                            MeetingStreamOutcome::ClosedEarly,
                            now,
                        )
                    })
                    .await;
            });
            return;
        }
        let shared = Arc::clone(self);
        let env = MeetingResponderEnv {
            id,
            identity: Arc::clone(&self.identity),
            book: Arc::clone(&self.book),
            roster: self.roster.clone(),
            state: (*self.budget.state).clone(),
            paired: Arc::clone(&rt.paired),
            on_actions: {
                let shared = Arc::clone(self);
                Arc::new(move |actions| shared.process_actions(actions))
            },
        };
        streams.spawn(async move {
            let outcome = drive_v2_meeting_responder(stream.as_mut(), &env).await;
            shared
                .report(|book, now| book.on_stream_end(&id, epoch, attempt, outcome, now))
                .await;
        });
    }

    fn shutdown(&self) {
        if let Some(ticker) = lock(&self.ticker).take() {
            ticker.abort();
        }
        let meetings: Vec<Arc<MeetingRt>> =
            lock(&self.meetings).drain().map(|(_, rt)| rt).collect();
        for rt in meetings {
            rt.abort_all();
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BindFailure {
    AdmissionRequired,
    Refused(String),
    /// A failure of the network: a reset, a failed upgrade, a timeout. A re-registration retries it.
    Transport,
    /// A relay that is wrong, not away: a host mismatch, a bad frame or reply, an egress refusal.
    Protocol,
}

fn classify_bind_error(err: &RuntimeError) -> BindFailure {
    match err {
        RuntimeError::Core(CoreError::Meeting(MeetingFailure::AdmissionRequired)) => {
            BindFailure::AdmissionRequired
        }
        RuntimeError::Protocol(message) => {
            if let Some(code) = message.strip_prefix(REGISTER_REJECTED_PREFIX) {
                BindFailure::Refused(code.to_owned())
            } else if FINAL_BIND_ERRORS
                .iter()
                .any(|text| message.starts_with(text))
            {
                BindFailure::Protocol
            } else {
                BindFailure::Transport
            }
        }
        RuntimeError::Io(_) | RuntimeError::Timeout(_) | RuntimeError::Closed => {
            BindFailure::Transport
        }
        _ => BindFailure::Protocol,
    }
}

struct Backoff {
    next: Duration,
}

impl Backoff {
    const fn new() -> Self {
        Self {
            next: RECONNECT_BACKOFF_INITIAL,
        }
    }

    fn next_delay(&mut self) -> Duration {
        let base = self.next;
        self.next = (self.next * 2).min(RECONNECT_BACKOFF_CAP);
        let jitter = u32::from(random_bytes::<1>().map_or(0, |b| b[0]));
        (base + base * jitter / 1024).min(RECONNECT_BACKOFF_CAP)
    }
}

#[derive(Default)]
struct OpenProgress {
    id: Option<MeetingId>,
    cancelled: bool,
}

/// Releases the meeting an [`MeetingHost::open`] started unless that call returned a code or
/// already cleaned up its own failure. Dropping the future mid-way is the case it covers.
struct OpenGuard {
    shared: Arc<Shared>,
    started: Arc<StdMutex<OpenProgress>>,
    armed: bool,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut progress = lock(&self.started);
        progress.cancelled = true;
        if let Some(id) = progress.id.take() {
            self.shared.close_in_background(id);
        }
    }
}

/// The host side of meetings: issues codes, registers their mailboxes on a relay, and answers
/// the clients that pair.
///
/// Dropping the host stops every task it started and releases every registration.
pub struct MeetingHost {
    shared: Arc<Shared>,
}

impl fmt::Debug for MeetingHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingHost")
            .field("relay_url", &redact_hint(&self.shared.opts.relay_url))
            .finish_non_exhaustive()
    }
}

impl MeetingHost {
    /// Creates a host that pairs clients into `roster`. It opens no connection until
    /// [`Self::open`]. It derives under [`MeetingBudget::shared_for`] its identity, so every host
    /// of one endpoint shares one permit; [`Self::with_budget`] picks another.
    #[must_use]
    pub fn new(
        identity: Arc<EndpointIdentity>,
        roster: RosterAccess,
        opts: MeetingHostOptions,
    ) -> Self {
        let budget = MeetingBudget::shared_for(&identity);
        let book = Arc::new(AsyncMutex::new(MeetingBook::new(opts.config)));
        Self {
            shared: Arc::new(Shared {
                identity,
                roster,
                opts,
                book,
                budget,
                meetings: StdMutex::new(HashMap::new()),
                ended: StdMutex::new(VecDeque::new()),
                ticker: StdMutex::new(None),
            }),
        }
    }

    /// Derives under `budget` instead of the default. A budget made by
    /// [`MeetingBudget::shared_for`] for another identity is a bug and fails a debug assertion.
    ///
    /// # Panics
    ///
    /// Never in practice: it takes the host by value, so no task holds the shared state yet.
    #[must_use]
    pub fn with_budget(mut self, budget: MeetingBudget) -> Self {
        let shared = Arc::get_mut(&mut self.shared)
            .expect("a host has no running task before its first open");
        debug_assert!(
            budget
                .owner
                .as_ref()
                .is_none_or(|owner| *owner == shared.identity.device_id()),
            "the meeting budget belongs to another identity"
        );
        shared.budget = budget;
        self
    }

    /// Issues a code and registers every epoch it spans. The code is returned only after the
    /// relay admitted every registration.
    ///
    /// Fails with a [`MeetingFailure`] code when the relay refuses (`meeting_relay_unsupported`,
    /// `meeting_quota_exhausted`, `meeting_relay_full`, `meeting_relay_error`,
    /// `meeting_admission_required`) and with `meeting_quota_exhausted` when the host's own
    /// limits leave no room. Nothing stays registered after a failure.
    ///
    /// Dropping the returned future before it completes releases the meeting it had started: its
    /// registrations close and its slot is freed, though the code was never shown.
    pub async fn open(&self) -> Result<OpenedMeeting, RuntimeError> {
        let shared = &self.shared;
        validate_meeting_relay_url(&shared.opts.relay_url, false)?;
        let host = MeetingRelayHost::from_relay_url(
            &shared.opts.relay_url,
            shared.opts.expected_host.as_deref(),
        )?;
        let issued_at = current_unix_secs();
        let expires_at = issued_at.saturating_add(shared.opts.config.code_ttl_secs);
        let issuer = shared.issuer_key();

        let started = Arc::new(StdMutex::new(OpenProgress::default()));
        let mut guard = OpenGuard {
            shared: Arc::clone(shared),
            started: Arc::clone(&started),
            armed: true,
        };
        let task_shared = Arc::clone(shared);
        let task_started = Arc::clone(&started);
        let (id, actions, reveal_rx) = tokio::task::spawn_blocking(move || {
            let mut book = task_shared.book.blocking_lock();
            let (id, actions) = book.open(host, &issuer, issued_at)?;
            let mut progress = lock(&task_started);
            if progress.cancelled {
                book.close(&id, current_unix_secs());
                return Err(CoreError::MeetingNotFound);
            }
            progress.id = Some(id);
            let (rt, reveal_rx) = MeetingRt::new(expires_at);
            lock(&task_shared.meetings).insert(id, rt);
            Ok::<_, CoreError>((id, actions, reveal_rx))
        })
        .await
        .map_err(|err| RuntimeError::Protocol(format!("meeting open task failed: {err}")))??;

        shared.ensure_ticker();
        shared.process_actions(actions);

        let revealed = timeout(OPEN_TIMEOUT, reveal_rx).await;
        match revealed {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(reason))) => {
                guard.armed = false;
                shared.remove_meeting(&id);
                return Err(CoreError::Meeting(reason).into());
            }
            Ok(Err(_)) => return Err(RuntimeError::Closed),
            Err(_) => return Err(RuntimeError::Timeout("meeting registration timed out")),
        }

        let book = shared.book.lock().await;
        let code = book.reveal_code(&id)?.to_owned();
        let admission = book.admission(&id).unwrap_or(MeetingAdmission::Open);
        drop(book);
        let epochs = meeting_registration_epochs(issued_at, expires_at)?.collect();
        guard.armed = false;
        Ok(OpenedMeeting {
            id,
            code,
            issued_at,
            expires_at,
            epochs,
            admission,
        })
    }

    /// Waits up to `wait` for the next event of a meeting.
    ///
    /// A terminal event ([`MeetingEvent::Failed`] or [`MeetingEvent::Expired`]) ends the meeting:
    /// it leaves the table at once and its unread events stay readable, in order, with the
    /// terminal event last. Once they are read the id reports `meeting_not_found`. The host keeps
    /// the unread events of the last 64 ended meetings, and the 65th to end evicts the oldest.
    /// A meeting that paired stays held until it expires, so [`MeetingEvent::Expired`] follows
    /// [`MeetingEvent::Paired`].
    pub async fn next_event(
        &self,
        id: &MeetingId,
        wait: Duration,
    ) -> Result<MeetingEvent, RuntimeError> {
        let queue = self
            .shared
            .event_queue(id)
            .or_else(|| self.shared.event_queue(id))
            .ok_or(RuntimeError::Core(CoreError::MeetingNotFound))?;
        let event = queue.next(wait).await;
        self.shared.prune_ended(id);
        event.ok_or_else(|| {
            if self.shared.event_queue(id).is_some() {
                RuntimeError::Timeout("meeting event wait timed out")
            } else {
                RuntimeError::Core(CoreError::MeetingNotFound)
            }
        })
    }

    /// Releases a meeting at once: closes its registrations and burns an unburned code. An
    /// unknown meeting is a no-op.
    pub async fn close(&self, id: &MeetingId) -> Result<(), RuntimeError> {
        let actions = self.shared.book.lock().await.close(id, current_unix_secs());
        self.shared.process_actions(actions);
        self.shared.remove_meeting(id);
        Ok(())
    }
}

impl Drop for MeetingHost {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

/// Settings of [`pair_meeting`].
#[derive(Clone)]
pub struct MeetingPairOptions {
    pub relay_url: String,
    pub expected_host: Option<String>,
    pub device_name: String,
    pub device_kind: String,
    /// Allows cleartext `ws://` outside loopback.
    pub allow_insecure_ws: bool,
    pub handshake_timeout: Duration,
    /// Admission material for `dial`. It is attached to the operator-configured relay URL.
    pub relay_auth: RelayClientAuth,
    pub relay_auth_origins: Vec<String>,
    pub resolver: Option<Arc<dyn HostResolver>>,
}

impl fmt::Debug for MeetingPairOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingPairOptions")
            .field("relay_url", &redact_hint(&self.relay_url))
            .field("expected_host", &self.expected_host)
            .field("device_name", &self.device_name)
            .field("device_kind", &self.device_kind)
            .field("allow_insecure_ws", &self.allow_insecure_ws)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_auth", &self.relay_auth)
            .finish_non_exhaustive()
    }
}

impl MeetingPairOptions {
    /// Options for `relay_url` with no admission material and the default timeout.
    #[must_use]
    pub fn new(relay_url: impl Into<String>) -> Self {
        Self {
            relay_url: relay_url.into(),
            expected_host: None,
            device_name: "device".to_owned(),
            device_kind: "cli".to_owned(),
            allow_insecure_ws: false,
            handshake_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
            relay_auth: RelayClientAuth::None,
            relay_auth_origins: Vec::new(),
            resolver: None,
        }
    }
}

/// A recorded meeting pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingPairResult {
    pub host_id: String,
    pub host_device_id: String,
    pub sas: String,
    /// State of the recorded host entry: `Pending` for a new claim, `Active` for a host that was
    /// already confirmed under the same keys.
    pub state: PeerState,
}

fn attempt_error(error: impl Into<RuntimeError>) -> AttemptError {
    AttemptError {
        error: error.into(),
        committed: false,
        skipped: Vec::new(),
        failures: Vec::new(),
    }
}

fn map_dial_error(err: RuntimeError, host: &str) -> RuntimeError {
    let RuntimeError::Protocol(message) = &err else {
        return err;
    };
    match message.strip_prefix("relay dial rejected: ") {
        Some("unauthorized") => RuntimeError::Protocol(format!(
            "relay_auth_unconfigured: relay '{host}' requires admission credentials for dial"
        )),
        Some("rate_limited") => RuntimeError::RateLimited("relay rate limited the meeting dial"),
        Some("capacity_exceeded") => {
            RuntimeError::CapacityExceeded("relay has no room for the meeting dial")
        }
        _ => err,
    }
}

/// Pairs with the host of a meeting code over a relay (`spec/pairing-v1.md` Section 8.3).
///
/// The relay URL is validated, and the code is checked, before any Argon2id derivation. The
/// client dials the mailbox of the current epoch and, only when the relay answers `offline`, of
/// the neighbouring one, then runs the Wire v2 PAKE on the single stream that answered. No route
/// is persisted. The host is recorded as an unconfirmed claim that needs the SAS to confirm, or
/// stays `Active` when it is already confirmed under the same keys.
///
/// A relay that holds no such meeting ends the attempt with `meeting_not_found`.
pub async fn pair_meeting(
    identity: &EndpointIdentity,
    roster: RosterAccess,
    code: MeetingCode,
    opts: MeetingPairOptions,
) -> Result<MeetingPairResult, AttemptError> {
    validate_meeting_relay_url(&opts.relay_url, opts.allow_insecure_ws)
        .map_err(|err| attempt_error(RuntimeError::Core(err)))?;
    let host = MeetingRelayHost::from_relay_url(&opts.relay_url, opts.expected_host.as_deref())
        .map_err(|err| attempt_error(RuntimeError::Core(err)))?;
    crate::store::ensure_valid_local_host_id(identity).map_err(attempt_error)?;

    let policy = {
        let mut ctx = EgressContext::new(EgressKind::Pairing(PairingCodeKind::Remote3Group));
        ctx.relay_auth_origins.clone_from(&opts.relay_auth_origins);
        if let Some(resolver) = &opts.resolver {
            ctx.resolver = Arc::clone(resolver);
        }
        let cleartext_off_loopback = opts.allow_insecure_ws
            && url::Url::parse(&opts.relay_url).is_ok_and(|u| {
                u.scheme() == "ws"
                    && u.host_str()
                        .is_some_and(|h| !crate::providers::is_loopback_host(h))
            });
        match check_hint(&opts.relay_url, HintSource::Operator, &ctx).await {
            Ok(checked) => checked.addr_policy,
            Err(skipped) if cleartext_off_loopback && skipped.reason == SkipReason::Invalid => {
                Some(ctx.addr_policy())
            }
            Err(skipped) => return Err(egress_refusal(skipped)),
        }
    };

    let auth = gate_relay_auth(
        &opts.relay_auth,
        &opts.relay_url,
        &opts.relay_auth_origins,
        true,
    );
    let mut dialer = RelayDialer::new()
        .with_allow_insecure_ws(opts.allow_insecure_ws)
        .with_auth(auth);
    if let Some(expected) = opts.expected_host.as_deref().filter(|h| !h.is_empty()) {
        dialer = dialer.with_expected_host(expected);
    }
    let dialer: Arc<dyn PathDialer> = Arc::new(dialer);
    let dialer: Arc<dyn PathDialer> = match policy {
        Some(policy) => Arc::new(EgressDialer::new(dialer, policy)),
        None => dialer,
    };

    let plan = meeting_dial_plan(current_unix_secs());
    let mut code = code;
    let mut stream: Option<Box<dyn PathStream>> = None;
    for epoch in std::iter::once(plan.first).chain(plan.second) {
        let (back, mailbox) =
            derive_meeting_mailbox_permitted(code, host.clone(), epoch, opts.handshake_timeout)
                .await
                .map_err(attempt_error)?;
        code = back;
        let mailbox = mailbox.map_err(|err| attempt_error(RuntimeError::Core(err)))?;
        let endpoint = format!(
            "{}#{}",
            opts.relay_url.trim(),
            b64url_encode(&mailbox.mailbox_pub)
        );
        match dialer.dial(&endpoint).await {
            Ok(dialed) => {
                stream = Some(dialed);
                break;
            }
            Err(RuntimeError::RelayOffline(_)) => {}
            Err(err) => return Err(attempt_error(map_dial_error(err, host.as_str()))),
        }
    }
    let Some(mut stream) = stream else {
        return Err(attempt_error(CoreError::MeetingNotFound));
    };

    let driven = drive_v2_meeting_initiator(
        stream.as_mut(),
        identity,
        opts.device_name,
        opts.device_kind,
        code,
        opts.handshake_timeout,
    )
    .await
    .map_err(|failure| AttemptError {
        error: failure.error,
        committed: failure.committed,
        skipped: Vec::new(),
        failures: Vec::new(),
    })?;
    let (outcome, sas) = match driven {
        MeetingInitiatorOutcome::Paired { outcome, sas } => (outcome, sas),
        MeetingInitiatorOutcome::Rejected { error } => {
            return Err(AttemptError {
                error: RuntimeError::Protocol(format!("pairing rejected: {error}")),
                committed: true,
                skipped: Vec::new(),
                failures: Vec::new(),
            });
        }
    };

    let host_id = outcome.host_id().to_owned();
    let host_device_id = device_id(outcome.host_static_pub());
    let state = roster
        .update(|rst| {
            rst.apply_meeting_pair_outcome(&outcome, host_id.clone(), Vec::new())?;
            Ok(rst.get(&host_id).map_or(PeerState::Pending, |e| e.state))
        })
        .map_err(|err| AttemptError {
            error: err,
            committed: true,
            skipped: Vec::new(),
            failures: Vec::new(),
        })?;
    Ok(MeetingPairResult {
        host_id,
        host_device_id,
        sas,
        state,
    })
}

fn egress_refusal(skipped: SkippedHint) -> AttemptError {
    AttemptError {
        error: RuntimeError::Egress {
            reason: skipped.reason,
            detail: redact_hint(&skipped.hint),
        },
        committed: false,
        skipped: vec![skipped],
        failures: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(code: &str) -> RuntimeError {
        RuntimeError::Protocol(format!("{REGISTER_REJECTED_PREFIX}{code}"))
    }

    #[test]
    fn a_rejected_register_yields_the_relay_code() {
        for code in ["rate_limited", "unauthorized", "capacity_exceeded"] {
            assert_eq!(
                classify_bind_error(&rejected(code)),
                BindFailure::Refused(code.to_owned())
            );
        }
    }

    #[test]
    fn the_admission_refusal_of_the_listener_is_its_own_class() {
        let err = RuntimeError::Core(CoreError::Meeting(MeetingFailure::AdmissionRequired));
        assert_eq!(classify_bind_error(&err), BindFailure::AdmissionRequired);
    }

    #[test]
    fn io_timeout_and_closed_are_transport_failures() {
        for err in [
            RuntimeError::Timeout("relay websocket connect timed out"),
            RuntimeError::Closed,
            RuntimeError::Io(std::io::Error::other("reset")),
            RuntimeError::Protocol(
                "relay websocket connect failed: HTTP error: 503 Service Unavailable".to_owned(),
            ),
            RuntimeError::Protocol("relay websocket connect failed: Connection reset".to_owned()),
            RuntimeError::Protocol("TLS handshake eof".to_owned()),
        ] {
            assert_eq!(classify_bind_error(&err), BindFailure::Transport, "{err:?}");
        }
    }

    #[test]
    fn protocol_level_errors_are_final_not_transport() {
        for text in [
            "relay host mismatch",
            "relay max_frame",
            "expected relay challenge frame",
            "invalid relay control json",
            "unexpected relay control frame",
            "unexpected relay register response",
        ] {
            assert!(FINAL_BIND_ERRORS.contains(&text), "{text}");
        }
        for err in [
            RuntimeError::Protocol("relay host mismatch: expected 'a', got 'b'".to_owned()),
            RuntimeError::Protocol("relay max_frame 10 below required 65521".to_owned()),
            RuntimeError::Protocol("expected relay challenge frame".to_owned()),
            RuntimeError::Protocol("invalid relay control json: EOF".to_owned()),
            RuntimeError::Protocol("unexpected relay control frame: Ping".to_owned()),
            RuntimeError::Protocol("unexpected relay register response: Ready".to_owned()),
            RuntimeError::Core(CoreError::MeetingNotFound),
        ] {
            assert_eq!(classify_bind_error(&err), BindFailure::Protocol, "{err:?}");
        }
    }

    #[test]
    fn the_reconnect_backoff_doubles_and_never_exceeds_its_cap() {
        let mut backoff = Backoff::new();
        let mut previous = Duration::ZERO;
        for _ in 0..40 {
            let delay = backoff.next_delay();
            assert!(delay <= RECONNECT_BACKOFF_CAP, "{delay:?}");
            assert!(delay >= RECONNECT_BACKOFF_INITIAL.min(previous));
            previous = delay;
        }
        assert!(previous >= RECONNECT_BACKOFF_CAP * 4 / 5);
    }

    #[test]
    fn the_budget_of_one_identity_is_one_permit() {
        let identity = EndpointIdentity::generate().expect("identity");
        let other = EndpointIdentity::generate().expect("identity");
        let first = MeetingBudget::shared_for(&identity);
        let second = MeetingBudget::shared_for(&identity);
        assert!(Arc::ptr_eq(
            &first.argon2_semaphore(),
            &second.argon2_semaphore()
        ));
        assert!(!Arc::ptr_eq(
            &first.argon2_semaphore(),
            &MeetingBudget::shared_for(&other).argon2_semaphore()
        ));
        assert!(!Arc::ptr_eq(
            &first.argon2_semaphore(),
            &MeetingBudget::new().argon2_semaphore()
        ));
        assert_eq!(first.available_permits(), 1);
    }
}
