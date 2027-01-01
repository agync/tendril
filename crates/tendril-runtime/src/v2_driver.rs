//! Async Wire v2 (`0x02`) handshake, PAKE pairing, padded session, and `WakeProvider` drivers.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tendril_core::crypto::HybridSigningPublicKey;
use tendril_core::error::CoreError;
use tendril_core::grants::{
    AuditEvent, Grant, RevocationList, authorize_grant, authorize_path_capability,
    verify_grant_with_chain,
};
use tendril_core::group::{GroupManifest, GroupSeq, V2GroupSecrets, decode_group_rendezvous_frame};
use tendril_core::group_v2::{
    GroupBundleKind, GroupEdgeBootstrapFrame, GroupMemberMode, GroupSeqV2, GroupV2SessionState,
    QuorumGrant, encode_group_edge_bootstrap_frame,
};
use tendril_core::identity::{EndpointIdentity, RotationRecord};
use tendril_core::meeting::{
    MEETING_PREAMBLE, MeetingAction, MeetingBook, MeetingCode, MeetingId, MeetingMailbox,
    MeetingRelayHost, MeetingResponder, MeetingStreamOutcome, derive_meeting_mailbox,
};
use tendril_core::pairing::{
    PairRouteBinding, PairingManager, PairingPathKind, RouteCheck, RoutePolicy,
    VerifiedRouteStatement,
};
use tendril_core::policy::{
    CandidateEndpoint, PathPlanner, PathPolicyConfig, ProviderId, SessionRoute,
};
use tendril_core::roster::{PeerState, Roster, RosterEntry, V2PeerSecrets};
use tendril_core::routes::RouteSet;
use tendril_core::session::{
    MAX_QUEUED_ROUTE_SETS, PongQueue, RekeyDirection, RouteExpectation, SessionCloseCode,
    SessionPeer, SessionRole as CoreRole, StreamClose,
};
use tendril_core::share::{ClaimedShareDevice, ShareConnectOptions, ShareSessionAuth, ShareUri};
use tendril_core::stream::{ByteStream, ByteStreamConfig, ResetCode, StreamError, StreamIntake};
use tendril_core::v2::{
    MeetingPairAction, MeetingPairOutcome, PaddingPolicy, PakeArgon2Params, RekeyStatus,
    RekeyThresholds, RendezvousReplayCache, ScheduleJitterPolicy, SealedSession,
    V2GroupMsg1Candidate, V2InnerFrame, V2MeetingInitiator, V2PairAction, V2PairOutcome,
    V2PakeMsg3Stage, V2PakePairInitiator, V2PakePairResponder, V2PinnedHost, V2RefusalCaches,
    V2SessionAction, V2SessionInitiator, V2SessionResponder,
};
use tendril_core::wire::{
    FLAG_PAKE_PAIR, InnerFrameType, Intent, PREAMBLE_FLAG_NONE, PathUpgradeMsg, PathUpgradeState,
    Preamble, ResumableFrameReader, WIRE_VERSION_V2, encode_frame,
};
use tendril_core::{PREAMBLE_LEN, RefusalMode, RefusalReason};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::announce::{RosterAccess, RouteSetSink, admission_changes, note_admission_change};
use crate::driver::{
    AttemptError, CandidateError, CandidateFailure, ConnectOpts, ConnectPlan, ConnectResult,
    DEFAULT_PRE_AUTH_TIMEOUT, IngestSlot, PairPolicyOptions, PairPolicyResult, PairingPlan,
    RaceEnd, RouteIngest, SessionEvent, SharedEvidence, StreamSource, WinnerFacts,
    clone_runtime_error, close_briefly, collect_failures, committable_route_check, committed_error,
    connect_exhausted, current_unix_secs, day2_candidate_error, dial_source_with_init,
    dial_with_policy_candidates, finalize_connect, has_complete_outer_frame, is_application_event,
    pairing_persist_plan, plan_connect, plan_pairing, race_candidates, record_evidence,
    refuse_revoked_key, rejected_event, reply_by, sleep_until_some, write_failed_event,
    write_protocol_bytes,
};
#[cfg(feature = "webrtc")]
use crate::driver::{PendingOffer, spawn_webrtc_offer_reply};
use crate::error::RuntimeError;
use crate::hand_out::Leftovers;
use crate::held_grant::{HeldGrants, Offer, warn_ignored};
use crate::peer_check::{PeerCheck, Waiting, data_is_next};
use crate::power::IdleActivity;
use crate::provider::{
    DEFAULT_SESSION_WRITE_TIMEOUT, DEFAULT_WRITE_TIMEOUT, MAX_OUTER_FRAME_LEN, PathDialer,
    PathStream, clamp_session_write_timeout, recv_tendril_frame,
};
use crate::providers::egress::SkippedHint;
use crate::providers::hints::DialWire;
#[cfg(feature = "webrtc")]
use crate::providers::webrtc::WebRtcUpgradeHandle;
use crate::rate_limit::{HalfOpenGuard, PreAuthRateLimiter, RefusalState};
use crate::session_jobs::{
    Batch, Fed, IngestedCrl, PollContext, ReadHalf, RosterView, SessionCore, Shared, SplitFrom,
    Stop, changed, persist_ingested_crl, seal_stream_reset,
};
use crate::session_stream::{self, Opener, SessionStream, SessionStreamConfig};
use crate::share_host::{ShareGuestPermit, ShareGuestQuota};
use crate::store::StateStore;
use crate::stream_slots::{
    StreamPermit, StreamSlots, asks_for_stream, offered_caps, path_caps, stream_caps,
};
use crate::wake::{DEFAULT_WAKE_TIMEOUT, WakeOutcome, WakeProvider, WakeSecret, WakeTarget};

/// Default maximum concurrent 19 MiB Argon2id derivations on a v2 PAKE responder (`4`).
pub const DEFAULT_ARGON2_CONCURRENCY: usize = 4;

/// Maximum bounded wait for an Argon2id permit before failing closed (`250 ms`).
pub const DEFAULT_ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(250);

/// Configuration for [`V2ResponderState`].
#[derive(Debug, Clone)]
pub struct V2ResponderConfig {
    pub max_concurrent_argon2: usize,
    pub argon2_acquire_timeout: Duration,
    pub pre_auth_timeout: Duration,
    pub padding: PaddingPolicy,
    pub jitter: ScheduleJitterPolicy,
    /// `stream/v1` is ignored here; see [`V2ResponderState::set_accept_streams`].
    pub upgrade_caps: Vec<String>,
    #[cfg(feature = "webrtc")]
    pub webrtc_upgrade_handle: Option<WebRtcUpgradeHandle>,
}

impl Default for V2ResponderConfig {
    fn default() -> Self {
        Self {
            max_concurrent_argon2: DEFAULT_ARGON2_CONCURRENCY,
            argon2_acquire_timeout: DEFAULT_ARGON2_ACQUIRE_TIMEOUT,
            pre_auth_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
            padding: PaddingPolicy::v2_default(),
            jitter: ScheduleJitterPolicy::default(),
            upgrade_caps: Vec::new(),
            #[cfg(feature = "webrtc")]
            webrtc_upgrade_handle: None,
        }
    }
}

/// Host-wide shared state across inbound Wire v2 connections.
///
/// Shares a single [`RendezvousReplayCache`] across all concurrent inbound session
/// handshakes (closing the cross-connection replay oracle) and bounds concurrent
/// `19 MiB` Argon2id PAKE derivations with a [`Semaphore`].
#[derive(Debug, Clone)]
pub struct V2ResponderState {
    replay_cache: Arc<Mutex<RendezvousReplayCache>>,
    argon2_semaphore: Arc<Semaphore>,
    refusal: RefusalState,
    /// `true` once [`Self::with_refusal_state`] chose the state; otherwise the state of the
    /// accept's rate limiter wins, so one endpoint keeps one refusal limiter.
    refusal_explicit: bool,
    jitter: Arc<Mutex<ScheduleJitterPolicy>>,
    streams: StreamSlots,
    share_guest_quota: ShareGuestQuota,
    config: V2ResponderConfig,
}

impl Default for V2ResponderState {
    fn default() -> Self {
        Self::new()
    }
}

impl V2ResponderState {
    /// Creates shared responder state with [`V2ResponderConfig::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(V2ResponderConfig::default())
    }

    /// Creates shared responder state with explicit `config`.
    #[must_use]
    pub fn with_config(config: V2ResponderConfig) -> Self {
        let permits = config.max_concurrent_argon2.max(1);
        let jitter = Arc::new(Mutex::new(config.jitter));
        Self {
            replay_cache: Arc::new(Mutex::new(RendezvousReplayCache::new())),
            argon2_semaphore: Arc::new(Semaphore::new(permits)),
            refusal: RefusalState::new(),
            refusal_explicit: false,
            jitter,
            streams: StreamSlots::default(),
            share_guest_quota: ShareGuestQuota::new(),
            config,
        }
    }

    /// Returns this state with `quota` enforcing endpoint-wide and per-share guest concurrency.
    #[must_use]
    pub fn with_share_guest_quota(mut self, quota: ShareGuestQuota) -> Self {
        self.share_guest_quota = quota;
        self
    }

    /// Returns the shared [`ShareGuestQuota`] guarding inbound share-link sessions.
    #[must_use]
    pub const fn share_guest_quota(&self) -> &ShareGuestQuota {
        &self.share_guest_quota
    }

    /// Lets the listeners of this endpoint accept byte streams (`stream/v1`) from now on, on both
    /// wires. Off by default. A group pool, a group listener and a group mailbox never do. An
    /// accepted session that is not split does not notice a revoke while it is idle
    /// ([`V2SessionDriver::into_concurrent`] does).
    pub fn set_accept_streams(&self, on: bool) {
        self.streams.set_accept(on);
    }

    /// Sets how many accepted stream sessions this endpoint holds at once: `total` (default 64,
    /// 1 to 4096), and `per_peer` of one peer (default 8, 1 to `total`). One over a limit is
    /// ended with `busy` and its accept fails with [`RuntimeError::CapacityExceeded`]. Sessions
    /// that are open already stay open, and the streams this side opens do not count.
    pub fn set_stream_limits(&self, total: usize, per_peer: usize) {
        self.streams.set_limits(total, per_peer);
    }

    pub(crate) const fn stream_slots(&self) -> &StreamSlots {
        &self.streams
    }

    /// Updates the keepalive jitter policy applied to newly accepted sessions.
    pub fn set_jitter(&self, jitter: ScheduleJitterPolicy) {
        *self
            .jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = jitter;
    }

    #[must_use]
    pub fn jitter(&self) -> ScheduleJitterPolicy {
        *self
            .jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns this state with `refusal` as its endpoint-wide refusal state, shared with every
    /// listener holding the same value (for example the router's, see
    /// [`crate::InboundRouter::refusal_state`]).
    #[must_use]
    pub fn with_refusal_state(mut self, refusal: RefusalState) -> Self {
        self.refusal = refusal;
        self.refusal_explicit = true;
        self
    }

    /// The refusal state an accept uses: this state's when it was set explicitly, else the
    /// state of the accept's `rate_limiter` (the router's, so Wire v1 and Wire v2 listeners of
    /// one endpoint share one limiter and one drain bound), else this state's own.
    pub(crate) fn effective_refusal<'a>(
        &'a self,
        rate_limiter: Option<&'a PreAuthRateLimiter>,
    ) -> &'a RefusalState {
        match rate_limiter {
            Some(rl) if !self.refusal_explicit => rl.refusal_state(),
            _ => &self.refusal,
        }
    }

    /// Returns the endpoint-wide refusal state: the refusal limiter, the refused-`msg1` replay
    /// cache, the drain bound and the audit sink.
    #[must_use]
    pub fn refusal_state(&self) -> &RefusalState {
        &self.refusal
    }

    /// Returns the shared [`RendezvousReplayCache`] guarding all inbound v2 session handshakes.
    #[must_use]
    pub fn replay_cache(&self) -> Arc<Mutex<RendezvousReplayCache>> {
        Arc::clone(&self.replay_cache)
    }

    /// Returns the bounded [`Semaphore`] gating concurrent Argon2id PAKE derivations.
    #[must_use]
    pub fn argon2_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.argon2_semaphore)
    }

    /// Returns the configured WebRTC upgrade handle, if any.
    #[cfg(feature = "webrtc")]
    #[must_use]
    pub fn webrtc_upgrade_handle(&self) -> Option<&crate::providers::webrtc::WebRtcUpgradeHandle> {
        self.config.webrtc_upgrade_handle.as_ref()
    }

    /// Returns a clone of this responder state with `handle` configured for WebRTC upgrades,
    /// preserving the shared replay cache and Argon2id semaphore.
    #[cfg(feature = "webrtc")]
    #[must_use]
    pub fn with_webrtc_upgrade_handle(
        &self,
        handle: crate::providers::webrtc::WebRtcUpgradeHandle,
    ) -> Self {
        let mut config = self.config.clone();
        config.webrtc_upgrade_handle = Some(handle);
        Self {
            replay_cache: Arc::clone(&self.replay_cache),
            argon2_semaphore: Arc::clone(&self.argon2_semaphore),
            refusal: self.refusal.clone(),
            refusal_explicit: self.refusal_explicit,
            jitter: Arc::clone(&self.jitter),
            streams: self.streams.clone(),
            share_guest_quota: self.share_guest_quota.clone(),
            config,
        }
    }

    /// Returns the active [`V2ResponderConfig`].
    #[must_use]
    pub fn config(&self) -> &V2ResponderConfig {
        &self.config
    }

    /// Returns the number of currently available Argon2id concurrency permits.
    #[must_use]
    pub fn available_argon2_permits(&self) -> usize {
        self.argon2_semaphore.available_permits()
    }
}

/// Default process-wide bound on concurrent initiator Argon2id derivations (`2`).
pub const DEFAULT_INITIATOR_ARGON2_PERMITS: usize = 2;

/// The process-wide permits of initiators. Wire v1 has its own: a Wire v2 rung keeps its permit
/// while it dials, which must not use up the time of a Wire v1 claim.
struct InitiatorArgon2 {
    v1: Arc<Semaphore>,
    v2: Arc<Semaphore>,
}

impl InitiatorArgon2 {
    fn new(permits: usize) -> Self {
        let pool = || Arc::new(Semaphore::new(permits));
        Self {
            v1: pool(),
            v2: pool(),
        }
    }
}

static INITIATOR_ARGON2: OnceLock<InitiatorArgon2> = OnceLock::new();
static INITIATOR_ARGON2_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static INITIATOR_ARGON2_PEAK: AtomicUsize = AtomicUsize::new(0);

/// Sets the process-wide bound on concurrent initiator Argon2id derivations, for Wire v2 and,
/// separately, for the claims of Wire v1. A Wire v2 derivation takes 19 MiB and a Wire v1 claim
/// 64 MiB, so all of them together take at most 83 MiB for each permit: 166 MiB by default.
///
/// The first call (or first derivation, which installs [`DEFAULT_INITIATOR_ARGON2_PERMITS`])
/// wins; returns `false` when the bound was already set. "Process-wide" means per loaded copy of
/// `tendril-runtime`.
pub fn set_initiator_argon2_permits(permits: usize) -> bool {
    INITIATOR_ARGON2
        .set(InitiatorArgon2::new(permits.max(1)))
        .is_ok()
}

fn initiator_permits() -> &'static InitiatorArgon2 {
    INITIATOR_ARGON2.get_or_init(|| InitiatorArgon2::new(DEFAULT_INITIATOR_ARGON2_PERMITS))
}

fn initiator_argon2() -> Arc<Semaphore> {
    Arc::clone(&initiator_permits().v2)
}

/// The permits for the claims of Wire v1 initiators.
pub(crate) fn v1_claim_permits() -> Arc<Semaphore> {
    Arc::clone(&initiator_permits().v1)
}

/// Highest number of Wire v2 initiator Argon2id derivations that ran at once in this process.
#[must_use]
pub fn initiator_argon2_peak() -> usize {
    INITIATOR_ARGON2_PEAK.load(Ordering::SeqCst)
}

/// Free Wire v2 initiator Argon2id permits right now (the configured bound minus running or
/// reserved derivations).
#[must_use]
pub fn initiator_argon2_available() -> usize {
    initiator_argon2().available_permits()
}

/// Waits at most `wait` for a process-wide initiator Argon2id permit. The wait is its own budget:
/// it never counts as derivation time, and dropping the future while queued takes nothing.
pub(crate) async fn acquire_initiator_argon2(
    wait: Duration,
) -> Result<OwnedSemaphorePermit, RuntimeError> {
    match timeout(wait, initiator_argon2().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(RuntimeError::Protocol(
            "argon2id permit pool closed".to_owned(),
        )),
        Err(_) => Err(RuntimeError::Timeout("argon2id permit wait timed out")),
    }
}

/// One running derivation in `active` (and the high-water mark `peak`), counted until drop,
/// so a derivation that panics never leaves the count raised.
struct ActiveCount<'a>(&'a AtomicUsize);

impl<'a> ActiveCount<'a> {
    fn enter(active: &'a AtomicUsize, peak: &AtomicUsize) -> Self {
        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        Self(active)
    }
}

impl Drop for ActiveCount<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs the initiator's blocking `start()` derivation under `permit`. The permit is moved into
/// the blocking closure, so a cancelled attempt holds it until the derivation ends.
async fn start_v2_pake_initiator(
    machine: V2PakePairInitiator,
    permit: OwnedSemaphorePermit,
) -> Result<(V2PakePairInitiator, Vec<V2PairAction>), RuntimeError> {
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _active = ActiveCount::enter(&INITIATOR_ARGON2_ACTIVE, &INITIATOR_ARGON2_PEAK);
        let mut m = machine;
        let actions = m.start();
        actions.map(|a| (m, a))
    })
    .await
    .map_err(|err| RuntimeError::Protocol(format!("argon2id start task failed: {err}")))?;
    Ok(res?)
}

/// Completed outcome from an async Wire v2 PAKE pairing exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2PairDriveResult {
    pub outcome: V2PairOutcome,
    pub sas: Option<String>,
}

macro_rules! await_deadline {
    ($deadline:expr, $stream:expr, $msg:expr, $fut:expr) => {{
        match timeout_at($deadline, $fut).await {
            Ok(res) => res?,
            Err(_) => {
                close_briefly(&mut *$stream).await;
                return Err(RuntimeError::Timeout($msg));
            }
        }
    }};
}

/// Drives a Wire v2 (`0x02`, `flags = 0x01`) hybrid PAKE + `ML-KEM-768` pairing initiator
/// over `stream` within `DEFAULT_PRE_AUTH_TIMEOUT`.
pub async fn drive_v2_pake_pair_initiator(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: String,
    pinned_host: Option<V2PinnedHost>,
) -> Result<V2PairDriveResult, RuntimeError> {
    drive_v2_pake_pair_initiator_with_timeout(
        stream,
        identity,
        device_name,
        device_kind,
        code,
        pinned_host,
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await
}

/// Drives a Wire v2 PAKE pairing initiator over `stream` within `handshake_timeout`.
///
/// The derivation runs under the process-wide initiator permit; the wait for it is bounded by
/// `handshake_timeout` too, as a separate budget before the handshake budget starts.
pub async fn drive_v2_pake_pair_initiator_with_timeout(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: String,
    pinned_host: Option<V2PinnedHost>,
    handshake_timeout: Duration,
) -> Result<V2PairDriveResult, RuntimeError> {
    let machine = V2PakePairInitiator::new(
        identity,
        device_name,
        device_kind,
        code,
        pinned_host,
        PakeArgon2Params::production(),
    )?;
    let permit = acquire_initiator_argon2(handshake_timeout).await?;
    let deadline = TokioInstant::now() + handshake_timeout;
    let (mut machine, init_actions) = start_v2_pake_initiator(machine, permit).await?;

    let mut observed_sas = None;
    if let Some(outcome) = await_deadline!(
        deadline,
        stream,
        "pre-auth v2 pairing handshake timed out",
        dispatch_v2_pair_actions(stream, init_actions, &mut observed_sas)
    ) {
        close_briefly(stream).await;
        return Ok(V2PairDriveResult {
            outcome,
            sas: observed_sas,
        });
    }

    let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
    loop {
        let n = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 pairing handshake timed out",
            stream.recv_chunk(&mut buf)
        );
        if n == 0 {
            return Err(RuntimeError::Closed);
        }
        let actions = machine.feed_bytes(&buf[..n])?;
        if let Some(outcome) = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 pairing handshake timed out",
            dispatch_v2_pair_actions(stream, actions, &mut observed_sas)
        ) {
            close_briefly(stream).await;
            return Ok(V2PairDriveResult {
                outcome,
                sas: observed_sas,
            });
        }
    }
}

/// Drives a Wire v2 PAKE pairing initiator and atomically persists `InitiatorPending`
/// (with `min_wire_version >= 2` and `v2_secrets`) via [`StateStore::update_roster`].
#[allow(clippy::too_many_arguments)]
pub async fn drive_v2_pake_pair_initiator_with_store(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: String,
    pinned_host: Option<V2PinnedHost>,
    host_name: String,
    relay_hints: Vec<String>,
    store: &StateStore,
    handshake_timeout: Duration,
) -> Result<V2PairDriveResult, RuntimeError> {
    let res = drive_v2_pake_pair_initiator_with_timeout(
        stream,
        identity,
        device_name,
        device_kind,
        code,
        pinned_host,
        handshake_timeout,
    )
    .await?;
    if matches!(res.outcome, V2PairOutcome::InitiatorPending { .. }) {
        store.update_roster(|rst| {
            rst.apply_v2_pair_initiator_outcome(&res.outcome, host_name, relay_hints)?;
            Ok(())
        })?;
    }
    Ok(res)
}

/// Drives a Wire v2 (`0x02`, `flags = 0x01`) PAKE pairing responder over `stream`,
/// bounding Argon2id concurrency via `state` (executing Argon2id on `spawn_blocking`)
/// and updating `roster`.
///
/// Production untrusted listeners should supply a [`PreAuthRateLimiter`] to prevent
/// unauthenticated peers from saturating PAKE permits.
#[allow(clippy::too_many_arguments)]
pub async fn drive_v2_pake_pair_responder(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    manager: &Arc<Mutex<PairingManager>>,
    roster: &Mutex<Roster>,
    path_kind: PairingPathKind,
    now_unix: u64,
    state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
) -> Result<V2PairDriveResult, RuntimeError> {
    drive_v2_pake_pair_responder_with_options(
        stream,
        identity,
        manager,
        roster,
        path_kind,
        now_unix,
        state,
        rate_limiter,
        None,
        state.config.pre_auth_timeout,
    )
    .await
}

/// Drives a Wire v2 PAKE pairing responder with an optional caller-held [`HalfOpenGuard`]
/// and explicit pre-auth timeout.
#[allow(clippy::too_many_arguments)]
pub async fn drive_v2_pake_pair_responder_with_options(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    manager: &Arc<Mutex<PairingManager>>,
    roster: &Mutex<Roster>,
    path_kind: PairingPathKind,
    now_unix: u64,
    state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
    existing_guard: Option<HalfOpenGuard>,
    handshake_timeout: Duration,
) -> Result<V2PairDriveResult, RuntimeError> {
    drive_v2_pake_pair_responder_inner(
        stream,
        identity,
        manager,
        V2ResponderRosterBackend::InMemory { roster },
        path_kind,
        now_unix,
        state,
        rate_limiter,
        existing_guard,
        handshake_timeout,
    )
    .await
}

/// Drives a Wire v2 PAKE pairing responder backed directly by [`StateStore`], executing `msg3`
/// claim verification, code burn, and `min_wire_version = 2` persistence atomically before
/// transmitting `PairResponse`.
#[allow(clippy::too_many_arguments)]
pub async fn drive_v2_pake_pair_responder_with_store(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    manager: &Arc<Mutex<PairingManager>>,
    store: &StateStore,
    store_lock: &AsyncMutex<()>,
    path_kind: PairingPathKind,
    now_unix: u64,
    state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
    existing_guard: Option<HalfOpenGuard>,
    handshake_timeout: Duration,
) -> Result<V2PairDriveResult, RuntimeError> {
    drive_v2_pake_pair_responder_inner(
        stream,
        identity,
        manager,
        V2ResponderRosterBackend::DiskStore { store, store_lock },
        path_kind,
        now_unix,
        state,
        rate_limiter,
        existing_guard,
        handshake_timeout,
    )
    .await
}

enum V2ResponderRosterBackend<'a> {
    InMemory {
        roster: &'a Mutex<Roster>,
    },
    DiskStore {
        store: &'a StateStore,
        store_lock: &'a AsyncMutex<()>,
    },
}

#[allow(clippy::too_many_arguments)]
async fn drive_v2_pake_pair_responder_inner(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    manager: &Arc<Mutex<PairingManager>>,
    backend: V2ResponderRosterBackend<'_>,
    path_kind: PairingPathKind,
    now_unix: u64,
    state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
    existing_guard: Option<HalfOpenGuard>,
    handshake_timeout: Duration,
) -> Result<V2PairDriveResult, RuntimeError> {
    crate::store::ensure_valid_local_host_id(identity)?;
    let _half_open = match existing_guard {
        Some(g) => Some(g),
        None => rate_limiter
            .map(|rl| {
                rl.try_acquire_for_stream(
                    stream.provider_id(),
                    stream.peer_ip(),
                    stream.peer_transport_id().as_deref(),
                )
            })
            .transpose()?,
    };

    let mut machine = Some(V2PakePairResponder::new(
        identity,
        path_kind,
        PakeArgon2Params::production(),
    )?);
    let mut observed_sas = None;
    let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
    let mut pre_claim_buf = Vec::new();
    let mut pending_claim_bytes = Vec::new();
    let mut awaiting_msg3 = false;
    let deadline = TokioInstant::now() + handshake_timeout;

    loop {
        if !awaiting_msg3 || !has_complete_outer_frame(&pending_claim_bytes)? {
            let n = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 pairing handshake timed out",
                stream.recv_chunk(&mut buf)
            );
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            if !awaiting_msg3 {
                pre_claim_buf.extend_from_slice(&buf[..n]);
                if pre_claim_buf.len() > PREAMBLE_LEN + MAX_OUTER_FRAME_LEN {
                    return Err(CoreError::BufferOverflow {
                        len: pre_claim_buf.len(),
                        max: PREAMBLE_LEN + MAX_OUTER_FRAME_LEN,
                    }
                    .into());
                }
            } else {
                pending_claim_bytes.extend_from_slice(&buf[..n]);
                if pending_claim_bytes.len() > MAX_OUTER_FRAME_LEN {
                    return Err(CoreError::BufferOverflow {
                        len: pending_claim_bytes.len(),
                        max: MAX_OUTER_FRAME_LEN,
                    }
                    .into());
                }
            }
        }

        let actions = if !awaiting_msg3 {
            if pre_claim_buf.len() < PREAMBLE_LEN {
                continue;
            }
            let preamble = Preamble::decode(&pre_claim_buf[..PREAMBLE_LEN])?;
            if preamble.version != WIRE_VERSION_V2 {
                return Err(CoreError::UnsupportedVersion(preamble.version).into());
            }
            if preamble.intent != Intent::Pair || preamble.flags != FLAG_PAKE_PAIR {
                return Err(CoreError::ProtocolViolation("expected v2 PAKE pair preamble").into());
            }
            let after_pre = &pre_claim_buf[PREAMBLE_LEN..];
            if !has_complete_outer_frame(after_pre)? {
                continue;
            }
            let body1_len = usize::from(u16::from_be_bytes([after_pre[0], after_pre[1]]));
            let split_at = PREAMBLE_LEN + 2 + body1_len;
            let trailing = pre_claim_buf.split_off(split_at);
            pending_claim_bytes.extend_from_slice(&trailing);
            let msg1_bytes = std::mem::take(&mut pre_claim_buf);

            let mut m = machine
                .take()
                .ok_or_else(|| RuntimeError::Protocol("v2 PAKE responder state missing".into()))?;
            let work = m
                .parse_pake_msg1_header(&msg1_bytes)?
                .ok_or_else(|| RuntimeError::Protocol("v2 PAKE msg1 frame incomplete".into()))?;
            let (msg1_cache_ok, allowed_codes) = {
                let mut mgr = manager
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    mgr.is_pake_msg1_allowed(work.salt(), work.candidate_mac(), now_unix),
                    mgr.allowed_live_codes(work.path(), now_unix),
                )
            };

            // Bound concurrent 19 MiB Argon2id derivations with no PairingManager lock held.
            let acquire_wait = state.config.argon2_acquire_timeout;
            let permit = if acquire_wait.is_zero() {
                match Arc::clone(&state.argon2_semaphore).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        close_briefly(stream).await;
                        return Err(RuntimeError::RateLimited(
                            "argon2 concurrency limit saturated",
                        ));
                    }
                }
            } else {
                match timeout(
                    acquire_wait,
                    Arc::clone(&state.argon2_semaphore).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => return Err(RuntimeError::Closed),
                    Err(_) => {
                        close_briefly(stream).await;
                        return Err(RuntimeError::RateLimited(
                            "argon2 concurrency limit saturated",
                        ));
                    }
                }
            };

            let (work, matched) = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let matched =
                    V2PakePairResponder::evaluate_pake_msg1(&work, &allowed_codes, msg1_cache_ok)?;
                Ok::<_, CoreError>((work, matched))
            })
            .await
            .map_err(|err| {
                RuntimeError::Protocol(format!("argon2id responder task failed: {err}"))
            })??;
            let recorded = {
                let mut mgr = manager
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                matched.is_some()
                    && mgr.commit_pake_msg1(*work.salt(), *work.candidate_mac(), now_unix)
            };
            let actions = m.finish_pake_msg1(work, matched, recorded)?;
            machine = Some(m);
            awaiting_msg3 = true;
            actions
        } else {
            if !has_complete_outer_frame(&pending_claim_bytes)? {
                continue;
            }
            let claim_bytes = std::mem::take(&mut pending_claim_bytes);
            let mut m = machine
                .take()
                .ok_or_else(|| RuntimeError::Protocol("v2 PAKE responder state missing".into()))?;
            let (mut m, stage) = tokio::task::spawn_blocking(move || {
                let stage = m.prepare_pake_msg3(&claim_bytes)?;
                Ok::<_, CoreError>((m, stage))
            })
            .await
            .map_err(|err| {
                RuntimeError::Protocol(format!("v2 PAKE msg3 prepare task failed: {err}"))
            })??;
            match stage {
                V2PakeMsg3Stage::NeedMoreBytes => {
                    machine = Some(m);
                    continue;
                }
                V2PakeMsg3Stage::Actions(actions) => {
                    machine = Some(m);
                    actions
                }
                V2PakeMsg3Stage::ReadyToBurn => {
                    {
                        let mut mgr = manager
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        m.burn_pake_msg3_code(&mut mgr, now_unix)?;
                    }
                    let (mut m, err_actions) = tokio::task::spawn_blocking(move || {
                        let actions = m.verify_pake_msg3_claim()?;
                        Ok::<_, CoreError>((m, actions))
                    })
                    .await
                    .map_err(|err| {
                        RuntimeError::Protocol(format!("v2 PAKE msg3 verify task failed: {err}"))
                    })??;
                    if let Some(actions) = err_actions {
                        machine = Some(m);
                        actions
                    } else {
                        match &backend {
                            V2ResponderRosterBackend::InMemory { roster } => {
                                let actions = {
                                    let mut rst = roster
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    m.commit_pake_msg3(&mut rst, now_unix)?
                                };
                                machine = Some(m);
                                actions
                            }
                            V2ResponderRosterBackend::DiskStore { store, store_lock } => {
                                let _guard = store_lock.lock().await;
                                let store_c: StateStore = (**store).clone();
                                let (returned_m, actions) =
                                    tokio::task::spawn_blocking(move || {
                                        let actions = store_c.update_roster(|rst| {
                                            m.commit_pake_msg3(rst, now_unix).map_err(Into::into)
                                        })?;
                                        Ok::<_, RuntimeError>((m, actions))
                                    })
                                    .await
                                    .map_err(|err| {
                                        RuntimeError::Protocol(format!(
                                            "v2 PAKE store task failed: {err}"
                                        ))
                                    })??;
                                machine = Some(returned_m);
                                actions
                            }
                        }
                    }
                }
            }
        };

        let committed = actions.iter().find_map(|action| match action {
            V2PairAction::Completed(outcome @ V2PairOutcome::ResponderPending { .. }) => {
                Some(outcome.clone())
            }
            _ => None,
        });
        // Taken here too: a reply that fails never reaches the `Completed` action.
        if let Some(V2PairOutcome::ResponderPending { pairing_sas, .. }) = &committed {
            observed_sas = Some(pairing_sas.clone());
        }
        let sent = dispatch_v2_pair_actions(stream, actions, &mut observed_sas);
        match reply_by(deadline, committed, sent).await {
            Ok(Some(outcome)) => {
                close_briefly(stream).await;
                return Ok(V2PairDriveResult {
                    outcome,
                    sas: observed_sas,
                });
            }
            Ok(None) => {}
            Err(err) => {
                close_briefly(stream).await;
                return Err(err);
            }
        }
    }
}

/// Runs one Argon2id derivation of a meeting mailbox on the blocking pool under the
/// process-wide initiator permit, and hands `code` back for the next derivation or the PAKE.
///
/// The wait for the permit is bounded by `wait` and never counts as derivation time.
pub(crate) async fn derive_meeting_mailbox_permitted(
    code: MeetingCode,
    host: MeetingRelayHost,
    epoch: u64,
    wait: Duration,
) -> Result<(MeetingCode, Result<MeetingMailbox, CoreError>), RuntimeError> {
    let permit = acquire_initiator_argon2(wait).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _active = ActiveCount::enter(&INITIATOR_ARGON2_ACTIVE, &INITIATOR_ARGON2_PEAK);
        let mailbox = derive_meeting_mailbox(&code, &host, epoch);
        (code, mailbox)
    })
    .await
    .map_err(|err| RuntimeError::Protocol(format!("meeting derivation task failed: {err}")))
}

/// How a meeting pairing as initiator ended on the wire.
#[derive(Debug)]
pub enum MeetingInitiatorOutcome {
    /// The host answered and both sides hold the SAS. Nothing is persisted yet.
    Paired {
        outcome: Box<MeetingPairOutcome>,
        sas: String,
    },
    /// The host refused the claim with a bounded wire error code.
    Rejected { error: String },
}

/// A failed meeting pairing as initiator, with whether the claim write had begun.
#[derive(Debug)]
pub struct MeetingInitiatorFailure {
    pub error: RuntimeError,
    /// The SAS was verified and `msg3` was written or attempted, so the host may have spent
    /// the code.
    pub committed: bool,
}

impl MeetingInitiatorFailure {
    fn before_commit(error: impl Into<RuntimeError>) -> Self {
        Self {
            error: error.into(),
            committed: false,
        }
    }
}

async fn start_meeting_initiator(
    machine: V2MeetingInitiator,
    permit: OwnedSemaphorePermit,
) -> Result<(V2MeetingInitiator, Vec<MeetingPairAction>), RuntimeError> {
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _active = ActiveCount::enter(&INITIATOR_ARGON2_ACTIVE, &INITIATOR_ARGON2_PEAK);
        let mut m = machine;
        let actions = m.start();
        actions.map(|a| (m, a))
    })
    .await
    .map_err(|err| RuntimeError::Protocol(format!("argon2id start task failed: {err}")))?;
    Ok(res?)
}

async fn dispatch_meeting_actions(
    stream: &mut dyn PathStream,
    actions: Vec<MeetingPairAction>,
    sas: &mut Option<String>,
    committed: &mut bool,
) -> Result<Option<MeetingInitiatorOutcome>, RuntimeError> {
    let mut done = None;
    for action in actions {
        match action {
            MeetingPairAction::WriteBytes(bytes) => {
                write_protocol_bytes(stream, &bytes).await?;
            }
            MeetingPairAction::SasReady { pairing_sas, .. } => {
                *sas = Some(pairing_sas);
                *committed = true;
            }
            MeetingPairAction::Completed(outcome) => {
                let pairing_sas = outcome.pairing_sas().to_owned();
                done = Some(MeetingInitiatorOutcome::Paired {
                    outcome,
                    sas: sas.clone().unwrap_or(pairing_sas),
                });
            }
            MeetingPairAction::Rejected { error } => {
                done = Some(MeetingInitiatorOutcome::Rejected { error });
            }
            // The driver closes once its deadline-bounded steps are over.
            MeetingPairAction::CloseTransport(_) => {}
        }
    }
    Ok(done)
}

/// Drives the Wire v2 PAKE initiator of a meeting pairing over the single stream a meeting dial
/// opened (`spec/pairing-v1.md` Section 8.3).
///
/// The preamble and `msg1` are written only here, after the relay answered `ready`. The
/// derivation runs under the process-wide initiator permit, and the wait for it is bounded by
/// `handshake_timeout` as a separate budget. The stream is closed on return.
pub async fn drive_v2_meeting_initiator(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: MeetingCode,
    handshake_timeout: Duration,
) -> Result<MeetingInitiatorOutcome, MeetingInitiatorFailure> {
    let machine = V2PakePairInitiator::for_meeting(
        identity,
        device_name,
        device_kind,
        code,
        PakeArgon2Params::production(),
    )
    .map_err(MeetingInitiatorFailure::before_commit)?;
    let permit = acquire_initiator_argon2(handshake_timeout)
        .await
        .map_err(MeetingInitiatorFailure::before_commit)?;
    let deadline = TokioInstant::now() + handshake_timeout;
    let started = start_meeting_initiator(machine, permit).await;
    let (mut machine, init_actions) = match started {
        Ok(started) => started,
        Err(err) => {
            let _ = stream.close().await;
            return Err(MeetingInitiatorFailure::before_commit(err));
        }
    };

    let mut sas = None;
    let mut committed = false;
    let result = async {
        if let Some(done) = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 pairing handshake timed out",
            dispatch_meeting_actions(stream, init_actions, &mut sas, &mut committed)
        ) {
            return Ok(done);
        }
        let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        loop {
            let n = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 pairing handshake timed out",
                stream.recv_chunk(&mut buf)
            );
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            let actions = machine.feed_bytes(&buf[..n])?;
            if let Some(done) = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 pairing handshake timed out",
                dispatch_meeting_actions(stream, actions, &mut sas, &mut committed)
            ) {
                return Ok(done);
            }
        }
    }
    .await;
    close_briefly(stream).await;
    result.map_err(|error| MeetingInitiatorFailure { error, committed })
}

/// What [`drive_v2_meeting_responder`] needs for one meeting stream.
pub struct MeetingResponderEnv {
    pub id: MeetingId,
    pub identity: Arc<EndpointIdentity>,
    pub book: Arc<AsyncMutex<MeetingBook>>,
    pub roster: RosterAccess,
    /// The endpoint's meeting Argon2id budget: one permit shared by every meeting listener.
    pub state: V2ResponderState,
    /// Receives the pairing outcome inside the critical section that records the peer, so a
    /// [`MeetingAction::Paired`] that any book call surfaces finds it.
    pub paired: Arc<Mutex<Option<V2PairOutcome>>>,
    /// Takes the book actions of every book call the driver makes itself.
    pub on_actions: Arc<dyn Fn(Vec<MeetingAction>) + Send + Sync>,
}

fn lock_std<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Drives the host side of one stream a meeting registration accepted (`spec/pairing-v1.md`
/// Section 8.5, `docs/adr/0006-meeting-mailboxes.md`).
///
/// The first six bytes must be the meeting preamble: anything else closes the stream with no
/// byte written. Every Argon2id derivation of the exchange runs on the blocking pool under the
/// meeting permit, with no book lock held. The stream is closed on return.
///
/// The result is reported to the book exactly once by the caller:
/// [`MeetingStreamOutcome::Paired`] whenever this stream recorded the peer, whatever happened to
/// the transport afterwards.
pub async fn drive_v2_meeting_responder(
    stream: &mut dyn PathStream,
    env: &MeetingResponderEnv,
) -> MeetingStreamOutcome {
    let deadline = TokioInstant::now() + env.state.config().pre_auth_timeout;
    let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];

    let mut chunk = Vec::with_capacity(PREAMBLE_LEN);
    while chunk.len() < PREAMBLE_LEN {
        match timeout_at(deadline, stream.recv_chunk(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => chunk.extend_from_slice(&buf[..n]),
            _ => {
                let _ = stream.close().await;
                return MeetingStreamOutcome::ClosedEarly;
            }
        }
    }
    if chunk[..PREAMBLE_LEN] != MEETING_PREAMBLE {
        let _ = stream.close().await;
        return MeetingStreamOutcome::BadPreamble;
    }

    let built =
        env.book
            .lock()
            .await
            .responder(&env.id, &env.identity, PakeArgon2Params::production());
    let Ok(mut responder) = built else {
        let _ = stream.close().await;
        return MeetingStreamOutcome::ClosedEarly;
    };

    let work = loop {
        match responder.parse_pake_msg1_header(&chunk) {
            Ok(Some(work)) => break work,
            Ok(None) => {}
            Err(_) => {
                let _ = stream.close().await;
                return MeetingStreamOutcome::BadPreamble;
            }
        }
        match timeout_at(deadline, stream.recv_chunk(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => chunk = buf[..n].to_vec(),
            _ => {
                let _ = stream.close().await;
                return MeetingStreamOutcome::ClosedEarly;
            }
        }
    };

    let acquire_wait = env.state.config().argon2_acquire_timeout;
    let permit = match timeout(acquire_wait, env.state.argon2_semaphore().acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            let _ = stream.close().await;
            return MeetingStreamOutcome::ClosedEarly;
        }
        Err(_) => {
            let _ = stream.close().await;
            return MeetingStreamOutcome::PermitTimedOut;
        }
    };

    let now = current_unix_secs();
    let inputs = responder.msg1_inputs(&mut *env.book.lock().await, &work, now);
    let Ok(inputs) = inputs else {
        let _ = stream.close().await;
        return MeetingStreamOutcome::ClosedEarly;
    };
    let evaluated = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let matched = MeetingResponder::evaluate_pake_msg1(&work, &inputs)?;
        Ok::<_, CoreError>((work, matched))
    })
    .await;
    let Ok(Ok((work, matched))) = evaluated else {
        let _ = stream.close().await;
        return MeetingStreamOutcome::Decoy;
    };
    let matched_code = matched.is_some();
    let miss = if matched_code {
        MeetingStreamOutcome::FailedAfterMatch
    } else {
        MeetingStreamOutcome::Decoy
    };

    let finished = responder.finish_pake_msg1(&mut *env.book.lock().await, work, matched, now);
    let Ok(msg2) = finished else {
        let _ = stream.close().await;
        return miss;
    };
    let mut observed_sas = None;
    let wrote = timeout_at(
        deadline,
        dispatch_v2_pair_actions(stream, msg2, &mut observed_sas),
    )
    .await;
    if !matches!(wrote, Ok(Ok(None))) {
        let _ = stream.close().await;
        return miss;
    }

    let mut recorded = false;
    let mut result = miss;
    loop {
        let n = match timeout_at(deadline, stream.recv_chunk(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => break,
        };
        let book = Arc::clone(&env.book);
        let paired = Arc::clone(&env.paired);
        let roster = env.roster.clone();
        let bytes = Zeroizing::new(buf[..n].to_vec());
        let fed = tokio::task::spawn_blocking(move || {
            let mut responder = responder;
            let at = current_unix_secs();
            let mut recorded_here = false;
            let out = roster.update(|rst| {
                let mut book = book.blocking_lock();
                let actions = responder
                    .feed_bytes(&mut book, &bytes, at, rst)
                    .map_err(RuntimeError::from)?;
                if let Some(outcome) = actions.iter().find_map(|a| match a {
                    V2PairAction::Completed(o @ V2PairOutcome::ResponderPending { .. }) => {
                        Some(o.clone())
                    }
                    _ => None,
                }) {
                    *lock_std(&paired) = Some(outcome);
                    recorded_here = true;
                }
                Ok(actions)
            });
            if out.is_err() && recorded_here {
                *lock_std(&paired) = None;
                recorded_here = false;
            }
            (responder, out, recorded_here)
        })
        .await;
        let Ok((back, fed, recorded_here)) = fed else {
            break;
        };
        responder = back;
        let Ok(actions) = fed else {
            break;
        };
        if recorded_here {
            recorded = true;
            let tick = env.book.lock().await.tick(current_unix_secs());
            (env.on_actions)(tick);
        }
        let dispatched = timeout_at(
            deadline,
            dispatch_v2_pair_actions(stream, actions, &mut observed_sas),
        )
        .await;
        match dispatched {
            Ok(Ok(Some(_))) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(None)) => {}
        }
    }
    close_briefly(stream).await;
    if recorded {
        result = MeetingStreamOutcome::Paired;
    }
    result
}

async fn dispatch_v2_pair_actions(
    stream: &mut dyn PathStream,
    actions: Vec<V2PairAction>,
    observed_sas: &mut Option<String>,
) -> Result<Option<V2PairOutcome>, RuntimeError> {
    let mut completed = None;
    for action in actions {
        match action {
            V2PairAction::WriteBytes(bytes) => {
                write_protocol_bytes(stream, &bytes).await?;
            }
            V2PairAction::SasReady { pairing_sas, .. } => {
                *observed_sas = Some(pairing_sas);
            }
            V2PairAction::Completed(outcome) => {
                if observed_sas.is_none() {
                    match &outcome {
                        V2PairOutcome::InitiatorPending { pairing_sas, .. }
                        | V2PairOutcome::ResponderPending { pairing_sas, .. } => {
                            *observed_sas = Some(pairing_sas.clone());
                        }
                        V2PairOutcome::Rejected { .. } => {}
                    }
                }
                completed = Some(outcome);
            }
            // The driver closes once its deadline-bounded steps are over.
            V2PairAction::CloseTransport(_) => {}
        }
    }
    Ok(completed)
}

#[derive(Clone)]
enum SessionRole {
    Initiator {
        local_host_id: String,
        local_device_id: String,
        target_host_id: String,
        share_sid: Option<String>,
        share_expires_at: Option<u64>,
    },
    Responder {
        local_host_id: String,
        local_signing_pub: HybridSigningPublicKey,
        peer_device_id: String,
        peer_static_pub: [u8; 32],
        share_auth: Option<Box<ShareSessionAuth>>,
    },
}

impl SessionRole {
    fn peer(&self) -> SessionPeer<'_> {
        match self {
            Self::Initiator {
                share_sid: Some(_),
                share_expires_at,
                ..
            } => SessionPeer::ShareHost {
                expires_at: *share_expires_at,
            },
            Self::Initiator { target_host_id, .. } => SessionPeer::Host(target_host_id),
            Self::Responder {
                share_auth: Some(auth),
                ..
            } => SessionPeer::Share(auth),
            Self::Responder {
                peer_static_pub, ..
            } => SessionPeer::Device(peer_static_pub),
        }
    }

    const fn is_share_session(&self) -> bool {
        matches!(
            self,
            Self::Initiator {
                share_sid: Some(_),
                ..
            } | Self::Responder {
                share_auth: Some(_),
                ..
            }
        )
    }

    fn matched_share_sid(&self) -> Option<&str> {
        match self {
            Self::Initiator { share_sid, .. } => share_sid.as_deref(),
            Self::Responder { share_auth, .. } => share_auth.as_deref().map(|a| a.sid.as_str()),
        }
    }

    fn share_expires_at(&self) -> Option<u64> {
        match self {
            Self::Initiator {
                share_expires_at, ..
            } => *share_expires_at,
            Self::Responder { share_auth, .. } => share_auth.as_deref().and_then(|a| a.expires_at),
        }
    }

    fn share_auth(&self) -> Option<&ShareSessionAuth> {
        match self {
            Self::Responder { share_auth, .. } => share_auth.as_deref(),
            Self::Initiator { .. } => None,
        }
    }

    const fn core(&self) -> CoreRole {
        match self {
            Self::Initiator { .. } => CoreRole::Initiator,
            Self::Responder { .. } => CoreRole::Responder,
        }
    }
}

/// Close text for a `0x0D` frame on a stream session.
const STREAM_PATH_UPGRADE: &str = "path upgrade on a stream session";

pub(crate) struct V2TransportCore {
    sealed: SealedSession,
    /// The receive side of a stream session; on a message session it does nothing.
    intake: StreamIntake,
    role: SessionRole,
    active_grant: Option<Grant>,
    /// Counts the grants installed by a delivery or a received frame.
    grants_installed: u64,
    /// Whether a delivered grant that did not verify was logged. The first one is.
    grant_ignored: bool,
    /// Why a check dropped the active grant, until it is reported.
    rejected_grant: Option<&'static str>,
    closed: bool,
    /// A sealed record was not fully written; operations then fail with
    /// [`RuntimeError::Closed`].
    write_failed: bool,
    /// A frame unsealed by [`V2SessionDriver::stage_commit_frame`], handled first by the next read.
    staged: Option<V2InnerFrame>,
    /// Initiator: `SessionHello.route_seq` was sent, so `0x0C` frames are decoded and queued.
    route_seq_sent: bool,
    /// Responder: the client's `SessionHello.route_seq`.
    peer_route_seq: Option<u64>,
    /// Decoded, not yet verified route sets (at most [`MAX_QUEUED_ROUTE_SETS`]).
    route_sets: Vec<RouteSet>,
    /// Cookies of received PINGs whose PONG is not sealed yet.
    pongs: PongQueue,
    negotiated_upgrade_caps: Vec<String>,
    peer_upgrade_caps: Vec<String>,
    upgrade_state: PathUpgradeState,
    /// Initiator: the refusal close code the responder sent. Later operations then fail with
    /// [`CoreError::SessionClosed`] carrying it, so [`RuntimeError::refusal`] classifies them.
    remote_refusal: Option<u16>,
    group_v2: Box<GroupV2SessionState>,
    peer_group_v2: Option<bool>,
    peer_groups_v2: Option<Vec<GroupSeqV2>>,
    peer_quorum_grant: Option<Box<QuorumGrant>>,
}

/// Undoes one grant delivery while it is still the last grant installed.
pub(crate) struct UndoDelivery {
    installed: u64,
    previous: Option<Grant>,
}

/// Outcome of [`V2SessionDriver::stage_commit_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagedCommit {
    /// An authenticated frame other than `0x07 CLOSE` arrived and is staged.
    Commit,
    /// The peer sent `0x07 CLOSE` or ended the stream.
    Close,
}

impl V2TransportCore {
    /// The error of an operation on a closed session: the recorded refusal close code on an
    /// initiator whose responder refused it, else the plain not-ready error.
    fn closed_error(&self) -> CoreError {
        match self.remote_refusal {
            Some(code) => CoreError::SessionClosed {
                code,
                reason: "v2 session closed".to_owned(),
            },
            None => CoreError::NotReady("v2 session closed"),
        }
    }

    /// Wraps a core error of this session: an initiator keeps a peer close as
    /// [`RuntimeError::InitiatorClosed`] so a refusal is classifiable; a responder keeps the
    /// plain error.
    fn rt_err(&self, err: CoreError) -> RuntimeError {
        if self.write_failed {
            return RuntimeError::Closed;
        }
        match self.role {
            SessionRole::Initiator { .. } => RuntimeError::from_initiator_core(err),
            SessionRole::Responder { .. } => RuntimeError::Core(err),
        }
    }

    /// Ends the read side of a session that lost a write, once the reader has seen what the peer
    /// had sent: queues the `write failed` close unless the peer's own CLOSE already closed it.
    fn finish_lost_write(&mut self, events: &mut VecDeque<SessionEvent>) {
        if !self.closed {
            self.intake.disconnect(StreamError::Reset);
            self.closed = true;
            events.push_back(write_failed_event());
        }
    }

    fn peer_device_id(&self) -> &str {
        match &self.role {
            SessionRole::Initiator { target_host_id, .. } => target_host_id,
            SessionRole::Responder { peer_device_id, .. } => peer_device_id,
        }
    }

    fn peer_has_the_local_label(&self) -> bool {
        matches!(
            &self.role,
            SessionRole::Initiator { local_host_id, target_host_id, .. }
                if local_host_id == target_host_id
        )
    }

    fn lookup_issuer_key(
        &self,
        roster: &Roster,
        issuer_id: &str,
    ) -> Option<HybridSigningPublicKey> {
        match &self.role {
            SessionRole::Initiator { .. } => roster.lookup_active_signing_key(issuer_id),
            SessionRole::Responder {
                local_host_id,
                local_signing_pub,
                ..
            } => {
                if issuer_id == local_host_id {
                    Some(local_signing_pub.clone())
                } else {
                    roster.lookup_active_signing_key(issuer_id)
                }
            }
        }
    }

    /// Fails when `roster` no longer admits the peer, or when the list of the host names this
    /// device or the host itself. Never looks at a grant.
    fn check_peer(&self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        self.role.peer().check_active_at(roster, now_unix)?;
        if self.role.is_share_session() {
            return Ok(());
        }
        let (subject, root_id) = self.grant_ids();
        let listed = roster.crl(root_id).is_some_and(|list| {
            list.revoked_devices
                .iter()
                .any(|id| id == subject || id == root_id)
        });
        if listed {
            return Err(CoreError::PeerRevoked(subject.to_owned()));
        }
        Ok(())
    }

    /// The subject and the root issuer of a grant for this session.
    fn grant_ids(&self) -> (&str, &str) {
        match &self.role {
            SessionRole::Initiator {
                local_device_id,
                target_host_id,
                ..
            } => (local_device_id, target_host_id),
            SessionRole::Responder {
                local_host_id,
                peer_device_id,
                ..
            } => (peer_device_id, local_host_id),
        }
    }

    /// Fails when the peer is no longer admitted. Then checks the grant
    /// ([`Self::drop_failed_grant`]).
    fn verify_peer_and_active_grant(
        &mut self,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        self.check_peer(now_unix, roster)?;
        self.drop_failed_grant(now_unix, roster);
        Ok(())
    }

    /// Drops a grant that no longer verifies and leaves the reason in `rejected_grant`. That
    /// counts as an installation, so undoing a delivery made before it changes nothing.
    fn drop_failed_grant(&mut self, now_unix: u64, roster: &Roster) {
        if self.role.is_share_session() {
            return;
        }
        let (subject, root_id) = self.grant_ids();
        if let Some(ref grant) = self.active_grant
            && let Err(err) = verify_grant_with_chain(
                grant,
                subject,
                root_id,
                now_unix,
                roster.crl(root_id),
                |issuer| self.lookup_issuer_key(roster, issuer),
            )
        {
            self.active_grant = None;
            self.grants_installed += 1;
            self.rejected_grant = Some(err.code());
        }
    }

    /// Whether the session's grant allows `cap`, only for input that was received while the
    /// session was open. It works on a closed session too.
    ///
    /// This is no `authorize`: it does not say that the peer is still admitted. Check the
    /// peer on `roster` first. Without a grant nothing is allowed.
    fn check_grant_for_received_input(
        &self,
        cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        if let Some(auth) = self.role.share_auth() {
            return roster
                .shares()
                .authorize(&auth.sid, &auth.peer_device_id, cap, now_unix)
                .0;
        }
        let (subject, root_id) = match &self.role {
            SessionRole::Initiator {
                local_device_id,
                target_host_id,
                ..
            } => (local_device_id, target_host_id),
            SessionRole::Responder {
                local_host_id,
                peer_device_id,
                ..
            } => (peer_device_id, local_host_id),
        };
        authorize_grant(
            self.active_grant.as_ref(),
            subject,
            root_id,
            cap,
            now_unix,
            roster.crl(root_id),
            |issuer| self.lookup_issuer_key(roster, issuer),
        )
        .0
    }

    fn authorize_inner(
        &self,
        action_or_cap: &str,
        raw_path: Option<&str>,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let (subject, root_id) = match &self.role {
            SessionRole::Initiator {
                local_device_id,
                target_host_id,
                ..
            } => (local_device_id.as_str(), target_host_id.as_str()),
            SessionRole::Responder {
                local_host_id,
                peer_device_id,
                ..
            } => (peer_device_id.as_str(), local_host_id.as_str()),
        };
        let audit_cap = match raw_path {
            Some(path) => format!("{action_or_cap}:{path}"),
            None => action_or_cap.to_string(),
        };
        let deny = |err: CoreError| -> (Result<(), CoreError>, AuditEvent) {
            (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: subject.to_owned(),
                    cap: audit_cap.clone(),
                    grant_nonce: self
                        .role
                        .share_auth()
                        .map(|a| a.sid.clone())
                        .or_else(|| self.active_grant.as_ref().map(|g| g.nonce.clone())),
                    allow: false,
                    reason: err.to_string(),
                },
            )
        };
        if self.closed {
            return deny(self.closed_error());
        }
        if let Err(err) = self.check_peer(now_unix, roster) {
            return deny(err);
        }
        if let Some(auth) = self.role.share_auth() {
            return match raw_path {
                Some(path) => roster.shares().authorize_path(
                    &auth.sid,
                    &auth.peer_device_id,
                    action_or_cap,
                    path,
                    now_unix,
                ),
                None => roster.shares().authorize(
                    &auth.sid,
                    &auth.peer_device_id,
                    action_or_cap,
                    now_unix,
                ),
            };
        }
        let crl = roster.crl(root_id);
        match raw_path {
            Some(path) => authorize_path_capability(
                self.active_grant.as_ref(),
                subject,
                root_id,
                action_or_cap,
                path,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
            None => authorize_grant(
                self.active_grant.as_ref(),
                subject,
                root_id,
                action_or_cap,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
        }
    }

    fn install_grant(&mut self, grant: Grant) -> UndoDelivery {
        self.grants_installed += 1;
        UndoDelivery {
            installed: self.grants_installed,
            previous: self.active_grant.replace(grant),
        }
    }

    fn seal_frame(
        &mut self,
        kind: InnerFrameType,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let (rekey_ct, outcome) = self.sealed.seal_auto_rekey(kind, payload, now_ms)?;
        let mut writes = Vec::with_capacity(2);
        let rekeyed = if let Some(ct) = rekey_ct {
            writes.push(encode_frame(&ct)?);
            true
        } else {
            false
        };
        writes.push(encode_frame(&outcome.ciphertext)?);
        Ok((writes, rekeyed))
    }

    /// Seals a `0x0C ROUTE_SET` payload for a client that sent `route_seq`. Fails without state
    /// change with `NotReady("peer did not negotiate route sets")`, `FrameTooLarge` (no padding
    /// bucket fits) or `UnknownInnerFrameType` (padding disabled).
    fn seal_route_set(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        if !matches!(self.role, SessionRole::Responder { .. }) {
            return Err(CoreError::NotReady("only a responder sends route sets"));
        }
        if self.peer_route_seq.is_none() {
            return Err(CoreError::NotReady("peer did not negotiate route sets"));
        }
        RouteSet::decode(payload)?;
        self.seal_frame(InnerFrameType::RouteSet, payload, now_ms)
    }

    fn seal_path_upgrade(
        &mut self,
        msg: &PathUpgradeMsg,
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let payload = self.upgrade_state.prepare_send(msg)?;
        let out = self.seal_frame(InnerFrameType::PathUpgrade, &payload, now_ms)?;
        self.upgrade_state.commit_send(msg);
        Ok(out)
    }

    fn seal_dummy_cover(
        &mut self,
        bucket: usize,
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let (rekey_ct, outcome) = self.sealed.seal_dummy_cover_auto_rekey(bucket, now_ms)?;
        let mut writes = Vec::with_capacity(2);
        let rekeyed = if let Some(ct) = rekey_ct {
            writes.push(encode_frame(&ct)?);
            true
        } else {
            false
        };
        writes.push(encode_frame(&outcome.ciphertext)?);
        Ok((writes, rekeyed))
    }

    fn seal_commit_cover(&mut self, now_ms: u64) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        if !self.sealed.padding().is_enabled() {
            return Err(CoreError::InvalidInnerFramePayload(
                "commit cover frame requires padding enabled",
            ));
        }
        let bucket =
            *self
                .sealed
                .padding()
                .buckets()
                .first()
                .ok_or(CoreError::InvalidInnerFramePayload(
                    "commit cover frame requires a padding bucket",
                ))?;
        let outcome = self.sealed.seal_dummy_cover(bucket, now_ms)?;
        Ok((vec![encode_frame(&outcome.ciphertext)?], false))
    }

    fn seal_group_bundle(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        if !self.sealed.padding().is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupBundle as u8,
            ));
        }
        let max_bucket = self.sealed.padding().buckets().last().copied();
        let chunks = self
            .group_v2
            .prepare_send_bundle(kind, payload, max_bucket, now_ms)?;
        for chunk in &chunks {
            self.sealed
                .prepare_inner_plaintext(InnerFrameType::GroupBundle, chunk)?;
        }
        let mut writes = Vec::with_capacity(chunks.len());
        let mut rekeyed = false;
        for chunk in &chunks {
            let sealed = self.seal_frame(InnerFrameType::GroupBundle, chunk, now_ms);
            // Chunks sealed so far are never sent, so the nonce sequence has a gap.
            let (mut w, did_rekey) = sealed.inspect_err(|_| self.closed |= !writes.is_empty())?;
            writes.append(&mut w);
            rekeyed |= did_rekey;
        }
        self.group_v2.commit_send_bundle(kind, now_ms);
        Ok((writes, rekeyed))
    }

    fn seal_group_edge_bootstrap(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool), CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        if !self.group_v2.supports_group_v2() {
            return Err(CoreError::NotReady("peer did not negotiate group_v2"));
        }
        self.group_v2
            .check_bound_edge_bootstrap_group(&frame.group_id)?;
        if !self.sealed.padding().is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupEdgeBootstrap as u8,
            ));
        }
        let encoded = encode_group_edge_bootstrap_frame(frame)?;
        self.seal_frame(InnerFrameType::GroupEdgeBootstrap, &encoded[..], now_ms)
    }

    fn tick_group_v2(&mut self, now_ms: u64) -> Result<(), CoreError> {
        if self.closed {
            return Ok(());
        }
        if let Err(err) = self.group_v2.check_timeout(now_ms) {
            self.closed = true;
            return Err(err);
        }
        Ok(())
    }

    fn seal_rekey(&mut self, now_ms: u64) -> Result<Vec<u8>, CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let ct = self.sealed.seal_rekey(now_ms)?;
        encode_frame(&ct)
    }

    fn seal_close(&mut self, code: u16, reason: &str, now_ms: u64) -> Result<Vec<u8>, CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let mut payload = Vec::with_capacity(2 + reason.len());
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        let outcome = self.sealed.seal(InnerFrameType::Close, &payload, now_ms)?;
        self.end();
        encode_frame(&outcome.ciphertext)
    }

    /// Seals a frame this side would refuse to send.
    #[cfg(test)]
    pub(crate) fn seal_dummy_cover_for_test(&mut self, now_ms: u64) -> Result<Batch, CoreError> {
        let bucket = self
            .sealed
            .padding()
            .buckets()
            .first()
            .copied()
            .unwrap_or(256);
        self.seal_dummy_cover(bucket, now_ms).map(into_batch)
    }

    #[cfg(test)]
    pub(crate) fn seal_any_for_test(
        &mut self,
        kind: InnerFrameType,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Batch, CoreError> {
        self.seal_frame(kind, payload, now_ms).map(into_batch)
    }

    /// Closes the core at a local decision; a stream without an earlier cause ends as closed.
    fn end(&mut self) {
        self.intake.fail(StreamError::Closed);
        self.closed = true;
    }

    /// Closes the core when the peer no longer passes, and drops a grant that no longer does.
    /// Seals nothing, so it needs no writer.
    fn check_authority(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        if self.closed {
            return Ok(());
        }
        self.verify_peer_and_active_grant(now_unix, roster)
            .inspect_err(|err| {
                self.intake.session_failed(err);
                self.closed = true;
            })
    }

    fn tick(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        if self.closed {
            return Ok(None);
        }
        self.check_authority(now_unix, roster)?;
        if self.sealed.rekey_status(now_ms) == RekeyStatus::RekeyDue {
            let ct = self.sealed.seal_rekey(now_ms)?;
            return Ok(Some(encode_frame(&ct)?));
        }
        Ok(None)
    }

    fn handle_wire_body(
        &mut self,
        body: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<WireHandleOutcome, CoreError> {
        if self.closed {
            return Ok(WireHandleOutcome {
                should_close: true,
                ..WireHandleOutcome::default()
            });
        }
        if self.sealed.pending_close().is_some() {
            return Ok(WireHandleOutcome::default());
        }
        let decoded = self
            .sealed
            .unseal(body)
            .inspect_err(|err| self.intake.session_failed(err))?;
        self.handle_decoded(decoded, now_unix, now_ms, roster)
    }

    fn handle_decoded(
        &mut self,
        decoded: V2InnerFrame,
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<WireHandleOutcome, CoreError> {
        if self.sealed.pending_close().is_some() {
            return Ok(WireHandleOutcome::default());
        }
        let res = self.handle_frame(decoded, now_unix, now_ms, roster);
        if let Err(err)
        | Ok(WireHandleOutcome {
            post_verify_err: Some(err),
            ..
        }) = &res
        {
            self.intake.session_failed(err);
        }
        res
    }

    fn handle_frame(
        &mut self,
        decoded: V2InnerFrame,
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<WireHandleOutcome, CoreError> {
        let mut events = Vec::new();
        let mut should_close = false;
        match decoded {
            V2InnerFrame::DummyCover { .. } => {}
            V2InnerFrame::Frame { kind, mut payload } => match kind {
                InnerFrameType::Data if self.intake.is_stream() => {
                    self.sealed.receive_stream_data(
                        &mut self.intake,
                        std::mem::take(&mut *payload),
                        self.role.peer(),
                        roster,
                        now_unix,
                    );
                }
                InnerFrameType::Data => {
                    events.push(SessionEvent::AppData(std::mem::take(&mut *payload)));
                }
                InnerFrameType::Grant => {
                    let grant: Grant = serde_json::from_slice(&payload)
                        .map_err(|err| CoreError::Json(err.to_string()))?;
                    let (subject, root_id) = match &self.role {
                        SessionRole::Initiator {
                            local_device_id,
                            target_host_id,
                            ..
                        } => (local_device_id.as_str(), target_host_id.as_str()),
                        SessionRole::Responder {
                            local_host_id,
                            peer_device_id,
                            ..
                        } => (peer_device_id.as_str(), local_host_id.as_str()),
                    };
                    let verdict = verify_grant_with_chain(
                        &grant,
                        subject,
                        root_id,
                        now_unix,
                        roster.crl(root_id),
                        |issuer| self.lookup_issuer_key(roster, issuer),
                    );
                    match (verdict, &self.role) {
                        (Ok(()), _) => {
                            self.install_grant(grant.clone());
                            events.push(SessionEvent::GrantUpdated(grant));
                        }
                        // A client keeps the grant it has (`spec/wire-v1.md` Section 5.6).
                        (Err(err), SessionRole::Initiator { target_host_id, .. }) => {
                            if !std::mem::replace(&mut self.grant_ignored, true) {
                                warn_ignored(target_host_id, &err);
                            }
                        }
                        (Err(err), SessionRole::Responder { .. }) => {
                            events.push(SessionEvent::GrantRejected { reason: err.code() });
                        }
                    }
                }
                // A host with this host's own label: that slot holds the list signed here.
                InnerFrameType::Revocation if self.peer_has_the_local_label() => {}
                InnerFrameType::Revocation => {
                    let crl: RevocationList = serde_json::from_slice(&payload)
                        .map_err(|err| CoreError::Json(err.to_string()))?;
                    let root_id = match &self.role {
                        SessionRole::Initiator { target_host_id, .. } => target_host_id.clone(),
                        SessionRole::Responder { local_host_id, .. } => local_host_id.clone(),
                    };
                    let root_pub = self
                        .lookup_issuer_key(roster, &root_id)
                        .ok_or_else(|| CoreError::IncompletePin(root_id.clone()))?;
                    let seq = crl.seq;
                    let ingested = IngestedCrl {
                        crl,
                        issuer: root_id.clone(),
                        issuer_pub: root_pub,
                        received: matches!(self.role, SessionRole::Initiator { .. }),
                    };
                    if !ingested.apply(roster)? {
                        return Ok(WireHandleOutcome {
                            events,
                            should_close,
                            ingested_crl: None,
                            post_verify_err: None,
                        });
                    }
                    events.push(SessionEvent::RevocationUpdated {
                        issuer: root_id,
                        seq,
                    });
                    let post_verify_err = self.verify_peer_and_active_grant(now_unix, roster).err();
                    events.extend(rejected_event(self.rejected_grant.take()));
                    if post_verify_err.is_some() {
                        self.closed = true;
                        should_close = true;
                    }
                    return Ok(WireHandleOutcome {
                        events,
                        should_close,
                        ingested_crl: Some(ingested),
                        post_verify_err,
                    });
                }
                InnerFrameType::Rekey => {
                    if let Err(err) = self.verify_peer_and_active_grant(now_unix, roster) {
                        self.closed = true;
                        return Err(err);
                    }
                    events.extend(rejected_event(self.rejected_grant.take()));
                    events.push(SessionEvent::Rekeyed {
                        direction: RekeyDirection::Incoming,
                    });
                }
                InnerFrameType::Ping => {
                    let cookie: [u8; 8] = payload
                        .as_slice()
                        .try_into()
                        .map_err(|_| CoreError::InvalidInnerFramePayload("PING must be 8 bytes"))?;
                    self.pongs.push(u64::from_be_bytes(cookie));
                }
                InnerFrameType::Pong => {
                    let cookie: [u8; 8] = payload
                        .as_slice()
                        .try_into()
                        .map_err(|_| CoreError::InvalidInnerFramePayload("PONG must be 8 bytes"))?;
                    events.push(SessionEvent::PongReceived(u64::from_be_bytes(cookie)));
                }
                InnerFrameType::Close => {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| {
                        CoreError::InvalidInnerFramePayload("CLOSE reason must be UTF-8")
                    })?;
                    self.closed = true;
                    should_close = true;
                    if matches!(self.role, SessionRole::Initiator { .. })
                        && RefusalReason::from_close_code(code).is_some()
                    {
                        self.remote_refusal = Some(code);
                    }
                    self.intake
                        .disconnect(StreamError::from_close(code, self.role.core()));
                    events.push(SessionEvent::Closed { code, reason });
                }
                InnerFrameType::GroupManifest => {
                    let manifest = GroupManifest::from_wire_bytes(&payload)?;
                    events.push(SessionEvent::GroupManifestReceived(Box::new(manifest)));
                }
                InnerFrameType::GroupRendezvous => {
                    let frame = decode_group_rendezvous_frame(&payload)?;
                    self.group_v2
                        .check_bound_rendezvous_group(&frame.group_id)?;
                    events.push(SessionEvent::GroupRendezvousReceived(frame));
                }
                InnerFrameType::RouteSet => match self.role {
                    SessionRole::Responder { .. } => {
                        return Err(CoreError::InvalidInnerFramePayload(
                            "route set from initiator",
                        ));
                    }
                    SessionRole::Initiator { .. } => {
                        if self.route_seq_sent {
                            let set = RouteSet::decode(&payload)?;
                            if self.route_sets.len() >= MAX_QUEUED_ROUTE_SETS {
                                self.route_sets.remove(0);
                            }
                            self.route_sets.push(set);
                        }
                    }
                },
                InnerFrameType::PathUpgrade if self.intake.is_stream() => {
                    self.intake.fail(StreamError::Protocol(STREAM_PATH_UPGRADE));
                    self.sealed.request_close(StreamClose {
                        code: SessionCloseCode::PROTOCOL_ERROR,
                        reason: STREAM_PATH_UPGRADE,
                    });
                }
                InnerFrameType::PathUpgrade => {
                    let msg = self.upgrade_state.receive(&payload)?;
                    events.push(SessionEvent::PathUpgrade(msg));
                }
                InnerFrameType::GroupBundle => {
                    if let Some(artifact) = self.group_v2.receive_bundle_chunk(&payload, now_ms)? {
                        events.push(SessionEvent::GroupBundleReceived(Box::new(artifact)));
                    }
                }
                InnerFrameType::GroupEdgeBootstrap => {
                    if let Some(frame) = self.group_v2.receive_edge_bootstrap(&payload)? {
                        events.push(SessionEvent::GroupEdgeBootstrapReceived(frame));
                    }
                }
                InnerFrameType::Padding | InnerFrameType::Padded => {
                    return Err(CoreError::UnknownInnerFrameType(kind as u8));
                }
            },
        }
        Ok(WireHandleOutcome {
            events,
            should_close,
            ingested_crl: None,
            post_verify_err: None,
        })
    }
}

#[derive(Default)]
struct WireHandleOutcome {
    events: Vec<SessionEvent>,
    should_close: bool,
    ingested_crl: Option<IngestedCrl>,
    post_verify_err: Option<CoreError>,
}

/// Seals as [`V2TransportCore::seal_frame`] does, for a write of a split session.
fn into_batch((records, rekeyed): (Vec<Vec<u8>>, bool)) -> Batch {
    Batch {
        records,
        events: rekeyed
            .then_some(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            })
            .into_iter()
            .collect(),
    }
}

/// One frame for [`V2TransportCore`].
pub(crate) enum V2Input {
    Staged(V2InnerFrame),
    Sealed(Vec<u8>),
}

impl SessionCore for V2TransportCore {
    type Framing = ResumableFrameReader;
    type Input = V2Input;
    type Undo = UndoDelivery;

    fn next_input(
        &mut self,
        framing: &mut ResumableFrameReader,
        buf: &[u8],
        received: Option<usize>,
    ) -> Result<Option<V2Input>, RuntimeError> {
        if let Some(frame) = self.staged.take() {
            return Ok(Some(V2Input::Staged(frame)));
        }
        if let Some(received) = received {
            framing.push(&buf[..received])?;
        }
        Ok(framing.next_frame()?.map(V2Input::Sealed))
    }

    fn open_rest(
        &mut self,
        framing: &mut ResumableFrameReader,
        unfed: Option<V2Input>,
    ) -> Leftovers {
        let mut rest = Leftovers::default();
        let mut framing = std::mem::take(framing);
        let mut held = self.staged.take().map(V2Input::Staged).or(unfed);
        loop {
            let input = held.take().map_or_else(
                || framing.next_frame().map(|body| body.map(V2Input::Sealed)),
                |input| Ok(Some(input)),
            );
            let opened = match input {
                Ok(Some(V2Input::Staged(frame))) => Ok(frame),
                Ok(Some(V2Input::Sealed(body))) => self.sealed.unseal(&body),
                Ok(None) => return rest,
                Err(err) => Err(err),
            };
            match opened {
                Ok(V2InnerFrame::Frame {
                    kind: InnerFrameType::Data,
                    mut payload,
                }) => rest.messages.push(std::mem::take(&mut *payload)),
                Ok(V2InnerFrame::Frame {
                    kind: InnerFrameType::Close,
                    ..
                }) => return rest,
                Ok(
                    V2InnerFrame::DummyCover { .. }
                    | V2InnerFrame::Frame {
                        kind:
                            InnerFrameType::Padding
                            | InnerFrameType::Ping
                            | InnerFrameType::Pong
                            | InnerFrameType::Rekey,
                        ..
                    },
                ) => {}
                Ok(_) => {
                    if held.is_some() || !matches!(framing.next_frame(), Ok(None)) {
                        rest.more = true;
                    }
                    return rest;
                }
                Err(_) => {
                    rest.more = true;
                    return rest;
                }
            }
        }
    }

    fn feed(
        &mut self,
        input: V2Input,
        _buf: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Fed {
        let res = match input {
            V2Input::Staged(frame) => self.handle_decoded(frame, now_unix, now_ms, roster),
            V2Input::Sealed(body) => self.handle_wire_body(&body, now_unix, now_ms, roster),
        };
        let out = match res {
            Ok(out) => out,
            Err(err) => {
                return Fed {
                    error: Some(err.into()),
                    ..Fed::default()
                };
            }
        };
        let crls = out
            .ingested_crl
            .iter()
            .map(|list| (list.issuer.clone(), list.crl.clone()))
            .collect();
        let fed = Fed {
            crls,
            ingested: out.ingested_crl,
            ..Fed::default()
        };
        match out.post_verify_err {
            // The error alone tells that the list revoked the peer or this device.
            Some(err) => Fed {
                error: Some(err.into()),
                ..fed
            },
            None => Fed {
                events: out.events,
                route_sets: std::mem::take(&mut self.route_sets),
                ..fed
            },
        }
    }

    fn is_closed(&self) -> bool {
        self.closed
    }

    fn mark_closed(&mut self) {
        self.end();
    }

    fn owes_pong(&self) -> bool {
        !self.pongs.is_empty()
    }

    fn seal_pong(&mut self, now_ms: u64) -> Result<Batch, CoreError> {
        match self.pongs.pop() {
            Some(cookie) => self
                .seal_frame(InnerFrameType::Pong, &cookie.to_be_bytes(), now_ms)
                .map(into_batch),
            None => Ok(Batch::default()),
        }
    }

    fn pending_close(&self) -> Option<StreamClose> {
        self.sealed.pending_close()
    }

    fn seal_pending_close(&mut self) -> Result<Batch, CoreError> {
        let sealed = self.sealed.seal_pending_close()?;
        self.end();
        Ok(into_batch((vec![encode_frame(&sealed)?], false)))
    }

    #[cfg(feature = "webrtc")]
    fn seal_path_upgrade(&mut self, msg: &PathUpgradeMsg, now_ms: u64) -> Result<Batch, CoreError> {
        Self::seal_path_upgrade(self, msg, now_ms).map(into_batch)
    }

    fn seal_close(&mut self, code: u16, reason: &str, now_ms: u64) -> Result<Batch, CoreError> {
        let record = Self::seal_close(self, code, reason, now_ms)?;
        Ok(into_batch((vec![record], false)))
    }

    fn grant_subject(&self) -> Result<&str, CoreError> {
        self.role.peer().grant_subject(self.peer_device_id())
    }

    fn seal_delivery(
        &mut self,
        grant: &Grant,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(Batch, UndoDelivery), CoreError> {
        let SessionRole::Responder {
            local_host_id,
            local_signing_pub,
            peer_device_id,
            ..
        } = &self.role
        else {
            return Err(CoreError::NotReady("only a host delivers a grant"));
        };
        self.role.peer().check_delivery(
            grant,
            peer_device_id,
            local_host_id,
            local_signing_pub,
            now_unix,
            roster,
        )?;
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        let sealed = self.seal_frame(InnerFrameType::Grant, &json, now_ms)?;
        Ok((into_batch(sealed), self.install_grant(grant.clone())))
    }

    fn undo_delivery(&mut self, undo: UndoDelivery) {
        if undo.installed == self.grants_installed {
            self.active_grant = undo.previous;
        }
    }

    fn check_authority(
        &mut self,
        now_unix: u64,
        _now_ms: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        Self::check_authority(self, now_unix, roster)
    }

    fn drop_failed_grant(&mut self, now_unix: u64, roster: &Roster) {
        if !self.closed {
            Self::drop_failed_grant(self, now_unix, roster);
        }
    }

    fn take_rejected_grant(&mut self) -> Option<&'static str> {
        self.rejected_grant.take()
    }

    fn seal_due_rekey(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Batch, CoreError> {
        let record = self.tick(now_unix, now_ms, roster)?;
        let rekeyed = record.is_some();
        Ok(into_batch((record.into_iter().collect(), rekeyed)))
    }

    fn seal_rekey(&mut self, now_ms: u64) -> Result<Batch, CoreError> {
        let record = Self::seal_rekey(self, now_ms)?;
        Ok(into_batch((vec![record], true)))
    }

    fn seal_ping(&mut self, cookie: u64, now_ms: u64) -> Result<Batch, CoreError> {
        self.seal_frame(InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
            .map(into_batch)
    }

    fn authorize(&self, cap: &str, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        self.authorize_inner(cap, None, now_unix, roster).0
    }

    fn check_grant_for_received_input(
        &self,
        cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        Self::check_grant_for_received_input(self, cap, now_unix, roster)
    }

    fn runtime_error(&self, err: CoreError) -> RuntimeError {
        self.rt_err(err)
    }

    fn is_stream(&self) -> bool {
        self.intake.is_stream()
    }

    fn peer(&self) -> Result<SessionPeer<'_>, CoreError> {
        Ok(self.role.peer())
    }

    fn refusal_mode(&self) -> RefusalMode {
        self.sealed.refusal_mode()
    }

    fn attach_stream(&mut self, stream: &mut ByteStream) -> Result<(), StreamError> {
        self.sealed.attach_stream(&mut self.intake, stream)
    }

    fn drain_stream(&mut self, stream: &mut ByteStream) {
        // The stream holds the error.
        let _ = self.sealed.drain_stream(&mut self.intake, stream);
    }

    fn fail_stream(&mut self, err: StreamError) {
        self.intake.fail(err);
    }

    fn disconnect_stream(&mut self) {
        self.intake.disconnect(StreamError::Reset);
    }

    fn request_close(&mut self, close: StreamClose) {
        self.sealed.request_close(close);
    }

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

    fn seal_stream_frame(
        &mut self,
        frame: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Batch, CoreError> {
        if self.closed {
            return Err(self.closed_error());
        }
        let closing = self.close_is_pending();
        let peer = self.role.peer();
        let sealed = self
            .sealed
            .seal_stream_frame(frame, peer, roster, now_unix, now_ms);
        if !closing && self.close_is_pending() {
            self.intake.fail(StreamError::PeerRevoked);
        }
        let (rekey, outcome) = sealed?;
        let rekeyed = rekey.is_some();
        let records = rekey
            .iter()
            .chain([&outcome.ciphertext])
            .map(|record| encode_frame(record))
            .collect::<Result<_, _>>()?;
        Ok(into_batch((records, rekeyed)))
    }
}

/// Feeds `wire` to a responder with the endpoint's refusal caches when its listener may refuse
/// (`spec/wire-v2.md` Section 3.1.3.2), else with the shared replay cache alone.
fn feed_responder(
    machine: &mut V2SessionResponder,
    wire: &[u8],
    (now_unix, now_ms): (u64, u64),
    roster: &mut Roster,
    replay_cache: &mut RendezvousReplayCache,
    refusal: Option<&RefusalState>,
) -> Result<Vec<V2SessionAction>, CoreError> {
    match refusal {
        Some(refusal) => {
            let (mut replay, mut limiter) = refusal.caches();
            machine.feed_bytes_with_caches(
                wire,
                now_unix,
                now_ms,
                roster,
                replay_cache,
                V2RefusalCaches {
                    replay: &mut replay,
                    limiter: &mut limiter,
                },
            )
        }
        None => machine.feed_bytes_with_replay_cache(wire, now_unix, now_ms, roster, replay_cache),
    }
}

/// Ends the write side of a [`V2SessionDriver`] whose write failed or whose future was dropped
/// mid-write. The frame stream or the nonce sequence is broken, so nothing more may be written.
struct LostWrite<'a> {
    failed: &'a mut bool,
    drain_until: &'a mut Option<TokioInstant>,
    /// Freed at once, as the application may never use this driver again.
    stream_permit: &'a mut Option<StreamPermit>,
    armed: bool,
}

impl Drop for LostWrite<'_> {
    fn drop(&mut self) {
        if self.armed {
            *self.failed = true;
            *self.drain_until = Some(TokioInstant::now() + DEFAULT_WRITE_TIMEOUT);
            *self.stream_permit = None;
        }
    }
}

async fn write_protocol_bytes_timed(
    stream: &mut dyn PathStream,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    match timeout(DEFAULT_WRITE_TIMEOUT, write_protocol_bytes(stream, bytes)).await {
        Ok(res) => res,
        Err(_) => Err(RuntimeError::Timeout("v2 stream write timed out")),
    }
}

/// Drives a Wire v2 (`0x02`) pseudonymous reconnect session initiator to `Established`.
pub async fn drive_v2_session_initiator(
    stream: Box<dyn PathStream>,
    local_identity: &EndpointIdentity,
    target_host_id: &str,
    initial_grant: Option<Grant>,
    roster: &mut Roster,
    now_unix: u64,
) -> Result<V2SessionDriver, RuntimeError> {
    V2SessionDriver::connect(
        stream,
        local_identity,
        target_host_id,
        initial_grant,
        roster,
        now_unix,
    )
    .await
}

/// Drives a Wire v2 (`0x02`) pseudonymous reconnect session responder to `Established`,
/// enforcing the shared [`RendezvousReplayCache`] in `state`.
pub async fn drive_v2_session_responder(
    stream: Box<dyn PathStream>,
    local_identity: &EndpointIdentity,
    roster: &mut Roster,
    now_unix: u64,
    state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
) -> Result<V2SessionDriver, RuntimeError> {
    V2SessionDriver::accept(
        stream,
        local_identity,
        roster,
        now_unix,
        state,
        rate_limiter,
    )
    .await
}

/// The v2 secrets of the peer `entry` names, its own first. A two-way pair under a custom host
/// id has one entry per direction, and a direction paired on Wire v1 has no secrets of its own.
/// Only `Active` entries with the static key of `entry` count, and none does when an entry with
/// that key is revoked.
pub(crate) fn peer_v2_secrets<'r>(
    roster: &'r Roster,
    entry: &'r RosterEntry,
) -> impl Iterator<Item = &'r V2PeerSecrets> {
    let admitted = roster.lookup_active_by_static(&entry.static_pub).is_ok();
    let siblings = roster
        .entries()
        .map(|(_, e)| e)
        .filter(|e| e.static_pub == entry.static_pub && !std::ptr::eq(*e, entry));
    std::iter::once(entry)
        .chain(siblings)
        .filter(move |e| admitted && e.state == PeerState::Active)
        .filter_map(|e| e.v2_secrets.as_ref())
}

/// The first of [`peer_v2_secrets`], or why a session with `peer_id` has none.
pub(crate) fn require_v2_secrets<'r>(
    roster: &'r Roster,
    peer_id: &str,
) -> Result<&'r V2PeerSecrets, CoreError> {
    let entry = roster
        .get(peer_id)
        .ok_or_else(|| roster.missing_peer_error(peer_id))?;
    match entry.state {
        PeerState::Pending => return Err(CoreError::PeerPending(peer_id.to_owned())),
        PeerState::Revoked => return Err(CoreError::PeerRevoked(peer_id.to_owned())),
        PeerState::Active => {}
    }
    refuse_revoked_key(roster, peer_id)?;
    peer_v2_secrets(roster, entry)
        .next()
        .ok_or_else(|| CoreError::IncompletePin(peer_id.to_owned()))
}

fn extract_v2_reconnect_secret(
    roster: &Roster,
    target_host_id: &str,
) -> Result<Zeroizing<[u8; 32]>, RuntimeError> {
    let secrets = require_v2_secrets(roster, target_host_id)?;
    Ok(Zeroizing::new(*secrets.reconnect_secret()))
}

fn acquire_share_guest_permit(
    matched_share_sid: Option<&str>,
    roster: &Roster,
    quota: &ShareGuestQuota,
) -> Result<Option<ShareGuestPermit>, CoreError> {
    let Some(sid) = matched_share_sid else {
        return Ok(None);
    };
    let Some(entry) = roster.shares().get(sid) else {
        return Ok(None);
    };
    quota.try_acquire(sid, entry.max_concurrent).map(Some)
}

fn persist_v2_session_secrets_post_establish(
    roster: &mut Roster,
    peer_id: &str,
) -> Result<(), RuntimeError> {
    // Retain pairing-derived (reconnect_secret, mailbox_secret) across reconnects and
    // concurrent sessions so dropped/corrupted msg3 cannot desynchronize the peer pair.
    require_v2_secrets(roster, peer_id)?;
    roster.set_peer_min_wire_version(peer_id, WIRE_VERSION_V2)?;
    Ok(())
}

/// Wire v2 initiator `groups-v2` `SessionHello` configuration.
#[derive(Debug, Clone)]
pub struct V2GroupV2Init {
    pub group_v2_opt_in: bool,
    pub group_seq: Option<GroupSeqV2>,
    pub quorum_grant: Option<QuorumGrant>,
}

impl V2GroupV2Init {
    /// Unbound ordinary `1:1` session opting into `group_v2: true`.
    #[must_use]
    pub const fn opt_in() -> Self {
        Self {
            group_v2_opt_in: true,
            group_seq: None,
            quorum_grant: None,
        }
    }

    /// Single-group v2 session advertising `seq` and optional `quorum_grant`.
    #[must_use]
    pub const fn group(seq: GroupSeqV2, quorum_grant: Option<QuorumGrant>) -> Self {
        Self {
            group_v2_opt_in: true,
            group_seq: Some(seq),
            quorum_grant,
        }
    }
}

/// Async transport driver owning one established Wire v2 (`0x02`) [`SealedSession`]
/// and its [`PathStream`].
///
/// Polls write their answers themselves, and a poll dropped in the middle of a write ends the
/// session. To poll with a limit, use [`Self::into_concurrent`].
#[derive(Default)]
struct PendingCrlClose {
    err: Option<RuntimeError>,
    crl: Option<tokio::task::JoinHandle<Result<(), RuntimeError>>>,
}

pub struct V2SessionDriver {
    stream: Box<dyn PathStream>,
    core: V2TransportCore,
    frame_reader: ResumableFrameReader,
    pending_events: VecDeque<SessionEvent>,
    started_at: Instant,
    peer_static_pub: [u8; 32],
    peer_crl_seq: Option<u64>,
    peer_groups: Option<Vec<GroupSeq>>,
    applied_rotation: Vec<RotationRecord>,
    exported_secrets: Option<Box<V2PeerSecrets>>,
    matched_rendezvous: Option<Box<Zeroizing<[u8; 32]>>>,
    matched_via_group_v2: bool,
    matched_group_v2_index: Option<usize>,
    pending_claimed_device: Option<Box<(String, ClaimedShareDevice)>>,
    guest_permit: Option<Box<ShareGuestPermit>>,
    jitter: ScheduleJitterPolicy,
    store: Option<StateStore>,
    _half_open: Option<HalfOpenGuard>,
    verified_recovery: Option<Box<VerifiedRouteStatement>>,
    route_ingest: IngestSlot,
    peer: PeerCheck,
    held: HeldGrants,
    activity: IdleActivity,
    /// Set by [`Self::set_write_timeout`]; `None` keeps the short default.
    write_timeout: Option<Duration>,
    /// Until when a poll still reads after a lost write.
    drain_until: Option<TokioInstant>,
    stream_permit: Option<StreamPermit>,
    pending_close: Option<Box<PendingCrlClose>>,
    #[cfg(feature = "webrtc")]
    webrtc_upgrade_handle: Option<WebRtcUpgradeHandle>,
    #[cfg(feature = "webrtc")]
    pending_offer: Option<PendingOffer>,
}

/// Persists a peer revocation observed while a v2 connect failed, before the error surfaces.
///
/// Only a rotation fork or a fresh transition into [`PeerState::Revoked`] is written, so
/// repeated rejected reconnects to an already revoked peer never rewrite the roster.
async fn persist_failed_connect_revocation(
    store: &StateStore,
    store_lock: &AsyncMutex<()>,
    target_host_id: &str,
    err: &RuntimeError,
    was_revoked: bool,
    working_roster: &Roster,
) {
    let fork = matches!(
        err,
        RuntimeError::Core(CoreError::RotationForkDetected { .. })
    );
    let fresh = !was_revoked
        && working_roster
            .get(target_host_id)
            .is_some_and(|entry| entry.state == PeerState::Revoked);
    if !fork && !fresh {
        return;
    }
    let target_owned = target_host_id.to_owned();
    let store_c = store.clone();
    let _guard = store_lock.lock().await;
    let persisted = tokio::task::spawn_blocking(move || {
        store_c.update_roster(|rst| match rst.revoke_peer(&target_owned) {
            Ok(()) | Err(CoreError::PeerNotFound(_)) => Ok(()),
            Err(e) => Err(e.into()),
        })
    })
    .await;
    if !matches!(persisted, Ok(Ok(()))) {
        tracing::warn!("failed to persist v2 peer revocation after connect error");
    }
}

enum V2RosterRef<'a> {
    Direct(&'a mut Roster),
    Locked(&'a Mutex<Roster>),
}

impl V2RosterRef<'_> {
    fn read<R>(&self, f: impl FnOnce(&Roster) -> R) -> R {
        match self {
            Self::Direct(roster) => f(roster),
            Self::Locked(m) => f(&m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)),
        }
    }
}

impl V2SessionDriver {
    /// Initiates and completes a Wire v2 (`0x02`) share-link session handshake (`ADR-0008`)
    /// over `stream`, never reading or mutating any caller [`Roster`].
    pub async fn connect_share(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        share_uri: ShareUri,
        options: ShareConnectOptions,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_share_with_source(
            StreamSource::Stream(stream),
            local_identity,
            share_uri,
            options,
            now_unix,
        )
        .await
    }

    /// Dials `addr` through `dialer` (using relay fast-open when supported) and completes a Wire v2
    /// share-link session handshake (`ADR-0008`), without touching any caller [`Roster`].
    pub(crate) async fn connect_share_with_dialer(
        dialer: &dyn PathDialer,
        addr: &str,
        local_identity: &EndpointIdentity,
        share_uri: ShareUri,
        options: ShareConnectOptions,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_share_with_source(
            StreamSource::Dial { dialer, addr },
            local_identity,
            share_uri,
            options,
            now_unix,
        )
        .await
    }

    async fn connect_share_with_source(
        source: StreamSource<'_>,
        local_identity: &EndpointIdentity,
        share_uri: ShareUri,
        options: ShareConnectOptions,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        let started_at = Instant::now();
        let wants_stream = options.stream;
        let mut machine =
            V2SessionInitiator::new_share(local_identity, share_uri, options, now_unix)?;
        let start_actions = machine.start(now_unix)?;
        let init_bytes = match start_actions.as_slice() {
            [V2SessionAction::WriteBytes(bytes)] if !bytes.is_empty() => Some(bytes.as_slice()),
            _ => None,
        };
        let (mut stream, fast_open_sent) = dial_source_with_init(source, init_bytes).await?;
        let deadline = TokioInstant::now() + DEFAULT_PRE_AUTH_TIMEOUT;
        let mut frame_reader = ResumableFrameReader::new();
        let mut peer_static_pub = None;
        let mut scratch_roster = Roster::new();
        let handshake = async {
            if !fast_open_sent {
                for action in start_actions {
                    if let V2SessionAction::WriteBytes(bytes) = action {
                        await_deadline!(
                            deadline,
                            stream,
                            "pre-auth v2 share handshake timed out",
                            write_protocol_bytes_timed(stream.as_mut(), &bytes)
                        );
                    }
                }
            }

            while !machine.is_established() {
                if machine.is_closed() {
                    return Err(RuntimeError::Closed);
                }
                let body = await_deadline!(
                    deadline,
                    stream,
                    "pre-auth v2 share handshake timed out",
                    recv_tendril_frame(stream.as_mut(), &mut frame_reader)
                );
                let framed = encode_frame(&body)?;
                let now_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                for action in machine.feed_bytes(&framed, now_unix, now_ms, &mut scratch_roster)? {
                    match action {
                        V2SessionAction::WriteBytes(bytes) => {
                            await_deadline!(
                                deadline,
                                stream,
                                "pre-auth v2 share handshake timed out",
                                write_protocol_bytes_timed(stream.as_mut(), &bytes)
                            );
                        }
                        V2SessionAction::Established {
                            peer_static_pub: p_pub,
                            ..
                        } => {
                            peer_static_pub = Some(p_pub);
                        }
                        _ => {}
                    }
                }
            }
            Ok::<(), RuntimeError>(())
        }
        .await;
        if let Err(err) = handshake {
            let _ = stream.close().await;
            return Err(err);
        }

        let share_sid = machine.share_sid().map(str::to_owned);
        let share_expires_at = machine.share_expires_at();
        let verified_host_id = machine
            .share_verified_host_id()
            .unwrap_or_default()
            .to_owned();
        let negotiated_upgrade_caps = machine.negotiated_upgrade_caps().to_vec();
        let peer_upgrade_caps = machine.peer_upgrade_caps().to_vec();
        let mut upgrade_state = PathUpgradeState::new(true);
        upgrade_state.set_negotiated(negotiated_upgrade_caps.clone());
        let group_v2_state = machine.take_group_v2_state();
        let (sealed, intake) = machine.into_sealed_parts()?;
        let peer_static = peer_static_pub.ok_or_else(|| {
            RuntimeError::Protocol("missing peer static key after v2 share establish".to_owned())
        })?;

        let mut driver = Self {
            stream,
            core: V2TransportCore {
                sealed,
                intake,
                role: SessionRole::Initiator {
                    local_host_id: local_identity.host_id().to_owned(),
                    local_device_id: local_identity.device_id(),
                    target_host_id: verified_host_id,
                    share_sid,
                    share_expires_at,
                },
                active_grant: None,
                grants_installed: 0,
                grant_ignored: false,
                rejected_grant: None,
                closed: false,
                write_failed: false,
                staged: None,
                route_seq_sent: false,
                peer_route_seq: None,
                route_sets: Vec::new(),
                pongs: PongQueue::default(),
                negotiated_upgrade_caps,
                peer_upgrade_caps,
                upgrade_state,
                remote_refusal: None,
                group_v2: Box::new(group_v2_state),
                peer_group_v2: None,
                peer_groups_v2: None,
                peer_quorum_grant: None,
            },
            frame_reader,
            pending_events: VecDeque::new(),
            started_at,
            peer_static_pub: peer_static,
            peer_crl_seq: None,
            peer_groups: None,
            applied_rotation: Vec::new(),
            exported_secrets: None,
            matched_rendezvous: None,
            matched_via_group_v2: false,
            matched_group_v2_index: None,
            pending_claimed_device: None,
            guest_permit: None,
            jitter: ScheduleJitterPolicy::default(),
            store: None,
            _half_open: None,
            verified_recovery: None,
            route_ingest: IngestSlot::default(),
            peer: PeerCheck::for_share(share_expires_at),
            held: HeldGrants::default(),
            activity: IdleActivity::default(),
            write_timeout: None,
            drain_until: None,
            stream_permit: None,
            pending_close: None,
            #[cfg(feature = "webrtc")]
            webrtc_upgrade_handle: None,
            #[cfg(feature = "webrtc")]
            pending_offer: None,
        };
        driver.check_stream_offered(wants_stream).await?;
        driver.stream.peer_authenticated();
        Ok(driver)
    }

    /// Initiates and completes a Wire v2 (`0x02`) session handshake using the peer's
    /// persisted `v2_secrets.reconnect_secret` from `roster`.
    pub async fn connect(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        roster: &mut Roster,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_with_upgrade_caps(
            stream,
            local_identity,
            target_host_id,
            initial_grant,
            roster,
            now_unix,
            Vec::new(),
        )
        .await
    }

    /// Initiates a Wire v2 (`0x02`) session handshake advertising `upgrade_caps` in `SessionHello.upgrade`.
    ///
    /// A `stream/v1` session that is not split does not notice a revoke while it is idle
    /// ([`Self::into_concurrent`] does).
    pub async fn connect_with_upgrade_caps(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        roster: &mut Roster,
        now_unix: u64,
        upgrade_caps: Vec<String>,
    ) -> Result<Self, RuntimeError> {
        let reconnect_secret = extract_v2_reconnect_secret(roster, target_host_id)?;
        let crl_seq = roster.crl(target_host_id).map(|c| c.seq);
        Self::connect_with_roster_ref(
            stream,
            local_identity,
            target_host_id,
            reconnect_secret,
            initial_grant,
            crl_seq,
            PaddingPolicy::v2_default(),
            V2RosterRef::Direct(roster),
            now_unix,
            Vec::new(),
            V2RouteInit::default(),
            upgrade_caps,
        )
        .await
    }

    /// Initiates and completes a Wire v2 session handshake with an explicit `reconnect_secret`
    /// and [`PaddingPolicy`].
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_secret(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        reconnect_secret: [u8; 32],
        initial_grant: Option<Grant>,
        padding: PaddingPolicy,
        roster: &mut Roster,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        let crl_seq = roster.crl(target_host_id).map(|c| c.seq);
        Self::connect_with_roster_ref(
            stream,
            local_identity,
            target_host_id,
            Zeroizing::new(reconnect_secret),
            initial_grant,
            crl_seq,
            padding,
            V2RosterRef::Direct(roster),
            now_unix,
            Vec::new(),
            V2RouteInit::default(),
            Vec::new(),
        )
        .await
    }

    /// Initiates and completes a Wire v2 session handshake using a mutex-guarded roster
    /// without holding the lock across `.await`.
    pub async fn connect_locked(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        roster: &Mutex<Roster>,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_locked_with_upgrade_caps(
            stream,
            local_identity,
            target_host_id,
            initial_grant,
            roster,
            now_unix,
            Vec::new(),
        )
        .await
    }

    /// Initiates a Wire v2 session handshake with a mutex-guarded roster advertising `upgrade_caps`.
    pub async fn connect_locked_with_upgrade_caps(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        roster: &Mutex<Roster>,
        now_unix: u64,
        upgrade_caps: Vec<String>,
    ) -> Result<Self, RuntimeError> {
        let (reconnect_secret, crl_seq) = {
            let guard = roster
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                extract_v2_reconnect_secret(&guard, target_host_id)?,
                guard.crl(target_host_id).map(|c| c.seq),
            )
        };
        Self::connect_with_roster_ref(
            stream,
            local_identity,
            target_host_id,
            reconnect_secret,
            initial_grant,
            crl_seq,
            PaddingPolicy::v2_default(),
            V2RosterRef::Locked(roster),
            now_unix,
            Vec::new(),
            V2RouteInit::default(),
            upgrade_caps,
        )
        .await
    }

    /// Initiates a Wire v2 session to a group sibling using `reconnect_secret` (the persisted
    /// pairwise secret or the group `pair_bootstrap`) and a mutex-guarded roster, advertising
    /// `groups` in the initiator `SessionHello`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_group_member(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        reconnect_secret: [u8; 32],
        padding: PaddingPolicy,
        roster: &Mutex<Roster>,
        groups: Vec<GroupSeq>,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_with_roster_ref(
            stream,
            local_identity,
            target_host_id,
            Zeroizing::new(reconnect_secret),
            None,
            None,
            padding,
            V2RosterRef::Locked(roster),
            now_unix,
            groups,
            V2RouteInit::default(),
            Vec::new(),
        )
        .await
    }

    /// Initiates a Wire v2 session advertising `groups-v2` fields in `SessionHello`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_group_v2(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        reconnect_secret: [u8; 32],
        padding: PaddingPolicy,
        roster: &Mutex<Roster>,
        group_v2: V2GroupV2Init,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        Self::connect_with_source(
            StreamSource::Stream(stream),
            local_identity,
            target_host_id,
            Zeroizing::new(reconnect_secret),
            None,
            None,
            padding,
            V2RosterRef::Locked(roster),
            now_unix,
            Vec::new(),
            V2RouteInit::default(),
            Vec::new(),
            Some(group_v2),
        )
        .await
    }

    /// Initiates and completes a Wire v2 session backed by [`StateStore`], persisting
    /// any applied rotations and exported v2 secrets ONLY after `Established`.
    pub async fn connect_with_store(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        store: &StateStore,
        store_lock: &AsyncMutex<()>,
        now_unix: u64,
    ) -> Result<Self, RuntimeError> {
        let mut working_roster = {
            let _guard = store_lock.lock().await;
            let store_c = store.clone();
            tokio::task::spawn_blocking(move || store_c.load_roster())
                .await
                .map_err(|err| RuntimeError::Storage(format!("v2 load roster failed: {err}")))??
        };
        let was_revoked = working_roster
            .get(target_host_id)
            .is_some_and(|entry| entry.state == PeerState::Revoked);
        let mut driver = match Self::connect(
            stream,
            local_identity,
            target_host_id,
            initial_grant,
            &mut working_roster,
            now_unix,
        )
        .await
        {
            Ok(driver) => driver,
            Err(err) => {
                persist_failed_connect_revocation(
                    store,
                    store_lock,
                    target_host_id,
                    &err,
                    was_revoked,
                    &working_roster,
                )
                .await;
                return Err(err);
            }
        };
        let applied_rotation = driver.applied_rotation().to_vec();
        let peer_static = *driver.peer_static_pub();
        let has_exported = driver.exported_v2_secrets().is_some();
        let target_owned = target_host_id.to_owned();
        let store_c = store.clone();
        let local = (
            local_identity.host_id().to_owned(),
            local_identity.signing_key().public_key().clone(),
        );
        {
            let _guard = store_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                store_c.update_roster_persisting_revocations_with(
                    Some((&local.0, &local.1)),
                    |rst| {
                        if !applied_rotation.is_empty() {
                            let presented_signing = working_roster
                                .get(&target_owned)
                                .and_then(|e| e.signing_pub.clone())
                                .ok_or_else(|| CoreError::IncompletePin(target_owned.clone()))?;
                            rst.apply_verified_rotation(
                                &target_owned,
                                &applied_rotation,
                                &peer_static,
                                &presented_signing,
                            )?;
                        }
                        if has_exported {
                            persist_v2_session_secrets_post_establish(rst, &target_owned)?;
                        }
                        Ok(())
                    },
                )
            })
            .await
            .map_err(|err| RuntimeError::Storage(format!("v2 update roster failed: {err}")))??;
        }
        driver.store = Some(store.clone());
        Ok(driver)
    }

    /// Concurrently races candidate paths under Happy Eyeballs rules and activates the
    /// first candidate that completes an authenticated Wire v2 handshake.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_policy(
        dialers: &[Arc<dyn PathDialer>],
        policy_config: PathPolicyConfig,
        candidates: Vec<CandidateEndpoint>,
        local_identity: Arc<EndpointIdentity>,
        target_host_id: &str,
        initial_grant: Option<Grant>,
        roster: &mut Roster,
        now_unix: u64,
    ) -> Result<(CandidateEndpoint, Self), RuntimeError> {
        struct RosterSyncGuard<'a> {
            dst: &'a mut Roster,
            shared: Arc<Mutex<Roster>>,
        }
        impl Drop for RosterSyncGuard<'_> {
            fn drop(&mut self) {
                *self.dst = self
                    .shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
            }
        }

        let shared_roster = Arc::new(Mutex::new(roster.clone()));
        let _sync_guard = RosterSyncGuard {
            dst: roster,
            shared: Arc::clone(&shared_roster),
        };
        let target_owned = target_host_id.to_owned();
        dial_with_policy_candidates(dialers, policy_config, candidates, move |cand, dialer| {
            let id_c = Arc::clone(&local_identity);
            let target_c = target_owned.clone();
            let grant_c = initial_grant.clone();
            let roster_c = Arc::clone(&shared_roster);
            async move {
                let (reconnect_secret, crl_seq) = {
                    let guard = roster_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (
                        extract_v2_reconnect_secret(&guard, &target_c)?,
                        guard.crl(&target_c).map(|c| c.seq),
                    )
                };
                Self::connect_with_source(
                    StreamSource::Dial {
                        dialer: &*dialer,
                        addr: &cand.addr,
                    },
                    &id_c,
                    &target_c,
                    reconnect_secret,
                    grant_c,
                    crl_seq,
                    PaddingPolicy::v2_default(),
                    V2RosterRef::Locked(&roster_c),
                    now_unix,
                    Vec::new(),
                    V2RouteInit::default(),
                    Vec::new(),
                    None,
                )
                .await
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_with_roster_ref(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        reconnect_secret: Zeroizing<[u8; 32]>,
        initial_grant: Option<Grant>,
        crl_seq: Option<u64>,
        padding: PaddingPolicy,
        roster: V2RosterRef<'_>,
        now_unix: u64,
        groups: Vec<GroupSeq>,
        route: V2RouteInit,
        upgrade_caps: Vec<String>,
    ) -> Result<Self, RuntimeError> {
        Self::connect_with_source(
            StreamSource::Stream(stream),
            local_identity,
            target_host_id,
            reconnect_secret,
            initial_grant,
            crl_seq,
            padding,
            roster,
            now_unix,
            groups,
            route,
            upgrade_caps,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_with_source(
        source: StreamSource<'_>,
        local_identity: &EndpointIdentity,
        target_host_id: &str,
        reconnect_secret: Zeroizing<[u8; 32]>,
        initial_grant: Option<Grant>,
        crl_seq: Option<u64>,
        padding: PaddingPolicy,
        mut roster: V2RosterRef<'_>,
        now_unix: u64,
        groups: Vec<GroupSeq>,
        route: V2RouteInit,
        upgrade_caps: Vec<String>,
        group_v2: Option<V2GroupV2Init>,
    ) -> Result<Self, RuntimeError> {
        let started_at = Instant::now();
        let mut machine = V2SessionInitiator::new(
            local_identity,
            target_host_id,
            *reconnect_secret,
            initial_grant.clone(),
            crl_seq,
        )?
        .with_padding_policy(padding);
        if let Some(expectation) = route.expectation {
            machine = machine.with_route_expectation(expectation)?;
        }
        let wants_stream = asks_for_stream(&upgrade_caps);
        let mut machine = machine
            .with_route_seq(route.route_seq)?
            .with_upgrade_caps(path_caps(upgrade_caps, source.provider_id()))?;
        if let Some(init) = group_v2 {
            if let Some(seq) = init.group_seq {
                machine = machine.with_groups_v2(seq, init.quorum_grant)?;
            } else if init.group_v2_opt_in {
                machine = machine.with_group_v2_opt_in(true)?;
            }
        } else {
            machine.set_local_groups(groups)?;
        }
        if let Some(held) = route.held_grant {
            machine.set_held_grant(held)?;
        }
        let start_actions = machine.start(now_unix)?;
        let init_bytes = match start_actions.as_slice() {
            [V2SessionAction::WriteBytes(bytes)] if !bytes.is_empty() => Some(bytes.as_slice()),
            _ => None,
        };
        let (mut stream, fast_open_sent) = dial_source_with_init(source, init_bytes).await?;
        let deadline = TokioInstant::now() + DEFAULT_PRE_AUTH_TIMEOUT;
        let mut frame_reader = ResumableFrameReader::new();
        let mut peer_static_pub = None;
        // A failed handshake closes the stream gracefully before the error is returned.
        let handshake = async {
            if !fast_open_sent {
                for action in start_actions {
                    if let V2SessionAction::WriteBytes(bytes) = action {
                        await_deadline!(
                            deadline,
                            stream,
                            "pre-auth v2 session handshake timed out",
                            write_protocol_bytes_timed(stream.as_mut(), &bytes)
                        );
                    }
                }
            }

            while !machine.is_established() {
                if machine.is_closed() {
                    return Err(RuntimeError::Closed);
                }
                let body = await_deadline!(
                    deadline,
                    stream,
                    "pre-auth v2 session handshake timed out",
                    recv_tendril_frame(stream.as_mut(), &mut frame_reader)
                );
                let framed = encode_frame(&body)?;
                let now_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                let fed = match &mut roster {
                    V2RosterRef::Direct(r) => {
                        let fed = machine.feed_bytes(&framed, now_unix, now_ms, r);
                        if let Some((evidence, crl_before)) = &route.evidence {
                            record_evidence(
                                evidence,
                                machine.presented_rotation(),
                                r,
                                target_host_id,
                                *crl_before,
                            );
                        }
                        fed
                    }
                    V2RosterRef::Locked(m) => {
                        let mut guard = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        let fed = machine.feed_bytes(&framed, now_unix, now_ms, &mut guard);
                        if let Some((evidence, crl_before)) = &route.evidence {
                            record_evidence(
                                evidence,
                                machine.presented_rotation(),
                                &guard,
                                target_host_id,
                                *crl_before,
                            );
                        }
                        fed
                    }
                };
                for action in fed? {
                    match action {
                        V2SessionAction::WriteBytes(bytes) => {
                            await_deadline!(
                                deadline,
                                stream,
                                "pre-auth v2 session handshake timed out",
                                write_protocol_bytes_timed(stream.as_mut(), &bytes)
                            );
                        }
                        V2SessionAction::Established {
                            peer_static_pub: p_pub,
                            ..
                        } => {
                            peer_static_pub = Some(p_pub);
                        }
                        _ => {}
                    }
                }
            }
            Ok::<(), RuntimeError>(())
        }
        .await;
        if let Err(err) = handshake {
            let _ = stream.close().await;
            return Err(err);
        }

        let applied_rotation = machine.applied_rotation().to_vec();
        let active_grant = machine.active_grant().cloned();
        let exported_secrets = machine.exported_v2_secrets().cloned();
        let verified_recovery = machine.verified_recovery_statement().cloned().map(Box::new);
        let negotiated_upgrade_caps = machine.negotiated_upgrade_caps().to_vec();
        let peer_upgrade_caps = machine.peer_upgrade_caps().to_vec();
        let mut upgrade_state = PathUpgradeState::new(true);
        upgrade_state.set_negotiated(negotiated_upgrade_caps.clone());
        let group_v2_state = machine.take_group_v2_state();
        let peer_group_v2 = machine.peer_group_v2();
        let peer_groups_v2 = machine.peer_groups_v2().map(<[GroupSeqV2]>::to_vec);
        let peer_quorum_grant = machine.peer_quorum_grant().cloned();
        let (sealed, intake) = machine.into_sealed_parts()?;
        let peer_static = peer_static_pub.ok_or(RuntimeError::Protocol(
            "missing peer static key after v2 establish".to_owned(),
        ))?;

        let mut driver = Self {
            stream,
            core: V2TransportCore {
                sealed,
                intake,
                role: SessionRole::Initiator {
                    local_host_id: local_identity.host_id().to_owned(),
                    local_device_id: local_identity.device_id(),
                    target_host_id: target_host_id.to_owned(),
                    share_sid: None,
                    share_expires_at: None,
                },
                active_grant,
                grants_installed: 0,
                grant_ignored: false,
                rejected_grant: None,
                closed: false,
                write_failed: false,
                staged: None,
                route_seq_sent: route.route_seq.is_some(),
                peer_route_seq: None,
                route_sets: Vec::new(),
                pongs: PongQueue::default(),
                negotiated_upgrade_caps,
                peer_upgrade_caps,
                upgrade_state,
                remote_refusal: None,
                group_v2: Box::new(group_v2_state),
                peer_group_v2,
                peer_groups_v2,
                peer_quorum_grant: peer_quorum_grant.map(Box::new),
            },
            frame_reader,
            pending_events: VecDeque::new(),
            started_at,
            peer_static_pub: peer_static,
            peer_crl_seq: None,
            peer_groups: None,
            applied_rotation,
            exported_secrets: exported_secrets.map(Box::new),
            matched_rendezvous: None,
            matched_via_group_v2: false,
            matched_group_v2_index: None,
            pending_claimed_device: None,
            guest_permit: None,
            jitter: ScheduleJitterPolicy::default(),
            store: None,
            _half_open: None,
            verified_recovery,
            route_ingest: IngestSlot::default(),
            peer: PeerCheck::default(),
            held: HeldGrants::dialed(local_identity),
            activity: IdleActivity::default(),
            write_timeout: None,
            drain_until: None,
            stream_permit: None,
            pending_close: None,
            #[cfg(feature = "webrtc")]
            webrtc_upgrade_handle: None,
            #[cfg(feature = "webrtc")]
            pending_offer: None,
        };
        driver.check_stream_offered(wants_stream).await?;
        driver.stream.peer_authenticated();
        Ok(driver)
    }

    /// Ends a session that should carry a stream when the host did not agree to one.
    async fn check_stream_offered(&mut self, wants_stream: bool) -> Result<(), RuntimeError> {
        if !wants_stream || self.is_stream() {
            return Ok(());
        }
        let _ = self.send_close(SessionCloseCode::NORMAL, "").await;
        Err(StreamError::Unsupported.into())
    }

    /// Accepts and authenticates an inbound Wire v2 (`0x02`) session handshake over `stream`,
    /// enforcing the host's shared [`RendezvousReplayCache`] in `state`.
    pub async fn accept(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        roster: &mut Roster,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
    ) -> Result<Self, RuntimeError> {
        Self::accept_with_options(
            stream,
            local_identity,
            roster,
            now_unix,
            state,
            rate_limiter,
            None,
            state.config.pre_auth_timeout,
        )
        .await
    }

    /// Accepts an inbound Wire v2 session handshake with an optional caller-held [`HalfOpenGuard`]
    /// and explicit pre-auth timeout.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_with_options(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        roster: &mut Roster,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::accept_inner(
            stream,
            local_identity,
            V2AcceptBackend::InMemory(V2RosterRef::Direct(roster)),
            now_unix,
            state,
            rate_limiter,
            existing_guard,
            handshake_timeout,
            Some(state.effective_refusal(rate_limiter).clone()),
            Vec::new(),
        )
        .await
    }

    /// Accepts an inbound Wire v2 session handshake using a mutex-guarded roster without
    /// holding the lock across `.await`.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_locked(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        roster: &Mutex<Roster>,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::accept_inner(
            stream,
            local_identity,
            V2AcceptBackend::InMemory(V2RosterRef::Locked(roster)),
            now_unix,
            state,
            rate_limiter,
            existing_guard,
            handshake_timeout,
            Some(state.effective_refusal(rate_limiter).clone()),
            Vec::new(),
        )
        .await
    }

    /// Accepts an inbound Wire v2 session handshake with a mutex-guarded roster and an explicit
    /// refusal listener mode.
    ///
    /// `refusal` is the endpoint's [`RefusalState`] for a listener that may refuse a known
    /// revoked or pending peer (`spec/wire-v1.md` Section 5.4.3), or `None` for a listener that
    /// never does: a group pool, a standalone group listener or a group mailbox. The other
    /// `accept*` constructors always use `state`'s refusal state.
    ///
    /// A refusal at `msg2` keeps the decoy path: the call waits for `msg3` or the handshake
    /// timeout like a decoy and then fails. A refusal at `msg3` writes one sealed `0x07 CLOSE`,
    /// releases the half-open slot, drains in the background and fails with
    /// [`CoreError::PeerRevoked`] or [`CoreError::PeerPending`].
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_locked_with_refusal(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        roster: &Mutex<Roster>,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
        refusal: Option<&RefusalState>,
    ) -> Result<Self, RuntimeError> {
        Self::accept_inner(
            stream,
            local_identity,
            V2AcceptBackend::InMemory(V2RosterRef::Locked(roster)),
            now_unix,
            state,
            rate_limiter,
            existing_guard,
            handshake_timeout,
            refusal.cloned(),
            Vec::new(),
        )
        .await
    }

    /// Accepts an inbound Wire v2 session handshake scanning `group_v2_candidates` in constant time
    /// alongside the mutex-guarded roster.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_locked_with_group_v2(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        roster: &Mutex<Roster>,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
        refusal: Option<&RefusalState>,
        group_v2_candidates: Vec<V2GroupMsg1Candidate>,
    ) -> Result<Self, RuntimeError> {
        Self::accept_inner(
            stream,
            local_identity,
            V2AcceptBackend::InMemory(V2RosterRef::Locked(roster)),
            now_unix,
            state,
            rate_limiter,
            existing_guard,
            handshake_timeout,
            refusal.cloned(),
            group_v2_candidates,
        )
        .await
    }

    /// Accepts an inbound Wire v2 session handshake backed by [`StateStore`], persisting
    /// exported v2 secrets ONLY after `Established` (`msg3` verified against an `Active` peer).
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_with_store(
        stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        store: &StateStore,
        store_lock: &AsyncMutex<()>,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::accept_inner(
            stream,
            local_identity,
            V2AcceptBackend::DiskStore { store, store_lock },
            now_unix,
            state,
            rate_limiter,
            existing_guard,
            handshake_timeout,
            Some(state.effective_refusal(rate_limiter).clone()),
            Vec::new(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_inner(
        mut stream: Box<dyn PathStream>,
        local_identity: &EndpointIdentity,
        mut backend: V2AcceptBackend<'_>,
        now_unix: u64,
        state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        existing_guard: Option<HalfOpenGuard>,
        handshake_timeout: Duration,
        refusal: Option<RefusalState>,
        group_v2_candidates: Vec<V2GroupMsg1Candidate>,
    ) -> Result<Self, RuntimeError> {
        crate::store::ensure_valid_local_host_id(local_identity)?;
        let mut half_open = match existing_guard {
            Some(g) => Some(g),
            None => rate_limiter
                .map(|rl| {
                    rl.try_acquire_for_stream(
                        stream.provider_id(),
                        stream.peer_ip(),
                        stream.peer_transport_id().as_deref(),
                    )
                })
                .transpose()?,
        };

        let started_at = Instant::now();
        let slots = refusal.as_ref().map(|_| state.stream_slots());
        #[allow(unused_mut)]
        let mut upgrade_caps = offered_caps(
            state.config.upgrade_caps.clone(),
            stream.provider_id(),
            slots,
        );
        #[cfg(feature = "webrtc")]
        let webrtc_upgrade_handle = if stream.provider_id() == ProviderId::P2p {
            None
        } else {
            if state.config.webrtc_upgrade_handle.is_some()
                && !upgrade_caps
                    .iter()
                    .any(|c| c == tendril_core::UPGRADE_CAP_WEBRTC_V1)
                && upgrade_caps.len() < tendril_core::MAX_UPGRADE_CAPS
            {
                upgrade_caps.push(tendril_core::UPGRADE_CAP_WEBRTC_V1.to_owned());
            }
            state.config.webrtc_upgrade_handle.clone()
        };
        let mode = if refusal.is_some() {
            RefusalMode::Enabled
        } else {
            RefusalMode::Off
        };
        let mut machine = V2SessionResponder::new_with_refusal(local_identity, mode)?
            .with_padding_policy(state.config.padding.clone())
            .with_upgrade_caps(upgrade_caps)?
            .with_group_v2_candidates(group_v2_candidates);
        let mut frame_reader = ResumableFrameReader::with_preamble();
        let mut recv_buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        let deadline = TokioInstant::now() + handshake_timeout;

        // 1. Read exact 6-byte v2 session preamble + msg1 frame.
        let preamble = loop {
            if let Some(p) = frame_reader.take_preamble()? {
                break p;
            }
            let n = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 session handshake timed out",
                stream.recv_chunk(&mut recv_buf)
            );
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            frame_reader.push(&recv_buf[..n])?;
        };
        if preamble.version != WIRE_VERSION_V2 {
            return Err(CoreError::UnsupportedVersion(preamble.version).into());
        }
        if preamble.intent != Intent::Session || preamble.flags != PREAMBLE_FLAG_NONE {
            return Err(CoreError::ProtocolViolation("expected v2 session preamble").into());
        }

        let msg1_body = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 session handshake timed out",
            recv_tendril_frame(stream.as_mut(), &mut frame_reader)
        );
        let msg1_frame = encode_frame(&msg1_body)?;
        let mut msg1_wire = Vec::with_capacity(PREAMBLE_LEN + msg1_frame.len());
        msg1_wire.extend_from_slice(&preamble.encode());
        msg1_wire.extend_from_slice(&msg1_frame);

        let disk_store = match &backend {
            V2AcceptBackend::DiskStore { store, .. } => Some((*store).clone()),
            V2AcceptBackend::InMemory(_) => None,
        };
        let now_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Never persist anything on msg1/msg2!
        let msg1_actions = match &mut backend {
            V2AcceptBackend::InMemory(V2RosterRef::Direct(r)) => {
                let mut cache = state
                    .replay_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                feed_responder(
                    &mut machine,
                    &msg1_wire,
                    (now_unix, now_ms),
                    r,
                    &mut cache,
                    refusal.as_ref(),
                )?
            }
            V2AcceptBackend::InMemory(V2RosterRef::Locked(m)) => {
                let mut rst = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut cache = state
                    .replay_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                feed_responder(
                    &mut machine,
                    &msg1_wire,
                    (now_unix, now_ms),
                    &mut rst,
                    &mut cache,
                    refusal.as_ref(),
                )?
            }
            V2AcceptBackend::DiskStore { store, store_lock } => {
                let mut rst = {
                    let _guard = store_lock.lock().await;
                    let store_c = (*store).clone();
                    tokio::task::spawn_blocking(move || store_c.load_roster())
                        .await
                        .map_err(|err| {
                            RuntimeError::Storage(format!("v2 load roster failed: {err}"))
                        })??
                };
                let mut cache = state
                    .replay_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                feed_responder(
                    &mut machine,
                    &msg1_wire,
                    (now_unix, now_ms),
                    &mut rst,
                    &mut cache,
                    refusal.as_ref(),
                )?
            }
        };
        for action in msg1_actions {
            match action {
                V2SessionAction::WriteBytes(bytes) => {
                    await_deadline!(
                        deadline,
                        stream,
                        "pre-auth v2 session handshake timed out",
                        write_protocol_bytes_timed(stream.as_mut(), &bytes)
                    );
                }
                // The sealed refusal is written. The connection stays on the decoy path: it
                // keeps its half-open slot and waits for `msg3` or the timeout below, so a
                // passive observer cannot tell it from a decoy (`spec/wire-v2.md` 3.1.3.3).
                V2SessionAction::Refused {
                    peer_device_id,
                    code,
                    at_msg2: true,
                } => {
                    if let Some(refusal) = &refusal {
                        refusal.record(&peer_device_id, code);
                    }
                }
                _ => {}
            }
        }

        // 2. Read msg3 frame and verify against roster / StateStore.
        let msg3_body = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 session handshake timed out",
            recv_tendril_frame(stream.as_mut(), &mut frame_reader)
        );
        let msg3_frame = encode_frame(&msg3_body)?;
        let now_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (msg3_actions, guest_permit) = match &mut backend {
            V2AcceptBackend::InMemory(V2RosterRef::Direct(r)) => {
                let res: Result<_, RuntimeError> = (|| {
                    let permit = acquire_share_guest_permit(
                        machine.matched_share_sid(),
                        r,
                        &state.share_guest_quota,
                    )?;
                    let mut cache = state
                        .replay_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let actions = feed_responder(
                        &mut machine,
                        &msg3_frame,
                        (now_unix, now_ms),
                        r,
                        &mut cache,
                        refusal.as_ref(),
                    )?;
                    Ok((actions, permit))
                })();
                match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, stream.close()).await;
                        return Err(err);
                    }
                }
            }
            V2AcceptBackend::InMemory(V2RosterRef::Locked(m)) => {
                let res: Result<_, RuntimeError> = {
                    let mut rst = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    match acquire_share_guest_permit(
                        machine.matched_share_sid(),
                        &rst,
                        &state.share_guest_quota,
                    ) {
                        Ok(permit) => {
                            let mut cache = state
                                .replay_cache
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            feed_responder(
                                &mut machine,
                                &msg3_frame,
                                (now_unix, now_ms),
                                &mut rst,
                                &mut cache,
                                refusal.as_ref(),
                            )
                            .map(|actions| (actions, permit))
                            .map_err(RuntimeError::from)
                        }
                        Err(err) => Err(err.into()),
                    }
                };
                match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, stream.close()).await;
                        return Err(err);
                    }
                }
            }
            V2AcceptBackend::DiskStore { store, store_lock } => {
                let _guard = store_lock.lock().await;
                let store_c = (*store).clone();
                let cache_arc = Arc::clone(&state.replay_cache);
                let guest_quota = state.share_guest_quota.clone();
                let refusal_c = refusal.clone();
                let mut m_owned = machine;
                let local = (
                    local_identity.host_id().to_owned(),
                    local_identity.signing_key().public_key().clone(),
                );
                let persisted = tokio::task::spawn_blocking(move || {
                    store_c
                        .update_roster_persisting_revocations_with(
                            Some((&local.0, &local.1)),
                            |rst| {
                                let permit = acquire_share_guest_permit(
                                    m_owned.matched_share_sid(),
                                    rst,
                                    &guest_quota,
                                )?;
                                let mut cache = cache_arc
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let actions = feed_responder(
                                    &mut m_owned,
                                    &msg3_frame,
                                    (now_unix, now_ms),
                                    rst,
                                    &mut cache,
                                    refusal_c.as_ref(),
                                )?;
                                if m_owned.is_established() {
                                    if m_owned.matched_share_sid().is_some() {
                                        let _ = m_owned.take_pending_claimed_device();
                                    } else if !m_owned.matched_via_group_v2()
                                        && let Some(peer_id) = m_owned.peer_device_id()
                                    {
                                        persist_v2_session_secrets_post_establish(rst, peer_id)?;
                                    }
                                }
                                Ok((actions, permit))
                            },
                        )
                        .map(|(actions, permit)| (m_owned, actions, permit))
                })
                .await
                .map_err(|err| {
                    RuntimeError::Storage(format!("v2 accept store task failed: {err}"))
                })?;
                let (m_back, actions, permit) = match persisted {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, stream.close()).await;
                        return Err(err);
                    }
                };
                machine = m_back;
                (actions, permit)
            }
        };

        let mut peer_static_pub = None;
        let mut refused = None;
        let mut rejected_grant = None;
        for action in msg3_actions {
            match action {
                V2SessionAction::WriteBytes(bytes) => {
                    await_deadline!(
                        deadline,
                        stream,
                        "pre-auth v2 session handshake timed out",
                        write_protocol_bytes_timed(stream.as_mut(), &bytes)
                    );
                }
                V2SessionAction::Refused {
                    peer_device_id,
                    code,
                    at_msg2: false,
                } => refused = Some((peer_device_id, code)),
                V2SessionAction::Established {
                    peer_static_pub: p_pub,
                    ..
                } => {
                    peer_static_pub = Some(p_pub);
                }
                V2SessionAction::GrantRejected { reason } => rejected_grant = Some(reason),
                _ => {}
            }
        }

        if let Some((peer, code)) = refused {
            // The sealed `CLOSE` is written: free the slot, then half-close and drain without
            // holding this accept (`spec/wire-v1.md` Section 5.4.4).
            half_open.take();
            if let Some(refusal) = refusal {
                refusal.record(&peer, code);
                refusal.linger(stream);
            }
            return Err(RuntimeError::Core(
                if code == SessionCloseCode::PEER_PENDING {
                    CoreError::PeerPending(peer)
                } else {
                    CoreError::PeerRevoked(peer)
                },
            ));
        }

        if !machine.is_established() {
            return Err(RuntimeError::Closed);
        }

        half_open.take();
        if let Some(rl) = rate_limiter
            && let Some(peer_id) = machine.peer_device_id()
        {
            rl.check_peer(peer_id)?;
        }

        let peer_device_id = machine
            .peer_device_id()
            .ok_or_else(|| RuntimeError::Protocol("missing peer_device_id".to_owned()))?
            .to_owned();
        let peer_static = peer_static_pub.ok_or_else(|| {
            RuntimeError::Protocol("missing peer static key after v2 establish".to_owned())
        })?;
        let peer_crl_seq = machine.peer_crl_seq();
        let peer_route_seq = machine.peer_route_seq();
        let peer_groups = machine.peer_groups().map(<[GroupSeq]>::to_vec);
        let active_grant = machine.active_grant().cloned();
        let exported_secrets = machine.exported_v2_secrets().cloned();
        let matched_rendezvous = machine
            .matched_rendezvous_secret()
            .map(|s| Box::new(Zeroizing::new(*s)));
        let negotiated_upgrade_caps = machine.negotiated_upgrade_caps().to_vec();
        let peer_upgrade_caps = machine.peer_upgrade_caps().to_vec();
        let mut upgrade_state = PathUpgradeState::new(false);
        upgrade_state.set_negotiated(negotiated_upgrade_caps.clone());
        let matched_via_group_v2 = machine.matched_via_group_v2();
        let matched_group_v2_index = machine.matched_group_v2_index();
        let share_auth = machine.share_auth().cloned().map(Box::new);
        let pending_claimed_device = machine.take_pending_claimed_device();
        if pending_claimed_device.is_some() {
            note_admission_change();
        }
        #[cfg(feature = "webrtc")]
        let webrtc_upgrade_handle = if share_auth.is_some() {
            None
        } else {
            webrtc_upgrade_handle
        };
        let peer_check = match share_auth.as_deref() {
            Some(auth) => PeerCheck::for_share(auth.expires_at),
            None => PeerCheck::admitted_by_group(matched_via_group_v2),
        };
        let group_v2_state = machine.take_group_v2_state();
        let peer_group_v2 = machine.peer_group_v2();
        let peer_groups_v2 = machine.peer_groups_v2().map(<[GroupSeqV2]>::to_vec);
        let peer_quorum_grant = machine.peer_quorum_grant().cloned();
        let (sealed, intake) = machine.into_sealed_parts()?;

        let mut driver = Self {
            stream,
            core: V2TransportCore {
                sealed,
                intake,
                role: SessionRole::Responder {
                    local_host_id: local_identity.host_id().to_owned(),
                    local_signing_pub: local_identity.signing_key().public_key().clone(),
                    peer_device_id,
                    peer_static_pub: peer_static,
                    share_auth,
                },
                active_grant,
                grants_installed: 0,
                grant_ignored: false,
                rejected_grant: None,
                closed: false,
                write_failed: false,
                staged: None,
                route_seq_sent: false,
                peer_route_seq,
                route_sets: Vec::new(),
                pongs: PongQueue::default(),
                negotiated_upgrade_caps,
                peer_upgrade_caps,
                upgrade_state,
                remote_refusal: None,
                group_v2: Box::new(group_v2_state),
                peer_group_v2,
                peer_groups_v2,
                peer_quorum_grant: peer_quorum_grant.map(Box::new),
            },
            frame_reader,
            pending_events: rejected_event(rejected_grant).into(),
            started_at,
            peer_static_pub: peer_static,
            peer_crl_seq,
            peer_groups,
            applied_rotation: Vec::new(),
            exported_secrets: exported_secrets.map(Box::new),
            matched_rendezvous,
            matched_via_group_v2,
            matched_group_v2_index,
            pending_claimed_device: pending_claimed_device.map(Box::new),
            guest_permit: guest_permit.map(Box::new),
            jitter: state.jitter(),
            store: disk_store,
            _half_open: half_open,
            verified_recovery: None,
            route_ingest: IngestSlot::default(),
            peer: peer_check,
            held: HeldGrants::default(),
            activity: IdleActivity::default(),
            write_timeout: None,
            drain_until: None,
            stream_permit: None,
            pending_close: None,
            #[cfg(feature = "webrtc")]
            webrtc_upgrade_handle,
            #[cfg(feature = "webrtc")]
            pending_offer: None,
        };
        if driver.take_stream_slot(slots) {
            driver.stream.peer_authenticated();
            return Ok(driver);
        }
        Err(driver.refuse_stream(now_unix, backend, refusal).await)
    }

    /// Takes the slot of an accepted stream session; `false` when it is over a limit.
    fn take_stream_slot(&mut self, slots: Option<&StreamSlots>) -> bool {
        if !self.is_stream() {
            return true;
        }
        self.stream_permit =
            slots.and_then(|slots| slots.take(self.core.peer_device_id().to_owned()));
        self.stream_permit.is_some()
    }

    /// Ends an accepted stream session that got no slot. The stream drains in the background, so
    /// the peer reads the frames.
    async fn refuse_stream(
        mut self,
        now_unix: u64,
        backend: V2AcceptBackend<'_>,
        refusal: Option<RefusalState>,
    ) -> RuntimeError {
        let now_ms = self.elapsed_ms();
        let mut seal =
            |r: &Roster| seal_stream_reset(&mut self.core, ResetCode::Busy, now_unix, now_ms, r).0;
        let records = match backend {
            V2AcceptBackend::InMemory(V2RosterRef::Direct(r)) => seal(r),
            V2AcceptBackend::InMemory(V2RosterRef::Locked(m)) => {
                seal(&m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
            }
            V2AcceptBackend::DiskStore { store, .. } => {
                let store = store.clone();
                match tokio::task::spawn_blocking(move || store.load_roster()).await {
                    Ok(Ok(roster)) => seal(&roster),
                    _ => Vec::new(),
                }
            }
        };
        if records.is_empty() {
            // The peer has nothing to read.
            let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
        } else if self.write_wire_frames(&records).await.is_ok()
            && let Some(refusal) = refusal
        {
            refusal.linger(self.stream);
        }
        RuntimeError::CapacityExceeded("stream session limit reached")
    }

    /// [`Self::refuse_stream`] with the roster that `store` holds.
    #[cfg(test)]
    pub(crate) async fn refuse_from_store_for_test(
        self,
        store: &StateStore,
        refusal: RefusalState,
    ) -> RuntimeError {
        let store_lock = &AsyncMutex::new(());
        let backend = V2AcceptBackend::DiskStore { store, store_lock };
        self.refuse_stream(current_unix_secs(), backend, Some(refusal))
            .await
    }

    /// The session is over, whatever the application does with this driver.
    fn session_ended(&mut self) {
        self.core.intake.disconnect(StreamError::Reset);
        self.stream_permit = None;
        #[cfg(feature = "webrtc")]
        self.clear_pending_offer();
    }

    /// Sends the CLOSE that the core recorded, if any.
    async fn write_pending_close(&mut self) -> Result<(), RuntimeError> {
        if self.core.write_failed || !self.core.close_is_pending() {
            return Ok(());
        }
        let sealed = self.core.seal_pending_close();
        self.session_ended();
        let sent = match sealed {
            Ok(batch) => self.write_wire_frames(&batch.records).await,
            Err(err) => Err(self.core.rt_err(err)),
        };
        let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
        sent
    }

    /// Whether every DATA payload of this session is a frame of a byte stream (`stream/v1`).
    /// Application messages are then refused with [`StreamError::StreamSession`].
    #[must_use]
    pub const fn is_stream(&self) -> bool {
        self.core.intake.is_stream()
    }

    /// Sets the limit of one write from now on, clamped to 1..=120 s, and carries it into
    /// [`Self::into_concurrent`]. Without it this driver keeps the 1 s limit and the concurrent
    /// session gets [`DEFAULT_SESSION_WRITE_TIMEOUT`].
    pub fn set_write_timeout(&mut self, limit: Duration) {
        self.set_write_timeout_exact(clamp_session_write_timeout(limit));
    }

    /// [`Self::set_write_timeout`] without the bounds, for a group pool's own limit.
    pub(crate) fn set_write_timeout_exact(&mut self, limit: Duration) {
        self.write_timeout = Some(limit);
        self.stream.set_write_timeout(limit);
    }

    async fn write_wire_frames(&mut self, writes: &[Vec<u8>]) -> Result<(), RuntimeError> {
        let limit = self.write_timeout.unwrap_or(DEFAULT_WRITE_TIMEOUT);
        self.write_wire_frames_within(writes, limit).await
    }

    /// Writes sealed records; a failure or a dropped future closes the session.
    async fn write_wire_frames_within(
        &mut self,
        writes: &[Vec<u8>],
        limit: Duration,
    ) -> Result<(), RuntimeError> {
        if writes.is_empty() {
            return Ok(());
        }
        if self.core.write_failed {
            return Err(RuntimeError::Closed);
        }
        let mut lost = LostWrite {
            failed: &mut self.core.write_failed,
            drain_until: &mut self.drain_until,
            stream_permit: &mut self.stream_permit,
            armed: true,
        };
        let mut res = Ok(());
        for w in writes {
            res = timeout(limit, write_protocol_bytes(self.stream.as_mut(), w))
                .await
                .unwrap_or(Err(RuntimeError::Timeout("v2 stream write timed out")));
            if res.is_err() {
                break;
            }
        }
        lost.armed = res.is_err();
        drop(lost);
        if res.is_err() {
            let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
        }
        res
    }

    /// Sends encrypted, bucket-padded `0x01 DATA` (`0x09 PADDED` when padding is enabled).
    pub async fn send_data(&mut self, payload: &[u8]) -> Result<(), RuntimeError> {
        if self.is_stream() {
            return Err(StreamError::StreamSession.into());
        }
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::Data, payload, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x0A GROUP_MANIFEST`.
    pub async fn send_group_manifest(
        &mut self,
        manifest: &GroupManifest,
    ) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let json = manifest.to_wire_bytes()?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::GroupManifest, &json, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x0B GROUP_RENDEZVOUS` carrying `secrets` for `group_id`.
    pub async fn send_group_rendezvous(
        &mut self,
        secrets: &V2GroupSecrets,
        group_id: &str,
    ) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let frame = secrets.to_rendezvous_frame(group_id)?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::GroupRendezvous, &frame[..], now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Returns the group gossip summary the initiator advertised in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups(&self) -> Option<&[GroupSeq]> {
        self.peer_groups.as_deref()
    }

    /// Sends encrypted, bucket-padded `0x02 GRANT`.
    pub async fn send_grant(&mut self, grant: &Grant) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::Grant, &json, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x03 REVOCATION`.
    pub async fn send_revocation(&mut self, crl: &RevocationList) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let json = Zeroizing::new(
            serde_json::to_vec(crl).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::Revocation, &json, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends encrypted `0x04 REKEY` and rotates the outgoing cipher key + jittered thresholds.
    pub async fn send_rekey(&mut self) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let wire = self
            .core
            .seal_rekey(now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(std::slice::from_ref(&wire)).await?;
        self.pending_events.push_back(SessionEvent::Rekeyed {
            direction: RekeyDirection::Outgoing,
        });
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x05 PING`.
    pub async fn send_ping(&mut self, cookie: u64) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_frame(InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends a pure `0x08 PADDING` cover frame sized to `bucket`.
    pub async fn send_dummy_cover(&mut self, bucket: usize) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_dummy_cover(bucket, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Answers the PINGs of the last feed, unless a lost write has ended the write side.
    async fn send_owed_pongs(&mut self) -> Result<(), RuntimeError> {
        while !self.core.write_failed && !self.core.closed && self.core.owes_pong() {
            let now_ms = self.elapsed_ms();
            let batch = self
                .core
                .seal_pong(now_ms)
                .map_err(|err| self.core.rt_err(err))?;
            self.pending_events.extend(batch.events);
            self.write_wire_frames(&batch.records).await?;
        }
        Ok(())
    }

    /// Nothing may be sealed after a lost write, or for a peer that the followed roster no longer
    /// admits: that one gets its CLOSE.
    async fn ready_to_seal(&mut self) -> Result<(), RuntimeError> {
        if self.core.write_failed {
            return Err(RuntimeError::Closed);
        }
        if let Err(err) = self.peer.check_send(&mut self.core) {
            let _ = self.write_pending_close().await;
            return Err(self.core.rt_err(err));
        }
        Ok(())
    }

    /// Sends encrypted `0x07 CLOSE` and closes the underlying transport stream.
    ///
    /// Messages that have already arrived remain for later polls; messages still in the
    /// transport are dropped without a notice.
    pub async fn send_close(&mut self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        if self.core.write_failed {
            #[cfg(feature = "webrtc")]
            self.clear_pending_offer();
            return Err(RuntimeError::Closed);
        }
        let now_ms = self.elapsed_ms();
        let wire = self
            .core
            .seal_close(code, reason, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.session_ended();
        if self.write_timeout.is_some() {
            self.stream.set_write_timeout(DEFAULT_WRITE_TIMEOUT);
        }
        let res = self
            .write_wire_frames_within(std::slice::from_ref(&wire), DEFAULT_WRITE_TIMEOUT)
            .await;
        let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
        self.held.flush().await;
        res
    }

    /// Checks the peer and the grant against `roster` and sends a due rekey. A grant that no
    /// longer verifies is dropped with [`SessionEvent::GrantRejected`].
    pub async fn tick(&mut self, now_unix: u64, roster: &Roster) -> Result<(), RuntimeError> {
        if let Err(err) = self.peer.check(&mut self.core, || now_unix, roster) {
            self.peer.take_refused();
            let _ = self.write_pending_close().await;
            return Err(err.into());
        }
        let now_ms = self.elapsed_ms();
        // After a lost write the tick only checks, and seals no rekey.
        let ticked = if self.core.write_failed {
            self.core.check_authority(now_unix, roster).map(|()| None)
        } else {
            self.core.tick(now_unix, now_ms, roster)
        };
        self.pending_events
            .extend(rejected_event(self.core.rejected_grant.take()));
        match ticked {
            Ok(Some(wire)) => {
                self.write_wire_frames(std::slice::from_ref(&wire)).await?;
                self.pending_events.push_back(SessionEvent::Rekeyed {
                    direction: RekeyDirection::Outgoing,
                });
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => {
                self.session_ended();
                let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                Err(err.into())
            }
        }
    }

    /// Samples the next CSPRNG-jittered keepalive delay from [`ScheduleJitterPolicy`].
    pub fn next_keepalive_delay(&self) -> Result<Duration, RuntimeError> {
        let ms = self.jitter.next_ping_delay_ms()?;
        Ok(Duration::from_millis(ms))
    }

    /// Sets an opt-in application-data idle timeout for this session. Keepalives (`Ping`/`Pong`,
    /// padding, rekey) do not extend the deadline.
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.activity = IdleActivity::new(timeout);
        self
    }

    /// Evaluates default-deny capability authorization and produces a structured audit event.
    pub fn authorize(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.core
            .authorize_inner(requested_cap, None, now_unix, roster)
    }

    /// Authorizes path-scoped `action` on `raw_path` after strict canonicalization.
    pub fn authorize_path(
        &self,
        action: &str,
        raw_path: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.core
            .authorize_inner(action, Some(raw_path), now_unix, roster)
    }

    /// Returns the authenticated peer device ID.
    #[must_use]
    pub fn peer_device_id(&self) -> &str {
        self.core.peer_device_id()
    }

    /// Returns the authenticated peer's static X25519 public key.
    #[must_use]
    pub const fn peer_static_pub(&self) -> &[u8; 32] {
        &self.peer_static_pub
    }

    /// Returns the CRL sequence advertised by the peer in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_crl_seq(&self) -> Option<u64> {
        self.peer_crl_seq
    }

    /// Returns the currently verified capability grant attached to the session, if any.
    #[must_use]
    pub const fn active_grant(&self) -> Option<&Grant> {
        self.core.active_grant.as_ref()
    }

    /// Returns the verified host rotation chain applied during handshake, if any.
    #[must_use]
    pub fn applied_rotation(&self) -> &[RotationRecord] {
        &self.applied_rotation
    }

    /// Returns the newly exported v2 `(reconnect_secret, mailbox_secret)` derived at establish.
    #[must_use]
    pub const fn exported_v2_secrets(&self) -> Option<&V2PeerSecrets> {
        match &self.exported_secrets {
            Some(boxed) => Some(boxed),
            None => None,
        }
    }

    /// Returns the reconnect secret that admitted an accepted session's `msg1` (responder only).
    #[must_use]
    pub fn matched_rendezvous_secret(&self) -> Option<&[u8; 32]> {
        self.matched_rendezvous.as_deref().map(|z| &**z)
    }

    /// Reports whether the accepted `msg1` matched a group-v2 candidate secret.
    #[must_use]
    pub const fn matched_via_group_v2(&self) -> bool {
        self.matched_via_group_v2
    }

    /// Returns the matched group-v2 candidate index, if `msg1` matched one.
    #[must_use]
    pub const fn matched_group_v2_index(&self) -> Option<usize> {
        self.matched_group_v2_index
    }

    /// Reports whether this session was established via a revocable share link (`ADR-0008`).
    #[must_use]
    pub const fn is_share_session(&self) -> bool {
        self.core.role.is_share_session()
    }

    /// Returns the share identifier (`shr_...`) for a share session, if any.
    #[must_use]
    pub fn matched_share_sid(&self) -> Option<&str> {
        self.core.role.matched_share_sid()
    }

    /// Returns the effective expiry Unix timestamp for a bounded share session, if any.
    #[must_use]
    pub fn share_expires_at(&self) -> Option<u64> {
        self.core.role.share_expires_at()
    }

    /// Takes the newly claimed `Claim` device slot awaiting atomic persistence, if any.
    pub fn take_pending_claimed_device(&mut self) -> Option<(String, ClaimedShareDevice)> {
        self.pending_claimed_device.take().map(|boxed| *boxed)
    }

    /// Binds the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &mut self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.core
            .group_v2
            .set_group_session_binding(group_id, local_mode, peer_mode);
    }

    /// Returns the `group_v2` flag advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_group_v2(&self) -> Option<bool> {
        self.core.peer_group_v2
    }

    /// Returns the `groups_v2` entry advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups_v2(&self) -> Option<&[GroupSeqV2]> {
        self.core.peer_groups_v2.as_deref()
    }

    /// Returns the `quorum_grant` presented by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_quorum_grant(&self) -> Option<&QuorumGrant> {
        match &self.core.peer_quorum_grant {
            Some(grant) => Some(grant),
            None => None,
        }
    }

    /// Sends a `0x0E GROUP_BUNDLE` inside `0x09 PADDED` after evaluating `authority`.
    pub async fn send_group_bundle_authorized(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        authority()?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_group_bundle(kind, payload, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends a `0x0F GROUP_EDGE_BOOTSTRAP` inside `0x09 PADDED` after evaluating `authority`.
    pub async fn send_group_edge_bootstrap_authorized(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        authority()?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_group_edge_bootstrap(frame, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        self.activity.touch();
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Sends a smallest-bucket `0x08 PADDING` commit frame to release a responder's bootstrap hold.
    pub async fn send_commit_cover(&mut self) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, _) = self
            .core
            .seal_commit_cover(now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await
    }

    /// Checks for expired incomplete `0x0E GROUP_BUNDLE` reassembly state.
    pub async fn tick_group_v2(&mut self) -> Result<(), RuntimeError> {
        let now_ms = self.elapsed_ms();
        if let Err(err) = self.core.tick_group_v2(now_ms) {
            let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
            return Err(err.into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn send_raw_bundle_chunk_for_test(
        &mut self,
        chunk: &[u8],
    ) -> Result<(), RuntimeError> {
        let now_ms = self.elapsed_ms();
        let (writes, _) = self
            .core
            .seal_frame(InnerFrameType::GroupBundle, chunk, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await
    }

    /// Persists CRLs ingested during this session to `store`, as a store-backed accept does.
    pub fn attach_store(&mut self, store: StateStore) {
        self.store = Some(store);
    }

    /// Returns the active jittered [`RekeyThresholds`] for the current cipher epoch.
    #[must_use]
    pub const fn rekey_thresholds(&self) -> RekeyThresholds {
        self.core.sealed.rekey_thresholds()
    }

    /// Returns the number of frames sealed in the current outgoing cipher epoch.
    #[must_use]
    pub const fn frames_sent(&self) -> u64 {
        self.core.sealed.frames_sent()
    }

    /// Returns the current outgoing AEAD nonce counter.
    #[must_use]
    pub const fn tx_nonce(&self) -> u64 {
        self.core.sealed.tx_nonce()
    }

    /// Returns the current incoming AEAD nonce counter.
    #[must_use]
    pub const fn rx_nonce(&self) -> u64 {
        self.core.sealed.rx_nonce()
    }

    /// Returns the provider ID backing the active stream.
    #[must_use]
    pub fn provider_id(&self) -> ProviderId {
        self.stream.provider_id()
    }

    /// Returns the privacy-preserving route descriptor for the active stream.
    #[must_use]
    pub fn route(&self) -> SessionRoute {
        SessionRoute::from_peer(
            self.stream.provider_id(),
            self.stream.peer_ip(),
            self.stream.is_upgraded(),
        )
    }

    /// Returns the path-upgrade capabilities negotiated with the peer.
    #[must_use]
    pub fn negotiated_upgrade_caps(&self) -> &[String] {
        &self.core.negotiated_upgrade_caps
    }

    /// Returns the raw path-upgrade capabilities advertised by the peer in hello.
    #[must_use]
    pub fn peer_upgrade_caps(&self) -> &[String] {
        &self.core.peer_upgrade_caps
    }

    /// Sends one encrypted `0x0D PATH_UPGRADE` frame wrapped inside `0x09 PADDED`.
    pub async fn send_path_upgrade(&mut self, msg: &PathUpgradeMsg) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_path_upgrade(msg, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }

    /// Attaches a host-side [`WebRtcUpgradeHandle`] that auto-answers matching in-band offers.
    #[cfg(feature = "webrtc")]
    #[must_use]
    pub fn with_webrtc_upgrade_handle(mut self, handle: WebRtcUpgradeHandle) -> Self {
        if !self.is_share_session() {
            self.webrtc_upgrade_handle = Some(handle);
        }
        self
    }

    /// Sets or clears the host-side [`WebRtcUpgradeHandle`] on an established [`V2SessionDriver`].
    #[cfg(feature = "webrtc")]
    pub fn set_webrtc_upgrade_handle(&mut self, handle: Option<WebRtcUpgradeHandle>) {
        let handle = if self.is_share_session() {
            None
        } else {
            handle
        };
        if handle.is_none() {
            self.clear_pending_offer();
        }
        self.webrtc_upgrade_handle = handle;
    }

    #[cfg(feature = "webrtc")]
    fn clear_pending_offer(&mut self) {
        self.pending_offer = None;
    }

    #[cfg(feature = "webrtc")]
    async fn auto_respond_pending_offer(&mut self) {
        let Some(handle) = self.webrtc_upgrade_handle.clone() else {
            self.clear_pending_offer();
            return;
        };
        if self.core.write_failed || self.core.closed {
            self.clear_pending_offer();
            return;
        }
        let (upgrade_id, sdp) = match self.pending_events.front() {
            Some(SessionEvent::PathUpgrade(PathUpgradeMsg::Offer {
                upgrade_id,
                protocol,
                sdp,
            })) if protocol == tendril_core::UPGRADE_CAP_WEBRTC_V1 => (*upgrade_id, sdp.clone()),
            _ => {
                self.clear_pending_offer();
                return;
            }
        };
        if matches!(
            self.pending_offer,
            Some(PendingOffer::Sending { upgrade_id: id }) if id == upgrade_id
        ) {
            self.pending_offer = None;
            return;
        }
        if !matches!(
            self.pending_offer,
            Some(PendingOffer::Answering { upgrade_id: id, .. }) if id == upgrade_id
        ) {
            self.clear_pending_offer();
            let task = spawn_webrtc_offer_reply(handle, upgrade_id, sdp);
            self.pending_offer = Some(PendingOffer::Answering { upgrade_id, task });
        }
        let reply = if let Some(PendingOffer::Answering { task, .. }) = self.pending_offer.as_mut()
        {
            task.await
        } else {
            return;
        };
        let Ok(reply) = reply else {
            self.pending_offer = None;
            return;
        };
        self.pending_offer = Some(PendingOffer::Sending { upgrade_id });
        if let Err(err) = self.send_path_upgrade(&reply).await {
            tracing::debug!(error = %err, "failed to send auto WebRTC path upgrade reply");
        }
        self.pending_offer = None;
    }

    fn set_close_err(&mut self, err: RuntimeError) {
        self.pending_close.get_or_insert_default().err = Some(err);
    }

    fn has_close_err(&self) -> bool {
        self.pending_close.as_ref().is_some_and(|p| p.err.is_some())
    }

    fn take_close_err(&mut self) -> Option<RuntimeError> {
        let state = self.pending_close.as_mut()?;
        let err = state.err.take();
        if state.err.is_none() && state.crl.is_none() {
            self.pending_close = None;
        }
        err
    }

    fn set_pending_crl(&mut self, task: tokio::task::JoinHandle<Result<(), RuntimeError>>) {
        self.pending_close.get_or_insert_default().crl = Some(task);
    }

    async fn await_pending_crl(&mut self) -> Result<(), RuntimeError> {
        let Some(task) = self.pending_close.as_mut().and_then(|p| p.crl.as_mut()) else {
            return Ok(());
        };
        let res = task
            .await
            .map_err(|err| RuntimeError::Storage(format!("CRL persist task failed: {err}")))
            .and_then(|res| res);
        if let Some(state) = self.pending_close.as_mut() {
            state.crl = None;
            if state.err.is_none() {
                self.pending_close = None;
            }
        }
        res
    }

    /// Returns the next semantic event, reading and decrypting padded/cover transport frames.
    pub async fn next_event(
        &mut self,
        now_unix: u64,
        roster: &mut Roster,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let call_start = Instant::now();
        self.next_event_with_roster(V2RosterRef::Direct(roster), move || {
            now_unix.saturating_add(call_start.elapsed().as_secs())
        })
        .await
    }

    /// Returns the next semantic event using wall-clock time sampled when each frame arrives.
    pub async fn next_event_now(
        &mut self,
        roster: &mut Roster,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        self.next_event_with_roster(V2RosterRef::Direct(roster), current_unix_secs)
            .await
    }

    /// Returns the next semantic event using a mutex-guarded roster without holding the lock across `.await`.
    pub async fn next_event_locked(
        &mut self,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let call_start = Instant::now();
        self.next_event_with_roster(V2RosterRef::Locked(roster), move || {
            now_unix.saturating_add(call_start.elapsed().as_secs())
        })
        .await
    }

    /// Returns the next semantic event using a mutex-guarded roster and wall-clock time.
    pub async fn next_event_locked_now(
        &mut self,
        roster: &Mutex<Roster>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        self.next_event_with_roster(V2RosterRef::Locked(roster), current_unix_secs)
            .await
    }

    /// Reads and unseals the first transport frame after `Established` without acting on it.
    ///
    /// Nothing is written and no roster or store is touched. A frame other than `0x07 CLOSE` is
    /// staged and handled first by the next `next_event_*` call (also after
    /// [`Self::into_concurrent`]); CLOSE or EOF returns [`StagedCommit::Close`]. Any error marks
    /// the session closed.
    pub(crate) async fn stage_commit_frame(&mut self) -> Result<StagedCommit, RuntimeError> {
        let res = self.read_commit_frame().await;
        if !matches!(res, Ok(StagedCommit::Commit)) {
            self.core.closed = true;
        }
        res
    }

    async fn read_commit_frame(&mut self) -> Result<StagedCommit, RuntimeError> {
        let mut recv_buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        let body = loop {
            if let Some(b) = self.frame_reader.next_frame()? {
                break b;
            }
            let n = self.stream.recv_chunk(&mut recv_buf).await?;
            if n == 0 {
                return Ok(StagedCommit::Close);
            }
            self.frame_reader.push(&recv_buf[..n])?;
        };
        match self.core.sealed.unseal(&body)? {
            V2InnerFrame::Frame {
                kind: InnerFrameType::Close,
                ..
            } => Ok(StagedCommit::Close),
            frame => {
                self.core.staged = Some(frame);
                Ok(StagedCommit::Commit)
            }
        }
    }

    async fn next_event_with_roster(
        &mut self,
        mut roster: V2RosterRef<'_>,
        mut now_fn: impl FnMut() -> u64,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let mut recv_buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        // Subscribed before the first check, so no change is missed. A borrowed roster cannot
        // change while the poll holds it.
        let mut admissions =
            matches!(&roster, V2RosterRef::Locked(_) if !self.is_stream()).then(admission_changes);
        loop {
            if !self.is_stream() {
                // A refusal has recorded its CLOSE, which goes out below.
                let _ = roster.read(|r| self.peer.check(&mut self.core, &mut now_fn, r));
            }
            self.write_pending_close().await?;
            if let Err(err) = self.await_pending_crl().await {
                self.pending_events.clear();
                self.core.closed = true;
                self.session_ended();
                self.set_close_err(clone_runtime_error(&err));
            }
            if self.core.closed {
                self.session_ended();
            }
            self.held.settle(self.core.closed).await;
            if data_is_next(&self.pending_events) && !self.is_stream() {
                // Right before the hand-out, as the waits above can have taken a while.
                let look =
                    roster.read(|r| self.peer.look_at_waiting(&mut self.core, &mut now_fn, r));
                if look == Waiting::Ends {
                    self.peer.withhold(&mut self.pending_events);
                    continue;
                }
            }
            self.peer.withhold(&mut self.pending_events);
            #[cfg(feature = "webrtc")]
            self.auto_respond_pending_offer().await;
            if let Some(ev) = self.pending_events.pop_front() {
                if is_application_event(&ev) {
                    self.activity.touch();
                }
                return Ok(Some(ev));
            }
            if self.core.closed {
                if self.has_close_err() {
                    let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                    self.route_ingest.run(Vec::new()).await;
                }
                let refused = self.peer.take_refused().map(|err| self.core.rt_err(err));
                let close_err = self.take_close_err();
                return match refused.or(close_err) {
                    Some(err) => Err(err),
                    None => Ok(None),
                };
            }
            let staged = self.core.staged.take();
            let body = if staged.is_some() {
                Vec::new()
            } else if let Some(b) = self
                .frame_reader
                .next_frame()
                .inspect_err(|_| self.session_ended())?
            {
                b
            } else {
                let drain = self.drain_until;
                let idle_dl = self.activity.deadline();
                let n = tokio::select! {
                    biased;
                    () = sleep_until_some(drain) => {
                        self.core.finish_lost_write(&mut self.pending_events);
                        continue;
                    }
                    () = async {
                        match idle_dl {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if self.activity.deadline().is_some_and(|dl| TokioInstant::now() >= dl) {
                            let _ = self.send_close(1000, "idle_timeout").await;
                            return Ok(None);
                        }
                        continue;
                    }
                    res = self.stream.recv_chunk(&mut recv_buf) => match res {
                        Ok(0) | Err(_) if self.core.write_failed => {
                            self.core.finish_lost_write(&mut self.pending_events);
                            continue;
                        }
                        Ok(0) => {
                            self.session_ended();
                            self.held.flush().await;
                            return Ok(None);
                        }
                        Err(err) => {
                            self.session_ended();
                            self.held.flush().await;
                            return Err(err);
                        }
                        Ok(received) => received,
                    },
                    () = changed(&mut admissions) => continue,
                };
                self.frame_reader
                    .push(&recv_buf[..n])
                    .inspect_err(|_| self.session_ended())?;
                continue;
            };
            let now_unix = now_fn();
            let now_ms = self.elapsed_ms();
            let (core, peer) = (&mut self.core, &self.peer);
            let handle = |r: &mut Roster| {
                if peer.check(core, || now_unix, r).is_err() {
                    return Ok(WireHandleOutcome::default());
                }
                match staged {
                    Some(frame) => core.handle_decoded(frame, now_unix, now_ms, r),
                    None => core.handle_wire_body(&body, now_unix, now_ms, r),
                }
            };
            let res = match &mut roster {
                V2RosterRef::Direct(r) => handle(r),
                V2RosterRef::Locked(m) => {
                    let mut guard = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let before = guard.revision();
                    let handled = handle(&mut guard);
                    let changed_peers = guard.revision() != before;
                    drop(guard);
                    if changed_peers {
                        note_admission_change();
                    }
                    handled
                }
            };
            match res {
                Ok(WireHandleOutcome {
                    events,
                    should_close,
                    ingested_crl,
                    post_verify_err,
                }) => {
                    self.held.received(&events);
                    if post_verify_err.is_none() {
                        self.pending_events.extend(events);
                    }
                    if let Some(IngestedCrl { crl, issuer, .. }) = ingested_crl.as_ref() {
                        self.route_ingest
                            .note_crls(vec![(issuer.clone(), crl.clone())]);
                    }
                    if let Some(ref err) = post_verify_err {
                        self.core.closed = true;
                        self.set_close_err(RuntimeError::Core(err.clone()));
                    }
                    let persist_res =
                        if let Some((store, crl)) = self.store.clone().zip(ingested_crl) {
                            self.set_pending_crl(tokio::spawn(persist_ingested_crl(store, crl)));
                            self.await_pending_crl().await
                        } else {
                            Ok(())
                        };
                    if let Err(err) = persist_res {
                        self.pending_events.clear();
                        self.core.closed = true;
                        self.session_ended();
                        self.set_close_err(clone_runtime_error(&err));
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                        self.route_ingest.run(Vec::new()).await;
                        let _ = self.take_close_err();
                        return Err(err);
                    }
                    if post_verify_err.is_none()
                        && let Err(err) = self.send_owed_pongs().await
                    {
                        self.route_ingest.run(Vec::new()).await;
                        return Err(err);
                    }
                    if let Some(err) = post_verify_err {
                        self.core.closed = true;
                        self.session_ended();
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                        // A CRL that revoked the peer or this device is persisted before the
                        // session ends.
                        self.route_ingest.run(Vec::new()).await;
                        return Err(self.take_close_err().unwrap_or_else(|| err.into()));
                    }
                    if should_close {
                        let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                    }
                    let sets = std::mem::take(&mut self.core.route_sets);
                    self.route_ingest.run(sets).await;
                }
                Err(err) => {
                    self.core.closed = true;
                    self.session_ended();
                    let rt_err = RuntimeError::from(err);
                    self.set_close_err(clone_runtime_error(&rt_err));
                    let _ = timeout(DEFAULT_WRITE_TIMEOUT, self.stream.close()).await;
                    self.route_ingest.run(Vec::new()).await;
                    let _ = self.take_close_err();
                    return Err(rt_err);
                }
            }
        }
    }

    /// Converts this established [`V2SessionDriver`] into a full-duplex [`ConcurrentV2Session`].
    #[must_use]
    pub fn into_concurrent(self) -> ConcurrentV2Session {
        let route = AtomicU8::new(self.route().to_packed());
        let peer_device_id = self.core.peer_device_id().to_owned();
        let negotiated_upgrade_caps = self.core.negotiated_upgrade_caps.clone();
        let peer_upgrade_caps = self.core.peer_upgrade_caps.clone();
        let share = if self.core.role.is_share_session() {
            Some(Box::new(ConcurrentShareMeta {
                sid: self.core.role.matched_share_sid().map(str::to_owned),
                expires_at: self.core.role.share_expires_at(),
                _guest_permit: self.guest_permit,
            }))
        } else {
            None
        };
        let (reader, writer) = self.stream.into_split();
        let write_limit = self.write_timeout.unwrap_or(DEFAULT_SESSION_WRITE_TIMEOUT);
        ConcurrentV2Session {
            shared: Arc::new(Shared::new(SplitFrom {
                core: self.core,
                framing: self.frame_reader,
                writer,
                pending_events: self.pending_events,
                write_limit,
                drain_until: self.drain_until,
                started_at: self.started_at,
                held: self.held,
                peer: self.peer,
                stream_permit: self.stream_permit,
            })),
            reader: Arc::new(AsyncMutex::new(ReadHalf::new(
                reader,
                vec![0u8; MAX_OUTER_FRAME_LEN],
            ))),
            route,
            peer_device_id,
            peer_groups: self.peer_groups,
            exported_secrets: self.exported_secrets,
            matched_via_group_v2: self.matched_via_group_v2,
            matched_group_v2_index: self.matched_group_v2_index,
            share,
            jitter: self.jitter,
            store: self.store,
            _half_open: self._half_open,
            route_ingest: self.route_ingest,
            activity: self.activity,
            negotiated_upgrade_caps,
            peer_upgrade_caps,
            #[cfg(feature = "webrtc")]
            webrtc_upgrade_handle: Mutex::new(self.webrtc_upgrade_handle),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Routes every `0x0C` route set this initiator session receives to
    /// [`crate::announce::ingest_route_sets`] for its peer under `policy`. Sets arrive only when
    /// the session sent `SessionHello.route_seq`; they never reach the event stream.
    ///
    /// The session also keeps the grants its host delivers in `access`
    /// ([`Roster::held_grant`]), as one from [`Self::connect_with_policy_and_store`] does.
    pub fn set_route_ingest(&mut self, access: RosterAccess, policy: RoutePolicy) {
        let peer = self.core.peer_device_id().to_owned();
        self.held.keep_in(access.clone(), peer.clone());
        self.peer.follow(access.roster());
        self.route_ingest
            .set(RouteIngest::new(access, peer, policy));
    }

    /// The `route_seq` the client sent in `SessionHello` (responder sessions).
    #[must_use]
    pub const fn peer_route_seq(&self) -> Option<u64> {
        self.core.peer_route_seq
    }

    /// Sends one `0x0C ROUTE_SET` payload inside `0x09 PADDED` (responder, to a client that sent
    /// `route_seq`). Core errors are returned unchanged and leave the session open when they mean
    /// the frame cannot be sent (`FrameTooLarge`, `UnknownInnerFrameType`, not negotiated).
    pub async fn send_route_set(&mut self, payload: &[u8]) -> Result<(), RuntimeError> {
        self.ready_to_seal().await?;
        let now_ms = self.elapsed_ms();
        let (writes, rekeyed) = self
            .core
            .seal_route_set(payload, now_ms)
            .map_err(|err| self.core.rt_err(err))?;
        self.write_wire_frames(&writes).await?;
        if rekeyed {
            self.pending_events.push_back(SessionEvent::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }
        Ok(())
    }
}

enum V2AcceptBackend<'a> {
    InMemory(V2RosterRef<'a>),
    DiskStore {
        store: &'a StateStore,
        store_lock: &'a AsyncMutex<()>,
    },
}

/// Full-duplex concurrent driver for one established Wire v2 (`0x02`) [`SealedSession`].
///
/// Reading and writing are independent: `next_event_*` waits for no write, and a caller can drop
/// it at any time without losing an event. Tasks of the session answer PINGs and WebRTC offers,
/// store revocation lists and close the transport. Dropping a `send_*` call that has started to
/// write ends the session, and dropping the session ends a blocked write.
///
/// Locks follow a strict total order: `reader` -> `writer` -> `core` -> `roster` ->
/// `pending_events`. Neither `core`, `roster`, nor `pending_events` is held across `.await`.
/// The client route ingest is never taken while `core` or `roster` is held (see
/// `driver::IngestSlot`).
struct ConcurrentShareMeta {
    sid: Option<String>,
    expires_at: Option<u64>,
    _guest_permit: Option<Box<ShareGuestPermit>>,
}

pub struct ConcurrentV2Session {
    pub(crate) shared: Arc<Shared<V2TransportCore>>,
    pub(crate) reader: Arc<AsyncMutex<ReadHalf>>,
    route: AtomicU8,
    peer_device_id: String,
    peer_groups: Option<Vec<GroupSeq>>,
    exported_secrets: Option<Box<V2PeerSecrets>>,
    matched_via_group_v2: bool,
    matched_group_v2_index: Option<usize>,
    share: Option<Box<ConcurrentShareMeta>>,
    jitter: ScheduleJitterPolicy,
    store: Option<StateStore>,
    _half_open: Option<HalfOpenGuard>,
    route_ingest: IngestSlot,
    activity: IdleActivity,
    negotiated_upgrade_caps: Vec<String>,
    peer_upgrade_caps: Vec<String>,
    #[cfg(feature = "webrtc")]
    webrtc_upgrade_handle: Mutex<Option<WebRtcUpgradeHandle>>,
}

impl ConcurrentV2Session {
    /// Whether every DATA payload of this session is a frame of a byte stream (`stream/v1`).
    /// Application messages are then refused with [`StreamError::StreamSession`].
    #[must_use]
    pub fn is_stream(&self) -> bool {
        self.shared.is_stream()
    }

    /// Opens the byte stream of a session that negotiated `stream/v1`, once. Both sides call
    /// this, and it returns when both have.
    ///
    /// `roster` is the roster of this endpoint: a peer that is revoked in it loses the stream at
    /// once, and one that another process revokes in its store within about 2 s. The options of
    /// `cfg`, its capability included, are checked before anything changes; the capability is
    /// checked again every second.
    ///
    /// From then on the stream reads the session, and `next_event_*` returns what is not data:
    /// grants, revocation lists and, when the session closes, one [`SessionEvent::Closed`]. A
    /// `next_event_*` that waits already goes on. Nobody has to call it. The stream keeps the
    /// session open, and when the stream ends the session ends.
    ///
    /// Fails with [`StreamError::NotNegotiated`] on a message session, with
    /// [`StreamError::AlreadyOpen`] while the session has a stream, with
    /// [`StreamError::OpenTimeout`] when the peer does not open its side, and with the cause of a
    /// session that is over, or [`StreamError::Closed`] when its stream was opened before.
    pub async fn open_stream(
        self: &Arc<Self>,
        roster: RosterAccess,
        cfg: SessionStreamConfig,
    ) -> Result<SessionStream, RuntimeError> {
        let from = Opener {
            shared: Arc::clone(&self.shared),
            reader: Arc::clone(&self.reader),
            activity: self.activity.clone(),
            ingest: self.route_ingest.clone(),
            store: self.store.clone(),
            peer_id: self.peer_device_id.clone(),
            jitter: Some(self.jitter),
            base: ByteStreamConfig::for_padding(&self.padding_policy()),
            session: Arc::clone(self) as Arc<dyn Send + Sync>,
        };
        session_stream::open(from, roster, cfg).await
    }

    /// Sets the limit of one write from now on, clamped to 1..=120 s (default 30 s).
    pub fn set_write_timeout(&self, limit: Duration) {
        self.set_write_timeout_exact(clamp_session_write_timeout(limit));
    }

    #[cfg(test)]
    pub(crate) fn write_limit(&self) -> Duration {
        self.shared.write_limit()
    }

    /// [`Self::set_write_timeout`] without the bounds, for a group pool's own limit.
    pub(crate) fn set_write_timeout_exact(&self, limit: Duration) {
        self.shared.set_write_limit(limit);
    }

    /// Signals any parked `next_event_*` callers to exit immediately with `Ok(None)` and aborts
    /// a blocked write, which closes the session.
    ///
    /// Messages that the app has not read when it closes the session are dropped without a notice.
    ///
    /// An open byte stream ends as [`SessionStream::abort`] ends it, so the peer is told. An
    /// `open_stream` that still runs fails with [`StreamError::Closed`] and tells the peer too.
    /// Nothing else is sent any more: a grant that still waits for a write fails, and `send_close`
    /// waits for that end in place of sending its own.
    pub fn shutdown(&self) {
        crate::session_stream::shut_down(&self.shared);
    }

    /// Evaluates default-deny capability authorization without waiting on session I/O.
    ///
    /// Do not hold the lock of a roster that this session shares: the session locks itself first
    /// and the roster second, so the other order can deadlock with it. Use
    /// [`Self::authorize_locked`] or [`Self::authorize_path_locked`] for such a roster.
    pub fn authorize(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let core = self
            .shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        core.authorize_inner(requested_cap, None, now_unix, roster)
    }

    /// Evaluates default-deny capability authorization against a shared roster lock while
    /// maintaining `core -> roster` lock order.
    pub fn authorize_locked(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let core = self
            .shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let roster_guard = roster
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        core.authorize_inner(requested_cap, None, now_unix, &roster_guard)
    }

    /// [`Self::authorize_locked`] for `action` on `path`, canonicalized first. Names with
    /// spaces or non-ASCII characters are refused unless percent-encoded.
    pub fn authorize_path_locked(
        &self,
        action: &str,
        path: &str,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let core = self
            .shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let roster_guard = roster
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        core.authorize_inner(action, Some(path), now_unix, &roster_guard)
    }

    /// Returns the authenticated peer device ID.
    #[must_use]
    pub fn peer_device_id(&self) -> &str {
        &self.peer_device_id
    }

    /// Returns the provider ID backing the active stream.
    #[must_use]
    pub fn provider_id(&self) -> ProviderId {
        self.route().provider
    }

    /// Returns the privacy-preserving route descriptor for this session.
    #[must_use]
    pub fn route(&self) -> SessionRoute {
        SessionRoute::from_packed(self.route.load(Ordering::Acquire))
    }

    /// Atomically updates the live route descriptor and wakes event pollers with
    /// [`SessionEvent::RouteChanged`] when the route changed.
    #[doc(hidden)]
    pub fn apply_route_cutover(&self, route: SessionRoute) {
        if self.shared.is_ending() {
            return;
        }
        let packed = route.to_packed();
        if self.route.swap(packed, Ordering::AcqRel) != packed {
            self.shared.push_route_changed(route);
        }
    }

    /// Returns the active [`PaddingPolicy`] governing this session.
    #[must_use]
    pub fn padding_policy(&self) -> PaddingPolicy {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sealed
            .padding()
            .clone()
    }

    /// Returns the path-upgrade capabilities negotiated with the peer.
    #[must_use]
    pub fn negotiated_upgrade_caps(&self) -> &[String] {
        &self.negotiated_upgrade_caps
    }

    /// Returns the raw path-upgrade capabilities advertised by the peer in hello.
    #[must_use]
    pub fn peer_upgrade_caps(&self) -> &[String] {
        &self.peer_upgrade_caps
    }

    /// Sets or clears the host-side [`WebRtcUpgradeHandle`] on an established [`ConcurrentV2Session`].
    #[cfg(feature = "webrtc")]
    pub fn set_webrtc_upgrade_handle(&self, handle: Option<WebRtcUpgradeHandle>) {
        let handle = if self.is_share_session() {
            None
        } else {
            handle
        };
        *self
            .webrtc_upgrade_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handle;
    }

    /// Sends one encrypted `0x0D PATH_UPGRADE` frame concurrently with inbound polling.
    pub async fn send_path_upgrade(&self, msg: &PathUpgradeMsg) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| core.seal_path_upgrade(msg, now_ms))
            .await
    }

    /// Returns the exported v2 `(reconnect_secret, mailbox_secret)` derived at establish.
    #[must_use]
    pub const fn exported_v2_secrets(&self) -> Option<&V2PeerSecrets> {
        match &self.exported_secrets {
            Some(boxed) => Some(boxed),
            None => None,
        }
    }

    /// Returns the group gossip summary the initiator advertised in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups(&self) -> Option<&[GroupSeq]> {
        self.peer_groups.as_deref()
    }

    /// Binds the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .group_v2
            .set_group_session_binding(group_id, local_mode, peer_mode);
    }

    /// Returns the `group_v2` flag advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_group_v2(&self) -> Option<bool> {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_group_v2
    }

    /// Returns the `groups_v2` entry advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups_v2(&self) -> Option<Vec<GroupSeqV2>> {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_groups_v2
            .clone()
    }

    /// Returns the `quorum_grant` presented by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_quorum_grant(&self) -> Option<QuorumGrant> {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_quorum_grant
            .as_deref()
            .cloned()
    }

    /// Reports whether the accepted `msg1` matched a group-v2 candidate secret.
    #[must_use]
    pub const fn matched_via_group_v2(&self) -> bool {
        self.matched_via_group_v2
    }

    /// Returns the matched group-v2 candidate index, if `msg1` matched one.
    #[must_use]
    pub const fn matched_group_v2_index(&self) -> Option<usize> {
        self.matched_group_v2_index
    }

    /// Reports whether this session was established via a revocable share link (`ADR-0008`).
    #[must_use]
    pub const fn is_share_session(&self) -> bool {
        self.share.is_some()
    }

    /// Returns the share identifier (`shr_...`) for a share session, if any.
    #[must_use]
    pub fn matched_share_sid(&self) -> Option<&str> {
        self.share.as_deref().and_then(|meta| meta.sid.as_deref())
    }

    /// Returns the effective expiry Unix timestamp for a bounded share session, if any.
    #[must_use]
    pub const fn share_expires_at(&self) -> Option<u64> {
        match &self.share {
            Some(meta) => meta.expires_at,
            None => None,
        }
    }

    /// Sends a `0x0E GROUP_BUNDLE` inside `0x09 PADDED` after evaluating `authority` under writer lock.
    pub async fn send_group_bundle_authorized(
        &self,
        kind: GroupBundleKind,
        payload: &[u8],
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.run_authorized_write_op(authority, |core, now_ms| {
            core.seal_group_bundle(kind, payload, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends a `0x0F GROUP_EDGE_BOOTSTRAP` inside `0x09 PADDED` after evaluating `authority` under writer lock.
    pub async fn send_group_edge_bootstrap_authorized(
        &self,
        frame: &GroupEdgeBootstrapFrame,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.run_authorized_write_op(authority, |core, now_ms| {
            core.seal_group_edge_bootstrap(frame, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends a smallest-bucket `0x08 PADDING` commit frame to release a responder's bootstrap hold.
    pub async fn send_commit_cover(&self) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| core.seal_commit_cover(now_ms))
            .await
    }

    /// Checks for expired incomplete `0x0E GROUP_BUNDLE` reassembly state.
    pub async fn tick_group_v2(&self) -> Result<(), RuntimeError> {
        let res = {
            let now_ms = self.shared.elapsed_ms();
            let mut core = self
                .shared
                .core
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            core.tick_group_v2(now_ms)
        };
        if let Err(err) = res {
            self.shared.end_transport().await;
            return Err(err.into());
        }
        Ok(())
    }

    /// Samples the next CSPRNG-jittered keepalive delay from [`ScheduleJitterPolicy`].
    pub fn next_keepalive_delay(&self) -> Result<Duration, RuntimeError> {
        let ms = self.jitter.next_ping_delay_ms()?;
        Ok(Duration::from_millis(ms))
    }

    /// Sets an opt-in application-data idle timeout for this session. Keepalives (`Ping`/`Pong`,
    /// padding, rekey) do not extend the deadline.
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.activity = IdleActivity::new(timeout);
        self
    }

    /// Sends encrypted, bucket-padded `0x0A GROUP_MANIFEST` concurrently with inbound polling.
    pub async fn send_group_manifest(&self, manifest: &GroupManifest) -> Result<(), RuntimeError> {
        let json = manifest.to_wire_bytes()?;
        self.run_write_op(|core, now_ms| {
            core.seal_frame(InnerFrameType::GroupManifest, &json, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x0B GROUP_RENDEZVOUS` carrying `secrets` for `group_id`.
    pub async fn send_group_rendezvous(
        &self,
        secrets: &V2GroupSecrets,
        group_id: &str,
    ) -> Result<(), RuntimeError> {
        let frame = secrets.to_rendezvous_frame(group_id)?;
        self.run_write_op(|core, now_ms| {
            core.seal_frame(InnerFrameType::GroupRendezvous, &frame[..], now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x01 DATA` concurrently with inbound polling.
    pub async fn send_data(&self, payload: &[u8]) -> Result<(), RuntimeError> {
        self.shared.check_messages()?;
        self.run_write_op(|core, now_ms| core.seal_frame(InnerFrameType::Data, payload, now_ms))
            .await?;
        self.activity.touch();
        Ok(())
    }

    /// Like [`Self::send_data`], but evaluates `authority` while holding the writer lock and
    /// before sealing; an `Err` aborts the write and leaves the session untouched.
    pub async fn send_data_authorized(
        &self,
        payload: &[u8],
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.shared.check_messages()?;
        self.run_authorized_write_op(authority, |core, now_ms| {
            core.seal_frame(InnerFrameType::Data, payload, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Like [`Self::send_group_manifest`], with `authority` evaluated as in
    /// [`Self::send_data_authorized`].
    pub async fn send_group_manifest_authorized(
        &self,
        manifest: &GroupManifest,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let json = manifest.to_wire_bytes()?;
        self.run_authorized_write_op(authority, |core, now_ms| {
            core.seal_frame(InnerFrameType::GroupManifest, &json, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Like [`Self::send_group_rendezvous`], with `authority` evaluated as in
    /// [`Self::send_data_authorized`].
    pub async fn send_group_rendezvous_authorized(
        &self,
        secrets: &V2GroupSecrets,
        group_id: &str,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let frame = secrets.to_rendezvous_frame(group_id)?;
        self.run_authorized_write_op(authority, |core, now_ms| {
            core.seal_frame(InnerFrameType::GroupRendezvous, &frame[..], now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Mints a grant of `caps` for `ttl_secs` seconds for the peer of this accepted session and
    /// delivers it: [`Self::authorize`] allows it when this returns, and the client gets
    /// [`SessionEvent::GrantUpdated`] and may present it on later connects. The peer must be
    /// admitted by the latest stored roster of `access`, and again when the grant is installed.
    ///
    /// The new grant replaces the session's grant as a whole. **Replacing is not revoking:** a
    /// client can present the earlier one again until it expires or its nonce is revoked.
    ///
    /// It can wait for the write limit of the session (30 s by default). On an error after the
    /// mint, and when this future is dropped, the grant may be minted and saved without being
    /// delivered. A write that has started then ends the session. Until it has ended the session
    /// has the grant it had before; then it allows nothing.
    ///
    /// Fails before anything is minted with [`CoreError::NotReady`] on a dialed session, with
    /// [`RuntimeError::Closed`] on a closed one, with [`CoreError::PeerNotFound`] for a peer that
    /// is known only as a host under a custom host id, and with [`CoreError::FrameTooLarge`] for
    /// a grant past [`tendril_core::grants::MAX_DELIVERED_GRANT_LEN`].
    pub async fn grant(
        &self,
        access: &RosterAccess,
        identity: &EndpointIdentity,
        caps: Vec<String>,
        ttl_secs: u64,
    ) -> Result<Grant, RuntimeError> {
        let grant = self.shared.grant(access, identity, caps, ttl_secs).await?;
        self.activity.touch();
        Ok(grant)
    }

    /// Delivers a grant that is already minted, with the limits of [`Self::grant`]. It must verify
    /// for this peer now, and `roster` must admit the peer.
    pub async fn deliver_grant(
        &self,
        grant: &Grant,
        roster: &Mutex<Roster>,
    ) -> Result<(), RuntimeError> {
        self.shared.deliver_grant(grant, roster).await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x02 GRANT`. It does not become this session's own grant:
    /// a host uses [`Self::grant`] or [`Self::deliver_grant`].
    pub async fn send_grant(&self, grant: &Grant) -> Result<(), RuntimeError> {
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        self.run_write_op(|core, now_ms| core.seal_frame(InnerFrameType::Grant, &json, now_ms))
            .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends encrypted, bucket-padded `0x03 REVOCATION`.
    pub async fn send_revocation(&self, crl: &RevocationList) -> Result<(), RuntimeError> {
        let json = Zeroizing::new(
            serde_json::to_vec(crl).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        self.run_write_op(|core, now_ms| {
            core.seal_frame(InnerFrameType::Revocation, &json, now_ms)
        })
        .await?;
        self.activity.touch();
        Ok(())
    }

    /// Sends encrypted `0x04 REKEY` and rotates outgoing cipher keys.
    pub async fn send_rekey(&self) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| Ok((vec![core.seal_rekey(now_ms)?], true)))
            .await
    }

    /// Sends encrypted, bucket-padded `0x05 PING`.
    pub async fn send_ping(&self, cookie: u64) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| {
            core.seal_frame(InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
        })
        .await
    }

    /// Sends a pure `0x08 PADDING` cover frame sized to `bucket`.
    pub async fn send_dummy_cover(&self, bucket: usize) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| core.seal_dummy_cover(bucket, now_ms))
            .await
    }

    /// Sends encrypted `0x07 CLOSE` and shuts down the transport writer.
    ///
    /// Messages that have already arrived remain for later polls; messages still in the
    /// transport are dropped without a notice.
    ///
    /// Returns within about 4 s. A send that is still blocked after 1 s is aborted; when nobody
    /// polls or drops its future, this returns after about 2 s and the transport stays open until
    /// somebody does.
    ///
    /// A client that still has to store a grant of its host waits for that, at most 2 s more. The
    /// write goes on without this call.
    pub async fn send_close(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        self.shared.close_and_store(code, reason).await
    }

    /// [`Self::send_close`] for a group pool, which shuts a link down to stop its readers and
    /// then still tells the peer. Fails when another CLOSE ended the session.
    pub(crate) async fn send_farewell(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        self.shared.send_close(code, reason, true).await
    }

    /// Checks the peer and the grant against a shared roster, locked only for the check, and
    /// starts a due rekey. Never waits for a write. A revoked peer closes the session even while
    /// a write is blocked. A grant that no longer verifies is dropped with
    /// [`SessionEvent::GrantRejected`].
    pub async fn tick_locked(
        &self,
        now_unix: u64,
        roster: &Mutex<Roster>,
    ) -> Result<(), RuntimeError> {
        self.shared.tick(now_unix, RosterView::Locked(roster)).await
    }

    /// Waits for the next semantic event using wall-clock time on frame arrival.
    pub async fn next_event_locked_now(
        &self,
        roster: &Mutex<Roster>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        self.next_event_with_clock(roster, current_unix_secs).await
    }

    /// Waits for the next semantic event using an explicit clock callback on frame arrival.
    pub async fn next_event_with_clock(
        &self,
        roster: &Mutex<Roster>,
        now_fn: impl FnMut() -> u64,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let ctx = PollContext {
            activity: &self.activity,
            ingest: &self.route_ingest,
            store: self.store.as_ref(),
            #[cfg(feature = "webrtc")]
            webrtc: &self.webrtc_upgrade_handle,
        };
        if self.is_stream() {
            return session_stream::next_event(&self.shared, &self.reader, &ctx, roster, now_fn)
                .await;
        }
        let mut read = self.reader.lock().await;
        self.shared
            .next_event(&mut read, &ctx, roster, now_fn)
            .await
    }

    pub(crate) async fn next_event_saving_data(
        &self,
        roster: &Mutex<Roster>,
        in_work: &Mutex<Option<Vec<u8>>>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        let ctx = PollContext {
            activity: &self.activity,
            ingest: &self.route_ingest,
            store: self.store.as_ref(),
            #[cfg(feature = "webrtc")]
            webrtc: &self.webrtc_upgrade_handle,
        };
        let mut read = self.reader.lock().await;
        self.shared
            .next_event_saving_data(&mut read, &ctx, roster, current_unix_secs, in_work)
            .await
    }

    async fn run_write_op<F>(&self, op: F) -> Result<(), RuntimeError>
    where
        F: FnOnce(&mut V2TransportCore, u64) -> Result<(Vec<Vec<u8>>, bool), CoreError>,
    {
        self.run_authorized_write_op(|| Ok(()), op).await
    }

    async fn run_authorized_write_op<A, F>(&self, authority: A, op: F) -> Result<(), RuntimeError>
    where
        A: FnOnce() -> Result<(), RuntimeError>,
        F: FnOnce(&mut V2TransportCore, u64) -> Result<(Vec<Vec<u8>>, bool), CoreError>,
    {
        self.shared
            .write(authority, |core, now_ms| op(core, now_ms).map(into_batch))
            .await
    }

    /// The `route_seq` the client sent in `SessionHello` (responder sessions).
    #[must_use]
    pub fn peer_route_seq(&self) -> Option<u64> {
        self.shared
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_route_seq
    }

    /// Names the roster that decides whether a send still goes out, for a session this side
    /// accepted: pass the one the session is polled with. Once it no longer admits the peer, the
    /// next `send_*` call fails and the peer gets its CLOSE, also when nothing polls the session.
    ///
    /// The last call wins. A session from a policy connect follows the roster of its handle already;
    /// call this when the application changes another copy.
    pub fn follow_roster(&self, access: &RosterAccess) {
        self.shared.peer.follow(access.roster());
    }

    /// Routes received `0x0C` route sets to the client ingest; see
    /// [`V2SessionDriver::set_route_ingest`].
    pub fn set_route_ingest(&self, access: RosterAccess, policy: RoutePolicy) {
        let peer = self.peer_device_id.clone();
        self.shared.held.keep_in(access.clone(), peer.clone());
        self.shared.peer.follow(access.roster());
        self.route_ingest
            .set(RouteIngest::new(access, peer, policy));
    }
}

/// Ends the session's tasks. The transport closes once a running close job is done.
impl Drop for ConcurrentV2Session {
    fn drop(&mut self) {
        self.shared.stop(Stop::Shutdown);
    }
}

/// Optional opaque push wake-hint parameters used before/around `/v2/relay` dialing.
#[derive(Clone)]
pub struct WakeDialOptions {
    pub provider: Arc<dyn WakeProvider>,
    pub target: WakeTarget,
    pub secret: WakeSecret,
    pub retry_delay: Duration,
    pub retry_max_delay: Option<Duration>,
    pub max_attempts: usize,
    pub wake_timeout: Duration,
    pub pre_wake: bool,
}

impl WakeDialOptions {
    /// Constructs [`WakeDialOptions`] with sensible retry defaults (`100 ms` x `10` attempts).
    #[must_use]
    pub fn new(provider: Arc<dyn WakeProvider>, target: WakeTarget, secret: WakeSecret) -> Self {
        Self {
            provider,
            target,
            secret,
            retry_delay: Duration::from_millis(100),
            retry_max_delay: None,
            max_attempts: 10,
            wake_timeout: DEFAULT_WAKE_TIMEOUT,
            pre_wake: false,
        }
    }

    /// Sends the best-effort epoch-blinded wake hint proactively before the initial dial attempt.
    #[must_use]
    pub fn with_pre_wake(mut self, pre_wake: bool) -> Self {
        self.pre_wake = pre_wake;
        self
    }

    /// Sets the delay between dial retries after dispatching a wake hint (or initial delay when
    /// [`Self::with_retry_max_delay`] is set).
    #[must_use]
    pub fn with_retry_delay(mut self, retry_delay: Duration) -> Self {
        self.retry_delay = retry_delay;
        self
    }

    /// Sets an upper cap for exponential retry backoff (`retry_delay * 2^(attempt-1)` clamped
    /// to `retry_max_delay`).
    #[must_use]
    pub fn with_retry_max_delay(mut self, retry_max_delay: Duration) -> Self {
        self.retry_max_delay = Some(retry_max_delay);
        self
    }

    /// Sets the maximum number of dial retries after a wake hint.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = max_attempts.max(1);
        self
    }

    /// Sets the maximum time to wait for the best-effort [`WakeProvider`] hook before retrying.
    #[must_use]
    pub fn with_wake_timeout(mut self, wake_timeout: Duration) -> Self {
        self.wake_timeout = wake_timeout;
        self
    }
}

/// Dials `endpoint` via `dialer`, dispatching a best-effort epoch-blinded [`WakeTag`](crate::wake::WakeTag)
/// via [`WakeProvider::notify_best_effort`] proactively (`pre_wake = true`) or when an initial dial
/// misses (`"offline"`), then retrying until the sleeping peer registers or `max_attempts` exhausts.
pub async fn wake_and_dial_v2(
    dialer: &dyn PathDialer,
    endpoint: &str,
    wake: &WakeDialOptions,
    now_unix: u64,
) -> Result<(Box<dyn PathStream>, Option<WakeOutcome>), RuntimeError> {
    crate::wake_retry::connect_with_wake_at(wake, || now_unix, |_| true, || dialer.dial(endpoint))
        .await
}

/// Dials `endpoint` with [`wake_and_dial_v2`] and establishes an authenticated [`V2SessionDriver`].
#[allow(clippy::too_many_arguments)]
pub async fn wake_and_connect_v2_session(
    dialer: &dyn PathDialer,
    endpoint: &str,
    wake: &WakeDialOptions,
    local_identity: &EndpointIdentity,
    target_host_id: &str,
    initial_grant: Option<Grant>,
    roster: &mut Roster,
    now_unix: u64,
) -> Result<(V2SessionDriver, Option<WakeOutcome>), RuntimeError> {
    let (stream, outcome) = wake_and_dial_v2(dialer, endpoint, wake, now_unix).await?;
    let driver = V2SessionDriver::connect(
        stream,
        local_identity,
        target_host_id,
        initial_grant,
        roster,
        now_unix,
    )
    .await?;
    Ok((driver, outcome))
}

#[cfg(test)]
mod tests {
    use tendril_core::crypto::{SigningKeypair, StaticKeypair};

    use super::*;

    #[test]
    fn active_derivation_count_drops_on_panic() {
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let res = std::panic::catch_unwind(|| {
            let _outer = ActiveCount::enter(&active, &peak);
            let _inner = ActiveCount::enter(&active, &peak);
            panic!("derivation failed");
        });
        assert!(res.is_err());
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    fn seed_store() -> (tempfile::TempDir, StateStore, Roster) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open_or_create(dir.path()).expect("store");
        store
            .update_roster(|rst| {
                rst.insert_pinned_host(
                    "host".to_owned(),
                    "Host".to_owned(),
                    *StaticKeypair::from_scalar([0x31; 32]).public_bytes(),
                    Some(SigningKeypair::from_seed([0x32; 32]).public_key().clone()),
                    0,
                    vec![],
                )?;
                Ok(())
            })
            .expect("seed");
        let loaded = store.load_roster().expect("load");
        (dir, store, loaded)
    }

    #[tokio::test]
    async fn connect_fork_error_persists_revocation_before_returning() {
        let (_dir, store, mut working) = seed_store();
        working.revoke_peer("host").expect("revoke");
        let lock = AsyncMutex::new(());
        let fork = RuntimeError::Core(CoreError::RotationForkDetected { seq: 1 });
        persist_failed_connect_revocation(&store, &lock, "host", &fork, false, &working).await;
        assert_eq!(
            store.load_roster().unwrap().get("host").unwrap().state,
            PeerState::Revoked
        );
    }

    #[tokio::test]
    async fn already_revoked_peer_does_not_rewrite_the_roster() {
        let (_dir, store, mut working) = seed_store();
        working.revoke_peer("host").expect("revoke");
        let lock = AsyncMutex::new(());
        let err = RuntimeError::Core(CoreError::PeerRevoked("host".to_owned()));
        persist_failed_connect_revocation(&store, &lock, "host", &err, true, &working).await;
        assert_eq!(
            store.load_roster().unwrap().get("host").unwrap().state,
            PeerState::Active,
            "a rejected reconnect to a known-revoked peer must not touch the on-disk roster"
        );
        let io = RuntimeError::Closed;
        let active = store.load_roster().unwrap();
        persist_failed_connect_revocation(&store, &lock, "host", &io, false, &active).await;
        assert_eq!(
            store.load_roster().unwrap().get("host").unwrap().state,
            PeerState::Active
        );
    }

    #[tokio::test]
    async fn closed_driver_with_refused_and_close_err_returns_eof_after_one_error() {
        use crate::provider::{PathDialer, PathListener};
        use crate::providers::direct::{DirectDialer, DirectListener};
        use tendril_core::roster::V2PeerSecrets;

        let host_id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x42; 32]),
        )
        .with_host_id("host");
        let cli_id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x43; 32]),
            SigningKeypair::from_seed([0x44; 32]),
        );
        let secrets = V2PeerSecrets::new([0x45; 32], [0x46; 32]);
        let mut host_roster = Roster::new();
        let mut cli_roster = Roster::new();
        host_roster
            .record_pending_pair(
                *cli_id.static_key().public_bytes(),
                None,
                "Cli".to_owned(),
                "cli".to_owned(),
                "1234".to_owned(),
            )
            .unwrap();
        host_roster
            .confirm_peer(&cli_id.device_id(), Some("1234"))
            .unwrap();
        cli_roster
            .insert_pinned_host(
                host_id.host_id().to_owned(),
                "Host".to_owned(),
                *host_id.static_key().public_bytes(),
                Some(host_id.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        host_roster
            .upgrade_peer_to_v2(&cli_id.device_id(), secrets.clone())
            .unwrap();
        cli_roster
            .upgrade_peer_to_v2(host_id.host_id(), secrets)
            .unwrap();
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let stream = DirectDialer::new()
            .dial(&listener.local_endpoint())
            .await
            .unwrap();
        let host_id_task = host_id.clone();
        let host_task = tokio::spawn(async move {
            let accepted = listener.accept().await.unwrap();
            let state = V2ResponderState::new();
            V2SessionDriver::accept(
                accepted,
                &host_id_task,
                &mut host_roster,
                1_700_000_000,
                &state,
                None,
            )
            .await
            .unwrap()
        });
        let mut client = V2SessionDriver::connect(
            stream,
            &cli_id,
            host_id.host_id(),
            None,
            &mut cli_roster,
            1_700_000_000,
        )
        .await
        .unwrap();
        let _host = host_task.await.unwrap();

        cli_roster.revoke_peer(host_id.host_id()).unwrap();
        client
            .pending_events
            .push_back(SessionEvent::AppData(b"queued".to_vec()));
        client.core.closed = true;
        client.set_close_err(RuntimeError::Core(CoreError::ProtocolViolation(
            "close error",
        )));

        let first = client.next_event(1_700_000_000, &mut cli_roster).await;
        assert!(
            matches!(first, Err(RuntimeError::Core(CoreError::PeerRevoked(_)))),
            "expected PeerRevoked, got {first:?}"
        );
        let second = client.next_event(1_700_000_000, &mut cli_roster).await;
        assert!(
            matches!(second, Ok(None)),
            "expected clean EOF after single error, got {second:?}"
        );
    }
}

/// Responder sessions carry host route announcements, sealed inside `0x09 PADDED`. Core errors
/// pass through unchanged, so `FrameTooLarge`, `UnknownInnerFrameType` and `NotReady("peer did
/// not negotiate route sets")` leave the session open.
#[async_trait]
impl RouteSetSink for ConcurrentV2Session {
    fn peer_id(&self) -> String {
        self.peer_device_id.clone()
    }

    async fn send_route_set(&self, payload: &[u8]) -> Result<(), RuntimeError> {
        self.run_write_op(|core, now_ms| core.seal_route_set(payload, now_ms))
            .await
    }

    async fn send_route_set_authorized(
        &self,
        payload: &[u8],
        authority: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<bool, RuntimeError> {
        let mut refused = false;
        let check = || {
            refused = !authority();
            if refused {
                return Err(RuntimeError::Closed);
            }
            Ok(())
        };
        let res = self
            .run_authorized_write_op(check, |core, now_ms| core.seal_route_set(payload, now_ms))
            .await;
        if refused {
            return Ok(false);
        }
        res.map(|()| true)
    }
}

/// Route options of one Wire v2 session initiator.
#[derive(Default)]
struct V2RouteInit {
    expectation: Option<RouteExpectation>,
    route_seq: Option<u64>,
    /// Day-2 evidence sink and the CRL sequence the snapshot held.
    evidence: Option<(SharedEvidence, Option<u64>)>,
    /// The grant held from this host, for a connect without one of its own.
    held_grant: Option<Grant>,
}

/// Wire v2 pairing rung budget for `Local`, `Direct` and `Overlay` candidates (transport plus
/// `msg1`/`msg2`; the initiator Argon2id time comes on top).
pub const V2_RUNG_BUDGET_NEAR: Duration = Duration::from_millis(2_000);
/// Wire v2 pairing rung budget for `P2p`, `Relay` and `Broker` candidates.
pub const V2_RUNG_BUDGET_FAR: Duration = Duration::from_millis(4_000);

const fn v2_rung_budget(provider: ProviderId) -> Duration {
    match provider {
        ProviderId::Local | ProviderId::Direct | ProviderId::Overlay => V2_RUNG_BUDGET_NEAR,
        ProviderId::P2p | ProviderId::Relay | ProviderId::Broker => V2_RUNG_BUDGET_FAR,
    }
}

/// A rung that verified the sealed `HostHello`, `rp` and route statement.
struct V2PendingCommit {
    stream: Box<dyn PathStream>,
    machine: V2PakePairInitiator,
    sas: Option<String>,
    route_check: RouteCheck,
}

/// Runs one rung up to the deferred claim: permit, dial, derive, `msg1`, then `msg2` until the
/// machine awaits the commit.
///
/// The permit is taken before the dial, so a queued rung holds no connection. The wait for it
/// is bounded by its own budget (the rung budget again), and the rung deadline (transport plus
/// `msg1`/`msg2`) starts after it and excludes the derivation time.
#[allow(clippy::too_many_arguments)]
async fn v2_pairing_rung(
    dialer: &Arc<dyn PathDialer>,
    cand: &CandidateEndpoint,
    identity: &EndpointIdentity,
    opts: &PairPolicyOptions,
    pinned: Option<V2PinnedHost>,
    binding: PairRouteBinding,
) -> Result<V2PendingCommit, CandidateError> {
    let budget = v2_rung_budget(cand.provider);
    let permit = acquire_initiator_argon2(budget).await?;
    let machine = V2PakePairInitiator::new(
        identity,
        opts.device_name.clone(),
        opts.device_kind.clone(),
        opts.code.clone(),
        pinned,
        PakeArgon2Params::production(),
    )
    .map_err(|err| CandidateError::fatal(err.into()))?
    .with_route_binding(binding)
    .with_deferred_claim();
    let (deadline, mut stream, mut machine, init_actions, fast_open_sent) =
        if dialer.supports_fast_open() {
            let (machine, init_actions) = start_v2_pake_initiator(machine, permit).await?;
            let init_bytes = match init_actions.as_slice() {
                [V2PairAction::WriteBytes(bytes)] if !bytes.is_empty() => Some(bytes.as_slice()),
                _ => None,
            };
            let deadline = TokioInstant::now() + budget;
            let (stream, fast_open_sent) =
                match timeout_at(deadline, dialer.dial_with_init(&cand.addr, init_bytes)).await {
                    Ok(res) => res?,
                    Err(_) => {
                        return Err(RuntimeError::Timeout("v2 pairing rung dial timed out").into());
                    }
                };
            (deadline, stream, machine, init_actions, fast_open_sent)
        } else {
            let mut deadline = TokioInstant::now() + budget;
            let mut stream = match timeout_at(deadline, dialer.dial(&cand.addr)).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(RuntimeError::Timeout("v2 pairing rung dial timed out").into());
                }
            };
            let kdf_started = TokioInstant::now();
            let (machine, init_actions) = match start_v2_pake_initiator(machine, permit).await {
                Ok(started) => started,
                Err(err) => {
                    let _ = stream.close().await;
                    return Err(err.into());
                }
            };
            deadline += kdf_started.elapsed();
            (deadline, stream, machine, init_actions, false)
        };
    let mut sas = None;
    let res = async {
        if !fast_open_sent
            && let Some(outcome) = await_deadline!(
                deadline,
                stream,
                "v2 pairing rung timed out",
                dispatch_v2_pair_actions(stream.as_mut(), init_actions, &mut sas)
            )
        {
            return Err(RuntimeError::Protocol(format!(
                "v2 pairing completed before commit: {outcome:?}"
            )));
        }
        let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        while !machine.is_awaiting_commit() {
            let n = await_deadline!(
                deadline,
                stream,
                "v2 pairing rung timed out",
                stream.recv_chunk(&mut buf)
            );
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            let actions = machine.feed_bytes(&buf[..n])?;
            if let Some(outcome) = await_deadline!(
                deadline,
                stream,
                "v2 pairing rung timed out",
                dispatch_v2_pair_actions(stream.as_mut(), actions, &mut sas)
            ) {
                return Err(RuntimeError::Protocol(format!(
                    "v2 pairing completed before commit: {outcome:?}"
                )));
            }
        }
        Ok(())
    }
    .await;
    if let Err(err) = res {
        let _ = stream.close().await;
        return Err(err.into());
    }
    let route_check = match committable_route_check(machine.route_verdict()) {
        Ok(check) => check,
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    Ok(V2PendingCommit {
        stream,
        machine,
        sas,
        route_check,
    })
}

/// Wire v2 PAKE pairing over the hints of a pairing URI (or one explicit operator endpoint),
/// one rung at a time.
///
/// Every rung that receives `msg1` receives `init_mac`, an offline code-guess oracle, so rungs
/// are tried sequentially in path-planner order with a per-rung budget
/// ([`V2_RUNG_BUDGET_NEAR`], [`V2_RUNG_BUDGET_FAR`]) plus the initiator Argon2id time, each with
/// a fresh `channel_salt` and ephemeral key, every derivation under the process-wide permit
/// ([`set_initiator_argon2_permits`]). Before commit any failure advances to the next rung,
/// except an invalid route statement, which ends the attempt. The commit is irrevocable as in
/// [`crate::driver::drive_pair_initiator_with_policy`]; persistence merges the plan into the
/// latest roster with `apply_v2_pair_initiator_outcome_with_plan`.
pub async fn drive_v2_pair_initiator_with_policy(
    identity: Arc<EndpointIdentity>,
    store: &RosterAccess,
    opts: PairPolicyOptions,
) -> Result<PairPolicyResult<V2PairDriveResult>, AttemptError> {
    let plan = plan_pairing(store, &opts, DialWire::V2).await?;
    let mut opts = opts;
    plan.code.as_str().clone_into(&mut opts.code);
    let PairingPlan {
        set,
        pinned,
        floor,
        persist,
        binding,
        ..
    } = plan;
    let v2_pin = pinned
        .map(|pin| V2PinnedHost::new(pin, floor.max(tendril_core::WIRE_VERSION)))
        .transpose()?;
    let mut skipped = set.skipped.clone();
    let ordered = PathPlanner::new(opts.policy_config, set.candidates.clone())
        .candidates()
        .to_vec();
    let mut raw_failures: Vec<(CandidateEndpoint, RuntimeError)> = Vec::new();
    let mut won = None;
    for cand in ordered {
        let Some(dialer) = set.dialer_for(cand.provider) else {
            raw_failures.push((cand, RuntimeError::Protocol("missing dialer".to_owned())));
            continue;
        };
        match v2_pairing_rung(
            &dialer,
            &cand,
            &identity,
            &opts,
            v2_pin.clone(),
            binding.clone(),
        )
        .await
        {
            Ok(pending) => {
                won = Some((cand, pending));
                break;
            }
            Err(CandidateError { error, fatal: true }) => {
                let failures = collect_failures(raw_failures, &mut skipped);
                return Err(AttemptError {
                    error,
                    committed: false,
                    skipped,
                    failures,
                });
            }
            Err(CandidateError { error, .. }) => raw_failures.push((cand, error)),
        }
    }
    let failures = collect_failures(raw_failures, &mut skipped);
    let Some((route, pending)) = won else {
        return Err(exhausted(failures, skipped));
    };
    let V2PendingCommit {
        mut stream,
        mut machine,
        mut sas,
        route_check,
    } = pending;
    let claim = match machine.commit_claim() {
        Ok(actions) => actions,
        Err(err) => {
            let _ = stream.close().await;
            return Err(AttemptError {
                error: err.into(),
                committed: false,
                skipped,
                failures,
            });
        }
    };
    // Irrevocable from here: the claim write may deliver any prefix of `msg3`.
    let deadline = TokioInstant::now() + opts.handshake_timeout;
    let committed = async {
        if let Some(outcome) = await_deadline!(
            deadline,
            stream,
            "pre-auth v2 pairing handshake timed out",
            dispatch_v2_pair_actions(stream.as_mut(), claim, &mut sas)
        ) {
            return Ok(outcome);
        }
        let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        loop {
            let n = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 pairing handshake timed out",
                stream.recv_chunk(&mut buf)
            );
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            let actions = machine.feed_bytes(&buf[..n])?;
            if let Some(outcome) = await_deadline!(
                deadline,
                stream,
                "pre-auth v2 pairing handshake timed out",
                dispatch_v2_pair_actions(stream.as_mut(), actions, &mut sas)
            ) {
                return Ok(outcome);
            }
        }
    }
    .await;
    close_briefly(stream.as_mut()).await;
    let outcome = match committed {
        Ok(outcome) => outcome,
        Err(err) => return Err(committed_error(err, skipped, failures)),
    };
    let (plan, winner_source) =
        pairing_persist_plan(&route_check, &opts.code, &set, &route, &persist);
    let mut routes_persisted = Vec::new();
    let mut routes_reason = plan.reason;
    if let V2PairOutcome::InitiatorPending { host_id, .. } = &outcome {
        let name = opts
            .host_name
            .clone()
            .or_else(|| opts.uri.as_ref().map(|u| u.host_name.clone()))
            .unwrap_or_else(|| host_id.clone());
        match store.update(|roster| {
            roster
                .apply_v2_pair_initiator_outcome_with_plan(&outcome, name, &plan)
                .map_err(Into::into)
        }) {
            Ok((_, merge)) => {
                routes_persisted = merge.persisted;
                routes_reason = merge.reason;
            }
            Err(err) => return Err(committed_error(err, skipped, failures)),
        }
    }
    Ok(PairPolicyResult {
        drive: V2PairDriveResult { outcome, sas },
        route,
        winner_source,
        committed: true,
        route_check,
        routes_persisted,
        routes_reason,
        skipped,
    })
}

fn exhausted(failures: Vec<CandidateFailure>, skipped: Vec<SkippedHint>) -> AttemptError {
    connect_exhausted(failures, skipped, true)
}

impl V2SessionDriver {
    /// The endpoint-free Day-2 connect, Wire v2.
    ///
    /// As [`crate::driver::SessionDriver::connect_with_policy_and_store`], with the stored
    /// `/v2/relay` gate: a `/v2/relay` route is a candidate only for this entry's `operator` or
    /// `signed` routes while the entry is `Active`, not CRL-revoked and holds `v2_secrets`. The
    /// winner's Wire v2 floor and retained secrets are persisted with the final check.
    pub async fn connect_with_policy_and_store(
        identity: Arc<EndpointIdentity>,
        target: &str,
        store: &RosterAccess,
        opts: ConnectOpts,
    ) -> Result<ConnectResult<Self>, AttemptError> {
        let plan = plan_connect(store, target, &opts, DialWire::V2).await?;
        let ConnectPlan {
            set,
            roster,
            snapshot,
            expectation,
            route_seq,
            crl_seq,
        } = plan;
        let mut skipped = set.skipped.clone();
        let evidence = SharedEvidence::default();
        let offer = Offer::choose(&opts, &roster, target, &identity);
        let wants_stream = opts.stream;
        let roster = Arc::new(roster);
        let target_owned = target.to_owned();
        let ev = Arc::clone(&evidence);
        let race = race_candidates(
            &set.dialers,
            opts.effective_policy_config(),
            set.candidates.clone(),
            move |cand, dialer| {
                let identity = Arc::clone(&identity);
                let mut roster = (*roster).clone();
                let (target, offer, expectation) =
                    (target_owned.clone(), offer.clone(), expectation.clone());
                let ev = Arc::clone(&ev);
                async move {
                    let res = async {
                        let secret = extract_v2_reconnect_secret(&roster, &target)?;
                        let (given, held) = offer.split();
                        let driver = Self::connect_with_source(
                            StreamSource::Dial {
                                dialer: &*dialer,
                                addr: &cand.addr,
                            },
                            &identity,
                            &target,
                            secret,
                            given,
                            crl_seq,
                            PaddingPolicy::v2_default(),
                            V2RosterRef::Direct(&mut roster),
                            current_unix_secs(),
                            Vec::new(),
                            V2RouteInit {
                                expectation,
                                route_seq,
                                evidence: Some((Arc::clone(&ev), crl_seq)),
                                held_grant: held,
                            },
                            stream_caps(wants_stream),
                            None,
                        )
                        .await?;
                        Ok::<_, RuntimeError>(driver)
                    }
                    .await;
                    res.map(|driver| (driver, roster))
                        .map_err(day2_candidate_error)
                }
            },
        )
        .await;
        let failures = collect_failures(race.failures, &mut skipped);
        let (route, (mut driver, clone)) = match race.outcome {
            Ok(won) => won,
            Err(end) => {
                if let Err(err) | Ok(Err(err)) = finalize_connect(
                    store,
                    target,
                    &snapshot,
                    &evidence,
                    None,
                    opts.policy,
                    opts.replace_routes,
                ) {
                    return Err(AttemptError {
                        error: err,
                        committed: false,
                        skipped,
                        failures,
                    });
                }
                return Err(match end {
                    RaceEnd::Fatal(err) => AttemptError {
                        error: err,
                        committed: false,
                        skipped,
                        failures,
                    },
                    _ => connect_exhausted(failures, skipped, opts.recovery_uri.is_some()),
                });
            }
        };
        let Some(signing_pub) = clone.get(target).and_then(|e| e.signing_pub.clone()) else {
            let _ = driver.stream.close().await;
            return Err(committed_error(
                CoreError::IncompletePin(target.to_owned()),
                skipped,
                failures,
            ));
        };
        let facts = WinnerFacts {
            static_pub: driver.peer_static_pub,
            signing_pub,
            applied_rotation: driver.applied_rotation.clone(),
            recovery: driver.verified_recovery.take().map(|s| *s),
            wire: WIRE_VERSION_V2,
        };
        let recovery_routes = match finalize_connect(
            store,
            target,
            &snapshot,
            &evidence,
            Some(&facts),
            opts.policy,
            opts.replace_routes,
        ) {
            Ok(Ok(recovery)) => recovery,
            Ok(Err(err)) | Err(err) => {
                driver.core.closed = true;
                let _ = driver.stream.close().await;
                return Err(committed_error(err, skipped, failures));
            }
        };
        driver.store = store.store().map(|s| (**s).clone());
        driver.jitter = opts.power_profile.v2_jitter();
        driver.activity = IdleActivity::new(opts.idle_timeout);
        driver.set_write_timeout(opts.write_timeout);
        // Route sets arrive only when `route_seq` was sent; CRLs the session accepts reach
        // `store` either way.
        driver.set_route_ingest(store.clone(), opts.policy);
        Ok(ConnectResult {
            route,
            session: driver,
            skipped,
            failures,
            recovery_routes,
        })
    }
}
