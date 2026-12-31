//! Lazy pairwise session pool and admission engine for Tendril multi-root quorum groups v2.
//!
//! Lock order: `LinkV2::bundle_tx` -> driver writer lock -> `InnerV2::state` -> `edge_cache`.
//! Store file locks (`.roster.lock` and `.groups.lock`) are never nested: roster reads always
//! complete before locking `InnerV2::state` or invoking `StateStore::update_group_book`.
//!
//! A pool whose stored manifest has expired is lapsed: it dials roots and mesh members on
//! catch-up links that only take in a newer manifest, epoch batches, and revocation lists.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use subtle::ConstantTimeEq;
use tendril_core::PREAMBLE_LEN;
use tendril_core::crypto::{HybridSigningPublicKey, b64url_decode_array, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::{AuditEvent, Capability};
use tendril_core::group::{GroupBook, derive_group_mailbox_secret, derive_pair_bootstrap};
use tendril_core::group_v2::{
    BUNDLE_REASSEMBLY_TIMEOUT_SECS, EpochBatch, EpochBatchOutcome, GrantIngestOutcome,
    GrantReplacementAction, GroupBundleArtifact, GroupBundleKind, GroupEdgeBootstrapFrame,
    GroupManifestV2, GroupMemberMode, GroupSeqV2, GroupSyncSummary, GroupV2IngestOutcome,
    MAX_PENDING_CATCHUPS, QuorumGrant, QuorumGrantVerifierRole, QuorumRevocationList,
    VerifiedMemberPinV2, VerifiedQuorumCrl, VerifiedQuorumGrant, check_quorum_grant_replacement,
    derive_edge_bootstrap, derive_group_edge_mailbox_secret, reverify_quorum_grant_live,
    verify_quorum_grant,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::CandidateEndpoint;
use tendril_core::roster::{PeerState, Roster, V2PeerSecrets};
use tendril_core::v2::{MAX_PADDED_PAYLOAD_LEN, PaddingPolicy};
use tendril_core::wire::{Intent, Preamble};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::admin::{GroupV2GrantSender, group_v2_ingest_local_grant};
use super::v2_gossip::{
    BundlePacer, PlannedBundle, V2AdmitKind, build_group_v2_msg1_candidates, candidate_revoked,
    carries_manifest, direction_allows_connect, find_clean_roster_entry,
    find_roster_v2_secret_match, group_seq_v2_for, has_active_roster_pair, is_edge_mode,
    is_syntactically_valid_superseded_grant, lapsed_group_mode, local_group_mode, local_v2_groups,
    member_static_matches_v2, peer_revoked_here, plan_manifest_and_crl_delta,
    plan_responder_gossip, plan_summary_reply, roster_revokes,
};
use super::v2_secrets::EdgePeerSecretCache;
use super::v2_stream::{
    StreamChunk, StreamReadAttach, TendrilStream, TendrilStreamConfig, compute_max_chunk_len,
    stream_read_chunk_cost,
};
#[cfg(feature = "p2p-iroh")]
use super::v2_transport::p2p_v2_plan_v2;
use super::v2_transport::{next_expiry_delay_v2, relay_mailbox_plan_v2};
use super::{
    BOOTSTRAP_COMMIT_TIMEOUT, BroadcastReport, CLOSE_GRACE, Delivery, GatedStore, GroupPoolConfig,
    MAILBOX_RETRY_DELAY, MAX_CONCURRENT_GROUP_DIALS, MAX_PENDING_BOOTSTRAP_COMMITS,
    MailboxListener, MailboxPlan, PeerPendingSlot, V1MailboxClaim, blocking, candidates_from_hints,
    into_report, link_roster, proven_signing_key, relay_url_host,
};
#[cfg(feature = "p2p-iroh")]
use super::{
    P2pMailboxListener, P2pMailboxPlan, SiblingP2pDialer, build_group_p2p_v2_listener_options,
};
use crate::driver::{
    ConcurrentSession, DEFAULT_PRE_AUTH_TIMEOUT, SessionDriver, SessionEvent, V1GroupV2Init,
    current_unix_secs, dial_with_policy_verified,
};
use crate::error::RuntimeError;
use crate::hand_out::{self, Changes, HandOut, Key, Leftovers, Lost, Next, Readers, Refusal, Turn};
use crate::power::PowerProfile;
use crate::provider::{PathDialer, PathListener, PathStream, PrefixedPathStream, peek_exact};
#[cfg(feature = "p2p-iroh")]
use crate::providers::relay_v2::MailboxSecretSource;
#[cfg(feature = "p2p-iroh")]
use crate::providers::{P2pOptions, P2pRelayMode, P2pV2Dialer, P2pV2Listener};
use crate::providers::{
    RelayListener, RelayListenerConfig, RelayV2Dialer, RelayV2Listener, RelayV2ListenerConfig,
};
use crate::rate_limit::{HalfOpenGuard, PreAuthRateLimiter};
use crate::store::{RosterStamp, StateStore, store_change_notifier, store_change_seq};
use crate::v2_driver::{
    ConcurrentV2Session, StagedCommit, V2GroupV2Init, V2ResponderConfig, V2ResponderState,
    V2SessionDriver,
};
use crate::wake::{DEFAULT_WAKE_TIMEOUT, WakeProvider};

/// How long a catch-up link may stay silent. Paced bundles are at most 11 s apart.
const CATCH_UP_IDLE: Duration = Duration::from_secs(30);
/// How long one catch-up link may stay open without bringing a live manifest.
const CATCH_UP_LIMIT: Duration = Duration::from_secs(300);
/// Wait after the first background catch-up round that failed. Each further one doubles it.
const CATCH_UP_RETRY_MIN: Duration = Duration::from_secs(5);
const CATCH_UP_RETRY_MAX: Duration = Duration::from_secs(300);
const CATCH_UP_RETRY_MAX_LOW_POWER: Duration = Duration::from_secs(3_600);

/// How long refused stream data waits for the manifest or grant that may allow it: as long as
/// one bundle may take to arrive.
const STREAM_HOLD: Duration = Duration::from_secs(BUNDLE_REASSEMBLY_TIMEOUT_SECS);

/// Unified inbound event surfaced by [`GroupPoolV2::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupV2Event {
    /// Application data from an authorized sender.
    AppData {
        sender_device_id: String,
        payload: Vec<u8>,
    },
    /// A newer `GroupManifestV2` was committed.
    ManifestUpdated { root_epoch: u64, seq: u64 },
    /// A newer `QuorumRevocationList` was committed.
    CrlUpdated { root_epoch: u64, seq: u64 },
    /// A local or peer `QuorumGrant` was updated.
    GrantUpdated { mode: GroupMemberMode },
    /// A device joined `members`.
    MemberJoined { device_id: String },
    /// A device was revoked.
    MemberRevoked { device_id: String },
    /// A denied or dropped inbound action.
    Audit(AuditEvent),
}

pub(crate) enum AcceptedV2Io {
    V1(Box<SessionDriver>),
    V2(Box<V2SessionDriver>),
}

pub(crate) struct AcceptedV2 {
    pub(crate) io: AcceptedV2Io,
    pub(crate) peer_id: String,
    pub(crate) peer_static: [u8; 32],
    pub(crate) peer_group_v2: Option<bool>,
    pub(crate) peer_groups_v2: Option<Vec<GroupSeqV2>>,
    pub(crate) peer_quorum_grant: Option<QuorumGrant>,
    pub(crate) peer_v1_groups_present: bool,
    pub(crate) has_v1_grant: bool,
    pub(crate) exported: Option<V2PeerSecrets>,
    pub(crate) matched: Option<Zeroizing<[u8; 32]>>,
    /// On a session this side dialed: the host id it dialed and the signing key the host proved.
    pub(crate) dialed_host: Option<(String, HybridSigningPublicKey)>,
}

impl AcceptedV2 {
    pub(crate) const fn wire(&self) -> u8 {
        match self.io {
            AcceptedV2Io::V1(_) => 1,
            AcceptedV2Io::V2(_) => 2,
        }
    }

    pub(crate) fn close(self) {
        drop(self.io);
    }
}

enum LinkV2Io {
    V1(Box<ConcurrentSession>),
    V2(Box<ConcurrentV2Session>),
}

impl LinkV2Io {
    fn open_rest(&self) {
        match self {
            Self::V1(s) => s.shared.open_rest(),
            Self::V2(s) => s.shared.open_rest(),
        }
    }

    fn take_waiting_data(&self) -> Leftovers {
        match self {
            Self::V1(s) => s.shared.take_waiting_data(),
            Self::V2(s) => s.shared.take_waiting_data(),
        }
    }

    #[cfg(test)]
    fn waiting_data(&self) -> usize {
        match self {
            Self::V1(s) => s.shared.waiting_data(),
            Self::V2(s) => s.shared.waiting_data(),
        }
    }

    #[cfg(test)]
    fn add_waiting_data(&self, data: impl Iterator<Item = Vec<u8>>) {
        match self {
            Self::V1(s) => s.shared.add_waiting_data(data),
            Self::V2(s) => s.shared.add_waiting_data(data),
        }
    }

    #[cfg(test)]
    fn add_waiting_event(&self, event: SessionEvent) {
        match self {
            Self::V1(s) => s.shared.add_waiting_event(event),
            Self::V2(s) => s.shared.add_waiting_event(event),
        }
    }

    fn shutdown(&self) {
        match self {
            Self::V1(s) => s.shutdown(),
            Self::V2(s) => s.shutdown(),
        }
    }

    fn padding_policy(&self) -> Option<PaddingPolicy> {
        match self {
            Self::V1(_) => None,
            Self::V2(s) => Some(s.padding_policy()),
        }
    }

    fn set_group_session_binding(
        &self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        match self {
            Self::V1(s) => s.set_group_session_binding(group_id, local_mode, peer_mode),
            Self::V2(s) => s.set_group_session_binding(group_id, local_mode, peer_mode),
        }
    }

    async fn next_event(
        &self,
        roster: &Mutex<Roster>,
        in_work: &Mutex<Option<Vec<u8>>>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(s) => s.next_event_saving_data(roster, in_work).await,
            Self::V2(s) => s.next_event_saving_data(roster, in_work).await,
        }
    }

    async fn send_data_authorized(
        &self,
        payload: &[u8],
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data_authorized(payload, verify).await,
            Self::V2(s) => s.send_data_authorized(payload, verify).await,
        }
    }

    async fn send_rendezvous_authorized(
        &self,
        secrets: &tendril_core::group::V2GroupSecrets,
        group_id: &str,
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => {
                s.send_group_rendezvous_authorized(secrets, group_id, verify)
                    .await
            }
            Self::V2(s) => {
                s.send_group_rendezvous_authorized(secrets, group_id, verify)
                    .await
            }
        }
    }

    async fn send_bundle_authorized(
        &self,
        kind: GroupBundleKind,
        payload: &[u8],
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_group_bundle_authorized(kind, payload, verify).await,
            Self::V2(s) => s.send_group_bundle_authorized(kind, payload, verify).await,
        }
    }

    async fn send_edge_bootstrap_authorized(
        &self,
        frame: &GroupEdgeBootstrapFrame,
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_group_edge_bootstrap_authorized(frame, verify).await,
            Self::V2(s) => s.send_group_edge_bootstrap_authorized(frame, verify).await,
        }
    }

    async fn send_commit_cover(&self) -> Result<(), RuntimeError> {
        match self {
            Self::V1(_) => Ok(()),
            Self::V2(s) => s.send_commit_cover().await,
        }
    }

    async fn tick_group_v2(&self) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.tick_group_v2().await,
            Self::V2(s) => s.tick_group_v2().await,
        }
    }

    /// A link is shut down to stop its readers before its CLOSE goes out.
    async fn send_close(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_farewell(code, reason).await,
            Self::V2(s) => s.send_farewell(code, reason).await,
        }
    }
}

struct LinkMeta {
    peer_mode: GroupMemberMode,
    local_mode: GroupMemberMode,
    session_grant: Option<VerifiedQuorumGrant>,
    forwarded_local_grant_hash: Option<[u8; 32]>,
    promotion_push_hold: Option<(u64, u64)>,
    evidenced_peer_version: (u64, u64),
    /// The manifest version the peer named last, unverified. A dialed peer names none at first.
    claimed_peer_version: Option<(u64, u64)>,
    /// The newest manifest version sent on this link ahead of stream data or as a push.
    told_version: (u64, u64),
}

/// The stored manifest on its way to a peer ahead of stream data.
struct ManifestTelling {
    version: (u64, u64),
    bundles: Vec<PlannedBundle>,
    /// It is not known what the peer holds.
    unasked: bool,
}

/// Stream data that the stored manifest refuses while the peer may know a newer one.
struct HeldData {
    chunks: Vec<(Vec<u8>, Arc<SourceV2>)>,
    bytes: usize,
    since: Instant,
    /// The data outgrew the read budget and is gone. The link stays only for the manifest.
    lost: bool,
    reason: String,
}

#[derive(Default)]
struct StreamHold {
    /// Whether the stream got data, so that a refusal now is a right taken away.
    delivered: bool,
    held: Option<HeldData>,
    /// Held data was given up. The stream has a hole and never ends cleanly.
    broken: bool,
}

impl HeldData {
    fn push(&mut self, payload: Vec<u8>, source: Arc<SourceV2>, attach: &StreamReadAttach) {
        self.bytes += payload.len();
        let cost = u32::try_from(stream_read_chunk_cost(payload.len())).unwrap_or(u32::MAX);
        match attach.budget.try_acquire_many(cost) {
            Ok(permit) if !self.lost => {
                permit.forget();
                self.chunks.push((payload, source));
            }
            _ => {
                self.lost = true;
                self.chunks = Vec::new();
            }
        }
    }

    fn is_overdue(&self) -> bool {
        self.since.elapsed() >= STREAM_HOLD
    }
}

/// What becomes of data on a link. A message goes into the queue under the state lock, so only a
/// stream chunk is left to deliver.
enum DataVerdict {
    Deliver(StreamChunk),
    /// Queued, held back, or refused outside a stream.
    Done,
    /// The stream would go on with a hole, so the link ends.
    End,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// What a look at the stored state says about the bytes of a stream.
pub(super) enum StreamLook {
    /// They may be handed out while the key stays the same.
    Allowed(Key),
    /// The reason, for the audit event.
    Refused(String),
    Unreadable,
}

/// Who sent data that waits. Every message and every chunk of a stream has the one it arrived with.
pub(super) struct SourceV2 {
    peer_id: String,
    peer_static: [u8; 32],
    /// The newest grant of the device among the one that the data came under and those verified
    /// since, see [`InnerV2::note_grant`]. None if it came from a listed member, which no grant
    /// makes up for once the member is removed.
    grant: Mutex<Option<Arc<VerifiedQuorumGrant>>>,
}

impl SourceV2 {
    fn lock_grant(&self) -> MutexGuard<'_, Option<Arc<VerifiedQuorumGrant>>> {
        self.grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether `grant` decides about waiting data in place of `other`: it is the newer one by the order
/// of spec/groups-v2.md Section 6.4, or takes `group.send` away and is just as new.
fn overrules(grant: &VerifiedQuorumGrant, other: &VerifiedQuorumGrant) -> bool {
    let age = |g: &VerifiedQuorumGrant| (g.grant().root_epoch, g.not_before_unix());
    age(grant) > age(other)
        || (age(grant) == age(other) && !grants_send(grant) && grants_send(other))
}

fn grants_send(grant: &VerifiedQuorumGrant) -> bool {
    let grant = grant.grant();
    Capability::parse(&format!("group.send:{}", grant.group_id)).is_ok_and(|send| {
        let mut held = grant
            .caps
            .iter()
            .filter_map(|cap| Capability::parse(cap).ok());
        held.any(|cap| cap.covers(&send))
    })
}

pub(crate) struct LinkV2 {
    id: u64,
    peer_id: String,
    peer_static: [u8; 32],
    /// The source of the data of this link and the view of the pool it was made for.
    source: Mutex<Option<(u64, Arc<SourceV2>)>>,
    wire: u8,
    initiator_id: String,
    is_local_initiator: bool,
    io: LinkV2Io,
    roster: Arc<Mutex<Roster>>,
    peer_group_seq: Option<GroupSeqV2>,
    meta: Mutex<LinkMeta>,
    bundle_tx: AsyncMutex<BundlePacer>,
    /// Held while a manifest goes out, so that stream data waits for it.
    telling: AsyncMutex<()>,
    stream_attach: Mutex<Option<Arc<StreamReadAttach>>>,
    stream_hold: Mutex<StreamHold>,
    rt: Option<tokio::runtime::Handle>,
    /// Set while the local manifest is expired: the link only takes in what replaces it.
    catch_up: AtomicBool,
    closed: AtomicBool,
    cancel: Notify,
    /// A message that its reader took from the session after the link was over.
    in_work: Mutex<Option<Vec<u8>>>,
    /// The source of what waits in the session, for when the link is over. It is there from the
    /// start, so that every grant verified meanwhile counts.
    leftovers: Arc<SourceV2>,
    /// What came in was the data of a stream, never messages.
    carried_stream: AtomicBool,
}

impl LinkV2 {
    /// Opens what the session of a link that is over still holds.
    fn open_rest(&self) {
        if !self.carried_stream.load(Ordering::Acquire) {
            self.io.open_rest();
        }
    }

    /// Takes the messages of a link that is over: those its session holds, after the one its reader
    /// had in work. The bytes of a stream are none: its reader sees the loss as an error.
    fn take_leftovers(&self) -> Leftovers {
        if self.carried_stream.load(Ordering::Acquire) {
            let _ = super::lock_unpoisoned(&self.in_work).take();
            return Leftovers::default();
        }
        let waiting = self.io.take_waiting_data();
        let in_work = super::lock_unpoisoned(&self.in_work).take();
        Leftovers {
            messages: in_work.into_iter().chain(waiting.messages).collect(),
            dropped: waiting.dropped,
            more: waiting.more,
        }
    }

    pub(super) fn link_id(&self) -> u64 {
        self.id
    }

    pub(super) fn peer_device_id(&self) -> &str {
        &self.peer_id
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_catch_up(&self) -> bool {
        self.catch_up.load(Ordering::Acquire)
    }

    fn lock_meta(&self) -> MutexGuard<'_, LinkMeta> {
        self.meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_push_held(&self) -> bool {
        let mut meta = self.lock_meta();
        if let Some(target) = meta.promotion_push_hold
            && meta.evidenced_peer_version >= target
        {
            meta.promotion_push_hold = None;
        }
        meta.promotion_push_hold.is_some()
    }

    fn note_peer_version(&self, root_epoch: u64, seq: u64) {
        let mut meta = self.lock_meta();
        if (root_epoch, seq) > meta.evidenced_peer_version {
            meta.evidenced_peer_version = (root_epoch, seq);
        }
        if let Some(target) = meta.promotion_push_hold
            && meta.evidenced_peer_version >= target
        {
            meta.promotion_push_hold = None;
        }
    }

    fn note_told_version(&self, version: (u64, u64)) {
        let mut meta = self.lock_meta();
        meta.told_version = meta.told_version.max(version);
    }

    fn note_claimed_version(&self, root_epoch: u64, seq: u64) {
        self.lock_meta().claimed_peer_version = Some((root_epoch, seq));
    }

    fn lock_source(&self) -> MutexGuard<'_, Option<(u64, Arc<SourceV2>)>> {
        self.source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_hold(&self) -> MutexGuard<'_, StreamHold> {
        self.stream_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Gives up the data that is held back and returns the number of bytes.
    pub(super) fn give_up_held(&self) -> usize {
        let mut hold = self.lock_hold();
        let Some(held) = hold.held.take() else {
            return 0;
        };
        hold.broken = true;
        held.bytes
    }

    /// Whether the stream lacks data that came in: it is held back, or it was given up.
    fn lacks_data(&self) -> bool {
        let hold = self.lock_hold();
        hold.held.is_some() || hold.broken
    }

    fn stream_attach(&self) -> Option<Arc<StreamReadAttach>> {
        self.stream_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn attach_stream(&self, attach: Arc<StreamReadAttach>) -> Result<(), RuntimeError> {
        let mut guard = self
            .stream_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_some() {
            return Err(RuntimeError::Protocol(
                "stream already attached to peer link".to_owned(),
            ));
        }
        *guard = Some(Arc::clone(&attach));
        self.carried_stream.store(true, Ordering::Release);
        if self.is_closed() {
            *guard = None;
            attach.abort();
            return Err(RuntimeError::Closed);
        }
        Ok(())
    }

    pub(super) fn detach_stream_and_mark_closed_if(&self, attach_id: u64) -> bool {
        let mut guard = self
            .stream_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.as_ref().is_some_and(|a| a.id == attach_id) {
            // Mark closed before clearing stream_attach so handle_event cannot fall back to AppData.
            self.closed.store(true, Ordering::Release);
            *guard = None;
            true
        } else {
            false
        }
    }

    fn abort_stream(&self) {
        let attach = self
            .stream_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(attach) = attach {
            attach.abort();
        }
    }

    fn close_stream_cleanly(&self) {
        let attach = self
            .stream_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(attach) = attach {
            attach.close_cleanly();
        }
    }

    pub(super) async fn send_data_authorized(
        &self,
        payload: &[u8],
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.io.send_data_authorized(payload, verify).await
    }

    pub(super) async fn send_close(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        self.io.send_close(code, reason).await
    }

    pub(super) fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.notify_waiters();
        self.abort_stream();
        self.io.shutdown();
    }

    pub(super) async fn cancelled(&self) {
        let notified = self.cancel.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }

    fn close_transport(self: &Arc<Self>) {
        self.shutdown();
        let Some(rt) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.rt.clone())
        else {
            return;
        };
        let link = Arc::clone(self);
        rt.spawn(async move {
            // Not 1000: the peer reads that as the end of a finished stream.
            let _ = timeout(CLOSE_GRACE, link.io.send_close(1001, "group v2 closed")).await;
        });
    }

    async fn send_bundle_paced(
        &self,
        kind: GroupBundleKind,
        payload: &[u8],
        auth: &WriteAuthorityV2,
    ) -> Result<(), RuntimeError> {
        let mut pacer = self.bundle_tx.lock().await;
        pacer.wait_slot(kind).await;
        let res = self
            .io
            .send_bundle_authorized(kind, payload, || auth.verify())
            .await;
        if res.is_ok() {
            pacer.record_sent(kind);
        }
        res
    }
}

type AuthorityCheckV2 =
    dyn Fn(&GroupBook, &Roster, &LinkV2, bool, u64) -> Result<(), RuntimeError> + Send + Sync;

#[derive(Clone)]
pub(super) struct WriteAuthorityV2 {
    inner: Weak<InnerV2>,
    link: Arc<LinkV2>,
    check: Arc<AuthorityCheckV2>,
    denied: Arc<AtomicBool>,
}

impl WriteAuthorityV2 {
    fn new(inner: &Arc<InnerV2>, link: &Arc<LinkV2>, check: Arc<AuthorityCheckV2>) -> Self {
        Self {
            inner: Arc::downgrade(inner),
            link: Arc::clone(link),
            check,
            denied: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn verify(&self) -> Result<(), RuntimeError> {
        let Some(inner) = self.inner.upgrade() else {
            self.denied.store(true, Ordering::Release);
            return Err(RuntimeError::Closed);
        };
        let res = inner.write_authority(&self.link, &*self.check);
        if res.is_err() {
            self.denied.store(true, Ordering::Release);
        }
        res
    }

    pub(super) fn was_denied(&self) -> bool {
        self.denied.load(Ordering::Acquire)
    }
}

struct ListenerStateV2 {
    last_gen: u64,
    relay_mailboxes: HashMap<String, MailboxListener>,
    #[cfg(feature = "p2p-iroh")]
    p2p_mailboxes: HashMap<String, P2pMailboxListener>,
}

impl ListenerStateV2 {
    fn new() -> Self {
        Self {
            last_gen: 0,
            relay_mailboxes: HashMap::new(),
            #[cfg(feature = "p2p-iroh")]
            p2p_mailboxes: HashMap::new(),
        }
    }

    fn drain_and_abort(&mut self) {
        for (_, entry) in self.relay_mailboxes.drain() {
            entry.task.abort();
        }
        #[cfg(feature = "p2p-iroh")]
        for (_, entry) in self.p2p_mailboxes.drain() {
            *entry
                .secret_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            entry.task.abort();
        }
    }

    fn is_active(&self) -> bool {
        if !self.relay_mailboxes.is_empty() {
            return true;
        }
        #[cfg(feature = "p2p-iroh")]
        if !self.p2p_mailboxes.is_empty() {
            return true;
        }
        false
    }
}

struct ListenerPlanV2 {
    plan_gen: u64,
    relay: MailboxPlan,
    #[cfg(feature = "p2p-iroh")]
    p2p: P2pMailboxPlan,
}

struct PendingStreamAttach {
    id: u64,
    cfg: TendrilStreamConfig,
    send_cap: String,
    recv_cap: String,
    tx: oneshot::Sender<Result<TendrilStream, RuntimeError>>,
}

struct PendingAttachGuard {
    inner: Arc<InnerV2>,
    peer_id: String,
    id: u64,
}

impl Drop for PendingAttachGuard {
    fn drop(&mut self) {
        let mut map = self
            .inner
            .pending_stream_attaches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&self.peer_id).is_some_and(|e| e.id == self.id) {
            map.remove(&self.peer_id);
        }
    }
}

struct StagedCatchup {
    genesis_hash: [u8; 32],
    pages: Vec<(EpochBatch, u64)>,
    bound_sender: Option<(String, bool)>,
    deadline_unix: u64,
}

struct PoolStateV2 {
    book: GroupBook,
    /// The last grant of this device that was in the book, which forgets one that ran out or was
    /// revoked.
    last_local_grant: Option<VerifiedQuorumGrant>,
    stamp: Option<RosterStamp>,
    roster: Roster,
    roster_stamp: Option<RosterStamp>,
    mesh_routes_edges: bool,
    plan_gen: u64,
    slots: HashMap<String, Arc<LinkV2>>,
    staged_catchups: BTreeMap<u64, StagedCatchup>,
    /// This pool saw the device become a hub. A peer that has not may still take it for an edge
    /// and close a link on which it sends a manifest unasked.
    promoted: bool,
    /// The newest manifest version sent to a peer without knowing what it holds. It goes out
    /// once, as the peer has it by now or closed the link over it.
    told_unasked: HashMap<String, (u64, u64)>,
    readers: Readers<LinkV2>,
}

pub(super) struct InnerV2 {
    store: GatedStore,
    identity: Arc<EndpointIdentity>,
    local_id: String,
    local_static: [u8; 32],
    group_id: String,
    cfg: GroupPoolConfig,
    wake: Option<Arc<dyn WakeProvider>>,
    edge_cache: Arc<Mutex<EdgePeerSecretCache>>,
    state: Mutex<PoolStateV2>,
    listeners: Mutex<ListenerStateV2>,
    reconcile_notify: Arc<Notify>,
    pins_tx: watch::Sender<Vec<VerifiedMemberPinV2>>,
    next_stream_id: AtomicU64,
    pending_stream_attaches: Mutex<HashMap<String, PendingStreamAttach>>,
    inbound_streams: Mutex<Option<(mpsc::Sender<TendrilStream>, TendrilStreamConfig)>>,
    peer_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    dial_sem: Semaphore,
    next_link_id: AtomicU64,
    events: HandOut<GroupV2Event, SourceV2>,
    /// Every source in use. Changed under the state lock only.
    sources: Mutex<Vec<Weak<SourceV2>>>,
    pub(super) changes: Changes,
    v2_state: V2ResponderState,
    admission: PreAuthRateLimiter,
    pending_commits: Arc<Semaphore>,
    pending_by_peer: Arc<Mutex<HashMap<String, usize>>>,
    closed: AtomicBool,
    closing: Mutex<bool>,
    close_notify: Arc<Notify>,
    /// The task of [`Self::ensure_book_watcher`].
    watcher: Mutex<Option<AbortHandle>>,
    catch_up_started: AtomicBool,
    /// The hubs with a catch-up dial or link in flight, at most one each.
    catch_up_asked: watch::Sender<BTreeSet<String>>,
    /// Keeps dials to mesh members from taking every dial slot while a root waits for one.
    catch_up_mesh: Semaphore,
    /// Bumped for each frame on a catch-up link that changed the stored or staged state.
    catch_up_progress: watch::Sender<u64>,
    tasks: Mutex<Vec<AbortHandle>>,
    #[cfg(test)]
    before_pop: super::TestHook,
    #[cfg(test)]
    before_persist_migrated: super::TestHook,
    #[cfg(test)]
    before_read: super::TestGate,
}

impl Drop for InnerV2 {
    fn drop(&mut self) {
        self.close_notify.notify_waiters();
        self.pins_tx.send_if_modified(|cur| {
            if cur.is_empty() {
                false
            } else {
                cur.clear();
                true
            }
        });
        self.listeners
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain_and_abort();
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for link in state.slots.values() {
            link.shutdown();
        }
        for task in self
            .tasks
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }
}

/// One hub in `InnerV2::catch_up_asked`. It leaves the set on drop, however its task ends.
struct AskedHub {
    inner: Arc<InnerV2>,
    peer_id: String,
}

impl Drop for AskedHub {
    fn drop(&mut self) {
        self.inner
            .catch_up_asked
            .send_if_modified(|asked| asked.remove(&self.peer_id));
    }
}

/// Verified admission facts returned before staging or installing an inbound/outbound link.
struct AdmissionOutcome {
    local_mode: GroupMemberMode,
    peer_mode: GroupMemberMode,
    peer_is_inline: bool,
    session_grant: Option<VerifiedQuorumGrant>,
    catch_up: bool,
}

enum DialError {
    Offline(String),
    Failed(String),
}

enum DialPlan {
    WireV2 {
        secret: [u8; 32],
        mailbox: Option<Zeroizing<[u8; 32]>>,
        hints: Vec<String>,
        target_host_id: String,
        roster: Roster,
        kind: V2AdmitKind,
    },
    WireV1 {
        hints: Vec<String>,
        target_host_id: String,
        roster: Roster,
        kind: V2AdmitKind,
    },
}

/// Lazy pairwise session pool for one v2 group (`GroupManifestV2` / `QuorumGrant`).
#[derive(Clone)]
pub struct GroupPoolV2 {
    inner: Arc<InnerV2>,
}

impl GroupPoolV2 {
    /// Opens a v2 pool with a fresh endpoint-local [`EdgePeerSecretCache`].
    ///
    /// A device whose stored manifest has expired may open its pool too. The pool then asks the
    /// roots and mesh members it can dial for a newer manifest, in the background and before
    /// each send, sync, or stream, and refuses everything else until one is stored. When the
    /// first background try brings none, one [`GroupV2Event::Audit`] says so.
    pub fn open(
        store: StateStore,
        identity: Arc<EndpointIdentity>,
        group_id: &str,
        config: GroupPoolConfig,
        wake: Option<Arc<dyn WakeProvider>>,
    ) -> Result<Self, RuntimeError> {
        let cache = Arc::new(Mutex::new(EdgePeerSecretCache::new()));
        Self::open_with_edge_cache(store, identity, group_id, config, wake, cache)
    }

    /// Opens a v2 pool sharing `edge_cache` with a [`super::GroupHub`] or sibling pools.
    pub fn open_with_edge_cache(
        store: StateStore,
        identity: Arc<EndpointIdentity>,
        group_id: &str,
        config: GroupPoolConfig,
        wake: Option<Arc<dyn WakeProvider>>,
        edge_cache: Arc<Mutex<EdgePeerSecretCache>>,
    ) -> Result<Self, RuntimeError> {
        let local_id = identity.device_id();
        let local_static = *identity.static_key().public_bytes();
        let now = current_unix_secs();
        let (roster, roster_stamp) = store.load_roster_with_stamp()?;
        let stamp = store.groups_stamp()?;
        let book = store.load_group_book()?;
        if book.manifest_v2(group_id).is_none() {
            return Err(CoreError::GroupNotFound(group_id.to_owned()).into());
        }
        if local_group_mode(&book, group_id, &local_id, &local_static, now).is_none()
            && lapsed_group_mode(&book, group_id, &local_id, &local_static, now).is_none()
        {
            return Err(CoreError::GroupUnauthorized(format!(
                "{local_id} does not hold an active v2 membership or valid grant for {group_id}"
            ))
            .into());
        }
        if !local_v2_groups(&book, &local_id, &local_static, now)
            .iter()
            .any(|g| g == group_id)
        {
            return Err(CoreError::GroupUnauthorized(format!(
                "more than {} local groups",
                super::MAX_LOCAL_GROUPS
            ))
            .into());
        }
        let changes = Changes::new(store.changes());
        let v2_state = V2ResponderState::with_config(V2ResponderConfig {
            padding: config.padding.clone(),
            ..V2ResponderConfig::default()
        });
        let dials = config
            .max_concurrent_dials
            .clamp(1, MAX_CONCURRENT_GROUP_DIALS);
        let mesh_routes_edges = config.mesh_routes_edges;
        let initial_pins =
            if local_group_mode(&book, group_id, &local_id, &local_static, now).is_none() {
                Vec::new()
            } else {
                unrevoked_member_pins(&book, &roster, group_id, &local_id, now).unwrap_or_default()
            };
        let (pins_tx, _pins_rx) = watch::channel(initial_pins);
        let pool = Self {
            inner: Arc::new(InnerV2 {
                store: GatedStore::new(store),
                identity,
                local_id,
                local_static,
                group_id: group_id.to_owned(),
                dial_sem: Semaphore::new(dials),
                admission: PreAuthRateLimiter::new(config.pre_auth.clone()),
                pending_commits: Arc::new(Semaphore::new(MAX_PENDING_BOOTSTRAP_COMMITS)),
                pending_by_peer: Arc::new(Mutex::new(HashMap::new())),
                cfg: config,
                wake,
                edge_cache,
                state: Mutex::new(PoolStateV2 {
                    readers: Readers::new(),
                    last_local_grant: book.verified_local_grant_v2(group_id).cloned(),
                    book,
                    stamp,
                    roster,
                    roster_stamp,
                    mesh_routes_edges,
                    plan_gen: 0,
                    slots: HashMap::new(),
                    staged_catchups: BTreeMap::new(),
                    promoted: false,
                    told_unasked: HashMap::new(),
                }),
                listeners: Mutex::new(ListenerStateV2::new()),
                reconcile_notify: Arc::new(Notify::new()),
                pins_tx,
                next_stream_id: AtomicU64::new(1),
                pending_stream_attaches: Mutex::new(HashMap::new()),
                inbound_streams: Mutex::new(None),
                peer_locks: Mutex::new(HashMap::new()),
                next_link_id: AtomicU64::new(1),
                events: HandOut::new(),
                sources: Mutex::new(Vec::new()),
                changes,
                v2_state,
                closed: AtomicBool::new(false),
                closing: Mutex::new(false),
                close_notify: Arc::new(Notify::new()),
                watcher: Mutex::new(None),
                catch_up_started: AtomicBool::new(false),
                catch_up_asked: watch::channel(BTreeSet::new()).0,
                catch_up_mesh: Semaphore::new((dials / 2).max(1)),
                catch_up_progress: watch::channel(0).0,
                tasks: Mutex::new(Vec::new()),
                #[cfg(test)]
                before_pop: Mutex::default(),
                #[cfg(test)]
                before_persist_migrated: Mutex::default(),
                #[cfg(test)]
                before_read: Mutex::default(),
            }),
        };
        pool.ensure_book_watcher();
        Ok(pool)
    }

    /// Returns the group ID served by this pool.
    #[must_use]
    pub fn group_id(&self) -> &str {
        &self.inner.group_id
    }

    /// Reports whether [`Self::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Returns the current stored `GroupManifestV2`.
    pub fn manifest_v2(&self) -> Result<GroupManifestV2, RuntimeError> {
        let book = self.inner.view_book()?;
        book.manifest_v2(&self.inner.group_id)
            .cloned()
            .ok_or_else(|| CoreError::GroupNotFound(self.inner.group_id.clone()).into())
    }

    /// Returns sorted device IDs with live sessions. A link that only fetches the manifest which
    /// replaces an expired one does not count.
    #[must_use]
    pub fn connected_peers(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .inner
            .lock_state()
            .slots
            .iter()
            .filter(|(_, l)| !l.is_closed() && !l.is_catch_up())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Returns the active or cached edge `QuorumGrant` nonce for `device_id`, if present.
    #[must_use]
    pub fn edge_grant_nonce(&self, device_id: &str) -> Option<String> {
        let slot_nonce = {
            let st = self.inner.lock_state();
            st.slots
                .get(device_id)
                .filter(|link| !link.is_closed())
                .and_then(|link| {
                    link.lock_meta()
                        .session_grant
                        .as_ref()
                        .map(|vg| vg.grant().nonce.clone())
                })
        };
        if slot_nonce.is_some() {
            return slot_nonce;
        }
        self.inner
            .edge_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peek(&self.inner.group_id, device_id)
            .map(|entry| entry.grant_nonce.clone())
    }

    /// Returns the local edge `QuorumGrant` nonce if stored or last active in this pool.
    #[must_use]
    pub fn local_grant_nonce(&self) -> Option<String> {
        let st = self.inner.lock_state();
        st.book
            .local_grant_v2(&self.inner.group_id)
            .map(|grant| grant.nonce.clone())
            .or_else(|| {
                st.last_local_grant
                    .as_ref()
                    .map(|vg| vg.grant().nonce.clone())
            })
    }

    /// Updates `mesh_routes_edges` and immediately runs Section 6.3's sweep.
    pub fn set_mesh_routes_edges(&self, enabled: bool) -> Result<(), RuntimeError> {
        self.inner.ensure_open()?;
        let (migrated, plan) = {
            let mut st = self.inner.lock_state();
            st.mesh_routes_edges = enabled;
            let migrated = self.inner.sweep_locked(&mut st);
            let plan = self
                .inner
                .compute_listener_plans_locked(&mut st, current_unix_secs());
            (migrated, plan)
        };
        self.inner.persist_migrated_inline(migrated);
        self.inner.reconcile_listeners(plan);
        Ok(())
    }

    /// Returns the active verified inline member pins for this group, without the members the
    /// local roster revokes.
    pub fn verified_member_pins(&self) -> Result<Vec<VerifiedMemberPinV2>, RuntimeError> {
        self.inner.ensure_open()?;
        let now = current_unix_secs();
        self.inner.refresh_with_state(|st| {
            if local_group_mode(
                &st.book,
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                now,
            )
            .is_none()
            {
                self.inner.publish_pins_locked(st, now);
                return Err(CoreError::GroupUnauthorized(
                    "local device lacks active group v2 membership".to_owned(),
                )
                .into());
            }
            self.inner.publish_pins_locked(st, now);
            Ok(unrevoked_member_pins(
                &st.book,
                &st.roster,
                &self.inner.group_id,
                &self.inner.local_id,
                now,
            )?)
        })
    }

    /// Subscribes to updates of this group's active verified inline member pins.
    #[must_use]
    pub fn subscribe_member_pins(&self) -> watch::Receiver<Vec<VerifiedMemberPinV2>> {
        self.ensure_book_watcher();
        self.inner.pins_tx.subscribe()
    }

    /// Opens or attaches a [`TendrilStream`] over `peer_id`'s group v2 session.
    pub async fn open_stream(
        &self,
        peer_id: &str,
        cap: Option<&str>,
    ) -> Result<TendrilStream, RuntimeError> {
        let mut cfg = TendrilStreamConfig::new();
        if let Some(c) = cap {
            cfg = cfg.with_cap(c);
        }
        self.open_stream_with_config(peer_id, cfg).await
    }

    /// Opens or attaches a [`TendrilStream`] with explicit stream config.
    pub async fn open_stream_with_config(
        &self,
        peer_id: &str,
        cfg: TendrilStreamConfig,
    ) -> Result<TendrilStream, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.ensure_current().await?;
        let send_cap = cfg
            .cap
            .clone()
            .unwrap_or_else(|| format!("group.send:{}", self.inner.group_id));
        let recv_cap = format!("group.recv:{}", self.inner.group_id);
        let now = current_unix_secs();
        self.inner.refresh_with_state(|st| {
            self.inner.roster_ok_locked(st, peer_id)?;
            let session_grant = st
                .slots
                .get(peer_id)
                .filter(|l| !l.is_closed())
                .and_then(|l| l.lock_meta().session_grant.clone());
            st.book.authorize_group_v2(
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                &self.inner.local_id,
                None,
                &send_cap,
                now,
            )?;
            st.book.authorize_group_v2(
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                peer_id,
                session_grant.as_ref(),
                &recv_cap,
                now,
            )?;
            Ok(())
        })?;

        let lock = self.inner.peer_lock(peer_id);
        let _guard = lock.lock().await;
        if let Some(link) = self.inner.healthy_link(peer_id) {
            return self.inner.attach_stream(&link, &cfg, send_cap, recv_cap);
        }

        let attach_id = self.inner.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = oneshot::channel();
        {
            let mut pending = self
                .inner
                .pending_stream_attaches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.insert(
                peer_id.to_owned(),
                PendingStreamAttach {
                    id: attach_id,
                    cfg: cfg.clone(),
                    send_cap: send_cap.clone(),
                    recv_cap: recv_cap.clone(),
                    tx,
                },
            );
        }
        let pending_guard = PendingAttachGuard {
            inner: Arc::clone(&self.inner),
            peer_id: peer_id.to_owned(),
            id: attach_id,
        };
        let _permit = self
            .inner
            .dial_sem
            .acquire()
            .await
            .map_err(|_| RuntimeError::Closed)?;
        let link = self.inner.dial(peer_id).await.map_err(|err| match err {
            DialError::Offline(reason) => {
                RuntimeError::Protocol(format!("peer {peer_id} offline: {reason}"))
            }
            DialError::Failed(reason) => RuntimeError::Protocol(reason),
        })?;
        drop(pending_guard);
        match rx.try_recv() {
            Ok(Ok(stream)) if !stream.is_link_closed() && stream.link_id() == link.id => Ok(stream),
            Ok(Ok(stale)) => {
                drop(stale);
                self.inner.attach_stream(&link, &cfg, send_cap, recv_cap)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => self.inner.attach_stream(&link, &cfg, send_cap, recv_cap),
        }
    }

    /// Registers an inbound [`TendrilStream`] queue for newly accepted sessions.
    pub fn inbound_streams(
        &self,
        cfg: TendrilStreamConfig,
    ) -> Result<mpsc::Receiver<TendrilStream>, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        let (tx, rx) = mpsc::channel(64);
        *self
            .inner
            .inbound_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((tx, cfg));
        Ok(rx)
    }

    pub(crate) fn mesh_routes_edges(&self) -> bool {
        self.inner.lock_state().mesh_routes_edges
    }

    /// Sends application data to a single authorized peer (reusing or dialing its link).
    ///
    /// `delivered` means written to the connection, not received by the app. If a message matters,
    /// let the receiver answer it.
    pub async fn send_to(
        &self,
        peer_id: &str,
        cap: Option<&str>,
        payload: &[u8],
    ) -> Result<(), RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        if payload.len() > MAX_PADDED_PAYLOAD_LEN {
            return Err(RuntimeError::FrameTooLarge {
                size: payload.len(),
                max: MAX_PADDED_PAYLOAD_LEN,
            });
        }
        self.inner.ensure_current().await?;
        let gid = self.inner.group_id.clone();
        let send_cap = cap
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("group.send:{gid}"));
        let recv_cap = format!("group.recv:{gid}");
        let check = self.inner.app_send_check(send_cap, recv_cap);
        let outcome = self
            .inner
            .deliver_to_peer(peer_id, check, |link, auth| async move {
                link.io
                    .send_data_authorized(payload, || auth.verify())
                    .await
            })
            .await;
        match outcome {
            Delivery::Delivered => Ok(()),
            Delivery::Offline => Err(RuntimeError::Protocol(format!("peer {peer_id} offline"))),
            Delivery::Failed(err) => Err(RuntimeError::Protocol(err)),
        }
    }

    /// Fans `payload` out to every authorized inline member and connected edge peer holding
    /// `group.recv:<group_id>`.
    ///
    /// `delivered` means written to the connection, not received by the app. If a message matters,
    /// let the receiver answer it.
    pub async fn broadcast(
        &self,
        cap: Option<&str>,
        payload: &[u8],
    ) -> Result<BroadcastReport, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        if payload.len() > MAX_PADDED_PAYLOAD_LEN {
            return Err(RuntimeError::FrameTooLarge {
                size: payload.len(),
                max: MAX_PADDED_PAYLOAD_LEN,
            });
        }
        self.inner.ensure_current().await?;
        let gid = self.inner.group_id.clone();
        let send_cap = cap
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("group.send:{gid}"));
        let recv_cap = format!("group.recv:{gid}");
        let now = current_unix_secs();
        let (targets, check) = self.inner.refresh_with_state(|st| {
            let Some((local_mode, local_is_inline)) = local_group_mode(
                &st.book,
                &gid,
                &self.inner.local_id,
                &self.inner.local_static,
                now,
            ) else {
                return Err(CoreError::GroupUnauthorized(
                    "local device lacks active group membership".to_owned(),
                )
                .into());
            };
            st.book.authorize_group_v2(
                &gid,
                &self.inner.local_id,
                &self.inner.local_static,
                &self.inner.local_id,
                None,
                &send_cap,
                now,
            )?;
            let manifest = st
                .book
                .manifest_v2(&gid)
                .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
            let mut peers: BTreeSet<String> = BTreeSet::new();
            for member in &manifest.members {
                if member.device_id == self.inner.local_id || roster_revokes(&st.roster, member) {
                    continue;
                }
                if direction_allows_connect(
                    local_mode,
                    local_is_inline,
                    member.mode,
                    true,
                    true,
                    st.mesh_routes_edges,
                )
                .is_err()
                {
                    continue;
                }
                if st
                    .book
                    .authorize_group_v2(
                        &gid,
                        &self.inner.local_id,
                        &self.inner.local_static,
                        &member.device_id,
                        None,
                        &recv_cap,
                        now,
                    )
                    .is_ok()
                {
                    peers.insert(member.device_id.clone());
                }
            }
            for (peer_id, link) in &st.slots {
                if link.is_closed() || peers.contains(peer_id) {
                    continue;
                }
                let grant = link.lock_meta().session_grant.clone();
                if st
                    .book
                    .authorize_group_v2(
                        &gid,
                        &self.inner.local_id,
                        &self.inner.local_static,
                        peer_id,
                        grant.as_ref(),
                        &recv_cap,
                        now,
                    )
                    .is_ok()
                {
                    peers.insert(peer_id.clone());
                }
            }
            Ok((
                peers.into_iter().collect::<Vec<_>>(),
                self.inner.app_send_check(send_cap, recv_cap),
            ))
        })?;
        let results = futures_util::future::join_all(targets.into_iter().map(|peer_id| {
            let inner = Arc::clone(&self.inner);
            let check = Arc::clone(&check);
            async move {
                let outcome = inner
                    .deliver_to_peer(&peer_id, check, |link, auth| async move {
                        link.io
                            .send_data_authorized(payload, || auth.verify())
                            .await
                    })
                    .await;
                (peer_id, outcome)
            }
        }))
        .await;
        let report = into_report(results);
        for peer in &report.offline {
            self.inner.nudge(peer).await;
        }
        Ok(report)
    }

    /// Pushes current manifest/epoch delta, gossipable CRL, and (for active `root`s) `0x0B`/`0x0F`
    /// secrets to every reachable peer, respecting `promotion_push_hold` and R11 `operator` rules.
    pub async fn sync(&self) -> Result<BroadcastReport, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.ensure_current().await?;
        let gid = self.inner.group_id.clone();
        let now = current_unix_secs();
        let targets: Vec<String> = self.inner.refresh_with_state(|st| {
            let Some((local_mode, local_is_inline)) = local_group_mode(
                &st.book,
                &gid,
                &self.inner.local_id,
                &self.inner.local_static,
                now,
            ) else {
                return Err(CoreError::GroupUnauthorized(
                    "local device lacks active group membership".to_owned(),
                )
                .into());
            };
            let manifest = st
                .book
                .manifest_v2(&gid)
                .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
            let mut peers: BTreeSet<String> = BTreeSet::new();
            if local_mode.is_hub() {
                for m in &manifest.members {
                    if m.device_id == self.inner.local_id || roster_revokes(&st.roster, m) {
                        continue;
                    }
                    if direction_allows_connect(
                        local_mode,
                        local_is_inline,
                        m.mode,
                        true,
                        true,
                        st.mesh_routes_edges,
                    )
                    .is_ok()
                        || st.slots.get(&m.device_id).is_some_and(|l| !l.is_closed())
                    {
                        peers.insert(m.device_id.clone());
                    }
                }
                for (peer_id, link) in &st.slots {
                    if !link.is_closed() {
                        peers.insert(peer_id.clone());
                    }
                }
            }
            Ok(peers.into_iter().collect())
        })?;
        let results = futures_util::future::join_all(targets.into_iter().map(|peer_id| {
            let inner = Arc::clone(&self.inner);
            async move {
                let outcome = inner.sync_peer(&peer_id).await;
                (peer_id, outcome)
            }
        }))
        .await;
        Ok(into_report(results))
    }

    /// Pushes a mid-session `0x0E kind = 0x04` `QuorumGrant` refresh from hub to connected edge
    /// peer `peer_id`, updating `session_grant` and closing if the new mode violates Section 6.1.
    ///
    /// A grant that is not newer than the one of the link fails with
    /// [`CoreError::GroupSeqRollback`] and leaves the link as it is, also if the peer brought the
    /// newer one while this call waited to send.
    pub async fn push_quorum_grant(
        &self,
        peer_id: &str,
        grant: &QuorumGrant,
    ) -> Result<(), RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        let link = self
            .inner
            .healthy_link(peer_id)
            .ok_or_else(|| RuntimeError::Protocol(format!("peer {peer_id} not connected")))?;
        let now = current_unix_secs();
        let verified = self.inner.refresh_with_state(|st| {
            let Some((local_mode, local_is_inline)) = local_group_mode(
                &st.book,
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                now,
            ) else {
                return Err(
                    CoreError::GroupUnauthorized("local membership missing".to_owned()).into(),
                );
            };
            if !local_is_inline || !local_mode.is_hub() {
                return Err(CoreError::GroupModeDenied(
                    "only root or routed mesh may push QuorumGrant".to_owned(),
                )
                .into());
            }
            if local_mode == GroupMemberMode::Mesh && !st.mesh_routes_edges {
                return Err(CoreError::GroupModeDenied(
                    "unrouted mesh cannot push QuorumGrant".to_owned(),
                )
                .into());
            }
            let cur = link.lock_meta().session_grant.clone();
            if cur.is_none() {
                return Err(CoreError::GroupModeDenied(
                    "cannot push QuorumGrant to inline member session".to_owned(),
                )
                .into());
            }
            let peer = (link.peer_id.as_str(), &link.peer_static);
            let (verified, _) = self
                .inner
                .take_grant_locked(st, peer, grant, cur.as_ref(), now)?;
            Ok(verified)
        })?;
        let payload = grant.to_wire_bytes()?;
        let check = self.inner.bundle_send_check(GroupBundleKind::QuorumGrant);
        let auth = WriteAuthorityV2::new(&self.inner, &link, check);
        link.send_bundle_paced(GroupBundleKind::QuorumGrant, &payload, &auth)
            .await?;

        let post_now = current_unix_secs();
        let mut close_doomed = false;
        let post_res = self.inner.refresh_with_state(|st| {
            // Data came in under the old grant while this one was sent.
            self.inner
                .note_grant(&link.peer_id, &link.peer_static, &verified);
            if !is_current_link(st, &link) {
                return Err(RuntimeError::Closed);
            }
            let Some((local_mode, local_is_inline)) = local_group_mode(
                &st.book,
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                post_now,
            ) else {
                close_doomed = true;
                return Err(
                    CoreError::GroupUnauthorized("local membership missing".to_owned()).into(),
                );
            };
            let manifest = st.book.manifest_v2(&self.inner.group_id).ok_or_else(|| {
                close_doomed = true;
                CoreError::GroupNotFound(self.inner.group_id.clone())
            })?;
            let active_crl = st.book.active_crl_v2(&self.inner.group_id);
            // The device can have brought a newer grant meanwhile, which then stays.
            let current = link.lock_meta().session_grant.clone();
            check_quorum_grant_replacement(
                current.as_ref(),
                &verified,
                manifest,
                active_crl,
                post_now,
            )?;
            let live_ok = local_is_inline
                && local_mode.is_hub()
                && !(local_mode == GroupMemberMode::Mesh && !st.mesh_routes_edges)
                && !manifest.members.iter().any(|m| m.device_id == link.peer_id)
                && !manifest.revoked_members.iter().any(|r| r == &link.peer_id)
                && !active_crl
                    .is_some_and(|c| c.revoked_devices.iter().any(|r| r == &link.peer_id))
                && reverify_quorum_grant_live(&verified, manifest, active_crl, post_now).is_ok()
                && (manifest.min_wire_version != 1
                    || find_clean_roster_entry(&st.roster, &link.peer_static, link.wire).is_some())
                && direction_allows_connect(
                    local_mode,
                    local_is_inline,
                    verified.grant().mode,
                    false,
                    link.is_local_initiator,
                    st.mesh_routes_edges,
                )
                .is_ok();
            if !live_ok {
                close_doomed = true;
                st.staged_catchups.remove(&link.id);
                st.book.drop_pending_epoch_catchups_for_session(link.id);
                if st.slots.get(&link.peer_id).is_some_and(|l| l.id == link.id) {
                    st.slots.remove(&link.peer_id);
                }
                self.inner
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .purge_peer(&self.inner.group_id, &link.peer_id);
                return Err(CoreError::GroupModeDenied(
                    "new QuorumGrant mode disallowed on this hub link".to_owned(),
                )
                .into());
            }
            let mut meta = link.lock_meta();
            meta.local_mode = local_mode;
            meta.peer_mode = verified.grant().mode;
            meta.session_grant = Some(verified.clone());
            drop(meta);
            self.inner.changes.note_view();
            self.inner
                .update_edge_cache_grant(&link, &verified, post_now);
            Ok(local_mode)
        });
        if close_doomed {
            link.close_transport();
        }
        let local_mode = post_res?;
        link.io.set_group_session_binding(
            Some(self.inner.group_id.clone()),
            Some(local_mode),
            Some(verified.grant().mode),
        );
        Ok(())
    }

    /// Ingests `manifest`, persists it, and immediately runs Section 6.3's cascading sweep.
    pub async fn ingest_manifest_v2(
        &self,
        manifest: &GroupManifestV2,
    ) -> Result<GroupV2IngestOutcome, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.apply_manifest_v2(manifest, None).await
    }

    /// Ingests an `EpochBatch`, persists on commit, and runs Section 6.3's cascading sweep.
    pub async fn ingest_epoch_batch_v2(
        &self,
        batch: &EpochBatch,
    ) -> Result<EpochBatchOutcome, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.apply_epoch_batch(0, batch, None, None).await
    }

    /// Ingests a `QuorumRevocationList`, persists it, and runs Section 6.3's cascading sweep.
    pub async fn ingest_crl_v2(
        &self,
        crl: &QuorumRevocationList,
    ) -> Result<VerifiedQuorumCrl, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.apply_crl_v2(crl).await
    }

    /// Ingests a local `QuorumGrant`, syncs surviving `Some(G)` sessions, and runs Section 6.3's
    /// cascading sweep.
    pub async fn ingest_local_grant_v2(
        &self,
        grant: &QuorumGrant,
        sender: GroupV2GrantSender<'_>,
    ) -> Result<GrantIngestOutcome, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner
            .apply_local_grant(grant, sender, None)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// Checks `authorize_group_v2` for `peer_id` holding `cap` at the current wall clock, and that
    /// the local roster does not revoke it.
    pub fn authorize_peer(&self, peer_id: &str, cap: &str) -> Result<(), RuntimeError> {
        let now = current_unix_secs();
        self.inner.refresh_with_state(|st| {
            self.inner.roster_ok_locked(st, peer_id)?;
            let session_grant = st
                .slots
                .get(peer_id)
                .and_then(|l| l.lock_meta().session_grant.clone());
            st.book.authorize_group_v2(
                &self.inner.group_id,
                &self.inner.local_id,
                &self.inner.local_static,
                peer_id,
                session_grant.as_ref(),
                cap,
                now,
            )?;
            Ok(())
        })
    }

    /// Accepts one inbound stream onto this standalone v2 pool listener.
    ///
    /// Refuses with [`CoreError::GroupModeDenied`] for `Observer`, `Operator`, and un-membered
    /// `QuorumGrant` peers (including `QuorumGrant Spoke`).
    pub async fn accept(&self, stream: Box<dyn PathStream>) -> Result<String, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.ensure_listener_allowed()?;
        if self.inner.is_lapsed() {
            return Err(CoreError::GroupUnauthorized("manifest expired".to_owned()).into());
        }
        let guard = self.inner.admission.try_acquire_for_stream(
            stream.provider_id(),
            stream.peer_ip(),
            stream.peer_transport_id().as_deref(),
        )?;
        Arc::clone(&self.inner).accept_stream(stream, guard).await
    }

    /// Spawns an accept loop over `listener`. Fails closed if local mode forbids listeners.
    ///
    /// While the stored manifest is expired the loop runs and refuses every session, so the same
    /// listener serves once a newer manifest is stored.
    pub fn serve(&self, listener: Box<dyn PathListener>) -> Result<(), RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.ensure_listener_allowed()?;
        let weak: Weak<InnerV2> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(accept_loop_v2(weak, listener, true));
        self.inner.track(handle.abort_handle());
        Ok(())
    }

    /// Waits up to `wait` for the next inbound event.
    ///
    /// Data is checked when it is handed out. What waits from a member that was revoked or
    /// removed, or that lost `group.send`, is dropped, and one [`GroupV2Event::Audit`] event gives the
    /// number. A manifest or grant that only ran out since drops nothing.
    ///
    /// Poll what you need before you [`Self::close`] the pool: a closed pool hands out no message.
    /// Its other events still come out, then `None`.
    pub async fn poll_event(&self, wait: Duration) -> Option<GroupV2Event> {
        self.ensure_book_watcher();
        let inner = &self.inner;
        let next = async {
            tokio::task::consume_budget().await;
            match inner.take_event() {
                Next::Event(event) => return Some(event),
                Next::Closed => return None,
                Next::Empty | Next::Unsettled => {}
            }
            loop {
                let arrived = inner.events.arrived().notified();
                let stored = store_change_notifier().notified();
                tokio::pin!(arrived, stored);
                arrived.as_mut().enable();
                stored.as_mut().enable();
                let unreadable = match inner.take_event() {
                    Next::Event(event) => return Some(event),
                    Next::Closed => return None,
                    Next::Empty => false,
                    Next::Unsettled => true,
                };
                tokio::select! {
                    () = &mut arrived => {}
                    () = &mut stored, if unreadable => {}
                    () = tokio::time::sleep(hand_out::RETRY), if unreadable => {}
                }
            }
        };
        tokio::select! {
            biased;
            event = next => event,
            () = tokio::time::sleep(wait) => None,
        }
    }

    /// Closes every live session slot while keeping the pool open.
    pub fn disconnect_all(&self) {
        let links: Vec<Arc<LinkV2>> = {
            let mut st = self.inner.lock_state();
            st.staged_catchups.clear();
            st.slots.drain().map(|(_, l)| l).collect()
        };
        for link in links {
            link.close_transport();
        }
    }

    /// Closes every session slot and stops accepting further operations.
    ///
    /// Poll what you need before you close: the messages that still wait are dropped, and
    /// [`Self::poll_event`] gives one audit event with their number.
    /// The same holds for a [`TendrilStream`]: read it first. Afterwards a read fails with
    /// `ConnectionReset` if bytes were left, and an audit event gives their number.
    ///
    /// A poll or read that starts after a revocation is stored or the pool is closed hands out no
    /// message or bytes that the revocation or close refuses. One that runs at that moment can
    /// still return what it had already taken.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.close_notify.notify_waiters();
        let mut done = self
            .inner
            .closing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *done {
            return;
        }
        self.inner.pins_tx.send_if_modified(|cur| {
            if cur.is_empty() {
                false
            } else {
                cur.clear();
                true
            }
        });
        self.inner.lock_listeners().drain_and_abort();
        self.disconnect_all();
        for task in self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
        self.inner.store.close();
        self.inner.close_events();
        *done = true;
    }

    pub(crate) async fn install_routed_inbound(
        &self,
        accepted: AcceptedV2,
        kind: V2AdmitKind,
        peer_group_seq: GroupSeqV2,
        peer_grant: Option<QuorumGrant>,
    ) -> Result<Arc<LinkV2>, RuntimeError> {
        self.ensure_book_watcher();
        if let Err(err) = self.inner.ensure_open() {
            accepted.close();
            return Err(err);
        }
        self.inner
            .install_inbound(accepted, kind, peer_group_seq, peer_grant)
            .await
    }

    fn ensure_book_watcher(&self) {
        self.inner.ensure_book_watcher();
    }
}

impl InnerV2 {
    /// Applies what another process stores, and what expires, while the pool is open. One watcher
    /// runs at a time. It ends with its runtime, and the next call on another runtime starts one
    /// there.
    pub(super) fn ensure_book_watcher(self: &Arc<Self>) {
        if self.is_closed() {
            return;
        }
        let mut watcher = self
            .watcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if watcher.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Nothing has watched the files until now, so the next hand-out looks at them.
        self.changes.note_view();
        let weak = Arc::downgrade(self);
        let fallback = self
            .cfg
            .power_profile
            .group_watch_fallback_interval(self.cfg.relay_listen);
        let task = runtime.spawn(async move {
            let store_notify = store_change_notifier();
            let mut last_seq = store_change_seq();
            let mut first_pass = true;
            let mut last_refresh_failed = false;
            loop {
                if !first_pass {
                    let (close_notify, reconcile_notify) = {
                        let Some(inner) = weak.upgrade() else {
                            return;
                        };
                        if inner.closed.load(Ordering::Acquire) {
                            return;
                        }
                        (
                            Arc::clone(&inner.close_notify),
                            Arc::clone(&inner.reconcile_notify),
                        )
                    };
                    let notified = store_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let reconcile_notified = reconcile_notify.notified();
                    tokio::pin!(reconcile_notified);
                    reconcile_notified.as_mut().enable();
                    let closed = close_notify.notified();
                    tokio::pin!(closed);
                    closed.as_mut().enable();

                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    if inner.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let listeners_active = inner.lock_listeners().is_active();
                    let expiry_delay = {
                        let st = inner.lock_state();
                        let slot_deadlines: Vec<u64> = st
                            .slots
                            .values()
                            .filter(|l| !l.is_closed())
                            .filter_map(|l| {
                                l.lock_meta()
                                    .session_grant
                                    .as_ref()
                                    .map(|g| g.not_after_unix())
                            })
                            .collect();
                        let has_active_state = listeners_active
                            || st.slots.values().any(|l| !l.is_catch_up())
                            || !inner.pins_tx.borrow().is_empty();
                        let delay = next_expiry_delay_v2(
                            &st.book,
                            &inner.group_id,
                            slot_deadlines,
                            has_active_state,
                            current_unix_secs(),
                        );
                        if last_refresh_failed && delay == Some(Duration::from_millis(50)) {
                            Some(Duration::from_secs(1))
                        } else {
                            delay
                        }
                    };
                    drop(inner);

                    if store_change_seq() == last_seq {
                        tokio::select! {
                            biased;
                            () = &mut closed => return,
                            () = &mut reconcile_notified => {}
                            () = &mut notified => {}
                            () = async {
                                match expiry_delay {
                                    Some(d) => tokio::time::sleep(d).await,
                                    None => std::future::pending().await,
                                }
                            } => {}
                            () = async {
                                match fallback {
                                    Some(d) => tokio::time::sleep(d).await,
                                    None => std::future::pending().await,
                                }
                            } => {}
                        }
                    }
                }
                first_pass = false;
                last_seq = store_change_seq();
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                if inner.closed.load(Ordering::Acquire) {
                    return;
                }
                let (migrated, plan) = {
                    let mut st = inner.lock_state();
                    let migrated = match inner.refresh_locked(&mut st) {
                        Ok(migrated) => {
                            last_refresh_failed = false;
                            migrated
                        }
                        Err(err) => {
                            last_refresh_failed = true;
                            tracing::debug!(error = %err, "group v2 book refresh failed");
                            Vec::new()
                        }
                    };
                    let plan = inner.compute_listener_plans_locked(&mut st, current_unix_secs());
                    (migrated, plan)
                };
                inner.persist_migrated_inline(migrated);
                inner.reconcile_listeners(plan);
                inner.start_catch_up();
            }
        });
        *watcher = Some(task.abort_handle());
        self.track(task.abort_handle());
    }
}

async fn accept_loop_v2(weak: Weak<InnerV2>, mut listener: Box<dyn PathListener>, retry: bool) {
    loop {
        let mut stream = match listener.accept().await {
            Ok(s) => s,
            Err(RuntimeError::Closed) if !retry => return,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if weak.strong_count() == 0 {
                    return;
                }
                continue;
            }
        };
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.closed.load(Ordering::Acquire) {
            return;
        }
        let guard = match inner.admission.try_acquire_for_stream(
            stream.provider_id(),
            stream.peer_ip(),
            stream.peer_transport_id().as_deref(),
        ) {
            Ok(g) => g,
            Err(err) => {
                tracing::debug!(error = %err, "group v2 inbound not admitted");
                let _ = stream.close().await;
                continue;
            }
        };
        let task = tokio::spawn(async move {
            if let Err(err) = Arc::clone(&inner).accept_stream(stream, guard).await {
                tracing::debug!(error = %err, "group v2 inbound refused");
            }
        });
        if let Some(inner) = weak.upgrade() {
            inner.track(task.abort_handle());
        }
    }
}

impl InnerV2 {
    fn ensure_open(&self) -> Result<(), RuntimeError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(RuntimeError::Closed);
        }
        Ok(())
    }

    fn ensure_listener_allowed(&self) -> Result<(), RuntimeError> {
        let now = current_unix_secs();
        let book = self.view_book()?;
        match self.local_standing(&book, now) {
            Some((
                GroupMemberMode::Root | GroupMemberMode::Mesh | GroupMemberMode::Spoke,
                true,
                _,
            )) => Ok(()),
            Some((mode, is_inline, _)) => Err(CoreError::GroupModeDenied(format!(
                "local mode {mode:?} (inline={is_inline}) cannot accept inbound group v2 connections"
            ))
            .into()),
            None => Err(CoreError::GroupUnauthorized(
                "local device lacks active group v2 membership".to_owned(),
            )
            .into()),
        }
    }

    /// Resolves `(local_mode, is_inline, lapsed)`. A lapsed device may dial for a newer manifest;
    /// it admits no one and authorizes nothing.
    fn local_standing(&self, book: &GroupBook, now: u64) -> Option<(GroupMemberMode, bool, bool)> {
        let (gid, id, key) = (&self.group_id, &self.local_id, &self.local_static);
        local_group_mode(book, gid, id, key, now)
            .map(|(mode, is_inline)| (mode, is_inline, false))
            .or_else(|| {
                lapsed_group_mode(book, gid, id, key, now)
                    .map(|(mode, is_inline)| (mode, is_inline, true))
            })
    }

    /// The `expires_at` of the manifest this pool last read, if it has expired and may be replaced
    /// by a newer one.
    fn lapsed_since(&self) -> Option<String> {
        let (gid, id, key) = (&self.group_id, &self.local_id, &self.local_static);
        let st = self.lock_state();
        lapsed_group_mode(&st.book, gid, id, key, current_unix_secs())?;
        st.book.manifest_v2(gid).map(|m| m.expires_at.clone())
    }

    fn is_lapsed(&self) -> bool {
        self.lapsed_since().is_some()
    }

    /// Returns at once for a pool with a live manifest. A lapsed one first asks for a newer
    /// manifest, for as long as one dial and one write may take.
    async fn ensure_current(self: &Arc<Self>) -> Result<(), RuntimeError> {
        if !self.is_lapsed() {
            return Ok(());
        }
        self.ask_hubs();
        self.await_renewal().await;
        self.ensure_open()?;
        match self.lapsed_since() {
            Some(since) => Err(CoreError::GroupUnauthorized(lapse_reason(&since)).into()),
            None => Ok(()),
        }
    }

    /// Waits for a live manifest for as long as one dial and one write may take, or until no hub
    /// is being asked any more.
    async fn await_renewal(&self) {
        let mut progress = self.catch_up_progress.subscribe();
        let mut asked = self.catch_up_asked.subscribe();
        let wait = async {
            while self.is_lapsed() && !asked.borrow_and_update().is_empty() {
                tokio::select! {
                    _ = progress.changed() => {}
                    _ = asked.changed() => {}
                }
            }
        };
        let limit = self.cfg.dial_budget.saturating_add(self.cfg.write_timeout);
        let _ = timeout(limit, wait).await;
    }

    /// Keeps asking for a newer manifest in the background while the pool is lapsed.
    fn start_catch_up(self: &Arc<Self>) {
        if !self.is_lapsed() || self.catch_up_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let retry_max = match self.cfg.power_profile {
            PowerProfile::LowPower => CATCH_UP_RETRY_MAX_LOW_POWER,
            PowerProfile::Standard => CATCH_UP_RETRY_MAX,
        };
        // Members lapse at the same second; spread their retries.
        let spread = 1.0 + f64::from(self.local_static[0]) / 512.0;
        let task = tokio::spawn(async move {
            let mut retry = CATCH_UP_RETRY_MIN;
            let mut reported = None;
            loop {
                {
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    inner.ask_hubs();
                    inner.await_renewal().await;
                    let Some(since) = inner.lapsed_since() else {
                        inner.catch_up_started.store(false, Ordering::Release);
                        return;
                    };
                    if reported.as_ref() != Some(&since) {
                        let reason = lapse_reason(&since);
                        inner.emit_control(inner.audit(
                            &inner.local_id,
                            "group.manifest_v2",
                            reason,
                        ));
                        reported = Some(since);
                        retry = CATCH_UP_RETRY_MIN;
                    }
                }
                tokio::time::sleep(retry.mul_f64(spread)).await;
                retry = (retry * 2).min(retry_max);
            }
        });
        self.track(task.abort_handle());
    }

    /// Asks every root and mesh member that is not being asked already for a newer manifest. Each
    /// is asked in a task of its own, so a slow or unhelpful one holds back no other.
    fn ask_hubs(self: &Arc<Self>) {
        let targets = self.refresh_with_state(|st| {
            let now = current_unix_secs();
            let (Some((mode, is_inline, true)), Some(manifest)) = (
                self.local_standing(&st.book, now),
                st.book.manifest_v2(&self.group_id),
            ) else {
                return Ok(Vec::new());
            };
            let mut hubs: Vec<(bool, String)> = manifest
                .members
                .iter()
                .filter(|m| m.device_id != self.local_id && m.mode.is_hub())
                .filter(|m| {
                    let routes = st.mesh_routes_edges;
                    direction_allows_connect(mode, is_inline, m.mode, true, true, routes).is_ok()
                })
                .map(|m| (m.mode != GroupMemberMode::Root, m.device_id.clone()))
                .collect();
            hubs.sort();
            Ok(hubs)
        });
        let mut targets = match targets {
            Ok(targets) => targets,
            Err(err) => {
                tracing::debug!(error = %err, "group v2 catch-up could not read state");
                return;
            }
        };
        self.catch_up_asked.send_if_modified(|asked| {
            targets.retain(|(_, peer_id)| asked.insert(peer_id.clone()));
            !targets.is_empty()
        });
        for (is_mesh, peer_id) in targets {
            let asked = AskedHub {
                inner: Arc::clone(self),
                peer_id,
            };
            let task = tokio::spawn(async move {
                asked.inner.catch_up_from(&asked.peer_id, is_mesh).await;
            });
            self.track(task.abort_handle());
        }
    }

    /// Holds a link to `peer_id` until a live manifest is stored, or the peer has nothing more.
    async fn catch_up_from(self: &Arc<Self>, peer_id: &str, is_mesh: bool) {
        let mut progress = self.catch_up_progress.subscribe();
        let dialed = {
            let _mesh_slot = if is_mesh {
                self.catch_up_mesh.acquire().await.ok()
            } else {
                None
            };
            if !self.is_lapsed() {
                return;
            }
            self.link_for(peer_id).await
        };
        let link = match dialed {
            Ok(link) => link,
            Err(DialError::Offline(reason) | DialError::Failed(reason)) => {
                tracing::debug!(peer = %peer_id, %reason, "group v2 catch-up found no session");
                return;
            }
        };
        let wait = async {
            while self.is_lapsed() {
                tokio::select! {
                    () = link.cancelled() => return,
                    next = timeout(CATCH_UP_IDLE, progress.changed()) => {
                        if next.is_err() {
                            return;
                        }
                    }
                }
            }
        };
        let _ = timeout(CATCH_UP_LIMIT, wait).await;
        if link.is_catch_up() {
            self.remove_slot_and_close(&link);
        }
    }

    /// What a frame on the catch-up link `link` can move: the stored versions, and the epoch
    /// openings staged from it.
    fn catch_up_mark(&self, link: &LinkV2) -> (Option<GroupSeqV2>, usize) {
        let st = self.lock_state();
        let staged = st.staged_catchups.get(&link.id);
        (
            group_seq_v2_for(&st.book, &self.group_id),
            staged.map_or(0, |c| c.pages.len()),
        )
    }

    fn lock_state(&self) -> MutexGuard<'_, PoolStateV2> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_listeners(&self) -> MutexGuard<'_, ListenerStateV2> {
        self.listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn track(&self, handle: AbortHandle) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            handle.abort();
            return;
        }
        tasks.retain(|t| !t.is_finished());
        tasks.push(handle);
    }

    fn current_pins_snapshot_locked(&self, st: &PoolStateV2, now: u64) -> Vec<VerifiedMemberPinV2> {
        if local_group_mode(
            &st.book,
            &self.group_id,
            &self.local_id,
            &self.local_static,
            now,
        )
        .is_none()
        {
            return Vec::new();
        }
        unrevoked_member_pins(&st.book, &st.roster, &self.group_id, &self.local_id, now)
            .unwrap_or_default()
    }

    /// Fails when the local roster revokes the member `peer_id`.
    fn roster_ok_locked(&self, st: &PoolStateV2, peer_id: &str) -> Result<(), RuntimeError> {
        let manifest = st.book.manifest_v2(&self.group_id);
        let revoked = peer_id != self.local_id
            && manifest.is_some_and(|m| peer_revoked_here(&st.roster, m, peer_id, None));
        if revoked {
            return Err(CoreError::GroupMemberRevoked(peer_id.to_owned()).into());
        }
        Ok(())
    }

    fn publish_pins_locked(&self, st: &PoolStateV2, now: u64) {
        let pins = self.current_pins_snapshot_locked(st, now);
        self.pins_tx.send_if_modified(|cur| {
            if self.closed.load(Ordering::Acquire) || *cur == pins {
                false
            } else {
                *cur = pins;
                true
            }
        });
    }

    fn compute_listener_plans_locked(&self, st: &mut PoolStateV2, now: u64) -> ListenerPlanV2 {
        st.plan_gen += 1;
        let relay = relay_mailbox_plan_v2(
            &st.book,
            &self.group_id,
            &self.local_id,
            &self.local_static,
            now,
            self.cfg.relay_listen,
            st.mesh_routes_edges,
            &self.cfg.served_v1_relays,
        );
        #[cfg(feature = "p2p-iroh")]
        let p2p = p2p_v2_plan_v2(
            &st.book,
            &self.group_id,
            &self.local_id,
            &self.local_static,
            now,
            self.cfg.relay_listen,
            st.mesh_routes_edges,
            self.cfg.p2p_options.as_ref(),
        );
        ListenerPlanV2 {
            plan_gen: st.plan_gen,
            relay,
            #[cfg(feature = "p2p-iroh")]
            p2p,
        }
    }

    fn reconcile_listeners(self: &Arc<Self>, plan: ListenerPlanV2) {
        let mut needs_watcher_spawn = false;
        {
            let mut guard = self.lock_listeners();
            if self.closed.load(Ordering::Acquire) || plan.plan_gen <= guard.last_gen {
                return;
            }
            guard.last_gen = plan.plan_gen;
            guard.relay_mailboxes.retain(|key, current| {
                let keep = plan.relay.iter().any(|(k, url, secret)| {
                    k == key
                        && *url == current.url
                        && match (secret, &current.secret) {
                            (Some(a), Some(b)) => bool::from(a.ct_eq(&**b)),
                            (None, None) => true,
                            _ => false,
                        }
                });
                if !keep {
                    current.task.abort();
                }
                keep
            });
            #[cfg(feature = "p2p-iroh")]
            guard.p2p_mailboxes.retain(|key, current| {
                let keep = plan.p2p.iter().any(|(k, mode, secret)| {
                    k == key
                        && *mode == current.relay_mode
                        && bool::from(secret.ct_eq(&*current.secret))
                });
                if !keep {
                    *current
                        .secret_cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    current.task.abort();
                }
                keep
            });

            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let now = Instant::now();
                for (key, url, secret) in plan.relay {
                    if let Some(current) = guard.relay_mailboxes.get_mut(&key) {
                        if !current.task.is_finished() {
                            continue;
                        }
                        match current.retry_after {
                            None => {
                                current.retry_after = Some(now + MAILBOX_RETRY_DELAY);
                                continue;
                            }
                            Some(at) if now < at => continue,
                            Some(_) => {}
                        }
                    }
                    let task = rt.spawn(Self::run_relay_mailbox_v2(
                        Arc::downgrade(self),
                        url.clone(),
                        secret.clone(),
                    ));
                    self.track(task.abort_handle());
                    guard.relay_mailboxes.insert(
                        key,
                        MailboxListener {
                            url,
                            secret,
                            task: task.abort_handle(),
                            retry_after: None,
                        },
                    );
                }
                #[cfg(feature = "p2p-iroh")]
                for (key, relay_mode, secret) in plan.p2p {
                    if let Some(current) = guard.p2p_mailboxes.get_mut(&key) {
                        if !current.task.is_finished() {
                            continue;
                        }
                        match current.retry_after {
                            None => {
                                current.retry_after = Some(now + MAILBOX_RETRY_DELAY);
                                continue;
                            }
                            Some(at) if now < at => continue,
                            Some(_) => {}
                        }
                    }
                    let secret_cell = Arc::new(Mutex::new(Some(secret.clone())));
                    let task = rt.spawn(Self::run_p2p_mailbox_v2(
                        Arc::downgrade(self),
                        relay_mode.clone(),
                        Arc::clone(&secret_cell),
                    ));
                    self.track(task.abort_handle());
                    guard.p2p_mailboxes.insert(
                        key,
                        P2pMailboxListener {
                            relay_mode,
                            secret,
                            secret_cell,
                            task: task.abort_handle(),
                            retry_after: None,
                        },
                    );
                }
            } else {
                #[cfg(feature = "p2p-iroh")]
                let missing_p2p = plan.p2p.iter().any(|(k, _, _)| {
                    guard
                        .p2p_mailboxes
                        .get(k)
                        .is_none_or(|c| c.task.is_finished())
                });
                #[cfg(not(feature = "p2p-iroh"))]
                let missing_p2p = false;
                let missing_relay = plan.relay.iter().any(|(k, _, _)| {
                    guard
                        .relay_mailboxes
                        .get(k)
                        .is_none_or(|c| c.task.is_finished())
                });
                if missing_relay || missing_p2p {
                    needs_watcher_spawn = true;
                }
            }
        }
        if needs_watcher_spawn {
            self.reconcile_notify.notify_waiters();
        }
    }

    async fn run_relay_mailbox_v2(
        weak: Weak<Self>,
        url: String,
        secret: Option<Zeroizing<[u8; 32]>>,
    ) {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        {
            let _listeners = inner.lock_listeners();
            if inner.closed.load(Ordering::Acquire) {
                return;
            }
        }
        let auth = inner.cfg.relay_auth.clone();
        let power_profile = inner.cfg.power_profile;
        let identity = Arc::clone(&inner.identity);
        drop(inner);
        let bound: Result<(Box<dyn PathListener>, Option<V1MailboxClaim>), RuntimeError> =
            match secret {
                Some(secret) => {
                    let cfg = RelayV2ListenerConfig {
                        auth,
                        power_profile,
                        ..RelayV2ListenerConfig::default()
                    };
                    RelayV2Listener::bind_with_config(url, *secret, cfg)
                        .await
                        .map(|l| (Box::new(l) as Box<dyn PathListener>, None))
                }
                None => {
                    let signing = identity.signing_key();
                    let relay_pub = b64url_encode(signing.ed25519_public_bytes());
                    let host = relay_url_host(&url).unwrap_or_default();
                    match V1MailboxClaim::take(&relay_pub, &host) {
                        None => Err(RuntimeError::Protocol(
                            "relay mailbox held by another pool".to_owned(),
                        )),
                        Some(claim) => RelayListener::bind_with_config(
                            url,
                            None,
                            signing.ed25519_signing_key(),
                            auth,
                            RelayListenerConfig::new()
                                .with_power_profile(power_profile)
                                .without_reconnect(),
                        )
                        .await
                        .map(|l| (Box::new(l) as Box<dyn PathListener>, Some(claim))),
                    }
                }
            };
        match bound {
            Ok((listener, _claim)) => accept_loop_v2(weak, listener, false).await,
            Err(err) => tracing::debug!(error = %err, "group v2 relay mailbox not registered"),
        }
    }

    #[cfg(feature = "p2p-iroh")]
    async fn run_p2p_mailbox_v2(
        weak: Weak<Self>,
        relay_mode: P2pRelayMode,
        secret_cell: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
    ) {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        {
            let _listeners = inner.lock_listeners();
            if inner.closed.load(Ordering::Acquire) {
                return;
            }
        }
        let listener_port_mapping = inner
            .cfg
            .p2p_listener_port_mapping
            .or_else(|| (!inner.cfg.power_profile.p2p_port_mapping_default()).then_some(false));
        let options = build_group_p2p_v2_listener_options(
            relay_mode,
            inner.cfg.p2p_options.as_ref(),
            listener_port_mapping,
        );
        drop(inner);
        let cell = Arc::clone(&secret_cell);
        let secret_source: MailboxSecretSource = Arc::new(move || {
            cell.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        });
        match P2pV2Listener::bind(options, secret_source).await {
            Ok(listener) => accept_loop_v2(weak, Box::new(listener), false).await,
            Err(err) => tracing::debug!(error = %err, "group v2 iroh://v2 listener not bound"),
        }
    }

    fn attach_stream(
        self: &Arc<Self>,
        link: &Arc<LinkV2>,
        cfg: &TendrilStreamConfig,
        send_cap: String,
        recv_cap: String,
    ) -> Result<TendrilStream, RuntimeError> {
        if link.is_catch_up() {
            return Err(
                CoreError::GroupUnauthorized("group manifest has expired".to_owned()).into(),
            );
        }
        let session_padding = link.io.padding_policy();
        let padding = session_padding.as_ref().unwrap_or(&self.cfg.padding);
        let max_chunk_len = compute_max_chunk_len(link.wire, padding)?;
        let attach_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let reserved = TendrilStream::reserve_read(attach_id, cfg);
        link.attach_stream(Arc::clone(&reserved.attach))?;
        let check = self.app_send_check(send_cap, recv_cap);
        let auth = WriteAuthorityV2::new(self, link, check);
        Ok(TendrilStream::finish_attached(
            self,
            Arc::clone(link),
            self.group_id.clone(),
            reserved,
            auth,
            self.cfg.write_timeout,
            max_chunk_len,
        ))
    }

    pub(super) fn remove_slot_and_close(&self, link: &Arc<LinkV2>) {
        self.remove_slot(link);
        link.close_transport();
    }

    pub(super) fn remove_slot_and_shutdown(&self, link: &Arc<LinkV2>) {
        self.remove_slot(link);
        link.shutdown();
    }

    fn view_book(&self) -> Result<GroupBook, RuntimeError> {
        let (book, migrated) = {
            let mut st = self.lock_state();
            let migrated = self.refresh_locked(&mut st)?;
            (st.book.clone(), migrated)
        };
        self.persist_migrated_inline(migrated);
        Ok(book)
    }

    fn emit_control(&self, event: GroupV2Event) {
        if !self.events.push_control(event) {
            tracing::warn!("group v2 event queue full; dropping control event");
        }
    }

    /// Enqueues application data without blocking, keeping room for control events. A full
    /// queue drops the data and records an `Audit` event instead. `st` was refreshed after
    /// `store` was read from [`Changes::store`], and allows the data.
    fn emit_data_locked(
        &self,
        st: &PoolStateV2,
        store: u64,
        source: Arc<SourceV2>,
        payload: Vec<u8>,
    ) {
        if !self.events.has_room_for_data() {
            self.settle_locked(st, self.changes.key_since(store));
        }
        let sender = source.peer_id.clone();
        let event = GroupV2Event::AppData {
            sender_device_id: sender.clone(),
            payload,
        };
        if !self.events.push_data(event, source) {
            let ev = self.audit(
                &sender,
                &format!("group.send:{}", self.group_id),
                "event queue full; app data dropped".to_owned(),
            );
            self.emit_control(ev);
        }
    }

    /// Drops the waiting data of every sender that `st` no longer allows to send.
    fn settle_locked(&self, st: &PoolStateV2, key: Key) {
        if self.events.is_settled(key) {
            return;
        }
        let look = |source: &SourceV2| {
            let err = self.may_hand_out(st, source).err()?;
            Some(Refusal {
                subject: source.peer_id.clone(),
                reason: err.to_string(),
            })
        };
        self.events.settle(key, look, |lost, count| {
            self.audit_dropped(&lost.subject, count.into(), &lost.reason)
        });
    }

    /// Drops the messages that wait in a closed pool, also in its sessions. One event gives the
    /// number, with this device as its subject. Opening remaining frames runs outside `state`.
    fn close_events(&self) {
        let links: Vec<Arc<LinkV2>> = self.lock_state().readers.links().cloned().collect();
        for link in &links {
            link.shutdown();
            link.open_rest();
        }
        let mut st = self.lock_state();
        let in_sessions = st
            .readers
            .links()
            .map(|link| link.take_leftovers().lost())
            .sum();
        st.readers.clear();
        self.events.close(in_sessions, |lost| {
            tracing::warn!(
                group_id = self.group_id,
                %lost,
                "waiting messages dropped: the pool is closed"
            );
            self.audit_dropped(&self.local_id, lost, hand_out::POOL_CLOSED)
        });
    }

    fn audit_dropped(&self, subject: &str, lost: Lost, reason: &str) -> GroupV2Event {
        let cap = format!("group.send:{}", self.group_id);
        self.audit(
            subject,
            &cap,
            hand_out::dropped_text(lost, "messages", reason),
        )
    }

    fn next_event(&self) -> Next<GroupV2Event> {
        if self.closed.load(Ordering::Acquire) {
            self.events.next_control()
        } else {
            self.events.next(|| self.changes.key())
        }
    }

    /// Takes the next event of the queue. Data is checked against the stores as they are now if
    /// anything has changed since the last check. [`Next::Unsettled`] says that they cannot be
    /// read, which holds the data back.
    fn take_event(&self) -> Next<GroupV2Event> {
        if self.closed.load(Ordering::Acquire) {
            return self.events.next_control();
        }
        if self.events.data_is_next() {
            self.look_for_other_writers();
        }
        let mut next = self.next_event();
        while matches!(next, Next::Unsettled) {
            let mut st = self.lock_state();
            let migrated = match self.current_locked(&mut st) {
                Ok((key, migrated)) => {
                    self.settle_locked(&st, key);
                    migrated
                }
                Err(RuntimeError::Closed) => {
                    drop(st);
                    return self.events.next_control();
                }
                Err(err) => {
                    tracing::debug!(error = %err, "group v2 data held back");
                    return Next::Unsettled;
                }
            };
            drop(st);
            self.persist_migrated_inline(migrated);
            #[cfg(test)]
            super::fire(&self.before_pop);
            next = self.next_event();
        }
        next
    }

    /// A pool that does not poll its files looks at them before each hand-out of data, as another
    /// process can have written them.
    pub(super) fn look_for_other_writers(&self) {
        let cfg = &self.cfg;
        let polls = cfg
            .power_profile
            .group_watch_fallback_interval(cfg.relay_listen);
        if polls.is_some() {
            return;
        }
        let st = self.lock_state();
        let same_files = self.store.groups_stamp().and_then(|stamp| {
            Ok(stamp == st.stamp && self.store.roster_stamp()? == st.roster_stamp)
        });
        if !matches!(same_files, Ok(true)) {
            self.changes.note_view();
        }
    }

    /// Brings `st` up to date and returns the key of that.
    fn current_locked(
        &self,
        st: &mut PoolStateV2,
    ) -> Result<(Key, Vec<(String, V2PeerSecrets)>), RuntimeError> {
        let store = self.changes.store();
        let migrated = self.refresh_locked(st)?;
        Ok((self.changes.key_since(store), migrated))
    }

    /// Whether data that was accepted from `source` may still be handed out. A manifest or grant
    /// that ran out since does not matter, nor does the state of the link.
    fn may_hand_out(&self, st: &PoolStateV2, source: &SourceV2) -> Result<(), RuntimeError> {
        let manifest = st
            .book
            .manifest_v2(&self.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(self.group_id.clone()))?;
        let peer = source.peer_id.as_str();
        if peer_revoked_here(&st.roster, manifest, peer, Some(&source.peer_static)) {
            return Err(CoreError::GroupMemberRevoked(peer.to_owned()).into());
        }
        if manifest.min_wire_version == 1
            && !manifest.members.iter().any(|m| m.device_id == peer)
            && find_clean_roster_entry(&st.roster, &source.peer_static, u8::MAX).is_none()
        {
            return Err(roster_entry_missing().into());
        }
        st.book.check_accepted_data_v2(
            &self.group_id,
            &self.local_id,
            &self.local_static,
            st.last_local_grant.as_ref(),
            peer,
            &source.peer_static,
            source.lock_grant().as_deref(),
        )?;
        Ok(())
    }

    /// The source of the data that `link` brings now, to be taken when the data arrives. The caller
    /// holds the state lock.
    fn source_locked(&self, link: &LinkV2) -> Arc<SourceV2> {
        let view = self.changes.view();
        let mut kept = link.lock_source();
        if let Some((of, source)) = kept.as_ref()
            && *of == view
        {
            return Arc::clone(source);
        }
        let grant = link.lock_meta().session_grant.clone();
        let source = self.new_source(&link.peer_id, link.peer_static, grant);
        *kept = Some((view, Arc::clone(&source)));
        source
    }

    fn new_source(
        &self,
        peer_id: &str,
        peer_static: [u8; 32],
        grant: Option<VerifiedQuorumGrant>,
    ) -> Arc<SourceV2> {
        let source = Arc::new(SourceV2 {
            peer_id: peer_id.to_owned(),
            peer_static,
            grant: Mutex::new(grant.map(Arc::new)),
        });
        let mut sources = self.lock_sources();
        if sources.len() == sources.capacity() {
            sources.retain(|source| source.strong_count() > 0);
        }
        sources.push(Arc::downgrade(&source));
        source
    }

    fn lock_sources(&self) -> MutexGuard<'_, Vec<Weak<SourceV2>>> {
        self.sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `grant` is verified for a device, on whatever link and whether or not that link stays. It
    /// counts from now on for the data that waits from the device, unless that has a newer one.
    /// The caller holds the state lock.
    fn note_grant(&self, peer_id: &str, peer_static: &[u8; 32], grant: &VerifiedQuorumGrant) {
        let mut shared = None;
        self.lock_sources().retain(|source| {
            let Some(source) = source.upgrade() else {
                return false;
            };
            if source.peer_id == peer_id
                && source.peer_static == *peer_static
                && let Some(newest) = source.lock_grant().as_mut()
                && overrules(grant, newest)
            {
                *newest = Arc::clone(shared.get_or_insert_with(|| Arc::new(grant.clone())));
            }
            true
        });
        if shared.is_some() {
            self.changes.note_view();
        }
    }

    /// Verifies a grant that `peer_id` holds or is to hold, and notes it for what waits from the
    /// device. `replaces` is the grant of the link that it comes for, if there is one, and the
    /// replacement rule applies to it. Every quorum grant of a peer comes in here, so that none is
    /// missed at the hand-out. The caller holds the state lock and checks the mode of the grant and
    /// all else about the link after this, as the grant counts for what waits even if that refuses
    /// the link.
    fn take_grant_locked(
        &self,
        st: &PoolStateV2,
        (peer_id, peer_static): (&str, &[u8; 32]),
        grant: &QuorumGrant,
        replaces: Option<&VerifiedQuorumGrant>,
        now_unix: u64,
    ) -> Result<(VerifiedQuorumGrant, GrantReplacementAction), RuntimeError> {
        let not_found = || CoreError::GroupNotFound(self.group_id.clone());
        let manifest = st.book.manifest_v2(&self.group_id).ok_or_else(not_found)?;
        let pubs = st
            .book
            .pinned_root_pubs_v2(&self.group_id)
            .ok_or_else(not_found)?;
        let active_crl = st.book.active_crl_v2(&self.group_id);
        let verified = verify_quorum_grant(
            grant,
            manifest,
            pubs,
            active_crl,
            QuorumGrantVerifierRole::Hub {
                authenticated_remote_device_id: peer_id,
                authenticated_remote_static_pub: peer_static,
            },
            now_unix,
        )?;
        let action =
            check_quorum_grant_replacement(replaces, &verified, manifest, active_crl, now_unix)?;
        self.note_grant(peer_id, peer_static, &verified);
        Ok((verified, action))
    }

    /// Whether bytes that wait in a stream and came from `source` may be handed out.
    pub(super) fn look_at_stream(&self, source: &SourceV2) -> StreamLook {
        loop {
            let (looked, migrated) = {
                let mut st = self.lock_state();
                match self.current_locked(&mut st) {
                    Ok((key, migrated)) => match self.may_hand_out(&st, source) {
                        Ok(()) => (StreamLook::Allowed(key), migrated),
                        Err(err) => (StreamLook::Refused(err.to_string()), migrated),
                    },
                    Err(RuntimeError::Closed) => {
                        return StreamLook::Refused(hand_out::POOL_CLOSED.to_owned());
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "group v2 stream data held back");
                        return StreamLook::Unreadable;
                    }
                }
            };
            if migrated.is_empty() {
                return looked;
            }
            self.persist_migrated_inline(migrated);
        }
    }

    pub(super) fn audit_lost_bytes(&self, link: &LinkV2, count: usize, reason: &str) {
        self.audit_refused_data(link, hand_out::dropped_text(count.into(), "bytes", reason));
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn audit(&self, subject: &str, cap: &str, reason: String) -> GroupV2Event {
        GroupV2Event::Audit(AuditEvent {
            ts: current_unix_secs(),
            subject: subject.to_owned(),
            cap: cap.to_owned(),
            grant_nonce: None,
            allow: false,
            reason,
        })
    }

    /// `link` is over, and its reader takes nothing more from the session. What that still holds is
    /// checked as if it had just come in and queued, if it is the `turn` of the link. One event
    /// gives the number of what is dropped. Readers of later links of the peer go on after this.
    fn finish_reader(&self, link: &LinkV2, turn: bool) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        // Not under the state lock, which other links wait for.
        link.open_rest();
        let mut st = self.lock_state();
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut migrated = Vec::new();
        let data = link.take_leftovers();
        let mut lost = data.lost();
        if !lost.is_none() {
            let store = self.changes.store();
            let allowed = self
                .refresh_locked(&mut st)
                .and_then(|more| {
                    migrated = more;
                    let is_inline = st
                        .book
                        .manifest_v2(&self.group_id)
                        .is_some_and(|m| m.members.iter().any(|x| x.device_id == link.peer_id));
                    let grant = if is_inline {
                        None
                    } else {
                        link.leftovers.lock_grant().as_deref().cloned()
                    };
                    self.check_data_with_grant_locked(&st, link, grant.as_ref())
                })
                .and_then(|()| self.may_hand_out(&st, &link.leftovers));
            let reason = match allowed {
                Ok(()) if turn => {
                    self.settle_locked(&st, self.changes.key_since(store));
                    let events = data
                        .messages
                        .into_iter()
                        .map(|payload| GroupV2Event::AppData {
                            sender_device_id: link.peer_id.clone(),
                            payload,
                        });
                    let (full, reason) = self
                        .events
                        .push_all(events.collect(), &link.leftovers)
                        .unwrap_or((
                            0,
                            if data.dropped > 0 && !lost.more {
                                hand_out::NOT_CHECKED
                            } else {
                                hand_out::NOT_OPENED
                            },
                        ));
                    lost.count = full + data.dropped;
                    reason.to_owned()
                }
                Ok(()) => hand_out::LINK_REFUSED.to_owned(),
                Err(err) => err.to_string(),
            };
            if !lost.is_none() {
                self.emit_control(self.audit_dropped(&link.peer_id, lost, &reason));
            }
        }
        st.readers.remove(link.id);
        drop(st);
        self.persist_migrated_inline(migrated);
    }

    fn peer_lock(&self, peer: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .peer_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            locks
                .entry(peer.to_owned())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn healthy_link(&self, peer: &str) -> Option<Arc<LinkV2>> {
        self.lock_state()
            .slots
            .get(peer)
            .filter(|l| !l.is_closed())
            .cloned()
    }

    pub(super) fn remove_slot(&self, link: &Arc<LinkV2>) {
        link.closed.store(true, Ordering::Release);
        link.cancel.notify_waiters();
        let mut st = self.lock_state();
        st.staged_catchups.remove(&link.id);
        st.book.drop_pending_epoch_catchups_for_session(link.id);
        if st.slots.get(&link.peer_id).is_some_and(|l| l.id == link.id) {
            st.slots.remove(&link.peer_id);
        }
    }

    async fn nudge(&self, peer: &str) {
        let (Some(provider), Some((target, secret))) =
            (&self.wake, self.cfg.wake_targets.get(peer))
        else {
            return;
        };
        let now = current_unix_secs();
        let tag = secret.derive_tag(now);
        let _ = timeout(
            DEFAULT_WAKE_TIMEOUT,
            provider.notify_best_effort(target, &tag, now),
        )
        .await;
    }

    fn refresh_with_state<T>(
        &self,
        f: impl FnOnce(&mut PoolStateV2) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let (migrated, res) = {
            let mut st = self.lock_state();
            match self.refresh_locked(&mut st) {
                Ok(migrated) => (migrated, f(&mut st)),
                Err(err) => (Vec::new(), Err(err)),
            }
        };
        self.persist_migrated_inline(migrated);
        res
    }

    fn refresh_locked(
        &self,
        st: &mut PoolStateV2,
    ) -> Result<Vec<(String, V2PeerSecrets)>, RuntimeError> {
        let refreshed = self.reload_locked(st);
        self.changes.note_refresh(&self.group_id, &refreshed);
        refreshed
    }

    fn reload_locked(
        &self,
        st: &mut PoolStateV2,
    ) -> Result<Vec<(String, V2PeerSecrets)>, RuntimeError> {
        let roster_stamp = self.store.roster_stamp()?;
        let roster = if roster_stamp == st.roster_stamp {
            None
        } else {
            Some(self.store.load_roster()?)
        };
        let stamp = self.store.groups_stamp()?;
        let book = if stamp == st.stamp {
            None
        } else {
            Some(self.store.load_group_book()?)
        };
        let now = current_unix_secs();
        let manifest_expired = st
            .book
            .verified_member_pins_v2(&self.group_id, now)
            .is_err();
        let local_grant_expired = st
            .book
            .verified_local_grant_v2(&self.group_id)
            .is_some_and(|g| now >= g.not_after_unix());
        let slot_grant_expired = st.slots.values().any(|l| {
            !l.is_closed()
                && l.lock_meta()
                    .session_grant
                    .as_ref()
                    .is_some_and(|g| now >= g.not_after_unix())
        });
        if roster.is_none()
            && book.is_none()
            && !manifest_expired
            && !local_grant_expired
            && !slot_grant_expired
        {
            return Ok(Vec::new());
        }
        if let Some(roster) = roster {
            st.roster = roster;
            st.roster_stamp = roster_stamp;
            self.changes.note_view();
        }
        if let Some(mut new_book) = book {
            let prev_manifest = st.book.manifest_v2(&self.group_id).cloned();
            let prev_crl = st.book.active_crl_v2(&self.group_id).cloned();
            let prev_local_mode = local_group_mode(
                &st.book,
                &self.group_id,
                &self.local_id,
                &self.local_static,
                now,
            )
            .map(|(m, _)| m);
            let cur_manifest = new_book.manifest_v2(&self.group_id).cloned();
            let cur_crl = new_book.active_crl_v2(&self.group_id).cloned();
            let manifest_changed = match (prev_manifest.as_ref(), cur_manifest.as_ref()) {
                (Some(p), Some(c)) => (p.root_epoch, p.seq) != (c.root_epoch, c.seq),
                (None, Some(_)) | (Some(_), None) => true,
                (None, None) => false,
            };
            if manifest_changed {
                if let Some(gh) = cur_manifest
                    .as_ref()
                    .and_then(|_| new_book.genesis_hash_v2(&self.group_id))
                    .copied()
                {
                    st.staged_catchups.retain(|_, c| c.genesis_hash != gh);
                }
            } else {
                // Re-seed in-memory multi-page EpochBatch staging onto the reloaded book.
                let mut replay_ok = Vec::new();
                for (&sid, catchup) in &st.staged_catchups {
                    let bs_ref = catchup.bound_sender.as_ref().map(|(s, r)| (s.as_str(), *r));
                    let mut ok = true;
                    for (page, page_now) in &catchup.pages {
                        if new_book
                            .ingest_epoch_batch(
                                sid,
                                page,
                                &self.local_id,
                                &self.local_static,
                                *page_now,
                                bs_ref.is_some().then_some(self.group_id.as_str()),
                                None,
                                bs_ref,
                            )
                            .is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        replay_ok.push(sid);
                    }
                }
                st.staged_catchups.retain(|sid, _| replay_ok.contains(sid));
            }

            if let Some(current) = cur_manifest.as_ref() {
                self.emit_manifest_diff(prev_manifest.as_ref(), current);
                if let Some(m_self) = current
                    .members
                    .iter()
                    .find(|m| m.device_id == self.local_id)
                    && member_static_matches_v2(m_self, &self.local_static)
                {
                    let was_edge = matches!(
                        prev_local_mode,
                        Some(
                            GroupMemberMode::Spoke
                                | GroupMemberMode::Observer
                                | GroupMemberMode::Operator
                        )
                    );
                    if was_edge && m_self.mode.is_hub() {
                        st.promoted = true;
                        let target = (current.root_epoch, current.seq);
                        for link in st.slots.values() {
                            let mut meta = link.lock_meta();
                            if meta.evidenced_peer_version < target {
                                meta.promotion_push_hold = Some(target);
                            }
                        }
                    }
                }
            }
            if let Some(current_crl) = cur_crl.as_ref()
                && prev_crl.as_ref().is_none_or(|p| {
                    (p.root_epoch, p.seq) != (current_crl.root_epoch, current_crl.seq)
                })
            {
                self.emit_control(GroupV2Event::CrlUpdated {
                    root_epoch: current_crl.root_epoch,
                    seq: current_crl.seq,
                });
            }
            if let Some(grant) = new_book.verified_local_grant_v2(&self.group_id) {
                st.last_local_grant = Some(grant.clone());
            }
            st.book = new_book;
            st.stamp = stamp;
            self.changes.note_view();
        }
        Ok(self.sweep_locked(st))
    }

    fn emit_manifest_diff(&self, previous: Option<&GroupManifestV2>, current: &GroupManifestV2) {
        let Some(previous) = previous else {
            return;
        };
        if (previous.root_epoch, previous.seq) == (current.root_epoch, current.seq) {
            return;
        }
        self.emit_control(GroupV2Event::ManifestUpdated {
            root_epoch: current.root_epoch,
            seq: current.seq,
        });
        for member in &current.members {
            if !previous
                .members
                .iter()
                .any(|m| m.device_id == member.device_id)
            {
                self.emit_control(GroupV2Event::MemberJoined {
                    device_id: member.device_id.clone(),
                });
            }
        }
        for id in &current.revoked_members {
            if !previous.revoked_members.contains(id) {
                self.emit_control(GroupV2Event::MemberRevoked {
                    device_id: id.clone(),
                });
            }
        }
    }

    /// Executes Section 6.3 cascading sweep: unconditional edge-LRU migration/sweep BEFORE
    /// `session_grant_opt` closure, live inline-promotion upgrade, promoted-peer upgrade, and
    /// closing revoked/expired/quorum-lost/mode-denied sessions.
    fn sweep_locked(&self, st: &mut PoolStateV2) -> Vec<(String, V2PeerSecrets)> {
        let now = current_unix_secs();
        let gid = &self.group_id;
        let mesh_routes = st.mesh_routes_edges;

        let prev_pairwise: BTreeMap<String, V2PeerSecrets> = st
            .book
            .manifest_v2(gid)
            .map(|m| {
                m.members
                    .iter()
                    .filter_map(|mem| {
                        let s = st.book.pairwise_secrets_v2(gid, &mem.device_id)?.clone();
                        Some((mem.device_id.clone(), s))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let report = self
            .edge_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sweep_for_group(
                &mut st.book,
                gid,
                &self.local_id,
                &self.local_static,
                mesh_routes,
                now,
            );

        let migrated: Vec<(String, V2PeerSecrets)> = if report.migrated_to_inline > 0 {
            st.book
                .manifest_v2(gid)
                .map(|m| {
                    m.members
                        .iter()
                        .filter_map(|mem| {
                            if prev_pairwise.contains_key(&mem.device_id) {
                                return None;
                            }
                            let s = st.book.pairwise_secrets_v2(gid, &mem.device_id)?.clone();
                            Some((mem.device_id.clone(), s))
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let Some(manifest) = st.book.manifest_v2(gid).cloned() else {
            self.close_all_slots_locked(st);
            self.publish_pins_locked(st, now);
            return migrated;
        };
        let Some((local_mode, local_is_inline, lapsed)) = self.local_standing(&st.book, now) else {
            self.close_all_slots_locked(st);
            self.publish_pins_locked(st, now);
            return migrated;
        };
        let active_crl = st.book.active_crl_v2(gid);
        let mut doomed = Vec::new();
        for (peer_id, link) in &st.slots {
            if link.is_closed() || (lapsed && !link.is_catch_up()) {
                doomed.push(peer_id.clone());
                continue;
            }
            if link.wire < manifest.min_wire_version {
                doomed.push(peer_id.clone());
                continue;
            }
            if manifest.revoked_members.iter().any(|r| r == peer_id)
                || active_crl.is_some_and(|c| c.revoked_devices.iter().any(|r| r == peer_id))
                || peer_revoked_here(&st.roster, &manifest, peer_id, Some(&link.peer_static))
            {
                doomed.push(peer_id.clone());
                continue;
            }

            let cur_grant = link.lock_meta().session_grant.clone();
            if let Some(inline_member) = manifest.members.iter().find(|m| &m.device_id == peer_id) {
                if !member_static_matches_v2(inline_member, &link.peer_static) {
                    doomed.push(peer_id.clone());
                    continue;
                }
                if direction_allows_connect(
                    local_mode,
                    local_is_inline,
                    inline_member.mode,
                    true,
                    link.is_local_initiator,
                    mesh_routes,
                )
                .is_err()
                {
                    doomed.push(peer_id.clone());
                    continue;
                }
                // Hub-side live inline promotion upgrade or promoted-peer clearing session_grant.
                let mut meta = link.lock_meta();
                let changed = meta.session_grant.is_some()
                    || meta.local_mode != local_mode
                    || meta.peer_mode != inline_member.mode;
                meta.session_grant = None;
                meta.local_mode = local_mode;
                meta.peer_mode = inline_member.mode;
                drop(meta);
                if changed || cur_grant.is_some() {
                    link.io.set_group_session_binding(
                        Some(gid.clone()),
                        Some(local_mode),
                        Some(inline_member.mode),
                    );
                }
            } else {
                // Peer is un-membered; must hold a live-valid session QuorumGrant.
                let Some(vg) = cur_grant else {
                    doomed.push(peer_id.clone());
                    continue;
                };
                if reverify_quorum_grant_live(&vg, &manifest, active_crl, now).is_err() {
                    doomed.push(peer_id.clone());
                    continue;
                }
                if manifest.min_wire_version == 1
                    && find_clean_roster_entry(&st.roster, &link.peer_static, link.wire).is_none()
                {
                    doomed.push(peer_id.clone());
                    continue;
                }
                if direction_allows_connect(
                    local_mode,
                    local_is_inline,
                    vg.grant().mode,
                    false,
                    link.is_local_initiator,
                    mesh_routes,
                )
                .is_err()
                {
                    doomed.push(peer_id.clone());
                    continue;
                }
                let mut meta = link.lock_meta();
                let changed = meta.local_mode != local_mode || meta.peer_mode != vg.grant().mode;
                meta.local_mode = local_mode;
                meta.peer_mode = vg.grant().mode;
                drop(meta);
                if changed {
                    link.io.set_group_session_binding(
                        Some(gid.clone()),
                        Some(local_mode),
                        Some(vg.grant().mode),
                    );
                }
            }
        }
        for id in doomed {
            if let Some(link) = st.slots.remove(&id) {
                st.staged_catchups.remove(&link.id);
                st.book.drop_pending_epoch_catchups_for_session(link.id);
                link.close_transport();
                self.edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .purge_peer(gid, &id);
            }
        }
        if !lapsed {
            // The checks above passed under a live manifest, so these are full links now.
            for link in st.slots.values() {
                link.catch_up.store(false, Ordering::Release);
            }
        }
        let refused: Vec<_> = st
            .slots
            .values()
            .filter(|link| self.settle_held_locked(st, link))
            .cloned()
            .collect();
        for link in refused {
            st.slots.remove(&link.peer_id);
            st.staged_catchups.remove(&link.id);
            st.book.drop_pending_epoch_catchups_for_session(link.id);
            link.close_transport();
        }
        self.publish_pins_locked(st, now);
        migrated
    }

    fn close_all_slots_locked(&self, st: &mut PoolStateV2) {
        st.staged_catchups.clear();
        for (_, link) in st.slots.drain() {
            st.book.drop_pending_epoch_catchups_for_session(link.id);
            link.close_transport();
        }
        self.edge_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .purge_group(&self.group_id);
    }

    fn persist_migrated_inline(&self, migrated: Vec<(String, V2PeerSecrets)>) {
        if migrated.is_empty() {
            return;
        }
        #[cfg(test)]
        super::fire(&self.before_persist_migrated);
        let gid = self.group_id.clone();
        let _ = self.store.update_group_book(|book| {
            for (peer_id, secrets) in migrated {
                if book.pairwise_secrets_v2(&gid, &peer_id).is_none() {
                    let _ = book.set_pairwise_secrets_v2(&gid, &peer_id, secrets);
                }
            }
            Ok(())
        });
    }

    fn update_edge_cache_grant(
        &self,
        link: &LinkV2,
        verified: &VerifiedQuorumGrant,
        now_unix: u64,
    ) {
        let mut cache = self
            .edge_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(existing) = cache.peek(&self.group_id, &link.peer_id).cloned() else {
            return;
        };
        let _ = cache.insert(
            &self.group_id,
            &link.peer_id,
            existing.peer_static_pub,
            verified.grant().mode,
            existing.secrets,
            &verified.grant().nonce,
            verified.not_after_unix(),
            now_unix,
        );
    }

    fn write_authority(&self, link: &LinkV2, check: &AuthorityCheckV2) -> Result<(), RuntimeError> {
        let now = current_unix_secs();
        self.refresh_with_state(|st| {
            if !is_current_link(st, link) {
                Err(RuntimeError::Closed)
            } else {
                check(&st.book, &st.roster, link, st.mesh_routes_edges, now)
            }
        })
    }

    fn app_send_check(&self, send_cap: String, recv_cap: String) -> Arc<AuthorityCheckV2> {
        let gid = self.group_id.clone();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        Arc::new(move |book, roster, link, _mesh_routes_edges, now| {
            let session_grant = link.lock_meta().session_grant.clone();
            let manifest = book
                .manifest_v2(&gid)
                .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
            if manifest.min_wire_version == 1
                && session_grant.is_some()
                && find_clean_roster_entry(roster, &link.peer_static, link.wire).is_none()
            {
                return Err(CoreError::GroupUnauthorized(
                    "min_wire_version == 1 QuorumGrant peer missing active Roster entry".to_owned(),
                )
                .into());
            }
            book.authorize_group_v2(
                &gid,
                &local_id,
                &local_static,
                &local_id,
                session_grant.as_ref(),
                &send_cap,
                now,
            )?;
            book.authorize_group_v2(
                &gid,
                &local_id,
                &local_static,
                &link.peer_id,
                session_grant.as_ref(),
                &recv_cap,
                now,
            )?;
            Ok(())
        })
    }

    fn admin_secret_check(&self, for_edge_bootstrap: bool) -> Arc<AuthorityCheckV2> {
        let gid = self.group_id.clone();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        Arc::new(move |book, roster, link, _mesh_routes_edges, now| {
            let meta = link.lock_meta();
            let peer_mode = meta.peer_mode;
            let session_grant = meta.session_grant.clone();
            drop(meta);
            let manifest = book
                .manifest_v2(&gid)
                .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
            if manifest.min_wire_version != 2 {
                return Err(CoreError::GroupRendezvousMismatch(
                    "0x0B/0x0F requires min_wire_version == 2".to_owned(),
                )
                .into());
            }
            book.authorize_group_v2(
                &gid,
                &local_id,
                &local_static,
                &local_id,
                session_grant.as_ref(),
                &format!("group.admin:{gid}"),
                now,
            )?;
            if for_edge_bootstrap {
                if peer_mode.is_hub() {
                    return Err(CoreError::GroupModeDenied(
                        "0x0F forbidden for root or mesh".to_owned(),
                    )
                    .into());
                }
                if peer_mode == GroupMemberMode::Operator
                    && has_active_roster_pair(roster, &link.peer_static)
                {
                    return Err(CoreError::GroupModeDenied(
                        "0x0F withheld from Roster-paired operator per R11".to_owned(),
                    )
                    .into());
                }
            } else if !peer_mode.is_hub() {
                return Err(CoreError::GroupModeDenied(
                    "0x0B restricted to root or mesh".to_owned(),
                )
                .into());
            }
            Ok(())
        })
    }

    fn bundle_send_check(&self, kind: GroupBundleKind) -> Arc<AuthorityCheckV2> {
        let gid = self.group_id.clone();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        Arc::new(move |book, roster, link, mesh_routes_edges, now| {
            let meta = link.lock_meta();
            let peer_mode = meta.peer_mode;
            let session_grant = meta.session_grant.clone();
            drop(meta);
            reverify_link_authorized(
                book,
                roster,
                &gid,
                &local_id,
                &local_static,
                link,
                session_grant.as_ref(),
                mesh_routes_edges,
                now,
            )?;
            if matches!(
                kind,
                GroupBundleKind::ManifestV2
                    | GroupBundleKind::EpochBatch
                    | GroupBundleKind::QuorumCrl
                    | GroupBundleKind::GroupSyncSummary
            ) {
                let Some((local_mode, _)) =
                    local_group_mode(book, &gid, &local_id, &local_static, now)
                else {
                    return Err(CoreError::GroupUnauthorized(
                        "local membership missing".to_owned(),
                    )
                    .into());
                };
                if !local_mode.is_hub() {
                    return Err(CoreError::GroupModeDenied(
                        "bundle kind requires root or mesh sender".to_owned(),
                    )
                    .into());
                }
                if kind == GroupBundleKind::GroupSyncSummary && !peer_mode.is_hub() {
                    return Err(CoreError::GroupModeDenied(
                        "GroupSyncSummary requires hub peer".to_owned(),
                    )
                    .into());
                }
            }
            Ok(())
        })
    }

    async fn deliver_to_peer<F, Fut>(
        self: &Arc<Self>,
        peer_id: &str,
        check: Arc<AuthorityCheckV2>,
        op: F,
    ) -> Delivery
    where
        F: FnOnce(Arc<LinkV2>, WriteAuthorityV2) -> Fut,
        Fut: std::future::Future<Output = Result<(), RuntimeError>>,
    {
        let link = match self.link_for(peer_id).await {
            Ok(link) => link,
            Err(DialError::Offline(reason)) => {
                tracing::debug!(peer = %peer_id, %reason, "group v2 peer offline");
                return Delivery::Offline;
            }
            Err(DialError::Failed(err)) => return Delivery::Failed(err),
        };
        let auth = WriteAuthorityV2::new(self, &link, check);
        match auth.verify() {
            Ok(()) => {}
            Err(RuntimeError::Closed) => return Delivery::Failed("session closed".to_owned()),
            Err(err) => return Delivery::Failed(err.to_string()),
        }
        let write = timeout(self.cfg.write_timeout, op(Arc::clone(&link), auth.clone()));
        let res = tokio::select! {
            biased;
            () = link.cancelled() => return Delivery::Failed("session closed".to_owned()),
            res = write => res,
        };
        match res {
            Ok(Ok(())) => Delivery::Delivered,
            Ok(Err(RuntimeError::Closed)) if auth.was_denied() => {
                Delivery::Failed("session closed".to_owned())
            }
            Ok(Err(err)) if auth.was_denied() => Delivery::Failed(err.to_string()),
            Ok(Err(err)) => {
                self.remove_slot(&link);
                link.close_transport();
                Delivery::Failed(err.to_string())
            }
            Err(_) => {
                self.remove_slot(&link);
                link.close_transport();
                Delivery::Failed("write timed out".to_owned())
            }
        }
    }

    async fn sync_peer(self: &Arc<Self>, peer_id: &str) -> Delivery {
        let link = match self.link_for(peer_id).await {
            Ok(link) => link,
            Err(DialError::Offline(reason)) => {
                return Delivery::Offline.with_debug(peer_id, reason);
            }
            Err(DialError::Failed(err)) => return Delivery::Failed(err),
        };
        if link.is_push_held() {
            return Delivery::Delivered;
        }
        let res = self.push_state_to_link(&link, false, true).await;
        match res {
            Ok(()) => Delivery::Delivered,
            Err(err) => Delivery::Failed(err.to_string()),
        }
    }

    async fn link_for(self: &Arc<Self>, peer_id: &str) -> Result<Arc<LinkV2>, DialError> {
        if let Some(link) = self.healthy_link(peer_id) {
            return Ok(link);
        }
        let lock = self.peer_lock(peer_id);
        let _guard = lock.lock().await;
        if let Some(link) = self.healthy_link(peer_id) {
            return Ok(link);
        }
        let _permit = self
            .dial_sem
            .acquire()
            .await
            .map_err(|_| DialError::Failed("pool closed".to_owned()))?;
        self.dial(peer_id).await
    }

    async fn dial(self: &Arc<Self>, peer_id: &str) -> Result<Arc<LinkV2>, DialError> {
        let failed = |e: RuntimeError| DialError::Failed(e.to_string());
        let now = current_unix_secs();
        let persisted_roster = self.store.load_roster().map_err(failed)?;
        let (member, group_seq, local_grant, plans) = self
            .refresh_with_state(|st| {
                let Some((local_mode, local_is_inline, lapsed)) =
                    self.local_standing(&st.book, now)
                else {
                    return Err(RuntimeError::Protocol("local membership missing".to_owned()));
                };
                let manifest = st
                    .book
                    .manifest_v2(&self.group_id)
                    .ok_or_else(|| RuntimeError::Protocol("group not found".to_owned()))?;
                if manifest.revoked_members.iter().any(|r| r == peer_id)
                    || st
                        .book
                        .active_crl_v2(&self.group_id)
                        .is_some_and(|c| c.revoked_devices.iter().any(|r| r == peer_id))
                    || peer_revoked_here(&st.roster, manifest, peer_id, None)
                {
                    return Err(RuntimeError::Protocol("peer revoked".to_owned()));
                }
                let member = manifest
                    .members
                    .iter()
                    .find(|m| m.device_id == peer_id)
                    .cloned()
                    .ok_or_else(|| {
                        RuntimeError::Protocol(
                            "cannot dial un-membered QuorumGrant peer".to_owned(),
                        )
                    })?;
                check_catch_up_peer(lapsed, member.mode)?;
                direction_allows_connect(
                    local_mode,
                    local_is_inline,
                    member.mode,
                    true,
                    true,
                    st.mesh_routes_edges,
                )?;

                let peer_static = b64url_decode_array::<32>(&member.static_pub)?;
                let peer_signing_hash = b64url_decode_array::<32>(&member.signing_pub_hash)?;
                let roster_key_opt = find_clean_roster_entry(&persisted_roster, &peer_static, 2);
                if manifest.min_wire_version == 1 && !local_is_inline && roster_key_opt.is_none() {
                    return Err(RuntimeError::Protocol(
                        "min_wire_version == 1 QuorumGrant requires active ordinary Roster entry"
                            .to_owned(),
                    ));
                }
                let local_grant = if local_is_inline {
                    None
                } else {
                    st.book.local_grant_v2(&self.group_id).cloned()
                };
                let group_seq = group_seq_v2_for(&st.book, &self.group_id)
                    .ok_or_else(|| RuntimeError::Protocol("missing group seq".to_owned()))?;

                let mut plans = Vec::new();
                let mut inline_roster = Roster::new();
                inline_roster.insert_pinned_host(
                    member.device_id.clone(),
                    member.name.clone(),
                    peer_static,
                    None,
                    0,
                    Vec::new(),
                )?;
                inline_roster.pin_signing_hash(&member.device_id, peer_signing_hash)?;

                // (1) Cached per-group pairwise V2PeerSecrets.
                if let Some(pw) = st.book.pairwise_secrets_v2(&self.group_id, peer_id) {
                    let mut r = inline_roster.clone();
                    r.upgrade_peer_to_v2(&member.device_id, pw.clone())?;
                    plans.push(DialPlan::WireV2 {
                        secret: *pw.reconnect_secret(),
                        mailbox: dial_mailbox_for_plan(
                            &st.book,
                            &self.group_id,
                            local_mode,
                            peer_id,
                            member.mode,
                            manifest,
                        ),
                        hints: member.endpoints.clone(),
                        target_host_id: member.device_id.clone(),
                        roster: r,
                        kind: V2AdmitKind::WireV2InlinePairwise {
                            peer_device_id: peer_id.to_owned(),
                        },
                    });
                }

                // (2) Held bootstrap secret (min_wire_version == 2 only).
                if manifest.min_wire_version == 2 {
                    let rv_secrets = st
                        .book
                        .secrets_v2(&self.group_id)
                        .filter(|s| s.seq() == manifest.seq);
                    let genesis_hash = st.book.genesis_hash_v2(&self.group_id).copied();

                    if local_mode.is_hub() && member.mode.is_hub() {
                        if let Some(rv) = rv_secrets {
                            let pair = derive_pair_bootstrap(
                                rv.group_rendezvous_key(),
                                rv.seq(),
                                &self.local_id,
                                peer_id,
                            );
                            let mb = tendril_core::group::derive_group_mailbox_secret(
                                rv.group_rendezvous_key(),
                                rv.seq(),
                                peer_id,
                            );
                            let mut r = inline_roster.clone();
                            r.upgrade_peer_to_v2(
                                &member.device_id,
                                V2PeerSecrets::new(*pair, *mb),
                            )?;
                            plans.push(DialPlan::WireV2 {
                                secret: *pair,
                                mailbox: Some(mb),
                                hints: member.endpoints.clone(),
                                target_host_id: member.device_id.clone(),
                                roster: r,
                                kind: V2AdmitKind::WireV2PairBootstrap {
                                    peer_device_id: peer_id.to_owned(),
                                    seq: rv.seq(),
                                },
                            });
                        } else if st.book.edge_secrets_outbound_only(&self.group_id)
                            && member.mode == GroupMemberMode::Root
                            && let Some(edge) = st
                                .book
                                .edge_secrets_v2(&self.group_id)
                                .filter(|s| s.rv_seq() == manifest.rv_seq)
                            && let Ok(mb) =
                                tendril_core::group_v2::derive_group_edge_mailbox_secret(
                                    edge.edge_bootstrap(),
                                    edge.rv_seq(),
                                    peer_id,
                                )
                        {
                            let mut r = inline_roster.clone();
                            r.upgrade_peer_to_v2(
                                &member.device_id,
                                V2PeerSecrets::new(*edge.edge_bootstrap(), *mb),
                            )?;
                            plans.push(DialPlan::WireV2 {
                                secret: *edge.edge_bootstrap(),
                                mailbox: Some(mb),
                                hints: member.endpoints.clone(),
                                target_host_id: member.device_id.clone(),
                                roster: r,
                                kind: V2AdmitKind::WireV2EdgeBootstrap {
                                    rv_seq: edge.rv_seq(),
                                },
                            });
                        }
                    } else if local_mode == GroupMemberMode::Root
                        && member.mode == GroupMemberMode::Spoke
                    {
                        if let (Some(rv), Some(gh)) = (rv_secrets, genesis_hash)
                            && let Ok(edge_key) = derive_edge_bootstrap(
                                rv.group_rendezvous_key(),
                                &gh,
                                &self.group_id,
                            )
                            && let Ok(mb) =
                                tendril_core::group_v2::derive_group_edge_mailbox_secret(
                                    &edge_key,
                                    manifest.rv_seq,
                                    peer_id,
                                )
                        {
                            let mut r = inline_roster.clone();
                            r.upgrade_peer_to_v2(
                                &member.device_id,
                                V2PeerSecrets::new(*edge_key, *mb),
                            )?;
                            plans.push(DialPlan::WireV2 {
                                secret: *edge_key,
                                mailbox: Some(mb),
                                hints: member.endpoints.clone(),
                                target_host_id: member.device_id.clone(),
                                roster: r,
                                kind: V2AdmitKind::WireV2EdgeBootstrap {
                                    rv_seq: manifest.rv_seq,
                                },
                            });
                        }
                    } else if is_edge_mode(local_mode)
                        && member.mode.is_hub()
                        && let Some(edge) = st
                            .book
                            .edge_secrets_v2(&self.group_id)
                            .filter(|s| s.rv_seq() == manifest.rv_seq)
                        && let Ok(mb) = tendril_core::group_v2::derive_group_edge_mailbox_secret(
                            edge.edge_bootstrap(),
                            edge.rv_seq(),
                            peer_id,
                        )
                    {
                        let mut r = inline_roster.clone();
                        r.upgrade_peer_to_v2(
                            &member.device_id,
                            V2PeerSecrets::new(*edge.edge_bootstrap(), *mb),
                        )?;
                        plans.push(DialPlan::WireV2 {
                            secret: *edge.edge_bootstrap(),
                            mailbox: Some(mb),
                            hints: member.endpoints.clone(),
                            target_host_id: member.device_id.clone(),
                            roster: r,
                            kind: V2AdmitKind::WireV2EdgeBootstrap {
                                rv_seq: edge.rv_seq(),
                            },
                        });
                    }
                }

                // (3) Active v1-CRL-clean ordinary persisted Roster fallback (min_wire_version <= 2).
                if let Some(ref rkey) = roster_key_opt
                    && let Some(entry) = persisted_roster.get(rkey)
                    && let Some(v2_sec) = entry.v2_secrets.as_ref()
                {
                    let mut r = Roster::new();
                    r.insert_pinned_host(
                        rkey.clone(),
                        entry.name.clone(),
                        entry.static_pub,
                        entry.signing_pub.clone(),
                        entry.rotation_seq,
                        entry.relay_hints.clone(),
                    )?;
                    if entry.signing_pub.is_none() {
                        r.pin_signing_hash(rkey, peer_signing_hash)?;
                    }
                    r.upgrade_peer_to_v2(rkey, v2_sec.clone())?;
                    let mut hints = member.endpoints.clone();
                    for h in &entry.relay_hints {
                        if !hints.contains(h) {
                            hints.push(h.clone());
                        }
                    }
                    plans.push(DialPlan::WireV2 {
                        secret: *v2_sec.reconnect_secret(),
                        mailbox: Some(Zeroizing::new(*v2_sec.mailbox_secret())),
                        hints,
                        target_host_id: rkey.clone(),
                        roster: r,
                        kind: V2AdmitKind::WireV2OrdinaryRoster {
                            roster_key: rkey.clone(),
                            peer_device_id: peer_id.to_owned(),
                        },
                    });
                }

                // Wire v1 allowed when manifest.min_wire_version == 1.
                if manifest.min_wire_version == 1 {
                    if let Some(ref rkey) = roster_key_opt
                        && let Some(entry) = persisted_roster.get(rkey)
                        && entry.min_wire_version <= 1
                    {
                        let mut r = Roster::new();
                        r.insert_pinned_host(
                            rkey.clone(),
                            entry.name.clone(),
                            entry.static_pub,
                            entry.signing_pub.clone(),
                            entry.rotation_seq,
                            entry.relay_hints.clone(),
                        )?;
                        if entry.signing_pub.is_none() {
                            r.pin_signing_hash(rkey, peer_signing_hash)?;
                        }
                        let mut hints = member.endpoints.clone();
                        for h in &entry.relay_hints {
                            if !hints.contains(h) {
                                hints.push(h.clone());
                            }
                        }
                        plans.push(DialPlan::WireV1 {
                            hints,
                            target_host_id: rkey.clone(),
                            roster: r,
                            kind: if local_is_inline {
                                V2AdmitKind::WireV1Inline
                            } else {
                                V2AdmitKind::WireV1Roster
                            },
                        });
                    } else if local_is_inline && persisted_roster.pairing_floor(&peer_static) <= 1 {
                        plans.push(DialPlan::WireV1 {
                            hints: member.endpoints.clone(),
                            target_host_id: member.device_id.clone(),
                            roster: inline_roster,
                            kind: V2AdmitKind::WireV1Inline,
                        });
                    }
                }

                if plans.is_empty() {
                    return Err(RuntimeError::Protocol(
                        "no usable v2 or v1 dial secret".to_owned(),
                    ));
                }
                Ok((member, group_seq, local_grant, plans))
            })
            .map_err(failed)?;

        let deadline = Instant::now() + self.cfg.dial_budget;
        let mut last = "no usable endpoint".to_owned();
        for plan in plans {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let (kind, needs_commit, mailbox, plan_hints) = match &plan {
                DialPlan::WireV2 {
                    kind,
                    mailbox,
                    hints,
                    ..
                } => (
                    kind.clone(),
                    kind.needs_bootstrap_commit(),
                    mailbox.as_deref(),
                    hints.as_slice(),
                ),
                DialPlan::WireV1 { kind, hints, .. } => {
                    (kind.clone(), false, None, hints.as_slice())
                }
            };
            let v2_relay = mailbox.is_some();
            let v2_p2p = cfg!(feature = "p2p-iroh") && v2_relay;
            let candidates = candidates_from_hints(plan_hints, v2_relay, v2_p2p);
            if candidates.is_empty() {
                last = "no usable endpoint".to_owned();
                continue;
            }
            let dialers = self.dialers_for(mailbox, mailbox, &member.relay_pub);
            match self
                .dial_once(
                    plan,
                    &dialers,
                    candidates,
                    group_seq.clone(),
                    local_grant.clone(),
                    left,
                )
                .await
            {
                Ok(accepted) => {
                    let (link, kept) = self
                        .install(
                            accepted,
                            self.local_id.clone(),
                            true,
                            kind.clone(),
                            group_seq.clone(),
                            local_grant.clone(),
                        )
                        .map_err(failed)?;
                    if kept
                        && needs_commit
                        && let Err(err) = link.io.send_commit_cover().await
                    {
                        self.remove_slot(&link);
                        link.close_transport();
                        return Err(DialError::Failed(err.to_string()));
                    }
                    if kept {
                        if let V2AdmitKind::WireV2OrdinaryRoster { roster_key, .. } = &kind {
                            let rk = roster_key.clone();
                            let _ = self.store.run(|s| {
                                s.update_roster(|r| {
                                    r.set_peer_min_wire_version(&rk, 2)?;
                                    Ok(())
                                })
                            });
                        }
                        let weak = Arc::downgrade(self);
                        let pushed = Arc::clone(&link);
                        let push_task = tokio::spawn(async move {
                            let Some(inner) = weak.upgrade() else {
                                return;
                            };
                            if let Err(err) = inner.push_state_to_link(&pushed, true, false).await {
                                tracing::debug!(error = %err, "initiator group v2 push failed");
                            }
                        });
                        self.track(push_task.abort_handle());
                    }
                    return Ok(link);
                }
                Err(err) => last = err.to_string(),
            }
        }
        Err(DialError::Offline(last))
    }

    fn dialers_for(
        &self,
        mailbox: Option<&[u8; 32]>,
        p2p_mailbox: Option<&[u8; 32]>,
        relay_pub: &str,
    ) -> Vec<Arc<dyn PathDialer>> {
        let mut dialers = self.cfg.dialers.clone();
        let position = dialers
            .iter()
            .position(|d| d.provider_id() == tendril_core::policy::ProviderId::Relay);
        let sibling: Arc<dyn PathDialer> = Arc::new(super::SiblingRelayDialer {
            v1: position.map(|i| Arc::clone(&dialers[i])),
            v2: mailbox.map(|m| RelayV2Dialer::new(*m).with_auth(self.cfg.relay_auth.clone())),
            relay_pub: relay_pub.to_owned(),
        });
        match position {
            Some(i) => dialers[i] = sibling,
            None => dialers.push(sibling),
        }
        #[cfg(feature = "p2p-iroh")]
        {
            let p2p_pos = dialers
                .iter()
                .position(|d| d.provider_id() == tendril_core::policy::ProviderId::P2p);
            if p2p_pos.is_some() || self.cfg.p2p_options.is_some() {
                let v2 = p2p_mailbox.map(|m| {
                    let key = Zeroizing::new(*m);
                    let source: MailboxSecretSource = Arc::new(move || Some(key.clone()));
                    let base_opts = self
                        .cfg
                        .p2p_options
                        .clone()
                        .unwrap_or_else(|| P2pOptions::for_dialer(P2pRelayMode::N0Public));
                    P2pV2Dialer::new(base_opts, source)
                });
                let sibling_p2p: Arc<dyn PathDialer> = Arc::new(SiblingP2pDialer {
                    v1: p2p_pos.map(|i| Arc::clone(&dialers[i])),
                    v2,
                });
                match p2p_pos {
                    Some(i) => dialers[i] = sibling_p2p,
                    None => dialers.push(sibling_p2p),
                }
            }
        }
        #[cfg(not(feature = "p2p-iroh"))]
        let _ = p2p_mailbox;
        dialers
    }

    async fn dial_once(
        self: &Arc<Self>,
        plan: DialPlan,
        dialers: &[Arc<dyn PathDialer>],
        candidates: Vec<CandidateEndpoint>,
        group_seq: GroupSeqV2,
        local_grant: Option<QuorumGrant>,
        budget: Duration,
    ) -> Result<AcceptedV2, RuntimeError> {
        let identity = Arc::clone(&self.identity);
        let padding = self.cfg.padding.clone();
        let dialed = match plan {
            DialPlan::WireV2 {
                secret,
                target_host_id,
                roster,
                ..
            } => {
                let roster = Arc::new(Mutex::new(roster));
                timeout(
                    budget,
                    dial_with_policy_verified(
                        dialers,
                        self.cfg.policy,
                        candidates,
                        move |_cand, stream| {
                            let identity = Arc::clone(&identity);
                            let target = target_host_id.clone();
                            let roster = Arc::clone(&roster);
                            let padding = padding.clone();
                            let group_seq = group_seq.clone();
                            let local_grant = local_grant.clone();
                            let init = V2GroupV2Init::group(group_seq.clone(), local_grant.clone());
                            async move {
                                let now = current_unix_secs();
                                let driver = V2SessionDriver::connect_with_group_v2(
                                    stream, &identity, &target, secret, padding, &roster, init, now,
                                )
                                .await?;
                                Ok(AcceptedV2 {
                                    peer_id: driver.peer_device_id().to_owned(),
                                    peer_static: *driver.peer_static_pub(),
                                    peer_group_v2: Some(true),
                                    peer_groups_v2: Some(vec![group_seq]),
                                    peer_quorum_grant: local_grant,
                                    peer_v1_groups_present: false,
                                    has_v1_grant: false,
                                    exported: driver.exported_v2_secrets().cloned(),
                                    matched: Some(Zeroizing::new(secret)),
                                    io: AcceptedV2Io::V2(Box::new(driver)),
                                    dialed_host: proven_signing_key(&roster, &target),
                                })
                            }
                        },
                    ),
                )
                .await
                .map_err(|_| RuntimeError::Timeout("group v2 dial budget exceeded"))??
            }
            DialPlan::WireV1 {
                target_host_id,
                roster,
                ..
            } => {
                let roster = Arc::new(Mutex::new(roster));
                timeout(
                    budget,
                    dial_with_policy_verified(
                        dialers,
                        self.cfg.policy,
                        candidates,
                        move |_cand, stream| {
                            let identity = Arc::clone(&identity);
                            let target = target_host_id.clone();
                            let roster = Arc::clone(&roster);
                            let group_seq = group_seq.clone();
                            let local_grant = local_grant.clone();
                            let init = V1GroupV2Init::group(group_seq.clone(), local_grant.clone());
                            async move {
                                let now = current_unix_secs();
                                let driver = SessionDriver::connect_with_group_v2(
                                    stream, &identity, &target, &roster, init, now,
                                )
                                .await?;
                                let peer_id = driver
                                    .peer_device_id()
                                    .ok_or_else(|| {
                                        RuntimeError::Protocol("missing peer device_id".to_owned())
                                    })?
                                    .to_owned();
                                let peer_static = *driver.peer_static_pub().ok_or_else(|| {
                                    RuntimeError::Protocol("missing peer static key".to_owned())
                                })?;
                                Ok(AcceptedV2 {
                                    peer_id,
                                    peer_static,
                                    peer_group_v2: Some(true),
                                    peer_groups_v2: Some(vec![group_seq]),
                                    peer_quorum_grant: local_grant,
                                    peer_v1_groups_present: false,
                                    has_v1_grant: false,
                                    exported: None,
                                    matched: None,
                                    io: AcceptedV2Io::V1(Box::new(driver)),
                                    dialed_host: proven_signing_key(&roster, &target),
                                })
                            }
                        },
                    ),
                )
                .await
                .map_err(|_| RuntimeError::Timeout("group v2 dial budget exceeded"))??
            }
        };
        Ok(dialed.1)
    }

    async fn accept_stream(
        self: Arc<Self>,
        mut stream: Box<dyn PathStream>,
        guard: HalfOpenGuard,
    ) -> Result<String, RuntimeError> {
        let peeked = timeout(
            DEFAULT_PRE_AUTH_TIMEOUT,
            peek_exact(stream.as_mut(), PREAMBLE_LEN),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("group v2 preamble read timed out"))??;
        let preamble = Preamble::decode(&peeked[..PREAMBLE_LEN])?;
        if preamble.intent != Intent::Session {
            return Err(RuntimeError::Protocol(
                "group v2 pool accepts session intents only".to_owned(),
            ));
        }
        let stream: Box<dyn PathStream> = Box::new(PrefixedPathStream::new(stream, peeked));
        let wire = if preamble.version >= 2 { 2 } else { 1 };
        let now = current_unix_secs();

        let persisted_roster = self.store.load_roster()?;
        let (mut accept_roster, candidates, meta) = self.refresh_with_state(|st| {
            let manifest = st
                .book
                .manifest_v2(&self.group_id)
                .ok_or_else(|| CoreError::GroupNotFound(self.group_id.clone()))?;
            if wire < manifest.min_wire_version {
                return Err(CoreError::GroupWireDowngrade {
                    current: manifest.min_wire_version,
                    got: wire,
                }
                .into());
            }
            let Some((local_mode, true)) = local_group_mode(
                &st.book,
                &self.group_id,
                &self.local_id,
                &self.local_static,
                now,
            ) else {
                return Err(CoreError::GroupModeDenied(
                    "local peer cannot accept inbound group v2 connections".to_owned(),
                )
                .into());
            };
            if !matches!(
                local_mode,
                GroupMemberMode::Root | GroupMemberMode::Mesh | GroupMemberMode::Spoke
            ) {
                return Err(CoreError::GroupModeDenied(
                    "observer and operator cannot accept inbound".to_owned(),
                )
                .into());
            }
            let mut roster = persisted_roster.clone();
            if wire >= 2 {
                let revoked_keys: BTreeSet<String> = roster
                    .entries()
                    .filter(|(_, e)| roster.crl_revokes_entry(e))
                    .map(|(k, _)| k.clone())
                    .collect();
                roster.retain_active(|k, e| e.min_wire_version <= 2 && !revoked_keys.contains(k));
                let mut routed = BTreeSet::new();
                if st.mesh_routes_edges {
                    routed.insert(self.group_id.clone());
                }
                let cache = self
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (cands, meta) = build_group_v2_msg1_candidates(
                    &st.book,
                    &cache,
                    &self.local_id,
                    &self.local_static,
                    &routed,
                    Some(&self.group_id),
                    now,
                );
                let (cands, meta) = cands
                    .into_iter()
                    .zip(meta)
                    .filter(|(_, m)| !candidate_revoked(&st.roster, &st.book, m))
                    .unzip();
                Ok((roster, cands, meta))
            } else {
                let revoked_keys: BTreeSet<String> = roster
                    .entries()
                    .filter(|(_, e)| roster.crl_revokes_entry(e))
                    .map(|(k, _)| k.clone())
                    .collect();
                roster.retain_active(|k, e| e.min_wire_version <= 1 && !revoked_keys.contains(k));
                let active_crl = st.book.active_crl_v2(&self.group_id);
                for member in &manifest.members {
                    if member.device_id == self.local_id
                        || manifest
                            .revoked_members
                            .iter()
                            .any(|r| r == &member.device_id)
                        || active_crl.is_some_and(|c| {
                            c.revoked_devices.iter().any(|r| r == &member.device_id)
                        })
                        || roster_revokes(&st.roster, member)
                    {
                        continue;
                    }
                    if direction_allows_connect(
                        local_mode,
                        true,
                        member.mode,
                        true,
                        false,
                        st.mesh_routes_edges,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let Ok(pk) = b64url_decode_array::<32>(&member.static_pub) else {
                        continue;
                    };
                    if persisted_roster.pairing_floor(&pk) > 1 {
                        continue;
                    }
                    let Ok(sh) = b64url_decode_array::<32>(&member.signing_pub_hash) else {
                        continue;
                    };
                    if roster
                        .entries()
                        .any(|(_, e)| e.state == PeerState::Active && e.static_pub == pk)
                    {
                        continue;
                    }
                    if roster
                        .insert_pinned_host(
                            member.device_id.clone(),
                            member.name.clone(),
                            pk,
                            None,
                            0,
                            Vec::new(),
                        )
                        .is_ok()
                    {
                        let _ = roster.pin_signing_hash(&member.device_id, sh);
                    }
                }
                Ok((roster, Vec::new(), Vec::new()))
            }
        })?;

        let roster_mutex = Mutex::new(std::mem::take(&mut accept_roster));
        let (accepted, admit_kind) = if wire >= 2 {
            let driver = V2SessionDriver::accept_locked_with_group_v2(
                stream,
                &self.identity,
                &roster_mutex,
                now,
                &self.v2_state,
                Some(&self.admission),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
                None,
                candidates,
            )
            .await?;
            let matched = driver
                .matched_rendezvous_secret()
                .map(|s| Zeroizing::new(*s))
                .ok_or_else(|| RuntimeError::Protocol("missing v2 rendezvous match".to_owned()))?;
            let kind = if driver.matched_via_group_v2() {
                let idx = driver.matched_group_v2_index().ok_or_else(|| {
                    RuntimeError::Protocol("missing matched group_v2 index".to_owned())
                })?;
                meta.get(idx)
                    .map(|(_, k)| k.clone())
                    .ok_or_else(|| RuntimeError::Protocol("invalid group_v2 index".to_owned()))?
            } else {
                let rkey = find_roster_v2_secret_match(
                    &persisted_roster,
                    driver.peer_static_pub(),
                    &matched,
                )
                .ok_or(CoreError::HostKeyUnverified)?;
                V2AdmitKind::WireV2OrdinaryRoster {
                    roster_key: rkey,
                    peer_device_id: driver.peer_device_id().to_owned(),
                }
            };
            let accepted = AcceptedV2 {
                peer_id: driver.peer_device_id().to_owned(),
                peer_static: *driver.peer_static_pub(),
                peer_group_v2: driver.peer_group_v2(),
                peer_groups_v2: driver.peer_groups_v2().map(<[GroupSeqV2]>::to_vec),
                peer_quorum_grant: driver.peer_quorum_grant().cloned(),
                peer_v1_groups_present: driver.peer_groups().is_some(),
                has_v1_grant: driver.active_grant().is_some(),
                exported: driver.exported_v2_secrets().cloned(),
                matched: Some(matched),
                io: AcceptedV2Io::V2(Box::new(driver)),
                dialed_host: None,
            };
            (accepted, kind)
        } else {
            let driver = SessionDriver::accept_locked_with_refusal(
                stream,
                &self.identity,
                &roster_mutex,
                now,
                Some(&self.admission),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
                Vec::new(),
                None,
            )
            .await?;
            let peer_id = driver
                .peer_device_id()
                .ok_or_else(|| RuntimeError::Protocol("missing peer device_id".to_owned()))?
                .to_owned();
            let peer_static = *driver
                .peer_static_pub()
                .ok_or_else(|| RuntimeError::Protocol("missing peer static key".to_owned()))?;
            let kind = if find_clean_roster_entry(&persisted_roster, &peer_static, 1).is_some() {
                let st = self.lock_state();
                let is_inline = st.book.manifest_v2(&self.group_id).is_some_and(|m| {
                    m.members.iter().any(|x| {
                        x.device_id == peer_id && member_static_matches_v2(x, &peer_static)
                    })
                });
                if is_inline {
                    V2AdmitKind::WireV1Inline
                } else {
                    V2AdmitKind::WireV1Roster
                }
            } else {
                V2AdmitKind::WireV1Inline
            };
            let accepted = AcceptedV2 {
                peer_id,
                peer_static,
                peer_group_v2: driver.peer_group_v2(),
                peer_groups_v2: driver.peer_groups_v2().map(<[GroupSeqV2]>::to_vec),
                peer_quorum_grant: driver.peer_quorum_grant().cloned(),
                peer_v1_groups_present: driver.peer_groups().is_some(),
                has_v1_grant: driver.active_grant().is_some(),
                exported: None,
                matched: None,
                io: AcceptedV2Io::V1(Box::new(driver)),
                dialed_host: None,
            };
            (accepted, kind)
        };

        let peer_group_seq = match accepted.peer_groups_v2.as_deref() {
            Some([only]) if only.group_id == self.group_id => only.clone(),
            _ => {
                accepted.close();
                return Err(CoreError::GroupUnauthorized(
                    "group v2 listener requires matching single groups_v2 entry".to_owned(),
                )
                .into());
            }
        };
        if accepted.peer_group_v2 != Some(true)
            || accepted.peer_v1_groups_present
            || accepted.has_v1_grant
        {
            accepted.close();
            return Err(CoreError::GroupUnauthorized(
                "group v2 session requires group_v2: true and no v1 grant/groups".to_owned(),
            )
            .into());
        }
        let peer_grant = accepted.peer_quorum_grant.clone();
        let peer = accepted.peer_id.clone();
        self.install_inbound(accepted, admit_kind, peer_group_seq, peer_grant)
            .await?;
        Ok(peer)
    }

    async fn install_inbound(
        self: &Arc<Self>,
        mut accepted: AcceptedV2,
        kind: V2AdmitKind,
        peer_group_seq: GroupSeqV2,
        peer_grant: Option<QuorumGrant>,
    ) -> Result<Arc<LinkV2>, RuntimeError> {
        let peer = accepted.peer_id.clone();
        if accepted.peer_group_v2 != Some(true)
            || accepted.peer_v1_groups_present
            || accepted.has_v1_grant
            || peer_group_seq.group_id != self.group_id
        {
            accepted.close();
            return Err(CoreError::GroupUnauthorized(
                "invalid groups_v2 hello on inbound session".to_owned(),
            )
            .into());
        }

        // Pre-verify before staging bootstrap commit so unauthorized handshakes drop immediately.
        let precheck = self.refresh_with_state(|st| {
            self.verify_admission_locked(
                st,
                &accepted.peer_id,
                &accepted.peer_static,
                accepted.wire(),
                false,
                &kind,
                accepted.matched.as_deref(),
                &peer_group_seq,
                peer_grant.as_ref(),
                current_unix_secs(),
            )
        });
        if let Err(err) = precheck {
            accepted.close();
            return Err(err);
        }

        if accepted.wire() == 2 && kind.needs_bootstrap_commit() {
            let Some(peer_slot) = PeerPendingSlot::take(&self.pending_by_peer, &peer) else {
                accepted.close();
                return Err(RuntimeError::RateLimited(
                    "pending bootstrap commit cap per peer",
                ));
            };
            let Ok(permit) = Arc::clone(&self.pending_commits).try_acquire_owned() else {
                accepted.close();
                return Err(RuntimeError::RateLimited("pending bootstrap commit cap"));
            };
            let closed = self.close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.closed.load(Ordering::Acquire) {
                accepted.close();
                return Err(RuntimeError::Closed);
            }
            let AcceptedV2Io::V2(driver) = &mut accepted.io else {
                unreachable!("wire checked above");
            };
            let staged = tokio::select! {
                biased;
                () = &mut closed => Err(RuntimeError::Closed),
                res = timeout(BOOTSTRAP_COMMIT_TIMEOUT, driver.stage_commit_frame()) => match res {
                    Ok(Ok(StagedCommit::Commit)) => Ok(()),
                    Ok(Ok(StagedCommit::Close)) => Err(RuntimeError::Closed),
                    Ok(Err(err)) => Err(err),
                    Err(_) => Err(RuntimeError::Timeout("bootstrap commit frame timed out")),
                },
            };
            drop(permit);
            drop(peer_slot);
            if let Err(err) = staged {
                accepted.close();
                return Err(err);
            }
        }

        let (link, kept) = self.install(
            accepted,
            peer,
            false,
            kind.clone(),
            peer_group_seq,
            peer_grant,
        )?;
        if kept {
            if let V2AdmitKind::WireV2OrdinaryRoster { roster_key, .. } = &kind {
                let rk = roster_key.clone();
                let _ = self.store.run(|s| {
                    s.update_roster(|r| {
                        r.set_peer_min_wire_version(&rk, 2)?;
                        Ok(())
                    })
                });
            }
            let weak = Arc::downgrade(self);
            let pushed = Arc::clone(&link);
            let push_task = tokio::spawn(async move {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                if let Err(err) = inner.push_state_to_link(&pushed, false, false).await {
                    tracing::debug!(error = %err, "responder post-commit push failed");
                }
            });
            self.track(push_task.abort_handle());
        }
        Ok(link)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_admission_locked(
        &self,
        st: &PoolStateV2,
        peer_id: &str,
        peer_static: &[u8; 32],
        wire: u8,
        is_local_initiator: bool,
        kind: &V2AdmitKind,
        matched: Option<&[u8; 32]>,
        peer_group_seq: &GroupSeqV2,
        peer_grant: Option<&QuorumGrant>,
        now_unix: u64,
    ) -> Result<AdmissionOutcome, RuntimeError> {
        let gid = &self.group_id;
        let manifest = st
            .book
            .manifest_v2(gid)
            .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
        let genesis_hash = st
            .book
            .genesis_hash_v2(gid)
            .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
        let active_crl = st.book.active_crl_v2(gid);
        let standing = self.local_standing(&st.book, now_unix);
        if !is_local_initiator && standing.is_some_and(|(_, _, lapsed)| lapsed) {
            return Err(CoreError::GroupUnauthorized("manifest expired".to_owned()).into());
        }
        if wire < manifest.min_wire_version {
            return Err(CoreError::GroupWireDowngrade {
                current: manifest.min_wire_version,
                got: wire,
            }
            .into());
        }
        let Some((local_mode, local_is_inline, lapsed)) = standing else {
            return Err(CoreError::GroupUnauthorized(
                "local device lacks active group membership".to_owned(),
            )
            .into());
        };
        if manifest.revoked_members.iter().any(|r| r == peer_id)
            || active_crl.is_some_and(|c| c.revoked_devices.iter().any(|r| r == peer_id))
            || peer_revoked_here(&st.roster, manifest, peer_id, Some(peer_static))
        {
            return Err(CoreError::GroupMemberRevoked(peer_id.to_owned()).into());
        }

        if let Some(member) = manifest.members.iter().find(|m| m.device_id == peer_id) {
            if !member_static_matches_v2(member, peer_static) {
                return Err(CoreError::GroupUnauthorized(
                    "inline member static_pub mismatch".to_owned(),
                )
                .into());
            }
            if !is_local_initiator && let Some(g) = peer_grant {
                let lagging = (peer_group_seq.root_epoch, peer_group_seq.seq)
                    < (manifest.root_epoch, manifest.seq);
                if !(lagging
                    && is_syntactically_valid_superseded_grant(
                        g,
                        gid,
                        genesis_hash,
                        member,
                        peer_static,
                    ))
                {
                    return Err(CoreError::GroupModeDenied(
                        "inline member presented QuorumGrant".to_owned(),
                    )
                    .into());
                }
            }
            check_catch_up_peer(lapsed, member.mode)?;
            direction_allows_connect(
                local_mode,
                local_is_inline,
                member.mode,
                true,
                is_local_initiator,
                st.mesh_routes_edges,
            )?;
            self.verify_secret_kind_locked(
                st,
                manifest,
                genesis_hash,
                local_mode,
                member.mode,
                true,
                peer_id,
                peer_static,
                wire,
                is_local_initiator,
                kind,
                matched,
                now_unix,
            )?;
            return Ok(AdmissionOutcome {
                local_mode,
                peer_mode: member.mode,
                peer_is_inline: true,
                session_grant: None,
                catch_up: lapsed,
            });
        }

        // Un-membered peer: must be a QuorumGrant peer connecting to Root or routed Mesh.
        if is_local_initiator {
            return Err(CoreError::GroupModeDenied(
                "cannot initiate connection to un-membered QuorumGrant peer".to_owned(),
            )
            .into());
        }
        if !local_is_inline || !local_mode.is_hub() {
            return Err(CoreError::GroupModeDenied(
                "only root or routed mesh accepts QuorumGrant peers".to_owned(),
            )
            .into());
        }
        let grant = peer_grant.ok_or_else(|| {
            CoreError::GroupUnauthorized("un-membered peer missing QuorumGrant".to_owned())
        })?;
        let (verified, _) =
            self.take_grant_locked(st, (peer_id, peer_static), grant, None, now_unix)?;
        direction_allows_connect(
            local_mode,
            local_is_inline,
            verified.grant().mode,
            false,
            false,
            st.mesh_routes_edges,
        )?;
        if manifest.min_wire_version == 1
            && find_clean_roster_entry(&st.roster, peer_static, wire).is_none()
        {
            return Err(if wire == 1 {
                CoreError::GroupWireDowngrade { current: 2, got: 1 }
            } else {
                CoreError::GroupUnauthorized(
                    "un-rostered QuorumGrant requires min_wire_version == 2".to_owned(),
                )
            }
            .into());
        }
        self.verify_secret_kind_locked(
            st,
            manifest,
            genesis_hash,
            local_mode,
            verified.grant().mode,
            false,
            peer_id,
            peer_static,
            wire,
            false,
            kind,
            matched,
            now_unix,
        )?;
        Ok(AdmissionOutcome {
            local_mode,
            peer_mode: verified.grant().mode,
            peer_is_inline: false,
            session_grant: Some(verified),
            catch_up: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_secret_kind_locked(
        &self,
        st: &PoolStateV2,
        manifest: &GroupManifestV2,
        genesis_hash: &[u8; 32],
        local_mode: GroupMemberMode,
        peer_mode: GroupMemberMode,
        peer_is_inline: bool,
        peer_id: &str,
        peer_static: &[u8; 32],
        wire: u8,
        is_local_initiator: bool,
        kind: &V2AdmitKind,
        matched: Option<&[u8; 32]>,
        now_unix: u64,
    ) -> Result<(), RuntimeError> {
        let gid = &self.group_id;
        let _ = now_unix;
        match (wire, kind, matched) {
            (1, V2AdmitKind::WireV1Inline, None) => {
                if manifest.min_wire_version != 1 || !peer_is_inline {
                    return Err(CoreError::GroupWireDowngrade { current: 2, got: 1 }.into());
                }
                Ok(())
            }
            (1, V2AdmitKind::WireV1Roster, None) => {
                if manifest.min_wire_version != 1
                    || find_clean_roster_entry(&st.roster, peer_static, 1).is_none()
                {
                    return Err(CoreError::GroupWireDowngrade { current: 2, got: 1 }.into());
                }
                Ok(())
            }
            (2, V2AdmitKind::WireV2InlinePairwise { .. }, Some(m)) => {
                if is_local_initiator {
                    return Ok(());
                }
                let ok = st
                    .book
                    .pairwise_secrets_v2(gid, peer_id)
                    .is_some_and(|s| bool::from(s.reconnect_secret().ct_eq(m)));
                if !ok {
                    return Err(CoreError::GroupUnauthorized(
                        "stale inline pairwise secret".to_owned(),
                    )
                    .into());
                }
                Ok(())
            }
            (2, V2AdmitKind::WireV2PairBootstrap { .. }, Some(m)) => {
                if manifest.min_wire_version != 2 || !local_mode.is_hub() || !peer_mode.is_hub() {
                    return Err(CoreError::GroupModeDenied(
                        "pair_bootstrap restricted to min_wire_version 2 hubs".to_owned(),
                    )
                    .into());
                }
                if is_local_initiator {
                    return Ok(());
                }
                let rv = st
                    .book
                    .secrets_v2(gid)
                    .filter(|s| s.seq() == manifest.seq)
                    .ok_or_else(|| CoreError::GroupUnauthorized("0x0B not held".to_owned()))?;
                let expected = derive_pair_bootstrap(
                    rv.group_rendezvous_key(),
                    rv.seq(),
                    &self.local_id,
                    peer_id,
                );
                if !bool::from(expected.ct_eq(m)) {
                    return Err(CoreError::GroupUnauthorized(
                        "stale pair_bootstrap secret".to_owned(),
                    )
                    .into());
                }
                Ok(())
            }
            (2, V2AdmitKind::WireV2EdgeBootstrap { .. }, Some(m)) => {
                if manifest.min_wire_version != 2 {
                    return Err(CoreError::GroupUnauthorized(
                        "edge_bootstrap requires min_wire_version 2".to_owned(),
                    )
                    .into());
                }
                if is_local_initiator {
                    return Ok(());
                }
                let expected = match local_mode {
                    GroupMemberMode::Root => {
                        let rv = st
                            .book
                            .secrets_v2(gid)
                            .filter(|s| s.seq() == manifest.seq)
                            .ok_or_else(|| {
                                CoreError::GroupUnauthorized("0x0B not held".to_owned())
                            })?;
                        derive_edge_bootstrap(rv.group_rendezvous_key(), genesis_hash, gid)?
                    }
                    GroupMemberMode::Mesh if st.mesh_routes_edges => {
                        let rv = st
                            .book
                            .secrets_v2(gid)
                            .filter(|s| s.seq() == manifest.seq)
                            .ok_or_else(|| {
                                CoreError::GroupUnauthorized("0x0B not held".to_owned())
                            })?;
                        derive_edge_bootstrap(rv.group_rendezvous_key(), genesis_hash, gid)?
                    }
                    GroupMemberMode::Spoke if !st.book.edge_secrets_outbound_only(gid) => {
                        let edge = st
                            .book
                            .edge_secrets_v2(gid)
                            .filter(|s| s.rv_seq() == manifest.rv_seq)
                            .ok_or_else(|| {
                                CoreError::GroupUnauthorized("0x0F not held".to_owned())
                            })?;
                        Zeroizing::new(*edge.edge_bootstrap())
                    }
                    _ => {
                        return Err(CoreError::GroupModeDenied(
                            "edge_bootstrap disallowed in current local mode".to_owned(),
                        )
                        .into());
                    }
                };
                if !bool::from(expected.ct_eq(m)) {
                    return Err(CoreError::GroupUnauthorized(
                        "stale edge_bootstrap secret".to_owned(),
                    )
                    .into());
                }
                Ok(())
            }
            (2, V2AdmitKind::WireV2EdgeCache { .. }, Some(m)) => {
                if is_local_initiator {
                    return Ok(());
                }
                let ok = self
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .peek(gid, peer_id)
                    .is_some_and(|e| {
                        bool::from(e.peer_static_pub.ct_eq(peer_static))
                            && bool::from(e.secrets.reconnect_secret().ct_eq(m))
                            && !st.book.active_crl_v2(gid).is_some_and(|c| {
                                c.revoked_nonces.iter().any(|n| n == &e.grant_nonce)
                            })
                    });
                if !ok {
                    return Err(CoreError::GroupUnauthorized(
                        "edge cache entry missing or stale".to_owned(),
                    )
                    .into());
                }
                Ok(())
            }
            (2, V2AdmitKind::WireV2OrdinaryRoster { .. }, Some(m)) => {
                if find_roster_v2_secret_match(&st.roster, peer_static, m).is_none() {
                    return Err(CoreError::GroupUnauthorized(
                        "ordinary roster v2 secret missing or revoked".to_owned(),
                    )
                    .into());
                }
                Ok(())
            }
            _ => Err(CoreError::HostKeyUnverified.into()),
        }
    }

    fn install(
        self: &Arc<Self>,
        accepted: AcceptedV2,
        initiator_id: String,
        is_local_initiator: bool,
        kind: V2AdmitKind,
        peer_group_seq: GroupSeqV2,
        peer_grant: Option<QuorumGrant>,
    ) -> Result<(Arc<LinkV2>, bool), RuntimeError> {
        let now = current_unix_secs();
        let mut st = self.lock_state();
        let mut migrated = Vec::new();
        let verdict = self.refresh_locked(&mut st).and_then(|m| {
            migrated = m;
            let outcome = self.verify_admission_locked(
                &st,
                &accepted.peer_id,
                &accepted.peer_static,
                accepted.wire(),
                is_local_initiator,
                &kind,
                accepted.matched.as_deref(),
                &peer_group_seq,
                peer_grant.as_ref(),
                now,
            )?;
            self.ensure_open()?;
            Ok(outcome)
        });
        let outcome = match verdict {
            Ok(o) => o,
            Err(err) => {
                drop(st);
                self.persist_migrated_inline(migrated);
                accepted.close();
                return Err(err);
            }
        };

        let signing_pub_hash = st
            .book
            .manifest_v2(&self.group_id)
            .and_then(|m| m.members.iter().find(|x| x.device_id == accepted.peer_id))
            .map(|member| member.signing_pub_hash.as_str());
        let link_roster = link_roster(
            &accepted.peer_id,
            accepted.peer_static,
            accepted.dialed_host.as_ref(),
            signing_pub_hash,
        );

        let wire = accepted.wire();
        let AcceptedV2 {
            io,
            peer_id,
            peer_static,
            exported,
            ..
        } = accepted;
        let link_io = match io {
            AcceptedV2Io::V1(mut d) => {
                d.set_group_session_binding(
                    Some(self.group_id.clone()),
                    Some(outcome.local_mode),
                    Some(outcome.peer_mode),
                );
                d.set_write_timeout_exact(self.cfg.write_timeout);
                LinkV2Io::V1(Box::new(d.into_concurrent()))
            }
            AcceptedV2Io::V2(mut d) => {
                d.set_group_session_binding(
                    Some(self.group_id.clone()),
                    Some(outcome.local_mode),
                    Some(outcome.peer_mode),
                );
                d.set_write_timeout_exact(self.cfg.write_timeout);
                LinkV2Io::V2(Box::new(d.into_concurrent()))
            }
        };
        let evidenced = if is_local_initiator {
            (0, 0)
        } else {
            (peer_group_seq.root_epoch, peer_group_seq.seq)
        };
        let link = Arc::new(LinkV2 {
            id: self.next_link_id.fetch_add(1, Ordering::Relaxed),
            peer_id: peer_id.clone(),
            peer_static,
            source: Mutex::new(None),
            wire,
            initiator_id,
            is_local_initiator,
            io: link_io,
            roster: Arc::new(Mutex::new(link_roster)),
            peer_group_seq: (!is_local_initiator).then_some(peer_group_seq),
            meta: Mutex::new(LinkMeta {
                peer_mode: outcome.peer_mode,
                local_mode: outcome.local_mode,
                session_grant: outcome.session_grant.clone(),
                forwarded_local_grant_hash: None,
                promotion_push_hold: None,
                evidenced_peer_version: evidenced,
                claimed_peer_version: (!is_local_initiator).then_some(evidenced),
                told_version: (0, 0),
            }),
            bundle_tx: AsyncMutex::new(BundlePacer::default()),
            telling: AsyncMutex::new(()),
            stream_attach: Mutex::new(None),
            stream_hold: Mutex::new(StreamHold::default()),
            rt: tokio::runtime::Handle::try_current().ok(),
            catch_up: AtomicBool::new(outcome.catch_up),
            closed: AtomicBool::new(false),
            cancel: Notify::new(),
            in_work: Mutex::default(),
            leftovers: self.new_source(&peer_id, peer_static, outcome.session_grant.clone()),
            carried_stream: AtomicBool::new(false),
        });

        // Concurrent mutual sibling dial tie-break: lower device_id initiator survives.
        if let Some(old) = st.slots.get(&link.peer_id).filter(|l| !l.is_closed()) {
            if old.initiator_id < link.initiator_id {
                let old = Arc::clone(old);
                drop(st);
                self.persist_migrated_inline(migrated);
                link.close_transport();
                self.finish_reader(&link, false);
                return Ok((old, false));
            }
            old.close_transport();
        }

        // Migrate matched EdgeCache secret on inline promotion BEFORE inspecting `exported`
        // (even if `M_prom` landed between `msg3` and commit and set `superseded_grant`).
        if wire == 2
            && outcome.peer_is_inline
            && matches!(kind, V2AdmitKind::WireV2EdgeCache { .. })
        {
            let maybe_migrated = {
                let mut cache = self
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(member) = st
                    .book
                    .manifest_v2(&self.group_id)
                    .and_then(|m| m.members.iter().find(|x| x.device_id == link.peer_id))
                    .cloned()
                {
                    let mesh_routes_edges = st.mesh_routes_edges;
                    let _ = cache.migrate_or_purge_promoted(
                        &mut st.book,
                        &self.group_id,
                        &member,
                        outcome.local_mode,
                        mesh_routes_edges,
                    );
                    st.book
                        .pairwise_secrets_v2(&self.group_id, &link.peer_id)
                        .cloned()
                        .map(|s| (link.peer_id.clone(), s))
                } else {
                    None
                }
            };
            if let Some(pair) = maybe_migrated {
                migrated.push(pair);
            }
        } else if wire == 2
            && !outcome.peer_is_inline
            && matches!(kind, V2AdmitKind::WireV2EdgeCache { .. })
            && let Some(ref vg) = outcome.session_grant
        {
            self.update_edge_cache_grant(&link, vg, now);
        } else if wire == 2
            && kind.needs_bootstrap_commit()
            && let Some(secrets) = exported
        {
            if outcome.peer_is_inline {
                let _ = self
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .purge_peer(&self.group_id, &link.peer_id);
                let gid = self.group_id.clone();
                let pid = link.peer_id.clone();
                let sec = secrets.clone();
                if let Err(err) = self.store.update_group_book(|book| {
                    book.set_pairwise_secrets_v2(&gid, &pid, sec)?;
                    Ok(())
                }) {
                    drop(st);
                    self.persist_migrated_inline(migrated);
                    link.close_transport();
                    self.finish_reader(&link, false);
                    return Err(err);
                }
                let _ = st
                    .book
                    .set_pairwise_secrets_v2(&self.group_id, &link.peer_id, secrets);
                migrated.retain(|(p, _)| p != &link.peer_id);
            } else if let Some(ref vg) = outcome.session_grant {
                let _ = self
                    .edge_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        &self.group_id,
                        &link.peer_id,
                        link.peer_static,
                        vg.grant().mode,
                        secrets,
                        &vg.grant().nonce,
                        vg.not_after_unix(),
                        now,
                    );
            }
        }

        st.slots.insert(link.peer_id.clone(), Arc::clone(&link));
        // It ends with this call if that fails.
        let reader = ReaderV2 {
            pool: Arc::downgrade(self),
            turn: st.readers.add(link.id, &link.peer_id, Arc::clone(&link)),
            link: Arc::clone(&link),
            is_its_turn: false,
            is_finished: false,
        };
        drop(st);
        self.persist_migrated_inline(migrated);

        // Attach pending outbound or inbound TendrilStream before starting the link reader task.
        let pending = self
            .pending_stream_attaches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link.peer_id);
        if let Some(pending) = pending {
            let res = self.attach_stream(&link, &pending.cfg, pending.send_cap, pending.recv_cap);
            let _ = pending.tx.send(res);
        } else if !link.is_local_initiator {
            let inbound = {
                let mut guard = self
                    .inbound_streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((tx, cfg)) = guard.as_ref() {
                    if tx.is_closed() {
                        *guard = None;
                        None
                    } else {
                        Some((tx.clone(), cfg.clone()))
                    }
                } else {
                    None
                }
            };
            if let Some((tx, cfg)) = inbound {
                match tx.try_reserve() {
                    Ok(permit) => {
                        let send_cap = cfg
                            .cap
                            .clone()
                            .unwrap_or_else(|| format!("group.send:{}", self.group_id));
                        let recv_cap = format!("group.recv:{}", self.group_id);
                        match self.attach_stream(&link, &cfg, send_cap, recv_cap) {
                            Ok(stream) => permit.send(stream),
                            Err(err) => {
                                let ev = self.audit(
                                    &link.peer_id,
                                    "group.stream",
                                    format!("attach_stream failed: {err}"),
                                );
                                self.emit_control(ev);
                                drop(permit);
                                self.remove_slot(&link);
                                link.shutdown();
                                return Err(err);
                            }
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(())) => {
                        let ev = self.audit(
                            &link.peer_id,
                            "group.stream",
                            "inbound stream queue full".to_owned(),
                        );
                        self.emit_control(ev);
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        let mut guard = self
                            .inbound_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.as_ref().is_some_and(|(cur, _)| cur.same_channel(&tx)) {
                            *guard = None;
                        }
                    }
                }
            }
        }

        let handle = tokio::spawn(run_link_v2(reader));
        self.track(handle.abort_handle());
        Ok((link, true))
    }

    async fn push_state_to_link(
        self: &Arc<Self>,
        link: &Arc<LinkV2>,
        is_initiator: bool,
        force_full_sync: bool,
    ) -> Result<(), RuntimeError> {
        if matches!(&link.io, LinkV2Io::V1(s) if s.peer_left_with_handshake()) {
            return Ok(());
        }
        if link.is_push_held() || link.is_catch_up() {
            return Ok(());
        }
        let now = current_unix_secs();
        // An explicit sync may wait for the bundle pace, and must not keep stream data waiting.
        let telling = if force_full_sync {
            None
        } else {
            Some(link.telling.lock().await)
        };
        let Some((version, bundles, rv_secret, edge_frame)) = self.refresh_with_state(|st| {
            let Some(manifest) = st.book.manifest_v2(&self.group_id).cloned() else {
                return Ok(None);
            };
            let meta = link.lock_meta();
            let local_mode = meta.local_mode;
            let peer_mode = meta.peer_mode;
            let told = meta.told_version >= (manifest.root_epoch, manifest.seq);
            drop(meta);
            let root_push_edge =
                is_initiator && local_mode == GroupMemberMode::Root && is_edge_mode(peer_mode);
            let bundles: Vec<PlannedBundle> = if is_initiator && !force_full_sync && !root_push_edge
            {
                Vec::new()
            } else if let Some(ref peer_seq) = link.peer_group_seq {
                if force_full_sync && local_mode.is_hub() {
                    let mut out = plan_responder_gossip(
                        &st.book,
                        &self.group_id,
                        local_mode,
                        peer_mode,
                        peer_seq,
                    )?;
                    if out.is_empty() && peer_mode.is_hub() {
                        out.push(PlannedBundle {
                            kind: GroupBundleKind::ManifestV2,
                            payload: manifest.to_wire_bytes()?,
                        });
                    }
                    out
                } else {
                    plan_responder_gossip(
                        &st.book,
                        &self.group_id,
                        local_mode,
                        peer_mode,
                        peer_seq,
                    )?
                }
            } else if (force_full_sync && local_mode.is_hub()) || root_push_edge {
                let mut out = vec![PlannedBundle {
                    kind: GroupBundleKind::ManifestV2,
                    payload: manifest.to_wire_bytes()?,
                }];
                if let Some(crl) = st.book.gossipable_crl_v2(&self.group_id) {
                    out.push(PlannedBundle {
                        kind: GroupBundleKind::QuorumCrl,
                        payload: crl.to_wire_bytes()?,
                    });
                }
                out
            } else {
                Vec::new()
            };
            let bundles: Vec<PlannedBundle> = bundles
                .into_iter()
                .filter(|bundle| force_full_sync || !told || !carries_manifest(bundle.kind))
                .collect();

            let is_active_root = local_mode == GroupMemberMode::Root
                && manifest.roots.iter().any(|r| r.device_id == self.local_id)
                && manifest.min_wire_version == 2;
            let rv_held = is_active_root
                .then(|| {
                    st.book
                        .secrets_v2(&self.group_id)
                        .filter(|s| s.seq() == manifest.seq)
                        .cloned()
                })
                .flatten();
            let rv_secret = if peer_mode.is_hub() {
                rv_held.clone()
            } else {
                None
            };
            let edge_frame = if is_edge_mode(peer_mode) {
                let withhold = peer_mode == GroupMemberMode::Operator
                    && has_active_roster_pair(&st.roster, &link.peer_static);
                if withhold {
                    None
                } else if let (Some(rv), Some(gh)) =
                    (rv_held.as_ref(), st.book.genesis_hash_v2(&self.group_id))
                {
                    let edge_key =
                        derive_edge_bootstrap(rv.group_rendezvous_key(), gh, &self.group_id)?;
                    Some(GroupEdgeBootstrapFrame::new(
                        &self.group_id,
                        manifest.rv_seq,
                        *edge_key,
                    )?)
                } else {
                    None
                }
            } else {
                None
            };
            let _ = now;
            let version = (manifest.root_epoch, manifest.seq);
            Ok(Some((version, bundles, rv_secret, edge_frame)))
        })?
        else {
            return Ok(());
        };

        let mut pushed = false;
        for bundle in bundles {
            if link.is_push_held() || link.is_closed() {
                return Ok(());
            }
            let auth = WriteAuthorityV2::new(self, link, self.bundle_send_check(bundle.kind));
            link.send_bundle_paced(bundle.kind, &bundle.payload, &auth)
                .await?;
            pushed |= carries_manifest(bundle.kind);
        }
        if pushed {
            link.note_told_version(version);
        }
        drop(telling);
        if let Some(rv) = rv_secret
            && !link.is_push_held()
            && !link.is_closed()
        {
            let auth = WriteAuthorityV2::new(self, link, self.admin_secret_check(false));
            let res = link
                .io
                .send_rendezvous_authorized(&rv, &self.group_id, || auth.verify())
                .await;
            if let Err(err) = res
                && !auth.was_denied()
            {
                return Err(err);
            }
        }
        if let Some(frame) = edge_frame
            && !link.is_push_held()
            && !link.is_closed()
        {
            let auth = WriteAuthorityV2::new(self, link, self.admin_secret_check(true));
            let res = link
                .io
                .send_edge_bootstrap_authorized(&frame, || auth.verify())
                .await;
            if let Err(err) = res
                && !auth.was_denied()
            {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Sends the stored manifest ahead of stream data unless the peer holds it already, so that
    /// the peer judges the data by it. A broken link shows in the data write that follows.
    pub(super) async fn tell_manifest(self: &Arc<Self>, link: &Arc<LinkV2>) {
        let _telling = link.telling.lock().await;
        if link.is_push_held() {
            return;
        }
        let planned = self.plan_telling_locked(&mut self.lock_state(), link);
        let Some(telling) = planned else {
            return;
        };
        for bundle in telling.bundles {
            let auth = WriteAuthorityV2::new(self, link, self.bundle_send_check(bundle.kind));
            let sent = link.send_bundle_paced(bundle.kind, &bundle.payload, &auth);
            let Err(err) = sent.await else {
                continue;
            };
            let nothing_went_out = auth.was_denied() || matches!(err, RuntimeError::Core(_));
            if telling.unasked && nothing_went_out {
                self.lock_state().told_unasked.remove(&link.peer_id);
            }
            return;
        }
        link.note_told_version(telling.version);
    }

    fn plan_telling_locked(&self, st: &mut PoolStateV2, link: &LinkV2) -> Option<ManifestTelling> {
        let gid = &self.group_id;
        let manifest = st.book.manifest_v2(gid)?;
        let version = (manifest.root_epoch, manifest.seq);
        let known = {
            let meta = link.lock_meta();
            let known = meta.told_version.max(meta.evidenced_peer_version);
            if !meta.local_mode.is_hub()
                || known >= version
                || meta.claimed_peer_version >= Some(version)
            {
                return None;
            }
            known
        };
        let unasked = known == (0, 0);
        let bundles = if unasked {
            // The kept edge bootstrap says that no root has confirmed this device as a hub yet.
            if st.promoted
                || st.book.edge_secrets_outbound_only(gid)
                || st.told_unasked.get(&link.peer_id) == Some(&version)
            {
                return None;
            }
            let payload = manifest.to_wire_bytes().ok()?;
            st.told_unasked.insert(link.peer_id.clone(), version);
            let kind = GroupBundleKind::ManifestV2;
            vec![PlannedBundle { kind, payload }]
        } else {
            let mut bundles =
                plan_manifest_and_crl_delta(&st.book, gid, known.0, known.1, None, None).ok()?;
            bundles.retain(|bundle| carries_manifest(bundle.kind));
            bundles
        };
        (!bundles.is_empty()).then_some(ManifestTelling {
            version,
            bundles,
            unasked,
        })
    }

    async fn apply_manifest_v2(
        self: &Arc<Self>,
        manifest: &GroupManifestV2,
        source_link: Option<&Arc<LinkV2>>,
    ) -> Result<GroupV2IngestOutcome, RuntimeError> {
        if manifest.group_id != self.group_id {
            return Err(CoreError::GroupUnauthorized(
                "cross-group manifest on bound pool".to_owned(),
            )
            .into());
        }
        let now = current_unix_secs();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        let bound = self.group_id.clone();
        let m = manifest.clone();
        let store = self.store.clone();
        let outcome = blocking(move || {
            store.update_group_book(|book| {
                Ok(book.ingest_group_manifest_v2(
                    &m,
                    &local_id,
                    &local_static,
                    now,
                    Some(&bound),
                    None,
                )?)
            })
        })
        .await?;
        if let Some(link) = source_link {
            link.note_peer_version(outcome.root_epoch, outcome.seq);
        }
        self.post_commit_refresh(outcome.promoted_to_hub, outcome.root_epoch, outcome.seq);
        Ok(outcome)
    }

    async fn apply_epoch_batch(
        self: &Arc<Self>,
        peer_session_id: u64,
        batch: &EpochBatch,
        bound_sender: Option<(&str, bool)>,
        source_link: Option<&Arc<LinkV2>>,
    ) -> Result<EpochBatchOutcome, RuntimeError> {
        if batch.group_id != self.group_id {
            return Err(CoreError::GroupUnauthorized(
                "cross-group EpochBatch on bound pool".to_owned(),
            )
            .into());
        }
        let now = current_unix_secs();
        if batch.tip.is_none() {
            return self.refresh_with_state(|st| {
                let bs_owned = bound_sender.map(|(s, r)| (s.to_owned(), r));
                let outcome = st.book.ingest_epoch_batch(
                    peer_session_id,
                    batch,
                    &self.local_id,
                    &self.local_static,
                    now,
                    bound_sender.is_some().then_some(self.group_id.as_str()),
                    None,
                    bound_sender,
                )?;
                if let EpochBatchOutcome::CatchupPending {
                    genesis_hash,
                    deadline_unix,
                    ..
                } = &outcome
                {
                    st.staged_catchups.retain(|_, c| c.deadline_unix > now);
                    let entry = st
                        .staged_catchups
                        .entry(peer_session_id)
                        .or_insert_with(|| StagedCatchup {
                            genesis_hash: *genesis_hash,
                            pages: Vec::new(),
                            bound_sender: bs_owned.clone(),
                            deadline_unix: *deadline_unix,
                        });
                    if entry.genesis_hash != *genesis_hash {
                        entry.genesis_hash = *genesis_hash;
                        entry.pages.clear();
                    }
                    entry.bound_sender = bs_owned;
                    entry.deadline_unix = *deadline_unix;
                    entry.pages.push((batch.clone(), now));
                    if st.staged_catchups.len() > MAX_PENDING_CATCHUPS
                        && let Some(evict) = st
                            .staged_catchups
                            .iter()
                            .filter(|(sid, _)| **sid != peer_session_id)
                            .min_by_key(|(sid, c)| (c.deadline_unix, **sid))
                            .map(|(sid, _)| *sid)
                    {
                        st.staged_catchups.remove(&evict);
                    }
                }
                Ok(outcome)
            });
        }

        let (prior_pages, prior_bs) = self.refresh_with_state(|st| {
            Ok(st
                .staged_catchups
                .get(&peer_session_id)
                .map(|c| (c.pages.clone(), c.bound_sender.clone()))
                .unwrap_or_default())
        })?;
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        let bound = self.group_id.clone();
        let final_batch = batch.clone();
        let bs = bound_sender.map(|(s, r)| (s.to_owned(), r));
        let store = self.store.clone();
        let outcome = blocking(move || {
            store.update_group_book(|book| {
                let prior_bs_ref = prior_bs.as_ref().map(|(s, r)| (s.as_str(), *r));
                for (page, page_now) in &prior_pages {
                    let _ = book.ingest_epoch_batch(
                        peer_session_id,
                        page,
                        &local_id,
                        &local_static,
                        *page_now,
                        prior_bs_ref.is_some().then_some(bound.as_str()),
                        None,
                        prior_bs_ref,
                    )?;
                }
                let bs_ref = bs.as_ref().map(|(s, r)| (s.as_str(), *r));
                Ok(book.ingest_epoch_batch(
                    peer_session_id,
                    &final_batch,
                    &local_id,
                    &local_static,
                    now,
                    bs_ref.is_some().then_some(bound.as_str()),
                    None,
                    bs_ref,
                )?)
            })
        })
        .await?;
        {
            let mut st = self.lock_state();
            st.staged_catchups.remove(&peer_session_id);
        }
        if let EpochBatchOutcome::Committed(ref o) = outcome {
            if let Some(link) = source_link {
                link.note_peer_version(o.root_epoch, o.seq);
            }
            self.post_commit_refresh(o.promoted_to_hub, o.root_epoch, o.seq);
            if let Some(grant) = batch.quorum_grant.as_ref() {
                self.sync_local_grant_across_links(grant, source_link.map(|l| l.id), now)
                    .await;
            }
        }
        Ok(outcome)
    }

    async fn apply_crl_v2(
        self: &Arc<Self>,
        crl: &QuorumRevocationList,
    ) -> Result<VerifiedQuorumCrl, RuntimeError> {
        if crl.group_id != self.group_id {
            return Err(
                CoreError::GroupUnauthorized("cross-group CRL on bound pool".to_owned()).into(),
            );
        }
        let now = current_unix_secs();
        let local_id = self.local_id.clone();
        let c = crl.clone();
        let store = self.store.clone();
        let verified = blocking(move || {
            store.update_group_book(|book| Ok(book.ingest_quorum_crl(&c, &local_id, now)?))
        })
        .await?;
        self.post_commit_refresh(false, 0, 0);
        Ok(verified)
    }

    async fn apply_local_grant(
        self: &Arc<Self>,
        grant: &QuorumGrant,
        sender: GroupV2GrantSender<'_>,
        skip_link_id: Option<u64>,
    ) -> Result<(GrantIngestOutcome, bool), RuntimeError> {
        if grant.group_id != self.group_id {
            return Err(CoreError::GroupUnauthorized(
                "cross-group QuorumGrant on bound pool".to_owned(),
            )
            .into());
        }
        let now = current_unix_secs();
        let outcome = {
            let store = self.store.clone();
            let g = grant.clone();
            let local_id = self.local_id.clone();
            let local_static = self.local_static;
            let sender_owned = match sender {
                GroupV2GrantSender::GroupBound {
                    sender_device_id,
                    sender_is_routed_mesh,
                } => (
                    Some((sender_device_id.to_owned(), sender_is_routed_mesh)),
                    None,
                ),
                GroupV2GrantSender::UnboundPaired { sender_device_id } => {
                    (None, Some(sender_device_id.to_owned()))
                }
            };
            blocking(move || {
                store.run(|s| {
                    let s_ref = match (&sender_owned.0, &sender_owned.1) {
                        (Some((id, routed)), _) => GroupV2GrantSender::GroupBound {
                            sender_device_id: id,
                            sender_is_routed_mesh: *routed,
                        },
                        (_, Some(id)) => GroupV2GrantSender::UnboundPaired {
                            sender_device_id: id,
                        },
                        (None, None) => unreachable!(),
                    };
                    group_v2_ingest_local_grant(s, &g, &local_id, &local_static, s_ref, now)
                })
            })
            .await?
        };
        let changed = outcome.action == GrantReplacementAction::Replace;
        if changed {
            self.emit_control(GroupV2Event::GrantUpdated { mode: outcome.mode });
        }
        self.sync_local_grant_across_links(grant, skip_link_id, now)
            .await;
        Ok((outcome, changed))
    }

    async fn sync_local_grant_across_links(
        self: &Arc<Self>,
        grant: &QuorumGrant,
        skip_link_id: Option<u64>,
        _now: u64,
    ) {
        let (forward_links, migrated, plan) = {
            let mut st = self.lock_state();
            let migrated = self.refresh_locked(&mut st).unwrap_or_default();
            let verified = st.book.verified_local_grant_v2(&self.group_id).cloned();
            let mut to_forward = Vec::new();
            if let Some(vg) = verified {
                for link in st.slots.values() {
                    if link.is_closed() {
                        continue;
                    }
                    let grant_hash = sha256_bytes(vg.signed_bytes());
                    let mut meta = link.lock_meta();
                    let changed = meta.forwarded_local_grant_hash != Some(grant_hash);
                    meta.forwarded_local_grant_hash = Some(grant_hash);
                    meta.local_mode = vg.grant().mode;
                    let peer_mode = meta.peer_mode;
                    drop(meta);
                    link.io.set_group_session_binding(
                        Some(self.group_id.clone()),
                        Some(vg.grant().mode),
                        Some(peer_mode),
                    );
                    if changed && skip_link_id != Some(link.id) {
                        to_forward.push(Arc::clone(link));
                    }
                }
            }
            let migrated2 = self.sweep_locked(&mut st);
            let plan = self.compute_listener_plans_locked(&mut st, current_unix_secs());
            let mut all_mig = migrated;
            all_mig.extend(migrated2);
            (to_forward, all_mig, plan)
        };
        self.persist_migrated_inline(migrated);
        self.reconcile_listeners(plan);
        if let Ok(payload) = grant.to_wire_bytes() {
            for link in forward_links {
                if link.is_closed() {
                    continue;
                }
                let check = self.bundle_send_check(GroupBundleKind::QuorumGrant);
                let auth = WriteAuthorityV2::new(self, &link, check);
                let payload_c = payload.clone();
                let task = tokio::spawn(async move {
                    let _ = link
                        .send_bundle_paced(GroupBundleKind::QuorumGrant, &payload_c, &auth)
                        .await;
                });
                self.track(task.abort_handle());
            }
        }
    }

    fn post_commit_refresh(self: &Arc<Self>, promoted_to_hub: bool, root_epoch: u64, seq: u64) {
        let (migrated, plan) = {
            let mut st = self.lock_state();
            if promoted_to_hub {
                let target = (root_epoch, seq);
                for link in st.slots.values() {
                    let mut meta = link.lock_meta();
                    if meta.evidenced_peer_version < target {
                        meta.promotion_push_hold = Some(target);
                    }
                }
            }
            let migrated = self.refresh_locked(&mut st).unwrap_or_default();
            let plan = self.compute_listener_plans_locked(&mut st, current_unix_secs());
            (migrated, plan)
        };
        self.persist_migrated_inline(migrated);
        self.reconcile_listeners(plan);
    }

    async fn handle_event(self: &Arc<Self>, link: &Arc<LinkV2>, event: SessionEvent) -> bool {
        let control = match event {
            SessionEvent::GroupRendezvousReceived(_) => Some("group.rendezvous"),
            SessionEvent::GroupEdgeBootstrapReceived(_) => Some("group.edge_bootstrap"),
            SessionEvent::GroupBundleReceived(_) => Some("group.bundle"),
            _ => None,
        };
        if let Some(cap) = control {
            // State that cannot be read may hide a revocation: drop the frame, keep the link.
            if let Err(err) = self.refresh_with_state(|_| Ok(())) {
                self.emit_control(self.audit(&link.peer_id, cap, err.to_string()));
                return !link.is_closed();
            }
            if link.is_closed() {
                return false;
            }
            if link.is_catch_up() {
                if self.is_catch_up_event(&event) {
                    if let SessionEvent::GroupBundleReceived(artifact) = event {
                        let before = self.catch_up_mark(link);
                        self.handle_bundle(link, *artifact).await;
                        if self.catch_up_mark(link) != before {
                            self.catch_up_progress
                                .send_modify(|n| *n = n.wrapping_add(1));
                        }
                    }
                } else {
                    let reason = "group manifest has expired".to_owned();
                    self.emit_control(self.audit(&link.peer_id, cap, reason));
                }
                return !link.is_closed();
            }
        }
        match event {
            SessionEvent::AppData(_) => {
                let (stream, verdict, migrated) = {
                    let mut st = self.lock_state();
                    let store = self.changes.store();
                    let stream = link.stream_attach();
                    let Some(payload) = super::lock_unpoisoned(&link.in_work).take() else {
                        return false;
                    };
                    if stream.is_none()
                        && (self.closed.load(Ordering::Acquire) || !is_current_link(&st, link))
                    {
                        *super::lock_unpoisoned(&link.in_work) = Some(payload);
                        return false;
                    }
                    let refreshed = self.refresh_locked(&mut st);
                    match refreshed {
                        Ok(migrated) => {
                            let verdict = match &stream {
                                Some(attach) => self.judge_chunk_locked(&st, link, attach, payload),
                                None => self.queue_message_locked(&st, store, link, payload),
                            };
                            (stream, verdict, migrated)
                        }
                        Err(RuntimeError::Closed) if stream.is_none() => {
                            *super::lock_unpoisoned(&link.in_work) = Some(payload);
                            return false;
                        }
                        Err(err) => {
                            self.audit_refused_data(link, err.to_string());
                            let verdict = match stream {
                                Some(_) => DataVerdict::End,
                                None => DataVerdict::Done,
                            };
                            (stream, verdict, Vec::new())
                        }
                    }
                };
                self.persist_migrated_inline(migrated);
                match (verdict, stream) {
                    (DataVerdict::Done, _) | (DataVerdict::Deliver(_), None) => {}
                    (DataVerdict::End, _) => self.remove_slot_and_close(link),
                    (DataVerdict::Deliver(chunk), Some(attach)) => {
                        let needed = u32::try_from(stream_read_chunk_cost(chunk.bytes.len()))
                            .unwrap_or(u32::MAX);
                        tokio::select! {
                            biased;
                            () = link.cancelled() => return false,
                            res = attach.budget.acquire_many(needed) => match res {
                                Ok(permit) => {
                                    if link.is_closed() {
                                        return false;
                                    }
                                    permit.forget();
                                    if attach.tx.send(chunk).is_err() {
                                        let _ = link.detach_stream_and_mark_closed_if(attach.id);
                                        return false;
                                    }
                                }
                                Err(_) => {
                                    let _ = link.detach_stream_and_mark_closed_if(attach.id);
                                    return false;
                                }
                            }
                        }
                    }
                }
                !link.is_closed()
            }
            SessionEvent::Rekeyed { .. } => {
                let (ok, migrated) = {
                    let mut st = self.lock_state();
                    let migrated = self.refresh_locked(&mut st).unwrap_or_default();
                    let now = current_unix_secs();
                    let grant = link.lock_meta().session_grant.clone();
                    let ok = reverify_link_authorized(
                        &st.book,
                        &st.roster,
                        &self.group_id,
                        &self.local_id,
                        &self.local_static,
                        link,
                        grant.as_ref(),
                        st.mesh_routes_edges,
                        now,
                    )
                    .is_ok();
                    (ok, migrated)
                };
                self.persist_migrated_inline(migrated);
                if !ok {
                    self.remove_slot(link);
                    link.close_transport();
                    return false;
                }
                !link.is_closed()
            }
            SessionEvent::GroupRendezvousReceived(frame) => {
                let res = self.apply_rendezvous_v2(&link.peer_id, frame).await;
                if let Err(err) = res {
                    let ev = self.audit(&link.peer_id, "group.rendezvous", err.to_string());
                    self.emit_control(ev);
                }
                !link.is_closed()
            }
            SessionEvent::GroupEdgeBootstrapReceived(frame) => {
                let res = self.apply_edge_bootstrap_v2(&link.peer_id, frame).await;
                if let Err(err) = res {
                    let ev = self.audit(&link.peer_id, "group.edge_bootstrap", err.to_string());
                    self.emit_control(ev);
                }
                !link.is_closed()
            }
            SessionEvent::GroupBundleReceived(artifact) => {
                self.handle_bundle(link, *artifact).await;
                if link.lacks_data() {
                    self.settle_held(link);
                }
                !link.is_closed()
            }
            SessionEvent::Closed { .. } => false,
            _ => !link.is_closed(),
        }
    }

    /// Whether the peer of `link` may send application data by what is stored now.
    fn check_data_locked(&self, st: &PoolStateV2, link: &LinkV2) -> Result<(), RuntimeError> {
        let grant = link.lock_meta().session_grant.clone();
        self.check_data_with_grant_locked(st, link, grant.as_ref())
    }

    fn check_data_with_grant_locked(
        &self,
        st: &PoolStateV2,
        link: &LinkV2,
        grant: Option<&VerifiedQuorumGrant>,
    ) -> Result<(), RuntimeError> {
        let manifest = st
            .book
            .manifest_v2(&self.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(self.group_id.clone()))?;
        if manifest.min_wire_version == 1
            && grant.is_some()
            && find_clean_roster_entry(&st.roster, &link.peer_static, link.wire).is_none()
        {
            return Err(roster_entry_missing().into());
        }
        st.book.authorize_group_v2(
            &self.group_id,
            &self.local_id,
            &self.local_static,
            &link.peer_id,
            grant,
            &format!("group.send:{}", self.group_id),
            current_unix_secs(),
        )?;
        Ok(())
    }

    fn audit_refused_data(&self, link: &LinkV2, reason: String) {
        let cap = format!("group.send:{}", self.group_id);
        self.emit_control(self.audit(&link.peer_id, &cap, reason));
    }

    fn queue_message_locked(
        &self,
        st: &PoolStateV2,
        store: u64,
        link: &LinkV2,
        payload: Vec<u8>,
    ) -> DataVerdict {
        match self.check_data_locked(st, link) {
            Ok(()) => self.emit_data_locked(st, store, self.source_locked(link), payload),
            Err(err) => self.audit_refused_data(link, err.to_string()),
        }
        DataVerdict::Done
    }

    fn judge_chunk_locked(
        &self,
        st: &PoolStateV2,
        link: &LinkV2,
        attach: &StreamReadAttach,
        payload: Vec<u8>,
    ) -> DataVerdict {
        if link.is_closed() || payload.is_empty() {
            return DataVerdict::Done;
        }
        if !is_current_link(st, link) || self.settle_held_locked(st, link) {
            return DataVerdict::End;
        }
        let mut hold = link.lock_hold();
        let source = self.source_locked(link);
        if let Some(held) = hold.held.as_mut() {
            held.push(payload, source, attach);
            return DataVerdict::Done;
        }
        match self.check_data_locked(st, link) {
            Ok(()) => {
                hold.delivered = true;
                DataVerdict::Deliver(StreamChunk {
                    bytes: payload,
                    source,
                })
            }
            Err(err) if self.peer_may_know_more(st, link, hold.delivered) => {
                let mut held = HeldData {
                    chunks: Vec::new(),
                    bytes: 0,
                    since: Instant::now(),
                    lost: false,
                    reason: err.to_string(),
                };
                held.push(payload, source, attach);
                hold.held = Some(held);
                DataVerdict::Done
            }
            Err(err) => {
                self.audit_refused_data(link, err.to_string());
                DataVerdict::End
            }
        }
    }

    /// Whether a manifest or grant that is not here yet may allow what is refused now.
    fn peer_may_know_more(&self, st: &PoolStateV2, link: &LinkV2, delivered: bool) -> bool {
        let stored = st
            .book
            .manifest_v2(&self.group_id)
            .map(|m| (m.root_epoch, m.seq));
        let meta = link.lock_meta();
        match meta.claimed_peer_version {
            claimed @ Some(_) if claimed > stored => true,
            // Data came through before, so what is stored here has changed since.
            _ if delivered => false,
            None => meta.peer_mode.is_hub(),
            // A new grant travels behind the hello, which had the old one.
            Some(_) => meta.session_grant.is_some(),
        }
    }

    /// Judges the held stream data of `link` again, and delivers it if it is allowed now. Returns
    /// whether the link has to end.
    fn settle_held_locked(&self, st: &PoolStateV2, link: &LinkV2) -> bool {
        let mut hold = link.lock_hold();
        if hold.broken {
            return true;
        }
        if !is_current_link(st, link) {
            return false;
        }
        let delivered = hold.delivered;
        let Some(held) = hold.held.as_mut() else {
            return false;
        };
        match self.check_data_locked(st, link) {
            Ok(()) if !held.lost => {
                let chunks = std::mem::take(&mut held.chunks);
                hold.held = None;
                hold.delivered = true;
                if let Some(attach) = link.stream_attach() {
                    for (bytes, source) in chunks {
                        let _ = attach.tx.send(StreamChunk { bytes, source });
                    }
                }
                return false;
            }
            Ok(()) => {}
            Err(err) => {
                held.reason = err.to_string();
                if !held.is_overdue() && self.peer_may_know_more(st, link, delivered) {
                    return false;
                }
            }
        }
        let reason = std::mem::take(&mut held.reason);
        let bytes = held.bytes;
        hold.held = None;
        hold.broken = true;
        self.audit_lost_bytes(link, bytes, &reason);
        true
    }

    /// [`Self::settle_held_locked`] against the stores as they are now. Ends the link if needed.
    fn settle_held(&self, link: &Arc<LinkV2>) {
        let ends = self
            .refresh_with_state(|st| Ok(self.settle_held_locked(st, link)))
            .unwrap_or_else(|_| {
                let hold = link.lock_hold();
                hold.broken || hold.held.as_ref().is_some_and(HeldData::is_overdue)
            });
        if ends {
            self.remove_slot_and_close(link);
        }
    }

    /// The peer sends nothing more on `link`. Returns whether its stream got all the data.
    fn settle_last(&self, link: &Arc<LinkV2>) -> bool {
        self.settle_held(link);
        let mut hold = link.lock_hold();
        if let Some(held) = hold.held.take() {
            hold.broken = true;
            self.audit_lost_bytes(link, held.bytes, &held.reason);
        }
        !hold.broken && !link.is_closed()
    }

    /// Whether a lapsed pool takes in `event`: only what a quorum signed and core verifies.
    fn is_catch_up_event(&self, event: &SessionEvent) -> bool {
        let SessionEvent::GroupBundleReceived(artifact) = event else {
            return false;
        };
        match **artifact {
            GroupBundleArtifact::ManifestV2(_) | GroupBundleArtifact::EpochBatch(_) => true,
            // Storing a list re-checks a local grant against the expired manifest and drops it,
            // so a grant holder takes the list after the renewal.
            GroupBundleArtifact::QuorumCrl(_) => self
                .local_standing(&self.lock_state().book, current_unix_secs())
                .is_some_and(|(_, is_inline, _)| is_inline),
            GroupBundleArtifact::QuorumGrant(_) | GroupBundleArtifact::GroupSyncSummary(_) => false,
        }
    }

    async fn handle_bundle(self: &Arc<Self>, link: &Arc<LinkV2>, artifact: GroupBundleArtifact) {
        if artifact.group_id() != self.group_id {
            let ev = self.audit(
                &link.peer_id,
                "group.bundle",
                "cross-group bundle dropped".to_owned(),
            );
            self.emit_control(ev);
            return;
        }
        let claimed = match &artifact {
            GroupBundleArtifact::ManifestV2(m) => Some((m.root_epoch, m.seq)),
            GroupBundleArtifact::EpochBatch(batch) => {
                batch.tip.as_ref().map(|tip| (tip.root_epoch, tip.seq))
            }
            GroupBundleArtifact::GroupSyncSummary(s) => Some((s.root_epoch, s.seq)),
            _ => None,
        };
        if let Some((root_epoch, seq)) = claimed {
            link.note_claimed_version(root_epoch, seq);
        }
        match artifact {
            GroupBundleArtifact::ManifestV2(manifest) => {
                if self.holds_manifest(&manifest) {
                    link.note_peer_version(manifest.root_epoch, manifest.seq);
                    return;
                }
                match self.apply_manifest_v2(&manifest, Some(link)).await {
                    Ok(_) => {}
                    Err(RuntimeError::Core(CoreError::GroupSeqRollback { .. })) => {}
                    Err(err) => {
                        let ev = self.audit(&link.peer_id, "group.manifest_v2", err.to_string());
                        self.emit_control(ev);
                    }
                }
            }
            GroupBundleArtifact::EpochBatch(batch) => {
                let sender_routed = self
                    .refresh_with_state(|st| {
                        let local_is_inline =
                            st.book.manifest_v2(&self.group_id).is_some_and(|m| {
                                m.members.iter().any(|x| {
                                    x.device_id == self.local_id
                                        && member_static_matches_v2(x, &self.local_static)
                                })
                            });
                        let peer_mode = link.lock_meta().peer_mode;
                        Ok(!local_is_inline && peer_mode == GroupMemberMode::Mesh)
                    })
                    .unwrap_or(false);
                if let Err(err) = self
                    .apply_epoch_batch(
                        link.id,
                        &batch,
                        Some((&link.peer_id, sender_routed)),
                        Some(link),
                    )
                    .await
                {
                    let ev = self.audit(&link.peer_id, "group.epoch_batch", err.to_string());
                    self.emit_control(ev);
                }
            }
            GroupBundleArtifact::QuorumCrl(crl) => {
                if let Err(err) = self.apply_crl_v2(&crl).await
                    && !matches!(err, RuntimeError::Core(CoreError::GroupSeqRollback { .. }))
                {
                    let ev = self.audit(&link.peer_id, "group.crl_v2", err.to_string());
                    self.emit_control(ev);
                }
            }
            GroupBundleArtifact::QuorumGrant(grant) => {
                self.handle_grant_bundle(link, &grant).await;
            }
            GroupBundleArtifact::GroupSyncSummary(summary) => {
                self.handle_sync_summary(link, &summary).await;
            }
        }
    }

    /// Hubs send their manifest ahead of stream data, so most arrive at a peer that has them.
    fn holds_manifest(&self, manifest: &GroupManifestV2) -> bool {
        self.lock_state()
            .book
            .manifest_v2(&self.group_id)
            .is_some_and(|stored| stored == manifest)
    }

    async fn handle_grant_bundle(self: &Arc<Self>, link: &Arc<LinkV2>, grant: &QuorumGrant) {
        let now = current_unix_secs();
        let snapshot = match self.refresh_with_state(|st| {
            let local_is_inline = st.book.manifest_v2(&self.group_id).is_some_and(|m| {
                m.members.iter().any(|x| {
                    x.device_id == self.local_id && member_static_matches_v2(x, &self.local_static)
                })
            });
            let meta = link.lock_meta();
            let peer_mode = meta.peer_mode;
            let cur_grant = meta.session_grant.clone();
            drop(meta);
            let sender_routed = !local_is_inline && peer_mode == GroupMemberMode::Mesh;
            if !local_is_inline {
                return Ok((false, sender_routed, None));
            }
            let Some((local_mode, true)) = local_group_mode(
                &st.book,
                &self.group_id,
                &self.local_id,
                &self.local_static,
                now,
            ) else {
                return Err(
                    CoreError::GroupUnauthorized("local membership missing".to_owned()).into(),
                );
            };
            let Some(cur) = cur_grant else {
                return Err(CoreError::GroupModeDenied(
                    "inline member cannot send QuorumGrant refresh".to_owned(),
                )
                .into());
            };
            let peer = (link.peer_id.as_str(), &link.peer_static);
            let (verified, action) = self.take_grant_locked(st, peer, grant, Some(&cur), now)?;
            if action == GrantReplacementAction::IdempotentSync {
                return Ok((true, false, None));
            }
            let allowed = direction_allows_connect(
                local_mode,
                true,
                verified.grant().mode,
                false,
                link.is_local_initiator,
                st.mesh_routes_edges,
            )
            .is_ok();
            if allowed {
                // Under the lock of the check, so that no other grant comes in between.
                let mut meta = link.lock_meta();
                meta.local_mode = local_mode;
                meta.peer_mode = verified.grant().mode;
                meta.session_grant = Some(verified.clone());
                drop(meta);
                self.changes.note_view();
                self.update_edge_cache_grant(link, &verified, now);
            }
            Ok((true, false, Some((local_mode, allowed, verified))))
        }) {
            Ok(s) => s,
            Err(err) => {
                let ev = self.audit(&link.peer_id, "group.quorum_grant", err.to_string());
                self.emit_control(ev);
                return;
            }
        };
        let (local_is_inline, sender_routed, hub_outcome) = snapshot;
        if !local_is_inline {
            let sender = GroupV2GrantSender::GroupBound {
                sender_device_id: &link.peer_id,
                sender_is_routed_mesh: sender_routed,
            };
            if let Err(err) = self.apply_local_grant(grant, sender, Some(link.id)).await {
                let ev = self.audit(&link.peer_id, "group.quorum_grant", err.to_string());
                self.emit_control(ev);
            }
            return;
        }
        let Some((local_mode, allowed, verified)) = hub_outcome else {
            return;
        };
        if !allowed {
            self.remove_slot(link);
            link.close_transport();
            self.edge_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .purge_peer(&self.group_id, &link.peer_id);
            return;
        }
        link.io.set_group_session_binding(
            Some(self.group_id.clone()),
            Some(local_mode),
            Some(verified.grant().mode),
        );
        self.emit_control(GroupV2Event::GrantUpdated {
            mode: verified.grant().mode,
        });
    }

    async fn handle_sync_summary(self: &Arc<Self>, link: &Arc<LinkV2>, summary: &GroupSyncSummary) {
        let Ok(bundles) = self.refresh_with_state(|st| {
            Ok(plan_summary_reply(&st.book, &self.group_id, summary).unwrap_or_default())
        }) else {
            return;
        };
        if bundles.is_empty() {
            return;
        }
        for bundle in bundles {
            if link.is_push_held() || link.is_closed() {
                return;
            }
            let auth = WriteAuthorityV2::new(self, link, self.bundle_send_check(bundle.kind));
            if let Err(err) = link
                .send_bundle_paced(bundle.kind, &bundle.payload, &auth)
                .await
            {
                if !auth.was_denied() {
                    let ev = self.audit(&link.peer_id, "group.sync_summary", err.to_string());
                    self.emit_control(ev);
                }
                return;
            }
        }
    }

    async fn apply_rendezvous_v2(
        self: &Arc<Self>,
        sender: &str,
        frame: tendril_core::group::GroupRendezvousFrame,
    ) -> Result<(), RuntimeError> {
        if frame.group_id != self.group_id {
            return Err(
                CoreError::GroupUnauthorized("cross-group 0x0B on bound pool".to_owned()).into(),
            );
        }
        let now = current_unix_secs();
        let secrets = frame.secrets();
        let gid = self.group_id.clone();
        let sender = sender.to_owned();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        let store = self.store.clone();
        blocking(move || {
            store.update_group_book(|book| {
                book.install_secrets_v2(&gid, &sender, &local_id, &local_static, secrets, now)?;
                Ok(())
            })
        })
        .await?;
        let (migrated, plan) = {
            let mut st = self.lock_state();
            let migrated = self.refresh_locked(&mut st).unwrap_or_default();
            let plan = self.compute_listener_plans_locked(&mut st, current_unix_secs());
            (migrated, plan)
        };
        self.persist_migrated_inline(migrated);
        self.reconcile_listeners(plan);
        Ok(())
    }

    async fn apply_edge_bootstrap_v2(
        self: &Arc<Self>,
        sender: &str,
        frame: GroupEdgeBootstrapFrame,
    ) -> Result<(), RuntimeError> {
        if frame.group_id() != self.group_id {
            return Err(
                CoreError::GroupUnauthorized("cross-group 0x0F on bound pool".to_owned()).into(),
            );
        }
        let now = current_unix_secs();
        let gid = self.group_id.clone();
        let sender = sender.to_owned();
        let local_id = self.local_id.clone();
        let local_static = self.local_static;
        let secrets = frame.secrets();
        let store = self.store.clone();
        blocking(move || {
            store.update_group_book(|book| {
                book.install_edge_secrets_v2(
                    &gid,
                    &sender,
                    &local_id,
                    &local_static,
                    secrets,
                    now,
                )?;
                Ok(())
            })
        })
        .await?;
        let (migrated, plan) = {
            let mut st = self.lock_state();
            let migrated = self.refresh_locked(&mut st).unwrap_or_default();
            let plan = self.compute_listener_plans_locked(&mut st, current_unix_secs());
            (migrated, plan)
        };
        self.persist_migrated_inline(migrated);
        self.reconcile_listeners(plan);
        Ok(())
    }
}

fn roster_entry_missing() -> CoreError {
    CoreError::GroupUnauthorized(
        "min_wire_version == 1 QuorumGrant peer missing active Roster entry".to_owned(),
    )
}

fn is_current_link(st: &PoolStateV2, link: &LinkV2) -> bool {
    !link.is_closed() && st.slots.get(&link.peer_id).is_some_and(|l| l.id == link.id)
}

fn lapse_reason(since: &str) -> String {
    format!("group manifest expired at {since} and no newer one was reached")
}

/// A lapsed device only asks roots and mesh members, which hold and serve the manifest.
fn check_catch_up_peer(lapsed: bool, peer_mode: GroupMemberMode) -> Result<(), CoreError> {
    if lapsed && !peer_mode.is_hub() {
        return Err(CoreError::GroupUnauthorized(
            "group manifest has expired".to_owned(),
        ));
    }
    Ok(())
}

/// The verified member pins of `group_id` without the members the local roster revokes.
fn unrevoked_member_pins(
    book: &GroupBook,
    roster: &Roster,
    group_id: &str,
    local_id: &str,
    now: u64,
) -> Result<Vec<VerifiedMemberPinV2>, CoreError> {
    let mut pins = book.verified_member_pins_v2(group_id, now)?;
    if let Some(manifest) = book.manifest_v2(group_id) {
        pins.retain(|pin| {
            pin.device_id == local_id || !peer_revoked_here(roster, manifest, &pin.device_id, None)
        });
    }
    Ok(pins)
}

fn dial_mailbox_for_plan(
    book: &GroupBook,
    group_id: &str,
    local_mode: GroupMemberMode,
    peer_id: &str,
    peer_mode: GroupMemberMode,
    manifest: &GroupManifestV2,
) -> Option<Zeroizing<[u8; 32]>> {
    if manifest.min_wire_version != 2 {
        return None;
    }
    let rv_secrets = book
        .secrets_v2(group_id)
        .filter(|s| s.seq() == manifest.seq);
    if local_mode.is_hub() && peer_mode.is_hub() {
        if let Some(rv) = rv_secrets {
            Some(derive_group_mailbox_secret(
                rv.group_rendezvous_key(),
                rv.seq(),
                peer_id,
            ))
        } else if book.edge_secrets_outbound_only(group_id) && peer_mode == GroupMemberMode::Root {
            let edge = book
                .edge_secrets_v2(group_id)
                .filter(|s| s.rv_seq() == manifest.rv_seq)?;
            derive_group_edge_mailbox_secret(edge.edge_bootstrap(), edge.rv_seq(), peer_id).ok()
        } else {
            None
        }
    } else if local_mode == GroupMemberMode::Root && peer_mode == GroupMemberMode::Spoke {
        let (rv, gh) = (rv_secrets?, book.genesis_hash_v2(group_id)?);
        let edge_key = derive_edge_bootstrap(rv.group_rendezvous_key(), gh, group_id).ok()?;
        derive_group_edge_mailbox_secret(&edge_key, manifest.rv_seq, peer_id).ok()
    } else if is_edge_mode(local_mode) && peer_mode.is_hub() {
        let edge = book
            .edge_secrets_v2(group_id)
            .filter(|s| s.rv_seq() == manifest.rv_seq)?;
        derive_group_edge_mailbox_secret(edge.edge_bootstrap(), edge.rv_seq(), peer_id).ok()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn reverify_link_authorized(
    book: &GroupBook,
    roster: &Roster,
    group_id: &str,
    local_id: &str,
    local_static: &[u8; 32],
    link: &LinkV2,
    session_grant: Option<&VerifiedQuorumGrant>,
    mesh_routes_edges: bool,
    now_unix: u64,
) -> Result<(), RuntimeError> {
    let manifest = book
        .manifest_v2(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    book.verified_member_pins_v2(group_id, now_unix)?;
    if link.wire < manifest.min_wire_version {
        return Err(CoreError::GroupWireDowngrade {
            current: manifest.min_wire_version,
            got: link.wire,
        }
        .into());
    }
    if manifest.min_wire_version == 1
        && session_grant.is_some()
        && find_clean_roster_entry(roster, &link.peer_static, link.wire).is_none()
    {
        return Err(CoreError::GroupUnauthorized(
            "min_wire_version == 1 QuorumGrant peer missing active Roster entry".to_owned(),
        )
        .into());
    }
    let Some((local_mode, local_is_inline)) =
        local_group_mode(book, group_id, local_id, local_static, now_unix)
    else {
        return Err(CoreError::GroupUnauthorized("local membership missing".to_owned()).into());
    };
    let active_crl = book.active_crl_v2(group_id);
    if manifest.revoked_members.iter().any(|r| r == &link.peer_id)
        || active_crl.is_some_and(|c| c.revoked_devices.iter().any(|r| r == &link.peer_id))
        || peer_revoked_here(roster, manifest, &link.peer_id, Some(&link.peer_static))
    {
        return Err(CoreError::GroupMemberRevoked(link.peer_id.clone()).into());
    }
    let (peer_mode, peer_is_inline, probe_cap) = if let Some(m) = manifest
        .members
        .iter()
        .find(|x| x.device_id == link.peer_id)
    {
        if !member_static_matches_v2(m, &link.peer_static) {
            return Err(CoreError::GroupUnauthorized("peer static mismatch".to_owned()).into());
        }
        (m.mode, true, m.caps.first().cloned())
    } else {
        let vg = session_grant.ok_or_else(|| {
            CoreError::GroupUnauthorized("un-membered peer missing session grant".to_owned())
        })?;
        reverify_quorum_grant_live(vg, manifest, active_crl, now_unix)?;
        (vg.grant().mode, false, vg.grant().caps.first().cloned())
    };
    direction_allows_connect(
        local_mode,
        local_is_inline,
        peer_mode,
        peer_is_inline,
        link.is_local_initiator,
        mesh_routes_edges,
    )?;
    if let Some(cap) = probe_cap {
        book.reauthorize_held_cap_v2(
            group_id,
            local_id,
            local_static,
            &link.peer_id,
            session_grant,
            &cap,
            now_unix,
        )?;
    }
    Ok(())
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The reader of one link. However its task ends, the pool gets what the session still holds.
struct ReaderV2 {
    pool: Weak<InnerV2>,
    link: Arc<LinkV2>,
    turn: Turn,
    is_its_turn: bool,
    is_finished: bool,
}

impl ReaderV2 {
    fn finish(&mut self) {
        if !std::mem::replace(&mut self.is_finished, true)
            && let Some(inner) = self.pool.upgrade()
        {
            inner.finish_reader(&self.link, self.is_its_turn);
        }
    }

    /// Waits for the readers of earlier links of the peer. Returns `false` if the link is over
    /// before.
    async fn wait_for_turn(&mut self) -> bool {
        self.turn.come().await;
        self.is_its_turn = true;
        !self.link.is_closed()
    }
}

impl Drop for ReaderV2 {
    fn drop(&mut self) {
        self.link.closed.store(true, Ordering::Release);
        self.link.cancel.notify_waiters();
        self.finish();
        self.link.abort_stream();
        if let Some(inner) = self.pool.upgrade() {
            inner.remove_slot(&self.link);
        }
    }
}

async fn run_link_v2(mut reader: ReaderV2) {
    if !reader.wait_for_turn().await {
        return;
    }
    let link = Arc::clone(&reader.link);
    let weak = Weak::clone(&reader.pool);
    let tick_link = Arc::clone(&link);
    let tick_weak = Weak::clone(&weak);
    let _tick_guard = AbortOnDrop(
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    biased;
                    () = tick_link.cancelled() => break,
                    _ = tick.tick() => {
                        if let Err(err) = tick_link.io.tick_group_v2().await {
                            tracing::debug!(
                                peer = %tick_link.peer_id,
                                error = %err,
                                "group v2 bundle timeout tick closed link"
                            );
                            tick_link.shutdown();
                            break;
                        }
                        if tick_link.lacks_data()
                            && let Some(inner) = tick_weak.upgrade()
                        {
                            inner.settle_held(&tick_link);
                        }
                    }
                }
            }
        })
        .abort_handle(),
    );
    let mut clean_eof = false;
    loop {
        #[cfg(test)]
        if let Some(inner) = weak.upgrade() {
            super::fire_gate(&inner.before_read).await;
        }
        let event = match link.io.next_event(&link.roster, &link.in_work).await {
            Ok(Some(SessionEvent::Closed { code, .. })) => {
                clean_eof = code == 1000;
                if link.lacks_data() {
                    clean_eof &= weak.upgrade().is_some_and(|inner| inner.settle_last(&link));
                }
                break;
            }
            Ok(Some(ev)) => ev,
            Ok(None) | Err(_) => break,
        };
        let Some(inner) = weak.upgrade() else {
            break;
        };
        if link.is_closed() && !matches!(event, SessionEvent::AppData(_)) {
            break;
        }
        let handling = inner.handle_event(&link, event);
        tokio::pin!(handling);
        let goes_on = tokio::select! {
            biased;
            goes_on = &mut handling => goes_on,
            // A control frame in work does not keep a later link of the peer waiting.
            () = link.cancelled() => {
                reader.finish();
                handling.await
            }
        };
        if !goes_on {
            break;
        }
    }
    drop(_tick_guard);
    if clean_eof {
        link.close_stream_cleanly();
    }
}

trait DeliveryExt {
    fn with_debug(self, peer: &str, reason: String) -> Self;
}

impl DeliveryExt for Delivery {
    fn with_debug(self, peer: &str, reason: String) -> Self {
        tracing::debug!(peer = %peer, %reason, "group v2 peer offline");
        self
    }
}

#[cfg(test)]
mod round1_tests {
    use super::*;
    use crate::group::admin::{
        group_v2_ingest_epoch_batch, group_v2_ingest_manifest, group_v2_install_edge_secrets,
        group_v2_install_secrets, group_v2_register_pinned_genesis,
    };
    use crate::providers::{DirectDialer, DirectListener};
    use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
    use tendril_core::group::V2GroupSecrets;
    use tendril_core::group_v2::{
        GenesisAnchor, GenesisRoot, GroupManifestV2Unsigned, GroupMemberV2, GroupRootV2,
        MAX_BUNDLE_COMPLETIONS_PER_10S, QuorumGrantUnsigned, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets,
        assemble_quorum_grant, assemble_quorum_manifest, derive_edge_bootstrap,
        derive_genesis_hash, edge_bootstrap_hash_b64url, group_id_from_genesis_hash,
        rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
        sign_quorum_grant_deterministic,
    };
    use tendril_core::v2::PaddingPolicy;

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn rfc3339(secs: u64) -> String {
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            sod / 3600,
            (sod % 3600) / 60,
            sod % 60
        )
    }

    fn make_node(seed: u8) -> (tempfile::TempDir, StateStore, Arc<EndpointIdentity>) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let mut scalar = [seed; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        let id = Arc::new(EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(scalar),
            SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
        ));
        (dir, store, id)
    }

    fn member_of(
        id: &EndpointIdentity,
        mode: GroupMemberMode,
        gid: &str,
        ep: String,
    ) -> GroupMemberV2 {
        GroupMemberV2::new(
            id.static_key().public_bytes(),
            "node",
            mode,
            id.signing_key().public_key(),
            vec![ep],
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn build_m1(
        root: &EndpointIdentity,
        members: &[(&EndpointIdentity, GroupMemberMode, String)],
        rv: [u8; 32],
        now: u64,
    ) -> ([u8; 32], String, GroupManifestV2) {
        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xAB; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.device_id(),
                signing_pub_hash: b64url_encode(&root.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&gh);
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        let mut list: Vec<GroupMemberV2> = members
            .iter()
            .map(|(id, mode, ep)| member_of(id, *mode, &gid, ep.clone()))
            .collect();
        list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let body = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "unit".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: rfc3339(now),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: root.device_id(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                root.device_id(),
                root.signing_key().public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
            members: list,
            revoked_members: Vec::new(),
        };
        let share = sign_manifest_share_deterministic(&body, &root.device_id(), root.signing_key())
            .unwrap();
        (
            gh,
            gid,
            assemble_quorum_manifest(body, vec![share]).unwrap(),
        )
    }

    fn build_m2(
        prev: &GroupManifestV2,
        root: &EndpointIdentity,
        gh: &[u8; 32],
        rv: [u8; 32],
        members: Vec<GroupMemberV2>,
        now: u64,
    ) -> GroupManifestV2 {
        let mut members = members;
        members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let edge_key = *derive_edge_bootstrap(&rv, gh, &prev.group_id).unwrap();
        let body = GroupManifestV2Unsigned {
            v: 2,
            group_id: prev.group_id.clone(),
            genesis_hash: prev.genesis_hash.clone(),
            name: prev.name.clone(),
            seq: prev.seq + 1,
            root_epoch: prev.root_epoch,
            rv_seq: prev.rv_seq,
            min_wire_version: 2,
            ts: rfc3339(now),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: prev.roots.clone(),
            genesis: None,
            prev_epoch_hash: None,
            root_signing_pubs: None,
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&prev.group_id, &rv).unwrap()),
            edge_bootstrap_hash: Some(
                edge_bootstrap_hash_b64url(&prev.group_id, &edge_key).unwrap(),
            ),
            members,
            revoked_members: Vec::new(),
        };
        let share = sign_manifest_share_deterministic(&body, &root.device_id(), root.signing_key())
            .unwrap();
        assemble_quorum_manifest(body, vec![share]).unwrap()
    }

    fn build_grant(
        m: &GroupManifestV2,
        root: &EndpointIdentity,
        subject: &EndpointIdentity,
        mode: GroupMemberMode,
        nonce: [u8; 16],
        nb: u64,
        na: u64,
    ) -> QuorumGrant {
        let body = QuorumGrantUnsigned {
            v: 2,
            group_id: m.group_id.clone(),
            genesis_hash: m.genesis_hash.clone(),
            root_epoch: m.root_epoch,
            subject: subject.device_id(),
            mode,
            subject_static_pub: b64url_encode(subject.static_key().public_bytes()),
            caps: vec![
                format!("group.recv:{}", m.group_id),
                format!("group.send:{}", m.group_id),
            ],
            not_before: rfc3339(nb),
            not_after: rfc3339(na),
            nonce: b64url_encode(&nonce),
        };
        let share =
            sign_quorum_grant_deterministic(&body, &root.device_id(), root.signing_key()).unwrap();
        assemble_quorum_grant(body, vec![share]).unwrap()
    }

    async fn make_raw_v2_pair(
        a: &EndpointIdentity,
        b: &EndpointIdentity,
        secret: [u8; 32],
        gid: &str,
        now: u64,
    ) -> (V2SessionDriver, V2SessionDriver) {
        let mut l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr = l.local_addr();
        let mut ra = Roster::new();
        ra.insert_pinned_host(
            b.device_id(),
            "b".into(),
            *b.static_key().public_bytes(),
            Some(b.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
        ra.upgrade_peer_to_v2(&b.device_id(), V2PeerSecrets::new(secret, [0x22; 32]))
            .unwrap();
        let mut rb = Roster::new();
        rb.insert_pinned_host(
            a.device_id(),
            "a".into(),
            *a.static_key().public_bytes(),
            Some(a.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
        rb.upgrade_peer_to_v2(&a.device_id(), V2PeerSecrets::new(secret, [0x22; 32]))
            .unwrap();
        let ra_m = Mutex::new(ra);
        let rb_m = Mutex::new(rb);
        let v2_state = V2ResponderState::new();
        let b_id = Arc::new(b.clone());
        let acc = tokio::spawn(async move {
            let s = l.accept().await.unwrap();
            V2SessionDriver::accept_locked_with_group_v2(
                s,
                &b_id,
                &rb_m,
                now,
                &v2_state,
                None,
                None,
                Duration::from_secs(5),
                None,
                Vec::new(),
            )
            .await
            .unwrap()
        });
        let s = DirectDialer::new().dial(&addr.to_string()).await.unwrap();
        let init = V2SessionDriver::connect_with_group_v2(
            s,
            a,
            &b.device_id(),
            secret,
            PaddingPolicy::v2_default(),
            &ra_m,
            V2GroupV2Init::group(
                GroupSeqV2 {
                    group_id: gid.to_owned(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            ),
            now,
        )
        .await
        .unwrap();
        let resp = acc.await.unwrap();
        (init, resp)
    }

    /// A peer cannot keep a catch-up link, or a caller, waiting with frames that change nothing.
    #[tokio::test]
    async fn only_a_frame_that_is_stored_counts_as_catch_up_progress() {
        let now = now_secs();
        let then = now - 2 * 86_400;
        let (_da, _store_a, id_a) = make_node(61);
        let (_db, store_b, id_b) = make_node(62);
        let rv = [0x61; 32];
        let list = [
            (&id_a, GroupMemberMode::Root),
            (&id_b, GroupMemberMode::Mesh),
        ];
        let list = list.map(|(id, mode)| (id.as_ref(), mode, "direct:127.0.0.1:1".to_owned()));
        let (gh, gid, m1) = build_m1(&id_a, &list, rv, then);
        let m2 = build_m2(&m1, &id_a, &gh, rv, m1.members.clone(), now);
        let (local, key) = (id_b.device_id(), id_b.static_key().public_bytes());
        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        group_v2_ingest_manifest(&store_b, &m1, &local, key, then, None, None).unwrap();
        let secret = [0x62; 32];
        store_b
            .update_group_book(|book| {
                let pair = V2PeerSecrets::new(secret, [0x22; 32]);
                Ok(book.set_pairwise_secrets_v2(&gid, &id_a.device_id(), pair)?)
            })
            .unwrap();
        let config = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let pool = GroupPoolV2::open(store_b, Arc::clone(&id_b), &gid, config, None).unwrap();
        let (init, _resp) = make_raw_v2_pair(&id_b, &id_a, secret, &gid, now).await;
        let seq = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let accepted = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(init)),
            peer_id: id_a.device_id(),
            peer_static: *id_a.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![seq.clone()]),
            peer_quorum_grant: None,
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: None,
            matched: Some(Zeroizing::new(secret)),
            dialed_host: Some((id_a.device_id(), id_a.signing_key().public_key().clone())),
        };
        let kind = V2AdmitKind::WireV2InlinePairwise {
            peer_device_id: id_a.device_id(),
        };
        let (link, kept) = pool
            .inner
            .install(accepted, local, true, kind, seq, None)
            .unwrap();
        assert!(kept && link.is_catch_up());

        let progress = pool.inner.catch_up_progress.subscribe();
        let bundle = |m: &GroupManifestV2| {
            let artifact = GroupBundleArtifact::ManifestV2(Box::new(m.clone()));
            SessionEvent::GroupBundleReceived(Box::new(artifact))
        };
        assert!(pool.inner.handle_event(&link, bundle(&m1)).await);
        assert!(!progress.has_changed().unwrap(), "the manifest it has");
        assert!(link.is_catch_up());
        assert!(pool.inner.handle_event(&link, bundle(&m2)).await);
        assert!(progress.has_changed().unwrap(), "the renewal");
        assert!(!link.is_catch_up());
        pool.close();
    }

    #[test]
    fn a_peer_the_manifest_does_not_list_is_checked_by_its_id() {
        let now = now_secs();
        let (_da, _sa, root) = make_node(91);
        let (_db, _sb, edge) = make_node(92);
        let (_dc, _sc, host) = make_node(93);
        let (_dd, _sd, other) = make_node(94);
        let (_, _, m1) = build_m1(
            &root,
            &[(&root, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            [0x95; 32],
            now,
        );
        let mut roster = Roster::new();
        // `edge` is paired under a name of its own; `host` took the id of `other` as its name.
        for (label, id) in [("tablet".to_owned(), &edge), (other.device_id(), &host)] {
            roster
                .insert_pinned_host(
                    label.clone(),
                    "peer".into(),
                    *id.static_key().public_bytes(),
                    Some(id.signing_key().public_key().clone()),
                    0,
                    Vec::new(),
                )
                .unwrap();
            assert!(!peer_revoked_here(&roster, &m1, &id.device_id(), None));
            roster.revoke_peer(&label).unwrap();
            assert!(peer_revoked_here(&roster, &m1, &id.device_id(), None));
        }
        assert!(!peer_revoked_here(&roster, &m1, &other.device_id(), None));
        assert!(!peer_revoked_here(&roster, &m1, &root.device_id(), None));
    }

    #[tokio::test]
    async fn edge_cache_superseded_grant_migrates_matched_secret_not_exported() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(1);
        let (_db, _store_b, id_b) = make_node(2);
        let rv = [0x44; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let g_lag = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [7; 16],
            now,
            now + 3600,
        );
        let m2 = build_m2(
            &m1,
            &id_a,
            &gh,
            rv,
            vec![
                member_of(
                    &id_a,
                    GroupMemberMode::Root,
                    &gid,
                    "direct:127.0.0.1:1".into(),
                ),
                member_of(
                    &id_b,
                    GroupMemberMode::Mesh,
                    &gid,
                    "direct:127.0.0.1:2".into(),
                ),
            ],
            now + 1,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();

        let cache = Arc::new(Mutex::new(EdgePeerSecretCache::new()));
        let cached_s = V2PeerSecrets::new([0xA1; 32], [0xA2; 32]);
        let exported_other = V2PeerSecrets::new([0xB1; 32], [0xB2; 32]);
        cache
            .lock()
            .unwrap()
            .insert(
                &gid,
                &id_b.device_id(),
                *id_b.static_key().public_bytes(),
                GroupMemberMode::Spoke,
                cached_s.clone(),
                &g_lag.nonce,
                now + 3600,
                now,
            )
            .unwrap();

        let pool = GroupPoolV2::open_with_edge_cache(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
            Arc::clone(&cache),
        )
        .unwrap();
        // Persist m2 and bump st.stamp to match so refresh_locked skips its sweep and
        // install() directly hits the WireV2EdgeCache + superseded-grant branch.
        group_v2_ingest_manifest(
            &store_a,
            &m2,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now + 1,
            None,
            None,
        )
        .unwrap();
        {
            let mut st = pool.inner.lock_state();
            st.stamp = store_a.groups_stamp().unwrap();
            st.book
                .ingest_group_manifest_v2(
                    &m2,
                    &id_a.device_id(),
                    id_a.static_key().public_bytes(),
                    now + 1,
                    None,
                    None,
                )
                .unwrap();
        }
        let (_init, resp) =
            make_raw_v2_pair(&id_b, &id_a, *cached_s.reconnect_secret(), &gid, now + 1).await;
        let accepted = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(resp)),
            peer_id: id_b.device_id(),
            peer_static: *id_b.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            }]),
            peer_quorum_grant: Some(g_lag.clone()),
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: Some(exported_other.clone()),
            matched: Some(Zeroizing::new(*cached_s.reconnect_secret())),
            dialed_host: None,
        };
        let (_link, kept) = pool
            .inner
            .install(
                accepted,
                id_b.device_id(),
                false,
                V2AdmitKind::WireV2EdgeCache {
                    peer_device_id: id_b.device_id(),
                },
                GroupSeqV2 {
                    group_id: gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                Some(g_lag),
            )
            .unwrap();
        assert!(kept);
        assert!(
            cache
                .lock()
                .unwrap()
                .peek(&gid, &id_b.device_id())
                .is_none()
        );
        let saved = store_a
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &id_b.device_id())
            .cloned()
            .unwrap();
        assert_eq!(
            saved, cached_s,
            "must migrate matched EdgeCache secret, not exported"
        );
        assert_ne!(saved, exported_other);
        pool.close();
    }

    #[tokio::test]
    async fn push_quorum_grant_rechecks_state_after_pacing_wait() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(11);
        let (_db, store_b, id_b) = make_node(12);
        let rv = [0x55; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        let g1 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [1; 16],
            now,
            now + 3600,
        );
        let g2 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Observer,
            [2; 16],
            now + 5,
            now + 7200,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_b,
            &m1,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap_err();
        drop(store_b);

        let pool = GroupPoolV2::open(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let (_init, resp) = make_raw_v2_pair(&id_b, &id_a, edge_key, &gid, now).await;
        let accepted = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(resp)),
            peer_id: id_b.device_id(),
            peer_static: *id_b.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            }]),
            peer_quorum_grant: Some(g1.clone()),
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: Some(V2PeerSecrets::new([0xC1; 32], [0xC2; 32])),
            matched: Some(Zeroizing::new(edge_key)),
            dialed_host: None,
        };
        let (link, kept) = pool
            .inner
            .install(
                accepted,
                id_b.device_id(),
                false,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                GroupSeqV2 {
                    group_id: gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                Some(g1),
            )
            .unwrap();
        assert!(kept);
        // Prime pacer so send_bundle_paced waits ~300ms before sending g2.
        {
            let mut pacer = link.bundle_tx.lock().await;
            pacer.record_sent(GroupBundleKind::QuorumGrant);
            drop(pacer);
        }
        // Promote id_b while send_bundle_paced is waiting (actually test via shorter hold:
        // revoke via store right after verifying wait started -> wait 10.1s is too slow, so set
        // a fresh last_grant_at manually via test helper).
        {
            let mut pacer = link.bundle_tx.lock().await;
            // Force a 250ms wait by backdating last_grant_at to (now - (11s - 0.25s)).
            let past = Instant::now() - Duration::from_millis(10_750);
            pacer.last_grant_at_for_test(past);
        }
        let m2 = build_m2(
            &m1,
            &id_a,
            &gh,
            rv,
            vec![
                member_of(
                    &id_a,
                    GroupMemberMode::Root,
                    &gid,
                    "direct:127.0.0.1:1".into(),
                ),
                member_of(
                    &id_b,
                    GroupMemberMode::Mesh,
                    &gid,
                    "direct:127.0.0.1:2".into(),
                ),
            ],
            now + 1,
        );
        let store_bg = store_a.clone();
        let id_a_bg = Arc::clone(&id_a);
        let m2_bg = m2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = group_v2_ingest_manifest(
                &store_bg,
                &m2_bg,
                &id_a_bg.device_id(),
                id_a_bg.static_key().public_bytes(),
                now + 1,
                None,
                None,
            );
        });
        let err = pool
            .push_quorum_grant(&id_b.device_id(), &g2)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Closed | RuntimeError::Core(CoreError::GroupModeDenied(_))
        ));
        pool.close();
    }

    #[tokio::test]
    async fn tie_break_keeps_lower_device_id_initiator_and_matching_secret() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(21);
        let (_db, _store_b, id_b) = make_node(22);
        let (low, high) = if id_a.device_id() < id_b.device_id() {
            (id_a.device_id(), id_b.device_id())
        } else {
            (id_b.device_id(), id_a.device_id())
        };
        let rv = [0x66; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                (&id_b, GroupMemberMode::Mesh, "direct:127.0.0.1:2".into()),
            ],
            rv,
            now,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        let pool = GroupPoolV2::open(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pair_sec = derive_pair_bootstrap(&rv, 1, &id_a.device_id(), &id_b.device_id());
        let sec_low = V2PeerSecrets::new([0x11; 32], [0x12; 32]);
        let sec_high = V2PeerSecrets::new([0x99; 32], [0x98; 32]);
        let (_i1, r1) = make_raw_v2_pair(&id_b, &id_a, *pair_sec, &gid, now).await;
        let (_i2, r2) = make_raw_v2_pair(&id_b, &id_a, *pair_sec, &gid, now).await;
        let seq = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        // First install higher initiator_id, then lower initiator_id replaces it.
        let (l_hi, kept_hi) = pool
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(r1)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: Some(sec_high.clone()),
                    matched: Some(pair_sec.clone()),
                    dialed_host: None,
                },
                high.clone(),
                false,
                V2AdmitKind::WireV2PairBootstrap {
                    peer_device_id: id_b.device_id(),
                    seq: 1,
                },
                seq.clone(),
                None,
            )
            .unwrap();
        assert!(kept_hi);
        let (l_lo, kept_lo) = pool
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(r2)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: Some(sec_low.clone()),
                    matched: Some(pair_sec.clone()),
                    dialed_host: None,
                },
                low.clone(),
                false,
                V2AdmitKind::WireV2PairBootstrap {
                    peer_device_id: id_b.device_id(),
                    seq: 1,
                },
                seq.clone(),
                None,
            )
            .unwrap();
        assert!(kept_lo);
        assert!(l_hi.is_closed());
        assert_eq!(l_lo.initiator_id, low);
        assert_eq!(
            store_a
                .load_group_book()
                .unwrap()
                .pairwise_secrets_v2(&gid, &id_b.device_id()),
            Some(&sec_low)
        );
        // Late higher initiator_id MUST lose to existing lower initiator_id without overwriting secret.
        let (_i3, r3) = make_raw_v2_pair(&id_b, &id_a, *pair_sec, &gid, now).await;
        let (kept_ref, kept3) = pool
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(r3)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: Some(sec_high),
                    matched: Some(pair_sec),
                    dialed_host: None,
                },
                high,
                false,
                V2AdmitKind::WireV2PairBootstrap {
                    peer_device_id: id_b.device_id(),
                    seq: 1,
                },
                seq,
                None,
            )
            .unwrap();
        assert!(!kept3);
        assert_eq!(kept_ref.id, l_lo.id);
        assert_eq!(
            store_a
                .load_group_book()
                .unwrap()
                .pairwise_secrets_v2(&gid, &id_b.device_id()),
            Some(&sec_low)
        );
        pool.close();
    }

    #[tokio::test]
    async fn dial_fallback_hits_roster_relay_hint_per_plan() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(31);
        let (_db, _store_b, id_b) = make_node(32);
        let dead_relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_relay.local_addr().unwrap();
        let dead_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = dead_relay.accept().await {
                drop(sock);
            }
        });
        let roster_relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = roster_relay.local_addr().unwrap();
        let hit_tx = Arc::new(Notify::new());
        let hit_rx = Arc::clone(&hit_tx);
        let srv = tokio::spawn(async move {
            if let Ok((_sock, _)) = roster_relay.accept().await {
                hit_tx.notify_one();
            }
        });
        let rv = [0x77; 32];
        let dead_url = format!("ws://{dead_addr}/v2/relay");
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                // Member endpoint accepts and drops immediately so plan (1) fails fast on all OSes
                // before dial falls back to Roster plan (3) carrying entry.relay_hints.
                (&id_b, GroupMemberMode::Mesh, dead_url),
            ],
            rv,
            now,
        );
        let roster_hint = format!("ws://{relay_addr}/v2/relay");
        store_a
            .update_roster(|r| {
                r.insert_pinned_host(
                    id_b.device_id(),
                    "peer".into(),
                    *id_b.static_key().public_bytes(),
                    Some(id_b.signing_key().public_key().clone()),
                    0,
                    vec![roster_hint],
                )?;
                r.upgrade_peer_to_v2(
                    &id_b.device_id(),
                    V2PeerSecrets::new([0xD1; 32], [0xD2; 32]),
                )?;
                Ok(())
            })
            .unwrap();
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        // Install stale pairwise secret so plan (1) tries dead ws://127.0.0.1:1/v2/relay
        // before dial falls back to Roster plan (3) carrying entry.relay_hints.
        store_a
            .update_group_book(|b| {
                b.set_pairwise_secrets_v2(
                    &gid,
                    &id_b.device_id(),
                    V2PeerSecrets::new([0x11; 32], [0x12; 32]),
                )
                .map_err(Into::into)
            })
            .unwrap();
        let pool = GroupPoolV2::open(
            store_a,
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())])
                .with_dial_budget(Duration::from_secs(5)),
            None,
        )
        .unwrap();
        let _ = pool.inner.dial(&id_b.device_id()).await;
        timeout(Duration::from_secs(5), hit_rx.notified())
            .await
            .expect("plan (3) OrdinaryRoster must dial entry.relay_hints");
        dead_srv.abort();
        srv.abort();
        pool.close();
    }

    #[tokio::test]
    async fn handle_grant_bundle_refreshes_before_routing_promoted_edge() {
        let now = now_secs();
        let (_da, _store_a, id_a) = make_node(41);
        let (_db, store_b, id_b) = make_node(42);
        let rv = [0x88; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        let g1 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [61; 16],
            now,
            now + 3600,
        );
        let g2 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Observer,
            [62; 16],
            now + 5,
            now + 7200,
        );
        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        let batch = tendril_core::group_v2::EpochBatch {
            v: 2,
            group_id: gid.clone(),
            epoch_manifests: Vec::new(),
            checkpoint_signing_pubs: None,
            tip: Some(m1.clone()),
            quorum_grant: Some(g1.clone()),
        };
        group_v2_ingest_epoch_batch(
            &store_b,
            1,
            &batch,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now,
            None,
            None,
            None,
        )
        .unwrap();
        group_v2_install_edge_secrets(
            &store_b,
            &gid,
            &id_a.device_id(),
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            V2EdgeSecrets::new(edge_key, 1),
            now,
        )
        .unwrap();
        let pool_b = GroupPoolV2::open(
            store_b.clone(),
            Arc::clone(&id_b),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let (init, _resp) = make_raw_v2_pair(&id_b, &id_a, edge_key, &gid, now).await;
        let accepted = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(init)),
            peer_id: id_a.device_id(),
            peer_static: *id_a.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            }]),
            peer_quorum_grant: Some(g1),
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: None,
            matched: Some(Zeroizing::new(edge_key)),
            dialed_host: None,
        };
        let (link, kept) = pool_b
            .inner
            .install(
                accepted,
                id_b.device_id(),
                true,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                GroupSeqV2 {
                    group_id: gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            )
            .unwrap();
        assert!(kept);
        // Promote id_b directly in store_b without starting book watcher.
        let m2 = build_m2(
            &m1,
            &id_a,
            &gh,
            rv,
            vec![
                member_of(
                    &id_a,
                    GroupMemberMode::Root,
                    &gid,
                    "direct:127.0.0.1:1".into(),
                ),
                member_of(
                    &id_b,
                    GroupMemberMode::Mesh,
                    &gid,
                    "direct:127.0.0.1:2".into(),
                ),
            ],
            now + 1,
        );
        group_v2_ingest_manifest(
            &store_b,
            &m2,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now + 1,
            None,
            None,
        )
        .unwrap();
        // Calling handle_grant_bundle directly must refresh m2 BEFORE routing 0x04.
        pool_b.inner.handle_grant_bundle(&link, &g2).await;
        let mut saw_manifest = false;
        let mut saw_audit = false;
        while let Next::Event(ev) = pool_b.inner.take_event() {
            match ev {
                GroupV2Event::ManifestUpdated {
                    root_epoch: 1,
                    seq: 2,
                } => saw_manifest = true,
                GroupV2Event::Audit(aev) if aev.cap == "group.quorum_grant" => {
                    assert!(
                        aev.reason.contains("inline member"),
                        "unexpected audit reason: {}",
                        aev.reason
                    );
                    saw_audit = true;
                }
                _ => {}
            }
        }
        assert!(
            saw_manifest,
            "handle_grant_bundle must refresh m2 before routing"
        );
        assert!(
            saw_audit,
            "promoted edge must emit group.quorum_grant denial audit"
        );
        assert_ne!(
            store_b
                .load_group_book()
                .unwrap()
                .local_grant_v2(&gid)
                .map(|g| g.nonce.as_str()),
            Some(g2.nonce.as_str())
        );
        pool_b.close();
    }

    #[tokio::test]
    async fn refresh_sweeps_expired_hub_slot_and_edge_local_grants_with_constant_stamps() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(51);
        let (_db, store_b, id_b) = make_node(52);
        let rv = [0x51; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        const GRANT_LIFETIME_SECS: u64 = 10;
        let expires_at = now + GRANT_LIFETIME_SECS;
        let g_short = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [51; 16],
            now,
            expires_at,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        let batch = tendril_core::group_v2::EpochBatch {
            v: 2,
            group_id: gid.clone(),
            epoch_manifests: Vec::new(),
            checkpoint_signing_pubs: None,
            tip: Some(m1.clone()),
            quorum_grant: Some(g_short.clone()),
        };
        group_v2_ingest_epoch_batch(
            &store_b,
            1,
            &batch,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now,
            None,
            None,
            None,
        )
        .unwrap();
        group_v2_install_edge_secrets(
            &store_b,
            &gid,
            &id_a.device_id(),
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            V2EdgeSecrets::new(edge_key, 1),
            now,
        )
        .unwrap();

        let pool_a = GroupPoolV2::open(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pool_b = GroupPoolV2::open(
            store_b.clone(),
            Arc::clone(&id_b),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();

        let (init, resp) = make_raw_v2_pair(&id_b, &id_a, edge_key, &gid, now).await;
        let seq1 = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let (link_a, kept_a) = pool_a
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(resp)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq1.clone()]),
                    peer_quorum_grant: Some(g_short.clone()),
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: None,
                    matched: Some(Zeroizing::new(edge_key)),
                    dialed_host: None,
                },
                id_b.device_id(),
                false,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                seq1.clone(),
                Some(g_short.clone()),
            )
            .unwrap();
        assert!(kept_a);

        let (link_b, kept_b) = pool_b
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(init)),
                    peer_id: id_a.device_id(),
                    peer_static: *id_a.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq1.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: None,
                    matched: Some(Zeroizing::new(edge_key)),
                    dialed_host: None,
                },
                id_b.device_id(),
                true,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                seq1,
                None,
            )
            .unwrap();
        assert!(kept_b);

        let (stamp_a, rstamp_a) = {
            let st = pool_a.inner.lock_state();
            (st.stamp.clone(), st.roster_stamp.clone())
        };
        let (stamp_b, rstamp_b) = {
            let st = pool_b.inner.lock_state();
            (st.stamp.clone(), st.roster_stamp.clone())
        };
        let deadline = Instant::now() + Duration::from_secs(GRANT_LIFETIME_SECS + 4);
        while current_unix_secs() < expires_at && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(current_unix_secs() >= expires_at);
        assert_eq!(store_a.groups_stamp().unwrap(), stamp_a);
        assert_eq!(store_a.roster_stamp().unwrap(), rstamp_a);
        assert_eq!(store_b.groups_stamp().unwrap(), stamp_b);
        assert_eq!(store_b.roster_stamp().unwrap(), rstamp_b);

        pool_a.inner.refresh_with_state(|_| Ok(())).unwrap();
        pool_b.inner.refresh_with_state(|_| Ok(())).unwrap();

        assert!(link_a.is_closed(), "expired hub slot grant must close");
        assert!(pool_a.connected_peers().is_empty());
        assert!(link_b.is_closed(), "expired edge local grant must close");
        assert!(pool_b.connected_peers().is_empty());
        pool_a.close();
        pool_b.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn install_and_install_inbound_observe_roster_revocation_under_lock() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(53);
        let (_db, _store_b, id_b) = make_node(54);
        let root_m = member_of(
            &id_a,
            GroupMemberMode::Root,
            "pending",
            "direct:127.0.0.1:1".into(),
        );
        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xCD; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: id_a.device_id(),
                signing_pub_hash: b64url_encode(&id_a.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&gh);
        let mut root_m = root_m;
        root_m.caps = vec![format!("group.recv:{gid}"), format!("group.send:{gid}")];
        let body = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "g-v1".into(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 0,
            min_wire_version: 1,
            ts: rfc3339(now),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: id_a.device_id(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                id_a.device_id(),
                id_a.signing_key().public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: None,
            edge_bootstrap_hash: None,
            members: vec![root_m],
            revoked_members: Vec::new(),
        };
        let share = sign_manifest_share_deterministic(&body, &id_a.device_id(), id_a.signing_key())
            .unwrap();
        let m1 = assemble_quorum_manifest(body, vec![share]).unwrap();
        let g1 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [53; 16],
            now,
            now + 3600,
        );
        let secret = [0x53; 32];
        store_a
            .update_roster(|r| {
                r.insert_pinned_host(
                    id_b.device_id(),
                    "b".into(),
                    *id_b.static_key().public_bytes(),
                    Some(id_b.signing_key().public_key().clone()),
                    0,
                    Vec::new(),
                )?;
                r.upgrade_peer_to_v2(&id_b.device_id(), V2PeerSecrets::new(secret, [0x22; 32]))?;
                Ok(())
            })
            .unwrap();
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        let pool_a = GroupPoolV2::open(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let seq1 = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let kind = V2AdmitKind::WireV2OrdinaryRoster {
            roster_key: id_b.device_id(),
            peer_device_id: id_b.device_id(),
        };

        // 1. Revocation racing between entering install() and acquiring InnerV2::state.
        let (_init1, resp1) = make_raw_v2_pair(&id_b, &id_a, secret, &gid, now).await;
        let accepted1 = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(resp1)),
            peer_id: id_b.device_id(),
            peer_static: *id_b.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![seq1.clone()]),
            peer_quorum_grant: Some(g1.clone()),
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: None,
            matched: Some(Zeroizing::new(secret)),
            dialed_host: None,
        };
        let pool_c = Arc::clone(&pool_a.inner);
        let peer_c = id_b.device_id();
        let kind_c = kind.clone();
        let seq_c = seq1.clone();
        let g_c = g1.clone();
        let handle = tokio::runtime::Handle::current();
        let guard = pool_a.inner.lock_state();
        let install_task = tokio::task::spawn_blocking(move || {
            let _entered = handle.enter();
            pool_c.install(accepted1, peer_c, false, kind_c, seq_c, Some(g_c))
        });
        std::thread::sleep(Duration::from_millis(30));
        store_a
            .update_roster(|r| {
                r.revoke_peer(&id_b.device_id())?;
                Ok(())
            })
            .unwrap();
        drop(guard);
        let err = install_task
            .await
            .unwrap()
            .err()
            .expect("revoked peer must fail");
        assert!(
            matches!(err, RuntimeError::Core(CoreError::GroupMemberRevoked(_))),
            "unexpected install error: {err}"
        );

        // 2. Re-activate in store, then race revocation into install_inbound() precheck.
        store_a
            .update_roster(|r| {
                *r = Roster::new();
                r.insert_pinned_host(
                    id_b.device_id(),
                    "b".into(),
                    *id_b.static_key().public_bytes(),
                    Some(id_b.signing_key().public_key().clone()),
                    0,
                    Vec::new(),
                )?;
                r.upgrade_peer_to_v2(&id_b.device_id(), V2PeerSecrets::new(secret, [0x22; 32]))?;
                Ok(())
            })
            .unwrap();
        pool_a.inner.refresh_with_state(|_| Ok(())).unwrap();
        let (_init2, resp2) = make_raw_v2_pair(&id_b, &id_a, secret, &gid, now).await;
        let accepted2 = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(resp2)),
            peer_id: id_b.device_id(),
            peer_static: *id_b.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![seq1.clone()]),
            peer_quorum_grant: Some(g1.clone()),
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: None,
            matched: Some(Zeroizing::new(secret)),
            dialed_host: None,
        };
        let pool_c2 = Arc::clone(&pool_a.inner);
        let guard2 = pool_a.inner.lock_state();
        let inbound_task = tokio::spawn(async move {
            pool_c2
                .install_inbound(accepted2, kind, seq1, Some(g1))
                .await
        });
        std::thread::sleep(Duration::from_millis(30));
        store_a
            .update_roster(|r| {
                r.revoke_peer(&id_b.device_id())?;
                Ok(())
            })
            .unwrap();
        drop(guard2);
        let err2 = inbound_task
            .await
            .unwrap()
            .err()
            .expect("revoked inbound peer must fail");
        assert!(
            matches!(err2, RuntimeError::Core(CoreError::GroupMemberRevoked(_))),
            "unexpected install_inbound error: {err2}"
        );
        pool_a.close();
    }

    #[tokio::test]
    async fn run_link_v2_closes_peer_on_incomplete_bundle_timeout() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(55);
        let (_db, _store_b, id_b) = make_node(56);
        let rv = [0x55; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                (&id_b, GroupMemberMode::Mesh, "direct:127.0.0.1:2".into()),
            ],
            rv,
            now,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        let pool_a = GroupPoolV2::open(
            store_a,
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pair_secret = derive_pair_bootstrap(&rv, 1, &id_a.device_id(), &id_b.device_id());
        let (mut init, resp) = make_raw_v2_pair(&id_b, &id_a, *pair_secret, &gid, now).await;
        let seq1 = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let (link, kept) = pool_a
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(resp)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq1.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: None,
                    matched: Some(pair_secret),
                    dialed_host: None,
                },
                id_b.device_id(),
                false,
                V2AdmitKind::WireV2PairBootstrap {
                    peer_device_id: id_b.device_id(),
                    seq: 1,
                },
                seq1,
                None,
            )
            .unwrap();
        assert!(kept);

        let chunks = tendril_core::group_v2::chunk_group_bundle(
            1,
            GroupBundleKind::ManifestV2,
            &vec![b'a'; 2500],
            Some(1500),
        )
        .unwrap();
        assert!(chunks.len() >= 2);
        let sent_at = Instant::now();
        init.send_raw_bundle_chunk_for_test(&chunks[0])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !link.is_closed(),
            "incomplete bundle must stay open before 10s timeout"
        );
        let deadline = sent_at + Duration::from_secs(14);
        while !link.is_closed() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            link.is_closed(),
            "run_link_v2 ticker must close idle peer on incomplete bundle timeout"
        );
        assert!(
            sent_at.elapsed() >= Duration::from_secs(9),
            "closed too early: {:?}",
            sent_at.elapsed()
        );
        let slot_deadline = Instant::now() + Duration::from_secs(1);
        while !pool_a.connected_peers().is_empty() && Instant::now() < slot_deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(pool_a.connected_peers().is_empty());
        pool_a.close();
    }

    #[tokio::test]
    async fn sync_local_grant_across_links_tracks_hash_and_skips_duplicate_resend() {
        let now = now_secs();
        let (_da, _store_a, id_a) = make_node(57);
        let (_db, store_b, id_b) = make_node(58);
        let rv = [0x57; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        let g1 = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [57; 16],
            now,
            now + 3600,
        );
        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        let batch = tendril_core::group_v2::EpochBatch {
            v: 2,
            group_id: gid.clone(),
            epoch_manifests: Vec::new(),
            checkpoint_signing_pubs: None,
            tip: Some(m1),
            quorum_grant: Some(g1.clone()),
        };
        group_v2_ingest_epoch_batch(
            &store_b,
            1,
            &batch,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now,
            None,
            None,
            None,
        )
        .unwrap();
        group_v2_install_edge_secrets(
            &store_b,
            &gid,
            &id_a.device_id(),
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            V2EdgeSecrets::new(edge_key, 1),
            now,
        )
        .unwrap();
        let pool_b = GroupPoolV2::open(
            store_b,
            Arc::clone(&id_b),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let (init, mut resp) = make_raw_v2_pair(&id_b, &id_a, edge_key, &gid, now).await;
        resp.set_group_session_binding(
            Some(gid.clone()),
            Some(GroupMemberMode::Root),
            Some(GroupMemberMode::Spoke),
        );
        let resp_io = resp.into_concurrent();
        let hub_roster = Mutex::new(link_roster(
            &id_b.device_id(),
            *id_b.static_key().public_bytes(),
            None,
            None,
        ));
        let seq1 = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let (link, kept) = pool_b
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(init)),
                    peer_id: id_a.device_id(),
                    peer_static: *id_a.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq1.clone()]),
                    peer_quorum_grant: None,
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: None,
                    matched: Some(Zeroizing::new(edge_key)),
                    dialed_host: Some((id_a.device_id(), id_a.signing_key().public_key().clone())),
                },
                id_b.device_id(),
                true,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                seq1,
                None,
            )
            .unwrap();
        assert!(kept);

        pool_b
            .inner
            .sync_local_grant_across_links(&g1, None, now)
            .await;
        {
            let meta = link.lock_meta();
            assert!(
                meta.session_grant.is_none(),
                "edge must not overload session_grant with local grant"
            );
            assert!(meta.forwarded_local_grant_hash.is_some());
        }
        let first = timeout(
            Duration::from_secs(2),
            resp_io.next_event_locked_now(&hub_roster),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(matches!(
            first,
            SessionEvent::GroupBundleReceived(b)
                if matches!(b.as_ref(), GroupBundleArtifact::QuorumGrant(_))
        ));

        pool_b
            .inner
            .refresh_with_state(|st| {
                let _ = pool_b.inner.sweep_locked(st);
                Ok(())
            })
            .unwrap();
        assert!(
            link.lock_meta().forwarded_local_grant_hash.is_some(),
            "sweep_locked must preserve forwarded_local_grant_hash"
        );
        // Bypass the 11s pacer so a regressed resend arrives promptly.
        link.bundle_tx
            .lock()
            .await
            .last_grant_at_for_test(Instant::now() - Duration::from_secs(12));
        pool_b
            .inner
            .sync_local_grant_across_links(&g1, None, now)
            .await;
        let second = timeout(
            Duration::from_millis(250),
            resp_io.next_event_locked_now(&hub_roster),
        )
        .await;
        assert!(
            second.is_err(),
            "identical local grant must not be re-sent on second sync"
        );
        pool_b.close();
    }

    #[tokio::test]
    async fn root_auto_dial_to_lagging_inline_spoke_pushes_manifest_and_edge_bootstrap() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(59);
        let (_db, store_b, id_b) = make_node(60);
        let mut listener_b = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let hint_b = format!("direct:{}", listener_b.local_addr());
        let rv1 = [0x59; 32];
        let rv2 = [0x60; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                (&id_b, GroupMemberMode::Spoke, hint_b.clone()),
            ],
            rv1,
            now,
        );
        let edge_key2 = *derive_edge_bootstrap(&rv2, &gh, &gid).unwrap();
        let m2_body = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "g".into(),
            seq: 2,
            root_epoch: 1,
            rv_seq: 2,
            min_wire_version: 2,
            ts: rfc3339(now + 1),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: m1.roots.clone(),
            genesis: None,
            prev_epoch_hash: None,
            root_signing_pubs: None,
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv2).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key2).unwrap()),
            members: m1.members.clone(),
            revoked_members: Vec::new(),
        };
        let m2_share =
            sign_manifest_share_deterministic(&m2_body, &id_a.device_id(), id_a.signing_key())
                .unwrap();
        let m2 = assemble_quorum_manifest(m2_body, vec![m2_share]).unwrap();

        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m2,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now + 1,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv2, 2),
            now + 1,
        )
        .unwrap();

        group_v2_register_pinned_genesis(&store_b, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_b,
            &m1,
            &id_b.device_id(),
            id_b.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        let pair_secret = [0x61; 32];
        store_a
            .update_group_book(|b| {
                b.set_pairwise_secrets_v2(
                    &gid,
                    &id_b.device_id(),
                    V2PeerSecrets::new(pair_secret, [0x71; 32]),
                )?;
                Ok(())
            })
            .unwrap();
        store_b
            .update_group_book(|b| {
                b.set_pairwise_secrets_v2(
                    &gid,
                    &id_a.device_id(),
                    V2PeerSecrets::new(pair_secret, [0x71; 32]),
                )?;
                Ok(())
            })
            .unwrap();

        let pool_a = GroupPoolV2::open(
            store_a,
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pool_b = GroupPoolV2::open(
            store_b.clone(),
            Arc::clone(&id_b),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pool_b_acc = pool_b.clone();
        let acc = tokio::spawn(async move {
            let stream = listener_b.accept().await.unwrap();
            pool_b_acc.accept(stream).await.unwrap();
        });

        let _ = pool_a
            .inner
            .dial(&id_b.device_id())
            .await
            .ok()
            .expect("root auto-dial to inline spoke must succeed");
        acc.await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let book = store_b.load_group_book().unwrap();
            let seq = book.manifest_v2(&gid).map(|m| m.seq);
            let rv_seq = book.edge_secrets_v2(&gid).map(V2EdgeSecrets::rv_seq);
            if seq == Some(2) && rv_seq == Some(2) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "lagging inline spoke did not receive m2 and rv_seq=2 0x0F (seq={seq:?}, rv_seq={rv_seq:?})"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        pool_a.close();
        pool_b.close();
    }

    #[tokio::test]
    async fn group_hub_sync_v2_reopens_closed_pool() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(61);
        let rv = [0x62; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        let hub = super::super::GroupHub::new(
            store_a,
            id_a,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        );
        let first = hub.sync_v2().unwrap();
        assert_eq!(first.len(), 1);
        first[0].close();
        assert!(first[0].is_closed());

        let reopened = hub.sync_v2().unwrap();
        assert_eq!(reopened.len(), 1);
        assert!(!reopened[0].is_closed());
        assert!(hub.pool_v2(&gid).is_some_and(|p| !p.is_closed()));
        reopened[0].close();
    }

    /// Accepts until a session is up. Not every connection to a loopback port is one.
    async fn accept_session(pool: GroupPoolV2, mut listener: DirectListener) {
        while pool.accept(listener.accept().await.unwrap()).await.is_err() {}
    }

    #[tokio::test]
    async fn dropping_group_pool_v2_tears_down_inner_with_live_stream_and_buffered_inbound() {
        use tokio::io::AsyncWriteExt;

        let now = now_secs();
        let (_da, store_a, id_a) = make_node(71);
        let (_db, store_b, id_b) = make_node(72);
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let mut foreign = tokio::net::TcpStream::connect(listener.local_addr())
            .await
            .unwrap();
        foreign.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let addr_b = format!("direct:{}", listener.local_addr());
        let rv = [0x73; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                (&id_b, GroupMemberMode::Mesh, addr_b),
            ],
            rv,
            now,
        );
        for (store, id) in [(&store_a, &id_a), (&store_b, &id_b)] {
            group_v2_register_pinned_genesis(store, gh, None).unwrap();
            group_v2_ingest_manifest(
                store,
                &m1,
                &id.device_id(),
                id.static_key().public_bytes(),
                now,
                None,
                None,
            )
            .unwrap();
            group_v2_install_secrets(
                store,
                &gid,
                &id_a.device_id(),
                &id.device_id(),
                id.static_key().public_bytes(),
                V2GroupSecrets::new(rv, 1),
                now,
            )
            .unwrap();
        }
        let pool_a = GroupPoolV2::open(
            store_a,
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let pool_b = GroupPoolV2::open(
            store_b,
            Arc::clone(&id_b),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let b_in = pool_b.inbound_streams(TendrilStreamConfig::new()).unwrap();
        let acc = tokio::spawn(accept_session(pool_b.clone(), listener));
        let mut stream_a = pool_a.open_stream(&id_b.device_id(), None).await.unwrap();
        acc.await.unwrap();
        assert!(!b_in.is_empty(), "inbound stream must be buffered in rx");

        async fn wait_strong_count_zero(weak: &Weak<InnerV2>, msg: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while weak.strong_count() > 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(weak.strong_count(), 0, "{msg}");
        }

        let weak_a = Arc::downgrade(&pool_a.inner);
        let weak_b = Arc::downgrade(&pool_b.inner);
        drop(pool_a);
        wait_strong_count_zero(
            &weak_a,
            "InnerV2 leaked while outbound TendrilStream remained alive",
        )
        .await;
        let err = stream_a.write_all(b"after-drop").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);

        drop(pool_b);
        wait_strong_count_zero(
            &weak_b,
            "InnerV2 leaked via buffered inbound TendrilStream cycle",
        )
        .await;
        drop(stream_a);
        drop(b_in);
    }

    /// The watcher of the stored state ends with its runtime. The next call starts one on its own.
    #[test]
    fn one_book_watcher_runs_at_a_time_and_none_after_close() {
        let first = tokio::runtime::Runtime::new().unwrap();
        let at = first.block_on(EdgeLink::new((110, 111, 112), 1));
        let running = || {
            let tasks = at.pool.inner.tasks.lock().unwrap();
            tasks.iter().filter(|task| !task.is_finished()).count()
        };
        assert!(running() > 0);
        drop(first);
        assert_eq!(running(), 0);

        let second = tokio::runtime::Runtime::new().unwrap();
        std::thread::scope(|threads| {
            for _ in 0..8 {
                threads.spawn(|| {
                    let _guard = second.enter();
                    at.pool.ensure_book_watcher();
                });
            }
        });
        assert_eq!(running(), 1);
        at.pool.close();
        let _guard = second.enter();
        at.pool.ensure_book_watcher();
        assert_eq!(running(), 0);
    }

    #[test]
    fn verified_member_pins_closed_and_publish_blocked_after_close() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(73);
        let rv = [0x74; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        let pool = GroupPoolV2::open(
            store_a,
            id_a,
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        assert!(!pool.verified_member_pins().unwrap().is_empty());
        let mut sub = pool.subscribe_member_pins();
        assert!(!sub.borrow_and_update().is_empty());

        pool.close();
        assert!(matches!(
            pool.verified_member_pins(),
            Err(RuntimeError::Closed)
        ));
        assert!(sub.borrow_and_update().is_empty());

        let st = pool.inner.lock_state();
        pool.inner.publish_pins_locked(&st, now);
        drop(st);
        assert!(
            !sub.has_changed().unwrap(),
            "in-flight publish must not notify closed pins_tx"
        );
        assert!(sub.borrow().is_empty());
    }

    /// Two pools with one link, and the stream that the first pool opened on it.
    struct StreamPair {
        _dirs: (tempfile::TempDir, tempfile::TempDir),
        pool_a: GroupPoolV2,
        pool_b: GroupPoolV2,
        peer: String,
        stream: TendrilStream,
    }

    struct Mesh {
        dirs: (tempfile::TempDir, tempfile::TempDir),
        pool_a: GroupPoolV2,
        pool_b: GroupPoolV2,
        /// The state and the identity of `pool_a`.
        a: (StateStore, Arc<EndpointIdentity>),
        b: String,
        listener: DirectListener,
    }

    async fn open_mesh() -> Mesh {
        let now = now_secs();
        let (dir_a, store_a, id_a) = make_node(75);
        let (dir_b, store_b, id_b) = make_node(76);
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr_b = format!("direct:{}", listener.local_addr());
        let rv = [0x75; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[
                (&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into()),
                (&id_b, GroupMemberMode::Mesh, addr_b),
            ],
            rv,
            now,
        );
        for (store, id) in [(&store_a, &id_a), (&store_b, &id_b)] {
            group_v2_register_pinned_genesis(store, gh, None).unwrap();
            group_v2_ingest_manifest(
                store,
                &m1,
                &id.device_id(),
                id.static_key().public_bytes(),
                now,
                None,
                None,
            )
            .unwrap();
            group_v2_install_secrets(
                store,
                &gid,
                &id_a.device_id(),
                &id.device_id(),
                id.static_key().public_bytes(),
                V2GroupSecrets::new(rv, 1),
                now,
            )
            .unwrap();
        }
        Mesh {
            dirs: (dir_a, dir_b),
            pool_a: open_mesh_pool(&store_a, &id_a, &gid),
            pool_b: open_mesh_pool(&store_b, &id_b, &gid),
            a: (store_a, id_a),
            b: id_b.device_id(),
            listener,
        }
    }

    fn open_mesh_pool(store: &StateStore, id: &Arc<EndpointIdentity>, gid: &str) -> GroupPoolV2 {
        let cfg = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        GroupPoolV2::open(store.clone(), Arc::clone(id), gid, cfg, None).unwrap()
    }

    async fn open_stream_pair() -> StreamPair {
        let mesh = open_mesh().await;
        let acc = tokio::spawn(accept_session(mesh.pool_b.clone(), mesh.listener));
        let cfg =
            TendrilStreamConfig::new().with_max_read_queue_bytes(tendril_core::MAX_APP_DATA_LEN);
        let stream = mesh
            .pool_a
            .open_stream_with_config(&mesh.b, cfg)
            .await
            .unwrap();
        acc.await.unwrap();
        StreamPair {
            _dirs: mesh.dirs,
            pool_a: mesh.pool_a,
            pool_b: mesh.pool_b,
            peer: mesh.b,
            stream,
        }
    }

    /// `pool_b` has the first messages of `pool_a`, and its session holds more, not opened yet, with
    /// other frames between them.
    struct Waiting {
        _dirs: (tempfile::TempDir, tempfile::TempDir),
        sender: GroupPoolV2,
        host: GroupPoolV2,
        a: (StateStore, Arc<EndpointIdentity>),
        old: Arc<LinkV2>,
        read_on: tokio::sync::oneshot::Sender<()>,
    }

    const SENT: usize = 8;

    async fn messages_wait_in_the_session() -> Waiting {
        let mesh = open_mesh().await;
        let (sender, host) = (mesh.pool_a, mesh.pool_b);
        host.serve(Box::new(mesh.listener)).unwrap();
        let arm = || {
            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (release, release_rx) = tokio::sync::oneshot::channel();
            *host.inner.before_read.lock().unwrap() = Some((reached_tx, release_rx));
            (reached, release)
        };
        let send = async |n: usize| {
            let report = sender.broadcast(None, n.to_string().as_bytes()).await;
            assert_eq!(report.unwrap().delivered.len(), 1);
        };
        let next_is_data = async || {
            while !host.inner.events.data_is_next() {
                if host.poll_event(Duration::ZERO).await.is_none() {
                    return false;
                }
            }
            true
        };
        let (mut reached, mut release) = arm();
        send(0).await;
        reached.await.unwrap();
        // The reader stands still behind the first message, and then one read takes all that has
        // come.
        for later in [false, true] {
            if later {
                assert!(host.poll_event(Duration::ZERO).await.is_some());
                for n in 1..=SENT {
                    send(n).await;
                    if n == SENT / 2 {
                        let link = sender.inner.lock_state().slots.values().next().cloned();
                        let LinkV2Io::V2(session) = &link.unwrap().io else {
                            panic!("the group needs wire v2");
                        };
                        session.send_rekey().await.unwrap();
                        session.send_ping(7).await.unwrap();
                    }
                }
                // Let the full loopback batch reach the receiver socket before its single read.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            while !next_is_data().await {
                let read_on = release;
                (reached, release) = arm();
                read_on.send(()).unwrap();
                reached.await.unwrap();
            }
        }
        let old = host.inner.lock_state().slots.values().next().cloned();
        let old = old.unwrap();
        Waiting {
            _dirs: mesh.dirs,
            sender,
            host,
            a: mesh.a,
            old,
            read_on: release,
        }
    }

    /// The numbers of the messages that come out, and how many the audit events count.
    async fn drain(pool: &GroupPoolV2) -> (Vec<String>, usize) {
        let (mut texts, mut lost) = (Vec::new(), 0);
        while let Some(event) = pool.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    texts.push(String::from_utf8(payload).unwrap());
                }
                GroupV2Event::Audit(audit) => {
                    if let Some((n, _)) = audit.reason.split_once(" waiting messages dropped") {
                        lost += n.parse::<usize>().unwrap();
                    }
                }
                _ => {}
            }
        }
        (texts, lost)
    }

    fn all_sent() -> Vec<String> {
        (1..=SENT).map(|n| n.to_string()).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn messages_of_a_replaced_link_come_out_before_those_of_the_new_one() {
        let w = messages_wait_in_the_session().await;
        let again = open_mesh_pool(&w.a.0, &w.a.1, w.sender.group_id());
        let report = again.broadcast(None, b"again").await.unwrap();
        assert_eq!(report.delivered.len(), 1);
        tokio::time::timeout(Duration::from_secs(5), w.old.cancelled())
            .await
            .unwrap();
        // The new link has a reader too, which may not overtake the old one.
        tokio::time::sleep(Duration::from_millis(200)).await;
        w.read_on.send(()).unwrap();
        let mut expected = all_sent();
        expected.push("again".to_owned());
        assert_eq!(drain(&w.host).await, (expected, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_a_pool_counts_the_messages_that_its_sessions_hold() {
        let w = messages_wait_in_the_session().await;
        assert!(w.host.inner.events.data_is_next(), "here must be > 0");
        let warnings = crate::test_log::Warnings::default();
        tracing::subscriber::with_default(warnings.clone(), || {
            w.host.close();
            w.host.close();
        });
        let lines = warnings.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!("lost={SENT} ")), "{lines:?}");
        assert_eq!(drain(&w.host).await, (Vec::new(), SENT));
    }

    #[tokio::test]
    async fn tendril_stream_read_budget_charges_chunk_overhead_and_releases_on_read() {
        use super::super::v2_stream::STREAM_READ_CHUNK_OVERHEAD;
        use tokio::io::AsyncReadExt;

        let StreamPair {
            _dirs,
            pool_a,
            pool_b,
            peer,
            mut stream,
        } = open_stream_pair().await;

        let cap = stream.max_read_queue_bytes();
        let link = pool_a.inner.healthy_link(&peer).unwrap();
        let attach = link.stream_attach().unwrap();
        let chunk = |bytes: Vec<u8>| StreamChunk {
            bytes,
            source: pool_a.inner.source_locked(&link),
        };
        let unit = u32::try_from(stream_read_chunk_cost(1)).unwrap();
        assert_eq!(unit as usize, STREAM_READ_CHUNK_OVERHEAD);

        let mut chunks = 0usize;
        while let Ok(permit) = attach.budget.try_acquire_many(unit) {
            permit.forget();
            attach.tx.send(chunk(vec![b'q'])).unwrap();
            chunks += 1;
        }
        assert_eq!(chunks, cap / STREAM_READ_CHUNK_OVERHEAD);
        assert!(attach.budget.available_permits() < STREAM_READ_CHUNK_OVERHEAD);

        let mut drained = vec![0u8; chunks];
        stream.read_exact(&mut drained).await.unwrap();
        assert_eq!(attach.budget.available_permits(), cap);

        // Partial read releases only bytes read; chunk overhead releases when the chunk ends.
        let small_cost = u32::try_from(stream_read_chunk_cost(10)).unwrap();
        assert_eq!(small_cost as usize, STREAM_READ_CHUNK_OVERHEAD);
        attach.budget.try_acquire_many(small_cost).unwrap().forget();
        attach.tx.send(chunk(vec![0xAB; 10])).unwrap();
        assert_eq!(
            attach.budget.available_permits(),
            cap - STREAM_READ_CHUNK_OVERHEAD
        );

        let mut first = [0u8; 4];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(
            attach.budget.available_permits(),
            cap - STREAM_READ_CHUNK_OVERHEAD + 4
        );
        let mut rest = [0u8; 6];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(attach.budget.available_permits(), cap);

        pool_a.close();
        pool_b.close();
    }

    /// A routed mesh member with a link to a device that holds the group through a grant.
    struct EdgeLink {
        _dir: tempfile::TempDir,
        store: StateStore,
        pool: GroupPoolV2,
        link: Arc<LinkV2>,
        root: Arc<EndpointIdentity>,
        edge: Arc<EndpointIdentity>,
        edge_key: [u8; 32],
        since: u64,
        /// Without `group.send`, and `later` seconds newer than the grant of the link.
        narrower: QuorumGrant,
        _far: V2SessionDriver,
    }

    impl EdgeLink {
        async fn new(seeds: (u8, u8, u8), later: u64) -> Self {
            let now = now_secs();
            let (_, _, root) = make_node(seeds.0);
            let (dir, store, hub) = make_node(seeds.1);
            let (_, _, edge) = make_node(seeds.2);
            let rv = [seeds.0; 32];
            let ep = |port: u16| format!("direct:127.0.0.1:{port}");
            let list = [
                (&*root, GroupMemberMode::Root, ep(1)),
                (&*hub, GroupMemberMode::Mesh, ep(2)),
            ];
            let (gh, gid, m1) = build_m1(&root, &list, rv, now);
            let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
            let (id, key) = (hub.device_id(), *hub.static_key().public_bytes());
            group_v2_register_pinned_genesis(&store, gh, None).unwrap();
            group_v2_ingest_manifest(&store, &m1, &id, &key, now, None, None).unwrap();
            let secrets = V2GroupSecrets::new(rv, 1);
            group_v2_install_secrets(&store, &gid, &root.device_id(), &id, &key, secrets, now)
                .unwrap();
            let spoke = GroupMemberMode::Spoke;
            let wide = build_grant(&m1, &root, &edge, spoke, [1; 16], now, now + 3600);
            let mut body =
                build_grant(&m1, &root, &edge, spoke, [2; 16], now + later, now + 3600).unsigned();
            body.caps.retain(|cap| cap.starts_with("group.recv"));
            let share =
                sign_quorum_grant_deterministic(&body, &root.device_id(), root.signing_key())
                    .unwrap();
            let narrower = assemble_quorum_grant(body, vec![share]).unwrap();
            let mut cfg = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
            cfg.mesh_routes_edges = true;
            let pool = GroupPoolV2::open(store.clone(), Arc::clone(&hub), &gid, cfg, None).unwrap();
            let (far, near) = make_raw_v2_pair(&edge, &hub, edge_key, &gid, now).await;
            let accepted = AcceptedV2 {
                io: AcceptedV2Io::V2(Box::new(near)),
                peer_id: edge.device_id(),
                peer_static: *edge.static_key().public_bytes(),
                peer_group_v2: Some(true),
                peer_groups_v2: Some(vec![Self::version(&pool)]),
                peer_quorum_grant: Some(wide.clone()),
                peer_v1_groups_present: false,
                has_v1_grant: false,
                exported: Some(V2PeerSecrets::new([0xC1; 32], [0xC2; 32])),
                matched: Some(Zeroizing::new(edge_key)),
                dialed_host: None,
            };
            let kind = V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 };
            let version = Self::version(&pool);
            let (link, _) = pool
                .inner
                .install(accepted, edge.device_id(), false, kind, version, Some(wide))
                .unwrap();
            Self {
                _dir: dir,
                store,
                pool,
                link,
                root,
                edge,
                edge_key,
                since: now,
                narrower,
                _far: far,
            }
        }

        fn version(pool: &GroupPoolV2) -> GroupSeqV2 {
            GroupSeqV2 {
                group_id: pool.group_id().to_owned(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            }
        }

        fn receive(&self, payload: &[u8]) {
            let inner = &self.pool.inner;
            let st = inner.lock_state();
            let store = inner.changes.store();
            inner.queue_message_locked(&st, store, &self.link, payload.to_vec());
        }

        /// A grant of the device that is `later` seconds newer than the first one of the link.
        fn grant(&self, nonce: u8, later: u64, may_send: bool) -> QuorumGrant {
            let mut body = self.narrower.unsigned();
            let from = self.since + later;
            body.nonce = b64url_encode(&[nonce; 16]);
            body.not_before = rfc3339(from);
            if may_send {
                body.caps.push(format!("group.send:{}", body.group_id));
            }
            let root = &self.root;
            let share =
                sign_quorum_grant_deterministic(&body, &root.device_id(), root.signing_key())
                    .unwrap();
            assemble_quorum_grant(body, vec![share]).unwrap()
        }

        fn verified(&self, grant: &QuorumGrant) -> VerifiedQuorumGrant {
            let st = self.pool.inner.lock_state();
            let gid = self.pool.group_id();
            verify_quorum_grant(
                grant,
                st.book.manifest_v2(gid).unwrap(),
                st.book.pinned_root_pubs_v2(gid).unwrap(),
                None,
                QuorumGrantVerifierRole::Hub {
                    authenticated_remote_device_id: &self.link.peer_id,
                    authenticated_remote_static_pub: &self.link.peer_static,
                },
                now_secs(),
            )
            .unwrap()
        }

        fn attach_stream(&self) -> TendrilStream {
            let inner = &self.pool.inner;
            let cap = |name: &str| format!("{name}:{}", inner.group_id);
            let cfg = TendrilStreamConfig::new();
            inner
                .attach_stream(&self.link, &cfg, cap("group.send"), cap("group.recv"))
                .unwrap()
        }

        /// A chunk that is refused by what is stored while the device may know more.
        fn hold_back(&self, chunk: &[u8]) {
            let inner = &self.pool.inner;
            self.link.note_claimed_version(1, 2);
            let attach = self.link.stream_attach().unwrap();
            let st = inner.lock_state();
            let verdict = inner.judge_chunk_locked(&st, &self.link, &attach, chunk.to_vec());
            assert!(matches!(verdict, DataVerdict::Done));
            assert!(self.link.lacks_data());
        }

        fn stop_routing(&self, stop: bool) {
            self.pool.inner.lock_state().mesh_routes_edges = !stop;
        }

        /// The device asks for another link with the narrower grant and is refused, as the pool
        /// routes no edges at that moment.
        fn refuse_another_link(&self) {
            self.stop_routing(true);
            let inner = &self.pool.inner;
            let refused = inner.verify_admission_locked(
                &inner.lock_state(),
                &self.edge.device_id(),
                self.edge.static_key().public_bytes(),
                2,
                false,
                &V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                Some(&self.edge_key),
                &Self::version(&self.pool),
                Some(&self.narrower),
                now_secs(),
            );
            assert!(refused.is_err());
            self.stop_routing(false);
        }

        async fn texts(&self) -> Vec<Vec<u8>> {
            let mut texts = Vec::new();
            while let Some(event) = self.pool.poll_event(Duration::from_millis(100)).await {
                if let GroupV2Event::AppData { payload, .. } = event {
                    texts.push(payload);
                }
            }
            texts
        }
    }

    #[tokio::test]
    async fn waiting_messages_fall_with_a_narrower_grant_that_ends_the_link() {
        let at = EdgeLink::new((81, 82, 83), 1).await;
        at.receive(b"1");
        at.stop_routing(true);
        let narrower = at.narrower.clone();
        at.pool.inner.handle_grant_bundle(&at.link, &narrower).await;
        assert!(at.link.is_closed());
        assert_eq!(at.texts().await, Vec::<Vec<u8>>::new());
        at.pool.close();
    }

    #[tokio::test]
    async fn messages_that_a_session_holds_fall_with_a_narrower_grant_too() {
        for narrowed in [false, true] {
            let edge = EdgeLink::new((131, 132, 133), 1).await;
            let held = [b"held".to_vec()];
            edge.link.io.add_waiting_data(held.clone().into_iter());
            if narrowed {
                edge.refuse_another_link();
            }
            edge.link.shutdown();
            let expected = if narrowed { &[][..] } else { &held[..] };
            assert_eq!(edge.texts().await, expected);
        }
    }

    #[tokio::test]
    async fn waiting_messages_fall_with_a_narrower_grant_on_a_refused_link() {
        for later in [1, 0] {
            let at = EdgeLink::new((84, 85, 86), later).await;
            at.receive(b"1");
            at.refuse_another_link();
            at.receive(b"2");
            assert_eq!(
                at.texts().await,
                [b"2"],
                "{later}: new data under the grant of the link"
            );
            at.pool.close();
        }
    }

    #[tokio::test]
    async fn a_stream_ends_with_a_narrower_grant_on_a_refused_link() {
        use tokio::io::AsyncReadExt;

        let at = EdgeLink::new((87, 88, 89), 1).await;
        let inner = &at.pool.inner;
        let cap = |name: &str| format!("{name}:{}", inner.group_id);
        let cfg = TendrilStreamConfig::new();
        let mut stream = inner
            .attach_stream(&at.link, &cfg, cap("group.send"), cap("group.recv"))
            .unwrap();
        let attach = at.link.stream_attach().unwrap();
        let receive = |byte: u8| {
            let st = inner.lock_state();
            let verdict = inner.judge_chunk_locked(&st, &at.link, &attach, vec![byte; 10]);
            let DataVerdict::Deliver(chunk) = verdict else {
                panic!("the grant of the link allows it");
            };
            attach.tx.send(chunk).unwrap();
        };
        receive(1);
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        at.refuse_another_link();
        receive(2);
        receive(3);
        let read = stream.read(&mut buf).await;
        assert!(read.is_err(), "{read:?} bytes came out");
        at.pool.close();
    }

    /// The grant of the link does not allow the chunk when it comes in, and a newer one on another
    /// link takes `group.send` away as well. What allows new data on the link then gives the chunk
    /// nothing back.
    #[tokio::test]
    async fn a_held_chunk_falls_with_a_narrower_grant_on_a_refused_link() {
        use tokio::io::AsyncReadExt;

        let at = EdgeLink::new((93, 94, 95), 2).await;
        let mut stream = at.attach_stream();
        at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
        at.pool.inner.changes.note_view();
        at.hold_back(&[1; 10]);
        at.refuse_another_link();
        let again = at.grant(4, 1, true);
        at.pool.inner.handle_grant_bundle(&at.link, &again).await;
        at.pool.inner.settle_held(&at.link);
        assert!(!at.link.lacks_data(), "the chunk is still held");
        let mut buf = [0u8; 4];
        let read = stream.read(&mut buf).await;
        assert!(read.is_err(), "{read:?} bytes came out");
        at.pool.close();
    }

    /// The newer grant that a held chunk waited for lets it out.
    #[tokio::test]
    async fn a_held_chunk_comes_out_with_a_newer_grant_that_may_send() {
        use tokio::io::AsyncReadExt;

        let at = EdgeLink::new((96, 97, 98), 1).await;
        let mut stream = at.attach_stream();
        at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
        at.pool.inner.changes.note_view();
        at.hold_back(&[1; 10]);
        let next = at.grant(4, 1, true);
        at.pool.inner.handle_grant_bundle(&at.link, &next).await;
        at.pool.inner.settle_held(&at.link);
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [1; 10]);
        at.pool.close();
    }

    /// Six bytes of a chunk are unread and ten more are held back when the stream is refused or its
    /// pool is closed.
    #[tokio::test]
    async fn the_number_of_lost_stream_bytes_has_the_held_ones_in_it() {
        use tokio::io::AsyncReadExt;

        for closed in [false, true] {
            let at = EdgeLink::new((107, 108, 109), 1).await;
            let inner = &at.pool.inner;
            let mut stream = at.attach_stream();
            let attach = at.link.stream_attach().unwrap();
            let source = inner.source_locked(&at.link);
            let chunk = StreamChunk {
                bytes: vec![1; 10],
                source,
            };
            attach.tx.send(chunk).unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
            at.hold_back(&[2; 10]);
            if closed {
                at.pool.close();
            } else {
                at.refuse_another_link();
            }
            let read = stream.read(&mut buf).await;
            assert_eq!(
                read.unwrap_err().kind(),
                std::io::ErrorKind::ConnectionReset
            );
            let mut lost = Vec::new();
            while let Some(event) = at.pool.poll_event(Duration::from_millis(100)).await {
                if let GroupV2Event::Audit(audit) = event
                    && audit.reason.contains("waiting bytes dropped")
                {
                    lost.push(audit.reason);
                }
            }
            assert_eq!(lost.len(), 1, "{lost:?}");
            assert!(lost[0].starts_with("16 "), "{lost:?}");
            at.pool.close();
        }
    }

    #[tokio::test]
    async fn an_unreadable_roster_is_logged_once_however_often_the_pool_is_polled() {
        let at = EdgeLink::new((104, 105, 106), 1).await;
        at.receive(b"1");
        let path = at._dir.path().join("roster.json");
        let good = std::fs::read(&path).ok();
        let warnings = crate::test_log::Warnings::default();
        let _guard = tracing::subscriber::set_default(warnings.clone());
        std::fs::write(&path, b"unreadable").unwrap();
        at.pool.inner.changes.note_view();
        for _ in 0..3 {
            assert_eq!(at.texts().await, Vec::<Vec<u8>>::new());
        }
        let lines = warnings.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("group data waits"), "{lines:?}");
        match good {
            Some(good) => std::fs::write(&path, good).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        assert_eq!(at.texts().await, [b"1"]);
        assert_eq!(warnings.lines().len(), 1);
        at.pool.close();
    }

    /// While a pushed grant waits for its turn, the device brings a newer one that takes
    /// `group.send` away. That one stays.
    #[tokio::test]
    async fn a_pushed_grant_does_not_replace_a_newer_one_that_came_in_meanwhile() {
        let at = EdgeLink::new((101, 102, 103), 2).await;
        let held = Instant::now() - Duration::from_millis(10_000);
        at.link.bundle_tx.lock().await.last_grant_at_for_test(held);
        let pushed = at.grant(4, 1, true);
        let push = {
            let (pool, edge) = (at.pool.clone(), at.edge.device_id());
            tokio::spawn(async move { pool.push_quorum_grant(&edge, &pushed).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!push.is_finished());
        let inner = &at.pool.inner;
        inner.handle_grant_bundle(&at.link, &at.narrower).await;
        let nonce = |link: &LinkV2| {
            let meta = link.lock_meta();
            meta.session_grant.as_ref().unwrap().grant().nonce.clone()
        };
        assert_eq!(nonce(&at.link), at.narrower.nonce);
        let pushed = push.await.unwrap();
        assert_eq!(nonce(&at.link), at.narrower.nonce);
        assert!(matches!(
            pushed,
            Err(RuntimeError::Core(CoreError::GroupSeqRollback { .. }))
        ));
        assert!(!at.link.is_closed());
        at.receive(b"1");
        assert_eq!(at.texts().await, Vec::<Vec<u8>>::new());
        at.pool.close();
    }

    #[tokio::test]
    async fn a_revoke_between_look_and_pop_drops_the_waiting_message() {
        let at = EdgeLink::new((116, 117, 118), 1).await;
        at.receive(b"hello");
        at.pool.inner.changes.note_view();
        let store = at.store.clone();
        let edge_id = at.edge.device_id();
        let edge_static = *at.edge.static_key().public_bytes();
        let edge_sig = at.edge.signing_key().public_key().clone();
        *at.pool.inner.before_pop.lock().unwrap() = Some(Box::new(move || {
            store
                .update_roster(|r| {
                    r.insert_pinned_host(
                        edge_id.clone(),
                        "edge".into(),
                        edge_static,
                        Some(edge_sig),
                        0,
                        vec![],
                    )?;
                    r.revoke_peer(&edge_id)?;
                    Ok(())
                })
                .unwrap();
        }));
        let mut got = Vec::new();
        let mut dropped = Vec::new();
        while let Some(event) = at.pool.poll_event(Duration::from_millis(200)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => got.push(payload),
                GroupV2Event::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                    dropped.push(audit.reason);
                }
                _ => {}
            }
        }
        assert!(at.pool.inner.before_pop.lock().unwrap().is_none());
        assert!(got.is_empty(), "{got:?}");
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(
            dropped[0].starts_with("1 waiting messages dropped"),
            "{dropped:?}"
        );
        at.pool.close();
    }

    #[tokio::test]
    async fn a_revoke_during_inline_migration_ends_the_stream_read() {
        use tokio::io::AsyncReadExt;

        let at = EdgeLink::new((119, 120, 121), 1).await;
        let inner = &at.pool.inner;
        let mut stream = at.attach_stream();
        let attach = at.link.stream_attach().unwrap();
        let source = inner.source_locked(&at.link);
        attach
            .tx
            .send(StreamChunk {
                bytes: vec![1; 10],
                source,
            })
            .unwrap();
        let m2 = {
            let st = inner.lock_state();
            let gid = inner.group_id.clone();
            let mut body = st.book.manifest_v2(&gid).unwrap().unsigned();
            body.seq = 2;
            body.ts = rfc3339(at.since + 1);
            body.genesis = None;
            body.prev_epoch_hash = None;
            body.root_signing_pubs = None;
            body.recovery_commitment = None;
            body.recovery = None;
            body.members.push(GroupMemberV2::new(
                at.edge.static_key().public_bytes(),
                "edge",
                GroupMemberMode::Mesh,
                at.edge.signing_key().public_key(),
                vec!["direct:127.0.0.1:3".into()],
                vec![format!("group.send:{gid}"), format!("group.recv:{gid}")],
            ));
            let share = sign_manifest_share_deterministic(
                &body,
                &at.root.device_id(),
                at.root.signing_key(),
            )
            .unwrap();
            assemble_quorum_manifest(body, vec![share]).unwrap()
        };
        group_v2_ingest_manifest(
            &at.store,
            &m2,
            &inner.local_id,
            &inner.local_static,
            at.since + 1,
            None,
            None,
        )
        .unwrap();
        let store = at.store.clone();
        let edge_id = at.edge.device_id();
        let edge_static = *at.edge.static_key().public_bytes();
        let edge_sig = at.edge.signing_key().public_key().clone();
        *inner.before_persist_migrated.lock().unwrap() = Some(Box::new(move || {
            store
                .update_roster(|r| {
                    r.insert_pinned_host(
                        edge_id.clone(),
                        "edge".into(),
                        edge_static,
                        Some(edge_sig),
                        0,
                        vec![],
                    )?;
                    r.revoke_peer(&edge_id)?;
                    Ok(())
                })
                .unwrap();
        }));
        let mut buf = [0u8; 10];
        let read = stream.read(&mut buf).await;
        assert!(inner.before_persist_migrated.lock().unwrap().is_none());
        assert_eq!(
            read.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        at.pool.close();
    }

    #[tokio::test]
    async fn dropped_held_stream_bytes_are_counted_also_beyond_the_budget() {
        let audit_dropped = async |pool: &GroupPoolV2| {
            let mut lost = Vec::new();
            while let Some(event) = pool.poll_event(Duration::from_millis(100)).await {
                if let GroupV2Event::Audit(audit) = event
                    && audit.reason.contains("waiting bytes dropped")
                {
                    lost.push(audit.reason);
                }
            }
            lost
        };

        // 1. In-budget hold ended by settle_held_locked.
        let at = EdgeLink::new((122, 123, 124), 1).await;
        let _stream = at.attach_stream();
        at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
        at.hold_back(&[1; 10]);
        at.hold_back(&[2; 15]);
        at.link.lock_hold().held.as_mut().unwrap().since =
            Instant::now() - STREAM_HOLD - Duration::from_secs(1);
        at.pool.inner.settle_held(&at.link);
        let lost = audit_dropped(&at.pool).await;
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(
            lost[0].starts_with("25 waiting bytes dropped: "),
            "{lost:?}"
        );
        at.pool.close();

        // 2. Budget-outgrown hold ended by settle_held_locked.
        let at = EdgeLink::new((125, 126, 127), 1).await;
        let inner = &at.pool.inner;
        let cap = |name: &str| format!("{name}:{}", inner.group_id);
        let cfg = TendrilStreamConfig::new().with_max_read_queue_bytes(1);
        let _stream = inner
            .attach_stream(&at.link, &cfg, cap("group.send"), cap("group.recv"))
            .unwrap();
        at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
        at.hold_back(&[1; 40_000]);
        at.hold_back(&[2; 40_000]);
        assert!(at.link.lock_hold().held.as_ref().unwrap().lost);
        at.link.lock_hold().held.as_mut().unwrap().since =
            Instant::now() - STREAM_HOLD - Duration::from_secs(1);
        inner.settle_held(&at.link);
        let lost = audit_dropped(&at.pool).await;
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(
            lost[0].starts_with("80000 waiting bytes dropped: "),
            "{lost:?}"
        );
        at.pool.close();

        // 3. Budget-outgrown hold ended by give_up_held.
        let at = EdgeLink::new((128, 129, 130), 1).await;
        let inner = &at.pool.inner;
        let cap = |name: &str| format!("{name}:{}", inner.group_id);
        let cfg = TendrilStreamConfig::new().with_max_read_queue_bytes(1);
        let _stream = inner
            .attach_stream(&at.link, &cfg, cap("group.send"), cap("group.recv"))
            .unwrap();
        at.link.lock_meta().session_grant = Some(at.verified(&at.grant(3, 0, false)));
        at.hold_back(&[1; 40_000]);
        at.hold_back(&[2; 40_000]);
        assert!(at.link.lock_hold().held.as_ref().unwrap().lost);
        assert_eq!(at.link.give_up_held(), 80_000);
        at.pool.close();
    }

    #[tokio::test]
    async fn a_grant_gives_no_right_to_what_waits_from_a_former_member() {
        let at = EdgeLink::new((90, 91, 92), 1).await;
        let inner = &at.pool.inner;
        // The link of a listed member has no grant.
        let grant = at.link.lock_meta().session_grant.take().unwrap();
        {
            let st = inner.lock_state();
            let source = inner.source_locked(&at.link);
            inner.emit_data_locked(&st, inner.changes.store(), source, b"1".to_vec());
            at.link.lock_meta().session_grant = Some(grant.clone());
            inner.note_grant(&at.link.peer_id, &at.link.peer_static, &grant);
        }
        assert_eq!(at.texts().await, Vec::<Vec<u8>>::new());
        at.pool.close();
    }

    /// The pool has shut the link down, but its own CLOSE has not started yet.
    #[tokio::test]
    async fn a_stream_on_a_closed_link_reports_no_clean_end() {
        use tokio::io::AsyncWriteExt;

        let mut pair = open_stream_pair().await;
        let link = pair.pool_a.inner.healthy_link(&pair.peer).unwrap();
        link.shutdown();
        let end = timeout(Duration::from_secs(10), pair.stream.shutdown()).await;
        let end = end.expect("the shutdown ends");
        assert_eq!(
            end.expect_err("the pool closed first").kind(),
            std::io::ErrorKind::BrokenPipe
        );
        pair.pool_a.close();
        pair.pool_b.close();
    }

    #[tokio::test]
    async fn held_data_stays_back_on_a_link_that_is_closed_or_replaced() {
        for replaced in [false, true] {
            let mut pair = open_stream_pair().await;
            let inner = &pair.pool_a.inner;
            let link = inner.healthy_link(&pair.peer).unwrap();
            // The peer may send, so the next look would deliver this.
            link.lock_hold().held = Some(HeldData {
                chunks: vec![(b"held".to_vec(), inner.source_locked(&link))],
                bytes: 4,
                since: Instant::now(),
                lost: false,
                reason: String::new(),
            });
            if replaced {
                inner.lock_state().slots.remove(&pair.peer);
            } else {
                link.closed.store(true, Ordering::Release);
            }
            inner.settle_held(&link);
            assert!(link.lacks_data(), "replaced: {replaced}");
            link.shutdown();
            let mut got = Vec::new();
            let read = tokio::io::AsyncReadExt::read_to_end(&mut pair.stream, &mut got).await;
            assert_eq!(
                read.unwrap_err().kind(),
                std::io::ErrorKind::ConnectionReset
            );
            assert!(got.is_empty());
            pair.pool_a.close();
            pair.pool_b.close();
        }
    }

    /// What the reader gets when its peer ends the stream after held data was given up, but before
    /// the link is taken down for it. `replaced`: the link has lost its slot by then. `late`: the
    /// peer sends one more chunk first, which is allowed.
    async fn read_after_held_data_was_given_up(
        replaced: bool,
        late: bool,
    ) -> (Vec<u8>, std::io::Result<usize>) {
        let mut pair = open_stream_pair().await;
        let inner = &pair.pool_a.inner;
        let link = inner.healthy_link(&pair.peer).unwrap();
        link.lock_hold().held = Some(HeldData {
            chunks: Vec::new(),
            bytes: 4,
            since: Instant::now(),
            lost: true,
            reason: String::new(),
        });
        {
            let mut st = inner.lock_state();
            assert!(inner.settle_held_locked(&st, &link));
            if replaced {
                st.slots.remove(&pair.peer);
            }
        }
        let sender = pair.pool_b.inner.healthy_link(&inner.local_id).unwrap();
        if late {
            let sent = sender.send_data_authorized(b"late", || Ok(()));
            sent.await.unwrap();
        }
        // The reader may have closed the link over the late chunk.
        let _ = sender.send_close(1000, "stream shutdown").await;
        let mut got = Vec::new();
        let read = tokio::io::AsyncReadExt::read_to_end(&mut pair.stream, &mut got);
        let read = timeout(Duration::from_secs(10), read).await;
        pair.pool_a.close();
        pair.pool_b.close();
        (got, read.expect("the reader did not see the end"))
    }

    #[tokio::test]
    async fn stream_finished_after_held_data_was_given_up_reads_reset() {
        for replaced in [false, true] {
            let (got, read) = read_after_held_data_was_given_up(replaced, false).await;
            let err = read.expect_err("a stream with a hole looked complete");
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            assert!(got.is_empty(), "replaced: {replaced}");
        }
    }

    #[tokio::test]
    async fn allowed_chunk_after_held_data_was_given_up_is_not_delivered() {
        let (got, read) = read_after_held_data_was_given_up(false, true).await;
        assert!(got.is_empty(), "a chunk came after the hole");
        assert_eq!(
            read.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn manifest_that_could_not_be_sent_is_sent_again() {
        let pair = open_stream_pair().await;
        let inner = &pair.pool_a.inner;
        let link = inner.healthy_link(&pair.peer).unwrap();
        let manifest = {
            let st = inner.lock_state();
            st.book.manifest_v2(&inner.group_id).unwrap().clone()
        };
        // The session refuses one more bundle now, and the pool has not counted these.
        let payload = manifest.to_wire_bytes().unwrap();
        for _ in 0..MAX_BUNDLE_COMPLETIONS_PER_10S {
            let kind = GroupBundleKind::ManifestV2;
            let sent = link.io.send_bundle_authorized(kind, &payload, || Ok(()));
            sent.await.unwrap();
        }
        inner.tell_manifest(&link).await;
        assert!(!link.is_closed());
        assert_eq!(link.lock_meta().told_version, (0, 0));
        let again = inner.plan_telling_locked(&mut inner.lock_state(), &link);
        assert!(again.is_some(), "the manifest is given up");
        pair.pool_a.close();
        pair.pool_b.close();
    }

    #[tokio::test]
    async fn authorize_peer_evicts_revoked_slot_without_ambient_tokio_reactor() {
        let now = now_secs();
        let (_da, store_a, id_a) = make_node(71);
        let (_db, _store_b, id_b) = make_node(72);
        let rv = [0x71; 32];
        let (gh, gid, m1) = build_m1(
            &id_a,
            &[(&id_a, GroupMemberMode::Root, "direct:127.0.0.1:1".into())],
            rv,
            now,
        );
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        let grant_b = build_grant(
            &m1,
            &id_a,
            &id_b,
            GroupMemberMode::Spoke,
            [71; 16],
            now,
            now + 60,
        );
        group_v2_register_pinned_genesis(&store_a, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m1,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_a,
            &gid,
            &id_a.device_id(),
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();

        let pool_a = GroupPoolV2::open(
            store_a.clone(),
            Arc::clone(&id_a),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();

        let (_init, resp) = make_raw_v2_pair(&id_b, &id_a, edge_key, &gid, now).await;
        let seq1 = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let (link_a, kept_a) = pool_a
            .inner
            .install(
                AcceptedV2 {
                    io: AcceptedV2Io::V2(Box::new(resp)),
                    peer_id: id_b.device_id(),
                    peer_static: *id_b.static_key().public_bytes(),
                    peer_group_v2: Some(true),
                    peer_groups_v2: Some(vec![seq1.clone()]),
                    peer_quorum_grant: Some(grant_b.clone()),
                    peer_v1_groups_present: false,
                    has_v1_grant: false,
                    exported: None,
                    matched: Some(Zeroizing::new(edge_key)),
                    dialed_host: None,
                },
                id_b.device_id(),
                false,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: 1 },
                seq1,
                Some(grant_b),
            )
            .unwrap();
        assert!(kept_a);

        // Revoke peer B synchronously in store without yielding to the book watcher.
        let rv2 = [0x72; 32];
        let edge_key2 = *derive_edge_bootstrap(&rv2, &gh, &gid).unwrap();
        let m2_body = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "g".into(),
            seq: 2,
            root_epoch: 1,
            rv_seq: 2,
            min_wire_version: 2,
            ts: rfc3339(now + 1),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: m1.roots.clone(),
            genesis: None,
            prev_epoch_hash: None,
            root_signing_pubs: None,
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv2).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key2).unwrap()),
            members: m1.members.clone(),
            revoked_members: vec![id_b.device_id()],
        };
        let m2_share =
            sign_manifest_share_deterministic(&m2_body, &id_a.device_id(), id_a.signing_key())
                .unwrap();
        let m2 = assemble_quorum_manifest(m2_body, vec![m2_share]).unwrap();
        group_v2_ingest_manifest(
            &store_a,
            &m2,
            &id_a.device_id(),
            id_a.static_key().public_bytes(),
            now + 1,
            None,
            None,
        )
        .unwrap();

        let pool_c = pool_a.clone();
        let peer_id = id_b.device_id();
        let cap = format!("group.send:{gid}");
        let res = std::thread::spawn(move || pool_c.authorize_peer(&peer_id, &cap))
            .join()
            .expect("authorize_peer must not panic without ambient Tokio reactor");

        assert!(
            matches!(res, Err(RuntimeError::Core(ref e)) if e.code() == "group_member_revoked"),
            "expected group_member_revoked, got {res:?}"
        );
        assert!(link_a.is_closed(), "revoked peer slot must be closed");
        assert!(pool_a.connected_peers().is_empty());
        pool_a.close();
    }

    #[derive(Default)]
    struct FlagWaker {
        woke: Mutex<bool>,
        cv: std::sync::Condvar,
    }

    impl std::task::Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            *self.woke.lock().unwrap() = true;
            self.cv.notify_all();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            *self.woke.lock().unwrap() = true;
            self.cv.notify_all();
        }
    }

    #[tokio::test]
    async fn a_poll_while_close_is_in_flight_hands_out_no_message() {
        let at = EdgeLink::new((160, 161, 162), 1).await;
        at.receive(b"1");
        at.receive(b"2");
        assert!(matches!(
            at.pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(at.pool.inner.events.data_is_next());

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let host_hold = at.pool.clone();
        let holder = std::thread::spawn(move || {
            let _ = host_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let rt = tokio::runtime::Handle::current();
        let host_close = at.pool.clone();
        let closer = std::thread::spawn(move || {
            let _guard = rt.enter();
            host_close.close();
        });
        while !at.pool.is_closed() {
            std::thread::yield_now();
        }

        let got = at.pool.poll_event(Duration::from_millis(50)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        closer.join().unwrap();
        assert!(
            !matches!(got, Some(GroupV2Event::AppData { .. })),
            "closed v2 pool handed out {got:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiting_or_new_poll_waits_for_close_audit_and_handles_repeat_or_drop() {
        let at = EdgeLink::new((163, 164, 165), 1).await;
        at.receive(b"1");
        at.receive(b"2");
        assert!(matches!(
            at.pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(matches!(
            at.pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"2"
        ));

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let host_hold = at.pool.clone();
        let holder = std::thread::spawn(move || {
            let _ = host_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let waiting_poll = tokio::spawn({
            let pool = at.pool.clone();
            async move { pool.poll_event(Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let rt = tokio::runtime::Handle::current();
        let c1 = std::thread::spawn({
            let pool = at.pool.clone();
            let rt = rt.clone();
            move || {
                let _g = rt.enter();
                pool.close();
            }
        });
        let c2 = std::thread::spawn({
            let pool = at.pool.clone();
            move || {
                let _g = rt.enter();
                pool.close();
            }
        });
        while !at.pool.is_closed() {
            std::thread::yield_now();
        }
        at.receive(b"3");
        let new_poll = tokio::spawn({
            let pool = at.pool.clone();
            async move { pool.poll_event(Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!new_poll.is_finished(), "new poll finished early");

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        c1.join().unwrap();
        c2.join().unwrap();
        at.pool.close();

        let first = waiting_poll.await.unwrap();
        let second = new_poll.await.unwrap();
        let after = at.pool.poll_event(Duration::ZERO).await;
        let clone_drop = at.pool.clone();
        drop(clone_drop);
        let mut audits = 0usize;
        let mut data = 0usize;
        for ev in [first, second, after].into_iter().flatten() {
            match ev {
                GroupV2Event::AppData { .. } => data += 1,
                GroupV2Event::Audit(a) if a.reason.starts_with("1 waiting messages dropped") => {
                    audits += 1;
                }
                _ => {}
            }
        }
        assert_eq!((data, audits), (0, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiting_poll_gets_the_close_audit_before_none() {
        let w = messages_wait_in_the_session().await;
        assert!(matches!(
            w.host.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(w.host.poll_event(Duration::ZERO).await.is_none());

        let mut poll_fut = Box::pin(w.host.poll_event(Duration::from_secs(5)));
        let flag = Arc::new(FlagWaker::default());
        let waker = std::task::Waker::from(Arc::clone(&flag));
        let mut cx = std::task::Context::from_waker(&waker);
        loop {
            *flag.woke.lock().unwrap() = false;
            if matches!(poll_fut.as_mut().poll(&mut cx), std::task::Poll::Pending)
                && !*flag.woke.lock().unwrap()
            {
                break;
            }
        }

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let host_hold = w.host.clone();
        let holder = std::thread::spawn(move || {
            let _ = host_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let rt = tokio::runtime::Handle::current();
        let host_close = w.host.clone();
        let closer = std::thread::spawn(move || {
            let _guard = rt.enter();
            host_close.close();
        });
        let woke = {
            let guard = flag.woke.lock().unwrap();
            let (guard, _) = flag
                .cv
                .wait_timeout_while(guard, Duration::from_millis(200), |woke| !*woke)
                .unwrap();
            *guard
        };
        let early = if woke {
            poll_fut.as_mut().poll(&mut cx)
        } else {
            std::task::Poll::Pending
        };

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        closer.join().unwrap();
        let first = match early {
            std::task::Poll::Ready(ev) => ev,
            std::task::Poll::Pending => poll_fut.await,
        };
        let after = w.host.poll_event(Duration::ZERO).await;
        w.sender.close();
        let want = format!(
            "{} waiting messages dropped: {}",
            SENT - 1,
            crate::hand_out::POOL_CLOSED
        );
        assert!(
            matches!(&first, Some(GroupV2Event::Audit(a)) if a.reason.starts_with(&want))
                && after.is_none(),
            "first={first:?} after={after:?} want_prefix={want:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_link_that_ends_before_the_first_keeps_its_messages_in_order() {
        let w = messages_wait_in_the_session().await;
        let again = open_mesh_pool(&w.a.0, &w.a.1, w.sender.group_id());
        let report = again.broadcast(None, b"again").await.unwrap();
        assert_eq!(report.delivered.len(), 1);
        tokio::time::timeout(Duration::from_secs(5), w.old.cancelled())
            .await
            .unwrap();
        let link2 = w
            .host
            .inner
            .lock_state()
            .slots
            .values()
            .find(|l| l.id != w.old.id)
            .cloned()
            .expect("second link installed");
        // Open any buffered frames before seeding so a coalesced Wire v2 "again" is not duplicated.
        link2.io.open_rest();
        if link2.io.waiting_data() == 0 {
            link2
                .io
                .add_waiting_data(std::iter::once(b"again".to_vec()));
        }
        w.host.disconnect_all();
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline && w.host.inner.lock_state().readers.links().count() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        w.read_on.send(()).unwrap();

        let mut events_in_order = Vec::new();
        let mut texts = Vec::new();
        let mut dropped_audits = Vec::new();
        while let Some(event) = w.host.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    let text = String::from_utf8(payload).unwrap();
                    events_in_order.push(format!("data:{text}"));
                    texts.push(text);
                }
                GroupV2Event::Audit(audit) => {
                    events_in_order.push(format!("audit:{}", audit.reason));
                    if audit.reason.contains("waiting messages dropped") {
                        dropped_audits.push(audit.reason);
                    }
                }
                other => events_in_order.push(format!("other:{other:?}")),
            }
        }
        again.close();
        w.sender.close();
        w.host.close();
        let mut expected = all_sent();
        expected.push("again".to_owned());
        assert!(
            texts == expected && dropped_audits.is_empty(),
            "texts={texts:?} dropped={dropped_audits:?} events={events_in_order:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn leftover_messages_on_an_expired_edge_link_come_out_after_renewal() {
        let now = now_secs();
        let until = now + 3;
        let (_dir_r, store_r, root) = make_node(151);
        let (_dir_e1, store_e1, edge) = make_node(152);
        let (_dir_e2, store_e2, edge2) = make_node(152);
        assert_eq!(edge.device_id(), edge2.device_id());
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr_r = format!("direct:{}", listener.local_addr());
        let rv = [0x91; 32];
        let (gh, gid, m1) = build_m1(&root, &[(&root, GroupMemberMode::Root, addr_r)], rv, now);
        let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
        group_v2_register_pinned_genesis(&store_r, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store_r,
            &m1,
            &root.device_id(),
            root.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &store_r,
            &gid,
            &root.device_id(),
            &root.device_id(),
            root.static_key().public_bytes(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        let g1 = build_grant(
            &m1,
            &root,
            &edge,
            GroupMemberMode::Spoke,
            [1; 16],
            now - 60,
            until,
        );
        let g2 = build_grant(
            &m1,
            &root,
            &edge,
            GroupMemberMode::Spoke,
            [2; 16],
            now,
            now + 3600,
        );
        let sender_role = GroupV2GrantSender::GroupBound {
            sender_device_id: &root.device_id(),
            sender_is_routed_mesh: false,
        };
        for (store, grant) in [(&store_e1, &g1), (&store_e2, &g2)] {
            group_v2_register_pinned_genesis(store, gh, None).unwrap();
            let batch = EpochBatch {
                v: 2,
                group_id: m1.group_id.clone(),
                epoch_manifests: Vec::new(),
                checkpoint_signing_pubs: None,
                tip: Some(m1.clone()),
                quorum_grant: Some(grant.clone()),
            };
            group_v2_ingest_epoch_batch(
                store,
                1,
                &batch,
                &edge.device_id(),
                edge.static_key().public_bytes(),
                now,
                None,
                None,
                None,
            )
            .unwrap();
            group_v2_install_edge_secrets(
                store,
                &gid,
                &root.device_id(),
                &edge.device_id(),
                edge.static_key().public_bytes(),
                V2EdgeSecrets::new(edge_key, 1),
                now,
            )
            .unwrap();
        }
        let _ = sender_role;
        let cfg_r = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let pool_root = GroupPoolV2::open(store_r, Arc::clone(&root), &gid, cfg_r, None).unwrap();
        pool_root.serve(Box::new(listener)).unwrap();
        let cfg_e1 = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let sender1 = GroupPoolV2::open(store_e1, Arc::clone(&edge), &gid, cfg_e1, None).unwrap();
        let arm = || {
            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (release, release_rx) = tokio::sync::oneshot::channel();
            *pool_root.inner.before_read.lock().unwrap() = Some((reached_tx, release_rx));
            (reached, release)
        };
        let (mut at_gate, mut release) = arm();
        sender1
            .send_to(&root.device_id(), None, b"0")
            .await
            .unwrap();
        at_gate.await.unwrap();
        while !pool_root.inner.events.data_is_next() {
            let read_on = release;
            (at_gate, release) = arm();
            read_on.send(()).unwrap();
            at_gate.await.unwrap();
        }
        assert!(matches!(
            pool_root.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"0"
        ));
        for text in ["1", "2", "3"] {
            sender1
                .send_to(&root.device_id(), None, text.as_bytes())
                .await
                .unwrap();
        }
        let (reached, read_on) = arm();
        release.send(()).unwrap();
        reached.await.unwrap();
        let old = pool_root
            .inner
            .lock_state()
            .slots
            .get(&edge.device_id())
            .cloned()
            .unwrap();

        while now_secs() <= until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let cfg_e2 = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let sender2 = GroupPoolV2::open(store_e2, Arc::clone(&edge2), &gid, cfg_e2, None).unwrap();
        sender2
            .send_to(&root.device_id(), None, b"4")
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pool_root
            .inner
            .lock_state()
            .slots
            .get(&edge.device_id())
            .is_some_and(|l| l.id != old.id)
        {
            assert!(
                Instant::now() < deadline,
                "renewed link did not replace old link"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let meta_not_after = old
            .lock_meta()
            .session_grant
            .as_ref()
            .map(VerifiedQuorumGrant::not_after_unix);
        let leftovers_not_after = old
            .leftovers
            .lock_grant()
            .as_ref()
            .map(|g| g.not_after_unix());
        read_on.send(()).unwrap();

        let mut texts = Vec::new();
        let mut dropped_audits = Vec::new();
        while let Some(event) = pool_root.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    texts.push(String::from_utf8(payload).unwrap());
                }
                GroupV2Event::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                    dropped_audits.push(audit.reason);
                }
                _ => {}
            }
        }
        sender1.close();
        sender2.close();
        pool_root.close();
        assert!(
            texts == ["1", "2", "3", "4"] && dropped_audits.is_empty(),
            "texts={texts:?} dropped={dropped_audits:?} meta_not_after={meta_not_after:?} leftovers_not_after={leftovers_not_after:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_v2_leftover_message_after_narrower_grant_in_same_read_is_not_handed_out() {
        let mut at = EdgeLink::new((141, 142, 143), 1).await;
        at._far.set_group_session_binding(
            Some(at.pool.group_id().to_owned()),
            Some(GroupMemberMode::Spoke),
            Some(GroupMemberMode::Mesh),
        );
        let arm = || {
            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (release, release_rx) = tokio::sync::oneshot::channel();
            *at.pool.inner.before_read.lock().unwrap() = Some((reached_tx, release_rx));
            (reached, release)
        };
        let (mut at1, mut rel1) = arm();
        at._far.send_data(b"0").await.unwrap();
        at1.await.unwrap();
        while !at.pool.inner.events.data_is_next() {
            let read_on = rel1;
            (at1, rel1) = arm();
            read_on.send(()).unwrap();
            at1.await.unwrap();
        }
        assert!(matches!(
            at.pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"0"
        ));
        at._far.send_data(b"1").await.unwrap();
        at._far.send_data(b"before").await.unwrap();
        at._far
            .send_group_bundle_authorized(
                GroupBundleKind::QuorumGrant,
                &at.narrower.to_wire_bytes().unwrap(),
                || Ok(()),
            )
            .await
            .unwrap();
        at._far.send_data(b"after").await.unwrap();
        let (mut at2, mut rel2) = arm();
        rel1.send(()).unwrap();
        at2.await.unwrap();
        while !at.pool.inner.events.data_is_next() {
            let read_on = rel2;
            (at2, rel2) = arm();
            read_on.send(()).unwrap();
            at2.await.unwrap();
        }
        assert!(matches!(
            at.pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        at.pool.disconnect_all();
        rel2.send(()).unwrap();

        let mut texts = Vec::new();
        let mut audits = Vec::new();
        while let Some(event) = at.pool.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    texts.push(String::from_utf8(payload).unwrap());
                }
                GroupV2Event::Audit(audit) => audits.push(audit.reason),
                _ => {}
            }
        }
        at.pool.close();
        assert!(
            texts == ["before"]
                && audits
                    .iter()
                    .any(|r| r.starts_with("an unknown number of waiting messages dropped")),
            "texts={texts:?}; audits={audits:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_v2_leftover_message_after_revocation_in_same_read_is_not_handed_out() {
        let now = now_secs();
        let (_, _, root) = make_node(144);
        let (_dir_h, store_h, hub) = make_node(145);
        let (_, _, peer) = make_node(146);
        let rv = [0x92; 32];
        let ep = |port: u16| format!("direct:127.0.0.1:{port}");
        let list = [
            (&*root, GroupMemberMode::Root, ep(1)),
            (&*hub, GroupMemberMode::Mesh, ep(2)),
            (&*peer, GroupMemberMode::Mesh, ep(3)),
        ];
        let (gh, gid, m1) = build_m1(&root, &list, rv, now);
        let (id, key) = (hub.device_id(), *hub.static_key().public_bytes());
        group_v2_register_pinned_genesis(&store_h, gh, None).unwrap();
        group_v2_ingest_manifest(&store_h, &m1, &id, &key, now, None, None).unwrap();
        group_v2_install_secrets(
            &store_h,
            &gid,
            &root.device_id(),
            &id,
            &key,
            V2GroupSecrets::new(rv, 1),
            now,
        )
        .unwrap();
        let cfg = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let pool = GroupPoolV2::open(store_h.clone(), Arc::clone(&hub), &gid, cfg, None).unwrap();
        let pair_secret = *derive_pair_bootstrap(&rv, 1, &hub.device_id(), &peer.device_id());
        let (mut far, near) = make_raw_v2_pair(&peer, &hub, pair_secret, &gid, now).await;
        far.set_group_session_binding(
            Some(gid.clone()),
            Some(GroupMemberMode::Mesh),
            Some(GroupMemberMode::Mesh),
        );
        let version = GroupSeqV2 {
            group_id: gid.clone(),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let accepted = AcceptedV2 {
            io: AcceptedV2Io::V2(Box::new(near)),
            peer_id: peer.device_id(),
            peer_static: *peer.static_key().public_bytes(),
            peer_group_v2: Some(true),
            peer_groups_v2: Some(vec![version.clone()]),
            peer_quorum_grant: None,
            peer_v1_groups_present: false,
            has_v1_grant: false,
            exported: Some(V2PeerSecrets::new([0xD1; 32], [0xD2; 32])),
            matched: Some(Zeroizing::new(pair_secret)),
            dialed_host: None,
        };
        let kind = V2AdmitKind::WireV2PairBootstrap {
            peer_device_id: peer.device_id(),
            seq: 1,
        };
        let (_link, kept) = pool
            .inner
            .install(accepted, peer.device_id(), false, kind, version, None)
            .unwrap();
        assert!(kept);

        let body = tendril_core::group_v2::QuorumRevocationListUnsigned {
            v: 2,
            group_id: m1.group_id.clone(),
            genesis_hash: m1.genesis_hash.clone(),
            root_epoch: m1.root_epoch,
            seq: 1,
            revoked_devices: vec![peer.device_id()],
            revoked_nonces: Vec::new(),
            ts: rfc3339(now),
        };
        let share = tendril_core::group_v2::sign_quorum_crl_deterministic(
            &body,
            &root.device_id(),
            root.signing_key(),
        )
        .unwrap();
        let crl = tendril_core::group_v2::assemble_quorum_crl(body, vec![share]).unwrap();
        let arm = || {
            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (release, release_rx) = tokio::sync::oneshot::channel();
            *pool.inner.before_read.lock().unwrap() = Some((reached_tx, release_rx));
            (reached, release)
        };
        let (mut at1, mut rel1) = arm();
        far.send_data(b"0").await.unwrap();
        at1.await.unwrap();
        while !pool.inner.events.data_is_next() {
            let read_on = rel1;
            (at1, rel1) = arm();
            read_on.send(()).unwrap();
            at1.await.unwrap();
        }
        assert!(matches!(
            pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"0"
        ));
        far.send_data(b"1").await.unwrap();
        far.send_data(b"before").await.unwrap();
        far.send_group_bundle_authorized(
            GroupBundleKind::QuorumCrl,
            &crl.to_wire_bytes().unwrap(),
            || Ok(()),
        )
        .await
        .unwrap();
        far.send_data(b"after").await.unwrap();
        let (mut at2, mut rel2) = arm();
        rel1.send(()).unwrap();
        at2.await.unwrap();
        while !pool.inner.events.data_is_next() {
            let read_on = rel2;
            (at2, rel2) = arm();
            read_on.send(()).unwrap();
            at2.await.unwrap();
        }
        assert!(matches!(
            pool.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        pool.disconnect_all();
        rel2.send(()).unwrap();

        let mut texts = Vec::new();
        let mut audits = Vec::new();
        while let Some(event) = pool.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    texts.push(String::from_utf8(payload).unwrap());
                }
                GroupV2Event::Audit(audit) => audits.push(audit.reason),
                _ => {}
            }
        }
        pool.close();
        assert!(
            texts == ["before"]
                && audits
                    .iter()
                    .any(|r| r.starts_with("an unknown number of waiting messages dropped")),
            "texts={texts:?}; audits={audits:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_v2_close_while_frame_is_taken_and_unfed_reports_valid_count() {
        let mut failures = Vec::new();
        for extra_in_framing in [1usize, 2usize] {
            let mesh = open_mesh().await;
            let (sender, host) = (mesh.pool_a, mesh.pool_b);
            host.serve(Box::new(mesh.listener)).unwrap();
            let arm = || {
                let (reached_tx, reached) = tokio::sync::oneshot::channel();
                let (release, release_rx) = tokio::sync::oneshot::channel();
                *host.inner.before_read.lock().unwrap() = Some((reached_tx, release_rx));
                (reached, release)
            };
            let send = async |text: &str| {
                let report = sender.broadcast(None, text.as_bytes()).await.unwrap();
                assert_eq!(report.delivered.len(), 1);
            };
            let (mut at_gate, mut release) = arm();
            send("0").await;
            at_gate.await.unwrap();
            while !host.inner.events.data_is_next() {
                let read_on = release;
                (at_gate, release) = arm();
                read_on.send(()).unwrap();
                at_gate.await.unwrap();
            }
            assert!(matches!(
                host.poll_event(Duration::ZERO).await,
                Some(GroupV2Event::AppData { payload, .. }) if payload == b"0"
            ));
            let total = 1 + extra_in_framing;
            for n in 1..=total {
                send(&n.to_string()).await;
            }
            let (mut at2, mut read_on) = arm();
            release.send(()).unwrap();
            at2.await.unwrap();
            while !host.inner.events.data_is_next() {
                let next_rel = read_on;
                (at2, read_on) = arm();
                next_rel.send(()).unwrap();
                at2.await.unwrap();
            }
            assert!(host.inner.events.data_is_next());
            let old = host
                .inner
                .lock_state()
                .slots
                .values()
                .next()
                .cloned()
                .unwrap();
            let old_reader = Arc::clone(&old);
            let rt = tokio::runtime::Handle::current();
            let (taken_tx, taken_rx) = std::sync::mpsc::channel();
            let (feed_tx, feed_rx) = std::sync::mpsc::channel();
            let reader_thread = std::thread::spawn(move || {
                let LinkV2Io::V2(session) = &old_reader.io else {
                    panic!("wire v2 required");
                };
                let mut calls = 0usize;
                rt.block_on(session.next_event_with_clock(&old_reader.roster, move || {
                    calls += 1;
                    if calls == 2 {
                        let _ = taken_tx.send(());
                        let _ = feed_rx.recv();
                    }
                    current_unix_secs()
                }))
            });
            taken_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("reader paused between next_input and feed");
            host.close();
            tokio::task::yield_now().await;
            let _ = feed_tx.send(());
            let reader_res = reader_thread.join().unwrap();
            drop(read_on);
            sender.close();

            let mut texts = Vec::new();
            let mut dropped = Vec::new();
            while let Some(event) = host.poll_event(Duration::from_millis(200)).await {
                match event {
                    GroupV2Event::AppData { payload, .. } => {
                        texts.push(String::from_utf8(payload).unwrap());
                    }
                    GroupV2Event::Audit(audit)
                        if audit.reason.contains("waiting messages dropped") =>
                    {
                        dropped.push(audit.reason);
                    }
                    _ => {}
                }
            }
            let exact = format!("{total} waiting messages dropped");
            let valid = reader_res.is_ok()
                && texts.is_empty()
                && dropped.len() == 1
                && (dropped[0].starts_with(&exact)
                    || dropped[0].contains("an unknown number of waiting messages dropped")
                    || (1..=total).any(|n| {
                        dropped[0].starts_with(&format!("at least {n} waiting messages dropped"))
                    }));
            if !valid {
                failures.push(format!(
                    "extra_in_framing={extra_in_framing} total={total} reader_res={reader_res:?} texts={texts:?} dropped={dropped:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_pool_leftover_message_after_bundle_event_is_not_handed_out() {
        let edge = EdgeLink::new((147, 148, 149), 1).await;
        edge.link
            .io
            .add_waiting_data(std::iter::once(b"before".to_vec()));
        edge.link
            .io
            .add_waiting_event(SessionEvent::GroupBundleReceived(Box::new(
                GroupBundleArtifact::QuorumGrant(Box::new(edge.narrower.clone())),
            )));
        edge.link
            .io
            .add_waiting_data(std::iter::once(b"after".to_vec()));
        edge.link.shutdown();

        let mut texts = Vec::new();
        let mut dropped = Vec::new();
        while let Some(event) = edge.pool.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupV2Event::AppData { payload, .. } => {
                    texts.push(String::from_utf8(payload).unwrap());
                }
                GroupV2Event::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                    dropped.push(audit.reason);
                }
                _ => {}
            }
        }
        edge.pool.close();
        assert!(
            texts == ["before"]
                && dropped.len() == 1
                && dropped[0].starts_with("1 waiting messages dropped"),
            "texts={texts:?} dropped={dropped:?}"
        );
    }

    #[tokio::test]
    async fn a_same_second_wider_grant_does_not_overrule_a_narrower_one() {
        let at = EdgeLink::new((166, 167, 168), 0).await;
        at.receive(b"1");
        at.refuse_another_link();
        let wider = at.grant(9, 0, true);
        let verified = at.verified(&wider);
        {
            let _st = at.pool.inner.lock_state();
            at.pool
                .inner
                .note_grant(&at.link.peer_id, &at.link.peer_static, &verified);
        }
        assert_eq!(at.texts().await, Vec::<Vec<u8>>::new());
        at.pool.close();
    }

    #[tokio::test]
    async fn dropping_waiting_messages_on_a_narrower_grant_emits_an_audit_event() {
        let at = EdgeLink::new((169, 170, 171), 1).await;
        at.receive(b"1");
        at.receive(b"2");
        at.refuse_another_link();
        let mut texts = Vec::new();
        let mut dropped = Vec::new();
        while let Some(ev) = at.pool.poll_event(Duration::from_millis(100)).await {
            match ev {
                GroupV2Event::AppData { payload, .. } => texts.push(payload),
                GroupV2Event::Audit(a) if a.reason.starts_with("2 waiting messages dropped: ") => {
                    dropped.push(a.subject);
                }
                _ => {}
            }
        }
        assert!(texts.is_empty(), "{texts:?}");
        assert_eq!(dropped, [at.edge.device_id()]);
        at.pool.close();
    }

    #[tokio::test]
    async fn messages_that_a_v2_session_holds_emit_an_audit_when_dropped() {
        let at = EdgeLink::new((175, 176, 177), 1).await;
        at.link
            .io
            .add_waiting_data([b"h1".to_vec(), b"h2".to_vec()].into_iter());
        at.refuse_another_link();
        at.link.shutdown();
        let mut texts = Vec::new();
        let mut dropped = Vec::new();
        while let Some(ev) = at.pool.poll_event(Duration::from_millis(200)).await {
            match ev {
                GroupV2Event::AppData { payload, .. } => texts.push(payload),
                GroupV2Event::Audit(a) if a.reason.starts_with("2 waiting messages dropped: ") => {
                    dropped.push(a.subject);
                }
                _ => {}
            }
        }
        assert!(texts.is_empty(), "{texts:?}");
        assert_eq!(dropped, [at.edge.device_id()]);
        at.pool.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_message_already_in_work_comes_out_before_those_waiting_in_the_session() {
        let w = messages_wait_in_the_session().await;
        assert!(matches!(
            w.host.poll_event(Duration::ZERO).await,
            Some(GroupV2Event::AppData { payload, .. }) if payload == b"1"
        ));
        *super::super::lock_unpoisoned(&w.old.in_work) = Some(b"in_work".to_vec());
        w.host.disconnect_all();
        w.read_on.send(()).unwrap();
        let mut expected = vec!["in_work".to_owned()];
        expected.extend((2..=SENT).map(|n| n.to_string()));
        assert_eq!(drain(&w.host).await, (expected, 0));
        w.sender.close();
        w.host.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiting_second_link_does_not_hang_on_abort_close_or_dropped_runtime() {
        let at = EdgeLink::new((178, 179, 180), 1).await;
        at.link.shutdown();
        let deadline = Instant::now() + Duration::from_secs(2);
        while at.pool.inner.lock_state().readers.links().count() != 0 {
            assert!(Instant::now() < deadline, "reader did not finish");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let link = Arc::clone(&at.link);
        let pool = at.pool.clone();

        // (a) Aborted reader task releases waiter.
        let (r1, mut r2) = {
            let mut st = pool.inner.lock_state();
            let t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
            let t2 = st
                .readers
                .add(u64::MAX - 1, &link.peer_id, Arc::clone(&link));
            (
                ReaderV2 {
                    pool: Arc::downgrade(&pool.inner),
                    link: Arc::clone(&link),
                    turn: t1,
                    is_its_turn: false,
                    is_finished: false,
                },
                ReaderV2 {
                    pool: Arc::downgrade(&pool.inner),
                    link: Arc::clone(&link),
                    turn: t2,
                    is_its_turn: false,
                    is_finished: false,
                },
            )
        };
        let h1 = tokio::spawn(async move {
            let _r = r1;
            std::future::pending::<()>().await;
        });
        let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        h1.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("abort did not release waiter")
            .unwrap();
        pool.inner.lock_state().readers.remove(u64::MAX - 1);

        // (c) Dropped runtime releases waiter on this runtime.
        let rt1 = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (r1, mut r2) = {
            let mut st = pool.inner.lock_state();
            let t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
            let t2 = st
                .readers
                .add(u64::MAX - 2, &link.peer_id, Arc::clone(&link));
            (
                ReaderV2 {
                    pool: Arc::downgrade(&pool.inner),
                    link: Arc::clone(&link),
                    turn: t1,
                    is_its_turn: false,
                    is_finished: false,
                },
                ReaderV2 {
                    pool: Arc::downgrade(&pool.inner),
                    link: Arc::clone(&link),
                    turn: t2,
                    is_its_turn: false,
                    is_finished: false,
                },
            )
        };
        rt1.spawn(async move {
            let _r = r1;
            std::future::pending::<()>().await;
        });
        let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        std::thread::spawn(move || drop(rt1)).join().unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("dropped runtime did not release waiter")
            .unwrap();
        pool.inner.lock_state().readers.remove(u64::MAX - 2);

        // (b) Closing the pool releases waiter with false.
        let mut r2 = {
            let mut st = pool.inner.lock_state();
            let _t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
            let t2 = st
                .readers
                .add(u64::MAX - 3, &link.peer_id, Arc::clone(&link));
            ReaderV2 {
                pool: Arc::downgrade(&pool.inner),
                link: Arc::clone(&link),
                turn: t2,
                is_its_turn: false,
                is_finished: false,
            }
        };
        let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        pool.close();
        let res = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("close did not release waiter")
            .unwrap();
        assert!(!res);
    }
}
