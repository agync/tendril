//! Lazy pairwise mesh orchestration for small peer groups (`GroupPool`, `GroupHub`).
//!
//! A pool dials siblings named only by a signed [`GroupManifest`], reuses healthy sessions,
//! fans payloads out with bounded concurrency and per-peer isolation, and merges inbound
//! application data and manifest gossip into one event stream. Every trust decision is made by
//! `tendril-core`: the pool only builds in-memory, group-scoped rosters from the stored manifest
//! and routes frames to [`GroupBook`]. Siblings never enter the persisted trust roster.
//!
//! Lock order: driver writer lock, then a pool's state mutex. The state mutex may be held while
//! `groups.json` or `roster.json` is read or written, one file at a time: store file locks are
//! never nested, and the root CRL is read and released before the group book lock is taken.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Duration;

use serde::Serialize;
use subtle::ConstantTimeEq;
use tendril_core::PREAMBLE_LEN;
use tendril_core::crypto::{HybridSigningPublicKey, b64url_decode_array, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::{AuditEvent, Capability, RevocationList};
use tendril_core::group as core_group;
use tendril_core::group::{
    GroupBook, GroupIngestOutcome, GroupManifest, GroupMember, GroupRendezvousFrame, GroupSeq,
    V2GroupSecrets, derive_group_mailbox_secret, is_active_member, root_device_in,
};
pub use tendril_core::group::{MAX_GROUPS_PER_SIGNER, MAX_LOCAL_GROUPS, MAX_STORED_GROUPS};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::is_v2_p2p_hint;
use tendril_core::policy::{CandidateEndpoint, PathPolicyConfig, ProviderId};
use tendril_core::roster::{PeerState, Roster, RosterEntry, V2PeerSecrets};
use tendril_core::share::ClaimedShareDevice;
use tendril_core::v2::{
    MAX_PADDED_PAYLOAD_LEN, PaddingPolicy, V2GroupMsg1Candidate, canonical_relay_host,
};
use tendril_core::wire::{Intent, Preamble};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use crate::driver::{
    ConcurrentSession, DEFAULT_PRE_AUTH_TIMEOUT, SessionDriver, SessionEvent, current_unix_secs,
    dial_with_policy_verified,
};
use crate::error::RuntimeError;
use crate::hand_out::{self, Changes, HandOut, Key, Leftovers, Lost, Next, Readers, Refusal, Turn};
use crate::power::PowerProfile;
use crate::provider::{
    DEFAULT_WRITE_TIMEOUT, PathDialer, PathListener, PathStream, PrefixedPathStream, peek_exact,
};
#[cfg(feature = "p2p-iroh")]
use crate::providers::p2p::{MAX_P2P_CUSTOM_RELAYS, parse_v2_p2p_relays};
#[cfg(feature = "p2p-iroh")]
use crate::providers::relay_v2::MailboxSecretSource;
#[cfg(feature = "p2p-iroh")]
use crate::providers::{
    P2pBindAddrs, P2pOptions, P2pRelayMode, P2pV2Dialer, P2pV2Listener, parse_p2p_relay_modes,
};
use crate::providers::{
    RelayClientAuth, RelayListener, RelayListenerConfig, RelayV2Dialer, RelayV2Listener,
    RelayV2ListenerConfig,
};
use crate::rate_limit::{HalfOpenGuard, PreAuthConfig, PreAuthRateLimiter, RefusalState};
use crate::store::{RosterStamp, StateStore, store_change_notifier, store_change_seq};
use crate::v2_driver::{
    ConcurrentV2Session, StagedCommit, V2ResponderState, V2SessionDriver, peer_v2_secrets,
};
use crate::wake::{DEFAULT_WAKE_TIMEOUT, WakeProvider, WakeSecret, WakeTarget};

/// Maximum concurrent sibling dials started by one pool.
pub const MAX_CONCURRENT_GROUP_DIALS: usize = 8;

/// Default per-peer dial budget.
pub const DEFAULT_GROUP_DIAL_BUDGET: Duration = Duration::from_secs(5);

const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// Earliest respawn of a relay mailbox listener task after it finished.
pub(super) const MAILBOX_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Idle limit of an ordinary admin control session accepted by a pool: it closes when no
/// group control frame arrives for this long.
pub const ADMIN_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Concurrent admin control sessions one pool serves; further ones are refused.
pub const MAX_ADMIN_SESSIONS: usize = 4;

/// Wait for the initiator's first transport frame on an inbound session admitted under the
/// group `pair_bootstrap`; the session is dropped without persisting when none arrives.
pub const BOOTSTRAP_COMMIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Uncommitted inbound bootstrap sessions one pool holds (one first-contact path per sibling);
/// further ones are refused.
pub const MAX_PENDING_BOOTSTRAP_COMMITS: usize = 32;

/// Uncommitted inbound bootstrap sessions one pool holds from one authenticated peer; a
/// further one from that peer is refused, so one member cannot hold the pool-wide slots.
pub const MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER: usize = 2;

/// Per-peer outcome of one [`GroupPool::broadcast`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BroadcastReport {
    /// Peers whose session accepted the frame; after [`GroupPool::broadcast_acknowledged`], peers
    /// whose session answered for it.
    pub delivered: Vec<String>,
    /// Peers that could not be reached within the dial budget.
    pub offline: Vec<String>,
    /// Peers whose session failed, timed out, or was refused, with the error text.
    pub failed: Vec<(String, String)>,
}

/// Unified inbound event surfaced by [`GroupPool::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupEvent {
    /// Application data from an authorized sender.
    AppData {
        sender_device_id: String,
        payload: Vec<u8>,
    },
    /// A newer manifest was stored.
    ManifestUpdated { seq: u64 },
    /// A device appeared in the stored manifest.
    MemberJoined { device_id: String },
    /// A device was revoked and its session slot closed.
    MemberRevoked { device_id: String },
    /// A denied or dropped inbound action (for example data from a sender without `group.send`).
    Audit(AuditEvent),
}

/// Dial, timeout, admission, and path settings for a [`GroupPool`].
#[derive(Clone)]
pub struct GroupPoolConfig {
    pub dialers: Vec<Arc<dyn PathDialer>>,
    pub policy: PathPolicyConfig,
    pub write_timeout: Duration,
    pub dial_budget: Duration,
    pub max_concurrent_dials: usize,
    pub padding: PaddingPolicy,
    pub pre_auth: PreAuthConfig,
    pub wake_targets: HashMap<String, (WakeTarget, WakeSecret)>,
    /// Relay admission credentials for `/v2/relay` sibling dials and mailbox listeners.
    pub relay_auth: RelayClientAuth,
    /// Registers this pool's relay mailboxes; set only on the one process serving the identity.
    pub relay_listen: bool,
    /// `/v1/relay` URLs on which the host process already registers the identity's relay
    /// mailbox and routes session streams to its [`GroupHub`]; the pool never registers there.
    pub served_v1_relays: Vec<String>,
    /// Power profile for relay mailbox listeners and store watch fallback cadence.
    pub power_profile: PowerProfile,
    /// Optional `iroh` P2P options for `iroh://v2` group listeners and sibling dials.
    #[cfg(feature = "p2p-iroh")]
    pub p2p_options: Option<P2pOptions>,
    /// Optional explicit override for group `iroh://v2` listener `port_mapping`; `None` preserves
    /// the platform/profile listener default (`false` under [`PowerProfile::LowPower`]).
    #[cfg(feature = "p2p-iroh")]
    pub p2p_listener_port_mapping: Option<bool>,
    /// Allows a `mesh` node in a v2 group to accept and route edge (`spoke`/`observer`/`operator`)
    /// sessions. Defaults to `false`.
    pub mesh_routes_edges: bool,
}

impl GroupPoolConfig {
    /// Creates a config dialing through `dialers` with the documented defaults.
    #[must_use]
    pub fn new(dialers: Vec<Arc<dyn PathDialer>>) -> Self {
        Self {
            dialers,
            policy: PathPolicyConfig::default(),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            dial_budget: DEFAULT_GROUP_DIAL_BUDGET,
            max_concurrent_dials: MAX_CONCURRENT_GROUP_DIALS,
            padding: PaddingPolicy::v2_default(),
            pre_auth: PreAuthConfig::default(),
            wake_targets: HashMap::new(),
            relay_auth: RelayClientAuth::None,
            relay_listen: false,
            served_v1_relays: Vec::new(),
            power_profile: PowerProfile::Standard,
            #[cfg(feature = "p2p-iroh")]
            p2p_options: None,
            #[cfg(feature = "p2p-iroh")]
            p2p_listener_port_mapping: None,
            mesh_routes_edges: false,
        }
    }

    /// Enables or disables edge routing when this node acts as a v2 group `mesh` hub.
    #[must_use]
    pub fn with_mesh_routes_edges(mut self, enabled: bool) -> Self {
        self.mesh_routes_edges = enabled;
        self
    }

    /// Sets the [`PowerProfile`] for this pool's mailbox listeners and store watcher.
    #[must_use]
    pub fn with_power_profile(mut self, power_profile: PowerProfile) -> Self {
        self.power_profile = power_profile;
        self.policy = power_profile.path_policy();
        self
    }

    /// Sets the `iroh` P2P options for `iroh://v2` group listeners and sibling dials.
    #[cfg(feature = "p2p-iroh")]
    #[must_use]
    pub fn with_p2p_options(mut self, p2p_options: P2pOptions) -> Self {
        self.p2p_options = Some(p2p_options);
        self
    }

    /// Sets an explicit `port_mapping` override for group `iroh://v2` listeners.
    #[cfg(feature = "p2p-iroh")]
    #[must_use]
    pub fn with_p2p_listener_port_mapping(mut self, port_mapping: Option<bool>) -> Self {
        self.p2p_listener_port_mapping = port_mapping;
        self
    }

    /// Sets the relay admission credentials used for sibling relay dials and listeners.
    #[must_use]
    pub fn with_relay_auth(mut self, relay_auth: RelayClientAuth) -> Self {
        self.relay_auth = relay_auth;
        self
    }

    /// Registers the local member's relay mailboxes on the relay hints of its own manifest
    /// entry: the group mailbox on each `/v2/relay` host while the current key is held, and the
    /// identity's relay mailbox on each other relay host. Off by default: a relay keeps only
    /// the latest registration of a mailbox, so only the one process that serves the identity
    /// may set it.
    #[must_use]
    pub fn with_relay_listen(mut self, relay_listen: bool) -> Self {
        self.relay_listen = relay_listen;
        self
    }

    /// Names the `/v1/relay` URLs whose identity mailbox the host process already serves
    /// itself, routing their session streams to its [`GroupHub`].
    #[must_use]
    pub fn with_served_v1_relays(mut self, urls: Vec<String>) -> Self {
        self.served_v1_relays = urls;
        self
    }

    /// Overrides the per-peer write timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Overrides the per-peer dial budget.
    #[must_use]
    pub fn with_dial_budget(mut self, dial_budget: Duration) -> Self {
        self.dial_budget = dial_budget;
        self
    }

    /// Registers the wake target and secret used to nudge `device_id` when it is offline.
    #[must_use]
    pub fn with_wake_target(
        mut self,
        device_id: impl Into<String>,
        target: WakeTarget,
        secret: WakeSecret,
    ) -> Self {
        self.wake_targets.insert(device_id.into(), (target, secret));
        self
    }
}

enum LinkIo {
    V1(Box<ConcurrentSession>),
    V2(Box<ConcurrentV2Session>),
}

impl LinkIo {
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
    fn write_limit(&self) -> Duration {
        match self {
            Self::V1(s) => s.write_limit(),
            Self::V2(s) => s.write_limit(),
        }
    }

    /// Splits `io` for pool use, with the pool's write limit instead of the session default.
    fn new(io: AcceptedIo, write_limit: Duration) -> Self {
        match io {
            AcceptedIo::V1(mut d) => {
                d.set_write_timeout_exact(write_limit);
                Self::V1(Box::new(d.into_concurrent()))
            }
            AcceptedIo::V2(mut d) => {
                d.set_write_timeout_exact(write_limit);
                Self::V2(Box::new(d.into_concurrent()))
            }
        }
    }
}

/// Who sent a message that waits in the event queue.
struct Source {
    peer_id: String,
    peer_static: [u8; 32],
}

struct Link {
    id: u64,
    peer_id: String,
    source: Arc<Source>,
    peer_static: [u8; 32],
    initiator_id: String,
    io: LinkIo,
    roster: Arc<Mutex<Roster>>,
    peer_groups: Option<Vec<GroupSeq>>,
    rt: Option<tokio::runtime::Handle>,
    closed: AtomicBool,
    cancel: Notify,
    /// A message that its reader took from the session after the link was over.
    in_work: Mutex<Option<Vec<u8>>>,
    /// Callers that wait for the `0x06 PONG` of their ping, by cookie.
    pongs: Mutex<HashMap<u64, oneshot::Sender<()>>>,
}

/// Removes a `Link::pongs` waiter cookie when [`Link::acknowledged`] ends, times out, or is
/// dropped.
struct PongWaiter<'a> {
    link: &'a Link,
    cookie: u64,
}

impl Drop for PongWaiter<'_> {
    fn drop(&mut self) {
        self.link.waiting_pongs().remove(&self.cookie);
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Link {
    /// Opens what the session of a link that is over still holds.
    fn open_rest(&self) {
        self.io.open_rest();
    }

    /// Takes the messages of a link that is over: those its session holds, after the one its reader
    /// had in work.
    fn take_leftovers(&self) -> Leftovers {
        let waiting = self.io.take_waiting_data();
        let in_work = lock_unpoisoned(&self.in_work).take();
        Leftovers {
            messages: in_work.into_iter().chain(waiting.messages).collect(),
            dropped: waiting.dropped,
            more: waiting.more,
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.notify_waiters();
        match &self.io {
            LinkIo::V1(s) => s.shutdown(),
            LinkIo::V2(s) => s.shutdown(),
        }
    }

    async fn cancelled(&self) {
        let notified = self.cancel.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }

    fn waiting_pongs(&self) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<()>>> {
        lock_unpoisoned(&self.pongs)
    }

    /// Sends `0x05 PING` and waits for the matching pong, which the peer's session sends after it
    /// has read every earlier frame. `false` when the link ends first. The link reader must be
    /// running.
    async fn acknowledged(&self, cookie: u64) -> bool {
        let (answered, mut pong) = oneshot::channel();
        self.waiting_pongs().insert(cookie, answered);
        let _guard = PongWaiter { link: self, cookie };
        let sent = match &self.io {
            LinkIo::V1(s) => s.send_ping(cookie).await,
            LinkIo::V2(s) => s.send_ping(cookie).await,
        };
        sent.is_ok()
            && tokio::select! {
                biased;
                res = &mut pong => res.is_ok(),
                () = self.cancelled() => pong.try_recv().is_ok(),
            }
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
            let _ = timeout(CLOSE_GRACE, async {
                match &link.io {
                    LinkIo::V1(s) => s.send_farewell(1000, "group member closed").await,
                    LinkIo::V2(s) => s.send_farewell(1000, "group member closed").await,
                }
            })
            .await;
        });
    }

    async fn next_event(&self) -> Result<Option<SessionEvent>, RuntimeError> {
        match &self.io {
            LinkIo::V1(s) => s.next_event_saving_data(&self.roster, &self.in_work).await,
            LinkIo::V2(s) => s.next_event_saving_data(&self.roster, &self.in_work).await,
        }
    }

    async fn send_data(&self, payload: &[u8], auth: &WriteAuthority) -> Result<(), RuntimeError> {
        let verify = || auth.verify();
        match &self.io {
            LinkIo::V1(s) => s.send_data_authorized(payload, verify).await,
            LinkIo::V2(s) => s.send_data_authorized(payload, verify).await,
        }
    }

    async fn send_manifest(
        &self,
        manifest: &GroupManifest,
        auth: &WriteAuthority,
    ) -> Result<(), RuntimeError> {
        self.io
            .send_manifest_authorized(manifest, || auth.verify())
            .await
    }

    async fn send_rendezvous(
        &self,
        secrets: &V2GroupSecrets,
        group_id: &str,
        auth: &WriteAuthority,
    ) -> Result<(), RuntimeError> {
        self.io
            .send_rendezvous_authorized(secrets, group_id, || auth.verify())
            .await
    }
}

impl LinkIo {
    async fn send_manifest_authorized(
        &self,
        manifest: &GroupManifest,
        verify: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_group_manifest_authorized(manifest, verify).await,
            Self::V2(s) => s.send_group_manifest_authorized(manifest, verify).await,
        }
    }

    async fn send_rendezvous_authorized(
        &self,
        secrets: &V2GroupSecrets,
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

    /// Sends `0x05 PING` and reads until the matching pong, the peer's close, or an error.
    ///
    /// The peer answers the ping only after it has read every earlier frame, so a pong
    /// acknowledges the control frames written before it. Waiting for it also keeps the
    /// transport open until the peer is done, so closing never discards unread frames.
    async fn acknowledged(&self, cookie: u64, roster: &Mutex<Roster>) -> bool {
        let sent = match self {
            Self::V1(s) => s.send_ping(cookie).await,
            Self::V2(s) => s.send_ping(cookie).await,
        };
        if sent.is_err() {
            return false;
        }
        loop {
            let event = match self {
                Self::V1(s) => s.next_event_locked_now(roster).await,
                Self::V2(s) => s.next_event_locked_now(roster).await,
            };
            match event {
                Ok(Some(SessionEvent::PongReceived(got))) if got == cookie => return true,
                Ok(Some(SessionEvent::Closed { .. }) | None) | Err(_) => return false,
                Ok(Some(_)) => {}
            }
        }
    }

    /// Sends a graceful close within [`CLOSE_GRACE`], then shuts the session down.
    async fn finish(&self, reason: &str) {
        let _ = timeout(CLOSE_GRACE, async {
            match self {
                Self::V1(s) => s.send_close(1000, reason).await,
                Self::V2(s) => s.send_close(1000, reason).await,
            }
        })
        .await;
        match self {
            Self::V1(s) => s.shutdown(),
            Self::V2(s) => s.shutdown(),
        }
    }
}

/// Recipient and sender authority check evaluated against the pool's current book and CRL.
type AuthorityCheck =
    dyn Fn(&GroupBook, Option<&RevocationList>, &str) -> Result<(), RuntimeError> + Send + Sync;

/// Authority for one write, re-evaluated under the driver writer lock right before sealing.
///
/// Evaluation refreshes the pool state first (so a manifest or CRL change written by anyone
/// is seen, and the revocation sweep runs), then requires the link to still own its slot and
/// `check` to pass for the link's peer.
#[derive(Clone)]
struct WriteAuthority {
    inner: Arc<Inner>,
    link: Arc<Link>,
    check: Arc<AuthorityCheck>,
    denied: Arc<AtomicBool>,
}

impl WriteAuthority {
    fn new(inner: &Arc<Inner>, link: &Arc<Link>, check: Arc<AuthorityCheck>) -> Self {
        Self {
            inner: Arc::clone(inner),
            link: Arc::clone(link),
            check,
            denied: Arc::new(AtomicBool::new(false)),
        }
    }

    fn verify(&self) -> Result<(), RuntimeError> {
        let res = self.inner.write_authority(&self.link, &*self.check);
        if res.is_err() {
            self.denied.store(true, Ordering::Release);
        }
        res
    }

    fn with_check(&self, check: Arc<AuthorityCheck>) -> Self {
        Self {
            check,
            ..self.clone()
        }
    }

    fn was_denied(&self) -> bool {
        self.denied.load(Ordering::Acquire)
    }
}

/// The recipient is an active member, not revoked by the root CRL, and so is the local device.
fn recipient_ok(
    book: &GroupBook,
    group_id: &str,
    crl: Option<&RevocationList>,
    local_id: &str,
    peer: &str,
) -> Result<(), RuntimeError> {
    let manifest = book
        .manifest(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    if !is_active_member(manifest, local_id) || crl_revokes(crl, local_id) {
        return Err(CoreError::GroupMemberRevoked(local_id.to_owned()).into());
    }
    if !is_active_member(manifest, peer) || crl_revokes(crl, peer) {
        return Err(CoreError::GroupMemberRevoked(peer.to_owned()).into());
    }
    Ok(())
}

fn recipient_check(group_id: &str, local_id: &str) -> Arc<AuthorityCheck> {
    let (gid, local) = (group_id.to_owned(), local_id.to_owned());
    Arc::new(move |book, crl, peer| recipient_ok(book, &gid, crl, &local, peer))
}

/// [`recipient_ok`] plus live admin authority of the local device, for `0x0B` writes.
fn admin_check(group_id: &str, local_id: &str) -> Arc<AuthorityCheck> {
    let (gid, local) = (group_id.to_owned(), local_id.to_owned());
    Arc::new(move |book, crl, peer| {
        recipient_ok(book, &gid, crl, &local, peer)?;
        if book.is_group_admin(&gid, &local, current_unix_secs(), crl) {
            Ok(())
        } else {
            Err(CoreError::GroupUnauthorized("local device is not a group admin".to_owned()).into())
        }
    })
}

/// Fails when the local roster revokes the member of `manifest` named `peer`: a device the owner
/// revoked gets nothing from this host, whatever the manifest still lists.
fn roster_ok(roster: &Roster, manifest: &GroupManifest, peer: &str) -> Result<(), RuntimeError> {
    let revoked = manifest.members.iter().any(|m| {
        m.device_id == peer
            && core_group::roster_revokes_member(
                roster,
                peer,
                &m.static_pub,
                &m.relay_pub,
                &m.signing_pub_hash,
            )
    });
    if revoked {
        return Err(CoreError::GroupMemberRevoked(peer.to_owned()).into());
    }
    Ok(())
}

/// Fails when the local roster revokes the ordinarily paired peer `sender`.
fn sender_ok(roster: &Roster, sender: &str) -> Result<(), RuntimeError> {
    if roster.revokes_peer(sender) {
        return Err(CoreError::PeerRevoked(sender.to_owned()).into());
    }
    Ok(())
}

fn crl_revokes(crl: Option<&RevocationList>, device_id: &str) -> bool {
    crl.is_some_and(|c| c.revoked_devices.iter().any(|d| d == device_id))
}

/// Returns the persisted roster entry that admits `accepted` as an ordinary session: an
/// `Active` entry with the authenticated static key, no revoked entry with that key, a wire
/// floor the session meets, and, on Wire v2, a reconnect secret of that peer as the admitting
/// rendezvous secret ([`peer_v2_secrets`]).
fn ordinary_entry<'r>(roster: &'r Roster, accepted: &Accepted) -> Option<&'r RosterEntry> {
    roster.get(&accepted.peer_id).filter(|e| {
        e.state == PeerState::Active
            && e.static_pub == accepted.peer_static
            && e.min_wire_version <= accepted.wire()
            && roster.lookup_active_by_static(&e.static_pub).is_ok()
            && accepted.matched.as_ref().is_none_or(|m| {
                peer_v2_secrets(roster, e).any(|s| bool::from(s.reconnect_secret().ct_eq(&**m)))
            })
    })
}

/// An ordinary paired session target for an admin push: the roster key, a roster narrowed to
/// that entry, and the wire version its persisted floor and secrets select.
struct OrdinaryTarget {
    host_id: String,
    roster: Roster,
    wire: u8,
    /// The entry's own pair mailbox, dialed on `/v2/relay` hints (Wire v2 only).
    relay_mailbox: Option<Zeroizing<[u8; 32]>>,
    /// The member's manifest-pinned relay key, appended to other relay hints.
    relay_pub: String,
}

/// Resolves `member` to an `Active`, CRL-clean ordinary roster entry with a complete pin whose
/// static key equals the manifest pin. Wire v2 is used when the entry holds v2 secrets, Wire v1
/// when its floor allows it; otherwise the member has no usable ordinary session.
fn ordinary_target(roster: &Roster, member: &GroupMember) -> Option<OrdinaryTarget> {
    let static_pub = b64url_decode_array::<32>(&member.static_pub).ok()?;
    let (host_id, entry) = roster.entries().find(|(_, e)| {
        e.device_id == member.device_id
            && e.state == PeerState::Active
            && e.static_pub == static_pub
            && e.require_complete_pin().is_ok()
            && !roster.crl_revokes_entry(e)
    })?;
    let wire = if entry.v2_secrets.is_some() {
        2
    } else if entry.min_wire_version < 2 {
        1
    } else {
        return None;
    };
    let relay_mailbox = entry
        .v2_secrets
        .as_ref()
        .map(|s| Zeroizing::new(*s.mailbox_secret()));
    let host_id = host_id.clone();
    let mut narrowed = roster.clone();
    narrowed.retain_active(|key, _| key == host_id);
    Some(OrdinaryTarget {
        host_id,
        roster: narrowed,
        wire,
        relay_mailbox,
        relay_pub: member.relay_pub.clone(),
    })
}

/// Narrows the persisted roster to the ordinary entries of `group_id`'s live admins that a
/// session over `wire` can authenticate: root or co-admin per the stored manifest, CRL-clean,
/// static key and signing key equal to the manifest pins (so a merged sibling pin is never
/// verified against a different key), and a persisted floor `<= wire`.
fn admin_roster(
    persisted: &Roster,
    book: &GroupBook,
    group_id: &str,
    crl: Option<&RevocationList>,
    wire: u8,
    now: u64,
) -> Roster {
    let mut roster = persisted.clone();
    let Some(manifest) = book.manifest(group_id) else {
        roster.retain_active(|_, _| false);
        return roster;
    };
    roster.retain_active(|_, e| {
        let pinned = manifest.members.iter().any(|m| {
            m.device_id == e.device_id
                && b64url_decode_array::<32>(&m.static_pub).ok() == Some(e.static_pub)
                && e.signing_pub
                    .as_ref()
                    .is_some_and(|k| b64url_encode(&k.sha256_hash()) == m.signing_pub_hash)
        });
        pinned
            && e.min_wire_version <= wire
            && !crl_revokes(crl, &e.device_id)
            && book.is_group_admin(group_id, &e.device_id, now, crl)
    });
    roster
}

/// Which group secret admitted a Wire v2 sibling session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretKind {
    Pairwise,
    Bootstrap,
}

enum AcceptedIo {
    V1(Box<SessionDriver>),
    V2(Box<V2SessionDriver>),
}

/// One authenticated session not yet bound to a pool slot.
struct Accepted {
    io: AcceptedIo,
    peer_id: String,
    peer_static: [u8; 32],
    peer_groups: Option<Vec<GroupSeq>>,
    peer_group_v2: Option<bool>,
    peer_groups_v2: Option<Vec<tendril_core::group_v2::GroupSeqV2>>,
    peer_quorum_grant: Option<tendril_core::group_v2::QuorumGrant>,
    has_v1_grant: bool,
    matched_via_group_v2: bool,
    matched_group_v2_index: Option<usize>,
    pub(crate) matched_share_sid: Option<String>,
    pub(crate) share_expires_at: Option<u64>,
    pub(crate) pending_claimed_device: Option<(String, ClaimedShareDevice)>,
    exported: Option<V2PeerSecrets>,
    matched: Option<Zeroizing<[u8; 32]>>,
    /// On a session this side dialed: the host id it dialed and the signing key the host proved.
    dialed_host: Option<(String, HybridSigningPublicKey)>,
}

/// The signing key that a finished handshake pinned for `host_id` in the roster it dialed with.
fn proven_signing_key(
    roster: &Mutex<Roster>,
    host_id: &str,
) -> Option<(String, HybridSigningPublicKey)> {
    let roster = roster.lock().expect("dial roster lock poisoned");
    let signing_pub = roster.get(host_id)?.signing_pub.clone()?;
    Some((host_id.to_owned(), signing_pub))
}

/// The roster of one link: its peer, which the pool has just admitted. A session that this side
/// dialed looks its host up under the id it dialed, and that needs the signing key too.
fn link_roster(
    peer_id: &str,
    peer_static: [u8; 32],
    dialed_host: Option<&(String, HybridSigningPublicKey)>,
    signing_pub_hash: Option<&str>,
) -> Roster {
    let mut roster = Roster::new();
    let (id, signing_pub) = match dialed_host {
        Some((host_id, signing_pub)) => (host_id.as_str(), Some(signing_pub.clone())),
        None => (peer_id, None),
    };
    let (name, routes) = (peer_id.to_owned(), Vec::new());
    let _ = roster.insert_pinned_host(id.to_owned(), name, peer_static, signing_pub, 0, routes);
    if let Some(Ok(hash)) = signing_pub_hash.map(b64url_decode_array::<32>) {
        let _ = roster.pin_signing_hash(id, hash);
    }
    roster
}

impl Accepted {
    const fn wire(&self) -> u8 {
        match self.io {
            AcceptedIo::V1(_) => 1,
            AcceptedIo::V2(_) => 2,
        }
    }

    /// Not 1000: the peer may have a group stream on the session, and 1000 ends that cleanly.
    fn close(self) {
        let io = self.io;
        tokio::spawn(async move {
            let _ = timeout(CLOSE_GRACE, async {
                match io {
                    AcceptedIo::V1(mut s) => s.send_close(1001, "group session refused").await,
                    AcceptedIo::V2(mut s) => s.send_close(1001, "group session refused").await,
                }
            })
            .await;
        });
    }
}

/// One of [`MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER`] pending-commit slots of a peer, released
/// on drop.
struct PeerPendingSlot {
    counts: Arc<Mutex<HashMap<String, usize>>>,
    peer: String,
}

impl PeerPendingSlot {
    fn take(counts: &Arc<Mutex<HashMap<String, usize>>>, peer: &str) -> Option<Self> {
        let mut map = counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = map.entry(peer.to_owned()).or_insert(0);
        if *held >= MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER {
            return None;
        }
        *held += 1;
        Some(Self {
            counts: Arc::clone(counts),
            peer: peer.to_owned(),
        })
    }
}

impl Drop for PeerPendingSlot {
    fn drop(&mut self) {
        let mut map = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = map.get_mut(&self.peer) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                map.remove(&self.peer);
            }
        }
    }
}

/// Everything needed to admit or dial one active sibling, derived from the stored book.
struct MemberPin {
    device_id: String,
    name: String,
    static_pub: [u8; 32],
    signing_hash: [u8; 32],
    floor: u8,
    pairwise: Option<V2PeerSecrets>,
    bootstrap: Option<V2PeerSecrets>,
}

/// One sibling pin placed in an accepting roster.
struct PinRecord {
    static_pub: [u8; 32],
    floor: u8,
    secrets: Vec<(SecretKind, Zeroizing<[u8; 32]>)>,
}

/// Sibling pins placed in an accepting roster, indexed by `(group_id, device_id)`; tells which
/// group a session may belong to and which group secret admitted it.
#[derive(Default)]
struct PinIndex {
    pins: HashMap<(String, String), PinRecord>,
}

impl PinIndex {
    fn record(&mut self, group_id: &str, pin: &MemberPin) {
        let secrets = [
            (SecretKind::Pairwise, pin.pairwise.as_ref()),
            (SecretKind::Bootstrap, pin.bootstrap.as_ref()),
        ]
        .into_iter()
        .filter_map(|(kind, s)| Some((kind, Zeroizing::new(*s?.reconnect_secret()))))
        .collect();
        self.pins.insert(
            (group_id.to_owned(), pin.device_id.clone()),
            PinRecord {
                static_pub: pin.static_pub,
                floor: pin.floor,
                secrets,
            },
        );
    }

    /// Returns which secret of `peer`'s pin in `group_id` equals `matched`, if any.
    fn classify(&self, group_id: &str, peer: &str, matched: &[u8; 32]) -> Option<SecretKind> {
        let record = self.pins.get(&(group_id.to_owned(), peer.to_owned()))?;
        let mut found = None;
        for (kind, secret) in &record.secrets {
            if bool::from(secret.ct_eq(matched)) {
                found = Some(*kind);
            }
        }
        found
    }

    /// Decides whether a session authenticated as `peer` with `peer_static` over `wire` (and,
    /// on Wire v2, admitted under `matched`) belongs to `group_id`. `Some` carries the secret
    /// kind for Wire v2 and `None` inside it for Wire v1.
    fn route(
        &self,
        group_id: &str,
        peer: &str,
        peer_static: &[u8; 32],
        wire: u8,
        matched: Option<&[u8; 32]>,
    ) -> Option<Option<SecretKind>> {
        let record = self.pins.get(&(group_id.to_owned(), peer.to_owned()))?;
        if !bool::from(record.static_pub.ct_eq(peer_static)) {
            return None;
        }
        match (wire, matched) {
            (1, None) if record.floor < 2 => Some(None),
            (2, Some(m)) if record.floor >= 2 => self.classify(group_id, peer, m).map(Some),
            _ => None,
        }
    }
}

/// Adds `pin` to `roster` atomically: either every step succeeds or `roster` is unchanged.
///
/// An existing `Active` entry with the same static key only gains the pin's v2 secrets as
/// rendezvous alternates; any other existing entry is a conflict and the member is skipped. A
/// new entry is first built in a single-entry scratch roster, and a failure while publishing it
/// removes the partial entry, so the caller's roster is never cloned per pin.
fn add_pin(roster: &mut Roster, pin: &MemberPin) -> Result<(), RuntimeError> {
    let id = pin.device_id.as_str();
    if let Some(existing) = roster.get(id) {
        if existing.state != PeerState::Active || existing.static_pub != pin.static_pub {
            return Err(CoreError::PeerRevoked(id.to_owned()).into());
        }
        for secrets in [&pin.pairwise, &pin.bootstrap].into_iter().flatten() {
            roster.add_rendezvous_alternate(id, secrets.clone())?;
        }
        return Ok(());
    }
    build_pin_entry(&mut Roster::new(), pin)?;
    if let Err(err) = build_pin_entry(roster, pin) {
        roster.retain_active(|key, _| key != id);
        return Err(err);
    }
    Ok(())
}

fn build_pin_entry(roster: &mut Roster, pin: &MemberPin) -> Result<(), RuntimeError> {
    let id = pin.device_id.as_str();
    roster.insert_pinned_host(
        id.to_owned(),
        pin.name.clone(),
        pin.static_pub,
        None,
        0,
        Vec::new(),
    )?;
    roster.pin_signing_hash(id, pin.signing_hash)?;
    if pin.floor >= 2 {
        let (primary, alternate) = match (&pin.pairwise, &pin.bootstrap) {
            (Some(p), b) => (p.clone(), b.clone()),
            (None, Some(b)) => (b.clone(), None),
            (None, None) => {
                return Err(CoreError::IncompletePin(id.to_owned()).into());
            }
        };
        roster.upgrade_peer_to_v2(id, primary)?;
        if let Some(alt) = alternate {
            roster.add_rendezvous_alternate(id, alt)?;
        }
    }
    Ok(())
}

enum DialError {
    Offline(String),
    Failed(String),
}

/// The stored book, founding-root CRL, and local roster as one coherent authority view, plus live
/// slots.
///
/// Both files are tracked by stamp; on any change every slot is re-checked against the new view
/// in the same critical section.
struct PoolState {
    book: GroupBook,
    stamp: Option<RosterStamp>,
    crl: Option<RevocationList>,
    roster: Arc<Roster>,
    roster_stamp: Option<RosterStamp>,
    slots: HashMap<String, Arc<Link>>,
    readers: Readers<Link>,
}

#[cfg(test)]
type TestHook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// Test-only interleave points, fired synchronously and at most once each.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    after_pairwise_persist: TestHook,
    before_write: TestHook,
    staged_inbound: TestGate,
    committed_inbound: TestGate,
    inbound_done: TestGate,
    commit_timeout: Mutex<Option<Duration>>,
    before_read: TestGate,
    before_mailbox_bind: TestGate,
    after_mailbox_spawn: TestHook,
    before_pop: TestHook,
}

/// Test-only async interleave point: `(reached, release)`, used at most once.
#[cfg(test)]
type TestGate = Mutex<
    Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
>;

#[cfg(test)]
async fn fire_gate(gate: &TestGate) {
    let armed = gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((reached, release)) = armed {
        let _ = reached.send(());
        let _ = release.await;
    }
}

#[cfg(test)]
fn fire(hook: &TestHook) {
    let f = hook
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(f) = f {
        f();
    }
}

struct Inner {
    store: GatedStore,
    identity: Arc<EndpointIdentity>,
    local_id: String,
    group_id: String,
    root_id: String,
    root_pub: HybridSigningPublicKey,
    cfg: GroupPoolConfig,
    wake: Option<Arc<dyn WakeProvider>>,
    state: Mutex<PoolState>,
    peer_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    dial_sem: Semaphore,
    next_link_id: AtomicU64,
    events: HandOut<GroupEvent, Source>,
    changes: Changes,
    v2_state: V2ResponderState,
    admission: PreAuthRateLimiter,
    admin_sessions: Arc<Semaphore>,
    pending_commits: Arc<Semaphore>,
    pending_by_peer: Arc<Mutex<HashMap<String, usize>>>,
    closed: AtomicBool,
    closing: Mutex<bool>,
    close_notify: Arc<Notify>,
    /// The task of [`GroupPool::ensure_book_watcher`].
    watcher: Mutex<Option<AbortHandle>>,
    tasks: Mutex<Vec<AbortHandle>>,
    relay_mailboxes: Mutex<HashMap<String, MailboxListener>>,
    #[cfg(feature = "p2p-iroh")]
    p2p_mailboxes: Mutex<HashMap<String, P2pMailboxListener>>,
    #[cfg(test)]
    hooks: TestHooks,
}

#[cfg(feature = "p2p-iroh")]
pub(super) struct P2pMailboxListener {
    pub(super) relay_mode: P2pRelayMode,
    pub(super) secret: Zeroizing<[u8; 32]>,
    pub(super) secret_cell: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
    pub(super) task: AbortHandle,
    pub(super) retry_after: Option<Instant>,
}

#[cfg(feature = "p2p-iroh")]
pub(super) type P2pMailboxPlan = Vec<(String, P2pRelayMode, Zeroizing<[u8; 32]>)>;

/// One relay mailbox listener task, keyed in [`Inner::relay_mailboxes`] by kind and canonical
/// relay host.
pub(super) struct MailboxListener {
    pub(super) url: String,
    pub(super) secret: Option<Zeroizing<[u8; 32]>>,
    pub(super) task: AbortHandle,
    pub(super) retry_after: Option<Instant>,
}

/// One planned relay mailbox registration: `(key, url, group mailbox secret)`. A `None` secret
/// is the identity's `/v1/relay` mailbox.
pub(super) type MailboxPlan = Vec<(String, String, Option<Zeroizing<[u8; 32]>>)>;

/// `(relay_pub, canonical host)` pairs whose `/v1/relay` identity mailbox a pool of this
/// process holds, so two pools of one identity never displace each other on a relay.
static V1_MAILBOX_CLAIMS: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);

/// A held [`V1_MAILBOX_CLAIMS`] entry, released on drop.
pub(super) struct V1MailboxClaim((String, String));

impl V1MailboxClaim {
    pub(super) fn take(relay_pub: &str, host: &str) -> Option<Self> {
        let key = (relay_pub.to_owned(), host.to_owned());
        let inserted = V1_MAILBOX_CLAIMS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashSet::new)
            .insert(key.clone());
        inserted.then(|| Self(key))
    }
}

impl Drop for V1MailboxClaim {
    fn drop(&mut self) {
        let mut claims = V1_MAILBOX_CLAIMS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(claims) = claims.as_mut() {
            claims.remove(&self.0);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.close_notify.notify_waiters();
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for link in state.slots.values() {
            link.shutdown();
        }
        for (_, mailbox) in self
            .relay_mailboxes
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
        {
            mailbox.task.abort();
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

/// A pool's view of the state store, shut by [`GatedStore::close`].
///
/// Pool tasks reach the store through `spawn_blocking`, which an aborted task cannot cancel.
/// Every access holds the shared side of the gate for its whole duration (lock-file creation
/// included) and fails with [`RuntimeError::Closed`] once the gate is shut. [`GatedStore::close`]
/// takes the exclusive side, so it returns only after every in-flight access finished, and no
/// pool access touches the state directory after it returns.
#[derive(Clone)]
struct GatedStore {
    store: StateStore,
    shut: Arc<RwLock<bool>>,
}

impl GatedStore {
    fn new(store: StateStore) -> Self {
        Self {
            store,
            shut: Arc::new(RwLock::new(false)),
        }
    }

    fn close(&self) {
        *self
            .shut
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }

    fn run<T>(
        &self,
        f: impl FnOnce(&StateStore) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let shut = self
            .shut
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *shut {
            return Err(RuntimeError::Closed);
        }
        f(&self.store)
    }

    fn groups_stamp(&self) -> Result<Option<RosterStamp>, RuntimeError> {
        self.run(StateStore::groups_stamp)
    }

    fn roster_stamp(&self) -> Result<Option<RosterStamp>, RuntimeError> {
        self.run(StateStore::roster_stamp)
    }

    fn load_roster(&self) -> Result<Roster, RuntimeError> {
        self.run(StateStore::load_roster)
    }

    fn load_group_book(&self) -> Result<GroupBook, RuntimeError> {
        self.run(StateStore::load_group_book)
    }

    fn update_group_book<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut GroupBook) -> Result<T, RuntimeError>,
    {
        self.run(|store| store.update_group_book(f))
    }
}

/// Lazy full-mesh connection pool for one group, driven by the stored signed manifest.
#[derive(Clone)]
pub struct GroupPool {
    inner: Arc<Inner>,
}

impl GroupPool {
    /// Opens a pool for `group_id` using the manifest already stored in `store`.
    ///
    /// Fails closed when the group is unknown, the local device is not an active member, the
    /// group is not among the first [`MAX_LOCAL_GROUPS`] local member groups, or the identity
    /// `host_id` differs from its `device_id` (sibling sessions address peers by `device_id`).
    pub fn open(
        store: StateStore,
        identity: Arc<EndpointIdentity>,
        group_id: &str,
        config: GroupPoolConfig,
        wake: Option<Arc<dyn WakeProvider>>,
    ) -> Result<Self, RuntimeError> {
        let local_id = identity.device_id();
        require_group_identity(&identity)?;
        let stamp = store.groups_stamp()?;
        let book = store.load_group_book()?;
        let manifest = book
            .manifest(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        if !is_active_member(manifest, &local_id) {
            return Err(CoreError::GroupUnauthorized(format!(
                "{local_id} is not an active member of {group_id}"
            ))
            .into());
        }
        if !local_member_groups(&book, &local_id)
            .iter()
            .any(|g| g == group_id)
        {
            return Err(CoreError::GroupUnauthorized(format!(
                "more than {MAX_LOCAL_GROUPS} local groups"
            ))
            .into());
        }
        let root_id = root_device_of(&book, manifest)
            .ok_or_else(|| CoreError::GroupUnauthorized("founding root missing".to_owned()))?;
        let root_pub = book
            .root_signing_pub(group_id)
            .cloned()
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        let (roster, roster_stamp) = store.load_roster_with_stamp()?;
        let crl = core_group::root_crl(&roster, &root_id, &root_pub, Some(&local_id))?;
        let changes = Changes::new(store.changes());
        let v2_state = V2ResponderState::with_config(crate::v2_driver::V2ResponderConfig {
            padding: config.padding.clone(),
            ..crate::v2_driver::V2ResponderConfig::default()
        });
        let dials = config
            .max_concurrent_dials
            .clamp(1, MAX_CONCURRENT_GROUP_DIALS);
        let pool = Self {
            inner: Arc::new(Inner {
                store: GatedStore::new(store),
                identity,
                local_id,
                group_id: group_id.to_owned(),
                root_id,
                root_pub,
                dial_sem: Semaphore::new(dials),
                admission: PreAuthRateLimiter::new(config.pre_auth.clone()),
                admin_sessions: Arc::new(Semaphore::new(MAX_ADMIN_SESSIONS)),
                pending_commits: Arc::new(Semaphore::new(MAX_PENDING_BOOTSTRAP_COMMITS)),
                pending_by_peer: Arc::new(Mutex::new(HashMap::new())),
                cfg: config,
                wake,
                state: Mutex::new(PoolState {
                    book,
                    stamp,
                    crl,
                    roster: Arc::new(roster),
                    roster_stamp,
                    slots: HashMap::new(),
                    readers: Readers::new(),
                }),
                peer_locks: Mutex::new(HashMap::new()),
                next_link_id: AtomicU64::new(1),
                events: HandOut::new(),
                changes,
                v2_state,
                closed: AtomicBool::new(false),
                closing: Mutex::new(false),
                close_notify: Arc::new(Notify::new()),
                watcher: Mutex::new(None),
                tasks: Mutex::new(Vec::new()),
                relay_mailboxes: Mutex::new(HashMap::new()),
                #[cfg(feature = "p2p-iroh")]
                p2p_mailboxes: Mutex::new(HashMap::new()),
                #[cfg(test)]
                hooks: TestHooks::default(),
            }),
        };
        pool.ensure_book_watcher();
        Ok(pool)
    }

    /// Applies book and root CRL changes written outside this pool (another process, a manifest
    /// ingested over an ordinary session, or a CRL ingested into the roster) promptly:
    /// membership events and the revocation sweep.
    ///
    /// A pool opened outside a Tokio runtime starts the watcher on its first runtime-bound call
    /// (`serve`, `accept`, `broadcast`, `sync`, `ingest_manifest`, `poll_event`, or an inbound
    /// session routed by a hub). One watcher runs at a time. It ends with its runtime, and the next
    /// such call then starts another on the runtime of that call.
    fn ensure_book_watcher(&self) {
        if self.is_closed() {
            return;
        }
        let mut watcher = self
            .inner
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
        self.inner.changes.note_view();
        let weak = Arc::downgrade(&self.inner);
        let fallback = self
            .inner
            .cfg
            .power_profile
            .group_watch_fallback_interval(self.inner.cfg.relay_listen);
        let task = runtime.spawn(async move {
            let store_notify = store_change_notifier();
            let mut last_seq = store_change_seq();
            let mut first_pass = true;
            loop {
                if !first_pass {
                    let notified = store_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    if inner.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let close_notify = Arc::clone(&inner.close_notify);
                    drop(inner);
                    let closed = close_notify.notified();
                    tokio::pin!(closed);
                    closed.as_mut().enable();
                    if weak
                        .upgrade()
                        .is_none_or(|inner| inner.closed.load(Ordering::Acquire))
                    {
                        return;
                    }
                    if store_change_seq() == last_seq {
                        tokio::select! {
                            biased;
                            () = &mut closed => return,
                            () = &mut notified => {}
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
                let mut st = inner.lock_state();
                let refreshed = inner.refresh_locked(&mut st);
                let plan = match &refreshed {
                    Ok(()) => inner.relay_mailbox_plan_locked(&st),
                    Err(err) => {
                        tracing::debug!(error = %err, "group book refresh failed");
                        MailboxPlan::new()
                    }
                };
                #[cfg(feature = "p2p-iroh")]
                let p2p_plan = match &refreshed {
                    Ok(()) => inner.p2p_v2_plan_locked(&st),
                    Err(_) => Vec::new(),
                };
                drop(st);
                inner.reconcile_relay_mailboxes(plan);
                #[cfg(feature = "p2p-iroh")]
                inner.reconcile_p2p_mailboxes(p2p_plan);
            }
        });
        *watcher = Some(task.abort_handle());
        self.inner.track(task.abort_handle());
    }

    /// Returns the group id this pool serves.
    #[must_use]
    pub fn group_id(&self) -> &str {
        &self.inner.group_id
    }

    /// Reports whether [`Self::close`] was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Returns a copy of the stored manifest.
    pub fn manifest(&self) -> Result<GroupManifest, RuntimeError> {
        let (book, ..) = self.inner.view()?;
        book.manifest(&self.inner.group_id)
            .cloned()
            .ok_or_else(|| CoreError::GroupNotFound(self.inner.group_id.clone()).into())
    }

    /// Returns the device ids with a live session slot.
    #[must_use]
    pub fn connected_peers(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .inner
            .lock_state()
            .slots
            .iter()
            .filter(|(_, l)| !l.is_closed())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Fans `payload` out to every active non-self member holding `group.recv:<group_id>`.
    ///
    /// The local member must hold `cap` (default `group.send:<group_id>`). Healthy sessions are
    /// reused; missing ones are dialed concurrently (bounded by
    /// [`MAX_CONCURRENT_GROUP_DIALS`]). A failing peer is isolated into `offline` or `failed`.
    /// Sender and recipient authority are re-checked right before each write, and a revocation
    /// cancels queued and in-flight writes to the revoked peer.
    ///
    /// `delivered` means written to the connection, not received by the app. A process that ends
    /// right after should use [`Self::broadcast_acknowledged`]; if end-to-end delivery matters,
    /// let the receiver answer it.
    pub async fn broadcast(
        &self,
        cap: Option<&str>,
        payload: &[u8],
    ) -> Result<BroadcastReport, RuntimeError> {
        self.fan_out(cap, payload, None).await
    }

    /// [`Self::broadcast`] for a caller that closes the pool right after, such as a one-shot
    /// process.
    ///
    /// A peer is listed in `delivered` only after its session answers a `0x05 PING` sent behind
    /// the frame. That proves the peer's session read both frames, not that the group accepted or
    /// delivered the message to the application. A peer that does not answer within `ack_timeout`
    /// is listed in `failed` and may or may not have the frame.
    ///
    /// A peer queues at most 8 pending `0x06 PONG` replies, so more than 8 concurrent calls
    /// sharing one link can drop older cookies and report `failed` even when the peer read the
    /// frame.
    pub async fn broadcast_acknowledged(
        &self,
        cap: Option<&str>,
        payload: &[u8],
        ack_timeout: Duration,
    ) -> Result<BroadcastReport, RuntimeError> {
        self.fan_out(cap, payload, Some(ack_timeout)).await
    }

    async fn fan_out(
        &self,
        cap: Option<&str>,
        payload: &[u8],
        ack_timeout: Option<Duration>,
    ) -> Result<BroadcastReport, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        if payload.len() > MAX_PADDED_PAYLOAD_LEN {
            return Err(RuntimeError::FrameTooLarge {
                size: payload.len(),
                max: MAX_PADDED_PAYLOAD_LEN,
            });
        }
        let gid = self.inner.group_id.clone();
        let send_cap = match cap {
            Some(raw) => Capability::parse(raw)?,
            None => Capability::parse(&format!("group.send:{gid}"))?,
        };
        let recv_cap = Capability::parse(&format!("group.recv:{gid}"))?;
        let now = current_unix_secs();
        let (book, crl, roster) = self.inner.view()?;
        book.authorize_group(&gid, &self.inner.local_id, &send_cap, now, crl.as_ref())?;
        let manifest = book
            .manifest(&gid)
            .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
        let targets: Vec<GroupMember> = manifest
            .members
            .iter()
            .filter(|m| m.device_id != self.inner.local_id)
            .filter(|m| {
                roster_ok(&roster, manifest, &m.device_id).is_ok()
                    && book
                        .authorize_group(&gid, &m.device_id, &recv_cap, now, crl.as_ref())
                        .is_ok()
            })
            .cloned()
            .collect();
        let local_id = self.inner.local_id.clone();
        let check: Arc<AuthorityCheck> = Arc::new(move |book, crl, peer| {
            let now = current_unix_secs();
            book.authorize_group(&gid, &local_id, &send_cap, now, crl)?;
            book.authorize_group(&gid, peer, &recv_cap, now, crl)?;
            Ok(())
        });
        let results = futures_util::future::join_all(targets.into_iter().map(|member| {
            let inner = Arc::clone(&self.inner);
            let check = Arc::clone(&check);
            async move {
                let mut used = None;
                let mut outcome = inner
                    .deliver(&member, check, |link, auth| {
                        used = Some(Arc::clone(&link));
                        async move { link.send_data(payload, &auth).await }
                    })
                    .await;
                if let (Delivery::Delivered, Some(link), Some(limit)) =
                    (&outcome, used, ack_timeout)
                {
                    let cookie = inner.next_link_id.fetch_add(1, Ordering::Relaxed);
                    if !timeout(limit, link.acknowledged(cookie))
                        .await
                        .unwrap_or(false)
                    {
                        outcome = Delivery::Failed("message not acknowledged".to_owned());
                    }
                }
                (member.device_id, outcome)
            }
        }))
        .await;
        let report = into_report(results);
        for peer in &report.offline {
            self.inner.nudge(peer).await;
        }
        Ok(report)
    }

    /// Pushes the stored manifest (and, when the local device is an admin, the current
    /// rendezvous key) to every active member not revoked by the root CRL.
    ///
    /// A member with a live pool link receives the frames on it. A member without one that is
    /// an `Active`, CRL-clean ordinarily paired peer with the manifest's static key receives them
    /// over a fresh ordinary session (persisted secrets and floor), which carries only these
    /// control frames and then closes: this is how a Wire v2 member that holds the manifest but
    /// not the current key is onboarded. Any other member is dialed as a sibling.
    ///
    /// Each frame is written only if, under the writer lock, the recipient is still an active,
    /// CRL-clean member (and, for the key, the local device is still an admin). A member with a
    /// live pool link counts as delivered once the frames are written to it. Over an ordinary
    /// session, `delivered` means an answer was awaited: the member counts as delivered only once
    /// it answers a ping sent after the frames, which it does after reading them. A member driven
    /// through a host binding answers only while the host polls that session, so the host must
    /// keep polling until the session closes; the wait is bounded (10 s at least, longer when the
    /// dial or write budget is).
    pub async fn sync(&self) -> Result<BroadcastReport, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        let gid = self.inner.group_id.clone();
        let local_id = self.inner.local_id.clone();
        let now = current_unix_secs();
        let (book, crl, roster) = self.inner.view()?;
        let manifest = book
            .manifest(&gid)
            .cloned()
            .ok_or_else(|| CoreError::GroupNotFound(gid.clone()))?;
        let admin_secrets = book
            .is_group_admin(&gid, &local_id, now, crl.as_ref())
            .then(|| book.secrets(&gid).cloned())
            .flatten()
            .filter(|s| s.seq() == manifest.seq);
        let targets: Vec<GroupMember> = manifest
            .members
            .iter()
            .filter(|m| m.device_id != local_id)
            .filter(|m| {
                recipient_ok(&book, &gid, crl.as_ref(), &local_id, &m.device_id).is_ok()
                    && roster_ok(&roster, &manifest, &m.device_id).is_ok()
            })
            .cloned()
            .collect();
        let recipient = recipient_check(&gid, &local_id);
        let admin = admin_check(&gid, &local_id);
        let results = futures_util::future::join_all(targets.into_iter().map(|member| {
            let inner = Arc::clone(&self.inner);
            let manifest = manifest.clone();
            let admin_secrets = admin_secrets.clone();
            let gid = gid.clone();
            let recipient = Arc::clone(&recipient);
            let admin = Arc::clone(&admin);
            let ordinary = inner
                .healthy_link(&member.device_id)
                .is_none()
                .then(|| ordinary_target(&roster, &member))
                .flatten();
            async move {
                let outcome = match ordinary {
                    Some(target) => {
                        inner
                            .deliver_control(
                                &member,
                                target,
                                &manifest,
                                admin_secrets.as_ref(),
                                recipient,
                                admin,
                            )
                            .await
                    }
                    None => {
                        inner
                            .deliver(&member, recipient, |link, auth| async move {
                                link.send_manifest(&manifest, &auth).await?;
                                if let Some(secrets) = &admin_secrets {
                                    let auth = auth.with_check(admin);
                                    link.send_rendezvous(secrets, &gid, &auth).await?;
                                }
                                Ok(())
                            })
                            .await
                    }
                };
                (member.device_id, outcome)
            }
        }))
        .await;
        Ok(into_report(results))
    }

    /// Verifies and ingests `manifest` as an explicit administrative push, then sweeps sessions
    /// of any newly revoked member.
    pub async fn ingest_manifest(
        &self,
        manifest: &GroupManifest,
    ) -> Result<GroupIngestOutcome, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        self.inner.apply_manifest("local", manifest, true).await
    }

    /// Waits up to `wait` for the next inbound event.
    ///
    /// Data is checked when it is handed out. What waits from a member that was revoked or
    /// removed, or that lost `group.send`, is dropped, and one [`GroupEvent::Audit`] event gives the
    /// number. A manifest that only ran out since drops nothing.
    ///
    /// Poll what you need before you [`Self::close`] the pool: a closed pool hands out no message.
    /// Its other events still come out, then `None`.
    pub async fn poll_event(&self, wait: Duration) -> Option<GroupEvent> {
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

    /// Checks whether `peer_id` currently holds `cap` in the stored manifest and is revoked
    /// neither by the root CRL nor in the local roster.
    pub fn authorize_peer(&self, peer_id: &str, cap: &str) -> Result<(), RuntimeError> {
        let cap = Capability::parse(cap)?;
        let (book, crl, roster) = self.inner.view()?;
        book.authorize_group(
            &self.inner.group_id,
            peer_id,
            &cap,
            current_unix_secs(),
            crl.as_ref(),
        )?;
        match book.manifest(&self.inner.group_id) {
            Some(m) if peer_id != self.inner.local_id => roster_ok(&roster, m, peer_id),
            _ => Ok(()),
        }
    }

    /// Accepts one inbound stream through this pool's pre-auth admission limiter.
    ///
    /// A sibling session (the initiator advertises exactly this group, and the peer is an
    /// active member authenticated against the stored manifest alone) is installed. Any other
    /// session is admitted only as an ordinary admin control session from this group's root or
    /// live co-admin, authenticated against its persisted ordinary roster entry and floor; it
    /// is served in the background, ingests only this group's `0x0A` and `0x0B`, never
    /// delivers application data, and closes on peer close or after
    /// [`ADMIN_SESSION_IDLE_TIMEOUT`] without a control frame. Everything else is refused.
    ///
    /// Returns the authenticated peer `device_id`.
    pub async fn accept(&self, stream: Box<dyn PathStream>) -> Result<String, RuntimeError> {
        self.inner.ensure_open()?;
        self.ensure_book_watcher();
        let guard = self.inner.admission.try_acquire_for_stream(
            stream.provider_id(),
            stream.peer_ip(),
            stream.peer_transport_id().as_deref(),
        )?;
        Arc::clone(&self.inner).accept_stream(stream, guard).await
    }

    /// Spawns an accept loop over `listener`. Each stream must obtain a pre-auth admission slot
    /// before a handshake task is spawned for it.
    pub fn serve(&self, listener: Box<dyn PathListener>) {
        self.ensure_book_watcher();
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(accept_loop(weak, listener, true));
        self.inner.track(handle.abort_handle());
    }

    /// Closes every live session slot while keeping the pool open for later dials and accepts.
    pub fn disconnect_all(&self) {
        let links: Vec<Arc<Link>> = self
            .inner
            .lock_state()
            .slots
            .drain()
            .map(|(_, l)| l)
            .collect();
        for link in links {
            link.close_transport();
        }
    }

    /// Closes every session slot and stops accepting; further operations fail.
    ///
    /// Poll what you need before you close: the messages that still wait are dropped, and
    /// [`Self::poll_event`] gives one audit event with their number.
    ///
    /// A poll that starts after a revocation is stored or the pool is closed hands out no message
    /// that the revocation or close refuses. One that runs at that moment can still return what it
    /// had already taken.
    ///
    /// Returns only after every in-flight state store access of this pool finished, and the pool
    /// touches the state directory no more afterwards.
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
        for (_, mailbox) in self
            .inner
            .relay_mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
        {
            mailbox.task.abort();
        }
        #[cfg(feature = "p2p-iroh")]
        for (_, mailbox) in self
            .inner
            .p2p_mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
        {
            *mailbox
                .secret_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            mailbox.task.abort();
        }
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
}

/// Accepts streams from `listener` into the pool. Each stream must obtain a pre-auth admission
/// slot before a handshake task is spawned for it. With `retry`, an accept error is retried;
/// without it, the loop ends when the listener reports [`RuntimeError::Closed`].
async fn accept_loop(weak: Weak<Inner>, mut listener: Box<dyn PathListener>, retry: bool) {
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
                tracing::debug!(error = %err, "group inbound session not admitted");
                let _ = stream.close().await;
                continue;
            }
        };
        let task = tokio::spawn(async move {
            if let Err(err) = Arc::clone(&inner).accept_stream(stream, guard).await {
                tracing::debug!(error = %err, "group inbound session refused");
            }
        });
        if let Some(inner) = weak.upgrade() {
            inner.track(task.abort_handle());
        }
    }
}

fn into_report(results: Vec<(String, Delivery)>) -> BroadcastReport {
    let mut report = BroadcastReport::default();
    for (peer, outcome) in results {
        match outcome {
            Delivery::Delivered => report.delivered.push(peer),
            Delivery::Offline => report.offline.push(peer),
            Delivery::Failed(err) => report.failed.push((peer, err)),
        }
    }
    report.delivered.sort();
    report.offline.sort();
    report.failed.sort();
    report
}

enum Delivery {
    Delivered,
    Offline,
    Failed(String),
}

/// An inbound session authenticated by [`GroupHub::accept`].
pub enum InboundSession {
    /// A sibling session installed in the pool for `group_id`.
    Group {
        group_id: String,
        peer_device_id: String,
    },
    /// An ordinary Wire v1 session from an `Active` paired peer, with the persisted roster and
    /// stamp it was admitted against.
    OrdinaryV1 {
        session: SessionDriver,
        roster: Roster,
        stamp: Option<RosterStamp>,
    },
    /// An ordinary Wire v2 session from an `Active` paired peer, already store-backed.
    OrdinaryV2 { session: V2SessionDriver },
}

/// Inbound dispatcher for every local group plus ordinary paired sessions on one listener.
///
/// Each handshake authenticates against one snapshot: the persisted roster and group book are
/// read once, and the persisted roster is extended in memory with the group-scoped sibling pins
/// of every open pool whose wire floor matches the session's wire version (on Wire v1, persisted
/// entries with a Wire v2 floor are left out). A session is installed in a pool only when the
/// initiator advertises exactly that one local group in `SessionHello.groups`, the peer is an
/// active pinned member of it with the pinned static key, and (on Wire v2) it was admitted under
/// that member's pairwise or bootstrap secret for that group; the pool then re-checks it. Every
/// other session is ordinary and is returned only when the peer is an `Active` entry of the
/// persisted roster with the same static key, a persisted wire floor the session meets, and (on
/// Wire v2) that entry's own secret, so siblings never pass as ordinary peers and a gossip
/// summary never diverts an ordinary peer.
pub struct GroupHub {
    store: StateStore,
    identity: Arc<EndpointIdentity>,
    config: GroupPoolConfig,
    wake: Option<Arc<dyn WakeProvider>>,
    pools: Mutex<BTreeMap<String, GroupPool>>,
    pools_v2: Mutex<BTreeMap<String, GroupPoolV2>>,
    edge_cache: Arc<Mutex<EdgePeerSecretCache>>,
    routed_mesh_groups: Mutex<BTreeSet<String>>,
    #[cfg(feature = "webrtc")]
    webrtc_upgrade: Option<crate::providers::webrtc::WebRtcUpgradeHandle>,
}

impl GroupHub {
    /// Creates a hub; pools are opened by [`Self::sync`] and [`Self::sync_v2`].
    #[must_use]
    pub fn new(
        store: StateStore,
        identity: Arc<EndpointIdentity>,
        config: GroupPoolConfig,
        wake: Option<Arc<dyn WakeProvider>>,
    ) -> Self {
        Self {
            store,
            identity,
            config,
            wake,
            pools: Mutex::new(BTreeMap::new()),
            pools_v2: Mutex::new(BTreeMap::new()),
            edge_cache: Arc::new(Mutex::new(EdgePeerSecretCache::new())),
            routed_mesh_groups: Mutex::new(BTreeSet::new()),
            #[cfg(feature = "webrtc")]
            webrtc_upgrade: None,
        }
    }

    /// Configures an optional host-side [`crate::providers::webrtc::WebRtcUpgradeHandle`]
    /// for accepted ordinary sessions.
    #[cfg(feature = "webrtc")]
    #[must_use]
    pub fn with_webrtc_upgrade_handle(
        mut self,
        handle: crate::providers::webrtc::WebRtcUpgradeHandle,
    ) -> Self {
        self.webrtc_upgrade = Some(handle);
        self
    }

    /// Opens a pool for every stored group the local device is an active member of (at most
    /// [`MAX_LOCAL_GROUPS`]) and closes pools for groups it left. Returns only the newly opened
    /// pools.
    pub fn sync(&self) -> Result<Vec<GroupPool>, RuntimeError> {
        let book = self.store.load_group_book()?;
        let local_id = self.identity.device_id();
        let wanted = local_member_groups(&book, &local_id);
        let mut pools = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale: Vec<String> = pools
            .keys()
            .filter(|id| !wanted.contains(id))
            .cloned()
            .collect();
        for id in stale {
            if let Some(pool) = pools.remove(&id) {
                pool.close();
            }
        }
        let mut opened = Vec::new();
        for id in wanted {
            if pools.get(&id).is_some_and(|p| !p.is_closed()) {
                continue;
            }
            pools.remove(&id);
            match GroupPool::open(
                self.store.clone(),
                Arc::clone(&self.identity),
                &id,
                self.config.clone(),
                self.wake.clone(),
            ) {
                Ok(pool) => {
                    opened.push(pool.clone());
                    pools.insert(id, pool);
                }
                Err(err) => tracing::debug!(group = %id, error = %err, "group pool not opened"),
            }
        }
        Ok(opened)
    }

    /// Returns the open pools.
    #[must_use]
    pub fn pools(&self) -> Vec<GroupPool> {
        self.pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Returns the open pool for `group_id`.
    #[must_use]
    pub fn pool(&self, group_id: &str) -> Option<GroupPool> {
        self.pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(group_id)
            .cloned()
    }

    /// Opens a [`GroupPoolV2`] for every v2 group the local device holds (sharing the shared
    /// `MAX_LOCAL_GROUPS` cap across v1 and v2) and closes stale v2 pools.
    pub fn sync_v2(&self) -> Result<Vec<GroupPoolV2>, RuntimeError> {
        let book = self.store.load_group_book()?;
        let local_id = self.identity.device_id();
        let wanted = v2_gossip::local_v2_groups(
            &book,
            &local_id,
            self.identity.static_key().public_bytes(),
            current_unix_secs(),
        );
        let routed = self
            .routed_mesh_groups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut pools = self
            .pools_v2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale: Vec<String> = pools
            .keys()
            .filter(|id| !wanted.contains(id))
            .cloned()
            .collect();
        for id in stale {
            if let Some(pool) = pools.remove(&id) {
                pool.close();
            }
        }
        let mut opened = Vec::new();
        for id in wanted {
            if pools.get(&id).is_some_and(|p| !p.is_closed()) {
                continue;
            }
            pools.remove(&id);
            let mut cfg = self.config.clone();
            if routed.contains(&id) {
                cfg.mesh_routes_edges = true;
            }
            match GroupPoolV2::open_with_edge_cache(
                self.store.clone(),
                Arc::clone(&self.identity),
                &id,
                cfg,
                self.wake.clone(),
                Arc::clone(&self.edge_cache),
            ) {
                Ok(pool) => {
                    opened.push(pool.clone());
                    pools.insert(id, pool);
                }
                Err(err) => {
                    tracing::debug!(group = %id, error = %err, "group v2 pool not opened");
                }
            }
        }
        Ok(opened)
    }

    /// Returns the open v2 pools.
    #[must_use]
    pub fn pools_v2(&self) -> Vec<GroupPoolV2> {
        self.pools_v2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Returns the open v2 pool for `group_id`.
    #[must_use]
    pub fn pool_v2(&self, group_id: &str) -> Option<GroupPoolV2> {
        self.pools_v2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(group_id)
            .cloned()
    }

    /// Updates `mesh_routes_edges` for `group_id` on the hub and its open v2 pool, if any.
    pub fn set_mesh_routes_edges(&self, group_id: &str, enabled: bool) -> Result<(), RuntimeError> {
        {
            let mut routed = self
                .routed_mesh_groups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if enabled {
                routed.insert(group_id.to_owned());
            } else {
                routed.remove(group_id);
            }
        }
        if let Some(pool) = self.pool_v2(group_id) {
            pool.set_mesh_routes_edges(enabled)?;
        }
        Ok(())
    }

    /// Returns the shared endpoint-wide [`EdgePeerSecretCache`].
    #[must_use]
    pub fn edge_cache(&self) -> Arc<Mutex<EdgePeerSecretCache>> {
        Arc::clone(&self.edge_cache)
    }

    /// Authenticates one inbound session stream and routes it (see the type docs).
    ///
    /// `rate_limiter` and `guard` are the caller's pre-auth limiter and the half-open slot it
    /// already holds for this stream; failed handshakes are charged to the limiter.
    pub async fn accept(
        &self,
        mut stream: Box<dyn PathStream>,
        v2_state: &V2ResponderState,
        rate_limiter: Option<&PreAuthRateLimiter>,
        guard: Option<HalfOpenGuard>,
    ) -> Result<InboundSession, RuntimeError> {
        let peeked = timeout(
            DEFAULT_PRE_AUTH_TIMEOUT,
            peek_exact(stream.as_mut(), PREAMBLE_LEN),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("session preamble read timed out"))??;
        let preamble = Preamble::decode(&peeked[..PREAMBLE_LEN])?;
        if preamble.intent != Intent::Session {
            return Err(RuntimeError::Protocol(
                "inbound dispatch accepts session intents only".to_owned(),
            ));
        }
        let stream: Box<dyn PathStream> = Box::new(PrefixedPathStream::new(stream, peeked));
        let wire = if preamble.version >= 2 { 2 } else { 1 };
        let now = current_unix_secs();
        let store = self.store.clone();
        let (mut combined, book) =
            blocking(move || Ok((store.load_roster()?, store.load_group_book()?))).await?;
        let persisted_roster = combined.clone();
        let local_id = self.identity.device_id();
        let local_static = *self.identity.static_key().public_bytes();
        let mut index = PinIndex::default();
        let pools: Vec<GroupPool> = self
            .pools()
            .into_iter()
            .filter(|p| !p.is_closed())
            .collect();
        let pools_v2: Vec<GroupPoolV2> = self
            .pools_v2()
            .into_iter()
            .filter(|p| !p.is_closed())
            .collect();
        // Root CRLs are resolved from the full persisted roster before the wire floor narrows it.
        let crls: Vec<_> = pools
            .iter()
            .map(|pool| {
                core_group::root_crl(
                    &combined,
                    &pool.inner.root_id,
                    &pool.inner.root_pub,
                    Some(&local_id),
                )
            })
            .collect();
        if wire < 2 {
            combined.retain_active(|_, e| e.min_wire_version < 2);
        }
        for (pool, crl) in pools.iter().zip(crls) {
            let gid = pool.group_id();
            let floor_wire = book
                .manifest(gid)
                .map(|m| if m.min_wire_version >= 2 { 2 } else { 1 });
            if floor_wire != Some(wire) {
                continue;
            }
            let crl = match crl {
                Ok(crl) => crl,
                Err(err) => {
                    tracing::debug!(group = %gid, error = %err, "group pins skipped");
                    continue;
                }
            };
            let pins = match group_pins(&book, gid, &local_id, crl.as_ref(), &persisted_roster, now)
            {
                Ok(pins) => pins,
                Err(err) => {
                    tracing::debug!(group = %gid, error = %err, "group pins skipped");
                    continue;
                }
            };
            for pin in pins {
                match add_pin(&mut combined, &pin) {
                    Ok(()) => index.record(gid, &pin),
                    Err(err) => {
                        tracing::debug!(peer = %pin.device_id, error = %err, "group member skipped");
                    }
                }
            }
        }
        let mut v2_v1_index: HashSet<(String, String)> = HashSet::new();
        let (v2_candidates, v2_meta) = if wire >= 2 && !pools_v2.is_empty() {
            let mut routed = BTreeSet::new();
            let mut open_v2 = BTreeSet::new();
            for pool in &pools_v2 {
                open_v2.insert(pool.group_id().to_owned());
                if pool.mesh_routes_edges() {
                    routed.insert(pool.group_id().to_owned());
                }
            }
            let cache = self
                .edge_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (cands, meta) = v2_gossip::build_group_v2_msg1_candidates(
                &book,
                &cache,
                &local_id,
                &local_static,
                &routed,
                None,
                now,
            );
            let mut filtered_cands = Vec::new();
            let mut filtered_meta = Vec::new();
            for (cand, m) in cands.into_iter().zip(meta) {
                if open_v2.contains(&m.0)
                    && !v2_gossip::candidate_revoked(&persisted_roster, &book, &m)
                {
                    filtered_cands.push(cand);
                    filtered_meta.push(m);
                }
            }
            (filtered_cands, filtered_meta)
        } else {
            if wire == 1 {
                for pool in &pools_v2 {
                    let gid = pool.group_id();
                    let Some(manifest) = book.manifest_v2(gid) else {
                        continue;
                    };
                    if manifest.min_wire_version != 1 {
                        continue;
                    }
                    let Some((local_mode, true)) =
                        v2_gossip::local_group_mode(&book, gid, &local_id, &local_static, now)
                    else {
                        continue;
                    };
                    let active_crl = book.active_crl_v2(gid);
                    let mesh_routes = pool.mesh_routes_edges();
                    for member in &manifest.members {
                        if member.device_id == local_id
                            || manifest
                                .revoked_members
                                .iter()
                                .any(|r| r == &member.device_id)
                            || active_crl.is_some_and(|c| {
                                c.revoked_devices.iter().any(|r| r == &member.device_id)
                            })
                            || v2_gossip::roster_revokes(&persisted_roster, member)
                        {
                            continue;
                        }
                        if v2_gossip::direction_allows_connect(
                            local_mode,
                            true,
                            member.mode,
                            true,
                            false,
                            mesh_routes,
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
                        if let Some(existing) = combined
                            .entries()
                            .find(|(_, e)| e.state == PeerState::Active && e.static_pub == pk)
                            .map(|(k, _)| k.clone())
                        {
                            let _ = existing;
                            v2_v1_index.insert((gid.to_owned(), member.device_id.clone()));
                            continue;
                        }
                        if combined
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
                            let _ = combined.pin_signing_hash(&member.device_id, sh);
                            v2_v1_index.insert((gid.to_owned(), member.device_id.clone()));
                        }
                    }
                }
            }
            (Vec::new(), Vec::new())
        };
        drop(book);
        #[cfg(feature = "webrtc")]
        let v1_webrtc_handle = self
            .webrtc_upgrade
            .as_ref()
            .or_else(|| v2_state.webrtc_upgrade_handle())
            .cloned();
        #[cfg_attr(not(feature = "webrtc"), allow(unused_mut))]
        // The hub is the endpoint's ordinary listener: it may refuse a known ordinary peer.
        // Group pins, rendezvous alternates, and group-v2 candidates are silent in core.
        let mut accepted = accept_handshake_with_group_v2(
            stream,
            &self.identity,
            combined,
            preamble.version,
            v2_state,
            rate_limiter,
            guard,
            Some(v2_state.effective_refusal(rate_limiter)),
            v2_candidates,
            #[cfg(feature = "webrtc")]
            v1_webrtc_handle.as_ref(),
        )
        .await?;

        if let Some(ref groups_v2) = accepted.peer_groups_v2 {
            let [only] = groups_v2.as_slice() else {
                accepted.close();
                return Err(CoreError::GroupUnauthorized(
                    "groups_v2 must contain exactly one entry".to_owned(),
                )
                .into());
            };
            let Some(pool) = pools_v2.iter().find(|p| p.group_id() == only.group_id) else {
                let gid = only.group_id.clone();
                accepted.close();
                return Err(CoreError::GroupNotFound(gid).into());
            };
            if accepted.peer_group_v2 != Some(true)
                || accepted.peer_groups.is_some()
                || accepted.has_v1_grant
            {
                accepted.close();
                return Err(CoreError::GroupUnauthorized(
                    "group v2 session requires group_v2: true and no v1 grant/groups".to_owned(),
                )
                .into());
            }
            let admit_kind = if accepted.wire() >= 2 {
                if accepted.matched_via_group_v2 {
                    let Some(idx) = accepted.matched_group_v2_index else {
                        accepted.close();
                        return Err(CoreError::GroupUnauthorized(
                            "missing matched group_v2 candidate index".to_owned(),
                        )
                        .into());
                    };
                    let Some((cand_gid, kind)) = v2_meta.get(idx) else {
                        accepted.close();
                        return Err(CoreError::GroupUnauthorized(
                            "invalid matched group_v2 candidate index".to_owned(),
                        )
                        .into());
                    };
                    if cand_gid != &only.group_id {
                        accepted.close();
                        return Err(CoreError::GroupUnauthorized(
                            "group_v2 candidate does not match requested group".to_owned(),
                        )
                        .into());
                    }
                    kind.clone()
                } else {
                    let Some(matched) = accepted.matched.as_deref() else {
                        accepted.close();
                        return Err(CoreError::HostKeyUnverified.into());
                    };
                    let Some(rkey) = v2_gossip::find_roster_v2_secret_match(
                        &persisted_roster,
                        &accepted.peer_static,
                        matched,
                    ) else {
                        accepted.close();
                        return Err(CoreError::HostKeyUnverified.into());
                    };
                    v2_gossip::V2AdmitKind::WireV2OrdinaryRoster {
                        roster_key: rkey,
                        peer_device_id: accepted.peer_id.clone(),
                    }
                }
            } else if v2_v1_index.contains(&(only.group_id.clone(), accepted.peer_id.clone())) {
                v2_gossip::V2AdmitKind::WireV1Inline
            } else if v2_gossip::find_clean_roster_entry(
                &persisted_roster,
                &accepted.peer_static,
                1,
            )
            .is_some()
            {
                v2_gossip::V2AdmitKind::WireV1Roster
            } else {
                accepted.close();
                return Err(CoreError::HostKeyUnverified.into());
            };
            #[cfg(feature = "webrtc")]
            if let AcceptedIo::V2(ref mut driver) = accepted.io {
                driver.set_webrtc_upgrade_handle(None);
            }
            let peer = accepted.peer_id.clone();
            let peer_grant = accepted.peer_quorum_grant.clone();
            let only_seq = only.clone();
            let accepted_v2 = v2_pool::AcceptedV2 {
                io: match accepted.io {
                    AcceptedIo::V1(d) => v2_pool::AcceptedV2Io::V1(d),
                    AcceptedIo::V2(d) => v2_pool::AcceptedV2Io::V2(d),
                },
                peer_id: accepted.peer_id,
                peer_static: accepted.peer_static,
                peer_group_v2: accepted.peer_group_v2,
                peer_groups_v2: accepted.peer_groups_v2,
                peer_quorum_grant: accepted.peer_quorum_grant,
                peer_v1_groups_present: accepted.peer_groups.is_some(),
                has_v1_grant: accepted.has_v1_grant,
                exported: accepted.exported,
                matched: accepted.matched,
                dialed_host: None,
            };
            pool.install_routed_inbound(accepted_v2, admit_kind, only_seq, peer_grant)
                .await?;
            return Ok(InboundSession::Group {
                group_id: pool.group_id().to_owned(),
                peer_device_id: peer,
            });
        }
        if accepted.matched_via_group_v2 {
            accepted.close();
            return Err(CoreError::GroupUnauthorized(
                "group-v2 secret requires single-group groups_v2 hello".to_owned(),
            )
            .into());
        }

        let routed = match accepted.peer_groups.as_deref() {
            Some([only]) => pools.iter().find(|p| p.group_id() == only.group_id),
            _ => None,
        }
        .and_then(|pool| {
            let kind = index.route(
                pool.group_id(),
                &accepted.peer_id,
                &accepted.peer_static,
                accepted.wire(),
                accepted.matched.as_deref(),
            )?;
            Some((pool, kind))
        });
        if let Some((pool, kind)) = routed {
            #[cfg(feature = "webrtc")]
            if let AcceptedIo::V2(ref mut driver) = accepted.io {
                driver.set_webrtc_upgrade_handle(None);
            }
            let peer = accepted.peer_id.clone();
            pool.ensure_book_watcher();
            if let Err(err) = pool.inner.ensure_open() {
                accepted.close();
                return Err(err);
            }
            pool.inner.install_inbound(accepted, kind).await?;
            return Ok(InboundSession::Group {
                group_id: pool.group_id().to_owned(),
                peer_device_id: peer,
            });
        }
        self.admit_ordinary(
            accepted,
            #[cfg(feature = "webrtc")]
            v1_webrtc_handle,
        )
        .await
    }

    async fn admit_ordinary(
        &self,
        accepted: Accepted,
        #[cfg(feature = "webrtc")] webrtc_upgrade: Option<
            crate::providers::webrtc::WebRtcUpgradeHandle,
        >,
    ) -> Result<InboundSession, RuntimeError> {
        if let Some(sid) = accepted.matched_share_sid.clone() {
            let now = current_unix_secs();
            let store = self.store.clone();
            let (mut roster, _stamp) = blocking(move || store.load_roster_with_stamp()).await?;
            let live_check = match roster.shares().get(&sid) {
                None => Err(CoreError::ShareNotFound(sid)),
                Some(entry) if !entry.is_live_at(now) => Err(CoreError::ShareExpired),
                Some(_) if accepted.share_expires_at.is_some_and(|exp| now >= exp) => {
                    Err(CoreError::ShareExpired)
                }
                Some(_) => Ok(()),
            };
            if let Err(err) = live_check {
                match accepted.io {
                    AcceptedIo::V2(mut session) => {
                        let _ = timeout(CLOSE_GRACE, session.send_close(1008, "")).await;
                    }
                    AcceptedIo::V1(mut session) => {
                        let _ = timeout(CLOSE_GRACE, session.send_close(1008, "")).await;
                    }
                }
                return Err(err.into());
            }
            let Accepted {
                io,
                pending_claimed_device,
                ..
            } = accepted;
            let mut session = match io {
                AcceptedIo::V2(session) => session,
                AcceptedIo::V1(mut session) => {
                    let _ = timeout(CLOSE_GRACE, session.send_close(1002, "")).await;
                    return Err(
                        CoreError::ProtocolViolation("share session requires Wire v2").into(),
                    );
                }
            };
            if let Some((claim_sid, claimed)) = pending_claimed_device {
                let store = self.store.clone();
                let persisted = blocking(move || {
                    store.update_roster(|r| {
                        r.shares_mut()
                            .record_claimed_device(&claim_sid, claimed.clone())?;
                        Ok(())
                    })
                })
                .await;
                if let Err(err) = persisted {
                    let _ =
                        timeout(CLOSE_GRACE, session.send_close(1008, "share claim error")).await;
                    return Err(err);
                }
                let store = self.store.clone();
                let (reloaded, _stamp) = blocking(move || store.load_roster_with_stamp()).await?;
                roster = reloaded;
            }
            session.tick(current_unix_secs(), &roster).await?;
            #[cfg(feature = "webrtc")]
            session.set_webrtc_upgrade_handle(None);
            session.attach_store(self.store.clone());
            return Ok(InboundSession::OrdinaryV2 { session: *session });
        }
        let store = self.store.clone();
        let (roster, stamp) = blocking(move || store.load_roster_with_stamp()).await?;
        if ordinary_entry(&roster, &accepted).is_none() {
            let peer = accepted.peer_id.clone();
            accepted.close();
            return Err(CoreError::PeerNotFound(peer).into());
        }
        match accepted.io {
            #[cfg_attr(not(feature = "webrtc"), allow(unused_mut))]
            AcceptedIo::V1(mut session) => {
                #[cfg(feature = "webrtc")]
                {
                    if session.provider_id() == ProviderId::P2p {
                        session.set_webrtc_upgrade_handle(None);
                    } else if webrtc_upgrade.is_some() {
                        session.set_webrtc_upgrade_handle(webrtc_upgrade);
                    }
                }
                Ok(InboundSession::OrdinaryV1 {
                    session: *session,
                    roster,
                    stamp,
                })
            }
            AcceptedIo::V2(mut session) => {
                let store = self.store.clone();
                let peer = accepted.peer_id.clone();
                let persisted = blocking(move || {
                    store.update_roster(|r| {
                        r.set_peer_min_wire_version(&peer, 2)?;
                        Ok(())
                    })
                })
                .await;
                if let Err(err) = persisted {
                    let _ = session.send_close(1000, "roster error").await;
                    return Err(err);
                }
                session.attach_store(self.store.clone());
                Ok(InboundSession::OrdinaryV2 { session: *session })
            }
        }
    }

    /// Closes every pool (v1 and v2).
    pub fn close(&self) {
        let pools = std::mem::take(
            &mut *self
                .pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for pool in pools.into_values() {
            pool.close();
        }
        let pools_v2 = std::mem::take(
            &mut *self
                .pools_v2
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for pool in pools_v2.into_values() {
            pool.close();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_handshake(
    stream: Box<dyn PathStream>,
    identity: &EndpointIdentity,
    roster: Roster,
    version: u8,
    v2_state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
    guard: Option<HalfOpenGuard>,
    refusal: Option<&RefusalState>,
    #[cfg(feature = "webrtc")] webrtc_upgrade: Option<
        &crate::providers::webrtc::WebRtcUpgradeHandle,
    >,
) -> Result<Accepted, RuntimeError> {
    accept_handshake_with_group_v2(
        stream,
        identity,
        roster,
        version,
        v2_state,
        rate_limiter,
        guard,
        refusal,
        Vec::new(),
        #[cfg(feature = "webrtc")]
        webrtc_upgrade,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn accept_handshake_with_group_v2(
    stream: Box<dyn PathStream>,
    identity: &EndpointIdentity,
    roster: Roster,
    version: u8,
    v2_state: &V2ResponderState,
    rate_limiter: Option<&PreAuthRateLimiter>,
    guard: Option<HalfOpenGuard>,
    refusal: Option<&RefusalState>,
    group_v2_candidates: Vec<V2GroupMsg1Candidate>,
    #[cfg(feature = "webrtc")] webrtc_upgrade: Option<
        &crate::providers::webrtc::WebRtcUpgradeHandle,
    >,
) -> Result<Accepted, RuntimeError> {
    let now = current_unix_secs();
    let roster = Mutex::new(roster);
    if version >= 2 {
        let mut driver = V2SessionDriver::accept_locked_with_group_v2(
            stream,
            identity,
            &roster,
            now,
            v2_state,
            rate_limiter,
            guard,
            DEFAULT_PRE_AUTH_TIMEOUT,
            refusal,
            group_v2_candidates,
        )
        .await?;
        let matched = driver
            .matched_rendezvous_secret()
            .map(|s| Zeroizing::new(*s))
            .ok_or_else(|| RuntimeError::Protocol("missing v2 rendezvous match".to_owned()))?;
        let matched_share_sid = driver.matched_share_sid().map(str::to_owned);
        let share_expires_at = driver.share_expires_at();
        let pending_claimed_device = driver.take_pending_claimed_device();
        Ok(Accepted {
            peer_id: driver.peer_device_id().to_owned(),
            peer_static: *driver.peer_static_pub(),
            peer_groups: driver.peer_groups().map(<[GroupSeq]>::to_vec),
            peer_group_v2: driver.peer_group_v2(),
            peer_groups_v2: driver
                .peer_groups_v2()
                .map(<[tendril_core::group_v2::GroupSeqV2]>::to_vec),
            peer_quorum_grant: driver.peer_quorum_grant().cloned(),
            has_v1_grant: driver.active_grant().is_some(),
            matched_via_group_v2: driver.matched_via_group_v2(),
            matched_group_v2_index: driver.matched_group_v2_index(),
            matched_share_sid,
            share_expires_at,
            pending_claimed_device,
            exported: driver.exported_v2_secrets().cloned(),
            matched: Some(matched),
            io: AcceptedIo::V2(Box::new(driver)),
            dialed_host: None,
        })
    } else {
        #[cfg(feature = "webrtc")]
        let upgrade_caps = if webrtc_upgrade.is_some() && stream.provider_id() != ProviderId::P2p {
            vec![tendril_core::UPGRADE_CAP_WEBRTC_V1.to_owned()]
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "webrtc"))]
        let upgrade_caps = Vec::new();
        let driver = SessionDriver::accept_locked_with_state(
            stream,
            identity,
            &roster,
            now,
            v2_state,
            rate_limiter,
            guard,
            DEFAULT_PRE_AUTH_TIMEOUT,
            upgrade_caps,
            refusal,
        )
        .await?;
        let peer_id = driver
            .peer_device_id()
            .ok_or_else(|| RuntimeError::Protocol("missing peer device id".to_owned()))?
            .to_owned();
        let peer_static = *driver
            .peer_static_pub()
            .ok_or_else(|| RuntimeError::Protocol("missing peer static key".to_owned()))?;
        Ok(Accepted {
            peer_id,
            peer_static,
            peer_groups: driver.peer_groups().map(<[GroupSeq]>::to_vec),
            peer_group_v2: driver.peer_group_v2(),
            peer_groups_v2: driver
                .peer_groups_v2()
                .map(<[tendril_core::group_v2::GroupSeqV2]>::to_vec),
            peer_quorum_grant: driver.peer_quorum_grant().cloned(),
            has_v1_grant: driver.active_grant().is_some(),
            matched_via_group_v2: false,
            matched_group_v2_index: None,
            matched_share_sid: None,
            share_expires_at: None,
            pending_claimed_device: None,
            exported: None,
            matched: None,
            io: AcceptedIo::V1(Box::new(driver)),
            dialed_host: None,
        })
    }
}

fn warn_if_v1_root_trailing(
    local_device_id: &str,
    sender_device_id: &str,
    manifest: &GroupManifest,
    prev_seq: u64,
    result: &Result<GroupIngestOutcome, RuntimeError>,
) {
    if manifest.signer_device_id != local_device_id {
        return;
    }
    match result {
        Ok(outcome) if outcome.seq > prev_seq => {
            tracing::warn!(
                group = %manifest.group_id,
                sender = %sender_device_id,
                stored_seq = prev_seq,
                received_seq = outcome.seq,
                "v1 group root accepted a higher-seq manifest signed by its own key; \
                 this root may have been restored from an older backup or share state across copies"
            );
        }
        Err(RuntimeError::Core(CoreError::GroupManifestFork { seq })) => {
            tracing::warn!(
                group = %manifest.group_id,
                sender = %sender_device_id,
                stored_seq = prev_seq,
                received_seq = *seq,
                "v1 group root rejected a conflicting manifest at the same seq signed by its own \
                 key; this root may have been restored from an older backup or share state across \
                 copies"
            );
        }
        _ => {}
    }
}

/// Verifies and ingests a `0x0A` manifest pushed by the authenticated peer `sender_device_id`
/// over an ordinary session, outside any pool.
///
/// A known group follows the normal ingest rules. An unknown group is pinned only when the
/// sender is the manifest's `signer_device_id`, is an `Active` ordinarily paired peer whose
/// pinned signing key equals the manifest signing key (`root_signing_pub` for the root, else
/// `signer_signing_pub`), `local_device_id` is an active member, the local group caps
/// ([`check_group_capacity`]) leave room, and fewer than [`MAX_GROUPS_PER_SIGNER`] stored records
/// are attributed to that peer; the count and the pin share one group book write. Roster read
/// failures fail closed.
pub fn ingest_pushed_manifest(
    store: &StateStore,
    local_device_id: &str,
    sender_device_id: &str,
    manifest: &GroupManifest,
) -> Result<GroupIngestOutcome, RuntimeError> {
    let now = current_unix_secs();
    let roster = store.load_roster()?;
    sender_ok(&roster, sender_device_id)?;
    let book = store.load_group_book()?;
    let known = book.manifest(&manifest.group_id).is_some();
    let pinned_by = if known {
        None
    } else {
        Some(core_group::check_first_contact(
            &roster,
            local_device_id,
            sender_device_id,
            manifest,
        )?)
    };
    let root = match (
        book.manifest(&manifest.group_id),
        book.root_signing_pub(&manifest.group_id),
    ) {
        (Some(stored), Some(root_pub)) => {
            root_device_of(&book, stored).map(|id| (id, root_pub.clone()))
        }
        _ => HybridSigningPublicKey::from_b64url(&manifest.root_signing_pub)
            .ok()
            .and_then(|root_pub| Some((root_device_in(manifest, &root_pub)?, root_pub))),
    };
    let crl = match root {
        Some((root_id, root_pub)) => {
            core_group::root_crl(&roster, &root_id, &root_pub, Some(local_device_id))?
        }
        None => None,
    };
    store.update_group_book(|book| {
        if known && book.manifest(&manifest.group_id).is_none() {
            return Err(CoreError::GroupNotFound(manifest.group_id.clone()).into());
        }
        check_group_capacity(book, local_device_id, &manifest.group_id)?;
        let prev_root_seq = book.manifest(&manifest.group_id).and_then(|prev| {
            (book.root_device_id(&manifest.group_id).as_deref() == Some(local_device_id))
                .then_some(prev.seq)
        });
        let result = match &pinned_by {
            Some(handles) => {
                book.ingest_first_contact_manifest(manifest, now, crl.as_ref(), handles)
            }
            None => book.ingest_group_manifest(manifest, now, crl.as_ref()),
        }
        .map_err(RuntimeError::from);
        if let Some(prev_seq) = prev_root_seq {
            warn_if_v1_root_trailing(
                local_device_id,
                sender_device_id,
                manifest,
                prev_seq,
                &result,
            );
        }
        let outcome = result?;
        drop_secrets_if_left(book, local_device_id, &manifest.group_id);
        Ok(outcome)
    })
}

/// Drops the rendezvous and pairwise secrets of `group_id` once `local_device_id` is neither an
/// active member nor the root, keeping the manifest for seq and fork checks.
pub(crate) fn drop_secrets_if_left(book: &mut GroupBook, local_device_id: &str, group_id: &str) {
    core_group::drop_secrets_if_left(book, local_device_id, group_id);
}

/// Refuses an identity whose `host_id` differs from its `device_id`: group sessions address
/// siblings by `device_id`.
pub(crate) fn require_group_identity(identity: &EndpointIdentity) -> Result<(), RuntimeError> {
    if identity.host_id() == identity.device_id() {
        return Ok(());
    }
    Err(CoreError::GroupUnauthorized(
        "group operations require host_id to equal device_id".to_owned(),
    )
    .into())
}

/// Ingests a `0x0B` frame received from `sender_device_id` into `store`.
///
/// Refuses when `local_device_id` is neither an active member nor the root of the stored group,
/// so a removed device never regains rendezvous secrets. The root CRL is read and released
/// before the group book lock is taken; a roster read failure fails closed. A group that is not
/// stored when the CRL is resolved is refused before the write, so a group pinned meanwhile is
/// never written without its CRL.
pub fn ingest_pushed_rendezvous(
    store: &StateStore,
    local_device_id: &str,
    sender_device_id: &str,
    frame: &GroupRendezvousFrame,
) -> Result<(), RuntimeError> {
    let now = current_unix_secs();
    let book = store.load_group_book()?;
    let Some(manifest) = book.manifest(&frame.group_id) else {
        return Err(CoreError::GroupNotFound(frame.group_id.clone()).into());
    };
    let (root_id, root_pub) = root_device_of(&book, manifest)
        .zip(book.root_signing_pub(&frame.group_id).cloned())
        .ok_or_else(|| CoreError::GroupUnauthorized("founding root missing".to_owned()))?;
    let roster = store.load_roster()?;
    sender_ok(&roster, sender_device_id)?;
    let crl = core_group::root_crl(&roster, &root_id, &root_pub, Some(local_device_id))?;
    store.update_group_book(|book| {
        core_group::check_rendezvous_local_membership(book, local_device_id, &frame.group_id)?;
        book.ingest_group_rendezvous_frame(sender_device_id, frame, now, crl.as_ref())
            .map_err(Into::into)
    })
}

/// Which group control frame a [`GroupFrameOutcome`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupFrameKind {
    /// A `0x0A` manifest.
    Manifest,
    /// A `0x0B` rendezvous key.
    Rendezvous,
}

/// Redacted result of [`handle_session_group_frame`]. It never carries key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupFrameOutcome {
    pub kind: GroupFrameKind,
    pub group_id: String,
    /// The stored `seq` after an ingested manifest, otherwise the `seq` the frame carried.
    pub seq: u64,
    pub ingested: bool,
    /// Why the frame was refused, when it was.
    pub error: Option<String>,
}

/// Ingests a group control frame received on an ordinary session from the authenticated peer
/// `sender_device_id`, and returns `None` for any other event.
///
/// A `0x0A` goes through [`ingest_pushed_manifest`] and a `0x0B` through
/// [`ingest_pushed_rendezvous`], so first-contact pinning, admin authority (R8), and the
/// removed-device refusal apply unchanged. Hosts and bindings call this for every
/// [`SessionEvent`] of an ordinary session; the rendezvous key stays inside the runtime.
pub fn handle_session_group_frame(
    store: &StateStore,
    local_device_id: &str,
    sender_device_id: &str,
    event: &SessionEvent,
) -> Option<GroupFrameOutcome> {
    let (kind, group_id, seq, result) = match event {
        SessionEvent::GroupManifestReceived(manifest) => {
            let res = ingest_pushed_manifest(store, local_device_id, sender_device_id, manifest);
            let seq = res.as_ref().map_or(manifest.seq, |o| o.seq);
            (
                GroupFrameKind::Manifest,
                manifest.group_id.clone(),
                seq,
                res.map(|_| ()),
            )
        }
        SessionEvent::GroupRendezvousReceived(frame) => (
            GroupFrameKind::Rendezvous,
            frame.group_id.clone(),
            frame.seq,
            ingest_pushed_rendezvous(store, local_device_id, sender_device_id, frame),
        ),
        _ => return None,
    };
    Some(GroupFrameOutcome {
        kind,
        group_id,
        seq,
        ingested: result.is_ok(),
        error: result.err().map(|e| e.to_string()),
    })
}

fn root_device_of(book: &GroupBook, manifest: &GroupManifest) -> Option<String> {
    book.root_device_id(&manifest.group_id)
}

fn member_static(manifest: &GroupManifest, device_id: &str) -> Option<[u8; 32]> {
    manifest
        .members
        .iter()
        .find(|m| m.device_id == device_id)
        .and_then(|m| b64url_decode_array::<32>(&m.static_pub).ok())
}

/// Dial candidates for `hints`; `/v2/relay` hints need `v2_relay`, `iroh://v2` hints need
/// `v2_p2p`. When `v2_p2p` holds and an `iroh://v2` hint is present, sibling v1 `iroh://<id>`
/// hints are suppressed.
fn candidates_from_hints(hints: &[String], v2_relay: bool, v2_p2p: bool) -> Vec<CandidateEndpoint> {
    let suppress_v1_p2p = v2_p2p && hints.iter().any(|hint| is_v2_p2p_hint(hint));
    let mut out = Vec::new();
    for hint in hints {
        if is_v2_relay_url(hint) && !v2_relay {
            continue;
        }
        if is_v2_p2p_hint(hint) && !v2_p2p {
            continue;
        }
        let Some((provider, addr)) = classify_hint(hint) else {
            continue;
        };
        if suppress_v1_p2p && provider == ProviderId::P2p && !is_v2_p2p_hint(hint) {
            continue;
        }
        out.push(CandidateEndpoint::new(out.len(), provider, addr));
    }
    out
}

#[cfg(feature = "p2p-iroh")]
pub(super) fn p2p_relay_mode_key(mode: &P2pRelayMode) -> String {
    match mode {
        P2pRelayMode::Disabled => "disabled".to_owned(),
        P2pRelayMode::N0Public => "default".to_owned(),
        P2pRelayMode::Custom(u) => {
            let url = url::Url::parse(u).map_or_else(|_| u.clone(), |u| u.to_string());
            format!("custom:{url}")
        }
        P2pRelayMode::CustomMany(urls) => {
            let mut norm: Vec<String> = urls
                .iter()
                .map(|u| url::Url::parse(u).map_or_else(|_| u.clone(), |u| u.to_string()))
                .collect();
            norm.sort();
            norm.dedup();
            format!("custom:{}", norm.join(" "))
        }
    }
}

/// Builds the [`P2pOptions`] for a group `iroh://v2` listener on `relay_mode`, preserving the
/// listener `port_mapping` default unless overridden and gating `relay_auth` and private-address
/// trust to URLs explicitly configured on `cfg_opts`.
#[cfg(feature = "p2p-iroh")]
pub(crate) fn build_group_p2p_v2_listener_options(
    relay_mode: P2pRelayMode,
    cfg_opts: Option<&P2pOptions>,
    listener_port_mapping: Option<bool>,
) -> P2pOptions {
    let mut options = P2pOptions::for_v2_listener(relay_mode);
    let is_custom = matches!(
        options.relay_mode,
        P2pRelayMode::Custom(_) | P2pRelayMode::CustomMany(_)
    );
    let mut all_configured = false;
    if let Some(cfg) = cfg_opts {
        options.bind_addrs = match &cfg.bind_addrs {
            P2pBindAddrs::AllInterfaces => P2pBindAddrs::AllInterfaces,
            P2pBindAddrs::Only { v4, v6 } => P2pBindAddrs::Only {
                v4: v4.map(|mut addr| {
                    addr.set_port(0);
                    addr
                }),
                v6: v6.map(|mut addr| {
                    addr.set_port(0);
                    addr
                }),
            },
        };
        options.allow_private_addrs = cfg.allow_private_addrs;
        options.dns_pins = cfg.dns_pins.clone();
        if is_custom {
            let target_urls = crate::providers::p2p::configured_relay_urls(&options.relay_mode);
            let allowed_urls: HashSet<String> =
                crate::providers::p2p::configured_relay_urls(&cfg.relay_mode)
                    .into_iter()
                    .filter_map(|raw| url::Url::parse(&raw).ok().map(|u| u.as_str().to_owned()))
                    .collect();
            all_configured = !target_urls.is_empty()
                && target_urls.iter().all(|raw| {
                    url::Url::parse(raw)
                        .ok()
                        .is_some_and(|u| allowed_urls.contains(u.as_str()))
                });
            if all_configured {
                options.relay_auth = cfg.relay_auth.clone();
            }
        }
    }
    if is_custom && !all_configured {
        options.uri_derived_relays = true;
    }
    if let Some(pm) = listener_port_mapping {
        options.port_mapping = pm;
    }
    options
}

/// Returns the `(relay_key, relay_mode, group_mailbox_secret)` listeners required for `local_id`:
/// at most one merged listener covering the member's `iroh://v2` endpoints so overlapping relay
/// hints never bind competing endpoints on the same relay, and only when `min_wire_version >= 2`,
/// the local device is an active, root-CRL-clean member, and `pair_bootstrap` holds.
#[cfg(feature = "p2p-iroh")]
fn p2p_v2_plan(
    book: &GroupBook,
    crl: Option<&RevocationList>,
    group_id: &str,
    local_id: &str,
    now: u64,
    relay_listen: bool,
    default_options: Option<&P2pOptions>,
) -> P2pMailboxPlan {
    if !relay_listen
        || recipient_ok(book, group_id, crl, local_id, local_id).is_err()
        || book
            .pair_bootstrap(group_id, local_id, local_id, now)
            .is_err()
    {
        return Vec::new();
    }
    let (Some(manifest), Some(secrets)) = (book.manifest(group_id), book.secrets(group_id)) else {
        return Vec::new();
    };
    if manifest.min_wire_version < 2 {
        return Vec::new();
    }
    let Some(member) = manifest.members.iter().find(|m| m.device_id == local_id) else {
        return Vec::new();
    };
    let mut saw_valid = false;
    let mut explicit_urls: Vec<String> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    for hint in member.endpoints.iter().filter(|h| is_v2_p2p_hint(h)) {
        let Ok(relays) = parse_v2_p2p_relays(hint) else {
            continue;
        };
        saw_valid = true;
        for u in relays {
            let s = u.to_string();
            if seen_urls.insert(s.clone()) {
                explicit_urls.push(s);
            }
        }
    }
    if !saw_valid {
        return Vec::new();
    }
    let default_mode = default_options.map_or(P2pRelayMode::N0Public, |o| o.relay_mode.clone());
    let (key, mode) = if explicit_urls.is_empty() {
        (p2p_relay_mode_key(&default_mode), default_mode)
    } else {
        explicit_urls.truncate(MAX_P2P_CUSTOM_RELAYS);
        explicit_urls.sort();
        let Ok(mode) = parse_p2p_relay_modes(&explicit_urls) else {
            return Vec::new();
        };
        (format!("custom:{}", explicit_urls.join(" ")), mode)
    };
    let secret =
        derive_group_mailbox_secret(secrets.group_rendezvous_key(), secrets.seq(), local_id);
    vec![(key, mode, secret)]
}

/// Parses a `ws://` or `wss://` relay hint, with or without the `relay:` prefix.
pub(super) fn relay_url(hint: &str) -> Option<url::Url> {
    let raw = hint.strip_prefix("relay:").unwrap_or(hint);
    let parsed = url::Url::parse(raw).ok()?;
    matches!(parsed.scheme(), "ws" | "wss").then_some(parsed)
}

/// Whether `hint` is a `/v2/relay` mailbox relay URL.
pub(super) fn is_v2_relay_url(hint: &str) -> bool {
    relay_url(hint).is_some_and(|u| u.path() == "/v2/relay")
}

/// The canonical relay host (no port) of a relay hint: the identity a relay verifies.
pub(super) fn relay_url_host(hint: &str) -> Option<String> {
    canonical_relay_host(relay_url(hint)?.host_str()?).ok()
}

/// `(canonical host, url, group mailbox secret)` for each `/v2/relay` host of the local
/// member's own entry (first hint per host wins), when `relay_listen` is set, the group's
/// `min_wire_version` is 2 (siblings dial group mailboxes only at that floor), the local device
/// is an active, root-CRL-clean member, and `pair_bootstrap` holds (unexpired manifest and
/// current-`seq` key). The secret is `group_mailbox(local_id)` at that `seq`.
fn relay_mailbox_plan(
    book: &GroupBook,
    crl: Option<&RevocationList>,
    group_id: &str,
    local_id: &str,
    now: u64,
    relay_listen: bool,
) -> Vec<(String, String, Zeroizing<[u8; 32]>)> {
    if !relay_listen
        || recipient_ok(book, group_id, crl, local_id, local_id).is_err()
        || book
            .pair_bootstrap(group_id, local_id, local_id, now)
            .is_err()
    {
        return Vec::new();
    }
    let (Some(manifest), Some(secrets)) = (book.manifest(group_id), book.secrets(group_id)) else {
        return Vec::new();
    };
    if manifest.min_wire_version < 2 {
        return Vec::new();
    }
    let Some(member) = manifest.members.iter().find(|m| m.device_id == local_id) else {
        return Vec::new();
    };
    let mut plan: Vec<(String, String, Zeroizing<[u8; 32]>)> = Vec::new();
    for hint in member.endpoints.iter().filter(|h| is_v2_relay_url(h)) {
        let Some(host) = relay_url_host(hint) else {
            continue;
        };
        if plan.iter().any(|(h, _, _)| *h == host) {
            continue;
        }
        let url = hint.strip_prefix("relay:").unwrap_or(hint).to_owned();
        let secret =
            derive_group_mailbox_secret(secrets.group_rendezvous_key(), secrets.seq(), local_id);
        plan.push((host, url, secret));
    }
    plan
}

/// `(canonical host, url)` for each relay host of the local member's own entry whose hints
/// are not `/v2/relay` (first hint per host wins), when `relay_listen` is set, the stored
/// manifest is unexpired, and the local device is an active, root-CRL-clean member. Hosts of
/// `served` are left to the host process.
fn relay_v1_plan(
    book: &GroupBook,
    crl: Option<&RevocationList>,
    group_id: &str,
    local_id: &str,
    now: u64,
    relay_listen: bool,
    served: &[String],
) -> Vec<(String, String)> {
    if !relay_listen || recipient_ok(book, group_id, crl, local_id, local_id).is_err() {
        return Vec::new();
    }
    let Some(manifest) = book.manifest(group_id) else {
        return Vec::new();
    };
    let Some(member) = manifest.members.iter().find(|m| m.device_id == local_id) else {
        return Vec::new();
    };
    if !member
        .endpoints
        .iter()
        .any(|h| relay_url(h).is_some() && !is_v2_relay_url(h))
        || core_group::verify_group_manifest(manifest, now, crl).is_err()
    {
        return Vec::new();
    }
    let served: Vec<String> = served.iter().filter_map(|u| relay_url_host(u)).collect();
    let mut plan: Vec<(String, String)> = Vec::new();
    for hint in &member.endpoints {
        if relay_url(hint).is_none() || is_v2_relay_url(hint) {
            continue;
        }
        let Some(host) = relay_url_host(hint) else {
            continue;
        };
        if served.contains(&host) || plan.iter().any(|(h, _)| *h == host) {
            continue;
        }
        plan.push((host, hint.strip_prefix("relay:").unwrap_or(hint).to_owned()));
    }
    plan
}

/// The relay dialer of one sibling dial: `/v2/relay` URLs go to a [`RelayV2Dialer`] on the
/// target's mailbox, other relay URLs to the configured relay dialer with the target's
/// manifest-pinned relay key appended as `#<relay_pub>`.
struct SiblingRelayDialer {
    v1: Option<Arc<dyn PathDialer>>,
    v2: Option<RelayV2Dialer>,
    relay_pub: String,
}

#[async_trait::async_trait]
impl PathDialer for SiblingRelayDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Relay
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        if is_v2_relay_url(endpoint) {
            let v2 = self
                .v2
                .as_ref()
                .ok_or_else(|| RuntimeError::Protocol("no relay mailbox secret".to_owned()))?;
            return v2.dial(endpoint).await;
        }
        let v1 = self
            .v1
            .as_ref()
            .ok_or_else(|| RuntimeError::Protocol("no relay dialer".to_owned()))?;
        if endpoint.contains('#') {
            return v1.dial(endpoint).await;
        }
        v1.dial(&format!("{endpoint}#{}", self.relay_pub)).await
    }
}

/// The `iroh` P2P dialer for one peer dial: `iroh://v2` hints go to a [`P2pV2Dialer`] on the
/// target's mailbox secret, and legacy `iroh://<id>` hints go to the configured v1 P2P dialer.
#[cfg(feature = "p2p-iroh")]
pub(super) struct SiblingP2pDialer {
    pub(super) v1: Option<Arc<dyn PathDialer>>,
    pub(super) v2: Option<P2pV2Dialer>,
}

#[cfg(feature = "p2p-iroh")]
#[async_trait::async_trait]
impl PathDialer for SiblingP2pDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::P2p
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        if is_v2_p2p_hint(endpoint) {
            let v2 = self
                .v2
                .as_ref()
                .ok_or_else(|| RuntimeError::Protocol("no v2 p2p mailbox secret".to_owned()))?;
            return v2.dial(endpoint).await;
        }
        let v1 = self
            .v1
            .as_ref()
            .ok_or_else(|| RuntimeError::Protocol("no p2p dialer".to_owned()))?;
        v1.dial(endpoint).await
    }
}

fn classify_hint(hint: &str) -> Option<(ProviderId, String)> {
    if let Some(rest) = hint.strip_prefix("direct:") {
        return Some((ProviderId::Direct, rest.to_owned()));
    }
    if let Some(rest) = hint.strip_prefix("relay:") {
        return Some((ProviderId::Relay, rest.to_owned()));
    }
    if hint.starts_with("wss://") || hint.starts_with("ws://") {
        return Some((ProviderId::Relay, hint.to_owned()));
    }
    if hint.starts_with("broker+") {
        return Some((ProviderId::Broker, hint.to_owned()));
    }
    if hint.starts_with("overlay://") {
        return Some((ProviderId::Overlay, hint.to_owned()));
    }
    let iroh = hint.strip_prefix("p2p:").unwrap_or(hint);
    if iroh.starts_with("iroh://") {
        return Some((ProviderId::P2p, iroh.to_owned()));
    }
    if let Some(rest) = hint
        .strip_prefix("local:")
        .or_else(|| hint.strip_prefix("unix://"))
    {
        return Some((ProviderId::Local, rest.to_owned()));
    }
    None
}

async fn blocking<T, F>(f: F) -> Result<T, RuntimeError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RuntimeError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| RuntimeError::Storage(format!("blocking task failed: {err}")))?
}

/// Sorted ids of the groups `local_id` is an active member of, capped at [`MAX_LOCAL_GROUPS`].
fn local_member_groups(book: &GroupBook, local_id: &str) -> Vec<String> {
    let mut ids: Vec<String> = book
        .group_ids()
        .into_iter()
        .filter(|id| {
            book.manifest(id)
                .is_some_and(|m| is_active_member(m, local_id))
        })
        .collect();
    ids.sort();
    ids.truncate(MAX_LOCAL_GROUPS);
    ids
}

/// Refuses to store `group_id` when it is new and `local_device_id` already holds
/// [`MAX_LOCAL_GROUPS`] groups or [`MAX_STORED_GROUPS`] records exist; see
/// [`tendril_core::group::check_group_capacity`].
pub fn check_group_capacity(
    book: &GroupBook,
    local_device_id: &str,
    group_id: &str,
) -> Result<(), RuntimeError> {
    core_group::check_group_capacity(book, local_device_id, group_id).map_err(Into::into)
}

/// Pins for every active sibling of `group_id` that neither the root CRL nor `roster` revokes; a
/// member whose pin cannot be built is
/// skipped.
fn group_pins(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    crl: Option<&RevocationList>,
    roster: &Roster,
    now: u64,
) -> Result<Vec<MemberPin>, RuntimeError> {
    let manifest = book
        .manifest(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    if !is_active_member(manifest, local_id) || crl_revokes(crl, local_id) {
        return Err(CoreError::GroupMemberRevoked(local_id.to_owned()).into());
    }
    let mut pins = Vec::new();
    for member in &manifest.members {
        let id = member.device_id.as_str();
        if id == local_id
            || !is_active_member(manifest, id)
            || crl_revokes(crl, id)
            || roster_ok(roster, manifest, id).is_err()
        {
            continue;
        }
        match member_pin(book, manifest, local_id, member, now) {
            Ok(pin) => pins.push(pin),
            Err(err) => {
                tracing::debug!(peer = %id, error = %err, "group member skipped");
            }
        }
    }
    Ok(pins)
}

fn member_pin(
    book: &GroupBook,
    manifest: &GroupManifest,
    local_id: &str,
    member: &GroupMember,
    now: u64,
) -> Result<MemberPin, RuntimeError> {
    let floor = manifest.min_wire_version;
    let gid = manifest.group_id.as_str();
    let (bootstrap, pairwise) = if floor >= 2 {
        (
            bootstrap_secrets(book, gid, local_id, &member.device_id, now).ok(),
            book.pairwise_secrets(gid, &member.device_id).cloned(),
        )
    } else {
        (None, None)
    };
    Ok(MemberPin {
        device_id: member.device_id.clone(),
        name: member.name.clone(),
        static_pub: b64url_decode_array::<32>(&member.static_pub)?,
        signing_hash: b64url_decode_array::<32>(&member.signing_pub_hash)?,
        floor,
        pairwise,
        bootstrap,
    })
}

fn bootstrap_secrets(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    peer: &str,
    now: u64,
) -> Result<V2PeerSecrets, RuntimeError> {
    let reconnect = book.pair_bootstrap(group_id, local_id, peer, now)?;
    let secrets = book
        .secrets(group_id)
        .ok_or_else(|| CoreError::GroupUnauthorized("no rendezvous key".to_owned()))?;
    let mailbox = derive_group_mailbox_secret(secrets.group_rendezvous_key(), secrets.seq(), peer);
    Ok(V2PeerSecrets::new(*reconnect, *mailbox))
}

impl Inner {
    fn ensure_open(&self) -> Result<(), RuntimeError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(RuntimeError::Closed);
        }
        Ok(())
    }

    fn lock_state(&self) -> MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a pool task so close aborts it. Close sets `closed` before it takes the
    /// `tasks` mutex, so a task tracked after its drain is aborted here at once.
    fn track(&self, handle: AbortHandle) {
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

    /// The relay mailboxes this pool should hold now: [`relay_mailbox_plan`] plus the
    /// identity's mailbox on each other relay host of the local entry ([`relay_v1_plan`]).
    fn relay_mailbox_plan_locked(&self, st: &PoolState) -> MailboxPlan {
        let now = current_unix_secs();
        let listen = self.cfg.relay_listen;
        let v2 = relay_mailbox_plan(
            &st.book,
            st.crl.as_ref(),
            &self.group_id,
            &self.local_id,
            now,
            listen,
        )
        .into_iter()
        .map(|(host, url, secret)| (format!("v2 {host}"), url, Some(secret)));
        let v1 = relay_v1_plan(
            &st.book,
            st.crl.as_ref(),
            &self.group_id,
            &self.local_id,
            now,
            listen,
            &self.cfg.served_v1_relays,
        )
        .into_iter()
        .map(|(host, url)| (format!("v1 {host}"), url, None));
        v2.chain(v1).collect()
    }

    /// Brings the relay mailbox listener tasks in line with `plan`. Only the book watcher calls
    /// it, so plans never interleave. A task whose entry left the plan or changed its URL or
    /// secret is aborted; a missing entry is spawned; a finished task is respawned no sooner
    /// than [`MAILBOX_RETRY_DELAY`] after it was seen finished. Nothing is spawned once the
    /// pool is closed, and a spawned task starts only after this call released the
    /// `relay_mailboxes` lock and only while the pool is open (see [`Self::run_relay_mailbox`]).
    fn reconcile_relay_mailboxes(self: &Arc<Self>, plan: MailboxPlan) {
        let mut mailboxes = self
            .relay_mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        mailboxes.retain(|key, current| {
            let keep = plan.iter().any(|(k, url, secret)| {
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
        let now = Instant::now();
        for (key, url, secret) in plan {
            if let Some(current) = mailboxes.get_mut(&key) {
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
            let task = tokio::spawn(Self::run_relay_mailbox(
                Arc::downgrade(self),
                url.clone(),
                secret.clone(),
            ));
            #[cfg(test)]
            fire(&self.hooks.after_mailbox_spawn);
            self.track(task.abort_handle());
            mailboxes.insert(
                key,
                MailboxListener {
                    url,
                    secret,
                    task: task.abort_handle(),
                    retry_after: None,
                },
            );
        }
    }

    /// Binds one relay mailbox listener and accepts its streams into the pool until the
    /// listener ends. With `secret` it registers the group mailbox on a `/v2/relay` URL;
    /// without, the identity's relay mailbox on a `/v1/relay` URL, while no other pool of this
    /// process holds it there.
    ///
    /// The task first takes the `relay_mailboxes` lock, which its spawner holds until the task
    /// is recorded there, and returns when the pool is closed: close sets `closed` before it
    /// takes that lock, so a task either starts before close drains and aborts it, or not at
    /// all.
    async fn run_relay_mailbox(weak: Weak<Self>, url: String, secret: Option<Zeroizing<[u8; 32]>>) {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        {
            let _mailboxes = inner
                .relay_mailboxes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closed.load(Ordering::Acquire) {
                return;
            }
        }
        #[cfg(test)]
        fire_gate(&inner.hooks.before_mailbox_bind).await;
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
            Ok((listener, _claim)) => accept_loop(weak, listener, false).await,
            Err(err) => tracing::debug!(error = %err, "group relay mailbox not registered"),
        }
    }

    #[cfg(feature = "p2p-iroh")]
    fn p2p_v2_plan_locked(&self, st: &PoolState) -> P2pMailboxPlan {
        let now = current_unix_secs();
        p2p_v2_plan(
            &st.book,
            st.crl.as_ref(),
            &self.group_id,
            &self.local_id,
            now,
            self.cfg.relay_listen,
            self.cfg.p2p_options.as_ref(),
        )
    }

    #[cfg(feature = "p2p-iroh")]
    fn reconcile_p2p_mailboxes(self: &Arc<Self>, plan: P2pMailboxPlan) {
        let mut mailboxes = self
            .p2p_mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        mailboxes.retain(|key, current| {
            let keep = plan.iter().any(|(k, mode, secret)| {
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
        let now = Instant::now();
        for (key, relay_mode, secret) in plan {
            if let Some(current) = mailboxes.get_mut(&key) {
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
            let task = tokio::spawn(Self::run_p2p_mailbox(
                Arc::downgrade(self),
                relay_mode.clone(),
                Arc::clone(&secret_cell),
            ));
            self.track(task.abort_handle());
            mailboxes.insert(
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
    }

    #[cfg(feature = "p2p-iroh")]
    async fn run_p2p_mailbox(
        weak: Weak<Self>,
        relay_mode: P2pRelayMode,
        secret_cell: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
    ) {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        {
            let _mailboxes = inner
                .p2p_mailboxes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            Ok(listener) => accept_loop(weak, Box::new(listener), false).await,
            Err(err) => tracing::debug!(error = %err, "group iroh://v2 listener not bound"),
        }
    }

    /// Reloads the book and the founding-root CRL when either file changed, emitting membership
    /// events and closing every slot that is no longer an active, CRL-clean member with the
    /// manifest-pinned static key.
    ///
    /// Each stamp is taken before its load, so a write racing the load forces another reload. A
    /// failed load leaves the state untouched and is returned, so callers fail closed and the
    /// next call retries. An unresolvable root CRL ([`core_group::root_crl`]) also closes every
    /// slot before it is returned; the roster stamp stays put, so later calls keep failing closed
    /// until it resolves.
    fn refresh_locked(&self, st: &mut PoolState) -> Result<(), RuntimeError> {
        let refreshed = self.reload_locked(st);
        self.changes.note_refresh(&self.group_id, &refreshed);
        refreshed
    }

    fn reload_locked(&self, st: &mut PoolState) -> Result<(), RuntimeError> {
        let stamp = self.store.groups_stamp()?;
        let roster_stamp = self.store.roster_stamp()?;
        let crl = if roster_stamp == st.roster_stamp {
            None
        } else {
            let roster = self.store.load_roster()?;
            match core_group::root_crl(&roster, &self.root_id, &self.root_pub, Some(&self.local_id))
            {
                Ok(crl) => Some((crl, roster)),
                Err(err) => {
                    for (_, link) in std::mem::take(&mut st.slots) {
                        link.close_transport();
                    }
                    return Err(err.into());
                }
            }
        };
        let book = if stamp == st.stamp {
            None
        } else {
            Some(self.store.load_group_book()?)
        };
        if crl.is_none() && book.is_none() {
            return Ok(());
        }
        if let Some((crl, roster)) = crl {
            st.crl = crl;
            st.roster = Arc::new(roster);
            st.roster_stamp = roster_stamp;
        }
        if let Some(book) = book {
            let previous = st.book.manifest(&self.group_id).cloned();
            st.book = book;
            st.stamp = stamp;
            if let Some(current) = st.book.manifest(&self.group_id) {
                self.emit_diff(previous.as_ref(), current);
            }
        }
        self.changes.note_view();
        self.sweep_locked(st);
        Ok(())
    }

    fn emit_diff(&self, previous: Option<&GroupManifest>, current: &GroupManifest) {
        let Some(previous) = previous else {
            return;
        };
        if previous.seq == current.seq {
            return;
        }
        self.emit_control(GroupEvent::ManifestUpdated { seq: current.seq });
        for member in &current.members {
            if !previous
                .members
                .iter()
                .any(|m| m.device_id == member.device_id)
            {
                self.emit_control(GroupEvent::MemberJoined {
                    device_id: member.device_id.clone(),
                });
            }
        }
        for id in &current.revoked_members {
            if !previous.revoked_members.contains(id) {
                self.emit_control(GroupEvent::MemberRevoked {
                    device_id: id.clone(),
                });
            }
        }
    }

    fn sweep_locked(&self, st: &mut PoolState) {
        let doomed: Vec<String> = st
            .slots
            .iter()
            .filter(|(id, link)| self.admit_locked(st, id, &link.peer_static).is_err())
            .map(|(id, _)| id.clone())
            .collect();
        for id in doomed {
            if let Some(link) = st.slots.remove(&id) {
                link.close_transport();
            }
        }
    }

    /// Checks `peer` against the current view: both ends active members, neither revoked by the
    /// root CRL, the peer not revoked in the local roster, and `peer_static` equal to the
    /// manifest pin.
    fn admit_locked(
        &self,
        st: &PoolState,
        peer: &str,
        peer_static: &[u8; 32],
    ) -> Result<(), RuntimeError> {
        recipient_ok(
            &st.book,
            &self.group_id,
            st.crl.as_ref(),
            &self.local_id,
            peer,
        )?;
        let manifest = st
            .book
            .manifest(&self.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(self.group_id.clone()))?;
        roster_ok(&st.roster, manifest, peer)?;
        if member_static(manifest, peer) != Some(*peer_static) {
            return Err(CoreError::HostKeyUnverified.into());
        }
        Ok(())
    }

    /// [`Self::admit_locked`] plus the wire floor and, on Wire v2, a recognized group secret.
    /// A session admitted under the bootstrap secret also needs `matched` to still be the
    /// current-`seq` `pair_bootstrap` for `peer`.
    fn admit_session_locked(
        &self,
        st: &PoolState,
        peer: &str,
        peer_static: &[u8; 32],
        wire: u8,
        kind: Option<SecretKind>,
        matched: Option<&[u8; 32]>,
    ) -> Result<(), RuntimeError> {
        self.admit_locked(st, peer, peer_static)?;
        let floor = st
            .book
            .manifest(&self.group_id)
            .map_or(1, |m| m.min_wire_version);
        match wire {
            1 if floor >= 2 => {
                return Err(CoreError::VersionDowngrade {
                    peer_min: floor,
                    negotiated: 1,
                }
                .into());
            }
            2 if kind.is_none() => return Err(CoreError::HostKeyUnverified.into()),
            _ => {}
        }
        if kind == Some(SecretKind::Bootstrap) {
            let current = bootstrap_secrets(
                &st.book,
                &self.group_id,
                &self.local_id,
                peer,
                current_unix_secs(),
            )
            .ok();
            let fresh = current
                .zip(matched)
                .is_some_and(|(c, m)| bool::from(c.reconnect_secret().ct_eq(m)));
            if !fresh {
                return Err(
                    CoreError::GroupUnauthorized("stale bootstrap secret".to_owned()).into(),
                );
            }
        }
        Ok(())
    }

    /// Returns the current book, founding-root CRL, and local roster as one coherent view.
    #[allow(clippy::type_complexity)]
    fn view(&self) -> Result<(GroupBook, Option<RevocationList>, Arc<Roster>), RuntimeError> {
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        Ok((st.book.clone(), st.crl.clone(), Arc::clone(&st.roster)))
    }

    /// Returns the current founding-root CRL.
    fn root_crl(&self) -> Result<Option<RevocationList>, RuntimeError> {
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        Ok(st.crl.clone())
    }

    /// Write-boundary authority: evaluated under the driver writer lock, after a refresh, so a
    /// manifest or CRL change that landed while the write was queued invalidates it.
    fn write_authority(&self, link: &Link, check: &AuthorityCheck) -> Result<(), RuntimeError> {
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        let current =
            !link.is_closed() && st.slots.get(&link.peer_id).is_some_and(|l| l.id == link.id);
        if !current {
            return Err(RuntimeError::Closed);
        }
        check(&st.book, st.crl.as_ref(), &link.peer_id)
    }

    fn emit_control(&self, event: GroupEvent) {
        if !self.events.push_control(event) {
            tracing::warn!("group event queue full; dropping control event");
        }
    }

    /// Enqueues application data without blocking, keeping room for control events. A full
    /// queue drops the data and records an `Audit` event instead. `st` was refreshed after
    /// `store` was read from [`Changes::store`], and allows the data.
    fn emit_data_locked(&self, st: &PoolState, store: u64, source: Arc<Source>, payload: Vec<u8>) {
        if !self.events.has_room_for_data() {
            self.settle_locked(st, self.changes.key_since(store));
        }
        let sender = source.peer_id.clone();
        let event = GroupEvent::AppData {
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
    fn settle_locked(&self, st: &PoolState, key: Key) {
        if self.events.is_settled(key) {
            return;
        }
        let look = |source: &Source| {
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
        let links: Vec<Arc<Link>> = self.lock_state().readers.links().cloned().collect();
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

    fn audit_dropped(&self, subject: &str, lost: Lost, reason: &str) -> GroupEvent {
        let cap = format!("group.send:{}", self.group_id);
        self.audit(
            subject,
            &cap,
            hand_out::dropped_text(lost, "messages", reason),
        )
    }

    fn next_event(&self) -> Next<GroupEvent> {
        if self.closed.load(Ordering::Acquire) {
            self.events.next_control()
        } else {
            self.events.next(|| self.changes.key())
        }
    }

    /// Takes the next event of the queue. Data is checked against the stores as they are now if
    /// anything has changed since the last check. [`Next::Unsettled`] says that they cannot be
    /// read, which holds the data back.
    fn take_event(&self) -> Next<GroupEvent> {
        if self.closed.load(Ordering::Acquire) {
            return self.events.next_control();
        }
        self.look_for_other_writers();
        let mut next = self.next_event();
        while matches!(next, Next::Unsettled) {
            let mut st = self.lock_state();
            match self.current_locked(&mut st) {
                Ok(key) => self.settle_locked(&st, key),
                Err(RuntimeError::Closed) => {
                    drop(st);
                    return self.events.next_control();
                }
                Err(err) => {
                    tracing::debug!(error = %err, "group data held back");
                    return Next::Unsettled;
                }
            }
            drop(st);
            #[cfg(test)]
            fire(&self.hooks.before_pop);
            next = self.next_event();
        }
        next
    }

    /// A pool that does not poll its files looks at them before each hand-out of data, as another
    /// process can have written them.
    fn look_for_other_writers(&self) {
        let cfg = &self.cfg;
        let polls = cfg
            .power_profile
            .group_watch_fallback_interval(cfg.relay_listen);
        if polls.is_some() || !self.events.data_is_next() {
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
    fn current_locked(&self, st: &mut PoolState) -> Result<Key, RuntimeError> {
        let store = self.changes.store();
        self.refresh_locked(st)?;
        Ok(self.changes.key_since(store))
    }

    /// Whether data that was accepted from `source` may still be handed out. A manifest that ran
    /// out since does not matter.
    fn may_hand_out(&self, st: &PoolState, source: &Source) -> Result<(), RuntimeError> {
        self.admit_locked(st, &source.peer_id, &source.peer_static)?;
        st.book
            .check_accepted_data(&self.group_id, &source.peer_id, st.crl.as_ref())?;
        Ok(())
    }

    /// `link` is over, and its reader takes nothing more from the session. What that still holds is
    /// checked as if it had just come in and queued, if it is the `turn` of the link. One event
    /// gives the number of what is dropped. Readers of later links of the peer go on after this.
    fn finish_reader(&self, link: &Link, turn: bool) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        // Not under the state lock, which other links wait for.
        link.open_rest();
        let mut st = self.lock_state();
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let data = link.take_leftovers();
        let mut lost = data.lost();
        if !lost.is_none() {
            let store = self.changes.store();
            let allowed = self
                .refresh_locked(&mut st)
                .and_then(|()| self.check_data_locked(&st, link))
                .and_then(|()| self.may_hand_out(&st, &link.source));
            let reason = match allowed {
                Ok(()) if turn => {
                    self.settle_locked(&st, self.changes.key_since(store));
                    let events = data
                        .messages
                        .into_iter()
                        .map(|payload| GroupEvent::AppData {
                            sender_device_id: link.peer_id.clone(),
                            payload,
                        });
                    let (full, reason) = self
                        .events
                        .push_all(events.collect(), &link.source)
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
    }

    /// Whether the peer of `link` may send application data by what is stored now.
    fn check_data_locked(&self, st: &PoolState, link: &Link) -> Result<(), RuntimeError> {
        st.book.authorize_group(
            &self.group_id,
            &link.peer_id,
            &Capability::parse(&format!("group.send:{}", self.group_id))?,
            current_unix_secs(),
            st.crl.as_ref(),
        )?;
        Ok(())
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

    fn healthy_link(&self, peer: &str) -> Option<Arc<Link>> {
        self.lock_state()
            .slots
            .get(peer)
            .filter(|l| !l.is_closed())
            .cloned()
    }

    fn remove_slot(&self, link: &Arc<Link>) {
        link.closed.store(true, Ordering::Release);
        link.cancel.notify_waiters();
        let mut st = self.lock_state();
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

    async fn apply_manifest(
        &self,
        sender_device_id: &str,
        manifest: &GroupManifest,
        pushed: bool,
    ) -> Result<GroupIngestOutcome, RuntimeError> {
        if manifest.group_id != self.group_id {
            return Err(CoreError::GroupNotFound(manifest.group_id.clone()).into());
        }
        let now = current_unix_secs();
        let crl = self.root_crl()?;
        let store = self.store.clone();
        let m = manifest.clone();
        let local_id = self.local_id.clone();
        let sender = sender_device_id.to_owned();
        let outcome = blocking(move || {
            store.update_group_book(|book| {
                check_group_capacity(book, &local_id, &m.group_id)?;
                let prev_root_seq = book.manifest(&m.group_id).and_then(|prev| {
                    (book.root_device_id(&m.group_id).as_deref() == Some(local_id.as_str()))
                        .then_some(prev.seq)
                });
                let result = if pushed {
                    book.ingest_group_manifest(&m, now, crl.as_ref())
                } else {
                    book.ingest_gossiped_manifest(&m, now, crl.as_ref())
                }
                .map_err(RuntimeError::from);
                if let Some(prev_seq) = prev_root_seq {
                    warn_if_v1_root_trailing(&local_id, &sender, &m, prev_seq, &result);
                }
                let outcome = result?;
                drop_secrets_if_left(book, &local_id, &m.group_id);
                Ok(outcome)
            })
        })
        .await?;
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        Ok(outcome)
    }

    fn audit(&self, subject: &str, cap: &str, reason: String) -> GroupEvent {
        GroupEvent::Audit(AuditEvent {
            ts: current_unix_secs(),
            subject: subject.to_owned(),
            cap: cap.to_owned(),
            grant_nonce: None,
            allow: false,
            reason,
        })
    }

    /// Writes through `op` to `member`'s link (dialed if missing), isolating failures.
    ///
    /// `check` is evaluated once before the write and again by every frame `op` sends, under the
    /// driver writer lock right before sealing. A refused check fails only this delivery and
    /// leaves the link up; a transport failure or timeout drops the link.
    async fn deliver<F, Fut>(
        self: &Arc<Self>,
        member: &GroupMember,
        check: Arc<AuthorityCheck>,
        op: F,
    ) -> Delivery
    where
        F: FnOnce(Arc<Link>, WriteAuthority) -> Fut,
        Fut: std::future::Future<Output = Result<(), RuntimeError>>,
    {
        let link = match self.link_for(member).await {
            Ok(link) => link,
            Err(DialError::Offline(reason)) => {
                tracing::debug!(peer = %member.device_id, %reason, "group member offline");
                return Delivery::Offline;
            }
            Err(DialError::Failed(err)) => return Delivery::Failed(err),
        };
        let auth = WriteAuthority::new(self, &link, check);
        match auth.verify() {
            Ok(()) => {}
            Err(RuntimeError::Closed) => return Delivery::Failed("session closed".to_owned()),
            Err(err) => return Delivery::Failed(err.to_string()),
        }
        #[cfg(test)]
        fire(&self.hooks.before_write);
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

    /// Write-boundary authority for a frame on an ordinary admin control session: the pool is
    /// open and `check` passes for `peer` against a refreshed view. Evaluated under the session
    /// writer lock right before sealing, as [`Self::write_authority`] is for pool links.
    fn control_authority(&self, peer: &str, check: &AuthorityCheck) -> Result<(), RuntimeError> {
        self.ensure_open()?;
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        if let Some(manifest) = st.book.manifest(&self.group_id) {
            roster_ok(&st.roster, manifest, peer)?;
        }
        check(&st.book, st.crl.as_ref(), peer)
    }

    /// Delivers `manifest`, and `secrets` when given, to `member` over a fresh ordinary paired
    /// session that carries only these control frames and then closes.
    ///
    /// `recipient` (and `admin` for the key) is checked before dialing and again by each frame
    /// under the writer lock right before sealing. Dial failures report the member offline.
    async fn deliver_control(
        self: &Arc<Self>,
        member: &GroupMember,
        target: OrdinaryTarget,
        manifest: &GroupManifest,
        secrets: Option<&V2GroupSecrets>,
        recipient: Arc<AuthorityCheck>,
        admin: Arc<AuthorityCheck>,
    ) -> Delivery {
        let peer = member.device_id.as_str();
        if let Err(err) = self.control_authority(peer, &*recipient) {
            return Delivery::Failed(err.to_string());
        }
        let v2_p2p =
            cfg!(feature = "p2p-iroh") && target.wire >= 2 && target.relay_mailbox.is_some();
        let candidates =
            candidates_from_hints(&member.endpoints, target.relay_mailbox.is_some(), v2_p2p);
        if candidates.is_empty() {
            return Delivery::Offline;
        }
        let (io, roster) = {
            let Ok(_permit) = self.dial_sem.acquire().await else {
                return Delivery::Failed("pool closed".to_owned());
            };
            match self.dial_ordinary(target, candidates).await {
                Ok(dialed) => dialed,
                Err(err) => {
                    tracing::debug!(%peer, error = %err, "group member unreachable for an admin push");
                    return Delivery::Offline;
                }
            }
        };
        #[cfg(test)]
        fire(&self.hooks.before_write);
        let write = timeout(self.cfg.write_timeout, async {
            io.send_manifest_authorized(manifest, || self.control_authority(peer, &*recipient))
                .await?;
            if let Some(secrets) = secrets {
                io.send_rendezvous_authorized(secrets, &self.group_id, || {
                    self.control_authority(peer, &*admin)
                })
                .await?;
            }
            Ok::<(), RuntimeError>(())
        })
        .await;
        match write {
            Ok(Ok(())) => {
                let cookie = self.next_link_id.fetch_add(1, Ordering::Relaxed);
                let acked = timeout(self.control_ack_timeout(), io.acknowledged(cookie, &roster))
                    .await
                    .unwrap_or(false);
                io.finish("group sync complete").await;
                if acked {
                    Delivery::Delivered
                } else {
                    Delivery::Failed("admin push not acknowledged".to_owned())
                }
            }
            Ok(Err(err)) => {
                tokio::spawn(async move { io.finish("group sync refused").await });
                Delivery::Failed(err.to_string())
            }
            Err(_) => {
                tokio::spawn(async move { io.finish("group sync timed out").await });
                Delivery::Failed("write timed out".to_owned())
            }
        }
    }

    /// Bound on waiting for a member to answer the ping that follows an admin push.
    ///
    /// A member that is a binding host answers only when it polls the session, and polling
    /// runs the store writes of each group frame first, so the wait must outlast a loaded host.
    /// It is at least [`ADMIN_SESSION_IDLE_TIMEOUT`] and never below the configured dial or
    /// write budget; it is always finite.
    fn control_ack_timeout(&self) -> Duration {
        ADMIN_SESSION_IDLE_TIMEOUT
            .max(self.cfg.dial_budget)
            .max(self.cfg.write_timeout)
    }

    /// The configured dialers with the relay dialer replaced (or added) by a
    /// [`SiblingRelayDialer`] and (when `p2p-iroh` is enabled) the `P2p` dialer wrapped in
    /// [`SiblingP2pDialer`] for `iroh://v2` vs legacy `iroh://<id>`.
    fn relay_dialers(
        &self,
        mailbox: Option<&[u8; 32]>,
        p2p_v2_mailbox: Option<&[u8; 32]>,
        relay_pub: &str,
    ) -> Vec<Arc<dyn PathDialer>> {
        let mut dialers = self.cfg.dialers.clone();
        let position = dialers
            .iter()
            .position(|d| d.provider_id() == ProviderId::Relay);
        let sibling: Arc<dyn PathDialer> = Arc::new(SiblingRelayDialer {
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
                .position(|d| d.provider_id() == ProviderId::P2p);
            if p2p_pos.is_some() || self.cfg.p2p_options.is_some() {
                let v2 = p2p_v2_mailbox.map(|m| {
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
        let _ = p2p_v2_mailbox;
        dialers
    }

    /// Opens an ordinary session to `target` over the member's manifest endpoints within the
    /// dial budget, authenticated against the narrowed persisted roster entry.
    async fn dial_ordinary(
        &self,
        target: OrdinaryTarget,
        candidates: Vec<CandidateEndpoint>,
    ) -> Result<(LinkIo, Arc<Mutex<Roster>>), RuntimeError> {
        let OrdinaryTarget {
            host_id,
            roster,
            wire,
            relay_mailbox,
            relay_pub,
        } = target;
        let p2p_v2_mailbox = relay_mailbox.as_deref().filter(|_| wire >= 2);
        let dialers = self.relay_dialers(relay_mailbox.as_deref(), p2p_v2_mailbox, &relay_pub);
        let roster = Arc::new(Mutex::new(roster));
        let session_roster = Arc::clone(&roster);
        let identity = Arc::clone(&self.identity);
        let (_, io) = timeout(
            self.cfg.dial_budget,
            dial_with_policy_verified(
                &dialers,
                self.cfg.policy,
                candidates,
                move |_cand, stream| {
                    let identity = Arc::clone(&identity);
                    let host_id = host_id.clone();
                    let roster = Arc::clone(&roster);
                    async move {
                        let now = current_unix_secs();
                        if wire >= 2 {
                            V2SessionDriver::connect_locked(
                                stream, &identity, &host_id, None, &roster, now,
                            )
                            .await
                            .map(|d| AcceptedIo::V2(Box::new(d)))
                        } else {
                            SessionDriver::connect_locked(
                                stream, &identity, &host_id, None, &roster, now,
                            )
                            .await
                            .map(|d| AcceptedIo::V1(Box::new(d)))
                        }
                    }
                },
            ),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("admin push dial budget exceeded"))??;
        let io = LinkIo::new(io, self.cfg.write_timeout);
        Ok((io, session_roster))
    }

    async fn link_for(self: &Arc<Self>, member: &GroupMember) -> Result<Arc<Link>, DialError> {
        if let Some(link) = self.healthy_link(&member.device_id) {
            return Ok(link);
        }
        let lock = self.peer_lock(&member.device_id);
        let _guard = lock.lock().await;
        if let Some(link) = self.healthy_link(&member.device_id) {
            return Ok(link);
        }
        let _permit = self
            .dial_sem
            .acquire()
            .await
            .map_err(|_| DialError::Failed("pool closed".to_owned()))?;
        self.dial(&member.device_id).await
    }

    /// Dials `peer`. On Wire v2 the stored pairwise secret is tried first and, when that
    /// handshake fails, the current-`seq` bootstrap once; both share one dial budget.
    async fn dial(self: &Arc<Self>, peer: &str) -> Result<Arc<Link>, DialError> {
        let failed = |e: RuntimeError| DialError::Failed(e.to_string());
        let now = current_unix_secs();
        let (book, crl, roster) = self.view().map_err(failed)?;
        recipient_ok(&book, &self.group_id, crl.as_ref(), &self.local_id, peer).map_err(failed)?;
        let manifest = book
            .manifest(&self.group_id)
            .ok_or_else(|| DialError::Failed("group not found".to_owned()))?;
        roster_ok(&roster, manifest, peer).map_err(failed)?;
        let member = manifest
            .members
            .iter()
            .find(|m| m.device_id == peer)
            .cloned()
            .ok_or_else(|| DialError::Failed("not a member".to_owned()))?;
        let pin = member_pin(&book, manifest, &self.local_id, &member, now).map_err(failed)?;
        let mailbox = pin
            .bootstrap
            .as_ref()
            .map(|s| Zeroizing::new(*s.mailbox_secret()));
        let v2_p2p = cfg!(feature = "p2p-iroh") && pin.floor >= 2 && mailbox.is_some();
        let candidates = candidates_from_hints(&member.endpoints, mailbox.is_some(), v2_p2p);
        if candidates.is_empty() {
            return Err(DialError::Offline("no usable endpoint".to_owned()));
        }
        let p2p_v2_mailbox = mailbox.as_deref().filter(|_| pin.floor >= 2);
        let dialers = self.relay_dialers(mailbox.as_deref(), p2p_v2_mailbox, &member.relay_pub);
        let groups = vec![GroupSeq {
            group_id: self.group_id.clone(),
            seq: manifest.seq,
        }];
        let attempts: Vec<Option<(SecretKind, V2PeerSecrets)>> = if pin.floor >= 2 {
            let attempts: Vec<_> = [
                pin.pairwise.clone().map(|s| (SecretKind::Pairwise, s)),
                pin.bootstrap.clone().map(|s| (SecretKind::Bootstrap, s)),
            ]
            .into_iter()
            .flatten()
            .map(Some)
            .collect();
            if attempts.is_empty() {
                return Err(DialError::Failed("no v2 secret".to_owned()));
            }
            attempts
        } else {
            vec![None]
        };
        let deadline = Instant::now() + self.cfg.dial_budget;
        let mut last = "dial budget exceeded".to_owned();
        for attempt in attempts {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let attempt_pin = MemberPin {
                device_id: pin.device_id.clone(),
                name: pin.name.clone(),
                static_pub: pin.static_pub,
                signing_hash: pin.signing_hash,
                floor: pin.floor,
                pairwise: attempt.as_ref().map(|(_, s)| s.clone()),
                bootstrap: None,
            };
            let kind = attempt.as_ref().map(|(k, _)| *k);
            match self
                .dial_once(
                    &attempt_pin,
                    &dialers,
                    candidates.clone(),
                    groups.clone(),
                    left,
                )
                .await
            {
                Ok(accepted) => {
                    return self
                        .install(accepted, self.local_id.clone(), kind)
                        .map_err(failed);
                }
                Err(err) => last = err.to_string(),
            }
        }
        Err(DialError::Offline(last))
    }

    async fn dial_once(
        self: &Arc<Self>,
        pin: &MemberPin,
        dialers: &[Arc<dyn PathDialer>],
        candidates: Vec<CandidateEndpoint>,
        groups: Vec<GroupSeq>,
        budget: Duration,
    ) -> Result<Accepted, RuntimeError> {
        let mut roster = Roster::new();
        add_pin(&mut roster, pin)?;
        let secret = pin.pairwise.as_ref().map(|s| *s.reconnect_secret());
        let roster = Arc::new(Mutex::new(roster));
        let identity = Arc::clone(&self.identity);
        let target = pin.device_id.clone();
        let padding = self.cfg.padding.clone();
        let dialed = timeout(
            budget,
            dial_with_policy_verified(
                dialers,
                self.cfg.policy,
                candidates,
                move |_cand, stream| {
                    let identity = Arc::clone(&identity);
                    let target = target.clone();
                    let roster = Arc::clone(&roster);
                    let groups = groups.clone();
                    let padding = padding.clone();
                    async move {
                        let now = current_unix_secs();
                        if let Some(secret) = secret {
                            let driver = V2SessionDriver::connect_group_member(
                                stream, &identity, &target, secret, padding, &roster, groups, now,
                            )
                            .await?;
                            let dialed_host = proven_signing_key(&roster, &target);
                            Ok(Accepted {
                                peer_id: target,
                                peer_static: *driver.peer_static_pub(),
                                peer_groups: None,
                                peer_group_v2: None,
                                peer_groups_v2: None,
                                peer_quorum_grant: None,
                                has_v1_grant: false,
                                matched_via_group_v2: false,
                                matched_group_v2_index: None,
                                matched_share_sid: None,
                                share_expires_at: None,
                                pending_claimed_device: None,
                                exported: driver.exported_v2_secrets().cloned(),
                                matched: Some(Zeroizing::new(secret)),
                                io: AcceptedIo::V2(Box::new(driver)),
                                dialed_host,
                            })
                        } else {
                            let driver = SessionDriver::connect_group_member(
                                stream, &identity, &target, &roster, groups, now,
                            )
                            .await?;
                            let peer_static = *driver.peer_static_pub().ok_or_else(|| {
                                RuntimeError::Protocol("missing peer static key".to_owned())
                            })?;
                            let dialed_host = proven_signing_key(&roster, &target);
                            Ok(Accepted {
                                peer_id: target,
                                peer_static,
                                peer_groups: None,
                                peer_group_v2: None,
                                peer_groups_v2: None,
                                peer_quorum_grant: None,
                                has_v1_grant: false,
                                matched_via_group_v2: false,
                                matched_group_v2_index: None,
                                matched_share_sid: None,
                                share_expires_at: None,
                                pending_claimed_device: None,
                                exported: None,
                                matched: None,
                                io: AcceptedIo::V1(Box::new(driver)),
                                dialed_host,
                            })
                        }
                    }
                },
            ),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("group dial budget exceeded"))??;
        Ok(dialed.1)
    }

    /// Installs an inbound sibling session. One admitted under the bootstrap secret on Wire v2
    /// is held unpublished, unpersisted, and silent until the initiator's first transport frame
    /// authenticates and is not `0x07 CLOSE` (the commit); the staged frame is then handled by
    /// the link's normal read path. CLOSE, EOF, an error, pool close, or
    /// [`BOOTSTRAP_COMMIT_TIMEOUT`] drop it without persisting. At most
    /// [`MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER`] sessions of one peer and
    /// [`MAX_PENDING_BOOTSTRAP_COMMITS`] in all wait at once; a session over either cap is
    /// refused.
    async fn install_inbound(
        self: &Arc<Self>,
        mut accepted: Accepted,
        kind: Option<SecretKind>,
    ) -> Result<Arc<Link>, RuntimeError> {
        let peer = accepted.peer_id.clone();
        if kind != Some(SecretKind::Bootstrap) || accepted.wire() != 2 {
            return self.install(accepted, peer, kind);
        }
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
        #[cfg(test)]
        fire_gate(&self.hooks.staged_inbound).await;
        let AcceptedIo::V2(driver) = &mut accepted.io else {
            unreachable!("wire checked above");
        };
        let staged = tokio::select! {
            biased;
            () = &mut closed => Err(RuntimeError::Closed),
            res = timeout(self.commit_timeout(), driver.stage_commit_frame()) => match res {
                Ok(Ok(StagedCommit::Commit)) => Ok(()),
                Ok(Ok(StagedCommit::Close)) => Err(RuntimeError::Closed),
                Ok(Err(err)) => Err(err),
                Err(_) => Err(RuntimeError::Timeout("bootstrap commit frame timed out")),
            },
        };
        if let Err(err) = staged {
            accepted.close();
            return Err(err);
        }
        #[cfg(test)]
        fire_gate(&self.hooks.committed_inbound).await;
        let installed = self.install(accepted, peer, kind);
        drop(permit);
        drop(peer_slot);
        #[cfg(test)]
        fire_gate(&self.hooks.inbound_done).await;
        installed
    }

    fn commit_timeout(&self) -> Duration {
        #[cfg(test)]
        if let Some(wait) = *self
            .hooks
            .commit_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return wait;
        }
        BOOTSTRAP_COMMIT_TIMEOUT
    }

    /// Publishes an authenticated session in its slot inside the one critical section that also
    /// runs the revocation sweep.
    ///
    /// Membership, the manifest static pin, the wire floor, and the root CRL are checked against
    /// the current view. Of two live links to one peer, both ends keep the one whose initiator
    /// has the smaller `device_id`. A Wire v2 link admitted under the bootstrap secret persists
    /// its exported pairwise secrets, and only when it survives; the view is then refreshed and
    /// the link checked again before it is published, so a revocation, rotation, or CRL entry
    /// that landed around the persistence step is never missed. Any failure drops the link (and
    /// the secrets it persisted) and is returned.
    ///
    /// The open check runs under the state lock that is held through persistence and slot
    /// publication; close sets `closed` before it takes that lock to drain the slots, so a
    /// session either lands before the drain or persists and publishes nothing.
    fn install(
        self: &Arc<Self>,
        accepted: Accepted,
        initiator_id: String,
        kind: Option<SecretKind>,
    ) -> Result<Arc<Link>, RuntimeError> {
        let mut st = self.lock_state();
        let verdict = self
            .refresh_locked(&mut st)
            .and_then(|()| {
                self.admit_session_locked(
                    &st,
                    &accepted.peer_id,
                    &accepted.peer_static,
                    accepted.wire(),
                    kind,
                    accepted.matched.as_deref(),
                )
            })
            .and_then(|()| self.ensure_open());
        if let Err(err) = verdict {
            drop(st);
            accepted.close();
            return Err(err);
        }
        let wire = accepted.wire();
        let signing_pub_hash = st
            .book
            .manifest(&self.group_id)
            .and_then(|m| m.members.iter().find(|x| x.device_id == accepted.peer_id))
            .map(|member| member.signing_pub_hash.as_str());
        let link_roster = link_roster(
            &accepted.peer_id,
            accepted.peer_static,
            accepted.dialed_host.as_ref(),
            signing_pub_hash,
        );
        let Accepted {
            io,
            peer_id,
            peer_static,
            peer_groups,
            exported,
            matched,
            ..
        } = accepted;
        let link = Arc::new(Link {
            id: self.next_link_id.fetch_add(1, Ordering::Relaxed),
            source: Arc::new(Source {
                peer_id: peer_id.clone(),
                peer_static,
            }),
            peer_id,
            peer_static,
            initiator_id,
            io: LinkIo::new(io, self.cfg.write_timeout),
            roster: Arc::new(Mutex::new(link_roster)),
            peer_groups,
            rt: tokio::runtime::Handle::try_current().ok(),
            closed: AtomicBool::new(false),
            cancel: Notify::new(),
            in_work: Mutex::default(),
            pongs: Mutex::default(),
        });
        if let Some(old) = st.slots.get(&link.peer_id).filter(|l| !l.is_closed()) {
            if old.initiator_id < link.initiator_id {
                let old = Arc::clone(old);
                drop(st);
                link.close_transport();
                self.finish_reader(&link, false);
                return Ok(old);
            }
            old.close_transport();
        }
        if kind == Some(SecretKind::Bootstrap)
            && let Some(secrets) = exported
        {
            let persisted = self.store.update_group_book(|book| {
                book.set_pairwise_secrets(&self.group_id, &link.peer_id, secrets.clone())
                    .map_err(Into::into)
            });
            #[cfg(test)]
            fire(&self.hooks.after_pairwise_persist);
            let verdict = persisted.and_then(|()| {
                self.refresh_locked(&mut st)?;
                self.admit_session_locked(
                    &st,
                    &link.peer_id,
                    &link.peer_static,
                    wire,
                    kind,
                    matched.as_deref(),
                )
            });
            if let Err(err) = verdict {
                st.slots.remove(&link.peer_id);
                let cleanup = self.store.update_group_book(|book| {
                    if book.pairwise_secrets(&self.group_id, &link.peer_id) == Some(&secrets) {
                        book.remove_pairwise_secrets(&self.group_id, &link.peer_id);
                    }
                    Ok(())
                });
                if let Err(cleanup) = cleanup {
                    tracing::warn!(error = %cleanup, "refused sibling pairwise secrets not removed");
                }
                drop(st);
                link.close_transport();
                self.finish_reader(&link, false);
                return Err(err);
            }
        }
        st.slots.insert(link.peer_id.clone(), Arc::clone(&link));
        let reader = Reader {
            pool: Arc::downgrade(self),
            turn: st.readers.add(link.id, &link.peer_id, Arc::clone(&link)),
            link: Arc::clone(&link),
            is_its_turn: false,
            is_finished: false,
        };
        drop(st);
        let handle = tokio::spawn(run_link(reader));
        self.track(handle.abort_handle());
        let inner = Arc::clone(self);
        let pushed = Arc::clone(&link);
        let initiator = link.initiator_id == self.local_id;
        let push = tokio::spawn(async move {
            inner.initial_push(&pushed, initiator).await;
        });
        self.track(push.abort_handle());
        Ok(link)
    }

    /// Refreshes the stored view and reports whether `link`'s peer is still admitted.
    fn peer_still_admitted(&self, link: &Link) -> bool {
        let mut st = self.lock_state();
        self.refresh_locked(&mut st).is_ok()
            && self
                .admit_locked(&st, &link.peer_id, &link.peer_static)
                .is_ok()
    }

    /// Pushes the stored manifest (initiator, or responder with a newer `seq`) and, for an
    /// admin, the current rendezvous key. Each frame re-checks the recipient (and admin
    /// authority for the key) under the writer lock right before sealing.
    async fn initial_push(self: &Arc<Self>, link: &Arc<Link>, initiator: bool) {
        if matches!(&link.io, LinkIo::V1(s) if s.peer_left_with_handshake()) {
            // `run_link` hands out what the peer sent and then ends the link.
            return;
        }
        let Ok((book, crl, _)) = self.view() else {
            self.remove_slot(link);
            link.close_transport();
            return;
        };
        let Some(manifest) = book.manifest(&self.group_id).cloned() else {
            return;
        };
        let peer_seq = link
            .peer_groups
            .as_ref()
            .and_then(|g| g.iter().find(|s| s.group_id == self.group_id))
            .map_or(0, |s| s.seq);
        let send_manifest = initiator || manifest.seq > peer_seq;
        let now = current_unix_secs();
        let secrets = book
            .is_group_admin(&self.group_id, &self.local_id, now, crl.as_ref())
            .then(|| book.secrets(&self.group_id).cloned())
            .flatten()
            .filter(|s| s.seq() == manifest.seq);
        let recipient =
            WriteAuthority::new(self, link, recipient_check(&self.group_id, &self.local_id));
        let admin = recipient.with_check(admin_check(&self.group_id, &self.local_id));
        let push = timeout(self.cfg.write_timeout, async {
            if send_manifest {
                link.send_manifest(&manifest, &recipient).await?;
            }
            if let Some(secrets) = &secrets {
                link.send_rendezvous(secrets, &self.group_id, &admin)
                    .await?;
            }
            Ok::<(), RuntimeError>(())
        });
        let res = tokio::select! {
            biased;
            () = link.cancelled() => return,
            res = push => res,
        };
        match res {
            Ok(Ok(())) => {}
            Ok(Err(_)) if recipient.was_denied() => {
                if !self.peer_still_admitted(link) {
                    self.remove_slot(link);
                    link.close_transport();
                }
            }
            Ok(Err(err)) => {
                // Leave the link to its reader so it drains what it read and then ends; keep the
                // immediate cut for a revoked or removed peer.
                tracing::debug!(peer = %link.peer_id, error = %err, "initial push write failed");
                if !self.peer_still_admitted(link) {
                    self.remove_slot(link);
                    link.close_transport();
                }
            }
            Err(_) => {
                self.remove_slot(link);
                link.close_transport();
            }
        }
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
        .map_err(|_| RuntimeError::Timeout("group preamble read timed out"))??;
        let preamble = Preamble::decode(&peeked[..PREAMBLE_LEN])?;
        if preamble.intent != Intent::Session {
            return Err(RuntimeError::Protocol(
                "group pool accepts session intents only".to_owned(),
            ));
        }
        let now = current_unix_secs();
        let (book, crl, persisted) = self.view()?;
        let floor = book
            .manifest(&self.group_id)
            .map_or(1, |m| m.min_wire_version);
        let wire = if preamble.version >= 2 { 2 } else { 1 };
        let group_wire = if floor >= 2 { 2 } else { 1 };
        let pins = group_pins(
            &book,
            &self.group_id,
            &self.local_id,
            crl.as_ref(),
            &persisted,
            now,
        )?;
        let mut roster = admin_roster(&persisted, &book, &self.group_id, crl.as_ref(), wire, now);
        drop((persisted, book));
        if wire < group_wire && !roster.entries().any(|(_, e)| e.state == PeerState::Active) {
            return Err(CoreError::VersionDowngrade {
                peer_min: floor,
                negotiated: preamble.version,
            }
            .into());
        }
        let stream: Box<dyn PathStream> = Box::new(PrefixedPathStream::new(stream, peeked));
        let mut index = PinIndex::default();
        if wire == group_wire {
            for pin in pins {
                match add_pin(&mut roster, &pin) {
                    Ok(()) => index.record(&self.group_id, &pin),
                    Err(err) => {
                        tracing::debug!(peer = %pin.device_id, error = %err, "group member skipped");
                    }
                }
            }
        }
        // A pool never refuses: a refusal would link the group endpoint to the host.
        let accepted = accept_handshake(
            stream,
            &self.identity,
            roster,
            preamble.version,
            &self.v2_state,
            Some(&self.admission),
            Some(guard),
            None,
            #[cfg(feature = "webrtc")]
            None,
        )
        .await?;
        let grouped = matches!(
            accepted.peer_groups.as_deref(),
            Some([only]) if only.group_id == self.group_id
        );
        let routed = grouped
            .then(|| {
                index.route(
                    &self.group_id,
                    &accepted.peer_id,
                    &accepted.peer_static,
                    accepted.wire(),
                    accepted.matched.as_deref(),
                )
            })
            .flatten();
        if let Some(kind) = routed {
            let peer = accepted.peer_id.clone();
            self.install_inbound(accepted, kind).await?;
            return Ok(peer);
        }
        self.admit_admin_session(accepted).await
    }

    /// Admits a session that is not a sibling route as an ordinary admin control session: the
    /// peer is an ordinarily paired `Active` entry ([`ordinary_entry`]) and, against a refreshed
    /// view, the root or the live co-admin of this group with the manifest's static key, both
    /// ends CRL-clean and the local device an active member. The session is then served by
    /// [`Self::run_admin_session`]. Returns the admin's `device_id`; anything else is closed.
    async fn admit_admin_session(
        self: Arc<Self>,
        accepted: Accepted,
    ) -> Result<String, RuntimeError> {
        let store = self.store.clone();
        let persisted = match blocking(move || store.load_roster()).await {
            Ok(roster) => roster,
            Err(err) => {
                accepted.close();
                return Err(err);
            }
        };
        let verdict = self
            .admin_verdict(&persisted, &accepted)
            .and_then(|device| {
                Arc::clone(&self.admin_sessions)
                    .try_acquire_owned()
                    .map(|permit| (device, permit))
                    .map_err(|_| RuntimeError::RateLimited("too many admin control sessions"))
            });
        let (device, permit) = match verdict {
            Ok(admitted) => admitted,
            Err(err) => {
                accepted.close();
                return Err(err);
            }
        };
        let inner = Arc::clone(&self);
        let sender = device.clone();
        let task = tokio::spawn(async move {
            let _permit = permit;
            inner
                .run_admin_session(accepted.io, sender, persisted)
                .await;
        });
        self.track(task.abort_handle());
        Ok(device)
    }

    fn admin_verdict(
        &self,
        persisted: &Roster,
        accepted: &Accepted,
    ) -> Result<String, RuntimeError> {
        let device = ordinary_entry(persisted, accepted)
            .map(|e| e.device_id.clone())
            .ok_or(CoreError::HostKeyUnverified)?;
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        let crl = st.crl.as_ref();
        let manifest = st
            .book
            .manifest(&self.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(self.group_id.clone()))?;
        if !is_active_member(manifest, &self.local_id) || crl_revokes(crl, &self.local_id) {
            return Err(CoreError::GroupMemberRevoked(self.local_id.clone()).into());
        }
        roster_ok(&st.roster, manifest, &device)?;
        let admin = !crl_revokes(crl, &device)
            && member_static(manifest, &device) == Some(accepted.peer_static)
            && st
                .book
                .is_group_admin(&self.group_id, &device, current_unix_secs(), crl);
        if !admin {
            return Err(CoreError::GroupUnauthorized(format!(
                "{device} is not an admin of {}",
                self.group_id
            ))
            .into());
        }
        Ok(device)
    }

    /// Serves one admin control session: `0x0A` and `0x0B` for this group go through
    /// [`handle_session_group_frame`], application data and frames for other groups are dropped
    /// with an `Audit` event, and the session closes when the peer closes, the pool closes, or
    /// no control frame arrives for [`ADMIN_SESSION_IDLE_TIMEOUT`].
    async fn run_admin_session(
        self: Arc<Self>,
        mut io: AcceptedIo,
        sender: String,
        roster: Roster,
    ) {
        let roster = Mutex::new(roster);
        let mut idle_since = Instant::now();
        loop {
            let left = ADMIN_SESSION_IDLE_TIMEOUT.saturating_sub(idle_since.elapsed());
            if left.is_zero() || self.closed.load(Ordering::Acquire) {
                break;
            }
            let next = async {
                match &mut io {
                    AcceptedIo::V1(s) => s.next_event_locked_now(&roster).await,
                    AcceptedIo::V2(s) => s.next_event_locked_now(&roster).await,
                }
            };
            let Ok(Ok(Some(event))) = timeout(left, next).await else {
                break;
            };
            let control = match &event {
                SessionEvent::GroupManifestReceived(m) => Some(m.group_id == self.group_id),
                SessionEvent::GroupRendezvousReceived(f) => Some(f.group_id == self.group_id),
                _ => None,
            };
            match (control, event) {
                (Some(true), event) => {
                    if self.control_authority(&sender, &|_, _, _| Ok(())).is_err() {
                        break;
                    }
                    idle_since = Instant::now();
                    self.apply_control_frame(&sender, event).await;
                }
                (Some(false), _) => {
                    let ev = self.audit(
                        &sender,
                        "group.manifest",
                        "control frame for another group dropped".to_owned(),
                    );
                    self.emit_control(ev);
                }
                (None, SessionEvent::AppData(_)) => {
                    let ev = self.audit(
                        &sender,
                        &format!("group.send:{}", self.group_id),
                        "app data on an admin control session dropped".to_owned(),
                    );
                    self.emit_control(ev);
                }
                (None, SessionEvent::Closed { .. }) => break,
                (None, _) => {}
            }
        }
        let _ = timeout(CLOSE_GRACE, async {
            match &mut io {
                AcceptedIo::V1(s) => s.send_close(1000, "admin session closed").await,
                AcceptedIo::V2(s) => s.send_close(1000, "admin session closed").await,
            }
        })
        .await;
    }

    async fn apply_control_frame(&self, sender: &str, event: SessionEvent) {
        let store = self.store.clone();
        let local = self.local_id.clone();
        let from = sender.to_owned();
        let outcome = blocking(move || {
            store.run(|s| Ok(handle_session_group_frame(s, &local, &from, &event)))
        })
        .await;
        {
            let mut st = self.lock_state();
            if let Err(err) = self.refresh_locked(&mut st) {
                tracing::debug!(error = %err, "group book refresh failed");
            }
        }
        let (cap, reason) = match outcome {
            Ok(Some(o)) if o.ingested => return,
            Ok(Some(o)) => (
                match o.kind {
                    GroupFrameKind::Manifest => "group.manifest",
                    GroupFrameKind::Rendezvous => "group.rendezvous",
                },
                o.error.unwrap_or_default(),
            ),
            Ok(None) => return,
            Err(err) => ("group.manifest", err.to_string()),
        };
        let ev = self.audit(sender, cap, reason);
        self.emit_control(ev);
    }

    async fn handle_event(self: &Arc<Self>, link: &Arc<Link>, event: SessionEvent) -> bool {
        if matches!(
            event,
            SessionEvent::GroupManifestReceived(_) | SessionEvent::GroupRendezvousReceived(_)
        ) {
            let _ = self.refresh_locked(&mut self.lock_state());
            if link.is_closed() {
                return false;
            }
        }
        match event {
            SessionEvent::AppData(_) => {
                let mut st = self.lock_state();
                let store = self.changes.store();
                let Some(payload) = lock_unpoisoned(&link.in_work).take() else {
                    return false;
                };
                let current = !self.closed.load(Ordering::Acquire)
                    && !link.is_closed()
                    && st.slots.get(&link.peer_id).is_some_and(|l| l.id == link.id);
                if !current {
                    *lock_unpoisoned(&link.in_work) = Some(payload);
                    return false;
                }
                let verdict = self
                    .refresh_locked(&mut st)
                    .and_then(|()| self.check_data_locked(&st, link));
                match verdict {
                    Ok(()) => {
                        self.emit_data_locked(&st, store, Arc::clone(&link.source), payload);
                    }
                    Err(RuntimeError::Closed) => {
                        *lock_unpoisoned(&link.in_work) = Some(payload);
                        return false;
                    }
                    Err(err) => {
                        let cap = format!("group.send:{}", self.group_id);
                        self.emit_control(self.audit(&link.peer_id, &cap, err.to_string()));
                    }
                }
                drop(st);
                !link.is_closed()
            }
            SessionEvent::GroupManifestReceived(manifest) => {
                match self.apply_manifest(&link.peer_id, &manifest, false).await {
                    Ok(_)
                    | Err(RuntimeError::Core(
                        CoreError::GroupSeqRollback { .. } | CoreError::GroupNotFound(_),
                    )) => {}
                    Err(err) => {
                        let ev = self.audit(&link.peer_id, "group.manifest", err.to_string());
                        self.emit_control(ev);
                    }
                }
                !link.is_closed()
            }
            SessionEvent::GroupRendezvousReceived(frame) => {
                let res = if frame.group_id == self.group_id {
                    self.apply_rendezvous(&link.peer_id, frame).await
                } else {
                    Err(CoreError::GroupNotFound(frame.group_id.clone()).into())
                };
                if let Err(err) = res {
                    let ev = self.audit(&link.peer_id, "group.rendezvous", err.to_string());
                    self.emit_control(ev);
                }
                !link.is_closed()
            }
            SessionEvent::PongReceived(cookie) => {
                if let Some(answered) = link.waiting_pongs().remove(&cookie) {
                    let _ = answered.send(());
                }
                !link.is_closed()
            }
            SessionEvent::Closed { .. } => false,
            _ => !link.is_closed(),
        }
    }

    async fn apply_rendezvous(
        &self,
        sender: &str,
        frame: GroupRendezvousFrame,
    ) -> Result<(), RuntimeError> {
        let crl = self.root_crl()?;
        let store = self.store.clone();
        let sender = sender.to_owned();
        let now = current_unix_secs();
        blocking(move || {
            store.update_group_book(|book| {
                book.ingest_group_rendezvous_frame(&sender, &frame, now, crl.as_ref())
                    .map_err(Into::into)
            })
        })
        .await?;
        let mut st = self.lock_state();
        self.refresh_locked(&mut st)?;
        Ok(())
    }
}

/// The reader of one link. However its task ends, the pool gets what the session still holds.
struct Reader {
    pool: Weak<Inner>,
    link: Arc<Link>,
    turn: Turn,
    is_its_turn: bool,
    is_finished: bool,
}

impl Reader {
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

impl Drop for Reader {
    fn drop(&mut self) {
        self.link.closed.store(true, Ordering::Release);
        self.link.cancel.notify_waiters();
        self.finish();
        if let Some(inner) = self.pool.upgrade() {
            inner.remove_slot(&self.link);
        }
    }
}

async fn run_link(mut reader: Reader) {
    if !reader.wait_for_turn().await {
        return;
    }
    let link = Arc::clone(&reader.link);
    loop {
        #[cfg(test)]
        if let Some(inner) = reader.pool.upgrade() {
            fire_gate(&inner.hooks.before_read).await;
        }
        let event = match link.next_event().await {
            Ok(Some(ev)) => ev,
            Ok(None) | Err(_) => break,
        };
        let Some(inner) = reader.pool.upgrade() else {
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
}

mod admin;
mod v2_gossip;
mod v2_pool;
mod v2_secrets;
mod v2_stream;
mod v2_transport;
pub use admin::{
    GroupV2GrantSender, GroupV2InitResult, GroupV2Removal, GroupV2Renewal, default_group_caps,
    format_rfc3339_utc, group_add_member, group_create, group_forget, group_ingest_manifest,
    group_remove_member, group_renew, group_v2_forget, group_v2_ingest_crl,
    group_v2_ingest_epoch_batch, group_v2_ingest_local_grant, group_v2_ingest_manifest,
    group_v2_init_single, group_v2_install_edge_secrets, group_v2_install_secrets,
    group_v2_prepare_and_sign_manifest, group_v2_register_pinned_genesis, group_v2_remove_member,
    group_v2_renew, group_v2_validate_proposal, normalize_endpoint_hint,
};
pub use tendril_core::group_v2::VerifiedMemberPinV2;
pub use v2_gossip::{GroupV2FrameKind, GroupV2FrameOutcome, handle_session_group_v2_frame};
pub use v2_pool::{GroupPoolV2, GroupV2Event};
pub use v2_secrets::{
    EdgeCacheSweepReport, EdgePeerSecretCache, EdgePeerSecretEntry, EdgePromotionAction,
    Msg1CandidateSource, Msg1MidstateCandidate, Msg1MidstateTable,
};
pub use v2_stream::{DEFAULT_STREAM_READ_QUEUE_BYTES, TendrilStream, TendrilStreamConfig};

#[cfg(test)]
mod tests;
