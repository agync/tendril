//! Host lifecycle, guest concurrency quota, and client dialer for revocable share links
//! (`tendril://share`, ADR-0008).
//!
//! [`ShareHostSupervisor`] binds isolated `/v1/relay` mailboxes and `iroh` P2P listeners
//! (`Dedicated` up to [`MAX_DEDICATED_SHARE_P2P_ENDPOINTS`], then `GuestShared` fallback) on
//! top of [`InboundRouter`], persists host share state in [`Roster`] through [`RosterAccess`],
//! sweeps expired shares every [`SHARE_EXPIRY_SWEEP_INTERVAL`], and tears listeners down
//! immediately on withdrawal without ever touching [`Roster::revoke_peer`].
//!
//! Lock order: `op_lock` (async) -> `RosterAccess` (store file lock -> in-memory roster mutex)
//! -> `state` (short sync mutex, NEVER held across `.await`).

use std::collections::HashMap;
#[cfg(feature = "p2p-iroh")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use tendril_core::crypto::{HybridSigningPublicKey, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::Grant;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::is_v2_relay_hint;
use tendril_core::relay_auth::RelayAuthRole;
use tendril_core::roster::Roster;
use tendril_core::routes::MAX_ROUTE_SEQ;
use tendril_core::share::{
    IssuedShareUri, MAX_SHARE_CONCURRENT_CEIL, MAX_SHARE_LABEL_LEN, ShareAudience,
    ShareConnectOptions, ShareCreateParams, ShareDroppedHint, ShareEntry, ShareP2pMode,
    ShareSummary, ShareUri, ShareUriAudience, build_signed_share_uri, validate_share_caps,
};
use tendril_core::stream::StreamError;
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};
#[cfg(feature = "p2p-iroh")]
use zeroize::Zeroizing;

use crate::announce::{RosterAccess, note_admission_change};
use crate::driver::current_unix_secs;
use crate::error::RuntimeError;
use crate::provider::{PathListener, PathStream};
#[cfg(feature = "p2p-iroh")]
use crate::providers::egress::{DestClass, classify_destination};
use crate::providers::egress::{EgressKind, HintSource};
use crate::providers::hints::{
    DialWire, HintDialerConfig, HintDialers, HintInput, HintTarget, MultiDialOptions,
    build_pairing_candidates, normalize_operator_endpoint,
};
#[cfg(feature = "p2p-iroh")]
use crate::providers::p2p::{P2pListener, P2pOptions, P2pRelayMode};
use crate::providers::relay::{
    REGISTER_REJECTED_PREFIX, RelayClientAuth, RelayListener, RelayListenerConfig, check_relay_url,
};
use crate::router::InboundRouter;
use crate::store::StateStore;
use crate::v2_driver::V2SessionDriver;

/// Maximum active dedicated per-share `iroh` P2P endpoints before `GuestShared` fallback.
pub const MAX_DEDICATED_SHARE_P2P_ENDPOINTS: usize = tendril_core::share::MAX_DEDICATED_SHARE_P2P;

/// Endpoint-wide ceiling on simultaneous authenticated share guest sessions across all transports.
pub const MAX_GUEST_SESSIONS_TOTAL: usize = 32;

/// Background sweep period for tearing down expired share listeners and waking live sessions.
pub const SHARE_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

const LISTENER_STOP_TIMEOUT: Duration = Duration::from_secs(2);

fn lock<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// ShareGuestQuota & ShareGuestPermit
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct GuestQuotaState {
    total: usize,
    per_share: HashMap<String, usize>,
}

#[derive(Debug)]
struct GuestQuotaInner {
    max_total: usize,
    state: StdMutex<GuestQuotaState>,
}

/// Thread-safe endpoint-wide (`<= 32`) and per-share (`<= entry.max_concurrent`) guest session
/// concurrency limiter across all transports.
#[derive(Debug, Clone)]
pub struct ShareGuestQuota {
    inner: Arc<GuestQuotaInner>,
}

impl Default for ShareGuestQuota {
    fn default() -> Self {
        Self::new()
    }
}

impl ShareGuestQuota {
    /// Creates a quota with the default endpoint-wide ceiling ([`MAX_GUEST_SESSIONS_TOTAL`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_total(MAX_GUEST_SESSIONS_TOTAL)
    }

    /// Creates a quota with an explicit endpoint-wide ceiling (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_total(max_total: usize) -> Self {
        Self {
            inner: Arc::new(GuestQuotaInner {
                max_total: max_total.max(1),
                state: StdMutex::new(GuestQuotaState::default()),
            }),
        }
    }

    /// Attempts to acquire one guest permit for `sid` subject to both the endpoint-wide cap and
    /// `max_concurrent` for `sid`.
    pub fn try_acquire(
        &self,
        sid: &str,
        max_concurrent: u16,
    ) -> Result<ShareGuestPermit, CoreError> {
        let limit = usize::from(max_concurrent);
        let mut st = lock(&self.inner.state);
        if limit == 0 || st.total >= self.inner.max_total {
            return Err(CoreError::ProtocolViolation(
                "share concurrent session limit reached",
            ));
        }
        let current = st.per_share.get(sid).copied().unwrap_or(0);
        if current >= limit {
            return Err(CoreError::ProtocolViolation(
                "share concurrent session limit reached",
            ));
        }
        st.total += 1;
        st.per_share.insert(sid.to_owned(), current + 1);
        Ok(ShareGuestPermit {
            inner: Arc::clone(&self.inner),
            sid: sid.to_owned(),
        })
    }

    /// Returns the total number of currently held guest permits across all shares.
    #[must_use]
    pub fn active_total(&self) -> usize {
        lock(&self.inner.state).total
    }

    /// Returns the number of currently held guest permits for `sid`.
    #[must_use]
    pub fn active_for_share(&self, sid: &str) -> usize {
        lock(&self.inner.state)
            .per_share
            .get(sid)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the configured endpoint-wide maximum guest session count.
    #[must_use]
    pub fn max_total(&self) -> usize {
        self.inner.max_total
    }
}

/// Owned guest concurrency permit held on [`V2SessionDriver`] / [`crate::ConcurrentV2Session`];
/// decrements endpoint-wide and per-share counts on drop.
#[derive(Debug)]
pub struct ShareGuestPermit {
    inner: Arc<GuestQuotaInner>,
    sid: String,
}

impl ShareGuestPermit {
    /// Returns the share identifier (`shr_...`) this permit is charged against.
    #[must_use]
    pub fn sid(&self) -> &str {
        &self.sid
    }
}

impl Drop for ShareGuestPermit {
    fn drop(&mut self) {
        let mut st = lock(&self.inner.state);
        st.total = st.total.saturating_sub(1);
        if let Some(count) = st.per_share.get_mut(&self.sid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.per_share.remove(&self.sid);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration and Options Types
// ---------------------------------------------------------------------------

/// Host `/v1/relay` configuration for binding per-share mailboxes.
#[derive(Debug, Clone)]
pub struct ShareRelayConfig {
    /// Fragment-free `/v1/relay` WebSocket URL (`ws://` on loopback or `wss://`).
    pub url: String,
    /// Optional admission credentials (open relay, `register-only` HMAC, or wildcard ticket;
    /// never Section 2.5.1 meeting tickets).
    pub auth: Option<RelayClientAuth>,
    /// Optional expected `Challenge.host` value.
    pub expected_host: Option<String>,
    /// Listener timing/standby/power configuration.
    pub listener_config: RelayListenerConfig,
}

impl ShareRelayConfig {
    /// Creates a relay configuration targeting `url` with no admission credentials.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            auth: None,
            expected_host: None,
            listener_config: RelayListenerConfig::default(),
        }
    }

    /// Attaches optional admission credentials (`RelayClientAuth`).
    #[must_use]
    pub fn with_auth(mut self, auth: Option<RelayClientAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the expected `Challenge.host` value verified during relay bind.
    #[must_use]
    pub fn with_expected_host(mut self, host: Option<String>) -> Self {
        self.expected_host = host;
        self
    }

    /// Overrides the [`RelayListenerConfig`] used for per-share mailboxes.
    #[must_use]
    pub const fn with_listener_config(mut self, config: RelayListenerConfig) -> Self {
        self.listener_config = config;
        self
    }
}

/// Host `iroh` P2P configuration for dedicated (`<= 8`) and `GuestShared` share listeners.
#[cfg(feature = "p2p-iroh")]
#[derive(Debug, Clone)]
pub struct ShareP2pConfig {
    /// Base `iroh` options (`publish_pkarr`, `resolve_pkarr`, `port_mapping`, and
    /// `advertise_direct_addrs` are always forced `false` on share listeners).
    pub options: P2pOptions,
}

#[cfg(feature = "p2p-iroh")]
impl ShareP2pConfig {
    /// Creates a share P2P configuration using `relay_mode` with privacy defaults enforced.
    #[must_use]
    pub fn new(relay_mode: P2pRelayMode) -> Self {
        Self::from_options(P2pOptions::for_v2_listener(relay_mode))
    }

    /// Wraps explicit [`P2pOptions`] while forcing share privacy invariants off.
    #[must_use]
    pub fn from_options(options: P2pOptions) -> Self {
        Self {
            options: sanitize_share_p2p_options(&options),
        }
    }
}

#[cfg(feature = "p2p-iroh")]
fn sanitize_share_p2p_options(base: &P2pOptions) -> P2pOptions {
    let mut opts = base.clone();
    opts.publish_pkarr = false;
    opts.resolve_pkarr = false;
    opts.port_mapping = false;
    opts.advertise_direct_addrs = false;
    opts.hint_dialer = false;
    opts
}

/// Host options for [`ShareHostSupervisor::issue_share_uri`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueShareOptions {
    /// Capabilities granted by this share link (non-empty; validated by core).
    pub caps: Vec<String>,
    /// Optional human-readable operator label (`1..=64` UTF-8 bytes, no control chars).
    pub label: Option<String>,
    /// Optional lifetime in seconds (`None` = unbounded, `Some(0)` rejected).
    pub ttl_secs: Option<u64>,
    /// Audience policy (`Any`, `Claim`, `Device`, `Anchor`).
    pub audience: ShareAudience,
    /// Optional per-share concurrent session cap (`1..=32`, default `8`).
    pub max_concurrent: Option<u16>,
    /// Optional host display name encoded in `host=` (`1..=64` B; defaults to `identity.host_id()`).
    pub host_name: Option<String>,
    /// Include local/direct hints (`base_direct_hints`, and local `?addr=` for `P2pRelayMode::Disabled`)
    /// only when `true`. Defaults to `false`.
    pub advertise_local: bool,
}

impl Default for IssueShareOptions {
    fn default() -> Self {
        Self {
            caps: Vec::new(),
            label: None,
            ttl_secs: None,
            audience: ShareAudience::Any,
            max_concurrent: None,
            host_name: None,
            advertise_local: false,
        }
    }
}

impl IssueShareOptions {
    /// Constructs share issuance options for `caps` with `ShareAudience::Any` and `advertise_local: false`.
    #[must_use]
    pub fn new(caps: Vec<String>) -> Self {
        Self {
            caps,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    #[must_use]
    pub const fn with_ttl_secs(mut self, ttl_secs: Option<u64>) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    #[must_use]
    pub const fn with_audience(mut self, audience: ShareAudience) -> Self {
        self.audience = audience;
        self
    }

    #[must_use]
    pub const fn with_max_concurrent(mut self, max_concurrent: u16) -> Self {
        self.max_concurrent = Some(max_concurrent);
        self
    }

    #[must_use]
    pub fn with_host_name(mut self, host_name: impl Into<String>) -> Self {
        self.host_name = Some(host_name.into());
        self
    }

    #[must_use]
    pub const fn with_advertise_local(mut self, advertise_local: bool) -> Self {
        self.advertise_local = advertise_local;
        self
    }
}

/// Client options for connecting to a revocable share URI via [`connect_share`] or
/// [`ShareHostSupervisor::connect_share`].
#[derive(Debug, Clone, Default)]
pub struct ConnectShareOptions {
    /// Explicit endpoint override; when `Some`, dials only this endpoint instead of URI `ep=` hints.
    pub endpoint: Option<String>,
    /// Optional client display name carried in `ShareClaim.name` (`1..=64` B).
    pub name: Option<String>,
    /// Request `stream/v1` byte-stream upgrade mode.
    pub stream: bool,
    /// Anchor hybrid signing public key (required for `Anchor` shares).
    pub anchor_signing_pub: Option<HybridSigningPublicKey>,
    /// Direct signed grant covering `share.redeem` or `share.redeem:<sid>` (required for `Anchor`).
    pub anchor_grant: Option<Grant>,
    /// Optional application-data idle timeout in milliseconds.
    pub idle_timeout_ms: Option<u64>,
    /// Whether to use a fresh ephemeral identity instead of the caller's persistent identity.
    /// `None` defaults to `true` for `Any` shares and `false` for `Claim`, `Device`, and `Anchor`.
    pub ephemeral_identity: Option<bool>,
    /// Dialer transport configuration (relay auth, P2P relay mode, bind addresses, etc.).
    pub dialer_config: HintDialerConfig,
    /// Relay origins permitted to receive `dialer_config.relay_auth`.
    pub relay_auth_origins: Vec<String>,
}

// ---------------------------------------------------------------------------
// Stoppable Per-Share Listener Wrappers
// ---------------------------------------------------------------------------

struct ShareListenerHandle {
    #[cfg(feature = "p2p-iroh")]
    endpoint: String,
    #[cfg(feature = "p2p-iroh")]
    bound_sockets: Vec<SocketAddr>,
    stop_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

impl ShareListenerHandle {
    fn trigger_stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    async fn stop_and_wait(mut self) {
        let _ = self.stop_tx.send(true);
        let _ = timeout(LISTENER_STOP_TIMEOUT, self.done_rx.wait_for(|done| *done)).await;
    }
}

impl Drop for ShareListenerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

struct StoppableRelayListener {
    listener: Option<RelayListener>,
    endpoint: String,
    stop_rx: watch::Receiver<bool>,
    done_tx: watch::Sender<bool>,
}

impl Drop for StoppableRelayListener {
    fn drop(&mut self) {
        drop(self.listener.take());
        let _ = self.done_tx.send(true);
    }
}

#[async_trait]
impl PathListener for StoppableRelayListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        if *self.stop_rx.borrow() {
            drop(self.listener.take());
            let _ = self.done_tx.send(true);
            return Err(RuntimeError::Closed);
        }
        let Some(listener) = self.listener.as_mut() else {
            let _ = self.done_tx.send(true);
            return Err(RuntimeError::Closed);
        };
        tokio::select! {
            biased;
            _ = self.stop_rx.changed() => {
                drop(self.listener.take());
                let _ = self.done_tx.send(true);
                Err(RuntimeError::Closed)
            }
            res = listener.accept() => {
                if matches!(res, Err(RuntimeError::Closed)) {
                    drop(self.listener.take());
                    let _ = self.done_tx.send(true);
                }
                res
            }
        }
    }

    fn local_endpoint(&self) -> String {
        self.endpoint.clone()
    }
}

#[cfg(feature = "p2p-iroh")]
struct StoppableP2pListener {
    listener: Option<P2pListener>,
    endpoint: String,
    stop_rx: watch::Receiver<bool>,
    done_tx: watch::Sender<bool>,
}

#[cfg(feature = "p2p-iroh")]
impl Drop for StoppableP2pListener {
    fn drop(&mut self) {
        drop(self.listener.take());
        let _ = self.done_tx.send(true);
    }
}

#[cfg(feature = "p2p-iroh")]
#[async_trait]
impl PathListener for StoppableP2pListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        if *self.stop_rx.borrow() {
            if let Some(listener) = self.listener.take() {
                listener.close_now().await;
            }
            let _ = self.done_tx.send(true);
            return Err(RuntimeError::Closed);
        }
        let Some(listener) = self.listener.as_mut() else {
            let _ = self.done_tx.send(true);
            return Err(RuntimeError::Closed);
        };
        tokio::select! {
            biased;
            _ = self.stop_rx.changed() => {
                if let Some(listener) = self.listener.take() {
                    listener.close_now().await;
                }
                let _ = self.done_tx.send(true);
                Err(RuntimeError::Closed)
            }
            res = listener.accept() => {
                if matches!(res, Err(RuntimeError::Closed)) {
                    if let Some(listener) = self.listener.take() {
                        listener.close_now().await;
                    }
                    let _ = self.done_tx.send(true);
                }
                res
            }
        }
    }

    fn local_endpoint(&self) -> String {
        self.endpoint.clone()
    }
}

fn spawn_relay_into_router(router: &InboundRouter, listener: RelayListener) -> ShareListenerHandle {
    let endpoint = listener.local_endpoint();
    let (stop_tx, stop_rx) = watch::channel(false);
    let (done_tx, done_rx) = watch::channel(false);
    let wrapped = StoppableRelayListener {
        listener: Some(listener),
        endpoint,
        stop_rx,
        done_tx,
    };
    router.spawn_listener(&Handle::current(), Box::new(wrapped));
    ShareListenerHandle {
        #[cfg(feature = "p2p-iroh")]
        endpoint: String::new(),
        #[cfg(feature = "p2p-iroh")]
        bound_sockets: Vec::new(),
        stop_tx,
        done_rx,
    }
}

#[cfg(feature = "p2p-iroh")]
fn spawn_p2p_into_router(router: &InboundRouter, listener: P2pListener) -> ShareListenerHandle {
    let endpoint = listener.current_endpoint();
    let bound_sockets = listener.bound_sockets();
    let (stop_tx, stop_rx) = watch::channel(false);
    let (done_tx, done_rx) = watch::channel(false);
    let wrapped = StoppableP2pListener {
        listener: Some(listener),
        endpoint: endpoint.clone(),
        stop_rx,
        done_tx,
    };
    router.spawn_listener(&Handle::current(), Box::new(wrapped));
    ShareListenerHandle {
        endpoint,
        bound_sockets,
        stop_tx,
        done_rx,
    }
}

#[cfg(feature = "p2p-iroh")]
fn format_share_p2p_hint(
    base_endpoint: &str,
    bound_sockets: &[SocketAddr],
    relay_mode: &P2pRelayMode,
    advertise_local: bool,
) -> String {
    if !advertise_local || !matches!(relay_mode, P2pRelayMode::Disabled) {
        return base_endpoint.to_owned();
    }
    let addrs: Vec<String> = bound_sockets
        .iter()
        .filter(|sock| classify_destination(sock.ip()) != DestClass::Blocked)
        .map(|sock| format!("addr={sock}"))
        .collect();
    if addrs.is_empty() {
        return base_endpoint.to_owned();
    }
    let base = base_endpoint
        .split_once('?')
        .map_or(base_endpoint, |(head, _)| head);
    format!("{base}?{}", addrs.join("&"))
}

// ---------------------------------------------------------------------------
// ShareHostSupervisor
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SupervisorState {
    relay_listeners: HashMap<String, ShareListenerHandle>,
    #[cfg(feature = "p2p-iroh")]
    dedicated_p2p: HashMap<String, ShareListenerHandle>,
    #[cfg(feature = "p2p-iroh")]
    guest_p2p: Option<ShareListenerHandle>,
    sweeper_task: Option<JoinHandle<()>>,
}

/// Supervises host-side revocable share link listeners, persistence, expiry sweeps, and quotas.
pub struct ShareHostSupervisor {
    identity: EndpointIdentity,
    access: RosterAccess,
    router: Arc<InboundRouter>,
    guest_quota: ShareGuestQuota,
    relay_config: Option<ShareRelayConfig>,
    #[cfg(feature = "p2p-iroh")]
    p2p_config: Option<ShareP2pConfig>,
    next_route_seq: AtomicU64,
    op_lock: AsyncMutex<()>,
    state: StdMutex<SupervisorState>,
}

impl std::fmt::Debug for ShareHostSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = lock(&self.state);
        let mut d = f.debug_struct("ShareHostSupervisor");
        d.field("host_id", &self.identity.host_id())
            .field("relay_listeners", &st.relay_listeners.len())
            .field("guest_quota", &self.guest_quota);
        #[cfg(feature = "p2p-iroh")]
        d.field("dedicated_p2p", &st.dedicated_p2p.len())
            .field("has_guest_p2p", &st.guest_p2p.is_some());
        d.finish_non_exhaustive()
    }
}

impl Drop for ShareHostSupervisor {
    fn drop(&mut self) {
        let mut st = lock(&self.state);
        if let Some(task) = st.sweeper_task.take() {
            task.abort();
        }
        for (_, h) in st.relay_listeners.drain() {
            h.trigger_stop();
        }
        #[cfg(feature = "p2p-iroh")]
        {
            for (_, h) in st.dedicated_p2p.drain() {
                h.trigger_stop();
            }
            if let Some(h) = st.guest_p2p.take() {
                h.trigger_stop();
            }
        }
    }
}

impl ShareHostSupervisor {
    /// Creates a new supervisor over optional `store`, shared `roster`, `router`, and `guest_quota`.
    #[must_use]
    pub fn new(
        identity: EndpointIdentity,
        store: Option<StateStore>,
        roster: Arc<StdMutex<Roster>>,
        router: Arc<InboundRouter>,
        guest_quota: ShareGuestQuota,
    ) -> Self {
        let access = RosterAccess::new(store.map(Arc::new), roster).with_local_signer(
            identity.host_id(),
            identity.signing_key().public_key().clone(),
        );
        Self::with_roster_access(identity, access, router, guest_quota)
    }

    /// Creates a new supervisor backed by an existing [`RosterAccess`].
    #[must_use]
    pub fn with_roster_access(
        identity: EndpointIdentity,
        access: RosterAccess,
        router: Arc<InboundRouter>,
        guest_quota: ShareGuestQuota,
    ) -> Self {
        let initial_seq = lock(access.roster()).local_routes().map_or(0, |s| s.seq());
        Self {
            identity,
            access,
            router,
            guest_quota,
            relay_config: None,
            #[cfg(feature = "p2p-iroh")]
            p2p_config: None,
            next_route_seq: AtomicU64::new(initial_seq),
            op_lock: AsyncMutex::new(()),
            state: StdMutex::new(SupervisorState::default()),
        }
    }

    /// Configures `/v1/relay` per-share mailbox registration.
    #[must_use]
    pub fn with_relay(mut self, config: ShareRelayConfig) -> Self {
        self.relay_config = Some(config);
        self
    }

    /// Configures `iroh` P2P share listeners (`Dedicated` up to 8, then `GuestShared`).
    #[cfg(feature = "p2p-iroh")]
    #[must_use]
    pub fn with_p2p(mut self, config: ShareP2pConfig) -> Self {
        self.p2p_config = Some(config);
        self
    }

    /// Returns the shared [`ShareGuestQuota`] to install on [`crate::V2ResponderState`].
    #[must_use]
    pub fn guest_quota(&self) -> ShareGuestQuota {
        self.guest_quota.clone()
    }

    /// Returns the [`RosterAccess`] handle backing this supervisor.
    #[must_use]
    pub fn roster_access(&self) -> &RosterAccess {
        &self.access
    }

    /// Returns the number of currently bound per-share `/v1/relay` listeners.
    #[must_use]
    pub fn active_relay_listener_count(&self) -> usize {
        lock(&self.state).relay_listeners.len()
    }

    /// Returns the number of currently bound dedicated per-share `iroh` P2P listeners.
    #[cfg(feature = "p2p-iroh")]
    #[must_use]
    pub fn active_dedicated_p2p_count(&self) -> usize {
        lock(&self.state).dedicated_p2p.len()
    }

    /// Reports whether the shared `GuestShared` `iroh` P2P listener is currently bound.
    #[cfg(feature = "p2p-iroh")]
    #[must_use]
    pub fn has_guest_shared_p2p(&self) -> bool {
        lock(&self.state).guest_p2p.is_some()
    }

    const fn p2p_configured(&self) -> bool {
        #[cfg(feature = "p2p-iroh")]
        {
            self.p2p_config.is_some()
        }
        #[cfg(not(feature = "p2p-iroh"))]
        {
            false
        }
    }

    fn alloc_route_seq(&self, floor: u64) -> Result<u64, CoreError> {
        loop {
            let cur = self.next_route_seq.load(Ordering::Acquire);
            let base = cur.max(floor);
            if base >= MAX_ROUTE_SEQ {
                return Err(CoreError::ProtocolViolation("route sequence exhausted"));
            }
            let next = base + 1;
            if self
                .next_route_seq
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next);
            }
        }
    }

    async fn load_roster(&self) -> Result<Roster, RuntimeError> {
        if self.access.store().is_some() {
            let access = self.access.clone();
            tokio::task::spawn_blocking(move || access.load())
                .await
                .map_err(|err| RuntimeError::Storage(format!("share roster load failed: {err}")))?
        } else {
            self.access.load()
        }
    }

    async fn update_roster<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError> + Send + 'static,
    {
        if self.access.store().is_some() {
            let access = self.access.clone();
            tokio::task::spawn_blocking(move || access.update(f))
                .await
                .map_err(|err| {
                    RuntimeError::Storage(format!("share roster update failed: {err}"))
                })?
        } else {
            self.access.update(f)
        }
    }

    async fn update_roster_if_changed<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Roster) -> Result<(T, bool), RuntimeError> + Send + 'static,
    {
        if self.access.store().is_some() {
            let access = self.access.clone();
            tokio::task::spawn_blocking(move || access.update_if_changed(f))
                .await
                .map_err(|err| {
                    RuntimeError::Storage(format!("share roster update failed: {err}"))
                })?
        } else {
            self.access.update_if_changed(f)
        }
    }

    /// Rehydrates isolated relay and P2P listeners for every unexpired share stored in [`Roster`],
    /// honoring each share's immutable [`ShareP2pMode`].
    pub async fn rehydrate_from_roster(&self) -> Result<(), RuntimeError> {
        let _op = self.op_lock.lock().await;
        let roster = self.load_roster().await?;
        let now_unix = current_unix_secs();

        let live_entries: Vec<ShareEntry> = roster
            .shares()
            .values()
            .filter(|e| e.is_live_at(now_unix))
            .cloned()
            .collect();
        #[cfg(feature = "p2p-iroh")]
        let guest_p2p_seed = roster.shares().guest_p2p_seed().copied();

        let relay_url_checked = self
            .relay_config
            .as_ref()
            .map(|cfg| normalize_share_relay_url(&cfg.url))
            .transpose()?;

        #[cfg(feature = "p2p-iroh")]
        let mut needs_guest_shared = false;

        for entry in &live_entries {
            if let (Some(relay_cfg), Some(relay_url)) = (&self.relay_config, &relay_url_checked) {
                let already_bound = lock(&self.state).relay_listeners.contains_key(&entry.sid);
                if !already_bound {
                    let signing_key = entry.relay_keypair()?;
                    let relay_auth = filter_share_relay_auth(
                        relay_cfg.auth.as_ref(),
                        &self.identity,
                        &signing_key,
                    );
                    match RelayListener::bind_with_config(
                        relay_url.clone(),
                        relay_cfg.expected_host.clone(),
                        signing_key,
                        relay_auth,
                        relay_cfg.listener_config,
                    )
                    .await
                    {
                        Ok(listener) => {
                            let handle = spawn_relay_into_router(&self.router, listener);
                            lock(&self.state)
                                .relay_listeners
                                .insert(entry.sid.clone(), handle);
                        }
                        Err(err) if is_relay_unauthorized(&err) => {
                            tracing::warn!(
                                share_id = %entry.sid,
                                "relay rejected per-share registration during rehydration; omitting relay"
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
            }

            #[cfg(feature = "p2p-iroh")]
            if let Some(ref p2p_cfg) = self.p2p_config {
                match entry.p2p_mode {
                    ShareP2pMode::None => {}
                    ShareP2pMode::Dedicated => {
                        let already_bound =
                            lock(&self.state).dedicated_p2p.contains_key(&entry.sid);
                        if !already_bound {
                            let seed = entry.p2p_seed()?;
                            let listener = P2pListener::bind_with_options(
                                sanitize_share_p2p_options(&p2p_cfg.options),
                                Some(seed),
                            )
                            .await?;
                            let handle = spawn_p2p_into_router(&self.router, listener);
                            lock(&self.state)
                                .dedicated_p2p
                                .insert(entry.sid.clone(), handle);
                        }
                    }
                    ShareP2pMode::GuestShared => {
                        needs_guest_shared = true;
                    }
                }
            }
        }

        #[cfg(feature = "p2p-iroh")]
        if needs_guest_shared
            && let Some(ref p2p_cfg) = self.p2p_config
            && lock(&self.state).guest_p2p.is_none()
        {
            let seed = guest_p2p_seed.ok_or_else(|| {
                RuntimeError::Protocol(
                    "missing persisted guest_p2p_seed for GuestShared share".to_owned(),
                )
            })?;
            let listener = P2pListener::bind_with_options(
                sanitize_share_p2p_options(&p2p_cfg.options),
                Some(Zeroizing::new(seed)),
            )
            .await?;
            let handle = spawn_p2p_into_router(&self.router, listener);
            lock(&self.state).guest_p2p = Some(handle);
        }

        // Stop any stale listeners whose share is no longer live.
        let live_sids: std::collections::HashSet<&str> =
            live_entries.iter().map(|e| e.sid.as_str()).collect();
        let stale = {
            let mut st = lock(&self.state);
            let mut out = Vec::new();
            let dead_relay: Vec<String> = st
                .relay_listeners
                .keys()
                .filter(|sid| !live_sids.contains(sid.as_str()))
                .cloned()
                .collect();
            for sid in dead_relay {
                if let Some(h) = st.relay_listeners.remove(&sid) {
                    out.push(h);
                }
            }
            #[cfg(feature = "p2p-iroh")]
            {
                let dead_p2p: Vec<String> = st
                    .dedicated_p2p
                    .keys()
                    .filter(|sid| !live_sids.contains(sid.as_str()))
                    .cloned()
                    .collect();
                for sid in dead_p2p {
                    if let Some(h) = st.dedicated_p2p.remove(&sid) {
                        out.push(h);
                    }
                }
                if !needs_guest_shared && let Some(h) = st.guest_p2p.take() {
                    out.push(h);
                }
            }
            out
        };
        for handle in stale {
            handle.stop_and_wait().await;
        }
        Ok(())
    }

    /// Creates a new revocable share link, binds isolated listeners, persists it into [`Roster`],
    /// and returns the signed [`IssuedShareUri`].
    pub async fn issue_share_uri(
        &self,
        opts: IssueShareOptions,
        base_direct_hints: Vec<String>,
    ) -> Result<IssuedShareUri, RuntimeError> {
        validate_share_caps(&opts.caps)?;
        opts.audience.validate()?;
        if let Some(ref label) = opts.label {
            validate_label_str(label)?;
        }
        let host_name = opts
            .host_name
            .clone()
            .unwrap_or_else(|| self.identity.host_id().to_owned());
        validate_label_str(&host_name)?;
        if let Some(max_c) = opts.max_concurrent
            && !(1..=MAX_SHARE_CONCURRENT_CEIL).contains(&max_c)
        {
            return Err(CoreError::InvalidShareUri("max_concurrent must be 1..=32".into()).into());
        }
        if opts.ttl_secs == Some(0) {
            return Err(CoreError::InvalidShareUri("ttl_secs must be at least 1".into()).into());
        }

        let _op = self.op_lock.lock().await;
        let now_unix = current_unix_secs();
        let p2p_active = self.p2p_configured();
        let params = ShareCreateParams {
            label: opts.label.clone(),
            audience: opts.audience,
            caps: opts.caps.clone(),
            ttl_secs: opts.ttl_secs,
            max_concurrent: opts.max_concurrent,
            p2p_active,
        };

        let (entry, guest_p2p_seed, route_seq_floor) = self
            .update_roster(move |roster| {
                let entry = roster.shares_mut().create_share(params, now_unix)?.clone();
                let guest_seed = roster.shares().guest_p2p_seed().copied();
                let floor = roster.local_routes().map_or(0, |s| s.seq());
                Ok((entry, guest_seed, floor))
            })
            .await?;
        #[cfg(not(feature = "p2p-iroh"))]
        let _ = guest_p2p_seed;

        let mut bound_relay: Option<RelayListener> = None;
        #[cfg(feature = "p2p-iroh")]
        let mut bound_dedicated_p2p: Option<P2pListener> = None;
        #[cfg(feature = "p2p-iroh")]
        let mut bound_guest_p2p: Option<P2pListener> = None;

        let setup_res: Result<IssuedShareUri, RuntimeError> = async {
            let mut extra_dropped: Vec<ShareDroppedHint> = Vec::new();
            let mut endpoints: Vec<String> = Vec::new();
            if opts.advertise_local {
                endpoints.extend(base_direct_hints);
            }

            if let Some(ref relay_cfg) = self.relay_config {
                let relay_url = normalize_share_relay_url(&relay_cfg.url)?;
                let signing_key = entry.relay_keypair()?;
                let relay_auth =
                    filter_share_relay_auth(relay_cfg.auth.as_ref(), &self.identity, &signing_key);
                match RelayListener::bind_with_config(
                    relay_url.clone(),
                    relay_cfg.expected_host.clone(),
                    signing_key,
                    relay_auth,
                    relay_cfg.listener_config,
                )
                .await
                {
                    Ok(listener) => {
                        endpoints.push(relay_url);
                        bound_relay = Some(listener);
                    }
                    Err(err) if is_relay_unauthorized(&err) => {
                        extra_dropped
                            .push(ShareDroppedHint::new(relay_url, "relay_share_unauthorized"));
                    }
                    Err(err) => return Err(err),
                }
            }

            #[cfg(feature = "p2p-iroh")]
            if let Some(ref p2p_cfg) = self.p2p_config {
                match entry.p2p_mode {
                    ShareP2pMode::None => {}
                    ShareP2pMode::Dedicated => {
                        let seed = entry.p2p_seed()?;
                        let listener = P2pListener::bind_with_options(
                            sanitize_share_p2p_options(&p2p_cfg.options),
                            Some(seed),
                        )
                        .await?;
                        let hint = format_share_p2p_hint(
                            &listener.current_endpoint(),
                            &listener.bound_sockets(),
                            &p2p_cfg.options.relay_mode,
                            opts.advertise_local,
                        );
                        endpoints.push(hint);
                        bound_dedicated_p2p = Some(listener);
                    }
                    ShareP2pMode::GuestShared => {
                        let existing_hint = {
                            let st = lock(&self.state);
                            st.guest_p2p.as_ref().map(|h| {
                                format_share_p2p_hint(
                                    &h.endpoint,
                                    &h.bound_sockets,
                                    &p2p_cfg.options.relay_mode,
                                    opts.advertise_local,
                                )
                            })
                        };
                        if let Some(hint) = existing_hint {
                            endpoints.push(hint);
                        } else {
                            let seed = guest_p2p_seed.ok_or_else(|| {
                                RuntimeError::Protocol(
                                    "missing guest_p2p_seed for GuestShared share".to_owned(),
                                )
                            })?;
                            let listener = P2pListener::bind_with_options(
                                sanitize_share_p2p_options(&p2p_cfg.options),
                                Some(Zeroizing::new(seed)),
                            )
                            .await?;
                            let hint = format_share_p2p_hint(
                                &listener.current_endpoint(),
                                &listener.bound_sockets(),
                                &p2p_cfg.options.relay_mode,
                                opts.advertise_local,
                            );
                            endpoints.push(hint);
                            bound_guest_p2p = Some(listener);
                        }
                    }
                }
            }

            let route_seq = self.alloc_route_seq(route_seq_floor)?;
            let mut issued =
                build_signed_share_uri(&self.identity, &entry, &host_name, &endpoints, route_seq)?;
            if !extra_dropped.is_empty() {
                extra_dropped.append(&mut issued.dropped);
                issued.dropped = extra_dropped;
            }
            Ok(issued)
        }
        .await;

        match setup_res {
            Ok(issued) => {
                if let Some(relay_listener) = bound_relay {
                    let handle = spawn_relay_into_router(&self.router, relay_listener);
                    lock(&self.state)
                        .relay_listeners
                        .insert(entry.sid.clone(), handle);
                }
                #[cfg(feature = "p2p-iroh")]
                {
                    if let Some(dedicated) = bound_dedicated_p2p {
                        let handle = spawn_p2p_into_router(&self.router, dedicated);
                        lock(&self.state)
                            .dedicated_p2p
                            .insert(entry.sid.clone(), handle);
                    }
                    if let Some(guest) = bound_guest_p2p {
                        let handle = spawn_p2p_into_router(&self.router, guest);
                        lock(&self.state).guest_p2p = Some(handle);
                    }
                }
                Ok(issued)
            }
            Err(err) => {
                drop(bound_relay);
                #[cfg(feature = "p2p-iroh")]
                {
                    if let Some(dedicated) = bound_dedicated_p2p {
                        dedicated.close_now().await;
                    }
                    if let Some(guest) = bound_guest_p2p {
                        guest.close_now().await;
                    }
                }
                let sid_rollback = entry.sid.clone();
                let _ = self
                    .update_roster(move |roster| {
                        let _ = roster.shares_mut().withdraw_share(&sid_rollback);
                        Ok(())
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Lists live share summaries without ever exposing `sk` or `transport_seed`.
    pub fn list_shares(&self) -> Result<Vec<ShareSummary>, RuntimeError> {
        let roster = self.access.load()?;
        Ok(roster.shares().list_live_summaries(current_unix_secs()))
    }

    /// Withdraws share `sid` immediately, closing its isolated relay and P2P listeners and
    /// waking open sessions without ever calling [`Roster::revoke_peer`].
    pub async fn withdraw_share(&self, sid: &str) -> Result<(), RuntimeError> {
        let _op = self.op_lock.lock().await;
        let sid_owned = sid.to_owned();
        let remaining_guest_shared = self
            .update_roster(move |roster| {
                roster.shares_mut().withdraw_share(&sid_owned)?;
                let has_guest = roster
                    .shares()
                    .values()
                    .any(|e| e.p2p_mode == ShareP2pMode::GuestShared);
                Ok(has_guest)
            })
            .await?;
        note_admission_change();
        #[cfg(not(feature = "p2p-iroh"))]
        let _ = remaining_guest_shared;

        let mut to_stop = Vec::new();
        {
            let mut st = lock(&self.state);
            if let Some(h) = st.relay_listeners.remove(sid) {
                to_stop.push(h);
            }
            #[cfg(feature = "p2p-iroh")]
            {
                if let Some(h) = st.dedicated_p2p.remove(sid) {
                    to_stop.push(h);
                }
                if !remaining_guest_shared && let Some(h) = st.guest_p2p.take() {
                    to_stop.push(h);
                }
            }
        }
        for handle in to_stop {
            handle.stop_and_wait().await;
        }
        Ok(())
    }

    /// Marks `device_id` as kicked on `Claim` share `sid`, persisting the change and waking open
    /// sessions without revoking any paired entry on the host [`Roster`].
    pub async fn kick_share_device(&self, sid: &str, device_id: &str) -> Result<(), RuntimeError> {
        let sid_owned = sid.to_owned();
        let dev_owned = device_id.to_owned();
        self.update_roster(move |roster| {
            roster
                .shares_mut()
                .kick_share_device(&sid_owned, &dev_owned)?;
            Ok(())
        })
        .await?;
        note_admission_change();
        Ok(())
    }

    /// Spawns a background task ticking every [`SHARE_EXPIRY_SWEEP_INTERVAL`] (`5 s`) to close
    /// listeners for expired shares and wake open sessions via [`note_admission_change`].
    pub fn start_expiry_sweep(self: &Arc<Self>) {
        let mut st = lock(&self.state);
        if st.sweeper_task.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            let mut ticker = interval(SHARE_EXPIRY_SWEEP_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(this) = weak.upgrade() else {
                    break;
                };
                if let Err(err) = this.sweep_expired_once(current_unix_secs()).await {
                    tracing::debug!(error = %err, "share expiry sweep failed");
                }
            }
        });
        st.sweeper_task = Some(task);
    }

    /// Runs one expiry sweep at `now_unix`, pruning expired shares (and clearing any unused
    /// `guest_p2p_seed`), closing stale listeners, and signaling admission change once.
    pub async fn sweep_expired_once(&self, now_unix: u64) -> Result<usize, RuntimeError> {
        let _op = self.op_lock.lock().await;
        let (pruned, live_sids, has_live_guest_shared) = self
            .update_roster_if_changed(move |roster| {
                let pruned = roster.shares_mut().prune_expired(now_unix);
                let live_sids: std::collections::HashSet<String> = roster
                    .shares()
                    .values()
                    .filter(|e| e.is_live_at(now_unix))
                    .map(|e| e.sid.clone())
                    .collect();
                let has_live_guest = roster
                    .shares()
                    .values()
                    .any(|e| e.p2p_mode == ShareP2pMode::GuestShared && e.is_live_at(now_unix));
                Ok(((pruned, live_sids, has_live_guest), pruned > 0))
            })
            .await?;
        #[cfg(not(feature = "p2p-iroh"))]
        let _ = has_live_guest_shared;

        let to_stop = {
            let mut st = lock(&self.state);
            let mut out = Vec::new();
            let dead_relay: Vec<String> = st
                .relay_listeners
                .keys()
                .filter(|sid| !live_sids.contains(sid.as_str()))
                .cloned()
                .collect();
            for sid in dead_relay {
                if let Some(h) = st.relay_listeners.remove(&sid) {
                    out.push(h);
                }
            }
            #[cfg(feature = "p2p-iroh")]
            {
                let dead_p2p: Vec<String> = st
                    .dedicated_p2p
                    .keys()
                    .filter(|sid| !live_sids.contains(sid.as_str()))
                    .cloned()
                    .collect();
                for sid in dead_p2p {
                    if let Some(h) = st.dedicated_p2p.remove(&sid) {
                        out.push(h);
                    }
                }
                if !has_live_guest_shared && let Some(h) = st.guest_p2p.take() {
                    out.push(h);
                }
            }
            out
        };

        let stopped = to_stop.len();
        for handle in to_stop {
            handle.stop_and_wait().await;
        }
        if stopped > 0 && pruned == 0 {
            note_admission_change();
        }
        Ok(stopped.max(pruned))
    }

    /// Connects to a remote share link URI using this supervisor's identity (or an ephemeral
    /// guest identity for `Any` shares unless overridden), without mutating any local [`Roster`].
    pub async fn connect_share(
        &self,
        share_uri: &str,
        opts: ConnectShareOptions,
    ) -> Result<V2SessionDriver, RuntimeError> {
        connect_share(&self.identity, share_uri, opts).await
    }

    /// Aborts the background expiry sweeper and closes every active share listener cleanly.
    pub async fn shutdown(&self) {
        let _op = self.op_lock.lock().await;
        let to_stop = {
            let mut st = lock(&self.state);
            if let Some(task) = st.sweeper_task.take() {
                task.abort();
            }
            let mut out = Vec::new();
            for (_, h) in st.relay_listeners.drain() {
                out.push(h);
            }
            #[cfg(feature = "p2p-iroh")]
            {
                for (_, h) in st.dedicated_p2p.drain() {
                    out.push(h);
                }
                if let Some(h) = st.guest_p2p.take() {
                    out.push(h);
                }
            }
            out
        };
        for handle in to_stop {
            handle.stop_and_wait().await;
        }
    }
}

// ---------------------------------------------------------------------------
// Standalone Client Share Connector
// ---------------------------------------------------------------------------

/// Parses `share_uri` (raw or `#` / `http(s)://...#` wrapped), verifies pre-dial expiry, dials
/// `opts.endpoint` or URI hints sequentially under the egress policy, and completes a Wire v2
/// share-link handshake without reading or mutating any caller [`Roster`].
pub async fn connect_share(
    local_identity: &EndpointIdentity,
    share_uri: &str,
    opts: ConnectShareOptions,
) -> Result<V2SessionDriver, RuntimeError> {
    let parsed = ShareUri::parse(share_uri)?;
    let now_unix = current_unix_secs();
    parsed.check_not_expired_for_dial(now_unix)?;

    let use_ephemeral = match opts.ephemeral_identity {
        Some(flag) => flag,
        None => matches!(parsed.audience, ShareUriAudience::Any),
    };
    let ephemeral_identity;
    let dial_identity = if use_ephemeral {
        ephemeral_identity = EndpointIdentity::generate()?;
        &ephemeral_identity
    } else {
        local_identity
    };

    let core_opts = ShareConnectOptions {
        name: opts.name,
        stream: opts.stream,
        anchor_signing_pub: opts.anchor_signing_pub,
        anchor_grant: opts.anchor_grant,
    };
    // Validate share connect options (name bounds, anchor credential presence) before dialing.
    let _ = tendril_core::v2::V2SessionInitiator::new_share(
        dial_identity,
        parsed.clone(),
        core_opts.clone(),
        now_unix,
    )?;

    let (hints, relay_key) = if let Some(raw_ep) = opts.endpoint {
        let op = normalize_operator_endpoint(&raw_ep)?;
        (
            vec![HintInput::new(op.hint, HintSource::Operator)],
            op.relay_key.or(parsed.relay_pub),
        )
    } else {
        if parsed.endpoints.is_empty() {
            return Err(
                CoreError::InvalidShareUri("share URI contains no endpoint hints".into()).into(),
            );
        }
        (
            parsed
                .endpoints
                .iter()
                .map(|h| HintInput::new(h, HintSource::Uri))
                .collect(),
            parsed.relay_pub,
        )
    };

    let dialers = Arc::new(HintDialers::new(opts.dialer_config));
    let ctx = dialers.egress_context(EgressKind::Session, opts.relay_auth_origins);
    let target = HintTarget::pairing(relay_key);
    let multi = MultiDialOptions::new(dialers, DialWire::V2);
    let set = build_pairing_candidates(&hints, &target, &ctx, &multi).await?;
    if set.is_empty() {
        if let Some(first_skip) = set.skipped.first() {
            return Err(RuntimeError::Egress {
                reason: first_skip.reason,
                detail: "all share endpoint hints refused by egress policy".to_owned(),
            });
        }
        return Err(RuntimeError::Protocol(
            "no dialable share endpoint".to_owned(),
        ));
    }

    let mut last_err: Option<RuntimeError> = None;
    for cand in &set.candidates {
        let Some(dialer) = set.dialer_for(cand.provider) else {
            continue;
        };
        let attempt = V2SessionDriver::connect_share_with_dialer(
            dialer.as_ref(),
            &cand.addr,
            dial_identity,
            parsed.clone(),
            core_opts.clone(),
            current_unix_secs(),
        )
        .await;
        match attempt {
            Ok(mut driver) => {
                if let Some(ms) = opts.idle_timeout_ms {
                    driver = driver.with_idle_timeout(Some(Duration::from_millis(ms)));
                }
                return Ok(driver);
            }
            Err(err) => {
                if is_fatal_share_connect_error(&err) {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| RuntimeError::Protocol("no dialable share endpoint".to_owned())))
}

// ---------------------------------------------------------------------------
// Internal Validation & Error Classification Helpers
// ---------------------------------------------------------------------------

fn validate_label_str(s: &str) -> Result<(), CoreError> {
    if s.is_empty() || s.len() > MAX_SHARE_LABEL_LEN || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CoreError::InvalidShareUri(
            "share label or host name must be 1..=64 UTF-8 bytes without control chars".into(),
        ));
    }
    Ok(())
}

fn normalize_share_relay_url(raw: &str) -> Result<String, RuntimeError> {
    let checked = check_relay_url(raw)?;
    if checked.contains('#') {
        return Err(CoreError::InvalidShareUri(
            "share relay URL must not contain a # fragment".into(),
        )
        .into());
    }
    if is_v2_relay_hint(&checked) {
        return Err(CoreError::InvalidShareUri(
            "share links require /v1/relay, not /v2/relay".into(),
        )
        .into());
    }
    Ok(checked)
}

fn filter_share_relay_auth(
    auth: Option<&RelayClientAuth>,
    host_identity: &EndpointIdentity,
    share_signing_key: &SigningKey,
) -> RelayClientAuth {
    let Some(auth) = auth else {
        return RelayClientAuth::None;
    };
    match auth {
        RelayClientAuth::None => RelayClientAuth::None,
        RelayClientAuth::HmacSecret(secret) => RelayClientAuth::HmacSecret(secret.clone()),
        RelayClientAuth::Ticket(ticket) => {
            let share_rp_b64 = b64url_encode(&share_signing_key.verifying_key().to_bytes());
            let host_ed25519_b64 =
                b64url_encode(host_identity.signing_key().public_key().ed25519_bytes());
            let target_ok = ticket.target_pub == "*" || ticket.target_pub == share_rp_b64;
            let not_self_issued = ticket.issuer_pub != host_ed25519_b64;
            let role_ok = ticket.role != RelayAuthRole::Dial;
            if target_ok && not_self_issued && role_ok {
                RelayClientAuth::Ticket(ticket.clone())
            } else {
                RelayClientAuth::None
            }
        }
    }
}

fn is_relay_unauthorized(err: &RuntimeError) -> bool {
    let RuntimeError::Protocol(message) = err else {
        return false;
    };
    message.strip_prefix(REGISTER_REJECTED_PREFIX).or_else(|| {
        message
            .split_once(": relay sent error ")
            .map(|(_, code)| code)
    }) == Some("unauthorized")
}

fn is_fatal_share_connect_error(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Core(
            CoreError::InvalidShareUri(_)
                | CoreError::InvalidSignature
                | CoreError::HostKeyUnverified
                | CoreError::RotationForkDetected { .. }
                | CoreError::ShareExpired
                | CoreError::ShareClaimLimitReached
                | CoreError::ShareDeviceKicked
                | CoreError::ShareNotFound(_)
                | CoreError::PeerRevoked(_)
        ) | RuntimeError::Stream(StreamError::Unsupported)
    )
}
