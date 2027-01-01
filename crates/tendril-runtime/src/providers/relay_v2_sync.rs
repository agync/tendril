//! Dynamic roster-synchronized supervisor for `/v2/relay` mailbox listeners.
//!
//! Supervises per-peer [`RelayV2Listener`] instances across dynamic (`peer_id = None`) and
//! explicit (`peer_id = Some`) registrations so relay-only clients receive `refused_pending`
//! (`4004`) while awaiting `pair.confirm`. Lock order: `RelayV2RosterSync::inner` -> `roster`.
//! Locks are never held across `.await` or `RelayV2Listener::bind_with_config`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;
use tendril_core::roster::{PeerState, Roster};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::relay::RelayClientAuth;
use super::relay_v2::{
    RelayV2Listener, RelayV2ListenerConfig, extract_expected_host, is_usable_v2_entry,
    jittered_backoff,
};
use super::validate_ws_url;
use crate::error::RuntimeError;
use crate::power::{HOST_BOOK_WATCH_FALLBACK, PowerProfile};
use crate::provider::{DEFAULT_WRITE_TIMEOUT, PathListener, PathStream};
use crate::router::InboundRouter;
use crate::store::{RosterStamp, StateStore, store_change_notifier, store_change_seq};

/// Maximum number of concurrent `Pending` `/v2/relay` mailbox listeners per dynamic relay URL.
pub const MAX_PENDING_RELAY_V2_LISTENERS: usize = 8;

/// Maximum age (seconds) of a `Pending` peer served on `/v2/relay` (`15` minutes).
pub const PENDING_RELAY_V2_TTL_SECS: u64 = 15 * 60;

const BIND_RETRY_MIN: Duration = Duration::from_millis(250);
const BIND_RETRY_MAX: Duration = Duration::from_secs(5);
const STANDARD_FALLBACK_INTERVAL: Duration = Duration::from_millis(250);

/// Async callback used by the supervisor to reload the roster from disk when its stamp changes.
pub type RelayV2ReloadFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send>> + Send + Sync>;

/// Desired `/v2/relay` mailbox entry for one peer.
#[derive(Clone)]
pub struct DesiredRelayV2Peer {
    pub secret: Zeroizing<[u8; 32]>,
    /// `Some(expiry_unix)` for `Pending` peers; `None` for `Active` peers.
    pub pending_expires_at: Option<u64>,
}

/// Output of [`desired_relay_v2_mailboxes`].
#[derive(Default)]
pub struct DesiredRelayV2Set {
    pub entries: BTreeMap<String, DesiredRelayV2Peer>,
    pub next_pending_expiry: Option<u64>,
}

/// Computes the desired `/v2/relay` mailbox set for dynamic (`peer_id = None`) supervision.
///
/// - `Active` non-CRL-revoked entries with `v2_secrets` are included unconditionally.
/// - `Pending` non-CRL-revoked entries with `v2_secrets` are included only when
///   `refusal_policy().pending` is `true` and `paired_at` is present and unexpired
///   (`now_unix < paired_at + 900`). At most [`MAX_PENDING_RELAY_V2_LISTENERS`] (`8`) newest
///   entries are kept, ordered by `(Reverse(paired_at), peer_id)`.
/// - `Revoked`, CRL-revoked, forgotten, and legacy `paired_at = None` pending entries are excluded.
#[must_use]
pub fn desired_relay_v2_mailboxes(roster: &Roster, now_unix: u64) -> DesiredRelayV2Set {
    let mut entries = BTreeMap::new();
    let mut pending_candidates: Vec<(&str, u64, [u8; 32])> = Vec::new();
    let serve_pending = roster.refusal_policy().pending;

    for (peer_id, entry) in roster.entries() {
        if entry.state == PeerState::Revoked
            || roster.crl_revokes_identity(peer_id, &entry.static_pub)
            || roster.revokes_device(
                &entry.device_id,
                &entry.static_pub,
                entry
                    .signing_pub
                    .as_ref()
                    .map(tendril_core::crypto::HybridSigningPublicKey::ed25519_bytes),
                None,
            )
        {
            continue;
        }
        let Some(ref secrets) = entry.v2_secrets else {
            continue;
        };
        if entry.state == PeerState::Active {
            entries.insert(
                peer_id.clone(),
                DesiredRelayV2Peer {
                    secret: Zeroizing::new(*secrets.mailbox_secret()),
                    pending_expires_at: None,
                },
            );
        } else if entry.state == PeerState::Pending
            && serve_pending
            && let Some(paired_at) = entry.paired_at
        {
            let expires_at = paired_at.saturating_add(PENDING_RELAY_V2_TTL_SECS);
            if now_unix < expires_at {
                pending_candidates.push((peer_id.as_str(), paired_at, *secrets.mailbox_secret()));
            }
        }
    }

    pending_candidates.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(b.0)));
    pending_candidates.truncate(MAX_PENDING_RELAY_V2_LISTENERS);

    let mut next_pending_expiry: Option<u64> = None;
    for (peer_id, paired_at, secret) in pending_candidates {
        let expires_at = paired_at.saturating_add(PENDING_RELAY_V2_TTL_SECS);
        next_pending_expiry = Some(match next_pending_expiry {
            Some(prev) => prev.min(expires_at),
            None => expires_at,
        });
        entries.insert(
            peer_id.to_owned(),
            DesiredRelayV2Peer {
                secret: Zeroizing::new(secret),
                pending_expires_at: Some(expires_at),
            },
        );
    }

    DesiredRelayV2Set {
        entries,
        next_pending_expiry,
    }
}

/// Configuration for registering a `/v2/relay` slot or explicit listener.
#[derive(Clone)]
pub struct RelayV2SlotOptions {
    pub expected_host: Option<String>,
    pub auth: RelayClientAuth,
    pub power_profile: PowerProfile,
    pub allow_insecure_ws: bool,
}

impl Default for RelayV2SlotOptions {
    fn default() -> Self {
        Self {
            expected_host: None,
            auth: RelayClientAuth::None,
            power_profile: PowerProfile::Standard,
            allow_insecure_ws: false,
        }
    }
}

impl RelayV2SlotOptions {
    fn matches(&self, other: &Self) -> bool {
        self.expected_host == other.expected_host
            && self.power_profile == other.power_profile
            && self.allow_insecure_ws == other.allow_insecure_ws
            && relay_auth_matches(&self.auth, &other.auth)
    }

    fn to_listener_config(&self, unix_secs: Option<u64>) -> RelayV2ListenerConfig {
        RelayV2ListenerConfig {
            expected_host: self.expected_host.clone(),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_insecure_ws: self.allow_insecure_ws,
            replay_cache: None,
            unix_secs,
            auth: self.auth.clone(),
            power_profile: self.power_profile,
        }
    }
}

fn relay_auth_matches(a: &RelayClientAuth, b: &RelayClientAuth) -> bool {
    match (a, b) {
        (RelayClientAuth::None, RelayClientAuth::None) => true,
        (RelayClientAuth::HmacSecret(sa), RelayClientAuth::HmacSecret(sb)) => {
            sa.as_bytes().len() == sb.as_bytes().len()
                && bool::from(sa.as_bytes().ct_eq(sb.as_bytes()))
        }
        (RelayClientAuth::Ticket(ta), RelayClientAuth::Ticket(tb)) => {
            ta.v == tb.v
                && ta.issuer_pub == tb.issuer_pub
                && ta.relay_host == tb.relay_host
                && ta.role == tb.role
                && ta.target_pub == tb.target_pub
                && ta.not_before == tb.not_before
                && ta.not_after == tb.not_after
                && ta.sig == tb.sig
        }
        _ => false,
    }
}

/// Validates and canonicalizes a `/v2/relay` URL (stripping any fragment) and checks expected host.
pub fn validate_relay_v2_url(
    relay_url: &str,
    expected_host: Option<&str>,
    allow_insecure_ws: bool,
) -> Result<String, RuntimeError> {
    let mut parsed = validate_ws_url(relay_url, allow_insecure_ws)?;
    let host = extract_expected_host(&parsed, expected_host)?;
    let _ = tendril_core::v2::VerifiedRelayHost::new(&host)?;
    parsed.set_fragment(None);
    Ok(parsed.as_str().to_owned())
}

struct CancelableRelayListener {
    inner: Box<dyn PathListener>,
    stop_rx: watch::Receiver<bool>,
    alive: Arc<AtomicBool>,
}

impl Drop for CancelableRelayListener {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

impl PathListener for CancelableRelayListener {
    fn accept<'life0, 'async_trait>(
        &'life0 mut self,
    ) -> Pin<
        Box<dyn Future<Output = Result<Box<dyn PathStream>, RuntimeError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if *self.stop_rx.borrow() {
                self.alive.store(false, Ordering::Release);
                return Err(RuntimeError::Closed);
            }
            tokio::select! {
                biased;
                _ = self.stop_rx.changed() => {
                    self.alive.store(false, Ordering::Release);
                    Err(RuntimeError::Closed)
                }
                res = self.inner.accept() => {
                    if matches!(res, Err(RuntimeError::Closed)) {
                        self.alive.store(false, Ordering::Release);
                    }
                    res
                }
            }
        })
    }

    fn local_endpoint(&self) -> String {
        self.inner.local_endpoint()
    }
}

struct ActiveRelayV2Listener {
    secret: Zeroizing<[u8; 32]>,
    pending_expires_at: Option<u64>,
    explicit: bool,
    slot_gen: u64,
    opts: RelayV2SlotOptions,
    local_endpoint: String,
    stop_tx: watch::Sender<bool>,
    alive: Arc<AtomicBool>,
}

impl ActiveRelayV2Listener {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !*self.stop_tx.borrow()
    }

    fn stop(&self) {
        self.alive.store(false, Ordering::Release);
        let _ = self.stop_tx.send(true);
    }
}

struct DynamicRelaySlot {
    opts: RelayV2SlotOptions,
    generation: u64,
    retry_after: Option<Instant>,
    retry_backoff: Duration,
}

#[derive(Default)]
struct RelayV2SyncInner {
    closed: bool,
    slots: BTreeMap<String, DynamicRelaySlot>,
    listeners: HashMap<(String, String), ActiveRelayV2Listener>,
    desired: BTreeMap<String, DesiredRelayV2Peer>,
    next_pending_expiry: Option<u64>,
    supervisor: Option<JoinHandle<()>>,
}

struct PendingBind {
    canonical_url: String,
    slot_gen: u64,
    opts: RelayV2SlotOptions,
    peer_id: String,
    secret: Zeroizing<[u8; 32]>,
    pending_expires_at: Option<u64>,
}

/// Shared roster-synchronized manager for `/v2/relay` listeners.
///
/// Lock order: `self.inner` -> `roster`.
pub struct RelayV2RosterSync {
    inner: StdMutex<RelayV2SyncInner>,
    close_notify: Arc<Notify>,
    local_notify: Arc<Notify>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    bind_count: AtomicU64,
    #[cfg(test)]
    fallback_override: Option<Duration>,
}

impl Default for RelayV2RosterSync {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RelayV2RosterSync {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn system_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn stop_removed(removed: Vec<ActiveRelayV2Listener>) {
    for listener in removed {
        listener.stop();
    }
}

fn lock_inner(mu: &StdMutex<RelayV2SyncInner>) -> std::sync::MutexGuard<'_, RelayV2SyncInner> {
    mu.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn explicit_peer_is_usable(roster: &Roster, peer_id: &str, secret: &[u8; 32]) -> bool {
    roster.get(peer_id).is_some_and(|entry| {
        is_usable_v2_entry(roster, entry)
            && !roster.crl_revokes_identity(peer_id, &entry.static_pub)
            && entry
                .v2_secrets
                .as_ref()
                .is_some_and(|s| bool::from(s.mailbox_secret().ct_eq(secret)))
    })
}

impl RelayV2RosterSync {
    /// Creates an empty, open dynamic `/v2/relay` listener registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: StdMutex::new(RelayV2SyncInner::default()),
            close_notify: Arc::new(Notify::new()),
            local_notify: Arc::new(Notify::new()),
            clock: Arc::new(system_now_unix),
            bind_count: AtomicU64::new(0),
            #[cfg(test)]
            fallback_override: None,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_clock_and_fallback(
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        fallback: Duration,
    ) -> Self {
        Self {
            inner: StdMutex::new(RelayV2SyncInner::default()),
            close_notify: Arc::new(Notify::new()),
            local_notify: Arc::new(Notify::new()),
            clock,
            bind_count: AtomicU64::new(0),
            fallback_override: Some(fallback),
        }
    }

    /// Returns the total number of `/v2/relay` listener binds completed by this manager.
    #[must_use]
    pub fn bind_count(&self) -> u64 {
        self.bind_count.load(Ordering::Acquire)
    }

    /// Wakes the background supervisor (for in-memory/ephemeral roster changes or policy updates).
    pub fn notify(&self) {
        self.local_notify.notify_one();
    }

    /// Returns `true` after [`Self::stop_all`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        lock_inner(&self.inner).closed
    }

    /// Returns the number of currently active `/v2/relay` listeners.
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        lock_inner(&self.inner)
            .listeners
            .values()
            .filter(|l| l.is_alive())
            .count()
    }

    /// Returns the number of registered dynamic relay URL slots.
    #[must_use]
    pub fn slot_count(&self) -> usize {
        lock_inner(&self.inner).slots.len()
    }

    /// Returns `true` if at least one live listener is currently bound for `peer_id`.
    #[must_use]
    pub fn has_alive_listener(&self, peer_id: &str) -> bool {
        lock_inner(&self.inner)
            .listeners
            .iter()
            .any(|((_, pid), cur)| pid == peer_id && cur.is_alive())
    }

    fn bind_unix_secs(&self) -> Option<u64> {
        None
    }

    fn fallback_interval(&self, st: &RelayV2SyncInner) -> Duration {
        #[cfg(test)]
        if let Some(d) = self.fallback_override {
            return d;
        }
        if st
            .slots
            .values()
            .any(|s| s.opts.power_profile == PowerProfile::Standard)
        {
            STANDARD_FALLBACK_INTERVAL
        } else {
            HOST_BOOK_WATCH_FALLBACK
        }
    }

    /// Synchronously stops listeners that are no longer desired (revoked, CRL-revoked, expired,
    /// evicted, or secret-changed). Safe to call without a Tokio runtime handle.
    pub fn stop_unusable_with<F>(&self, read_roster: F)
    where
        F: FnOnce() -> Roster,
    {
        let now = (self.clock)();
        let removed = {
            let mut st = lock_inner(&self.inner);
            if st.closed || (st.slots.is_empty() && st.listeners.is_empty()) {
                return;
            }
            let roster = read_roster();
            let desired = desired_relay_v2_mailboxes(&roster, now);
            st.desired = desired.entries;
            st.next_pending_expiry = desired.next_pending_expiry;

            let drop_keys: Vec<(String, String)> = st
                .listeners
                .iter()
                .filter(|((_, pid), cur)| {
                    if !cur.is_alive() {
                        return true;
                    }
                    if cur.explicit {
                        !explicit_peer_is_usable(&roster, pid, &cur.secret)
                    } else {
                        st.desired
                            .get(pid)
                            .is_none_or(|want| !bool::from(want.secret.ct_eq(&*cur.secret)))
                    }
                })
                .map(|(k, _)| k.clone())
                .collect();

            let mut removed = Vec::with_capacity(drop_keys.len());
            for key in drop_keys {
                if let Some(entry) = st.listeners.remove(&key) {
                    removed.push(entry);
                }
            }
            let st_ref = &mut *st;
            for ((_, pid), cur) in &mut st_ref.listeners {
                if !cur.explicit
                    && let Some(want) = st_ref.desired.get(pid)
                {
                    cur.pending_expires_at = want.pending_expires_at;
                }
            }
            removed
        };
        stop_removed(removed);
        self.local_notify.notify_one();
    }

    /// Registers an explicit single-peer `/v2/relay` listener for an already-validated active peer.
    ///
    /// Reuses an existing live listener on `(canonical_url, peer_id)` when secret and options match.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_explicit<F>(
        &self,
        relay_url: &str,
        opts: RelayV2SlotOptions,
        peer_id: &str,
        secret: Zeroizing<[u8; 32]>,
        router: &InboundRouter,
        handle: &Handle,
        mut read_roster: F,
    ) -> Result<String, RuntimeError>
    where
        F: FnMut() -> Roster,
    {
        let canonical_url = validate_relay_v2_url(
            relay_url,
            opts.expected_host.as_deref(),
            opts.allow_insecure_ws,
        )?;
        let key = (canonical_url.clone(), peer_id.to_owned());
        let removed = {
            let mut st = lock_inner(&self.inner);
            if st.closed {
                return Err(RuntimeError::Closed);
            }
            if let Some(existing) = st.listeners.get_mut(&key)
                && existing.is_alive()
                && bool::from(existing.secret.ct_eq(&*secret))
                && existing.opts.matches(&opts)
            {
                let roster = read_roster();
                let still_usable = explicit_peer_is_usable(&roster, peer_id, &secret);
                if !still_usable {
                    let removed = st.listeners.remove(&key).into_iter().collect::<Vec<_>>();
                    drop(st);
                    stop_removed(removed);
                    return Err(RuntimeError::Protocol(
                        "peer is no longer usable for /v2/relay".to_owned(),
                    ));
                }
                existing.explicit = true;
                existing.pending_expires_at = None;
                return Ok(existing.local_endpoint.clone());
            }
            st.listeners.remove(&key).into_iter().collect::<Vec<_>>()
        };
        stop_removed(removed);

        let listener = RelayV2Listener::bind_with_config(
            &canonical_url,
            *secret,
            opts.to_listener_config(self.bind_unix_secs()),
        )
        .await?;
        self.bind_count.fetch_add(1, Ordering::Release);
        let local_ep = listener.local_endpoint();
        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));

        let (closed_now, still_usable, to_stop) = {
            let mut st = lock_inner(&self.inner);
            let roster = read_roster();
            let still_usable = explicit_peer_is_usable(&roster, peer_id, &secret);
            if st.closed || !still_usable {
                (st.closed, still_usable, None)
            } else {
                let prev = st.listeners.insert(
                    key,
                    ActiveRelayV2Listener {
                        secret,
                        pending_expires_at: None,
                        explicit: true,
                        slot_gen: 0,
                        opts,
                        local_endpoint: local_ep.clone(),
                        stop_tx,
                        alive: Arc::clone(&alive),
                    },
                );
                (false, true, prev)
            }
        };
        if let Some(prev) = to_stop {
            prev.stop();
        }
        if closed_now {
            drop(listener);
            return Err(RuntimeError::Closed);
        }
        if !still_usable {
            drop(listener);
            return Err(RuntimeError::Protocol(
                "peer is no longer usable for /v2/relay".to_owned(),
            ));
        }
        router.spawn_listener(
            handle,
            Box::new(CancelableRelayListener {
                inner: Box::new(listener),
                stop_rx,
                alive,
            }),
        );
        Ok(local_ep)
    }

    /// Registers (or updates) a dynamic `/v2/relay` slot (`peer_id = None`), reconciles and binds
    /// currently eligible peers, starts the background supervisor, and returns either the first
    /// bound mailbox endpoint (`url#mailbox`) or the canonical base `relay_url` when 0 peers are
    /// eligible.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_dynamic_and_sync(
        self: &Arc<Self>,
        relay_url: &str,
        opts: RelayV2SlotOptions,
        router: Arc<InboundRouter>,
        handle: Handle,
        store: Option<Arc<StateStore>>,
        reload_fn: Option<RelayV2ReloadFn>,
        read_roster: Arc<dyn Fn() -> Roster + Send + Sync>,
    ) -> Result<(String, String), RuntimeError> {
        let canonical_url = validate_relay_v2_url(
            relay_url,
            opts.expected_host.as_deref(),
            opts.allow_insecure_ws,
        )?;
        let prior_slot = {
            let mut st = lock_inner(&self.inner);
            if st.closed {
                return Err(RuntimeError::Closed);
            }
            match st.slots.get_mut(&canonical_url) {
                Some(slot) => {
                    let prev = Some((slot.opts.clone(), slot.generation));
                    if !slot.opts.matches(&opts) {
                        slot.opts = opts;
                        slot.generation = slot.generation.saturating_add(1);
                    }
                    slot.retry_after = None;
                    slot.retry_backoff = BIND_RETRY_MIN;
                    prev
                }
                None => {
                    st.slots.insert(
                        canonical_url.clone(),
                        DynamicRelaySlot {
                            opts,
                            generation: 1,
                            retry_after: None,
                            retry_backoff: BIND_RETRY_MIN,
                        },
                    );
                    None
                }
            }
        };

        let first_bound = match self
            .reconcile_and_bind(
                &router,
                &handle,
                read_roster.as_ref(),
                Some(&canonical_url),
                true,
            )
            .await
        {
            Ok(ep) => ep,
            Err(err) => {
                let mut st = lock_inner(&self.inner);
                match prior_slot {
                    Some((prev_opts, prev_gen)) => {
                        if let Some(slot) = st.slots.get_mut(&canonical_url) {
                            slot.opts = prev_opts;
                            slot.generation = prev_gen;
                        }
                    }
                    None => {
                        st.slots.remove(&canonical_url);
                    }
                }
                return Err(err);
            }
        };

        self.ensure_supervisor(router, handle, store, reload_fn, read_roster);
        let returned = first_bound.unwrap_or_else(|| canonical_url.clone());
        Ok((canonical_url, returned))
    }

    async fn reconcile_and_bind(
        &self,
        router: &InboundRouter,
        handle: &Handle,
        read_roster: &(dyn Fn() -> Roster + Send + Sync),
        primary_url: Option<&str>,
        fail_on_bind_err: bool,
    ) -> Result<Option<String>, RuntimeError> {
        let now_unix = (self.clock)();
        let now_inst = Instant::now();
        let (removed, binds, mut primary_ep) = {
            let mut st = lock_inner(&self.inner);
            if st.closed {
                return Err(RuntimeError::Closed);
            }
            let roster = read_roster();
            let desired = desired_relay_v2_mailboxes(&roster, now_unix);
            st.desired = desired.entries;
            st.next_pending_expiry = desired.next_pending_expiry;

            let drop_keys: Vec<(String, String)> = st
                .listeners
                .iter()
                .filter(|((url, pid), cur)| {
                    if !cur.is_alive() {
                        return true;
                    }
                    if cur.explicit {
                        if let Some(slot) = st.slots.get(url)
                            && !cur.opts.matches(&slot.opts)
                        {
                            return true;
                        }
                        return !explicit_peer_is_usable(&roster, pid, &cur.secret);
                    }
                    let Some(slot) = st.slots.get(url) else {
                        return true;
                    };
                    if cur.slot_gen != slot.generation || !cur.opts.matches(&slot.opts) {
                        return true;
                    }
                    st.desired
                        .get(pid)
                        .is_none_or(|want| !bool::from(want.secret.ct_eq(&*cur.secret)))
                })
                .map(|(k, _)| k.clone())
                .collect();

            let mut removed = Vec::with_capacity(drop_keys.len());
            for key in drop_keys {
                if let Some(entry) = st.listeners.remove(&key) {
                    removed.push(entry);
                }
            }

            let mut binds = Vec::new();
            let mut primary_ep = None;
            let st_ref = &mut *st;
            for (url, slot) in &st_ref.slots {
                let backing_off =
                    !fail_on_bind_err && slot.retry_after.is_some_and(|until| until > now_inst);
                for (pid, want) in &st_ref.desired {
                    let key = (url.clone(), pid.clone());
                    if let Some(existing) = st_ref.listeners.get_mut(&key)
                        && existing.is_alive()
                        && bool::from(existing.secret.ct_eq(&*want.secret))
                        && existing.opts.matches(&slot.opts)
                    {
                        // Pending -> Active keeps the existing listener untouched.
                        if !existing.explicit {
                            existing.pending_expires_at = want.pending_expires_at;
                        }
                        if primary_url == Some(url.as_str()) && primary_ep.is_none() {
                            primary_ep = Some(existing.local_endpoint.clone());
                        }
                        continue;
                    }
                    if backing_off {
                        continue;
                    }
                    binds.push(PendingBind {
                        canonical_url: url.clone(),
                        slot_gen: slot.generation,
                        opts: slot.opts.clone(),
                        peer_id: pid.clone(),
                        secret: want.secret.clone(),
                        pending_expires_at: want.pending_expires_at,
                    });
                }
            }
            (removed, binds, primary_ep)
        };
        stop_removed(removed);

        for bind in binds {
            let should_proceed = {
                let st = lock_inner(&self.inner);
                !st.closed
                    && st
                        .slots
                        .get(&bind.canonical_url)
                        .is_some_and(|s| s.generation == bind.slot_gen)
                    && st
                        .desired
                        .get(&bind.peer_id)
                        .is_some_and(|w| bool::from(w.secret.ct_eq(&*bind.secret)))
            };
            if !should_proceed {
                continue;
            }
            let bind_res = RelayV2Listener::bind_with_config(
                &bind.canonical_url,
                *bind.secret,
                bind.opts.to_listener_config(self.bind_unix_secs()),
            )
            .await;
            let listener = match bind_res {
                Ok(l) => {
                    self.bind_count.fetch_add(1, Ordering::Release);
                    let mut st = lock_inner(&self.inner);
                    if let Some(slot) = st.slots.get_mut(&bind.canonical_url) {
                        slot.retry_after = None;
                        slot.retry_backoff = BIND_RETRY_MIN;
                    }
                    l
                }
                Err(err) => {
                    {
                        let mut st = lock_inner(&self.inner);
                        if let Some(slot) = st.slots.get_mut(&bind.canonical_url) {
                            let delay = jittered_backoff(slot.retry_backoff);
                            slot.retry_after = Some(Instant::now() + delay);
                            slot.retry_backoff = (slot.retry_backoff * 2).min(BIND_RETRY_MAX);
                        }
                    }
                    if fail_on_bind_err && primary_url == Some(bind.canonical_url.as_str()) {
                        return Err(err);
                    }
                    tracing::debug!(error = %err, "dynamic /v2/relay bind deferred");
                    continue;
                }
            };

            let local_ep = listener.local_endpoint();
            let (stop_tx, stop_rx) = watch::channel(false);
            let alive = Arc::new(AtomicBool::new(true));
            let key = (bind.canonical_url.clone(), bind.peer_id.clone());

            let (spawn_now, existing_ep, to_stop) = {
                let mut st = lock_inner(&self.inner);
                let live_roster = read_roster();
                let live_desired = desired_relay_v2_mailboxes(&live_roster, (self.clock)());
                st.desired = live_desired.entries;
                st.next_pending_expiry = live_desired.next_pending_expiry;
                let slot_ok = st
                    .slots
                    .get(&bind.canonical_url)
                    .is_some_and(|s| s.generation == bind.slot_gen);
                let live_want = st.desired.get(&bind.peer_id).cloned();
                let still_desired = live_want
                    .as_ref()
                    .is_some_and(|w| bool::from(w.secret.ct_eq(&*bind.secret)));
                if st.closed || !slot_ok || !still_desired {
                    (false, None, None)
                } else if let Some(existing) = st.listeners.get_mut(&key)
                    && existing.is_alive()
                    && bool::from(existing.secret.ct_eq(&*bind.secret))
                    && existing.opts.matches(&bind.opts)
                {
                    if !existing.explicit {
                        existing.pending_expires_at = live_want.and_then(|w| w.pending_expires_at);
                    }
                    (false, Some(existing.local_endpoint.clone()), None)
                } else {
                    let pending_expires_at = live_want
                        .and_then(|w| w.pending_expires_at)
                        .or(bind.pending_expires_at);
                    let prev = st.listeners.insert(
                        key,
                        ActiveRelayV2Listener {
                            secret: bind.secret,
                            pending_expires_at,
                            explicit: false,
                            slot_gen: bind.slot_gen,
                            opts: bind.opts,
                            local_endpoint: local_ep.clone(),
                            stop_tx,
                            alive: Arc::clone(&alive),
                        },
                    );
                    (true, Some(local_ep.clone()), prev)
                }
            };
            if let Some(prev) = to_stop {
                prev.stop();
            }
            if !spawn_now {
                drop(listener);
                if primary_url == Some(bind.canonical_url.as_str())
                    && primary_ep.is_none()
                    && let Some(ep) = existing_ep
                {
                    primary_ep = Some(ep);
                }
                continue;
            }
            router.spawn_listener(
                handle,
                Box::new(CancelableRelayListener {
                    inner: Box::new(listener),
                    stop_rx,
                    alive,
                }),
            );
            if primary_url == Some(bind.canonical_url.as_str()) && primary_ep.is_none() {
                primary_ep = Some(local_ep);
            }
        }

        Ok(primary_ep)
    }

    fn ensure_supervisor(
        self: &Arc<Self>,
        router: Arc<InboundRouter>,
        handle: Handle,
        store: Option<Arc<StateStore>>,
        reload_fn: Option<RelayV2ReloadFn>,
        read_roster: Arc<dyn Fn() -> Roster + Send + Sync>,
    ) {
        let mut st = lock_inner(&self.inner);
        if st.closed || st.supervisor.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let weak = Arc::downgrade(self);
        let close_notify = Arc::clone(&self.close_notify);
        let local_notify = Arc::clone(&self.local_notify);
        let handle_c = handle.clone();
        let task = handle.spawn(async move {
            let store_notify = store_change_notifier();
            let mut last_seq = store_change_seq();
            let mut last_stamp: Option<Option<RosterStamp>> =
                store.as_ref().and_then(|s| s.roster_stamp().ok());
            loop {
                let (sleep_dur, closed) = {
                    let Some(sync) = weak.upgrade() else {
                        return;
                    };
                    let st = lock_inner(&sync.inner);
                    if st.closed || st.slots.is_empty() {
                        (Duration::ZERO, true)
                    } else {
                        let fallback = sync.fallback_interval(&st);
                        let now_unix = (sync.clock)();
                        let expiry_wait = st
                            .next_pending_expiry
                            .map(|exp| Duration::from_secs(exp.saturating_sub(now_unix)));
                        let retry_wait = st
                            .slots
                            .values()
                            .filter_map(|s| s.retry_after)
                            .min()
                            .map(|until| until.saturating_duration_since(Instant::now()));
                        let mut wait = fallback;
                        if let Some(d) = expiry_wait {
                            wait = wait.min(d);
                        }
                        if let Some(d) = retry_wait {
                            wait = wait.min(d);
                        }
                        (wait, false)
                    }
                };
                if closed {
                    return;
                }

                let closed_fut = close_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if weak.upgrade().is_none_or(|s| s.is_closed()) {
                    return;
                }
                let local_fut = local_notify.notified();
                tokio::pin!(local_fut);
                local_fut.as_mut().enable();
                let store_fut = store_notify.notified();
                tokio::pin!(store_fut);
                store_fut.as_mut().enable();

                if store_change_seq() == last_seq && !sleep_dur.is_zero() {
                    tokio::select! {
                        biased;
                        () = &mut closed_fut => return,
                        () = &mut local_fut => {}
                        () = &mut store_fut => {}
                        () = tokio::time::sleep(sleep_dur) => {}
                    }
                }
                last_seq = store_change_seq();

                let Some(sync) = weak.upgrade() else {
                    return;
                };
                if sync.is_closed() {
                    return;
                }
                if let (Some(st_ref), Some(reload)) = (&store, &reload_fn)
                    && let Ok(curr_stamp) = st_ref.roster_stamp()
                    && Some(&curr_stamp) != last_stamp.as_ref()
                {
                    if let Err(err) = reload().await {
                        tracing::debug!(error = %err, "dynamic /v2/relay roster reload failed");
                    } else {
                        last_stamp = st_ref.roster_stamp().ok();
                    }
                }
                let _ = sync
                    .reconcile_and_bind(&router, &handle_c, read_roster.as_ref(), None, false)
                    .await;
            }
        });
        st.supervisor = Some(task);
    }

    /// Stops all supervised and explicit listeners and aborts the supervisor task. Idempotent.
    pub fn stop_all(&self) {
        let (removed, supervisor) = {
            let mut st = lock_inner(&self.inner);
            st.closed = true;
            st.slots.clear();
            st.desired.clear();
            st.next_pending_expiry = None;
            let removed: Vec<ActiveRelayV2Listener> =
                st.listeners.drain().map(|(_, v)| v).collect();
            let supervisor = st.supervisor.take();
            (removed, supervisor)
        };
        self.close_notify.notify_waiters();
        if let Some(task) = supervisor {
            task.abort();
        }
        stop_removed(removed);
    }
}

#[cfg(test)]
mod tests {
    use tendril_core::crypto::StaticKeypair;
    use tendril_core::roster::{RefusalPolicy, V2PeerSecrets};

    use super::*;

    fn add_peer(
        roster: &mut Roster,
        seed: u8,
        state: PeerState,
        paired_at: Option<u64>,
        secret_byte: u8,
    ) -> String {
        let static_pub = *StaticKeypair::from_scalar([seed; 32]).public_bytes();
        let id = match paired_at {
            Some(t) => roster
                .record_pending_pair_at(
                    static_pub,
                    None,
                    format!("p-{seed}"),
                    "cli".into(),
                    "SAS".into(),
                    t,
                )
                .unwrap()
                .device_id
                .clone(),
            None => roster
                .record_pending_pair(
                    static_pub,
                    None,
                    format!("p-{seed}"),
                    "cli".into(),
                    "SAS".into(),
                )
                .unwrap()
                .device_id
                .clone(),
        };
        roster
            .upgrade_peer_to_v2(
                &id,
                V2PeerSecrets::new([secret_byte; 32], [secret_byte ^ 0x55; 32]),
            )
            .unwrap();
        match state {
            PeerState::Active => {
                roster.confirm_peer(&id, Some("SAS")).unwrap();
            }
            PeerState::Revoked => {
                roster.revoke_peer(&id).unwrap();
            }
            PeerState::Pending => {}
        }
        id
    }

    #[test]
    fn desired_set_handles_empty_policy_ttl_missing_paired_at_and_revoked() {
        let roster = Roster::new();
        let empty = desired_relay_v2_mailboxes(&roster, 1_000);
        assert!(empty.entries.is_empty());
        assert_eq!(empty.next_pending_expiry, None);

        let mut roster = Roster::new();
        let active_id = add_peer(&mut roster, 0x11, PeerState::Active, Some(100), 0xA1);
        let legacy_pending = add_peer(&mut roster, 0x12, PeerState::Pending, None, 0xA2);
        let valid_pending = add_peer(&mut roster, 0x13, PeerState::Pending, Some(1_000), 0xA3);
        let revoked_id = add_peer(&mut roster, 0x14, PeerState::Revoked, Some(1_000), 0xA4);

        // At 1_000 + 899, valid_pending is included; legacy_pending and revoked are excluded.
        let set = desired_relay_v2_mailboxes(&roster, 1_899);
        assert!(set.entries.contains_key(&active_id));
        assert!(set.entries.contains_key(&valid_pending));
        assert!(!set.entries.contains_key(&legacy_pending));
        assert!(!set.entries.contains_key(&revoked_id));
        assert_eq!(set.next_pending_expiry, Some(1_900));

        // At exactly 1_000 + 900, valid_pending expires.
        let expired = desired_relay_v2_mailboxes(&roster, 1_900);
        assert!(expired.entries.contains_key(&active_id));
        assert!(!expired.entries.contains_key(&valid_pending));
        assert_eq!(expired.next_pending_expiry, None);

        // With pending refusal policy disabled, unexpired pending peer is excluded.
        roster.set_refusal_policy(RefusalPolicy {
            pending: false,
            revoked_notice_ttl_secs: 0,
        });
        let off = desired_relay_v2_mailboxes(&roster, 1_000);
        assert!(off.entries.contains_key(&active_id));
        assert!(!off.entries.contains_key(&valid_pending));
        assert_eq!(off.next_pending_expiry, None);
    }

    #[test]
    fn desired_set_caps_pending_at_eight_newest_with_device_id_tie_break() {
        let mut roster = Roster::new();
        let mut expected_ids = Vec::new();
        // Seeds 0x20..0x29: 10 pending entries; two share paired_at = 2_000 for tie-break.
        for i in 0u8..10 {
            let t = if i >= 8 {
                2_000
            } else {
                1_000 + u64::from(i) * 10
            };
            let id = add_peer(&mut roster, 0x20 + i, PeerState::Pending, Some(t), 0xB0 + i);
            expected_ids.push((t, id));
        }
        expected_ids.sort_by(|a, b| Reverse(a.0).cmp(&Reverse(b.0)).then_with(|| a.1.cmp(&b.1)));
        let want: Vec<String> = expected_ids
            .iter()
            .take(MAX_PENDING_RELAY_V2_LISTENERS)
            .map(|(_, id)| id.clone())
            .collect();

        let got = desired_relay_v2_mailboxes(&roster, 1_500);
        assert_eq!(got.entries.len(), MAX_PENDING_RELAY_V2_LISTENERS);
        for id in &want {
            assert!(got.entries.contains_key(id), "missing newest peer {id}");
        }
        for (_, id) in expected_ids.iter().skip(MAX_PENDING_RELAY_V2_LISTENERS) {
            assert!(!got.entries.contains_key(id), "evicted peer {id} leaked");
        }
        assert_eq!(got.next_pending_expiry, Some(1_020 + 900));
    }

    #[tokio::test]
    async fn pending_listener_expires_without_roster_write() {
        use crate::providers::EmbeddedRelay;

        let relay = EmbeddedRelay::bind_local("127.0.0.1").await.unwrap();
        let now = system_now_unix();
        let clock_val = Arc::new(AtomicU64::new(now));
        let clock_c = Arc::clone(&clock_val);
        let sync = Arc::new(RelayV2RosterSync::with_clock_and_fallback(
            Arc::new(move || clock_c.load(Ordering::Acquire)),
            Duration::from_millis(25),
        ));
        let router = Arc::new(InboundRouter::new());
        let roster = Arc::new(StdMutex::new(Roster::new()));
        let read_roster = {
            let roster = Arc::clone(&roster);
            Arc::new(move || roster.lock().unwrap().clone())
        };
        let (_, returned) = sync
            .register_dynamic_and_sync(
                &relay.ws_v2_url(),
                RelayV2SlotOptions {
                    expected_host: Some("127.0.0.1".to_owned()),
                    ..RelayV2SlotOptions::default()
                },
                Arc::clone(&router),
                Handle::current(),
                None,
                None,
                read_roster,
            )
            .await
            .unwrap();
        assert_eq!(returned, relay.ws_v2_url());
        assert_eq!(sync.active_listener_count(), 0);

        let peer_id = {
            let mut r = roster.lock().unwrap();
            add_peer(&mut r, 0x77, PeerState::Pending, Some(now), 0xD7)
        };
        sync.notify();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !sync.has_alive_listener(&peer_id) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("pending listener should auto-bind");
        assert_eq!(sync.bind_count(), 1);

        // Advance clock past the 15-minute TTL with zero roster writes.
        clock_val.store(now + PENDING_RELAY_V2_TTL_SECS, Ordering::Release);
        sync.notify();
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.active_listener_count() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("expired pending listener should stop without roster write");

        sync.stop_all();
        router.close();
    }

    #[test]
    fn desired_set_excludes_crl_revoked_active_peer() {
        use tendril_core::grants::{RevocationListUnsigned, sign_crl};
        use tendril_core::identity::EndpointIdentity;

        let host = EndpointIdentity::generate().unwrap();
        let mut roster = Roster::new();
        let peer_id = add_peer(&mut roster, 0x41, PeerState::Active, Some(100), 0xC1);
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host.host_id().to_owned(),
                seq: 1,
                revoked_devices: vec![peer_id.clone()],
                revoked_nonces: Vec::new(),
                ts: "2026-01-01T00:00:00Z".to_owned(),
            },
            host.signing_key(),
        )
        .unwrap();
        roster
            .ingest_crl(crl, host.host_id(), host.signing_key().public_key())
            .unwrap();
        let got = desired_relay_v2_mailboxes(&roster, 100);
        assert!(got.entries.is_empty());
    }

    #[tokio::test]
    async fn explicit_listener_stops_when_crl_revokes_roster_key_alias() {
        use tendril_core::grants::{RevocationListUnsigned, sign_crl};
        use tendril_core::identity::EndpointIdentity;

        use crate::providers::EmbeddedRelay;

        let alias = "host-crl-alias";
        let host = EndpointIdentity::generate().unwrap();
        let mut base = Roster::new();
        let peer_id = add_peer(&mut base, 0x91, PeerState::Active, Some(100), 0xF1);
        assert_ne!(alias, peer_id);

        let mut alias_json = serde_json::to_value(&base).unwrap();
        let entry_val = alias_json["entries"]
            .as_object_mut()
            .unwrap()
            .remove(&peer_id)
            .unwrap();
        let saved_v2_secrets = entry_val["v2_secrets"].clone();
        assert!(!saved_v2_secrets.is_null());
        alias_json["entries"]
            .as_object_mut()
            .unwrap()
            .insert(alias.to_owned(), entry_val);
        let alias_roster: Roster = serde_json::from_value(alias_json).unwrap();
        assert_eq!(alias_roster.get(alias).unwrap().device_id, peer_id);
        let secret = Zeroizing::new(
            *alias_roster
                .get(alias)
                .unwrap()
                .v2_secrets
                .as_ref()
                .unwrap()
                .mailbox_secret(),
        );

        let mut revoked_by_alias = alias_roster.clone();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host.host_id().to_owned(),
                seq: 1,
                revoked_devices: vec![alias.to_owned()],
                revoked_nonces: Vec::new(),
                ts: "2026-01-01T00:00:00Z".to_owned(),
            },
            host.signing_key(),
        )
        .unwrap();
        revoked_by_alias
            .ingest_crl(crl, host.host_id(), host.signing_key().public_key())
            .unwrap();
        let mut revoked_json = serde_json::to_value(&revoked_by_alias).unwrap();
        revoked_json["entries"][alias]["state"] = serde_json::json!("active");
        revoked_json["entries"][alias]["v2_secrets"] = saved_v2_secrets;
        let revoked_by_alias: Roster = serde_json::from_value(revoked_json).unwrap();

        let alias_entry = revoked_by_alias.get(alias).unwrap();
        assert!(is_usable_v2_entry(&revoked_by_alias, alias_entry));
        assert!(revoked_by_alias.crl_revokes_identity(alias, &alias_entry.static_pub));
        assert!(alias_entry.v2_secrets.is_some());

        let relay = EmbeddedRelay::bind_local("127.0.0.1").await.unwrap();
        let sync = RelayV2RosterSync::new();
        let router = InboundRouter::new();
        let opts = RelayV2SlotOptions {
            expected_host: Some("127.0.0.1".to_owned()),
            ..RelayV2SlotOptions::default()
        };

        sync.bind_explicit(
            &relay.ws_v2_url(),
            opts.clone(),
            alias,
            secret.clone(),
            &router,
            &Handle::current(),
            || alias_roster.clone(),
        )
        .await
        .unwrap();
        assert_eq!(sync.active_listener_count(), 1);
        sync.stop_unusable_with(|| revoked_by_alias.clone());
        assert_eq!(sync.active_listener_count(), 0);
        assert!(!sync.has_alive_listener(alias));

        sync.bind_explicit(
            &relay.ws_v2_url(),
            opts,
            alias,
            secret,
            &router,
            &Handle::current(),
            || alias_roster.clone(),
        )
        .await
        .unwrap();
        assert_eq!(sync.active_listener_count(), 1);
        sync.reconcile_and_bind(
            &router,
            &Handle::current(),
            &|| revoked_by_alias.clone(),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sync.active_listener_count(), 0);
        assert!(!sync.has_alive_listener(alias));

        sync.stop_all();
        router.close();
    }

    #[tokio::test]
    async fn peer_revoked_during_bind_is_never_spawned_and_zero_listener_stop_refreshes_desired() {
        use crate::providers::EmbeddedRelay;

        let relay = EmbeddedRelay::bind_local("127.0.0.1").await.unwrap();
        let now = system_now_unix();
        let sync = Arc::new(RelayV2RosterSync::with_clock_and_fallback(
            Arc::new(move || now),
            Duration::from_secs(60),
        ));
        let router = Arc::new(InboundRouter::new());
        let mut initial = Roster::new();
        let peer_id = add_peer(&mut initial, 0x88, PeerState::Pending, Some(now), 0xE8);
        let mut revoked = initial.clone();
        revoked.revoke_peer(&peer_id).unwrap();

        let reads = Arc::new(AtomicU64::new(0));
        let reads_c = Arc::clone(&reads);
        let initial_c = initial.clone();
        let revoked_c = revoked.clone();
        let read_roster = Arc::new(move || {
            if reads_c.fetch_add(1, Ordering::AcqRel) == 0 {
                initial_c.clone()
            } else {
                revoked_c.clone()
            }
        });

        let (_, returned) = sync
            .register_dynamic_and_sync(
                &relay.ws_v2_url(),
                RelayV2SlotOptions {
                    expected_host: Some("127.0.0.1".to_owned()),
                    ..RelayV2SlotOptions::default()
                },
                Arc::clone(&router),
                Handle::current(),
                None,
                None,
                read_roster,
            )
            .await
            .unwrap();
        assert_eq!(returned, relay.ws_v2_url());
        assert_eq!(sync.bind_count(), 1);
        assert_eq!(sync.active_listener_count(), 0);
        assert!(!sync.has_alive_listener(&peer_id));

        // Even with 0 listeners bound, stop_unusable_with refreshes desired while a slot exists.
        {
            let mut st = lock_inner(&sync.inner);
            st.desired.insert(
                peer_id.clone(),
                DesiredRelayV2Peer {
                    secret: Zeroizing::new([0xE8; 32]),
                    pending_expires_at: Some(now + PENDING_RELAY_V2_TTL_SECS),
                },
            );
        }
        sync.stop_unusable_with(|| revoked.clone());
        assert!(lock_inner(&sync.inner).desired.is_empty());

        sync.stop_all();
        router.close();
    }

    #[test]
    fn validate_relay_v2_url_rejects_invalid_expected_host() {
        assert!(
            validate_relay_v2_url("wss://relay.example/v2/relay#frag", None, false).is_err(),
            "URL fragments must be rejected"
        );
        for bad in [
            "127.0.0.1:8080",
            "https://relay.example",
            "bad/host",
            "[bad-ipv6]",
        ] {
            assert!(
                validate_relay_v2_url("wss://relay.example/v2/relay", Some(bad), false).is_err(),
                "expected invalid host rejected: {bad}"
            );
        }
        let ok =
            validate_relay_v2_url("wss://relay.example/v2/relay", Some("RELAY.EXAMPLE"), false)
                .unwrap();
        assert_eq!(ok, "wss://relay.example/v2/relay");
    }
}
