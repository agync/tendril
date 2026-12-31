//! Signed route announcements.
//!
//! A host owns one [`RouteAnnouncer`]. [`RouteAnnouncer::publish`] is the only caller of
//! `Roster::bump_local_routes`: it recomputes the announced set `C(seq)`, persists a changed
//! set under the store lock before anything is signed, and schedules the signed set to every
//! live session whose client opted in with `SessionHello.route_seq` and has not yet been sent
//! (or reported) that sequence. Pairing URI issuance goes through the same path.
//!
//! A client hands every decoded `0x0C` set to [`ingest_route_sets`], which applies the client
//! rate limit and `Roster::apply_route_announcement` under the store lock.
//!
//! Times are Unix milliseconds (`now_ms`) so tests can drive the rate limits with a manual
//! clock; the roster receives whole seconds.
//!
//! # Lock order
//!
//! Every host path takes these locks in this order and never the reverse:
//!
//! 1. the endpoint's async store lock (surfaces and store-backed responders), if any;
//! 2. the roster file lock (`.roster.lock`, `flock`; [`StateStore`] transactions);
//! 3. the pairing manager mutex;
//! 4. an in-memory roster mutex ([`RosterAccess::roster`], a responder's roster).
//!
//! A pairing claim holds the file lock while it burns a code under the manager.
//! [`RouteAnnouncer::issue_pairing_uri`] therefore publishes (store I/O) before it takes the
//! manager, and holds the manager only for the in-memory issuance. Callers must not hold the
//! manager, or an in-memory roster mutex, across any announcer or [`RosterAccess`] call.
//!
//! [`RosterAccess`] runs its whole read, fold and publish sequence inside item 2: it loads the
//! stored roster, folds in the revocation state the in-memory copy holds, saves a changed result
//! and publishes it to item 4, all under one hold of the file lock, and takes item 4 only for
//! pure computation.
//!
//! A client session's route ingest slot sits before item 2: its blocking task holds the slot
//! while it takes the file lock and then the in-memory roster, and a session never takes the
//! slot while it holds its machine or roster mutex.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::Serialize;
use tendril_core::crypto::HybridSigningPublicKey;
use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    DroppedHint, IssueOptions, IssuedPairingUri, LocalRouteState, PairingManager, RoutePolicy,
};
use tendril_core::roster::{PeerState, Roster, RouteSetIgnored, RouteSetOutcome};
use tendril_core::routes::RouteSet;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::advertise::{
    AdvertiseInputs, ListAddrSource, LocalAddrSource, NativeAddrSource, NetworkSnapshot,
};
use crate::error::RuntimeError;
use crate::provider::DEFAULT_WRITE_TIMEOUT;
use crate::store::{RosterStamp, StateStore};

/// Host: a change waits this long before it is sent, coalescing later changes.
pub const HOST_ROUTE_SET_DEBOUNCE_MS: u64 = 2_000;
/// Host: at most one `0x0C` per session per interval after the first.
pub const HOST_ROUTE_SET_INTERVAL_MS: u64 = 30_000;
/// Client: at most one `0x0C` processed per session per interval.
pub const CLIENT_ROUTE_SET_INTERVAL_MS: u64 = 10_000;
/// A snapshot with zero networks is applied only after it persists this long.
pub const EMPTY_SNAPSHOT_DEBOUNCE_MS: u64 = 30_000;
/// Re-enumeration period for `advertise: auto` SDK and FFI hosts.
pub const DEFAULT_ROUTE_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

const MAX_ANNOUNCE_EVENTS: usize = 256;

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The outcome of the last route set a client processed for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LastRouteSet {
    /// `applied` or a `route_set_ignored` reason.
    pub outcome: &'static str,
    pub seq: u64,
}

/// Counts the changes of every in-memory roster of this process.
static ROSTER_CHANGES: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// Wakes when a [`RosterAccess`] of this process has replaced its in-memory roster. Look the
/// peer up again then: the change can be about another peer or another endpoint.
///
/// It is not a field of [`RosterAccess`], because a binding builds a short-lived one for each
/// change.
pub(crate) fn roster_changes() -> watch::Receiver<u64> {
    ROSTER_CHANGES.subscribe()
}

fn note_roster_change() {
    ROSTER_CHANGES.send_modify(|changes| *changes = changes.wrapping_add(1));
}

/// Counts the changes of who the in-memory rosters of this process admit
/// ([`Roster::revision`]). A new grant, route or secret and a roster that is only read again are
/// none, so they wake no session.
static ADMISSION_CHANGES: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::Sender::new(()));

/// The same count for a send, which only compares it.
static ADMISSION_COUNT: AtomicU64 = AtomicU64::new(0);

/// Wakes when a roster of this process admits other peers than before, as [`roster_changes`] does
/// for every change.
pub(crate) fn admission_changes() -> watch::Receiver<()> {
    ADMISSION_CHANGES.subscribe()
}

pub(crate) fn admission_count() -> u64 {
    ADMISSION_COUNT.load(Ordering::Acquire)
}

/// Call it after the change is visible in the roster.
pub(crate) fn note_admission_change() {
    ADMISSION_COUNT.fetch_add(1, Ordering::Release);
    ADMISSION_CHANGES.send_replace(());
}

/// Puts `next` in place of `roster` and tells the open sessions.
fn replace_roster(mut roster: MutexGuard<'_, Roster>, mut next: Roster) {
    let same_peers = next.adopt_revision(&roster);
    *roster = next;
    drop(roster);
    if !same_peers {
        note_admission_change();
    }
    note_roster_change();
}

type CachedLocalRoutes = Option<(Option<RosterStamp>, Option<LocalRouteState>)>;

/// Store-or-memory roster handle (state directory, sealed or store-less) shared by the
/// announcer, client ingest and the route setter.
///
/// With a store, every update runs against the latest on-disk roster under its advisory lock
/// and refreshes the in-memory copy. Without one, the in-memory roster is the only state.
///
/// The two copies never lose a revocation. Every read of the store folds the revocation state
/// the in-memory copy holds into the loaded roster ([`Roster::absorb_held_revocations`]), every
/// write persists it, and the committed roster replaces the in-memory copy only after the fold.
/// Set [`Self::with_local_signer`] on every store-backed handle so the host's own CRL is kept.
#[derive(Clone)]
pub struct RosterAccess {
    store: Option<Arc<StateStore>>,
    roster: Arc<StdMutex<Roster>>,
    route_status: Arc<StdMutex<BTreeMap<String, LastRouteSet>>>,
    /// The local host id and signing key, the only key that verifies the host's own CRL.
    local: Option<(String, HybridSigningPublicKey)>,
    last_stamp: Arc<StdMutex<CachedLocalRoutes>>,
    stored: Arc<StoreView>,
}

/// What the clones of a [`RosterAccess`] share about its store.
#[derive(Default)]
struct StoreView {
    /// The stamp of the stored roster that the in-memory copy was taken from last. `last_stamp`
    /// can be ahead of it, as a load does not replace that copy.
    published: StdMutex<Option<Option<RosterStamp>>>,
    /// The last look at the store failed.
    failing: AtomicBool,
    #[cfg(test)]
    followed: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for RosterAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RosterAccess")
            .field("store", &self.store.as_ref().map(|s| s.dir().to_path_buf()))
            .finish_non_exhaustive()
    }
}

impl RosterAccess {
    /// Wraps an endpoint's store (if any) and its in-memory roster.
    #[must_use]
    pub fn new(store: Option<Arc<StateStore>>, roster: Arc<StdMutex<Roster>>) -> Self {
        Self {
            store,
            roster,
            route_status: Arc::default(),
            local: None,
            last_stamp: Arc::default(),
            stored: Arc::default(),
        }
    }

    /// Names the local host id and signing key, the only key that verifies the host's own CRL
    /// when held revocations are folded into the stored roster. Without it that CRL is dropped.
    #[must_use]
    pub fn with_local_signer(
        mut self,
        host_id: impl Into<String>,
        signing_pub: HybridSigningPublicKey,
    ) -> Self {
        self.local = Some((host_id.into(), signing_pub));
        self
    }

    fn local_signer(&self) -> Option<(&str, &HybridSigningPublicKey)> {
        self.local.as_ref().map(|(id, key)| (id.as_str(), key))
    }

    /// Folds the revocation state the in-memory copy holds into `disk`; returns whether `disk`
    /// changed. The mutex is held only for this pure computation.
    fn fold_held_into(&self, disk: &mut Roster) -> bool {
        disk.absorb_held_revocations(&lock(&self.roster), self.local_signer())
    }

    /// Publishes `committed`, stored under `stamp`, as the in-memory roster, after folding in
    /// what the in-memory copy learned meanwhile. Called inside the roster file lock.
    fn publish(&self, committed: Roster, stamp: Option<RosterStamp>) {
        self.publish_forgetting(committed, stamp, None);
    }

    /// Like [`Self::publish`], skipping any revoked entry under `skip_host` so a completed
    /// `forget_host` does not resurrect the entry it removed, and clearing cached route status
    /// for `skip_host`.
    fn publish_forgetting(
        &self,
        mut committed: Roster,
        stamp: Option<RosterStamp>,
        skip_host: Option<&str>,
    ) {
        let guard = lock(&self.roster);
        committed.absorb_held_revocations_except(&guard, self.local_signer(), skip_host);
        *lock(&self.stored.published) = Some(stamp);
        replace_roster(guard, committed);
        if let Some(host_id) = skip_host {
            lock(&self.route_status).remove(host_id);
        }
    }

    /// A store-backed handle seeded with the store's current roster.
    pub fn from_store(store: Arc<StateStore>) -> Result<Self, RuntimeError> {
        let (roster, stamp) = store.load_roster_with_stamp()?;
        let routes = roster.local_routes().cloned();
        let stored = StoreView {
            published: StdMutex::new(Some(stamp.clone())),
            ..StoreView::default()
        };
        Ok(Self {
            store: Some(store),
            roster: Arc::new(StdMutex::new(roster)),
            route_status: Arc::default(),
            local: None,
            last_stamp: Arc::new(StdMutex::new(Some((stamp, routes)))),
            stored: Arc::new(stored),
        })
    }

    fn record_cached_routes(&self, stamp: Option<RosterStamp>, routes: Option<LocalRouteState>) {
        *lock(&self.last_stamp) = Some((stamp, routes));
    }

    fn record_stamp_unlocked(
        &self,
        store: &StateStore,
        roster: &Roster,
    ) -> Result<Option<RosterStamp>, RuntimeError> {
        let stamp = store.roster_stamp()?;
        self.record_cached_routes(stamp.clone(), roster.local_routes().cloned());
        Ok(stamp)
    }

    /// A store-less handle; updates stay in memory.
    #[must_use]
    pub fn memory(roster: Roster) -> Self {
        Self::new(None, Arc::new(StdMutex::new(roster)))
    }

    #[must_use]
    pub fn store(&self) -> Option<&Arc<StateStore>> {
        self.store.as_ref()
    }

    /// The in-memory roster (the only copy for a store-less handle).
    #[must_use]
    pub fn roster(&self) -> &Arc<StdMutex<Roster>> {
        &self.roster
    }

    /// Returns cached local routes without decrypting `rt-roster.sealed` when the file's
    /// on-disk [`RosterStamp`] still matches the last loaded or saved generation.
    fn cached_local_routes_if_fresh(
        &self,
    ) -> Result<Option<Option<LocalRouteState>>, RuntimeError> {
        let Some(store) = &self.store else {
            return Ok(Some(lock(&self.roster).local_routes().cloned()));
        };
        let disk_stamp = store.roster_stamp()?;
        let guard = lock(&self.last_stamp);
        if let Some((cached_stamp, cached_routes)) = guard.as_ref()
            && *cached_stamp == disk_stamp
        {
            return Ok(Some(cached_routes.clone()));
        }
        Ok(None)
    }

    /// The latest roster: loaded from the store, else a copy of the in-memory one. The
    /// revocation state the in-memory copy holds (CRLs, revoked entries and anchors accepted by a
    /// session, not yet persisted) is folded into the loaded roster, so a reload never drops it.
    /// Nothing is written and the in-memory copy is not replaced.
    pub fn load(&self) -> Result<Roster, RuntimeError> {
        match &self.store {
            Some(store) => {
                let (mut roster, stamp) = store.load_roster_with_stamp()?;
                self.record_cached_routes(stamp, roster.local_routes().cloned());
                self.fold_held_into(&mut roster);
                Ok(roster)
            }
            None => Ok(lock(&self.roster).clone()),
        }
    }

    /// Runs `f` as one roster transaction; nothing is written when `f` fails.
    ///
    /// With a store, the transaction runs on the latest on-disk roster with the in-memory
    /// copy's revocation state folded in first, and the committed roster, with that state folded
    /// in again, then replaces the in-memory copy. The whole sequence runs under the roster file
    /// lock, so no commit or reload interleaves between the read and the publish.
    ///
    /// The in-memory mutex is taken after the roster file lock (module docs, lock order) and is
    /// not held while `f` runs. Revocations a session accepted into memory meanwhile are folded
    /// into the committed copy, so replacing the in-memory roster never drops them either.
    pub fn update<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        match &self.store {
            Some(store) => store.with_roster_lock(|store| {
                let mut roster = store.load_roster_unlocked()?;
                self.fold_held_into(&mut roster);
                let out = f(&mut roster)?;
                store.save_roster_unlocked(&roster)?;
                let stamp = self.record_stamp_unlocked(store, &roster)?;
                self.publish(roster, stamp);
                Ok(out)
            }),
            None => {
                let guard = lock(&self.roster);
                let mut working = guard.clone();
                let out = f(&mut working)?;
                replace_roster(guard, working);
                Ok(out)
            }
        }
    }

    /// Like [`Self::update`], but nothing is written when `f` returns `(out, false)` and the fold
    /// added nothing to the stored roster. Revocations the in-memory copy holds are persisted
    /// even when `f` changed nothing.
    pub fn update_if_changed<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<(T, bool), RuntimeError>,
    {
        match &self.store {
            Some(store) => store.with_roster_lock(|store| {
                let mut roster = store.load_roster_unlocked()?;
                let folded = self.fold_held_into(&mut roster);
                let (out, changed) = f(&mut roster)?;
                if changed || folded {
                    store.save_roster_unlocked(&roster)?;
                    let stamp = self.record_stamp_unlocked(store, &roster)?;
                    self.publish(roster, stamp);
                }
                Ok(out)
            }),
            None => {
                let guard = lock(&self.roster);
                let mut working = guard.clone();
                let (out, changed) = f(&mut working)?;
                if changed {
                    replace_roster(guard, working);
                }
                Ok(out)
            }
        }
    }

    /// Persists the revocation state the in-memory copy holds and the store lacks, then
    /// replaces the in-memory copy with the stored roster plus that state. Returns whether
    /// anything was written. A commit with nothing new creates no `roster.json` and leaves an
    /// existing one untouched, mtime included.
    ///
    /// Call it before any driver reads the store, and right after any session event that can
    /// revoke, so no store-backed decision runs on a roster that lacks a held revocation.
    /// A store-less handle has nothing to commit.
    pub fn commit_held_revocations(&self) -> Result<bool, RuntimeError> {
        let Some(store) = &self.store else {
            return Ok(false);
        };
        store.with_roster_lock(|store| {
            let mut roster = store.load_roster_unlocked()?;
            let changed = self.fold_held_into(&mut roster);
            if changed {
                store.save_roster_unlocked(&roster)?;
            }
            let stamp = self.record_stamp_unlocked(store, &roster)?;
            self.publish(roster, stamp);
            Ok(changed)
        })
    }

    /// Forgets the initiator-side host pin `host_id` atomically and publishes the updated roster
    /// without resurrecting `host_id` from held revocations.
    pub fn forget_host(&self, host_id: &str, force: bool) -> Result<(), RuntimeError> {
        self.forget_host_with_secondary(host_id, force, None)
    }

    /// Like [`Self::forget_host`], also folding held revocations from and publishing to
    /// `secondary` under the same roster file lock so dual-handle endpoints have no gap where
    /// a background writer could resurrect `host_id`.
    pub fn forget_host_with_secondary(
        &self,
        host_id: &str,
        force: bool,
        secondary: Option<&Self>,
    ) -> Result<(), RuntimeError> {
        match &self.store {
            Some(store) => store.with_roster_lock(|store| {
                let mut roster = store.load_roster_unlocked()?;
                self.fold_held_into(&mut roster);
                if let Some(sec) = secondary {
                    sec.fold_held_into(&mut roster);
                }
                roster.forget_host(host_id, force)?;
                store.save_roster_unlocked(&roster)?;
                let stamp = self.record_stamp_unlocked(store, &roster)?;
                if let Some(sec) = secondary {
                    sec.record_cached_routes(stamp.clone(), roster.local_routes().cloned());
                    sec.publish_forgetting(roster.clone(), stamp.clone(), Some(host_id));
                }
                self.publish_forgetting(roster, stamp, Some(host_id));
                Ok(())
            }),
            None => {
                let working = {
                    let guard = lock(&self.roster);
                    let mut working = guard.clone();
                    working.forget_host(host_id, force)?;
                    replace_roster(guard, working.clone());
                    working
                };
                lock(&self.route_status).remove(host_id);
                if let Some(sec) = secondary {
                    if !Arc::ptr_eq(&self.roster, &sec.roster) {
                        replace_roster(lock(&sec.roster), working);
                    }
                    lock(&sec.route_status).remove(host_id);
                }
                Ok(())
            }
        }
    }

    /// Replaces the in-memory copy with the stored roster plus held revocations, skipping
    /// `host_id` so a secondary handle does not resurrect a host just forgotten by another.
    pub fn reload_forgetting(&self, host_id: &str) -> Result<(), RuntimeError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        store.with_roster_lock(|store| {
            let roster = store.load_roster_unlocked()?;
            let stamp = self.record_stamp_unlocked(store, &roster)?;
            self.publish_forgetting(roster, stamp, Some(host_id));
            Ok(())
        })
    }

    /// Replaces the in-memory copy with the stored roster plus the revocation state the
    /// in-memory copy holds. Never writes.
    pub fn reload(&self) -> Result<(), RuntimeError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        store.with_roster_lock(|store| self.reload_unlocked(store))
    }

    fn reload_unlocked(&self, store: &StateStore) -> Result<(), RuntimeError> {
        let roster = store.load_roster_unlocked()?;
        let stamp = self.record_stamp_unlocked(store, &roster)?;
        self.publish(roster, stamp);
        Ok(())
    }

    /// [`Self::reload`] when another process has changed the stored roster since the in-memory
    /// copy was taken from it. The clones of a handle load one change once, and log a store that
    /// cannot be read once. Blocks on the disk.
    pub(crate) fn follow_store(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let is_known = |stamp| *lock(&self.stored.published) == Some(stamp);
        let followed = store.roster_stamp().and_then(|stamp| {
            if is_known(stamp) {
                return Ok(());
            }
            store.with_roster_lock(|store| {
                // A clone can have loaded it during the wait for the lock.
                if is_known(store.roster_stamp()?) {
                    return Ok(());
                }
                #[cfg(test)]
                self.stored.followed.fetch_add(1, Ordering::AcqRel);
                self.reload_unlocked(store)
            })
        });
        let failed = followed.is_err();
        if !self.stored.failing.swap(failed, Ordering::AcqRel)
            && let Err(err) = followed
        {
            tracing::warn!(error = %err, "stored roster not read, streams go on with the last one");
        }
    }

    /// How often [`Self::follow_store`] tried to load the roster.
    #[cfg(test)]
    pub(crate) fn times_followed(&self) -> usize {
        self.stored.followed.load(Ordering::Acquire)
    }

    /// The last route set outcome [`ingest_route_sets`] recorded for `peer_id`.
    #[must_use]
    pub fn last_route_set(&self, peer_id: &str) -> Option<LastRouteSet> {
        lock(&self.route_status).get(peer_id).copied()
    }

    fn record_route_set(&self, peer_id: &str, last: LastRouteSet) {
        lock(&self.route_status).insert(peer_id.to_owned(), last);
    }
}

/// The write half of a live responder session whose client sent `SessionHello.route_seq`.
///
/// Implementations seal the payload with the session machine's `send_route_set` and write it
/// through the session writer. A core `FrameTooLarge` (no Wire v2 padding bucket fits),
/// `UnknownInnerFrameType` (padding disabled) or `NotReady("peer did not negotiate route
/// sets")` must be returned as `RuntimeError::Core` with the session left open; the announcer
/// records it and never retries that sequence. Any other error, including `NotReady` from a
/// session that is closed or no longer in transport mode, drops the session from the
/// announcer.
#[async_trait]
pub trait RouteSetSink: Send + Sync {
    /// Roster key of the authenticated client.
    fn peer_id(&self) -> String;

    /// Seals and writes one `0x0C` payload.
    async fn send_route_set(&self, payload: &[u8]) -> Result<(), RuntimeError>;

    /// [`Self::send_route_set`] if `authority` passes; `Ok(false)` when it does not. A session
    /// runs `authority` under its writer lock, right before it seals, so that a wait for the
    /// writer cannot outlive the check. This default checks before the send, so a sink that
    /// waits for a writer must override it.
    async fn send_route_set_authorized(
        &self,
        payload: &[u8],
        authority: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<bool, RuntimeError> {
        if !authority() {
            return Ok(false);
        }
        self.send_route_set(payload).await?;
        Ok(true)
    }
}

/// Where auto advertising takes interface addresses from.
#[derive(Clone)]
pub enum AddressSource {
    /// Native enumeration (`netdev`, feature `auto-advertise`); a `None` refresh re-enumerates.
    Native,
    /// Snapshots passed to [`RouteAnnouncer::refresh`] (Android); a `None` refresh reuses the
    /// retained snapshot and never enumerates natively.
    Snapshot,
    /// An injected source, queried like [`Self::Native`].
    Custom(Arc<dyn LocalAddrSource + Send + Sync>),
}

impl AddressSource {
    /// `Snapshot` on Android, else `Native`.
    #[must_use]
    pub const fn platform_default() -> Self {
        if cfg!(target_os = "android") {
            Self::Snapshot
        } else {
            Self::Native
        }
    }
}

impl std::fmt::Debug for AddressSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Native => "Native",
            Self::Snapshot => "Snapshot",
            Self::Custom(_) => "Custom",
        })
    }
}

/// What the announcer did for one session, kept for diagnostics and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnounceEvent {
    Sent {
        peer_id: String,
        seq: u64,
    },
    /// `route_set_unsendable{reason}`: `bucket_too_small`, `padding_disabled` or
    /// `not_negotiated`. The session stays open.
    Unsendable {
        peer_id: String,
        seq: u64,
        reason: &'static str,
    },
    /// The peer was no longer `Active` (or CRL-revoked) just before sealing.
    PeerInactive {
        peer_id: String,
        seq: u64,
    },
    /// The write failed; the session is dropped from the announcer.
    SendFailed {
        peer_id: String,
        seq: u64,
    },
    /// `route_seq_exhausted`: a changed set could not be published at `seq = 2^53-1`.
    SeqExhausted,
}

/// Result of [`RouteAnnouncer::refresh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshOutcome {
    pub state: LocalRouteState,
    /// `true` when this call published a new sequence.
    pub changed: bool,
}

impl RefreshOutcome {
    #[must_use]
    pub const fn route_seq(&self) -> u64 {
        self.state.seq()
    }
}

/// A sequence and its encoded `0x0C` payload.
type SignedPayload = (u64, Arc<[u8]>);

struct SignedSet {
    seq: u64,
    static_pub: [u8; 32],
    sh: [u8; 32],
    payload: Arc<[u8]>,
}

struct SessionSlot {
    id: u64,
    sink: Weak<dyn RouteSetSink>,
    peer_id: String,
    last_seq: u64,
    pending_since_ms: Option<u64>,
    last_sent_ms: Option<u64>,
    /// Set while a delivery to this session is in flight.
    busy: Arc<AtomicBool>,
}

impl SessionSlot {
    fn due_at(&self) -> Option<u64> {
        if self.busy.load(Ordering::Acquire) {
            return None;
        }
        let pending = self.pending_since_ms?;
        let debounced = pending.saturating_add(HOST_ROUTE_SET_DEBOUNCE_MS);
        let spaced = self
            .last_sent_ms
            .map_or(0, |t| t.saturating_add(HOST_ROUTE_SET_INTERVAL_MS));
        Some(debounced.max(spaced))
    }
}

struct AnnouncerState {
    identity: EndpointIdentity,
    inputs: AdvertiseInputs,
    source: AddressSource,
    snapshot: Option<NetworkSnapshot>,
    empty_since_ms: Option<u64>,
    current: Option<LocalRouteState>,
    dropped: Vec<DroppedHint>,
    signed: Option<SignedSet>,
    sessions: Vec<SessionSlot>,
    next_session_id: u64,
    events: VecDeque<AnnounceEvent>,
}

impl AnnouncerState {
    fn event(&mut self, event: AnnounceEvent) {
        if self.events.len() >= MAX_ANNOUNCE_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// Applies an empty snapshot once it has persisted for [`EMPTY_SNAPSHOT_DEBOUNCE_MS`]
    /// so no publication after the debounce reuses a lost network's addresses.
    fn apply_matured_empty(&mut self, now_ms: u64) {
        if self
            .empty_since_ms
            .is_some_and(|t| now_ms >= t.saturating_add(EMPTY_SNAPSHOT_DEBOUNCE_MS))
        {
            self.snapshot = Some(NetworkSnapshot::default());
            self.empty_since_ms = None;
        }
    }

    fn mark_pending(&mut self, seq: u64, now_ms: u64) {
        self.sessions.retain(|s| s.sink.strong_count() > 0);
        for slot in &mut self.sessions {
            if slot.last_seq < seq && slot.pending_since_ms.is_none() {
                slot.pending_since_ms = Some(now_ms);
            }
        }
    }

    /// The signed `0x0C` payload for the current set, re-signed when `seq` or the identity
    /// keys changed.
    fn payload(&mut self) -> Result<Option<SignedPayload>, CoreError> {
        let Some(state) = self.current.as_ref() else {
            return Ok(None);
        };
        let static_pub = *self.identity.static_key().public_bytes();
        let sh = self.identity.signing_key().signing_pub_hash();
        let fresh = self
            .signed
            .as_ref()
            .is_some_and(|s| s.seq == state.seq() && s.static_pub == static_pub && s.sh == sh);
        if !fresh {
            let set = RouteSet::sign(
                &self.identity,
                state.seq(),
                state.issued_at(),
                state.routes().to_vec(),
            )?;
            self.signed = Some(SignedSet {
                seq: state.seq(),
                static_pub,
                sh,
                payload: set.encode().into(),
            });
        }
        Ok(self
            .signed
            .as_ref()
            .map(|s| (s.seq, Arc::clone(&s.payload))))
    }
}

/// Owned by each hosting endpoint; keeps paired clients' `signed` routes current.
pub struct RouteAnnouncer {
    store: RosterAccess,
    state: StdMutex<AnnouncerState>,
    wake: Arc<Notify>,
    /// `true` while a [`Self::spawn`] timer task is alive.
    timer_running: Arc<AtomicBool>,
    /// `true` when an OS path monitor (such as `NWPathMonitor`) drives [`Self::refresh`].
    external_monitor: AtomicBool,
}

/// Clears [`RouteAnnouncer::timer_running`] when the timer task ends or is aborted.
struct TimerGuard(Arc<AtomicBool>);

impl Drop for TimerGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// One publication: the state, whether it bumped `seq`, and the identity and announced-set
/// drops it was computed with.
struct Published {
    state: LocalRouteState,
    changed: bool,
    identity: EndpointIdentity,
    dropped: Vec<DroppedHint>,
}

impl std::fmt::Debug for RouteAnnouncer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteAnnouncer")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Drop for RouteAnnouncer {
    fn drop(&mut self) {
        self.wake.notify_waiters();
    }
}

struct Delivery {
    id: u64,
    sink: Arc<dyn RouteSetSink>,
    peer_id: String,
    seq: u64,
    payload: Arc<[u8]>,
    _busy: InFlight,
}

/// Marks a session busy until its delivery ends or is dropped, then wakes the timer.
struct InFlight {
    busy: Arc<AtomicBool>,
    wake: Arc<Notify>,
}

impl InFlight {
    fn new(busy: &Arc<AtomicBool>, wake: &Arc<Notify>) -> Self {
        busy.store(true, Ordering::Release);
        Self {
            busy: Arc::clone(busy),
            wake: Arc::clone(wake),
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::Release);
        self.wake.notify_waiters();
    }
}

/// Resolves once the announcer holds the only reference to `sink`: the session is gone.
async fn released(sink: &Arc<dyn RouteSetSink>) {
    while Arc::strong_count(sink) > 1 {
        tokio::time::sleep(DEFAULT_WRITE_TIMEOUT).await;
    }
}

/// Writes one delivery, or returns `None` when the session was dropped first. The result is
/// `Ok(false)` when `authority` refused it.
///
/// The write has no short limit of its own: cutting it would leave a broken frame.
async fn send_route_set(
    d: &Delivery,
    authority: &(dyn Fn() -> bool + Send + Sync),
) -> Option<Result<bool, RuntimeError>> {
    tokio::select! {
        biased;
        res = d.sink.send_route_set_authorized(&d.payload, authority) => Some(res),
        () = released(&d.sink) => None,
    }
}

fn is_active(store: &RosterAccess, peer_id: &str) -> bool {
    store.load().is_ok_and(|roster| {
        roster.get(peer_id).is_some_and(|entry| {
            entry.state == PeerState::Active && !roster.crl_revokes_entry(entry)
        })
    })
}

impl RouteAnnouncer {
    #[must_use]
    pub fn new(
        identity: EndpointIdentity,
        store: RosterAccess,
        inputs: AdvertiseInputs,
        source: AddressSource,
    ) -> Self {
        Self {
            store,
            state: StdMutex::new(AnnouncerState {
                identity,
                inputs,
                source,
                snapshot: None,
                empty_since_ms: None,
                current: None,
                dropped: Vec::new(),
                signed: None,
                sessions: Vec::new(),
                next_session_id: 0,
                events: VecDeque::new(),
            }),
            wake: Arc::new(Notify::new()),
            timer_running: Arc::new(AtomicBool::new(false)),
            external_monitor: AtomicBool::new(false),
        }
    }

    /// Tells the announcer whether an external OS path monitor (such as Apple's
    /// `NWPathMonitor` or Android's `ConnectivityManager.NetworkCallback`) drives
    /// [`Self::refresh`]. When active, [`Self::spawn`] suppresses periodic native polling.
    pub fn set_external_monitor(&self, active: bool) {
        self.external_monitor.store(active, Ordering::Release);
        self.wake.notify_waiters();
    }

    /// Reports whether periodic interface polling should run under [`Self::spawn`].
    /// `AddressSource::Snapshot` and external-monitor endpoints return `false`.
    #[must_use]
    pub fn uses_periodic_refresh(&self) -> bool {
        !self.external_monitor.load(Ordering::Acquire)
            && !matches!(lock(&self.state).source, AddressSource::Snapshot)
    }

    #[must_use]
    pub const fn roster_access(&self) -> &RosterAccess {
        &self.store
    }

    /// Replaces the host identity (after a key rotation); the next send is re-signed.
    pub fn set_identity(&self, identity: EndpointIdentity) {
        lock(&self.state).identity = identity;
    }

    /// Replaces the advertising inputs; call [`Self::publish`] afterwards.
    pub fn set_inputs(&self, inputs: AdvertiseInputs) {
        lock(&self.state).inputs = inputs;
    }

    #[must_use]
    pub fn inputs(&self) -> AdvertiseInputs {
        lock(&self.state).inputs.clone()
    }

    /// The announced set's drops from the last publish.
    #[must_use]
    pub fn last_dropped(&self) -> Vec<DroppedHint> {
        lock(&self.state).dropped.clone()
    }

    /// Drains the recorded announcer events.
    pub fn take_events(&self) -> Vec<AnnounceEvent> {
        lock(&self.state).events.drain(..).collect()
    }

    /// The endpoints the announced set is built from at `now_ms`.
    fn current_endpoints(&self, now_ms: u64) -> (EndpointIdentity, Vec<String>) {
        let (identity, inputs, source, snapshot) = {
            let mut st = lock(&self.state);
            st.apply_matured_empty(now_ms);
            (
                st.identity.clone(),
                st.inputs.clone(),
                st.source.clone(),
                st.snapshot.clone(),
            )
        };
        let endpoints = match source {
            AddressSource::Native => inputs.endpoints(&NativeAddrSource),
            AddressSource::Custom(src) => inputs.endpoints(src.as_ref()),
            AddressSource::Snapshot => inputs.endpoints(&ListAddrSource::from_snapshot(
                &snapshot.unwrap_or_default(),
            )),
        };
        (identity, endpoints)
    }

    /// Recomputes the announced set, publishes it through `bump_local_routes` (persisted
    /// before anything is signed or sent) and schedules the signed set to every registered
    /// session that has not been sent or reported the returned `seq`.
    ///
    /// A snapshot with zero networks that has persisted for [`EMPTY_SNAPSHOT_DEBOUNCE_MS`] is
    /// applied first, whichever call publishes.
    pub fn publish(&self, now_ms: u64) -> Result<LocalRouteState, RuntimeError> {
        self.publish_inner(now_ms).map(|p| p.state)
    }

    fn publish_inner(&self, now_ms: u64) -> Result<Published, RuntimeError> {
        let (identity, endpoints) = self.current_endpoints(now_ms);
        let announced = PairingManager::announced_route_set(&identity, &endpoints);
        let digest = LocalRouteState::digest_of(announced.routes());
        let unchanged = match self.store.cached_local_routes_if_fresh()? {
            Some(routes) => routes.filter(|s| *s.digest() == digest),
            None => self
                .store
                .load()?
                .local_routes()
                .filter(|s| *s.digest() == digest)
                .cloned(),
        };
        let bumped = match unchanged {
            Some(state) => Ok((state, false)),
            None => self.store.update(|roster| {
                let before = roster.local_routes().map(LocalRouteState::seq);
                let state = roster.bump_local_routes(&announced, now_ms / 1000)?;
                let changed = before != Some(state.seq());
                Ok((state, changed))
            }),
        };
        let mut st = lock(&self.state);
        let (state, changed) = match bumped {
            Ok(v) => v,
            Err(err) => {
                if matches!(
                    err,
                    RuntimeError::Core(CoreError::ProtocolViolation("route sequence exhausted"))
                ) {
                    tracing::warn!("route_seq_exhausted");
                    st.event(AnnounceEvent::SeqExhausted);
                }
                return Err(err);
            }
        };
        let dropped = announced.dropped().to_vec();
        if st.current.as_ref().is_none_or(|c| c.seq() <= state.seq()) {
            st.current = Some(state.clone());
            st.dropped.clone_from(&dropped);
        }
        st.payload()?;
        st.mark_pending(state.seq(), now_ms);
        drop(st);
        self.wake.notify_waiters();
        Ok(Published {
            state,
            changed,
            identity,
            dropped,
        })
    }

    /// Applies a network snapshot, then publishes.
    ///
    /// `Some(snapshot)` switches the announcer to snapshot addressing and retains it. A
    /// snapshot with zero networks replaces a non-empty one only once it has persisted for
    /// [`EMPTY_SNAPSHOT_DEBOUNCE_MS`]. `None` re-enumerates a native or custom source, or
    /// reuses the retained snapshot; the publish applies a confirmed empty one after the
    /// debounce.
    pub fn refresh(
        &self,
        now_ms: u64,
        snapshot: Option<NetworkSnapshot>,
    ) -> Result<RefreshOutcome, RuntimeError> {
        if let Some(snap) = snapshot {
            let mut st = lock(&self.state);
            st.apply_matured_empty(now_ms);
            st.source = AddressSource::Snapshot;
            let had_networks = st.snapshot.as_ref().is_some_and(|s| !s.networks.is_empty());
            if !snap.networks.is_empty() || !had_networks {
                st.snapshot = Some(snap);
                st.empty_since_ms = None;
            } else if st.empty_since_ms.is_none() {
                st.empty_since_ms = Some(now_ms);
            }
        }
        let Published { state, changed, .. } = self.publish_inner(now_ms)?;
        Ok(RefreshOutcome { state, changed })
    }

    /// Publishes, then issues a pairing URI from the returned `C(seq)`. The result's `dropped`
    /// lists the announced set's drops followed by the builder's.
    ///
    /// The state, identity and drops come from one publication. When a changed set cannot be
    /// published because the sequence is exhausted, an unsigned issuance (`sign_routes: false`)
    /// falls back to the stored set and the last successful publication's drops; a signed one
    /// fails.
    ///
    /// `manager` is locked only after the publish, for the in-memory issuance: a pairing claim
    /// holds the roster file lock while it takes the manager (module docs, lock order). The
    /// caller must not hold `manager`.
    pub fn issue_pairing_uri(
        &self,
        manager: &StdMutex<PairingManager>,
        host_name: &str,
        opts: IssueOptions,
        now_ms: u64,
    ) -> Result<IssuedPairingUri, RuntimeError> {
        let (state, identity, mut dropped) = match self.publish_inner(now_ms) {
            Ok(p) => (p.state, p.identity, p.dropped),
            Err(RuntimeError::Core(CoreError::ProtocolViolation(msg)))
                if !opts.sign_routes && msg == "route sequence exhausted" =>
            {
                let stored = self
                    .store
                    .load()?
                    .local_routes()
                    .cloned()
                    .ok_or(CoreError::ProtocolViolation(msg))?;
                let st = lock(&self.state);
                (stored, st.identity.clone(), st.dropped.clone())
            }
            Err(err) => return Err(err),
        };
        let mut issued =
            lock(manager).issue_pairing_uri(&identity, host_name, &state, opts, now_ms / 1000)?;
        dropped.append(&mut issued.dropped);
        issued.dropped = dropped;
        Ok(issued)
    }

    /// Registers a responder session once it is `Established`. Call it before any other
    /// host-initiated frame: when the client sent `route_seq` and the host's current `seq` is
    /// higher, the signed set is sent here as the first host-initiated frame. A session whose
    /// client sent no `route_seq` is never registered and never receives `0x0C`.
    ///
    /// Fails with the sink's error when that first send fails ([`AnnounceEvent::SendFailed`]):
    /// the session missed its initial route set and the caller closes it. An unsendable set
    /// or a peer that is no longer `Active` is recorded and returns `Ok`.
    pub async fn on_session_established(
        &self,
        session: &Arc<dyn RouteSetSink>,
        peer_route_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<(), RuntimeError> {
        let Some(peer_seq) = peer_route_seq else {
            return Ok(());
        };
        let stored = if lock(&self.state).current.is_none() {
            self.store.load()?.local_routes().cloned()
        } else {
            None
        };
        let delivery = {
            let mut st = lock(&self.state);
            if st.current.is_none() {
                st.current = stored;
            }
            let id = st.next_session_id;
            st.next_session_id += 1;
            let peer_id = session.peer_id();
            let mut slot = SessionSlot {
                id,
                sink: Arc::downgrade(session),
                peer_id: peer_id.clone(),
                last_seq: peer_seq,
                pending_since_ms: None,
                last_sent_ms: None,
                busy: Arc::new(AtomicBool::new(false)),
            };
            let delivery = match st.payload()? {
                Some((seq, payload)) if seq > peer_seq => {
                    slot.last_seq = seq;
                    slot.last_sent_ms = Some(now_ms);
                    Some(Delivery {
                        id,
                        sink: Arc::clone(session),
                        peer_id,
                        seq,
                        payload,
                        _busy: InFlight::new(&slot.busy, &self.wake),
                    })
                }
                _ => None,
            };
            st.sessions.push(slot);
            delivery
        };
        let Some(d) = delivery else {
            return Ok(());
        };
        // The caller waits for this one, before its session loop starts, so it keeps a short
        // limit. A write cut here loses the session, which the caller then closes.
        let written = {
            let authority = || is_active(&self.store, &d.peer_id);
            let write = d.sink.send_route_set_authorized(&d.payload, &authority);
            tokio::time::timeout(DEFAULT_WRITE_TIMEOUT, write)
                .await
                .unwrap_or(Err(RuntimeError::Timeout(
                    "first route set write timed out",
                )))
        };
        self.record_send(d, written)
    }

    /// Sends the current set to every session whose debounce and interval have elapsed, all at
    /// once, and returns when those writes end. A session with a send still in flight is
    /// skipped and gets the newest set once that send ends.
    pub async fn flush(&self, now_ms: u64) {
        let mut sends: FuturesUnordered<_> = self
            .take_due(now_ms)
            .into_iter()
            .map(|d| self.deliver(d))
            .collect();
        while sends.next().await.is_some() {}
    }

    /// Takes the sessions that are due and marks them busy.
    fn take_due(&self, now_ms: u64) -> Vec<Delivery> {
        let mut st = lock(&self.state);
        st.sessions.retain(|s| s.sink.strong_count() > 0);
        let Ok(Some((seq, payload))) = st.payload() else {
            return Vec::new();
        };
        st.sessions
            .iter_mut()
            .filter(|s| s.last_seq < seq && s.due_at().is_some_and(|t| now_ms >= t))
            .filter_map(|slot| {
                let sink = slot.sink.upgrade()?;
                slot.last_seq = seq;
                slot.pending_since_ms = None;
                slot.last_sent_ms = Some(now_ms);
                Some(Delivery {
                    id: slot.id,
                    sink,
                    peer_id: slot.peer_id.clone(),
                    seq,
                    payload: Arc::clone(&payload),
                    _busy: InFlight::new(&slot.busy, &self.wake),
                })
            })
            .collect()
    }

    /// Writes one delivery, checking that the peer is `Active` right before sealing.
    async fn deliver(&self, d: Delivery) {
        let authority = || is_active(&self.store, &d.peer_id);
        if let Some(res) = send_route_set(&d, &authority).await {
            // A failed send is recorded and drops the session.
            let _ = self.record_send(d, res);
        }
    }

    /// [`Self::deliver`] for the timer task, which must not keep the announcer alive across a
    /// write.
    async fn deliver_detached(weak: Weak<Self>, store: RosterAccess, d: Delivery) {
        let authority = || is_active(&store, &d.peer_id);
        if let Some(res) = send_route_set(&d, &authority).await
            && let Some(this) = weak.upgrade()
        {
            let _ = this.record_send(d, res);
        }
    }

    fn record_inactive(&self, d: Delivery) {
        lock(&self.state).event(AnnounceEvent::PeerInactive {
            peer_id: d.peer_id,
            seq: d.seq,
        });
    }

    fn record_send(
        &self,
        d: Delivery,
        res: Result<bool, RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let mut failed = None;
        let event = match res {
            Ok(false) => {
                self.record_inactive(d);
                return Ok(());
            }
            // The session found it right before the seal and has ended. An accept that waits for
            // this write still returns the session, whose first poll or send says why.
            Err(RuntimeError::Core(
                CoreError::PeerRevoked(_) | CoreError::PeerPending(_) | CoreError::PeerNotFound(_),
            )) => {
                lock(&self.state).sessions.retain(|s| s.id != d.id);
                self.record_inactive(d);
                return Ok(());
            }
            Ok(true) => AnnounceEvent::Sent {
                peer_id: d.peer_id,
                seq: d.seq,
            },
            Err(RuntimeError::Core(err)) if unsendable_reason(&err).is_some() => {
                let reason = unsendable_reason(&err).unwrap_or_default();
                tracing::warn!(peer = %d.peer_id, seq = d.seq, reason, "route_set_unsendable");
                AnnounceEvent::Unsendable {
                    peer_id: d.peer_id,
                    seq: d.seq,
                    reason,
                }
            }
            Err(err) => {
                tracing::debug!(peer = %d.peer_id, seq = d.seq, %err, "route set send failed");
                lock(&self.state).sessions.retain(|s| s.id != d.id);
                failed = Some(err);
                AnnounceEvent::SendFailed {
                    peer_id: d.peer_id,
                    seq: d.seq,
                }
            }
        };
        lock(&self.state).event(event);
        failed.map_or(Ok(()), Err)
    }

    /// The earliest time a scheduled send or a pending empty snapshot becomes due.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let st = lock(&self.state);
        let current = st.current.as_ref().map(LocalRouteState::seq);
        let sends = st
            .sessions
            .iter()
            .filter(|s| current.is_some_and(|seq| s.last_seq < seq))
            .filter_map(SessionSlot::due_at);
        let empty = st
            .empty_since_ms
            .map(|t| t.saturating_add(EMPTY_SNAPSHOT_DEBOUNCE_MS));
        sends.chain(empty).min()
    }

    fn empty_deadline_ms(&self) -> Option<u64> {
        lock(&self.state)
            .empty_since_ms
            .map(|t| t.saturating_add(EMPTY_SNAPSHOT_DEBOUNCE_MS))
    }

    /// Runs the announcer's timers on the current Tokio runtime: scheduled sends, the empty
    /// snapshot debounce and, with `refresh_every`, periodic [`Self::refresh`] with `None`.
    /// The task ends once the announcer is dropped. One timer task runs at a time: while it is
    /// alive (not finished or aborted), another call returns an already finished handle.
    pub fn spawn(self: &Arc<Self>, refresh_every: Option<Duration>) -> JoinHandle<()> {
        if self.timer_running.swap(true, Ordering::AcqRel) {
            tracing::debug!("route announcer timer already running");
            return tokio::spawn(async {});
        }
        let guard = TimerGuard(Arc::clone(&self.timer_running));
        let weak = Arc::downgrade(self);
        let wake = Arc::clone(&self.wake);
        let every_ms = refresh_every.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        tokio::spawn(async move {
            let _guard = guard;
            let mut next_refresh: Option<u64> = None;
            // Sends run beside the timer, at most one per session, and end with this task.
            let mut sends = FuturesUnordered::new();
            loop {
                // Registered before the state is read: `notify_waiters` from a publish or from
                // the announcer's drop after this point wakes it.
                let notified = wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let Some(this) = weak.upgrade() else {
                    return;
                };
                let now = unix_ms();
                let periodic_every = this.uses_periodic_refresh().then_some(every_ms).flatten();
                match periodic_every {
                    Some(e) => {
                        next_refresh.get_or_insert_with(|| now.saturating_add(e));
                    }
                    None => next_refresh = None,
                }
                let empty_due = this.empty_deadline_ms().is_some_and(|t| now >= t);
                if empty_due || next_refresh.is_some_and(|t| now >= t) {
                    if let Err(err) = this.refresh(now, None) {
                        tracing::warn!(%err, "route refresh failed");
                    }
                    next_refresh = periodic_every.map(|e| now.saturating_add(e));
                }
                sends.extend(
                    this.take_due(now)
                        .into_iter()
                        .map(|d| Self::deliver_detached(Weak::clone(&weak), this.store.clone(), d)),
                );
                let deadline = this
                    .next_deadline_ms()
                    .into_iter()
                    .chain(next_refresh)
                    .min();
                drop(this);
                let timer = async {
                    match deadline {
                        Some(t) => {
                            let wait = Duration::from_millis(t.saturating_sub(unix_ms()));
                            tokio::time::sleep(wait).await;
                        }
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    () = timer => {}
                    () = &mut notified => {}
                    Some(()) = sends.next() => {}
                }
            }
        })
    }
}

/// The core `NotReady` message of a session whose client did not send `route_seq`.
const NOT_NEGOTIATED: &str = "peer did not negotiate route sets";

/// Send errors that leave the session open. `NotReady` counts only when it means "not
/// negotiated"; a closed or not yet established session reports `NotReady` too and is evicted.
fn unsendable_reason(err: &CoreError) -> Option<&'static str> {
    match err {
        CoreError::FrameTooLarge { .. } => Some("bucket_too_small"),
        CoreError::UnknownInnerFrameType(_) => Some("padding_disabled"),
        CoreError::NotReady(msg) if *msg == NOT_NEGOTIATED => Some("not_negotiated"),
        _ => None,
    }
}

/// Client rate limit: at most one route set processed per [`CLIENT_ROUTE_SET_INTERVAL_MS`].
/// Keep one per session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteSetLimiter {
    last_processed_ms: Option<u64>,
}

impl RouteSetLimiter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_processed_ms: None,
        }
    }

    fn admit(&mut self, now_ms: u64) -> bool {
        let open = self
            .last_processed_ms
            .is_none_or(|t| now_ms >= t.saturating_add(CLIENT_ROUTE_SET_INTERVAL_MS));
        if open {
            self.last_processed_ms = Some(now_ms);
        }
        open
    }
}

/// Why a route set was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestIgnored {
    /// Dropped by the client rate limit before signature verification.
    RateLimited,
    /// Rejected by `Roster::apply_route_announcement`.
    Rejected(RouteSetIgnored),
}

impl IngestIgnored {
    /// Snake-case reason recorded as `route_set_ignored{reason}`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::Rejected(r) => r.as_str(),
        }
    }
}

/// What [`ingest_route_sets`] did with one route set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    Applied {
        seq: u64,
        added: Vec<String>,
        removed: Vec<String>,
    },
    Ignored {
        seq: u64,
        reason: IngestIgnored,
    },
}

impl IngestOutcome {
    fn last(&self) -> LastRouteSet {
        match self {
            Self::Applied { seq, .. } => LastRouteSet {
                outcome: "applied",
                seq: *seq,
            },
            Self::Ignored { seq, reason } => LastRouteSet {
                outcome: reason.as_str(),
                seq: *seq,
            },
        }
    }
}

/// Client ingest of the route sets an initiator session decoded (`take_route_sets()`).
///
/// Everything is dropped, unrecorded, unless `policy` is `AllSigned`. Otherwise at most one set
/// per [`CLIENT_ROUTE_SET_INTERVAL_MS`] is processed (the newest in `sets`; the rest are
/// `rate_limited` before verification), through `Roster::apply_route_announcement` under the
/// store lock. Each outcome is logged and recorded as the peer's last route set. Semantic
/// rejections never fail the call or the session.
pub fn ingest_route_sets(
    store: &RosterAccess,
    peer_id: &str,
    sets: Vec<RouteSet>,
    policy: RoutePolicy,
    limiter: &mut RouteSetLimiter,
    now_ms: u64,
) -> Result<Vec<IngestOutcome>, RuntimeError> {
    if policy != RoutePolicy::AllSigned || sets.is_empty() {
        return Ok(Vec::new());
    }
    let before = *limiter;
    let admitted = limiter.admit(now_ms);
    let last = sets.len() - 1;
    let mut outcomes = Vec::with_capacity(sets.len());
    for (i, set) in sets.into_iter().enumerate() {
        let seq = set.seq;
        let outcome = if admitted && i == last {
            // Ignored outcomes change nothing, so only an applied set is written. A failed
            // transaction did not process the set and gives the rate-limit window back.
            let applied = store.update_if_changed(|roster| {
                let out = roster.apply_route_announcement(peer_id, &set, now_ms / 1000)?;
                let changed = matches!(out, RouteSetOutcome::Applied { .. });
                Ok((out, changed))
            });
            let applied = match applied {
                Ok(out) => out,
                Err(err) => {
                    *limiter = before;
                    return Err(err);
                }
            };
            match applied {
                RouteSetOutcome::Applied { added, removed } => IngestOutcome::Applied {
                    seq,
                    added,
                    removed,
                },
                RouteSetOutcome::Ignored(r) => IngestOutcome::Ignored {
                    seq,
                    reason: IngestIgnored::Rejected(r),
                },
            }
        } else {
            IngestOutcome::Ignored {
                seq,
                reason: IngestIgnored::RateLimited,
            }
        };
        match &outcome {
            IngestOutcome::Applied { .. } => {
                tracing::info!(peer = peer_id, seq, "route_set_applied")
            }
            IngestOutcome::Ignored { reason, .. } => {
                tracing::info!(
                    peer = peer_id,
                    seq,
                    reason = reason.as_str(),
                    "route_set_ignored"
                );
            }
        }
        store.record_route_set(peer_id, outcome.last());
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_monitor_and_snapshot_disable_periodic_refresh() {
        let id = EndpointIdentity::generate().expect("id");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(StateStore::open_sealed(dir.path(), &id).expect("open"));
        let access = RosterAccess::from_store(store).expect("access");

        let snap_ann = RouteAnnouncer::new(
            id.clone(),
            access.clone(),
            AdvertiseInputs::default(),
            AddressSource::Snapshot,
        );
        assert!(!snap_ann.uses_periodic_refresh());

        let native_ann = RouteAnnouncer::new(
            id,
            access,
            AdvertiseInputs::default(),
            AddressSource::Native,
        );
        assert!(native_ann.uses_periodic_refresh());
        native_ann.set_external_monitor(true);
        assert!(!native_ann.uses_periodic_refresh());
        native_ann.set_external_monitor(false);
        assert!(native_ann.uses_periodic_refresh());
    }

    #[test]
    fn publish_reuses_roster_stamp_cache_without_redecrypting() {
        let id = EndpointIdentity::generate().expect("id");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(StateStore::open_sealed(dir.path(), &id).expect("open"));
        let access = RosterAccess::from_store(store).expect("access");
        let ann = RouteAnnouncer::new(
            id,
            access.clone(),
            AdvertiseInputs::default(),
            AddressSource::Snapshot,
        );
        let s1 = ann.publish(1_000_000).expect("first publish");
        let s2 = ann.publish(1_001_000).expect("second publish");
        assert_eq!(s1.seq(), s2.seq());
        assert_eq!(s1.digest(), s2.digest());
        assert!(
            access
                .cached_local_routes_if_fresh()
                .expect("fresh check")
                .is_some()
        );
    }

    /// Other tests of the process bump the same counter, so one that must not change is not
    /// tested.
    #[test]
    fn every_replaced_roster_wakes_the_watchers() {
        let id = EndpointIdentity::generate().expect("id");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(StateStore::open_sealed(dir.path(), &id).expect("open"));
        for access in [
            RosterAccess::from_store(store).expect("access"),
            RosterAccess::memory(Roster::new()),
        ] {
            let mut changes = roster_changes();
            access.update(|_| Ok(())).expect("update");
            assert!(changes.has_changed().expect("a sender"));
            changes.mark_unchanged();
            access
                .update_if_changed(|_| Ok(((), true)))
                .expect("update");
            assert!(changes.has_changed().expect("a sender"));
        }
    }

    #[test]
    fn forget_host_clears_only_forgotten_route_status() {
        use tendril_core::crypto::{SigningKeypair, StaticKeypair};

        fn seed_hosts(roster: &mut Roster) {
            for (id, seed) in [("host-a", 0x71u8), ("host-b", 0x73u8)] {
                let s = *StaticKeypair::from_scalar([seed; 32]).public_bytes();
                let k = SigningKeypair::from_seed([seed + 1; 32]);
                roster
                    .insert_pinned_host(
                        id.into(),
                        id.into(),
                        s,
                        Some(k.public_key().clone()),
                        0,
                        Vec::new(),
                    )
                    .expect("insert");
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(StateStore::open_or_create(dir.path()).expect("open"));
        store
            .update_roster(|roster| {
                seed_hosts(roster);
                Ok(())
            })
            .expect("seed store");
        let primary = RosterAccess::from_store(Arc::clone(&store)).expect("primary");
        let secondary = RosterAccess::from_store(store).expect("secondary");
        let status = LastRouteSet {
            outcome: "applied",
            seq: 3,
        };
        primary.record_route_set("host-a", status);
        primary.record_route_set("host-b", status);
        secondary.record_route_set("host-a", status);
        secondary.record_route_set("host-b", status);
        primary
            .forget_host_with_secondary("host-a", false, Some(&secondary))
            .expect("store forget");
        assert_eq!(primary.last_route_set("host-a"), None);
        assert_eq!(primary.last_route_set("host-b"), Some(status));
        assert_eq!(secondary.last_route_set("host-a"), None);
        assert_eq!(secondary.last_route_set("host-b"), Some(status));

        let mut mem_roster = Roster::new();
        seed_hosts(&mut mem_roster);
        let mem_primary = RosterAccess::memory(mem_roster.clone());
        let mem_secondary = RosterAccess::memory(mem_roster);
        mem_primary.record_route_set("host-a", status);
        mem_primary.record_route_set("host-b", status);
        mem_secondary.record_route_set("host-a", status);
        mem_secondary.record_route_set("host-b", status);
        mem_primary
            .forget_host_with_secondary("host-a", false, Some(&mem_secondary))
            .expect("memory forget");
        assert_eq!(mem_primary.last_route_set("host-a"), None);
        assert_eq!(mem_primary.last_route_set("host-b"), Some(status));
        assert_eq!(mem_secondary.last_route_set("host-a"), None);
        assert_eq!(mem_secondary.last_route_set("host-b"), Some(status));
    }

    #[tokio::test]
    async fn spawn_wakes_immediately_when_external_monitor_disables() {
        let id = EndpointIdentity::generate().expect("id");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(StateStore::open_sealed(dir.path(), &id).expect("open"));
        let access = RosterAccess::from_store(store).expect("access");
        let ann = Arc::new(RouteAnnouncer::new(
            id,
            access,
            AdvertiseInputs::default(),
            AddressSource::Native,
        ));
        ann.set_external_monitor(true);
        let task = Arc::clone(&ann).spawn(Some(Duration::from_millis(25)));
        tokio::task::yield_now().await;
        assert!(!ann.uses_periodic_refresh());
        ann.set_external_monitor(false);
        assert!(ann.uses_periodic_refresh());
        tokio::time::sleep(Duration::from_millis(80)).await;
        task.abort();
        let _ = task.await;
    }
}
