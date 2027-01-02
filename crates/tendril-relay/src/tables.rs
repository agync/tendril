//! 64-way cache-padded sharded relay state tables with bucketed expiry reaping.
//!
//! Strict lock ordering whenever more than one shard lock is held simultaneously:
//! `MailboxShard -> PendingShard -> MeetingIssuerShard`.
//! Two shards of the same category are never locked simultaneously, and no lock guard
//! is ever held across an `.await` point.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tendril_core::meeting::{MEETING_ISSUER_WINDOW_SECS, MEETING_STREAM_MAX_SECS};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::protocol::MAX_STANDBY_PER_MAILBOX;
use crate::rate_limit::CachePadded;
use crate::server::{AcceptorTransfer, MailboxStreamGuard, RelayConfig, RelayState};

const SHARD_COUNT: usize = 64;
const LINEAR_REAP_MAX_SPAN: u64 = 64;

#[derive(Clone)]
pub(crate) struct IncomingV1Notification {
    pub(crate) conn_id: String,
    pub(crate) init_frame: Option<String>,
}

#[derive(Clone)]
pub(crate) struct IncomingV2Notification {
    pub(crate) mailbox_id: String,
    pub(crate) epoch: u64,
    pub(crate) conn_id: String,
    pub(crate) dial_nonce: String,
    pub(crate) dial_token: String,
    pub(crate) init_frame: Option<String>,
}

/// Delegated state on a mailbox entry (`spec/relay-v1.md` Section 2.5.1).
#[derive(Clone, Copy)]
pub(crate) struct MeetingEntry {
    pub(crate) issuer: [u8; 32],
    /// Set when an `accept` claimed the registration's one stream.
    pub(crate) stream_used: bool,
}

#[derive(Clone)]
pub(crate) struct MailboxEntry {
    pub(crate) reg_id: u64,
    pub(crate) fast_open: bool,
    pub(crate) incoming_tx: mpsc::Sender<IncomingV1Notification>,
    pub(crate) ended: Arc<Notify>,
    pub(crate) displaced: Arc<AtomicBool>,
    pub(crate) deadline_unix: Option<u64>,
    pub(crate) meeting: Option<MeetingEntry>,
}

#[derive(Clone)]
pub(crate) struct MailboxV2Entry {
    pub(crate) reg_id: u64,
    pub(crate) epoch: u64,
    pub(crate) fast_open: bool,
    pub(crate) incoming_tx: mpsc::Sender<IncomingV2Notification>,
    pub(crate) ended: Arc<Notify>,
    pub(crate) displaced: Arc<AtomicBool>,
    pub(crate) deadline_unix: Option<u64>,
}

pub(crate) struct PendingDial {
    pub(crate) dial_id: u64,
    pub(crate) reg_id: u64,
    pub(crate) target_pub: [u8; 32],
    pub(crate) match_tx: oneshot::Sender<AcceptorTransfer>,
}

pub(crate) struct PendingV2Dial {
    pub(crate) dial_id: u64,
    pub(crate) reg_id: u64,
    pub(crate) target_mailbox: [u8; 32],
    pub(crate) epoch: u64,
    pub(crate) match_tx: oneshot::Sender<AcceptorTransfer>,
}

pub(crate) struct StandbyDispatch<N> {
    pub(crate) notification: N,
    pub(crate) stream_guard: MailboxStreamGuard,
    pub(crate) transfer_tx: oneshot::Sender<AcceptorTransfer>,
}

pub(crate) struct StandbySlot<N> {
    pub(crate) id: u64,
    pub(crate) reg_id: u64,
    pub(crate) deadline_unix: Option<u64>,
    pub(crate) dispatch_tx: oneshot::Sender<StandbyDispatch<N>>,
}

impl<N> StandbySlot<N> {
    pub(crate) fn usable(&self, reg_id: u64, now_unix: u64) -> bool {
        self.reg_id == reg_id
            && !self.dispatch_tx.is_closed()
            && !deadline_passed(self.deadline_unix, now_unix)
    }
}

pub(crate) fn deadline_passed(deadline_unix: Option<u64>, now_unix: u64) -> bool {
    deadline_unix.is_some_and(|deadline| now_unix >= deadline)
}

/// One delegated registration as the issuer quota sees it.
pub(crate) struct MeetingReg {
    pub(crate) issuer: [u8; 32],
    pub(crate) deadline_unix: u64,
    pub(crate) control_open: bool,
    pub(crate) stream_running: bool,
}

/// The issuer that holds a mailbox key until `deadline_unix`, registered or not.
#[derive(Clone, Copy)]
pub(crate) struct MeetingBinding {
    pub(crate) issuer: [u8; 32],
    pub(crate) deadline_unix: u64,
}

pub(crate) struct RegisterV1Request {
    pub(crate) mailbox_pub: [u8; 32],
    pub(crate) fast_open: bool,
    pub(crate) deadline: Option<u64>,
    pub(crate) delegated: Option<([u8; 32], u64)>,
    pub(crate) incoming_tx: mpsc::Sender<IncomingV1Notification>,
    pub(crate) ended: Arc<Notify>,
    pub(crate) displaced: Arc<AtomicBool>,
}

pub(crate) struct RegisterV2Request {
    pub(crate) mailbox_id: [u8; 32],
    pub(crate) epoch: u64,
    pub(crate) fast_open: bool,
    pub(crate) deadline: Option<u64>,
    pub(crate) incoming_tx: mpsc::Sender<IncomingV2Notification>,
    pub(crate) ended: Arc<Notify>,
    pub(crate) displaced: Arc<AtomicBool>,
}

pub(crate) enum DialV1Step {
    TryStandby(
        StandbySlot<IncomingV1Notification>,
        MailboxStreamGuard,
        oneshot::Receiver<AcceptorTransfer>,
        oneshot::Sender<AcceptorTransfer>,
        bool,
    ),
    Fallback(mpsc::Sender<IncomingV1Notification>, u64, bool),
    Err(&'static str),
}

pub(crate) enum DialV2Step {
    TryStandby(
        StandbySlot<IncomingV2Notification>,
        MailboxStreamGuard,
        oneshot::Receiver<AcceptorTransfer>,
        oneshot::Sender<AcceptorTransfer>,
        bool,
    ),
    Fallback(mpsc::Sender<IncomingV2Notification>, u64, bool),
    Err(&'static str),
}

pub(crate) enum V1ClaimResult {
    Claimed {
        target_pub: [u8; 32],
        match_tx: oneshot::Sender<AcceptorTransfer>,
        /// `(issuer, reg_id, registration_deadline_unix, claimed_unix)` when delegated.
        meeting: Option<([u8; 32], u64, u64, u64)>,
    },
    NotFound,
    WrongOwner,
    RateLimited,
}

pub(crate) enum V2ClaimResult {
    Claimed {
        target_mailbox: [u8; 32],
        match_tx: oneshot::Sender<AcceptorTransfer>,
    },
    NotFound,
    WrongOwner,
    RateLimited,
}

type PendingConnMap = HashMap<[u8; 32], Vec<(u64, u64, [u8; 16])>>;

#[derive(Default)]
struct MailboxShard {
    mailboxes: HashMap<[u8; 32], MailboxEntry>,
    standby: HashMap<[u8; 32], VecDeque<StandbySlot<IncomingV1Notification>>>,
    pending_counts: HashMap<[u8; 32], usize>,
    pending_conns: PendingConnMap,
    active_per_mailbox: HashMap<[u8; 32], usize>,
    bindings: HashMap<[u8; 32], MeetingBinding>,

    v2_mailboxes: HashMap<[u8; 32], MailboxV2Entry>,
    v2_standby: HashMap<[u8; 32], VecDeque<StandbySlot<IncomingV2Notification>>>,
    v2_pending_counts: HashMap<[u8; 32], usize>,
    v2_pending_conns: PendingConnMap,
    v2_active_per_mailbox: HashMap<[u8; 32], usize>,

    /// Per-second expiry buckets: `deadline_unix -> {(is_v2, mailbox_key) => reg_id}`.
    expiry_buckets: HashMap<u64, HashMap<(bool, [u8; 32]), u64>>,
    /// Per-second expiry buckets for delegated `MeetingBinding` tombstones.
    binding_expiry_buckets: HashMap<u64, HashSet<[u8; 32]>>,
    last_reaped_unix: u64,
}

impl MailboxShard {
    fn insert_binding_expiry(&mut self, deadline_unix: u64, key: [u8; 32]) {
        self.binding_expiry_buckets
            .entry(deadline_unix)
            .or_default()
            .insert(key);
    }

    fn insert_expiry(
        &mut self,
        deadline_unix: Option<u64>,
        is_v2: bool,
        key: [u8; 32],
        reg_id: u64,
    ) {
        if let Some(dl) = deadline_unix {
            self.expiry_buckets
                .entry(dl)
                .or_default()
                .insert((is_v2, key), reg_id);
        }
    }

    fn remove_expiry(
        &mut self,
        deadline_unix: Option<u64>,
        is_v2: bool,
        key: [u8; 32],
        reg_id: u64,
    ) {
        let Some(dl) = deadline_unix else {
            return;
        };
        if let Some(bucket) = self.expiry_buckets.get_mut(&dl) {
            if bucket.get(&(is_v2, key)).is_some_and(|&id| id == reg_id) {
                bucket.remove(&(is_v2, key));
            }
            if bucket.is_empty() {
                self.expiry_buckets.remove(&dl);
            }
        }
    }
}

#[derive(Default)]
struct PendingShard {
    v1: HashMap<[u8; 16], PendingDial>,
    v2: HashMap<[u8; 16], PendingV2Dial>,
}

#[derive(Default)]
struct MeetingIssuerShard {
    regs: HashMap<u64, MeetingReg>,
    windows: HashMap<[u8; 32], VecDeque<u64>>,
    stream_windows: HashMap<[u8; 32], VecDeque<u64>>,
}

impl MeetingIssuerShard {
    fn prune_window(queue: &mut VecDeque<u64>, now_unix: u64, span: u64) {
        while let Some(&front) = queue.front() {
            if now_unix.saturating_sub(front) >= span {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn push_window_ts(
        map: &mut HashMap<[u8; 32], VecDeque<u64>>,
        issuer: [u8; 32],
        now_unix: u64,
        span: u64,
    ) {
        let queue = map.entry(issuer).or_default();
        if queue.back().is_some_and(|&last| last > now_unix) {
            queue.retain(|&at| now_unix.saturating_sub(at) < span);
        } else {
            Self::prune_window(queue, now_unix, span);
        }
        queue.push_back(now_unix);
    }

    fn prune_issuer(&mut self, issuer: &[u8; 32], now_unix: u64) {
        self.regs.retain(|_, reg| reg.deadline_unix > now_unix);
        if let Some(q) = self.windows.get_mut(issuer) {
            Self::prune_window(q, now_unix, MEETING_ISSUER_WINDOW_SECS);
            if q.is_empty() {
                self.windows.remove(issuer);
            }
        }
        if let Some(q) = self.stream_windows.get_mut(issuer) {
            Self::prune_window(
                q,
                now_unix,
                MEETING_ISSUER_WINDOW_SECS + MEETING_STREAM_MAX_SECS,
            );
            if q.is_empty() {
                self.stream_windows.remove(issuer);
            }
        }
    }

    fn meeting_live(&self, issuer: &[u8; 32], now_unix: u64, exclude: Option<u64>) -> usize {
        self.regs
            .iter()
            .filter(|(reg_id, reg)| {
                Some(**reg_id) != exclude
                    && reg.issuer == *issuer
                    && now_unix < reg.deadline_unix
                    && (reg.control_open || reg.stream_running)
            })
            .count()
    }

    fn stream_window_full(&self, issuer: &[u8; 32], admits: usize) -> bool {
        self.stream_windows
            .get(issuer)
            .is_some_and(|claimed| claimed.len() >= admits)
    }

    fn control_closed(&mut self, reg_id: u64) {
        if let Some(reg) = self.regs.get_mut(&reg_id) {
            reg.control_open = false;
            if !reg.stream_running {
                self.regs.remove(&reg_id);
            }
        }
    }

    fn stream_ended(&mut self, reg_id: u64) {
        if let Some(reg) = self.regs.get_mut(&reg_id) {
            reg.stream_running = false;
            if !reg.control_open {
                self.regs.remove(&reg_id);
            }
        }
    }
}

struct PendingCleanup {
    is_v2: bool,
    dial_id: u64,
    conn_id: [u8; 16],
}

pub(crate) struct ShardedRelayTables {
    hasher: RandomState,
    mailbox_shards: Vec<CachePadded<Mutex<MailboxShard>>>,
    pending_shards: Vec<CachePadded<Mutex<PendingShard>>>,
    issuer_shards: Vec<CachePadded<Mutex<MeetingIssuerShard>>>,
    total_mailboxes: AtomicUsize,
    next_id: AtomicU64,
}

impl ShardedRelayTables {
    pub(crate) fn new() -> Self {
        let mailbox_shards = (0..SHARD_COUNT)
            .map(|_| CachePadded(Mutex::new(MailboxShard::default())))
            .collect();
        let pending_shards = (0..SHARD_COUNT)
            .map(|_| CachePadded(Mutex::new(PendingShard::default())))
            .collect();
        let issuer_shards = (0..SHARD_COUNT)
            .map(|_| CachePadded(Mutex::new(MeetingIssuerShard::default())))
            .collect();
        Self {
            hasher: RandomState::new(),
            mailbox_shards,
            pending_shards,
            issuer_shards,
            total_mailboxes: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
        }
    }

    fn mailbox_shard_idx(&self, key: &[u8; 32]) -> usize {
        (self.hasher.hash_one(key) as usize) % SHARD_COUNT
    }

    fn pending_shard_idx(&self, conn_id: &[u8; 16]) -> usize {
        (self.hasher.hash_one(conn_id) as usize) % SHARD_COUNT
    }

    fn issuer_shard_idx(&self, issuer: &[u8; 32]) -> usize {
        (self.hasher.hash_one(issuer) as usize) % SHARD_COUNT
    }

    pub(crate) fn alloc_id(&self) -> u64 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn try_reserve_mailbox_slot(&self, max_mailboxes: usize) -> bool {
        let cap = max_mailboxes.max(1);
        loop {
            let cur = self.total_mailboxes.load(Ordering::Acquire);
            if cur >= cap {
                return false;
            }
            if self
                .total_mailboxes
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    fn release_mailbox_slot(&self) {
        self.total_mailboxes.fetch_sub(1, Ordering::AcqRel);
    }

    fn cancel_pending_list(&self, list: Vec<PendingCleanup>) {
        for item in list {
            let idx = self.pending_shard_idx(&item.conn_id);
            let mut pshard = self.pending_shards[idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if item.is_v2 {
                if pshard
                    .v2
                    .get(&item.conn_id)
                    .is_some_and(|d| d.dial_id == item.dial_id)
                {
                    pshard.v2.remove(&item.conn_id);
                }
            } else if pshard
                .v1
                .get(&item.conn_id)
                .is_some_and(|d| d.dial_id == item.dial_id)
            {
                pshard.v1.remove(&item.conn_id);
            }
        }
    }

    fn end_v1_in_shard(
        &self,
        shard: &mut MailboxShard,
        key: &[u8; 32],
        reg_id: u64,
        cleanups: &mut Vec<PendingCleanup>,
    ) -> Option<([u8; 32], u64)> {
        let mut meeting_closed = None;
        if shard
            .mailboxes
            .get(key)
            .is_some_and(|entry| entry.reg_id == reg_id)
        {
            if let Some(removed) = shard.mailboxes.remove(key) {
                self.release_mailbox_slot();
                shard.remove_expiry(removed.deadline_unix, false, *key, reg_id);
                if let Some(meeting) = removed.meeting {
                    meeting_closed = Some((meeting.issuer, reg_id));
                }
            }
            shard.standby.remove(key);
        }
        extract_pending_conns(
            &mut shard.pending_conns,
            &mut shard.pending_counts,
            key,
            reg_id,
            false,
            cleanups,
        );
        meeting_closed
    }

    fn end_v2_in_shard(
        &self,
        shard: &mut MailboxShard,
        key: &[u8; 32],
        reg_id: u64,
        cleanups: &mut Vec<PendingCleanup>,
    ) {
        if shard
            .v2_mailboxes
            .get(key)
            .is_some_and(|entry| entry.reg_id == reg_id)
            && let Some(removed) = shard.v2_mailboxes.remove(key)
        {
            self.release_mailbox_slot();
            shard.remove_expiry(removed.deadline_unix, true, *key, reg_id);
            shard.v2_standby.remove(key);
        }
        extract_pending_conns(
            &mut shard.v2_pending_conns,
            &mut shard.v2_pending_counts,
            key,
            reg_id,
            true,
            cleanups,
        );
    }

    fn reap_shard_buckets(
        &self,
        shard: &mut MailboxShard,
        now_unix: u64,
        cleanups: &mut Vec<PendingCleanup>,
        meeting_closed: &mut Vec<([u8; 32], u64)>,
    ) {
        if shard.expiry_buckets.is_empty() && shard.binding_expiry_buckets.is_empty() {
            shard.last_reaped_unix = now_unix;
            return;
        }
        let due_keys: Vec<u64> = if shard.last_reaped_unix == 0
            || now_unix < shard.last_reaped_unix
            || now_unix.saturating_sub(shard.last_reaped_unix) > LINEAR_REAP_MAX_SPAN
        {
            shard
                .expiry_buckets
                .keys()
                .copied()
                .filter(|&ts| ts <= now_unix)
                .collect()
        } else {
            (shard.last_reaped_unix..=now_unix)
                .filter(|ts| shard.expiry_buckets.contains_key(ts))
                .collect()
        };
        let due_binding_keys: Vec<u64> = if shard.last_reaped_unix == 0
            || now_unix < shard.last_reaped_unix
            || now_unix.saturating_sub(shard.last_reaped_unix) > LINEAR_REAP_MAX_SPAN
        {
            shard
                .binding_expiry_buckets
                .keys()
                .copied()
                .filter(|&ts| ts <= now_unix)
                .collect()
        } else {
            (shard.last_reaped_unix..=now_unix)
                .filter(|ts| shard.binding_expiry_buckets.contains_key(ts))
                .collect()
        };
        shard.last_reaped_unix = now_unix;

        for ts in due_keys {
            let Some(entries) = shard.expiry_buckets.remove(&ts) else {
                continue;
            };
            for ((is_v2, key), reg_id) in entries {
                if is_v2 {
                    if let Some(entry) = shard.v2_mailboxes.get(&key).filter(|e| {
                        e.reg_id == reg_id && deadline_passed(e.deadline_unix, now_unix)
                    }) {
                        entry.ended.notify_one();
                        self.end_v2_in_shard(shard, &key, reg_id, cleanups);
                    }
                } else if let Some(entry) = shard
                    .mailboxes
                    .get(&key)
                    .filter(|e| e.reg_id == reg_id && deadline_passed(e.deadline_unix, now_unix))
                {
                    entry.ended.notify_one();
                    if let Some(mc) = self.end_v1_in_shard(shard, &key, reg_id, cleanups) {
                        meeting_closed.push(mc);
                    }
                }
            }
        }
        for ts in due_binding_keys {
            let Some(keys) = shard.binding_expiry_buckets.remove(&ts) else {
                continue;
            };
            for key in keys {
                if shard
                    .bindings
                    .get(&key)
                    .is_some_and(|b| b.deadline_unix <= now_unix)
                {
                    shard.bindings.remove(&key);
                }
            }
        }
    }

    /// Reaps expired registrations across all 64 mailbox shards one shard at a time using
    /// per-shard expiry buckets (`O(expired)` instead of `O(M)` full-table scans).
    pub(crate) fn purge_expired(&self, now_unix: u64) {
        let mut cleanups = Vec::new();
        let mut meeting_closed = Vec::new();
        for shard_cell in &self.mailbox_shards {
            let mut shard = shard_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.reap_shard_buckets(&mut shard, now_unix, &mut cleanups, &mut meeting_closed);
        }
        self.cancel_pending_list(cleanups);
        for (issuer, reg_id) in meeting_closed {
            self.meeting_control_closed(&issuer, reg_id);
        }
    }

    pub(crate) fn register_v1_mailbox(
        &self,
        config: &RelayConfig,
        now: u64,
        req: RegisterV1Request,
    ) -> Result<u64, &'static str> {
        let RegisterV1Request {
            mailbox_pub,
            fast_open,
            deadline,
            delegated,
            incoming_tx,
            ended,
            displaced,
        } = req;
        let m_idx = self.mailbox_shard_idx(&mailbox_pub);
        let mut purged_all = false;
        let mut req_parts = Some((incoming_tx, ended, displaced));

        loop {
            let mut expired_cleanup = Vec::new();
            let mut expired_meetings = Vec::new();
            let mut prev_cleanup = Vec::new();
            let mut need_global_purge = false;

            let outcome: Option<Result<u64, &'static str>> = {
                let mut mshard = self.mailbox_shards[m_idx]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);

                self.reap_shard_buckets(
                    &mut mshard,
                    now,
                    &mut expired_cleanup,
                    &mut expired_meetings,
                );

                // Drop expired binding on this key immediately.
                if mshard
                    .bindings
                    .get(&mailbox_pub)
                    .is_some_and(|b| b.deadline_unix <= now)
                {
                    mshard.bindings.remove(&mailbox_pub);
                }

                // If an existing registration on this key has expired, tear it down first so
                // any old issuer shard cleanup runs cleanly without holding two issuer locks.
                if let Some((stale_reg_id, stale_ended)) = mshard
                    .mailboxes
                    .get(&mailbox_pub)
                    .filter(|entry| deadline_passed(entry.deadline_unix, now))
                    .map(|entry| (entry.reg_id, Arc::clone(&entry.ended)))
                {
                    stale_ended.notify_one();
                    if let Some(mc) = self.end_v1_in_shard(
                        &mut mshard,
                        &mailbox_pub,
                        stale_reg_id,
                        &mut expired_cleanup,
                    ) {
                        expired_meetings.push(mc);
                    }
                    None
                } else {
                    let live_entry = mshard
                        .mailboxes
                        .get(&mailbox_pub)
                        .map(|entry| (entry.reg_id, entry.meeting));
                    let bound = mshard.bindings.get(&mailbox_pub).map(|b| b.issuer);
                    let auth_err = match delegated {
                        Some((issuer, _)) => {
                            bound.is_some_and(|holder| holder != issuer)
                                || live_entry.is_some_and(|(_, meeting)| meeting.is_none())
                        }
                        None => bound.is_some(),
                    };
                    if auth_err {
                        Some(Err("unauthorized"))
                    } else {
                        let is_new = live_entry.is_none();
                        let reg_id = self.alloc_id();

                        let mut check_and_commit_meeting =
                            |mshard: &mut MailboxShard| -> Result<(), &'static str> {
                                // First check delegated quota without mutating anything, then check
                                // mailbox capacity (so `rate_limited` beats `capacity_exceeded` per
                                // spec/relay-v1.md Section 2.5.1).
                                if let (Some((issuer, deadline_unix)), Some(meeting_cfg)) =
                                    (delegated, config.meeting.as_ref())
                                {
                                    let i_idx = self.issuer_shard_idx(&issuer);
                                    let mut ishard = self.issuer_shards[i_idx]
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    ishard.prune_issuer(&issuer, now);
                                    let replaced = live_entry
                                        .filter(|(_, held)| {
                                            held.is_some_and(|held| held.issuer == issuer)
                                        })
                                        .map(|(old_reg_id, _)| old_reg_id)
                                        .filter(|old_reg_id| {
                                            !ishard.regs.get(old_reg_id).is_some_and(|reg| {
                                                reg.stream_running && now < reg.deadline_unix
                                            })
                                        });
                                    let admitted =
                                        ishard.windows.get(&issuer).map_or(0, VecDeque::len);
                                    if ishard.meeting_live(&issuer, now, replaced)
                                        >= meeting_cfg.issuer_live_quota
                                        || admitted >= meeting_cfg.issuer_window_admits
                                    {
                                        return Err("rate_limited");
                                    }
                                    if is_new
                                        && !self.try_reserve_mailbox_slot(config.max_mailboxes)
                                    {
                                        return Err("need_purge_or_cap");
                                    }
                                    MeetingIssuerShard::push_window_ts(
                                        &mut ishard.windows,
                                        issuer,
                                        now,
                                        MEETING_ISSUER_WINDOW_SECS,
                                    );
                                    ishard.regs.insert(
                                        reg_id,
                                        MeetingReg {
                                            issuer,
                                            deadline_unix,
                                            control_open: true,
                                            stream_running: false,
                                        },
                                    );
                                    if let Some((old_reg_id, Some(old_meeting))) = live_entry
                                        && old_meeting.issuer == issuer
                                    {
                                        ishard.control_closed(old_reg_id);
                                    }
                                } else if is_new
                                    && !self.try_reserve_mailbox_slot(config.max_mailboxes)
                                {
                                    return Err("need_purge_or_cap");
                                }

                                let (incoming_tx, ended, displaced) =
                                    req_parts.take().expect("single commit");
                                mshard.standby.remove(&mailbox_pub);
                                let previous = mshard.mailboxes.insert(
                                    mailbox_pub,
                                    MailboxEntry {
                                        reg_id,
                                        fast_open,
                                        incoming_tx,
                                        ended,
                                        displaced,
                                        deadline_unix: deadline,
                                        meeting: delegated.map(|(issuer, _)| MeetingEntry {
                                            issuer,
                                            stream_used: false,
                                        }),
                                    },
                                );
                                if let Some((issuer, deadline_unix)) = delegated {
                                    mshard.bindings.insert(
                                        mailbox_pub,
                                        MeetingBinding {
                                            issuer,
                                            deadline_unix,
                                        },
                                    );
                                    mshard.insert_binding_expiry(deadline_unix, mailbox_pub);
                                }
                                if let Some(previous) = previous {
                                    mshard.remove_expiry(
                                        previous.deadline_unix,
                                        false,
                                        mailbox_pub,
                                        previous.reg_id,
                                    );
                                    if !deadline_passed(previous.deadline_unix, now) {
                                        previous.displaced.store(true, Ordering::Release);
                                    }
                                    previous.ended.notify_one();
                                    extract_pending_conns(
                                        &mut mshard.pending_conns,
                                        &mut mshard.pending_counts,
                                        &mailbox_pub,
                                        previous.reg_id,
                                        false,
                                        &mut prev_cleanup,
                                    );
                                }
                                mshard.insert_expiry(deadline, false, mailbox_pub, reg_id);
                                Ok(())
                            };

                        match check_and_commit_meeting(&mut mshard) {
                            Ok(()) => Some(Ok(reg_id)),
                            Err("need_purge_or_cap") => {
                                if !purged_all {
                                    need_global_purge = true;
                                    None
                                } else {
                                    Some(Err("capacity_exceeded"))
                                }
                            }
                            Err(code) => Some(Err(code)),
                        }
                    }
                }
            };

            if !expired_cleanup.is_empty() {
                self.cancel_pending_list(expired_cleanup);
            }
            for (issuer, stale_reg_id) in expired_meetings {
                self.meeting_control_closed(&issuer, stale_reg_id);
            }
            if !prev_cleanup.is_empty() {
                self.cancel_pending_list(prev_cleanup);
            }
            if need_global_purge {
                self.purge_expired(now);
                purged_all = true;
                continue;
            }
            if let Some(res) = outcome {
                return res;
            }
        }
    }

    pub(crate) fn register_v2_mailbox(
        &self,
        config: &RelayConfig,
        now: u64,
        req: RegisterV2Request,
    ) -> Result<u64, &'static str> {
        let RegisterV2Request {
            mailbox_id,
            epoch,
            fast_open,
            deadline,
            incoming_tx,
            ended,
            displaced,
        } = req;
        let m_idx = self.mailbox_shard_idx(&mailbox_id);
        let mut purged_all = false;
        let mut req_parts = Some((incoming_tx, ended, displaced));

        loop {
            let mut reap_cleanup = Vec::new();
            let mut reap_meetings = Vec::new();
            let mut prev_cleanup = Vec::new();
            let mut need_global_purge = false;

            let outcome = {
                let mut mshard = self.mailbox_shards[m_idx]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.reap_shard_buckets(&mut mshard, now, &mut reap_cleanup, &mut reap_meetings);
                let is_new = !mshard.v2_mailboxes.contains_key(&mailbox_id);
                let reserved = if is_new {
                    if !self.try_reserve_mailbox_slot(config.max_mailboxes) {
                        if !purged_all {
                            need_global_purge = true;
                        }
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };

                if need_global_purge {
                    None
                } else if is_new && !reserved {
                    Some(Err("capacity_exceeded"))
                } else {
                    let reg_id = self.alloc_id();
                    let (incoming_tx, ended, displaced) = req_parts.take().expect("single commit");
                    mshard.v2_standby.remove(&mailbox_id);
                    let previous = mshard.v2_mailboxes.insert(
                        mailbox_id,
                        MailboxV2Entry {
                            reg_id,
                            epoch,
                            fast_open,
                            incoming_tx,
                            ended,
                            displaced,
                            deadline_unix: deadline,
                        },
                    );
                    if let Some(previous) = previous {
                        mshard.remove_expiry(
                            previous.deadline_unix,
                            true,
                            mailbox_id,
                            previous.reg_id,
                        );
                        if !deadline_passed(previous.deadline_unix, now) {
                            previous.displaced.store(true, Ordering::Release);
                        }
                        previous.ended.notify_one();
                        let m = &mut *mshard;
                        extract_pending_conns(
                            &mut m.v2_pending_conns,
                            &mut m.v2_pending_counts,
                            &mailbox_id,
                            previous.reg_id,
                            true,
                            &mut prev_cleanup,
                        );
                    }
                    mshard.insert_expiry(deadline, true, mailbox_id, reg_id);
                    Some(Ok(reg_id))
                }
            };

            if !reap_cleanup.is_empty() {
                self.cancel_pending_list(reap_cleanup);
            }
            for (issuer, stale_reg_id) in reap_meetings {
                self.meeting_control_closed(&issuer, stale_reg_id);
            }
            if !prev_cleanup.is_empty() {
                self.cancel_pending_list(prev_cleanup);
            }
            if need_global_purge {
                self.purge_expired(now);
                purged_all = true;
                continue;
            }
            if let Some(res) = outcome {
                return res;
            }
        }
    }

    pub(crate) fn end_v1_registration(
        &self,
        key: &[u8; 32],
        reg_id: u64,
        meeting_issuer: Option<[u8; 32]>,
    ) {
        let m_idx = self.mailbox_shard_idx(key);
        let mut cleanups = Vec::new();
        let closed_from_entry = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.end_v1_in_shard(&mut mshard, key, reg_id, &mut cleanups)
        };
        self.cancel_pending_list(cleanups);
        if let Some(issuer) = meeting_issuer.or_else(|| closed_from_entry.map(|(i, _)| i)) {
            self.meeting_control_closed(&issuer, reg_id);
        }
    }

    pub(crate) fn end_v2_registration(&self, key: &[u8; 32], reg_id: u64) {
        let m_idx = self.mailbox_shard_idx(key);
        let mut cleanups = Vec::new();
        {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.end_v2_in_shard(&mut mshard, key, reg_id, &mut cleanups);
        }
        self.cancel_pending_list(cleanups);
    }

    pub(crate) fn meeting_control_closed(&self, issuer: &[u8; 32], reg_id: u64) {
        let i_idx = self.issuer_shard_idx(issuer);
        let mut ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.control_closed(reg_id);
    }

    pub(crate) fn meeting_stream_ended(&self, issuer: &[u8; 32], reg_id: u64) {
        let i_idx = self.issuer_shard_idx(issuer);
        let mut ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.stream_ended(reg_id);
    }

    pub(crate) fn enqueue_v1_standby(
        &self,
        key: &[u8; 32],
        now: u64,
        deadline: Option<u64>,
        dispatch_tx: oneshot::Sender<StandbyDispatch<IncomingV1Notification>>,
    ) -> Result<u64, &'static str> {
        let m_idx = self.mailbox_shard_idx(key);
        let mut cleanups = Vec::new();
        let mut meeting_closed = None;
        let res = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match mshard.mailboxes.get(key).cloned() {
                Some(entry) if deadline_passed(entry.deadline_unix, now) => {
                    meeting_closed =
                        self.end_v1_in_shard(&mut mshard, key, entry.reg_id, &mut cleanups);
                    Err("offline")
                }
                Some(entry) if entry.meeting.is_some() => Err("unauthorized"),
                Some(entry) => {
                    let reg_id = entry.reg_id;
                    let standby_id = self.alloc_id();
                    let pool = mshard.standby.entry(*key).or_default();
                    pool.retain(|slot| slot.usable(reg_id, now));
                    if pool.len() >= MAX_STANDBY_PER_MAILBOX {
                        Err("rate_limited")
                    } else {
                        pool.push_back(StandbySlot {
                            id: standby_id,
                            reg_id,
                            deadline_unix: deadline,
                            dispatch_tx,
                        });
                        Ok(standby_id)
                    }
                }
                None => Err("offline"),
            }
        };
        self.cancel_pending_list(cleanups);
        if let Some((issuer, reg_id)) = meeting_closed {
            self.meeting_control_closed(&issuer, reg_id);
        }
        res
    }

    pub(crate) fn enqueue_v2_standby(
        &self,
        key: &[u8; 32],
        epoch: u64,
        now: u64,
        deadline: Option<u64>,
        dispatch_tx: oneshot::Sender<StandbyDispatch<IncomingV2Notification>>,
    ) -> Result<u64, &'static str> {
        let m_idx = self.mailbox_shard_idx(key);
        let mut cleanups = Vec::new();
        let res = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match mshard.v2_mailboxes.get(key).cloned() {
                Some(entry) if deadline_passed(entry.deadline_unix, now) => {
                    self.end_v2_in_shard(&mut mshard, key, entry.reg_id, &mut cleanups);
                    Err("offline")
                }
                Some(entry) if entry.epoch != epoch => Err("offline"),
                Some(entry) => {
                    let reg_id = entry.reg_id;
                    let standby_id = self.alloc_id();
                    let pool = mshard.v2_standby.entry(*key).or_default();
                    pool.retain(|slot| slot.usable(reg_id, now));
                    if pool.len() >= MAX_STANDBY_PER_MAILBOX {
                        Err("rate_limited")
                    } else {
                        pool.push_back(StandbySlot {
                            id: standby_id,
                            reg_id,
                            deadline_unix: deadline,
                            dispatch_tx,
                        });
                        Ok(standby_id)
                    }
                }
                None => Err("offline"),
            }
        };
        self.cancel_pending_list(cleanups);
        res
    }

    pub(crate) fn remove_standby_slot(&self, is_v2: bool, key: &[u8; 32], standby_id: u64) {
        let m_idx = self.mailbox_shard_idx(key);
        let mut mshard = self.mailbox_shards[m_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_v2 {
            remove_standby_from_map(&mut mshard.v2_standby, key, standby_id);
        } else {
            remove_standby_from_map(&mut mshard.standby, key, standby_id);
        }
    }

    pub(crate) fn decrement_active_stream(&self, is_v2: bool, key: &[u8; 32]) {
        let m_idx = self.mailbox_shard_idx(key);
        let mut mshard = self.mailbox_shards[m_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = if is_v2 {
            &mut mshard.v2_active_per_mailbox
        } else {
            &mut mshard.active_per_mailbox
        };
        decrement_count(map, key);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dial_v1_step(
        &self,
        config: &RelayConfig,
        state: &Arc<RelayState>,
        target_pub: [u8; 32],
        conn_id: [u8; 16],
        has_init_frame: bool,
        now: u64,
        match_tx_opt: &mut Option<oneshot::Sender<AcceptorTransfer>>,
    ) -> DialV1Step {
        let m_idx = self.mailbox_shard_idx(&target_pub);
        let p_idx = self.pending_shard_idx(&conn_id);
        let mut cleanups = Vec::new();
        let mut meeting_closed = None;

        let step = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if mshard
                .bindings
                .get(&target_pub)
                .is_some_and(|b| b.deadline_unix <= now)
            {
                mshard.bindings.remove(&target_pub);
            }
            let mut current = mshard.mailboxes.get(&target_pub).cloned();
            if let Some(expired) =
                current.take_if(|mailbox| deadline_passed(mailbox.deadline_unix, now))
            {
                meeting_closed =
                    self.end_v1_in_shard(&mut mshard, &target_pub, expired.reg_id, &mut cleanups);
            }
            let mut bad_delegated_init = false;
            if let Some(meeting) = current.as_ref().and_then(|mailbox| mailbox.meeting) {
                if meeting.stream_used {
                    current = None;
                } else if has_init_frame {
                    bad_delegated_init = true;
                }
            }
            if bad_delegated_init {
                DialV1Step::Err("bad_request")
            } else if let Some(mailbox) = current {
                let active_count = mshard
                    .active_per_mailbox
                    .get(&target_pub)
                    .copied()
                    .unwrap_or(0);
                let pending_count = mshard.pending_counts.get(&target_pub).copied().unwrap_or(0);
                if active_count >= config.max_active_per_mailbox
                    || pending_count >= config.max_pending_per_mailbox
                {
                    DialV1Step::Err("rate_limited")
                } else {
                    let mut pshard = self.pending_shards[p_idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let std::collections::hash_map::Entry::Vacant(e) = pshard.v1.entry(conn_id) {
                        let mut popped = None;
                        if let Some(pool) = mshard.standby.get_mut(&target_pub) {
                            while let Some(slot) = pool.pop_front() {
                                if slot.usable(mailbox.reg_id, now) {
                                    popped = Some(slot);
                                    break;
                                }
                            }
                            if pool.is_empty() {
                                mshard.standby.remove(&target_pub);
                            }
                        }
                        if let Some(slot) = popped {
                            drop(pshard);
                            *mshard.active_per_mailbox.entry(target_pub).or_insert(0) += 1;
                            let stream_guard =
                                MailboxStreamGuard::new(Arc::clone(state), target_pub, false);
                            let (transfer_tx, transfer_rx) = oneshot::channel();
                            DialV1Step::TryStandby(
                                slot,
                                stream_guard,
                                transfer_rx,
                                transfer_tx,
                                mailbox.fast_open,
                            )
                        } else {
                            let dial_id = self.alloc_id();
                            *mshard.pending_counts.entry(target_pub).or_insert(0) += 1;
                            mshard.pending_conns.entry(target_pub).or_default().push((
                                mailbox.reg_id,
                                dial_id,
                                conn_id,
                            ));
                            e.insert(PendingDial {
                                dial_id,
                                reg_id: mailbox.reg_id,
                                target_pub,
                                match_tx: match_tx_opt.take().expect("single fallback insert"),
                            });
                            DialV1Step::Fallback(mailbox.incoming_tx, dial_id, mailbox.fast_open)
                        }
                    } else {
                        DialV1Step::Err("invalid_request")
                    }
                }
            } else {
                DialV1Step::Err("offline")
            }
        };

        self.cancel_pending_list(cleanups);
        if let Some((issuer, reg_id)) = meeting_closed {
            self.meeting_control_closed(&issuer, reg_id);
        }
        step
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dial_v2_step(
        &self,
        config: &RelayConfig,
        state: &Arc<RelayState>,
        target_mailbox: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        now: u64,
        match_tx_opt: &mut Option<oneshot::Sender<AcceptorTransfer>>,
    ) -> DialV2Step {
        let m_idx = self.mailbox_shard_idx(&target_mailbox);
        let p_idx = self.pending_shard_idx(&conn_id);
        let mut cleanups = Vec::new();

        let step = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut current = mshard.v2_mailboxes.get(&target_mailbox).cloned();
            if let Some(expired) =
                current.take_if(|mailbox| deadline_passed(mailbox.deadline_unix, now))
            {
                self.end_v2_in_shard(&mut mshard, &target_mailbox, expired.reg_id, &mut cleanups);
            }
            if let Some(mailbox) = current {
                if mailbox.epoch != epoch {
                    DialV2Step::Err("offline")
                } else {
                    let active_count = mshard
                        .v2_active_per_mailbox
                        .get(&target_mailbox)
                        .copied()
                        .unwrap_or(0);
                    let pending_count = mshard
                        .v2_pending_counts
                        .get(&target_mailbox)
                        .copied()
                        .unwrap_or(0);
                    if active_count >= config.max_active_per_mailbox
                        || pending_count >= config.max_pending_per_mailbox
                    {
                        DialV2Step::Err("rate_limited")
                    } else {
                        let mut pshard = self.pending_shards[p_idx]
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            pshard.v2.entry(conn_id)
                        {
                            let mut popped = None;
                            if let Some(pool) = mshard.v2_standby.get_mut(&target_mailbox) {
                                while let Some(slot) = pool.pop_front() {
                                    if slot.usable(mailbox.reg_id, now) {
                                        popped = Some(slot);
                                        break;
                                    }
                                }
                                if pool.is_empty() {
                                    mshard.v2_standby.remove(&target_mailbox);
                                }
                            }
                            if let Some(slot) = popped {
                                drop(pshard);
                                *mshard
                                    .v2_active_per_mailbox
                                    .entry(target_mailbox)
                                    .or_insert(0) += 1;
                                let stream_guard = MailboxStreamGuard::new(
                                    Arc::clone(state),
                                    target_mailbox,
                                    true,
                                );
                                let (transfer_tx, transfer_rx) = oneshot::channel();
                                DialV2Step::TryStandby(
                                    slot,
                                    stream_guard,
                                    transfer_rx,
                                    transfer_tx,
                                    mailbox.fast_open,
                                )
                            } else {
                                let dial_id = self.alloc_id();
                                *mshard.v2_pending_counts.entry(target_mailbox).or_insert(0) += 1;
                                mshard
                                    .v2_pending_conns
                                    .entry(target_mailbox)
                                    .or_default()
                                    .push((mailbox.reg_id, dial_id, conn_id));
                                e.insert(PendingV2Dial {
                                    dial_id,
                                    reg_id: mailbox.reg_id,
                                    target_mailbox,
                                    epoch,
                                    match_tx: match_tx_opt.take().expect("single fallback insert"),
                                });
                                DialV2Step::Fallback(
                                    mailbox.incoming_tx,
                                    dial_id,
                                    mailbox.fast_open,
                                )
                            }
                        } else {
                            DialV2Step::Err("invalid_request")
                        }
                    }
                }
            } else {
                DialV2Step::Err("offline")
            }
        };

        self.cancel_pending_list(cleanups);
        step
    }

    pub(crate) fn withdraw_v1_pending(
        &self,
        target_pub: &[u8; 32],
        conn_id: &[u8; 16],
        dial_id: u64,
    ) -> bool {
        let m_idx = self.mailbox_shard_idx(target_pub);
        let p_idx = self.pending_shard_idx(conn_id);
        let mut mshard = self.mailbox_shards[m_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mshard = &mut *mshard;
        let mut pshard = self.pending_shards[p_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matches = pshard.v1.get(conn_id).is_some_and(|p| p.dial_id == dial_id);
        if matches {
            pshard.v1.remove(conn_id);
            remove_single_pending_conn(
                &mut mshard.pending_conns,
                &mut mshard.pending_counts,
                target_pub,
                dial_id,
                conn_id,
            );
        }
        matches
    }

    pub(crate) fn withdraw_v2_pending(
        &self,
        target_mailbox: &[u8; 32],
        conn_id: &[u8; 16],
        dial_id: u64,
    ) -> bool {
        let m_idx = self.mailbox_shard_idx(target_mailbox);
        let p_idx = self.pending_shard_idx(conn_id);
        let mut mshard = self.mailbox_shards[m_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mshard = &mut *mshard;
        let mut pshard = self.pending_shards[p_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matches = pshard.v2.get(conn_id).is_some_and(|p| p.dial_id == dial_id);
        if matches {
            pshard.v2.remove(conn_id);
            remove_single_pending_conn(
                &mut mshard.v2_pending_conns,
                &mut mshard.v2_pending_counts,
                target_mailbox,
                dial_id,
                conn_id,
            );
        }
        matches
    }

    pub(crate) fn accept_v1(
        &self,
        config: &RelayConfig,
        acceptor_pub: [u8; 32],
        conn_id: [u8; 16],
        accepting_issuer: Option<[u8; 32]>,
        now: u64,
    ) -> V1ClaimResult {
        let p_idx = self.pending_shard_idx(&conn_id);
        // Fast peek under single PendingShard lock to reject NotFound / WrongOwner without
        // touching any MailboxShard and to preserve strict MailboxShard -> PendingShard order.
        {
            let pshard = self.pending_shards[p_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match pshard.v1.get(&conn_id) {
                None => return V1ClaimResult::NotFound,
                Some(entry) if entry.target_pub != acceptor_pub => {
                    return V1ClaimResult::WrongOwner;
                }
                Some(_) => {}
            }
        }

        let m_idx = self.mailbox_shard_idx(&acceptor_pub);
        let mut extra_cleanups = Vec::new();
        let mut expired_meeting = None;

        let result = {
            let mut mshard_guard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mshard = &mut *mshard_guard;
            let mut pshard = self.pending_shards[p_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            if mshard
                .bindings
                .get(&acceptor_pub)
                .is_some_and(|b| b.deadline_unix <= now)
            {
                mshard.bindings.remove(&acceptor_pub);
            }

            let Some(entry_info) = pshard
                .v1
                .get(&conn_id)
                .map(|e| (e.target_pub, e.reg_id, e.dial_id))
            else {
                return V1ClaimResult::NotFound;
            };
            let (target_pub, reg_id, dial_id) = entry_info;
            if target_pub != acceptor_pub {
                return V1ClaimResult::WrongOwner;
            }

            let owner_state = mshard.mailboxes.get(&target_pub).map(|owner| {
                (
                    owner.reg_id,
                    owner.deadline_unix,
                    owner.meeting,
                    Arc::clone(&owner.ended),
                )
            });

            match owner_state {
                None => {
                    pshard.v1.remove(&conn_id);
                    remove_single_pending_conn(
                        &mut mshard.pending_conns,
                        &mut mshard.pending_counts,
                        &target_pub,
                        dial_id,
                        &conn_id,
                    );
                    V1ClaimResult::NotFound
                }
                Some((owner_reg_id, deadline_unix, _, ended))
                    if owner_reg_id != reg_id || deadline_passed(deadline_unix, now) =>
                {
                    if owner_reg_id == reg_id {
                        ended.notify_one();
                    }
                    pshard.v1.remove(&conn_id);
                    expired_meeting =
                        self.end_v1_in_shard(mshard, &target_pub, reg_id, &mut extra_cleanups);
                    V1ClaimResult::NotFound
                }
                Some((_, _, Some(meeting), _))
                    if meeting.stream_used || accepting_issuer != Some(meeting.issuer) =>
                {
                    V1ClaimResult::WrongOwner
                }
                Some((_, _, None, _)) if accepting_issuer.is_some() => V1ClaimResult::WrongOwner,
                Some((_, deadline_unix, meeting_opt, _)) => {
                    let active_count = mshard
                        .active_per_mailbox
                        .get(&target_pub)
                        .copied()
                        .unwrap_or(0);
                    let mut stream_window_full = false;
                    let mut meeting_claimed = None;

                    if let (Some(meeting), Some(dl)) = (meeting_opt, deadline_unix) {
                        let i_idx = self.issuer_shard_idx(&meeting.issuer);
                        let mut ishard = self.issuer_shards[i_idx]
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        ishard.prune_issuer(&meeting.issuer, now);
                        if config.meeting.as_ref().is_some_and(|limits| {
                            ishard.stream_window_full(&meeting.issuer, limits.issuer_window_admits)
                        }) {
                            stream_window_full = true;
                        } else if active_count < config.max_active_per_mailbox {
                            MeetingIssuerShard::push_window_ts(
                                &mut ishard.stream_windows,
                                meeting.issuer,
                                now,
                                MEETING_ISSUER_WINDOW_SECS + MEETING_STREAM_MAX_SECS,
                            );
                            if let Some(reg) = ishard.regs.get_mut(&reg_id) {
                                reg.stream_running = true;
                            }
                            meeting_claimed = Some((meeting.issuer, reg_id, dl, now));
                        }
                    }

                    if stream_window_full || active_count >= config.max_active_per_mailbox {
                        V1ClaimResult::RateLimited
                    } else {
                        let pending = pshard.v1.remove(&conn_id).expect("checked Some above");
                        remove_single_pending_conn(
                            &mut mshard.pending_conns,
                            &mut mshard.pending_counts,
                            &pending.target_pub,
                            pending.dial_id,
                            &conn_id,
                        );
                        *mshard
                            .active_per_mailbox
                            .entry(pending.target_pub)
                            .or_insert(0) += 1;

                        if meeting_claimed.is_some() {
                            if let Some(owner) = mshard.mailboxes.get_mut(&pending.target_pub)
                                && let Some(m) = owner.meeting.as_mut()
                            {
                                m.stream_used = true;
                            }
                            extract_pending_conns(
                                &mut mshard.pending_conns,
                                &mut mshard.pending_counts,
                                &pending.target_pub,
                                pending.reg_id,
                                false,
                                &mut extra_cleanups,
                            );
                        }

                        V1ClaimResult::Claimed {
                            target_pub: pending.target_pub,
                            match_tx: pending.match_tx,
                            meeting: meeting_claimed,
                        }
                    }
                }
            }
        };

        self.cancel_pending_list(extra_cleanups);
        if let Some((issuer, reg_id)) = expired_meeting {
            self.meeting_control_closed(&issuer, reg_id);
        }
        result
    }

    pub(crate) fn accept_v2(
        &self,
        config: &RelayConfig,
        acceptor_mailbox: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        now: u64,
    ) -> V2ClaimResult {
        let p_idx = self.pending_shard_idx(&conn_id);
        {
            let pshard = self.pending_shards[p_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match pshard.v2.get(&conn_id) {
                None => return V2ClaimResult::NotFound,
                Some(entry) if entry.target_mailbox != acceptor_mailbox || entry.epoch != epoch => {
                    return V2ClaimResult::WrongOwner;
                }
                Some(_) => {}
            }
        }

        let m_idx = self.mailbox_shard_idx(&acceptor_mailbox);
        let mut extra_cleanups = Vec::new();

        let result = {
            let mut mshard_guard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mshard = &mut *mshard_guard;
            let mut pshard = self.pending_shards[p_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let Some((target_mailbox, pending_epoch, reg_id, dial_id)) = pshard
                .v2
                .get(&conn_id)
                .map(|e| (e.target_mailbox, e.epoch, e.reg_id, e.dial_id))
            else {
                return V2ClaimResult::NotFound;
            };
            if target_mailbox != acceptor_mailbox || pending_epoch != epoch {
                return V2ClaimResult::WrongOwner;
            }

            let owner_state = mshard
                .v2_mailboxes
                .get(&target_mailbox)
                .map(|o| (o.reg_id, o.deadline_unix, Arc::clone(&o.ended)));

            match owner_state {
                None => {
                    pshard.v2.remove(&conn_id);
                    remove_single_pending_conn(
                        &mut mshard.v2_pending_conns,
                        &mut mshard.v2_pending_counts,
                        &target_mailbox,
                        dial_id,
                        &conn_id,
                    );
                    V2ClaimResult::NotFound
                }
                Some((owner_reg_id, deadline_unix, ended))
                    if owner_reg_id != reg_id || deadline_passed(deadline_unix, now) =>
                {
                    if owner_reg_id == reg_id {
                        ended.notify_one();
                    }
                    pshard.v2.remove(&conn_id);
                    self.end_v2_in_shard(mshard, &target_mailbox, reg_id, &mut extra_cleanups);
                    V2ClaimResult::NotFound
                }
                Some(_) => {
                    let active_count = mshard
                        .v2_active_per_mailbox
                        .get(&target_mailbox)
                        .copied()
                        .unwrap_or(0);
                    if active_count >= config.max_active_per_mailbox {
                        V2ClaimResult::RateLimited
                    } else {
                        let pending = pshard.v2.remove(&conn_id).expect("checked Some above");
                        remove_single_pending_conn(
                            &mut mshard.v2_pending_conns,
                            &mut mshard.v2_pending_counts,
                            &pending.target_mailbox,
                            pending.dial_id,
                            &conn_id,
                        );
                        *mshard
                            .v2_active_per_mailbox
                            .entry(pending.target_mailbox)
                            .or_insert(0) += 1;
                        V2ClaimResult::Claimed {
                            target_mailbox: pending.target_mailbox,
                            match_tx: pending.match_tx,
                        }
                    }
                }
            }
        };

        self.cancel_pending_list(extra_cleanups);
        result
    }

    #[cfg(test)]
    pub(crate) fn claim_meeting_stream_for_test(
        &self,
        key: &[u8; 32],
        reg_id: u64,
        now_unix: u64,
    ) -> Option<(u64, u64, u64)> {
        let m_idx = self.mailbox_shard_idx(key);
        let mut cleanups = Vec::new();
        let res = {
            let mut mshard = self.mailbox_shards[m_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = mshard.mailboxes.get_mut(key)?;
            let deadline_unix = entry.deadline_unix?;
            let meeting = entry.meeting.as_mut()?;
            meeting.stream_used = true;
            let issuer = meeting.issuer;
            {
                let i_idx = self.issuer_shard_idx(&issuer);
                let mut ishard = self.issuer_shards[i_idx]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                MeetingIssuerShard::push_window_ts(
                    &mut ishard.stream_windows,
                    issuer,
                    now_unix,
                    MEETING_ISSUER_WINDOW_SECS + MEETING_STREAM_MAX_SECS,
                );
                if let Some(reg) = ishard.regs.get_mut(&reg_id) {
                    reg.stream_running = true;
                }
            }
            let m = &mut *mshard;
            extract_pending_conns(
                &mut m.pending_conns,
                &mut m.pending_counts,
                key,
                reg_id,
                false,
                &mut cleanups,
            );
            Some((reg_id, deadline_unix, now_unix))
        };
        self.cancel_pending_list(cleanups);
        res
    }

    #[cfg(test)]
    pub(crate) fn meeting_live_for_test(
        &self,
        issuer: &[u8; 32],
        now_unix: u64,
        exclude: Option<u64>,
    ) -> usize {
        let i_idx = self.issuer_shard_idx(issuer);
        let ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.meeting_live(issuer, now_unix, exclude)
    }

    #[cfg(test)]
    pub(crate) fn prune_meeting_for_test(&self, issuer: &[u8; 32], now_unix: u64) {
        let i_idx = self.issuer_shard_idx(issuer);
        let mut ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.prune_issuer(issuer, now_unix);
    }

    #[cfg(test)]
    pub(crate) fn has_meeting_reg_for_test(&self, issuer: &[u8; 32], reg_id: u64) -> bool {
        let i_idx = self.issuer_shard_idx(issuer);
        let ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.regs.contains_key(&reg_id)
    }

    #[cfg(test)]
    pub(crate) fn meeting_regs_empty_for_test(&self, issuer: &[u8; 32]) -> bool {
        let i_idx = self.issuer_shard_idx(issuer);
        let ishard = self.issuer_shards[i_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ishard.regs.is_empty()
    }
}

fn decrement_count(map: &mut HashMap<[u8; 32], usize>, key: &[u8; 32]) {
    if let Some(count) = map.get_mut(key) {
        if *count <= 1 {
            map.remove(key);
        } else {
            *count -= 1;
        }
    }
}

fn remove_standby_from_map<N>(
    pool_map: &mut HashMap<[u8; 32], VecDeque<StandbySlot<N>>>,
    key: &[u8; 32],
    standby_id: u64,
) {
    if let Some(pool) = pool_map.get_mut(key) {
        pool.retain(|slot| slot.id != standby_id);
        if pool.is_empty() {
            pool_map.remove(key);
        }
    }
}

fn extract_pending_conns(
    conns_map: &mut PendingConnMap,
    counts_map: &mut HashMap<[u8; 32], usize>,
    key: &[u8; 32],
    reg_id: u64,
    is_v2: bool,
    out: &mut Vec<PendingCleanup>,
) {
    let mut removed_count = 0usize;
    if let Some(list) = conns_map.get_mut(key) {
        let mut i = 0;
        while i < list.len() {
            if list[i].0 == reg_id {
                let (_, dial_id, conn_id) = list.swap_remove(i);
                out.push(PendingCleanup {
                    is_v2,
                    dial_id,
                    conn_id,
                });
                removed_count += 1;
            } else {
                i += 1;
            }
        }
        if list.is_empty() {
            conns_map.remove(key);
        }
    }
    for _ in 0..removed_count {
        decrement_count(counts_map, key);
    }
}

fn remove_single_pending_conn(
    conns_map: &mut PendingConnMap,
    counts_map: &mut HashMap<[u8; 32], usize>,
    key: &[u8; 32],
    dial_id: u64,
    conn_id: &[u8; 16],
) {
    let mut removed = false;
    if let Some(list) = conns_map.get_mut(key) {
        if let Some(pos) = list
            .iter()
            .position(|&(_, d, cid)| d == dial_id && cid == *conn_id)
        {
            list.swap_remove(pos);
            removed = true;
        }
        if list.is_empty() {
            conns_map.remove(key);
        }
    }
    if removed {
        decrement_count(counts_map, key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_buckets_reclaim_replaced_and_ended_v2_entries_without_leaking() {
        let tables = ShardedRelayTables::new();
        let config = RelayConfig::default();
        let key = [0x42u8; 32];

        let mut last_reg_id = 0;
        for i in 0u64..100 {
            let (tx, _rx) = mpsc::channel(4);
            last_reg_id = tables
                .register_v2_mailbox(
                    &config,
                    1_000 + i,
                    RegisterV2Request {
                        mailbox_id: key,
                        epoch: 10 + (i / 10),
                        fast_open: false,
                        deadline: Some(7_200 + (i / 10) * 3_600),
                        incoming_tx: tx,
                        ended: Arc::new(Notify::new()),
                        displaced: Arc::new(AtomicBool::new(false)),
                    },
                )
                .expect("register v2");
        }

        let shard_idx = tables.mailbox_shard_idx(&key);
        {
            let shard = tables.mailbox_shards[shard_idx].lock().unwrap();
            let total_entries: usize = shard.expiry_buckets.values().map(HashMap::len).sum();
            assert_eq!(total_entries, 1);
            assert_eq!(shard.expiry_buckets.len(), 1);
        }

        tables.end_v2_registration(&key, last_reg_id);
        let shard = tables.mailbox_shards[shard_idx].lock().unwrap();
        assert!(shard.expiry_buckets.is_empty());
    }

    #[test]
    fn binding_expiry_buckets_reap_tombstones_after_deadline() {
        let tables = ShardedRelayTables::new();
        let cfg = RelayConfig::default();
        let key = [0x44; 32];
        let issuer = [0x55; 32];
        let (tx, _rx) = mpsc::channel(4);
        let reg_id = tables
            .register_v1_mailbox(
                &cfg,
                100,
                RegisterV1Request {
                    mailbox_pub: key,
                    fast_open: false,
                    deadline: Some(200),
                    delegated: Some((issuer, 200)),
                    incoming_tx: tx,
                    ended: Arc::new(Notify::new()),
                    displaced: Arc::new(AtomicBool::new(false)),
                },
            )
            .expect("register delegated");
        let idx = tables.mailbox_shard_idx(&key);
        tables.end_v1_registration(&key, reg_id, Some(issuer));
        {
            let shard = tables.mailbox_shards[idx].lock().unwrap();
            assert!(shard.bindings.contains_key(&key));
            assert!(shard.binding_expiry_buckets.contains_key(&200));
        }
        tables.purge_expired(199);
        assert!(
            tables.mailbox_shards[idx]
                .lock()
                .unwrap()
                .bindings
                .contains_key(&key)
        );
        tables.purge_expired(200);
        let shard = tables.mailbox_shards[idx].lock().unwrap();
        assert!(!shard.bindings.contains_key(&key));
        assert!(shard.binding_expiry_buckets.is_empty());
    }
}
