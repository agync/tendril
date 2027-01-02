//! LRU-bounded per-IP token bucket for stateless relay abuse defense.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::{Deref, DerefMut};
use std::sync::Mutex;
use std::time::Instant;

const NONE: u32 = u32::MAX;
const SHARD_COUNT: usize = 64;
const MAX_PREALLOC_SLOTS: usize = 4096;

/// Aligns `T` to a 64-byte cache line to avoid false sharing across sharded locks.
#[repr(align(64))]
#[derive(Debug)]
pub(crate) struct CachePadded<T>(pub T);

impl<T> Deref for CachePadded<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Canonicalizes an IP address for rate-limiting keys (unwraps IPv4-mapped IPv6 addresses
/// and masks IPv6 addresses to `/64` prefixes so single-allocation `/64` rotations share a bucket).
#[must_use]
pub fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let seg = v6.segments();
            IpAddr::V6(Ipv6Addr::new(seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0))
        }
    }
}

#[derive(Debug, Clone)]
struct Slot {
    ip: IpAddr,
    tokens: f64,
    last_refill: Instant,
    prev: u32,
    next: u32,
}

#[derive(Debug, Clone)]
struct OverflowBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Bounded O(1) LRU token bucket table keyed by normalized remote IP/prefix.
#[derive(Debug)]
pub struct IpTokenLimiter {
    max_entries: usize,
    capacity: f64,
    refill_per_sec: f64,
    slots: Vec<Slot>,
    index: HashMap<IpAddr, u32>,
    head: u32,
    tail: u32,
    free_head: u32,
    eviction_overflow: OverflowBucket,
}

impl IpTokenLimiter {
    /// Constructs a new bounded limiter.
    #[must_use]
    pub fn new(max_entries: usize, capacity: u32, refill_per_sec: u32) -> Self {
        let cap = f64::from(capacity.max(1));
        let bounded = max_entries.clamp(1, (u32::MAX as usize) - 1);
        let prealloc = bounded.min(MAX_PREALLOC_SLOTS);
        Self {
            max_entries: bounded,
            capacity: cap,
            refill_per_sec: f64::from(refill_per_sec.max(1)),
            slots: Vec::with_capacity(prealloc),
            index: HashMap::with_capacity(prealloc),
            head: NONE,
            tail: NONE,
            free_head: NONE,
            eviction_overflow: OverflowBucket {
                tokens: cap,
                last_refill: Instant::now(),
            },
        }
    }

    fn unlink(&mut self, idx: u32) {
        let (prev, next) = {
            let slot = &mut self.slots[idx as usize];
            let p = slot.prev;
            let n = slot.next;
            slot.prev = NONE;
            slot.next = NONE;
            (p, n)
        };
        if prev != NONE {
            self.slots[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NONE {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, idx: u32) {
        let old_head = self.head;
        {
            let slot = &mut self.slots[idx as usize];
            slot.prev = NONE;
            slot.next = old_head;
        }
        if old_head != NONE {
            self.slots[old_head as usize].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn move_to_front(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    /// Consumes one token for `ip` (normalized to IPv4 or IPv6 `/64`) at `now`, returning `true`
    /// when permitted.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = normalize_rate_limit_ip(ip);

        if let Some(&idx) = self.index.get(&key) {
            self.move_to_front(idx);
            let slot = &mut self.slots[idx as usize];
            let elapsed = now
                .saturating_duration_since(slot.last_refill)
                .as_secs_f64();
            slot.tokens = (slot.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            slot.last_refill = now;
            if slot.tokens >= 1.0 {
                slot.tokens -= 1.0;
                return true;
            }
            return false;
        }

        let under_eviction_pressure = self.index.len() >= self.max_entries;
        if under_eviction_pressure {
            let elapsed = now
                .saturating_duration_since(self.eviction_overflow.last_refill)
                .as_secs_f64();
            self.eviction_overflow.tokens =
                (self.eviction_overflow.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.eviction_overflow.last_refill = now;
            if self.eviction_overflow.tokens < 1.0 {
                return false;
            }
            self.eviction_overflow.tokens -= 1.0;
        }

        let initial_tokens = if under_eviction_pressure {
            0.0
        } else {
            self.capacity - 1.0
        };

        if under_eviction_pressure && self.tail != NONE {
            let evict_idx = self.tail;
            let old_ip = self.slots[evict_idx as usize].ip;
            self.index.remove(&old_ip);
            self.unlink(evict_idx);
            {
                let slot = &mut self.slots[evict_idx as usize];
                slot.ip = key;
                slot.tokens = initial_tokens;
                slot.last_refill = now;
            }
            self.push_front(evict_idx);
            self.index.insert(key, evict_idx);
            return true;
        }

        let idx = if self.free_head != NONE {
            let reused = self.free_head;
            self.free_head = self.slots[reused as usize].next;
            let slot = &mut self.slots[reused as usize];
            slot.ip = key;
            slot.tokens = initial_tokens;
            slot.last_refill = now;
            slot.prev = NONE;
            slot.next = NONE;
            reused
        } else {
            let new_idx = u32::try_from(self.slots.len()).expect("slot count within u32::MAX");
            self.slots.push(Slot {
                ip: key,
                tokens: initial_tokens,
                last_refill: now,
                prev: NONE,
                next: NONE,
            });
            new_idx
        };
        self.push_front(idx);
        self.index.insert(key, idx);
        true
    }
}

struct IpShard {
    limiter: IpTokenLimiter,
    active_per_ip: HashMap<IpAddr, usize>,
}

/// Sharded per-IP rate limiter and active-connection tracker.
///
/// Uses 1 shard when `max_tracked_ips < 64` so small-cap eviction behavior stays exact, and 64
/// cache-padded shards hashed with a CSPRNG-seeded `RandomState` otherwise.
pub(crate) struct ShardedIpLimiter {
    hasher: RandomState,
    shards: Vec<CachePadded<Mutex<IpShard>>>,
}

impl ShardedIpLimiter {
    pub(crate) fn new(max_tracked_ips: usize, capacity: u32, refill_per_sec: u32) -> Self {
        let num_shards = if max_tracked_ips < SHARD_COUNT {
            1
        } else {
            SHARD_COUNT
        };
        let per_shard_entries = max_tracked_ips.div_ceil(num_shards).max(1);
        let shards = (0..num_shards)
            .map(|_| {
                CachePadded(Mutex::new(IpShard {
                    limiter: IpTokenLimiter::new(per_shard_entries, capacity, refill_per_sec),
                    active_per_ip: HashMap::new(),
                }))
            })
            .collect();
        Self {
            hasher: RandomState::new(),
            shards,
        }
    }

    fn shard_index(&self, key: IpAddr) -> usize {
        if self.shards.len() == 1 {
            return 0;
        }
        (self.hasher.hash_one(key) as usize) % self.shards.len()
    }

    /// Checks token allowance and active connection cap under a single shard lock.
    pub(crate) fn try_acquire(
        &self,
        ip: IpAddr,
        max_active_per_ip: usize,
        now: Instant,
    ) -> Option<IpAddr> {
        let key = normalize_rate_limit_ip(ip);
        let idx = self.shard_index(key);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !shard.limiter.allow(key, now) {
            return None;
        }
        let cur = shard.active_per_ip.get(&key).copied().unwrap_or(0);
        if cur >= max_active_per_ip {
            return None;
        }
        shard.active_per_ip.insert(key, cur + 1);
        Some(key)
    }

    /// Decrements the active connection count for a previously acquired normalized `key`.
    pub(crate) fn release(&self, key: IpAddr) {
        let idx = self.shard_index(key);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = shard.active_per_ip.get_mut(&key) {
            if *count <= 1 {
                shard.active_per_ip.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    #[test]
    fn arena_handles_single_slot_and_lru_order() {
        let now = Instant::now();
        let mut one = IpTokenLimiter::new(1, 2, 1);
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(one.allow(a, now));
        assert!(one.allow(a, now));
        assert!(!one.allow(a, now));
        assert!(one.allow(b, now));
        assert!(!one.allow(b, now));
        assert_eq!(one.slots.len(), 1);
        assert_eq!(one.index.len(), 1);

        let mut two = IpTokenLimiter::new(2, 1, 1);
        let c = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        assert!(two.allow(a, now));
        assert!(two.allow(b, now));
        // Touch a so b becomes LRU tail; c must evict b, leaving a tracked.
        let later = now + Duration::from_secs(1);
        assert!(two.allow(a, later));
        assert!(two.allow(c, later));
        assert!(two.index.contains_key(&a));
        assert!(two.index.contains_key(&c));
        assert!(!two.index.contains_key(&b));
        assert_eq!(two.slots.len(), 2);
    }
}
