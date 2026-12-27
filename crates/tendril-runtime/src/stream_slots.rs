//! Whether an endpoint accepts `stream/v1` sessions, and how many it holds at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tendril_core::policy::ProviderId;
use tendril_core::wire::{MAX_UPGRADE_CAPS, UPGRADE_CAP_STREAM_V1, UPGRADE_CAP_WEBRTC_V1};

/// Accepted stream sessions of one endpoint, unless it sets another limit.
const DEFAULT_TOTAL: usize = 64;
/// The most an endpoint can set.
const MAX_TOTAL: usize = 4096;
/// Accepted stream sessions of one peer, unless the endpoint sets another limit.
const DEFAULT_PER_PEER: usize = 8;

/// The accept switch and the session limits of one endpoint. Clones share them.
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamSlots(Arc<Mutex<Slots>>);

#[derive(Debug)]
struct Slots {
    accept: bool,
    total: usize,
    per_peer: usize,
    /// Slots in use by the peer's `device_id`. No entry is zero.
    used: HashMap<String, usize>,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            accept: false,
            total: DEFAULT_TOTAL,
            per_peer: DEFAULT_PER_PEER,
            used: HashMap::new(),
        }
    }
}

impl StreamSlots {
    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_accept(&self, on: bool) {
        self.lock().accept = on;
    }

    /// Sessions that are open already stay open.
    pub(crate) fn set_limits(&self, total: usize, per_peer: usize) {
        let mut slots = self.lock();
        slots.total = total.clamp(1, MAX_TOTAL);
        slots.per_peer = per_peer.clamp(1, slots.total);
    }

    /// Takes one slot for `peer` when both limits allow it, else nothing.
    pub(crate) fn take(&self, peer: String) -> Option<StreamPermit> {
        let mut slots = self.lock();
        let held = slots.used.get(&peer).copied().unwrap_or(0);
        if held >= slots.per_peer || slots.used.values().sum::<usize>() >= slots.total {
            return None;
        }
        slots.used.insert(peer.clone(), held + 1);
        Some(StreamPermit {
            slots: self.clone(),
            peer,
        })
    }
}

/// One accepted stream session. Dropping it frees the slot.
#[derive(Debug)]
pub(crate) struct StreamPermit {
    slots: StreamSlots,
    peer: String,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut slots = self.slots.lock();
        if let Some(held) = slots.used.get_mut(&self.peer) {
            *held -= 1;
            if *held == 0 {
                slots.used.remove(&self.peer);
            }
        }
    }
}

/// What a client asks for. A stream session has no other upgrade.
pub(crate) fn stream_caps(want: bool) -> Vec<String> {
    want.then(|| UPGRADE_CAP_STREAM_V1.to_owned())
        .into_iter()
        .collect()
}

pub(crate) fn asks_for_stream(caps: &[String]) -> bool {
    caps.iter().any(|cap| cap == UPGRADE_CAP_STREAM_V1)
}

/// `caps` without the upgrade that a peer-to-peer path has no use for.
pub(crate) fn path_caps(mut caps: Vec<String>, provider: ProviderId) -> Vec<String> {
    if provider == ProviderId::P2p {
        caps.retain(|cap| cap != UPGRADE_CAP_WEBRTC_V1);
    }
    caps
}

/// What a listener offers: `caps`, and `stream/v1` only while `slots` accepts streams. A
/// `stream/v1` in `caps` does not count, as such a session would have no limit.
pub(crate) fn offered_caps(
    caps: Vec<String>,
    provider: ProviderId,
    slots: Option<&StreamSlots>,
) -> Vec<String> {
    let mut caps = path_caps(caps, provider);
    caps.retain(|cap| cap != UPGRADE_CAP_STREAM_V1);
    if slots.is_some_and(|slots| slots.lock().accept) && caps.len() < MAX_UPGRADE_CAPS {
        caps.push(UPGRADE_CAP_STREAM_V1.to_owned());
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(slots: &StreamSlots, peer: &str, n: usize) -> Vec<StreamPermit> {
        (0..n).map_while(|_| slots.take(peer.to_owned())).collect()
    }

    #[test]
    fn the_defaults_are_8_a_peer_and_64_in_total() {
        let slots = StreamSlots::default();
        let held: Vec<_> = (0..9)
            .map(|n| take(&slots, &format!("peer-{n}"), 9))
            .collect();
        let counts: Vec<_> = held.iter().map(Vec::len).collect();
        assert_eq!(counts, [8, 8, 8, 8, 8, 8, 8, 8, 0]);
        drop(held);
        assert_eq!(take(&slots, "peer-8", 9).len(), 8);
        assert!(slots.lock().used.is_empty());
    }

    #[test]
    fn a_refused_attempt_takes_nothing_from_another_peer() {
        let slots = StreamSlots::default();
        slots.set_limits(3, 1);
        let _greedy = slots.take("greedy".to_owned()).unwrap();
        for _ in 0..100 {
            assert!(slots.take("greedy".to_owned()).is_none());
        }
        let a = slots.take("a".to_owned()).unwrap();
        let _b = slots.take("b".to_owned()).unwrap();
        for _ in 0..100 {
            assert!(slots.take("c".to_owned()).is_none(), "the total is reached");
        }
        drop(a);
        assert!(slots.take("c".to_owned()).is_some());
    }

    #[test]
    fn limits_stay_in_their_bounds() {
        let slots = StreamSlots::default();
        for (set, want) in [
            ((0, 0), (1, 1)),
            ((usize::MAX, usize::MAX), (4096, 4096)),
            ((4, 9), (4, 4)),
        ] {
            slots.set_limits(set.0, set.1);
            let got = slots.lock();
            assert_eq!((got.total, got.per_peer), want);
        }
    }

    #[test]
    fn only_the_switch_offers_a_stream() {
        let given = || vec![UPGRADE_CAP_WEBRTC_V1.to_owned(), "stream/v1".to_owned()];
        let slots = StreamSlots::default();
        let offer = |provider, slots| offered_caps(given(), provider, slots).join(" ");
        assert_eq!(offer(ProviderId::Direct, None), "webrtc/v1");
        assert_eq!(offer(ProviderId::Direct, Some(&slots)), "webrtc/v1");
        slots.set_accept(true);
        assert_eq!(
            offer(ProviderId::Direct, Some(&slots)),
            "webrtc/v1 stream/v1"
        );
        assert_eq!(offer(ProviderId::P2p, Some(&slots)), "stream/v1");
    }
}
