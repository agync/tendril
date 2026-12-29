//! Places for the open QUIC connections of a `wt://` listener.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use wtransport::quinn::congestion::{Controller, ControllerFactory, CubicConfig};

/// Connections whose peer is not authenticated. One that fills its buffers takes about 200 KiB,
/// so all of them together stay near 50 MiB.
pub(super) const MAX_PLACES: usize = 256;
/// The part of them for one address. Devices behind one NAT share it, but each needs it only
/// until it is authenticated. Fewer than the listener takes through the handshake at once, so
/// that one address cannot hold all of those either.
pub(super) const MAX_PLACES_PER_ADDRESS: usize = 48;

/// An IPv6 host picks its address freely within a /64, so that counts as one.
fn address_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[derive(Default)]
struct Taken {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    reported_full: bool,
}

#[derive(Default)]
pub(super) struct Places(Mutex<Taken>);

impl Places {
    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether half of all places, or half of those for the address of `ip`, are taken.
    pub(super) fn half_taken(&self, ip: IpAddr) -> bool {
        let taken = self.taken();
        let own = taken.by_address.get(&address_key(ip));
        taken.total >= MAX_PLACES / 2
            || own.is_some_and(|count| *count >= MAX_PLACES_PER_ADDRESS / 2)
    }

    /// Takes a place for a connection from `ip`, or `None` when all of them or all for that
    /// address are taken.
    pub(super) fn take(self: &Arc<Self>, ip: IpAddr) -> Option<Arc<Place>> {
        let address = address_key(ip);
        let mut taken = self.taken();
        if taken.total >= MAX_PLACES {
            if !taken.reported_full {
                taken.reported_full = true;
                tracing::warn!(
                    limit = MAX_PLACES,
                    "webtransport listener is full of unauthenticated connections and refuses new clients; restart it or use another transport"
                );
            }
            return None;
        }
        let count = taken.by_address.entry(address).or_default();
        if *count >= MAX_PLACES_PER_ADDRESS {
            tracing::debug!(
                limit = MAX_PLACES_PER_ADDRESS,
                "webtransport client refused: too many unauthenticated connections from its address"
            );
            return None;
        }
        *count += 1;
        taken.total += 1;
        Some(Arc::new(Place {
            places: Arc::clone(self),
            address,
            released: AtomicBool::new(false),
        }))
    }

    #[cfg(test)]
    pub(super) fn total(&self) -> usize {
        self.taken().total
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn held_by(&self, ip: IpAddr) -> usize {
        let taken = self.taken();
        taken.by_address.get(&address_key(ip)).map_or(0, |n| *n)
    }
}

/// The place of one connection, free again when this is dropped or released.
///
/// The library gives no handle to a connection until its session is accepted, and no notice of its
/// end. A connection owns its transport configuration until it is gone though, and that owns the
/// congestion controller factory, so a place poses as the default factory.
pub(super) struct Place {
    places: Arc<Places>,
    address: IpAddr,
    released: AtomicBool,
}

impl Place {
    /// Stops counting a connection whose peer is known.
    pub(super) fn release(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut taken = self.places.taken();
        taken.total -= 1;
        // Not at the first free place, or a full listener would report each one that is retaken.
        if taken.total <= MAX_PLACES / 2 {
            taken.reported_full = false;
        }
        if let Some(count) = taken.by_address.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                taken.by_address.remove(&self.address);
            }
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.release();
    }
}

impl ControllerFactory for Place {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Arc::new(CubicConfig::default()).build(now, current_mtu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn fill(places: &Arc<Places>, address: &str) -> Vec<Arc<Place>> {
        let held: Vec<_> = std::iter::from_fn(|| places.take(ip(address))).collect();
        assert!(places.take(ip(address)).is_none());
        held
    }

    #[test]
    fn one_address_gets_its_share_and_no_more() {
        let places = Arc::new(Places::default());
        let mut held = fill(&places, "192.0.2.1");
        assert_eq!(held.len(), MAX_PLACES_PER_ADDRESS);
        assert!(places.take(ip("::ffff:192.0.2.1")).is_none(), "mapped IPv4");
        assert!(places.take(ip("192.0.2.2")).is_some());

        held.pop();
        assert!(places.take(ip("192.0.2.1")).is_some());
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let places = Arc::new(Places::default());
        let _held = fill(&places, "2001:db8:0:1::1");
        assert!(places.take(ip("2001:db8:0:1:ffff::2")).is_none());
        assert!(places.take(ip("2001:db8:0:2::1")).is_some());
    }

    #[test]
    fn all_addresses_together_get_the_total() {
        let places = Arc::new(Places::default());
        let mut held = Vec::new();
        for host in 1..=MAX_PLACES.div_ceil(MAX_PLACES_PER_ADDRESS) {
            held.extend(fill(&places, &format!("192.0.2.{host}")));
        }
        assert_eq!(held.len(), MAX_PLACES);
        assert!(places.take(ip("198.51.100.1")).is_none());
        assert!(places.taken().reported_full);

        held.pop();
        assert!(places.taken().reported_full, "reported again too early");
        held.clear();
        assert!(!places.taken().reported_full);
        assert_eq!(places.total(), 0);
        assert!(places.taken().by_address.is_empty());
    }

    #[test]
    fn half_of_an_address_or_of_all_places_is_noticed() {
        let places = Arc::new(Places::default());
        let (own, other) = (ip("192.0.2.1"), ip("192.0.2.200"));
        let mut held: Vec<_> = (1..MAX_PLACES_PER_ADDRESS / 2)
            .map(|_| places.take(own).expect("place"))
            .collect();
        assert!(!places.half_taken(own));
        held.extend(places.take(own));
        assert!(places.half_taken(own));
        assert!(!places.half_taken(other));

        for host in 2.. {
            while places.total() < MAX_PLACES / 2
                && !places.half_taken(ip(&format!("192.0.2.{host}")))
            {
                held.extend(places.take(ip(&format!("192.0.2.{host}"))));
            }
            if places.total() == MAX_PLACES / 2 {
                break;
            }
        }
        assert!(places.half_taken(other));
    }

    #[test]
    fn a_released_place_is_not_given_back_twice() {
        let places = Arc::new(Places::default());
        let known = places.take(ip("192.0.2.1")).expect("place");
        let _other = places.take(ip("192.0.2.1")).expect("place");
        known.release();
        assert_eq!(places.total(), 1);
        drop(known);
        assert_eq!(places.total(), 1);
    }
}
