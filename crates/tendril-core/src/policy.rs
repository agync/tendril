//! Deterministic path ranking, Happy Eyeballs dialing, no-flap pinning, and failover policy.

use core::net::{IpAddr, SocketAddr};
use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::net::{DestClass, classify_destination};
use crate::pairing::{PairingPathKind, is_remote_for_lan_code};
use crate::roster::RouteSource;

/// Transport rung identifier ordered from lowest latency/trust-dependency to fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Local = 0,
    Direct = 1,
    Overlay = 2,
    P2p = 3,
    Relay = 4,
    Broker = 5,
}

impl ProviderId {
    /// Returns the numeric priority rank (`0` = highest preference).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// The stable lowercase name bindings report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Direct => "direct",
            Self::Overlay => "overlay",
            Self::P2p => "p2p",
            Self::Relay => "relay",
            Self::Broker => "broker",
        }
    }

    /// Parses the stable lowercase provider name reported by bindings.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "local" => Some(Self::Local),
            "direct" => Some(Self::Direct),
            "overlay" => Some(Self::Overlay),
            "p2p" => Some(Self::P2p),
            "relay" => Some(Self::Relay),
            "broker" => Some(Self::Broker),
            _ => None,
        }
    }

    /// Restores a provider from its 3-bit packed representation.
    const fn from_u8(raw: u8) -> Self {
        match raw & 0x07 {
            0 => Self::Local,
            1 => Self::Direct,
            2 => Self::Overlay,
            3 => Self::P2p,
            4 => Self::Relay,
            _ => Self::Broker,
        }
    }
}

/// Classifies an established transport peer as `Lan` or `Remote` per `spec/pairing-v1.md`
/// Section 6.8 rule 2: `Local`, or `Direct` from a `Loopback` or `Lan` IP, is `Lan`; every other
/// provider and every public, overlay, blocked, or unknown (`None`) direct peer is `Remote`.
#[must_use]
pub fn path_class_for_peer(provider: ProviderId, peer_ip: Option<IpAddr>) -> PairingPathKind {
    match provider {
        ProviderId::Local => PairingPathKind::Lan,
        ProviderId::Direct => {
            if peer_ip.is_some_and(|ip| {
                matches!(
                    classify_destination(ip),
                    DestClass::Loopback | DestClass::Lan
                )
            }) {
                PairingPathKind::Lan
            } else {
                PairingPathKind::Remote
            }
        }
        ProviderId::Overlay | ProviderId::P2p | ProviderId::Relay | ProviderId::Broker => {
            PairingPathKind::Remote
        }
    }
}

/// Classifies an endpoint hint string (for surfaces without socket peer IPs, such as browsers)
/// per `spec/pairing-v1.md` Sections 6.3 and 6.8 rule 4.
#[must_use]
pub fn path_class_for_hint(provider: ProviderId, hint: Option<&str>) -> PairingPathKind {
    match provider {
        ProviderId::Local => PairingPathKind::Lan,
        ProviderId::Direct => {
            if hint.is_some_and(|h| {
                crate::pairing::classify_endpoint_hint(h) == Ok(ProviderId::Direct)
                    && !is_remote_for_lan_code(h)
            }) {
                PairingPathKind::Lan
            } else {
                PairingPathKind::Remote
            }
        }
        ProviderId::Overlay | ProviderId::P2p | ProviderId::Relay | ProviderId::Broker => {
            PairingPathKind::Remote
        }
    }
}

/// Privacy-preserving route descriptor for a live session (`spec/wire-v1.md` Section 5.3).
/// Carries no remote address, port, hostname, endpoint URL, hint, or ICE candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRoute {
    pub provider: ProviderId,
    pub path_class: PairingPathKind,
    pub upgraded: bool,
}

impl SessionRoute {
    /// Builds a session route descriptor from a socket-backed transport peer.
    #[must_use]
    pub fn from_peer(provider: ProviderId, peer_ip: Option<IpAddr>, upgraded: bool) -> Self {
        Self {
            provider,
            path_class: path_class_for_peer(provider, peer_ip),
            upgraded,
        }
    }

    /// Builds a session route descriptor from a dial hint when peer IP is unavailable.
    #[must_use]
    pub fn from_hint(provider: ProviderId, hint: Option<&str>, upgraded: bool) -> Self {
        Self {
            provider,
            path_class: path_class_for_hint(provider, hint),
            upgraded,
        }
    }

    /// Packs `(provider, path_class, upgraded)` into 5 bits for lock-free atomic storage.
    #[must_use]
    pub const fn to_packed(self) -> u8 {
        let cls = match self.path_class {
            PairingPathKind::Lan => 0,
            PairingPathKind::Remote => 1,
        };
        (self.provider as u8) | (cls << 3) | ((self.upgraded as u8) << 4)
    }

    /// Unpacks a value produced by [`Self::to_packed`].
    #[must_use]
    pub const fn from_packed(raw: u8) -> Self {
        Self {
            provider: ProviderId::from_u8(raw),
            path_class: if (raw & 0x08) == 0 {
                PairingPathKind::Lan
            } else {
                PairingPathKind::Remote
            },
            upgraded: (raw & 0x10) != 0,
        }
    }
}

/// Candidate dial endpoint evaluated by [`PathPlanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateEndpoint {
    pub id: usize,
    pub provider: ProviderId,
    pub addr: String,
    pub is_numeric_host: bool,
    /// Who authorized a stored route; `None` for a candidate with no stored source.
    pub source: Option<RouteSource>,
    /// Last-Known-Good affinity hint on the current network; promotes ahead of non-operator rungs.
    pub preferred: bool,
}

impl CandidateEndpoint {
    /// Creates a candidate endpoint, inferring [`Self::is_numeric_host`] cleanly from `addr`.
    #[must_use]
    pub fn new(id: usize, provider: ProviderId, addr: impl Into<String>) -> Self {
        let addr = addr.into();
        let is_numeric_host = is_numeric_host_addr(&addr);
        Self {
            id,
            provider,
            addr,
            is_numeric_host,
            source: None,
            preferred: false,
        }
    }

    /// Returns the candidate with its stored route `source` set.
    #[must_use]
    pub const fn with_source(mut self, source: Option<RouteSource>) -> Self {
        self.source = source;
        self
    }

    /// Marks whether this candidate carries Last-Known-Good route affinity.
    #[must_use]
    pub const fn with_preferred(mut self, preferred: bool) -> Self {
        self.preferred = preferred;
        self
    }
}

/// Reports whether `addr` targets a literal IP address rather than a hostname needing DNS lookup.
#[must_use]
pub fn is_numeric_host_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return false;
    }
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let host = &authority[1..end];
            let suffix = &authority[end + 1..];
            let valid_suffix = suffix.is_empty()
                || (suffix.starts_with(':')
                    && suffix.len() > 1
                    && suffix[1..].bytes().all(|b| b.is_ascii_digit()));
            return valid_suffix && host.parse::<IpAddr>().is_ok();
        }
        return false;
    }
    if authority.parse::<IpAddr>().is_ok() || authority.parse::<SocketAddr>().is_ok() {
        return true;
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host.parse::<IpAddr>().is_ok();
    }
    false
}

/// Timing and concurrency constants controlling Happy Eyeballs dial stagger, fall-up probes,
/// pin dwell, and in-flight handshake bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPolicyConfig {
    pub happy_eyeballs_stagger_ms: u64,
    pub fall_up_probe_interval_ms: u64,
    pub min_pin_dwell_ms: u64,
    pub p2p_cold_delay_ms: u64,
    /// Maximum concurrent in-flight dials during the initial wave (`0` means unbounded).
    pub max_in_flight: usize,
}

impl Default for PathPolicyConfig {
    fn default() -> Self {
        Self {
            happy_eyeballs_stagger_ms: 250,
            fall_up_probe_interval_ms: 30_000,
            min_pin_dwell_ms: 10_000,
            p2p_cold_delay_ms: 500,
            max_in_flight: 4,
        }
    }
}

impl PathPolicyConfig {
    /// Battery-conscious policy for mobile and background runtimes: caps concurrent PQ handshakes
    /// to 2, raises P2P cold-start hold to 750 ms, and spaces fall-up probes to 120 s.
    #[must_use]
    pub const fn low_power() -> Self {
        Self {
            happy_eyeballs_stagger_ms: 250,
            fall_up_probe_interval_ms: 120_000,
            min_pin_dwell_ms: 15_000,
            p2p_cold_delay_ms: 750,
            max_in_flight: 2,
        }
    }
}

/// Actions emitted by [`PathPlanner`] for the runtime transport driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannerAction {
    DialCandidate(CandidateEndpoint),
    CancelCandidate(usize),
    ActivatePath(CandidateEndpoint),
    ProbeBetterPath(CandidateEndpoint),
    CloseActivePath { id: usize, reason: String },
    AllCandidatesExhausted,
}

/// Pure Sans-I/O connection path planner implementing Happy Eyeballs, no-flap pin, and fall-up.
#[derive(Debug)]
pub struct PathPlanner {
    config: PathPolicyConfig,
    candidates: Vec<CandidateEndpoint>,
    next_dial_idx: usize,
    next_dial_ready_ms: Option<u64>,
    first_non_p2p_start_ms: Option<u64>,
    in_flight: BTreeSet<usize>,
    failed: BTreeSet<usize>,
    active: Option<CandidateEndpoint>,
    pin_since_ms: u64,
    last_fall_up_probe_ms: u64,
    started: bool,
    pending: VecDeque<PlannerAction>,
}

impl PathPlanner {
    /// Constructs a planner, sorting `candidates` by [`sort_key`].
    #[must_use]
    pub fn new(config: PathPolicyConfig, mut candidates: Vec<CandidateEndpoint>) -> Self {
        sort_candidates(&mut candidates);
        Self {
            config,
            candidates,
            next_dial_idx: 0,
            next_dial_ready_ms: None,
            first_non_p2p_start_ms: None,
            in_flight: BTreeSet::new(),
            failed: BTreeSet::new(),
            active: None,
            pin_since_ms: 0,
            last_fall_up_probe_ms: 0,
            started: false,
            pending: VecDeque::new(),
        }
    }

    /// Returns the sorted candidate slice.
    #[must_use]
    pub fn candidates(&self) -> &[CandidateEndpoint] {
        &self.candidates
    }

    /// Returns the currently pinned active endpoint, if any.
    #[must_use]
    pub const fn active_candidate(&self) -> Option<&CandidateEndpoint> {
        self.active.as_ref()
    }

    /// Begins dialing the highest-priority candidate at `now_ms`.
    pub fn start(&mut self, now_ms: u64) {
        self.started = true;
        self.next_dial_idx = 0;
        self.next_dial_ready_ms = Some(now_ms);
        self.tick(now_ms);
    }

    /// Advances timers for Happy Eyeballs stagger or fall-up probing against a lower-ranked path.
    pub fn tick(&mut self, now_ms: u64) {
        if !self.started {
            return;
        }
        if self.candidates.is_empty() {
            if self.active.is_none() {
                self.pending
                    .push_back(PlannerAction::AllCandidatesExhausted);
            }
            return;
        }

        if let Some(active) = &self.active {
            let active_rank = sort_key(active);
            if now_ms.saturating_sub(self.pin_since_ms) >= self.config.min_pin_dwell_ms
                && now_ms.saturating_sub(self.last_fall_up_probe_ms)
                    >= self.config.fall_up_probe_interval_ms
            {
                let mut launched = false;
                for cand in &self.candidates {
                    if sort_key(cand) < active_rank && !self.in_flight.contains(&cand.id) {
                        self.in_flight.insert(cand.id);
                        self.pending
                            .push_back(PlannerAction::ProbeBetterPath(cand.clone()));
                        launched = true;
                        break;
                    }
                }
                if launched {
                    self.last_fall_up_probe_ms = now_ms;
                }
            }
            return;
        }

        self.advance_dial_wave(now_ms);
    }

    /// Notifies the planner that dialing `id` succeeded at `now_ms`.
    pub fn on_dial_succeeded(&mut self, id: usize, now_ms: u64) {
        self.in_flight.remove(&id);
        self.failed.remove(&id);
        let Some(cand) = self.candidates.iter().find(|c| c.id == id).cloned() else {
            return;
        };

        if let Some(cur) = self.active.clone() {
            if cand.id == cur.id {
                return;
            }
            let better = sort_key(&cand) < sort_key(&cur);
            let dwell_ok = now_ms.saturating_sub(self.pin_since_ms) >= self.config.min_pin_dwell_ms;
            if better && dwell_ok {
                self.cancel_other_in_flight(id);
                self.pending.push_back(PlannerAction::CloseActivePath {
                    id: cur.id,
                    reason: "fall-up to higher-priority path".to_string(),
                });
                self.active = Some(cand.clone());
                self.pin_since_ms = now_ms;
                self.last_fall_up_probe_ms = now_ms;
                self.pending.push_back(PlannerAction::ActivatePath(cand));
            } else {
                self.pending.push_back(PlannerAction::CancelCandidate(id));
            }
            return;
        }

        self.cancel_other_in_flight(id);
        self.active = Some(cand.clone());
        self.pin_since_ms = now_ms;
        self.last_fall_up_probe_ms = now_ms;
        self.pending.push_back(PlannerAction::ActivatePath(cand));
    }

    /// Notifies the planner that dialing `id` failed, accelerating the next candidate when idle or
    /// filling a freed concurrency slot when a stagger deadline has passed.
    pub fn on_dial_failed(&mut self, id: usize, _reason: &str, now_ms: u64) {
        self.in_flight.remove(&id);
        if self.active.is_some() {
            return;
        }
        self.failed.insert(id);
        if self.in_flight.is_empty() {
            self.next_dial_ready_ms = Some(now_ms);
            self.advance_dial_wave(now_ms);
        } else if self.next_dial_ready_ms.is_some_and(|t| now_ms >= t) {
            self.advance_dial_wave(now_ms);
        }
    }

    /// Handles a fault on the active path (`close-on-fault`), tearing it down and starting failover.
    pub fn on_active_fault(&mut self, id: usize, reason: &str, now_ms: u64) {
        let Some(cur) = &self.active else {
            return;
        };
        if cur.id != id {
            return;
        }
        self.active = None;
        self.failed.insert(id);
        self.pending.push_back(PlannerAction::CloseActivePath {
            id,
            reason: reason.to_string(),
        });
        self.next_dial_idx = 0;
        self.next_dial_ready_ms = Some(now_ms);
        self.first_non_p2p_start_ms = None;
        self.advance_dial_wave(now_ms);
    }

    /// Drains all queued planner actions in FIFO order.
    pub fn drain_actions(&mut self) -> Vec<PlannerAction> {
        self.pending.drain(..).collect()
    }

    /// Returns the earliest timestamp at which [`Self::tick`] has timer work pending.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if !self.started {
            return None;
        }
        if let Some(active) = &self.active {
            let active_key = sort_key(active);
            let has_better = self
                .candidates
                .iter()
                .any(|c| sort_key(c) < active_key && !self.in_flight.contains(&c.id));
            if !has_better {
                return None;
            }
            let dwell_ready = self
                .pin_since_ms
                .saturating_add(self.config.min_pin_dwell_ms);
            let probe_ready = self
                .last_fall_up_probe_ms
                .saturating_add(self.config.fall_up_probe_interval_ms);
            return Some(dwell_ready.max(probe_ready));
        }

        if self.config.max_in_flight > 0 && self.in_flight.len() >= self.config.max_in_flight {
            return None;
        }

        let next_cand = self.candidates[self.next_dial_idx..]
            .iter()
            .find(|c| !self.failed.contains(&c.id) && !self.in_flight.contains(&c.id))?;
        let mut deadline = self.next_dial_ready_ms?;
        if next_cand.provider == ProviderId::P2p
            && let Some(first_ms) = self.first_non_p2p_start_ms
        {
            deadline = deadline.max(first_ms.saturating_add(self.config.p2p_cold_delay_ms));
        }
        Some(deadline)
    }

    fn advance_dial_wave(&mut self, now_ms: u64) {
        while self.next_dial_idx < self.candidates.len() {
            let cand = self.candidates[self.next_dial_idx].clone();
            if self.failed.contains(&cand.id) || self.in_flight.contains(&cand.id) {
                self.next_dial_idx += 1;
                continue;
            }
            if self.config.max_in_flight > 0 && self.in_flight.len() >= self.config.max_in_flight {
                return;
            }
            if cand.provider == ProviderId::P2p
                && let Some(first_ms) = self.first_non_p2p_start_ms
            {
                let p2p_ready = first_ms.saturating_add(self.config.p2p_cold_delay_ms);
                if now_ms < p2p_ready {
                    self.next_dial_ready_ms = Some(p2p_ready);
                    return;
                }
            }
            let Some(ready_ms) = self.next_dial_ready_ms else {
                return;
            };
            if now_ms < ready_ms {
                return;
            }
            if cand.provider != ProviderId::P2p && self.first_non_p2p_start_ms.is_none() {
                self.first_non_p2p_start_ms = Some(now_ms);
            }
            self.in_flight.insert(cand.id);
            self.next_dial_idx += 1;
            self.next_dial_ready_ms =
                Some(now_ms.saturating_add(self.config.happy_eyeballs_stagger_ms));
            self.pending.push_back(PlannerAction::DialCandidate(cand));
            return;
        }

        if self.in_flight.is_empty() && self.active.is_none() {
            self.pending
                .push_back(PlannerAction::AllCandidatesExhausted);
        }
    }

    fn cancel_other_in_flight(&mut self, winner_id: usize) {
        let to_cancel: Vec<usize> = self
            .in_flight
            .iter()
            .copied()
            .filter(|id| *id != winner_id)
            .collect();
        for other in to_cancel {
            self.in_flight.remove(&other);
            self.pending
                .push_back(PlannerAction::CancelCandidate(other));
        }
    }
}

/// Canonical deterministic sort key for [`CandidateEndpoint`] ranking.
///
/// `operator` routes come first, ahead of every rung. Next come `preferred` Last-Known-Good
/// candidates, then `ProviderId` rung, then source tier (`signed` `0`, `committed` `1`, no source
/// `2`), then prioritize `iroh://v2` ahead of v1 `iroh://<id>` within [`ProviderId::P2p`] and
/// `/v2/relay` ahead of `/v1/relay` within [`ProviderId::Relay`], then literal IP hosts before DNS
/// hostnames, breaking ties by `id`.
#[must_use]
pub fn sort_key(c: &CandidateEndpoint) -> (u8, u8, u8, u8, u8, bool, usize) {
    let operator = c.source == Some(RouteSource::Operator);
    (
        u8::from(!operator),
        u8::from(!c.preferred),
        c.provider.rank(),
        match c.source {
            Some(RouteSource::Operator | RouteSource::Signed) => 0,
            Some(RouteSource::Committed) => 1,
            None => 2,
        },
        u8::from(
            (c.provider == ProviderId::Relay && !crate::pairing::is_v2_relay_hint(&c.addr))
                || (c.provider == ProviderId::P2p && !crate::pairing::is_v2_p2p_hint(&c.addr)),
        ),
        !c.is_numeric_host,
        c.id,
    )
}

/// Sorts `candidates` in place using [`sort_key`].
pub fn sort_candidates(candidates: &mut [CandidateEndpoint]) {
    candidates.sort_by_key(sort_key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_by_provider_rung_then_numeric_host_priority() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Relay, "wss://relay.example/v1/relay"),
            CandidateEndpoint::new(2, ProviderId::Direct, "host.local:7000"),
            CandidateEndpoint::new(3, ProviderId::Direct, "192.168.1.20:7000"),
            CandidateEndpoint::new(4, ProviderId::Direct, "[fe80::1]:7000"),
            CandidateEndpoint::new(5, ProviderId::Local, "/run/tendril.sock"),
        ];
        let planner = PathPlanner::new(PathPolicyConfig::default(), cands);
        let ids: Vec<usize> = planner.candidates().iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![5, 3, 4, 2, 1]);
        assert!(!is_numeric_host_addr("[::1]garbage"));
        assert!(!is_numeric_host_addr("[::1]:abc"));
        assert!(is_numeric_host_addr("[::1]:7000"));
        assert!(is_numeric_host_addr("[::1]"));
        assert!(is_numeric_host_addr(
            "wt://192.168.1.10:4433?certhash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(is_numeric_host_addr("wt://[fd00::1]:4433"));
        assert!(!is_numeric_host_addr(
            "wt://peer.example:4433?certhash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
    }

    fn ids_sorted(mut cands: Vec<CandidateEndpoint>) -> Vec<usize> {
        sort_candidates(&mut cands);
        cands.iter().map(|c| c.id).collect()
    }

    fn src(id: usize, provider: ProviderId, addr: &str, source: RouteSource) -> CandidateEndpoint {
        CandidateEndpoint::new(id, provider, addr).with_source(Some(source))
    }

    #[test]
    fn operator_relay_beats_signed_direct() {
        let cands = vec![
            src(
                1,
                ProviderId::Direct,
                "192.168.1.20:7000",
                RouteSource::Signed,
            ),
            src(
                2,
                ProviderId::Relay,
                "wss://relay.example/v1/relay",
                RouteSource::Operator,
            ),
            src(
                3,
                ProviderId::Local,
                "/run/tendril.sock",
                RouteSource::Committed,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![2, 3, 1]);
    }

    #[test]
    fn operator_routes_keep_rung_v2_and_numeric_order() {
        let cands = vec![
            src(
                1,
                ProviderId::Relay,
                "wss://relay.example/v1/relay",
                RouteSource::Operator,
            ),
            src(
                2,
                ProviderId::Relay,
                "wss://relay.example/v2/relay",
                RouteSource::Operator,
            ),
            src(
                3,
                ProviderId::Direct,
                "host.local:7000",
                RouteSource::Operator,
            ),
            src(
                4,
                ProviderId::Direct,
                "10.0.0.1:7000",
                RouteSource::Operator,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![4, 3, 2, 1]);
    }

    #[test]
    fn signed_hostname_relay_beats_committed_ip_relay_in_a_rung() {
        let cands = vec![
            src(
                1,
                ProviderId::Relay,
                "wss://198.51.100.10/v2/relay",
                RouteSource::Committed,
            ),
            src(
                2,
                ProviderId::Relay,
                "wss://relay.example/v2/relay",
                RouteSource::Signed,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![2, 1]);
    }

    #[test]
    fn signed_source_beats_committed_before_v2_preference() {
        let cands = vec![
            src(
                1,
                ProviderId::Relay,
                "wss://relay.example/v2/relay",
                RouteSource::Committed,
            ),
            src(
                2,
                ProviderId::Relay,
                "wss://other.example/v1/relay",
                RouteSource::Signed,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![2, 1]);
    }

    #[test]
    fn signed_lan_direct_beats_committed_relay() {
        let cands = vec![
            src(
                1,
                ProviderId::Relay,
                "wss://relay.example/v2/relay",
                RouteSource::Committed,
            ),
            src(
                2,
                ProviderId::Direct,
                "192.168.1.20:7000",
                RouteSource::Signed,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![2, 1]);
    }

    #[test]
    fn signed_then_committed_then_uri_hints_in_one_rung() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Direct, "10.0.0.1:7000"),
            src(
                2,
                ProviderId::Direct,
                "host.local:7000",
                RouteSource::Committed,
            ),
            src(
                3,
                ProviderId::Direct,
                "host2.local:7000",
                RouteSource::Signed,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![3, 2, 1]);
    }

    #[test]
    fn candidates_without_source_sort_as_before() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Relay, "wss://198.51.100.10/v2/relay"),
            CandidateEndpoint::new(2, ProviderId::Relay, "wss://relay.example/v2/relay"),
            CandidateEndpoint::new(3, ProviderId::Direct, "host.local:7000"),
        ];
        assert_eq!(ids_sorted(cands), vec![3, 1, 2]);
    }

    #[test]
    fn stagger_p2p_cold_delay_pin_dwell_fall_up_and_close_on_fault() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Direct, "192.168.1.10:7000"),
            CandidateEndpoint::new(2, ProviderId::P2p, "node-p2p"),
            CandidateEndpoint::new(3, ProviderId::Relay, "wss://198.51.100.10/v1/relay"),
        ];
        let mut planner = PathPlanner::new(PathPolicyConfig::default(), cands);
        planner.start(0);
        let a0 = planner.drain_actions();
        assert!(matches!(&a0[..], [PlannerAction::DialCandidate(c)] if c.id == 1));

        // Direct fails at t = 100 -> advances to P2p which honors 500ms cold delay from t = 0.
        planner.on_dial_failed(1, "refused", 100);
        assert!(planner.drain_actions().is_empty());

        planner.tick(500);
        let a_p2p = planner.drain_actions();
        assert!(matches!(&a_p2p[..], [PlannerAction::DialCandidate(c)] if c.id == 2));

        // P2p fails at t = 550 -> immediately dials Relay.
        planner.on_dial_failed(2, "timeout", 550);
        let a_rel = planner.drain_actions();
        assert!(matches!(&a_rel[..], [PlannerAction::DialCandidate(c)] if c.id == 3));

        planner.on_dial_succeeded(3, 600);
        let act_rel = planner.drain_actions();
        assert!(matches!(&act_rel[..], [PlannerAction::ActivatePath(c)] if c.id == 3));
        assert_eq!(planner.active_candidate().unwrap().id, 3);

        // Before min_pin_dwell_ms (10_000 ms), no fall-up probes start.
        planner.tick(9_000);
        assert!(planner.drain_actions().is_empty());

        // After fall_up_probe_interval_ms (30_000 ms), probes highest-priority Direct candidate.
        planner.tick(31_000);
        let probe = planner.drain_actions();
        assert!(matches!(&probe[..], [PlannerAction::ProbeBetterPath(c)] if c.id == 1));

        // Direct probe succeeds -> closes Relay and switches active path to Direct.
        planner.on_dial_succeeded(1, 31_050);
        let switch = planner.drain_actions();
        assert!(matches!(
            &switch[..],
            [
                PlannerAction::CloseActivePath { id: 3, .. },
                PlannerAction::ActivatePath(c)
            ] if c.id == 1
        ));
        assert_eq!(planner.active_candidate().unwrap().id, 1);

        // Fault on active Direct closes Direct and fails over to Relay (skipping failed P2p/Direct).
        planner.on_active_fault(1, "eof", 32_000);
        let failover = planner.drain_actions();
        assert!(matches!(
            &failover[..],
            [
                PlannerAction::CloseActivePath { id: 1, .. },
                PlannerAction::DialCandidate(c)
            ] if c.id == 3
        ));
    }

    #[test]
    fn relay_v2_precedes_relay_v1_even_against_numeric_v1_and_preempts_on_fall_up() {
        let sorted_only = PathPlanner::new(
            PathPolicyConfig::default(),
            vec![
                CandidateEndpoint::new(1, ProviderId::Relay, "wss://198.51.100.10/v1/relay"),
                CandidateEndpoint::new(2, ProviderId::Relay, "wss://relay.example/v2/relay"),
                CandidateEndpoint::new(3, ProviderId::Broker, "broker+wss://198.51.100.20/b"),
                CandidateEndpoint::new(4, ProviderId::P2p, "node-p2p"),
            ],
        );
        let sorted_ids: Vec<usize> = sorted_only.candidates().iter().map(|c| c.id).collect();
        assert_eq!(sorted_ids, vec![4, 2, 1, 3]);

        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Relay, "wss://198.51.100.10/v1/relay"),
            CandidateEndpoint::new(2, ProviderId::Relay, "wss://relay.example/v2/relay"),
            CandidateEndpoint::new(3, ProviderId::Broker, "broker+wss://198.51.100.20/b"),
        ];
        let mut planner = PathPlanner::new(PathPolicyConfig::default(), cands);
        let ids: Vec<usize> = planner.candidates().iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![2, 1, 3]);

        // /v2/relay starts at t=0; /v1/relay staggers at t=250.
        planner.start(0);
        let a0 = planner.drain_actions();
        assert!(matches!(&a0[..], [PlannerAction::DialCandidate(c)] if c.id == 2));
        assert_eq!(planner.next_deadline_ms(), Some(250));

        planner.tick(250);
        let a1 = planner.drain_actions();
        assert!(matches!(&a1[..], [PlannerAction::DialCandidate(c)] if c.id == 1));

        // /v1/relay succeeds at t=270 -> /v2/relay (in-flight) is cancelled and /v1/relay activates.
        planner.on_dial_succeeded(1, 270);
        let act = planner.drain_actions();
        assert!(matches!(
            &act[..],
            [
                PlannerAction::CancelCandidate(2),
                PlannerAction::ActivatePath(c)
            ] if c.id == 1
        ));

        // After dwell + fall-up interval, /v2/relay is probed and preempts /v1/relay.
        assert_eq!(planner.next_deadline_ms(), Some(30_270));
        planner.tick(30_270);
        let probe = planner.drain_actions();
        assert!(matches!(&probe[..], [PlannerAction::ProbeBetterPath(c)] if c.id == 2));

        planner.on_dial_succeeded(2, 30_300);
        let switch = planner.drain_actions();
        assert!(matches!(
            &switch[..],
            [
                PlannerAction::CloseActivePath { id: 1, .. },
                PlannerAction::ActivatePath(c)
            ] if c.id == 2
        ));
    }

    #[test]
    fn next_deadline_ms_tracks_stagger_p2p_cold_delay_fall_up_and_exhaustion() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Direct, "192.168.1.10:7000"),
            CandidateEndpoint::new(2, ProviderId::P2p, "node-p2p"),
        ];
        let mut planner = PathPlanner::new(PathPolicyConfig::default(), cands);
        assert_eq!(planner.next_deadline_ms(), None);

        // Starting launches Direct at t=0; next candidate is P2p with 500 ms cold delay.
        planner.start(0);
        let _ = planner.drain_actions();
        assert_eq!(planner.next_deadline_ms(), Some(500));

        // Direct fails at t=100; P2p still respects 500 ms cold delay.
        planner.on_dial_failed(1, "refused", 100);
        assert!(planner.drain_actions().is_empty());
        assert_eq!(planner.next_deadline_ms(), Some(500));

        planner.tick(500);
        let a_p2p = planner.drain_actions();
        assert!(matches!(&a_p2p[..], [PlannerAction::DialCandidate(c)] if c.id == 2));
        // No more undialed candidates while P2p is in flight.
        assert_eq!(planner.next_deadline_ms(), None);

        // P2p fails -> AllCandidatesExhausted, no pending timers.
        planner.on_dial_failed(2, "timeout", 600);
        assert!(matches!(
            &planner.drain_actions()[..],
            [PlannerAction::AllCandidatesExhausted]
        ));
        assert_eq!(planner.next_deadline_ms(), None);

        // Empty planner also reports None after start.
        let mut empty = PathPlanner::new(PathPolicyConfig::default(), Vec::new());
        assert_eq!(empty.next_deadline_ms(), None);
        empty.start(0);
        assert!(matches!(
            &empty.drain_actions()[..],
            [PlannerAction::AllCandidatesExhausted]
        ));
        assert_eq!(empty.next_deadline_ms(), None);

        // Stagger timer between two Direct candidates.
        let two_direct = vec![
            CandidateEndpoint::new(1, ProviderId::Direct, "192.168.1.10:7000"),
            CandidateEndpoint::new(2, ProviderId::Direct, "192.168.1.11:7000"),
        ];
        let mut stagger = PathPlanner::new(PathPolicyConfig::default(), two_direct);
        stagger.start(100);
        let _ = stagger.drain_actions();
        assert_eq!(stagger.next_deadline_ms(), Some(350));
        stagger.tick(350);
        assert!(matches!(
            &stagger.drain_actions()[..],
            [PlannerAction::DialCandidate(c)] if c.id == 2
        ));
        assert_eq!(stagger.next_deadline_ms(), None);
    }

    #[test]
    fn preferred_lkg_beats_higher_rung_without_outranking_operator() {
        let cands = vec![
            src(
                1,
                ProviderId::Direct,
                "192.168.1.20:7000",
                RouteSource::Signed,
            ),
            src(
                2,
                ProviderId::Relay,
                "wss://relay.example/v2/relay",
                RouteSource::Signed,
            )
            .with_preferred(true),
            src(
                3,
                ProviderId::Broker,
                "broker+wss://op.example/b",
                RouteSource::Operator,
            ),
        ];
        assert_eq!(ids_sorted(cands), vec![3, 2, 1]);
    }

    #[test]
    fn max_in_flight_caps_concurrency_and_disarms_deadline_until_slot_frees() {
        let cands = vec![
            CandidateEndpoint::new(1, ProviderId::Direct, "10.0.0.1:7000"),
            CandidateEndpoint::new(2, ProviderId::Direct, "10.0.0.2:7000"),
            CandidateEndpoint::new(3, ProviderId::Relay, "wss://relay.example/v2/relay"),
        ];
        let mut planner = PathPlanner::new(PathPolicyConfig::low_power(), cands);
        planner.start(0);
        let a0 = planner.drain_actions();
        assert!(matches!(&a0[..], [PlannerAction::DialCandidate(c)] if c.id == 1));
        assert_eq!(planner.next_deadline_ms(), Some(250));

        planner.tick(250);
        let a1 = planner.drain_actions();
        assert!(matches!(&a1[..], [PlannerAction::DialCandidate(c)] if c.id == 2));
        // Two in flight at low_power max_in_flight = 2: no timer spin deadline until a slot frees.
        assert_eq!(planner.next_deadline_ms(), None);
        planner.tick(600);
        assert!(planner.drain_actions().is_empty());

        // Candidate 1 fails after the stagger window already elapsed -> candidate 3 launches now.
        planner.on_dial_failed(1, "timeout", 600);
        let a2 = planner.drain_actions();
        assert!(matches!(&a2[..], [PlannerAction::DialCandidate(c)] if c.id == 3));
        assert_eq!(planner.next_deadline_ms(), None);
    }

    #[test]
    fn iroh_v2_precedes_v1_iroh_across_same_source_tier() {
        let cands = vec![
            src(
                1,
                ProviderId::P2p,
                "iroh://k51qzi5uqu5dl?relay=https://relay.example.com",
                RouteSource::Signed,
            ),
            src(
                2,
                ProviderId::P2p,
                "iroh://v2?relay=https://relay.example.com",
                RouteSource::Signed,
            ),
            src(
                3,
                ProviderId::P2p,
                "iroh://operatorv1?addr=192.0.2.10:11204",
                RouteSource::Operator,
            ),
        ];
        // Operator precedes Signed; within Signed, iroh://v2 precedes v1 iroh://.
        assert_eq!(ids_sorted(cands), vec![3, 2, 1]);

        let unattributed = vec![
            CandidateEndpoint::new(10, ProviderId::P2p, "iroh://v1node?addr=192.0.2.10:11204"),
            CandidateEndpoint::new(11, ProviderId::P2p, "iroh://v2?relay=https://relay.example"),
        ];
        assert_eq!(ids_sorted(unattributed), vec![11, 10]);
    }

    #[test]
    fn session_route_classifies_peers_and_hints_without_address_fields() {
        let lan_ips = [
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            "fd12::1".parse().unwrap(),
            "::ffff:192.168.1.10".parse().unwrap(),
        ];
        for ip in lan_ips {
            let route = SessionRoute::from_peer(ProviderId::Direct, Some(ip), false);
            assert_eq!(route.path_class, PairingPathKind::Lan, "ip={ip}");
            let local = SessionRoute::from_peer(ProviderId::Local, Some(ip), false);
            assert_eq!(local.path_class, PairingPathKind::Lan);
        }

        let remote_ips = [
            "100.64.0.1".parse().unwrap(),
            "198.51.100.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "64:ff9b::c633:640a".parse().unwrap(),
        ];
        for ip in remote_ips {
            let route = SessionRoute::from_peer(ProviderId::Direct, Some(ip), false);
            assert_eq!(route.path_class, PairingPathKind::Remote, "ip={ip}");
        }
        assert_eq!(
            SessionRoute::from_peer(ProviderId::Direct, None, false).path_class,
            PairingPathKind::Remote
        );
        for prov in [
            ProviderId::Overlay,
            ProviderId::P2p,
            ProviderId::Relay,
            ProviderId::Broker,
        ] {
            assert_eq!(
                SessionRoute::from_peer(prov, Some("127.0.0.1".parse().unwrap()), false).path_class,
                PairingPathKind::Remote,
                "prov={prov:?}"
            );
        }

        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, Some("wt://127.0.0.1:4433"), false)
                .path_class,
            PairingPathKind::Lan
        );
        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, Some("wt://192.168.1.5:4433"), false)
                .path_class,
            PairingPathKind::Lan
        );
        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, Some("direct:10.0.0.1:7000"), false)
                .path_class,
            PairingPathKind::Lan
        );
        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, Some("wt://localhost:4433"), false)
                .path_class,
            PairingPathKind::Remote
        );
        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, Some("wt://example.com:4433"), false)
                .path_class,
            PairingPathKind::Remote
        );
        assert_eq!(
            SessionRoute::from_hint(ProviderId::Direct, None, false).path_class,
            PairingPathKind::Remote
        );
        for non_lan in [
            "local:/tmp/s",
            "wt://[fd00:ec2::254]:4433",
            "wt://127.0.0.1:0",
        ] {
            assert_eq!(
                SessionRoute::from_hint(ProviderId::Direct, Some(non_lan), false).path_class,
                PairingPathKind::Remote,
                "hint={non_lan}"
            );
        }

        let route = SessionRoute::from_peer(ProviderId::P2p, None, true);
        let json: serde_json::Value = serde_json::to_value(route).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["path_class", "provider", "upgraded"]);
        assert_eq!(json["provider"], "p2p");
        assert_eq!(json["path_class"], "remote");
        assert_eq!(json["upgraded"], true);

        for prov in [
            ProviderId::Local,
            ProviderId::Direct,
            ProviderId::Overlay,
            ProviderId::P2p,
            ProviderId::Relay,
            ProviderId::Broker,
        ] {
            assert_eq!(ProviderId::parse(prov.as_str()), Some(prov));
            for cls in [PairingPathKind::Lan, PairingPathKind::Remote] {
                for upgraded in [false, true] {
                    let sr = SessionRoute {
                        provider: prov,
                        path_class: cls,
                        upgraded,
                    };
                    assert_eq!(SessionRoute::from_packed(sr.to_packed()), sr);
                }
            }
        }
        assert_eq!(ProviderId::parse("unknown"), None);
    }
}
