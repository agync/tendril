//! Grant delivery over `0x02` and the grant a client holds (`spec/grants-v1.md` Section 6),
//! over Wire v1 and v2.

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::{
    Grant, GrantUnsigned, RevocationList, sign_crl, sign_grant, verify_grant_with_chain,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::session::{GrantRestore, SessionAction, SessionMachine, SessionPeer};
use tendril_core::v2::{V2SessionAction, V2SessionInitiator, V2SessionResponder};

const NOW: u64 = 1_795_564_800;
const HOUR: u64 = 3600;
const SECRET: [u8; 32] = [0x66; 32];
const WIRES: [u8; 2] = [1, 2];

fn identity(seed: u8) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([seed; 32]),
        SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
    )
}

/// Records `peer` on `roster` as a confirmed client.
fn admit(roster: &mut Roster, peer: &EndpointIdentity) {
    roster
        .record_pending_pair(
            *peer.static_key().public_bytes(),
            Some(peer.signing_key().public_key().clone()),
            "Peer".into(),
            "cli".into(),
            "sas".into(),
        )
        .unwrap();
    roster.confirm_peer(&peer.device_id(), Some("sas")).unwrap();
}

/// Records `peer` on `roster` as a pinned host.
fn pin(roster: &mut Roster, peer: &EndpointIdentity) {
    roster
        .insert_pinned_host(
            peer.host_id().to_string(),
            "Host".into(),
            *peer.static_key().public_bytes(),
            Some(peer.signing_key().public_key().clone()),
            peer.rotation_seq(),
            vec![],
        )
        .unwrap();
}

struct World {
    host: EndpointIdentity,
    cli: EndpointIdentity,
    hosts: Roster,
    clients: Roster,
}

impl World {
    fn new() -> Self {
        let (host, cli) = (identity(0x11), identity(0x22));
        let (mut hosts, mut clients) = (Roster::new(), Roster::new());
        admit(&mut hosts, &cli);
        pin(&mut clients, &host);
        let secrets = V2PeerSecrets::new(SECRET, [0x77; 32]);
        hosts
            .set_peer_v2_secrets(&cli.device_id(), secrets.clone())
            .unwrap();
        clients
            .set_peer_v2_secrets(host.host_id(), secrets)
            .unwrap();
        Self {
            host,
            cli,
            hosts,
            clients,
        }
    }

    fn mint(&mut self, caps: &[&str], now: u64, ttl: u64) -> Grant {
        let caps = caps.iter().map(ToString::to_string).collect();
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&now.to_be_bytes());
        nonce[8..].copy_from_slice(&ttl.to_be_bytes());
        self.hosts
            .mint_grant(
                &self.host,
                &self.cli.device_id(),
                caps,
                now,
                now + ttl,
                nonce,
            )
            .unwrap()
    }

    fn held(&self, now: u64) -> Option<Grant> {
        self.clients
            .held_grant(self.host.host_id(), &self.cli.device_id(), now)
    }

    fn store(&mut self, grant: &Grant, now: u64) -> Result<bool, CoreError> {
        self.clients.store_held_grant(
            self.host.host_id(),
            &self.cli.device_id(),
            grant.clone(),
            now,
        )
    }
}

/// How the client presents a grant at connect.
enum Present<'a> {
    Nothing,
    Held(&'a Grant),
    Explicit(&'a Grant),
}

enum Link {
    V1(Box<SessionMachine>, Box<SessionMachine>),
    V2(Box<V2SessionInitiator>, Box<V2SessionResponder>),
}

/// What one side saw in the frames it received.
#[derive(Default)]
struct Received {
    updated: Vec<Grant>,
    rejected: Vec<&'static str>,
    data: Vec<Vec<u8>>,
}

impl Received {
    fn v1(actions: Vec<SessionAction>) -> Self {
        let mut seen = Self::default();
        for action in actions {
            match action {
                SessionAction::GrantUpdated(g) => seen.updated.push(g),
                SessionAction::GrantRejected { reason } => seen.rejected.push(reason),
                SessionAction::AppData(d) => seen.data.push(d),
                _ => {}
            }
        }
        seen
    }

    fn v2(actions: Vec<V2SessionAction>) -> Self {
        let mut seen = Self::default();
        for action in actions {
            match action {
                V2SessionAction::GrantUpdated(g) => seen.updated.push(g),
                V2SessionAction::GrantRejected { reason } => seen.rejected.push(reason),
                V2SessionAction::AppData(d) => seen.data.push(d),
                _ => {}
            }
        }
        seen
    }
}

fn v1_bytes(actions: &[SessionAction]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            SessionAction::WriteBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

fn v2_bytes(actions: &[V2SessionAction]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            V2SessionAction::WriteBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

impl Link {
    fn connect(
        wire: u8,
        world: &mut World,
        present: &Present<'_>,
        now: u64,
    ) -> Result<Self, CoreError> {
        Self::connect_at(wire, world, present, now, now).map(|(link, _)| link)
    }

    /// Connects with the client's clock at `now` and the host's at `host_now`; also returns
    /// what the host saw in `msg3`.
    fn connect_at(
        wire: u8,
        world: &mut World,
        present: &Present<'_>,
        now: u64,
        host_now: u64,
    ) -> Result<(Self, Received), CoreError> {
        let explicit = match present {
            Present::Explicit(grant) => Some((*grant).clone()),
            _ => None,
        };
        let host_id = world.host.host_id().to_string();
        if wire == 1 {
            let mut i = SessionMachine::new_initiator(&world.cli, host_id, explicit, None, None)?;
            if let Present::Held(grant) = present {
                i.set_held_grant((*grant).clone())?;
            }
            let mut r = SessionMachine::new_responder(&world.host, None)?;
            let m1 = v1_bytes(&i.start()?);
            let m2 = v1_bytes(&r.feed_bytes(&m1, host_now, 1, &mut world.hosts)?);
            let m3 = v1_bytes(&i.feed_bytes(&m2, now, 2, &mut world.clients)?);
            let seen = Received::v1(r.feed_bytes(&m3, host_now, 3, &mut world.hosts)?);
            assert!(i.is_established() && r.is_established());
            Ok((Self::V1(Box::new(i), Box::new(r)), seen))
        } else {
            let mut i = V2SessionInitiator::new(&world.cli, host_id, SECRET, explicit, None)?;
            if let Present::Held(grant) = present {
                i.set_held_grant((*grant).clone())?;
            }
            let mut r = V2SessionResponder::new(&world.host)?;
            let m1 = v2_bytes(&i.start(now)?);
            let m2 = v2_bytes(&r.feed_bytes(&m1, host_now, 1, &mut world.hosts)?);
            let m3 = v2_bytes(&i.feed_bytes(&m2, now, 2, &mut world.clients)?);
            let seen = Received::v2(r.feed_bytes(&m3, host_now, 3, &mut world.hosts)?);
            assert!(i.is_established() && r.is_established());
            Ok((Self::V2(Box::new(i), Box::new(r)), seen))
        }
    }

    /// The host delivers `grant`; returns the frame bytes and the undo token.
    fn deliver(
        &mut self,
        world: &World,
        grant: &Grant,
        now: u64,
    ) -> Result<(Vec<u8>, GrantRestore), CoreError> {
        match self {
            Self::V1(_, r) => r
                .deliver_grant(grant, now, 10, &world.hosts)
                .map(|(a, undo)| (v1_bytes(&a), undo)),
            Self::V2(_, r) => r
                .deliver_grant(grant, now, 10, &world.hosts)
                .map(|(a, undo)| (v2_bytes(&a), undo)),
        }
    }

    /// A `0x02` frame sent without any host-side check, as a faulty or hostile host might.
    fn send_raw_grant(&mut self, grant: &Grant) -> Vec<u8> {
        match self {
            Self::V1(_, r) => v1_bytes(&r.send_grant(grant, 10).unwrap()),
            Self::V2(_, r) => v2_bytes(&r.seal_grant(grant, 10).unwrap()),
        }
    }

    fn send_data(&mut self, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::V1(_, r) => v1_bytes(&r.send_data(payload, 11).unwrap()),
            Self::V2(_, r) => v2_bytes(&r.seal_data(payload, 11).unwrap()),
        }
    }

    fn client_receives(&mut self, world: &mut World, bytes: &[u8], now: u64) -> Received {
        self.client_feed(world, bytes, now).unwrap()
    }

    fn client_feed(
        &mut self,
        world: &mut World,
        bytes: &[u8],
        now: u64,
    ) -> Result<Received, CoreError> {
        let roster = &mut world.clients;
        match self {
            Self::V1(i, _) => i.feed_bytes(bytes, now, 12, roster).map(Received::v1),
            Self::V2(i, _) => i.feed_bytes(bytes, now, 12, roster).map(Received::v2),
        }
    }

    fn host_feed(
        &mut self,
        world: &mut World,
        bytes: &[u8],
        now: u64,
    ) -> Result<Received, CoreError> {
        let roster = &mut world.hosts;
        match self {
            Self::V1(_, r) => r.feed_bytes(bytes, now, 12, roster).map(Received::v1),
            Self::V2(_, r) => r.feed_bytes(bytes, now, 12, roster).map(Received::v2),
        }
    }

    /// The client's periodic check: no action, and at most one rejection to take.
    fn client_tick(&mut self, world: &World, now: u64) -> Result<Option<&'static str>, CoreError> {
        let roster = &world.clients;
        match self {
            Self::V1(i, _) => assert!(i.tick(now, 12, roster)?.is_empty()),
            Self::V2(i, _) => assert!(i.tick(now, 12, roster)?.is_empty()),
        }
        let reason = match self {
            Self::V1(i, _) => i.take_rejected_grant(),
            Self::V2(i, _) => i.take_rejected_grant(),
        };
        Ok(reason)
    }

    fn host_tick(&mut self, world: &World, now: u64) -> Result<Option<&'static str>, CoreError> {
        let roster = &world.hosts;
        match self {
            Self::V1(_, r) => assert!(r.tick(now, 12, roster)?.is_empty()),
            Self::V2(_, r) => assert!(r.tick(now, 12, roster)?.is_empty()),
        }
        let reason = match self {
            Self::V1(_, r) => r.take_rejected_grant(),
            Self::V2(_, r) => r.take_rejected_grant(),
        };
        Ok(reason)
    }

    fn client_sends_grant(&mut self, grant: &Grant) -> Vec<u8> {
        match self {
            Self::V1(i, _) => v1_bytes(&i.send_grant(grant, 10).unwrap()),
            Self::V2(i, _) => v2_bytes(&i.seal_grant(grant, 10).unwrap()),
        }
    }

    fn client_rekeys(&mut self) -> Vec<u8> {
        match self {
            Self::V1(i, _) => v1_bytes(&i.send_rekey(10).unwrap()),
            Self::V2(i, _) => v2_bytes(&i.seal_rekey(10).unwrap()),
        }
    }

    fn host_rekeys(&mut self) -> Vec<u8> {
        match self {
            Self::V1(_, r) => v1_bytes(&r.send_rekey(10).unwrap()),
            Self::V2(_, r) => v2_bytes(&r.seal_rekey(10).unwrap()),
        }
    }

    fn client_sends_list(&mut self, list: &RevocationList) -> Vec<u8> {
        match self {
            Self::V1(i, _) => v1_bytes(&i.send_revocation(list, 10).unwrap()),
            Self::V2(i, _) => v2_bytes(&i.seal_revocation(list, 10).unwrap()),
        }
    }

    fn host_sends_list(&mut self, list: &RevocationList) -> Vec<u8> {
        match self {
            Self::V1(_, r) => v1_bytes(&r.send_revocation(list, 10).unwrap()),
            Self::V2(_, r) => v2_bytes(&r.seal_revocation(list, 10).unwrap()),
        }
    }

    /// Data flows both ways.
    fn assert_open(&mut self, world: &mut World, now: u64, case: &str) {
        let down = self.send_data(b"down");
        let seen = self.client_receives(world, &down, now);
        assert_eq!(seen.data, vec![b"down".to_vec()], "{case}");
        let up = match self {
            Self::V1(i, _) => v1_bytes(&i.send_data(b"up", 11).unwrap()),
            Self::V2(i, _) => v2_bytes(&i.seal_data(b"up", 11).unwrap()),
        };
        let seen = self.host_feed(world, &up, now).unwrap();
        assert_eq!(seen.data, vec![b"up".to_vec()], "{case}");
    }

    fn restore(&mut self, undo: GrantRestore) {
        match self {
            Self::V1(_, r) => r.restore_grant(undo),
            Self::V2(_, r) => r.restore_grant(undo),
        }
    }

    fn take_ignored(&mut self) -> Option<CoreError> {
        match self {
            Self::V1(i, _) => i.take_ignored_grant(),
            Self::V2(i, _) => i.take_ignored_grant(),
        }
    }

    fn host_allows(&self, world: &World, cap: &str, now: u64) -> bool {
        match self {
            Self::V1(_, r) => r.authorize(cap, now, &world.hosts).0.is_ok(),
            Self::V2(_, r) => r.authorize(cap, now, &world.hosts).0.is_ok(),
        }
    }

    fn client_allows(&self, world: &World, cap: &str, now: u64) -> bool {
        match self {
            Self::V1(i, _) => i.authorize(cap, now, &world.clients).0.is_ok(),
            Self::V2(i, _) => i.authorize(cap, now, &world.clients).0.is_ok(),
        }
    }

    fn host_grant(&self) -> Option<&Grant> {
        match self {
            Self::V1(_, r) => r.active_grant(),
            Self::V2(_, r) => r.active_grant(),
        }
    }

    fn client_grant(&self) -> Option<&Grant> {
        match self {
            Self::V1(i, _) => i.active_grant(),
            Self::V2(i, _) => i.active_grant(),
        }
    }
}

#[test]
fn a_delivered_grant_authorizes_the_host_at_once_and_reaches_the_client() {
    for wire in WIRES {
        let mut world = World::new();
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        assert!(!link.host_allows(&world, "notes.sync", NOW));
        let grant = world.mint(&["notes.sync"], NOW, HOUR);
        let (frame, _) = link.deliver(&world, &grant, NOW).unwrap();
        assert!(link.host_allows(&world, "notes.sync", NOW), "wire {wire}");

        let seen = link.client_receives(&mut world, &frame, NOW);
        assert_eq!(seen.updated, vec![grant.clone()]);
        assert!(link.client_allows(&world, "notes.sync", NOW));
        assert_eq!(link.take_ignored(), None);
    }
}

#[test]
fn a_stored_grant_is_presented_on_the_next_connect() {
    for wire in WIRES {
        let mut world = World::new();
        assert_eq!(world.held(NOW), None);
        let grant = world.mint(&["notes.sync"], NOW, HOUR);
        assert_eq!(world.store(&grant, NOW), Ok(true));
        assert_eq!(world.store(&grant, NOW), Ok(false), "identical grant");
        let held = world.held(NOW).expect("held grant");
        assert_eq!(held, grant);

        let link = Link::connect(wire, &mut world, &Present::Held(&held), NOW).unwrap();
        assert!(link.host_allows(&world, "notes.sync", NOW), "wire {wire}");
        assert!(link.client_allows(&world, "notes.sync", NOW));
        assert_eq!(link.client_grant(), Some(&grant));
    }
}

#[test]
fn only_a_grant_that_passes_every_check_is_selected() {
    let mut world = World::new();
    let grant = world.mint(&["notes.sync"], NOW, HOUR);
    world.store(&grant, NOW).unwrap();
    let cli = world.cli.device_id();
    let host_id = world.host.host_id().to_string();

    // At least 60 s must be left.
    assert!(world.held(NOW + HOUR - 60).is_some());
    assert_eq!(world.held(NOW + HOUR - 59), None);
    // Another device, another host.
    assert_eq!(world.clients.held_grant(&host_id, "other", NOW), None);
    assert_eq!(world.clients.held_grant("other", &cli, NOW), None);

    // A nonce the stored CRL lists.
    let crl = world
        .hosts
        .revoke_nonce(&world.host, &grant.nonce, NOW)
        .unwrap();
    let mut listed = world.clients.clone();
    listed
        .ingest_crl(crl, &host_id, world.host.signing_key().public_key())
        .unwrap();
    assert_eq!(listed.held_grant(&host_id, &cli, NOW), None);

    // A revoked host.
    world.clients.revoke_peer(&host_id).unwrap();
    assert_eq!(world.held(NOW), None);
    assert_eq!(
        world.store(&grant, NOW),
        Err(CoreError::PeerRevoked(host_id))
    );
}

#[test]
fn a_grant_that_does_not_verify_is_never_stored() {
    let mut world = World::new();
    let good = world.mint(&["notes.sync"], NOW, HOUR);

    let mut tampered = good.clone();
    tampered.caps = vec!["shell.run".into()];
    assert!(world.store(&tampered, NOW).is_err());

    let other = identity(0x55);
    let mut unsigned = good.unsigned();
    unsigned.issuer = other.host_id().to_string();
    let foreign = sign_grant(unsigned, other.signing_key()).unwrap();
    assert!(world.store(&foreign, NOW).is_err());

    assert!(world.store(&good, NOW + HOUR).is_err(), "expired");
    assert_eq!(world.held(NOW), None);
}

#[test]
fn an_expired_held_grant_connects_without_one_and_delivery_fixes_it() {
    for wire in WIRES {
        let mut world = World::new();
        let old = world.mint(&["notes.sync"], NOW, 100);
        let later = NOW + 200;

        // Chosen before the dial, expired by the time the hello is built.
        let mut link = Link::connect(wire, &mut world, &Present::Held(&old), later).unwrap();
        assert_eq!(link.client_grant(), None, "wire {wire}");
        assert_eq!(link.host_grant(), None);
        assert!(!link.host_allows(&world, "notes.sync", later));

        let new = world.mint(&["notes.sync"], later, HOUR);
        let (frame, _) = link.deliver(&world, &new, later).unwrap();
        assert!(link.host_allows(&world, "notes.sync", later));
        link.client_receives(&mut world, &frame, later);
        assert!(link.client_allows(&world, "notes.sync", later));
    }
}

#[test]
fn a_held_grant_signed_before_a_host_rotation_is_left_out_of_the_hello() {
    for wire in WIRES {
        let mut world = World::new();
        let old = world.mint(&["notes.sync"], NOW, HOUR);
        world.store(&old, NOW).unwrap();
        world
            .host
            .rotate(
                StaticKeypair::from_scalar([0x43; 32]),
                SigningKeypair::from_seed([0x44; 32]),
                NOW,
            )
            .unwrap();
        // The client still pins the old key, so the grant passes before the dial.
        let held = world.held(NOW).expect("held before rotation is seen");

        let mut link = Link::connect(wire, &mut world, &Present::Held(&held), NOW).unwrap();
        assert_eq!(link.client_grant(), None, "wire {wire}");
        assert!(!link.host_allows(&world, "notes.sync", NOW));
        assert_eq!(world.held(NOW), None, "old-key grant");

        let new = world.mint(&["notes.sync"], NOW + 1, HOUR);
        let (frame, _) = link.deliver(&world, &new, NOW + 1).unwrap();
        link.client_receives(&mut world, &frame, NOW + 1);
        assert!(link.host_allows(&world, "notes.sync", NOW + 1));
        assert!(link.client_allows(&world, "notes.sync", NOW + 1));
    }
}

#[test]
fn an_explicit_grant_wins_over_the_held_one() {
    let mut world = World::new();
    let held = world.mint(&["notes.sync"], NOW, HOUR);
    let explicit = world.mint(&["notes.read"], NOW + 1, HOUR);
    let mut init = SessionMachine::new_initiator(
        &world.cli,
        world.host.host_id(),
        Some(explicit.clone()),
        None,
        None,
    )
    .unwrap();
    init.set_held_grant(held).unwrap();
    assert_eq!(init.active_grant(), Some(&explicit));
}

/// Rebuilds `roster` from its stored form after `edit`, for states no public call produces.
fn edited(roster: &Roster, edit: impl FnOnce(&mut serde_json::Value)) -> Roster {
    let mut json = serde_json::to_value(roster).unwrap();
    edit(&mut json);
    serde_json::from_value(json).unwrap()
}

#[test]
fn delivery_refuses_a_peer_the_roster_no_longer_admits() {
    type Change = fn(&mut World, &str);
    let changes: [(&str, Change); 6] = [
        ("revoked", |w, id| w.hosts.revoke_peer(id).unwrap()),
        ("listed", |w, id| {
            let mut list = w
                .hosts
                .revoke_nonce(&w.host, "unrelated", NOW)
                .unwrap()
                .unsigned();
            list.seq += 1;
            list.revoked_devices.push(id.to_string());
            let list = sign_crl(list, w.host.signing_key()).unwrap();
            w.hosts = edited(&w.hosts, |json| {
                let issuer = w.host.host_id();
                json["crls"][issuer] = serde_json::to_value(&list).unwrap();
            });
        }),
        ("pending", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                json["entries"][id]["state"] = "pending".into();
            });
        }),
        ("removed", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                json["entries"].as_object_mut().unwrap().remove(id);
            });
        }),
        ("sibling", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                let mut other = json["entries"][id].clone();
                let static_pub = *StaticKeypair::from_scalar([0x33; 32]).public_bytes();
                other["static_pub"] = serde_json::to_value(static_pub).unwrap();
                other["device_id"] = "sibling".into();
                other["state"] = "revoked".into();
                json["entries"]["sibling"] = other;
            });
        }),
        ("anchor", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                let signing_pub = json["entries"][id]["signing_pub"].clone();
                json["trust_anchors"]["anchor"] = serde_json::json!({
                    "anchor_id": "anchor",
                    "signing_pub": signing_pub,
                    "state": "revoked",
                });
            });
        }),
    ];
    for wire in WIRES {
        for (name, change) in changes {
            let mut world = World::new();
            let grant = world.mint(&["notes.sync"], NOW, HOUR);
            let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
            let admitted = world.hosts.clone();
            let id = world.cli.device_id();
            change(&mut world, &id);

            let err = link.deliver(&world, &grant, NOW).map(|_| ()).unwrap_err();
            let expected = match name {
                "pending" => matches!(err, CoreError::PeerPending(_)),
                "removed" => matches!(err, CoreError::PeerNotFound(_)),
                _ => matches!(err, CoreError::PeerRevoked(_)),
            };
            assert!(expected, "wire {wire} {name}: {err}");
            assert_eq!(link.host_grant(), None, "wire {wire} {name}");
            assert!(!link.host_allows(&world, "notes.sync", NOW));

            // No frame was sealed: the next one still decrypts.
            world.hosts = admitted;
            let data = link.send_data(b"after");
            let seen = link.client_receives(&mut world, &data, NOW);
            assert_eq!(seen.data, vec![b"after".to_vec()], "wire {wire} {name}");
        }
    }
}

#[test]
fn delivery_refuses_a_grant_that_does_not_verify_for_the_peer() {
    for wire in WIRES {
        let mut world = World::new();
        let good = world.mint(&["notes.sync"], NOW, HOUR);
        let mut unsigned = good.unsigned();
        unsigned.subject = "someone".into();
        let other = sign_grant(unsigned, world.host.signing_key()).unwrap();
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        assert!(matches!(
            link.deliver(&world, &other, NOW),
            Err(CoreError::GrantDenied(_))
        ));
        assert!(matches!(
            link.deliver(&world, &good, NOW + HOUR),
            Err(CoreError::GrantDenied(_))
        ));
        assert_eq!(link.host_grant(), None, "wire {wire}");
    }
}

#[test]
fn a_renewal_installs_after_the_old_grant_has_lapsed() {
    for wire in WIRES {
        let mut world = World::new();
        let old = world.mint(&["notes.sync"], NOW, 100);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        link.deliver(&world, &old, NOW).unwrap();
        let later = NOW + 200;
        let new = world.mint(&["notes.sync"], later, HOUR);
        link.deliver(&world, &new, later).unwrap();
        assert!(link.host_allows(&world, "notes.sync", later), "wire {wire}");
    }
}

#[test]
fn a_client_ignores_a_delivered_grant_that_does_not_verify() {
    for wire in WIRES {
        let mut world = World::new();
        let kept = world.mint(&["notes.sync"], NOW, HOUR);
        let good = world.mint(&["notes.read"], NOW + 1, HOUR);

        let mut other_subject = good.unsigned();
        other_subject.subject = "someone".into();
        let other_subject = sign_grant(other_subject, world.host.signing_key()).unwrap();
        let other = identity(0x55);
        let other_issuer = sign_grant(
            GrantUnsigned {
                issuer: other.host_id().to_string(),
                ..good.unsigned()
            },
            other.signing_key(),
        )
        .unwrap();
        let lapsed = sign_grant(
            GrantUnsigned {
                not_before: "2026-11-24T23:00:00Z".into(),
                not_after: "2026-11-24T23:59:59Z".into(),
                nonce: b64url_encode(&[9; 16]),
                ..good.unsigned()
            },
            world.host.signing_key(),
        )
        .unwrap();

        let mut link = Link::connect(wire, &mut world, &Present::Held(&kept), NOW).unwrap();
        for (n, bad) in [other_subject, other_issuer, lapsed].iter().enumerate() {
            let frame = link.send_raw_grant(bad);
            let seen = link.client_receives(&mut world, &frame, NOW);
            assert!(seen.updated.is_empty(), "wire {wire}");
            assert_eq!(link.client_grant(), Some(&kept));
            // Only the first one of a session is reported.
            assert_eq!(link.take_ignored().is_some(), n == 0, "wire {wire}");
            assert_eq!(link.take_ignored(), None);
        }
        let data = link.send_data(b"still open");
        let seen = link.client_receives(&mut world, &data, NOW);
        assert_eq!(seen.data, vec![b"still open".to_vec()]);
        assert!(link.client_allows(&world, "notes.sync", NOW));
    }
}

#[test]
fn a_dialed_session_cannot_deliver_a_grant() {
    let mut world = World::new();
    let grant = world.mint(&["notes.sync"], NOW, HOUR);
    let mut link = Link::connect(1, &mut world, &Present::Nothing, NOW).unwrap();
    let Link::V1(init, _) = &mut link else {
        unreachable!()
    };
    let res = init
        .deliver_grant(&grant, NOW, 10, &world.clients)
        .map(drop);
    assert!(matches!(res, Err(CoreError::NotReady(_))), "{res:?}");
    assert_eq!(init.active_grant(), None);

    // The v2 runtime holds no machine after the handshake and asks the peer.
    let res = SessionPeer::Host(world.host.host_id()).check_delivery(
        &grant,
        &world.cli.device_id(),
        world.host.host_id(),
        world.host.signing_key().public_key(),
        NOW,
        &world.clients,
    );
    assert!(matches!(res, Err(CoreError::NotReady(_))), "{res:?}");
}

#[test]
fn a_failed_write_restores_the_previous_grant_but_not_over_a_newer_one() {
    for wire in WIRES {
        let mut world = World::new();
        let first = world.mint(&["notes.sync"], NOW, HOUR);
        let second = world.mint(&["notes.read"], NOW + 1, HOUR);
        let third = world.mint(&["notes.write"], NOW + 2, HOUR);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();

        let (_, undo) = link.deliver(&world, &first, NOW).unwrap();
        link.restore(undo);
        assert_eq!(link.host_grant(), None, "wire {wire}");

        link.deliver(&world, &first, NOW).unwrap();
        let (_, undo) = link.deliver(&world, &second, NOW + 1).unwrap();
        link.restore(undo);
        assert_eq!(link.host_grant(), Some(&first));

        let (_, undo) = link.deliver(&world, &second, NOW + 1).unwrap();
        link.deliver(&world, &third, NOW + 2).unwrap();
        link.restore(undo);
        assert_eq!(link.host_grant(), Some(&third));
    }
}

#[test]
fn replacing_a_grant_does_not_revoke_the_earlier_one() {
    let mut world = World::new();
    let wide = world.mint(&["notes.read", "notes.write"], NOW, HOUR);
    let narrow = world.mint(&["notes.read"], NOW + 1, HOUR);
    let mut link = Link::connect(1, &mut world, &Present::Nothing, NOW).unwrap();
    link.deliver(&world, &wide, NOW).unwrap();
    link.deliver(&world, &narrow, NOW + 1).unwrap();
    assert!(!link.host_allows(&world, "notes.write", NOW + 1));

    // A v2 connect raises the wire floor of both entries.
    let (hosts, clients) = (world.hosts.clone(), world.clients.clone());
    for wire in WIRES {
        let link = Link::connect(wire, &mut world, &Present::Explicit(&wide), NOW + 2).unwrap();
        assert!(link.host_allows(&world, "notes.write", NOW + 2));
    }

    let crl = world
        .hosts
        .revoke_nonce(&world.host, &wide.nonce, NOW + 3)
        .unwrap();
    let key = world.host.signing_key().public_key().clone();
    let res = verify_grant_with_chain(
        &wide,
        &world.cli.device_id(),
        world.host.host_id(),
        NOW + 3,
        Some(&crl),
        |_| Some(key.clone()),
    );
    assert!(matches!(res, Err(CoreError::GrantDenied(_))));
    for wire in WIRES {
        (world.hosts, world.clients) = (hosts.clone(), clients.clone());
        world.revoke(&wide.nonce, NOW + 3);
        let link = Link::connect(wire, &mut world, &Present::Explicit(&wide), NOW + 3).unwrap();
        assert_eq!(link.host_grant(), None, "wire {wire}");
        assert!(!link.host_allows(&world, "notes.write", NOW + 3));
    }
}

#[test]
fn held_and_minted_grants_of_a_two_way_pair_stay_apart() {
    let (a, b) = (identity(0x11), identity(0x22));
    let (mut at_a, mut at_b) = (Roster::new(), Roster::new());
    admit(&mut at_a, &b);
    pin(&mut at_a, &b);
    admit(&mut at_b, &a);
    let id = b.device_id();

    let mint = |roster: &mut Roster, issuer: &EndpointIdentity, subject: &str, now, ttl, n| {
        roster
            .mint_grant(
                issuer,
                subject,
                vec!["notes.sync".into()],
                now,
                now + ttl,
                [n; 16],
            )
            .unwrap()
    };
    let minted = mint(&mut at_a, &a, &id, NOW, HOUR, 1);
    let held = mint(&mut at_b, &b, &a.device_id(), NOW, 100, 2);
    assert_eq!(
        at_a.store_held_grant(&id, &a.device_id(), held.clone(), NOW),
        Ok(true)
    );
    assert_eq!(at_a.get(&id).unwrap().grants, vec![minted.clone(), held]);

    // Storing replaces the held grant and leaves the minted one.
    let renewed = mint(&mut at_b, &b, &a.device_id(), NOW + 1, 100, 3);
    at_a.store_held_grant(&id, &a.device_id(), renewed.clone(), NOW + 1)
        .unwrap();
    assert_eq!(
        at_a.get(&id).unwrap().grants,
        vec![minted.clone(), renewed.clone()]
    );

    // Minting drops this peer's expired copies and leaves the held grant, expired or not.
    let next = mint(&mut at_a, &a, &id, NOW + 2 * HOUR, HOUR, 4);
    assert_eq!(at_a.get(&id).unwrap().grants, vec![renewed, next]);
}

#[test]
fn minting_keeps_the_newest_copies_that_have_not_expired() {
    let mut world = World::new();
    let id = world.cli.device_id();
    // The host is also a client of this peer. The grant it holds is no copy.
    let theirs = {
        let mut roster = Roster::new();
        admit(&mut roster, &world.host);
        let me = world.host.device_id();
        let caps = vec!["notes.sync".into()];
        roster
            .mint_grant(&world.cli, &me, caps, NOW, NOW + 50, [1; 16])
            .unwrap()
    };
    world
        .hosts
        .store_held_grant(&id, &world.host.device_id(), theirs.clone(), NOW)
        .unwrap();
    let copies = |world: &World| {
        let mut grants = world.hosts.get(&id).unwrap().grants.clone();
        let all = grants.len();
        grants.retain(|g| *g != theirs);
        assert_eq!(grants.len() + 1, all, "the held grant is gone");
        grants
    };

    let short = world.mint(&["notes.sync"], NOW, 100);
    let mut minted: Vec<Grant> = (1..8)
        .map(|n| world.mint(&["notes.sync"], NOW + n, HOUR))
        .collect();
    minted.insert(0, short);
    assert_eq!(copies(&world), minted);

    // The expired copy makes room, and then the oldest one does.
    minted.push(world.mint(&["notes.sync"], NOW + 100, HOUR));
    assert_eq!(copies(&world), minted[1..]);
    for n in 0..50 {
        minted.push(world.mint(&["notes.sync"], NOW + 101 + n, HOUR));
    }
    assert_eq!(copies(&world), minted[minted.len() - 8..]);
}

/// A host that this device never paired with as a client goes by its host id. Under a custom one
/// it can take no grant; the default one is its device id.
#[test]
fn a_peer_known_only_as_a_host_takes_a_grant_only_by_its_device_id() {
    for wire in WIRES {
        for label in [None, Some("laptop")] {
            let mut world = World::new();
            if let Some(label) = label {
                world.cli = world.cli.with_host_id(label);
            }
            let id = world.cli.host_id().to_string();
            world.hosts = Roster::new();
            pin(&mut world.hosts, &world.cli);
            let secrets = V2PeerSecrets::new(SECRET, [0x77; 32]);
            world.hosts.set_peer_v2_secrets(&id, secrets).unwrap();
            let caps = vec!["notes.sync".into()];
            let grant = world
                .hosts
                .mint_grant(&world.host, &id, caps, NOW, NOW + HOUR, [5; 16])
                .unwrap();

            let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
            let delivered = link.deliver(&world, &grant, NOW);
            if label.is_none() {
                let (frame, _) = delivered.unwrap();
                let seen = link.client_receives(&mut world, &frame, NOW);
                assert_eq!(seen.updated, [grant], "wire {wire}");
                continue;
            }
            let err = delivered.map(|_| ()).unwrap_err();
            assert!(matches!(err, CoreError::PeerNotFound(_)), "{err}");
            assert!(err.to_string().contains("only as a host"), "{err}");
            assert_eq!(link.host_grant(), None, "wire {wire}");
        }
    }
}

/// The JSON size limit of a delivered grant.
const LARGEST: usize = 32 * 1024;

/// A grant for `world.cli` whose JSON has `len` bytes.
fn sized(world: &World, len: usize) -> Grant {
    let with = |filler: usize| {
        let caps = vec![format!("notes.sync:{}", "x".repeat(filler)), "a.b".into()];
        world
            .hosts
            .clone()
            .mint_grant(
                &world.host,
                &world.cli.device_id(),
                caps,
                NOW,
                NOW + HOUR,
                [6; 16],
            )
            .unwrap()
    };
    let size = |grant: &Grant| serde_json::to_vec(grant).unwrap().len();
    let grant = with(1 + len - size(&with(1)));
    assert_eq!(size(&grant), len);
    grant
}

#[test]
fn a_grant_past_the_size_limit_is_used_but_not_delivered_or_held() {
    for wire in WIRES {
        let mut world = World::new();
        let fits = sized(&world, LARGEST);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        let (frame, _) = link.deliver(&world, &fits, NOW).unwrap();
        let seen = link.client_receives(&mut world, &frame, NOW);
        assert_eq!(seen.updated, std::slice::from_ref(&fits), "wire {wire}");
        assert_eq!(world.store(&fits, NOW), Ok(true));
        assert_eq!(world.held(NOW), Some(fits.clone()));
        let present = Present::Held(&fits);
        let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
        assert!(link.host_allows(&world, "a.b", NOW), "wire {wire}");

        let large = sized(&world, LARGEST + 1);
        let refused = link.deliver(&world, &large, NOW).map(|_| ()).unwrap_err();
        assert!(
            matches!(refused, CoreError::FrameTooLarge { .. }),
            "wire {wire}: {refused}"
        );
        assert_eq!(link.host_grant(), Some(&fits));
        // Another host can still send one.
        let frame = link.send_raw_grant(&large);
        let seen = link.client_receives(&mut world, &frame, NOW);
        assert_eq!(seen.updated, std::slice::from_ref(&large), "wire {wire}");
        assert!(link.client_allows(&world, "a.b", NOW));
        assert!(matches!(
            world.store(&large, NOW),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert_eq!(world.held(NOW), Some(fits));

        // One that is stored already is left out.
        let host_id = world.host.host_id().to_string();
        world.clients = edited(&world.clients, |json| {
            json["entries"][&host_id]["grants"] = serde_json::json!([large]);
        });
        assert_eq!(world.held(NOW), None, "wire {wire}");
        let present = Present::Held(&large);
        let link = Link::connect(wire, &mut world, &present, NOW).unwrap();
        assert_eq!(link.client_grant(), None, "wire {wire}");
    }
}

#[test]
fn a_host_named_like_this_device_keeps_held_and_minted_grants_apart() {
    let cli = identity(0x22);
    let local = cli.device_id();
    let host = identity(0x11).with_host_id(local.as_str());
    let (mut hosts, mut clients) = (Roster::new(), Roster::new());
    admit(&mut hosts, &cli);
    pin(&mut clients, &host);
    let mint = |roster: &mut Roster, issuer: &EndpointIdentity, ttl: u64, n| {
        roster
            .mint_grant(
                issuer,
                &local,
                vec!["notes.sync".into()],
                NOW,
                NOW + ttl,
                [n; 16],
            )
            .unwrap()
    };
    // Minted by this device on the host's entry: by its ids it reads as a held one.
    let minted = mint(&mut clients, &cli, HOUR, 1);
    let first = mint(&mut hosts, &host, 100, 2);
    assert_eq!(minted.issuer, first.issuer);
    assert_eq!(minted.subject, first.subject);

    assert_eq!(
        clients.store_held_grant(&local, &local, first.clone(), NOW),
        Ok(true)
    );
    assert_eq!(
        clients.store_held_grant(&local, &local, first.clone(), NOW),
        Ok(false)
    );
    assert_eq!(clients.held_grant(&local, &local, NOW), Some(first));

    let second = mint(&mut hosts, &host, HOUR, 3);
    clients
        .store_held_grant(&local, &local, second.clone(), NOW)
        .unwrap();
    assert_eq!(
        clients.held_grant(&local, &local, NOW),
        Some(second.clone())
    );
    assert_eq!(clients.get(&local).unwrap().grants, vec![minted, second]);
}

#[test]
fn a_stale_or_foreign_restore_token_does_nothing() {
    for wire in WIRES {
        let mut world = World::new();
        let first = world.mint(&["notes.sync"], NOW, HOUR);
        let second = world.mint(&["notes.read"], NOW + 1, HOUR);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();

        // The same grant is current again, but from a later delivery.
        let (_, stale) = link.deliver(&world, &first, NOW).unwrap();
        link.deliver(&world, &second, NOW + 1).unwrap();
        link.deliver(&world, &first, NOW + 1).unwrap();
        link.restore(stale);
        assert_eq!(link.host_grant(), Some(&first), "wire {wire} stale");

        // The same grant delivered on another session.
        let mut other = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        let (_, foreign) = other.deliver(&world, &first, NOW).unwrap();
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        link.deliver(&world, &first, NOW).unwrap();
        link.restore(foreign);
        assert_eq!(link.host_grant(), Some(&first), "wire {wire} foreign");
    }
}

#[test]
fn delivery_to_a_two_way_peer_works_until_either_entry_is_revoked() {
    // Host ids that sort before and after `dev_`.
    for label in ["alpha", "laptop"] {
        for wire in WIRES {
            for revoke_label in [false, true] {
                let mut world = World::new();
                world.cli = identity(0x22).with_host_id(label);
                pin(&mut world.hosts, &world.cli);
                let grant = world.mint(&["notes.sync"], NOW, HOUR);
                let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
                let (frame, _) = link
                    .deliver(&world, &grant, NOW)
                    .unwrap_or_else(|err| panic!("{label} wire {wire}: {err}"));
                link.client_receives(&mut world, &frame, NOW);
                assert!(link.host_allows(&world, "notes.sync", NOW));
                assert!(link.client_allows(&world, "notes.sync", NOW));

                let target = if revoke_label {
                    label.to_string()
                } else {
                    world.cli.device_id()
                };
                world.hosts.revoke_peer(&target).unwrap();
                assert!(!link.host_allows(&world, "notes.sync", NOW));
                assert!(matches!(
                    link.deliver(&world, &grant, NOW),
                    Err(CoreError::PeerRevoked(_))
                ));
                assert!(Link::connect(wire, &mut world, &Present::Nothing, NOW).is_err());
            }
        }
    }
}

/// `parent`'s subject `delegate` grants this world's client what `parent` covers.
fn delegated(world: &World, delegate: &EndpointIdentity, parent: &Grant) -> Grant {
    sign_grant(
        GrantUnsigned {
            issuer: delegate.host_id().to_string(),
            subject: world.cli.device_id(),
            caps: vec!["notes.sync".into()],
            nonce: b64url_encode(&[5; 16]),
            delegated_from: vec![parent.clone()],
            ..parent.unsigned()
        },
        delegate.signing_key(),
    )
    .unwrap()
}

#[test]
fn a_delegated_grant_is_held_when_the_client_knows_the_delegate() {
    for wire in WIRES {
        let mut world = World::new();
        let delegate = identity(0x55);
        admit(&mut world.hosts, &delegate);
        let parent = world
            .hosts
            .mint_grant(
                &world.host,
                &delegate.device_id(),
                vec!["pair.mint".into(), "notes.sync".into()],
                NOW,
                NOW + HOUR,
                [4; 16],
            )
            .unwrap();
        let child = delegated(&world, &delegate, &parent);
        assert!(world.store(&child, NOW).is_err(), "unknown delegate");

        admit(&mut world.clients, &delegate);
        assert_eq!(world.store(&child, NOW), Ok(true));
        assert_eq!(world.held(NOW), Some(child.clone()));
        let link = Link::connect(wire, &mut world, &Present::Held(&child), NOW).unwrap();
        assert!(link.host_allows(&world, "notes.sync", NOW), "wire {wire}");

        // Its root is the host, so a later direct grant replaces it.
        let direct = world.mint(&["notes.sync"], NOW + 1, HOUR);
        world.store(&direct, NOW + 1).unwrap();
        let host_id = world.host.host_id();
        assert_eq!(world.clients.get(host_id).unwrap().grants, vec![direct]);
    }
}

#[test]
fn an_enrolment_token_is_neither_held_nor_delivered() {
    for wire in WIRES {
        for (uses, machine) in [(Some(1), None), (None, Some(true))] {
            let mut world = World::new();
            let token = sign_grant(
                GrantUnsigned {
                    uses,
                    machine,
                    ..world.mint(&["notes.sync"], NOW, HOUR).unsigned()
                },
                world.host.signing_key(),
            )
            .unwrap();
            assert!(world.store(&token, NOW).is_err(), "{uses:?} {machine:?}");

            let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
            assert!(link.deliver(&world, &token, NOW).is_err());
            let frame = link.send_raw_grant(&token);
            let seen = link.client_receives(&mut world, &frame, NOW);
            assert!(seen.updated.is_empty());
            assert_eq!(link.client_grant(), None, "wire {wire}");
            assert!(link.take_ignored().is_some());
        }
    }
}

#[test]
fn a_listed_nonce_a_revoked_anchor_or_sibling_stops_storing() {
    for case in ["nonce", "anchor", "sibling"] {
        let mut world = World::new();
        let grant = world.mint(&["notes.sync"], NOW, HOUR);
        let host_id = world.host.host_id().to_string();
        match case {
            "nonce" => {
                let crl = world
                    .hosts
                    .revoke_nonce(&world.host, &grant.nonce, NOW)
                    .unwrap();
                world
                    .clients
                    .ingest_crl(crl, &host_id, world.host.signing_key().public_key())
                    .unwrap();
            }
            "anchor" => {
                world.clients = edited(&world.clients, |json| {
                    let signing_pub = json["entries"][&host_id]["signing_pub"].clone();
                    json["trust_anchors"]["anchor"] = serde_json::json!({
                        "anchor_id": "anchor",
                        "signing_pub": signing_pub,
                        "state": "revoked",
                    });
                });
            }
            _ => {
                world.clients = edited(&world.clients, |json| {
                    let mut other = json["entries"][&host_id].clone();
                    let static_pub = *StaticKeypair::from_scalar([0x33; 32]).public_bytes();
                    other["static_pub"] = serde_json::to_value(static_pub).unwrap();
                    other["device_id"] = "sibling".into();
                    other["state"] = "revoked".into();
                    json["entries"]["sibling"] = other;
                });
            }
        }
        assert!(world.store(&grant, NOW).is_err(), "{case}");
        assert_eq!(world.held(NOW), None, "{case}");
        assert!(world.clients.get(&host_id).unwrap().grants.is_empty());
    }
}

#[test]
fn delivery_refuses_a_grant_whose_nonce_is_listed() {
    for wire in WIRES {
        let mut world = World::new();
        let grant = world.mint(&["notes.sync"], NOW, HOUR);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        world
            .hosts
            .revoke_nonce(&world.host, &grant.nonce, NOW)
            .unwrap();
        assert!(matches!(
            link.deliver(&world, &grant, NOW),
            Err(CoreError::GrantDenied(_))
        ));
        assert_eq!(link.host_grant(), None, "wire {wire}");
    }
}

#[test]
fn a_stored_held_grant_adds_no_field_a_0_5_reader_does_not_know() {
    const ROSTER: [&str; 7] = [
        "entries",
        "crls",
        "trust_anchors",
        "burned_enrollment_nonces",
        "local_routes",
        "pending_hosts",
        "refusal_policy",
    ];
    const ENTRY: [&str; 19] = [
        "device_id",
        "name",
        "kind",
        "static_pub",
        "signing_pub",
        "rotation_seq",
        "state",
        "last_pairing_sas",
        "sas_required",
        "grants",
        "relay_hints",
        "min_wire_version",
        "v2_secrets",
        "routes",
        "route_meta",
        "approved_signed",
        "refusal",
        "origin",
        "rotation_fork_seq",
    ];
    const GRANT: [&str; 11] = [
        "v",
        "issuer",
        "subject",
        "caps",
        "not_before",
        "not_after",
        "nonce",
        "delegated_from",
        "uses",
        "machine",
        "sig",
    ];
    fn only(value: &serde_json::Value, known: &[&str]) {
        for key in value.as_object().expect("object").keys() {
            assert!(known.contains(&key.as_str()), "{key}");
        }
    }
    let mut world = World::new();
    let grant = world.mint(&["notes.sync"], NOW, HOUR);
    world.store(&grant, NOW).unwrap();

    let json = serde_json::to_value(&world.clients).unwrap();
    only(&json, &ROSTER);
    let entry = &json["entries"][world.host.host_id()];
    only(entry, &ENTRY);
    only(&entry["grants"][0], &GRANT);

    world.clients = serde_json::from_value(json).unwrap();
    assert_eq!(world.held(NOW), Some(grant));
}

#[test]
fn minting_keeps_the_expired_held_grant_of_a_host_named_like_this_device() {
    let cli = identity(0x22);
    let local = cli.device_id();
    let host = identity(0x11).with_host_id(local.as_str());
    let (mut hosts, mut clients) = (Roster::new(), Roster::new());
    admit(&mut hosts, &cli);
    pin(&mut clients, &host);
    let mint = |roster: &mut Roster, issuer: &EndpointIdentity, from: u64, to: u64, n| {
        roster
            .mint_grant(issuer, &local, vec!["notes.sync".into()], from, to, [n; 16])
            .unwrap()
    };
    let held = mint(&mut hosts, &host, NOW, NOW + 100, 1);
    clients
        .store_held_grant(&local, &local, held.clone(), NOW)
        .unwrap();
    mint(&mut clients, &cli, NOW, NOW + 100, 2);

    let next = mint(&mut clients, &cli, NOW + 200, NOW + HOUR, 3);
    assert_eq!(clients.get(&local).unwrap().grants, vec![held, next]);
}

#[test]
fn a_restore_token_is_stale_once_the_peer_presents_a_grant() {
    for wire in WIRES {
        let mut world = World::new();
        let grant = world.mint(&["notes.sync"], NOW, HOUR);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        let (_, undo) = link.deliver(&world, &grant, NOW).unwrap();

        // The client sends the same grant back over `0x02`.
        match &mut link {
            Link::V1(i, r) => {
                let frame = v1_bytes(&i.send_grant(&grant, 10).unwrap());
                r.feed_bytes(&frame, NOW, 11, &mut world.hosts).unwrap();
            }
            Link::V2(i, r) => {
                let frame = v2_bytes(&i.seal_grant(&grant, 10).unwrap());
                r.feed_bytes(&frame, NOW, 11, &mut world.hosts).unwrap();
            }
        }
        link.restore(undo);
        assert_eq!(link.host_grant(), Some(&grant), "wire {wire}");
    }
}

const CAPS: [&str; 5] = [
    "session.open",
    "notes.sync",
    "notes.read",
    "pair.mint",
    "shell.run",
];

fn assert_host_denies_all(link: &Link, world: &World, now: u64, case: &str) {
    assert_eq!(link.host_grant(), None, "{case}");
    for cap in CAPS {
        assert!(!link.host_allows(world, cap, now), "{case}: {cap}");
    }
}

/// Changes one field of a good grant and signs it again with the host key.
fn resigned(world: &World, edit: impl FnOnce(&mut GrantUnsigned)) -> Grant {
    let mut unsigned = world.clone_mint().unsigned();
    edit(&mut unsigned);
    sign_grant(unsigned, world.host.signing_key()).unwrap()
}

impl World {
    /// A good grant that leaves no trace on the host's roster.
    fn clone_mint(&self) -> Grant {
        let caps = vec!["notes.sync".into(), "notes.read".into()];
        self.hosts
            .clone()
            .mint_grant(
                &self.host,
                &self.cli.device_id(),
                caps,
                NOW,
                NOW + HOUR,
                [8; 16],
            )
            .unwrap()
    }

    /// Lists `nonce` on the host only.
    fn revoke(&mut self, nonce: &str, now: u64) -> RevocationList {
        self.hosts.revoke_nonce(&self.host, nonce, now).unwrap()
    }

    /// A grant of a delegate that both sides know.
    fn mint_delegated(&mut self) -> (EndpointIdentity, Grant) {
        let delegate = identity(0x55);
        admit(&mut self.hosts, &delegate);
        admit(&mut self.clients, &delegate);
        let parent = self
            .hosts
            .mint_grant(
                &self.host,
                &delegate.device_id(),
                vec!["pair.mint".into(), "notes.sync".into()],
                NOW,
                NOW + HOUR,
                [4; 16],
            )
            .unwrap();
        let child = delegated(self, &delegate, &parent);
        (delegate, child)
    }
}

type Failing = (&'static str, &'static str, fn(&mut World) -> Grant);

/// Every way a presented grant can fail on the host: a name, the reason reported, the grant.
const FAILING: [Failing; 9] = [
    ("nonce listed on the host only", "grant_denied", |w| {
        let grant = w.clone_mint();
        w.revoke(&grant.nonce, NOW);
        grant
    }),
    ("expired", "grant_denied", |w| {
        resigned(w, |g| {
            g.not_before = "2026-11-24T23:00:00Z".into();
            g.not_after = "2026-11-25T00:00:00Z".into();
        })
    }),
    ("not valid yet", "grant_denied", |w| {
        resigned(w, |g| g.not_before = "2026-11-25T00:00:31Z".into())
    }),
    ("bad signature", "invalid_signature", |w| {
        let mut grant = w.clone_mint();
        grant.caps.push("shell.run".into());
        grant
    }),
    ("wrong issuer", "grant_denied", |w| {
        let other = identity(0x55);
        let mut unsigned = w.clone_mint().unsigned();
        unsigned.issuer = other.host_id().to_string();
        sign_grant(unsigned, other.signing_key()).unwrap()
    }),
    ("wrong subject", "grant_denied", |w| {
        resigned(w, |g| g.subject = identity(0x56).device_id())
    }),
    ("delegate revoked", "grant_denied", |w| {
        let (delegate, grant) = w.mint_delegated();
        w.hosts.revoke_peer(&delegate.device_id()).unwrap();
        grant
    }),
    ("parent nonce listed", "grant_denied", |w| {
        let (_, grant) = w.mint_delegated();
        w.revoke(&grant.delegated_from[0].nonce.clone(), NOW);
        grant
    }),
    ("wider than its parent", "delegation_denied", |w| {
        let (delegate, grant) = w.mint_delegated();
        let mut unsigned = grant.unsigned();
        unsigned.caps.push("shell.run".into());
        sign_grant(unsigned, delegate.signing_key()).unwrap()
    }),
];

#[test]
fn a_presented_grant_that_fails_counts_as_no_grant() {
    for wire in WIRES {
        for (name, reason, make) in FAILING {
            let case = format!("wire {wire} {name}");
            let mut world = World::new();
            let bad = make(&mut world);
            let (mut link, seen) =
                Link::connect_at(wire, &mut world, &Present::Explicit(&bad), NOW, NOW)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
            assert_eq!(seen.rejected, [reason], "{case}");
            assert_host_denies_all(&link, &world, NOW, &case);
            assert_eq!(link.host_tick(&world, NOW), Ok(None), "{case}: once");

            // The peer can do what it can do without a grant, and a good one works at once.
            let (mut plain, seen) =
                Link::connect_at(wire, &mut world, &Present::Nothing, NOW, NOW).unwrap();
            assert!(seen.rejected.is_empty());
            for link in [&mut link, &mut plain] {
                link.assert_open(&mut world, NOW, &case);
                let good = world.mint(&["notes.sync"], NOW, HOUR);
                let frame = link.client_sends_grant(&good);
                let seen = link.host_feed(&mut world, &frame, NOW).unwrap();
                assert_eq!(seen.updated, [good], "{case}");
                assert!(link.host_allows(&world, "notes.sync", NOW), "{case}");
                assert!(!link.host_allows(&world, "shell.run", NOW), "{case}");
            }
        }
    }
}

#[test]
fn a_failed_grant_over_0x02_leaves_the_earlier_one() {
    for wire in WIRES {
        for (name, reason, make) in FAILING {
            for earlier in [None, Some("notes.write")] {
                let case = format!("wire {wire} {name} {earlier:?}");
                let mut world = World::new();
                let kept = earlier.map(|cap| world.mint(&[cap], NOW, HOUR));
                let bad = make(&mut world);
                let present = kept.as_ref().map_or(Present::Nothing, Present::Explicit);
                let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();

                let frame = link.client_sends_grant(&bad);
                let seen = link
                    .host_feed(&mut world, &frame, NOW)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(seen.rejected, [reason], "{case}");
                assert!(seen.updated.is_empty(), "{case}");
                assert_eq!(link.host_grant(), kept.as_ref(), "{case}");
                for cap in CAPS {
                    assert!(!link.host_allows(&world, cap, NOW), "{case}: {cap}");
                }
                assert_eq!(
                    link.host_allows(&world, "notes.write", NOW),
                    kept.is_some(),
                    "{case}"
                );
                assert_eq!(link.host_tick(&world, NOW), Ok(None), "{case}");
                link.assert_open(&mut world, NOW, &case);
            }
        }
    }
}

/// `not_before` allows 30 s of skew, `not_after` none.
#[test]
fn clocks_that_differ_do_not_end_a_session() {
    let far = 40;
    for wire in WIRES {
        // (client clock, host clock, lifetime, side that rejects the grant)
        for (client, host, ttl, on_host) in [
            (NOW - far, NOW, HOUR, false),
            (NOW + far, NOW, 20, false),
            (NOW, NOW - far, HOUR, true),
            (NOW, NOW + far, 20, true),
        ] {
            let case = format!("wire {wire} client {client} host {host}");
            let mut world = World::new();
            let grant = world.mint(&["notes.sync"], NOW, ttl);
            let present = Present::Explicit(&grant);
            let (mut link, seen) =
                Link::connect_at(wire, &mut world, &present, client, host).unwrap();
            let rejected: &[&str] = if on_host { &["grant_denied"] } else { &[] };
            assert_eq!(seen.rejected, rejected, "{case}");

            let on_client = (!on_host).then_some("grant_denied");
            assert_eq!(link.client_tick(&world, client), Ok(on_client), "{case}");
            assert_eq!(link.client_tick(&world, client), Ok(None), "{case}");
            assert_eq!(link.host_tick(&world, host), Ok(None), "{case}");
            assert_eq!(link.client_grant().is_some(), on_host, "{case}");
            assert_eq!(link.host_grant().is_some(), !on_host, "{case}");
            assert_eq!(link.host_allows(&world, "notes.sync", host), !on_host);
            assert_eq!(link.client_allows(&world, "notes.sync", client), on_host);
            link.assert_open(&mut world, NOW, &case);
        }
    }
}

/// How an open session comes to check its grant again.
#[derive(Debug, Clone, Copy)]
enum Recheck {
    Tick,
    Rekey,
}

impl Link {
    /// Checks the grant on the host or the client and returns the rejections reported.
    fn recheck(
        &mut self,
        world: &mut World,
        how: Recheck,
        on_host: bool,
        now: u64,
    ) -> Result<Vec<&'static str>, CoreError> {
        match (how, on_host) {
            (Recheck::Tick, true) => self.host_tick(world, now).map(|r| r.into_iter().collect()),
            (Recheck::Tick, false) => self
                .client_tick(world, now)
                .map(|r| r.into_iter().collect()),
            (Recheck::Rekey, true) => {
                let frame = self.client_rekeys();
                self.host_feed(world, &frame, now).map(|s| s.rejected)
            }
            (Recheck::Rekey, false) => {
                let frame = self.host_rekeys();
                self.client_feed(world, &frame, now).map(|s| s.rejected)
            }
        }
    }
}

#[test]
fn a_grant_that_expires_on_an_open_session_only_ends_the_grant() {
    for wire in WIRES {
        for how in [Recheck::Tick, Recheck::Rekey] {
            let case = format!("wire {wire} {how:?}");
            let mut world = World::new();
            let grant = world.mint(&["notes.sync"], NOW, 100);
            let present = Present::Explicit(&grant);
            let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
            let end = NOW + 100;
            assert!(link.host_allows(&world, "notes.sync", end - 1));
            assert!(link.client_allows(&world, "notes.sync", end - 1));

            // Denied from the first moment, before any check has run. The record names the grant.
            assert!(!link.host_allows(&world, "notes.sync", end), "{case}");
            assert!(!link.client_allows(&world, "notes.sync", end), "{case}");
            let audit = match &link {
                Link::V1(_, r) => r.authorize("notes.sync", end, &world.hosts).1,
                Link::V2(_, r) => r.authorize("notes.sync", end, &world.hosts).1,
            };
            assert_eq!(audit.grant_nonce, Some(grant.nonce.clone()), "{case}");
            assert!(audit.reason.contains("validity window"), "{case}");
            assert_eq!(link.host_grant(), Some(&grant), "authorize only denies");

            for on_host in [true, false] {
                assert_eq!(
                    link.recheck(&mut world, how, on_host, end),
                    Ok(vec!["grant_denied"]),
                    "{case} host {on_host}"
                );
                assert_eq!(link.recheck(&mut world, how, on_host, end + 1), Ok(vec![]));
            }
            assert_eq!(link.client_grant(), None, "{case}");
            assert!(!link.client_allows(&world, "notes.sync", end), "{case}");
            assert_host_denies_all(&link, &world, end, &case);
            link.assert_open(&mut world, end, &case);

            let next = world.mint(&["notes.sync"], end, HOUR);
            let (frame, _) = link.deliver(&world, &next, end).unwrap();
            link.client_receives(&mut world, &frame, end);
            assert!(link.host_allows(&world, "notes.sync", end), "{case}");
            assert!(link.client_allows(&world, "notes.sync", end), "{case}");
        }
    }
}

#[test]
fn a_received_list_that_names_the_grant_only_ends_the_grant() {
    for wire in WIRES {
        for on_host in [true, false] {
            let case = format!("wire {wire} host {on_host}");
            let mut world = World::new();
            let grant = world.mint(&["notes.sync"], NOW, HOUR);
            let present = Present::Explicit(&grant);
            let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
            let before = world.hosts.clone();
            let list = world.revoke(&grant.nonce, NOW);
            let seen = if on_host {
                world.hosts = before;
                let frame = link.client_sends_list(&list);
                link.host_feed(&mut world, &frame, NOW)
            } else {
                let frame = link.host_sends_list(&list);
                link.client_feed(&mut world, &frame, NOW)
            };
            assert_eq!(seen.unwrap().rejected, ["grant_denied"], "{case}");
            let grant = if on_host {
                link.host_grant()
            } else {
                link.client_grant()
            };
            assert_eq!(grant, None, "{case}");
            link.assert_open(&mut world, NOW, &case);
        }
    }
}

#[test]
fn a_delegate_revoked_while_the_session_is_open_only_ends_the_grant() {
    for wire in WIRES {
        for how in [Recheck::Tick, Recheck::Rekey] {
            let case = format!("wire {wire} {how:?}");
            let mut world = World::new();
            let (delegate, grant) = world.mint_delegated();
            let present = Present::Explicit(&grant);
            let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
            assert!(link.host_allows(&world, "notes.sync", NOW));
            world.hosts.revoke_peer(&delegate.device_id()).unwrap();
            assert!(!link.host_allows(&world, "notes.sync", NOW), "{case}");
            assert_eq!(
                link.recheck(&mut world, how, true, NOW),
                Ok(vec!["grant_denied"]),
                "{case}"
            );
            assert_host_denies_all(&link, &world, NOW, &case);
            link.assert_open(&mut world, NOW, &case);
        }
    }
}

/// A list signed by `signer` that names `ids`, stored without marking any entry.
fn with_list(roster: &Roster, signer: &EndpointIdentity, ids: &[&str]) -> Roster {
    let mut list = Roster::new()
        .revoke_nonce(signer, "unrelated", NOW)
        .unwrap()
        .unsigned();
    list.revoked_devices = ids.iter().map(ToString::to_string).collect();
    let list = sign_crl(list, signer.signing_key()).unwrap();
    edited(roster, |json| {
        json["crls"][signer.host_id()] = serde_json::to_value(&list).unwrap();
    })
}

#[test]
fn a_refused_peer_stays_refused_whatever_its_grant() {
    type Change = fn(&mut World, &str);
    let changes: [(&str, Change); 4] = [
        ("revoked", |w, id| w.hosts.revoke_peer(id).unwrap()),
        ("listed", |w, id| {
            w.hosts = with_list(&w.hosts, &w.host, &[id]);
        }),
        ("pending", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                json["entries"][id]["state"] = "pending".into();
            });
        }),
        ("removed", |w, id| {
            w.hosts = edited(&w.hosts, |json| {
                json["entries"].as_object_mut().unwrap().remove(id);
            });
        }),
    ];
    let later = NOW + 200;
    for wire in WIRES {
        for (name, change) in changes {
            let mut errors = Vec::new();
            for ttl in [None, Some(HOUR), Some(100)] {
                let case = format!("wire {wire} {name} {ttl:?}");
                let mut world = World::new();
                let id = world.cli.device_id();
                let grant = ttl.map(|ttl| world.mint(&["notes.sync"], NOW, ttl));
                let present = grant.as_ref().map_or(Present::Nothing, Present::Explicit);
                let mut links = [Recheck::Tick, Recheck::Rekey]
                    .map(|how| (how, Link::connect(wire, &mut world, &present, NOW).unwrap()));
                let mut dropped = Link::connect(wire, &mut world, &present, NOW).unwrap();
                dropped.host_tick(&world, later).unwrap();
                change(&mut world, &id);

                for (how, link) in &mut links {
                    assert!(!link.host_allows(&world, "notes.sync", later), "{case}");
                    let err = link.recheck(&mut world, *how, true, later).unwrap_err();
                    errors.push((format!("{case} {how:?}"), err));
                    let frame = link.client_rekeys();
                    assert!(link.host_feed(&mut world, &frame, later).is_err(), "{case}");
                }
                // Also once the check has dropped the grant.
                let err = dropped.host_tick(&world, later).unwrap_err();
                errors.push((format!("{case} dropped"), err));
                let res = Link::connect(wire, &mut world, &present, later);
                assert!(res.is_err(), "{case} connect");
            }
            let expected = errors[0].1.clone();
            for (case, err) in errors {
                assert_eq!(err, expected, "{case}");
            }
        }
    }
}

type Change = fn(&mut World);

/// Client rosters that revoke the host, one per way to do it.
const HOST_REVOCATIONS: [(&str, Change); 5] = [
    ("revoked", |w| {
        w.clients.revoke_peer(w.host.host_id()).unwrap();
    }),
    ("listed by its id", |w| {
        w.clients = with_list(&w.clients, &w.cli, &[w.host.host_id()]);
    }),
    ("anchor", |w| {
        let host_id = w.host.host_id().to_string();
        w.clients = edited(&w.clients, |json| {
            let signing_pub = json["entries"][&host_id]["signing_pub"].clone();
            json["trust_anchors"]["anchor"] = serde_json::json!({
                "anchor_id": "anchor",
                "signing_pub": signing_pub,
                "state": "revoked",
            });
        });
    }),
    ("static key", |w| {
        with_revoked_sibling(w, |other| other["signing_pub"] = serde_json::Value::Null);
    }),
    ("signing key", |w| {
        let key = *identity(0x33).static_key().public_bytes();
        with_revoked_sibling(w, |other| other["static_pub"] = serde_json::json!(key));
    }),
];

/// Adds a revoked copy of the host's entry under another label, changed by `edit`.
fn with_revoked_sibling(w: &mut World, edit: impl FnOnce(&mut serde_json::Value)) {
    let host_id = w.host.host_id().to_string();
    w.clients = edited(&w.clients, |json| {
        let mut other = json["entries"][&host_id].clone();
        other["device_id"] = "sibling".into();
        other["state"] = "revoked".into();
        edit(&mut other);
        json["entries"]["sibling"] = other;
    });
}

/// A world whose host goes by a label of its own.
fn labelled_world() -> World {
    let mut world = World::new();
    world.host = world.host.with_host_id("laptop-host");
    world.clients = Roster::new();
    pin_with_secrets(&mut world);
    world
}

fn pin_with_secrets(world: &mut World) {
    pin(&mut world.clients, &world.host);
    world
        .clients
        .set_peer_v2_secrets(world.host.host_id(), V2PeerSecrets::new(SECRET, [0x77; 32]))
        .unwrap();
}

/// Leaves the client only the hash of the host's signing key, as a manifest does.
fn pin_by_hash(world: &mut World) {
    let host_id = world.host.host_id().to_string();
    world.clients = edited(&world.clients, |json| {
        json["entries"][&host_id]["signing_pub"] = serde_json::Value::Null;
    });
    let hash = world.host.signing_key().public_key().sha256_hash();
    world.clients.pin_signing_hash(&host_id, hash).unwrap();
}

#[test]
fn a_connect_and_an_open_session_refuse_the_same_revoked_hosts() {
    let mut wrong = Vec::new();
    for wire in WIRES {
        for (name, change) in HOST_REVOCATIONS {
            for by_hash in [false, true] {
                let case = format!("wire {wire} {name} by hash {by_hash}");
                let world = || {
                    let mut world = labelled_world();
                    if by_hash {
                        pin_by_hash(&mut world);
                    }
                    world
                };

                let mut open = world();
                let mut link = Link::connect(wire, &mut open, &Present::Nothing, NOW).unwrap();
                change(&mut open);
                let tick = link.client_tick(&open, NOW);
                assert!(
                    matches!(tick, Err(CoreError::PeerRevoked(_))),
                    "{case}: {tick:?}"
                );

                let mut fresh = labelled_world();
                change(&mut fresh);
                if by_hash {
                    pin_by_hash(&mut fresh);
                }
                match Link::connect(wire, &mut fresh, &Present::Nothing, NOW) {
                    Err(CoreError::PeerRevoked(id)) => assert_eq!(id, "laptop-host"),
                    Err(err) => wrong.push(format!("{case}: {err}")),
                    Ok(_) => wrong.push(format!("{case}: connected")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_host_that_is_not_revoked_connects_and_stays() {
    let worlds: [(&str, Change); 4] = [
        ("ordinary", |_| {}),
        ("by hash", pin_by_hash),
        ("paired again with new keys", |w| {
            let mut old =
                serde_json::to_value(&w.clients).unwrap()["entries"]["laptop-host"].take();
            old["state"] = "revoked".into();
            w.host = identity(0x33).with_host_id("laptop-host");
            w.clients = Roster::new();
            pin_with_secrets(w);
            w.clients = edited(&w.clients, |json| json["entries"]["old"] = old);
        }),
        ("rotated", |w| {
            w.host
                .rotate(
                    StaticKeypair::from_scalar([0x33; 32]),
                    SigningKeypair::from_seed([0x73; 32]),
                    NOW,
                )
                .unwrap();
        }),
    ];
    for wire in WIRES {
        for (name, change) in worlds {
            let mut world = labelled_world();
            change(&mut world);
            for round in 0..2 {
                let case = format!("wire {wire} {name} round {round}");
                let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(link.client_tick(&world, NOW), Ok(None), "{case}");
                link.assert_open(&mut world, NOW, &case);
            }
        }
    }
}

#[test]
fn a_client_leaves_a_revoked_host_whatever_its_grant() {
    let own_device: (&str, Change) = ("own device listed", |w| {
        w.clients = with_list(&w.clients, &w.host, &[&w.cli.device_id()]);
    });
    let changes = HOST_REVOCATIONS.into_iter().chain([own_device]);
    for wire in WIRES {
        for (name, change) in changes.clone() {
            for ttl in [None, Some(HOUR), Some(100)] {
                for how in [Recheck::Tick, Recheck::Rekey] {
                    let case = format!("wire {wire} {name} {ttl:?} {how:?}");
                    let mut world = labelled_world();
                    let grant = ttl.map(|ttl| world.mint(&["notes.sync"], NOW, ttl));
                    let present = grant.as_ref().map_or(Present::Nothing, Present::Explicit);
                    let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
                    change(&mut world);
                    assert!(!link.client_allows(&world, "notes.sync", NOW + 200));
                    let err = link.recheck(&mut world, how, false, NOW + 200).unwrap_err();
                    assert!(matches!(err, CoreError::PeerRevoked(_)), "{case}: {err}");
                }
            }
        }
    }
}

#[test]
fn a_host_that_lists_itself_ends_its_sessions_whatever_the_grant() {
    for wire in WIRES {
        for label in [None, Some("laptop-host")] {
            for granted in [false, true] {
                let case = format!("wire {wire} {label:?} grant {granted}");
                let mut world = World::new();
                if let Some(label) = label {
                    world.host = world.host.with_host_id(label);
                    pin(&mut world.clients, &world.host);
                }
                let grant = granted.then(|| world.mint(&["notes.sync"], NOW, HOUR));
                let present = grant.as_ref().map_or(Present::Nothing, Present::Explicit);
                let mut link = Link::connect(wire, &mut world, &present, NOW).unwrap();
                let id = world.host.host_id().to_string();
                world.hosts = with_list(&world.hosts, &world.host, &[&id]);
                let err = link.host_tick(&world, NOW).unwrap_err();
                assert!(matches!(err, CoreError::PeerRevoked(_)), "{case}: {err}");
            }
        }
    }
}

#[test]
fn undoing_a_delivery_never_brings_a_dropped_grant_back() {
    for wire in WIRES {
        let mut world = World::new();
        let old = world.mint(&["notes.read"], NOW, HOUR);
        let short = world.mint(&["notes.sync"], NOW, 100);
        let mut link = Link::connect(wire, &mut world, &Present::Nothing, NOW).unwrap();
        link.deliver(&world, &old, NOW).unwrap();
        let (_, undo) = link.deliver(&world, &short, NOW).unwrap();
        let later = NOW + 100;
        assert_eq!(link.host_tick(&world, later), Ok(Some("grant_denied")));
        link.restore(undo);
        assert_host_denies_all(&link, &world, later, &format!("wire {wire}"));

        // An earlier grant that lapsed during the write is gone at the next check.
        let brief = world.mint(&["notes.sync"], later, 100);
        let next = world.mint(&["notes.sync"], later + 1, HOUR);
        link.deliver(&world, &brief, later).unwrap();
        let (_, undo) = link.deliver(&world, &next, later + 1).unwrap();
        link.restore(undo);
        let end = later + 100;
        assert!(!link.host_allows(&world, "notes.sync", end));
        assert_eq!(link.host_tick(&world, end), Ok(Some("grant_denied")));
        assert_eq!(link.host_grant(), None, "wire {wire}");
    }
}
