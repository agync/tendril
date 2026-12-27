//! Grant delivery over `0x02` and the grant a client holds (`spec/grants-v1.md` Section 6),
//! over Wire v1 and v2.

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, GrantUnsigned, sign_grant, verify_grant_with_chain};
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

/// What the client saw in the frames it received.
#[derive(Default)]
struct Received {
    updated: Vec<Grant>,
    data: Vec<Vec<u8>>,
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
            let m2 = v1_bytes(&r.feed_bytes(&m1, now, 1, &mut world.hosts)?);
            let m3 = v1_bytes(&i.feed_bytes(&m2, now, 2, &mut world.clients)?);
            r.feed_bytes(&m3, now, 3, &mut world.hosts)?;
            assert!(i.is_established() && r.is_established());
            Ok(Self::V1(Box::new(i), Box::new(r)))
        } else {
            let mut i = V2SessionInitiator::new(&world.cli, host_id, SECRET, explicit, None)?;
            if let Present::Held(grant) = present {
                i.set_held_grant((*grant).clone())?;
            }
            let mut r = V2SessionResponder::new(&world.host)?;
            let m1 = v2_bytes(&i.start(now)?);
            let m2 = v2_bytes(&r.feed_bytes(&m1, now, 1, &mut world.hosts)?);
            let m3 = v2_bytes(&i.feed_bytes(&m2, now, 2, &mut world.clients)?);
            r.feed_bytes(&m3, now, 3, &mut world.hosts)?;
            assert!(i.is_established() && r.is_established());
            Ok(Self::V2(Box::new(i), Box::new(r)))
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
        let mut seen = Received::default();
        match self {
            Self::V1(i, _) => {
                for action in i.feed_bytes(bytes, now, 12, &mut world.clients).unwrap() {
                    match action {
                        SessionAction::GrantUpdated(g) => seen.updated.push(g),
                        SessionAction::AppData(d) => seen.data.push(d),
                        _ => {}
                    }
                }
            }
            Self::V2(i, _) => {
                for action in i.feed_bytes(bytes, now, 12, &mut world.clients).unwrap() {
                    match action {
                        V2SessionAction::GrantUpdated(g) => seen.updated.push(g),
                        V2SessionAction::AppData(d) => seen.data.push(d),
                        _ => {}
                    }
                }
            }
        }
        seen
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
            let list = tendril_core::grants::sign_crl(list, w.host.signing_key()).unwrap();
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
        let res = Link::connect(wire, &mut world, &Present::Explicit(&wide), NOW + 3);
        assert!(res.is_err(), "wire {wire}");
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
    const ENTRY: [&str; 17] = [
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
