//! A peer this device both serves and dials, under a host id of its own: the roster holds two
//! entries for one static key, one keyed by the device id and one by the host id.

use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, sign_crl};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, StaticResolution, V2PeerSecrets};
use tendril_core::session::{SessionAction, SessionMachine};
use tendril_core::v2::{V2SessionAction, V2SessionInitiator, V2SessionResponder};

const NOW: u64 = 1_795_564_800;
/// The secret the peer's pairing with this device left on the entry keyed by its device id.
const SERVED: [u8; 32] = [0x66; 32];
/// The secret this device's pairing with the peer left on the entry keyed by its host id.
const DIALED: [u8; 32] = [0x77; 32];
/// Host ids that sort before and after `dev_`.
const LABELS: [&str; 2] = ["alpha", "laptop"];
/// Wire version and, for Wire v2, the secret the peer dials with: that of its latest pairing.
const DIALS: [(u8, [u8; 32]); 3] = [(1, SERVED), (2, SERVED), (2, DIALED)];

fn identity(seed: u8) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([seed; 32]),
        SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
    )
}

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
    peer: EndpointIdentity,
    hosts: Roster,
}

impl World {
    fn new(label: &str) -> Self {
        let (host, peer) = (identity(0x11), identity(0x22).with_host_id(label));
        let mut hosts = Roster::new();
        hosts
            .record_pending_pair(
                *peer.static_key().public_bytes(),
                Some(peer.signing_key().public_key().clone()),
                "Peer".into(),
                "cli".into(),
                "sas".into(),
            )
            .unwrap();
        hosts.confirm_peer(&peer.device_id(), Some("sas")).unwrap();
        pin(&mut hosts, &peer);
        for (id, secret) in [(peer.device_id(), SERVED), (label.to_string(), DIALED)] {
            hosts
                .set_peer_v2_secrets(&id, V2PeerSecrets::new(secret, [0x55; 32]))
                .unwrap();
        }
        Self { host, peer, hosts }
    }

    fn mint(&mut self) -> Grant {
        self.hosts
            .mint_grant(
                &self.host,
                &self.peer.device_id(),
                vec!["notes.sync".into()],
                NOW,
                NOW + 3600,
                [7; 16],
            )
            .unwrap()
    }

    /// The peer connects with a hand-carried `grant`; returns the host side once established.
    fn connect(&mut self, wire: u8, secret: [u8; 32], grant: &Grant) -> Result<Host, CoreError> {
        let mut clients = Roster::new();
        pin(&mut clients, &self.host);
        let host_id = self.host.host_id().to_string();
        let grant = Some(grant.clone());
        if wire == 1 {
            let mut i = SessionMachine::new_initiator(&self.peer, host_id, grant, None, None)?;
            let mut r = SessionMachine::new_responder(&self.host, None)?;
            let m1 = v1_bytes(&i.start()?);
            let m2 = v1_bytes(&r.feed_bytes(&m1, NOW, 1, &mut self.hosts)?);
            let m3 = v1_bytes(&i.feed_bytes(&m2, NOW, 2, &mut clients)?);
            r.feed_bytes(&m3, NOW, 3, &mut self.hosts)?;
            assert!(r.is_established());
            Ok(Host::V1(Box::new(r)))
        } else {
            let mut i = V2SessionInitiator::new(&self.peer, host_id, secret, grant, None)?;
            let mut r = V2SessionResponder::new(&self.host)?;
            let m1 = v2_bytes(&i.start(NOW)?);
            let m2 = v2_bytes(&r.feed_bytes(&m1, NOW, 1, &mut self.hosts)?);
            let m3 = v2_bytes(&i.feed_bytes(&m2, NOW, 2, &mut clients)?);
            r.feed_bytes(&m3, NOW, 3, &mut self.hosts)?;
            assert!(r.is_established());
            Ok(Host::V2(Box::new(r)))
        }
    }
}

enum Host {
    V1(Box<SessionMachine>),
    V2(Box<V2SessionResponder>),
}

impl Host {
    fn peer_id(&self) -> Option<&str> {
        match self {
            Self::V1(r) => r.peer_device_id(),
            Self::V2(r) => r.peer_device_id(),
        }
    }

    fn allows(&self, world: &World) -> bool {
        match self {
            Self::V1(r) => r.authorize("notes.sync", NOW, &world.hosts).0.is_ok(),
            Self::V2(r) => r.authorize("notes.sync", NOW, &world.hosts).0.is_ok(),
        }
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

#[test]
fn a_key_with_two_active_entries_resolves_to_the_device_id_entry() {
    for label in LABELS {
        let world = World::new(label);
        let resolved = world
            .hosts
            .resolve_static(world.peer.static_key().public_bytes());
        let StaticResolution::Active(entry) = resolved else {
            panic!("{label}: not active");
        };
        assert_eq!(entry.device_id, world.peer.device_id(), "{label}");
    }
}

#[test]
fn a_two_way_peer_presents_its_grant_until_either_entry_is_revoked() {
    for label in LABELS {
        for (wire, secret) in DIALS {
            for revoke_label in [false, true] {
                let case = format!("{label} wire {wire} secret {:x}", secret[0]);
                let mut world = World::new(label);
                let grant = world.mint();
                let session = world
                    .connect(wire, secret, &grant)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(session.peer_id(), Some(world.peer.device_id().as_str()));
                assert!(session.allows(&world), "{case}");

                let target = if revoke_label {
                    label.to_string()
                } else {
                    world.peer.device_id()
                };
                world.hosts.revoke_peer(&target).unwrap();
                assert!(!session.allows(&world), "{case}: revoked {target}");
                assert!(
                    world.connect(wire, secret, &grant).is_err(),
                    "{case}: revoked {target}"
                );
            }
        }
    }
}

/// Rebuilds `roster` from its stored form after `edit`, for states no public call produces.
fn edited(roster: &Roster, edit: impl FnOnce(&mut serde_json::Value)) -> Roster {
    let mut json = serde_json::to_value(roster).unwrap();
    edit(&mut json);
    serde_json::from_value(json).unwrap()
}

/// Makes `id` share its signing identity with a revoked entry of another static key.
fn revoke_signing_sibling(world: &mut World, id: &str) {
    let signing = serde_json::to_value(identity(0x66).signing_key().public_key()).unwrap();
    let static_pub =
        serde_json::to_value(StaticKeypair::from_scalar([0x33; 32]).public_bytes()).unwrap();
    world.hosts = edited(&world.hosts, |json| {
        json["entries"][id]["signing_pub"] = signing.clone();
        let mut other = json["entries"][id].clone();
        other["static_pub"] = static_pub;
        other["device_id"] = "sibling".into();
        other["state"] = "revoked".into();
        json["entries"]["sibling"] = other;
    });
}

/// Stores a CRL listing `id` without the state changes ingesting it would make.
fn store_crl(world: &mut World, id: &str) {
    let mut list = world
        .hosts
        .revoke_nonce(&world.host, "unrelated", NOW)
        .unwrap()
        .unsigned();
    list.seq += 1;
    list.revoked_devices.push(id.to_string());
    let list = sign_crl(list, world.host.signing_key()).unwrap();
    let issuer = world.host.host_id().to_string();
    world.hosts = edited(&world.hosts, |json| {
        json["crls"][issuer] = serde_json::to_value(&list).unwrap();
    });
}

#[test]
fn one_revoked_entry_revokes_the_key_whichever_entry_names_the_peer() {
    for label in LABELS {
        // The device id entry is left clean in the first two cases and is the revoked one in
        // the last. A list naming the device id would revoke both, so it has no such case.
        for case in ["list label", "sibling label", "sibling device"] {
            let mut world = World::new(label);
            match case {
                "list label" => store_crl(&mut world, label),
                "sibling label" => revoke_signing_sibling(&mut world, label),
                _ => {
                    let id = world.peer.device_id();
                    revoke_signing_sibling(&mut world, &id);
                }
            }
            let resolved = world
                .hosts
                .resolve_static(world.peer.static_key().public_bytes());
            assert!(
                matches!(resolved, StaticResolution::Revoked(_)),
                "{label}: {case}"
            );
        }
    }
}

/// The peer rotates and this device learns it on the entry it dials, which has no v2 secrets.
#[test]
fn a_rotation_takes_the_secrets_of_the_other_entry_along() {
    for label in LABELS {
        for case in [
            "both active",
            "own secrets",
            "revoked",
            "listed",
            "third revoked",
        ] {
            let name = format!("{label}: {case}");
            let mut world = World::new(label);
            let id = world.peer.device_id();
            let keeps_own = case == "own secrets";
            world.hosts = edited(&world.hosts, |json| {
                let entries = json["entries"].as_object_mut().unwrap();
                if !keeps_own {
                    entries[label].as_object_mut().unwrap().remove("v2_secrets");
                }
                if case == "revoked" {
                    entries[&id]["state"] = "revoked".into();
                }
                if case == "third revoked" {
                    let mut third = entries[label].clone();
                    third["state"] = "revoked".into();
                    entries.insert("third".into(), third);
                }
            });
            if case == "listed" {
                store_crl(&mut world, label);
            }
            let secret = |world: &World, id: &str| {
                let entry = world.hosts.get(id).unwrap();
                entry.v2_secrets.as_ref().map(|s| *s.reconnect_secret())
            };
            assert_eq!(secret(&world, label), keeps_own.then_some(DIALED), "{name}");
            let sibling = serde_json::to_value(world.hosts.get(&id).unwrap()).unwrap();

            let mut rotated = world.peer.clone();
            let new_static = StaticKeypair::from_scalar([0x24; 32]);
            let new_signing = SigningKeypair::from_seed([0x64; 32]);
            let record = rotated.rotate(new_static, new_signing, NOW).unwrap();
            let applied = world.hosts.apply_verified_rotation(
                label,
                &[record],
                rotated.static_key().public_bytes(),
                rotated.signing_key().public_key(),
            );
            let expected = match case {
                "both active" => Some(SERVED),
                "own secrets" => Some(DIALED),
                _ => None,
            };
            assert_eq!(secret(&world, label), expected, "{name}: {applied:?}");
            if expected.is_some() {
                assert_eq!(applied, Ok(1), "{name}");
                let entry = world.hosts.get(label).unwrap();
                assert_eq!(&entry.static_pub, rotated.static_key().public_bytes());
            }
            let after = serde_json::to_value(world.hosts.get(&id).unwrap()).unwrap();
            assert_eq!(after, sibling, "{name}: the other entry changed");
        }
    }
}
