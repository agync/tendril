//! A peer this device both serves and dials, under a host id of its own: the roster holds two
//! entries for one static key, one keyed by the device id and one by the host id. They stay the
//! entries of one device when the peer rotates its keys.

use tendril_core::RefusalReason;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{Capability, Grant, RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::group::{
    GroupBook, GroupBuildParams, GroupMember, GroupSigner, add_member, check_first_contact,
    create_group, group_id_from_root,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{PeerState, Roster, StaticResolution, V2PeerSecrets};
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
        Self::with_peer(identity(0x22).with_host_id(label))
    }

    fn with_peer(peer: EndpointIdentity) -> Self {
        let host = identity(0x11);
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
        for (id, secret) in [
            (peer.device_id(), SERVED),
            (peer.host_id().to_string(), DIALED),
        ] {
            hosts
                .set_peer_v2_secrets(&id, V2PeerSecrets::new(secret, [0x55; 32]))
                .unwrap();
        }
        Self { host, peer, hosts }
    }

    fn copy(&self) -> Self {
        Self {
            host: self.host.clone(),
            peer: self.peer.clone(),
            hosts: self.hosts.clone(),
        }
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
        let peer = self.peer.clone();
        self.connect_as(&peer, wire, secret, Some(grant.clone()))
    }

    fn connect_as(
        &mut self,
        peer: &EndpointIdentity,
        wire: u8,
        secret: [u8; 32],
        grant: Option<Grant>,
    ) -> Result<Host, CoreError> {
        let mut clients = Roster::new();
        pin(&mut clients, &self.host);
        let host_id = self.host.host_id().to_string();
        if wire == 1 {
            let mut i = SessionMachine::new_initiator(peer, host_id, grant, None, None)?;
            let mut r = SessionMachine::new_responder(&self.host, None)?;
            let m1 = v1_bytes(&i.start()?);
            let m2 = v1_bytes(&r.feed_bytes(&m1, NOW, 1, &mut self.hosts)?);
            let m3 = v1_bytes(&i.feed_bytes(&m2, NOW, 2, &mut clients)?);
            r.feed_bytes(&m3, NOW, 3, &mut self.hosts)?;
            assert!(r.is_established());
            Ok(Host::V1(Box::new(r)))
        } else {
            let mut i = V2SessionInitiator::new(peer, host_id, secret, grant, None)?;
            let mut r = V2SessionResponder::new(&self.host)?;
            let m1 = v2_bytes(&i.start(NOW)?);
            let m2 = v2_bytes(&r.feed_bytes(&m1, NOW, 1, &mut self.hosts)?);
            let m3 = v2_bytes(&i.feed_bytes(&m2, NOW, 2, &mut clients)?);
            r.feed_bytes(&m3, NOW, 3, &mut self.hosts)?;
            assert!(r.is_established());
            Ok(Host::V2(Box::new(r)))
        }
    }

    /// This device dials the peer, which answers with the keys and rotation chain of `peer`.
    fn dial(&mut self, peer: &EndpointIdentity, wire: u8) -> Result<(), CoreError> {
        let mut theirs = Roster::new();
        let me = self.host.device_id();
        theirs.record_pending_pair(
            *self.host.static_key().public_bytes(),
            Some(self.host.signing_key().public_key().clone()),
            "Dialer".into(),
            "cli".into(),
            "sas".into(),
        )?;
        theirs.confirm_peer(&me, Some("sas"))?;
        theirs.set_peer_v2_secrets(&me, V2PeerSecrets::new(DIALED, [0x55; 32]))?;
        let target = peer.host_id();
        if wire == 1 {
            let mut i = SessionMachine::new_initiator(&self.host, target, None, None, None)?;
            let mut r = SessionMachine::new_responder(peer, None)?;
            let m1 = v1_bytes(&i.start()?);
            let m2 = v1_bytes(&r.feed_bytes(&m1, NOW, 1, &mut theirs)?);
            i.feed_bytes(&m2, NOW, 2, &mut self.hosts)?;
            assert!(i.is_established());
        } else {
            let mut i = V2SessionInitiator::new(&self.host, target, DIALED, None, None)?;
            let mut r = V2SessionResponder::new(peer)?;
            let m1 = v2_bytes(&i.start(NOW)?);
            let m2 = v2_bytes(&r.feed_bytes(&m1, NOW, 1, &mut theirs)?);
            i.feed_bytes(&m2, NOW, 2, &mut self.hosts)?;
            assert!(i.is_established());
        }
        Ok(())
    }

    /// Applies the chain of `peer` to the entry under its host id.
    fn apply(&mut self, peer: &EndpointIdentity) -> Result<u64, CoreError> {
        apply(&mut self.hosts, peer)
    }

    fn json(&self) -> serde_json::Value {
        serde_json::to_value(&self.hosts).unwrap()
    }
}

fn apply(roster: &mut Roster, peer: &EndpointIdentity) -> Result<u64, CoreError> {
    roster.apply_verified_rotation(
        peer.host_id(),
        peer.rotation_chain(),
        peer.static_key().public_bytes(),
        peer.signing_key().public_key(),
    )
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

/// Adds the entry of `peer` as a roster written before pairing refused a second signing key for a
/// static key can hold it.
fn pin_beside(roster: &mut Roster, peer: &EndpointIdentity) {
    let mut alone = Roster::new();
    pin(&mut alone, peer);
    let id = peer.host_id();
    let entry = serde_json::to_value(&alone).unwrap()["entries"][id].take();
    *roster = edited(roster, |json| json["entries"][id] = entry);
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
fn a_rotation_takes_the_other_entry_and_its_secrets_along() {
    for label in LABELS {
        for own_secrets in [false, true] {
            let name = format!("{label}: own secrets {own_secrets}");
            let mut world = World::new(label);
            let id = world.peer.device_id();
            if !own_secrets {
                world.hosts = edited(&world.hosts, |json| {
                    let entry = json["entries"][label].as_object_mut().unwrap();
                    entry.remove("v2_secrets");
                });
            }
            let grant = world.mint();
            let before = world.json();

            let rotated = rotate(&world.peer, 0x24);
            assert_eq!(world.apply(&rotated), Ok(1), "{name}");
            // Keys and sequence number move. Nothing else does, but for the missing secrets.
            let mut expected = before;
            for key in [label, id.as_str()] {
                let entry = &mut expected["entries"][key];
                entry["static_pub"] =
                    serde_json::to_value(rotated.static_key().public_bytes()).unwrap();
                entry["signing_pub"] =
                    serde_json::to_value(rotated.signing_key().public_key()).unwrap();
                entry["rotation_seq"] = 1.into();
            }
            if !own_secrets {
                expected["entries"][label]["v2_secrets"] =
                    expected["entries"][&id]["v2_secrets"].clone();
            }
            assert_eq!(world.json(), expected, "{name}");
            assert_eq!(world.hosts.get(&id).unwrap().grants, [grant], "{name}");
        }
    }
}

fn rotate(peer: &EndpointIdentity, seed: u8) -> EndpointIdentity {
    let mut rotated = peer.clone();
    let new_static = StaticKeypair::from_scalar([seed; 32]);
    let new_signing = SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]);
    rotated.rotate(new_static, new_signing, NOW).unwrap();
    rotated
}

/// Two-way peers: custom host ids, and a default host id, which is the device id of the first
/// key and stays when keys rotate.
fn peers() -> [(&'static str, EndpointIdentity); 3] {
    [
        ("alpha", identity(0x22).with_host_id("alpha")),
        ("laptop", identity(0x22).with_host_id("laptop")),
        ("default id", rotate(&identity(0x21), 0x22)),
    ]
}

fn list_of(issuer: &EndpointIdentity, id: &str) -> RevocationList {
    let list = RevocationListUnsigned {
        v: 1,
        issuer: issuer.host_id().to_string(),
        seq: 1,
        revoked_devices: vec![id.to_string()],
        revoked_nonces: vec![],
        ts: "2026-11-20T00:00:00Z".into(),
    };
    sign_crl(list, issuer.signing_key()).unwrap()
}

/// How an entry of the peer gets revoked, each with the id it names.
#[derive(Debug, Clone, Copy)]
enum Revoke {
    Entry,
    OwnList,
    ReceivedList,
}

fn revoke(world: &mut World, how: Revoke, id: &str, peer: &EndpointIdentity) {
    let issuer = match how {
        Revoke::Entry => return world.hosts.revoke_peer(id).unwrap(),
        Revoke::OwnList => world.host.clone(),
        Revoke::ReceivedList => peer.clone(),
    };
    let (list, key) = (list_of(&issuer, id), issuer.signing_key().public_key());
    if matches!(how, Revoke::OwnList) {
        world.hosts.ingest_crl(list, issuer.host_id(), key).unwrap();
    } else {
        let taken = world.hosts.ingest_received_crl(list, issuer.host_id(), key);
        assert_eq!(taken, Ok(true));
    }
}

#[test]
fn revoking_either_entry_refuses_a_rotated_two_way_peer_on_wire_v1() {
    either_entry_refuses_a_rotated_peer(1, &[SERVED]);
}

#[test]
fn revoking_either_entry_refuses_a_rotated_two_way_peer_on_wire_v2() {
    either_entry_refuses_a_rotated_peer(2, &[SERVED, DIALED]);
}

/// Accept and dial on `wire`; the peer dials with each of `secrets`.
fn either_entry_refuses_a_rotated_peer(wire: u8, secrets: &[[u8; 32]]) {
    let admitted: Vec<String> = std::thread::scope(|scope| {
        let runs = peers().map(|(name, peer)| {
            scope.spawn(move || {
                // One rotation, two with a connect after each, and two before the next connect.
                [&[1][..], &[1, 1], &[2]]
                    .into_iter()
                    .flat_map(|rotations| admitted_after(name, &peer, rotations, wire, secrets))
                    .collect::<Vec<_>>()
            })
        });
        runs.into_iter()
            .flat_map(|run| run.join().unwrap())
            .collect()
    });
    assert!(admitted.is_empty(), "{admitted:#?}");
}

/// Rotates `peer`, dialing it after each of `rotations`, then revokes it in every way. Returns
/// what still connects.
fn admitted_after(
    name: &str,
    peer: &EndpointIdentity,
    rotations: &[usize],
    wire: u8,
    secrets: &[[u8; 32]],
) -> Vec<String> {
    let case = format!("{name}, rotations {rotations:?}");
    let mut admitted = Vec::new();
    let mut world = World::with_peer(peer.clone());
    let mut keys = vec![peer.clone()];
    for count in rotations {
        for _ in 0..*count {
            let seed = 0x24 + u8::try_from(keys.len()).unwrap();
            keys.push(rotate(keys.last().unwrap(), seed));
        }
        let dialed = world.dial(keys.last().unwrap(), wire);
        dialed.unwrap_or_else(|e| panic!("{case}: {e}"));
    }
    let current = keys.last().unwrap().clone();
    // The rotated peer goes on in both directions under the name it had.
    world.dial(&current, wire).unwrap();
    for &secret in secrets {
        let session = world.connect_as(&current, wire, secret, None);
        let session = session.unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(session.peer_id(), Some(peer.device_id().as_str()), "{case}");
    }

    let ids = [peer.device_id(), peer.host_id().into(), current.device_id()];
    let ways = [Revoke::Entry, Revoke::OwnList, Revoke::ReceivedList]
        .into_iter()
        .flat_map(|how| ids.iter().map(move |id| (how, id)))
        // No entry has the id of the current key as its label.
        .filter(|(how, id)| !matches!(how, Revoke::Entry) || *id != &ids[2]);
    for (how, id) in ways {
        for reload_first in [true, false] {
            let mut world = world.copy();
            if reload_first {
                world.hosts = edited(&world.hosts, |_| {});
            }
            revoke(&mut world, how, id, &current);
            if !reload_first {
                world.hosts = edited(&world.hosts, |_| {});
            }
            let case = format!("{case}: {how:?} names {id}, reload first {reload_first}");
            for (age, key) in keys.iter().enumerate() {
                for &secret in secrets {
                    if world.connect_as(key, wire, secret, None).is_ok() {
                        admitted.push(format!("{case}: accepts key {age}"));
                    }
                }
                if world.dial(key, wire).is_ok() {
                    admitted.push(format!("{case}: dials key {age}"));
                }
            }
            for id in &ids[..2] {
                let entry = world.hosts.get(id).unwrap();
                if entry.state != PeerState::Revoked || !entry.grants.is_empty() {
                    admitted.push(format!("{case}: entry {id} is not revoked"));
                }
            }
        }
    }
    admitted
}

#[test]
fn the_list_of_another_host_reaches_no_entry_of_a_rotated_two_way_peer() {
    for (name, peer) in peers() {
        let mut world = World::with_peer(peer.clone());
        let other = identity(0x44).with_host_id("other");
        pin(&mut world.hosts, &other);
        let current = rotate(&peer, 0x24);
        world.apply(&current).unwrap();
        for id in [peer.device_id(), peer.host_id().into(), current.device_id()] {
            let mut world = world.copy();
            let key = other.signing_key().public_key();
            let list = list_of(&other, &id);
            world.hosts.ingest_received_crl(list, "other", key).unwrap();
            for wire in [1, 2] {
                world.dial(&current, wire).unwrap();
                let session = world.connect_as(&current, wire, SERVED, None);
                assert!(session.is_ok(), "{name}: {id}, wire {wire}");
            }
        }
    }
}

/// A rotation neither revives an entry nor leads a revoked key to new ones, and a refused one
/// changes nothing.
#[test]
fn a_rotation_from_or_to_a_revoked_key_is_refused_and_changes_nothing() {
    for (name, peer) in peers() {
        let rotated = rotate(&peer, 0x24);
        let (device, label) = (peer.device_id(), peer.host_id().to_string());
        let new_static = serde_json::to_value(rotated.static_key().public_bytes()).unwrap();
        let new_signing = serde_json::to_value(rotated.signing_key().public_key()).unwrap();
        for case in [
            "device entry",
            "third entry with the old key",
            "list names the device entry",
            "list names the host entry",
            "third entry with the new static key",
            "third entry with the new signing key",
            "list names the new key",
        ] {
            let mut world = World::with_peer(peer.clone());
            match case {
                "list names the device entry" => store_crl(&mut world, &device),
                "list names the host entry" => store_crl(&mut world, &label),
                "list names the new key" => store_crl(&mut world, &rotated.device_id()),
                _ => {
                    world.hosts = edited(&world.hosts, |json| {
                        let entries = json["entries"].as_object_mut().unwrap();
                        if case == "device entry" {
                            entries[&device]["state"] = "revoked".into();
                            return;
                        }
                        let mut third = entries[&device].clone();
                        third["state"] = "revoked".into();
                        third["device_id"] = "third".into();
                        if case != "third entry with the old key" {
                            let other = identity(0x55);
                            third["static_pub"] =
                                serde_json::to_value(other.static_key().public_bytes()).unwrap();
                            third["signing_pub"] =
                                serde_json::to_value(other.signing_key().public_key()).unwrap();
                        }
                        if case == "third entry with the new static key" {
                            third["static_pub"] = new_static.clone();
                        }
                        if case == "third entry with the new signing key" {
                            third["signing_pub"] = new_signing.clone();
                        }
                        entries.insert("third".into(), third);
                    });
                }
            }
            let before = world.json();
            let refused = Err(CoreError::PeerRevoked(label.clone()));
            assert_eq!(world.apply(&rotated), refused, "{name}: {case}");
            assert_eq!(world.json(), before, "{name}: {case}");
        }
    }
}

/// Only the owner of a replaced signing key can move an entry: not a host that was pinned with
/// the static key of another peer, and not an entry that waits for its confirmation.
#[test]
fn a_rotation_leaves_entries_it_does_not_speak_for() {
    let mut world = World::new("laptop");
    let device = world.peer.device_id();
    let same_static = StaticKeypair::from_scalar([0x22; 32]);
    let stranger = EndpointIdentity::from_keys(same_static, SigningKeypair::from_seed([0x99; 32]))
        .with_host_id("stranger");
    pin_beside(&mut world.hosts, &stranger);
    for keyless in [false, true] {
        let mut hosts = edited(&world.hosts, |json| {
            if keyless {
                let entry = json["entries"][&device].as_object_mut().unwrap();
                entry.remove("signing_pub");
            }
        });
        let before = serde_json::to_value(&hosts).unwrap();
        assert_eq!(apply(&mut hosts, &rotate(&stranger, 0x9A)), Ok(1));
        let after = serde_json::to_value(&hosts).unwrap();
        for id in [device.as_str(), "laptop"] {
            assert_eq!(after["entries"][id], before["entries"][id], "{id}");
        }
    }

    let mut world = World::new("laptop");
    world.hosts = edited(&world.hosts, |json| {
        json["entries"][&device]["state"] = "pending".into();
    });
    let before = world.json();
    world.apply(&rotate(&world.peer.clone(), 0x24)).unwrap();
    assert_eq!(world.json()["entries"][&device], before["entries"][&device]);
}

/// After a rotation the entry of the device keeps its label and grants, as the one entry of a
/// one-way peer does. A stored grant admits nothing: only one the peer presents counts.
#[test]
fn a_rotated_two_way_peer_has_the_authority_of_a_one_way_peer() {
    let one_way = identity(0x22);
    let cases = peers().map(|(name, peer)| (name, peer, true));
    for (name, peer, two_way) in cases.into_iter().chain([("one-way", one_way, false)]) {
        for wire in [1, 2] {
            let case = format!("{name}, wire {wire}");
            let mut world = World::with_peer(peer.clone());
            let grant = world.mint();
            let rotated = rotate(&peer, 0x24);
            world.apply(&rotated).unwrap();
            // A single entry holds the secret of the latest pairing.
            let secret = if two_way { SERVED } else { DIALED };

            let session = world.connect_as(&rotated, wire, secret, None).unwrap();
            assert!(!session.allows(&world), "{case}: no grant presented");
            let session = world.connect_as(&rotated, wire, secret, Some(grant.clone()));
            assert!(
                session.unwrap().allows(&world),
                "{case}: grant of the device"
            );

            // The peer itself looks for a grant under the id of its new key and finds none.
            let mut theirs = Roster::new();
            pin(&mut theirs, &world.host);
            let host_id = world.host.host_id().to_string();
            theirs
                .store_held_grant(&host_id, &peer.device_id(), grant, NOW)
                .unwrap();
            let held = theirs.held_grant(&host_id, &rotated.device_id(), NOW);
            assert_eq!(held, None, "{case}");

            if two_way {
                let for_label = world
                    .hosts
                    .mint_grant(
                        &world.host,
                        peer.host_id(),
                        vec!["notes.sync".into()],
                        NOW,
                        NOW + 3600,
                        [8; 16],
                    )
                    .unwrap();
                let session = world.connect_as(&rotated, wire, secret, Some(for_label));
                assert!(
                    !session.unwrap().allows(&world),
                    "{case}: grant of the host id"
                );
            }
        }
    }
}

/// `roster` with the entry `id` as it was in `before`: a rotation that reached one entry only.
fn split(roster: &Roster, before: &Roster, id: &str) -> Roster {
    let old = serde_json::to_value(before.get(id).unwrap()).unwrap();
    edited(roster, |json| json["entries"][id] = old)
}

/// A roster that 0.5 split: it followed the rotation of `peer` to `rotated` with the entry under
/// the host id only, and the entry under the device id still has the old keys.
fn split_world(peer: &EndpointIdentity, rotated: &EndpointIdentity) -> World {
    let mut world = World::with_peer(peer.clone());
    let before = world.hosts.clone();
    world.apply(rotated).unwrap();
    world.hosts = split(&world.hosts, &before, &peer.device_id());
    world
}

#[test]
fn the_next_dial_joins_a_split_roster_only_when_the_chain_shows_both_old_keys() {
    for wire in [1, 2] {
        for (name, peer) in peers() {
            let case = format!("{name}, wire {wire}");
            let device = peer.device_id();
            let rotated = rotate(&peer, 0x24);
            let mut world = split_world(&peer, &rotated);
            let old = peer.static_key().public_bytes();
            let revoke_host_entry = |hosts: &Roster| {
                let mut hosts = hosts.clone();
                hosts.revoke_peer(peer.host_id()).unwrap();
                hosts.lookup_active_by_static(old).is_err()
            };

            assert!(!revoke_host_entry(&world.hosts), "{case}: split");
            // Pairing the device again adds an entry for the new key and joins nothing.
            world
                .hosts
                .record_pending_pair(
                    *rotated.static_key().public_bytes(),
                    Some(rotated.signing_key().public_key().clone()),
                    "Peer".into(),
                    "cli".into(),
                    "again".into(),
                )
                .unwrap();
            let paired = world
                .hosts
                .confirm_peer(&rotated.device_id(), Some("again"));
            assert!(paired.is_ok(), "{case}");
            assert!(!revoke_host_entry(&world.hosts), "{case}: paired again");

            world.dial(&rotated, wire).unwrap();
            // Only the peer that rotated before it was paired has the old static key in its chain.
            let shown = name == "default id";
            assert_eq!(revoke_host_entry(&world.hosts), shown, "{case}: dialed");
            let entry = world.hosts.get(&device).unwrap();
            let moved = &entry.static_pub == rotated.static_key().public_bytes();
            assert_eq!(moved, shown, "{case}");

            // An entry the user revoked while it was apart stays revoked, and the host in use.
            let mut world = split_world(&peer, &rotated);
            world.hosts.revoke_peer(&device).unwrap();
            let revoked = world.json();
            world.dial(&rotated, wire).unwrap();
            assert_eq!(
                world.json()["entries"][&device],
                revoked["entries"][&device],
                "{case}"
            );
        }
    }
}

#[test]
fn a_stale_copy_of_a_two_way_peer_brings_its_revocation_but_not_its_old_key() {
    for (name, peer) in peers() {
        let stale = World::with_peer(peer.clone());
        let rotated = rotate(&peer, 0x24);
        let mut disk = stale.hosts.clone();
        apply(&mut disk, &rotated).unwrap();
        let keys = [peer.static_key(), rotated.static_key()].map(|k| *k.public_bytes());

        let mut kept = disk.clone();
        assert!(!kept.absorb_held_revocations(&stale.hosts, None));
        assert_eq!(kept.lookup_active_by_static(&keys[0]).ok(), None, "{name}");
        assert!(kept.lookup_active_by_static(&keys[1]).is_ok(), "{name}");

        for id in [peer.device_id(), peer.host_id().to_string()] {
            for how in [Revoke::Entry, Revoke::OwnList] {
                let mut memory = World::with_peer(peer.clone());
                revoke(&mut memory, how, &id, &peer);
                let mut disk = disk.clone();
                let local = memory.host.signing_key().public_key();
                let local = Some((memory.host.host_id(), local));
                assert!(disk.absorb_held_revocations(&memory.hosts, local));
                for key in &keys {
                    let found = disk.lookup_active_by_static(key);
                    assert!(found.is_err(), "{name}: {how:?} {id}");
                }
            }
        }
    }
}

#[test]
fn a_rotation_fork_revokes_both_entries_of_a_rotated_two_way_peer() {
    for (name, peer) in peers() {
        let mut world = World::with_peer(peer.clone());
        let rotated = rotate(&peer, 0x24);
        world.apply(&rotated).unwrap();
        let (a, b) = (rotate(&rotated, 0x25), rotate(&rotated, 0x26));
        let last = |p: &EndpointIdentity| p.rotation_chain().last().unwrap().clone();
        let fork = [last(&a), last(&b)];

        let snapshot = world.hosts.pin_snapshot(peer.host_id()).unwrap();
        let mut reconciled = world.hosts.clone();
        let mut applied = world.hosts.clone();
        let results = [
            reconciled.reconcile_rotation_evidence(peer.host_id(), &snapshot, &fork),
            applied
                .apply_verified_rotation(
                    peer.host_id(),
                    &fork,
                    b.static_key().public_bytes(),
                    b.signing_key().public_key(),
                )
                .map(drop),
        ];
        for (roster, result) in [reconciled, applied].iter().zip(results) {
            assert!(
                matches!(result, Err(CoreError::RotationForkDetected { .. })),
                "{name}: {result:?}"
            );
            for (id, entry) in roster.entries() {
                assert_eq!(entry.state, PeerState::Revoked, "{name}: {id}");
            }
        }
    }
}

/// A device that rotated and paired again in one direction has two entries, and nothing shows
/// that they are one device. The list has both.
#[test]
fn a_one_way_device_paired_again_after_a_rotation_is_listed_twice() {
    let peer = identity(0x22);
    let rotated = rotate(&peer, 0x24);
    let mut roster = Roster::new();
    for device in [&peer, &rotated] {
        roster
            .record_pending_pair(
                *device.static_key().public_bytes(),
                Some(device.signing_key().public_key().clone()),
                "Peer".into(),
                "cli".into(),
                "sas".into(),
            )
            .unwrap();
        roster
            .confirm_peer(&device.device_id(), Some("sas"))
            .unwrap();
    }
    let listed = |roster: &Roster| -> Vec<(String, String)> {
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();
        let peers = roster.peers_json();
        let rows = peers.as_array().unwrap().iter();
        let mut rows: Vec<_> = rows
            .map(|p| (text(&p["peer_id"]), text(&p["state"])))
            .collect();
        rows.sort();
        rows
    };
    let mut expected = vec![
        (peer.device_id(), "active".to_string()),
        (rotated.device_id(), "active".to_string()),
    ];
    expected.sort();
    assert_eq!(listed(&roster), expected);

    roster.revoke_peer(&rotated.device_id()).unwrap();
    assert!(
        roster
            .lookup_active_by_static(peer.static_key().public_bytes())
            .is_ok()
    );
    roster.revoke_peer(&peer.device_id()).unwrap();
    assert!(listed(&roster).iter().all(|(_, state)| state == "revoked"));
}

#[test]
fn revoking_an_entry_reaches_every_entry_that_shares_a_key_with_it() {
    let first = identity(0x22);
    let same_static = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x22; 32]),
        SigningKeypair::from_seed([0x71; 32]),
    )
    .with_host_id("same-static");
    let same_signing = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x72; 32]),
        SigningKeypair::from_seed([0x62; 32]),
    )
    .with_host_id("same-signing");
    for other in [same_static, same_signing] {
        let mut roster = Roster::new();
        pin(&mut roster, &first);
        pin_beside(&mut roster, &other);
        for id in [first.host_id(), other.host_id()] {
            let mut roster = edited(&roster, |_| {});
            roster.revoke_peer(id).unwrap();
            for (key, entry) in roster.entries() {
                assert_eq!(entry.state, PeerState::Revoked, "{id}: {key}");
                let found = roster.lookup_active_by_static(&entry.static_pub);
                assert!(
                    matches!(found, Err(CoreError::PeerRevoked(_))),
                    "{id}: {key}"
                );
            }
        }
    }
}

/// A record proves the old signing key, not who owns the new one: a peer can rotate to the public
/// signing key of another peer, with a static key of its own.
#[test]
fn a_rotation_moves_no_entry_that_only_took_over_the_signing_key() {
    for (wire, own_static) in [(1, 0x32), (2, 0x32), (1, 0x34), (2, 0x34)] {
        let case = format!("wire {wire}, static key {own_static:#x}");
        let mut world = World::with_peer(identity(0x32).with_host_id("other"));
        world.mint();
        let studio = identity(0x22).with_host_id("studio");
        pin(&mut world.hosts, &studio);
        world
            .hosts
            .set_peer_v2_secrets("studio", V2PeerSecrets::new(DIALED, [0x55; 32]))
            .unwrap();
        let taken = || SigningKeypair::from_seed([0x22 + 0x40; 32]);
        let paired = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x36; 32]), taken());
        pin(&mut world.hosts, &paired.with_host_id("paired"));
        let mut other = world.peer.clone();
        other
            .rotate(StaticKeypair::from_scalar([own_static; 32]), taken(), NOW)
            .unwrap();
        world.apply(&other).unwrap();

        let before = world.json();
        let rotated = rotate(&studio, 0x24);
        // The second dial brings nothing new and could still join entries.
        for dial in 1..=2 {
            world.dial(&rotated, wire).unwrap();
            let after = world.json();
            for id in [world.peer.device_id().as_str(), "other", "paired"] {
                assert_eq!(
                    after["entries"][id], before["entries"][id],
                    "{case}, dial {dial}: {id}"
                );
            }
            let key = rotated.static_key().public_bytes();
            let named = world.hosts.lookup_active_by_static(key).unwrap();
            assert_eq!(named.device_id, "studio", "{case}, dial {dial}");
        }
    }
}

/// Every key the chain adds after the pinned one counts, not only the last.
#[test]
fn a_revoked_key_in_the_middle_of_a_chain_refuses_the_rotation() {
    for (name, peer) in peers() {
        let middle = rotate(&peer, 0x24);
        let rotated = rotate(&middle, 0x26);
        for case in ["entry", "own list", "entry with the signing key only"] {
            let mut world = World::with_peer(peer.clone());
            if case == "own list" {
                store_crl(&mut world, &middle.device_id());
            } else {
                let static_key = match case {
                    "entry" => *middle.static_key().public_bytes(),
                    _ => *StaticKeypair::from_scalar([0x33; 32]).public_bytes(),
                };
                let signing = middle.signing_key().public_key().clone();
                let (kind, sas) = ("cli".to_string(), "sas".to_string());
                let paired = world.hosts.record_pending_pair(
                    static_key,
                    Some(signing),
                    "Peer".into(),
                    kind,
                    sas,
                );
                let id = paired.unwrap().device_id.clone();
                world.hosts.confirm_peer(&id, Some("sas")).unwrap();
                world.hosts.revoke_peer(&id).unwrap();
            }
            let before = world.json();
            let refused = Err(CoreError::PeerRevoked(peer.host_id().to_string()));
            for wire in [1, 2] {
                assert_eq!(
                    world.dial(&rotated, wire),
                    refused,
                    "{name}, {case}: {wire}"
                );
                assert_eq!(world.json(), before, "{name}, {case}: {wire}");
            }
        }
    }
}

/// A key the user revoked before the device was paired again does not count against the new pair.
#[test]
fn a_device_paired_again_after_its_old_key_was_revoked_can_rotate() {
    let first = identity(0x22).with_host_id("laptop");
    let second = rotate(&first, 0x24);
    let third = rotate(&second, 0x26);
    for by_list in [false, true] {
        for wire in [1, 2] {
            let mut world = World::with_peer(second.clone());
            if by_list {
                store_crl(&mut world, &first.device_id());
            } else {
                let mut old = World::with_peer(identity(0x22)).json();
                let mut entry = old["entries"][first.device_id()].take();
                entry["state"] = "revoked".into();
                world.hosts = edited(&world.hosts, |json| {
                    json["entries"][first.device_id()] = entry;
                });
            }
            let revoked = world.json();
            world.dial(&third, wire).unwrap();
            for id in [second.device_id().as_str(), "laptop"] {
                let entry = world.hosts.get(id).unwrap();
                assert_eq!(&entry.static_pub, third.static_key().public_bytes());
            }
            assert_eq!(
                world.json()["entries"][first.device_id()],
                revoked["entries"][first.device_id()]
            );
            let old = first.static_key().public_bytes();
            assert!(by_list || world.hosts.lookup_active_by_static(old).is_err());
        }
    }
}

/// An entry with the signing key of the dialed one but another static key.
#[test]
fn a_revoked_or_pending_entry_with_the_same_signing_key_does_not_move() {
    for (state, result) in [
        ("revoked", Err(CoreError::PeerRevoked("laptop".into()))),
        ("pending", Ok(())),
    ] {
        let mut world = World::new("laptop");
        let device = world.peer.device_id();
        world.hosts = edited(&world.hosts, |json| {
            let mut other = json["entries"][&device].clone();
            other["static_pub"] =
                serde_json::to_value(StaticKeypair::from_scalar([0x33; 32]).public_bytes())
                    .unwrap();
            other["device_id"] = "sibling".into();
            other["state"] = state.into();
            json["entries"]["sibling"] = other;
        });
        let before = world.json();
        for wire in [1, 2] {
            let mut world = world.copy();
            let rotated = rotate(&world.peer.clone(), 0x24);
            assert_eq!(world.dial(&rotated, wire), result, "{state}, wire {wire}");
            let after = world.json();
            assert_eq!(after["entries"]["sibling"], before["entries"]["sibling"]);
            assert_eq!(after == before, state == "revoked", "{state}, wire {wire}");
        }
    }
}

/// A roster an older version split stays as it is once the user revoked either half.
#[test]
fn a_split_roster_with_a_revoked_half_is_not_joined() {
    for (name, peer) in peers() {
        let rotated = rotate(&peer, 0x24);
        let (device, label) = (peer.device_id(), peer.host_id());
        let world = split_world(&peer, &rotated);
        for (half, how, wire) in [
            (device.as_str(), Revoke::Entry, 1),
            (device.as_str(), Revoke::Entry, 2),
            (device.as_str(), Revoke::OwnList, 1),
            (device.as_str(), Revoke::OwnList, 2),
            (label, Revoke::Entry, 1),
            (label, Revoke::Entry, 2),
            (label, Revoke::OwnList, 1),
            (label, Revoke::OwnList, 2),
            (label, Revoke::ReceivedList, 1),
            (label, Revoke::ReceivedList, 2),
        ] {
            let mut world = world.copy();
            // The floor a session on this wire leaves anyway.
            world.hosts.set_peer_min_wire_version(label, wire).unwrap();
            revoke(&mut world, how, half, &rotated);
            let revoked = world.json();
            let dialed = world.dial(&rotated, wire);
            assert_eq!(
                dialed.is_ok(),
                half == device,
                "{name}: {half}, wire {wire}"
            );
            assert_eq!(world.json(), revoked, "{name}: {half}, wire {wire}");
            // Nor by a caller that applies the chain without the checks of a dial.
            let applied = world.apply(&rotated);
            assert_eq!(
                applied.is_ok(),
                half == device,
                "{name}: {half}, wire {wire}"
            );
            assert_eq!(world.json(), revoked, "{name}: {half}, wire {wire}");
        }
    }
}

#[test]
fn an_old_or_repeated_chain_changes_nothing() {
    for (name, first) in peers() {
        let second = rotate(&first, 0x24);
        let third = rotate(&second, 0x26);
        let device = first.device_id();
        let mut world = World::with_peer(first.clone());
        let paired = world.hosts.clone();
        world.apply(&second).unwrap();
        let at_second = world.hosts.clone();
        world.apply(&third).unwrap();
        let seq = third.rotation_seq();
        let set_seq = |hosts: &Roster, seq: u64| {
            edited(hosts, |json| {
                json["entries"][&device]["rotation_seq"] = seq.into();
            })
        };

        // The peer entries at the latest key: the same chain again, and the chain of the key before.
        for ahead in [seq, seq + 5] {
            let mut hosts = set_seq(&world.hosts, ahead);
            let before = serde_json::to_value(&hosts).unwrap();
            assert_eq!(apply(&mut hosts, &third), Ok(seq), "{name}");
            assert_eq!(serde_json::to_value(&hosts).unwrap(), before, "{name}");
            assert!(apply(&mut hosts, &second).is_err(), "{name}");
            assert_eq!(serde_json::to_value(&hosts).unwrap(), before, "{name}");
        }

        // The other entry is ahead of the dialed one: it keeps its key and number.
        let mut hosts = split(&at_second, &world.hosts, &device);
        let ahead = serde_json::to_value(hosts.get(&device).unwrap()).unwrap();
        assert_eq!(apply(&mut hosts, &second), Ok(seq - 1), "{name}");
        let after = serde_json::to_value(hosts.get(&device).unwrap()).unwrap();
        assert_eq!(after, ahead, "{name}");

        // It has the key of the dialed one, or an older one, under a higher number.
        for (hosts, old) in [(&at_second, &at_second), (&world.hosts, &paired)] {
            let mut hosts = set_seq(&split(hosts, old, &device), seq + 5);
            let ahead = serde_json::to_value(hosts.get(&device).unwrap()).unwrap();
            assert_eq!(apply(&mut hosts, &third), Ok(seq), "{name}");
            let after = serde_json::to_value(hosts.get(&device).unwrap()).unwrap();
            assert_eq!(after, ahead, "{name}");
        }
    }
}

/// Once a dial brought the rotation, an open session made with the old key is over.
#[test]
fn a_session_with_the_old_key_ends_once_the_rotation_is_known() {
    for (name, peer) in peers() {
        for (wire, secret) in DIALS {
            let mut world = World::with_peer(peer.clone());
            let grant = world.mint();
            let session = world.connect(wire, secret, &grant).unwrap();
            assert!(session.allows(&world), "{name}, wire {wire}");
            let rotated = rotate(&peer, 0x24);
            world.dial(&rotated, wire).unwrap();
            assert!(!session.allows(&world), "{name}, wire {wire}: old key");
            let session = world
                .connect_as(&rotated, wire, secret, Some(grant.clone()))
                .unwrap();
            assert!(session.allows(&world), "{name}, wire {wire}: new key");
        }
    }
}

/// The grant minted for the peer goes on after a rotation; revoking the grant ends it.
#[test]
fn a_revoked_grant_stays_refused_after_a_rotation() {
    for (wire, secret) in DIALS {
        let mut world = World::new("laptop");
        let grant = world.mint();
        let rotated = rotate(&world.peer.clone(), 0x24);
        world.dial(&rotated, wire).unwrap();
        let session = world
            .connect_as(&rotated, wire, secret, Some(grant.clone()))
            .unwrap();
        assert!(session.allows(&world), "wire {wire}");
        let host = world.host.clone();
        world.hosts.revoke_nonce(&host, &grant.nonce, NOW).unwrap();
        assert!(!session.allows(&world), "wire {wire}");
    }
}

/// Every open session looks its peer up again when the revision moves, so it moves when an entry
/// gets a new key, also by joining a split roster, and stays when a chain brings nothing new.
#[test]
fn only_a_chain_that_changes_a_key_moves_the_revision() {
    let nothing_new = |world: &mut World, peer: &EndpointIdentity, wire: u8, case: &str| {
        let before = world.hosts.clone();
        world.apply(peer).unwrap();
        assert_eq!(world.hosts.revision(), before.revision(), "{case}");
        // A Wire v2 dial writes its floor each time; the entries stay equal.
        world.dial(peer, wire).unwrap();
        assert!(world.hosts.adopt_revision(&before), "{case}");
    };
    for (name, peer) in peers() {
        for wire in [1, 2] {
            let case = format!("{name}, wire {wire}");
            let mut world = World::with_peer(peer.clone());
            nothing_new(&mut world, &peer, wire, &case);
            let paired = world.hosts.clone();

            let rotated = rotate(&peer, 0x24);
            world.dial(&rotated, wire).unwrap();
            assert!(!world.hosts.adopt_revision(&paired), "{case}: rotated");
            nothing_new(&mut world, &rotated, wire, &case);

            world.hosts = split(&world.hosts, &paired, &peer.device_id());
            if name == "default id" {
                let apart = world.hosts.clone();
                world.dial(&rotated, wire).unwrap();
                assert!(!world.hosts.adopt_revision(&apart), "{case}: joined");
            }
            nothing_new(&mut world, &rotated, wire, &case);
        }
    }
}

/// How this device is paired with the peer whose signing key another one claimed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Paired {
    AsHost,
    AsDevice,
    BothWays,
    BothWaysDefaultId,
}

/// A host does not prove its signing key when this device pairs with it, so `other` could name
/// that of `genuine`. Both have a grant of their own.
struct Claim {
    world: World,
    genuine: EndpointIdentity,
    other: EndpointIdentity,
    grants: [Grant; 2],
}

const CLAIMED: [u8; 32] = [0x88; 32];
const CAPS: [&str; 2] = ["genuine.only", "other.only"];

impl Claim {
    /// With `inbound`, `other` also paired as a device, naming no signing key.
    fn new(paired: Paired, inbound: bool) -> Self {
        let genuine = match paired {
            Paired::BothWaysDefaultId => identity(0x22),
            _ => identity(0x22).with_host_id("studio"),
        };
        let claimed = SigningKeypair::from_seed([0x22 + 0x40; 32]);
        let other = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x36; 32]), claimed);
        let mut world = World::with_peer(genuine.clone());
        let (device, host) = (genuine.device_id(), genuine.host_id().to_string());
        match paired {
            Paired::AsHost => world.hosts.retain_active(|id, _| *id != device),
            Paired::AsDevice => world.hosts.retain_active(|id, _| *id != host),
            Paired::BothWays | Paired::BothWaysDefaultId => {}
        }
        pin(&mut world.hosts, &other);
        if inbound {
            let key = *other.static_key().public_bytes();
            let (name, kind) = ("Other".to_string(), "cli".to_string());
            world
                .hosts
                .record_pending_pair(key, None, name, kind, "sas".into())
                .unwrap();
        }
        let secrets = V2PeerSecrets::new(CLAIMED, [0x56; 32]);
        world
            .hosts
            .set_peer_v2_secrets(&other.device_id(), secrets)
            .unwrap();
        let own = if paired == Paired::AsHost {
            host
        } else {
            device
        };
        let mut mint = |id: &str, cap: &str, nonce: u8| {
            let caps = vec![cap.to_string()];
            world
                .hosts
                .mint_grant(&world.host, id, caps, NOW, NOW + 3600, [nonce; 16])
                .unwrap()
        };
        let grants = [mint(&own, CAPS[0], 1), mint(&other.device_id(), CAPS[1], 2)];
        Self {
            world,
            genuine,
            other,
            grants,
        }
    }

    /// The name `peer` connects under and which of [`CAPS`] it may use, for each grant it shows.
    fn access(&self, peer: &EndpointIdentity, wire: u8) -> Vec<(String, [bool; 2])> {
        let secrets = match wire {
            1 => vec![SERVED],
            _ => vec![SERVED, DIALED, CLAIMED],
        };
        let mut seen = Vec::new();
        for grant in [None, Some(&self.grants[0]), Some(&self.grants[1])] {
            for secret in &secrets {
                let mut world = self.world.copy();
                let Ok(host) = world.connect_as(peer, wire, *secret, grant.cloned()) else {
                    continue;
                };
                let caps = CAPS.map(|cap| match &host {
                    Host::V1(r) => r.authorize(cap, NOW, &world.hosts).0.is_ok(),
                    Host::V2(r) => r.authorize(cap, NOW, &world.hosts).0.is_ok(),
                });
                seen.push((host.peer_id().unwrap().to_string(), caps));
            }
        }
        seen
    }

    /// Whether `peer` is refused on connect, and the notice it gets.
    fn refused(hosts: &Roster, peer: &EndpointIdentity) -> (bool, Option<RefusalReason>) {
        let key = peer.static_key().public_bytes();
        (
            hosts.lookup_active_by_static(key).is_err(),
            hosts.refusal_for_static(key, NOW),
        )
    }
}

/// Runs `check` for every kind of pairing and wire: before the genuine peer rotated, after the
/// dial that brings the rotation, and after a second one. A peer that is only a device is never
/// dialed: it pairs again with its new key.
fn with_claims(check: impl Fn(&Claim, &EndpointIdentity, u8, &str)) {
    use Paired::{AsDevice, AsHost, BothWays, BothWaysDefaultId};
    for paired in [AsHost, AsDevice, BothWays, BothWaysDefaultId] {
        for (inbound, wire) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
            let mut claim = Claim::new(paired, inbound);
            let case = format!("{paired:?}, inbound {inbound}, wire {wire}");
            check(&claim, &claim.genuine, wire, &format!("{case}, before"));
            let rotated = rotate(&claim.genuine, 0x24);
            for dial in 1..=2 {
                if paired == AsDevice {
                    let key = *rotated.static_key().public_bytes();
                    let signing = Some(rotated.signing_key().public_key().clone());
                    let (name, kind) = ("Peer".to_string(), "cli".to_string());
                    let hosts = &mut claim.world.hosts;
                    hosts
                        .record_pending_pair(key, signing, name, kind, "sas".into())
                        .unwrap();
                    let id = rotated.device_id();
                    hosts.confirm_peer(&id, Some("sas")).unwrap();
                    let secrets = V2PeerSecrets::new(SERVED, [0x55; 32]);
                    hosts.set_peer_v2_secrets(&id, secrets).unwrap();
                } else {
                    claim.world.dial(&rotated, wire).unwrap();
                }
                check(&claim, &rotated, wire, &format!("{case}, dial {dial}"));
            }
        }
    }
}

#[test]
fn a_peer_that_claimed_the_signing_key_of_another_gets_nothing_of_it() {
    with_claims(|claim, _, wire, case| {
        let seen = claim.access(&claim.other, wire);
        assert_eq!(seen.len(), 3, "{case}: {seen:?}");
        for (grant, (name, caps)) in seen.iter().enumerate() {
            assert_eq!(*name, claim.other.device_id(), "{case}");
            assert_eq!(*caps, [false, grant == 2], "{case}");
        }
    });
}

#[test]
fn a_peer_whose_signing_key_another_claimed_gets_nothing_of_that_one() {
    with_claims(|claim, genuine, wire, case| {
        let seen = claim.access(genuine, wire);
        assert!(seen.len() >= 3, "{case}: {seen:?}");
        for (name, caps) in seen {
            assert_ne!(name, claim.other.device_id(), "{case}");
            assert!(!caps[1], "{case}");
        }
    });
}

/// While both entries pin one signing key, revoking either refuses both peers: a dial says so, the
/// peer list shows both as revoked, and only the peer that was named gets a notice. Once the
/// genuine peer rotated, they are apart.
#[test]
fn revoking_one_of_two_peers_with_one_signing_key_is_clear_to_both() {
    with_claims(|claim, genuine, wire, case| {
        let revoked = (true, Some(RefusalReason::Revoked));
        let rotated = genuine.rotation_seq() > 0;
        let one_device = !rotated || claim.world.hosts.get(&genuine.device_id()).is_none();

        let mut world = claim.world.copy();
        let other = claim.other.device_id();
        world.hosts.revoke_peer_at(&other, true, NOW).unwrap();
        assert_eq!(
            Claim::refused(&world.hosts, &claim.other),
            revoked,
            "{case}"
        );
        let expected = (!rotated, None);
        assert_eq!(Claim::refused(&world.hosts, genuine), expected, "{case}");
        let peers = world.hosts.peers_json();
        let mut rows = peers.as_array().unwrap().iter();
        let shown = rows.all(|row| row["state"] == "revoked");
        assert_eq!(shown, !rotated, "{case}: {peers}");
        if world.hosts.get(genuine.host_id()).is_some() {
            let refused = CoreError::PeerRevoked(genuine.host_id().to_string());
            let dialed = if rotated { Ok(()) } else { Err(refused) };
            assert_eq!(world.dial(genuine, wire), dialed, "{case}");
        }

        // Every entry of the genuine peer reaches all of its keys. A device that paired again has
        // two that share none.
        let ids: Vec<String> = claim
            .world
            .hosts
            .entries()
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids.iter().filter(|id| **id != other && one_device) {
            let mut world = claim.world.copy();
            world.hosts.revoke_peer_at(id, true, NOW).unwrap();
            assert_eq!(
                Claim::refused(&world.hosts, genuine),
                revoked,
                "{case}: {id}"
            );
            assert!(
                Claim::refused(&world.hosts, &claim.genuine).0,
                "{case}: {id}"
            );
            let other = Claim::refused(&world.hosts, &claim.other);
            assert_eq!(other, expected, "{case}: {id}");
        }
    });
}

/// The other peer can neither bring a group the genuine one signed nor act in it.
#[test]
fn a_claimed_signing_key_opens_no_group() {
    with_claims(|claim, genuine, _, case| {
        let gid = group_id_from_root(claim.genuine.signing_key().public_key());
        let member = |id: &EndpointIdentity| {
            let (key, signing) = (
                id.static_key().public_bytes(),
                id.signing_key().public_key(),
            );
            let caps = vec![format!("group.send:{gid}")];
            GroupMember::new(key, "m", signing, vec![], caps)
        };
        let root = &claim.genuine;
        let params = GroupBuildParams::new(NOW);
        let (manifest, secrets) =
            create_group(root.signing_key(), "g", 1, member(root), params).unwrap();
        let signer = GroupSigner::root(root.signing_key());
        let us = member(&claim.world.host);
        let (manifest, _) = add_member(&manifest, &signer, us, &secrets, params).unwrap();
        let (hosts, local) = (&claim.world.hosts, claim.world.host.device_id());
        let other = claim.other.device_id();
        assert!(
            check_first_contact(hosts, &local, &other, &manifest).is_err(),
            "{case}"
        );
        if genuine.rotation_seq() == 0 {
            let first = check_first_contact(hosts, &local, &root.device_id(), &manifest);
            assert!(first.is_ok(), "{case}: {first:?}");
        }
        let mut book = GroupBook::new();
        book.ingest_group_manifest(&manifest, NOW, None).unwrap();
        let cap = Capability::parse(&format!("group.send:{gid}")).unwrap();
        let allowed = |id: &str| book.authorize_group(&gid, id, &cap, NOW, None);
        assert!(allowed(&other).is_err(), "{case}");
        assert!(allowed(&root.device_id()).is_ok(), "{case}");
    });
}

/// How a user drops an old key and keeps the device: after a connect the dialed entry has the
/// current key, and only a revoke of an entry that shares a key with it blocks the device. The
/// rotation number does not tell: a device that paired again starts at 0.
#[test]
fn only_an_entry_that_shares_no_key_with_the_dialed_one_can_go() {
    for (name, peer) in peers() {
        for (wire, kept_static) in [(1, false), (2, false), (1, true), (2, true)] {
            let case = format!("{name}, wire {wire}, kept static key {kept_static}");
            let mut rotated = rotate(&peer, 0x24);
            if kept_static {
                rotated = peer.clone();
                let signing = SigningKeypair::from_seed([0x64; 32]);
                let static_key = rotated.static_key().clone();
                rotated.rotate(static_key, signing, NOW).unwrap();
            }
            let mut world = split_world(&peer, &rotated);
            if !kept_static {
                let paired = world.hosts.record_pending_pair(
                    *rotated.static_key().public_bytes(),
                    Some(rotated.signing_key().public_key().clone()),
                    "Peer".into(),
                    "cli".into(),
                    "again".into(),
                );
                assert_eq!(paired.unwrap().rotation_seq, 0, "{case}");
                let id = rotated.device_id();
                world.hosts.confirm_peer(&id, Some("again")).unwrap();
            }
            world.dial(&rotated, wire).unwrap();

            let dialed = world.hosts.get(peer.host_id()).unwrap().clone();
            assert_eq!(&dialed.static_pub, rotated.static_key().public_bytes());
            let mut kept = 0;
            for (id, entry) in world.hosts.entries() {
                let shares = entry.static_pub == dialed.static_pub
                    || entry.signing_pub == dialed.signing_pub;
                let mut after = world.copy();
                after.hosts.revoke_peer(id).unwrap();
                let key = rotated.static_key().public_bytes();
                let served = after.hosts.lookup_active_by_static(key).is_ok();
                assert_eq!(served, !shares, "{case}: {id}");
                assert_eq!(after.dial(&rotated, wire).is_ok(), !shares, "{case}: {id}");
                kept += usize::from(!shares);
            }
            let apart = !kept_static && name != "default id";
            assert_eq!(kept, usize::from(apart), "{case}");
        }
    }
}

/// A device that is refused for a revoked key in its chain can come back under another host id.
#[test]
fn a_device_refused_for_a_key_in_its_chain_pairs_again_under_another_host_id() {
    for wire in [1, 2] {
        let mut world = World::new("laptop");
        let middle = rotate(&world.peer.clone(), 0x24);
        let rotated = rotate(&middle, 0x26);
        store_crl(&mut world, &middle.device_id());
        let refused = Err(CoreError::PeerRevoked("laptop".into()));
        assert_eq!(world.dial(&rotated, wire), refused, "wire {wire}");

        world.hosts.revoke_peer("laptop").unwrap();
        let renamed = rotated.with_host_id("laptop-2");
        pin(&mut world.hosts, &renamed);
        let secrets = V2PeerSecrets::new(DIALED, [0x55; 32]);
        world
            .hosts
            .set_peer_v2_secrets("laptop-2", secrets)
            .unwrap();
        world.dial(&renamed, wire).unwrap();
    }
}
