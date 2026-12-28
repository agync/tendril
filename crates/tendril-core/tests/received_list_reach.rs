//! What a list that a paired host sends does to another peer whose signing key that host named.
//! A host does not prove its signing key at pairing, so it can name the public key of any peer.

use std::collections::BTreeSet;

use tendril_core::crypto::{HybridSigningPublicKey, SigningKeypair, StaticKeypair, device_id};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    PairAction, PairOutcome, PairingCodeKind, PairingConfig, PairingInitiator, PairingManager,
    PairingPathKind, PairingResponder, PairingUri,
};
use tendril_core::roster::{PeerState, Roster, V2PeerSecrets};
use tendril_core::session::{SessionAction, SessionMachine, SessionPeer};
use tendril_core::v2::{V2SessionAction, V2SessionInitiator, V2SessionResponder};

const NOW: u64 = 1_795_564_800;

fn identity(static_seed: u8, signing_seed: u8) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([static_seed; 32]),
        SigningKeypair::from_seed([signing_seed; 32]),
    )
}

fn two_keys() -> CoreError {
    CoreError::ProtocolViolation(
        "static key already paired with another signing key; connect to that peer, or let it \
         connect, to follow its new key; do not revoke it",
    )
}

fn bytes(actions: &[PairAction]) -> Vec<u8> {
    let sent = actions.iter().find_map(|a| match a {
        PairAction::WriteBytes(b) => Some(b.clone()),
        _ => None,
    });
    sent.expect("bytes to send")
}

/// Pairs `device` with `host` over the Wire v1 pairing machines. With `scanned`, the device has
/// the URI of the host, else only the code. Returns the outcome on the device.
fn pair(
    device: &EndpointIdentity,
    host: &EndpointIdentity,
    hosts: &mut Roster,
    scanned: bool,
) -> Result<PairOutcome, CoreError> {
    let mut codes = PairingManager::new(PairingConfig::default());
    let code = codes.issue_code(PairingCodeKind::Remote3Group, NOW)?;
    let uri = PairingUri::new(
        "Host",
        &code,
        *host.static_key().public_bytes(),
        host.signing_key().signing_pub_hash(),
        vec![],
        Some(host.host_id().to_owned()),
        Some(0),
    );
    let pinned = scanned.then(|| uri.to_pinned_host());
    let mut i = PairingInitiator::new(device, "Peer", "cli", &code, pinned, None)?;
    let mut r = PairingResponder::new(host, PairingPathKind::Remote, None)?;
    let m1 = bytes(&i.start()?);
    let m2 = bytes(&r.feed_bytes(&m1, NOW, &mut codes, hosts)?);
    let m3 = bytes(&i.feed_bytes(&m2)?);
    let m4 = bytes(&r.feed_bytes(&m3, NOW, &mut codes, hosts)?);
    let done = i.feed_bytes(&m4)?;
    let outcome = done.into_iter().find_map(|a| match a {
        PairAction::Completed(outcome) => Some(outcome),
        _ => None,
    });
    Ok(outcome.expect("completed"))
}

/// This device, the genuine peer it is paired with in both directions, and what the user did.
struct Us {
    me: EndpointIdentity,
    genuine: EndpointIdentity,
    roster: Roster,
    /// Check strings the user had to confirm for the other peer.
    confirmed: usize,
}

impl Us {
    fn new() -> Self {
        let mut us = Self {
            me: identity(0x11, 0x12),
            genuine: identity(0x22, 0x23).with_host_id("studio"),
            roster: Roster::new(),
            confirmed: 0,
        };
        let genuine = us.genuine.clone();
        us.serve(&genuine).unwrap();
        us.pair_with(&genuine, true).unwrap();
        us.confirmed = 0;
        us
    }

    /// `peer` pairs with this device, and the user confirms its check string.
    fn serve(&mut self, peer: &EndpointIdentity) -> Result<(), CoreError> {
        let PairOutcome::InitiatorPending { pairing_sas, .. } =
            pair(peer, &self.me, &mut self.roster, true)?
        else {
            return Err(CoreError::PairingCodeInvalid);
        };
        self.roster
            .confirm_peer(&peer.device_id(), Some(&pairing_sas))?;
        self.confirmed += 1;
        Ok(())
    }

    /// This device pairs with `host`: a scanned URI pins it at once, a typed code needs the check
    /// string.
    fn pair_with(&mut self, host: &EndpointIdentity, scanned: bool) -> Result<(), CoreError> {
        let outcome = pair(&self.me, host, &mut Roster::new(), scanned)?;
        self.roster
            .apply_pair_initiator_outcome(&outcome, "Host", vec![])?;
        let PairOutcome::InitiatorPending { pairing_sas, .. } = outcome else {
            return Err(CoreError::PairingCodeInvalid);
        };
        if !scanned {
            self.roster
                .confirm_peer(host.host_id(), Some(&pairing_sas))?;
            self.confirmed += 1;
        }
        Ok(())
    }

    /// The host dialed as `label` sends a list naming `named`, signed by `signer`, as a session
    /// takes it: the key is the one pinned for the dialed host.
    fn receive(
        &mut self,
        label: &str,
        signer: &SigningKeypair,
        named: &str,
    ) -> Result<bool, CoreError> {
        let list = RevocationListUnsigned {
            v: 1,
            issuer: label.into(),
            seq: 1,
            revoked_devices: vec![named.into()],
            revoked_nonces: vec![],
            ts: "2026-11-20T00:00:00Z".into(),
        };
        let key = self
            .roster
            .lookup_active_signing_key(label)
            .ok_or_else(|| CoreError::PeerNotFound(label.into()))?;
        self.roster
            .ingest_received_crl(sign_crl(list, signer).unwrap(), label, &key)
    }

    /// Whether the genuine peer is admitted, also after a reload.
    fn genuine_admitted(&self) -> bool {
        let stored: Roster =
            serde_json::from_str(&serde_json::to_string(&self.roster).unwrap()).unwrap();
        [&self.roster, &stored].iter().all(|r| {
            r.lookup_active_by_static(self.genuine.static_key().public_bytes())
                .is_ok()
        })
    }
}

/// The other peer: its own keys, and the same static key beside the signing key of the genuine
/// peer. Only the public half of that key is ever used.
fn other(label: Option<&str>) -> (EndpointIdentity, EndpointIdentity) {
    let (own, named) = (identity(0x61, 0x62), identity(0x61, 0x23));
    let own = match label {
        Some(label) => own.with_host_id(label),
        None => own,
    };
    (own, named.with_host_id("second"))
}

#[test]
fn two_pairings_with_a_host_do_not_let_its_list_reach_another_peer() {
    let mut reached = Vec::new();
    for scanned in [true, false] {
        for own_first in [true, false] {
            for named in ["first", "second"] {
                let case = format!("scanned {scanned}, own first {own_first}, names {named}");
                let (own, claiming) = other(Some("first"));
                let mut us = Us::new();
                let mut order = [&own, &claiming];
                if !own_first {
                    order.reverse();
                }
                us.pair_with(order[0], scanned).unwrap();
                let second = us.pair_with(order[1], scanned).unwrap_err();
                assert_eq!(second, two_keys(), "{case}");
                let _ = us.receive("first", own.signing_key(), named);
                if !us.genuine_admitted() {
                    reached.push(case);
                }
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// One pairing in each direction. The peer is dialed under the label it gave as a host, and then
/// under its device id, which only an app or a user that dials a device back does.
#[test]
fn one_two_way_pairing_does_not_let_a_list_reach_another_peer() {
    let mut reached = Vec::new();
    for scanned in [true, false] {
        for device_first in [true, false] {
            for dialed in ["host label", "device id"] {
                let case =
                    format!("scanned {scanned}, device first {device_first}, dials {dialed}");
                let (own, claiming) = other(None);
                let mut us = Us::new();
                if device_first {
                    us.serve(&own).unwrap();
                    let second = us.pair_with(&claiming, scanned).unwrap_err();
                    assert_eq!(second, two_keys(), "{case}");
                } else {
                    us.pair_with(&claiming, scanned).unwrap();
                    assert!(us.serve(&own).is_err(), "{case}");
                }
                let id = own.device_id();
                let label = if dialed == "device id" { &id } else { "second" };
                let _ = us.receive(label, own.signing_key(), &id);
                if !us.genuine_admitted() {
                    reached.push(case);
                }
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// With one entry the peer cannot sign a list for the key it named, and an unconfirmed claim is
/// no entry.
#[test]
fn one_entry_or_an_unconfirmed_claim_reaches_nobody() {
    let (own, claiming) = other(Some("first"));

    let mut us = Us::new();
    us.pair_with(&claiming, true).unwrap();
    assert!(us.receive("second", own.signing_key(), "second").is_err());
    assert!(us.genuine_admitted());

    // It rotates its own entry to the named signing key, before or after its list.
    for list_first in [false, true] {
        let mut us = Us::new();
        us.pair_with(&own, true).unwrap();
        let mut rotated = own.clone();
        rotated
            .rotate(
                StaticKeypair::from_scalar([0x63; 32]),
                SigningKeypair::from_seed([0x23; 32]),
                NOW,
            )
            .unwrap();
        for named in ["first".to_string(), rotated.device_id()] {
            let mut us = Us {
                me: us.me.clone(),
                genuine: us.genuine.clone(),
                roster: us.roster.clone(),
                confirmed: 0,
            };
            let apply = |r: &mut Roster| {
                r.apply_verified_rotation(
                    "first",
                    rotated.rotation_chain(),
                    rotated.static_key().public_bytes(),
                    rotated.signing_key().public_key(),
                )
            };
            if list_first {
                assert_eq!(us.receive("first", own.signing_key(), &named), Ok(true));
                assert!(apply(&mut us.roster).is_err());
            } else {
                apply(&mut us.roster).unwrap();
                assert!(us.receive("first", own.signing_key(), &named).is_err());
            }
            assert!(us.genuine_admitted(), "list first {list_first}, {named}");
        }
    }

    // The second host is never confirmed.
    let mut us = Us::new();
    us.pair_with(&own, true).unwrap();
    let outcome = pair(&us.me, &claiming, &mut Roster::new(), false).unwrap();
    us.roster
        .apply_pair_initiator_outcome(&outcome, "Host", vec![])
        .unwrap();
    let taken = us.receive("first", own.signing_key(), "first");
    assert_eq!(taken, Ok(true));
    assert!(us.genuine_admitted());
}

/// One entry, but two copies of the roster: the stored one followed the rotation of the peer to
/// the named signing key, and the one in memory, which did not, took the list of its old key.
#[test]
fn a_list_in_a_stale_copy_reaches_only_its_sender_after_a_merge() {
    let (own, _) = other(Some("first"));
    let mut us = Us::new();
    us.pair_with(&own, true).unwrap();
    let mut disk = us.roster.clone();
    let mut rotated = own.clone();
    let named = SigningKeypair::from_seed([0x23; 32]);
    rotated
        .rotate(StaticKeypair::from_scalar([0x63; 32]), named, NOW)
        .unwrap();
    disk.apply_verified_rotation(
        "first",
        rotated.rotation_chain(),
        rotated.static_key().public_bytes(),
        rotated.signing_key().public_key(),
    )
    .unwrap();
    assert_eq!(us.receive("first", own.signing_key(), "first"), Ok(true));
    assert!(us.genuine_admitted(), "in memory");
    disk.absorb_held_revocations(&us.roster, None);
    us.roster = disk;
    for key in [&own, &rotated].map(|i| *i.static_key().public_bytes()) {
        assert!(us.roster.lookup_active_by_static(&key).is_err());
    }
    assert!(us.genuine_admitted(), "after the merge");
}

/// Writes an `Active` host entry as a roster of an earlier version can hold it.
fn write_entry(
    roster: &mut Roster,
    label: &str,
    static_pub: [u8; 32],
    signing_pub: Option<HybridSigningPublicKey>,
) {
    let mut one = Roster::new();
    one.insert_pinned_host(
        label.into(),
        "Host".into(),
        static_pub,
        signing_pub,
        0,
        vec![],
    )
    .unwrap();
    let entry = serde_json::to_value(&one).unwrap()["entries"][label].take();
    edit(roster, |json| json["entries"][label] = entry);
}

fn edit(roster: &mut Roster, change: impl FnOnce(&mut serde_json::Value)) {
    let mut json = serde_json::to_value(&*roster).unwrap();
    change(&mut json);
    *roster = serde_json::from_value(json).unwrap();
}

fn reload(roster: &Roster) -> Roster {
    serde_json::from_slice(&serde_json::to_vec(roster).unwrap()).unwrap()
}

fn sent(from: &EndpointIdentity, seq: u64, named: &str) -> RevocationList {
    let list = RevocationListUnsigned {
        v: 1,
        issuer: from.host_id().into(),
        seq,
        revoked_devices: vec![named.into()],
        revoked_nonces: vec![],
        ts: "2026-11-20T00:00:00Z".into(),
    };
    sign_crl(list, from.signing_key()).unwrap()
}

/// The key a peer can name: the whole key of the genuine peer, or a key with its Ed25519 half.
fn named_keys(genuine: &EndpointIdentity) -> [HybridSigningPublicKey; 2] {
    let key = genuine.signing_key().public_key();
    let mut half = identity(0x71, 0x72)
        .signing_key()
        .public_key()
        .as_bytes()
        .to_vec();
    half[..32].copy_from_slice(key.ed25519_bytes());
    [
        key.clone(),
        HybridSigningPublicKey::from_bytes(&half).unwrap(),
    ]
}

/// A trust anchor with the sender's own signing key.
const OWN_ANCHOR: &str = "own-anchor";

const SENDER_LABELS: [&str; 3] = ["first", "second", "third"];

/// The sender under its own key, under the key it named, and without a signing key. Its own label
/// is `first`, or its device id.
fn both_entries(
    us: &Us,
    own: &EndpointIdentity,
    named_key: &HybridSigningPublicKey,
) -> (Roster, [String; 3]) {
    let mut roster = us.roster.clone();
    let static_pub = *own.static_key().public_bytes();
    let key = own.signing_key().public_key().clone();
    let labels = [own.host_id(), SENDER_LABELS[1], SENDER_LABELS[2]].map(str::to_owned);
    for (label, key) in labels
        .iter()
        .zip([Some(key), Some(named_key.clone()), None])
    {
        write_entry(&mut roster, label, static_pub, key);
    }
    (roster, labels)
}

fn assert_sender_refused(roster: &Roster, own: &EndpointIdentity, labels: &[String], case: &str) {
    let static_pub = own.static_key().public_bytes();
    let refused = |r: Result<(), CoreError>| matches!(r, Err(CoreError::PeerRevoked(_)));
    assert!(
        refused(SessionPeer::Device(static_pub).check_active(roster)),
        "{case}: accepted"
    );
    for label in labels {
        let case = format!("{case}: {label}");
        assert!(
            refused(SessionPeer::Host(label).check_active(roster)),
            "{case}"
        );
        assert!(refused(roster.pin_snapshot(label).map(drop)), "{case}");
        assert!(roster.revokes_peer(label), "{case}");
        assert!(roster.lookup_active_signing_key(label).is_none(), "{case}");
    }
    let mut roster = roster.clone();
    let mut pin = |key: Option<&EndpointIdentity>| {
        let key = key.map(|i| i.signing_key().public_key().clone());
        roster
            .insert_pinned_host("new".into(), "N".into(), *static_pub, key, 0, vec![])
            .map(drop)
    };
    assert!(refused(pin(Some(own))), "{case}: paired again");
    assert!(refused(pin(None)), "{case}: paired again without a key");
    let again = roster.record_pending_pair(
        *static_pub,
        Some(own.signing_key().public_key().clone()),
        "P".into(),
        "cli".into(),
        "sas".into(),
    );
    assert!(refused(again.map(drop)), "{case}: paired again as a device");
}

/// For the callers that ask for the state and the lists only.
fn assert_marked_or_listed(roster: &Roster, labels: &[String], case: &str) {
    for label in labels {
        let entry = roster.get(label).unwrap();
        assert!(
            entry.state == PeerState::Revoked || roster.crl_revokes_entry(entry),
            "{case}: {label}"
        );
    }
}

fn assert_genuine_admitted(roster: &Roster, genuine: &EndpointIdentity, case: &str) {
    let static_pub = genuine.static_key().public_bytes();
    SessionPeer::Device(static_pub)
        .check_active(roster)
        .unwrap_or_else(|err| panic!("{case}: {err}"));
    let mut roster = roster.clone();
    let key = genuine.signing_key().public_key();
    roster
        .insert_pinned_host(
            genuine.host_id().into(),
            "G".into(),
            *static_pub,
            Some(key.clone()),
            0,
            vec![],
        )
        .unwrap_or_else(|err| panic!("{case}: paired again: {err}"));
    SessionPeer::Host(genuine.host_id())
        .check_active(&roster)
        .unwrap_or_else(|err| panic!("{case}: {err}"));
    roster.pin_snapshot(genuine.host_id()).unwrap();
    assert!(
        roster
            .lookup_active_signing_key(genuine.host_id())
            .is_some(),
        "{case}"
    );
    if roster.trust_anchor("anchor").is_some() {
        assert!(
            roster.lookup_active_anchor_key("anchor").is_some(),
            "{case}"
        );
    }
    roster
        .add_trust_anchor("anchor-2".into(), key.clone())
        .unwrap_or_else(|err| panic!("{case}: anchor: {err}"));
}

/// Every copy a list can end up in: as taken, reloaded, and merged into a stored roster that has
/// all entries, none, or only those that `kept` names.
fn copies(taken: &Roster, before: &Roster, labels: &[String]) -> Vec<(String, Roster)> {
    let mut out = vec![
        ("memory".to_owned(), taken.clone()),
        ("reload".to_owned(), reload(taken)),
    ];
    let mut disks = vec![("all entries".to_owned(), before.clone())];
    for label in labels {
        let mut disk = before.clone();
        edit(&mut disk, |json| {
            json["entries"].as_object_mut().unwrap().remove(label);
        });
        disks.push((format!("no {label}"), disk));
    }
    for (what, mut disk) in disks {
        disk.absorb_held_revocations(taken, None);
        let mut disk = reload(&disk);
        assert!(!disk.absorb_held_revocations(taken, None), "{what}: again");
        out.push((format!("merged into {what}"), disk));
    }
    out
}

#[test]
fn a_list_reaches_only_its_sender_when_the_roster_holds_two_signing_keys_for_it() {
    for label in [Some("first"), None] {
        let us = Us::new();
        let own = other(label).0;
        for (half, named_key) in named_keys(&us.genuine).iter().enumerate() {
            let (mut before, labels) = both_entries(&us, &own, named_key);
            before
                .add_trust_anchor(
                    "anchor".into(),
                    us.genuine.signing_key().public_key().clone(),
                )
                .unwrap();
            for named in labels.iter().cloned().chain([own.device_id()]) {
                let case = format!("{label:?}, key {half}, names {named}");
                let mut taken = before.clone();
                let key = own.signing_key().public_key();
                taken
                    .ingest_received_crl(sent(&own, 1, &named), own.host_id(), key)
                    .unwrap();
                for (place, roster) in copies(&taken, &before, &labels) {
                    let case = format!("{case}, {place}");
                    let held: Vec<String> = labels
                        .iter()
                        .filter(|l| roster.get(l).is_some())
                        .cloned()
                        .collect();
                    assert_sender_refused(&roster, &own, &held, &case);
                    assert_marked_or_listed(&roster, &held, &case);
                    assert_genuine_admitted(&roster, &us.genuine, &case);
                }
            }
        }
    }
}

#[test]
fn a_peer_paired_after_the_list_of_another_that_named_its_key_is_admitted() {
    let mut us = Us::new();
    let own = other(Some("first")).0;
    us.roster = Roster::new();
    let (mut roster, _) = both_entries(&us, &own, us.genuine.signing_key().public_key());
    let key = own.signing_key().public_key();
    roster
        .ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    us.roster = reload(&roster);
    let genuine = us.genuine.clone();
    us.serve(&genuine).unwrap();
    us.pair_with(&genuine, true).unwrap();
    assert!(us.genuine_admitted());
}

#[test]
fn revoking_a_peer_here_reaches_the_key_it_named_as_before() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let (before, labels) = both_entries(&us, &own, us.genuine.signing_key().public_key());
    for list_first in [false, true] {
        for label in &labels {
            let mut roster = before.clone();
            if list_first {
                let key = own.signing_key().public_key();
                roster
                    .ingest_received_crl(sent(&own, 1, "first"), "first", key)
                    .unwrap();
            }
            roster.revoke_peer(label).unwrap();
            let mut merged = before.clone();
            merged.absorb_held_revocations(&roster, None);
            for roster in [reload(&roster), reload(&merged), roster, merged] {
                let case = format!("list first {list_first}, {label}");
                for l in &labels {
                    assert_eq!(
                        roster.get(l).unwrap().state,
                        PeerState::Revoked,
                        "{case}: {l}"
                    );
                }
                let genuine = us.genuine.static_key().public_bytes();
                assert!(roster.lookup_active_by_static(genuine).is_err(), "{case}");
            }
        }
    }
}

#[test]
fn a_list_fed_here_still_reaches_every_entry_with_the_key() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let (mut roster, labels) = both_entries(&us, &own, us.genuine.signing_key().public_key());
    let key = own.signing_key().public_key();
    roster
        .ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    assert_eq!(roster.get("second").unwrap().state, PeerState::Active);
    roster
        .ingest_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    for label in &labels {
        assert_eq!(
            roster.get(label).unwrap().state,
            PeerState::Revoked,
            "{label}"
        );
    }
}

/// An earlier version marked the second entry. That stays, and a newer list or a merge does not
/// undo it.
#[test]
fn a_revoke_that_is_already_stored_stays() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let (before, _) = both_entries(&us, &own, us.genuine.signing_key().public_key());
    let key = own.signing_key().public_key();
    let mut old = before.clone();
    old.ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    edit(&mut old, |json| {
        json["entries"]["second"]["state"] = "revoked".into()
    });
    let mut newer = old.clone();
    newer
        .ingest_received_crl(sent(&own, 2, "first"), "first", key)
        .unwrap();
    let mut merged = before;
    merged.absorb_held_revocations(&old, None);
    for roster in [old, newer, merged] {
        assert_eq!(roster.get("second").unwrap().state, PeerState::Revoked);
        let genuine = us.genuine.static_key().public_bytes();
        assert!(roster.lookup_active_by_static(genuine).is_err());
    }
}

/// The genuine peer lists a device that named its key here. That device is not the sender.
#[test]
fn a_list_that_names_an_entry_with_the_key_of_its_sender_leaves_the_sender_alone() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let key = us.genuine.signing_key().public_key();
    let mut before = us.roster.clone();
    write_entry(
        &mut before,
        "second",
        *own.static_key().public_bytes(),
        Some(key.clone()),
    );
    for named in ["second".to_owned(), own.device_id()] {
        let mut taken = before.clone();
        taken
            .ingest_received_crl(sent(&us.genuine, 1, &named), "studio", key)
            .unwrap();
        for (place, roster) in copies(&taken, &before, &["second".to_owned()]) {
            assert_genuine_admitted(&roster, &us.genuine, &format!("{named}, {place}"));
        }
    }
}

#[test]
fn a_second_signing_key_for_a_paired_static_key_is_refused() {
    let us = Us::new();
    let (own, claiming) = other(Some("first"));
    let static_pub = *own.static_key().public_bytes();
    let key = |i: &EndpointIdentity| Some(i.signing_key().public_key().clone());
    let pin = |r: &mut Roster, label: &str, key| {
        r.insert_pinned_host(label.into(), "H".into(), static_pub, key, 0, vec![])
            .map(drop)
    };
    let claim = |r: &mut Roster, label: &str, key: Option<HybridSigningPublicKey>| {
        r.record_pending_host(
            label.into(),
            "H".into(),
            static_pub,
            key.unwrap(),
            0,
            "sas".into(),
            vec![],
        )
        .map(drop)
    };
    let mut paired = us.roster.clone();
    pin(&mut paired, "first", key(&own)).unwrap();

    let mut roster = paired.clone();
    assert_eq!(pin(&mut roster, "second", key(&claiming)), Err(two_keys()));
    claim(&mut roster, "second", key(&claiming)).unwrap();
    assert_eq!(
        roster.confirm_peer("second", Some("sas")).map(drop),
        Err(two_keys())
    );
    assert!(roster.get("second").is_none());
    assert_eq!(two_keys().code(), "protocol_violation");

    // The key is not filled into an entry that has none either.
    let mut roster = paired.clone();
    pin(&mut roster, "second", None).unwrap();
    assert_eq!(pin(&mut roster, "second", key(&claiming)), Err(two_keys()));
    assert_eq!(
        claim(&mut roster, "second", key(&claiming)),
        Err(two_keys())
    );
    assert_eq!(roster.get("second").unwrap().signing_pub, None);

    // The same keys under another label, and a roster that holds both entries already.
    let mut roster = paired.clone();
    pin(&mut roster, "second", key(&own)).unwrap();
    claim(&mut roster, "third", key(&own)).unwrap();
    roster.confirm_peer("third", Some("sas")).unwrap();
    let named = us.genuine.signing_key().public_key();
    let (mut roster, _) = both_entries(&us, &own, named);
    pin(&mut roster, "first", key(&own)).unwrap();
    claim(&mut roster, "first", key(&own)).unwrap();
    assert_eq!(device_id(&static_pub), own.device_id());
}

fn held_labels(roster: &Roster, labels: &[String]) -> Vec<String> {
    let held = labels.iter().filter(|l| roster.get(l).is_some());
    held.cloned().collect()
}

fn without(roster: &Roster, label: &str) -> Roster {
    let mut roster = roster.clone();
    edit(&mut roster, |json| {
        json["entries"].as_object_mut().unwrap().remove(label);
    });
    roster
}

/// `roster` after the sender rotated its own entries to a new static key and the named key.
fn rotated(roster: &Roster, own: &EndpointIdentity) -> (Roster, EndpointIdentity) {
    let mut next = own.clone();
    let named = SigningKeypair::from_seed([0x23; 32]);
    next.rotate(StaticKeypair::from_scalar([0x63; 32]), named, NOW)
        .unwrap();
    let mut roster = roster.clone();
    roster
        .apply_verified_rotation(
            own.host_id(),
            next.rotation_chain(),
            next.static_key().public_bytes(),
            next.signing_key().public_key(),
        )
        .unwrap();
    (roster, next)
}

/// The result of one merge goes into another copy, in every order, and through a reload.
#[test]
fn a_list_reaches_only_its_sender_after_any_number_of_merges() {
    for label in [Some("first"), None] {
        let us = Us::new();
        let own = other(label).0;
        let (mut before, labels) = both_entries(&us, &own, us.genuine.signing_key().public_key());
        let key = own.signing_key().public_key();
        let mut names = vec![own.device_id(), labels[1].clone(), OWN_ANCHOR.to_owned()];
        if label.is_some() {
            names.push(labels[0].clone());
        }
        for named in names {
            if named == OWN_ANCHOR {
                before
                    .add_trust_anchor(OWN_ANCHOR.into(), key.clone())
                    .unwrap();
            }
            let mut taken = before.clone();
            taken
                .ingest_received_crl(sent(&own, 1, &named), own.host_id(), key)
                .unwrap();
            let (after, next) = rotated(&before, &own);
            let to_static = *next.static_key().public_bytes();
            let mut disks = vec![
                ("all", before.clone()),
                ("no own", without(&before, &labels[0])),
                ("rotated", after),
            ];
            // An id says nothing in a copy that does not know it.
            if named != labels[1] {
                disks.push(("no second", without(&before, &labels[1])));
            }
            // A copy that an earlier order gave already leads nowhere new.
            let mut seen = BTreeSet::new();
            let mut copies = vec![(format!("{label:?}, names {named}"), taken)];
            while let Some((case, held)) = copies.pop() {
                for (what, disk) in &disks {
                    let case = format!("{case}, {what}");
                    let mut disk = disk.clone();
                    disk.absorb_held_revocations(&held, None);
                    assert!(!disk.absorb_held_revocations(&held, None), "{case}");
                    if !seen.insert(serde_json::to_string(&disk).unwrap()) {
                        continue;
                    }
                    let disk = reload(&disk);
                    assert_sender_refused(&disk, &own, &held_labels(&disk, &labels), &case);
                    assert!(disk.lookup_active_by_static(&to_static).is_err(), "{case}");
                    assert_genuine_admitted(&disk, &us.genuine, &case);
                    copies.push((case, disk));
                }
            }
        }
    }
}

/// The sender took the label of another peer in the copy that took its list.
#[test]
fn a_merge_leaves_another_peer_under_the_label_of_the_sender_alone() {
    let us = Us::new();
    let peer = identity(0x41, 0x42);
    let peer_static = *peer.static_key().public_bytes();
    let peer_key = peer.signing_key().public_key();
    let mut pending = us.roster.clone();
    pending
        .record_pending_pair(
            peer_static,
            Some(peer_key.clone()),
            "X".into(),
            "cli".into(),
            "sas".into(),
        )
        .unwrap();
    let mut active = us.roster.clone();
    write_entry(&mut active, "first", peer_static, Some(peer_key.clone()));
    for (label, disk) in [(peer.device_id(), pending), ("first".to_owned(), active)] {
        let own = other(Some(&label)).0;
        for named in [label.clone(), own.device_id()] {
            let mut memory = us.roster.clone();
            let key = own.signing_key().public_key();
            write_entry(
                &mut memory,
                &label,
                *own.static_key().public_bytes(),
                Some(key.clone()),
            );
            memory
                .ingest_received_crl(sent(&own, 1, &named), &label, key)
                .unwrap();
            let mut held = memory;
            for turn in 0..3 {
                let case = format!("{label}, names {named}, merge {turn}");
                let mut merged = disk.clone();
                merged.absorb_held_revocations(&held, None);
                assert!(!merged.absorb_held_revocations(&held, None), "{case}");
                held = reload(&merged);
                assert_eq!(held.get(&label), disk.get(&label), "{case}");
                assert!(!held.revokes_peer(&label), "{case}");
                assert_sender_refused(&held, &own, &[], &case);
                assert_genuine_admitted(&held, &us.genuine, &case);
                if held.get(&label).unwrap().state == PeerState::Pending {
                    held.confirm_peer(&label, Some("sas")).unwrap();
                    held = reload(&merged);
                }
            }
        }
    }
}

/// The copy that took the list had followed a rotation that the stored one had not: the old key is
/// refused as well.
#[test]
fn a_merge_refuses_the_key_the_sender_had_before_it_rotated() {
    let (own, _) = other(Some("first"));
    let mut us = Us::new();
    us.pair_with(&own, true).unwrap();
    let old = us.roster.clone();
    let mut next = own.clone();
    let (to_static, to_signing) = ([0x63; 32], [0x64; 32]);
    next.rotate(
        StaticKeypair::from_scalar(to_static),
        SigningKeypair::from_seed(to_signing),
        NOW,
    )
    .unwrap();
    us.roster
        .apply_verified_rotation(
            "first",
            next.rotation_chain(),
            next.static_key().public_bytes(),
            next.signing_key().public_key(),
        )
        .unwrap();
    assert_eq!(us.receive("first", next.signing_key(), "first"), Ok(true));
    for turn in 0..2 {
        let mut disk = old.clone();
        disk.absorb_held_revocations(&us.roster, None);
        us.roster = reload(&disk);
        for key in [&own, &next].map(|i| *i.static_key().public_bytes()) {
            let found = us.roster.lookup_active_by_static(&key);
            assert!(found.is_err(), "merge {turn}");
        }
        assert!(us.genuine_admitted(), "merge {turn}");
    }
}

/// The user revokes a peer whose list names somebody else, in a copy that does not know the
/// second entry. A merge gives that revoke its full reach.
#[test]
fn a_revoke_here_is_not_taken_for_the_list_of_the_peer() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let (before, labels) = both_entries(&us, &own, us.genuine.signing_key().public_key());
    let mut held = without(&before, "second");
    let key = own.signing_key().public_key();
    held.ingest_received_crl(sent(&own, 1, "somebody"), "first", key)
        .unwrap();
    held.revoke_peer("first").unwrap();
    for turn in 0..2 {
        let mut disk = before.clone();
        disk.absorb_held_revocations(&held, None);
        held = reload(&disk);
        for label in &labels {
            let state = held.get(label).unwrap().state;
            assert_eq!(state, PeerState::Revoked, "merge {turn}: {label}");
        }
    }
}

/// Merges `held` into a copy of `disk` as a process does before it writes: twice changes nothing,
/// and every static key either side refused is still refused.
fn merge(disk: &Roster, held: &Roster, case: &str) -> Roster {
    let mut merged = disk.clone();
    merged.absorb_held_revocations(held, None);
    assert!(!merged.absorb_held_revocations(held, None), "{case}");
    let merged = reload(&merged);
    let revoked = |r: &Roster| -> BTreeSet<[u8; 32]> {
        let marked = r.entries().filter(|(_, e)| e.state == PeerState::Revoked);
        marked.map(|(_, e)| e.static_pub).collect()
    };
    let refused = revoked(&merged);
    for (what, roster) in [("disk", disk), ("held", held)] {
        let lost: Vec<String> = revoked(roster)
            .difference(&refused)
            .map(device_id)
            .collect();
        assert!(lost.is_empty(), "{case}: lost {lost:?} of {what}");
    }
    merged
}

/// `peer` pairs with this device and gets the secrets a dial on wire v2 needs.
fn serve_v2(roster: &mut Roster, peer: &EndpointIdentity) {
    let id = peer.device_id();
    let key = peer.signing_key().public_key().clone();
    let static_pub = *peer.static_key().public_bytes();
    roster
        .record_pending_pair(static_pub, Some(key), "P".into(), "cli".into(), "s".into())
        .unwrap();
    roster.confirm_peer(&id, Some("s")).unwrap();
    let secrets = V2PeerSecrets::new([0x66; 32], [0x55; 32]);
    roster.set_peer_v2_secrets(&id, secrets).unwrap();
}

/// `peer` dials this device with a real session on `wire`.
fn dials(roster: &Roster, peer: &EndpointIdentity, wire: u8) -> Result<(), CoreError> {
    let v1 = |actions: Vec<SessionAction>| -> Vec<u8> {
        let sent = actions.into_iter().filter_map(|a| match a {
            SessionAction::WriteBytes(b) => Some(b),
            _ => None,
        });
        sent.flatten().collect()
    };
    let v2 = |actions: Vec<V2SessionAction>| -> Vec<u8> {
        let sent = actions.into_iter().filter_map(|a| match a {
            V2SessionAction::WriteBytes(b) => Some(b),
            _ => None,
        });
        sent.flatten().collect()
    };
    let us = identity(0x11, 0x12);
    let (mut ours, mut theirs, id) = (roster.clone(), Roster::new(), us.host_id());
    let key = us.signing_key().public_key().clone();
    let static_pub = *us.static_key().public_bytes();
    theirs.insert_pinned_host(id.into(), "Us".into(), static_pub, Some(key), 0, vec![])?;
    if wire == 1 {
        let mut i = SessionMachine::new_initiator(peer, id, None, None, None)?;
        let mut r = SessionMachine::new_responder(&us, None)?;
        let m1 = v1(i.start()?);
        let m2 = v1(r.feed_bytes(&m1, NOW, 1, &mut ours)?);
        let m3 = v1(i.feed_bytes(&m2, NOW, 2, &mut theirs)?);
        r.feed_bytes(&m3, NOW, 3, &mut ours)?;
        assert!(r.is_established());
    } else {
        let mut i = V2SessionInitiator::new(peer, id, [0x66; 32], None, None)?;
        let mut r = V2SessionResponder::new(&us)?;
        let m1 = v2(i.start(NOW)?);
        let m2 = v2(r.feed_bytes(&m1, NOW, 1, &mut ours)?);
        let m3 = v2(i.feed_bytes(&m2, NOW, 2, &mut theirs)?);
        r.feed_bytes(&m3, NOW, 3, &mut ours)?;
        assert!(r.is_established());
    }
    Ok(())
}

/// The sender under `first` after its rotation, revoked by a list of its old key and then by the
/// user: that merge left the entry without a signing key. Returns that roster and the rotated
/// sender.
fn revoked_after_a_rotation(us: &Us, before: &Roster) -> (Roster, EndpointIdentity) {
    let own = other(Some("first")).0;
    let mut next = own.clone();
    next.rotate(
        StaticKeypair::from_scalar([0x63; 32]),
        SigningKeypair::from_seed([0x64; 32]),
        NOW,
    )
    .unwrap();
    let mut disk = before.clone();
    disk.apply_verified_rotation(
        "first",
        next.rotation_chain(),
        next.static_key().public_bytes(),
        next.signing_key().public_key(),
    )
    .unwrap();
    // An app can drop an entry that is not the one it dials.
    disk.retain_active(|label, _| label != next.device_id());
    let mut stale = before.clone();
    let key = own.signing_key().public_key();
    stale
        .ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    let mut held = merge(&disk, &stale, "list");
    assert_eq!(held.get("first").unwrap().signing_pub, None);
    held.revoke_peer("first").unwrap();
    assert_genuine_admitted(&held, &us.genuine, "list");
    (held, next)
}

/// An older copy of the stored roster comes back after a revoke, and a process that still holds
/// the revoke merges it in. The peer has its rotated key in the older copy, or pairs again there.
#[test]
fn a_revoke_holds_for_the_rotated_key_when_an_older_roster_comes_back() {
    let mut us = Us::new();
    let empty = us.roster.clone();
    us.pair_with(&other(Some("first")).0, true).unwrap();
    let paired = us.roster.clone();
    let own = other(Some("first")).0;

    let mut both_keys = paired.clone();
    let rotated = revoked_after_a_rotation(&us, &paired).1;
    serve_v2(&mut both_keys, &rotated);

    let third = identity(0x41, 0x42).with_host_id("first");
    let mut taken = empty;
    write_entry(
        &mut taken,
        "first",
        *third.static_key().public_bytes(),
        Some(third.signing_key().public_key().clone()),
    );
    edit(&mut taken, |j| {
        j["entries"]["first"]["rotation_seq"] = 1.into()
    });
    serve_v2(&mut taken, &rotated);

    let cases = [
        ("pairs again", &paired, both_keys.clone()),
        ("was paired with both keys", &both_keys, both_keys.clone()),
        ("another peer has the label", &paired, taken),
    ];
    for (case, before, older) in cases {
        for has_key in [true, false] {
            let mut older = older.clone();
            if !has_key {
                let id = rotated.device_id();
                edit(&mut older, |j| {
                    j["entries"][id]
                        .as_object_mut()
                        .unwrap()
                        .remove("signing_pub");
                });
            }
            let case = format!("{case}, key {has_key}");
            let (mut held, next) = revoked_after_a_rotation(&us, before);
            for wire in [1, 2] {
                dials(&older, &next, wire).unwrap_or_else(|e| panic!("{case}, wire {wire}: {e}"));
            }
            for turn in 0..3 {
                let case = format!("{case}, merge {turn}");
                let mut merged = older.clone();
                merged.absorb_held_revocations(&held, None);
                for sender in [&own, &next] {
                    let s = sender.static_key().public_bytes();
                    let found = merged.lookup_active_by_static(s).map(drop);
                    assert!(matches!(found, Err(CoreError::PeerRevoked(_))), "{case}");
                    let again = merged
                        .clone()
                        .record_pending_pair(*s, None, "P".into(), "cli".into(), "s".into())
                        .map(drop);
                    assert!(matches!(again, Err(CoreError::PeerRevoked(_))), "{case}");
                }
                for wire in [1, 2] {
                    // Without its v2 secrets a revoked peer reads as an unknown one on wire v2.
                    let dialed = dials(&merged, &next, wire);
                    assert!(
                        matches!(
                            dialed,
                            Err(CoreError::PeerRevoked(_) | CoreError::HostKeyUnverified)
                        ),
                        "{case}, wire {wire}: {dialed:?}"
                    );
                }
                let other_peer = merged.get("first").unwrap();
                if other_peer.static_pub == *third.static_key().public_bytes() {
                    assert_eq!(other_peer.state, PeerState::Active, "{case}");
                    assert!(!merged.revokes_peer("first"), "{case}");
                }
                assert_genuine_admitted(&merged, &us.genuine, &case);
                held = merge(&older, &held, &case);
            }
        }
    }
}

/// The sender has no signing key under its label, and a second entry names the key of the genuine
/// peer. Another peer has the label in the stored copy. The static key of the sender is refused
/// from then on, and nothing is held against the key it named, however often copies are merged.
#[test]
fn a_sender_without_a_signing_key_stays_refused_beside_another_peer() {
    let us = Us::new();
    let own = other(Some("first")).0;
    let sender = *own.static_key().public_bytes();
    let key = own.signing_key().public_key();
    let named = us.genuine.signing_key().public_key().clone();
    let mut before = us.roster.clone();
    write_entry(&mut before, "first", sender, None);
    write_entry(&mut before, "second", sender, Some(named));
    let mut held = before.clone();
    held.ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();
    assert_eq!(held.get("second").unwrap().state, PeerState::Active);

    let peer = identity(0x41, 0x42);
    let mut taken = without(&before, "first");
    write_entry(
        &mut taken,
        "first",
        *peer.static_key().public_bytes(),
        Some(peer.signing_key().public_key().clone()),
    );
    let disks = [
        ("taken", taken.clone()),
        ("taken, no second", without(&taken, "second")),
        ("all", before),
    ];
    let mut seen = BTreeSet::new();
    let mut copies = vec![("list".to_owned(), held)];
    while let Some((case, held)) = copies.pop() {
        for (what, disk) in &disks {
            let case = format!("{case}, {what}");
            let merged = merge(disk, &held, &case);
            if !seen.insert(serde_json::to_string(&merged).unwrap()) {
                continue;
            }
            let found = merged.lookup_active_by_static(&sender).map(drop);
            assert!(matches!(found, Err(CoreError::PeerRevoked(_))), "{case}");
            assert_genuine_admitted(&merged, &us.genuine, &case);
            if what.starts_with("taken") {
                assert!(!merged.revokes_peer("first"), "{case}");
            }
            copies.push((case, merged));
        }
    }
}

/// The revoked records of `static_pub` without a signing key: from a revoke here, and from a list
/// of the peer.
fn keyless_records(roster: &Roster, static_pub: &[u8; 32]) -> (bool, bool) {
    let id = device_id(static_pub);
    let whole: String = static_pub.iter().map(|b| format!("{b:02x}")).collect();
    let has = |key: String| {
        roster.get(&key).is_some_and(|e| {
            e.state == PeerState::Revoked && e.static_pub == *static_pub && e.signing_pub.is_none()
        })
    };
    (
        has(format!("{id}#revoked-none")),
        has(format!("{id}#revoked-static-{whole}")),
    )
}

/// Copies around a peer with the entry "first" and no signing key.
struct Keyless {
    sender: [u8; 32],
    /// The entry of the same static key with another signing key.
    id: String,
    /// Another peer has "first" by now.
    taken: Roster,
    /// The same, and `id` is active with a grant and the secrets of wire v2.
    active: Roster,
    /// The user revoked "first".
    by_user: Roster,
    /// A list of the peer itself revoked "first". This copy also has the static key with another
    /// signing key under "second", which tells the list from a revoke of the user.
    by_list: Roster,
}

fn keyless_copies() -> Keyless {
    let us = Us::new();
    let own = other(Some("first")).0;
    let sender = *own.static_key().public_bytes();
    let mut before = us.roster.clone();
    write_entry(&mut before, "first", sender, None);
    let mut by_user = before.clone();
    by_user.revoke_peer("first").unwrap();
    let second = identity(0x61, 0x74);
    let mut by_list = before;
    let named = second.signing_key().public_key().clone();
    write_entry(&mut by_list, "second", sender, Some(named));
    let key = own.signing_key().public_key();
    by_list
        .ingest_received_crl(sent(&own, 1, "first"), "first", key)
        .unwrap();

    let peer = identity(0x41, 0x42);
    let mut taken = us.roster.clone();
    write_entry(
        &mut taken,
        "first",
        *peer.static_key().public_bytes(),
        Some(peer.signing_key().public_key().clone()),
    );
    let id = second.device_id();
    let mut active = taken.clone();
    serve_v2(&mut active, &second);
    active
        .mint_grant(
            &us.me,
            &id,
            vec!["notes.sync".into()],
            NOW,
            NOW + 60,
            [7; 16],
        )
        .unwrap();
    Keyless {
        sender,
        id,
        taken,
        active,
        by_user,
        by_list,
    }
}

impl Keyless {
    fn assert_reached(&self, roster: &Roster, case: &str) {
        let entry = roster.get(&self.id).unwrap();
        assert_eq!(entry.state, PeerState::Revoked, "{case}");
        assert!(entry.grants.is_empty(), "{case}");
        assert!(entry.v2_secrets.is_none(), "{case}");
        self.assert_refused(roster, case);
    }

    fn assert_refused(&self, roster: &Roster, case: &str) {
        let found = roster.lookup_active_by_static(&self.sender).map(drop);
        assert!(matches!(found, Err(CoreError::PeerRevoked(_))), "{case}");
    }
}

/// The user revokes an entry without a signing key, and another host has its label in the next
/// copy. The record there still reaches an entry with the same static key and any signing key.
#[test]
fn a_revoke_of_an_entry_without_a_signing_key_keeps_its_reach() {
    let c = keyless_copies();
    let kept = merge(&c.taken, &c.by_user, "revoke");
    assert_eq!(keyless_records(&kept, &c.sender), (true, false));
    c.assert_reached(&merge(&c.active, &kept, "next copy"), "next copy");
}

/// The same over three copies, where the second has the record that a list of the peer left.
#[test]
fn a_record_of_a_list_does_not_stand_in_for_a_revoke_here() {
    let c = keyless_copies();
    let listed = merge(&c.taken, &c.by_list, "list");
    assert_eq!(keyless_records(&listed, &c.sender), (false, true));
    let both = merge(&listed, &c.by_user, "revoke");
    assert_eq!(keyless_records(&both, &c.sender), (true, true));
    c.assert_reached(&merge(&c.active, &both, "third copy"), "third copy");
}

/// Both records side by side, in both directions. The one of a list alone marks no entry with
/// another signing key, but the static key is refused.
#[test]
fn records_of_a_revoke_here_and_of_a_list_stay_apart() {
    let c = keyless_copies();
    let user = merge(&c.taken, &c.by_user, "revoke");
    let list = merge(&c.taken, &c.by_list, "list");
    let beside = merge(&c.active, &list, "list alone");
    assert_eq!(beside.get(&c.id).unwrap().state, PeerState::Active);
    assert!(!beside.get(&c.id).unwrap().grants.is_empty());
    c.assert_refused(&beside, "list alone");

    let there = merge(&user, &list, "list into revoke");
    let back = merge(&list, &user, "revoke into list");
    for (case, both) in [("there", &there), ("back", &back)] {
        assert_eq!(keyless_records(both, &c.sender), (true, true), "{case}");
        assert_eq!(both.entries().count(), user.entries().count() + 1, "{case}");
        for (disk, what) in [(&c.active, "active"), (&beside, "beside")] {
            let case = format!("{case}, {what}");
            let reached = merge(disk, both, &case);
            c.assert_reached(&reached, &case);
            c.assert_reached(&merge(&reached, &list, &case), &case);
        }
        let again = merge(&merge(both, &user, case), &list, case);
        assert_eq!(again.entries().count(), both.entries().count(), "{case}");
    }
    c.assert_reached(&merge(&beside, &user, "revoke"), "revoke after the list");
}

/// A roster that version 0.5.0 wrote, with other line breaks: the user revoked "first", which had
/// no signing key, while another process gave that label to another host without one.
const WRITTEN_BY_0_5_0: &str = r#"{
  "entries": {
    "dev_21469e52ecee69ca#revoked-none": {
      "device_id": "dev_21469e52ecee69ca#revoked-none",
      "name": "Host", "kind": "host",
      "static_pub": [
        64, 73, 80, 45, 185, 44, 162, 52, 44, 63, 146, 218, 197, 214, 222,
        124, 133, 219, 93, 245, 64, 122, 91, 73, 150, 206, 57, 242, 239, 183,
        232, 39
      ],
      "rotation_seq": 0, "state": "revoked", "min_wire_version": 1
    },
    "first": {
      "device_id": "first",
      "name": "Host", "kind": "host",
      "static_pub": [
        122, 26, 78, 112, 155, 240, 133, 172, 73, 74, 186, 4, 105, 185, 177,
        237, 160, 171, 31, 120, 177, 106, 171, 183, 159, 254, 218, 144, 98,
        62, 133, 34
      ],
      "rotation_seq": 0, "state": "revoked", "min_wire_version": 1
    }
  },
  "crls": {}
}"#;

/// The record of that revoke, from an older file, beside the one of a list, in both directions.
#[test]
fn a_revoke_in_a_file_of_version_0_5_0_keeps_its_reach() {
    let c = keyless_copies();
    let old: Roster = serde_json::from_str(WRITTEN_BY_0_5_0).unwrap();
    assert_eq!(keyless_records(&old, &c.sender), (true, false));
    c.assert_refused(&old, "loaded");
    c.assert_reached(&merge(&c.active, &old, "old file"), "old file");
    let list = merge(&c.taken, &c.by_list, "list");
    let there = merge(&old, &list, "list into old file");
    let back = merge(&list, &old, "old file into list");
    for (case, both) in [("there", there), ("back", back)] {
        assert_eq!(keyless_records(&both, &c.sender), (true, true), "{case}");
        c.assert_refused(&both, case);
        c.assert_reached(&merge(&c.active, &both, case), case);
    }
}

/// A peer that rotates and lists itself again and again leaves one record for each static key the
/// user paired, however often the copies are merged.
#[test]
fn rotations_and_lists_do_not_make_the_roster_grow() {
    let us = Us::new();
    let mut peer = other(Some("first")).0;
    let mut disk = us.roster.clone();
    write_entry(
        &mut disk,
        "first",
        *peer.static_key().public_bytes(),
        Some(peer.signing_key().public_key().clone()),
    );
    let follow = |r: &mut Roster, peer: &EndpointIdentity| {
        r.apply_verified_rotation(
            "first",
            peer.rotation_chain(),
            peer.static_key().public_bytes(),
            peer.signing_key().public_key(),
        )
    };
    let size = |r: &Roster| r.entries().count();
    let paired = size(&disk);
    let mut stale = disk.clone();
    for n in 0..20u8 {
        stale = disk.clone();
        peer.rotate(
            StaticKeypair::from_scalar([0x80 + n; 32]),
            SigningKeypair::from_seed([0xa0 + n; 32]),
            NOW,
        )
        .unwrap();
        follow(&mut disk, &peer).unwrap();
        assert_eq!(size(&disk), paired, "rotation {n}");
    }
    let old = stale.get("first").unwrap().signing_pub.clone().unwrap();
    let signer = SigningKeypair::from_seed([0xa0 + 18; 32]);
    assert_eq!(&old, signer.public_key());
    for seq in 1..=20u64 {
        let list = RevocationListUnsigned {
            v: 1,
            issuer: "first".into(),
            seq,
            revoked_devices: vec!["first".into()],
            revoked_nonces: vec![],
            ts: "2026-11-20T00:00:00Z".into(),
        };
        let taken = stale.ingest_received_crl(sign_crl(list, &signer).unwrap(), "first", &old);
        assert_eq!(taken, Ok(true));
        disk = merge(&disk, &stale, &format!("list {seq}"));
        assert!(follow(&mut disk, &peer).is_err());
        // The entry, and beside it the key from before the last rotation.
        assert_eq!(size(&disk), paired + 1, "list {seq}");
    }
    assert_genuine_admitted(&disk, &us.genuine, "lists");
}

/// Two processes share one stored roster, and any older copy of it can come back. A merge never
/// drops a revoked static key ([`merge`] checks each one). The seeds reach merges in which only a
/// record without a signing key has the static key.
#[test]
fn a_merge_never_drops_a_revoked_static_key() {
    for seed in [125, 126, 152, 225] {
        random_merges(seed, 7);
    }
}

fn random_merges(seed: u64, runs: usize) {
    let mut state = seed;
    let mut below = move |n: usize| {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    };
    let start = other(Some("first")).0;
    let mut chain = vec![start.clone()];
    for n in 0..2u8 {
        let mut next = chain[usize::from(n)].clone();
        next.rotate(
            StaticKeypair::from_scalar([0x63 + n; 32]),
            SigningKeypair::from_seed([0x73 + n; 32]),
            NOW,
        )
        .unwrap();
        chain.push(next);
    }
    let bystander = identity(0x41, 0x42);
    let labels = ["first".to_owned(), "second".to_owned()]
        .into_iter()
        .chain(chain.iter().map(EndpointIdentity::device_id))
        .collect::<Vec<_>>();
    let mut merges = 0;
    for run in 0..runs {
        let mut disk = Roster::new();
        let mut memory = [Roster::new(), Roster::new()];
        let mut older = vec![disk.clone()];
        for step in 0..16 {
            let case = format!("history {run}, step {step}");
            let label = &labels[below(labels.len())];
            let at = below(chain.len());
            let sender = &chain[at];
            let process = below(2);
            let key = |i: &EndpointIdentity| Some(i.signing_key().public_key().clone());
            let what = below(12);
            // A session takes a list in memory, everything else starts from the merged roster.
            if what < 3 {
                let r = &mut memory[process];
                if let Some(signer) = r.lookup_active_signing_key(label)
                    && let Some(from) = chain
                        .iter()
                        .find(|i| *i.signing_key().public_key() == signer)
                {
                    let named = [label.clone(), sender.device_id()];
                    let from = from.clone().with_host_id(label.clone());
                    let list = sent(&from, 1 + below(2) as u64, &named[below(2)]);
                    let _ = r.ingest_received_crl(list, label, &signer);
                }
                continue;
            }
            match what {
                3 | 4 => disk = older[below(older.len())].clone(),
                _ => {
                    let mut r = merge(&disk, &memory[process], &case);
                    merges += 1;
                    let pub_of = |i: &EndpointIdentity| *i.static_key().public_bytes();
                    let _ = match what {
                        5 | 6 => {
                            let who = if below(4) == 0 { &bystander } else { sender };
                            let pin = if below(5) == 0 { None } else { key(who) };
                            let seq = at as u64;
                            r.insert_pinned_host(
                                label.clone(),
                                "H".into(),
                                pub_of(who),
                                pin,
                                seq,
                                vec![],
                            )
                            .map(drop)
                        }
                        7 => {
                            r.record_pending_pair(
                                pub_of(sender),
                                key(sender),
                                "D".into(),
                                "cli".into(),
                                "s".into(),
                            )
                            .map(drop)
                            .and_then(|()| r.confirm_peer(&sender.device_id(), Some("s")).map(drop))
                        }
                        8 | 9 => r
                            .apply_verified_rotation(
                                label,
                                sender.rotation_chain(),
                                &pub_of(sender),
                                sender.signing_key().public_key(),
                            )
                            .map(drop),
                        10 => r.revoke_peer(label),
                        _ => {
                            r.retain_active(|l, _| l != label);
                            Ok(())
                        }
                    };
                    memory[process] = merge(&r, &memory[process], &case);
                    disk = r;
                    older.push(disk.clone());
                }
            }
        }
        for (process, held) in memory.iter().enumerate() {
            for (at, disk) in older.iter().enumerate() {
                merge(
                    disk,
                    held,
                    &format!("history {run}, process {process}, copy {at}"),
                );
                merges += 1;
            }
        }
    }
    assert!(merges > 10 * runs, "{merges}");
}
