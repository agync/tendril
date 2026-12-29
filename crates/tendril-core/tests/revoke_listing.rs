//! `Roster::revoke_peer_listing_at` tells which other peers and trust anchors a revocation
//! reached through a shared key, and revokes exactly what `Roster::revoke_peer_at` does.

use tendril_core::crypto::{SigningKeypair, StaticKeypair, device_id};
use tendril_core::error::CoreError;
use tendril_core::roster::{
    AlsoRevoked, AnchorState, PeerState, RevokedKind, RevokedReason, Roster,
};

const NOW: u64 = 1_795_564_800;

fn static_pub(seed: u8) -> [u8; 32] {
    *StaticKeypair::from_scalar([seed; 32]).public_bytes()
}

fn id_of(seed: u8) -> String {
    device_id(&static_pub(seed))
}

fn signing(seed: u8) -> SigningKeypair {
    SigningKeypair::from_seed([seed; 32])
}

/// A peer that paired with this device: the entry is keyed by its device id.
fn pair(roster: &mut Roster, stat: u8, sign: u8, name: &str) -> Result<String, CoreError> {
    roster.record_pending_pair(
        static_pub(stat),
        Some(signing(sign).public_key().clone()),
        name.into(),
        "cli".into(),
        "sas".into(),
    )?;
    roster.confirm_peer(&id_of(stat), Some("sas"))?;
    Ok(id_of(stat))
}

/// A host this device paired with: the entry is keyed by the host id.
fn pin(roster: &mut Roster, host_id: &str, stat: u8, sign: u8) -> Result<(), CoreError> {
    roster
        .insert_pinned_host(
            host_id.into(),
            "Host".into(),
            static_pub(stat),
            Some(signing(sign).public_key().clone()),
            0,
            vec![],
        )
        .map(|_| ())
}

fn anchor(roster: &mut Roster, id: &str, sign: u8) {
    roster
        .add_trust_anchor(id.into(), signing(sign).public_key().clone())
        .unwrap();
}

fn row(id: &str, name: &str, kind: RevokedKind, reason: RevokedReason) -> AlsoRevoked {
    AlsoRevoked {
        id: id.into(),
        name: name.into(),
        kind,
        reason,
    }
}

/// Revokes `id` and checks that the roster ends as after a plain revoke.
fn revoke(roster: &mut Roster, id: &str) -> Vec<AlsoRevoked> {
    let mut plain = roster.clone();
    plain.revoke_peer_at(id, true, NOW).unwrap();
    let listed = roster.revoke_peer_listing_at(id, true, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(&*roster).unwrap(),
        serde_json::to_value(&plain).unwrap()
    );
    listed
}

/// One device under two entries, another peer and a trust anchor with its signing key, and a
/// peer and an anchor that share nothing.
fn shared_keys() -> Roster {
    let mut roster = Roster::new();
    pair(&mut roster, 1, 0x41, "Laptop").unwrap();
    pin(&mut roster, "laptop", 1, 0x41).unwrap();
    pair(&mut roster, 2, 0x41, "Tablet").unwrap();
    pair(&mut roster, 3, 0x43, "Phone").unwrap();
    anchor(&mut roster, "ci", 0x41);
    anchor(&mut roster, "other-ci", 0x44);
    roster
}

#[test]
fn a_revoke_lists_every_other_record_it_reaches_and_why() {
    use RevokedKind::{Peer, TrustAnchor};
    use RevokedReason::{SameSigningKey, SameStaticKey};

    let mut roster = shared_keys();
    let listed = revoke(&mut roster, &id_of(1));
    let tablet = row(&id_of(2), "Tablet", Peer, SameSigningKey);
    let ci = row("ci", "ci", TrustAnchor, SameSigningKey);
    assert_eq!(
        listed,
        [tablet, row("laptop", "Host", Peer, SameStaticKey), ci,]
    );
    for gone in [id_of(1), id_of(2), "laptop".into()] {
        assert_eq!(roster.get(&gone).unwrap().state, PeerState::Revoked);
    }
    assert_eq!(roster.get(&id_of(3)).unwrap().state, PeerState::Active);
    assert_eq!(
        roster.trust_anchor("other-ci").unwrap().state,
        AnchorState::Active
    );

    // Nothing is listed twice: they were revoked before this call.
    assert_eq!(revoke(&mut roster, &id_of(1)), []);
    assert_eq!(revoke(&mut roster, "laptop"), []);
}

#[test]
fn a_revoke_of_a_peer_with_keys_of_its_own_lists_nothing() {
    let mut roster = shared_keys();
    assert_eq!(revoke(&mut roster, &id_of(3)), []);
}

#[test]
fn an_entry_that_was_already_refused_is_not_listed() {
    let mut roster = shared_keys();
    let mut json = serde_json::to_value(&roster).unwrap();
    // The tablet's signing key was revoked before, through a record that left its entry active.
    let mut gone = json["entries"][id_of(2)].clone();
    let own = serde_json::to_value(signing(0x45).public_key()).unwrap();
    gone["signing_pub"] = own.clone();
    gone["static_pub"] = serde_json::to_value(static_pub(9)).unwrap();
    gone["device_id"] = "gone".into();
    gone["state"] = "revoked".into();
    json["entries"]["gone"] = gone;
    json["entries"][id_of(2)]["signing_pub"] = own;
    roster = serde_json::from_value(json).unwrap();

    let listed = revoke(&mut roster, &id_of(1));
    let ids: Vec<&str> = listed.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["laptop", "ci"]);
}

#[test]
fn a_revoked_claim_lists_the_entries_that_share_its_keys() {
    let mut roster = Roster::new();
    pair(&mut roster, 1, 0x41, "Laptop").unwrap();
    pair(&mut roster, 2, 0x42, "Tablet").unwrap();
    // Unconfirmed hosts: one with the laptop's static key, one with the tablet's signing key.
    for (host_id, stat, sign) in [("laptop", 1, 0x41), ("kiosk", 3, 0x42)] {
        roster
            .record_pending_host(
                host_id.into(),
                "Host".into(),
                static_pub(stat),
                signing(sign).public_key().clone(),
                0,
                "sas".into(),
                vec![],
            )
            .unwrap();
    }

    let by_host_id = revoke(&mut roster.clone(), "laptop");
    assert_eq!(
        by_host_id,
        [row(
            &id_of(1),
            "Laptop",
            RevokedKind::Peer,
            RevokedReason::SameStaticKey
        )]
    );
    let by_device_id = revoke(&mut roster, &id_of(3));
    assert_eq!(
        by_device_id,
        [row(
            &id_of(2),
            "Tablet",
            RevokedKind::Peer,
            RevokedReason::SameSigningKey
        )]
    );
}

#[test]
fn a_device_revoked_with_a_shared_signing_key_needs_two_new_keys() {
    let mut roster = shared_keys();
    revoke(&mut roster, &id_of(1));
    let refused = |result: Result<String, CoreError>| {
        assert!(
            matches!(result, Err(CoreError::PeerRevoked(_))),
            "{result:?}"
        );
    };
    // The tablet with its old keys, or with only one of the two changed.
    refused(pair(&mut roster.clone(), 2, 0x41, "Tablet"));
    refused(pair(&mut roster.clone(), 12, 0x41, "Tablet"));
    refused(pair(&mut roster.clone(), 2, 0x52, "Tablet"));
    pair(&mut roster.clone(), 12, 0x52, "Tablet").unwrap();
}

#[test]
fn a_host_revoked_with_a_shared_key_also_needs_a_new_host_id() {
    let mut roster = shared_keys();
    revoke(&mut roster, &id_of(1));
    let same_id = pin(&mut roster.clone(), "laptop", 12, 0x52);
    assert!(
        matches!(same_id, Err(CoreError::PeerRevoked(_))),
        "{same_id:?}"
    );
    pin(&mut roster, "laptop-2", 12, 0x52).unwrap();
}

#[test]
fn a_revoked_trust_anchor_needs_a_new_key_and_a_new_id() {
    let mut roster = shared_keys();
    revoke(&mut roster, &id_of(1));
    let mut add = |id: &str, sign: u8| {
        roster
            .add_trust_anchor(id.into(), signing(sign).public_key().clone())
            .map(|_| ())
    };
    assert!(add("ci", 0x54).is_err());
    assert!(add("ci-2", 0x41).is_err());
    add("ci-2", 0x54).unwrap();
}
