//! Which group members a roster revokes, and what is left to do about them.

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::group::{
    GroupBook, GroupBuildParams, GroupMember, GroupSigner, RevokedMemberAction, add_member,
    create_group, roster_revokes_member,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::Roster;

const NOW: u64 = 1_795_564_800;

fn id(seed: u8, host: Option<&str>) -> EndpointIdentity {
    keys(seed, seed + 1, host)
}

fn keys(static_seed: u8, signing_seed: u8, host: Option<&str>) -> EndpointIdentity {
    let id = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([static_seed; 32]),
        SigningKeypair::from_seed([signing_seed; 32]),
    );
    match host {
        Some(host) => id.with_host_id(host),
        None => id,
    }
}

fn member(id: &EndpointIdentity) -> GroupMember {
    GroupMember::new(
        id.static_key().public_bytes(),
        "node",
        id.signing_key().public_key(),
        vec![],
        vec![],
    )
}

fn pin(roster: &mut Roster, peer: &EndpointIdentity) {
    roster
        .insert_pinned_host(
            peer.host_id().to_string(),
            "peer".into(),
            *peer.static_key().public_bytes(),
            Some(peer.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
}

fn blocked(roster: &Roster, peer: &EndpointIdentity) -> bool {
    let m = member(peer);
    roster_revokes_member(
        roster,
        &m.device_id,
        &m.static_pub,
        &m.relay_pub,
        &m.signing_pub_hash,
    )
}

fn list(issuer: &EndpointIdentity, revoked: &[String]) -> RevocationList {
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: issuer.host_id().to_string(),
            seq: 1,
            revoked_devices: revoked.to_vec(),
            revoked_nonces: vec![],
            ts: "2026-11-25T00:00:00Z".into(),
        },
        issuer.signing_key(),
    )
    .unwrap()
}

#[test]
fn a_revoked_peer_is_blocked_by_any_of_its_identities() {
    let phone = id(0x11, Some("phone"));
    let other = id(0x21, None);
    let mut roster = Roster::new();
    pin(&mut roster, &phone);
    pin(&mut roster, &other);
    assert!(!blocked(&roster, &phone));
    roster.revoke_peer("phone").unwrap();

    assert!(blocked(&roster, &phone));
    assert!(
        blocked(&roster, &keys(0x31, 0x12, None)),
        "same signing key"
    );
    assert!(blocked(&roster, &keys(0x11, 0x32, None)), "same static key");
    assert!(!blocked(&roster, &other));
    assert!(!blocked(&roster, &id(0x41, None)), "never paired");
    assert!(roster.revokes_peer("phone"));
    assert!(roster.revokes_peer(&phone.device_id()));
    assert!(!roster.revokes_peer(&other.device_id()));

    let m = member(&other);
    assert!(roster_revokes_member(
        &roster,
        &m.device_id,
        "?",
        &m.relay_pub,
        &m.signing_pub_hash,
    ));
    assert!(roster_revokes_member(
        &roster,
        &m.device_id,
        &m.static_pub,
        &m.relay_pub,
        "?",
    ));
    let foreign_relay = b64url_encode(SigningKeypair::from_seed([0x7E; 32]).ed25519_public_bytes());
    let spoofed = member(&keys(0x31, 0x12, None));
    assert!(
        roster_revokes_member(
            &roster,
            &spoofed.device_id,
            &spoofed.static_pub,
            &foreign_relay,
            &spoofed.signing_pub_hash,
        ),
        "same signing_pub_hash with foreign relay_pub"
    );
}

#[test]
fn a_revoked_label_does_not_block_the_device_it_imitates() {
    let phone = id(0x11, None);
    let host = id(0x21, Some(&phone.device_id()));
    let mut roster = Roster::new();
    pin(&mut roster, &host);
    pin(&mut roster, &phone.with_host_id("phone"));
    roster.revoke_peer(host.host_id()).unwrap();
    assert!(blocked(&roster, &host));
    assert!(!blocked(&roster, &id(0x11, None)));
}

#[test]
fn a_revoked_label_does_not_block_a_member_that_was_never_paired() {
    let (root, phone) = (id(0x11, None), id(0x21, None));
    let host = id(0x31, Some(&phone.device_id()));
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(root.signing_key(), "home", 1, member(&root), params).unwrap();
    let signer = GroupSigner::root(root.signing_key());
    let (m2, _) = add_member(&m1, &signer, member(&phone), &s1, params).unwrap();
    let mut book = GroupBook::new();
    book.ingest_group_manifest(&m2, NOW, None).unwrap();

    let mut roster = Roster::new();
    pin(&mut roster, &host);
    roster.revoke_peer(host.host_id()).unwrap();
    assert!(blocked(&roster, &host));
    assert!(!blocked(&roster, &phone));
    assert!(
        book.revoked_memberships(&roster, &root.device_id(), host.host_id())
            .is_empty()
    );
}

#[test]
fn a_revoked_peer_is_blocked_by_the_key_it_had_before_a_rotation() {
    let old = id(0x11, None);
    let mut rotated = old.clone();
    let mut roster = Roster::new();
    pin(&mut roster, &old);
    rotated
        .rotate(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
            NOW,
        )
        .unwrap();
    roster
        .apply_verified_rotation(
            &old.device_id(),
            rotated.rotation_chain(),
            rotated.static_key().public_bytes(),
            rotated.signing_key().public_key(),
        )
        .unwrap();
    assert!(!blocked(&roster, &old));
    roster.revoke_peer(&old.device_id()).unwrap();
    assert!(blocked(&roster, &old));
    assert!(blocked(&roster, &rotated));
}

#[test]
fn a_revoked_unconfirmed_host_is_listed_with_its_groups() {
    let (root, laptop) = (id(0x11, None), id(0x21, None));
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(root.signing_key(), "home", 1, member(&root), params).unwrap();
    let signer = GroupSigner::root(root.signing_key());
    let (m2, _) = add_member(&m1, &signer, member(&laptop), &s1, params).unwrap();
    let mut book = GroupBook::new();
    book.ingest_group_manifest(&m2, NOW, None).unwrap();

    let mut roster = Roster::new();
    roster
        .record_pending_host(
            "laptop".into(),
            "Laptop".into(),
            *laptop.static_key().public_bytes(),
            laptop.signing_key().public_key().clone(),
            0,
            "abcd".into(),
            vec![],
        )
        .unwrap();
    roster.revoke_peer(&laptop.device_id()).unwrap();
    assert!(roster.get(&laptop.device_id()).is_none());
    let found = book.revoked_memberships(&roster, &root.device_id(), &laptop.device_id());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].member, laptop.device_id());
}

#[test]
fn a_host_that_revokes_itself_does_not_block_the_device_it_is_labelled_like() {
    let phone = id(0x11, None);
    let host = id(0x21, Some(&phone.device_id()));
    let mut roster = Roster::new();
    pin(&mut roster, &host);
    roster
        .ingest_received_crl(
            list(&host, &[phone.device_id()]),
            host.host_id(),
            host.signing_key().public_key(),
        )
        .unwrap();
    assert!(blocked(&roster, &host));
    assert!(!blocked(&roster, &phone));
}

#[test]
fn a_revoked_trust_anchor_is_blocked() {
    let anchor = id(0x11, None);
    let mut roster = Roster::new();
    roster
        .add_trust_anchor("ops".into(), anchor.signing_key().public_key().clone())
        .unwrap();
    assert!(!blocked(&roster, &anchor));
    roster.revoke_trust_anchor("ops").unwrap();
    assert!(blocked(&roster, &anchor));
    let m = member(&keys(0x31, 0x12, None));
    let foreign_relay = b64url_encode(SigningKeypair::from_seed([0x7E; 32]).ed25519_public_bytes());
    assert!(
        roster_revokes_member(
            &roster,
            &m.device_id,
            &m.static_pub,
            &foreign_relay,
            &m.signing_pub_hash,
        ),
        "revoked trust anchor matched by signing_pub_hash"
    );
}

#[test]
fn a_revoked_peer_is_listed_when_only_signing_pub_hash_matches() {
    let (root, phone) = (id(0x11, None), id(0x21, None));
    let rotated = keys(0x31, 0x22, None);
    let mut disguised = member(&rotated);
    disguised.relay_pub =
        b64url_encode(SigningKeypair::from_seed([0x7E; 32]).ed25519_public_bytes());
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(root.signing_key(), "home", 1, member(&root), params).unwrap();
    let signer = GroupSigner::root(root.signing_key());
    let (m2, _) = add_member(&m1, &signer, disguised, &s1, params).unwrap();
    let mut book = GroupBook::new();
    book.ingest_group_manifest(&m2, NOW, None).unwrap();

    let mut roster = Roster::new();
    pin(&mut roster, &phone);
    roster.revoke_peer(&phone.device_id()).unwrap();
    let found = book.revoked_memberships(&roster, &root.device_id(), &phone.device_id());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].member, rotated.device_id());
}

#[test]
fn a_received_list_blocks_only_its_issuer() {
    let host = id(0x11, Some("host"));
    let phone = id(0x21, None);
    let mut roster = Roster::new();
    pin(&mut roster, &host);
    pin(&mut roster, &phone);
    let revoked = [phone.device_id(), host.device_id()];
    let key = host.signing_key().public_key();
    roster
        .ingest_received_crl(list(&host, &revoked), "host", key)
        .unwrap();
    assert!(!blocked(&roster, &phone));
    assert!(blocked(&roster, &host));
    roster
        .ingest_crl(list(&host, &revoked), "host", key)
        .unwrap();
    assert!(blocked(&roster, &phone));
}

#[test]
fn a_revoked_peer_is_listed_with_the_step_each_member_can_take() {
    let (root, phone, laptop) = (id(0x11, None), id(0x21, None), id(0x31, None));
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(root.signing_key(), "home", 1, member(&root), params).unwrap();
    let signer = GroupSigner::root(root.signing_key());
    let (m2, s2) = add_member(&m1, &signer, member(&phone), &s1, params).unwrap();
    let (m3, _) = add_member(&m2, &signer, member(&laptop), &s2, params).unwrap();
    let mut book = GroupBook::new();
    book.ingest_group_manifest(&m3, NOW, None).unwrap();

    let steps = |local: &EndpointIdentity, peer: &EndpointIdentity| {
        let mut roster = Roster::new();
        pin(&mut roster, peer);
        assert!(
            book.revoked_memberships(&roster, &local.device_id(), &peer.device_id())
                .is_empty()
        );
        roster.revoke_peer(&peer.device_id()).unwrap();
        book.revoked_memberships(&roster, &local.device_id(), &peer.device_id())
    };
    let found = steps(&root, &phone);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].member, phone.device_id());
    assert_eq!(found[0].action, RevokedMemberAction::Remove);
    let found = steps(&laptop, &phone);
    assert_eq!(found[0].action, RevokedMemberAction::AskRoot);
    assert_eq!(found[0].roots, vec![root.device_id()]);
    let found = steps(&laptop, &root);
    assert_eq!(found[0].action, RevokedMemberAction::Leave);
    assert!(steps(&laptop, &id(0x41, None)).is_empty());
    assert!(steps(&id(0x51, None), &phone).is_empty());
}

#[test]
fn a_revoked_peer_never_names_the_local_device_as_the_member() {
    let (root, phone) = (id(0x11, None), id(0x21, None));
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(root.signing_key(), "home", 1, member(&root), params).unwrap();
    let signer = GroupSigner::root(root.signing_key());
    let (m2, _) = add_member(&m1, &signer, member(&phone), &s1, params).unwrap();
    let mut book = GroupBook::new();
    book.ingest_group_manifest(&m2, NOW, None).unwrap();

    for local in [&root, &phone] {
        // A host that gave the signing key of this device as its own.
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x71; 32]),
            local.signing_key().clone(),
        )
        .with_host_id("studio");
        let mut roster = Roster::new();
        pin(&mut roster, &host);
        roster.revoke_peer("studio").unwrap();
        assert_eq!(
            book.revoked_memberships(&roster, &local.device_id(), "studio"),
            vec![]
        );
    }
}
