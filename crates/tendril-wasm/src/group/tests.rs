use tendril_core::crypto::b64url_encode;
use tendril_core::grants::{RevocationListUnsigned, sign_crl};
use tendril_core::group::{
    GroupBuildParams, GroupMember, GroupSigner, V2GroupSecrets, add_member, create_group,
    decode_group_rendezvous_frame, encode_group_rendezvous_frame, issue_admin_grant, remove_member,
};
use tendril_core::identity::EndpointIdentity;

use super::*;
use crate::WasmIdentity;

const NOW: u64 = 1_795_564_800;
const CRL_TS: &str = "2026-11-25T00:00:00Z";

struct Actor {
    id: EndpointIdentity,
}

impl Actor {
    fn new(host_id: &str) -> Self {
        Self {
            id: EndpointIdentity::generate().unwrap().with_host_id(host_id),
        }
    }

    fn device_id(&self) -> String {
        self.id.device_id()
    }

    fn member(&self, caps: Vec<String>) -> GroupMember {
        GroupMember::new(
            self.id.static_key().public_bytes(),
            self.id.host_id(),
            self.id.signing_key().public_key(),
            Vec::new(),
            caps,
        )
    }
}

fn caps(gid: &str) -> Vec<String> {
    vec![format!("group.send:{gid}"), format!("group.recv:{gid}")]
}

fn pin(roster: &mut Roster, peer: &Actor) {
    roster
        .insert_pinned_host(
            peer.id.host_id().to_owned(),
            peer.id.host_id().to_owned(),
            *peer.id.static_key().public_bytes(),
            Some(peer.id.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
}

struct Mesh {
    root: Actor,
    local: Actor,
    sibling: Actor,
    group_id: String,
    manifest: GroupManifest,
    secrets: V2GroupSecrets,
}

fn mesh() -> Mesh {
    let root = Actor::new("root-host");
    let local = Actor::new("web-host");
    let sibling = Actor::new("sibling-host");
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(
        root.id.signing_key(),
        "mesh",
        1,
        root.member(Vec::new()),
        params,
    )
    .unwrap();
    let gid = m1.group_id.clone();
    let signer = GroupSigner::root(root.id.signing_key());
    let (m2, s2) = add_member(&m1, &signer, local.member(caps(&gid)), &s1, params).unwrap();
    let (m3, s3) = add_member(&m2, &signer, sibling.member(caps(&gid)), &s2, params).unwrap();
    Mesh {
        root,
        local,
        sibling,
        group_id: gid,
        manifest: m3,
        secrets: s3,
    }
}

fn local_book(m: &Mesh) -> WasmGroupBook {
    WasmGroupBook::from_parts(m.local.device_id(), GroupBook::new())
}

fn roster_with_root(m: &Mesh) -> Roster {
    let mut roster = Roster::new();
    pin(&mut roster, &m.root);
    roster
}

fn pinned(m: &Mesh) -> (WasmGroupBook, Roster) {
    let roster = roster_with_root(m);
    let mut book = local_book(m);
    book.ingest_manifest_inner(&roster, &m.root.device_id(), &m.manifest, NOW)
        .unwrap();
    (book, roster)
}

fn revoke_sibling(m: &Mesh) -> GroupManifest {
    let signer = GroupSigner::root(m.root.id.signing_key());
    remove_member(
        &m.manifest,
        &signer,
        &m.sibling.device_id(),
        &m.secrets,
        GroupBuildParams::new(NOW + 10),
    )
    .unwrap()
    .0
}

#[test]
fn first_contact_pins_only_from_signer_peer() {
    let m = mesh();
    let roster = roster_with_root(&m);
    let root_id = m.root.device_id();

    let mut book = local_book(&m);
    let out = book
        .ingest_manifest_inner(&roster, &root_id, &m.manifest, NOW)
        .unwrap();
    assert_eq!(out.status, GroupIngestStatus::Created);
    assert_eq!(book.inner.group_ids(), vec![m.group_id.clone()]);
}

#[test]
fn first_contact_refuses_member_that_is_not_the_signer() {
    let m = mesh();
    let mut roster = roster_with_root(&m);
    pin(&mut roster, &m.sibling);
    let mut book = local_book(&m);
    let err = book
        .ingest_manifest_inner(&roster, &m.sibling.device_id(), &m.manifest, NOW)
        .unwrap_err();
    assert!(err.contains("manifest signer"), "{err}");
    assert!(book.inner.group_ids().is_empty());
}

#[test]
fn first_contact_refuses_unpaired_signer_and_wrong_pin() {
    let m = mesh();
    let mut book = local_book(&m);
    let err = book
        .ingest_manifest_inner(&Roster::new(), &m.root.device_id(), &m.manifest, NOW)
        .unwrap_err();
    assert!(err.contains("not an active paired peer"), "{err}");

    let mut other_pin = Roster::new();
    let impostor = Actor::new("root-host");
    other_pin
        .insert_pinned_host(
            "root-host".to_owned(),
            "root-host".to_owned(),
            *m.root.id.static_key().public_bytes(),
            Some(impostor.id.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    let err = book
        .ingest_manifest_inner(&other_pin, &m.root.device_id(), &m.manifest, NOW)
        .unwrap_err();
    assert!(err.contains("differs from the paired peer"), "{err}");
    assert!(book.inner.group_ids().is_empty());
}

#[test]
fn first_contact_refuses_when_local_is_not_a_member() {
    let m = mesh();
    let roster = roster_with_root(&m);
    let outsider = Actor::new("outsider");
    let mut book = WasmGroupBook::from_parts(outsider.device_id(), GroupBook::new());
    let err = book
        .ingest_manifest_inner(&roster, &m.root.device_id(), &m.manifest, NOW)
        .unwrap_err();
    assert!(
        err.contains("local device is not an active member"),
        "{err}"
    );
}

#[test]
fn first_contact_refuses_crl_revoked_signer() {
    let m = mesh();
    let mut roster = roster_with_root(&m);
    let crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: "root-host".to_owned(),
            seq: 1,
            revoked_devices: vec![m.root.device_id()],
            revoked_nonces: Vec::new(),
            ts: CRL_TS.to_owned(),
        },
        m.root.id.signing_key(),
    )
    .unwrap();
    roster
        .ingest_crl(crl, "root-host", m.root.id.signing_key().public_key())
        .unwrap();
    let mut book = local_book(&m);
    assert!(
        book.ingest_manifest_inner(&roster, &m.root.device_id(), &m.manifest, NOW)
            .is_err()
    );
}

#[test]
fn known_group_updates_and_revocation_removes_authority() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    book.authorize_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap();

    let revoked = revoke_sibling(&m);
    let out = book
        .ingest_manifest_inner(&roster, &m.local.device_id(), &revoked, NOW + 10)
        .unwrap();
    assert_eq!(out.status, GroupIngestStatus::Updated);
    assert_eq!(out.newly_revoked, vec![sib.clone()]);

    let err = book
        .authorize_inner(&roster, &m.group_id, &sib, &send, NOW + 10)
        .unwrap_err();
    assert!(err.contains(&sib), "{err}");
    let targets = book
        .broadcast_targets_inner(&roster, &m.group_id, None, NOW + 10)
        .unwrap();
    assert!(targets.is_empty(), "{targets:?}");

    let stale = book
        .ingest_manifest_inner(&roster, &m.root.device_id(), &m.manifest, NOW + 20)
        .unwrap_err();
    assert!(stale.to_lowercase().contains("rollback"), "{stale}");
}

#[test]
fn broadcast_targets_filter_by_recv_cap_and_require_local_send() {
    let m = mesh();
    let (book, roster) = pinned(&m);
    let targets = book
        .broadcast_targets_inner(&roster, &m.group_id, None, NOW)
        .unwrap();
    assert_eq!(targets, vec![m.sibling.device_id()]);
    assert!(!targets.contains(&m.local.device_id()));

    let err = book
        .broadcast_targets_inner(
            &roster,
            &m.group_id,
            Some(&format!("group.admin:{}", m.group_id)),
            NOW,
        )
        .unwrap_err();
    assert!(err.contains("not a group admin"), "{err}");
}

#[test]
fn authorize_rejects_foreign_group_scope_unknown_peers_and_expiry() {
    let m = mesh();
    let (book, roster) = pinned(&m);
    let sib = m.sibling.device_id();
    assert!(
        book.authorize_inner(&roster, &m.group_id, &sib, "group.send:grp_other", NOW)
            .is_err()
    );
    assert!(
        book.authorize_inner(
            &roster,
            &m.group_id,
            "dev_unknown",
            &format!("group.send:{}", m.group_id),
            NOW
        )
        .is_err()
    );
    assert!(
        book.authorize_inner(&roster, "grp_missing", &sib, "group.send:grp_missing", NOW)
            .is_err()
    );
    let far = NOW + 200 * 86_400;
    assert!(
        book.authorize_inner(
            &roster,
            &m.group_id,
            &sib,
            &format!("group.send:{}", m.group_id),
            far
        )
        .is_err()
    );
    assert!(
        book.broadcast_targets_inner(&roster, &m.group_id, None, far)
            .is_err()
    );
}

#[test]
fn authorize_applies_root_crl_stored_under_root_device_id() {
    let m = mesh();
    let (book, mut roster) = pinned(&m);
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    book.authorize_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap();
    ingest_root_crl(&m, &mut roster, vec![sib.clone()]);
    let err = book
        .authorize_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap_err();
    assert!(err.contains(&sib), "{err}");
    let targets = book
        .broadcast_targets_inner(&roster, &m.group_id, None, NOW)
        .unwrap();
    assert!(!targets.contains(&sib));
}

#[test]
fn authorize_applies_root_crl_stored_under_root_host_id() {
    let m = mesh();
    let (book, mut roster) = pinned(&m);
    let host = m.root.id.host_id().to_owned();
    assert_ne!(host, m.root.device_id());
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    let list = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: host.clone(),
            seq: 1,
            revoked_devices: vec![sib.clone()],
            revoked_nonces: Vec::new(),
            ts: CRL_TS.to_owned(),
        },
        m.root.id.signing_key(),
    )
    .unwrap();
    roster
        .ingest_crl(list, &host, m.root.id.signing_key().public_key())
        .unwrap();
    let err = book
        .authorize_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap_err();
    assert!(err.contains(&sib), "{err}");
    let targets = book
        .broadcast_targets_inner(&roster, &m.group_id, None, NOW)
        .unwrap();
    assert!(targets.is_empty(), "{targets:?}");
}

#[test]
fn co_admin_manifest_is_accepted_with_root_crl_when_root_host_id_differs() {
    let m = mesh();
    let (mut book, mut roster) = pinned(&m);
    assert_ne!(m.root.id.host_id(), m.root.device_id());
    let params = GroupBuildParams::new(NOW + 10);
    let sib = m.sibling.device_id();
    let grant = issue_admin_grant(
        m.root.id.signing_key(),
        &m.root.device_id(),
        &m.group_id,
        &sib,
        m.sibling.id.signing_key().public_key(),
        0,
        params,
    )
    .unwrap();
    let co_admin = GroupSigner::co_admin(m.sibling.id.signing_key(), sib.clone(), grant);
    let extra = Actor::new("extra-host");
    let (grown, _) = add_member(
        &m.manifest,
        &co_admin,
        extra.member(caps(&m.group_id)),
        &m.secrets,
        params,
    )
    .unwrap();

    ingest_root_crl(&m, &mut roster, vec![Actor::new("other-host").device_id()]);
    let out = book
        .ingest_manifest_inner(&roster, &sib, &grown, NOW + 10)
        .unwrap();
    assert_eq!(out.status, GroupIngestStatus::Updated);
    assert_eq!(book.inner.manifest(&m.group_id).unwrap().seq, grown.seq);
}

#[test]
fn root_crl_revoking_the_co_admin_blocks_its_manifest() {
    let m = mesh();
    let (mut book, mut roster) = pinned(&m);
    let params = GroupBuildParams::new(NOW + 10);
    let sib = m.sibling.device_id();
    let grant = issue_admin_grant(
        m.root.id.signing_key(),
        &m.root.device_id(),
        &m.group_id,
        &sib,
        m.sibling.id.signing_key().public_key(),
        0,
        params,
    )
    .unwrap();
    let co_admin = GroupSigner::co_admin(m.sibling.id.signing_key(), sib.clone(), grant);
    let extra = Actor::new("extra-host");
    let (grown, _) = add_member(
        &m.manifest,
        &co_admin,
        extra.member(caps(&m.group_id)),
        &m.secrets,
        params,
    )
    .unwrap();
    ingest_root_crl(&m, &mut roster, vec![sib.clone()]);
    assert!(
        book.ingest_manifest_inner(&roster, &sib, &grown, NOW + 10)
            .is_err()
    );
    assert_eq!(book.inner.manifest(&m.group_id).unwrap().seq, 3);
}

#[test]
fn members_lists_active_members_and_revoked_ids() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let view = book.members_inner(&m.group_id).unwrap();
    assert_eq!(view["members"].as_array().unwrap().len(), 3);
    assert_eq!(view["seq"], 3);

    let revoked = revoke_sibling(&m);
    book.ingest_manifest_inner(&roster, &m.root.device_id(), &revoked, NOW + 10)
        .unwrap();
    let view = book.members_inner(&m.group_id).unwrap();
    let ids: Vec<&str> = view["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["device_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(!ids.contains(&m.sibling.device_id().as_str()));
    assert_eq!(view["revoked"][0], m.sibling.device_id());
    assert!(book.members_inner("grp_missing").is_err());
}

#[test]
fn unverified_event_ingests_only_through_core_verification() {
    let m = mesh();
    let roster = roster_with_root(&m);
    let event = json!({
        "event": "group_manifest_unverified",
        "group_id": m.manifest.group_id,
        "seq": m.manifest.seq,
        "manifest_json": String::from_utf8(m.manifest.to_wire_bytes().unwrap()).unwrap(),
    })
    .to_string();
    let mut book = local_book(&m);
    let out = book
        .ingest_event_inner(&roster, &m.root.device_id(), &event, NOW)
        .unwrap();
    assert_eq!(out.status, GroupIngestStatus::Created);

    let wrong = json!({"event": "data"}).to_string();
    assert!(
        book.ingest_event_inner(&roster, &m.root.device_id(), &wrong, NOW)
            .is_err()
    );

    let mut forged = m.manifest.clone();
    forged.members[1].caps.push("group.admin".to_owned());
    let tampered = json!({
        "event": "group_manifest_unverified",
        "manifest_json": String::from_utf8(forged.to_wire_bytes().unwrap()).unwrap(),
    })
    .to_string();
    let mut fresh = local_book(&m);
    assert!(
        fresh
            .ingest_event_inner(&roster, &m.root.device_id(), &tampered, NOW)
            .is_err()
    );
    assert!(fresh.inner.group_ids().is_empty());
}

#[test]
fn gossip_style_second_hand_manifest_cannot_pin_a_new_group() {
    let m = mesh();
    let mut roster = roster_with_root(&m);
    pin(&mut roster, &m.sibling);
    let mut book = local_book(&m);
    assert!(
        book.ingest_manifest_inner(&roster, &m.sibling.device_id(), &m.manifest, NOW)
            .is_err()
    );
    assert!(book.inner.group_ids().is_empty());
}

fn frame(group_id: &str, seq: u64, key: u8) -> GroupRendezvousFrame {
    let bytes = encode_group_rendezvous_frame(group_id, seq, &[key; 32]).unwrap();
    decode_group_rendezvous_frame(bytes.as_ref()).unwrap()
}

#[test]
fn rendezvous_applies_only_from_admins_at_the_stored_seq() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let seq = m.manifest.seq;

    let from_member = book.apply_rendezvous_inner(
        &roster,
        Some(&m.sibling.device_id()),
        &[frame(&m.group_id, seq, 7)],
        NOW,
    );
    assert_eq!(from_member["applied"].as_array().unwrap().len(), 0);
    assert_eq!(from_member["rejected"].as_array().unwrap().len(), 1);
    assert!(book.inner.secrets(&m.group_id).is_none());

    let ahead = book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&m.group_id, seq + 1, 7)],
        NOW,
    );
    assert_eq!(ahead["rejected"].as_array().unwrap().len(), 1);

    let unauth = book.apply_rendezvous_inner(&roster, None, &[frame(&m.group_id, seq, 7)], NOW);
    assert_eq!(unauth["rejected"].as_array().unwrap().len(), 1);

    let ok = book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&m.group_id, seq, 7)],
        NOW,
    );
    assert_eq!(ok["applied"].as_array().unwrap().len(), 1);
    let secrets = book.inner.secrets(&m.group_id).unwrap();
    assert_eq!(secrets.seq(), seq);
    let rendered = ok.to_string();
    assert!(!rendered.contains(&b64url_encode(&[7u8; 32])), "{rendered}");
}

#[test]
fn rendezvous_for_unknown_group_is_rejected() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let out = book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&mesh().group_id, 1, 9)],
        NOW,
    );
    assert_eq!(out["rejected"].as_array().unwrap().len(), 1);
}

#[test]
fn state_roundtrips_through_json_with_secrets_intact() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&m.group_id, m.manifest.seq, 3)],
        NOW,
    );
    let saved = serde_json::to_string(&book.inner).unwrap();
    let restored: GroupBook = serde_json::from_str(&saved).unwrap();
    assert_eq!(restored, book.inner);
    assert!(restored.secrets(&m.group_id).is_some());
}

#[test]
fn local_group_capacity_is_enforced() {
    let local = Actor::new("web-host");
    let mut book = WasmGroupBook::from_parts(local.device_id(), GroupBook::new());
    let mut roster = Roster::new();
    let params = GroupBuildParams::new(NOW);
    let mut last = None;
    for i in 0..=MAX_LOCAL_GROUPS {
        let root = Actor::new(&format!("root-{i}"));
        pin(&mut roster, &root);
        let (m1, s1) = create_group(
            root.id.signing_key(),
            "g",
            1,
            root.member(Vec::new()),
            params,
        )
        .unwrap();
        let gid = m1.group_id.clone();
        let (m2, _) = add_member(
            &m1,
            &GroupSigner::root(root.id.signing_key()),
            local.member(caps(&gid)),
            &s1,
            params,
        )
        .unwrap();
        let res = book.ingest_manifest_inner(&roster, &root.device_id(), &m2, NOW);
        if i < MAX_LOCAL_GROUPS {
            res.unwrap();
        } else {
            last = Some(res);
        }
    }
    let err = last.unwrap().unwrap_err();
    assert!(err.contains("local groups"), "{err}");
    assert_eq!(book.inner.group_ids().len(), MAX_LOCAL_GROUPS);
}

fn remove_local(m: &Mesh) -> GroupManifest {
    let signer = GroupSigner::root(m.root.id.signing_key());
    remove_member(
        &m.manifest,
        &signer,
        &m.local.device_id(),
        &m.secrets,
        GroupBuildParams::new(NOW + 10),
    )
    .unwrap()
    .0
}

/// A group rooted at a throwaway actor in which `admin` is a co-admin that signed the manifest
/// adding `local`.
fn co_admin_group(admin: &Actor, local: &Actor) -> GroupManifest {
    let root = Actor::new("throwaway-root");
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(
        root.id.signing_key(),
        "co",
        1,
        root.member(Vec::new()),
        params,
    )
    .unwrap();
    let gid = m1.group_id.clone();
    let (m2, s2) = add_member(
        &m1,
        &GroupSigner::root(root.id.signing_key()),
        admin.member(caps(&gid)),
        &s1,
        params,
    )
    .unwrap();
    let grant = issue_admin_grant(
        root.id.signing_key(),
        &root.device_id(),
        &gid,
        &admin.device_id(),
        admin.id.signing_key().public_key(),
        0,
        params,
    )
    .unwrap();
    let co = GroupSigner::co_admin(admin.id.signing_key(), admin.device_id(), grant);
    add_member(&m2, &co, local.member(caps(&gid)), &s2, params)
        .unwrap()
        .0
}

#[test]
fn first_contact_quota_applies_per_peer() {
    let local = Actor::new("web-host");
    let s = Actor::new("s-host");
    let t = Actor::new("t-host");
    let mut book = WasmGroupBook::from_parts(local.device_id(), GroupBook::new());
    let mut roster = Roster::new();
    pin(&mut roster, &s);
    pin(&mut roster, &t);
    for _ in 0..MAX_GROUPS_PER_SIGNER {
        let m = co_admin_group(&s, &local);
        book.ingest_manifest_inner(&roster, &s.device_id(), &m, NOW)
            .unwrap();
    }
    let m = co_admin_group(&s, &local);
    let err = book
        .ingest_manifest_inner(&roster, &s.device_id(), &m, NOW)
        .unwrap_err();
    assert!(err.contains("pinned by this peer"), "{err}");
    assert!(book.inner.manifest(&m.group_id).is_none());
    let m = co_admin_group(&t, &local);
    book.ingest_manifest_inner(&roster, &t.device_id(), &m, NOW)
        .unwrap();
    assert_eq!(book.inner.group_ids().len(), MAX_GROUPS_PER_SIGNER + 1);
}

#[test]
fn removed_local_device_drops_secrets_and_refuses_rendezvous() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let seq = m.manifest.seq;
    let applied = book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&m.group_id, seq, 7)],
        NOW,
    );
    assert_eq!(applied["applied"].as_array().unwrap().len(), 1);
    assert!(book.inner.secrets(&m.group_id).is_some());

    let removed = remove_local(&m);
    book.ingest_manifest_inner(&roster, &m.root.device_id(), &removed, NOW + 10)
        .unwrap();
    assert!(book.inner.secrets(&m.group_id).is_none());
    assert!(book.inner.manifest(&m.group_id).is_some());

    let out = book.apply_rendezvous_inner(
        &roster,
        Some(&m.root.device_id()),
        &[frame(&m.group_id, removed.seq, 8)],
        NOW + 10,
    );
    assert_eq!(out["applied"].as_array().unwrap().len(), 0);
    let error = out["rejected"][0]["error"].as_str().unwrap();
    assert!(error.contains("not an active member"), "{error}");
    assert!(book.inner.secrets(&m.group_id).is_none());
}

#[test]
fn stored_group_cap_counts_groups_the_local_device_left() {
    let local = Actor::new("web-host");
    let mut book = WasmGroupBook::from_parts(local.device_id(), GroupBook::new());
    let mut roster = Roster::new();
    let params = GroupBuildParams::new(NOW);
    let mut refused = None;
    for i in 0..=MAX_STORED_GROUPS {
        let root = Actor::new(&format!("root-{i}"));
        pin(&mut roster, &root);
        let signer = GroupSigner::root(root.id.signing_key());
        let (m1, s1) = create_group(
            root.id.signing_key(),
            "g",
            1,
            root.member(Vec::new()),
            params,
        )
        .unwrap();
        let gid = m1.group_id.clone();
        let (m2, s2) = add_member(&m1, &signer, local.member(caps(&gid)), &s1, params).unwrap();
        let res = book.ingest_manifest_inner(&roster, &root.device_id(), &m2, NOW);
        if i == MAX_STORED_GROUPS {
            refused = Some(res);
            continue;
        }
        res.unwrap();
        let (m3, _) = remove_member(
            &m2,
            &signer,
            &local.device_id(),
            &s2,
            GroupBuildParams::new(NOW + 10),
        )
        .unwrap();
        book.ingest_manifest_inner(&roster, &root.device_id(), &m3, NOW + 10)
            .unwrap();
    }
    let err = refused.unwrap().unwrap_err();
    assert!(err.contains("stored groups"), "{err}");
    assert_eq!(book.inner.group_ids().len(), MAX_STORED_GROUPS);
}

#[test]
fn check_local_member_requires_active_membership() {
    let m = mesh();
    let (book, roster) = pinned(&m);
    book.check_local_member_inner(&roster, &m.group_id).unwrap();
    assert!(
        book.check_local_member_inner(&roster, "grp_missing")
            .is_err()
    );
    let outsider = WasmGroupBook::from_parts(m.sibling.device_id(), book.inner.clone());
    outsider
        .check_local_member_inner(&roster, &m.group_id)
        .unwrap();
    let stranger = WasmGroupBook::from_parts(Actor::new("x").device_id(), book.inner.clone());
    assert!(
        stranger
            .check_local_member_inner(&roster, &m.group_id)
            .is_err()
    );
}

fn root_crl_revoking(m: &Mesh, revoked: Vec<String>) -> tendril_core::grants::RevocationList {
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: m.root.device_id(),
            seq: 1,
            revoked_devices: revoked,
            revoked_nonces: Vec::new(),
            ts: CRL_TS.to_owned(),
        },
        m.root.id.signing_key(),
    )
    .unwrap()
}

fn ingest_root_crl(m: &Mesh, roster: &mut Roster, revoked: Vec<String>) {
    let root_id = m.root.device_id();
    roster
        .ingest_crl(
            root_crl_revoking(m, revoked),
            &root_id,
            m.root.id.signing_key().public_key(),
        )
        .unwrap();
}

#[test]
fn local_revoked_by_manifest_refuses_inbound_and_broadcast() {
    let m = mesh();
    let (mut book, roster) = pinned(&m);
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    book.authorize_inbound_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap();

    let signer = GroupSigner::root(m.root.id.signing_key());
    let (revoked, _) = remove_member(
        &m.manifest,
        &signer,
        &m.local.device_id(),
        &m.secrets,
        GroupBuildParams::new(NOW + 10),
    )
    .unwrap();
    book.ingest_manifest_inner(&roster, &m.root.device_id(), &revoked, NOW + 10)
        .unwrap();

    let err = book
        .authorize_inbound_inner(&roster, &m.group_id, &sib, &send, NOW + 10)
        .unwrap_err();
    assert!(err.contains("not an active member"), "{err}");
    assert!(book.check_local_member_inner(&roster, &m.group_id).is_err());
    assert!(
        book.broadcast_targets_inner(&roster, &m.group_id, None, NOW + 10)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn local_revoked_by_root_crl_refuses_inbound_and_broadcast() {
    let m = mesh();
    let (book, mut roster) = pinned(&m);
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    book.authorize_inbound_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap();
    assert_eq!(
        book.broadcast_targets_inner(&roster, &m.group_id, None, NOW)
            .unwrap(),
        vec![sib.clone()]
    );

    ingest_root_crl(&m, &mut roster, vec![m.local.device_id()]);

    let err = book
        .authorize_inbound_inner(&roster, &m.group_id, &sib, &send, NOW)
        .unwrap_err();
    assert!(err.contains(&m.local.device_id()), "{err}");
    assert!(book.check_local_member_inner(&roster, &m.group_id).is_err());
    assert!(
        book.broadcast_targets_inner(&roster, &m.group_id, None, NOW)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn inbound_from_unauthorized_sender_is_refused_while_local_is_active() {
    let m = mesh();
    let (book, roster) = pinned(&m);
    let send = format!("group.send:{}", m.group_id);
    let stranger = Actor::new("stranger-host").device_id();
    assert!(
        book.authorize_inbound_inner(&roster, &m.group_id, &stranger, &send, NOW)
            .is_err()
    );
}

const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../bindings/web/test/fixtures/group.json"
);
const FIXTURE_ENV: &str = "TENDRIL_REGEN_WEB_GROUP_FIXTURE";

#[test]
fn member_revoked_in_the_roster_is_blocked() {
    let m = mesh();
    let (mut book, mut roster) = pinned(&m);
    pin(&mut roster, &m.sibling);
    let sib = m.sibling.device_id();
    let send = format!("group.send:{}", m.group_id);
    let targets = |book: &WasmGroupBook, roster: &Roster| {
        book.broadcast_targets_inner(roster, &m.group_id, None, NOW)
            .unwrap()
    };

    // A list another host sent says nothing about the members of this group.
    let other = Actor::new("other-host");
    pin(&mut roster, &other);
    let list = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: "other-host".to_owned(),
            seq: 1,
            revoked_devices: vec![sib.clone(), "sibling-host".to_owned()],
            revoked_nonces: Vec::new(),
            ts: CRL_TS.to_owned(),
        },
        other.id.signing_key(),
    )
    .unwrap();
    roster
        .ingest_received_crl(list, "other-host", other.id.signing_key().public_key())
        .unwrap();
    assert_eq!(targets(&book, &roster), vec![sib.clone()]);

    roster.revoke_peer("sibling-host").unwrap();
    assert!(targets(&book, &roster).is_empty());
    assert!(
        book.authorize_inner(&roster, &m.group_id, &sib, &send, NOW)
            .is_err()
    );
    assert!(
        book.authorize_inbound_inner(&roster, &m.group_id, &sib, &send, NOW)
            .is_err()
    );
    assert!(
        book.sibling_endpoints_inner(&roster, &m.group_id, &sib)
            .is_err()
    );
    assert!(
        book.ingest_manifest_inner(&roster, &sib, &m.manifest, NOW)
            .is_err()
    );
    let root = m.root.device_id();
    book.check_local_member_inner(&roster, &m.group_id).unwrap();
    book.ingest_manifest_inner(&roster, &root, &m.manifest, NOW)
        .unwrap();
}

/// Builds the signed material the Web SDK tests replay: one group with a root, the browser
/// identity, and three siblings, plus a revocation of sibling `a` and an unrelated group.
fn build_web_fixture() -> Value {
    let root = Actor::new("root-host");
    let local = WasmIdentity::generate_inner(Some("web-local")).unwrap();
    let local_actor = Actor {
        id: EndpointIdentity::from_persisted(
            local.inner.host_id().to_owned(),
            tendril_core::crypto::StaticKeypair::from_scalar(
                *local.inner.static_key().secret_bytes(),
            ),
            tendril_core::crypto::SigningKeypair::from_seeds(
                *local.inner.signing_key().seed_bytes(),
                *local.inner.signing_key().mldsa_seed_bytes(),
            ),
            Vec::new(),
            0,
        )
        .unwrap(),
    };
    let a = Actor::new("sib-a");
    let b = Actor::new("sib-b");
    let c = Actor::new("sib-c");
    let params = GroupBuildParams::new(NOW).with_validity_secs(90 * 86_400);
    let signer = GroupSigner::root(root.id.signing_key());

    let (mut manifest, mut secrets) = create_group(
        root.id.signing_key(),
        "web-mesh",
        1,
        root.member(Vec::new()),
        params,
    )
    .unwrap();
    let gid = manifest.group_id.clone();
    let both = caps(&gid);
    let members = [
        (&local_actor, both.clone()),
        (&a, both.clone()),
        (&b, vec![both[0].clone()]),
        (&c, vec![both[1].clone()]),
    ];
    for (actor, member_caps) in members {
        let next = add_member(
            &manifest,
            &signer,
            actor.member(member_caps),
            &secrets,
            params,
        )
        .unwrap();
        (manifest, secrets) = next;
    }
    let (revoked, _) = remove_member(&manifest, &signer, &a.device_id(), &secrets, params).unwrap();
    let (revoked_local, _) = remove_member(
        &manifest,
        &signer,
        &local_actor.device_id(),
        &secrets,
        params,
    )
    .unwrap();

    let stranger_root = Actor::new("stranger-root");
    let (s1, s1_secrets) = create_group(
        stranger_root.id.signing_key(),
        "other",
        1,
        stranger_root.member(Vec::new()),
        params,
    )
    .unwrap();
    let stranger_gid = s1.group_id.clone();
    let (stranger, _) = add_member(
        &s1,
        &GroupSigner::root(stranger_root.id.signing_key()),
        local_actor.member(caps(&stranger_gid)),
        &s1_secrets,
        params,
    )
    .unwrap();

    let mut roster = Roster::new();
    pin(&mut roster, &root);
    let mut crl_roster = roster.clone();
    let root_id = root.device_id();
    crl_roster
        .ingest_crl(
            sign_crl(
                RevocationListUnsigned {
                    v: 1,
                    issuer: root_id.clone(),
                    seq: 1,
                    revoked_devices: vec![local_actor.device_id()],
                    revoked_nonces: Vec::new(),
                    ts: CRL_TS.to_owned(),
                },
                root.id.signing_key(),
            )
            .unwrap(),
            &root_id,
            root.id.signing_key().public_key(),
        )
        .unwrap();
    json!({
        "now": NOW,
        "group_id": gid,
        "local": {
            "identity_json": &*local.serialize_json().unwrap(),
            "device_id": local_actor.device_id(),
        },
        "roster_json": serde_json::to_string(&roster).unwrap(),
        "roster_local_crl_json": serde_json::to_string(&crl_roster).unwrap(),
        "root_device_id": root.device_id(),
        "peers": {
            "a": a.device_id(),
            "b": b.device_id(),
            "c": c.device_id(),
        },
        "manifest": manifest,
        "manifest_revoke_a": revoked,
        "manifest_revoke_local": revoked_local,
        "stranger_manifest": stranger,
        "stranger_root_device_id": stranger_root.device_id(),
    })
}

#[test]
#[ignore = "rewrites bindings/web/test/fixtures/group.json when TENDRIL_REGEN_WEB_GROUP_FIXTURE is set"]
fn regenerate_web_group_fixture() {
    if std::env::var_os(FIXTURE_ENV).is_none() {
        return;
    }
    let body = serde_json::to_string_pretty(&build_web_fixture()).unwrap();
    std::fs::create_dir_all(std::path::Path::new(FIXTURE_PATH).parent().unwrap()).unwrap();
    std::fs::write(FIXTURE_PATH, format!("{body}\n")).unwrap();
}

/// Fails when the checked-in Web SDK fixture no longer matches the core manifest format.
/// Regenerate with `TENDRIL_REGEN_WEB_GROUP_FIXTURE=1 cargo test -p tendril-wasm
/// regenerate_web_group_fixture -- --ignored`.
#[test]
fn web_group_fixture_replays_through_the_group_book() {
    let raw = std::fs::read_to_string(FIXTURE_PATH).expect("web group fixture is checked in");
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let now = fx["now"].as_u64().unwrap();
    let local = WasmIdentity::parse_json(fx["local"]["identity_json"].as_str().unwrap()).unwrap();
    assert_eq!(
        local.inner.device_id(),
        fx["local"]["device_id"].as_str().unwrap()
    );
    let roster: Roster = serde_json::from_str(fx["roster_json"].as_str().unwrap()).unwrap();
    let root_id = fx["root_device_id"].as_str().unwrap();
    let manifest: GroupManifest = serde_json::from_value(fx["manifest"].clone()).unwrap();
    let revoked: GroupManifest = serde_json::from_value(fx["manifest_revoke_a"].clone()).unwrap();
    let stranger: GroupManifest = serde_json::from_value(fx["stranger_manifest"].clone()).unwrap();
    let revoked_local: GroupManifest =
        serde_json::from_value(fx["manifest_revoke_local"].clone()).unwrap();
    let crl_roster: Roster =
        serde_json::from_str(fx["roster_local_crl_json"].as_str().unwrap()).unwrap();

    let mut book = WasmGroupBook::from_parts(local.inner.device_id(), GroupBook::new());
    let out = book
        .ingest_manifest_inner(&roster, root_id, &manifest, now)
        .unwrap();
    assert_eq!(out.status, GroupIngestStatus::Created);
    let out = book
        .ingest_manifest_inner(&roster, root_id, &revoked, now)
        .unwrap();
    assert_eq!(out.newly_revoked, vec![fx["peers"]["a"].as_str().unwrap()]);
    assert!(
        book.check_local_member_inner(&roster, &manifest.group_id)
            .is_ok()
    );
    assert!(
        book.check_local_member_inner(&crl_roster, &manifest.group_id)
            .is_err()
    );
    let mut gone = WasmGroupBook::from_parts(local.inner.device_id(), GroupBook::new());
    gone.ingest_manifest_inner(&roster, root_id, &manifest, now)
        .unwrap();
    let out = gone
        .ingest_manifest_inner(&roster, root_id, &revoked_local, now)
        .unwrap();
    assert_eq!(out.newly_revoked, vec![local.inner.device_id()]);
    assert!(
        gone.check_local_member_inner(&roster, &manifest.group_id)
            .is_err()
    );
    assert!(
        book.ingest_manifest_inner(
            &roster,
            fx["stranger_root_device_id"].as_str().unwrap(),
            &stranger,
            now
        )
        .is_err()
    );
}

#[test]
fn group_v2_p2p_derivation_and_v1_sibling_suppression() {
    let root = Actor::new("root-v2");
    let local = Actor::new("web-v2");
    let v1_ep = "iroh://5866666666666666666666666666666666666666666666666666666666666666";
    let v2_ep = "iroh://v2?relay=https://r.example.test/";
    let sib = Actor::new("sib-v2");
    let mut sib_member = sib.member(vec!["group.send:temp".into()]);
    let params = GroupBuildParams::new(NOW);
    let (m1, s1) = create_group(
        root.id.signing_key(),
        "mesh-v2",
        2,
        root.member(Vec::new()),
        params,
    )
    .unwrap();
    let gid = m1.group_id.clone();
    sib_member.caps = caps(&gid);
    sib_member.endpoints = vec![v1_ep.to_owned(), v2_ep.to_owned()];
    let signer = GroupSigner::root(root.id.signing_key());
    let (m2, s2) = add_member(&m1, &signer, local.member(caps(&gid)), &s1, params).unwrap();
    let (m3, s3) = add_member(&m2, &signer, sib_member, &s2, params).unwrap();

    let mut roster = Roster::new();
    pin(&mut roster, &root);
    let mut book = WasmGroupBook::from_parts(local.device_id(), GroupBook::new());
    book.ingest_manifest_inner(&roster, &root.device_id(), &m3, NOW)
        .unwrap();

    // Before the current-seq rendezvous key arrives, deriving fails closed.
    assert!(
        book.derive_v2_p2p_ids_for_member_inner(&roster, &gid, &sib.device_id(), NOW)
            .is_err()
    );
    let eps = book
        .sibling_endpoints_inner(&roster, &gid, &sib.device_id())
        .unwrap();
    assert_eq!(eps, vec![v2_ep.to_owned()]);

    let frame = encode_group_rendezvous_frame(&gid, m3.seq, s3.group_rendezvous_key()).unwrap();
    let parsed = decode_group_rendezvous_frame(frame.as_slice()).unwrap();
    book.apply_rendezvous_inner(&roster, Some(&root.device_id()), &[parsed], NOW);

    let derived = book
        .derive_v2_p2p_ids_for_member_inner(&roster, &gid, &sib.device_id(), NOW)
        .unwrap();
    let ids: Vec<String> = derived["endpoint_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(!ids.is_empty());
    let want = derive_group_mailbox_secret(s3.group_rendezvous_key(), m3.seq, &sib.device_id());
    let expected = derive_epoch_p2p_window(&want, NOW);
    let want_ids: Vec<String> = expected
        .current_first()
        .into_iter()
        .map(|epoch| epoch.endpoint_id_hex())
        .collect();
    assert_eq!(ids, want_ids);
    let mid_hour = book
        .derive_v2_p2p_ids_for_member_inner(&roster, &gid, &sib.device_id(), NOW + 1800)
        .unwrap();
    assert_eq!(mid_hour["endpoint_ids"].as_array().unwrap().len(), 1);
    let edge = book
        .derive_v2_p2p_ids_for_member_inner(&roster, &gid, &sib.device_id(), NOW + 60)
        .unwrap();
    assert_eq!(edge["endpoint_ids"].as_array().unwrap().len(), 2);
}

mod groups_v2_observer_tests {
    use std::collections::BTreeMap;

    use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
    use tendril_core::group_v2::{
        EpochBatch, GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupBundleArtifact,
        GroupEdgeBootstrapFrame, GroupManifestV2, GroupManifestV2Unsigned, GroupMemberMode,
        GroupMemberV2, GroupRootV2, GroupSyncSummary, QuorumGrant, QuorumGrantUnsigned,
        QuorumRevocationList, QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1,
        assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest,
        derive_edge_bootstrap, derive_genesis_hash, edge_bootstrap_hash_b64url,
        epoch_hash_from_signed_bytes, group_id_from_genesis_hash, manifest_v2_signed_bytes,
        rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
        sign_quorum_crl_deterministic, sign_quorum_grant_deterministic,
    };
    fn format_rfc3339_utc(secs: u64) -> String {
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            sod / 3600,
            (sod % 3600) / 60,
            sod % 60
        )
    }

    use super::*;

    struct V2Fixture {
        r1: Actor,
        r2: Actor,
        r3: Actor,
        local: Actor,
        peer_mesh: Actor,
        gid: String,
        gh: [u8; 32],
        anchor: GenesisAnchor,
        rk: [u8; 32],
        eb: [u8; 32],
    }

    fn v2_fixture() -> V2Fixture {
        let r1 = Actor::new("r1");
        let r2 = Actor::new("r2");
        let r3 = Actor::new("r3");
        let local = Actor::new("web-obs");
        let peer_mesh = Actor::new("mesh-1");
        let mut roots = vec![
            GenesisRoot {
                device_id: r1.device_id(),
                signing_pub_hash: b64url_encode(&r1.id.signing_key().signing_pub_hash()),
                votes: 1,
            },
            GenesisRoot {
                device_id: r2.device_id(),
                signing_pub_hash: b64url_encode(&r2.id.signing_key().signing_pub_hash()),
                votes: 1,
            },
        ];
        roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&[0x11; 16]),
            threshold: 2,
            initial_roots: roots,
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&gh);
        let rk = [0x5Au8; 32];
        let eb = derive_edge_bootstrap(&rk, &gh, &gid).unwrap();
        V2Fixture {
            r1,
            r2,
            r3,
            local,
            peer_mesh,
            gid,
            gh,
            anchor,
            rk,
            eb: *eb,
        }
    }

    fn member_v2(actor: &Actor, mode: GroupMemberMode, caps: Vec<String>) -> GroupMemberV2 {
        GroupMemberV2::new(
            actor.id.static_key().public_bytes(),
            actor.id.host_id(),
            mode,
            actor.id.signing_key().public_key(),
            Vec::new(),
            caps,
        )
    }

    fn root_pubs_map(actors: &[&Actor]) -> BTreeMap<String, String> {
        actors
            .iter()
            .map(|a| (a.device_id(), a.id.signing_key().public_key().to_b64url()))
            .collect()
    }

    fn root_entries(actors: &[&Actor]) -> Vec<GroupRootV2> {
        let mut out: Vec<GroupRootV2> = actors
            .iter()
            .map(|a| GroupRootV2 {
                device_id: a.device_id(),
                votes: 1,
            })
            .collect();
        out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        out
    }

    fn sign_manifest(
        unsigned: GroupManifestV2Unsigned,
        signers: &[&Actor],
    ) -> (GroupManifestV2, [u8; 32]) {
        let signed_bytes = manifest_v2_signed_bytes(&unsigned).unwrap();
        let eh = epoch_hash_from_signed_bytes(&signed_bytes);
        let shares = signers
            .iter()
            .map(|a| {
                sign_manifest_share_deterministic(&unsigned, &a.device_id(), a.id.signing_key())
                    .unwrap()
            })
            .collect();
        (assemble_quorum_manifest(unsigned, shares).unwrap(), eh)
    }

    fn build_genesis(
        fx: &V2Fixture,
        members: Vec<GroupMemberV2>,
        expires_offset: u64,
    ) -> (GroupManifestV2, [u8; 32]) {
        let unsigned = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            genesis_hash: b64url_encode(&fx.gh),
            name: "quorum-test".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: format_rfc3339_utc(NOW),
            expires_at: format_rfc3339_utc(NOW + expires_offset),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 2,
            roots: root_entries(&[&fx.r1, &fx.r2]),
            genesis: Some(fx.anchor.clone()),
            prev_epoch_hash: None,
            root_signing_pubs: Some(root_pubs_map(&[&fx.r1, &fx.r2])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&fx.gid, &fx.rk).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&fx.gid, &fx.eb).unwrap()),
            members,
            revoked_members: Vec::new(),
        };
        sign_manifest(unsigned, &[&fx.r1, &fx.r2])
    }

    #[allow(clippy::too_many_arguments)]
    fn build_epoch(
        fx: &V2Fixture,
        root_epoch: u64,
        seq: u64,
        rv_seq: u64,
        rk: [u8; 32],
        prev_eh: [u8; 32],
        threshold: u16,
        roots: &[&Actor],
        new_root_pubs: Option<BTreeMap<String, String>>,
        signers: &[&Actor],
        members: Vec<GroupMemberV2>,
        revoked_members: Vec<String>,
    ) -> (GroupManifestV2, [u8; 32]) {
        let eb = *derive_edge_bootstrap(&rk, &fx.gh, &fx.gid).unwrap();
        let unsigned = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            genesis_hash: b64url_encode(&fx.gh),
            name: "quorum-test".to_owned(),
            seq,
            root_epoch,
            rv_seq,
            min_wire_version: 2,
            ts: format_rfc3339_utc(NOW + seq),
            expires_at: format_rfc3339_utc(NOW + 30 * 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold,
            roots: root_entries(roots),
            genesis: None,
            prev_epoch_hash: Some(b64url_encode(&prev_eh)),
            root_signing_pubs: new_root_pubs,
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&fx.gid, &rk).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&fx.gid, &eb).unwrap()),
            members,
            revoked_members,
        };
        sign_manifest(unsigned, signers)
    }

    fn build_grant(
        fx: &V2Fixture,
        root_epoch: u64,
        subject: &Actor,
        mode: GroupMemberMode,
        nonce_byte: u8,
        signers: &[&Actor],
    ) -> QuorumGrant {
        let unsigned = QuorumGrantUnsigned {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            genesis_hash: b64url_encode(&fx.gh),
            root_epoch,
            subject: subject.device_id(),
            mode,
            subject_static_pub: b64url_encode(subject.id.static_key().public_bytes()),
            caps: vec![format!("group.recv:{}", fx.gid)],
            not_before: format_rfc3339_utc(NOW),
            not_after: format_rfc3339_utc(NOW + 7 * 86_400),
            nonce: b64url_encode(&[nonce_byte; 16]),
        };
        let shares = signers
            .iter()
            .map(|a| {
                sign_quorum_grant_deterministic(&unsigned, &a.device_id(), a.id.signing_key())
                    .unwrap()
            })
            .collect();
        assemble_quorum_grant(unsigned, shares).unwrap()
    }

    fn build_crl(
        fx: &V2Fixture,
        root_epoch: u64,
        seq: u64,
        revoked_devices: Vec<String>,
        revoked_nonces: Vec<String>,
        signers: &[&Actor],
    ) -> QuorumRevocationList {
        let mut rd = revoked_devices;
        rd.sort();
        let mut rn = revoked_nonces;
        rn.sort();
        let unsigned = QuorumRevocationListUnsigned {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            genesis_hash: b64url_encode(&fx.gh),
            root_epoch,
            seq,
            revoked_devices: rd,
            revoked_nonces: rn,
            ts: format_rfc3339_utc(NOW + seq),
        };
        let shares = signers
            .iter()
            .map(|a| {
                sign_quorum_crl_deterministic(&unsigned, &a.device_id(), a.id.signing_key())
                    .unwrap()
            })
            .collect();
        assemble_quorum_crl(unsigned, shares).unwrap()
    }

    fn obs_book(actor: &Actor) -> WasmGroupBook {
        WasmGroupBook::from_parts_with_key(
            actor.device_id(),
            *actor.id.static_key().public_bytes(),
            GroupBook::new(),
        )
    }

    fn roster_with(actors: &[&Actor]) -> Roster {
        let mut roster = Roster::new();
        for a in actors {
            pin(&mut roster, a);
        }
        roster
    }

    #[test]
    fn v2_inline_observer_lifecycle_pins_auth_crl_expiry_and_vault_roundtrip() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let roster = roster_with(&[&fx.r1]);
        let mut book = obs_book(&fx.local);

        assert!(
            book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), Some(2), None)
                .is_err()
        );
        assert!(
            book.register_pinned_genesis_v2_inner(
                &b64url_encode(&fx.gh),
                Some(1),
                Some(&b64url_encode(&[1; 32])),
            )
            .is_err()
        );
        assert_eq!(
            book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
                .unwrap(),
            Value::Null
        );

        let out = book
            .ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        assert_eq!(out["status"], "created");
        assert_eq!(book.inner.group_v2_ids(), vec![fx.gid.clone()]);

        let info = book.group_v2_info_inner(&fx.gid, NOW).unwrap();
        assert_eq!(info["local_mode"], "observer");
        assert_eq!(info["active_crl"], Value::Null);
        assert!(!info.to_string().contains(&b64url_encode(&fx.rk)));
        assert!(!info.to_string().contains(&b64url_encode(&fx.eb)));

        book.check_local_observer_v2_inner(&fx.gid, NOW).unwrap();
        let pins = book.verified_member_pins_v2_inner(&fx.gid, NOW).unwrap();
        assert_eq!(pins.as_array().unwrap().len(), 3);
        book.authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();
        book.authorize_inbound_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();

        // 0x0B rendezvous is strictly forbidden on v2 groups in browser WASM.
        let rv = book.apply_rendezvous_inner(
            &roster,
            Some(&fx.r1.device_id()),
            &[frame(&fx.gid, 1, 7)],
            NOW,
        );
        assert_eq!(rv["applied"].as_array().unwrap().len(), 0);
        assert!(
            rv["rejected"][0]["error"]
                .as_str()
                .unwrap()
                .contains("0x0B"),
            "{rv}"
        );

        // Apply 0x0F edge bootstrap and verify zero secret bytes in output JSON.
        let edge_frame = GroupEdgeBootstrapFrame::new(&fx.gid, 1, fx.eb).unwrap();
        let edge_out = book.apply_v2_frames_inner(
            &roster,
            Some(&fx.r1.device_id()),
            1,
            &[],
            &[(7, edge_frame)],
            NOW,
        );
        assert_eq!(edge_out["applied"].as_array().unwrap().len(), 1);
        assert_eq!(edge_out["edge_outcomes"][0]["frame_seq"], 7);
        assert!(!edge_out.to_string().contains(&b64url_encode(&fx.eb)));

        // Vault round-trip preserves v2 state.
        let bytes = serde_json::to_vec(&book.inner).unwrap();
        let restored: GroupBook = serde_json::from_slice(&bytes).unwrap();
        let restored_book = WasmGroupBook::from_parts_with_key(
            fx.local.device_id(),
            *fx.local.id.static_key().public_bytes(),
            restored,
        );
        restored_book
            .check_local_observer_v2_inner(&fx.gid, NOW)
            .unwrap();
        assert!(restored_book.inner.edge_secrets_v2(&fx.gid).is_some());

        // Manifest expiry fails closed.
        assert!(
            restored_book
                .check_local_observer_v2_inner(&fx.gid, NOW + 3600)
                .is_err()
        );
        assert!(
            restored_book
                .authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW + 3600)
                .is_err()
        );
        assert_eq!(
            restored_book
                .group_v2_info_inner(&fx.gid, NOW + 3600)
                .unwrap()["local_mode"],
            Value::Null
        );

        // 64-bit device_id collision (wrong static_pub) fails closed.
        let wrong_key_book = WasmGroupBook::from_parts_with_key(
            fx.local.device_id(),
            [0x99; 32],
            book.inner.clone(),
        );
        let err = wrong_key_book
            .check_local_observer_v2_inner(&fx.gid, NOW)
            .unwrap_err();
        assert_eq!(err.code, "group_unauthorized");

        // CRL revoking local fails closed; idempotent replay stays harmless.
        let crl = build_crl(
            &fx,
            1,
            1,
            vec![fx.local.device_id()],
            Vec::new(),
            &[&fx.r1, &fx.r2],
        );
        let crl_out = book.ingest_crl_v2_inner(&crl, NOW).unwrap();
        assert_eq!(crl_out["idempotent_replay"], false);
        let replay = book.ingest_crl_v2_inner(&crl, NOW).unwrap();
        assert_eq!(replay["idempotent_replay"], true);
        assert_eq!(
            book.check_local_observer_v2_inner(&fx.gid, NOW)
                .unwrap_err()
                .code,
            "group_member_revoked"
        );
        assert!(book.verified_member_pins_v2_inner(&fx.gid, NOW).is_err());
        assert_eq!(
            book.group_v2_info_inner(&fx.gid, NOW).unwrap()["local_mode"],
            Value::Null
        );

        assert!(book.forget_group_v2(&fx.gid));
        assert!(book.inner.group_v2_ids().is_empty());
    }

    #[test]
    fn v2_non_observer_inline_roles_and_grants_are_denied() {
        let fx = v2_fixture();
        let roster = roster_with(&[&fx.r1]);

        for mode in [
            GroupMemberMode::Root,
            GroupMemberMode::Mesh,
            GroupMemberMode::Spoke,
        ] {
            let (m1, gh_local) = if mode == GroupMemberMode::Root {
                let mut init_roots = vec![
                    GenesisRoot {
                        device_id: fx.r1.device_id(),
                        signing_pub_hash: b64url_encode(&fx.r1.id.signing_key().signing_pub_hash()),
                        votes: 1,
                    },
                    GenesisRoot {
                        device_id: fx.local.device_id(),
                        signing_pub_hash: b64url_encode(
                            &fx.local.id.signing_key().signing_pub_hash(),
                        ),
                        votes: 1,
                    },
                ];
                init_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
                let anchor = GenesisAnchor {
                    v: GROUP_V2_VERSION,
                    salt: b64url_encode(&[0x12; 16]),
                    threshold: 2,
                    initial_roots: init_roots,
                    recovery_commitment: None,
                };
                let gh = derive_genesis_hash(&anchor).unwrap();
                let gid = group_id_from_genesis_hash(&gh);
                let eb = *derive_edge_bootstrap(&fx.rk, &gh, &gid).unwrap();
                let unsigned = GroupManifestV2Unsigned {
                    v: GROUP_V2_VERSION,
                    group_id: gid.clone(),
                    genesis_hash: b64url_encode(&gh),
                    name: "root-local".to_owned(),
                    seq: 1,
                    root_epoch: 1,
                    rv_seq: 1,
                    min_wire_version: 2,
                    ts: format_rfc3339_utc(NOW),
                    expires_at: format_rfc3339_utc(NOW + 3600),
                    sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
                    threshold: 2,
                    roots: root_entries(&[&fx.r1, &fx.local]),
                    genesis: Some(anchor),
                    prev_epoch_hash: None,
                    root_signing_pubs: Some(root_pubs_map(&[&fx.r1, &fx.local])),
                    recovery_commitment: None,
                    recovery: None,
                    rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &fx.rk).unwrap()),
                    edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &eb).unwrap()),
                    members: vec![
                        member_v2(&fx.r1, GroupMemberMode::Root, Vec::new()),
                        member_v2(
                            &fx.local,
                            GroupMemberMode::Root,
                            vec![format!("group.recv:{gid}")],
                        ),
                    ],
                    revoked_members: Vec::new(),
                };
                (sign_manifest(unsigned, &[&fx.r1, &fx.local]).0, gh)
            } else {
                let members = vec![
                    member_v2(&fx.r1, GroupMemberMode::Root, Vec::new()),
                    member_v2(&fx.r2, GroupMemberMode::Root, Vec::new()),
                    member_v2(&fx.local, mode, vec![format!("group.recv:{}", fx.gid)]),
                ];
                (build_genesis(&fx, members, 3600).0, fx.gh)
            };
            let gid = m1.group_id.clone();
            let mut book = obs_book(&fx.local);
            book.register_pinned_genesis_v2_inner(&b64url_encode(&gh_local), None, None)
                .unwrap();
            book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
                .unwrap();
            assert_eq!(
                book.check_local_observer_v2_inner(&gid, NOW)
                    .unwrap_err()
                    .code,
                "group_mode_denied"
            );
            assert_eq!(
                book.verified_member_pins_v2_inner(&gid, NOW)
                    .unwrap_err()
                    .code,
                "group_mode_denied"
            );
            let edge_frame = GroupEdgeBootstrapFrame::new(&gid, 1, fx.eb).unwrap();
            let edge_out = book.apply_v2_frames_inner(
                &roster,
                Some(&fx.r1.device_id()),
                1,
                &[],
                &[(11, edge_frame)],
                NOW,
            );
            assert_eq!(edge_out["rejected"][0]["code"], "group_mode_denied");
            assert_eq!(edge_out["edge_outcomes"][0]["frame_seq"], 11);
        }

        // Non-observer QuorumGrants fail closed BEFORE mutation (both direct and via EpochBatch).
        let (m_base, _) = build_genesis(
            &fx,
            vec![
                member_v2(&fx.r1, GroupMemberMode::Root, Vec::new()),
                member_v2(&fx.r2, GroupMemberMode::Root, Vec::new()),
            ],
            3600,
        );
        let init_obs_grant = build_grant(
            &fx,
            1,
            &fx.local,
            GroupMemberMode::Observer,
            0x10,
            &[&fx.r1, &fx.r2],
        );
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        let onboard = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            epoch_manifests: vec![m_base.clone()],
            checkpoint_signing_pubs: None,
            tip: Some(m_base.clone()),
            quorum_grant: Some(init_obs_grant.clone()),
        };
        book.ingest_epoch_batch_v2_inner(&roster, 1, &onboard, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        let mut fresh_batch_book = obs_book(&fx.local);
        fresh_batch_book
            .register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        for (i, mode) in [
            GroupMemberMode::Root,
            GroupMemberMode::Mesh,
            GroupMemberMode::Spoke,
            GroupMemberMode::Operator,
        ]
        .into_iter()
        .enumerate()
        {
            let bad = build_grant(&fx, 1, &fx.local, mode, 0x20 + i as u8, &[&fx.r1, &fx.r2]);
            let err = book
                .ingest_local_grant_v2_inner(&roster, &bad, &fx.r1.device_id(), 2, NOW)
                .unwrap_err();
            assert_eq!(err.code, "group_mode_denied", "{mode:?}");
            assert_eq!(
                book.inner.local_grant_v2(&fx.gid).unwrap().nonce,
                init_obs_grant.nonce
            );

            let batch = EpochBatch {
                v: GROUP_V2_VERSION,
                group_id: fx.gid.clone(),
                epoch_manifests: vec![m_base.clone()],
                checkpoint_signing_pubs: None,
                tip: Some(m_base.clone()),
                quorum_grant: Some(bad),
            };
            let err = fresh_batch_book
                .ingest_epoch_batch_v2_inner(
                    &roster,
                    7,
                    &batch,
                    None,
                    Some(&fx.r1.device_id()),
                    NOW,
                )
                .unwrap_err();
            assert_eq!(err.code, "group_mode_denied", "{mode:?}");
            assert!(fresh_batch_book.inner.manifest_v2(&fx.gid).is_none());
            assert!(
                fresh_batch_book
                    .inner
                    .verified_local_grant_v2(&fx.gid)
                    .is_none()
            );
        }

        // Invalid sender_kind is rejected.
        let good = build_grant(
            &fx,
            1,
            &fx.local,
            GroupMemberMode::Observer,
            0x30,
            &[&fx.r1, &fx.r2],
        );
        assert!(
            book.ingest_local_grant_v2_inner(&roster, &good, &fx.r1.device_id(), 9, NOW)
                .is_err()
        );
    }

    #[test]
    fn v2_grant_continuity_across_routine_rotation_and_cutoff_on_quorum_break() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let base_members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
        ];
        let (m1, eh1) = build_genesis(&fx, base_members, 30 * 86_400);
        let roster = roster_with(&[&fx.r1]);
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        let grant = build_grant(
            &fx,
            1,
            &fx.local,
            GroupMemberMode::Observer,
            0x44,
            &[&fx.r1, &fx.r2],
        );
        let onboard = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            epoch_manifests: vec![m1.clone()],
            checkpoint_signing_pubs: None,
            tip: Some(m1),
            quorum_grant: Some(grant.clone()),
        };
        let o_out = book
            .ingest_epoch_batch_v2_inner(&roster, 1, &onboard, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        assert_eq!(o_out["status"], "created");
        assert_eq!(o_out["grant_updated"], true);

        let g_out = book
            .ingest_local_grant_v2_inner(&roster, &grant, &fx.r1.device_id(), 2, NOW)
            .unwrap();
        assert_eq!(g_out["mode"], "observer");
        assert_eq!(g_out["action"], "idempotent_sync");
        book.check_local_observer_v2_inner(&fx.gid, NOW).unwrap();
        book.authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();

        // Routine rotation to epoch 2 keeps r1 + r2 as roots (threshold 2): grant stays live.
        let e2_members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r3, GroupMemberMode::Root, vec![send_cap.clone()]),
        ];
        let (m2, eh2) = build_epoch(
            &fx,
            2,
            2,
            1,
            fx.rk,
            eh1,
            2,
            &[&fx.r1, &fx.r2, &fx.r3],
            Some(root_pubs_map(&[&fx.r3])),
            &[&fx.r1, &fx.r2],
            e2_members,
            Vec::new(),
        );
        book.ingest_manifest_v2_inner(&roster, &m2, None, Some(&fx.r1.device_id()), NOW + 2)
            .unwrap();
        book.check_local_observer_v2_inner(&fx.gid, NOW + 2)
            .unwrap();
        assert_eq!(
            book.group_v2_info_inner(&fx.gid, NOW + 2).unwrap()["local_mode"],
            "observer"
        );
        // Grant expires at NOW + 7d while manifest stays valid until NOW + 30d.
        assert_eq!(
            book.group_v2_info_inner(&fx.gid, NOW + 8 * 86_400).unwrap()["local_mode"],
            Value::Null
        );

        // Quorum-breaking rotation to epoch 3 replaces r2 with r3 so only r1 survives (< threshold 2).
        let e3_members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r3, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.peer_mesh, GroupMemberMode::Mesh, vec![send_cap.clone()]),
        ];
        let (m3, _) = build_epoch(
            &fx,
            3,
            3,
            2,
            [0x7Cu8; 32],
            eh2,
            2,
            &[&fx.r1, &fx.r3],
            None,
            &[&fx.r1, &fx.r3],
            e3_members,
            vec![fx.r2.device_id()],
        );
        book.ingest_manifest_v2_inner(&roster, &m3, None, Some(&fx.r1.device_id()), NOW + 3)
            .unwrap();
        assert!(
            book.check_local_observer_v2_inner(&fx.gid, NOW + 3)
                .is_err()
        );
        assert_eq!(
            book.group_v2_info_inner(&fx.gid, NOW + 3).unwrap()["local_mode"],
            Value::Null
        );
        assert!(
            book.authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW + 3)
                .is_err()
        );
    }

    #[test]
    fn v2_epoch_batch_single_and_multipage_and_sync_summary_rejection() {
        let fx = v2_fixture();
        let roster = roster_with(&[&fx.r1]);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, Vec::new()),
            member_v2(&fx.r2, GroupMemberMode::Root, Vec::new()),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, eh1) = build_genesis(&fx, members.clone(), 30 * 86_400);
        let (m2, eh2) = build_epoch(
            &fx,
            2,
            2,
            1,
            fx.rk,
            eh1,
            2,
            &[&fx.r1, &fx.r2],
            None,
            &[&fx.r1, &fx.r2],
            members.clone(),
            Vec::new(),
        );
        let (m3, _) = build_epoch(
            &fx,
            3,
            3,
            1,
            fx.rk,
            eh2,
            2,
            &[&fx.r1, &fx.r2],
            None,
            &[&fx.r1, &fx.r2],
            members,
            Vec::new(),
        );

        // Single-page batch commits directly.
        let mut single_book = obs_book(&fx.local);
        single_book
            .register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        let single_batch = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            epoch_manifests: vec![m1.clone()],
            checkpoint_signing_pubs: None,
            tip: Some(m1.clone()),
            quorum_grant: None,
        };
        let out = single_book
            .ingest_epoch_batch_v2_inner(
                &roster,
                1,
                &single_batch,
                None,
                Some(&fx.r1.device_id()),
                NOW,
            )
            .unwrap();
        assert_eq!(out["status"], "created");

        // Multi-page batch stages CatchupPending then commits on page 2.
        let mut multi_book = obs_book(&fx.local);
        multi_book
            .register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        let page1 = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            epoch_manifests: vec![m1.clone(), m2.clone()],
            checkpoint_signing_pubs: None,
            tip: None,
            quorum_grant: None,
        };
        let p1 = multi_book
            .ingest_epoch_batch_v2_inner(&roster, 99, &page1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        assert_eq!(p1["status"], "catchup_pending");
        assert_eq!(
            multi_book
                .inner
                .drop_pending_epoch_catchups_for_session(100),
            0
        );
        let page2 = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            epoch_manifests: vec![m3.clone()],
            checkpoint_signing_pubs: None,
            tip: Some(m3.clone()),
            quorum_grant: None,
        };
        let p2 = multi_book
            .ingest_epoch_batch_v2_inner(
                &roster,
                99,
                &page2,
                None,
                Some(&fx.r1.device_id()),
                NOW + 3,
            )
            .unwrap();
        assert_eq!(p2["status"], "created");
        assert_eq!(p2["root_epoch"], 3);

        // Drop pending catch-up works.
        let mut drop_book = obs_book(&fx.local);
        drop_book
            .register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        drop_book
            .ingest_epoch_batch_v2_inner(&roster, 55, &page1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        assert_eq!(
            drop_book.inner.drop_pending_epoch_catchups_for_session(55),
            1
        );

        // GroupSyncSummary is rejected on unbound sessions.
        let summary = GroupSyncSummary {
            v: GROUP_V2_VERSION,
            group_id: fx.gid.clone(),
            root_epoch: 1,
            seq: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let res = single_book.apply_v2_frames_inner(
            &roster,
            Some(&fx.r1.device_id()),
            1,
            &[(42, GroupBundleArtifact::GroupSyncSummary(summary))],
            &[],
            NOW,
        );
        assert_eq!(res["applied"].as_array().unwrap().len(), 0);
        assert_eq!(res["rejected"][0]["kind"], "group_sync_summary");
        assert_eq!(res["rejected"][0]["code"], "group_unauthorized");
        assert_eq!(res["bundle_outcomes"].as_array().unwrap().len(), 1);
        assert_eq!(res["bundle_outcomes"][0]["frame_seq"], 42);
        assert_eq!(res["bundle_outcomes"][0]["status"], "rejected");
        assert_eq!(res["edge_outcomes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn v2_observer_refuses_member_revoked_under_a_custom_roster_label() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.peer_mesh, GroupMemberMode::Mesh, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let mut roster = roster_with(&[&fx.r1, &fx.r2]);
        roster
            .insert_pinned_host(
                "h-custom".into(),
                "h-custom".into(),
                *fx.peer_mesh.id.static_key().public_bytes(),
                Some(fx.peer_mesh.id.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: fx.r1.device_id(),
                seq: 1,
                ts: CRL_TS.to_owned(),
                revoked_devices: vec!["h-custom".into()],
                revoked_nonces: Vec::new(),
            },
            fx.r1.id.signing_key(),
        )
        .unwrap();
        roster
            .ingest_crl(crl, &fx.r1.device_id(), fx.r1.id.signing_key().public_key())
            .unwrap();
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        let err = book
            .check_peer_roster_inner(&roster, &fx.gid, &fx.peer_mesh.device_id())
            .unwrap_err();
        assert_eq!(err.code(), "group_member_revoked");
        book.check_peer_roster_inner(&roster, &fx.gid, &fx.r2.device_id())
            .unwrap();

        let mut foreign = roster_with(&[&fx.r1, &fx.r2]);
        foreign
            .insert_pinned_host(
                fx.r2.device_id(),
                "impostor".into(),
                *fx.r3.id.static_key().public_bytes(),
                Some(fx.r3.id.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        book.check_peer_roster_inner(&foreign, &fx.gid, &fx.r2.device_id())
            .unwrap();
    }

    #[test]
    fn v2_observer_refuses_a_local_roster_revoked_member_before_joining() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.peer_mesh, GroupMemberMode::Mesh, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let mut roster = roster_with(&[&fx.r1, &fx.r2]);
        roster
            .add_trust_anchor(
                "mesh-anchor".to_owned(),
                fx.peer_mesh.id.signing_key().public_key().clone(),
            )
            .unwrap();
        roster.revoke_trust_anchor("mesh-anchor").unwrap();
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        let h = fx.peer_mesh.device_id();
        let err = book
            .check_peer_roster_inner(&roster, &fx.gid, &h)
            .unwrap_err();
        assert_eq!(err.code(), "group_member_revoked");
        assert_eq!(err.to_string(), format!("group member is revoked: {h}"));
        book.check_peer_roster_inner(&roster, &fx.gid, &fx.r1.device_id())
            .unwrap();
        book.authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();
    }

    #[test]
    fn v2_observer_refuses_a_local_roster_revoked_member_during_the_session() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.peer_mesh, GroupMemberMode::Mesh, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let mut roster = roster_with(&[&fx.r1, &fx.r2]);
        pin(&mut roster, &fx.peer_mesh);
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        let h = fx.peer_mesh.device_id();
        book.check_peer_roster_inner(&roster, &fx.gid, &h).unwrap();
        book.authorize_inbound_v2_inner(&fx.gid, &h, &send_cap, NOW)
            .unwrap();
        roster.revoke_peer(fx.peer_mesh.id.host_id()).unwrap();
        let err = book
            .check_peer_roster_inner(&roster, &fx.gid, &h)
            .unwrap_err();
        assert_eq!(err.to_string(), format!("group member is revoked: {h}"));
        book.check_peer_roster_inner(&roster, &fx.gid, &fx.r1.device_id())
            .unwrap();
        book.authorize_inbound_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();
    }

    #[test]
    fn v2_observer_refuses_a_local_roster_revoked_member_after_state_reload_and_grant_peer() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.peer_mesh, GroupMemberMode::Mesh, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let mut roster = roster_with(&[&fx.r1, &fx.r2]);
        pin(&mut roster, &fx.peer_mesh);
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        roster.revoke_peer(fx.peer_mesh.id.host_id()).unwrap();

        let roster_json = serde_json::to_string(&roster).unwrap();
        let reloaded_roster: Roster = serde_json::from_str(&roster_json).unwrap();
        let book_bytes = serde_json::to_vec(&book.inner).unwrap();
        let reloaded_book = WasmGroupBook::from_parts_with_key(
            fx.local.device_id(),
            *fx.local.id.static_key().public_bytes(),
            serde_json::from_slice(&book_bytes).unwrap(),
        );
        let h = fx.peer_mesh.device_id();
        let err = reloaded_book
            .check_peer_roster_inner(&reloaded_roster, &fx.gid, &h)
            .unwrap_err();
        assert_eq!(err.to_string(), format!("group member is revoked: {h}"));
        reloaded_book
            .check_peer_roster_inner(&reloaded_roster, &fx.gid, &fx.r1.device_id())
            .unwrap();
        reloaded_book
            .authorize_peer_v2_inner(&fx.gid, &fx.r1.device_id(), &send_cap, NOW)
            .unwrap();

        let grant_peer = Actor::new("grant-only");
        let mut grant_roster = roster.clone();
        pin(&mut grant_roster, &grant_peer);
        grant_roster.revoke_peer(grant_peer.id.host_id()).unwrap();
        let err = reloaded_book
            .check_peer_roster_inner(&grant_roster, &fx.gid, &grant_peer.device_id())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("group member is revoked: {}", grant_peer.device_id())
        );
    }

    #[test]
    fn sender_ok_refuses_a_revoked_peer_label() {
        let m = mesh();
        let mut roster = roster_with_root(&m);
        roster.revoke_peer(m.root.id.host_id()).unwrap();
        let err = sender_ok(&roster, m.root.id.host_id()).unwrap_err();
        assert_eq!(err.code(), "peer_revoked");
    }

    #[test]
    fn revoked_member_stays_out_after_key_rotation() {
        let m = mesh();
        let old_id = m.sibling.device_id();
        let mut roster = roster_with_root(&m);
        roster
            .insert_pinned_host(
                old_id.clone(),
                "sibling".into(),
                *m.sibling.id.static_key().public_bytes(),
                Some(m.sibling.id.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        let mut rotated = m.sibling.id.clone();
        rotated
            .rotate(
                StaticKeypair::from_scalar([0x61; 32]),
                SigningKeypair::from_seed([0x62; 32]),
                NOW,
            )
            .unwrap();
        roster
            .apply_verified_rotation(
                &old_id,
                rotated.rotation_chain(),
                rotated.static_key().public_bytes(),
                rotated.signing_key().public_key(),
            )
            .unwrap();
        roster.revoke_peer(&old_id).unwrap();
        let old_member = m
            .manifest
            .members
            .iter()
            .find(|member| member.device_id == old_id)
            .unwrap();
        let new_member = GroupMember::new(
            rotated.static_key().public_bytes(),
            "sibling-new",
            rotated.signing_key().public_key(),
            Vec::new(),
            Vec::new(),
        );
        assert!(member_revoked(
            &roster,
            &old_id,
            Some((
                &old_member.static_pub,
                &old_member.relay_pub,
                &old_member.signing_pub_hash,
            )),
        ));
        assert!(member_revoked(
            &roster,
            &new_member.device_id,
            Some((
                &new_member.static_pub,
                &new_member.relay_pub,
                &new_member.signing_pub_hash,
            )),
        ));
        let disguised = GroupMember::new(
            tendril_core::crypto::StaticKeypair::from_scalar([0x55; 32]).public_bytes(),
            "sibling-disguised",
            rotated.signing_key().public_key(),
            Vec::new(),
            Vec::new(),
        );
        let foreign_relay = tendril_core::crypto::b64url_encode(
            tendril_core::crypto::SigningKeypair::from_seed([0x7E; 32]).ed25519_public_bytes(),
        );
        assert!(member_revoked(
            &roster,
            &disguised.device_id,
            Some((
                &disguised.static_pub,
                &foreign_relay,
                &disguised.signing_pub_hash,
            )),
        ));
        assert!(sender_ok(&roster, &old_id).is_err());
        assert!(sender_ok(&roster, &new_member.device_id).is_err());
    }

    #[test]
    fn v2_unlisted_sender_is_refused_with_empty_roster() {
        let fx = v2_fixture();
        let send_cap = format!("group.send:{}", fx.gid);
        let members = vec![
            member_v2(&fx.r1, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(&fx.r2, GroupMemberMode::Root, vec![send_cap.clone()]),
            member_v2(
                &fx.local,
                GroupMemberMode::Observer,
                vec![format!("group.recv:{}", fx.gid)],
            ),
        ];
        let (m1, _) = build_genesis(&fx, members, 3600);
        let roster = Roster::new();
        let mut book = obs_book(&fx.local);
        book.register_pinned_genesis_v2_inner(&b64url_encode(&fx.gh), None, None)
            .unwrap();
        book.ingest_manifest_v2_inner(&roster, &m1, None, Some(&fx.r1.device_id()), NOW)
            .unwrap();
        let sender = Actor::new("unlisted-sender").device_id();
        assert!(
            book.authorize_inbound_v2_inner(&fx.gid, &sender, &send_cap, NOW)
                .is_err()
        );
        assert!(
            book.authorize_peer_v2_inner(&fx.gid, &sender, &send_cap, NOW)
                .is_err()
        );
    }
}
