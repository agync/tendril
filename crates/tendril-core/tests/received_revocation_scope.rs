//! What a revocation list received from a paired peer may revoke on the receiver.

use tendril_core::crypto::{HybridSigningPublicKey, SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::group;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{EnrollmentPolicy, mint_enrollment_token, verify_enrollment_token};
use tendril_core::roster::{PeerState, Roster, V2PeerSecrets};
use tendril_core::session::{SessionAction, SessionMachine};
use tendril_core::v2::{V2SessionAction, V2SessionInitiator, V2SessionResponder};

const NOW: u64 = 1_795_564_800;

fn id(seed: u8, host_id: Option<&str>) -> EndpointIdentity {
    let i = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([seed; 32]),
        SigningKeypair::from_seed([seed.wrapping_add(1); 32]),
    );
    match host_id {
        Some(h) => i.with_host_id(h),
        None => i,
    }
}

fn key(i: &EndpointIdentity) -> &HybridSigningPublicKey {
    i.signing_key().public_key()
}

fn list(issuer: &EndpointIdentity, seq: u64, devices: &[&str]) -> RevocationList {
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: issuer.host_id().into(),
            seq,
            revoked_devices: devices.iter().map(ToString::to_string).collect(),
            revoked_nonces: vec![],
            ts: "2026-11-25T00:00:00Z".into(),
        },
        issuer.signing_key(),
    )
    .unwrap()
}

fn pin(roster: &mut Roster, host: &EndpointIdentity) -> Result<(), CoreError> {
    roster
        .insert_pinned_host(
            host.host_id().to_string(),
            host.host_id().to_string(),
            *host.static_key().public_bytes(),
            Some(key(host).clone()),
            0,
            vec![],
        )
        .map(|_| ())
}

fn state(roster: &Roster, peer: &str) -> PeerState {
    roster.get(peer).unwrap().state
}

fn reload(roster: &Roster) -> Roster {
    serde_json::from_slice(&serde_json::to_vec(roster).unwrap()).unwrap()
}

/// Host A, host B, and a roster that pins both.
fn two_hosts() -> (EndpointIdentity, EndpointIdentity, Roster) {
    let a = id(0x11, Some("host-a"));
    let b = id(0x21, Some("host-b"));
    let mut roster = Roster::new();
    pin(&mut roster, &a).unwrap();
    pin(&mut roster, &b).unwrap();
    (a, b, roster)
}

fn assert_b_usable(roster: &mut Roster, b: &EndpointIdentity) {
    assert_eq!(state(roster, "host-b"), PeerState::Active);
    assert!(!roster.crl_revokes_entry(roster.get("host-b").unwrap()));
    assert!(roster.lookup_active_signing_key("host-b").is_some());
    assert!(
        roster
            .lookup_active_by_static(b.static_key().public_bytes())
            .is_ok()
    );
    roster.pin_snapshot("host-b").unwrap();
    pin(roster, b).unwrap();
}

fn v2_wire(actions: Vec<V2SessionAction>) -> Vec<u8> {
    let mut out = Vec::new();
    for a in actions {
        if let V2SessionAction::WriteBytes(b) = a {
            out.extend_from_slice(&b);
        }
    }
    out
}

fn v1_wire(actions: Vec<SessionAction>) -> Vec<u8> {
    let mut out = Vec::new();
    for a in actions {
        if let SessionAction::WriteBytes(b) = a {
            out.extend_from_slice(&b);
        }
    }
    out
}

/// Runs a wire v2 session from `client` to `host` and delivers `crl` over it.
fn receive_v2(
    client: &EndpointIdentity,
    host: &EndpointIdentity,
    roster: &mut Roster,
    crl: &RevocationList,
) -> Result<(), CoreError> {
    let secrets = V2PeerSecrets::new([0x61; 32], [0x62; 32]);
    roster
        .set_peer_v2_secrets(host.host_id(), secrets.clone())
        .unwrap();
    let mut host_roster = host_roster(client);
    host_roster
        .set_peer_v2_secrets(&client.device_id(), secrets.clone())
        .unwrap();
    let mut init = V2SessionInitiator::new(
        client,
        host.host_id(),
        *secrets.reconnect_secret(),
        None,
        None,
    )
    .unwrap();
    let mut resp = V2SessionResponder::new(host).unwrap();
    let m1 = v2_wire(init.start(NOW).unwrap());
    let m2 = v2_wire(resp.feed_bytes(&m1, NOW, 1, &mut host_roster).unwrap());
    let m3 = v2_wire(init.feed_bytes(&m2, NOW, 2, roster).unwrap());
    resp.feed_bytes(&m3, NOW, 3, &mut host_roster).unwrap();
    let frame = v2_wire(resp.seal_revocation(crl, 100).unwrap());
    init.feed_bytes(&frame, NOW + 1, 101, roster).map(|_| ())
}

/// Runs a wire v1 session from `client` to `host` and delivers `crl` over it.
fn receive_v1(
    client: &EndpointIdentity,
    host: &EndpointIdentity,
    roster: &mut Roster,
    crl: &RevocationList,
) -> Result<(), CoreError> {
    let mut host_roster = host_roster(client);
    let mut init = SessionMachine::new_initiator(client, host.host_id(), None, None, None).unwrap();
    let mut resp = SessionMachine::new_responder(host, None).unwrap();
    let mut to_host = v1_wire(init.start().unwrap());
    while !to_host.is_empty() {
        let back = v1_wire(resp.feed_bytes(&to_host, NOW, 1, &mut host_roster).unwrap());
        to_host = if back.is_empty() {
            Vec::new()
        } else {
            v1_wire(init.feed_bytes(&back, NOW, 2, roster).unwrap())
        };
    }
    let frame = v1_wire(resp.send_revocation(crl, 100).unwrap());
    init.feed_bytes(&frame, NOW + 1, 101, roster).map(|_| ())
}

fn host_roster(client: &EndpointIdentity) -> Roster {
    let mut roster = Roster::new();
    roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            None,
            "Client".into(),
            "cli".into(),
            "abcd".into(),
        )
        .unwrap();
    roster
        .confirm_peer(&client.device_id(), Some("abcd"))
        .unwrap();
    roster
}

type Receive =
    fn(&EndpointIdentity, &EndpointIdentity, &mut Roster, &RevocationList) -> Result<(), CoreError>;

#[test]
fn a_received_list_leaves_other_peers_and_anchors_alone() {
    for receive in [receive_v1 as Receive, receive_v2] {
        let (a, b, mut roster) = two_hosts();
        let client = id(0x31, None);
        let anchor = id(0x41, None);
        roster
            .add_trust_anchor("anchor".into(), key(&anchor).clone())
            .unwrap();
        let named = list(
            &a,
            1,
            &["host-b", &b.device_id(), "anchor", "anchor-2", "nas"],
        );
        receive(&client, &a, &mut roster, &named).unwrap();

        assert_eq!(roster.crl("host-a"), Some(&named), "the full list is kept");
        for mut roster in [reload(&roster), roster] {
            assert_eq!(state(&roster, "host-a"), PeerState::Active);
            assert_b_usable(&mut roster, &b);
            assert!(roster.lookup_active_anchor_key("anchor").is_some());
            roster
                .add_trust_anchor("anchor-2".into(), key(&id(0x43, None)).clone())
                .unwrap();
            pin(&mut roster, &id(0x51, Some("nas"))).unwrap();
        }
    }
}

#[test]
fn a_received_list_revokes_its_issuer() {
    for receive in [receive_v1 as Receive, receive_v2] {
        for by_label in [true, false] {
            let (a, b, mut roster) = two_hosts();
            let id_a = if by_label {
                "host-a".to_owned()
            } else {
                a.device_id()
            };
            let err = receive(
                &id(0x31, None),
                &a,
                &mut roster,
                &list(&a, 1, &[&id_a, "host-b"]),
            )
            .unwrap_err();
            assert!(matches!(err, CoreError::PeerRevoked(_)), "{err:?}");
            assert_eq!(state(&roster, "host-a"), PeerState::Revoked);
            assert!(pin(&mut roster, &a).is_err());
            assert_b_usable(&mut roster, &b);
        }
    }
}

#[test]
fn a_received_list_revokes_this_device_at_its_issuer() {
    for receive in [receive_v1 as Receive, receive_v2] {
        let (a, b, mut roster) = two_hosts();
        let client = id(0x31, None);
        let err = receive(
            &client,
            &a,
            &mut roster,
            &list(&a, 1, &[&client.device_id()]),
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::PeerRevoked(_)), "{err:?}");
        assert_b_usable(&mut roster, &b);
    }
}

#[test]
fn a_received_list_still_covers_the_issuers_later_keys() {
    let (mut a, _, mut roster) = two_hosts();
    let next_static = StaticKeypair::from_scalar([0x71; 32]);
    let next_id = tendril_core::crypto::device_id(next_static.public_bytes());
    roster
        .ingest_received_crl(list(&a, 1, &[&next_id]), "host-a", key(&a))
        .unwrap();
    a.rotate(next_static, SigningKeypair::from_seed([0x72; 32]), NOW)
        .unwrap();
    assert!(matches!(
        roster.apply_verified_rotation(
            "host-a",
            a.rotation_chain(),
            a.static_key().public_bytes(),
            key(&a),
        ),
        Err(CoreError::PeerRevoked(_))
    ));
}

#[test]
fn an_issuer_labelled_like_another_peers_device_id_does_not_reach_it() {
    let b = id(0x21, Some("host-b"));
    let a = id(0x11, Some(&b.device_id()));
    let mut roster = Roster::new();
    pin(&mut roster, &a).unwrap();
    pin(&mut roster, &b).unwrap();
    roster
        .ingest_received_crl(list(&a, 1, &[&b.device_id()]), &b.device_id(), key(&a))
        .unwrap();
    assert_eq!(state(&roster, &b.device_id()), PeerState::Revoked);
    let static_pub = b.static_key().public_bytes();
    assert_eq!(state(&roster, "host-b"), PeerState::Active);
    assert!(roster.lookup_active_by_static(static_pub).is_ok());
    assert!(!roster.crl_revokes_identity("host-b", static_pub));
    assert!(!roster.crl_revokes_identity(&b.device_id(), static_pub));
    assert!(!roster.crl_revokes_id(&b.device_id()));
}

/// This host, labelled `studio`, a paired host with the same label, and a roster that pins that
/// host and host B.
fn namesakes() -> (EndpointIdentity, EndpointIdentity, EndpointIdentity, Roster) {
    let local = id(0x31, Some("studio"));
    let namesake = id(0x11, Some("studio"));
    let b = id(0x21, Some("host-b"));
    let mut roster = Roster::new();
    pin(&mut roster, &namesake).unwrap();
    pin(&mut roster, &b).unwrap();
    (local, namesake, b, roster)
}

#[test]
fn a_list_from_a_host_with_the_same_label_does_not_join_the_own_list() {
    for receive in [receive_v1 as Receive, receive_v2] {
        let (local, namesake, b, mut roster) = namesakes();
        let named = list(&namesake, 1, &["host-b", &b.device_id(), "phone"]);
        receive(&local, &namesake, &mut roster, &named).unwrap();
        let own = roster.revoke_nonce(&local, "nonce-1", NOW).unwrap();
        assert!(own.revoked_devices.is_empty(), "{own:?}");
        assert_eq!(own.seq, 1);
        assert_eq!(state(&roster, "studio"), PeerState::Active);
        assert_b_usable(&mut roster, &b);
        assert!(!roster.crl_revokes_id("phone"));
    }
}

#[test]
fn a_list_from_a_host_with_the_same_label_does_not_conflict_with_the_own_list() {
    for receive in [receive_v1 as Receive, receive_v2] {
        let (local, namesake, b, mut roster) = namesakes();
        roster.revoke_nonce(&local, "nonce-1", NOW).unwrap();
        let own = roster.revoke_nonce(&local, "nonce-2", NOW).unwrap();
        for seq in [1, 9] {
            let named = list(&namesake, seq, &["host-b"]);
            receive(&local, &namesake, &mut roster, &named).unwrap();
            assert_eq!(roster.crl("studio"), Some(&own), "own list unchanged");
        }
        let next = roster.revoke_nonce(&local, "nonce-3", NOW).unwrap();
        assert_eq!(next.seq, 3);
        assert_eq!(next.revoked_nonces, ["nonce-1", "nonce-2", "nonce-3"]);
        assert_b_usable(&mut roster, &b);
    }
}

#[test]
fn a_list_that_revokes_its_issuer_leaves_a_peer_with_the_same_id_alone() {
    let b = id(0x21, Some("host-b"));
    let a = id(0x11, Some(&b.device_id()));
    for named in [b.device_id(), a.device_id()] {
        let mut roster = Roster::new();
        pin(&mut roster, &a).unwrap();
        pin(&mut roster, &b).unwrap();
        roster
            .ingest_received_crl(list(&a, 1, &[&named]), a.host_id(), key(&a))
            .unwrap();
        assert_eq!(state(&roster, a.host_id()), PeerState::Revoked);
        for mut roster in [reload(&roster), roster] {
            assert_b_usable(&mut roster, &b);
            assert!(roster.lookup_active_signing_key(a.host_id()).is_none());
        }
    }
}

#[test]
fn a_list_that_revokes_its_issuer_leaves_an_anchor_with_the_same_id_alone() {
    let a = id(0x11, Some("anchor"));
    let anchor = id(0x41, None);
    let mut roster = Roster::new();
    pin(&mut roster, &a).unwrap();
    roster
        .ingest_received_crl(list(&a, 1, &["anchor"]), "anchor", key(&a))
        .unwrap();
    assert_eq!(state(&roster, "anchor"), PeerState::Revoked);
    roster
        .add_trust_anchor("anchor".into(), key(&anchor).clone())
        .unwrap();
    assert!(roster.lookup_active_anchor_key("anchor").is_some());
    roster
        .add_trust_anchor("anchor".into(), key(&anchor).clone())
        .unwrap();
    assert!(
        roster
            .add_trust_anchor("other".into(), key(&a).clone())
            .is_err(),
        "the issuer's own key stays revoked"
    );
}

#[test]
fn a_list_from_a_host_labelled_like_an_anchor_leaves_the_anchors_list_alone() {
    for receive in [receive_v1 as Receive, receive_v2] {
        for anchor_list in [None, Some(4)] {
            let local = id(0x31, None);
            let a = id(0x11, Some("anchor"));
            let anchor = id(0x41, Some("anchor"));
            let runner = id(0x51, None);
            let mut roster = Roster::new();
            pin(&mut roster, &a).unwrap();
            roster
                .add_trust_anchor("anchor".into(), key(&anchor).clone())
                .unwrap();
            if let Some(seq) = anchor_list {
                roster
                    .ingest_crl(list(&anchor, seq, &["nas"]), "anchor", key(&anchor))
                    .unwrap();
            }
            let stored = roster.crl("anchor").cloned();
            for seq in [1, 9] {
                let sent = list(&a, seq, &["host-b"]);
                receive(&local, &a, &mut roster, &sent).unwrap();
                assert_eq!(roster.crl("anchor"), stored.as_ref());
            }
            let sent = [("anchor".to_owned(), list(&a, 10, &["nas", "host-b"]))];
            assert_eq!(roster.merge_crl_evidence(&sent), 0);
            assert_eq!(roster.crl("anchor"), stored.as_ref());

            let token = mint_enrollment_token(
                &anchor,
                local.host_id(),
                Some(&runner.device_id()),
                NOW,
                900,
                [7; 16],
            )
            .unwrap();
            verify_enrollment_token(
                &token,
                local.host_id(),
                key(&local),
                &runner.device_id(),
                NOW,
                &EnrollmentPolicy::enabled_default(),
                &roster,
            )
            .unwrap();
        }
    }
}

#[test]
fn folding_a_list_of_a_host_labelled_like_an_anchor_ends_without_it() {
    let a = id(0x11, Some("anchor"));
    let mut held = Roster::new();
    pin(&mut held, &a).unwrap();
    held.ingest_received_crl(list(&a, 3, &["nas"]), "anchor", key(&a))
        .unwrap();
    let mut disk = Roster::new();
    pin(&mut disk, &a).unwrap();
    disk.add_trust_anchor("anchor".into(), key(&id(0x41, None)).clone())
        .unwrap();
    disk.absorb_held_revocations(&held, None);
    assert!(disk.crl("anchor").is_none());
}

#[test]
fn a_list_that_revokes_its_issuer_does_not_name_an_unpaired_device() {
    let phone = id(0x21, None);
    let a = id(0x11, Some(&phone.device_id()));
    let mut roster = Roster::new();
    pin(&mut roster, &a).unwrap();
    roster
        .ingest_received_crl(list(&a, 1, &[&phone.device_id()]), a.host_id(), key(&a))
        .unwrap();
    assert_eq!(state(&roster, a.host_id()), PeerState::Revoked);
    assert!(!roster.crl_revokes_identity(&phone.device_id(), phone.static_key().public_bytes()));
    assert!(roster.crl_revokes_identity(a.host_id(), a.static_key().public_bytes()));
}

#[test]
fn revoking_a_peer_here_also_counts_by_its_label() {
    let b = id(0x21, Some("host-b"));
    let a = id(0x11, Some(&b.device_id()));
    let mut roster = Roster::new();
    pin(&mut roster, &a).unwrap();
    pin(&mut roster, &b).unwrap();
    roster
        .ingest_received_crl(list(&a, 1, &["nas"]), a.host_id(), key(&a))
        .unwrap();
    roster.revoke_peer(a.host_id()).unwrap();
    assert!(roster.lookup_active_signing_key("host-b").is_none());
}

#[test]
fn a_list_fed_by_the_application_revokes_other_peers() {
    let (a, b, mut roster) = two_hosts();
    roster
        .ingest_crl(list(&a, 1, &["host-b", "nas"]), "host-a", key(&a))
        .unwrap();
    let mut roster = reload(&roster);
    assert_eq!(state(&roster, "host-b"), PeerState::Revoked);
    assert!(pin(&mut roster, &b).is_err());
    assert!(pin(&mut roster, &id(0x51, Some("nas"))).is_err());
}

#[test]
fn feeding_a_received_list_widens_it() {
    // The application may feed the same list, a newer one, or an older one.
    for (received, fed) in [(1, 1), (1, 2), (2, 1)] {
        let (a, _, mut roster) = two_hosts();
        roster
            .ingest_received_crl(list(&a, received, &["host-b", "nas"]), "host-a", key(&a))
            .unwrap();
        assert_eq!(state(&roster, "host-b"), PeerState::Active);
        roster
            .ingest_crl(list(&a, fed, &["host-b", "nas"]), "host-a", key(&a))
            .unwrap();
        let mut roster = reload(&roster);
        assert_eq!(roster.crl("host-a").unwrap().seq, received.max(fed));
        assert_eq!(state(&roster, "host-b"), PeerState::Revoked);
        assert!(pin(&mut roster, &id(0x51, Some("nas"))).is_err());
        // Nothing left to widen: an older list is stale again.
        if received.max(fed) == 2 {
            assert!(matches!(
                roster.ingest_crl(list(&a, 1, &["host-b", "nas"]), "host-a", key(&a)),
                Err(CoreError::CrlStaleSeq { .. })
            ));
        }
    }
}

#[test]
fn a_newer_received_list_keeps_what_the_application_revoked() {
    let (a, b, mut roster) = two_hosts();
    roster
        .ingest_crl(list(&a, 1, &["nas"]), "host-a", key(&a))
        .unwrap();
    for (seq, devices) in [(2, &["nas", "host-b"][..]), (3, &["nas", "host-b", "tv"])] {
        roster
            .ingest_received_crl(list(&a, seq, devices), "host-a", key(&a))
            .unwrap();
        roster = reload(&roster);
        assert_eq!(roster.crl("host-a").unwrap().seq, seq);
        assert!(pin(&mut roster, &id(0x51, Some("nas"))).is_err());
        assert_b_usable(&mut roster, &b);
    }
    pin(&mut roster, &id(0x53, Some("tv"))).unwrap();
}

#[test]
fn a_received_list_never_narrows_or_replays() {
    let (a, _, mut roster) = two_hosts();
    let wide = list(&a, 2, &["host-b"]);
    roster.ingest_crl(wide.clone(), "host-a", key(&a)).unwrap();
    roster.ingest_received_crl(wide, "host-a", key(&a)).unwrap();
    assert!(matches!(
        roster.ingest_received_crl(list(&a, 1, &[]), "host-a", key(&a)),
        Err(CoreError::CrlStaleSeq { .. })
    ));
    assert!(matches!(
        roster.ingest_received_crl(list(&a, 3, &[]), "host-a", key(&a)),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert_eq!(state(&roster, "host-b"), PeerState::Revoked);
    assert!(roster.crl_revokes_id("host-b"));
}

#[test]
fn evidence_from_candidate_sessions_is_received() {
    let (a, b, mut roster) = two_hosts();
    let evidence = [("host-a".to_owned(), list(&a, 1, &["host-b", "nas"]))];
    assert_eq!(roster.merge_crl_evidence(&evidence), 1);
    assert_eq!(roster.crl("host-a").map(|c| c.seq), Some(1));
    assert_b_usable(&mut roster, &b);
    pin(&mut roster, &id(0x51, Some("nas"))).unwrap();
}

#[test]
fn folding_memory_into_disk_keeps_the_scope_of_each_list() {
    let named = ["host-b", "nas"];
    // (what memory did, what disk did, whether the merged roster refuses the named peers).
    let received = |r: &mut Roster, a: &EndpointIdentity, seq| {
        r.ingest_received_crl(list(a, seq, &named), "host-a", key(a))
            .unwrap();
    };
    let fed = |r: &mut Roster, a: &EndpointIdentity, seq| {
        r.ingest_crl(list(a, seq, &named), "host-a", key(a))
            .unwrap();
    };
    for (mem_fed, mem_seq, disk) in [
        (false, 1, None),
        (false, 2, Some((false, 1))),
        (false, 1, Some((false, 2))),
        (false, 2, Some((true, 1))),
        (false, 1, Some((true, 2))),
        (true, 1, None),
        (true, 2, Some((false, 1))),
        (true, 1, Some((false, 1))),
        (true, 1, Some((false, 2))),
    ] {
        let (a, b, base) = two_hosts();
        let mut memory = base.clone();
        let mut stored = base;
        let mut newest = mem_seq;
        let mut refused = mem_fed;
        if mem_fed {
            fed(&mut memory, &a, mem_seq);
        } else {
            received(&mut memory, &a, mem_seq);
        }
        if let Some((disk_fed, seq)) = disk {
            newest = newest.max(seq);
            refused |= disk_fed;
            if disk_fed {
                fed(&mut stored, &a, seq);
            } else {
                received(&mut stored, &a, seq);
            }
        }
        let case = format!("memory fed={mem_fed} seq={mem_seq}, disk={disk:?}");
        stored.absorb_held_revocations(&memory, None);
        let mut stored = reload(&stored);
        assert!(!stored.absorb_held_revocations(&memory, None), "{case}");
        assert_eq!(stored.crl("host-a").unwrap().seq, newest, "{case}");
        assert_eq!(pin(&mut stored, &b).is_err(), refused, "{case}");
        assert_eq!(
            pin(&mut stored, &id(0x51, Some("nas"))).is_err(),
            refused,
            "{case}"
        );
    }
}

#[test]
fn a_roster_without_scope_records_keeps_the_wide_effect() {
    let (a, _, mut roster) = two_hosts();
    roster
        .ingest_received_crl(list(&a, 1, &["nas"]), "host-a", key(&a))
        .unwrap();
    let mut json = serde_json::to_value(&roster).unwrap();
    assert!(json.as_object_mut().unwrap().remove("crl_scopes").is_some());
    let mut old: Roster = serde_json::from_value(json).unwrap();
    assert!(pin(&mut old, &id(0x51, Some("nas"))).is_err());

    // A list that names no device stores no scope record.
    let (a, _, mut roster) = two_hosts();
    roster
        .ingest_received_crl(list(&a, 1, &[]), "host-a", key(&a))
        .unwrap();
    let json = serde_json::to_value(&roster).unwrap();
    assert!(json.get("crl_scopes").is_none());
}

#[test]
fn a_group_reads_the_full_received_list_of_its_root() {
    let (a, b, mut roster) = two_hosts();
    roster
        .ingest_received_crl(list(&a, 1, &[&b.device_id()]), "host-a", key(&a))
        .unwrap();
    let effective = group::root_crl(&roster, &a.device_id(), key(&a), None)
        .unwrap()
        .expect("the root's list applies");
    assert_eq!(effective.revoked_devices, vec![b.device_id()]);
    assert_b_usable(&mut roster, &b);
}
