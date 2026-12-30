//! Held revocations on a store-backed [`RosterAccess`]: a commit, a reload and an update never
//! lose a revocation the in-memory roster holds, and never write when there is nothing new
//! (`spec/pairing-v1.md` Section 5.2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::tempdir;
use tendril_core::crypto::{
    HybridSigningPublicKey, SigningKeypair, StaticKeypair, b64url_encode, device_id,
};
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::identity::RotationRecord;
use tendril_core::identity::{EndpointIdentity, sign_rotation};
use tendril_core::roster::{
    AnchorState, OperatorEndpoint, PeerState, Roster, RosterEntry, StaticResolution, V2PeerSecrets,
};
use tendril_runtime::{
    AddressSource, AdvertiseInputs, AdvertiseMode, RosterAccess, RouteAnnouncer, RuntimeError,
    StateStore,
};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn lock(roster: &Mutex<Roster>) -> std::sync::MutexGuard<'_, Roster> {
    roster
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn local_identity() -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x80; 32]),
        SigningKeypair::from_seed([0x81; 32]),
    )
    .with_host_id("local-host")
}

fn static_of(seed: u8) -> [u8; 32] {
    *StaticKeypair::from_scalar([seed; 32]).public_bytes()
}

fn sk_of(seed: u8) -> SigningKeypair {
    SigningKeypair::from_seed([seed; 32])
}

fn crl(issuer: &str, seq: u64, signer: &SigningKeypair, revoked: &[&str]) -> RevocationList {
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: issuer.into(),
            seq,
            revoked_devices: revoked.iter().map(|s| (*s).to_owned()).collect(),
            revoked_nonces: vec![],
            ts: "2026-11-20T00:00:00Z".into(),
        },
        signer,
    )
    .unwrap()
}

fn pin(roster: &mut Roster, label: &str, static_seed: u8, sign_seed: u8) {
    roster
        .insert_pinned_host(
            label.into(),
            "Peer".into(),
            static_of(static_seed),
            Some(sk_of(sign_seed).public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    roster
        .set_peer_v2_secrets(
            label,
            V2PeerSecrets::new([static_seed; 32], [static_seed ^ 0xFF; 32]),
        )
        .unwrap();
}

fn store_in(dir: &std::path::Path) -> Arc<StateStore> {
    Arc::new(StateStore::open_or_create(dir).unwrap())
}

fn access_with_signer(store: &Arc<StateStore>) -> RosterAccess {
    let local = local_identity();
    RosterAccess::from_store(Arc::clone(store))
        .unwrap()
        .with_local_signer(local.host_id(), local.signing_key().public_key().clone())
}

fn stamp(store: &StateStore) -> Option<tendril_runtime::RosterStamp> {
    store.roster_stamp().unwrap()
}

fn is_revoked(roster: &Roster, static_pub: &[u8; 32]) -> bool {
    matches!(
        roster.resolve_static(static_pub),
        StaticResolution::Revoked(_)
    )
}

fn has_tombstone(roster: &Roster, static_pub: &[u8; 32]) -> bool {
    let prefix = format!("{}#revoked-", device_id(static_pub));
    roster
        .entries()
        .any(|(k, e)| k.starts_with(&prefix) && e.state == PeerState::Revoked)
}

// ---------------------------------------------------------------------------------------------
// API behaviour
// ---------------------------------------------------------------------------------------------

#[test]
fn session_commit_keeps_revoked_anchor_crls_and_memory_only_revocations() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    let anchor_key = sk_of(0x60);
    store
        .update_roster(|r| {
            r.add_trust_anchor("anchor-a".into(), anchor_key.public_key().clone())?;
            pin(r, "peer-q", 0x20, 0x21);
            r.record_pending_host(
                "claimed".into(),
                "Claim".into(),
                static_of(0x70),
                sk_of(0x71).public_key().clone(),
                0,
                "123456".into(),
                vec![],
            )?;
            Ok(())
        })
        .unwrap();
    let access = access_with_signer(&store);
    {
        let mut mem = lock(access.roster());
        mem.ingest_crl(
            crl("anchor-a", 1, &anchor_key, &["nobody"]),
            "anchor-a",
            anchor_key.public_key(),
        )
        .unwrap();
        mem.revoke_trust_anchor("anchor-a").unwrap();
        mem.revoke_peer("peer-q").unwrap();
        mem.revoke_pending_host(&device_id(&static_of(0x70)))
            .unwrap();
    }
    assert!(store.load_roster().unwrap().crl("anchor-a").is_none());

    assert!(access.commit_held_revocations().unwrap());

    let fresh = RosterAccess::from_store(Arc::new(StateStore::open_or_create(dir.path()).unwrap()))
        .unwrap()
        .load()
        .unwrap();
    assert_eq!(fresh.crl("anchor-a").map(|c| c.seq), Some(1), "A's CRL");
    assert_eq!(
        fresh.trust_anchor("anchor-a").map(|a| a.state),
        Some(AnchorState::Revoked),
        "revoked A"
    );
    assert_eq!(
        fresh.get("peer-q").map(|e| e.state),
        Some(PeerState::Revoked),
        "memory-only revoked Q"
    );
    assert!(has_tombstone(&fresh, &static_of(0x70)), "the tombstone");

    let before = stamp(&store);
    assert!(
        !access.commit_held_revocations().unwrap(),
        "a second commit has nothing new"
    );
    assert_eq!(stamp(&store), before, "and writes nothing");
}

#[test]
fn a_commit_with_nothing_new_creates_no_file() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    let access = access_with_signer(&store);
    assert!(!access.commit_held_revocations().unwrap());
    assert!(
        stamp(&store).is_none(),
        "no roster.json for an empty roster"
    );

    // An active peer in memory is not revocation state.
    lock(access.roster())
        .insert_pinned_host(
            "peer-a".into(),
            "A".into(),
            static_of(0x22),
            Some(sk_of(0x23).public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    assert!(!access.commit_held_revocations().unwrap());
    assert!(stamp(&store).is_none());
}

#[test]
fn update_if_changed_persists_a_held_revocation_even_when_nothing_else_changed() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    store
        .update_roster(|r| {
            pin(r, "peer-q", 0x20, 0x21);
            Ok(())
        })
        .unwrap();
    let access = access_with_signer(&store);
    lock(access.roster()).revoke_peer("peer-q").unwrap();
    assert_eq!(
        store.load_roster().unwrap().get("peer-q").map(|e| e.state),
        Some(PeerState::Active)
    );

    access.update_if_changed(|_| Ok(((), false))).unwrap();
    assert_eq!(
        store.load_roster().unwrap().get("peer-q").map(|e| e.state),
        Some(PeerState::Revoked)
    );

    let before = stamp(&store);
    access.update_if_changed(|_| Ok(((), false))).unwrap();
    assert_eq!(
        stamp(&store),
        before,
        "an unchanged roster is not rewritten"
    );
}

#[test]
fn reload_keeps_held_revocations_and_never_writes() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    store
        .update_roster(|r| {
            pin(r, "peer-q", 0x20, 0x21);
            Ok(())
        })
        .unwrap();
    let access = access_with_signer(&store);
    lock(access.roster()).revoke_peer("peer-q").unwrap();
    // Another handle changes the disk meanwhile.
    store
        .update_roster(|r| {
            pin(r, "peer-new", 0x24, 0x25);
            Ok(())
        })
        .unwrap();
    let before = stamp(&store);

    access.reload().unwrap();
    assert_eq!(stamp(&store), before, "a reload never writes");
    let mem = lock(access.roster());
    assert_eq!(mem.get("peer-q").map(|e| e.state), Some(PeerState::Revoked));
    assert!(
        mem.get("peer-new").is_some(),
        "memory takes the disk roster"
    );
}

#[test]
fn load_keeps_the_local_hosts_own_crl_only_with_a_signer() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    store
        .update_roster(|r| {
            pin(r, "peer-a", 0x20, 0x21);
            Ok(())
        })
        .unwrap();
    let local = local_identity();
    let local_pub = local.signing_key().public_key().clone();
    let with_signer = access_with_signer(&store);
    let without = RosterAccess::from_store(Arc::clone(&store)).unwrap();
    for access in [&with_signer, &without] {
        lock(access.roster())
            .ingest_crl(
                crl("local-host", 1, local.signing_key(), &["peer-a"]),
                "local-host",
                &local_pub,
            )
            .unwrap();
    }
    assert_eq!(
        with_signer.load().unwrap().crl("local-host").map(|c| c.seq),
        Some(1)
    );
    assert!(without.load().unwrap().crl("local-host").is_none());
}

#[test]
fn a_failed_transaction_still_persists_revoked_anchors_and_crls() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    let anchor_key = sk_of(0x60);
    store
        .update_roster(|r| {
            r.add_trust_anchor("anchor-a".into(), anchor_key.public_key().clone())?;
            pin(r, "peer-a", 0x20, 0x21);
            Ok(())
        })
        .unwrap();
    let local = local_identity();
    let local_pub = local.signing_key().public_key().clone();
    let failing = |r: &mut Roster| -> Result<(), RuntimeError> {
        r.revoke_trust_anchor("anchor-a")?;
        r.ingest_crl(
            crl("local-host", 1, local.signing_key(), &["peer-a"]),
            "local-host",
            &local_pub,
        )?;
        pin(r, "not-persisted", 0x30, 0x31);
        Err(RuntimeError::Storage("boom".into()))
    };

    store
        .update_roster_persisting_revocations(failing)
        .unwrap_err();
    let disk = store.load_roster().unwrap();
    assert_eq!(
        disk.trust_anchor("anchor-a").map(|a| a.state),
        Some(AnchorState::Revoked)
    );
    assert_eq!(
        disk.get("peer-a").map(|e| e.state),
        Some(PeerState::Revoked),
        "revoked by the CRL"
    );
    assert!(disk.crl("local-host").is_none(), "no local key was named");
    assert!(disk.get("not-persisted").is_none(), "nothing else persists");

    store
        .update_roster_persisting_revocations_with(Some(("local-host", &local_pub)), |r| {
            r.ingest_crl(
                crl("local-host", 1, local.signing_key(), &["peer-a"]),
                "local-host",
                &local_pub,
            )?;
            Err::<(), _>(RuntimeError::Storage("boom".into()))
        })
        .unwrap_err();
    assert_eq!(
        store
            .load_roster()
            .unwrap()
            .crl("local-host")
            .map(|c| c.seq),
        Some(1)
    );
}

/// A route publish and a reload or commit run concurrently: the published local routes never
/// differ between memory and disk, and no revocation is lost.
#[test]
fn a_route_publish_racing_a_reload_and_a_commit_never_clobbers() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    store
        .update_roster(|r| {
            pin(r, "peer-q", 0x20, 0x21);
            Ok(())
        })
        .unwrap();
    let access = access_with_signer(&store);
    lock(access.roster()).revoke_peer("peer-q").unwrap();
    let host = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x11; 32]),
        SigningKeypair::from_seed([0x12; 32]),
    )
    .with_host_id("host-race");
    let ann = Arc::new(RouteAnnouncer::new(
        host,
        access.clone(),
        AdvertiseInputs::default(),
        AddressSource::Native,
    ));
    let inputs = |i: usize| AdvertiseInputs {
        mode: AdvertiseMode::Explicit,
        advertised_endpoints: vec![format!("192.168.7.{}:9100", 1 + i % 2)],
        ..AdvertiseInputs::default()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let churn = {
        let (access, stop) = (access.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                access.reload().unwrap();
                access.commit_held_revocations().unwrap();
            }
        })
    };
    for i in 0..200 {
        ann.set_inputs(inputs(i));
        ann.publish(1_700_000_000_000 + u64::try_from(i).unwrap() * 1_000)
            .unwrap();
    }
    stop.store(true, Ordering::Release);
    churn.join().unwrap();

    let disk = store.load_roster().unwrap();
    let mem = lock(access.roster()).clone();
    let routes = |r: &Roster| r.local_routes().map(|s| (s.seq(), *s.digest()));
    assert!(routes(&disk).is_some());
    assert_eq!(routes(&mem), routes(&disk), "memory and disk agree");
    assert_eq!(mem.get("peer-q").map(|e| e.state), Some(PeerState::Revoked));
    assert_eq!(
        disk.get("peer-q").map(|e| e.state),
        Some(PeerState::Revoked)
    );
}

/// A `Pending` issuer on disk has no usable key until another held CRL revokes it: both CRLs
/// are committed together, whatever order they are met in, and a second commit is quiet.
#[test]
fn a_commit_is_idempotent_when_one_held_crl_revokes_the_issuer_of_another() {
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    let claimed_static = static_of(0x70);
    let pending_id = device_id(&claimed_static);
    let issuer_sk = sk_of(0x44);
    store
        .update_roster(|r| {
            r.record_pending_pair(
                claimed_static,
                Some(sk_of(0x71).public_key().clone()),
                "C".into(),
                "cli".into(),
                "sas".into(),
            )?;
            pin(r, "zz-issuer", 0x20, 0x44);
            Ok(())
        })
        .unwrap();
    let access = access_with_signer(&store);
    {
        let mut mem = lock(access.roster());
        // Memory never saw the claim: only its CRL and the issuer's CRL revoking it.
        *mem = Roster::new();
        mem.ingest_crl(
            crl(&pending_id, 1, &sk_of(0x71), &["x"]),
            &pending_id,
            sk_of(0x71).public_key(),
        )
        .unwrap();
        mem.ingest_crl(
            crl("zz-issuer", 1, &issuer_sk, &[&pending_id]),
            "zz-issuer",
            issuer_sk.public_key(),
        )
        .unwrap();
    }

    assert!(access.commit_held_revocations().unwrap());
    let disk = store.load_roster().unwrap();
    assert_eq!(disk.crl(&pending_id).map(|c| c.seq), Some(1));
    assert_eq!(disk.crl("zz-issuer").map(|c| c.seq), Some(1));
    assert_eq!(
        disk.get(&pending_id).map(|e| e.state),
        Some(PeerState::Revoked)
    );
    let before = stamp(&store);
    assert!(
        !access.commit_held_revocations().unwrap(),
        "the second commit returns false"
    );
    assert_eq!(stamp(&store), before);
    assert_eq!(
        lock(access.roster()).crl(&pending_id).map(|c| c.seq),
        Some(1),
        "and memory agrees with disk"
    );
}

/// A roster of an earlier version: a host under its own signing key (`first`) and under the key
/// of `peer-v` (`second`).
fn two_signing_keys_for_one_host() -> Roster {
    let mut roster = Roster::new();
    pin(&mut roster, "peer-v", 0x22, 0x23);
    pin(&mut roster, "first", 0x61, 0x62);
    roster
        .add_trust_anchor("first-anchor".into(), sk_of(0x62).public_key().clone())
        .unwrap();
    let mut other = Roster::new();
    pin(&mut other, "second", 0x61, 0x23);
    let mut json = serde_json::to_value(&roster).unwrap();
    json["entries"]["second"] = serde_json::to_value(&other).unwrap()["entries"]["second"].take();
    serde_json::from_value(json).unwrap()
}

fn access_to(dir: &std::path::Path, roster: &Roster) -> RosterAccess {
    let store = store_in(dir);
    store
        .update_roster(|r| {
            r.clone_from(roster);
            Ok(())
        })
        .unwrap();
    access_with_signer(&store)
}

fn assert_only_the_sender_is_refused(roster: &Roster, case: &str) {
    assert!(is_revoked(roster, &static_of(0x61)), "{case}");
    roster
        .lookup_active_by_static(&static_of(0x22))
        .unwrap_or_else(|err| panic!("{case}: {err}"));
}

/// The memory of a process is folded into the state directory of the next one, which has an older
/// copy, twice and after a reload, in every order: only the host that sent the list is refused.
#[test]
fn a_received_list_reaches_only_its_sender_through_a_chain_of_stores() {
    let all = two_signing_keys_for_one_host();
    let mut json = serde_json::to_value(&all).unwrap();
    json["entries"].as_object_mut().unwrap().remove("first");
    let no_first: Roster = serde_json::from_value(json).unwrap();
    let mut rotated = all.clone();
    let (to_static, to_signing_sk) = (static_of(0x63), sk_of(0x23));
    let to_signing = to_signing_sk.public_key();
    let record = sign_rotation(1, &sk_of(0x62), &to_signing_sk, &to_static, 1_795_000_000).unwrap();
    rotated
        .apply_verified_rotation("first", &[record], &to_static, to_signing)
        .unwrap();
    let disks = [
        ("all", all.clone()),
        ("no first", no_first),
        ("rotated", rotated),
    ];

    for named in ["first", "second", "first-anchor"] {
        let mut taken = all.clone();
        let key = sk_of(0x62);
        taken
            .ingest_received_crl(crl("first", 1, &key, &[named]), "first", key.public_key())
            .unwrap();
        // A copy that an earlier order gave already leads nowhere new.
        let mut seen = BTreeSet::new();
        let mut copies = vec![(format!("names {named}"), taken)];
        while let Some((case, held)) = copies.pop() {
            for (what, disk) in &disks {
                let case = format!("{case}, {what}");
                let dir = tempdir().unwrap();
                let access = access_to(dir.path(), disk);
                lock(access.roster()).clone_from(&held);
                assert!(access.commit_held_revocations().unwrap(), "{case}");
                assert!(!access.commit_held_revocations().unwrap(), "{case}: again");
                access.reload().unwrap();
                assert!(!access.commit_held_revocations().unwrap(), "{case}: reload");
                let stored = store_in(dir.path()).load_roster().unwrap();
                for roster in [&stored, &*lock(access.roster())] {
                    assert_only_the_sender_is_refused(roster, &case);
                    let to = roster.lookup_active_by_static(&to_static);
                    assert!(to.is_err(), "{case}");
                }
                if seen.insert(serde_json::to_string(&stored).unwrap()) {
                    copies.push((case, stored));
                }
            }
        }
    }
}

/// Two processes on one state directory take different lists of one host with the same number.
/// The list that names nobody is stored first, so the other one is never stored.
#[test]
fn two_lists_with_one_number_reach_only_their_sender() {
    let keyed = two_signing_keys_for_one_host();
    let mut keyless = serde_json::to_value(&keyed).unwrap();
    let first = keyless["entries"]["first"].as_object_mut().unwrap();
    first.remove("signing_pub").unwrap();
    let mut keyless: Roster = serde_json::from_value(keyless).unwrap();
    let key = sk_of(0x62);
    // Without a key in the entry, a session finds the key of the host in this anchor.
    keyless
        .add_trust_anchor("first".into(), key.public_key().clone())
        .unwrap();
    for (what, before) in [("keyless", keyless), ("keyed", keyed)] {
        for one_number in [false, true] {
            let case = format!("{what}, one number {one_number}");
            let dir = tempdir().unwrap();
            let a = access_to(dir.path(), &before);
            let b = access_with_signer(&store_in(dir.path()));
            let receive = |access: &RosterAccess, named: &[&str]| {
                let list = crl("first", 1, &key, named);
                let taken =
                    lock(access.roster()).ingest_received_crl(list, "first", key.public_key());
                assert_eq!(taken, Ok(true), "{case}");
            };
            receive(&a, &["first"]);
            if one_number {
                receive(&b, &[]);
                b.commit_held_revocations().unwrap();
            }
            for turn in 0..3 {
                a.reload().unwrap();
                a.commit_held_revocations().unwrap();
                b.reload().unwrap();
                b.commit_held_revocations().unwrap();
                let stored = store_in(dir.path()).load_roster().unwrap();
                for roster in [&stored, &*lock(a.roster()), &*lock(b.roster())] {
                    assert_only_the_sender_is_refused(roster, &format!("{case}, turn {turn}"));
                }
            }
        }
    }
}

/// The user revokes the host after its own list. The merge into an older copy reaches the entry
/// with the other key too, and so the peer that has that key.
#[test]
fn a_revoke_by_the_user_after_the_list_of_the_peer_keeps_its_reach() {
    let before = two_signing_keys_for_one_host();
    let dir = tempdir().unwrap();
    let access = access_to(dir.path(), &before);
    let key = sk_of(0x62);
    let list = crl("first", 1, &key, &["first"]);
    lock(access.roster())
        .ingest_received_crl(list, "first", key.public_key())
        .unwrap();
    access.commit_held_revocations().unwrap();
    assert_only_the_sender_is_refused(&lock(access.roster()), "list");
    access.update(|r| Ok(r.revoke_peer("first")?)).unwrap();

    let older = tempdir().unwrap();
    let other = access_to(older.path(), &before);
    lock(other.roster()).clone_from(&lock(access.roster()));
    assert!(other.commit_held_revocations().unwrap());
    let stored = store_in(older.path()).load_roster().unwrap();
    for roster in [&stored, &*lock(other.roster())] {
        for label in ["first", "second", "peer-v"] {
            assert!(roster.revokes_peer(label), "{label}");
        }
        assert_eq!(roster.get("second").unwrap().state, PeerState::Revoked);
    }
}

/// Two processes, a peer that rotates, its list signed with the old key, and a revoke by the user.
/// Then an older `roster.json` comes back and the peer pairs again there with its rotated key: the
/// process that holds the revoke refuses it, in memory and on disk.
#[test]
fn a_revoke_holds_for_a_rotated_key_after_an_older_state_file_comes_back() {
    let mut paired = Roster::new();
    pin(&mut paired, "peer-v", 0x22, 0x23);
    pin(&mut paired, "first", 0x61, 0x62);
    let dir = tempdir().unwrap();
    let a = access_to(dir.path(), &paired);
    let b = access_with_signer(&store_in(dir.path()));
    let (key, to_static, to_signing_sk) = (sk_of(0x62), static_of(0x63), sk_of(0x64));
    let to_signing = to_signing_sk.public_key().clone();
    let record = sign_rotation(1, &key, &to_signing_sk, &to_static, 1_795_000_000).unwrap();
    a.update(|r| {
        r.apply_verified_rotation("first", &[record], &to_static, &to_signing)?;
        Ok(())
    })
    .unwrap();
    lock(b.roster())
        .ingest_received_crl(crl("first", 1, &key, &["first"]), "first", key.public_key())
        .unwrap();
    b.commit_held_revocations().unwrap();
    b.update(|r| Ok(r.revoke_peer("first")?)).unwrap();

    let store = store_in(dir.path());
    store.save_roster(&paired).unwrap();
    store
        .update_roster(|r| {
            let (name, kind, sas) = ("P".to_owned(), "cli".to_owned(), "s".to_owned());
            r.record_pending_pair(to_static, Some(to_signing.clone()), name, kind, sas)?;
            r.confirm_peer(&device_id(&to_static), Some("s"))?;
            Ok(())
        })
        .unwrap();
    b.commit_held_revocations().unwrap();
    let stored = store.load_roster().unwrap();
    for roster in [&stored, &*lock(b.roster())] {
        assert!(is_revoked(roster, &static_of(0x61)));
        assert!(is_revoked(roster, &to_static));
        assert!(!is_revoked(roster, &static_of(0x22)));
    }
    assert!(!b.commit_held_revocations().unwrap());
}

// ---------------------------------------------------------------------------------------------
// Property round trip
// ---------------------------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

const PEERS: usize = 4;
const ANCHORS: usize = 2;
const CLAIMS: usize = 2;
const CRL_SEQS: u64 = 3;

/// Even peers sort before a `dev_...` id, odd peers after it.
fn peer_label(i: usize) -> String {
    if i.is_multiple_of(2) {
        format!("aaa-peer-{i}")
    } else {
        format!("zzz-peer-{i}")
    }
}

/// The keyless record `device_id(static)` memory can hold for a peer's static key.
fn keyless_id(i: usize) -> String {
    device_id(&static_of(peer_seed(i)))
}

fn anchor_label(i: usize) -> String {
    format!("anchor-{i}")
}

fn peer_seed(i: usize) -> u8 {
    0x20 + u8::try_from(i).unwrap()
}

fn peer_sk(i: usize) -> SigningKeypair {
    sk_of(0x40 + u8::try_from(i).unwrap())
}

fn anchor_sk(i: usize) -> SigningKeypair {
    sk_of(0x60 + u8::try_from(i).unwrap())
}

fn claim_static(i: usize) -> [u8; 32] {
    static_of(0x70 + u8::try_from(i).unwrap())
}

fn claim_sk(i: usize) -> SigningKeypair {
    sk_of(0x72 + u8::try_from(i).unwrap())
}

/// Fresh keys `2 * peer + variant`: rotation targets and fork branches.
fn fresh_static(n: usize) -> [u8; 32] {
    static_of(0x90 + u8::try_from(n).unwrap())
}

fn fresh_sk(n: usize) -> SigningKeypair {
    sk_of(0xa0 + u8::try_from(n).unwrap())
}

/// Everything the random runs sign, built once: signing is the expensive step.
struct Fixtures {
    /// `rotations[peer][variant]`: the record from the peer's initial key to the fresh keys.
    rotations: Vec<[RotationRecord; 2]>,
    /// Issuer index (peers, anchors, local), then seq `1..=CRL_SEQS`. Each list revokes the
    /// first `seq` peers, so a newer list never drops what an older one revoked.
    crls: Vec<Vec<RevocationList>>,
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let local = local_identity();
        let rotations = (0..PEERS)
            .map(|i| {
                [0, 1].map(|v| {
                    let n = 2 * i + v;
                    sign_rotation(
                        1,
                        &peer_sk(i),
                        &fresh_sk(n),
                        &fresh_static(n),
                        1_795_000_000,
                    )
                    .unwrap()
                })
            })
            .collect();
        let targets: Vec<String> = (0..PEERS).map(peer_label).collect();
        let issuer = |id: &str, signer: &SigningKeypair| -> Vec<RevocationList> {
            (1..=CRL_SEQS)
                .map(|seq| {
                    let revoked: Vec<&str> = targets
                        .iter()
                        .take(usize::try_from(seq).unwrap())
                        .map(String::as_str)
                        .collect();
                    crl(id, seq, signer, &revoked)
                })
                .collect()
        };
        let mut crls: Vec<Vec<RevocationList>> = (0..PEERS)
            .map(|i| issuer(&peer_label(i), &peer_sk(i)))
            .collect();
        crls.extend((0..ANCHORS).map(|i| issuer(&anchor_label(i), &anchor_sk(i))));
        crls.push(issuer("local-host", local.signing_key()));
        // The keyless `device_id(static)` of each peer signs with the peer's key.
        crls.extend((0..PEERS).map(|i| issuer(&keyless_id(i), &peer_sk(i))));
        Fixtures { rotations, crls }
    })
}

fn seed_disk(store: &StateStore) {
    store
        .update_roster(|r| {
            for i in 0..PEERS {
                pin(
                    r,
                    &peer_label(i),
                    peer_seed(i),
                    0x40 + u8::try_from(i).unwrap(),
                );
            }
            for i in 0..ANCHORS {
                r.add_trust_anchor(anchor_label(i), anchor_sk(i).public_key().clone())?;
            }
            for i in 0..CLAIMS {
                r.record_pending_pair(
                    claim_static(i),
                    Some(claim_sk(i).public_key().clone()),
                    "Claim".into(),
                    "cli".into(),
                    "sas".into(),
                )?;
            }
            Ok(())
        })
        .unwrap();
}

const ISSUERS: usize = PEERS + ANCHORS + 1 + PEERS;

fn issuer_key(ix: usize) -> HybridSigningPublicKey {
    if ix < PEERS {
        peer_sk(ix).public_key().clone()
    } else if ix < PEERS + ANCHORS {
        anchor_sk(ix - PEERS).public_key().clone()
    } else if ix == PEERS + ANCHORS {
        local_identity().signing_key().public_key().clone()
    } else {
        peer_sk(ix - PEERS - ANCHORS - 1).public_key().clone()
    }
}

fn issuer_id(ix: usize) -> String {
    if ix < PEERS {
        peer_label(ix)
    } else if ix < PEERS + ANCHORS {
        anchor_label(ix - PEERS)
    } else if ix == PEERS + ANCHORS {
        "local-host".to_owned()
    } else {
        keyless_id(ix - PEERS - ANCHORS - 1)
    }
}

/// The reference model of the notice a `Revoked` entry ends with (`spec/pairing-v1.md`
/// Section 5.1), from the entry on disk and in memory before the fold alone: its expiry and
/// its refusal secret. A notice carried from memory takes the secret of the disk entry's
/// `reconnect_secret`, else the one memory recorded.
fn expected_notice(
    disk: Option<&RosterEntry>,
    memory: Option<&RosterEntry>,
) -> Option<(u64, Option<String>)> {
    let notice_parts = |e: &RosterEntry| {
        e.refusal_notice().map(|n| {
            let json = serde_json::to_value(n).unwrap();
            (n.until_unix(), json["secret"].as_str().map(str::to_owned))
        })
    };
    let memory_revoked = memory.filter(|m| m.state == PeerState::Revoked);
    match disk {
        Some(d) if d.state == PeerState::Revoked => {
            if memory_revoked.is_some_and(|m| m.refusal_notice().is_none()) {
                None
            } else {
                notice_parts(d)
            }
        }
        Some(d) => memory_revoked.and_then(notice_parts).map(|(until, held)| {
            let from_disk = d
                .v2_secrets
                .as_ref()
                .map(|s| b64url_encode(s.reconnect_secret()));
            (until, from_disk.or(held))
        }),
        None => None,
    }
}

fn ed_bytes(key: &HybridSigningPublicKey) -> [u8; 32] {
    *key.ed25519_bytes()
}

/// Checks `result` against the invariants of Section 2, given the roster on disk (`disk`) and
/// in memory (`memory`) before the operation that produced it.
fn check(ctx: &str, disk: &Roster, memory: &Roster, result: &Roster) {
    let sides = [("disk", disk), ("memory", memory)];
    // INV-1 and INV-2: nothing revoked is lost.
    for (side, roster) in sides {
        for (key, entry) in roster.entries() {
            if entry.state != PeerState::Revoked {
                continue;
            }
            assert_eq!(
                result.get(key).map(|e| e.state),
                Some(PeerState::Revoked),
                "{ctx}: {key} revoked in {side}"
            );
            assert!(
                is_revoked(result, &entry.static_pub),
                "{ctx}: static key of {key} revoked in {side}"
            );
            if let Some(sig) = &entry.signing_pub {
                for (other, e) in result.entries() {
                    if e.signing_pub
                        .as_ref()
                        .is_some_and(|s| ed_bytes(s) == ed_bytes(sig))
                    {
                        assert_eq!(
                            e.state,
                            PeerState::Revoked,
                            "{ctx}: {other} shares the signing identity of {key} revoked in {side}"
                        );
                    }
                }
            }
        }
        for (id, anchor) in roster.trust_anchors() {
            if anchor.state != AnchorState::Revoked {
                continue;
            }
            assert_eq!(
                result.trust_anchor(id).map(|a| a.state),
                Some(AnchorState::Revoked),
                "{ctx}: anchor {id} revoked in {side}"
            );
            for (other, a) in result.trust_anchors() {
                if ed_bytes(&a.signing_pub) == ed_bytes(&anchor.signing_pub) {
                    assert_eq!(
                        a.state,
                        AnchorState::Revoked,
                        "{ctx}: anchor {other} shares the key of {id} revoked in {side}"
                    );
                }
            }
            for (other, e) in result.entries() {
                if e.signing_pub
                    .as_ref()
                    .is_some_and(|s| ed_bytes(s) == ed_bytes(&anchor.signing_pub))
                {
                    assert_eq!(
                        e.state,
                        PeerState::Revoked,
                        "{ctx}: {other} shares the key of anchor {id} revoked in {side}"
                    );
                }
            }
        }
    }
    for (issuer, crl) in disk
        .entries()
        .map(|(id, _)| id)
        .chain(disk.trust_anchors().map(|(id, _)| id))
        .chain(std::iter::once(&"local-host".to_owned()))
        .filter_map(|id| disk.crl(id).map(|c| (id, c)))
    {
        assert!(
            result.crl(issuer).is_some_and(|c| c.seq >= crl.seq),
            "{ctx}: the CRL of {issuer} never goes backwards"
        );
    }

    // A revoked device or nonce is never dropped from a stored or verifiable held CRL.
    for (side, roster) in sides {
        for (issuer, list) in roster
            .entries()
            .map(|(id, _)| id)
            .chain(roster.trust_anchors().map(|(id, _)| id))
            .chain(std::iter::once(&"local-host".to_owned()))
            .filter_map(|id| roster.crl(id).map(|c| (id, c)))
        {
            let Some(kept) = result.crl(issuer) else {
                continue;
            };
            // A held list the result outran, or one no allowed key verified, is skipped.
            if side == "memory" && kept.seq < list.seq {
                continue;
            }
            assert!(
                kept.seq >= list.seq
                    && list
                        .revoked_devices
                        .iter()
                        .all(|d| kept.revoked_devices.contains(d))
                    && list
                        .revoked_nonces
                        .iter()
                        .all(|n| kept.revoked_nonces.contains(n)),
                "{ctx}: the CRL of {issuer} from {side} keeps every revoked device and nonce"
            );
        }
    }

    // INV-3: no non-revocation state crosses.
    for (key, entry) in result.entries() {
        match disk.get(key) {
            Some(d) if entry.state != PeerState::Revoked => assert_eq!(
                serde_json::to_vec(entry).unwrap(),
                serde_json::to_vec(d).unwrap(),
                "{ctx}: {key} is not a revocation and keeps the disk record"
            ),
            None => assert_eq!(
                entry.state,
                PeerState::Revoked,
                "{ctx}: only a revoked record is inserted ({key})"
            ),
            _ => {}
        }
        if entry.state == PeerState::Revoked && disk.get(key).is_none() {
            assert!(
                entry.routes.is_empty()
                    && entry.relay_hints.is_empty()
                    && entry.grants.is_empty()
                    && entry.v2_secrets.is_none()
                    && entry.route_meta.is_none(),
                "{ctx}: the inserted {key} carries nothing but its keys"
            );
        }
    }
    let local_routes = |r: &Roster| r.local_routes().map(|s| (s.seq(), *s.digest()));
    assert_eq!(
        local_routes(result),
        local_routes(disk),
        "{ctx}: local routes come from disk"
    );
    assert!(
        result.pending_hosts().count() <= disk.pending_hosts().count(),
        "{ctx}: a claim is only ever dropped"
    );

    // INV-4: the notice of each revoked entry follows the reference model.
    for (key, entry) in result.entries() {
        if entry.state != PeerState::Revoked {
            continue;
        }
        assert_eq!(
            entry.refusal_notice().map(|n| {
                let json = serde_json::to_value(n).unwrap();
                (n.until_unix(), json["secret"].as_str().map(str::to_owned))
            }),
            expected_notice(disk.get(key), memory.get(key)),
            "{ctx}: notice of {key}"
        );
    }
}

fn run_seed(seed: u64) {
    let fx = fixtures();
    let dir = tempdir().unwrap();
    let store = store_in(dir.path());
    seed_disk(&store);
    let other = StateStore::open_or_create(dir.path()).unwrap();
    let access = access_with_signer(&store);
    let local = local_identity();
    let local_pub = local.signing_key().public_key().clone();
    let mut rng = SplitMix64(seed);
    let mut crl_seq = [0usize; ISSUERS];
    let mut log = Vec::new();

    let sync = |op: usize, ctx: &str| {
        let disk = other.load_roster().unwrap();
        let memory = lock(access.roster()).clone();
        match op {
            0 => {
                let loaded = access.load().unwrap();
                check(ctx, &disk, &memory, &loaded);
                assert_eq!(
                    serde_json::to_vec(&other.load_roster().unwrap()).unwrap(),
                    serde_json::to_vec(&disk).unwrap(),
                    "{ctx}: load never writes"
                );
            }
            1 => {
                access.update(|_| Ok(())).unwrap();
                check(ctx, &disk, &memory, &other.load_roster().unwrap());
                check(ctx, &disk, &memory, &lock(access.roster()));
            }
            2 => {
                access.update_if_changed(|_| Ok(((), false))).unwrap();
                check(ctx, &disk, &memory, &other.load_roster().unwrap());
            }
            3 => {
                let before = serde_json::to_vec(&disk).unwrap();
                access.reload().unwrap();
                check(ctx, &disk, &memory, &lock(access.roster()));
                assert_eq!(
                    serde_json::to_vec(&other.load_roster().unwrap()).unwrap(),
                    before,
                    "{ctx}: reload never writes"
                );
            }
            _ => {
                access.commit_held_revocations().unwrap();
                check(ctx, &disk, &memory, &other.load_roster().unwrap());
                check(ctx, &disk, &memory, &lock(access.roster()));
                let before = stamp(&other);
                assert!(
                    !access.commit_held_revocations().unwrap(),
                    "{ctx}: a second commit has nothing new"
                );
                assert_eq!(stamp(&other), before, "{ctx}: and writes nothing");
            }
        }
    };

    let ops = 1 + rng.below(16);
    for step in 0..ops {
        let ctx = format!("seed {seed} step {step} after {log:?}");
        let choice = rng.below(20);
        let (p, a, c) = (rng.below(PEERS), rng.below(ANCHORS), rng.below(CLAIMS));
        let notify = rng.below(2) == 0;
        let issuer_ix = rng.below(ISSUERS);
        log.push(choice);
        match choice {
            0 => {
                let _ = lock(access.roster()).revoke_peer(&peer_label(p));
            }
            1 => {
                let _ = lock(access.roster()).revoke_peer_at(&peer_label(p), true, now_unix());
            }
            2 => {
                let [r0, r1] = fx.rotations[p].clone();
                let _ = lock(access.roster()).apply_verified_rotation(
                    &peer_label(p),
                    &[r0, r1],
                    &fresh_static(2 * p),
                    fresh_sk(2 * p).public_key(),
                );
            }
            3 => {
                let _ = lock(access.roster()).revoke_pending_host(&device_id(&claim_static(c)));
            }
            4 => {
                let _ = lock(access.roster()).revoke_trust_anchor(&anchor_label(a));
            }
            5 | 6 | 10 => {
                crl_seq[issuer_ix] =
                    (crl_seq[issuer_ix] + 1).min(usize::try_from(CRL_SEQS).unwrap());
                let list = fx.crls[issuer_ix][crl_seq[issuer_ix] - 1].clone();
                let id = issuer_id(issuer_ix);
                let key = issuer_key(issuer_ix);
                if choice == 10 {
                    let _ = other.update_roster(|r| {
                        let _ = r.ingest_crl(list, &id, &key);
                        Ok(())
                    });
                } else if choice == 6 && issuer_ix == PEERS + ANCHORS {
                    let _ = lock(access.roster()).ingest_crl_at(list, &id, &key, true, now_unix());
                } else {
                    let _ = lock(access.roster()).ingest_crl(list, &id, &key);
                }
            }
            7 => {
                let _ = other.update_roster(|r| {
                    let _ = r.revoke_peer_at(&peer_label(p), notify, now_unix());
                    Ok(())
                });
            }
            8 => {
                let _ = other.update_roster(|r| {
                    let _ = r.revoke_trust_anchor(&anchor_label(a));
                    Ok(())
                });
            }
            9 => {
                let _ = other.update_roster(|r| {
                    let _ = r.clear_refusal_notice(&peer_label(p));
                    Ok(())
                });
            }
            11 => {
                let _ = other.update_roster(|r| {
                    let _ = r.set_routes(
                        &peer_label(p),
                        vec![OperatorEndpoint {
                            hint: format!("direct:127.0.0.1:{}", 7000 + step),
                            relay_key: None,
                        }],
                    );
                    Ok(())
                });
            }
            12 => {
                let [r0, _] = fx.rotations[p].clone();
                let _ = other.update_roster(|r| {
                    let _ = r.apply_verified_rotation(
                        &peer_label(p),
                        &[r0],
                        &fresh_static(2 * p),
                        fresh_sk(2 * p).public_key(),
                    );
                    Ok(())
                });
            }
            13 => {
                let _ = other.update_roster(|r| {
                    let _ = r.insert_pinned_host(
                        device_id(&claim_static(c)),
                        "Replaced".into(),
                        fresh_static(8 + c),
                        Some(fresh_sk(8 + c).public_key().clone()),
                        0,
                        vec![],
                    );
                    Ok(())
                });
            }
            14 => {
                // A memory-born keyless record of a peer's static key, revoked: the case where
                // a labelled entry (sorting before or after it) and `dev_...` interleave.
                let mut mem = lock(access.roster());
                let id = keyless_id(p);
                let _ = mem.insert_pinned_host(
                    id.clone(),
                    "Keyless".into(),
                    static_of(peer_seed(p)),
                    None,
                    0,
                    vec![],
                );
                let _ = mem.revoke_peer(&id);
            }
            n => sync(n - 15, &ctx),
        }
    }

    // Commit what is left, then a fresh load after a restart sees all of it.
    let disk = other.load_roster().unwrap();
    let memory = lock(access.roster()).clone();
    let ctx = format!("seed {seed} final after {log:?}");
    access.commit_held_revocations().unwrap();
    check(&ctx, &disk, &memory, &other.load_roster().unwrap());
    let restarted =
        RosterAccess::from_store(Arc::new(StateStore::open_or_create(dir.path()).unwrap()))
            .unwrap()
            .with_local_signer(local.host_id(), local_pub);
    check(&ctx, &disk, &memory, &restarted.load().unwrap());

    // INV-5: a second commit is quiet.
    let before = stamp(&other);
    assert!(
        !access.commit_held_revocations().unwrap(),
        "{ctx}: a second commit has nothing new"
    );
    assert_eq!(stamp(&other), before, "{ctx}: and leaves the stamp alone");
}

#[test]
fn persist_reload_round_trip_never_loses_revocations() {
    const SEEDS: u64 = 512;
    const THREADS: u64 = 8;
    let _ = fixtures();
    // Signature checks dominate a debug build; spread the seeds over threads.
    let failures: BTreeMap<u64, String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|worker| {
                scope.spawn(move || {
                    (worker..SEEDS)
                        .step_by(usize::try_from(THREADS).unwrap())
                        .filter_map(|seed| {
                            std::panic::catch_unwind(|| run_seed(seed)).err().map(|e| {
                                let text = e
                                    .downcast_ref::<String>()
                                    .cloned()
                                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                                    .unwrap_or_default();
                                (seed, text)
                            })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    assert!(
        failures.is_empty(),
        "seeds failed: {:?}\nfirst: {:?}",
        failures.keys().collect::<Vec<_>>(),
        failures.iter().next()
    );
}
