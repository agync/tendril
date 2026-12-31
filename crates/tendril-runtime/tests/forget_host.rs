//! Runtime tests for initiator-side `forget_host` (`spec/pairing-v1.md` Section 5.3).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::tempdir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, device_id};
use tendril_core::error::CoreError;
use tendril_core::identity::{EndpointIdentity, sign_rotation};
use tendril_core::roster::Roster;
use tendril_core::session::SessionPeer;
use tendril_runtime::{RosterAccess, RuntimeError, StateStore};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn make_fork() -> (
    [u8; 32],
    tendril_core::crypto::HybridSigningPublicKey,
    tendril_core::identity::RotationRecord,
    tendril_core::identity::RotationRecord,
    [u8; 32],
    tendril_core::crypto::HybridSigningPublicKey,
) {
    let now = now_unix();
    let init_s = *StaticKeypair::from_scalar([0x41; 32]).public_bytes();
    let init_k = SigningKeypair::from_seed([0x42; 32]);
    let s1 = *StaticKeypair::from_scalar([0x43; 32]).public_bytes();
    let k1 = SigningKeypair::from_seed([0x44; 32]);
    let s2 = *StaticKeypair::from_scalar([0x45; 32]).public_bytes();
    let k2 = SigningKeypair::from_seed([0x46; 32]);
    let r1 = sign_rotation(1, &init_k, &k1, &s1, now).expect("r1");
    let r2 = sign_rotation(1, &init_k, &k2, &s2, now + 1).expect("r2");
    (
        init_s,
        init_k.public_key().clone(),
        r1,
        r2,
        s1,
        k1.public_key().clone(),
    )
}

#[test]
fn fgt07_store_backed_forget_host_prevents_resurrection_and_keeps_other_revocations() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(StateStore::open_or_create(dir.path()).expect("store"));
    let (init_s, init_k, r1, r2, next_s1, next_k1) = make_fork();
    let peer_b = EndpointIdentity::generate().expect("peer b");
    let peer_b_id = peer_b.device_id();

    store
        .update_roster(|rst| {
            rst.insert_pinned_host(
                "host-a".into(),
                "Host A".into(),
                init_s,
                Some(init_k.clone()),
                0,
                Vec::new(),
            )?;
            rst.record_pending_pair(
                *peer_b.static_key().public_bytes(),
                Some(peer_b.signing_key().public_key().clone()),
                "Peer B".into(),
                "cli".into(),
                "1234".into(),
            )?;
            rst.confirm_peer(&peer_b_id, Some("1234"))?;
            Ok(())
        })
        .expect("seed");

    // Persist a fork revocation via update_roster_persisting_revocations (rollback path).
    let err = store
        .update_roster_persisting_revocations(|rst| {
            rst.apply_verified_rotation("host-a", &[r1, r2], &next_s1, &next_k1)
                .map_err(RuntimeError::from)?;
            Ok(())
        })
        .expect_err("fork must fail");
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::RotationForkDetected { seq: 1 })
    ));

    let access = RosterAccess::from_store(Arc::clone(&store)).expect("access");
    // Open session check sees revoked while present.
    assert!(matches!(
        SessionPeer::Host("host-a").check_active(&access.roster().lock().unwrap()),
        Err(CoreError::PeerRevoked(_))
    ));

    // Unforced forget fails with RotationForkDetected and leaves host-a intact.
    let err = access
        .forget_host("host-a", false)
        .expect_err("unforced forget must fail");
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::RotationForkDetected { seq: 1 })
    ));
    assert!(access.load().expect("load").get("host-a").is_some());

    // Simulate a concurrent in-memory revocation of peer B before forgetting host-a.
    let mem_copy = Arc::clone(access.roster());
    mem_copy
        .lock()
        .unwrap()
        .revoke_peer(&peer_b_id)
        .expect("revoke peer B in memory");

    // Forced forget removes host-a without resurrecting it from mem_copy, while keeping peer B revoked.
    access
        .forget_host("host-a", true)
        .expect("forced forget host-a");
    assert!(access.load().expect("load").get("host-a").is_none());
    assert!(
        access.commit_held_revocations().is_ok(),
        "commit_held_revocations"
    );
    let reloaded = store.load_roster().expect("reloaded");
    assert!(
        reloaded.get("host-a").is_none(),
        "host-a must not resurrect"
    );
    assert!(
        reloaded.revokes_peer(&peer_b_id),
        "concurrent revocation of peer B must survive"
    );
    assert!(matches!(
        SessionPeer::Host("host-a").check_active(&reloaded),
        Err(CoreError::PeerNotFound(_))
    ));

    // Re-running a subsequent update never resurrects host-a either.
    access.update(|_| Ok(())).expect("noop update");
    assert!(store.load_roster().expect("disk").get("host-a").is_none());

    // Secondary handle reload_forgetting prevents resurrection from a stale in-memory copy.
    let mut stale_mem = Roster::new();
    let (s2, k2) = (init_s, init_k);
    stale_mem
        .insert_pinned_host("host-a".into(), "Host A".into(), s2, Some(k2), 0, vec![])
        .unwrap();
    stale_mem.revoke_peer("host-a").unwrap();
    let secondary = RosterAccess::new(Some(Arc::clone(&store)), Arc::new(Mutex::new(stale_mem)));
    secondary
        .reload_forgetting("host-a")
        .expect("reload_forgetting");
    assert!(secondary.roster().lock().unwrap().get("host-a").is_none());
    assert!(
        secondary
            .roster()
            .lock()
            .unwrap()
            .revokes_peer(&device_id(peer_b.static_key().public_bytes()))
    );
}

#[test]
fn fgt07_forget_host_with_secondary_is_atomic_and_preserves_revocations() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(StateStore::open_or_create(dir.path()).expect("store"));
    let (init_s, init_k, _, _, _, _) = make_fork();
    let peer_c = EndpointIdentity::generate().expect("peer c");
    let peer_c_id = peer_c.device_id();
    let peer_d = EndpointIdentity::generate().expect("peer d");
    let peer_d_id = peer_d.device_id();

    store
        .update_roster(|rst| {
            rst.insert_pinned_host(
                "host-a".into(),
                "Host A".into(),
                init_s,
                Some(init_k.clone()),
                0,
                Vec::new(),
            )?;
            for (peer, name) in [(&peer_c, "Peer C"), (&peer_d, "Peer D")] {
                let pid = peer.device_id();
                rst.record_pending_pair(
                    *peer.static_key().public_bytes(),
                    Some(peer.signing_key().public_key().clone()),
                    name.into(),
                    "cli".into(),
                    "1234".into(),
                )?;
                rst.confirm_peer(&pid, Some("1234"))?;
            }
            Ok(())
        })
        .expect("seed");

    let primary = RosterAccess::from_store(Arc::clone(&store)).expect("primary");
    let secondary = RosterAccess::from_store(Arc::clone(&store)).expect("secondary");

    // Primary holds a revocation of peer C; secondary holds a stale revocation of host-a AND
    // a concurrent revocation of peer D.
    primary
        .roster()
        .lock()
        .unwrap()
        .revoke_peer(&peer_c_id)
        .expect("revoke peer C on primary");
    {
        let mut sec = secondary.roster().lock().unwrap();
        sec.revoke_peer("host-a")
            .expect("revoke host-a on secondary");
        sec.revoke_peer(&peer_d_id)
            .expect("revoke peer D on secondary");
    }

    primary
        .forget_host_with_secondary("host-a", false, Some(&secondary))
        .expect("atomic forget_host_with_secondary");

    let disk = store.load_roster().expect("disk");
    assert!(disk.get("host-a").is_none(), "host-a removed on disk");
    assert!(disk.revokes_peer(&peer_c_id), "peer C revocation persisted");
    assert!(disk.revokes_peer(&peer_d_id), "peer D revocation persisted");

    for (label, handle) in [("primary", &primary), ("secondary", &secondary)] {
        let mem = handle.roster().lock().unwrap();
        assert!(mem.get("host-a").is_none(), "host-a removed on {label}");
        assert!(mem.revokes_peer(&peer_c_id), "peer C revoked on {label}");
        assert!(mem.revokes_peer(&peer_d_id), "peer D revoked on {label}");
    }

    // Subsequent update on secondary must not resurrect host-a.
    secondary.update(|_| Ok(())).expect("secondary update");
    assert!(
        store
            .load_roster()
            .expect("disk after")
            .get("host-a")
            .is_none()
    );
}
