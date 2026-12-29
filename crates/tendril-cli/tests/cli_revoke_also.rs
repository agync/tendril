//! `tendril revoke` names what else it revoked: every other peer and trust anchor that shares a
//! key with the revoked peer.

use std::process::Command;

use serde_json::json;
use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, device_id};
use tendril_core::roster::Roster;
use tendril_runtime::StateStore;

/// Runs `tendril revoke` and returns its JSON line and its stderr.
fn revoke(state_dir: &std::path::Path, id: &str) -> (serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tendril"))
        .arg("--state-dir")
        .arg(state_dir)
        .args(["revoke", id])
        .output()
        .expect("run tendril bin");
    let stderr = String::from_utf8(out.stderr).expect("utf8");
    assert!(out.status.success(), "{stderr}");
    (serde_json::from_slice(&out.stdout).expect("json"), stderr)
}

fn pair(roster: &mut Roster, stat: u8, sign: u8, name: &str) -> String {
    let static_pub = *StaticKeypair::from_scalar([stat; 32]).public_bytes();
    let id = device_id(&static_pub);
    let signing = SigningKeypair::from_seed([sign; 32]);
    roster
        .record_pending_pair(
            static_pub,
            Some(signing.public_key().clone()),
            name.into(),
            "cli".into(),
            "sas".into(),
        )
        .expect("pending");
    roster.confirm_peer(&id, Some("sas")).expect("confirm");
    id
}

#[test]
fn revoke_names_what_else_shares_a_key() {
    let dir = TempDir::new().expect("dir");
    let store = StateStore::open_or_create(dir.path()).expect("store");
    let (laptop, tablet, alias, phone) = store
        .update_roster(|roster| {
            let laptop = pair(roster, 1, 0x41, "Laptop");
            let tablet = pair(roster, 2, 0x41, "Tab\u{1b}[31mlet");
            let phone = pair(roster, 3, 0x43, "Phone");
            roster.insert_pinned_host(
                "laptop".into(),
                "Laptop".into(),
                *StaticKeypair::from_scalar([1; 32]).public_bytes(),
                Some(SigningKeypair::from_seed([0x41; 32]).public_key().clone()),
                0,
                vec![],
            )?;
            let signer = SigningKeypair::from_seed([0x41; 32]);
            roster.add_trust_anchor("ci".into(), signer.public_key().clone())?;
            Ok((laptop, tablet, "laptop", phone))
        })
        .expect("seed");

    let (out, stderr) = revoke(dir.path(), &phone);
    assert_eq!(out["also_revoked"], json!([]));
    assert_eq!(stderr, "");

    let (out, stderr) = revoke(dir.path(), &laptop);
    assert_eq!(out["revoked"], laptop);
    assert_eq!(
        out["also_revoked"],
        json!([
            {"id": tablet, "name": "Tab\u{1b}[31mlet", "kind": "peer",
             "reason": "same_signing_key"},
            {"id": alias, "name": "Laptop", "kind": "peer", "reason": "same_static_key"},
            {"id": "ci", "name": "ci", "kind": "trust_anchor", "reason": "same_signing_key"},
        ])
    );
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            format!(
                "also revoked {tablet} (\"Tab\\u{{1b}}[31mlet\"): it has the same signing key; \
                 if it is another device, it needs new keys before it can pair again (run \
                 `tendril rotate` on it; a host that you dial needs a new identity)"
            ),
            "also revoked laptop (\"Laptop\"): it has the same static key, so it is another \
             entry of the same device"
                .to_string(),
            "also revoked trust anchor ci: it has the same signing key; to trust a signer again, \
             add a new key under another id"
                .to_string(),
        ]
    );

    let (out, stderr) = revoke(dir.path(), &laptop);
    assert_eq!(out["also_revoked"], json!([]));
    assert_eq!(stderr, "");
}
