//! Read-only `tendril peers` CLI command: states, direction, sanitization, and no secret leaks.

use std::process::Command;

use tempfile::TempDir;
use tendril_core::crypto::{
    SigningKeypair, StaticKeypair, b64url_encode, device_id, fingerprint_device,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{OperatorEndpoint, Roster, V2PeerSecrets};
use tendril_runtime::StateStore;

fn run_tendril(state_dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tendril"))
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .output()
        .expect("run tendril bin")
}

fn json_out(out: &std::process::Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout json")
}

fn pair_device(
    roster: &mut Roster,
    stat: u8,
    sign: u8,
    name: &str,
    kind: &str,
    confirm: bool,
) -> String {
    let static_pub = *StaticKeypair::from_scalar([stat; 32]).public_bytes();
    let id = device_id(&static_pub);
    let signing = SigningKeypair::from_seed([sign; 32]);
    roster
        .record_pending_pair(
            static_pub,
            Some(signing.public_key().clone()),
            name.to_owned(),
            kind.to_owned(),
            "654321".to_owned(),
        )
        .expect("record pending");
    if confirm {
        roster.confirm_peer(&id, Some("654321")).expect("confirm");
    }
    id
}

#[test]
fn peers_is_read_only_on_missing_and_existing_state_dirs() {
    let parent = TempDir::new().expect("parent");
    let missing = parent.path().join("does-not-exist");

    let text_out = run_tendril(&missing, &["peers"]);
    assert!(text_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&text_out.stdout).trim(),
        "No peers."
    );
    assert!(
        !missing.exists(),
        "peers must not create a missing state directory"
    );

    let json = json_out(&run_tendril(&missing, &["peers", "--json"]));
    assert_eq!(json, serde_json::json!({ "peers": [] }));
    assert!(!missing.exists());

    // Existing empty directory: must create zero files (including no `.roster.lock`).
    let empty = TempDir::new().expect("empty dir");
    let empty_text = run_tendril(empty.path(), &["peers"]);
    assert!(
        empty_text.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_text.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&empty_text.stdout).trim(),
        "No peers."
    );
    assert_eq!(
        json_out(&run_tendril(empty.path(), &["peers", "--json"])),
        serde_json::json!({ "peers": [] })
    );
    assert_eq!(
        std::fs::read_dir(empty.path()).expect("read_dir").count(),
        0,
        "peers must not create any files in an empty state directory"
    );

    let dir = TempDir::new().expect("dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());
    let roster_path = dir.path().join("roster.json");
    let before_bytes = std::fs::read(&roster_path).expect("read roster");
    let before_mtime = std::fs::metadata(&roster_path)
        .expect("meta")
        .modified()
        .expect("mtime");

    let out = run_tendril(dir.path(), &["peers", "--all", "--json"]);
    assert_eq!(json_out(&out), serde_json::json!({ "peers": [] }));
    assert_eq!(std::fs::read(&roster_path).expect("read"), before_bytes);
    assert_eq!(
        std::fs::metadata(&roster_path)
            .expect("meta")
            .modified()
            .expect("mtime"),
        before_mtime
    );
}

#[cfg(unix)]
#[test]
fn peers_reads_a_read_only_state_dir_without_mutating_it() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct RestoreMode(PathBuf, u32);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    let dir = TempDir::new().expect("ro dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());
    let store = StateStore::open_or_create(dir.path()).expect("store");
    let peer_id = store
        .update_roster(|roster| Ok(pair_device(roster, 0x31, 0x32, "ReadOnlyPeer", "cli", true)))
        .expect("seed");
    // Drop `.roster.lock` so we also verify `peers` does not recreate it in a read-only dir.
    let lock_path = dir.path().join(".roster.lock");
    if lock_path.exists() {
        std::fs::remove_file(&lock_path).expect("remove lock");
    }
    let roster_path = dir.path().join("roster.json");
    let mut before_entries: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    before_entries.sort();

    let _restore_dir = RestoreMode(dir.path().to_path_buf(), 0o700);
    let _restore_roster = RestoreMode(roster_path.clone(), 0o600);
    std::fs::set_permissions(&roster_path, std::fs::Permissions::from_mode(0o400))
        .expect("chmod roster 0400");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500))
        .expect("chmod dir 0500");

    let human = run_tendril(dir.path(), &["peers"]);
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8(human.stdout).expect("utf8");
    assert!(stdout.contains(&peer_id), "{stdout}");
    assert!(stdout.contains("ReadOnlyPeer"), "{stdout}");

    let json = json_out(&run_tendril(dir.path(), &["peers", "--json"]));
    let rows = json["peers"].as_array().expect("peers array");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["peer_id"], peer_id);

    assert_eq!(
        std::fs::metadata(dir.path())
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777,
        0o500
    );
    assert_eq!(
        std::fs::metadata(&roster_path)
            .expect("roster meta")
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    let mut after_entries: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    after_entries.sort();
    assert_eq!(after_entries, before_entries);
}

#[test]
fn peers_lists_states_directions_sanitized_names_and_no_secrets() {
    let dir = TempDir::new().expect("dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());
    let store = StateStore::open_or_create(dir.path()).expect("store");
    let issuer = EndpointIdentity::generate().expect("issuer");

    let host_static = *StaticKeypair::from_scalar([0x11; 32]).public_bytes();
    let host_signing = SigningKeypair::from_seed([0x21; 32]);
    let host_dev_id = device_id(&host_static);
    let host_fp = fingerprint_device(&host_static);

    let (active_id, pending_id, revoked_id, grant_nonce) = store
        .update_roster(|roster| {
            // Two-way pair: both a host entry under custom host_id and a device entry.
            roster.insert_pinned_host(
                "studio".into(),
                "Stu\u{1b}[31m\u{9b}2Jdio\nfake".into(),
                host_static,
                Some(host_signing.public_key().clone()),
                0,
                vec!["direct:127.0.0.1:7123".into()],
            )?;
            roster.set_routes(
                "studio",
                vec![OperatorEndpoint {
                    hint: "direct:127.0.0.1:7123".into(),
                    relay_key: None,
                }],
            )?;
            let active_id = pair_device(roster, 0x11, 0x21, "Studio Client", "cli\x07", true);
            roster.upgrade_peer_to_v2(&active_id, V2PeerSecrets::new([0xCC; 32], [0xDD; 32]))?;
            let grant = roster.mint_grant(
                &issuer,
                &active_id,
                vec!["fs.read:/secret-dir/*".into()],
                1,
                9999,
                [9; 16],
            )?;
            let pending_id = pair_device(roster, 0x12, 0x22, "Pending Phone", "ios", false);
            let revoked_id = pair_device(roster, 0x13, 0x23, "Old Laptop", "cli", true);
            roster.revoke_peer(&revoked_id)?;
            Ok((active_id, pending_id, revoked_id, grant.nonce))
        })
        .expect("seed roster");

    // Default output omits revoked peers and sanitizes control characters.
    let human = run_tendril(dir.path(), &["peers"]);
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).expect("utf8");
    assert!(
        !human_stdout.chars().any(|c| c.is_control() && c != '\n'),
        "control char leaked into human output: {human_stdout:?}"
    );
    assert!(human_stdout.contains("PEER_ID"), "{human_stdout}");
    assert!(human_stdout.contains("studio"), "{human_stdout}");
    assert!(human_stdout.contains("host"), "{human_stdout}");
    assert!(human_stdout.contains("device"), "{human_stdout}");
    assert!(human_stdout.contains(&host_dev_id), "{human_stdout}");
    assert!(human_stdout.contains(&host_fp), "{human_stdout}");
    assert!(human_stdout.contains("Stu[31m2Jdiofake"), "{human_stdout}");
    assert!(human_stdout.contains(&pending_id), "{human_stdout}");
    assert!(!human_stdout.contains(&revoked_id), "{human_stdout}");

    // `--json` omits revoked peers by default and matches `Roster::peers_json` shape.
    let default_json = json_out(&run_tendril(dir.path(), &["peers", "--json"]));
    let rows = default_json["peers"].as_array().expect("peers array");
    assert_eq!(rows.len(), 3, "{default_json}");
    assert!(!rows.iter().any(|r| r["peer_id"] == revoked_id));
    let studio = rows
        .iter()
        .find(|r| r["peer_id"] == "studio")
        .expect("studio");
    assert_eq!(studio["direction"], "host");
    assert_eq!(studio["device_id"], host_dev_id);
    assert_eq!(studio["state"], "active");
    assert_eq!(studio["name"], "Stu[31m2Jdiofake");
    let dev_row = rows
        .iter()
        .find(|r| r["peer_id"] == active_id)
        .expect("device");
    assert_eq!(dev_row["direction"], "device");
    assert_eq!(dev_row["kind"], "cli");
    assert_eq!(dev_row["state"], "active");
    let pend_row = rows
        .iter()
        .find(|r| r["peer_id"] == pending_id)
        .expect("pending");
    assert_eq!(pend_row["state"], "pending");

    // `--revoked` and `--all` include revoked peers.
    for flag in ["--revoked", "--all"] {
        let out = run_tendril(dir.path(), &["peers", flag, "--json"]);
        let raw_stdout = String::from_utf8(out.stdout.clone()).expect("utf8");
        assert!(
            !raw_stdout.chars().any(|c| c.is_control() && c != '\n'),
            "control char leaked into json output: {raw_stdout:?}"
        );
        let all_json = json_out(&out);
        let all_rows = all_json["peers"].as_array().expect("peers array");
        assert_eq!(all_rows.len(), 4, "{flag}: {all_json}");
        let rev = all_rows
            .iter()
            .find(|r| r["peer_id"] == revoked_id)
            .expect("revoked row");
        assert_eq!(rev["state"], "revoked");
        assert_eq!(rev["direction"], "device");

        // No secrets, grants, SAS, routes, or raw key material appear in stdout.
        for secret in [
            "654321",
            "127.0.0.1:7123",
            "fs.read:/secret-dir/*",
            grant_nonce.as_str(),
            &b64url_encode(&[0xCC; 32]),
            &b64url_encode(&[0xDD; 32]),
            &b64url_encode(&host_static),
            &host_signing.public_key().to_b64url(),
        ] {
            assert!(
                !raw_stdout.contains(secret) && !human_stdout.contains(secret),
                "leaked {secret}"
            );
        }
    }
}

#[test]
fn peers_fails_on_corrupt_roster_like_pending_list() {
    let dir = TempDir::new().expect("dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("roster.json"), "not json").expect("corrupt roster");

    let pending = run_tendril(dir.path(), &["pending", "list"]);
    let peers = run_tendril(dir.path(), &["peers"]);
    let peers_json = run_tendril(dir.path(), &["peers", "--json"]);
    assert!(!pending.status.success());
    assert_eq!(peers.status.code(), pending.status.code());
    assert_eq!(peers_json.status.code(), pending.status.code());
}

#[test]
fn peers_flags_shared_signing_key_as_hint_not_proof() {
    let dir = TempDir::new().expect("dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());
    let store = StateStore::open_or_create(dir.path()).expect("store");

    let (laptop_id, tablet_id, phone_id) = store
        .update_roster(|roster| {
            // Two-way pair (same static_pub + same signing_pub) under "laptop" and its device_id.
            let laptop_static = *StaticKeypair::from_scalar([0x41; 32]).public_bytes();
            let shared_sig = SigningKeypair::from_seed([0x51; 32]).public_key().clone();
            roster.insert_pinned_host(
                "laptop".into(),
                "Laptop".into(),
                laptop_static,
                Some(shared_sig),
                0,
                vec![],
            )?;
            let laptop_id = pair_device(roster, 0x41, 0x51, "Laptop", "cli", true);
            // Distinct static_pub sharing the same signing key: split-roster hint.
            let tablet_id = pair_device(roster, 0x42, 0x51, "Tablet", "cli", true);
            // Distinct static_pub and distinct signing key: no hint.
            let phone_id = pair_device(roster, 0x43, 0x53, "Phone", "ios", true);
            Ok((laptop_id, tablet_id, phone_id))
        })
        .expect("seed split roster");

    let json = json_out(&run_tendril(dir.path(), &["peers", "--json"]));
    let rows = json["peers"].as_array().expect("peers array");
    let row_for = |id: &str| rows.iter().find(|r| r["peer_id"] == id).expect(id);

    assert_eq!(row_for("laptop")["unlinked_key_hint"], true);
    assert_eq!(
        row_for("laptop")["shared_signing_key_peers"],
        serde_json::json!([tablet_id])
    );
    assert_eq!(row_for(&laptop_id)["unlinked_key_hint"], true);
    assert_eq!(
        row_for(&laptop_id)["shared_signing_key_peers"],
        serde_json::json!([tablet_id])
    );
    let mut expected_for_tablet = vec![laptop_id.clone(), "laptop".to_owned()];
    expected_for_tablet.sort();
    assert_eq!(row_for(&tablet_id)["unlinked_key_hint"], true);
    assert_eq!(
        row_for(&tablet_id)["shared_signing_key_peers"],
        serde_json::json!(expected_for_tablet)
    );
    assert_eq!(row_for(&phone_id)["unlinked_key_hint"], false);
    assert_eq!(
        row_for(&phone_id)["shared_signing_key_peers"],
        serde_json::json!([])
    );

    let human = run_tendril(dir.path(), &["peers"]);
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).expect("utf8");
    assert!(
        stdout.contains("hint: shares a signing key with"),
        "{stdout}"
    );
    assert!(
        stdout.contains("hint only, not proof they are one device"),
        "{stdout}"
    );
    assert!(stdout.contains(&tablet_id), "{stdout}");
    assert!(stdout.contains(&expected_for_tablet.join(", ")), "{stdout}");
}
