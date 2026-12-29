//! `tendril group` says how many places for removed devices a group has left once few remain.

use std::path::Path;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{b64url_encode, random_bytes};
use tendril_core::group::{GroupMember, MAX_REVOKED_MEMBERS, V2GroupSecrets, sign_group_manifest};
use tendril_core::group_v2::{MAX_GROUP_V2_REVOKED, assemble_quorum_manifest, sign_manifest_share};
use tendril_core::identity::EndpointIdentity;
use tendril_runtime::{StateStore, default_group_caps};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix clock")
        .as_secs()
}

fn run(state_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tendril"))
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .output()
        .expect("run tendril bin")
}

/// Runs a command that must succeed and returns its JSON output and its stderr.
fn run_ok(state_dir: &Path, args: &[&str]) -> (serde_json::Value, String) {
    let out = run(state_dir, args);
    let stderr = String::from_utf8(out.stderr).expect("utf-8 stderr");
    assert!(out.status.success(), "{args:?} failed: {stderr}");
    let json = serde_json::from_slice(&out.stdout).expect("json stdout");
    (json, stderr)
}

fn open(dir: &Path) -> (StateStore, EndpointIdentity) {
    let store = StateStore::open_or_create(dir).expect("open store");
    let identity = store.load_or_generate_identity(None).expect("identity");
    (store, identity)
}

/// Pads a revoked list with made-up device ids up to `len`, sorted.
fn pad(revoked: &mut Vec<String>, len: usize) {
    let mut n = 0u64;
    while revoked.len() < len {
        let id = format!("dev_{n:016x}");
        if !revoked.contains(&id) {
            revoked.push(id);
        }
        n += 1;
    }
    revoked.sort();
}

/// Stores a root-signed update of a v1 group with `revoked` places taken. With `member`, a new
/// member is listed too and its device id returned.
fn fill_v1(dir: &Path, group_id: &str, revoked: usize, member: bool) -> Option<String> {
    let (store, identity) = open(dir);
    let added = member.then(|| {
        let other = EndpointIdentity::generate().expect("member identity");
        GroupMember::new(
            other.static_key().public_bytes(),
            "member",
            other.signing_key().public_key(),
            Vec::new(),
            default_group_caps(group_id),
        )
    });
    let device_id = added.as_ref().map(|m| m.device_id.clone());
    store
        .update_group_book(|book| {
            let mut next = book.manifest(group_id).expect("manifest").unsigned();
            next.seq += 1;
            pad(&mut next.revoked_members, revoked);
            next.members.extend(added);
            let signed = sign_group_manifest(next, identity.signing_key())?;
            book.ingest_group_manifest(&signed, now_unix(), None)?;
            // A revocation needs a new key at the same seq.
            let key = random_bytes::<32>()?;
            book.install_secrets(group_id, V2GroupSecrets::new(key, signed.seq))?;
            Ok(())
        })
        .expect("store v1 manifest");
    device_id
}

fn assert_line(stderr: &str, left: usize, of: usize) {
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 1, "{stderr:?}");
    let line = lines[0];
    let count = format!("{left} of {of} places for removed devices left");
    assert!(line.contains(&count), "{line}");
    assert!(line.contains("keeps its place for good"), "{line}");
    assert!(line.contains("same identity"), "{line}");
}

fn new_v1_group(dir: &Path) -> String {
    let (created, _) = run_ok(dir, &["group", "create", "--name", "team"]);
    created["group_id"].as_str().expect("group id").to_owned()
}

#[test]
fn group_show_counts_the_places_left_v1() {
    let dir = TempDir::new().expect("state dir");
    let dir = dir.path();
    let gid = new_v1_group(dir);
    let show = ["group", "show", gid.as_str()];

    let (shown, stderr) = run_ok(dir, &show);
    assert_eq!(shown["revoked_places_left"], MAX_REVOKED_MEMBERS);
    assert_eq!(stderr, "");

    for left in [33, 32, 1, 0] {
        fill_v1(dir, &gid, MAX_REVOKED_MEMBERS - left, false);
        let (shown, stderr) = run_ok(dir, &show);
        assert_eq!(shown["revoked_places_left"], left);
        if left > 32 {
            assert_eq!(stderr, "");
        } else {
            assert_line(&stderr, left, MAX_REVOKED_MEMBERS);
            assert!(stderr.contains("group v2 init-single"), "{stderr}");
        }
    }
}

#[test]
fn group_remove_counts_the_places_left_and_names_the_way_out_at_the_limit() {
    let dir = TempDir::new().expect("state dir");
    let dir = dir.path();
    let gid = new_v1_group(dir);

    for left in [33, 32, 1, 0] {
        let peer = fill_v1(dir, &gid, MAX_REVOKED_MEMBERS - left - 1, true).expect("member");
        let (removed, stderr) = run_ok(dir, &["group", "remove", &gid, "--peer", &peer]);
        assert_eq!(removed["revoked_places_left"], left);
        if left > 32 {
            assert_eq!(stderr, "");
        } else {
            assert_line(&stderr, left, MAX_REVOKED_MEMBERS);
        }
    }

    let peer = fill_v1(dir, &gid, MAX_REVOKED_MEMBERS, true).expect("member");
    let out = run(dir, &["group", "remove", &gid, "--peer", &peer]);
    assert!(!out.status.success());
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(why.contains("too many revoked members"), "{why}");
    assert!(why.contains("new v2 group"), "{why}");
}

/// Signs an update of a one-root v2 group with `revoked` places taken and writes it to `path`.
fn sign_v2(dir: &Path, group_id: &str, revoked: usize, path: &Path) {
    let (store, identity) = open(dir);
    let book = store.load_group_book().expect("group book");
    let mut next = book.manifest_v2(group_id).expect("manifest").unsigned();
    next.seq += 1;
    next.rv_seq += 1;
    next.rendezvous_key_hash = Some(b64url_encode(&random_bytes::<32>().expect("hash")));
    next.edge_bootstrap_hash = Some(b64url_encode(&random_bytes::<32>().expect("hash")));
    pad(&mut next.revoked_members, revoked);
    let share = sign_manifest_share(&next, &identity.device_id(), identity.signing_key())
        .expect("sign share");
    let signed = assemble_quorum_manifest(next, vec![share]).expect("assemble");
    std::fs::write(path, signed.to_wire_bytes().expect("wire")).expect("write manifest");
}

#[test]
fn group_v2_show_and_ingest_count_the_places_left() {
    let dir = TempDir::new().expect("state dir");
    let dir = dir.path();
    let (created, _) = run_ok(
        dir,
        &["group", "v2", "init-single", "--name", "team", "--wire-v2"],
    );
    let gid = created["group_id"].as_str().expect("group id");
    // The renewed manifest is the shape every later update takes.
    run_ok(dir, &["group", "v2", "renew", gid]);
    let file = dir.join("next.json");
    let batch = dir.join("batch.json");
    let file_arg = file.to_str().expect("path");
    let batch_arg = batch.to_str().expect("path");

    for left in [65, 64, 1, 0] {
        sign_v2(dir, gid, MAX_GROUP_V2_REVOKED - left, &file);
        let ingested = run_ok(dir, &["group", "v2", "ingest-manifest", "--file", file_arg]);
        run_ok(
            dir,
            &[
                "group",
                "v2",
                "export-epoch-batch",
                gid,
                "--from-epoch",
                "1",
                "--out",
                batch_arg,
            ],
        );
        let again = run_ok(
            dir,
            &["group", "v2", "ingest-epoch-batch", "--file", batch_arg],
        );
        let shown = run_ok(dir, &["group", "v2", "show", gid]);
        let shown_v1_name = run_ok(dir, &["group", "show", gid]);
        for (json, stderr) in [ingested, again, shown, shown_v1_name] {
            assert_eq!(json["revoked_places_left"], left, "{json}");
            if left > 64 {
                assert_eq!(stderr, "");
            } else {
                assert_line(&stderr, left, MAX_GROUP_V2_REVOKED);
                assert!(!stderr.contains("group remove"), "{stderr}");
            }
        }
    }

    sign_v2(dir, gid, MAX_GROUP_V2_REVOKED, &file);
    let mut over: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("json");
    let list = over["revoked_members"].as_array_mut().expect("list");
    list.push(serde_json::json!("dev_ffffffffffffffff"));
    std::fs::write(&file, serde_json::to_vec(&over).expect("json")).expect("write");
    let out = run(dir, &["group", "v2", "ingest-manifest", "--file", file_arg]);
    assert!(!out.status.success());
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(why.contains("too many revoked members"), "{why}");
    assert!(why.contains("new group"), "{why}");
}
