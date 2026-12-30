//! `tendril revoke` and groups: a revoked device that a group manifest still lists gets nothing
//! from this host and reaches nothing on it, and a host can leave a group from a revoked peer.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{b64url_encode, random_bytes};
use tendril_core::group::V2GroupSecrets;
use tendril_core::group_v2::{
    GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRootV2, QuorumRevocationListUnsigned,
    SIG_SCHEME_HYBRID_V1, assemble_quorum_manifest, derive_edge_bootstrap, derive_genesis_hash,
    edge_bootstrap_hash_b64url, group_id_from_genesis_hash, rendezvous_key_hash_b64url,
    sign_manifest_share,
};
use tendril_core::identity::EndpointIdentity;
use tendril_runtime::{
    DirectDialer, GroupPool, GroupPoolConfig, GroupPoolV2, StateStore, default_group_caps,
    group_ingest_manifest, group_v2_install_secrets,
};

const EVENT_TIMEOUT: Duration = Duration::from_secs(20);

fn tendril_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tendril")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix clock")
        .as_secs()
}

fn rfc3339(secs: u64) -> String {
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

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    listener.local_addr().expect("probe addr").to_string()
}

fn run(state_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(tendril_bin())
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .output()
        .expect("run tendril bin")
}

fn run_ok(state_dir: &Path, args: &[&str]) -> serde_json::Value {
    let out = run(state_dir, args);
    assert!(
        out.status.success(),
        "{args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{args:?} stdout not json ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) {
    let bytes = serde_json::to_vec(value).expect("serialize json");
    std::fs::write(path, bytes).expect("write json");
}

fn load_id(dir: &Path) -> EndpointIdentity {
    StateStore::open_or_create(dir)
        .expect("open store")
        .load_or_generate_identity(None)
        .expect("load identity")
}

fn member_of(
    id: &EndpointIdentity,
    name: &str,
    mode: GroupMemberMode,
    gid: &str,
    endpoints: Vec<String>,
) -> GroupMemberV2 {
    GroupMemberV2::new(
        id.static_key().public_bytes(),
        name,
        mode,
        id.signing_key().public_key(),
        endpoints,
        default_group_caps(gid),
    )
}

struct Serve {
    child: Child,
    events: Receiver<serde_json::Value>,
    listening: serde_json::Value,
    /// Nobody reads the output of the process while this is locked.
    reading: Arc<Mutex<()>>,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Serve {
    fn start(state_dir: &Path, listen: &str, extra: &[&str]) -> Self {
        let mut child = Command::new(tendril_bin())
            .arg("--state-dir")
            .arg(state_dir)
            .args(["serve", "--listen", listen])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve");
        let stdout = child.stdout.take().expect("serve stdout");
        let (tx, events) = channel();
        let reading = Arc::new(Mutex::new(()));
        let gate = Arc::clone(&reading);
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                drop(gate.lock().expect("reading"));
                if let Ok(value) = serde_json::from_str(&line)
                    && tx.send(value).is_err()
                {
                    break;
                }
            }
        });
        let mut serve = Self {
            child,
            events,
            listening: serde_json::Value::Null,
            reading,
        };
        serve.listening = serve.wait_event("listening");
        assert_eq!(serve.listening["direct_endpoint"], listen);
        serve
    }

    fn wait_event(&self, name: &str) -> serde_json::Value {
        self.wait_matching(name, |_| true)
    }

    fn wait_matching(
        &self,
        name: &str,
        pred: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = Instant::now() + EVENT_TIMEOUT;
        let mut seen = Vec::new();
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_default();
            let ev = self.events.recv_timeout(left).unwrap_or_else(|_| {
                panic!("timed out waiting for event {name}; seen events: {seen:?}")
            });
            if ev["event"] == name && pred(&ev) {
                return ev;
            }
            seen.push(ev);
        }
    }

    /// Runs `send` until `text` arrives in an `event`. A one-shot send can be lost although it
    /// reports delivery, so it runs again after 5 s without arrival, 3 times in all.
    fn send_until_arrived(&self, event: &str, text: &str, send: impl Fn()) {
        let mut seen = Vec::new();
        for wait in [5, 5, 10].map(Duration::from_secs) {
            send();
            let deadline = Instant::now() + wait;
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                match self.events.recv_timeout(left) {
                    Ok(ev) if ev["event"] == event && ev["utf8"] == text => return,
                    Ok(ev) => seen.push(ev),
                    Err(_) => break,
                }
            }
        }
        panic!("timed out waiting for event {event}; seen events: {seen:?}");
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn enroll_with_root(root_dir: &Path, root: &serde_json::Value, serve: &Serve, peer_dir: &Path) {
    let root_id = root["device_id"].as_str().expect("root id");
    let peer_id = run_ok(peer_dir, &["init"])["device_id"]
        .as_str()
        .expect("peer id")
        .to_owned();
    let token = root_dir.join(format!("enroll-{peer_id}.json"));
    run_ok(
        root_dir,
        &[
            "enroll-token",
            "--target-host",
            root_id,
            "--subject",
            &peer_id,
            "--out",
            token.to_str().expect("token path"),
        ],
    );
    let enrolled = run(
        peer_dir,
        &[
            "enroll",
            "--endpoint",
            serve.listening["direct_endpoint"].as_str().expect("ep"),
            "--host-id",
            root_id,
            "--host-static-pub",
            root["static_pub"].as_str().expect("static"),
            "--host-signing-pub",
            root["signing_pub"].as_str().expect("signing"),
            "--token-file",
            token.to_str().expect("token path"),
        ],
    );
    assert!(
        enrolled.status.success(),
        "enroll failed: {}",
        String::from_utf8_lossy(&enrolled.stderr)
    );
    serve.wait_event("enrolled");
}

impl Serve {
    /// Fails if group data reaches this endpoint within `wait`.
    fn assert_no_group_data(&self, wait: Duration) {
        let deadline = Instant::now() + wait;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.events.recv_timeout(left) {
                Ok(e) => assert!(
                    e["event"] != "group_data" && e["event"] != "group_v2_data",
                    "unexpected group data: {e}"
                ),
                Err(_) => return,
            }
        }
    }
}

fn reached(report: &serde_json::Value, device: &str) -> bool {
    ["delivered", "offline", "failed"]
        .iter()
        .any(|key| report[key].to_string().contains(device))
}

struct Member<'a> {
    id: &'a EndpointIdentity,
    addr: &'a str,
    mode: GroupMemberMode,
    votes: u16,
}

/// A v2 group signed by `signer` alone, with its genesis hash and rendezvous key.
fn build_v2(
    members: &[Member<'_>],
    threshold: u16,
    wire: u8,
    signer: &EndpointIdentity,
) -> (GroupManifestV2, String, [u8; 32]) {
    let mut roots: Vec<&Member<'_>> = members.iter().filter(|m| m.votes > 0).collect();
    roots.sort_by_key(|m| m.id.device_id());
    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&random_bytes::<16>().expect("salt")),
        threshold,
        initial_roots: roots
            .iter()
            .map(|m| GenesisRoot {
                device_id: m.id.device_id(),
                signing_pub_hash: b64url_encode(&m.id.signing_key().signing_pub_hash()),
                votes: m.votes,
            })
            .collect(),
        recovery_commitment: None,
    };
    let genesis = derive_genesis_hash(&anchor).expect("genesis hash");
    let gid = group_id_from_genesis_hash(&genesis);
    let key = random_bytes::<32>().expect("key");
    let edge = *derive_edge_bootstrap(&key, &genesis, &gid).expect("edge");
    let mut listed: Vec<GroupMemberV2> = members
        .iter()
        .map(|m| {
            member_of(
                m.id,
                "node",
                m.mode,
                &gid,
                vec![format!("direct:{}", m.addr)],
            )
        })
        .collect();
    listed.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let now = now_unix();
    let body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&genesis),
        name: "home".into(),
        seq: 1,
        root_epoch: 1,
        rv_seq: u64::from(wire == 2),
        min_wire_version: wire,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.into(),
        threshold,
        roots: roots
            .iter()
            .map(|m| GroupRootV2 {
                device_id: m.id.device_id(),
                votes: m.votes,
            })
            .collect(),
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(
            roots
                .iter()
                .map(|m| {
                    let key = m.id.signing_key().public_key().to_b64url();
                    (m.id.device_id(), key)
                })
                .collect::<BTreeMap<_, _>>(),
        ),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: (wire == 2)
            .then(|| rendezvous_key_hash_b64url(&gid, &key).expect("key hash")),
        edge_bootstrap_hash: (wire == 2)
            .then(|| edge_bootstrap_hash_b64url(&gid, &edge).expect("edge hash")),
        members: listed,
        revoked_members: vec![],
    };
    let share =
        sign_manifest_share(&body, &signer.device_id(), signer.signing_key()).expect("share");
    let manifest = assemble_quorum_manifest(body, vec![share]).expect("manifest");
    (manifest, b64url_encode(&genesis), key)
}

fn store_v2(dir: &Path, manifest: &GroupManifestV2, genesis: &str, key: [u8; 32], root: &str) {
    let file = dir.join("group-manifest.json");
    write_json(&file, manifest);
    let file = file.to_str().expect("path");
    run_ok(
        dir,
        &["group", "v2", "pin-genesis", "--genesis-hash", genesis],
    );
    run_ok(dir, &["group", "v2", "ingest-manifest", "--file", file]);
    if manifest.min_wire_version == 2 {
        let me = load_id(dir);
        group_v2_install_secrets(
            &StateStore::open_or_create(dir).expect("store"),
            &manifest.group_id,
            root,
            &me.device_id(),
            me.static_key().public_bytes(),
            V2GroupSecrets::new(key, 1),
            now_unix() + 1,
        )
        .expect("install secrets");
    }
}

#[test]
fn revoked_device_is_cut_from_a_v1_group() {
    let (laptop, phone) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (laptop, phone) = (laptop.path(), phone.path());
    let (laptop_addr, phone_addr) = (free_addr(), free_addr());
    let info = run_ok(laptop, &["init"]);
    let laptop_id = info["device_id"].as_str().unwrap().to_owned();
    let serve = Serve::start(laptop, &laptop_addr, &["--allow-enroll"]);
    enroll_with_root(laptop, &info, &serve, phone);
    let phone_id = load_id(phone).device_id();
    let laptop_hint = format!("direct:{laptop_addr}");
    let created = run_ok(
        laptop,
        &[
            "group",
            "create",
            "--name",
            "home",
            "--endpoint",
            &laptop_hint,
        ],
    );
    let gid = created["group_id"].as_str().unwrap().to_owned();
    let phone_hint = format!("direct:{phone_addr}");
    run_ok(
        laptop,
        &[
            "group",
            "add",
            &gid,
            "--peer",
            &phone_id,
            "--endpoint",
            &phone_hint,
        ],
    );
    let phone_serve = Serve::start(phone, &phone_addr, &[]);
    let synced = run_ok(laptop, &["group", "sync", &gid]);
    assert!(synced["delivered"].to_string().contains(&phone_id));
    phone_serve.wait_event("group_rendezvous_ingested");
    serve.send_until_arrived("group_data", "before", || {
        let sent = run_ok(phone, &["group", "broadcast", &gid, "--message", "before"]);
        assert!(sent["delivered"].to_string().contains(&laptop_id), "{sent}");
    });

    let out = run_ok(laptop, &["revoke", &phone_id]);
    assert_eq!(out["revoked"], phone_id);
    assert_eq!(out["notice"], true);
    let group = &out["groups"][0];
    assert_eq!(out["groups"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(group["group_id"], gid);
    assert_eq!(group["version"], 1);
    assert_eq!(group["name"], "home");
    assert_eq!(group["member"], phone_id);
    assert_eq!(group["action"], "remove");
    let next = group["next_step"].as_str().unwrap();
    assert!(
        next.contains(&format!("tendril group remove {gid} --peer {phone_id}")),
        "{next}"
    );

    let report = run_ok(
        laptop,
        &["group", "broadcast", &gid, "--message", "private"],
    );
    assert!(!reached(&report, &phone_id), "{report}");
    let report = run_ok(laptop, &["group", "sync", &gid]);
    assert!(!reached(&report, &phone_id), "{report}");
    phone_serve.assert_no_group_data(Duration::from_secs(1));
    // The sender may count a refused Wire v1 write as delivered: what counts is what arrives.
    let _ = run(phone, &["group", "broadcast", &gid, "--message", "after"]);
    serve.assert_no_group_data(Duration::from_secs(1));

    // The named step works on a device that is already revoked, and then nothing is left to do.
    run_ok(laptop, &["group", "remove", &gid, "--peer", &phone_id]);
    let again = run_ok(laptop, &["revoke", &phone_id]);
    assert_eq!(again["groups"], serde_json::json!([]));

    // The founding root keeps its group. The member can leave it.
    assert!(!run(laptop, &["group", "forget", &gid]).status.success());
    let left = run_ok(phone, &["group", "forget", &gid]);
    assert_eq!(left["group_id"], gid);
    assert_eq!(left["forgotten"], true);
    assert_eq!(
        run_ok(phone, &["group", "list"])["groups"],
        serde_json::json!([])
    );
    phone_serve.stop();
    serve.stop();
}

fn revoked_device_is_cut_from_a_v2_group(wire: u8) {
    let (laptop, phone) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (laptop, phone) = (laptop.path(), phone.path());
    let (laptop_addr, phone_addr) = (free_addr(), free_addr());
    let info = run_ok(laptop, &["init"]);
    let wire_flags: &[&str] = if wire == 2 { &["--wire-v2"] } else { &[] };
    let serve = Serve::start(
        laptop,
        &laptop_addr,
        &[&["--allow-enroll"], wire_flags].concat(),
    );
    enroll_with_root(laptop, &info, &serve, phone);
    let (laptop_id, phone_id) = (load_id(laptop), load_id(phone));
    let members = [
        Member {
            id: &laptop_id,
            addr: &laptop_addr,
            mode: GroupMemberMode::Root,
            votes: 1,
        },
        Member {
            id: &phone_id,
            addr: &phone_addr,
            mode: GroupMemberMode::Mesh,
            votes: 0,
        },
    ];
    let (manifest, genesis, key) = build_v2(&members, 1, wire, &laptop_id);
    let gid = manifest.group_id.clone();
    let (laptop_id, phone_id) = (laptop_id.device_id(), phone_id.device_id());
    for dir in [laptop, phone] {
        store_v2(dir, &manifest, &genesis, key, &laptop_id);
    }
    let v2 = |dir: &Path, message: &str| {
        run(
            dir,
            &["group", "v2", "broadcast", &gid, "--message", message],
        )
    };
    serve.send_until_arrived("group_v2_data", "before", || {
        // The running host picks the group up from the store; retry until it routes the session.
        let deadline = Instant::now() + EVENT_TIMEOUT;
        loop {
            let out = v2(phone, "before");
            if String::from_utf8_lossy(&out.stdout).contains(&laptop_id)
                && serde_json::from_slice::<serde_json::Value>(&out.stdout)
                    .is_ok_and(|r| r["delivered"].to_string().contains(&laptop_id))
            {
                break;
            }
            assert!(Instant::now() < deadline, "host never served the group");
            std::thread::sleep(Duration::from_millis(200));
        }
    });

    let out = run_ok(laptop, &["revoke", &phone_id]);
    let group = &out["groups"][0];
    assert_eq!(group["group_id"], gid, "{out}");
    assert_eq!(group["version"], 2);
    assert_eq!(group["member"], phone_id);
    assert_eq!(group["action"], "remove");
    assert!(group["next_step"].as_str().unwrap().contains("group v2"));

    let _ = v2(phone, "after");
    serve.assert_no_group_data(Duration::from_secs(1));
    let phone_serve = Serve::start(phone, &phone_addr, wire_flags);
    let out = v2(laptop, "private");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(&phone_id),
        "{out:?}"
    );
    phone_serve.assert_no_group_data(Duration::from_secs(1));
    // The host is the only root of a healthy group: it stays.
    assert!(
        !run(laptop, &["group", "v2", "forget", &gid])
            .status
            .success()
    );
    phone_serve.stop();
    serve.stop();
}

#[test]
fn revoked_device_is_cut_from_a_v2_group_on_wire_1() {
    revoked_device_is_cut_from_a_v2_group(1);
}

#[test]
fn revoked_device_is_cut_from_a_v2_group_on_wire_2() {
    revoked_device_is_cut_from_a_v2_group(2);
}

/// A paired peer pushes a group that lists the host as a root next to itself. After a revoke
/// the host can leave, and the group stays gone while `serve` runs.
#[test]
fn a_host_leaves_a_group_pushed_by_a_revoked_peer() {
    let (host, peer) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (host, peer) = (host.path(), peer.path());
    let (host_addr, peer_addr) = (free_addr(), free_addr());
    let info = run_ok(host, &["init"]);
    let serve = Serve::start(host, &host_addr, &["--allow-enroll"]);
    enroll_with_root(host, &info, &serve, peer);
    let (host_id, peer_id) = (load_id(host), load_id(peer));
    let members = [
        Member {
            id: &host_id,
            addr: &host_addr,
            mode: GroupMemberMode::Root,
            votes: 1,
        },
        Member {
            id: &peer_id,
            addr: &peer_addr,
            mode: GroupMemberMode::Root,
            votes: 3,
        },
    ];
    let (manifest, genesis, key) = build_v2(&members, 3, 1, &peer_id);
    let gid = manifest.group_id.clone();
    let (host_id, peer_id) = (host_id.device_id(), peer_id.device_id());
    store_v2(peer, &manifest, &genesis, key, &peer_id);
    let file = peer.join("group-manifest.json");
    let endpoint = format!("direct:{host_addr}");
    let pushed = run(
        peer,
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &host_id,
            "--manifest-file",
            file.to_str().unwrap(),
            "--endpoint",
            &endpoint,
        ],
    );
    assert!(pushed.status.success(), "{pushed:?}");
    let stored = || {
        let book = StateStore::open_or_create(host)
            .unwrap()
            .load_group_book()
            .unwrap();
        book.manifest_v2(&gid).is_some()
    };
    let deadline = Instant::now() + EVENT_TIMEOUT;
    while !stored() {
        assert!(Instant::now() < deadline, "the pushed group was not stored");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!run(host, &["group", "v2", "forget", &gid]).status.success());

    let out = run_ok(host, &["revoke", &peer_id]);
    let group = &out["groups"][0];
    assert_eq!(group["group_id"], gid, "{out}");
    assert_eq!(group["action"], "leave");
    let next = group["next_step"].as_str().unwrap();
    assert!(
        next.contains(&format!("tendril group v2 forget {gid}")),
        "{next}"
    );
    run_ok(host, &["group", "v2", "forget", &gid]);
    assert!(!stored());
    assert_eq!(
        run_ok(host, &["revoke", &peer_id])["groups"],
        serde_json::json!([])
    );
    serve.stop();
}

/// The value of `key` in the JSON note that `out` printed on stderr, if any.
fn note(out: &std::process::Output, key: &str) -> Option<serde_json::Value> {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|line| line.get(key).cloned())
}

/// Runs a renewal that must succeed and returns its output.
fn renewed(dir: &Path, args: &[&str]) -> std::process::Output {
    let out = run(dir, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn renew_names_a_v1_member_this_host_revoked() {
    let (laptop, phone) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (laptop, phone) = (laptop.path(), phone.path());
    let addr = free_addr();
    let info = run_ok(laptop, &["init"]);
    let serve = Serve::start(laptop, &addr, &["--allow-enroll"]);
    enroll_with_root(laptop, &info, &serve, phone);
    serve.stop();
    let phone_id = load_id(phone).device_id();
    let created = run_ok(laptop, &["group", "create", "--name", "home"]);
    let gid = created["group_id"].as_str().unwrap().to_owned();
    run_ok(laptop, &["group", "add", &gid, "--peer", &phone_id]);
    let renew = ["group", "renew", gid.as_str()];
    assert_eq!(note(&renewed(laptop, &renew), "revoked_here"), None);

    let revoked = run_ok(laptop, &["revoke", &phone_id]);
    let out = renewed(laptop, &renew);
    let manifest: serde_json::Value = serde_json::from_slice(&out.stdout).expect("manifest");
    assert_eq!(manifest["members"].as_array().unwrap().len(), 2);
    let named = note(&out, "revoked_here").expect("revoked member named");
    assert_eq!(named, revoked["groups"]);
    assert_eq!(named[0]["action"], "remove");

    std::fs::write(laptop.join("roster.json"), b"not json").expect("break roster");
    let unchecked = renewed(laptop, &renew);
    let why = String::from_utf8_lossy(&unchecked.stderr);
    assert!(why.contains("could not be checked"), "{why}");
}

#[test]
fn renew_warns_for_crl_and_refuses_locally_revoked_v2_member() {
    let (laptop, phone) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (laptop, phone) = (laptop.path(), phone.path());
    let addr = free_addr();
    let info = run_ok(laptop, &["init"]);
    let serve = Serve::start(laptop, &addr, &["--allow-enroll"]);
    enroll_with_root(laptop, &info, &serve, phone);
    serve.stop();
    let (laptop_id, phone_id) = (load_id(laptop), load_id(phone));
    let members = [
        Member {
            id: &laptop_id,
            addr: &addr,
            mode: GroupMemberMode::Root,
            votes: 1,
        },
        Member {
            id: &phone_id,
            addr: &addr,
            mode: GroupMemberMode::Mesh,
            votes: 0,
        },
    ];
    let (manifest, genesis, key) = build_v2(&members, 1, 1, &laptop_id);
    let gid = manifest.group_id.clone();
    let (laptop_id, phone_id) = (laptop_id.device_id(), phone_id.device_id());
    store_v2(laptop, &manifest, &genesis, key, &laptop_id);
    let renew = ["group", "v2", "renew", gid.as_str()];
    assert_eq!(note(&renewed(laptop, &renew), "revoked_here"), None);

    // On the group's own revocation list only: still renews and warns once.
    let list = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: genesis,
        root_epoch: 1,
        seq: 1,
        revoked_devices: vec![phone_id.clone()],
        revoked_nonces: Vec::new(),
        ts: rfc3339(now_unix()),
    };
    let path = |name: &str| laptop.join(name).to_str().expect("path").to_owned();
    let (body, share, signed) = (path("crl.json"), path("crl.sig"), path("crl.signed"));
    write_json(Path::new(&body), &list);
    let v2 = ["group", "v2"];
    for args in [
        &["sign-crl", "--proposal-file", &body, "--out", &share][..],
        &[
            "assemble-crl",
            "--proposal-file",
            &body,
            "--share-file",
            &share,
            "--out",
            &signed,
        ],
        &["ingest-crl", "--file", &signed],
    ] {
        run_ok(laptop, &[&v2[..], args].concat());
    }
    let out = renewed(laptop, &renew);
    assert_eq!(
        note(&out, "listed_in_revocation_list"),
        Some(serde_json::json!([phone_id]))
    );
    assert_eq!(note(&out, "revoked_here"), None);

    // Revoked locally on this root: renew refuses without advancing seq.
    run_ok(laptop, &["revoke", &phone_id]);
    let seq_before = stored_seq(laptop, &gid, true);
    let refused = run(laptop, &renew);
    assert!(!refused.status.success(), "expected renew to fail");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("GroupMemberRevoked"), "{stderr}");
    assert!(stderr.contains(&phone_id), "{stderr}");
    assert!(stderr.contains("removes"), "{stderr}");
    assert_eq!(stored_seq(laptop, &gid, true), seq_before);
}

fn stored_seq(dir: &Path, gid: &str, v2: bool) -> u64 {
    let store = StateStore::open_or_create(dir).unwrap();
    let book = store.load_group_book().unwrap();
    if v2 {
        book.manifest_v2(gid).unwrap().seq
    } else {
        book.manifest(gid).unwrap().seq
    }
}

/// Signs the next manifest with the key of `root` and stores it for `member` only.
fn renew_for(member: &Path, root: &Path, gid: &str, v2: bool) {
    let copy = TempDir::new().unwrap();
    for file in std::fs::read_dir(root).unwrap().map(Result::unwrap) {
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
        }
    }
    let load = || {
        let store = StateStore::open_or_create(copy.path()).unwrap();
        store.load_group_book().unwrap()
    };
    let file = copy.path().join("renewed.json");
    let path = file.to_str().unwrap();
    if v2 {
        let signer = load_id(root);
        let mut body = load().manifest_v2(gid).unwrap().unsigned();
        body.seq += 1;
        body.genesis = None;
        body.root_signing_pubs = None;
        let share = sign_manifest_share(&body, &signer.device_id(), signer.signing_key());
        write_json(
            &file,
            &assemble_quorum_manifest(body, vec![share.unwrap()]).unwrap(),
        );
        run_ok(member, &["group", "v2", "ingest-manifest", "--file", path]);
    } else {
        run_ok(copy.path(), &["group", "renew", gid]);
        let json = serde_json::to_string(load().manifest(gid).unwrap()).unwrap();
        let store = StateStore::open_or_create(member).unwrap();
        let (to, from) = (load_id(member).device_id(), load_id(root).device_id());
        group_ingest_manifest(&store, &to, &from, &json).unwrap();
    }
    assert!(stored_seq(member, gid, v2) > stored_seq(root, gid, v2));
}

/// `serve` cannot print, so group messages wait in it when another process revokes the sender.
fn waiting_group_lines_fall_with_a_revoke(v2: bool, wire: u8) {
    const SENT: usize = 200;

    let wire_flags: &[&str] = if wire == 2 { &["--wire-v2"] } else { &[] };
    let (laptop, phone) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (laptop, phone) = (laptop.path(), phone.path());
    let (laptop_addr, phone_addr) = (free_addr(), free_addr());
    let info = run_ok(laptop, &["init"]);
    let laptop_id = info["device_id"].as_str().unwrap().to_owned();
    let serve = Serve::start(
        laptop,
        &laptop_addr,
        &[&["--allow-enroll"], wire_flags].concat(),
    );
    enroll_with_root(laptop, &info, &serve, phone);
    let phone_id = load_id(phone).device_id();
    let gid = if v2 {
        let ids = (load_id(laptop), load_id(phone));
        let member = |id, addr, mode, votes| Member {
            id,
            addr,
            mode,
            votes,
        };
        let members = [
            member(&ids.0, &laptop_addr, GroupMemberMode::Root, 1),
            member(&ids.1, &phone_addr, GroupMemberMode::Mesh, 0),
        ];
        let (manifest, genesis, key) = build_v2(&members, 1, wire, &ids.0);
        for dir in [laptop, phone] {
            store_v2(dir, &manifest, &genesis, key, &laptop_id);
        }
        manifest.group_id
    } else {
        let hint = format!("direct:{laptop_addr}");
        let create = ["group", "create", "--name", "home", "--endpoint", &hint];
        let gid = run_ok(laptop, &[&create[..], wire_flags].concat())["group_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let hint = format!("direct:{phone_addr}");
        let add = ["group", "add", &gid, "--peer", &phone_id, "--endpoint"];
        run_ok(laptop, &[&add[..], &[hint.as_str()]].concat());
        let phone_serve = Serve::start(phone, &phone_addr, wire_flags);
        run_ok(laptop, &["group", "sync", &gid]);
        phone_serve.wait_event("group_rendezvous_ingested");
        phone_serve.stop();
        gid
    };

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    let store = StateStore::open_or_create(phone).unwrap();
    let config = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
    let identity = Arc::new(load_id(phone));
    let (pool, pool_v2) = if v2 {
        let pool = GroupPoolV2::open(store, identity, &gid, config, None).unwrap();
        (None, Some(pool))
    } else {
        let pool = GroupPool::open(store, identity, &gid, config, None).unwrap();
        (Some(pool), None)
    };
    let send = |text: String| {
        let report = runtime.block_on(async {
            match (&pool, &pool_v2) {
                (Some(pool), _) => pool.broadcast(None, text.as_bytes()).await,
                (_, Some(pool)) => pool.broadcast(None, text.as_bytes()).await,
                _ => unreachable!(),
            }
        });
        report.unwrap().delivered.contains(&laptop_id)
    };
    // The running host picks the group up from the store.
    let deadline = Instant::now() + EVENT_TIMEOUT;
    while !send("first".to_owned()) {
        assert!(Instant::now() < deadline, "host never served the group");
        std::thread::sleep(Duration::from_millis(200));
    }
    let data = if v2 { "group_v2_data" } else { "group_data" };
    serve.wait_matching(data, |e| e["utf8"] == "first");

    let stopped = serve.reading.lock().unwrap();
    for n in 0..SENT {
        assert!(send(format!("{n:04}{}", "x".repeat(1000))));
    }
    // The host stores the manifest that comes last once it has taken every message before it.
    renew_for(phone, laptop, &gid, v2);
    let synced = runtime.block_on(async {
        match (&pool, &pool_v2) {
            (Some(pool), _) => pool.sync().await,
            (_, Some(pool)) => pool.sync().await,
            _ => unreachable!(),
        }
    });
    synced.unwrap();
    let deadline = Instant::now() + EVENT_TIMEOUT;
    while stored_seq(laptop, &gid, v2) != stored_seq(phone, &gid, v2) {
        assert!(Instant::now() < deadline, "host never took the manifest");
        std::thread::sleep(Duration::from_millis(50));
    }
    run_ok(laptop, &["revoke", &phone_id]);
    std::thread::sleep(tendril_runtime::HOST_BOOK_WATCH_FALLBACK + Duration::from_secs(1));
    drop(stopped);

    let mut printed = 0;
    let dropped = loop {
        let event = serve.events.recv_timeout(EVENT_TIMEOUT).unwrap();
        if event["event"] == data {
            let expected = format!("{printed:04}");
            assert!(event["utf8"].as_str().unwrap().starts_with(&expected));
            printed += 1;
            assert!(printed < SENT, "every message came out");
        }
        let reason = event["reason"].as_str().unwrap_or_default();
        if let Some((count, _)) = reason.split_once(" waiting messages dropped") {
            assert_eq!(event["subject"], phone_id);
            break count.parse::<usize>().unwrap();
        }
    };
    assert_eq!(printed + dropped, SENT);
    serve.assert_no_group_data(Duration::from_secs(1));
    serve.stop();
}

#[test]
fn waiting_v1_group_lines_of_serve_fall_with_a_revoke() {
    waiting_group_lines_fall_with_a_revoke(false, 1);
}

#[test]
fn waiting_v1_group_lines_of_serve_fall_with_a_revoke_on_wire_2() {
    waiting_group_lines_fall_with_a_revoke(false, 2);
}

#[test]
fn waiting_v2_group_lines_of_serve_fall_with_a_revoke() {
    waiting_group_lines_fall_with_a_revoke(true, 1);
}

#[test]
fn waiting_v2_group_lines_of_serve_fall_with_a_revoke_on_wire_2() {
    waiting_group_lines_fall_with_a_revoke(true, 2);
}
