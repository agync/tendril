//! Hermetic end-to-end tests for `tendril group v2` and `tendril-conformance-peer` groups-v2 ops.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{b64url_decode_array, b64url_encode, random_bytes};
use tendril_core::group::{
    GroupBuildParams, GroupMember, GroupSigner, V2GroupSecrets, add_member, create_group, root_crl,
};
use tendril_core::group_v2::{
    GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRecoveryV2Unsigned, GroupRootV2, QuorumGrantUnsigned,
    QuorumRevocationListUnsigned, QuorumSignature, RecoveryAnchor, SIG_SCHEME_HYBRID_V1,
    assemble_quorum_manifest, derive_edge_bootstrap, derive_genesis_hash,
    derive_recovery_commitment, edge_bootstrap_hash_b64url, epoch_hash_from_signed_bytes,
    group_id_from_genesis_hash, manifest_v2_signed_bytes, quorum_crl_signed_bytes,
    quorum_grant_signed_bytes, recovery_signed_bytes_from_manifest, rendezvous_key_hash_b64url,
    sign_manifest_share_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::relay_auth::RelayAuthScope;
use tendril_core::roster::{OperatorEndpoint, V2PeerSecrets};
use tendril_core::routes::RouteSet;
use tendril_relay::{RelayConfig, RelayServer};
use tendril_runtime::{
    StateStore, default_group_caps, group_v2_ingest_manifest, group_v2_install_secrets,
    group_v2_register_pinned_genesis,
};
use zeroize::Zeroizing;

const EVENT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STDERR_BYTES: usize = 16 * 1024;

fn tendril_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tendril")
}

fn peer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tendril-conformance-peer")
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

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn assert_no_secret(text: &str, secret: &[u8; 32], label: &str) {
    let b64 = b64url_encode(secret);
    let hex = hex_lower(secret);
    assert!(
        !text.contains(&b64),
        "{label} leaked as b64url in output: {text}"
    );
    assert!(
        !text.contains(&hex),
        "{label} leaked as hex in output: {text}"
    );
}

struct Serve {
    child: Mutex<Child>,
    events: Receiver<serde_json::Value>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_done: Mutex<Option<Receiver<()>>>,
    listening: serde_json::Value,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let child = self
            .child
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = child.kill();
        let _ = child.wait();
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
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve");
        let stdout = child.stdout.take().expect("serve stdout");
        let mut stderr = child.stderr.take().expect("serve stderr");
        let (tx, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str(&line)
                    && tx.send(value).is_err()
                {
                    break;
                }
            }
        });
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_out = Arc::clone(&stderr_buf);
        let (stderr_done_tx, stderr_done_rx) = channel();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                let n = match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                let mut buf = stderr_out
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if n >= MAX_STDERR_BYTES {
                    buf.clear();
                    buf.extend_from_slice(&chunk[n - MAX_STDERR_BYTES..n]);
                } else {
                    let excess = (buf.len() + n).saturating_sub(MAX_STDERR_BYTES);
                    if excess > 0 {
                        buf.drain(..excess);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            let _ = stderr_done_tx.send(());
        });
        let mut serve = Self {
            child: Mutex::new(child),
            events,
            stderr: stderr_buf,
            stderr_done: Mutex::new(Some(stderr_done_rx)),
            listening: serde_json::Value::Null,
        };
        serve.listening = serve.wait_event("listening");
        let ep = serve.endpoint();
        if listen.ends_with(":0") {
            assert!(!ep.ends_with(":0"), "expected OS-assigned port, got {ep}");
        } else {
            assert_eq!(ep, listen);
        }
        serve
    }

    fn endpoint(&self) -> &str {
        self.listening["direct_endpoint"]
            .as_str()
            .expect("listening direct_endpoint")
    }

    fn fail_wait(
        &self,
        reason: &str,
        name: &str,
        seen: &[serde_json::Value],
        disconnected: bool,
    ) -> ! {
        let mut child = self
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut status = child.try_wait();
        if matches!(status, Ok(None)) && disconnected {
            std::thread::sleep(Duration::from_millis(50));
            status = child.try_wait();
        }
        drop(child);
        if (disconnected || matches!(status, Ok(Some(_))))
            && let Some(done) = self
                .stderr_done
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            let _ = done.recv_timeout(Duration::from_millis(200));
        }
        let stderr = String::from_utf8_lossy(
            &self
                .stderr
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned();
        panic!(
            "{reason} waiting for event {name}; status: {status:?}; seen events: {seen:?}; stderr: {stderr}"
        );
    }

    fn wait_event(&self, name: &str) -> serde_json::Value {
        self.wait_matching(name, |_| true)
    }

    /// Every event up to and including the next `name`.
    fn events_through(&self, name: &str) -> Vec<serde_json::Value> {
        let mut events: Vec<serde_json::Value> = Vec::new();
        while events.last().is_none_or(|e| e["event"] != name) {
            match self.events.recv_timeout(EVENT_TIMEOUT) {
                Ok(ev) => events.push(ev),
                Err(RecvTimeoutError::Timeout) => {
                    self.fail_wait("timed out", name, &events, false);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail_wait("serve stdout closed", name, &events, true);
                }
            }
        }
        events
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
            let ev = match self.events.recv_timeout(left) {
                Ok(ev) => ev,
                Err(RecvTimeoutError::Timeout) => {
                    self.fail_wait("timed out", name, &seen, false);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail_wait("serve stdout closed", name, &seen, true);
                }
            };
            if ev["event"] == name && pred(&ev) {
                return ev;
            }
            seen.push(ev);
        }
    }

    fn stop(mut self) {
        let child = self
            .child
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = child.kill();
        let _ = child.wait();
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

struct PeerProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl Drop for PeerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl PeerProc {
    fn spawn() -> Self {
        let mut child = Command::new(peer_bin())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn conformance peer");
        let stdin = child.stdin.take().expect("peer stdin");
        let stdout = BufReader::new(child.stdout.take().expect("peer stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn call(&mut self, cmd: serde_json::Value) -> serde_json::Value {
        let line = serde_json::to_string(&cmd).expect("encode cmd");
        writeln!(self.stdin, "{line}").expect("write cmd");
        self.stdin.flush().expect("flush cmd");
        let mut resp = String::new();
        let n = self.stdout.read_line(&mut resp).expect("read resp");
        assert!(n > 0, "conformance peer exited unexpectedly for {line}");
        serde_json::from_str(&resp).unwrap_or_else(|e| panic!("bad peer json ({e}): {resp}"))
    }

    fn call_ok(&mut self, cmd: serde_json::Value) -> serde_json::Value {
        let resp = self.call(cmd);
        assert_eq!(resp["ok"], true, "peer cmd failed: {resp}");
        resp
    }
}

#[test]
fn group_v2_multi_root_ceremony_r12_epoch_batch_and_redaction() {
    let work = TempDir::new().expect("work dir");
    let r1_dir = TempDir::new().expect("r1 dir");
    let r2_dir = TempDir::new().expect("r2 dir");
    let r3_dir = TempDir::new().expect("r3 dir");
    let r4_dir = TempDir::new().expect("r4 dir");
    let fresh_dir = TempDir::new().expect("fresh dir");

    for dir in [
        r1_dir.path(),
        r2_dir.path(),
        r3_dir.path(),
        r4_dir.path(),
        fresh_dir.path(),
    ] {
        run_ok(dir, &["init"]);
    }

    let r1 = load_id(r1_dir.path());
    let r2 = load_id(r2_dir.path());
    let r3 = load_id(r3_dir.path());
    let r4 = load_id(r4_dir.path());

    let mut initial_roots: Vec<GenesisRoot> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| GenesisRoot {
            device_id: id.device_id(),
            signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
            votes: 1,
        })
        .collect();
    initial_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&random_bytes::<16>().expect("salt")),
        threshold: 2,
        initial_roots,
        recovery_commitment: None,
    };
    let gh = derive_genesis_hash(&anchor).expect("genesis hash");
    let gh_b64 = b64url_encode(&gh);
    let gid = group_id_from_genesis_hash(&gh);

    let rv_key = random_bytes::<32>().expect("rv key");
    let edge_key = *derive_edge_bootstrap(&rv_key, &gh, &gid).expect("edge key");
    let now = now_unix();

    let mut roots_e1: Vec<GroupRootV2> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| GroupRootV2 {
            device_id: id.device_id(),
            votes: 1,
        })
        .collect();
    roots_e1.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let mut members_e1 = vec![
        member_of(&r1, "r1", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r2, "r2", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r3, "r3", GroupMemberMode::Root, &gid, Vec::new()),
    ];
    members_e1.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let root_pubs_e1: BTreeMap<String, String> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| (id.device_id(), id.signing_key().public_key().to_b64url()))
        .collect();

    let m1_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "council".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots: roots_e1,
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_pubs_e1),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key).expect("rv hash")),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).expect("edge hash")),
        members: members_e1,
        revoked_members: Vec::new(),
    };
    let m1_path = work.path().join("m1.unsigned.json");
    write_json(&m1_path, &m1_body);

    for dir in [
        r1_dir.path(),
        r2_dir.path(),
        r3_dir.path(),
        r4_dir.path(),
        fresh_dir.path(),
    ] {
        let pinned = run_ok(
            dir,
            &["group", "v2", "pin-genesis", "--genesis-hash", &gh_b64],
        );
        assert_eq!(pinned["group_id"], gid);
        assert_eq!(pinned["genesis_hash"], gh_b64);
    }

    let val = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "validate-proposal",
            "--proposal-file",
            m1_path.to_str().unwrap(),
        ],
    );
    assert_eq!(val["required_pre_signed_new_weight"], 0);

    let r1_sig1 = work.path().join("r1.e1.sig.json");
    let r2_sig1 = work.path().join("r2.e1.sig.json");
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--out",
            r1_sig1.to_str().unwrap(),
        ],
    );
    run_ok(
        r2_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--out",
            r2_sig1.to_str().unwrap(),
        ],
    );

    // R12 equivocation guard must reject signing a conflicting seq=1 proposal on r1.
    let mut conflict = m1_body.clone();
    conflict.name = "evil-fork".to_owned();
    let conflict_path = work.path().join("m1.conflict.json");
    write_json(&conflict_path, &conflict);
    let refused = run(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            conflict_path.to_str().unwrap(),
        ],
    );
    assert!(
        !refused.status.success(),
        "R12 must reject equivocating seq=1 share"
    );

    let m1_signed_path = work.path().join("m1.signed.json");
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--share-file",
            r1_sig1.to_str().unwrap(),
            "--share-file",
            r2_sig1.to_str().unwrap(),
            "--out",
            m1_signed_path.to_str().unwrap(),
        ],
    );

    for dir in [r1_dir.path(), r2_dir.path(), r3_dir.path()] {
        let ing = run_ok(
            dir,
            &[
                "group",
                "v2",
                "ingest-manifest",
                "--file",
                m1_signed_path.to_str().unwrap(),
            ],
        );
        assert_eq!(ing["group_id"], gid);
        assert_eq!(ing["status"], "created");
        assert_eq!(ing["root_epoch"], 1);
    }

    // Epoch-2 rotation swapping r3 -> r4 (new-roots-first requires r4's pre-signed share).
    let m1_signed_bytes = manifest_v2_signed_bytes(&m1_body).expect("m1 signed bytes");
    let e1_hash = epoch_hash_from_signed_bytes(&m1_signed_bytes);
    let rv_key_e2 = random_bytes::<32>().expect("rv key e2");
    let edge_key_e2 = *derive_edge_bootstrap(&rv_key_e2, &gh, &gid).expect("edge key e2");

    let mut roots_e2: Vec<GroupRootV2> = [&r1, &r2, &r4]
        .into_iter()
        .map(|id| GroupRootV2 {
            device_id: id.device_id(),
            votes: 1,
        })
        .collect();
    roots_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let mut members_e2 = vec![
        member_of(&r1, "r1", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r2, "r2", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r4, "r4", GroupMemberMode::Root, &gid, Vec::new()),
    ];
    members_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let root_pubs_e2: BTreeMap<String, String> =
        BTreeMap::from([(r4.device_id(), r4.signing_key().public_key().to_b64url())]);

    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "council".to_owned(),
        seq: 2,
        root_epoch: 2,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots: roots_e2,
        genesis: None,
        prev_epoch_hash: Some(b64url_encode(&e1_hash)),
        root_signing_pubs: Some(root_pubs_e2),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key_e2).expect("rv hash 2")),
        edge_bootstrap_hash: Some(
            edge_bootstrap_hash_b64url(&gid, &edge_key_e2).expect("edge hash 2"),
        ),
        members: members_e2,
        revoked_members: vec![r3.device_id()],
    };
    let m2_path = work.path().join("m2.unsigned.json");
    write_json(&m2_path, &m2_body);

    // Without r4's pre-signed share, overlap root r1 must refuse to sign M_e2.
    let no_new = run(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
        ],
    );
    assert!(
        !no_new.status.success(),
        "r1 must refuse epoch-2 signing without r4 pre-signed share"
    );

    let r4_sig2 = work.path().join("r4.e2.sig.json");
    let r1_sig2 = work.path().join("r1.e2.sig.json");
    let r2_sig2 = work.path().join("r2.e2.sig.json");
    run_ok(
        r4_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--out",
            r4_sig2.to_str().unwrap(),
        ],
    );
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--pre-signed-share-file",
            r4_sig2.to_str().unwrap(),
            "--out",
            r1_sig2.to_str().unwrap(),
        ],
    );
    run_ok(
        r2_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--pre-signed-share-file",
            r4_sig2.to_str().unwrap(),
            "--out",
            r2_sig2.to_str().unwrap(),
        ],
    );

    let m2_signed_path = work.path().join("m2.signed.json");
    let shares_array_path = work.path().join("e2.shares.json");
    let r1_share: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&r1_sig2).unwrap()).unwrap();
    let r2_share: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&r2_sig2).unwrap()).unwrap();
    let r4_share: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&r4_sig2).unwrap()).unwrap();
    write_json(&shares_array_path, &vec![r1_share, r2_share, r4_share]);

    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--share-file",
            shares_array_path.to_str().unwrap(),
            "--out",
            m2_signed_path.to_str().unwrap(),
        ],
    );

    for dir in [r1_dir.path(), r2_dir.path(), r3_dir.path()] {
        let ing = run_ok(
            dir,
            &[
                "group",
                "v2",
                "ingest-manifest",
                "--file",
                m2_signed_path.to_str().unwrap(),
            ],
        );
        assert_eq!(ing["root_epoch"], 2);
        assert_eq!(ing["status"], "updated");
    }

    // Export EpochBatch from epoch 0 on r1 to onboard r4 (inline root) and fresh_dir (via QuorumGrant).
    let fresh_id = load_id(fresh_dir.path());
    let fresh_grant_u = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 2,
        subject: fresh_id.device_id(),
        mode: GroupMemberMode::Observer,
        subject_static_pub: b64url_encode(fresh_id.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&random_bytes::<16>().expect("fresh nonce")),
    };
    let fresh_grant_u_path = work.path().join("fresh.grant.unsigned.json");
    let fresh_grant_r1_sig = work.path().join("fresh.grant.r1.sig.json");
    let fresh_grant_r2_sig = work.path().join("fresh.grant.r2.sig.json");
    let fresh_grant_path = work.path().join("fresh.grant.signed.json");
    write_json(&fresh_grant_u_path, &fresh_grant_u);
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            fresh_grant_u_path.to_str().unwrap(),
            "--out",
            fresh_grant_r1_sig.to_str().unwrap(),
        ],
    );
    run_ok(
        r2_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            fresh_grant_u_path.to_str().unwrap(),
            "--out",
            fresh_grant_r2_sig.to_str().unwrap(),
        ],
    );
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-grant",
            "--proposal-file",
            fresh_grant_u_path.to_str().unwrap(),
            "--share-file",
            fresh_grant_r1_sig.to_str().unwrap(),
            "--share-file",
            fresh_grant_r2_sig.to_str().unwrap(),
            "--out",
            fresh_grant_path.to_str().unwrap(),
        ],
    );

    let batch_path = work.path().join("batch.json");
    let batch = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "0",
            "--out",
            batch_path.to_str().unwrap(),
        ],
    );
    assert_eq!(batch["epoch_manifests"].as_array().unwrap().len(), 1);
    assert_eq!(batch["tip"]["root_epoch"], 2);

    let ing_r4 = run_ok(
        r4_dir.path(),
        &[
            "group",
            "v2",
            "ingest-epoch-batch",
            "--file",
            batch_path.to_str().unwrap(),
        ],
    );
    assert_eq!(ing_r4["root_epoch"], 2);
    assert_eq!(ing_r4["status"], "created");

    let fresh_batch_path = work.path().join("fresh.batch.json");
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "0",
            "--grant-file",
            fresh_grant_path.to_str().unwrap(),
            "--out",
            fresh_batch_path.to_str().unwrap(),
        ],
    );
    let ing_fresh = run_ok(
        fresh_dir.path(),
        &[
            "group",
            "v2",
            "ingest-epoch-batch",
            "--file",
            fresh_batch_path.to_str().unwrap(),
        ],
    );
    assert_eq!(ing_fresh["root_epoch"], 2);
    assert_eq!(ing_fresh["status"], "created");

    // Verify list, show, pins, and secret redaction.
    let store_r1 = StateStore::open_or_create(r1_dir.path()).expect("store r1");
    group_v2_install_secrets(
        &store_r1,
        &gid,
        &r1.device_id(),
        &r1.device_id(),
        r1.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key_e2, 2),
        now + 1,
    )
    .expect("install e2 rv secret");

    for args in [
        vec!["group", "v2", "list"],
        vec!["group", "v2", "show", &gid],
        vec!["group", "v2", "pins", &gid],
        vec!["group", "show", &gid],
    ] {
        let out = run(r1_dir.path(), &args);
        assert!(out.status.success(), "{args:?} failed");
        let text = String::from_utf8_lossy(&out.stdout);
        assert_no_secret(&text, &rv_key, "rv_key_e1");
        assert_no_secret(&text, &edge_key, "edge_key_e1");
        assert_no_secret(&text, &rv_key_e2, "rv_key_e2");
        assert_no_secret(&text, &edge_key_e2, "edge_key_e2");
    }

    let list_json = run_ok(r1_dir.path(), &["group", "v2", "list"]);
    assert_eq!(list_json["groups"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["groups"][0]["root_epoch"], 2);
    assert_eq!(list_json["groups"][0]["threshold"], 2);
    assert_eq!(list_json["groups"][0]["local_mode"], "root");

    let pins_json = run_ok(r1_dir.path(), &["group", "v2", "pins", &gid]);
    let pin_ids: Vec<&str> = pins_json["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["device_id"].as_str().unwrap())
        .collect();
    assert_eq!(pin_ids.len(), 3);
    assert!(!pin_ids.contains(&r3.device_id().as_str()));

    // group v2 forget refuses active root r1 and succeeds for revoked r3 and non-member fresh.
    let forget_root = run(r1_dir.path(), &["group", "v2", "forget", &gid]);
    assert!(!forget_root.status.success(), "active root must not forget");

    let forget_revoked = run_ok(r3_dir.path(), &["group", "v2", "forget", &gid]);
    assert_eq!(forget_revoked["forgotten"], true);

    let forget_fresh = run_ok(fresh_dir.path(), &["group", "v2", "forget", &gid]);
    assert_eq!(forget_fresh["forgotten"], true);
}

#[test]
fn group_v2_serve_push_admin_send_broadcast_grant_r11_and_crl() {
    let work = TempDir::new().expect("work dir");
    let root_dir = TempDir::new().expect("root dir");
    let b_dir = TempDir::new().expect("b dir");
    let c_dir = TempDir::new().expect("c dir");
    let d_dir = TempDir::new().expect("d dir");

    let (root_addr, b_addr) = (free_addr(), free_addr());
    let root_info = run_ok(root_dir.path(), &["init"]);
    let enroll_serve = Serve::start(root_dir.path(), "127.0.0.1:0", &["--allow-enroll"]);
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, b_dir.path());
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, c_dir.path());
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, d_dir.path());
    enroll_serve.stop();

    let root_id = load_id(root_dir.path());
    let b_id = load_id(b_dir.path());
    let c_id = load_id(c_dir.path());
    let d_id = load_id(d_dir.path());

    // Initialize a 1-of-1 v2 group on root via CLI init-single.
    let init_out = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "init-single",
            "--name",
            "live",
            "--wire-v2",
            "--endpoint",
            &format!("direct:{root_addr}"),
        ],
    );
    let gid = init_out["group_id"].as_str().unwrap().to_owned();
    let gh_b64 = init_out["genesis_hash"].as_str().unwrap().to_owned();
    let gh = tendril_core::crypto::b64url_decode_array::<32>(&gh_b64).expect("decode gh");
    let m1: GroupManifestV2 =
        serde_json::from_value(init_out["manifest"].clone()).expect("parse m1");

    // Advance manifest to seq=2 adding B as an inline mesh member.
    let rv_key_2 = random_bytes::<32>().expect("rv key 2");
    let edge_key_2 = *derive_edge_bootstrap(&rv_key_2, &gh, &gid).expect("edge key 2");
    let now = now_unix();
    let mut members = vec![
        member_of(
            &root_id,
            "root",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{root_addr}")],
        ),
        member_of(
            &b_id,
            "mesh-b",
            GroupMemberMode::Mesh,
            &gid,
            vec![format!("direct:{b_addr}")],
        ),
    ];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "live".to_owned(),
        seq: 2,
        root_epoch: 1,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: m1.expires_at,
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root_id.device_id(),
            votes: 1,
        }],
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key_2).expect("rv hash")),
        edge_bootstrap_hash: Some(
            edge_bootstrap_hash_b64url(&gid, &edge_key_2).expect("edge hash"),
        ),
        members,
        revoked_members: Vec::new(),
    };
    let m2_unsigned_path = work.path().join("live.m2.unsigned.json");
    let m2_sig_path = work.path().join("live.m2.sig.json");
    let m2_signed_path = work.path().join("live.m2.signed.json");
    write_json(&m2_unsigned_path, &m2_body);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_unsigned_path.to_str().unwrap(),
            "--out",
            m2_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m2_unsigned_path.to_str().unwrap(),
            "--share-file",
            m2_sig_path.to_str().unwrap(),
            "--out",
            m2_signed_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            m2_signed_path.to_str().unwrap(),
        ],
    );
    let root_store = StateStore::open_or_create(root_dir.path()).expect("root store");
    group_v2_install_secrets(
        &root_store,
        &gid,
        &root_id.device_id(),
        &root_id.device_id(),
        root_id.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key_2, 2),
        now + 1,
    )
    .expect("install seq=2 secret");

    // Export EpochBatch (M1 opening + M2 tip) so newly enrolled peers onboard in one push.
    let live_batch_path = work.path().join("live.batch.json");
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "0",
            "--out",
            live_batch_path.to_str().unwrap(),
        ],
    );

    // Push EpochBatch + 0x0B to B's live tendril serve.
    let b_serve = Serve::start(b_dir.path(), &b_addr, &["--wire-v2"]);
    let push_b = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &b_id.device_id(),
            "--epoch-batch-file",
            live_batch_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{b_addr}"),
        ],
    );
    assert_eq!(push_b["delivered"], true);
    assert_eq!(push_b["sent_secret"], true);
    assert_eq!(push_b["secret_kind"], "rendezvous");
    assert_no_secret(&push_b.to_string(), &rv_key_2, "push_b rv_key_2");
    b_serve.wait_matching("group_v2_epoch_batch_ingested", |e| e["group_id"] == gid);
    b_serve.wait_matching("group_v2_rendezvous_ingested", |e| {
        e["group_id"] == gid && e["seq"] == 2
    });

    // Sign and assemble a QuorumGrant for spoke C, push M2 + grant + 0x0F to C's serve.
    let c_grant_unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 1,
        subject: c_id.device_id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(c_id.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&random_bytes::<16>().expect("c nonce")),
    };
    let c_grant_u_path = work.path().join("c.grant.unsigned.json");
    let c_grant_sig_path = work.path().join("c.grant.sig.json");
    let c_grant_path = work.path().join("c.grant.signed.json");
    write_json(&c_grant_u_path, &c_grant_unsigned);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            c_grant_u_path.to_str().unwrap(),
            "--out",
            c_grant_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-grant",
            "--proposal-file",
            c_grant_u_path.to_str().unwrap(),
            "--share-file",
            c_grant_sig_path.to_str().unwrap(),
            "--out",
            c_grant_path.to_str().unwrap(),
        ],
    );

    let c_batch_path = work.path().join("c.batch.json");
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "0",
            "--grant-file",
            c_grant_path.to_str().unwrap(),
            "--out",
            c_batch_path.to_str().unwrap(),
        ],
    );

    let c_serve = Serve::start(c_dir.path(), "127.0.0.1:0", &["--wire-v2"]);
    let c_addr = c_serve.endpoint().to_owned();
    let push_c = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &c_id.device_id(),
            "--epoch-batch-file",
            c_batch_path.to_str().unwrap(),
            "--grant-file",
            c_grant_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{c_addr}"),
        ],
    );
    assert_eq!(push_c["delivered"], true);
    assert_eq!(push_c["sent_secret"], true);
    assert_eq!(push_c["secret_kind"], "edge_bootstrap");
    assert_no_secret(&push_c.to_string(), &edge_key_2, "push_c edge_key_2");
    c_serve.wait_matching("group_v2_epoch_batch_ingested", |e| e["group_id"] == gid);
    c_serve.wait_matching("group_v2_quorum_grant_ingested", |e| e["group_id"] == gid);
    c_serve.wait_matching("group_v2_edge_bootstrap_ingested", |e| e["group_id"] == gid);
    c_serve.stop();

    // Test R11 withholding: push-admin --send-secrets to Roster-paired operator D must withhold 0x0F.
    let d_grant_unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 1,
        subject: d_id.device_id(),
        mode: GroupMemberMode::Operator,
        subject_static_pub: b64url_encode(d_id.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&random_bytes::<16>().expect("d nonce")),
    };
    let d_grant_u_path = work.path().join("d.grant.unsigned.json");
    let d_grant_sig_path = work.path().join("d.grant.sig.json");
    let d_grant_path = work.path().join("d.grant.signed.json");
    write_json(&d_grant_u_path, &d_grant_unsigned);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            d_grant_u_path.to_str().unwrap(),
            "--out",
            d_grant_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-grant",
            "--proposal-file",
            d_grant_u_path.to_str().unwrap(),
            "--share-file",
            d_grant_sig_path.to_str().unwrap(),
            "--out",
            d_grant_path.to_str().unwrap(),
        ],
    );

    let d_batch_path = work.path().join("d.batch.json");
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "0",
            "--grant-file",
            d_grant_path.to_str().unwrap(),
            "--out",
            d_batch_path.to_str().unwrap(),
        ],
    );

    let d_serve = Serve::start(d_dir.path(), "127.0.0.1:0", &["--wire-v2"]);
    let d_addr = d_serve.endpoint().to_owned();
    let push_d = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &d_id.device_id(),
            "--epoch-batch-file",
            d_batch_path.to_str().unwrap(),
            "--grant-file",
            d_grant_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{d_addr}"),
        ],
    );
    assert_eq!(push_d["delivered"], true);
    assert_eq!(push_d["sent_secret"], false);
    assert_eq!(push_d["secret_withheld"], "r11_paired_operator");
    d_serve.wait_matching("group_v2_epoch_batch_ingested", |e| e["group_id"] == gid);
    d_serve.wait_matching("group_v2_quorum_grant_ingested", |e| e["group_id"] == gid);
    d_serve.stop();
    let d_show = run_ok(d_dir.path(), &["group", "v2", "show", &gid]);
    assert!(d_show["edge_bootstrap_rv_seq"].is_null());

    // Start root serve and verify C -> root send, root -> B broadcast/sync, and --redact-logs.
    let root_serve = Serve::start(root_dir.path(), &root_addr, &["--wire-v2"]);
    let send_c = run_ok(
        c_dir.path(),
        &[
            "group",
            "v2",
            "send",
            &gid,
            "--peer",
            &root_id.device_id(),
            "--message",
            "hello-from-spoke",
        ],
    );
    assert_eq!(send_c["delivered"], true);
    let data_ev = root_serve.wait_matching("group_v2_data", |e| e["group_id"] == gid);
    assert_eq!(data_ev["sender_device_id"], c_id.device_id());
    assert_eq!(data_ev["utf8"], "hello-from-spoke");

    let bcast = run_ok(
        root_dir.path(),
        &["group", "v2", "broadcast", &gid, "--message", "root-bcast"],
    );
    assert!(
        bcast["delivered"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == b_id.device_id().as_str())
    );
    let b_data = b_serve.wait_matching("group_v2_data", |e| e["group_id"] == gid);
    assert_eq!(b_data["utf8"], "root-bcast");

    let synced = run_ok(root_dir.path(), &["group", "v2", "sync", &gid]);
    assert_eq!(synced["root_epoch"], 1);
    assert_eq!(synced["seq"], 2);
    root_serve.stop();

    let redacted_serve = Serve::start(root_dir.path(), &root_addr, &["--wire-v2", "--redact-logs"]);
    run_ok(
        c_dir.path(),
        &[
            "group",
            "v2",
            "send",
            &gid,
            "--peer",
            &root_id.device_id(),
            "--message",
            "top-secret-payload",
        ],
    );
    let red_ev = redacted_serve.wait_matching("group_v2_data", |e| e["group_id"] == gid);
    assert_eq!(red_ev["utf8"], "<redacted>");

    // Sign and assemble a CRL revoking spoke C and inline mesh B, ingest on root, verify pins & fail-closed send.
    let mut revoked_devices = vec![b_id.device_id(), c_id.device_id()];
    revoked_devices.sort();
    let crl_unsigned = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64,
        root_epoch: 1,
        seq: 1,
        revoked_devices,
        revoked_nonces: Vec::new(),
        ts: rfc3339(now + 2),
    };
    let crl_u_path = work.path().join("crl.unsigned.json");
    let crl_sig_path = work.path().join("crl.sig.json");
    let crl_path = work.path().join("crl.signed.json");
    write_json(&crl_u_path, &crl_unsigned);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "sign-crl",
            "--proposal-file",
            crl_u_path.to_str().unwrap(),
            "--out",
            crl_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-crl",
            "--proposal-file",
            crl_u_path.to_str().unwrap(),
            "--share-file",
            crl_sig_path.to_str().unwrap(),
            "--out",
            crl_path.to_str().unwrap(),
        ],
    );
    let crl_ing = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-crl",
            "--file",
            crl_path.to_str().unwrap(),
        ],
    );
    assert_eq!(crl_ing["seq"], 1);

    let pins = run_ok(root_dir.path(), &["group", "v2", "pins", &gid]);
    let pin_ids: Vec<&str> = pins["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["device_id"].as_str().unwrap())
        .collect();
    assert!(!pin_ids.contains(&b_id.device_id().as_str()));
    assert!(!pin_ids.contains(&c_id.device_id().as_str()));
    assert!(pin_ids.contains(&root_id.device_id().as_str()));

    let revoked_send = run(
        c_dir.path(),
        &[
            "group",
            "v2",
            "send",
            &gid,
            "--peer",
            &root_id.device_id(),
            "--message",
            "should-fail",
            "--timeout",
            "3",
        ],
    );
    assert!(
        !revoked_send.status.success(),
        "revoked spoke send must fail closed"
    );

    // group show <v2_gid> delegates cleanly to v2 show.
    let delegated = run_ok(root_dir.path(), &["group", "show", &gid]);
    assert_eq!(delegated["group_id"], gid);
    assert_eq!(delegated["local_mode"], "root");
    assert_eq!(delegated["manifest"]["seq"], 2);

    redacted_serve.stop();
    b_serve.stop();
}

#[test]
fn conformance_peer_group_v2_round_trip() {
    let root_dir = TempDir::new().expect("peer root dir");
    let mesh_dir = TempDir::new().expect("peer mesh dir");

    let mut root = PeerProc::spawn();
    let mut mesh = PeerProc::spawn();

    let root_init = root.call_ok(serde_json::json!({
        "op": "init",
        "state_dir": root_dir.path(),
    }));
    let mesh_init = mesh.call_ok(serde_json::json!({
        "op": "init",
        "state_dir": mesh_dir.path(),
    }));
    let root_id = root_init["device_id"].as_str().unwrap().to_owned();
    let mesh_id = mesh_init["device_id"].as_str().unwrap().to_owned();

    let root_ep = free_addr();
    let init_single = root.call_ok(serde_json::json!({
        "op": "group_v2_init_single",
        "name": "peer-test",
        "min_wire_version": 2,
        "endpoints": [format!("direct:{root_ep}")],
    }));
    let gid = init_single["group_id"].as_str().unwrap().to_owned();
    let gh_b64 = init_single["genesis_hash"].as_str().unwrap().to_owned();
    let m1: GroupManifestV2 = serde_json::from_value(init_single["manifest"].clone()).unwrap();

    // Build a seq=2 manifest including both root and mesh so root can open a listening pool.
    let root_ep_id = load_id(root_dir.path());
    let mesh_ep_id = load_id(mesh_dir.path());
    let gh = tendril_core::crypto::b64url_decode_array::<32>(&gh_b64).unwrap();
    let rv_key = random_bytes::<32>().unwrap();
    let edge_key = *derive_edge_bootstrap(&rv_key, &gh, &gid).unwrap();
    let now = now_unix();
    let mut members = vec![
        member_of(
            &root_ep_id,
            "root",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{root_ep}")],
        ),
        member_of(&mesh_ep_id, "mesh", GroupMemberMode::Mesh, &gid, Vec::new()),
    ];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "peer-test".to_owned(),
        seq: 2,
        root_epoch: 1,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: m1.expires_at,
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root_id.clone(),
            votes: 1,
        }],
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        members,
        revoked_members: Vec::new(),
    };
    let share = root.call_ok(serde_json::json!({
        "op": "group_v2_prepare_sign_manifest",
        "proposal": m2_body,
    }))["share"]
        .clone();
    let manifest = root.call_ok(serde_json::json!({
        "op": "group_v2_assemble_manifest",
        "proposal": m2_body,
        "shares": [share],
    }))["manifest"]
        .clone();
    root.call_ok(serde_json::json!({
        "op": "group_v2_ingest_manifest",
        "manifest": manifest,
    }));
    let m1_val = init_single["manifest"].clone();
    mesh.call_ok(serde_json::json!({
        "op": "group_v2_pin_genesis",
        "genesis_hash_b64": gh_b64,
    }));
    mesh.call_ok(serde_json::json!({
        "op": "group_v2_ingest_epoch_batch",
        "batch": {
            "v": GROUP_V2_VERSION,
            "group_id": gid,
            "epoch_manifests": [m1_val],
            "tip": manifest,
        },
    }));

    let root_store = StateStore::open_or_create(root_dir.path()).expect("root store");
    let mesh_store = StateStore::open_or_create(mesh_dir.path()).expect("mesh store");
    group_v2_install_secrets(
        &root_store,
        &gid,
        &root_id,
        &root_id,
        root_ep_id.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key, 2),
        now + 1,
    )
    .expect("install root seq=2 secret");
    group_v2_install_secrets(
        &mesh_store,
        &gid,
        &root_id,
        &mesh_id,
        mesh_ep_id.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key, 2),
        now + 1,
    )
    .expect("install mesh seq=2 secret");

    let open_root = root.call_ok(serde_json::json!({
        "op": "group_v2_open_pool",
        "group_id": gid,
        "listen_direct": root_ep,
    }));
    assert_eq!(open_root["direct_endpoint"], root_ep);
    mesh.call_ok(serde_json::json!({
        "op": "group_v2_open_pool",
        "group_id": gid,
    }));

    let sent = mesh.call_ok(serde_json::json!({
        "op": "group_v2_send",
        "group_id": gid,
        "peer_device_id": root_id,
        "data_utf8": "conformance-ping",
    }));
    assert_eq!(sent["delivered"], true);

    let ev = root.call_ok(serde_json::json!({
        "op": "group_v2_poll_event",
        "group_id": gid,
        "timeout_ms": 5000,
    }));
    assert_eq!(ev["event"], "app_data");
    assert_eq!(ev["sender_device_id"], mesh_id);
    assert_eq!(ev["utf8"], "conformance-ping");

    let pins = root.call_ok(serde_json::json!({
        "op": "group_v2_pins",
        "group_id": gid,
    }));
    assert_eq!(pins["pins"].as_array().unwrap().len(), 2);

    assert_eq!(
        mesh.call_ok(serde_json::json!({
            "op": "group_v2_close_pool",
            "group_id": gid,
        }))["closed"],
        true
    );
    assert_eq!(
        root.call_ok(serde_json::json!({
            "op": "group_v2_close_pool",
            "group_id": gid,
        }))["closed"],
        true
    );
    root.call_ok(serde_json::json!({ "op": "shutdown" }));
    mesh.call_ok(serde_json::json!({ "op": "shutdown" }));
}

#[test]
fn group_v2_security_regressions_negative_cases() {
    let work = TempDir::new().expect("work dir");
    let root_dir = TempDir::new().expect("root dir");
    let b_dir = TempDir::new().expect("b dir");
    let op_dir = TempDir::new().expect("op dir");

    let (root_addr, b_addr) = (free_addr(), free_addr());
    let root_info = run_ok(root_dir.path(), &["init"]);
    let enroll_serve = Serve::start(root_dir.path(), "127.0.0.1:0", &["--allow-enroll"]);
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, b_dir.path());
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, op_dir.path());
    enroll_serve.stop();

    let root_id = load_id(root_dir.path());
    let b_id = load_id(b_dir.path());
    let op_id = load_id(op_dir.path());

    let init_out = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "init-single",
            "--name",
            "sec",
            "--wire-v2",
            "--endpoint",
            &format!("direct:{root_addr}"),
        ],
    );
    let gid = init_out["group_id"].as_str().unwrap().to_owned();
    let gh_b64 = init_out["genesis_hash"].as_str().unwrap().to_owned();
    let gh = tendril_core::crypto::b64url_decode_array::<32>(&gh_b64).unwrap();
    let m1: GroupManifestV2 = serde_json::from_value(init_out["manifest"].clone()).unwrap();
    let now = now_unix();

    // 1. export-epoch-batch fails closed when from_epoch > tip.root_epoch.
    let bad_export = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &gid,
            "--from-epoch",
            "99",
        ],
    );
    assert!(
        !bad_export.status.success(),
        "export-epoch-batch with from_epoch > tip must fail closed"
    );

    // 2. ingest-grant rejects --bound-mesh and --unbound-paired together (clap conflict).
    let dummy_grant = work.path().join("dummy.grant.json");
    std::fs::write(&dummy_grant, b"{}").unwrap();
    let bad_grant_flags = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-grant",
            "--file",
            dummy_grant.to_str().unwrap(),
            "--sender",
            &root_id.device_id(),
            "--bound-mesh",
            "--unbound-paired",
        ],
    );
    assert!(
        !bad_grant_flags.status.success(),
        "ingest-grant with both --bound-mesh and --unbound-paired must fail"
    );

    // 3. ingest-manifest strictly rejects unknown fields and explicit JSON null.
    let mut unknown_field_val = init_out["manifest"].clone();
    unknown_field_val["extra_bogus"] = serde_json::Value::Bool(true);
    let unknown_field_path = work.path().join("m1.unknown.json");
    write_json(&unknown_field_path, &unknown_field_val);
    let res_unknown = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            unknown_field_path.to_str().unwrap(),
        ],
    );
    assert!(
        !res_unknown.status.success(),
        "ingest-manifest must reject unknown fields"
    );

    let mut null_field_val = init_out["manifest"].clone();
    null_field_val["prev_epoch_hash"] = serde_json::Value::Null;
    let null_field_path = work.path().join("m1.null.json");
    write_json(&null_field_path, &null_field_val);
    let res_null = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            null_field_path.to_str().unwrap(),
        ],
    );
    assert!(
        !res_null.status.success(),
        "ingest-manifest must reject explicit JSON null"
    );

    // 4. write_bytes_if_requested refuses to overwrite a symlink.
    #[cfg(unix)]
    {
        let target_path = work.path().join("real-target.json");
        std::fs::write(&target_path, b"untouched").unwrap();
        let link_path = work.path().join("symlink-out.json");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        let m1_u = m1.unsigned();
        let m1_u_path = work.path().join("m1.unsigned.json");
        let m1_sig_path = work.path().join("m1.sig.json");
        write_json(&m1_u_path, &m1_u);
        write_json(&m1_sig_path, &m1.sigs[0]);
        let sym_res = run(
            root_dir.path(),
            &[
                "group",
                "v2",
                "assemble-manifest",
                "--proposal-file",
                m1_u_path.to_str().unwrap(),
                "--share-file",
                m1_sig_path.to_str().unwrap(),
                "--out",
                link_path.to_str().unwrap(),
            ],
        );
        assert!(
            !sym_res.status.success(),
            "assemble-manifest --out must refuse symlink overwrite"
        );
        assert_eq!(std::fs::read(&target_path).unwrap(), b"untouched");
    }

    // 5. Advance to seq=2 with inline mesh B, then test revoking CRL & revoking manifest on push-admin --send-secrets.
    let rv_key_2 = random_bytes::<32>().unwrap();
    let edge_key_2 = *derive_edge_bootstrap(&rv_key_2, &gh, &gid).unwrap();
    let mut members_2 = vec![
        member_of(
            &root_id,
            "root",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{root_addr}")],
        ),
        member_of(
            &b_id,
            "mesh-b",
            GroupMemberMode::Mesh,
            &gid,
            vec![format!("direct:{b_addr}")],
        ),
    ];
    members_2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "sec".to_owned(),
        seq: 2,
        root_epoch: 1,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: m1.expires_at.clone(),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root_id.device_id(),
            votes: 1,
        }],
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key_2).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key_2).unwrap()),
        members: members_2,
        revoked_members: Vec::new(),
    };
    let m2_u_path = work.path().join("sec.m2.unsigned.json");
    let m2_sig_path = work.path().join("sec.m2.sig.json");
    let m2_path = work.path().join("sec.m2.signed.json");
    write_json(&m2_u_path, &m2_body);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_u_path.to_str().unwrap(),
            "--out",
            m2_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m2_u_path.to_str().unwrap(),
            "--share-file",
            m2_sig_path.to_str().unwrap(),
            "--out",
            m2_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            m2_path.to_str().unwrap(),
        ],
    );
    let root_store = StateStore::open_or_create(root_dir.path()).unwrap();
    group_v2_install_secrets(
        &root_store,
        &gid,
        &root_id.device_id(),
        &root_id.device_id(),
        root_id.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key_2, 2),
        now + 1,
    )
    .unwrap();

    // 5a. Forged/tampered --grant-file claiming mode="spoke" for Roster-paired operator must fail closed.
    let op_grant_u = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 1,
        subject: op_id.device_id(),
        mode: GroupMemberMode::Operator,
        subject_static_pub: b64url_encode(op_id.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&random_bytes::<16>().unwrap()),
    };
    let op_grant_u_path = work.path().join("op.grant.unsigned.json");
    let op_grant_sig_path = work.path().join("op.grant.sig.json");
    let op_grant_path = work.path().join("op.grant.signed.json");
    write_json(&op_grant_u_path, &op_grant_u);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            op_grant_u_path.to_str().unwrap(),
            "--out",
            op_grant_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-grant",
            "--proposal-file",
            op_grant_u_path.to_str().unwrap(),
            "--share-file",
            op_grant_sig_path.to_str().unwrap(),
            "--out",
            op_grant_path.to_str().unwrap(),
        ],
    );
    let mut forged_grant: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&op_grant_path).unwrap()).unwrap();
    forged_grant["mode"] = serde_json::Value::String("spoke".to_owned());
    let forged_grant_path = work.path().join("op.grant.forged.json");
    write_json(&forged_grant_path, &forged_grant);
    let forged_push = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &op_id.device_id(),
            "--grant-file",
            forged_grant_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{b_addr}"),
        ],
    );
    assert!(
        !forged_push.status.success(),
        "forged grant claiming mode=spoke must fail closed before sending 0x0F"
    );
    let forged_err = String::from_utf8_lossy(&forged_push.stderr).to_lowercase();
    assert!(
        forged_err.contains("signature") || forged_err.contains("grant"),
        "expected grant verification refusal, got: {forged_err}"
    );

    // 5b. Un-ingested revoking --crl-file passed with --send-secrets must fail closed.
    let crl_u = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 1,
        seq: 1,
        revoked_devices: vec![b_id.device_id()],
        revoked_nonces: Vec::new(),
        ts: rfc3339(now + 2),
    };
    let crl_u_path = work.path().join("revoke-b.crl.unsigned.json");
    let crl_sig_path = work.path().join("revoke-b.crl.sig.json");
    let crl_path = work.path().join("revoke-b.crl.signed.json");
    write_json(&crl_u_path, &crl_u);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "sign-crl",
            "--proposal-file",
            crl_u_path.to_str().unwrap(),
            "--out",
            crl_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-crl",
            "--proposal-file",
            crl_u_path.to_str().unwrap(),
            "--share-file",
            crl_sig_path.to_str().unwrap(),
            "--out",
            crl_path.to_str().unwrap(),
        ],
    );
    let rev_crl_push = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &b_id.device_id(),
            "--crl-file",
            crl_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{b_addr}"),
        ],
    );
    assert!(
        !rev_crl_push.status.success(),
        "un-ingested revoking CRL with --send-secrets must fail closed"
    );
    let rev_crl_err = String::from_utf8_lossy(&rev_crl_push.stderr);
    assert!(
        rev_crl_err.contains("revokes target peer"),
        "expected revoking CRL refusal, got: {rev_crl_err}"
    );

    // 5c. Un-ingested revoking --manifest-file passed with --send-secrets must fail closed.
    let rv_key_3 = random_bytes::<32>().unwrap();
    let edge_key_3 = *derive_edge_bootstrap(&rv_key_3, &gh, &gid).unwrap();
    let mut m3_body = m2_body;
    m3_body.seq = 3;
    m3_body.rv_seq = 3;
    m3_body.rendezvous_key_hash = Some(rendezvous_key_hash_b64url(&gid, &rv_key_3).unwrap());
    m3_body.edge_bootstrap_hash = Some(edge_bootstrap_hash_b64url(&gid, &edge_key_3).unwrap());
    m3_body.revoked_members = vec![b_id.device_id()];
    m3_body.members.retain(|m| m.device_id != b_id.device_id());
    let m3_u_path = work.path().join("sec.m3.unsigned.json");
    let m3_sig_path = work.path().join("sec.m3.sig.json");
    let m3_path = work.path().join("sec.m3.signed.json");
    write_json(&m3_u_path, &m3_body);
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m3_u_path.to_str().unwrap(),
            "--out",
            m3_sig_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m3_u_path.to_str().unwrap(),
            "--share-file",
            m3_sig_path.to_str().unwrap(),
            "--out",
            m3_path.to_str().unwrap(),
        ],
    );
    let rev_m_push = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &b_id.device_id(),
            "--manifest-file",
            m3_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{b_addr}"),
        ],
    );
    assert!(
        !rev_m_push.status.success(),
        "un-ingested revoking manifest with --send-secrets must fail closed"
    );
    let rev_m_err = String::from_utf8_lossy(&rev_m_push.stderr);
    assert!(
        rev_m_err.contains("refusing --send-secrets"),
        "expected revoking manifest refusal, got: {rev_m_err}"
    );

    // 6. push-admin without --p2p skips stored iroh:// route.
    let fake_iroh = format!("iroh://{}", "00".repeat(32));
    root_store
        .update_roster_with_state(|roster| {
            let key = roster
                .entries()
                .find(|(_, e)| e.device_id == b_id.device_id())
                .expect("b roster entry")
                .0
                .clone();
            roster.clear_routes(&key, None)?;
            roster.set_routes(
                &key,
                vec![OperatorEndpoint {
                    hint: fake_iroh.clone(),
                    relay_key: None,
                }],
            )?;
            Ok(())
        })
        .unwrap();
    let skip_p2p = run(
        root_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &b_id.device_id(),
            "--manifest-file",
            m2_path.to_str().unwrap(),
            "--timeout",
            "2",
        ],
    );
    assert!(
        !skip_p2p.status.success(),
        "stored iroh:// route without --p2p must fail"
    );
    let skip_err = String::from_utf8_lossy(&skip_p2p.stderr);
    assert!(
        skip_err.contains("--p2p is not enabled"),
        "expected p2p gate message, got: {skip_err}"
    );

    // 7. Expired local manifest refuses push-admin --send-secrets.
    let exp_dir = TempDir::new().expect("exp dir");
    let exp_info = run_ok(exp_dir.path(), &["init"]);
    let exp_root_id = load_id(exp_dir.path());
    let exp_serve = Serve::start(exp_dir.path(), "127.0.0.1:0", &["--allow-enroll"]);
    let exp_peer = TempDir::new().expect("exp peer");
    enroll_with_root(exp_dir.path(), &exp_info, &exp_serve, exp_peer.path());
    exp_serve.stop();
    let exp_peer_id = load_id(exp_peer.path());
    let exp_init = run_ok(
        exp_dir.path(),
        &[
            "group",
            "v2",
            "init-single",
            "--name",
            "expiring",
            "--wire-v2",
            "--ttl-secs",
            "1",
        ],
    );
    let exp_gid = exp_init["group_id"].as_str().unwrap().to_owned();
    let exp_m_path = work.path().join("exp.m1.json");
    write_json(&exp_m_path, &exp_init["manifest"]);
    std::thread::sleep(Duration::from_millis(2100));
    let exp_push = run(
        exp_dir.path(),
        &[
            "group",
            "v2",
            "push-admin",
            "--peer",
            &exp_peer_id.device_id(),
            "--manifest-file",
            exp_m_path.to_str().unwrap(),
            "--send-secrets",
            "--endpoint",
            &format!("direct:{b_addr}"),
        ],
    );
    assert!(
        !exp_push.status.success(),
        "expired local manifest ({exp_gid} owned by {}) must refuse --send-secrets",
        exp_root_id.device_id()
    );
    let exp_err = String::from_utf8_lossy(&exp_push.stderr).to_lowercase();
    assert!(
        exp_err.contains("expired"),
        "expected expired manifest refusal, got: {exp_err}"
    );
}

#[tokio::test]
async fn group_v2_push_admin_does_not_leak_relay_auth_to_stored_routes() {
    let work = TempDir::new().expect("work dir");
    let root_dir = TempDir::new().expect("root dir");
    let b_dir = TempDir::new().expect("b dir");

    let secret_bytes = b"s7-v2-relay-hmac-secret";
    let secret_path = work.path().join("relay-hmac.secret");
    std::fs::write(&secret_path, secret_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let root_info = run_ok(root_dir.path(), &["init"]);
    let enroll_serve = Serve::start(root_dir.path(), "127.0.0.1:0", &["--allow-enroll"]);
    enroll_with_root(root_dir.path(), &root_info, &enroll_serve, b_dir.path());
    enroll_serve.stop();

    let root_id = load_id(root_dir.path());
    let b_id = load_id(b_dir.path());
    let shared_v2 = V2PeerSecrets::new([0x31; 32], [0x32; 32]);
    let root_store = StateStore::open_or_create(root_dir.path()).unwrap();
    let b_store = StateStore::open_or_create(b_dir.path()).unwrap();

    let relay = RelayServer::bind(RelayConfig {
        host: "127.0.0.1".to_owned(),
        auth_secret: Some(Zeroizing::new(secret_bytes.to_vec())),
        auth_scope: RelayAuthScope::All,
        ..RelayConfig::default()
    })
    .await
    .expect("bind gated relay");
    let relay_handle = relay.spawn();
    let relay_v1_url = relay_handle.ws_url();
    let relay_v2_url = relay_handle.ws_v2_url();
    let relay_origin = relay_v2_url
        .strip_suffix("/v2/relay")
        .expect("v2 relay url suffix")
        .to_owned();

    let route_now = now_unix();
    let signed_relay_set = RouteSet::sign(&b_id, 1, route_now, vec![relay_v2_url.clone()])
        .expect("sign b relay route set");
    root_store
        .update_roster_with_state(|roster| {
            let b_key = roster
                .entries()
                .find(|(_, e)| e.device_id == b_id.device_id())
                .expect("b entry on root")
                .0
                .clone();
            roster.upgrade_peer_to_v2(&b_key, shared_v2.clone())?;
            roster.clear_routes(&b_key, None)?;
            roster.apply_route_announcement(&b_key, &signed_relay_set, route_now)?;
            Ok(())
        })
        .unwrap();
    b_store
        .update_roster_with_state(|roster| {
            let root_key = roster
                .entries()
                .find(|(_, e)| e.device_id == root_id.device_id())
                .expect("root entry on b")
                .0
                .clone();
            roster.upgrade_peer_to_v2(&root_key, shared_v2)?;
            Ok(())
        })
        .unwrap();

    let init_out = run_ok(
        root_dir.path(),
        &[
            "group",
            "v2",
            "init-single",
            "--name",
            "relay-auth-gate",
            "--wire-v2",
        ],
    );
    let gid = init_out["group_id"].as_str().unwrap().to_owned();
    let m1_path = work.path().join("relay.m1.json");
    write_json(&m1_path, &init_out["manifest"]);

    let b_dir_path = b_dir.path().to_path_buf();
    let root_dir_path = root_dir.path().to_path_buf();
    let secret_path_c = secret_path.clone();
    let m1_path_c = m1_path.clone();
    let b_dev_id = b_id.device_id();
    tokio::task::spawn_blocking(move || {
        let b_serve = Serve::start(
            &b_dir_path,
            "127.0.0.1:0",
            &[
                "--wire-v2",
                "--relay",
                &relay_v1_url,
                "--relay-host",
                "127.0.0.1",
                "--relay-v2",
                "--relay-auth-secret-file",
                secret_path_c.to_str().unwrap(),
            ],
        );
        // Wait for /v2/relay listener registration before dialing.
        std::thread::sleep(Duration::from_millis(400));

        // Stored peer route without --endpoint or --relay-auth-origin must NOT receive relay_auth.
        let leaked_attempt = run(
            &root_dir_path,
            &[
                "group",
                "v2",
                "push-admin",
                "--peer",
                &b_dev_id,
                "--manifest-file",
                m1_path_c.to_str().unwrap(),
                "--relay-auth-secret-file",
                secret_path_c.to_str().unwrap(),
                "--timeout",
                "5",
            ],
        );
        assert!(
            !leaked_attempt.status.success(),
            "stored peer route must not receive relay_auth credentials"
        );
        let err_text = String::from_utf8_lossy(&leaked_attempt.stderr);
        assert!(
            err_text.contains("relay_auth") || err_text.contains("auth"),
            "expected relay auth refusal, got: {err_text}"
        );

        // Passing explicit --relay-auth-origin allows stored peer route to use relay_auth.
        let allowed_origin = run_ok(
            &root_dir_path,
            &[
                "group",
                "v2",
                "push-admin",
                "--peer",
                &b_dev_id,
                "--manifest-file",
                m1_path_c.to_str().unwrap(),
                "--relay-auth-secret-file",
                secret_path_c.to_str().unwrap(),
                "--relay-auth-origin",
                &relay_origin,
                "--timeout",
                "5",
            ],
        );
        assert_eq!(allowed_origin["delivered"], true);

        // Passing explicit --endpoint also succeeds.
        let allowed_ep = run_ok(
            &root_dir_path,
            &[
                "group",
                "v2",
                "push-admin",
                "--peer",
                &b_dev_id,
                "--manifest-file",
                m1_path_c.to_str().unwrap(),
                "--relay-auth-secret-file",
                secret_path_c.to_str().unwrap(),
                "--endpoint",
                &relay_v2_url,
                "--timeout",
                "5",
            ],
        );
        assert_eq!(allowed_ep["delivered"], true);
        let _ = gid;
        b_serve.stop();
    })
    .await
    .expect("relay auth gate task");
}

fn run_ok_with_stderr(state_dir: &Path, args: &[&str]) -> (serde_json::Value, serde_json::Value) {
    let out = run(state_dir, args);
    assert!(
        out.status.success(),
        "{args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{args:?} stdout not json ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    let stderr_json = serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
        panic!(
            "{args:?} stderr not json ({e}): {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (stdout_json, stderr_json)
}

#[test]
fn group_v2_multi_root_derive_recovery_ceremony_and_signer_checks() {
    let work = TempDir::new().expect("work dir");
    let r1_dir = TempDir::new().expect("r1 dir");
    let r2_dir = TempDir::new().expect("r2 dir");
    let r3_dir = TempDir::new().expect("r3 dir");
    let r4_dir = TempDir::new().expect("r4 dir");
    let rec1_dir = TempDir::new().expect("rec1 dir");
    let rec2_dir = TempDir::new().expect("rec2 dir");
    let rec3_dir = TempDir::new().expect("rec3 dir");

    for dir in [
        r1_dir.path(),
        r2_dir.path(),
        r3_dir.path(),
        r4_dir.path(),
        rec1_dir.path(),
        rec2_dir.path(),
        rec3_dir.path(),
    ] {
        run_ok(dir, &["init"]);
    }

    let r1 = load_id(r1_dir.path());
    let r2 = load_id(r2_dir.path());
    let r3 = load_id(r3_dir.path());
    let r4 = load_id(r4_dir.path());
    let rec1 = load_id(rec1_dir.path());
    let rec2 = load_id(rec2_dir.path());
    let rec3 = load_id(rec3_dir.path());

    // 1. Derive recovery commitment and genesis hash through CLI subcommands.
    let mut rec_roots_1: Vec<GenesisRoot> = [&rec1, &rec2, &rec3]
        .into_iter()
        .map(|id| GenesisRoot {
            device_id: id.device_id(),
            signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
            votes: 1,
        })
        .collect();
    rec_roots_1.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let rec_anchor_1 = RecoveryAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&random_bytes::<16>().expect("rec salt 1")),
        threshold: 2,
        recovery_roots: rec_roots_1,
    };
    let rec_anchor_1_path = work.path().join("recovery.anchor.1.json");
    write_json(&rec_anchor_1_path, &rec_anchor_1);

    let derived_rec_1 = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "derive-recovery",
            "--anchor-file",
            rec_anchor_1_path.to_str().unwrap(),
        ],
    );
    let rc1_b64 = derived_rec_1["recovery_commitment"]
        .as_str()
        .expect("rc1")
        .to_owned();
    assert_eq!(
        rc1_b64,
        b64url_encode(&derive_recovery_commitment(&rec_anchor_1).expect("core rc1"))
    );

    // Invalid recovery anchor (threshold not strict majority) must fail validation.
    let mut bad_rec_anchor = rec_anchor_1.clone();
    bad_rec_anchor.threshold = 1;
    let bad_rec_path = work.path().join("recovery.anchor.bad.json");
    write_json(&bad_rec_path, &bad_rec_anchor);
    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "derive-recovery",
                "--anchor-file",
                bad_rec_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "derive-recovery must reject non-majority threshold"
    );

    let mut initial_roots: Vec<GenesisRoot> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| GenesisRoot {
            device_id: id.device_id(),
            signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
            votes: 1,
        })
        .collect();
    initial_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let genesis_anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&random_bytes::<16>().expect("gen salt")),
        threshold: 2,
        initial_roots,
        recovery_commitment: Some(rc1_b64.clone()),
    };
    let genesis_anchor_path = work.path().join("genesis.anchor.json");
    write_json(&genesis_anchor_path, &genesis_anchor);

    let derived_gen = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "derive-genesis",
            "--anchor-file",
            genesis_anchor_path.to_str().unwrap(),
        ],
    );
    let gh_b64 = derived_gen["genesis_hash"]
        .as_str()
        .expect("gh_b64")
        .to_owned();
    let gid = derived_gen["group_id"].as_str().expect("gid").to_owned();
    let gh = derive_genesis_hash(&genesis_anchor).expect("core gh");
    assert_eq!(gh_b64, b64url_encode(&gh));
    assert_eq!(gid, group_id_from_genesis_hash(&gh));

    // Invalid genesis anchor (bad salt length) must fail validation.
    let mut bad_gen_anchor = genesis_anchor.clone();
    bad_gen_anchor.salt = b64url_encode(&[1u8; 8]);
    let bad_gen_path = work.path().join("genesis.anchor.bad.json");
    write_json(&bad_gen_path, &bad_gen_anchor);
    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "derive-genesis",
                "--anchor-file",
                bad_gen_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "derive-genesis must reject invalid salt"
    );

    for dir in [r1_dir.path(), r2_dir.path(), r3_dir.path(), r4_dir.path()] {
        run_ok(
            dir,
            &["group", "v2", "pin-genesis", "--genesis-hash", &gh_b64],
        );
    }

    // 2. Build, validate, sign, assemble, and ingest epoch-1 manifest (r4 inline mesh).
    let now = now_unix();
    let rv_key_1 = random_bytes::<32>().expect("rv key 1");
    let edge_key_1 = *derive_edge_bootstrap(&rv_key_1, &gh, &gid).expect("edge key 1");
    let mut roots_e1: Vec<GroupRootV2> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| GroupRootV2 {
            device_id: id.device_id(),
            votes: 1,
        })
        .collect();
    roots_e1.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut members_e1 = vec![
        member_of(&r1, "r1", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r2, "r2", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r3, "r3", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r4, "r4", GroupMemberMode::Mesh, &gid, Vec::new()),
    ];
    members_e1.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let root_pubs_e1: BTreeMap<String, String> = [&r1, &r2, &r3]
        .into_iter()
        .map(|id| (id.device_id(), id.signing_key().public_key().to_b64url()))
        .collect();

    let m1_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "recovery-council".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots: roots_e1,
        genesis: Some(genesis_anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_pubs_e1),
        recovery_commitment: Some(rc1_b64),
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key_1).expect("rv hash 1")),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key_1).expect("edge 1")),
        members: members_e1,
        revoked_members: Vec::new(),
    };
    let m1_path = work.path().join("rec.m1.unsigned.json");
    write_json(&m1_path, &m1_body);

    let m1_bytes = manifest_v2_signed_bytes(&m1_body).expect("m1 signed bytes");
    let m1_hash_hex = hex_lower(&epoch_hash_from_signed_bytes(&m1_bytes));
    let val_e1 = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "validate-proposal",
            "--proposal-file",
            m1_path.to_str().unwrap(),
        ],
    );
    assert_eq!(val_e1["proposal_hash"], m1_hash_hex);
    assert_eq!(val_e1["group_id"], gid);
    assert_eq!(val_e1["root_epoch"], 1);
    assert_eq!(val_e1["seq"], 1);

    let r1_sig1 = work.path().join("rec.r1.e1.sig.json");
    let r2_sig1 = work.path().join("rec.r2.e1.sig.json");
    let (r1_share_out, r1_digest) = run_ok_with_stderr(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--out",
            r1_sig1.to_str().unwrap(),
        ],
    );
    let _: QuorumSignature =
        serde_json::from_value(r1_share_out).expect("pure QuorumSignature stdout");
    let _: QuorumSignature =
        serde_json::from_slice(&std::fs::read(&r1_sig1).unwrap()).expect("pure QuorumSignature");
    assert_eq!(r1_digest["proposal_hash"], m1_hash_hex);
    assert_eq!(r1_digest["group_id"], gid);
    assert_eq!(r1_digest["root_epoch"], 1);
    assert_eq!(r1_digest["seq"], 1);
    assert_eq!(r1_digest["rv_seq"], 1);
    assert_eq!(val_e1["rv_seq"], 1);

    run_ok_with_stderr(
        r2_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--out",
            r2_sig1.to_str().unwrap(),
        ],
    );

    let m1_signed_path = work.path().join("rec.m1.signed.json");
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m1_path.to_str().unwrap(),
            "--share-file",
            r1_sig1.to_str().unwrap(),
            "--share-file",
            r2_sig1.to_str().unwrap(),
            "--out",
            m1_signed_path.to_str().unwrap(),
        ],
    );
    for dir in [r1_dir.path(), r2_dir.path(), r3_dir.path(), r4_dir.path()] {
        let ing = run_ok(
            dir,
            &[
                "group",
                "v2",
                "ingest-manifest",
                "--file",
                m1_signed_path.to_str().unwrap(),
            ],
        );
        assert_eq!(ing["status"], "created");
        assert_eq!(ing["root_epoch"], 1);
    }

    // 3. Derive fresh recovery commitment for epoch 2 and run R7 break-glass recovery.
    let mut rec_anchor_2 = rec_anchor_1.clone();
    rec_anchor_2.salt = b64url_encode(&random_bytes::<16>().expect("rec salt 2"));
    let rec_anchor_2_path = work.path().join("recovery.anchor.2.json");
    write_json(&rec_anchor_2_path, &rec_anchor_2);
    let rc2_b64 = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "derive-recovery",
            "--anchor-file",
            rec_anchor_2_path.to_str().unwrap(),
        ],
    )["recovery_commitment"]
        .as_str()
        .expect("rc2")
        .to_owned();

    let rv_key_2 = random_bytes::<32>().expect("rv key 2");
    let edge_key_2 = *derive_edge_bootstrap(&rv_key_2, &gh, &gid).expect("edge key 2");
    let mut roots_e2 = vec![
        GroupRootV2 {
            device_id: r1.device_id(),
            votes: 1,
        },
        GroupRootV2 {
            device_id: r4.device_id(),
            votes: 1,
        },
    ];
    roots_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut members_e2 = vec![
        member_of(&r1, "r1", GroupMemberMode::Root, &gid, Vec::new()),
        member_of(&r4, "r4", GroupMemberMode::Root, &gid, Vec::new()),
    ];
    members_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut revoked_e2 = vec![r2.device_id(), r3.device_id()];
    revoked_e2.sort();

    let recovery_signing_pubs = BTreeMap::from([
        (
            rec1.device_id(),
            rec1.signing_key().public_key().to_b64url(),
        ),
        (
            rec2.device_id(),
            rec2.signing_key().public_key().to_b64url(),
        ),
    ]);
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "recovery-council".to_owned(),
        seq: 2,
        root_epoch: 2,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots: roots_e2,
        genesis: None,
        prev_epoch_hash: Some(b64url_encode(&epoch_hash_from_signed_bytes(&m1_bytes))),
        root_signing_pubs: Some(BTreeMap::from([(
            r4.device_id(),
            r4.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: Some(rc2_b64),
        recovery: Some(GroupRecoveryV2Unsigned {
            anchor: rec_anchor_1,
            signing_pubs: recovery_signing_pubs,
        }),
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key_2).expect("rv hash 2")),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key_2).expect("edge 2")),
        members: members_e2,
        revoked_members: revoked_e2,
    };
    let m2_path = work.path().join("rec.m2.unsigned.json");
    write_json(&m2_path, &m2_body);

    let m2_bytes = manifest_v2_signed_bytes(&m2_body).expect("m2 signed bytes");
    let m2_hash_hex = hex_lower(&epoch_hash_from_signed_bytes(&m2_bytes));
    let m2_rec_hash_hex = hex_lower(&epoch_hash_from_signed_bytes(
        &recovery_signed_bytes_from_manifest(&m2_bytes),
    ));

    let val_e2 = run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "validate-proposal",
            "--proposal-file",
            m2_path.to_str().unwrap(),
        ],
    );
    assert_eq!(val_e2["proposal_hash"], m2_hash_hex);
    assert_eq!(val_e2["group_id"], gid);
    assert_eq!(val_e2["root_epoch"], 2);
    assert_eq!(val_e2["seq"], 2);

    // sign-recovery rejects non-recovery proposals and signers outside recovery_roots.
    assert!(
        !run(
            rec1_dir.path(),
            &[
                "group",
                "v2",
                "sign-recovery",
                "--proposal-file",
                m1_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-recovery must reject non-recovery proposal"
    );
    assert!(
        !run(
            r3_dir.path(),
            &[
                "group",
                "v2",
                "sign-recovery",
                "--proposal-file",
                m2_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-recovery must reject device not in recovery anchor"
    );

    let r1_sig2 = work.path().join("rec.r1.e2.sig.json");
    let r4_sig2 = work.path().join("rec.r4.e2.sig.json");
    let rec1_sig = work.path().join("rec.rec1.e2.sig.json");
    let rec2_sig = work.path().join("rec.rec2.e2.sig.json");
    run_ok_with_stderr(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--out",
            r1_sig2.to_str().unwrap(),
        ],
    );
    run_ok_with_stderr(
        r4_dir.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--out",
            r4_sig2.to_str().unwrap(),
        ],
    );
    let (rec1_share_out, rec1_digest) = run_ok_with_stderr(
        rec1_dir.path(),
        &[
            "group",
            "v2",
            "sign-recovery",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--out",
            rec1_sig.to_str().unwrap(),
        ],
    );
    let _: QuorumSignature =
        serde_json::from_value(rec1_share_out).expect("pure QuorumSignature stdout");
    let _: QuorumSignature =
        serde_json::from_slice(&std::fs::read(&rec1_sig).unwrap()).expect("pure QuorumSignature");
    assert_eq!(rec1_digest["proposal_hash"], m2_rec_hash_hex);
    assert_eq!(rec1_digest["manifest_proposal_hash"], m2_hash_hex);
    assert_eq!(rec1_digest["group_id"], gid);
    assert_eq!(rec1_digest["root_epoch"], 2);
    assert_eq!(rec1_digest["seq"], 2);
    assert_eq!(rec1_digest["rv_seq"], 2);

    run_ok_with_stderr(
        rec2_dir.path(),
        &[
            "group",
            "v2",
            "sign-recovery",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--out",
            rec2_sig.to_str().unwrap(),
        ],
    );

    let m2_signed_path = work.path().join("rec.m2.signed.json");
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            m2_path.to_str().unwrap(),
            "--share-file",
            r1_sig2.to_str().unwrap(),
            "--share-file",
            r4_sig2.to_str().unwrap(),
            "--recovery-share-file",
            rec1_sig.to_str().unwrap(),
            "--recovery-share-file",
            rec2_sig.to_str().unwrap(),
            "--out",
            m2_signed_path.to_str().unwrap(),
        ],
    );

    for dir in [r1_dir.path(), r2_dir.path(), r3_dir.path(), r4_dir.path()] {
        let ing = run_ok(
            dir,
            &[
                "group",
                "v2",
                "ingest-manifest",
                "--file",
                m2_signed_path.to_str().unwrap(),
            ],
        );
        assert_eq!(ing["status"], "updated");
        assert_eq!(ing["root_epoch"], 2);
        assert_eq!(ing["seq"], 2);
    }

    // 4. Verify sign-grant / sign-crl GroupBook checks, --offline bypass, and digest summaries.
    let stale_grant = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 1,
        subject: r3.device_id(),
        mode: GroupMemberMode::Observer,
        subject_static_pub: b64url_encode(r3.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&random_bytes::<16>().expect("grant nonce")),
    };
    let stale_grant_path = work.path().join("stale.grant.unsigned.json");
    write_json(&stale_grant_path, &stale_grant);
    let stale_grant_hash = hex_lower(&epoch_hash_from_signed_bytes(
        &quorum_grant_signed_bytes(&stale_grant).unwrap(),
    ));

    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "sign-grant",
                "--proposal-file",
                stale_grant_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-grant must reject stale root_epoch by default"
    );

    let (off_grant_share, off_grant_digest) = run_ok_with_stderr(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            stale_grant_path.to_str().unwrap(),
            "--offline",
        ],
    );
    let _: QuorumSignature =
        serde_json::from_value(off_grant_share).expect("pure QuorumSignature stdout");
    assert_eq!(off_grant_digest["proposal_hash"], stale_grant_hash);
    assert_eq!(off_grant_digest["group_id"], gid);
    assert_eq!(off_grant_digest["root_epoch"], 1);

    let mut wrong_group_grant = stale_grant.clone();
    wrong_group_grant.group_id = "grp_0000000000000000".to_owned();
    wrong_group_grant.root_epoch = 2;
    let wrong_group_grant_path = work.path().join("wrong.grant.unsigned.json");
    write_json(&wrong_group_grant_path, &wrong_group_grant);
    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "sign-grant",
                "--proposal-file",
                wrong_group_grant_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-grant must reject unknown group_id by default"
    );

    let mut current_grant = stale_grant;
    current_grant.root_epoch = 2;
    let current_grant_path = work.path().join("current.grant.unsigned.json");
    write_json(&current_grant_path, &current_grant);
    assert!(
        !run(
            r2_dir.path(),
            &[
                "group",
                "v2",
                "sign-grant",
                "--proposal-file",
                current_grant_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-grant must reject revoked former root by default"
    );

    let stale_crl = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64,
        root_epoch: 1,
        seq: 1,
        revoked_devices: vec![r3.device_id()],
        revoked_nonces: Vec::new(),
        ts: rfc3339(now + 2),
    };
    let stale_crl_path = work.path().join("stale.crl.unsigned.json");
    write_json(&stale_crl_path, &stale_crl);
    let stale_crl_hash = hex_lower(&epoch_hash_from_signed_bytes(
        &quorum_crl_signed_bytes(&stale_crl).unwrap(),
    ));

    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "sign-crl",
                "--proposal-file",
                stale_crl_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-crl must reject stale root_epoch by default"
    );

    let (off_crl_share, off_crl_digest) = run_ok_with_stderr(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "sign-crl",
            "--proposal-file",
            stale_crl_path.to_str().unwrap(),
            "--offline",
        ],
    );
    let _: QuorumSignature =
        serde_json::from_value(off_crl_share).expect("pure QuorumSignature stdout");
    assert_eq!(off_crl_digest["proposal_hash"], stale_crl_hash);
    assert_eq!(off_crl_digest["group_id"], gid);
    assert_eq!(off_crl_digest["root_epoch"], 1);
    assert_eq!(off_crl_digest["seq"], 1);

    let mut wrong_group_crl = stale_crl;
    wrong_group_crl.group_id = "grp_0000000000000000".to_owned();
    wrong_group_crl.root_epoch = 2;
    let wrong_group_crl_path = work.path().join("wrong.crl.unsigned.json");
    write_json(&wrong_group_crl_path, &wrong_group_crl);
    assert!(
        !run(
            r1_dir.path(),
            &[
                "group",
                "v2",
                "sign-crl",
                "--proposal-file",
                wrong_group_crl_path.to_str().unwrap(),
            ],
        )
        .status
        .success(),
        "sign-crl must reject unknown group_id by default"
    );
}

/// A group with two roots, both required, whose first manifest both of them hold.
struct TwoRoots {
    work: TempDir,
    a: TempDir,
    b: TempDir,
    gid: String,
    opening: GroupManifestV2Unsigned,
}

impl TwoRoots {
    fn new() -> Self {
        let work = TempDir::new().expect("work dir");
        let a_dir = TempDir::new().expect("a dir");
        let b_dir = TempDir::new().expect("b dir");
        run_ok(a_dir.path(), &["init"]);
        run_ok(b_dir.path(), &["init"]);
        let a = load_id(a_dir.path());
        let b = load_id(b_dir.path());
        let mut initial_roots: Vec<GenesisRoot> = [&a, &b]
            .into_iter()
            .map(|id| GenesisRoot {
                device_id: id.device_id(),
                signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
                votes: 1,
            })
            .collect();
        initial_roots.sort_by(|x, y| x.device_id.cmp(&y.device_id));
        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&random_bytes::<16>().expect("salt")),
            threshold: 2,
            initial_roots,
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).expect("genesis hash");
        let gid = group_id_from_genesis_hash(&gh);
        let mut roots: Vec<GroupRootV2> = [&a, &b]
            .into_iter()
            .map(|id| GroupRootV2 {
                device_id: id.device_id(),
                votes: 1,
            })
            .collect();
        roots.sort_by(|x, y| x.device_id.cmp(&y.device_id));
        let mut members = vec![
            member_of(&a, "a", GroupMemberMode::Root, &gid, Vec::new()),
            member_of(&b, "b", GroupMemberMode::Root, &gid, Vec::new()),
        ];
        members.sort_by(|x, y| x.device_id.cmp(&y.device_id));
        let now = now_unix();
        let opening = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "pair".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 0,
            min_wire_version: 1,
            ts: rfc3339(now),
            expires_at: rfc3339(now + 3600),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 2,
            roots,
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(
                [&a, &b]
                    .into_iter()
                    .map(|id| (id.device_id(), id.signing_key().public_key().to_b64url()))
                    .collect(),
            ),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: None,
            edge_bootstrap_hash: None,
            members,
            revoked_members: Vec::new(),
        };
        let group = Self {
            work,
            a: a_dir,
            b: b_dir,
            gid,
            opening,
        };
        for dir in [group.a.path(), group.b.path()] {
            run_ok(
                dir,
                &[
                    "group",
                    "v2",
                    "pin-genesis",
                    "--genesis-hash",
                    &b64url_encode(&gh),
                ],
            );
        }
        write_json(Path::new(&group.path("m1.json")), &group.opening);
        group.sign(group.a.path(), "m1.json", "a1.sig");
        group.sign(group.b.path(), "m1.json", "b1.sig");
        group.finish("m1.json", ["a1.sig", "b1.sig"], "m1.signed");
        group
    }

    fn path(&self, name: &str) -> String {
        self.work
            .path()
            .join(name)
            .to_str()
            .expect("path")
            .to_owned()
    }

    fn sign(&self, dir: &Path, proposal: &str, share: &str) {
        run_ok_with_stderr(
            dir,
            &[
                "group",
                "v2",
                "prepare-sign",
                "--proposal-file",
                &self.path(proposal),
                "--out",
                &self.path(share),
            ],
        );
    }

    /// Assembles the manifest and ingests it on both roots.
    fn finish(&self, proposal: &str, shares: [&str; 2], manifest: &str) {
        run_ok(
            self.a.path(),
            &[
                "group",
                "v2",
                "assemble-manifest",
                "--proposal-file",
                &self.path(proposal),
                "--share-file",
                &self.path(shares[0]),
                "--share-file",
                &self.path(shares[1]),
                "--out",
                &self.path(manifest),
            ],
        );
        for dir in [self.a.path(), self.b.path()] {
            run_ok(
                dir,
                &[
                    "group",
                    "v2",
                    "ingest-manifest",
                    "--file",
                    &self.path(manifest),
                ],
            );
        }
    }

    /// The same roots at the next epoch, adding a recovery commitment.
    fn rotation(&self) -> GroupManifestV2Unsigned {
        let mut body = self.opening.clone();
        body.seq = 2;
        body.root_epoch = 2;
        body.genesis = None;
        body.root_signing_pubs = None;
        body.prev_epoch_hash = Some(b64url_encode(&epoch_hash_from_signed_bytes(
            &manifest_v2_signed_bytes(&self.opening).expect("opening bytes"),
        )));
        body.recovery_commitment = Some(b64url_encode(&[7u8; 32]));
        body
    }
}

#[test]
fn group_v2_lost_rotation_file_can_be_recovered_and_finished() {
    let group = TwoRoots::new();
    let (a, gid) = (group.a.path(), group.gid.as_str());
    let pending = ["group", "v2", "pending-proposal", gid];
    assert!(!run(a, &pending).status.success());

    let rotation = group.rotation();
    write_json(Path::new(&group.path("rotate.json")), &rotation);
    group.sign(a, "rotate.json", "a2.sig");
    std::fs::remove_file(group.path("rotate.json")).expect("lose proposal");

    let recovered = run_ok(
        a,
        &[
            "group",
            "v2",
            "pending-proposal",
            gid,
            "--out",
            &group.path("recovered.json"),
        ],
    );
    assert_eq!(recovered, serde_json::json!(rotation));
    group.sign(group.b.path(), "recovered.json", "b2.sig");
    group.finish("recovered.json", ["a2.sig", "b2.sig"], "m2.signed");

    let shown = run_ok(a, &["group", "v2", "show", gid]);
    assert_eq!(shown["manifest"]["root_epoch"], 2);
    assert!(
        !run(a, &pending).status.success(),
        "committed rotation must clear"
    );
}

#[test]
fn group_v2_renew_signs_alone_with_one_root_and_proposes_with_more() {
    let solo_dir = TempDir::new().expect("solo dir");
    let solo_dir = solo_dir.path();
    run_ok(solo_dir, &["init"]);
    let created = run_ok(solo_dir, &["group", "v2", "init-single", "--name", "solo"]);
    let solo = created["group_id"].as_str().expect("solo gid");
    let first_expiry = created["manifest"]["expires_at"].as_str().expect("expiry");
    let renewed = run_ok(
        solo_dir,
        &["group", "v2", "renew", solo, "--ttl-secs", "7776000"],
    );
    assert_eq!(renewed["seq"], 2);
    assert_eq!(renewed["sigs"].as_array().expect("sigs").len(), 1);
    assert!(renewed["expires_at"].as_str().expect("expiry") > first_expiry);
    let shown = run_ok(solo_dir, &["group", "v2", "show", solo]);
    assert_eq!(shown["manifest"]["expires_at"], renewed["expires_at"]);
    let too_long = ["group", "v2", "renew", solo, "--ttl-secs", "7776001"];
    assert!(!run(solo_dir, &too_long).status.success());

    let group = TwoRoots::new();
    let (a, gid) = (group.a.path(), group.gid.as_str());
    let out = group.path("renew.json");
    let (proposal, digest) = run_ok_with_stderr(a, &["group", "v2", "renew", gid, "--out", &out]);
    assert!(proposal.get("sigs").is_none(), "{proposal}");
    assert_eq!(proposal["seq"], 2);
    assert_eq!(digest["rv_seq"], 0);
    assert_eq!(
        proposal["members"],
        serde_json::json!(group.opening.members)
    );
    assert!(proposal["expires_at"].as_str().expect("expiry") > group.opening.expires_at.as_str());
    let show = ["group", "v2", "show", gid];
    assert_eq!(run_ok(a, &show)["manifest"]["seq"], 1);
    group.sign(a, "renew.json", "a2.sig");
    // A signed change that is not stored yet is not overtaken without being asked.
    let again = run(a, &["group", "v2", "renew", gid]);
    assert!(!again.status.success());
    let why = String::from_utf8_lossy(&again.stderr);
    assert!(why.contains("--supersede-signed"), "{why}");
    let anyway = run_ok(a, &["group", "v2", "renew", gid, "--supersede-signed"]);
    assert_eq!(anyway["seq"], 3);
    group.sign(group.b.path(), "renew.json", "b2.sig");
    group.finish("renew.json", ["a2.sig", "b2.sig"], "m2.signed");
    assert_eq!(
        run_ok(a, &show)["manifest"]["expires_at"],
        proposal["expires_at"]
    );

    // A device on the revocation list is named, not silently carried along.
    let b_id = load_id(group.b.path()).device_id();
    let crl = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.to_owned(),
        genesis_hash: group.opening.genesis_hash.clone(),
        root_epoch: 1,
        seq: 1,
        revoked_devices: vec![b_id.clone()],
        revoked_nonces: Vec::new(),
        ts: rfc3339(now_unix()),
    };
    write_json(Path::new(&group.path("crl.json")), &crl);
    for (dir, share) in [(a, "a.crlsig"), (group.b.path(), "b.crlsig")] {
        run_ok_with_stderr(
            dir,
            &[
                "group",
                "v2",
                "sign-crl",
                "--proposal-file",
                &group.path("crl.json"),
                "--out",
                &group.path(share),
            ],
        );
    }
    run_ok(
        a,
        &[
            "group",
            "v2",
            "assemble-crl",
            "--proposal-file",
            &group.path("crl.json"),
            "--share-file",
            &group.path("a.crlsig"),
            "--share-file",
            &group.path("b.crlsig"),
            "--out",
            &group.path("crl.signed"),
        ],
    );
    run_ok(
        a,
        &[
            "group",
            "v2",
            "ingest-crl",
            "--file",
            &group.path("crl.signed"),
        ],
    );
    let listed_note = || -> serde_json::Value {
        let renewed = run(a, &["group", "v2", "renew", gid]);
        assert!(renewed.status.success());
        String::from_utf8_lossy(&renewed.stderr)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|line| line.get("listed_in_revocation_list").is_some())
            .expect("listed devices named")
    };
    let named = listed_note();
    assert_eq!(
        named["listed_in_revocation_list"],
        serde_json::json!([b_id])
    );
    assert!(
        named["next"]
            .as_str()
            .expect("next")
            .contains("revoked_members")
    );
    assert!(!named["next"].as_str().expect("next").contains("sign-crl"));

    // An open root change blocks renewal on the root that signed it.
    let mut rotation = group.rotation();
    rotation.seq = 3;
    write_json(Path::new(&group.path("rotate.json")), &rotation);
    group.sign(a, "rotate.json", "a3.sig");
    for extra in [&[][..], &["--supersede-signed"][..]] {
        let blocked = run(a, &[&["group", "v2", "renew", gid][..], extra].concat());
        assert!(!blocked.status.success());
        let why = String::from_utf8_lossy(&blocked.stderr);
        assert!(why.contains("group v2 pending-proposal"), "{why}");
    }

    // A list from an earlier root epoch cannot be sent on, so a new one is asked for.
    group.sign(group.b.path(), "rotate.json", "b3.sig");
    group.finish("rotate.json", ["a3.sig", "b3.sig"], "m3.signed");
    let stale = listed_note();
    assert_eq!(
        stale["listed_in_revocation_list"],
        serde_json::json!([b_id])
    );
    let next = stale["next"].as_str().expect("next");
    assert!(next.contains("sign-crl"), "{next}");
}

/// A call that runs out of time on an expired group says that the group expired.
#[test]
fn group_v2_calls_name_an_expired_manifest() {
    let group = TwoRoots::new();
    let (a, b) = (load_id(group.a.path()), load_id(group.b.path()));
    let dir = TempDir::new().expect("member dir");
    run_ok(dir.path(), &["init"]);
    let member = load_id(dir.path());
    let gid = group.gid.as_str();
    // Accepts connections and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind silent root");
    let hint = format!("direct:{}", silent.local_addr().expect("silent addr"));
    let then = now_unix() - 86_400;
    let mut body = group.opening.clone();
    body.ts = rfc3339(then);
    body.expires_at = rfc3339(then + 3600);
    body.members = vec![
        member_of(&a, "a", GroupMemberMode::Root, gid, vec![hint]),
        member_of(&b, "b", GroupMemberMode::Root, gid, Vec::new()),
        member_of(&member, "c", GroupMemberMode::Mesh, gid, Vec::new()),
    ];
    body.members.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    let mut shares: Vec<QuorumSignature> = [&a, &b]
        .into_iter()
        .map(|id| {
            sign_manifest_share_deterministic(&body, &id.device_id(), id.signing_key())
                .expect("share")
        })
        .collect();
    shares.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    let expired = assemble_quorum_manifest(body, shares).expect("assemble");
    let store = StateStore::open_or_create(dir.path()).expect("member store");
    let genesis = b64url_decode_array::<32>(&expired.genesis_hash).expect("genesis hash");
    group_v2_register_pinned_genesis(&store, genesis, None).expect("pin genesis");
    group_v2_ingest_manifest(
        &store,
        &expired,
        &member.device_id(),
        member.static_key().public_bytes(),
        then,
        None,
        None,
    )
    .expect("store the manifest while it was live");

    let a_id = a.device_id();
    for call in [
        &["sync", gid][..],
        &["broadcast", gid, "--message", "hi"],
        &["send", gid, "--peer", &a_id, "--message", "hi"],
    ] {
        let args = [&["group", "v2"], call, &["--timeout", "1"]].concat();
        let out = run(dir.path(), &args);
        assert!(!out.status.success(), "{args:?}");
        let why = String::from_utf8_lossy(&out.stderr);
        assert!(why.contains(&expired.expires_at), "{args:?}: {why}");
    }
}

/// A 1-of-1 v2 group whose spoke holds a grant it received over `push-admin`.
struct SpokeWorld {
    work: TempDir,
    root: TempDir,
    spoke: TempDir,
    stranger: TempDir,
    spoke_addr: String,
    gid: String,
    genesis_hash: String,
    grant_nonce: String,
    spoke_serve: Serve,
    onboarding: std::process::Output,
}

impl SpokeWorld {
    fn start() -> Self {
        let work = TempDir::new().expect("work dir");
        let root = TempDir::new().expect("root dir");
        let spoke = TempDir::new().expect("spoke dir");
        let stranger = TempDir::new().expect("stranger dir");
        let root_addr = free_addr();
        let root_info = run_ok(root.path(), &["init"]);
        let enroll_serve = Serve::start(root.path(), "127.0.0.1:0", &["--allow-enroll"]);
        enroll_with_root(root.path(), &root_info, &enroll_serve, spoke.path());
        enroll_with_root(root.path(), &root_info, &enroll_serve, stranger.path());
        enroll_serve.stop();

        let init = run_ok(
            root.path(),
            &[
                "group",
                "v2",
                "init-single",
                "--name",
                "answers",
                "--wire-v2",
                "--endpoint",
                &format!("direct:{root_addr}"),
            ],
        );
        let gid = init["group_id"].as_str().unwrap().to_owned();
        let genesis_hash = init["genesis_hash"].as_str().unwrap().to_owned();
        let spoke_id = load_id(spoke.path());
        let now = now_unix();
        let grant_nonce = b64url_encode(&random_bytes::<16>().expect("nonce"));
        let proposal = work.path().join("grant.json");
        write_json(
            &proposal,
            &QuorumGrantUnsigned {
                v: GROUP_V2_VERSION,
                group_id: gid.clone(),
                genesis_hash: genesis_hash.clone(),
                root_epoch: 1,
                subject: spoke_id.device_id(),
                mode: GroupMemberMode::Spoke,
                subject_static_pub: b64url_encode(spoke_id.static_key().public_bytes()),
                caps: default_group_caps(&gid),
                not_before: rfc3339(now.saturating_sub(10)),
                not_after: rfc3339(now + 3600),
                nonce: grant_nonce.clone(),
            },
        );
        let share = work.path().join("grant.share.json");
        let grant = work.path().join("grant.signed.json");
        let batch = work.path().join("batch.json");
        let [proposal, share, grant, batch] =
            [&proposal, &share, &grant, &batch].map(|p| p.to_str().unwrap());
        run_ok(
            root.path(),
            &[
                "group",
                "v2",
                "sign-grant",
                "--proposal-file",
                proposal,
                "--out",
                share,
            ],
        );
        run_ok(
            root.path(),
            &[
                "group",
                "v2",
                "assemble-grant",
                "--proposal-file",
                proposal,
                "--share-file",
                share,
                "--out",
                grant,
            ],
        );
        run_ok(
            root.path(),
            &[
                "group",
                "v2",
                "export-epoch-batch",
                &gid,
                "--from-epoch",
                "0",
                "--grant-file",
                grant,
                "--out",
                batch,
            ],
        );
        let spoke_serve = Serve::start(spoke.path(), "127.0.0.1:0", &["--wire-v2"]);
        let spoke_addr = spoke_serve.endpoint().to_owned();
        let onboarding = push_admin_output(
            root.path(),
            &spoke_id.device_id(),
            &spoke_addr,
            &[
                "--epoch-batch-file",
                batch,
                "--grant-file",
                grant,
                "--send-secrets",
            ],
        );
        spoke_serve.wait_matching("group_v2_quorum_grant_ingested", |e| e["group_id"] == gid);
        Self {
            work,
            root,
            spoke,
            stranger,
            spoke_addr,
            gid,
            genesis_hash,
            grant_nonce,
            spoke_serve,
            onboarding,
        }
    }

    /// Signs and stores list `seq` on the root and returns its file.
    fn list(&self, seq: u64, nonces: &[&str]) -> String {
        let mut revoked_nonces: Vec<String> = nonces.iter().map(|n| (*n).to_owned()).collect();
        revoked_nonces.sort();
        let file = |kind: &str| {
            let path = self.work.path().join(format!("list{seq}.{kind}.json"));
            path.to_str().unwrap().to_owned()
        };
        let (proposal, share, signed) = (file("proposal"), file("share"), file("signed"));
        write_json(
            Path::new(&proposal),
            &QuorumRevocationListUnsigned {
                v: GROUP_V2_VERSION,
                group_id: self.gid.clone(),
                genesis_hash: self.genesis_hash.clone(),
                root_epoch: 1,
                seq,
                revoked_devices: Vec::new(),
                revoked_nonces,
                ts: rfc3339(now_unix()),
            },
        );
        let root = self.root.path();
        run_ok(
            root,
            &[
                "group",
                "v2",
                "sign-crl",
                "--proposal-file",
                &proposal,
                "--out",
                &share,
            ],
        );
        run_ok(
            root,
            &[
                "group",
                "v2",
                "assemble-crl",
                "--proposal-file",
                &proposal,
                "--share-file",
                &share,
                "--out",
                &signed,
            ],
        );
        run_ok(root, &["group", "v2", "ingest-crl", "--file", &signed]);
        signed
    }
}

fn push_admin_output(
    root_dir: &Path,
    peer: &str,
    addr: &str,
    files: &[&str],
) -> std::process::Output {
    let endpoint = format!("direct:{addr}");
    let mut args = vec![
        "group",
        "v2",
        "push-admin",
        "--peer",
        peer,
        "--endpoint",
        &endpoint,
    ];
    args.extend_from_slice(files);
    run(root_dir, &args)
}

fn assert_sent_not_accepted(out: &std::process::Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let line: serde_json::Value = serde_json::from_str(&stdout).expect("json line");
    assert_eq!(line["delivered"], true);
    assert!(
        stderr.contains("sent, not confirmed as accepted") && stderr.contains("group v2 show"),
        "{stderr}"
    );
}

#[test]
fn group_v2_push_admin_says_sent_not_accepted() {
    let world = SpokeWorld::start();
    assert_sent_not_accepted(&world.onboarding);
    let spoke_id = load_id(world.spoke.path()).device_id();
    let old = world.list(1, &[]);
    let new = world.list(2, &[]);
    let push = |file: &str| {
        push_admin_output(
            world.root.path(),
            &spoke_id,
            &world.spoke_addr,
            &["--crl-file", file],
        )
    };
    assert_sent_not_accepted(&push(&new));
    world.spoke_serve.wait_event("group_v2_quorum_crl_ingested");

    // The spoke refuses the older list, and the sender cannot know.
    assert_sent_not_accepted(&push(&old));
    world.spoke_serve.wait_event("group_v2_quorum_crl_rejected");
    let shown = run_ok(world.spoke.path(), &["group", "v2", "show", &world.gid]);
    assert_eq!(shown["active_crl"]["seq"], 2, "{shown}");

    // A batch without a grant is refused by a device that is no member.
    let serve = Serve::start(world.stranger.path(), "127.0.0.1:0", &["--wire-v2"]);
    let batch = world.work.path().join("bare.batch.json");
    let batch = batch.to_str().unwrap();
    run_ok(
        world.root.path(),
        &[
            "group",
            "v2",
            "export-epoch-batch",
            &world.gid,
            "--from-epoch",
            "0",
            "--out",
            batch,
        ],
    );
    assert_sent_not_accepted(&push_admin_output(
        world.root.path(),
        &load_id(world.stranger.path()).device_id(),
        serve.endpoint(),
        &["--epoch-batch-file", batch],
    ));
    serve.wait_event("group_v2_epoch_batch_rejected");
}

fn roster_bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("roster.json")).expect("roster")
}

/// Exit 0, the JSON line, and the scope of the command on stderr.
fn assert_listed(dir: &Path, nonce: &str) -> String {
    let out = run(dir, &["revoke-token", nonce]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let line: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json line");
    assert_eq!(line["revoked_nonce"], nonce);
    assert!(
        stderr.contains("does not end group v2") && stderr.contains("group v2 sign-crl"),
        "{stderr}"
    );
    stderr
}

/// Exit 1, nothing on stdout, roster untouched.
fn assert_refused(dir: &Path, nonce: &str, says: &[&str]) {
    let before = roster_bytes(dir);
    let out = run(dir, &["revoke-token", nonce]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
    for part in says {
        assert!(stderr.contains(part), "{part}: {stderr}");
    }
    assert_eq!(roster_bytes(dir), before);
}

#[test]
fn revoke_token_does_not_claim_to_end_a_group_v2_grant() {
    let world = SpokeWorld::start();
    let (root, spoke) = (world.root.path(), world.spoke.path());
    let spoke_id = load_id(spoke).device_id();

    // The device that holds the grant can tell.
    assert_refused(
        spoke,
        &world.grant_nonce,
        &[&world.gid, "group v2 sign-crl"],
    );
    // The root keeps no record of the grants it signed, so only the hint is possible.
    assert_listed(root, &world.grant_nonce);

    // A nonce that is in a group list is a group grant.
    let listed = b64url_encode(&random_bytes::<16>().expect("nonce"));
    let minted = run_ok(root, &["mint", &spoke_id, "--cap", "fs.read"]);
    let device_nonce = minted["nonce"].as_str().expect("grant nonce").to_owned();
    world.list(1, &[&listed, &device_nonce]);
    assert_refused(root, &listed, &[&world.gid, "revocation list"]);

    // A nonce of a grant for one device is ended here, also when a group list has it too.
    let stderr = assert_listed(root, &device_nonce);
    assert!(stderr.contains(&world.gid), "{stderr}");

    // A nonce that no group knows is listed again as before.
    let plain = b64url_encode(&random_bytes::<16>().expect("nonce"));
    assert_listed(root, &plain);
    assert_listed(root, &plain);
}

#[allow(deprecated, reason = "covers group v1 co-admins")]
#[test]
fn revoke_token_ends_a_group_v1_admin_grant_only_on_the_root() {
    let root = TempDir::new().expect("root dir");
    let co_admin = TempDir::new().expect("co-admin dir");
    run_ok(root.path(), &["init"]);
    run_ok(co_admin.path(), &["init"]);
    let root_id = load_id(root.path());
    let co_id = load_id(co_admin.path());
    let other = EndpointIdentity::generate().expect("identity");
    let member = |id: &EndpointIdentity| {
        GroupMember::new(
            id.static_key().public_bytes(),
            "member",
            id.signing_key().public_key(),
            Vec::new(),
            Vec::new(),
        )
    };
    let params = GroupBuildParams::new(now_unix());
    let (first, secrets) =
        create_group(root_id.signing_key(), "admins", 1, member(&root_id), params)
            .expect("create group");
    let signer = GroupSigner::root(root_id.signing_key());
    let (second, secrets) =
        add_member(&first, &signer, member(&co_id), &secrets, params).expect("add co-admin");
    let grant = tendril_core::group::issue_admin_grant(
        root_id.signing_key(),
        &root_id.device_id(),
        &first.group_id,
        &co_id.device_id(),
        co_id.signing_key().public_key(),
        0,
        params,
    )
    .expect("admin grant");
    let nonce = grant.nonce.clone();
    let signer = GroupSigner::co_admin(co_id.signing_key(), co_id.device_id(), grant);
    let (third, _) =
        add_member(&second, &signer, member(&other), &secrets, params).expect("co-admin adds");
    for dir in [root.path(), co_admin.path()] {
        StateStore::open_or_create(dir)
            .expect("store")
            .update_group_book(|book| {
                for manifest in [&first, &second, &third] {
                    book.ingest_group_manifest(manifest, now_unix(), None)?;
                }
                Ok(())
            })
            .expect("ingest");
    }

    assert_refused(
        co_admin.path(),
        &nonce,
        &[&first.group_id, &root_id.device_id()],
    );
    let co_admin_is_admin = || {
        let store = StateStore::open_or_create(root.path()).expect("store");
        let crl = root_crl(
            &store.load_roster().expect("roster"),
            &root_id.device_id(),
            root_id.signing_key().public_key(),
            Some(&root_id.device_id()),
        )
        .expect("root list");
        store.load_group_book().expect("book").is_group_admin(
            &first.group_id,
            &co_id.device_id(),
            now_unix(),
            crl.as_ref(),
        )
    };
    assert!(co_admin_is_admin());
    assert_listed(root.path(), &nonce);
    assert!(!co_admin_is_admin());
}

/// Stands in front of `to` and passes nothing on until released, so what a test changes after
/// the dial lands before anything `push-admin` sends on the link.
struct HeldLink {
    addr: String,
    dialed: Receiver<()>,
    release: Sender<()>,
}

impl HeldLink {
    fn new(to: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind held link");
        let addr = listener.local_addr().expect("held addr").to_string();
        let (dialed_tx, dialed) = channel();
        let (release, released) = channel();
        std::thread::spawn(move || {
            for near in listener.incoming().map_while(Result::ok) {
                let mut first = [0u8; 4];
                // A foreign connection asks for a page or says nothing.
                near.set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read timeout");
                match near.peek(&mut first) {
                    Ok(n) if n > 0 && !b"GET ".starts_with(&first[..n]) => {}
                    _ => continue,
                }
                near.set_read_timeout(None).expect("read timeout");
                let _ = dialed_tx.send(());
                if released.recv().is_err() {
                    return;
                }
                let far = TcpStream::connect(&to).expect("connect device");
                let pipe = |mut from: TcpStream, mut into: TcpStream| {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut into);
                        let _ = into.shutdown(Shutdown::Write);
                    });
                };
                pipe(
                    near.try_clone().expect("clone near"),
                    far.try_clone().expect("clone far"),
                );
                pipe(far, near);
                return;
            }
        });
        Self {
            addr,
            dialed,
            release,
        }
    }
}

impl SpokeWorld {
    /// Pushes the grant and the spoke's key over a held link and runs `change` on the root
    /// after the dial. Returns the push and what the spoke then saw of it.
    fn push_key_while(&self, change: impl FnOnce()) -> (std::process::Output, Vec<String>) {
        self.spoke_serve.wait_event("closed");
        let spoke_id = load_id(self.spoke.path()).device_id();
        let link = HeldLink::new(self.spoke_addr.clone());
        let file = |name: &str| self.work.path().join(name).to_str().unwrap().to_owned();
        let (batch, grant) = (file("batch.json"), file("grant.signed.json"));
        let (root, addr) = (self.root.path(), link.addr.clone());
        let out = std::thread::scope(|scope| {
            let push = scope.spawn(|| {
                push_admin_output(
                    root,
                    &spoke_id,
                    &addr,
                    &[
                        "--epoch-batch-file",
                        &batch,
                        "--grant-file",
                        &grant,
                        "--send-secrets",
                    ],
                )
            });
            link.dialed.recv_timeout(EVENT_TIMEOUT).expect("dialed");
            change();
            link.release.send(()).expect("release");
            push.join().expect("push thread")
        });
        let seen = self
            .spoke_serve
            .events_through("closed")
            .iter()
            .map(|e| e["event"].as_str().unwrap_or_default().to_owned())
            .collect();
        (out, seen)
    }

    /// Signs and stores manifest 2 on the root, with a new group key and `edit` applied.
    fn next_manifest(&self, edit: impl FnOnce(&mut GroupManifestV2Unsigned)) {
        let root = self.root.path();
        let store = StateStore::open_or_create(root).expect("root store");
        let book = store.load_group_book().expect("book");
        let mut body = book.manifest_v2(&self.gid).expect("manifest").unsigned();
        let gh: [u8; 32] = b64url_decode_array(&self.genesis_hash).expect("genesis hash");
        let secrets = V2GroupSecrets::generate(2).expect("secrets");
        let edge =
            derive_edge_bootstrap(secrets.group_rendezvous_key(), &gh, &self.gid).expect("edge");
        body.seq = 2;
        body.genesis = None;
        body.prev_epoch_hash = None;
        body.root_signing_pubs = None;
        body.recovery = None;
        body.rv_seq = 2;
        body.rendezvous_key_hash = Some(
            rendezvous_key_hash_b64url(&self.gid, secrets.group_rendezvous_key()).expect("rv hash"),
        );
        body.edge_bootstrap_hash =
            Some(edge_bootstrap_hash_b64url(&self.gid, &edge).expect("edge hash"));
        edit(&mut body);
        let file = |name: &str| self.work.path().join(name).to_str().unwrap().to_owned();
        let (proposal, share, signed) = (file("m2.json"), file("m2.sig"), file("m2.signed"));
        write_json(Path::new(&proposal), &body);
        run_ok(
            root,
            &[
                "group",
                "v2",
                "prepare-sign",
                "--proposal-file",
                &proposal,
                "--out",
                &share,
            ],
        );
        run_ok(
            root,
            &[
                "group",
                "v2",
                "assemble-manifest",
                "--proposal-file",
                &proposal,
                "--share-file",
                &share,
                "--out",
                &signed,
            ],
        );
        run_ok(root, &["group", "v2", "ingest-manifest", "--file", &signed]);
        let id = load_id(root);
        group_v2_install_secrets(
            &store,
            &self.gid,
            &id.device_id(),
            &id.device_id(),
            id.static_key().public_bytes(),
            secrets,
            now_unix(),
        )
        .expect("install seq=2 secret");
    }
}

fn assert_no_key_sent(out: &std::process::Output, spoke_saw: &[String], why: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
    assert!(
        stderr.contains("no group key sent (sent before: epoch_batch, quorum_grant): ")
            && stderr.contains(why),
        "{stderr}"
    );
    assert!(
        !spoke_saw.iter().any(|e| e.contains("edge_bootstrap")),
        "{spoke_saw:?}"
    );
}

#[test]
fn group_v2_push_admin_sends_the_key_after_a_slow_dial() {
    let world = SpokeWorld::start();
    let other = load_id(world.stranger.path()).device_id();
    let (out, spoke_saw) = world.push_key_while(|| {
        run_ok(world.root.path(), &["revoke", &other]);
    });
    assert_sent_not_accepted(&out);
    let line: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json line");
    assert_eq!(line["sent_secret"], true, "{line}");
    assert!(
        spoke_saw.iter().any(|e| e.contains("edge_bootstrap")),
        "{spoke_saw:?}"
    );
}

#[test]
fn group_v2_push_admin_sends_no_key_to_a_device_revoked_while_dialing() {
    let world = SpokeWorld::start();
    let spoke_id = load_id(world.spoke.path()).device_id();
    let (out, spoke_saw) = world.push_key_while(|| {
        run_ok(world.root.path(), &["revoke", &spoke_id]);
    });
    assert_no_key_sent(&out, &spoke_saw, "revoked");
}

#[test]
fn group_v2_push_admin_sends_no_key_to_a_device_removed_while_dialing() {
    let world = SpokeWorld::start();
    let spoke_id = load_id(world.spoke.path()).device_id();
    let (out, spoke_saw) = world.push_key_while(|| {
        world.next_manifest(|m| m.revoked_members = vec![spoke_id.clone()]);
    });
    assert_no_key_sent(&out, &spoke_saw, "target peer is revoked");
}

#[test]
fn group_v2_push_admin_sends_no_key_the_group_replaced_while_dialing() {
    let world = SpokeWorld::start();
    let (out, spoke_saw) = world.push_key_while(|| world.next_manifest(|_| {}));
    assert_no_key_sent(&out, &spoke_saw, "the group key changed");
}

#[test]
fn group_v2_revoke_grant_single_root_atomic_idempotent_and_invalidates_grant() {
    use tendril_core::error::CoreError;
    use tendril_core::group_v2::{
        QuorumGrant, QuorumGrantVerifierRole, QuorumRevocationList, verify_quorum_grant,
    };

    let work = TempDir::new().expect("work dir");
    let root = TempDir::new().expect("root dir");
    let edge = TempDir::new().expect("edge dir");
    let other = TempDir::new().expect("other dir");
    for dir in [root.path(), edge.path(), other.path()] {
        run_ok(dir, &["init"]);
    }
    let edge_id = load_id(edge.path());
    let edge_device_id = edge_id.device_id();
    let other_id = load_id(other.path()).device_id();

    let init = run_ok(
        root.path(),
        &["group", "v2", "init-single", "--name", "solo", "--wire-v2"],
    );
    let gid = init["group_id"].as_str().expect("gid").to_owned();
    let gh = init["genesis_hash"].as_str().expect("gh").to_owned();
    let now = now_unix();

    // Base64url '-' (45) sorts before 'A' (65), proving both hyphen acceptance and sorting.
    let nonce_a = b64url_encode(&[0x00; 16]);
    let nonce_b = b64url_encode(&[0xf8; 16]);
    assert!(nonce_b < nonce_a && nonce_b.starts_with('-'));

    let crl1_u = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh.clone(),
        root_epoch: 1,
        seq: 1,
        revoked_devices: vec![other_id.clone()],
        revoked_nonces: vec![nonce_a.clone()],
        ts: rfc3339(now),
    };
    let crl1_path = work.path().join("crl1.json");
    let crl1_sig = work.path().join("crl1.sig");
    let crl1_signed = work.path().join("crl1.signed");
    write_json(&crl1_path, &crl1_u);
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "sign-crl",
            "--proposal-file",
            crl1_path.to_str().unwrap(),
            "--out",
            crl1_sig.to_str().unwrap(),
        ],
    );
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "assemble-crl",
            "--proposal-file",
            crl1_path.to_str().unwrap(),
            "--share-file",
            crl1_sig.to_str().unwrap(),
            "--out",
            crl1_signed.to_str().unwrap(),
        ],
    );
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "ingest-crl",
            "--file",
            crl1_signed.to_str().unwrap(),
        ],
    );

    let grant_u = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh,
        root_epoch: 1,
        subject: edge_device_id.clone(),
        mode: GroupMemberMode::Observer,
        subject_static_pub: b64url_encode(edge_id.static_key().public_bytes()),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(10)),
        not_after: rfc3339(now + 3600),
        nonce: nonce_b.clone(),
    };
    let grant_path = work.path().join("grant.json");
    let grant_sig = work.path().join("grant.sig");
    let grant_signed = work.path().join("grant.signed");
    write_json(&grant_path, &grant_u);
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "sign-grant",
            "--proposal-file",
            grant_path.to_str().unwrap(),
            "--out",
            grant_sig.to_str().unwrap(),
        ],
    );
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "assemble-grant",
            "--proposal-file",
            grant_path.to_str().unwrap(),
            "--share-file",
            grant_sig.to_str().unwrap(),
            "--out",
            grant_signed.to_str().unwrap(),
        ],
    );
    let grant = QuorumGrant::from_wire_bytes(&std::fs::read(&grant_signed).unwrap()).unwrap();

    let role = QuorumGrantVerifierRole::Hub {
        authenticated_remote_device_id: &edge_device_id,
        authenticated_remote_static_pub: edge_id.static_key().public_bytes(),
    };
    let store = StateStore::open_or_create(root.path()).expect("open root store");
    let book_before = store.load_group_book().expect("load book before");
    verify_quorum_grant(
        &grant,
        book_before.manifest_v2(&gid).expect("manifest"),
        book_before.pinned_root_pubs_v2(&gid).expect("root pubs"),
        book_before.active_crl_v2(&gid),
        role,
        now,
    )
    .expect("grant valid before revoke-grant");

    let crl2_out = work.path().join("crl2.signed");
    let revoked = run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "revoke-grant",
            &gid,
            &nonce_b,
            "--out",
            crl2_out.to_str().unwrap(),
        ],
    );
    assert_eq!(revoked["group_id"], gid);
    assert_eq!(revoked["root_epoch"], 1);
    assert_eq!(revoked["seq"], 2);
    assert_eq!(revoked["revoked_nonce"], nonce_b);
    assert_eq!(revoked["already_revoked"], false);
    assert_eq!(revoked["revoked_devices"], serde_json::json!([other_id]));
    assert_eq!(
        revoked["revoked_nonces"],
        serde_json::json!([nonce_b, nonce_a])
    );

    let crl2 = QuorumRevocationList::from_wire_bytes(&std::fs::read(&crl2_out).unwrap()).unwrap();
    let shown = run_ok(root.path(), &["group", "v2", "show", &gid]);
    assert_eq!(shown["active_crl"], serde_json::to_value(&crl2).unwrap());

    let book_after = store.load_group_book().expect("load book after");
    let err = verify_quorum_grant(
        &grant,
        book_after.manifest_v2(&gid).expect("manifest"),
        book_after.pinned_root_pubs_v2(&gid).expect("root pubs"),
        book_after.active_crl_v2(&gid),
        QuorumGrantVerifierRole::Hub {
            authenticated_remote_device_id: &edge_device_id,
            authenticated_remote_static_pub: edge_id.static_key().public_bytes(),
        },
        now,
    )
    .unwrap_err();
    assert!(
        matches!(err, CoreError::GroupUnauthorized(ref msg) if msg.contains("revoked")),
        "{err:?}"
    );

    let again = run_ok(
        root.path(),
        &["group", "v2", "revoke-grant", &gid, &nonce_b],
    );
    assert_eq!(again["seq"], 2);
    assert_eq!(again["already_revoked"], true);
    assert_eq!(
        again["revoked_nonces"],
        serde_json::json!([nonce_b, nonce_a])
    );

    for bad in ["", "not-a-nonce"] {
        let out = run(root.path(), &["group", "v2", "revoke-grant", &gid, bad]);
        assert!(!out.status.success(), "bad nonce {bad:?} must fail");
    }
    let shown_after = run_ok(root.path(), &["group", "v2", "show", &gid]);
    assert_eq!(shown_after["active_crl"]["seq"], 2);
}

#[test]
fn group_v2_revoke_grant_multi_root_requires_quorum() {
    let group = TwoRoots::new();
    let nonce = b64url_encode(&[0xab; 16]);
    let out = run(
        group.a.path(),
        &["group", "v2", "revoke-grant", &group.gid, &nonce],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
    for expected in ["quorum", "sign-crl", "assemble-crl", "ingest-crl", "sync"] {
        assert!(
            stderr.contains(expected),
            "missing {expected:?} in stderr: {stderr}"
        );
    }
    let shown = run_ok(group.a.path(), &["group", "v2", "show", &group.gid]);
    assert!(shown["active_crl"].is_null(), "{shown}");
}

#[test]
fn group_v2_remove_single_root_wire_v2_rotates_and_blocks_member() {
    let work = TempDir::new().expect("work dir");
    let root = TempDir::new().expect("root dir");
    let peer = TempDir::new().expect("peer dir");
    run_ok(root.path(), &["init"]);
    run_ok(peer.path(), &["init"]);
    let root_id = load_id(root.path());
    let peer_id = load_id(peer.path());
    let peer_dev = peer_id.device_id();

    let created = run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "init-single",
            "--name",
            "solo-v2",
            "--wire-v2",
        ],
    );
    let gid = created["group_id"].as_str().expect("gid").to_owned();
    let m1: GroupManifestV2 =
        serde_json::from_value(created["manifest"].clone()).expect("m1 manifest");

    // Add peer at seq=2 keeping rv_seq=1 (rendezvous key reused across additions per R11).
    let mut add_body = m1.unsigned();
    add_body.seq = 2;
    add_body.genesis = None;
    add_body.root_signing_pubs = None;
    add_body.members.push(member_of(
        &peer_id,
        "peer",
        GroupMemberMode::Mesh,
        &gid,
        Vec::new(),
    ));
    add_body
        .members
        .sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let p2 = work.path().join("add.json");
    let s2 = work.path().join("add.sig");
    let m2_file = work.path().join("add.signed");
    write_json(&p2, &add_body);
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            p2.to_str().unwrap(),
            "--out",
            s2.to_str().unwrap(),
        ],
    );
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            p2.to_str().unwrap(),
            "--share-file",
            s2.to_str().unwrap(),
            "--out",
            m2_file.to_str().unwrap(),
        ],
    );
    run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            m2_file.to_str().unwrap(),
        ],
    );

    // Removing the root itself is refused.
    let root_rm = run(
        root.path(),
        &[
            "group",
            "v2",
            "remove",
            &gid,
            "--peer",
            &root_id.device_id(),
        ],
    );
    assert!(!root_rm.status.success());
    let root_rm_err = String::from_utf8_lossy(&root_rm.stderr);
    assert!(root_rm_err.contains("root"), "{root_rm_err}");

    // Removing the mesh member rotates rv_seq and hashes and installs seq=3 secrets atomically.
    let rm_out = work.path().join("removed.signed");
    let removed = run_ok(
        root.path(),
        &[
            "group",
            "v2",
            "remove",
            &gid,
            "--peer",
            &peer_dev,
            "--ttl-secs",
            "86400",
            "--out",
            rm_out.to_str().unwrap(),
        ],
    );
    assert_eq!(removed["seq"], 3);
    assert_eq!(removed["rv_seq"], 2);
    assert_eq!(removed["revoked_members"], serde_json::json!([peer_dev]));
    assert!(
        !removed["members"]
            .as_array()
            .expect("members")
            .iter()
            .any(|m| m["device_id"] == peer_dev)
    );
    assert_ne!(
        removed["rendezvous_key_hash"].as_str(),
        m1.rendezvous_key_hash.as_deref()
    );
    assert_ne!(
        removed["edge_bootstrap_hash"].as_str(),
        m1.edge_bootstrap_hash.as_deref()
    );
    let wire_removed =
        GroupManifestV2::from_wire_bytes(&std::fs::read(&rm_out).expect("read out")).expect("wire");
    assert_eq!(wire_removed.seq, 3);
    assert_eq!(wire_removed.rv_seq, 2);

    let shown = run_ok(root.path(), &["group", "v2", "show", &gid]);
    assert_eq!(shown["manifest"]["seq"], 3);
    assert_eq!(shown["manifest"]["rv_seq"], 2);
    assert_eq!(shown["rendezvous_seq"], 3);

    // Sending to the removed peer fails closed.
    let send_blocked = run(
        root.path(),
        &[
            "group",
            "v2",
            "send",
            &gid,
            "--peer",
            &peer_dev,
            "--message",
            "nope",
            "--timeout",
            "2",
        ],
    );
    assert!(!send_blocked.status.success());

    // Removing the same peer a second time is refused.
    let twice = run(
        root.path(),
        &["group", "v2", "remove", &gid, "--peer", &peer_dev],
    );
    assert!(!twice.status.success());
}

#[test]
fn group_v2_remove_single_root_wire_v1_and_multi_root_proposal_vs_refusal() {
    let work = TempDir::new().expect("work dir");
    // 1. Single-root wire_v1 removal keeps rv_seq == 0.
    let solo = TempDir::new().expect("solo dir");
    let peer = TempDir::new().expect("peer dir");
    run_ok(solo.path(), &["init"]);
    run_ok(peer.path(), &["init"]);
    let peer_id = load_id(peer.path());
    let peer_dev = peer_id.device_id();

    let created = run_ok(
        solo.path(),
        &["group", "v2", "init-single", "--name", "solo-v1"],
    );
    let solo_gid = created["group_id"].as_str().expect("gid").to_owned();
    let m1: GroupManifestV2 =
        serde_json::from_value(created["manifest"].clone()).expect("m1 manifest");
    let mut add_body = m1.unsigned();
    add_body.seq = 2;
    add_body.genesis = None;
    add_body.root_signing_pubs = None;
    add_body.members.push(member_of(
        &peer_id,
        "peer",
        GroupMemberMode::Mesh,
        &solo_gid,
        Vec::new(),
    ));
    add_body
        .members
        .sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let p2 = work.path().join("v1_add.json");
    let s2 = work.path().join("v1_add.sig");
    let m2_file = work.path().join("v1_add.signed");
    write_json(&p2, &add_body);
    run_ok(
        solo.path(),
        &[
            "group",
            "v2",
            "prepare-sign",
            "--proposal-file",
            p2.to_str().unwrap(),
            "--out",
            s2.to_str().unwrap(),
        ],
    );
    run_ok(
        solo.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            p2.to_str().unwrap(),
            "--share-file",
            s2.to_str().unwrap(),
            "--out",
            m2_file.to_str().unwrap(),
        ],
    );
    run_ok(
        solo.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            m2_file.to_str().unwrap(),
        ],
    );
    let removed_v1 = run_ok(
        solo.path(),
        &["group", "v2", "remove", &solo_gid, "--peer", &peer_dev],
    );
    assert_eq!(removed_v1["seq"], 3);
    assert_eq!(removed_v1["rv_seq"], 0);
    assert!(removed_v1.get("rendezvous_key_hash").is_none());
    assert_eq!(removed_v1["revoked_members"], serde_json::json!([peer_dev]));

    // 2. Multi-root wire_v1 emits an unsigned proposal that roots can co-sign and ingest.
    let group = TwoRoots::new();
    let (a, b, gid) = (group.a.path(), group.b.path(), group.gid.as_str());
    let mut add_mr = group.opening.clone();
    add_mr.seq = 2;
    add_mr.genesis = None;
    add_mr.root_signing_pubs = None;
    add_mr.members.push(member_of(
        &peer_id,
        "peer",
        GroupMemberMode::Mesh,
        gid,
        Vec::new(),
    ));
    add_mr.members.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    write_json(Path::new(&group.path("add_mr.json")), &add_mr);
    group.sign(a, "add_mr.json", "a_add.sig");
    group.sign(b, "add_mr.json", "b_add.sig");
    group.finish("add_mr.json", ["a_add.sig", "b_add.sig"], "m2_mr.signed");

    let rm_prop = group.path("rm_mr.json");
    let (proposal, digest) = run_ok_with_stderr(
        a,
        &[
            "group", "v2", "remove", gid, "--peer", &peer_dev, "--out", &rm_prop,
        ],
    );
    assert!(proposal.get("sigs").is_none(), "{proposal}");
    assert_eq!(proposal["seq"], 3);
    assert_eq!(proposal["rv_seq"], 0);
    assert_eq!(digest["seq"], 3);
    assert_eq!(digest["rv_seq"], 0);
    assert_eq!(proposal["revoked_members"], serde_json::json!([peer_dev]));
    assert_eq!(
        run_ok(a, &["group", "v2", "show", gid])["manifest"]["seq"],
        2
    );

    group.sign(a, "rm_mr.json", "a_rm.sig");
    group.sign(b, "rm_mr.json", "b_rm.sig");
    group.finish("rm_mr.json", ["a_rm.sig", "b_rm.sig"], "m3_mr.signed");
    let shown_mr = run_ok(a, &["group", "v2", "show", gid]);
    assert_eq!(shown_mr["manifest"]["seq"], 3);
    assert_eq!(
        shown_mr["manifest"]["revoked_members"],
        serde_json::json!([peer_dev])
    );

    // 3. Multi-root wire_v2 fails closed with actionable instructions.
    let r1_dir = TempDir::new().expect("r1 dir");
    let r2_dir = TempDir::new().expect("r2 dir");
    run_ok(r1_dir.path(), &["init"]);
    run_ok(r2_dir.path(), &["init"]);
    let r1 = load_id(r1_dir.path());
    let r2 = load_id(r2_dir.path());
    let mut init_roots: Vec<GenesisRoot> = [&r1, &r2]
        .into_iter()
        .map(|id| GenesisRoot {
            device_id: id.device_id(),
            signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
            votes: 1,
        })
        .collect();
    init_roots.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&random_bytes::<16>().expect("salt")),
        threshold: 2,
        initial_roots: init_roots,
        recovery_commitment: None,
    };
    let gh = derive_genesis_hash(&anchor).expect("gh");
    let v2_gid = group_id_from_genesis_hash(&gh);
    let mut roots: Vec<GroupRootV2> = [&r1, &r2]
        .into_iter()
        .map(|id| GroupRootV2 {
            device_id: id.device_id(),
            votes: 1,
        })
        .collect();
    roots.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    let mut members = vec![
        member_of(&r1, "r1", GroupMemberMode::Root, &v2_gid, Vec::new()),
        member_of(&r2, "r2", GroupMemberMode::Root, &v2_gid, Vec::new()),
        member_of(&peer_id, "peer", GroupMemberMode::Mesh, &v2_gid, Vec::new()),
    ];
    members.sort_by(|x, y| x.device_id.cmp(&y.device_id));
    let secrets = V2GroupSecrets::generate(1).expect("secrets");
    let edge_key =
        derive_edge_bootstrap(secrets.group_rendezvous_key(), &gh, &v2_gid).expect("edge");
    let now = now_unix();
    let v2_opening = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: v2_gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "mr-v2".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots,
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from([
            (r1.device_id(), r1.signing_key().public_key().to_b64url()),
            (r2.device_id(), r2.signing_key().public_key().to_b64url()),
        ])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(
            rendezvous_key_hash_b64url(&v2_gid, secrets.group_rendezvous_key()).expect("rv hash"),
        ),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&v2_gid, &edge_key).expect("eh")),
        members,
        revoked_members: Vec::new(),
    };
    let v2_prop = work.path().join("mr_v2.json");
    let v2_s1 = work.path().join("mr_v2_1.sig");
    let v2_s2 = work.path().join("mr_v2_2.sig");
    let v2_signed = work.path().join("mr_v2.signed");
    write_json(&v2_prop, &v2_opening);
    for (dir, sig) in [(r1_dir.path(), &v2_s1), (r2_dir.path(), &v2_s2)] {
        run_ok(
            dir,
            &[
                "group",
                "v2",
                "pin-genesis",
                "--genesis-hash",
                &b64url_encode(&gh),
            ],
        );
        run_ok(
            dir,
            &[
                "group",
                "v2",
                "prepare-sign",
                "--proposal-file",
                v2_prop.to_str().unwrap(),
                "--out",
                sig.to_str().unwrap(),
            ],
        );
    }
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "assemble-manifest",
            "--proposal-file",
            v2_prop.to_str().unwrap(),
            "--share-file",
            v2_s1.to_str().unwrap(),
            "--share-file",
            v2_s2.to_str().unwrap(),
            "--out",
            v2_signed.to_str().unwrap(),
        ],
    );
    run_ok(
        r1_dir.path(),
        &[
            "group",
            "v2",
            "ingest-manifest",
            "--file",
            v2_signed.to_str().unwrap(),
        ],
    );

    let refused = run(
        r1_dir.path(),
        &["group", "v2", "remove", &v2_gid, "--peer", &peer_dev],
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{stderr}");
    assert!(refused.stdout.is_empty(), "{:?}", refused.stdout);
    for expected in [
        "prepare-sign",
        "assemble-manifest",
        "ingest-manifest",
        "0x0B",
    ] {
        assert!(
            stderr.contains(expected),
            "missing {expected:?} in stderr: {stderr}"
        );
    }
}
