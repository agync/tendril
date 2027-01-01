//! End-to-end CLI tests for `tendril share`, `tendril dial --share-uri`, and
//! `tendril pipe --share-uri` (`ADR-0008`, `spec/share-v1.md`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::thread;

use serde_json::Value;
use tempfile::TempDir;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tendril_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tendril")
}

fn run_tendril(state_dir: &Path, args: &[&str]) -> Output {
    Command::new(tendril_bin())
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run tendril bin")
}

fn json_out(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed (exit {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout json")
}

fn read_json_line(reader: &mut BufReader<ChildStdout>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read stdout line");
    assert!(n > 0, "unexpected EOF waiting for subprocess JSON line");
    serde_json::from_str(&line).expect("parse subprocess json line")
}

struct Serve {
    _child: KillOnDrop,
    stdout: BufReader<ChildStdout>,
    listening: Value,
}

fn spawn_serve(state_dir: &Path, args: &[&str]) -> Serve {
    let mut child = KillOnDrop(
        Command::new(tendril_bin())
            .arg("--state-dir")
            .arg(state_dir)
            .args(["serve", "--wire-v2", "--listen", "127.0.0.1:0"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let mut stdout = BufReader::new(child.0.stdout.take().expect("serve stdout"));
    let listening = read_json_line(&mut stdout);
    assert_eq!(listening["event"], "listening", "{listening}");
    Serve {
        _child: child,
        stdout,
        listening,
    }
}

#[test]
fn share_create_list_withdraw_kick_and_forbidden_caps() {
    let host = TempDir::new().expect("host tempdir");
    assert!(
        run_tendril(host.path(), &["init", "--host-id", "share-cli-host"])
            .status
            .success()
    );

    // Forbidden administrative capabilities must be rejected.
    for cap in [
        "pair.confirm",
        "share.redeem",
        "share.redeem:shr_0000000000000000",
        "session.open",
        "roster.read",
        "group.admin",
    ] {
        let out = run_tendril(host.path(), &["share", "create", "--cap", cap, "--json"]);
        assert!(
            !out.status.success(),
            "forbidden cap {cap} should fail, got stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Create a TTL-bounded share and a permanent share.
    let created = json_out(&run_tendril(
        host.path(),
        &[
            "share",
            "create",
            "--cap",
            "fs.read:/pub/*",
            "--label",
            "public-docs",
            "--ttl",
            "3600",
            "--json",
        ],
    ));
    let sid1 = created["share_id"].as_str().expect("share_id").to_owned();
    let uri1 = created["uri"].as_str().expect("uri").to_owned();
    assert!(sid1.starts_with("shr_"));
    assert!(uri1.starts_with("tendril://share?v=1&"));
    assert_eq!(created["audience"], "any");
    assert_eq!(created["caps"], serde_json::json!(["fs.read:/pub/*"]));
    assert!(created["expires_at"].is_u64());
    let sk1 = uri1
        .split('&')
        .find_map(|p| p.strip_prefix("sk="))
        .expect("sk param");

    let perm = json_out(&run_tendril(
        host.path(),
        &[
            "share",
            "create",
            "--cap",
            "chat.send",
            "--permanent",
            "--json",
        ],
    ));
    let sid2 = perm["share_id"].as_str().expect("share_id").to_owned();
    assert!(perm["expires_at"].is_null());

    // `share list --json` omits sk and transport_seed.
    let list_out = run_tendril(host.path(), &["share", "list", "--json"]);
    assert!(list_out.status.success());
    let list_raw = String::from_utf8(list_out.stdout.clone()).expect("utf8");
    assert!(!list_raw.contains("\"sk\""));
    assert!(!list_raw.contains(sk1));
    assert!(!list_raw.contains("transport_seed"));
    let shares: Value = serde_json::from_str(&list_raw).expect("shares array");
    let arr = shares.as_array().expect("array");
    assert_eq!(arr.len(), 2);

    // Human `share list` also omits sk.
    let human_out = run_tendril(host.path(), &["share", "list"]);
    assert!(human_out.status.success());
    let human_text = String::from_utf8(human_out.stdout).expect("utf8");
    assert!(human_text.contains(&sid1));
    assert!(human_text.contains(&sid2));
    assert!(!human_text.contains(sk1));

    // Withdraw unknown share fails; withdrawing sid1 succeeds.
    assert!(
        !run_tendril(host.path(), &["share", "withdraw", "shr_0000000000000000"])
            .status
            .success()
    );
    let withdrawn = json_out(&run_tendril(
        host.path(),
        &["share", "withdraw", &sid1, "--json"],
    ));
    assert_eq!(withdrawn["withdrawn"], sid1);

    let after_list = json_out(&run_tendril(host.path(), &["share", "list", "--json"]));
    assert_eq!(after_list.as_array().expect("array").len(), 1);
    assert_eq!(after_list[0]["share_id"], sid2);

    // Kick unknown device fails cleanly.
    assert!(
        !run_tendril(host.path(), &["share", "kick", &sid2, "dev-missing"])
            .status
            .success()
    );
}

#[test]
fn dial_share_uri_any_withdrawal_and_claim_kick_over_loopback_serve() {
    let host = TempDir::new().expect("host tempdir");
    let client1 = TempDir::new().expect("client1 tempdir");
    let client2 = TempDir::new().expect("client2 tempdir");
    assert!(
        run_tendril(host.path(), &["init", "--host-id", "share-serve-host"])
            .status
            .success()
    );
    let c1_init = json_out(&run_tendril(client1.path(), &["init"]));
    let c1_id = c1_init["device_id"]
        .as_str()
        .expect("c1 device_id")
        .to_owned();
    assert!(run_tendril(client2.path(), &["init"]).status.success());

    let mut serve = spawn_serve(host.path(), &[]);
    let direct_ep = serve.listening["direct_endpoint"]
        .as_str()
        .expect("direct_endpoint")
        .to_owned();
    assert!(
        direct_ep.starts_with("127.0.0.1:") || direct_ep.starts_with("direct:127.0.0.1:"),
        "unexpected direct_endpoint: {direct_ep}"
    );

    // Mutual exclusion between --target and --share-uri.
    let conflict = run_tendril(
        client1.path(),
        &[
            "dial",
            "--target",
            "share-serve-host",
            "--share-uri",
            "tendril://share?v=1",
        ],
    );
    assert!(!conflict.status.success());

    // 1. Issue an `any` share advertising the local direct listener and dial it.
    let any_share = json_out(&run_tendril(
        host.path(),
        &[
            "share",
            "create",
            "--cap",
            "fs.read:/pub/*",
            "--label",
            "loopback-any",
            "--advertise-local",
            "--json",
        ],
    ));
    let any_sid = any_share["share_id"].as_str().expect("sid").to_owned();
    let any_uri = any_share["uri"].as_str().expect("uri").to_owned();

    let dialed = json_out(&run_tendril(
        client1.path(),
        &["dial", "--share-uri", &any_uri, "--message", "hello-share"],
    ));
    assert_eq!(dialed["share_id"], any_sid);
    assert_eq!(dialed["wire_version"], 2);

    // Host emits session_established (with share_id) and data.
    loop {
        let ev = read_json_line(&mut serve.stdout);
        if ev["event"] == "session_established" {
            assert_eq!(ev["share_id"], any_sid);
            break;
        }
    }
    loop {
        let ev = read_json_line(&mut serve.stdout);
        if ev["event"] == "data" {
            assert_eq!(ev["utf8"], "hello-share");
            break;
        }
    }

    // Dialing a share URI must never mutate the caller's roster.
    let c1_peers = json_out(&run_tendril(client1.path(), &["peers", "--all", "--json"]));
    assert_eq!(c1_peers["peers"], serde_json::json!([]));

    // Withdraw the `any` share: subsequent dial must fail.
    assert!(
        run_tendril(host.path(), &["share", "withdraw", &any_sid, "--json"])
            .status
            .success()
    );
    let after_withdraw = run_tendril(client1.path(), &["dial", "--share-uri", &any_uri]);
    assert!(
        !after_withdraw.status.success(),
        "dialing withdrawn share must fail"
    );

    // 2. Claim share (max-devices = 1): claim by client1, inspect, kick, block client1 & client2.
    let claim_share = json_out(&run_tendril(
        host.path(),
        &[
            "share",
            "create",
            "--cap",
            "chat.send",
            "--audience",
            "claim",
            "--max-devices",
            "1",
            "--advertise-local",
            "--json",
        ],
    ));
    let claim_sid = claim_share["share_id"].as_str().expect("sid").to_owned();
    let claim_uri = claim_share["uri"].as_str().expect("uri").to_owned();

    let c1_claim = json_out(&run_tendril(
        client1.path(),
        &[
            "dial",
            "--share-uri",
            &claim_uri,
            "--name",
            "laptop",
            "--message",
            "from-claim",
        ],
    ));
    assert_eq!(c1_claim["share_id"], claim_sid);

    let listed = json_out(&run_tendril(host.path(), &["share", "list", "--json"]));
    let entry = listed
        .as_array()
        .expect("array")
        .iter()
        .find(|s| s["share_id"] == claim_sid)
        .expect("claim share listed");
    assert_eq!(entry["claimed_devices"][0]["device_id"], c1_id);
    assert_eq!(entry["claimed_devices"][0]["name"], "laptop");
    assert_eq!(entry["claimed_devices"][0]["kicked"], false);

    let kicked = json_out(&run_tendril(
        host.path(),
        &["share", "kick", &claim_sid, &c1_id, "--json"],
    ));
    assert_eq!(kicked["share_id"], claim_sid);
    assert_eq!(kicked["kicked"], c1_id);

    let listed_after = json_out(&run_tendril(host.path(), &["share", "list", "--json"]));
    let entry_after = listed_after
        .as_array()
        .expect("array")
        .iter()
        .find(|s| s["share_id"] == claim_sid)
        .expect("claim share still listed");
    assert_eq!(entry_after["claimed_devices"][0]["kicked"], true);

    assert!(
        !run_tendril(client1.path(), &["dial", "--share-uri", &claim_uri])
            .status
            .success(),
        "kicked device must fail to reconnect"
    );
    assert!(
        !run_tendril(client2.path(), &["dial", "--share-uri", &claim_uri])
            .status
            .success(),
        "kicked slot stays counted against max-devices=1"
    );
}

#[test]
fn pipe_share_uri_forwards_exposed_service_and_denies_uncovered_service() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let echo_addr = echo_listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        while let Ok((mut stream, _)) = echo_listener.accept() {
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown(Shutdown::Write);
            });
        }
    });

    let host = TempDir::new().expect("host tempdir");
    let visitor = TempDir::new().expect("visitor tempdir");
    assert!(
        run_tendril(host.path(), &["init", "--host-id", "share-pipe-host"])
            .status
            .success()
    );

    let expose_arg = format!("echo={echo_addr}");
    let _serve = spawn_serve(host.path(), &["--expose", &expose_arg]);

    let share = json_out(&run_tendril(
        host.path(),
        &[
            "share",
            "create",
            "--cap",
            "pipe.open:echo",
            "--advertise-local",
            "--json",
        ],
    ));
    let uri = share["uri"].as_str().expect("uri").to_owned();

    // Permitted service forwards stdin/stdout cleanly and exits 0.
    let mut child = Command::new(tendril_bin())
        .arg("--state-dir")
        .arg(visitor.path())
        .args(["pipe", "echo", "--share-uri", &uri])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn share pipe");
    {
        let mut stdin = child.stdin.take().expect("pipe stdin");
        stdin
            .write_all(b"hello-pipe-share")
            .expect("write pipe stdin");
    }
    let out = child.wait_with_output().expect("wait pipe");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello-pipe-share");

    // Uncovered service is denied with exit code 3.
    let denied = run_tendril(visitor.path(), &["pipe", "other", "--share-uri", &uri]);
    assert_eq!(
        denied.status.code(),
        Some(3),
        "expected exit 3 (denied), stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
}
