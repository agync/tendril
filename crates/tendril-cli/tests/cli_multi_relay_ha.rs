use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tendril_relay::{RelayConfig, RelayServer};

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

fn run_tendril(state_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(tendril_bin())
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .output()
        .expect("run tendril bin")
}

fn read_json_line(reader: &mut BufReader<std::process::ChildStdout>) -> serde_json::Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read stdout line");
    assert!(n > 0, "unexpected EOF waiting for subprocess JSON line");
    serde_json::from_str(&line).expect("parse subprocess json line")
}

fn read_until_event(
    reader: &mut BufReader<std::process::ChildStdout>,
    event: &str,
) -> serde_json::Value {
    loop {
        let line = read_json_line(reader);
        if line["event"] == event {
            return line;
        }
    }
}

fn spawn_serve(
    state_dir: &Path,
    args: &[&str],
) -> (
    KillOnDrop,
    BufReader<std::process::ChildStdout>,
    serde_json::Value,
) {
    let mut serve = KillOnDrop(
        Command::new(tendril_bin())
            .arg("--state-dir")
            .arg(state_dir)
            .arg("serve")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let mut stdout = BufReader::new(serve.0.stdout.take().expect("serve stdout"));
    let listening = read_json_line(&mut stdout);
    assert_eq!(listening["event"], "listening", "{listening}");
    (serve, stdout, listening)
}

fn json_str_vec(val: &serde_json::Value, field: &str) -> Vec<String> {
    val[field]
        .as_array()
        .unwrap_or_else(|| panic!("missing array field {field}: {val}"))
        .iter()
        .map(|v| v.as_str().expect("string array item").to_owned())
        .collect()
}

fn dial_v2_with_retry(
    client_dir: &Path,
    endpoint: &str,
    grant: &str,
    message: &str,
) -> std::process::Output {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let out = run_tendril(
            client_dir,
            &[
                "dial",
                "--target",
                "host-multi",
                "--wire-v2",
                "--relay-v2",
                "--endpoint",
                endpoint,
                "--grant",
                grant,
                "--message",
                message,
            ],
        );
        if out.status.success() || Instant::now() >= deadline {
            return out;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

#[tokio::test]
async fn cli_multi_relay_ha_advertises_both_and_fails_over_v1_and_v2() {
    let r1 = RelayServer::bind(RelayConfig {
        host: "127.0.0.1".to_owned(),
        ..RelayConfig::default()
    })
    .await
    .expect("bind r1");
    let r1_handle = r1.spawn();
    let r1_ws = r1_handle.ws_url();
    let r1_v2 = r1_handle.ws_v2_url();

    let r2 = RelayServer::bind(RelayConfig {
        host: "127.0.0.1".to_owned(),
        ..RelayConfig::default()
    })
    .await
    .expect("bind r2");
    let r2_handle = r2.spawn();
    let r2_ws = r2_handle.ws_url();
    let r2_v2 = r2_handle.ws_v2_url();

    let host_dir = TempDir::new().expect("host dir");
    let client_dir = TempDir::new().expect("client dir");

    let host_path = host_dir.path().to_path_buf();
    let client_path = client_dir.path().to_path_buf();
    let r1_ws_c = r1_ws.clone();
    let r2_ws_c = r2_ws.clone();
    let r1_v2_c = r1_v2.clone();
    let r2_v2_c = r2_v2.clone();

    let (serve2, mut stdout2, grant) = tokio::task::spawn_blocking(move || {
        let init_host = run_tendril(&host_path, &["init", "--host-id", "host-multi"]);
        assert!(
            init_host.status.success(),
            "host init: {}",
            String::from_utf8_lossy(&init_host.stderr)
        );
        let init_cli = run_tendril(&client_path, &["init"]);
        assert!(
            init_cli.status.success(),
            "client init: {}",
            String::from_utf8_lossy(&init_cli.stderr)
        );
        let cli_info: serde_json::Value =
            serde_json::from_slice(&init_cli.stdout).expect("parse cli init");
        let cli_dev_id = cli_info["device_id"]
            .as_str()
            .expect("cli device_id")
            .to_owned();

        let (serve1, mut stdout1, listening1) = spawn_serve(
            &host_path,
            &[
                "--listen",
                "0.0.0.0:0",
                "--relay",
                &r1_ws_c,
                "--relay",
                &r2_ws_c,
                "--wire-v2",
                "--relay-v2",
                "--issue-code",
                "remote",
            ],
        );

        let relay_eps1 = json_str_vec(&listening1, "relay_endpoints");
        assert_eq!(relay_eps1.len(), 2, "{listening1}");
        assert!(
            relay_eps1
                .iter()
                .any(|ep| ep.starts_with(&format!("{r1_ws_c}#"))),
            "{relay_eps1:?}"
        );
        assert!(
            relay_eps1
                .iter()
                .any(|ep| ep.starts_with(&format!("{r2_ws_c}#"))),
            "{relay_eps1:?}"
        );

        let advertised1 = json_str_vec(&listening1, "advertised_endpoints");
        assert!(advertised1.contains(&r1_ws_c), "{advertised1:?}");
        assert!(advertised1.contains(&r2_ws_c), "{advertised1:?}");

        let uri = listening1["pairing_uri"]
            .as_str()
            .expect("pairing_uri")
            .to_owned();
        let pair_out = run_tendril(
            &client_path,
            &[
                "pair",
                "--pairing-uri",
                &uri,
                "--wire-v2",
                "--name",
                "multi-client",
            ],
        );
        assert!(
            pair_out.status.success(),
            "pair stderr: {}",
            String::from_utf8_lossy(&pair_out.stderr)
        );
        let paired_info: serde_json::Value =
            serde_json::from_slice(&pair_out.stdout).expect("pair json");
        let sas = paired_info["sas"].as_str().expect("sas");
        let paired_ev = read_until_event(&mut stdout1, "paired");
        assert_eq!(paired_ev["device_id"], cli_dev_id);
        assert_eq!(paired_ev["sas"], sas);

        assert!(
            run_tendril(&client_path, &["confirm", "host-multi", "--sas", sas])
                .status
                .success()
        );
        assert!(
            run_tendril(&host_path, &["confirm", &cli_dev_id, "--sas", sas])
                .status
                .success()
        );
        let mint_out = run_tendril(&host_path, &["mint", &cli_dev_id, "--cap", "fs.read"]);
        assert!(
            mint_out.status.success(),
            "mint stderr: {}",
            String::from_utf8_lossy(&mint_out.stderr)
        );
        let grant = String::from_utf8(mint_out.stdout)
            .expect("grant utf8")
            .trim()
            .to_owned();

        // Confirm dynamic /v2/relay sync registered both r1 and r2 mailboxes while serve1 runs.
        let dial_r1_v2 = dial_v2_with_retry(&client_path, &r1_v2_c, &grant, "hello-r1-v2");
        assert!(
            dial_r1_v2.status.success(),
            "initial r1 v2 dial failed: {}",
            String::from_utf8_lossy(&dial_r1_v2.stderr)
        );
        let est1 = read_until_event(&mut stdout1, "session_established");
        assert_eq!(est1["provider"], "Relay");
        let data1 = read_until_event(&mut stdout1, "data");
        assert_eq!(data1["utf8"], "hello-r1-v2");

        let dial_r2_v2 = dial_v2_with_retry(&client_path, &r2_v2_c, &grant, "hello-r2-v2");
        assert!(
            dial_r2_v2.status.success(),
            "initial r2 v2 dial failed: {}",
            String::from_utf8_lossy(&dial_r2_v2.stderr)
        );
        let est2 = read_until_event(&mut stdout1, "session_established");
        assert_eq!(est2["provider"], "Relay");
        let data2 = read_until_event(&mut stdout1, "data");
        assert_eq!(data2["utf8"], "hello-r2-v2");

        drop(serve1);

        // Restart serve with the confirmed peer already present and verify both v2 URLs report.
        let (serve2, stdout2, listening2) = spawn_serve(
            &host_path,
            &[
                "--listen",
                "0.0.0.0:0",
                "--relay",
                &r1_ws_c,
                "--relay",
                &r2_ws_c,
                "--wire-v2",
                "--relay-v2",
            ],
        );
        let relay_eps2 = json_str_vec(&listening2, "relay_endpoints");
        assert_eq!(relay_eps2.len(), 2, "{listening2}");

        let v2_eps2 = json_str_vec(&listening2, "relay_v2_endpoints");
        assert_eq!(v2_eps2.len(), 2, "{listening2}");
        assert!(
            v2_eps2
                .iter()
                .any(|ep| ep.starts_with(&format!("{r1_v2_c}#"))),
            "{v2_eps2:?}"
        );
        assert!(
            v2_eps2
                .iter()
                .any(|ep| ep.starts_with(&format!("{r2_v2_c}#"))),
            "{v2_eps2:?}"
        );

        (serve2, stdout2, grant)
    })
    .await
    .expect("blocking phase 1");

    r1_handle.stop().await.expect("stop r1");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let client_path2 = client_dir.path().to_path_buf();
    let r2_v2_failover = r2_v2.clone();
    tokio::task::spawn_blocking(move || {
        let _keep_serve_alive = serve2;

        let dial_v1 = run_tendril(
            &client_path2,
            &[
                "dial",
                "--target",
                "host-multi",
                "--wire-v2",
                "--grant",
                &grant,
                "--message",
                "failover-r2-v1",
            ],
        );
        assert!(
            dial_v1.status.success(),
            "failover v1 dial via r2 failed: {}",
            String::from_utf8_lossy(&dial_v1.stderr)
        );
        let est_v1 = read_until_event(&mut stdout2, "session_established");
        assert_eq!(est_v1["provider"], "Relay");
        let data_v1 = read_until_event(&mut stdout2, "data");
        assert_eq!(data_v1["utf8"], "failover-r2-v1");

        let dial_v2 = dial_v2_with_retry(&client_path2, &r2_v2_failover, &grant, "failover-r2-v2");
        assert!(
            dial_v2.status.success(),
            "failover v2 dial via r2 failed: {}",
            String::from_utf8_lossy(&dial_v2.stderr)
        );
        let est_v2 = read_until_event(&mut stdout2, "session_established");
        assert_eq!(est_v2["provider"], "Relay");
        let data_v2 = read_until_event(&mut stdout2, "data");
        assert_eq!(data_v2["utf8"], "failover-r2-v2");
    })
    .await
    .expect("blocking phase 2");

    r2_handle.stop().await.expect("stop r2");
}

#[test]
fn cli_multi_relay_ha_rejects_invalid_flag_combinations() {
    let dir = TempDir::new().expect("state dir");
    assert!(run_tendril(dir.path(), &["init"]).status.success());

    let too_many = run_tendril(
        dir.path(),
        &[
            "serve",
            "--listen",
            "0.0.0.0:0",
            "--relay",
            "ws://127.0.0.1:10001/v1/relay",
            "--relay",
            "ws://127.0.0.1:10002/v1/relay",
            "--relay",
            "ws://127.0.0.1:10003/v1/relay",
            "--relay",
            "ws://127.0.0.1:10004/v1/relay",
            "--relay",
            "ws://127.0.0.1:10005/v1/relay",
            "--relay",
            "ws://127.0.0.1:10006/v1/relay",
            "--relay",
            "ws://127.0.0.1:10007/v1/relay",
        ],
    );
    assert!(!too_many.status.success(), "expected >6 --relay rejection");
    assert!(
        String::from_utf8_lossy(&too_many.stderr).contains("at most 6 --relay URLs"),
        "{}",
        String::from_utf8_lossy(&too_many.stderr)
    );

    let multi_with_host = run_tendril(
        dir.path(),
        &[
            "serve",
            "--listen",
            "0.0.0.0:0",
            "--relay",
            "ws://127.0.0.1:10001/v1/relay",
            "--relay",
            "ws://127.0.0.1:10002/v1/relay",
            "--relay-host",
            "127.0.0.1",
        ],
    );
    assert!(
        !multi_with_host.status.success(),
        "expected multiple --relay + --relay-host rejection"
    );
    assert!(
        String::from_utf8_lossy(&multi_with_host.stderr)
            .contains("--relay-host cannot be combined with multiple --relay origins"),
        "{}",
        String::from_utf8_lossy(&multi_with_host.stderr)
    );

    let multi_with_meeting = run_tendril(
        dir.path(),
        &[
            "serve",
            "--listen",
            "0.0.0.0:0",
            "--relay",
            "ws://127.0.0.1:10001/v1/relay",
            "--relay",
            "ws://127.0.0.1:10002/v1/relay",
            "--meeting",
        ],
    );
    assert!(
        !multi_with_meeting.status.success(),
        "expected multiple --relay + --meeting rejection"
    );
    assert!(
        String::from_utf8_lossy(&multi_with_meeting.stderr)
            .contains("--meeting requires exactly one /v1/relay URL"),
        "{}",
        String::from_utf8_lossy(&multi_with_meeting.stderr)
    );

    // Same origin with /v1/relay + /v2/relay and explicit --relay-host must NOT be rejected.
    let (same_origin_serve, _so_out, so_listening) = spawn_serve(
        dir.path(),
        &[
            "--listen",
            "0.0.0.0:0",
            "--relay",
            "ws://127.0.0.1:10001/v1/relay",
            "--relay",
            "ws://127.0.0.1:10001/v2/relay",
            "--relay-host",
            "127.0.0.1",
        ],
    );
    assert_eq!(so_listening["event"], "listening", "{so_listening}");
    drop(same_origin_serve);
}
