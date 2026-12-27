//! The C ABI peer list, the path of a session, path-scoped authorization and the session write
//! limit.

mod common;

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::time::{Duration, Instant};

use common::while_blocked;
use serde_json::Value;
use tempfile::TempDir;
use tendril_core::grants::{GrantUnsigned, sign_grant};
use tendril_ffi::{
    TENDRIL_ERR_INVALID_ARG, TENDRIL_OK, TendrilEndpoint, TendrilSession, tendril_endpoint_close,
    tendril_endpoint_configure_transports_json, tendril_endpoint_confirm_peer,
    tendril_endpoint_export_identity_json, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_pairing_uri, tendril_endpoint_mint_grant, tendril_endpoint_new,
    tendril_endpoint_pair_accept, tendril_endpoint_pair_uri, tendril_endpoint_pair_v2_accept,
    tendril_endpoint_pair_v2_uri, tendril_endpoint_peers, tendril_endpoint_revoke_peer,
    tendril_endpoint_serve_direct, tendril_endpoint_serve_relay, tendril_last_error,
    tendril_session_accept, tendril_session_accept_v2, tendril_session_authorize_path,
    tendril_session_connect, tendril_session_connect_v2, tendril_session_free,
    tendril_session_path, tendril_session_send_data, tendril_string_free,
};
use tendril_relay::{RelayConfig, RelayServer};
use tendril_runtime::deserialize_identity_json;

fn cs(s: &str) -> CString {
    CString::new(s).expect("no interior NUL")
}

fn take(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null());
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("utf8")
        .to_owned();
    unsafe { tendril_string_free(ptr) };
    s
}

fn last_error() -> String {
    let mut buf = [0 as c_char; 512];
    unsafe { tendril_last_error(buf.as_mut_ptr(), buf.len()) };
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn json(rc: i32, out: *mut c_char) -> Value {
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    serde_json::from_str(&take(out)).expect("json")
}

struct Ep {
    ptr: *mut TendrilEndpoint,
    _dir: TempDir,
}

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.ptr) };
    }
}

impl Ep {
    fn open(host_id: &str) -> Ep {
        let dir = TempDir::new().expect("dir");
        let path = cs(dir.path().to_str().expect("path"));
        let name = cs(host_id);
        let ptr = unsafe { tendril_endpoint_new(path.as_ptr(), name.as_ptr()) };
        assert!(!ptr.is_null(), "{}", last_error());
        Ep { ptr, _dir: dir }
    }

    fn serve_direct(&self) -> String {
        let bind = cs("127.0.0.1:0");
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_serve_direct(self.ptr, bind.as_ptr(), &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        take(out)
    }

    fn device_id(&self) -> String {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_info_json(self.ptr, &raw mut out) };
        json(rc, out)["device_id"].as_str().expect("id").to_owned()
    }

    fn peers_text(&self) -> String {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_peers(self.ptr, &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        take(out)
    }

    fn peers(&self) -> Vec<Value> {
        serde_json::from_str(&self.peers_text()).expect("peers json")
    }

    /// Pairs `client` with this host by URI and returns the SAS. The client pins the host;
    /// the host keeps the client pending.
    fn pair(&self, client: &Ep, wire: u8) -> String {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_issue_pairing_uri(self.ptr, ptr::null(), &raw mut out) };
        let uri = cs(json(rc, out)["uri"].as_str().expect("uri"));
        let host = self.ptr as usize;
        let accept = move || {
            let host = host as *mut TendrilEndpoint;
            let mut out = ptr::null_mut();
            let rc = unsafe {
                if wire == 2 {
                    tendril_endpoint_pair_v2_accept(host, 15_000, &raw mut out)
                } else {
                    tendril_endpoint_pair_accept(host, 15_000, &raw mut out)
                }
            };
            json(rc, out)
        };
        let (accepted, ()) = while_blocked(
            || unsafe { tendril_endpoint_close(host as *mut TendrilEndpoint) },
            accept,
            || {
                let pair = if wire == 2 {
                    tendril_endpoint_pair_v2_uri
                } else {
                    tendril_endpoint_pair_uri
                };
                let mut out = ptr::null_mut();
                let rc = unsafe {
                    pair(
                        client.ptr,
                        uri.as_ptr(),
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        &raw mut out,
                    )
                };
                assert_eq!(rc, TENDRIL_OK, "{}", last_error());
                unsafe { tendril_string_free(out) };
            },
        );
        accepted["sas"].as_str().expect("sas").to_owned()
    }

    fn configure(&self, json: &str) -> i32 {
        let json = cs(json);
        unsafe { tendril_endpoint_configure_transports_json(self.ptr, json.as_ptr()) }
    }

    fn confirm(&self, peer: &str, sas: &str) {
        let (peer, sas) = (cs(peer), cs(sas));
        let rc = unsafe { tendril_endpoint_confirm_peer(self.ptr, peer.as_ptr(), sas.as_ptr()) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    }
}

struct Sess(*mut TendrilSession);

impl Drop for Sess {
    fn drop(&mut self) {
        unsafe { tendril_session_free(self.0) };
    }
}

impl Sess {
    fn path(&self) -> String {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_path(self.0, &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        take(out)
    }

    fn allows(&self, action: &str, path: &str) -> bool {
        let (action, path) = (cs(action), cs(path));
        let mut allowed = 2u8;
        let rc = unsafe {
            tendril_session_authorize_path(self.0, action.as_ptr(), path.as_ptr(), &raw mut allowed)
        };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        allowed == 1
    }
}

#[test]
fn peers_lists_states_in_order_without_secrets() {
    let host = Ep::open("peers-host");
    host.serve_direct();
    assert_eq!(host.peers(), Vec::<Value>::new());

    let clients = [Ep::open("a"), Ep::open("b"), Ep::open("c")];
    let ids: Vec<String> = clients.iter().map(Ep::device_id).collect();
    let sas: Vec<String> = clients
        .iter()
        .zip([1, 2, 1])
        .map(|(client, wire)| host.pair(client, wire))
        .collect();
    host.confirm(&ids[0], &sas[0]);
    host.confirm(&ids[2], &sas[2]);
    let revoked = cs(&ids[2]);
    assert_eq!(
        unsafe { tendril_endpoint_revoke_peer(host.ptr, revoked.as_ptr()) },
        TENDRIL_OK
    );

    let peers = host.peers();
    let mut sorted = ids.clone();
    sorted.sort();
    let listed: Vec<&str> = peers
        .iter()
        .map(|p| p["peer_id"].as_str().expect("peer_id"))
        .collect();
    assert_eq!(listed, sorted);
    for (id, state) in ids.iter().zip(["active", "pending", "revoked"]) {
        let peer = peers
            .iter()
            .find(|p| p["peer_id"] == id.as_str())
            .expect("listed");
        assert_eq!(peer["state"], state, "{peer}");
        assert_eq!(peer["device_id"], id.as_str());
        let fields: Vec<&str> = peer
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            fields,
            [
                "device_id",
                "fingerprint",
                "has_routes",
                "kind",
                "min_wire_version",
                "name",
                "peer_id",
                "state"
            ]
        );
    }
    let text = host.peers_text();
    for secret in &sas {
        assert!(!text.contains(secret.as_str()), "SAS listed: {text}");
    }
    for word in ["sas", "_pub", "key", "secret", "grant", "sig", "relay"] {
        assert!(!text.contains(word), "{word} listed: {text}");
    }

    // The client lists the host it pinned, under its host id.
    let pinned = clients[0].peers();
    assert_eq!(pinned.len(), 1, "{pinned:?}");
    assert_eq!(pinned[0]["peer_id"], "peers-host");
    assert_eq!(pinned[0]["state"], "active");
    assert_eq!(pinned[0]["has_routes"], true);
}

/// Connects `client` to `host` and returns the client and host sessions.
fn connect(host: &Ep, client: &Ep, grant: &str, at: Option<&str>, wire: u8) -> (Sess, Sess) {
    let listener = host.ptr as usize;
    let accept = move || {
        let host = listener as *mut TendrilEndpoint;
        let s = unsafe {
            if wire == 2 {
                tendril_session_accept_v2(host, 8_000)
            } else {
                tendril_session_accept(host, 8_000)
            }
        };
        assert!(!s.is_null(), "accept: {}", last_error());
        s as usize
    };
    let (accepted, s) = while_blocked(
        || unsafe { tendril_endpoint_close(listener as *mut TendrilEndpoint) },
        accept,
        || {
            let target = cs("path-host");
            let grant = cs(grant);
            let at = at.map(cs);
            let at = at.as_ref().map_or(ptr::null(), |c| c.as_ptr());
            let relay_host = cs("localhost");
            let connect = if wire == 2 {
                tendril_session_connect_v2
            } else {
                tendril_session_connect
            };
            let s = unsafe {
                connect(
                    client.ptr,
                    at,
                    relay_host.as_ptr(),
                    target.as_ptr(),
                    grant.as_ptr(),
                )
            };
            assert!(!s.is_null(), "connect: {}", last_error());
            s
        },
    );
    let host_sess = Sess(accepted as *mut TendrilSession);
    (Sess(s), host_sess)
}

/// A host and a client paired over `wire`, with a grant to read below `/photos`.
fn granted(wire: u8) -> (Ep, Ep, String) {
    let host = Ep::open("path-host");
    host.serve_direct();
    let client = Ep::open("path-client");
    let sas = host.pair(&client, wire);
    let id = client.device_id();
    host.confirm(&id, &sas);
    let (peer, caps) = (cs(&id), cs(r#"["fs.read:/photos/*"]"#));
    let mut out = ptr::null_mut();
    let rc = unsafe {
        tendril_endpoint_mint_grant(host.ptr, peer.as_ptr(), caps.as_ptr(), 3600, &raw mut out)
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    let grant = take(out);
    (host, client, grant)
}

fn check_path_rules(host_sess: &Sess) {
    assert!(host_sess.allows("fs.read", "/photos/a.jpg"));
    assert!(host_sess.allows("fs.read", "/photos/Summer%202026.jpg"));
    assert!(host_sess.allows("fs.read", "/photos/%C3%A9t%C3%A9.jpg"));
    for (action, path) in [
        ("fs.write", "/photos/a.jpg"),
        ("fs.read", "/music/a.mp3"),
        ("fs.read", "/photos"),
        ("fs.read", "/photos/../etc/passwd"),
        ("fs.read", "/photos/./a.jpg"),
        ("fs.read", "/photos//a.jpg"),
        ("fs.read", "photos/a.jpg"),
        ("fs.read", "/photos/Summer 2026.jpg"),
        ("fs.read", "/photos/caf\u{e9}.jpg"),
        ("fs.read:/photos/a.jpg", "/photos/a.jpg"),
        ("fs.read", "/photos/%2e%2e/x"),
        ("fs.read", "/photos/.%2E/x"),
        ("fs.read", "/photos/..%2fx"),
        ("fs.read", "/photos/%2F"),
        ("fs.read", "/photos/%5C"),
        ("fs.read", "/photos/%2A"),
        ("fs.read", "/photos/%00"),
        ("fs.read", "/photos/%7F"),
        ("fs.read", "/photos/%41"),
        ("fs.read", "/photos/%c3%a9"),
        ("fs.read", "/photos/%"),
        ("fs.read", "/photos/%2"),
        ("fs.read", "/photos/%GG"),
    ] {
        assert!(!host_sess.allows(action, path), "{action} {path}");
    }
}

#[test]
fn a_direct_session_reports_its_path_and_checks_scoped_paths() {
    for wire in [1, 2] {
        let (host, client, grant) = granted(wire);
        let (client_sess, host_sess) = connect(&host, &client, &grant, None, wire);
        assert_eq!(client_sess.path(), "direct", "wire {wire}");
        assert_eq!(host_sess.path(), "direct", "wire {wire}");
        check_path_rules(&host_sess);
        // The dialing side answers for the grant it presented.
        assert!(client_sess.allows("fs.read", "/photos/a.jpg"));
        assert!(!client_sess.allows("fs.read", "/music/a.mp3"));
    }
}

#[test]
fn a_relayed_session_reports_the_relay_path() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let relay = rt.block_on(async {
        RelayServer::bind(RelayConfig::default())
            .await
            .expect("bind relay")
            .spawn()
    });
    let (host, client, grant) = granted(1);
    let (url, relay_host) = (cs(&relay.ws_url()), cs("localhost"));
    let mut out = ptr::null_mut();
    let rc = unsafe {
        tendril_endpoint_serve_relay(host.ptr, url.as_ptr(), relay_host.as_ptr(), &raw mut out)
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    let at = take(out);
    let (client_sess, host_sess) = connect(&host, &client, &grant, Some(&at), 1);
    assert_eq!(client_sess.path(), "relay");
    assert_eq!(host_sess.path(), "relay");
    check_path_rules(&host_sess);
}

/// A grant the host key signs directly, as a version without the escape rule could mint it.
fn older_grant(host: &Ep, client: &str, caps: &[&str]) -> String {
    let mut out = ptr::null_mut();
    let rc = unsafe { tendril_endpoint_export_identity_json(host.ptr, &raw mut out) };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    let identity = deserialize_identity_json(&take(out)).expect("identity");
    let grant = sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: identity.host_id().to_owned(),
            subject: client.to_owned(),
            caps: caps.iter().map(|&c| c.to_owned()).collect(),
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2099-01-01T00:00:00Z".to_owned(),
            nonce: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            delegated_from: Vec::new(),
            uses: None,
            machine: None,
        },
        identity.signing_key(),
    )
    .expect("sign");
    serde_json::to_string(&grant).expect("json")
}

#[test]
fn a_refused_path_in_a_grant_costs_that_capability_alone() {
    for wire in [1, 2] {
        let (host, client, _) = granted(wire);
        let id = client.device_id();

        // Minting it is refused, naming the escape.
        let (peer, caps) = (cs(&id), cs(r#"["fs.read:/photos/%c3%a9/*"]"#));
        let mut out = ptr::null_mut();
        let rc = unsafe {
            tendril_endpoint_mint_grant(host.ptr, peer.as_ptr(), caps.as_ptr(), 60, &raw mut out)
        };
        assert_ne!(rc, TENDRIL_OK);
        assert!(
            last_error().contains("percent escape c3 must use uppercase hex"),
            "{}",
            last_error()
        );

        // An older grant that holds one still opens the session.
        let grant = older_grant(&host, &id, &["fs.read:/photos/%c3%a9/*", "fs.read:/docs/*"]);
        let (_client_sess, host_sess) = connect(&host, &client, &grant, None, wire);
        assert!(host_sess.allows("fs.read", "/docs/a"), "wire {wire}");
        for path in ["/photos/%c3%a9/x", "/photos/%C3%A9/x", "/photos/a"] {
            assert!(!host_sess.allows("fs.read", path), "wire {wire} {path}");
        }
    }
}

#[test]
fn path_and_peer_calls_refuse_null_arguments() {
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_endpoint_peers(ptr::null_mut(), &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert!(out.is_null());
    assert_eq!(
        unsafe { tendril_session_path(ptr::null(), &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert!(out.is_null());
    let (action, path) = (cs("fs.read"), cs("/a"));
    let mut allowed = 1u8;
    assert_eq!(
        unsafe {
            tendril_session_authorize_path(
                ptr::null(),
                action.as_ptr(),
                path.as_ptr(),
                &raw mut allowed,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
}

#[test]
fn the_session_write_limit_is_refused_outside_its_range() {
    let host = Ep::open("limit-host");
    for ms in [1000, 30_000, 120_000] {
        let rc = host.configure(&format!(r#"{{"session_write_timeout_ms": {ms}}}"#));
        assert_eq!(rc, TENDRIL_OK, "{ms}: {}", last_error());
    }
    for ms in ["0", "999", "120001", "-1", "1000.5", r#""1000""#] {
        let rc = host.configure(&format!(r#"{{"session_write_timeout_ms": {ms}}}"#));
        assert_eq!(rc, TENDRIL_ERR_INVALID_ARG, "{ms}");
    }
}

/// Sends to a peer that reads nothing until a write fails, and returns how long that write took.
fn blocked_write(sess: &Sess) -> Duration {
    let chunk = vec![0u8; 60_000];
    for _ in 0..4096 {
        let started = Instant::now();
        if unsafe { tendril_session_send_data(sess.0, chunk.as_ptr(), chunk.len()) } != TENDRIL_OK {
            return started.elapsed();
        }
    }
    panic!("every write to a peer that reads nothing went through");
}

#[test]
fn the_session_write_limit_applies_to_dialled_and_accepted_sessions() {
    for wire in [1, 2] {
        let (host, client, grant) = granted(wire);
        for ep in [&host, &client] {
            let rc = ep.configure(r#"{"session_write_timeout_ms": 1000}"#);
            assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        }
        for dialled in [true, false] {
            let (client_sess, host_sess) = connect(&host, &client, &grant, None, wire);
            let sender = if dialled { &client_sess } else { &host_sess };
            let took = blocked_write(sender);
            // Well below the default limit of 30 s.
            assert!(
                took < Duration::from_secs(10),
                "wire {wire}, dialled {dialled}: {took:?}"
            );
        }
    }
}
