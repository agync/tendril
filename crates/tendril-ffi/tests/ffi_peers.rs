//! The C ABI peer list, the path of a session, path-scoped authorization and the session write
//! limit.

mod common;

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::while_blocked;
use serde_json::Value;
use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_decode, device_id};
use tendril_core::grants::{GrantUnsigned, sign_grant};
use tendril_ffi::{
    TENDRIL_ERR_INVALID_ARG, TENDRIL_ERR_NOT_FOUND, TENDRIL_ERR_PROTOCOL, TENDRIL_OK,
    TendrilEndpoint, TendrilSession, tendril_endpoint_add_trust_anchor, tendril_endpoint_close,
    tendril_endpoint_configure_transports_json, tendril_endpoint_confirm_peer,
    tendril_endpoint_export_identity_json, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_pairing_uri, tendril_endpoint_mint_grant, tendril_endpoint_new,
    tendril_endpoint_pair_accept, tendril_endpoint_pair_uri, tendril_endpoint_pair_v2_accept,
    tendril_endpoint_pair_v2_uri, tendril_endpoint_peers, tendril_endpoint_revoke_peer,
    tendril_endpoint_revoke_peer_listing, tendril_endpoint_serve_direct,
    tendril_endpoint_serve_relay, tendril_last_error, tendril_last_error_code,
    tendril_session_accept, tendril_session_accept_v2, tendril_session_authorize_path,
    tendril_session_close, tendril_session_connect, tendril_session_connect_v2,
    tendril_session_connect_with_options, tendril_session_free, tendril_session_grant,
    tendril_session_path, tendril_session_poll_event, tendril_session_route_json,
    tendril_session_send_data, tendril_session_shutdown, tendril_string_free,
};
use tendril_relay::{RelayConfig, RelayServer};
use tendril_runtime::{StateStore, deserialize_identity_json};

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

fn last_code() -> String {
    let mut buf = [0 as c_char; 64];
    unsafe { tendril_last_error_code(buf.as_mut_ptr(), buf.len()) };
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
    dir: TempDir,
}

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.ptr) };
    }
}

impl Ep {
    fn open(host_id: &str) -> Ep {
        Self::open_named(Some(host_id))
    }

    /// Without a name the host id is the device id.
    fn open_named(host_id: Option<&str>) -> Ep {
        let dir = TempDir::new().expect("dir");
        let path = cs(dir.path().to_str().expect("path"));
        let name = host_id.map(cs);
        let name = name.as_ref().map_or(ptr::null(), |name| name.as_ptr());
        let ptr = unsafe { tendril_endpoint_new(path.as_ptr(), name) };
        assert!(!ptr.is_null(), "{}", last_error());
        Ep { ptr, dir }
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

    fn route(&self) -> Value {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_route_json(self.0, &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        let raw = take(out);
        assert!(
            !raw.contains("127.0.0.1") && !raw.contains("/v1/relay"),
            "leaked addr: {raw}"
        );
        serde_json::from_str(&raw).expect("route json")
    }

    fn grant(&self, caps_json: &str, ttl_secs: u64) -> Result<Value, (i32, String)> {
        let caps = cs(caps_json);
        // A failed call leaves no stale pointer behind.
        let mut out = ptr::dangling_mut();
        let rc = unsafe { tendril_session_grant(self.0, caps.as_ptr(), ttl_secs, &raw mut out) };
        if rc == TENDRIL_OK {
            return Ok(json(rc, out));
        }
        assert!(out.is_null());
        Err((rc, last_code()))
    }

    fn next_event(&self) -> Value {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_poll_event(self.0, 8_000, &raw mut out) };
        json(rc, out)
    }

    fn close(&self) {
        let reason = cs("done");
        let rc = unsafe { tendril_session_close(self.0, 1000, reason.as_ptr()) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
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
fn revoke_peer_listing_returns_what_else_shares_a_key() {
    let host = Ep::open("listing-host");
    host.serve_direct();
    let client = Ep::open("listing-client");
    let sas = host.pair(&client, 1);
    let id = client.device_id();
    host.confirm(&id, &sas);
    let mut out = ptr::null_mut();
    let rc = unsafe { tendril_endpoint_info_json(client.ptr, &raw mut out) };
    let signing = json(rc, out)["signing_pub"]
        .as_str()
        .expect("key")
        .to_owned();
    let signing = b64url_decode(&signing).expect("base64");
    let anchor = cs("ci");
    let rc = unsafe {
        tendril_endpoint_add_trust_anchor(
            host.ptr,
            anchor.as_ptr(),
            signing.as_ptr(),
            signing.len(),
        )
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());

    let listing = |peer: &str, options: Option<&str>| {
        let (peer, options) = (cs(peer), options.map(cs));
        let options = options.as_ref().map_or(ptr::null(), |o| o.as_ptr());
        // A failed call leaves no stale pointer behind.
        let mut out = ptr::dangling_mut();
        let rc = unsafe {
            tendril_endpoint_revoke_peer_listing(host.ptr, peer.as_ptr(), options, &raw mut out)
        };
        if rc == TENDRIL_OK {
            return Ok(json(rc, out));
        }
        assert!(out.is_null());
        Err(rc)
    };
    assert_eq!(listing("nobody", None), Err(TENDRIL_ERR_NOT_FOUND));
    assert_eq!(listing(&id, Some("{")), Err(TENDRIL_ERR_INVALID_ARG));
    assert_eq!(host.peers()[0]["state"], "active");

    let also = listing(&id, Some(r#"{"notify": false}"#)).expect("revoke");
    assert_eq!(
        also,
        serde_json::json!([{
            "id": "ci", "name": "ci", "kind": "trust_anchor", "reason": "same_signing_key",
        }])
    );
    assert_eq!(host.peers()[0]["state"], "revoked");
    assert_eq!(listing(&id, None), Ok(serde_json::json!([])));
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
        assert_eq!(peer["direction"], "device");
        assert_eq!(peer["unlinked_key_hint"], false);
        assert_eq!(peer["shared_signing_key_peers"], serde_json::json!([]));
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
                "direction",
                "fingerprint",
                "has_routes",
                "kind",
                "min_wire_version",
                "name",
                "peer_id",
                "shared_signing_key_peers",
                "state",
                "unlinked_key_hint"
            ]
        );
        for (field, value) in peer.as_object().expect("object") {
            let rendered = value.to_string();
            for word in ["sas", "_pub", "key", "secret", "grant", "sig", "relay"] {
                assert!(
                    !rendered.contains(word),
                    "{word} listed in {field}: {rendered}"
                );
            }
        }
    }
    let text = host.peers_text();
    for secret in &sas {
        assert!(!text.contains(secret.as_str()), "SAS listed: {text}");
    }
    for word in ["sas", "_pub", "secret", "grant", "relay"] {
        assert!(!text.contains(word), "{word} listed: {text}");
    }

    // The client lists the host it pinned, under its host id.
    let pinned = clients[0].peers();
    assert_eq!(pinned.len(), 1, "{pinned:?}");
    assert_eq!(pinned[0]["peer_id"], "peers-host");
    assert_eq!(pinned[0]["direction"], "host");
    assert_eq!(pinned[0]["state"], "active");
    assert_eq!(pinned[0]["has_routes"], true);
    assert_eq!(pinned[0]["unlinked_key_hint"], false);
    assert_eq!(pinned[0]["shared_signing_key_peers"], serde_json::json!([]));
}

#[test]
fn peers_flags_shared_signing_key_with_different_static_key() {
    let host = Ep::open("hint-host");
    let shared_sig = SigningKeypair::from_seed([0x61; 32]).public_key().clone();
    let other_sig = SigningKeypair::from_seed([0x62; 32]).public_key().clone();
    let s1 = *StaticKeypair::from_scalar([0x71; 32]).public_bytes();
    let s2 = *StaticKeypair::from_scalar([0x72; 32]).public_bytes();
    let s3 = *StaticKeypair::from_scalar([0x73; 32]).public_bytes();
    let (id1, id2, id3) = (device_id(&s1), device_id(&s2), device_id(&s3));
    StateStore::open_or_create(host.dir.path())
        .expect("store")
        .update_roster(|roster| {
            roster.record_pending_pair(
                s1,
                Some(shared_sig.clone()),
                "A".into(),
                "cli".into(),
                "1".into(),
            )?;
            roster.confirm_peer(&id1, Some("1"))?;
            roster.record_pending_pair(
                s2,
                Some(shared_sig),
                "B".into(),
                "cli".into(),
                "2".into(),
            )?;
            roster.confirm_peer(&id2, Some("2"))?;
            roster.record_pending_pair(
                s3,
                Some(other_sig),
                "C".into(),
                "cli".into(),
                "3".into(),
            )?;
            roster.confirm_peer(&id3, Some("3"))?;
            Ok(())
        })
        .expect("seed");

    let peers = host.peers();
    let row_for = |id: &str| peers.iter().find(|p| p["peer_id"] == id).expect("peer");
    assert_eq!(row_for(&id1)["unlinked_key_hint"], true);
    assert_eq!(
        row_for(&id1)["shared_signing_key_peers"],
        serde_json::json!([id2])
    );
    assert_eq!(row_for(&id2)["unlinked_key_hint"], true);
    assert_eq!(
        row_for(&id2)["shared_signing_key_peers"],
        serde_json::json!([id1])
    );
    assert_eq!(row_for(&id3)["unlinked_key_hint"], false);
    assert_eq!(
        row_for(&id3)["shared_signing_key_peers"],
        serde_json::json!([])
    );
}

/// Connects `client` to `host` and returns the client and host sessions.
fn connect(
    host: &Ep,
    client: &Ep,
    grant: Option<&str>,
    at: Option<&str>,
    wire: u8,
) -> (Sess, Sess) {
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
            let grant = grant.map(cs);
            let grant = grant.as_ref().map_or(ptr::null(), |c| c.as_ptr());
            let at = at.map(cs);
            let at = at.as_ref().map_or(ptr::null(), |c| c.as_ptr());
            let relay_host = cs("localhost");
            let connect = if wire == 2 {
                tendril_session_connect_v2
            } else {
                tendril_session_connect
            };
            let s = unsafe { connect(client.ptr, at, relay_host.as_ptr(), target.as_ptr(), grant) };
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
        let (client_sess, host_sess) = connect(&host, &client, Some(&grant), None, wire);
        assert_eq!(client_sess.path(), "direct", "wire {wire}");
        assert_eq!(host_sess.path(), "direct", "wire {wire}");
        let want_route = serde_json::json!({
            "provider": "direct",
            "path_class": "lan",
            "upgraded": false,
        });
        assert_eq!(client_sess.route(), want_route, "wire {wire}");
        assert_eq!(host_sess.route(), want_route, "wire {wire}");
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
    let (client_sess, host_sess) = connect(&host, &client, Some(&grant), Some(&at), 1);
    assert_eq!(client_sess.path(), "relay");
    assert_eq!(host_sess.path(), "relay");
    let want_relay = serde_json::json!({
        "provider": "relay",
        "path_class": "remote",
        "upgraded": false,
    });
    assert_eq!(client_sess.route(), want_relay);
    assert_eq!(host_sess.route(), want_relay);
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
        let (_client_sess, host_sess) = connect(&host, &client, Some(&grant), None, wire);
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
    out = ptr::dangling_mut();
    assert_eq!(
        unsafe { tendril_session_route_json(ptr::null(), &raw mut out) },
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
            let (client_sess, host_sess) = connect(&host, &client, Some(&grant), None, wire);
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

/// A host and a client paired over `wire`, with nothing granted.
fn paired(wire: u8) -> (Ep, Ep) {
    let host = Ep::open("path-host");
    host.serve_direct();
    let client = Ep::open("path-client");
    let sas = host.pair(&client, wire);
    host.confirm(&client.device_id(), &sas);
    (host, client)
}

const READ_PHOTOS: &str = r#"["fs.read:/photos/*"]"#;

#[test]
fn a_host_grants_on_an_accepted_session_and_the_client_keeps_it() {
    for wire in [1, 2] {
        let (host, client) = paired(wire);
        let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
        assert!(!host_sess.allows("fs.read", "/photos/a.jpg"));
        let grant = host_sess.grant(READ_PHOTOS, 3600).expect("granted");
        assert_eq!(grant["subject"], client.device_id().as_str());
        assert!(host_sess.allows("fs.read", "/photos/a.jpg"), "wire {wire}");
        let event = client_sess.next_event();
        assert_eq!(event["event"], "grant_updated", "{event}");
        assert!(client_sess.allows("fs.read", "/photos/a.jpg"));
        client_sess.close();
        drop((client_sess, host_sess));

        // The next connect names no grant.
        let (_client_sess, host_sess) = connect(&host, &client, None, None, wire);
        assert!(host_sess.allows("fs.read", "/photos/a.jpg"), "wire {wire}");
    }
}

/// Connects by options. The host end is missing when the host ends the session.
fn connect_with_options(host: &Ep, client: &Ep, options: &Value) -> (Sess, Option<Sess>) {
    let listener = host.ptr as usize;
    let wire = options["wire"].clone();
    let accept = move || {
        let host = listener as *mut TendrilEndpoint;
        let s = unsafe {
            if wire == 2 {
                tendril_session_accept_v2(host, 8_000)
            } else {
                tendril_session_accept(host, 8_000)
            }
        };
        s as usize
    };
    let (accepted, s) = while_blocked(
        || unsafe { tendril_endpoint_close(listener as *mut TendrilEndpoint) },
        accept,
        || {
            let (target, options) = (cs("path-host"), cs(&options.to_string()));
            let s = unsafe {
                tendril_session_connect_with_options(client.ptr, target.as_ptr(), options.as_ptr())
            };
            assert!(!s.is_null(), "connect: {}", last_error());
            s
        },
    );
    let accepted = accepted as *mut TendrilSession;
    (Sess(s), (!accepted.is_null()).then(|| Sess(accepted)))
}

/// Host and client pair in both directions over URIs, and then the host loses the entry of the
/// client as a device.
#[test]
fn a_peer_known_only_as_a_host_is_granted_by_its_device_id_only() {
    for wire in [1, 2] {
        for name in [None, Some("path-client")] {
            let (host, client) = (Ep::open("path-host"), Ep::open_named(name));
            host.serve_direct();
            client.serve_direct();
            host.pair(&client, 1);
            edit_entry(&host, &client.device_id(), |entries, id| {
                entries.remove(id).expect("entry");
            });
            let sas = client.pair(&host, wire);
            client.confirm(&host.device_id(), &sas);

            let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
            let granted = host_sess.grant(READ_PHOTOS, 3600);
            if name.is_some() {
                let refused = (TENDRIL_ERR_NOT_FOUND, "peer_not_found".to_owned());
                assert_eq!(granted, Err(refused), "wire {wire}");
                assert!(last_error().contains("only as a host"), "{}", last_error());
                drop((client_sess, host_sess));
                // Paired as a device too, it takes one.
                let sas = host.pair(&client, wire);
                host.confirm(&client.device_id(), &sas);
                let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
                host_sess.grant(READ_PHOTOS, 3600).expect("granted");
                assert_eq!(client_sess.next_event()["event"], "grant_updated");
                client_sess.close();
            } else {
                granted.expect("granted");
                assert_eq!(client_sess.next_event()["event"], "grant_updated");
                client_sess.close();
                drop((client_sess, host_sess));
            }
            let (_client_sess, host_sess) = connect(&host, &client, None, None, wire);
            assert!(host_sess.allows("fs.read", "/photos/a.jpg"), "wire {wire}");
        }
    }
}

#[test]
fn a_connect_to_an_endpoint_presents_the_held_grant_or_leaves_it_out() {
    for wire in [1, 2] {
        let host = Ep::open("path-host");
        let endpoint = host.serve_direct();
        let client = Ep::open("path-client");
        let sas = host.pair(&client, wire);
        host.confirm(&client.device_id(), &sas);
        let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
        host_sess.grant(READ_PHOTOS, 3600).expect("granted");
        client_sess.next_event();
        client_sess.close();
        drop((client_sess, host_sess));

        for skip in [false, true] {
            let options =
                serde_json::json!({"wire": wire, "endpoint": endpoint, "skip_held_grant": skip});
            let (client_sess, host_sess) = connect_with_options(&host, &client, &options);
            let allowed = host_sess
                .expect("accepted")
                .allows("fs.read", "/photos/a.jpg");
            assert_eq!(allowed, !skip, "wire {wire}");
            client_sess.close();
        }
    }
}

#[test]
fn a_held_grant_that_fails_on_the_host_counts_as_no_grant() {
    for wire in [1, 2] {
        let (host, client) = paired(wire);
        let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
        let grant = host_sess.grant(READ_PHOTOS, 3600).expect("granted");
        client_sess.next_event();
        client_sess.close();
        drop((client_sess, host_sess));
        // Revoked on the host only, by another process.
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_export_identity_json(host.ptr, &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        let identity = deserialize_identity_json(&take(out)).expect("identity");
        let nonce = grant["nonce"].as_str().expect("nonce");
        StateStore::open_or_create(host.dir.path())
            .unwrap()
            .update_roster(|r| Ok(r.revoke_nonce(&identity, nonce, 1_750_000_000)?))
            .unwrap();

        let (client_sess, host_sess) =
            connect_with_options(&host, &client, &serde_json::json!({"wire": wire}));
        let host_sess = host_sess.expect("a failed grant is no grant");
        assert_eq!(
            host_sess.next_event(),
            serde_json::json!({"event": "grant_rejected", "reason": "grant_denied"}),
            "wire {wire}"
        );
        assert!(!host_sess.allows("fs.read", "/photos/a.jpg"));
        client_sess.close();
        drop((client_sess, host_sess));

        let skip = serde_json::json!({"wire": wire, "skip_held_grant": true});
        let (client_sess, host_sess) = connect_with_options(&host, &client, &skip);
        let host_sess = host_sess.expect("no grant to check");
        assert!(!host_sess.allows("fs.read", "/photos/a.jpg"));
        host_sess.grant(READ_PHOTOS, 3600).expect("granted again");
        client_sess.next_event();
        client_sess.close();
        drop((client_sess, host_sess));

        let present = serde_json::json!({"wire": wire, "skip_held_grant": false});
        let (_client_sess, host_sess) = connect_with_options(&host, &client, &present);
        let host_sess = host_sess.expect("the new grant is good");
        assert!(host_sess.allows("fs.read", "/photos/a.jpg"), "wire {wire}");
    }
}

#[test]
fn skip_held_grant_takes_a_boolean() {
    let client = Ep::open("path-client");
    let target = cs("path-host");
    for bad in [r#""true""#, "1", "[]"] {
        let options = cs(&format!(r#"{{"skip_held_grant": {bad}}}"#));
        let s = unsafe {
            tendril_session_connect_with_options(client.ptr, target.as_ptr(), options.as_ptr())
        };
        assert!(s.is_null());
        assert!(last_error().contains("options_json"), "{}", last_error());
    }
}

/// Changes the stored roster entry of `peer`, as another process could.
fn edit_entry(host: &Ep, peer: &str, edit: impl FnOnce(&mut serde_json::Map<String, Value>, &str)) {
    let path = host.dir.path().join("roster.json");
    let mut roster: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(roster["entries"].as_object_mut().expect("entries"), peer);
    std::fs::write(&path, serde_json::to_vec(&roster).unwrap()).unwrap();
}

#[test]
fn a_refused_session_grant_has_a_stable_code() {
    for wire in [1, 2] {
        let (host, client) = paired(wire);
        let id = client.device_id();
        let (client_sess, host_sess) = connect(&host, &client, None, None, wire);
        let invalid = |code: &str| Err((TENDRIL_ERR_INVALID_ARG, code.to_owned()));
        assert_eq!(client_sess.grant(READ_PHOTOS, 60), invalid(""), "dialed");
        for bad in ["", "{}", r#""fs.read""#, "[1]"] {
            assert_eq!(host_sess.grant(bad, 60), invalid(""), "{bad}");
        }
        assert_eq!(
            host_sess.grant(r#"["no spaces"]"#, 60),
            invalid("invalid_capability")
        );
        assert_eq!(
            host_sess.grant(READ_PHOTOS, 0),
            invalid("invalid_timestamp")
        );
        let large = format!(r#"["notes.sync:{}"]"#, "x".repeat(32 * 1024));
        assert_eq!(host_sess.grant(&large, 60), invalid("frame_too_large"));

        let mut entry = Value::Null;
        edit_entry(&host, &id, |entries, id| {
            entry = entries.remove(id).expect("entry");
        });
        let gone = (TENDRIL_ERR_NOT_FOUND, "peer_not_found".to_owned());
        assert_eq!(host_sess.grant(READ_PHOTOS, 60), Err(gone));
        for state in ["pending", "revoked"] {
            entry["state"] = state.into();
            edit_entry(&host, &id, |entries, id| {
                entries.insert(id.to_owned(), entry.clone());
            });
            let refused = (TENDRIL_ERR_PROTOCOL, format!("peer_{state}"));
            assert_eq!(host_sess.grant(READ_PHOTOS, 60), Err(refused));
        }

        host_sess.close();
        let (rc, code) = host_sess.grant(READ_PHOTOS, 60).expect_err("closed");
        assert_eq!(rc, TENDRIL_ERR_PROTOCOL);
        assert!(
            ["closed", "session_closed"].contains(&code.as_str()),
            "{code}"
        );
    }
}

#[test]
fn a_session_grant_that_waits_for_the_writer_ends_with_a_shutdown() {
    for wire in [1, 2] {
        let (host, client) = paired(wire);
        let (_client_sess, host_sess) = connect(&host, &client, None, None, wire);
        let sess = host_sess.0 as usize;
        let shutdown = || unsafe { tendril_session_shutdown(sess as *mut TendrilSession) };
        let written = AtomicUsize::new(0);
        // The client reads nothing, so this fills the path and then holds the writer.
        let ((), refused) = while_blocked(
            shutdown,
            || {
                let sess = sess as *mut TendrilSession;
                let chunk = vec![0u8; 60_000];
                while unsafe { tendril_session_send_data(sess, chunk.as_ptr(), chunk.len()) }
                    == TENDRIL_OK
                {
                    assert!(written.fetch_add(1, Ordering::SeqCst) < 4096, "no limit");
                }
            },
            || {
                let mut before = usize::MAX;
                while before != written.load(Ordering::SeqCst) {
                    before = written.load(Ordering::SeqCst);
                    std::thread::sleep(Duration::from_secs(1));
                }
                let (refused, _) = while_blocked(
                    shutdown,
                    || {
                        let sess = std::mem::ManuallyDrop::new(Sess(sess as *mut TendrilSession));
                        sess.grant(READ_PHOTOS, 60)
                    },
                    || {
                        // A minted grant is stored before it waits for the writer.
                        let store = StateStore::open_or_create(host.dir.path()).unwrap();
                        let minted = || {
                            let roster = store.load_roster().unwrap();
                            !roster.get(&client.device_id()).unwrap().grants.is_empty()
                        };
                        while !minted() {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        shutdown()
                    },
                );
                refused
            },
        );
        // Without the shutdown it fails with `timeout`, by the write limit.
        let closed = Err((TENDRIL_ERR_PROTOCOL, "closed".to_owned()));
        assert_eq!(refused, closed, "wire {wire}");
    }
}

#[test]
fn a_session_grant_refuses_null_arguments() {
    let caps = cs(READ_PHOTOS);
    let mut out = ptr::dangling_mut();
    assert_eq!(
        unsafe { tendril_session_grant(ptr::null_mut(), caps.as_ptr(), 60, &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert!(out.is_null());
    let (host, client) = paired(1);
    let (_client_sess, host_sess) = connect(&host, &client, None, None, 1);
    assert_eq!(
        unsafe { tendril_session_grant(host_sess.0, ptr::null(), 60, &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { tendril_session_grant(host_sess.0, caps.as_ptr(), 60, ptr::null_mut()) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert!(out.is_null());
}
