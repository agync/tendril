//! Multi-root quorum groups v2 C ABI end-to-end tests (`spec/groups-v2.md`).

mod common;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char};
use std::net::TcpListener;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::while_blocked;
use serde_json::Value;
use tempfile::TempDir;
use tendril_core::crypto::{
    HybridSigningPublicKey, b64url_decode, b64url_decode_array, b64url_encode,
};
use tendril_core::group::V2GroupSecrets;
use tendril_core::group_v2::{
    EpochBatch, GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupBundleKind,
    GroupEdgeBootstrapFrame, GroupManifestV2, GroupManifestV2Unsigned, GroupMemberMode,
    GroupMemberV2, GroupRootV2, MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_MANIFEST_LEN, QuorumGrant,
    QuorumGrantUnsigned, QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets,
    derive_edge_bootstrap, edge_bootstrap_hash_b64url, epoch_hash_from_signed_bytes,
    manifest_v2_signed_bytes, rendezvous_key_hash_b64url,
};
use tendril_ffi::{
    TENDRIL_EOF, TENDRIL_ERR_CLOSED, TENDRIL_ERR_INVALID_ARG, TENDRIL_ERR_NOT_FOUND,
    TENDRIL_ERR_PROTOCOL, TENDRIL_OK, TENDRIL_WOULD_BLOCK, TendrilEndpoint, TendrilGroupV2,
    tendril_endpoint_close, tendril_endpoint_enroll_initiate,
    tendril_endpoint_export_identity_json, tendril_endpoint_export_roster_json,
    tendril_endpoint_free, tendril_endpoint_info_json, tendril_endpoint_mint_enrollment_token,
    tendril_endpoint_new, tendril_endpoint_new_from_state, tendril_endpoint_new_sealed,
    tendril_endpoint_pair_accept, tendril_endpoint_serve_direct, tendril_group_v2_assemble_crl,
    tendril_group_v2_assemble_grant, tendril_group_v2_assemble_manifest,
    tendril_group_v2_authorize_peer, tendril_group_v2_broadcast, tendril_group_v2_close,
    tendril_group_v2_derive_genesis_json, tendril_group_v2_forget, tendril_group_v2_free,
    tendril_group_v2_ingest_crl, tendril_group_v2_ingest_epoch_batch,
    tendril_group_v2_ingest_local_grant, tendril_group_v2_ingest_manifest,
    tendril_group_v2_init_single, tendril_group_v2_list_json, tendril_group_v2_local_endpoint,
    tendril_group_v2_open, tendril_group_v2_poll_event, tendril_group_v2_prepare_and_sign_manifest,
    tendril_group_v2_push_quorum_grant, tendril_group_v2_register_pinned_genesis,
    tendril_group_v2_remove_member, tendril_group_v2_send_to,
    tendril_group_v2_set_mesh_routes_edges, tendril_group_v2_sign_crl, tendril_group_v2_sign_grant,
    tendril_group_v2_sync, tendril_group_v2_validate_proposal,
    tendril_group_v2_verified_member_pins_json, tendril_last_error, tendril_last_error_code,
    tendril_session_accept, tendril_session_free, tendril_session_poll_event,
    tendril_session_shutdown, tendril_string_free,
};
use tendril_runtime::{
    DirectDialer, PathDialer, SessionDriver, StateStore, V1GroupV2Init, default_group_caps,
    group_v2_install_edge_secrets, group_v2_install_secrets,
};

unsafe fn take_cstr(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null());
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    unsafe { tendril_string_free(ptr) };
    s
}

fn last_err() -> String {
    let mut buf = vec![0i8; 512];
    let needed = unsafe { tendril_last_error(buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
    assert!(needed >= 1, "expected a last error");
    unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_str()
        .unwrap()
        .to_owned()
}

fn last_err_code() -> String {
    let mut buf = vec![0i8; 128];
    let _ = unsafe { tendril_last_error_code(buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
    unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_str()
        .unwrap()
        .to_owned()
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

struct Node {
    dir: TempDir,
    ep: *mut TendrilEndpoint,
    id: String,
    addr: String,
    static_pub: [u8; 32],
    signing_pub_bytes: Vec<u8>,
    signing_pub_b64: String,
    signing_pub_hash_b64: String,
}

unsafe impl Send for Node {}

impl Node {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let path = cstr(dir.path().to_str().unwrap());
        let ep = unsafe { tendril_endpoint_new(path.as_ptr(), ptr::null()) };
        assert!(!ep.is_null(), "{}", last_err());
        Self::from_ep(dir, ep)
    }

    fn sealed() -> Self {
        let dir = TempDir::new().unwrap();
        let path = cstr(dir.path().to_str().unwrap());
        let ep = unsafe {
            tendril_endpoint_new_sealed(path.as_ptr(), ptr::null(), ptr::null(), ptr::null())
        };
        assert!(!ep.is_null(), "{}", last_err());
        Self::from_ep(dir, ep)
    }

    fn identity_json(&self) -> String {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_export_identity_json(self.ep, &raw mut out) },
            TENDRIL_OK
        );
        unsafe { take_cstr(out) }
    }

    fn restart_sealed(&mut self) {
        let id_json = cstr(&self.identity_json());
        let path = cstr(self.dir.path().to_str().unwrap());
        unsafe {
            tendril_endpoint_close(self.ep);
            tendril_endpoint_free(self.ep);
        }
        let ep = unsafe {
            tendril_endpoint_new_sealed(path.as_ptr(), id_json.as_ptr(), ptr::null(), ptr::null())
        };
        assert!(!ep.is_null(), "{}", last_err());
        self.ep = ep;
        let mut addr = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_serve_direct(self.ep, ptr::null(), &raw mut addr) },
            TENDRIL_OK
        );
        self.addr = unsafe { take_cstr(addr) };
    }

    fn from_ep(dir: TempDir, ep: *mut TendrilEndpoint) -> Self {
        let mut info = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_info_json(ep, &raw mut info) },
            TENDRIL_OK
        );
        let info: Value = serde_json::from_str(&unsafe { take_cstr(info) }).unwrap();
        let id = info["device_id"].as_str().unwrap().to_owned();
        let static_pub = b64url_decode_array::<32>(info["static_pub"].as_str().unwrap()).unwrap();
        let signing_pub_b64 = info["signing_pub"].as_str().unwrap().to_owned();
        let signing_pub_bytes = b64url_decode(&signing_pub_b64).unwrap();
        let signing_pub_hash_b64 = info["signing_pub_hash"].as_str().unwrap().to_owned();
        let mut addr = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_serve_direct(ep, ptr::null(), &raw mut addr) },
            TENDRIL_OK
        );
        let addr = unsafe { take_cstr(addr) };
        Self {
            dir,
            ep,
            id,
            addr,
            static_pub,
            signing_pub_bytes,
            signing_pub_b64,
            signing_pub_hash_b64,
        }
    }

    fn member(
        &self,
        name: &str,
        mode: GroupMemberMode,
        gid: &str,
        endpoints: Vec<String>,
    ) -> GroupMemberV2 {
        let signing_pub = HybridSigningPublicKey::from_bytes(&self.signing_pub_bytes).unwrap();
        GroupMemberV2::new(
            &self.static_pub,
            name,
            mode,
            &signing_pub,
            endpoints,
            default_group_caps(gid),
        )
    }

    fn init_single(&self, name: &str, wire: u8, endpoints: &[&str], ttl: u64) -> String {
        let c_name = cstr(name);
        let c_eps = cstr(&serde_json::to_string(endpoints).unwrap());
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_init_single(
                    self.ep,
                    c_name.as_ptr(),
                    wire,
                    c_eps.as_ptr(),
                    ttl,
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn validate_proposal(&self, proposal: &str, pre_signed: Option<&str>) -> Value {
        let c_prop = cstr(proposal);
        let c_pre = pre_signed.map(cstr);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_validate_proposal(
                    self.ep,
                    c_prop.as_ptr(),
                    c_pre.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn prepare_sign(
        &self,
        proposal: &str,
        pre_signed: Option<&str>,
    ) -> Result<String, (i32, String, String)> {
        let c_prop = cstr(proposal);
        let c_pre = pre_signed.map(cstr);
        let mut out = ptr::null_mut();
        let rc = unsafe {
            tendril_group_v2_prepare_and_sign_manifest(
                self.ep,
                c_prop.as_ptr(),
                c_pre.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                &raw mut out,
            )
        };
        if rc == TENDRIL_OK {
            Ok(unsafe { take_cstr(out) })
        } else {
            Err((rc, last_err_code(), last_err()))
        }
    }

    fn pin_genesis(
        &self,
        genesis_hash_b64: &str,
        epoch: u64,
        checkpoint_b64: Option<&str>,
    ) -> Value {
        let c_gh = cstr(genesis_hash_b64);
        let c_cp = checkpoint_b64.map(cstr);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_register_pinned_genesis(
                    self.ep,
                    c_gh.as_ptr(),
                    epoch,
                    c_cp.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn ingest_manifest(&self, manifest_json: &str) -> Value {
        let c_m = cstr(manifest_json);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_ingest_manifest(
                    self.ep,
                    c_m.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn ingest_batch(&self, batch_json: &str) -> Value {
        let c_b = cstr(batch_json);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_ingest_epoch_batch(
                    self.ep,
                    c_b.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn sign_grant(&self, unsigned_json: &str) -> String {
        let c_g = cstr(unsigned_json);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_sign_grant(self.ep, c_g.as_ptr(), &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn ingest_local_grant(&self, grant_json: &str, sender: &str, kind: u8) -> Value {
        let c_g = cstr(grant_json);
        let c_s = cstr(sender);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_ingest_local_grant(
                    self.ep,
                    c_g.as_ptr(),
                    c_s.as_ptr(),
                    kind,
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn sign_crl(&self, unsigned_json: &str) -> String {
        let c_c = cstr(unsigned_json);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_sign_crl(self.ep, c_c.as_ptr(), &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn ingest_crl(&self, crl_json: &str) -> Value {
        let c_c = cstr(crl_json);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_ingest_crl(self.ep, c_c.as_ptr(), &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn list_v2(&self) -> Vec<String> {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_list_json(self.ep, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn open_v2(
        &self,
        gid: &str,
        listen_addr: Option<&str>,
        mesh_routes_edges: bool,
    ) -> GroupV2Handle {
        let c_gid = cstr(gid);
        let c_addr = listen_addr.map(cstr);
        let mut raw = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_open(
                    self.ep,
                    c_gid.as_ptr(),
                    c_addr.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    u8::from(mesh_routes_edges),
                    &raw mut raw,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        GroupV2Handle(raw)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        unsafe {
            tendril_endpoint_close(self.ep);
            tendril_endpoint_free(self.ep);
        }
    }
}

struct GroupV2Handle(*mut TendrilGroupV2);

unsafe impl Send for GroupV2Handle {}

impl GroupV2Handle {
    fn local_endpoint(&self) -> Option<String> {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_local_endpoint(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        if out.is_null() {
            None
        } else {
            Some(unsafe { take_cstr(out) })
        }
    }

    fn pins(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_verified_member_pins_json(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn sync(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_sync(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn send_to(&self, peer_id: &str, cap: Option<&str>, data: &[u8]) {
        let c_peer = cstr(peer_id);
        let c_cap = cap.map(cstr);
        assert_eq!(
            unsafe {
                tendril_group_v2_send_to(
                    self.0,
                    c_peer.as_ptr(),
                    c_cap.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    data.as_ptr(),
                    data.len(),
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
    }

    fn broadcast(&self, cap: Option<&str>, data: &[u8]) -> Value {
        let c_cap = cap.map(cstr);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_broadcast(
                    self.0,
                    c_cap.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    data.as_ptr(),
                    data.len(),
                    &raw mut out,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn wait_event(&self, want: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let mut out = ptr::null_mut();
            let rc = unsafe { tendril_group_v2_poll_event(self.0, 250, &raw mut out) };
            match rc {
                TENDRIL_OK => {
                    let ev: Value = serde_json::from_str(&unsafe { take_cstr(out) }).unwrap();
                    if ev["event"] == want {
                        return ev;
                    }
                }
                TENDRIL_WOULD_BLOCK => continue,
                other => panic!("unexpected poll_event rc={other}: {}", last_err()),
            }
        }
        panic!("timed out waiting for event {want}");
    }
}

impl Drop for GroupV2Handle {
    fn drop(&mut self) {
        unsafe {
            tendril_group_v2_close(self.0);
            tendril_group_v2_free(self.0);
        }
    }
}

fn enroll(host: &Node, peer: &Node) {
    let mut tok = ptr::null_mut();
    let c_host_id = cstr(&host.id);
    let c_subj = cstr(&peer.id);
    assert_eq!(
        unsafe {
            tendril_endpoint_mint_enrollment_token(
                host.ep,
                c_host_id.as_ptr(),
                c_subj.as_ptr(),
                900,
                &raw mut tok,
            )
        },
        TENDRIL_OK
    );
    let token = unsafe { take_cstr(tok) };
    let host_ptr = host.ep as usize;
    let accept_t = move || {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_endpoint_pair_accept(host_ptr as *mut TendrilEndpoint, 10_000, &raw mut out)
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    };
    let (_, ()) = while_blocked(
        || unsafe { tendril_endpoint_close(host_ptr as *mut TendrilEndpoint) },
        accept_t,
        || {
            let c_ep = cstr(&host.addr);
            let c_tok = cstr(&token);
            let c_name = cstr("peer");
            let c_kind = cstr("machine");
            let mut out = ptr::null_mut();
            assert_eq!(
                unsafe {
                    tendril_endpoint_enroll_initiate(
                        peer.ep,
                        c_ep.as_ptr(),
                        ptr::null(),
                        c_host_id.as_ptr(),
                        host.static_pub.as_ptr(),
                        host.signing_pub_bytes.as_ptr(),
                        host.signing_pub_bytes.len(),
                        0,
                        c_tok.as_ptr(),
                        c_name.as_ptr(),
                        c_kind.as_ptr(),
                        &raw mut out,
                    )
                },
                TENDRIL_OK,
                "{}",
                last_err()
            );
            let _ = unsafe { take_cstr(out) };
        },
    );
}

fn assemble_manifest(proposal: &str, shares: &[String]) -> String {
    let c_p = cstr(proposal);
    let c_s = cstr(&format!("[{}]", shares.join(",")));
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_group_v2_assemble_manifest(c_p.as_ptr(), c_s.as_ptr(), &raw mut out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    unsafe { take_cstr(out) }
}

fn assemble_grant(unsigned: &str, shares: &[String]) -> String {
    let c_p = cstr(unsigned);
    let c_s = cstr(&format!("[{}]", shares.join(",")));
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_group_v2_assemble_grant(c_p.as_ptr(), c_s.as_ptr(), &raw mut out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    unsafe { take_cstr(out) }
}

fn assemble_crl(unsigned: &str, shares: &[String]) -> String {
    let c_p = cstr(unsigned);
    let c_s = cstr(&format!("[{}]", shares.join(",")));
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_group_v2_assemble_crl(c_p.as_ptr(), c_s.as_ptr(), &raw mut out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    unsafe { take_cstr(out) }
}

fn assert_no_secrets(json: &str) {
    for needle in [
        "group_rendezvous_key",
        "edge_bootstrap_key",
        "pair_bootstrap",
        "signing_priv",
        "static_priv",
    ] {
        assert!(!json.contains(needle), "secret field leaked: {needle}");
    }
}

#[test]
fn derive_genesis_and_epoch_transition_with_equivocation_grant_crl_and_pool() {
    let r1 = Node::new();
    let r2 = Node::new();
    let r3 = Node::new();
    let edge = Node::new();

    enroll(&r1, &r2);
    enroll(&r1, &r3);
    enroll(&r1, &edge);

    // Derive genesis helper matches init_single.
    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&[7u8; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: r1.id.clone(),
            signing_pub_hash: r1.signing_pub_hash_b64.clone(),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let c_anchor = cstr(&serde_json::to_string(&anchor).unwrap());
    let mut info_out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_group_v2_derive_genesis_json(c_anchor.as_ptr(), &raw mut info_out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let info_val: Value = serde_json::from_str(&unsafe { take_cstr(info_out) }).unwrap();
    assert!(info_val["group_id"].as_str().unwrap().starts_with("grp_"));
    assert_eq!(
        b64url_decode(info_val["genesis_hash"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );

    let r1_addr = free_addr();
    let r2_addr = free_addr();
    let r3_addr = free_addr();

    let m1_json = r1.init_single("ffi-v2", 2, &[&r1_addr], 86_400);
    assert_no_secrets(&m1_json);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let gid = m1.group_id.clone();
    let gh_b64 = m1.genesis_hash.clone();
    assert_eq!(m1.root_epoch, 1);
    assert_eq!(m1.seq, 1);
    assert_eq!(m1.rv_seq, 1);
    assert_eq!(r1.list_v2(), vec![gid.clone()]);

    // Active root cannot forget.
    let c_gid = cstr(&gid);
    assert_eq!(
        unsafe { tendril_group_v2_forget(r1.ep, c_gid.as_ptr()) },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_unauthorized");

    // Prepare epoch 2 (1-of-1 -> 2-of-3) with rv_seq=2 matching manifest seq=2.
    let now = now_unix();
    let e1_hash = epoch_hash_from_signed_bytes(&manifest_v2_signed_bytes(&m1.unsigned()).unwrap());
    let gh = b64url_decode_array::<32>(&gh_b64).unwrap();
    let rv_secrets_e2 = V2GroupSecrets::generate(2).unwrap();
    let edge_key_e2 =
        derive_edge_bootstrap(rv_secrets_e2.group_rendezvous_key(), &gh, &gid).unwrap();
    let mut roots_e2 = vec![
        GroupRootV2 {
            device_id: r1.id.clone(),
            votes: 1,
        },
        GroupRootV2 {
            device_id: r2.id.clone(),
            votes: 1,
        },
        GroupRootV2 {
            device_id: r3.id.clone(),
            votes: 1,
        },
    ];
    roots_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut members_e2 = vec![
        r1.member(
            "r1",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{r1_addr}")],
        ),
        r2.member(
            "r2",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{r2_addr}")],
        ),
        r3.member(
            "r3",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{r3_addr}")],
        ),
    ];
    members_e2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "ffi-v2".to_owned(),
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
        root_signing_pubs: Some(BTreeMap::from([
            (r2.id.clone(), r2.signing_pub_b64.clone()),
            (r3.id.clone(), r3.signing_pub_b64.clone()),
        ])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(
            rendezvous_key_hash_b64url(&gid, rv_secrets_e2.group_rendezvous_key()).unwrap(),
        ),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key_e2).unwrap()),
        members: members_e2,
        revoked_members: Vec::new(),
    };
    let m2_body_json = serde_json::to_string(&m2_body).unwrap();

    // New roots sign first (r2, r3), then overlap root r1 validates and signs.
    for node in [&r2, &r3, &edge] {
        let evicted = node.pin_genesis(&gh_b64, 0, None);
        assert!(evicted.is_null());
    }
    // Without pre-signed new-root shares, validate_proposal fails with group_quorum_insufficient.
    let c_m2_body = cstr(&m2_body_json);
    let mut val_err_out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_validate_proposal(
                r1.ep,
                c_m2_body.as_ptr(),
                ptr::null(),
                &raw mut val_err_out,
            )
        },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_quorum_insufficient");
    let r2_share = r2.prepare_sign(&m2_body_json, None).unwrap();
    let r3_share = r3.prepare_sign(&m2_body_json, None).unwrap();
    let mut pre_shares = vec![
        (r2.id.clone(), r2_share.clone()),
        (r3.id.clone(), r3_share.clone()),
    ];
    pre_shares.sort_by(|a, b| a.0.cmp(&b.0));
    let pre = format!(
        "[{}]",
        pre_shares
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>()
            .join(",")
    );
    let val_after = r1.validate_proposal(&m2_body_json, Some(&pre));
    assert!(
        val_after["required_pre_signed_new_weight"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let r1_share = r1.prepare_sign(&m2_body_json, Some(&pre)).unwrap();

    // R12 equivocation refusal: r2 refuses to sign a conflicting proposal at (root_epoch=2, seq=2).
    let mut conflicting = m2_body.clone();
    conflicting.name = "ffi-v2-fork".to_owned();
    let conflicting_json = serde_json::to_string(&conflicting).unwrap();
    let (eq_rc, eq_code, _) = r2.prepare_sign(&conflicting_json, None).unwrap_err();
    assert_eq!(eq_rc, TENDRIL_ERR_PROTOCOL);
    assert_eq!(eq_code, "group_equivocation");

    let m2_json = assemble_manifest(&m2_body_json, &[r1_share, r2_share, r3_share]);
    assert_no_secrets(&m2_json);
    let m2: GroupManifestV2 = serde_json::from_str(&m2_json).unwrap();

    assert_eq!(r1.ingest_manifest(&m2_json)["status"], "updated");
    let r1_store = StateStore::open_or_create(r1.dir.path()).unwrap();
    group_v2_install_secrets(
        &r1_store,
        &gid,
        &r1.id,
        &r1.id,
        &r1.static_pub,
        rv_secrets_e2.clone(),
        now + 1,
    )
    .unwrap();

    // Issue a QuorumGrant for edge as Spoke before edge EpochBatch onboarding.
    let grant_unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 2,
        subject: edge.id.clone(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&edge.static_pub),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(5)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&[9u8; 16]),
    };
    let grant_unsigned_json = serde_json::to_string(&grant_unsigned).unwrap();
    let g_s1 = r1.sign_grant(&grant_unsigned_json);
    let g_s2 = r2.sign_grant(&grant_unsigned_json);
    let grant_json = assemble_grant(&grant_unsigned_json, &[g_s1, g_s2]);
    let grant: QuorumGrant = serde_json::from_str(&grant_json).unwrap();

    // Ingest EpochBatch [m1] -> tip m2 on r2 and r3; include quorum_grant for edge.
    let batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        epoch_manifests: vec![m1.clone()],
        checkpoint_signing_pubs: None,
        tip: Some(m2.clone()),
        quorum_grant: None,
    };
    let batch_json = String::from_utf8(batch.to_wire_bytes().unwrap()).unwrap();
    for node in [&r2, &r3] {
        let out = node.ingest_batch(&batch_json);
        assert_eq!(out["group_id"], gid);
        assert_eq!(out["status"], "created");
        assert_eq!(out["root_epoch"], 2);
        let st = StateStore::open_or_create(node.dir.path()).unwrap();
        group_v2_install_secrets(
            &st,
            &gid,
            &r1.id,
            &node.id,
            &node.static_pub,
            rv_secrets_e2.clone(),
            now + 1,
        )
        .unwrap();
    }
    let edge_batch = EpochBatch {
        quorum_grant: Some(grant),
        ..batch
    };
    let edge_batch_json = String::from_utf8(edge_batch.to_wire_bytes().unwrap()).unwrap();
    let edge_out = edge.ingest_batch(&edge_batch_json);
    assert_eq!(edge_out["group_id"], gid);
    assert_eq!(edge_out["status"], "created");
    let edge_store = StateStore::open_or_create(edge.dir.path()).unwrap();
    group_v2_install_edge_secrets(
        &edge_store,
        &gid,
        &r1.id,
        &edge.id,
        &edge.static_pub,
        V2EdgeSecrets::new(*edge_key_e2, 2),
        now + 1,
    )
    .unwrap();
    let g_out = edge.ingest_local_grant(&grant_json, &r1.id, 2);
    assert_eq!(g_out["group_id"], gid);
    assert_eq!(g_out["mode"], "spoke");
    assert_eq!(g_out["action"], "idempotent_sync");

    // Open pools, sync, verify pins, send_to, broadcast, poll_event, push_quorum_grant.
    let g1 = r1.open_v2(&gid, Some(&r1_addr), true);
    let g2 = r2.open_v2(&gid, Some(&r2_addr), false);
    let g3 = r3.open_v2(&gid, Some(&r3_addr), false);
    let ge = edge.open_v2(&gid, None, false);

    assert_eq!(g1.local_endpoint().as_deref(), Some(r1_addr.as_str()));
    assert!(ge.local_endpoint().is_none());
    assert_eq!(
        unsafe { tendril_group_v2_set_mesh_routes_edges(g2.0, 1) },
        TENDRIL_OK
    );

    let pins = g1.pins();
    assert_eq!(pins.as_array().unwrap().len(), 3);
    assert_no_secrets(&pins.to_string());

    let sync_report = g1.sync();
    assert_eq!(
        sync_report["failed"].as_array().unwrap().len(),
        0,
        "{sync_report}"
    );
    assert_eq!(
        sync_report["delivered"].as_array().unwrap().len(),
        2,
        "{sync_report}"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rep = g1.broadcast(None, b"hello-v2-bcast");
        if rep["delivered"].as_array().unwrap().len() >= 2 || Instant::now() > deadline {
            assert!(
                rep["delivered"].as_array().unwrap().len() >= 2,
                "expected delivery to r2 and r3: {rep}"
            );
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    let ev2 = g2.wait_event("app_data");
    assert_eq!(
        b64url_decode(ev2["payload_b64"].as_str().unwrap()).unwrap(),
        b"hello-v2-bcast"
    );
    let ev3 = g3.wait_event("app_data");
    assert_eq!(
        b64url_decode(ev3["payload_b64"].as_str().unwrap()).unwrap(),
        b"hello-v2-bcast"
    );

    g1.send_to(&r2.id, None, b"direct-v2");
    let direct_ev = g2.wait_event("app_data");
    assert_eq!(
        b64url_decode(direct_ev["payload_b64"].as_str().unwrap()).unwrap(),
        b"direct-v2"
    );

    // Edge connects to r1 first so r1 holds a live link before push_quorum_grant.
    ge.send_to(&r1.id, None, b"edge-hello");
    let _ = g1.wait_event("app_data");

    // Push grant and verify authorize_peer on r1 for edge.
    let c_edge_id = cstr(&edge.id);
    let c_grant = cstr(&grant_json);
    assert_eq!(
        unsafe { tendril_group_v2_push_quorum_grant(g1.0, c_edge_id.as_ptr(), c_grant.as_ptr()) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let c_send_cap = cstr(&format!("group.send:{gid}"));
    assert_eq!(
        unsafe { tendril_group_v2_authorize_peer(g1.0, c_edge_id.as_ptr(), c_send_cap.as_ptr()) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    // Revoke edge via CRL and verify fail-closed with group_member_revoked.
    let crl_unsigned = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        root_epoch: 2,
        seq: 1,
        revoked_devices: vec![edge.id.clone()],
        revoked_nonces: Vec::new(),
        ts: rfc3339(now + 2),
    };
    let crl_unsigned_json = serde_json::to_string(&crl_unsigned).unwrap();
    let c_s1 = r1.sign_crl(&crl_unsigned_json);
    let c_s2 = r2.sign_crl(&crl_unsigned_json);
    let crl_json = assemble_crl(&crl_unsigned_json, &[c_s1, c_s2]);
    let crl_out = r1.ingest_crl(&crl_json);
    assert_eq!(crl_out["seq"], 1);
    assert_eq!(
        unsafe { tendril_group_v2_authorize_peer(g1.0, c_edge_id.as_ptr(), c_send_cap.as_ptr()) },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_member_revoked");

    // Non-root r2 cannot forget while root; revoked edge can forget.
    assert_eq!(r2.ingest_crl(&crl_json)["seq"], 1);
    assert_eq!(edge.ingest_crl(&crl_json)["seq"], 1);
    drop(ge);
    assert_eq!(
        unsafe { tendril_group_v2_forget(edge.ep, c_gid.as_ptr()) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    assert!(edge.list_v2().is_empty());
}

#[test]
fn sealed_restart_persists_v2_group_state() {
    let mut node = Node::sealed();
    let m1_json = node.init_single("sealed-v2", 2, &[], 86_400);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let gid = m1.group_id.clone();

    node.restart_sealed();
    assert_eq!(node.list_v2(), vec![gid.clone()]);
    let g = node.open_v2(&gid, None, false);
    assert_eq!(g.pins().as_array().unwrap().len(), 1);
}

#[test]
fn ordinary_session_routes_0x0e_0x0f_and_0x0b_v2_frames_and_storeless_stays_unverified() {
    let r1 = Node::new();
    let r2 = Node::new();
    enroll(&r1, &r2);
    let m1_json = r1.init_single("sess-v2", 2, &[&r1.addr], 86_400);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let gid = m1.group_id.clone();

    let r1_store = StateStore::open_or_create(r1.dir.path()).unwrap();
    let r1_identity = r1_store.load_or_generate_identity(None).unwrap();
    let gh = b64url_decode_array::<32>(&m1.genesis_hash).unwrap();
    let r1_secrets_e2 = V2GroupSecrets::generate(2).unwrap();
    let edge_key = derive_edge_bootstrap(r1_secrets_e2.group_rendezvous_key(), &gh, &gid).unwrap();
    let edge_frame =
        GroupEdgeBootstrapFrame::new(gid.clone(), r1_secrets_e2.seq(), *edge_key).unwrap();

    // Expand group so r2 is a Root and can receive 0x0B at rv_seq=2 (matching manifest seq=2).
    let now = now_unix();
    let e1_hash = epoch_hash_from_signed_bytes(&manifest_v2_signed_bytes(&m1.unsigned()).unwrap());
    let mut roots = vec![
        GroupRootV2 {
            device_id: r1.id.clone(),
            votes: 1,
        },
        GroupRootV2 {
            device_id: r2.id.clone(),
            votes: 1,
        },
    ];
    roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut members = vec![
        r1.member("r1", GroupMemberMode::Root, &gid, vec![r1.addr.clone()]),
        r2.member("r2", GroupMemberMode::Root, &gid, vec![r2.addr.clone()]),
    ];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: m1.genesis_hash.clone(),
        name: "sess-v2".to_owned(),
        seq: 2,
        root_epoch: 2,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots,
        genesis: None,
        prev_epoch_hash: Some(b64url_encode(&e1_hash)),
        root_signing_pubs: Some(BTreeMap::from([(
            r2.id.clone(),
            r2.signing_pub_b64.clone(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(
            rendezvous_key_hash_b64url(&gid, r1_secrets_e2.group_rendezvous_key()).unwrap(),
        ),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        members,
        revoked_members: Vec::new(),
    };
    let m2_body_json = serde_json::to_string(&m2_body).unwrap();
    let _ = r2.pin_genesis(&m1.genesis_hash, 0, None);
    let r2_share = r2.prepare_sign(&m2_body_json, None).unwrap();
    let r1_share = r1
        .prepare_sign(&m2_body_json, Some(&format!("[{r2_share}]")))
        .unwrap();
    let m2_json = assemble_manifest(&m2_body_json, &[r1_share, r2_share]);
    let m2: GroupManifestV2 = serde_json::from_str(&m2_json).unwrap();
    let _ = r1.ingest_manifest(&m2_json);
    group_v2_install_secrets(
        &r1_store,
        &gid,
        &r1.id,
        &r1.id,
        &r1.static_pub,
        r1_secrets_e2.clone(),
        now + 1,
    )
    .unwrap();

    let batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        epoch_manifests: vec![m1],
        checkpoint_signing_pubs: None,
        tip: Some(m2),
        quorum_grant: None,
    };
    let batch_wire = batch.to_wire_bytes().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let r2_addr = r2.addr.clone();
    let r1_roster = std::sync::Mutex::new(r1_store.load_roster().unwrap());
    let r2_key = r2.id.clone();
    let gid_for_send = gid.clone();

    let r2_ptr = r2.ep as usize;
    let accept_t = move || {
        let sess = unsafe { tendril_session_accept(r2_ptr as *mut TendrilEndpoint, 10_000) };
        assert!(!sess.is_null(), "{}", last_err());
        let mut events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && events.len() < 3 {
            let mut out = ptr::null_mut();
            let rc = unsafe { tendril_session_poll_event(sess, 250, &raw mut out) };
            match rc {
                TENDRIL_OK => {
                    let val: Value = serde_json::from_str(&unsafe { take_cstr(out) }).unwrap();
                    if val["event"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("group_"))
                    {
                        assert_no_secrets(&val.to_string());
                        events.push(val);
                    }
                }
                TENDRIL_WOULD_BLOCK => continue,
                TENDRIL_EOF => break,
                other => panic!("unexpected poll rc={other}: {}", last_err()),
            }
        }
        unsafe {
            tendril_session_shutdown(sess);
            tendril_session_free(sess);
        }
        events
    };
    let (events, ()) = while_blocked(
        || unsafe { tendril_endpoint_close(r2_ptr as *mut TendrilEndpoint) },
        accept_t,
        || {
            rt.block_on(async {
                let stream = DirectDialer::new().dial(&r2_addr).await.unwrap();
                let mut driver = SessionDriver::connect_with_group_v2(
                    stream,
                    &r1_identity,
                    &r2_key,
                    &r1_roster,
                    V1GroupV2Init::opt_in(),
                    now,
                )
                .await
                .unwrap();
                driver
                    .send_group_bundle_authorized(GroupBundleKind::EpochBatch, &batch_wire, || {
                        Ok(())
                    })
                    .await
                    .unwrap();
                driver
                    .send_group_rendezvous(&r1_secrets_e2, &gid_for_send)
                    .await
                    .unwrap();
                driver
                    .send_group_edge_bootstrap_authorized(&edge_frame, || Ok(()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = driver.send_close(1000, "done").await;
            });
        },
    );

    let names: Vec<&str> = events
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "group_v2_epoch_batch_ingested",
            "group_v2_rendezvous_ingested",
            "group_v2_edge_bootstrap_rejected",
        ],
        "{events:?}"
    );
    for ev in &events {
        assert_eq!(ev["group_id"], gid);
    }

    // Store-less endpoint rejects group admin writes and emits unverified session events.
    let mut r2_roster_out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_endpoint_export_roster_json(r2.ep, &raw mut r2_roster_out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let r2_roster_json = unsafe { take_cstr(r2_roster_out) };
    let r2_id_json = r2.identity_json();
    let c_r2_id = cstr(&r2_id_json);
    let c_r2_roster = cstr(&r2_roster_json);
    let mem = unsafe {
        tendril_endpoint_new_from_state(c_r2_id.as_ptr(), c_r2_roster.as_ptr(), ptr::null())
    };
    assert!(!mem.is_null(), "{}", last_err());
    let c_name = cstr("x");
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_init_single(mem, c_name.as_ptr(), 1, ptr::null(), 60, &raw mut out)
        },
        TENDRIL_ERR_INVALID_ARG
    );
    let mut mem_addr_out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_endpoint_serve_direct(mem, ptr::null(), &raw mut mem_addr_out) },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let mem_addr = unsafe { take_cstr(mem_addr_out) };

    let mem_ptr = mem as usize;
    let accept_mem_t = thread::spawn(move || {
        let sess = unsafe { tendril_session_accept(mem_ptr as *mut TendrilEndpoint, 10_000) };
        assert!(!sess.is_null(), "{}", last_err());
        let mut events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && events.len() < 2 {
            let mut out = ptr::null_mut();
            let rc = unsafe { tendril_session_poll_event(sess, 250, &raw mut out) };
            match rc {
                TENDRIL_OK => {
                    let val: Value = serde_json::from_str(&unsafe { take_cstr(out) }).unwrap();
                    if val["event"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("group_"))
                    {
                        assert_no_secrets(&val.to_string());
                        events.push(val);
                    }
                }
                TENDRIL_WOULD_BLOCK => continue,
                TENDRIL_EOF => break,
                other => panic!("unexpected storeless poll rc={other}: {}", last_err()),
            }
        }
        unsafe {
            tendril_session_shutdown(sess);
            tendril_session_free(sess);
        }
        events
    });

    rt.block_on(async {
        let stream = DirectDialer::new().dial(&mem_addr).await.unwrap();
        let mut driver = SessionDriver::connect_with_group_v2(
            stream,
            &r1_identity,
            &r2_key,
            &r1_roster,
            V1GroupV2Init::opt_in(),
            now,
        )
        .await
        .unwrap();
        driver
            .send_group_bundle_authorized(GroupBundleKind::EpochBatch, &batch_wire, || Ok(()))
            .await
            .unwrap();
        driver
            .send_group_edge_bootstrap_authorized(&edge_frame, || Ok(()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = driver.send_close(1000, "done").await;
    });

    let mem_events = accept_mem_t.join().unwrap();
    let mem_names: Vec<&str> = mem_events
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        mem_names,
        vec!["group_bundle_unverified", "group_edge_bootstrap_unverified"],
        "{mem_events:?}"
    );
    for ev in &mem_events {
        assert_eq!(ev["group_id"], gid);
    }

    unsafe {
        tendril_endpoint_close(mem);
        tendril_endpoint_free(mem);
    }
}

#[test]
fn failed_open_does_not_mutate_mesh_routes_edges() {
    let r1 = Node::new();
    let r2 = Node::new();
    let edge = Node::new();
    enroll(&r1, &edge);
    let r1_addr = free_addr();
    let r2_addr = free_addr();

    let m1_json = r1.init_single("mesh-no-mutate", 2, &[&r1_addr], 86_400);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let gid = m1.group_id.clone();
    let gh_b64 = m1.genesis_hash.clone();
    let gh = b64url_decode_array::<32>(&gh_b64).unwrap();

    let now = now_unix();
    let rv_secrets_e2 = V2GroupSecrets::generate(2).unwrap();
    let edge_key_e2 =
        derive_edge_bootstrap(rv_secrets_e2.group_rendezvous_key(), &gh, &gid).unwrap();
    let mut members = vec![
        r1.member(
            "r1",
            GroupMemberMode::Root,
            &gid,
            vec![format!("direct:{r1_addr}")],
        ),
        r2.member(
            "r2",
            GroupMemberMode::Mesh,
            &gid,
            vec![format!("direct:{r2_addr}")],
        ),
    ];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2_body = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64.clone(),
        name: "mesh-no-mutate".to_owned(),
        seq: 2,
        root_epoch: 1,
        rv_seq: 2,
        min_wire_version: 2,
        ts: rfc3339(now + 1),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: r1.id.clone(),
            votes: 1,
        }],
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(
            rendezvous_key_hash_b64url(&gid, rv_secrets_e2.group_rendezvous_key()).unwrap(),
        ),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key_e2).unwrap()),
        members,
        revoked_members: Vec::new(),
    };
    let m2_body_json = serde_json::to_string(&m2_body).unwrap();
    let r1_share = r1.prepare_sign(&m2_body_json, None).unwrap();
    let m2_json = assemble_manifest(&m2_body_json, &[r1_share]);
    let m2: GroupManifestV2 = serde_json::from_str(&m2_json).unwrap();
    assert_eq!(r1.ingest_manifest(&m2_json)["status"], "updated");

    let r1_store = StateStore::open_or_create(r1.dir.path()).unwrap();
    group_v2_install_secrets(
        &r1_store,
        &gid,
        &r1.id,
        &r1.id,
        &r1.static_pub,
        rv_secrets_e2.clone(),
        now + 1,
    )
    .unwrap();

    let _ = r2.pin_genesis(&gh_b64, 0, None);
    let _ = edge.pin_genesis(&gh_b64, 0, None);
    let r2_batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        epoch_manifests: vec![m1.clone()],
        checkpoint_signing_pubs: None,
        tip: Some(m2.clone()),
        quorum_grant: None,
    };
    assert_eq!(
        r2.ingest_batch(&String::from_utf8(r2_batch.to_wire_bytes().unwrap()).unwrap())["status"],
        "created"
    );
    let r2_store = StateStore::open_or_create(r2.dir.path()).unwrap();
    group_v2_install_secrets(
        &r2_store,
        &gid,
        &r1.id,
        &r2.id,
        &r2.static_pub,
        rv_secrets_e2,
        now + 1,
    )
    .unwrap();

    let grant_unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: gh_b64,
        root_epoch: 1,
        subject: edge.id.clone(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&edge.static_pub),
        caps: default_group_caps(&gid),
        not_before: rfc3339(now.saturating_sub(5)),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&[7u8; 16]),
    };
    let grant_unsigned_json = serde_json::to_string(&grant_unsigned).unwrap();
    let g_s1 = r1.sign_grant(&grant_unsigned_json);
    let grant_json = assemble_grant(&grant_unsigned_json, &[g_s1]);
    let grant: QuorumGrant = serde_json::from_str(&grant_json).unwrap();

    let edge_batch = EpochBatch {
        quorum_grant: Some(grant),
        ..r2_batch
    };
    assert_eq!(
        edge.ingest_batch(&String::from_utf8(edge_batch.to_wire_bytes().unwrap()).unwrap())["status"],
        "created"
    );
    let edge_store = StateStore::open_or_create(edge.dir.path()).unwrap();
    group_v2_install_edge_secrets(
        &edge_store,
        &gid,
        &r1.id,
        &edge.id,
        &edge.static_pub,
        V2EdgeSecrets::new(*edge_key_e2, 2),
        now + 1,
    )
    .unwrap();
    assert_eq!(
        edge.ingest_local_grant(&grant_json, &r1.id, 2)["mode"],
        "spoke"
    );

    let g2 = r2.open_v2(&gid, Some(&r2_addr), false);
    let ge = edge.open_v2(&gid, None, false);

    // Binding an already-occupied port with mesh_routes_edges=1 must fail without mutating g2.
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_addr = busy.local_addr().unwrap().to_string();
    let c_gid = cstr(&gid);
    let c_busy = cstr(&busy_addr);
    let mut failed_grp = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_open(
                r2.ep,
                c_gid.as_ptr(),
                c_busy.as_ptr(),
                1,
                &raw mut failed_grp,
            )
        },
        TENDRIL_ERR_PROTOCOL
    );
    assert!(failed_grp.is_null());

    // r2 must still behave as an unrouted mesh and reject edge connections.
    let c_r2_id = cstr(&r2.id);
    let probe = b"edge-probe";
    assert_ne!(
        unsafe {
            tendril_group_v2_send_to(
                ge.0,
                c_r2_id.as_ptr(),
                ptr::null(),
                probe.as_ptr(),
                probe.len(),
            )
        },
        TENDRIL_OK
    );

    // Enabling mesh_routes_edges explicitly allows the edge connection.
    assert_eq!(
        unsafe { tendril_group_v2_set_mesh_routes_edges(g2.0, 1) },
        TENDRIL_OK
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ok = unsafe {
            tendril_group_v2_send_to(
                ge.0,
                c_r2_id.as_ptr(),
                ptr::null(),
                probe.as_ptr(),
                probe.len(),
            )
        };
        if ok == TENDRIL_OK || Instant::now() > deadline {
            assert_eq!(ok, TENDRIL_OK, "{}", last_err());
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let ev = g2.wait_event("app_data");
    assert_eq!(
        b64url_decode(ev["payload_b64"].as_str().unwrap()).unwrap(),
        probe
    );
}

#[test]
fn null_invalid_args_and_use_after_close_are_safe() {
    let node = Node::new();
    let mut out = ptr::null_mut();
    let mut grp_ptr = ptr::null_mut();

    assert_eq!(
        unsafe { tendril_group_v2_derive_genesis_json(ptr::null(), &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_init_single(
                node.ep,
                cstr("x").as_ptr(),
                3,
                ptr::null(),
                60,
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_init_single(
                node.ep,
                cstr("x").as_ptr(),
                1,
                ptr::null(),
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_register_pinned_genesis(
                node.ep,
                cstr(&b64url_encode(&[1u8; 32])).as_ptr(),
                0,
                cstr(&b64url_encode(&[2u8; 32])).as_ptr(),
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_ingest_local_grant(
                node.ep,
                cstr("{}").as_ptr(),
                cstr(&node.id).as_ptr(),
                9,
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_open(
                node.ep,
                cstr("grp_missing").as_ptr(),
                ptr::null(),
                0,
                &raw mut grp_ptr,
            )
        },
        TENDRIL_ERR_NOT_FOUND
    );
    assert_eq!(last_err_code(), "group_not_found");

    let m1_json = node.init_single("close-v2", 1, &[], 3600);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let m1_unsigned_json = serde_json::to_string(&m1.unsigned()).unwrap();
    let oversized_proposal = " ".repeat(MAX_GROUP_V2_MANIFEST_LEN + 1);
    assert_eq!(
        unsafe {
            tendril_group_v2_assemble_manifest(
                cstr(&oversized_proposal).as_ptr(),
                cstr("[]").as_ptr(),
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(last_err_code(), "group_manifest_too_large");
    assert!(out.is_null());
    let oversized_shares = " ".repeat(MAX_GROUP_V2_BUNDLE_LEN + 1);
    assert_eq!(
        unsafe {
            tendril_group_v2_assemble_manifest(
                cstr(&m1_unsigned_json).as_ptr(),
                cstr(&oversized_shares).as_ptr(),
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(last_err_code(), "group_bundle_too_large");
    let gid = m1.group_id;
    let g = node.open_v2(&gid, None, false);

    assert_eq!(
        unsafe { tendril_group_v2_poll_event(g.0, 0, &raw mut out) },
        TENDRIL_WOULD_BLOCK
    );
    assert_eq!(unsafe { tendril_group_v2_close(g.0) }, TENDRIL_OK);
    assert_eq!(unsafe { tendril_group_v2_close(g.0) }, TENDRIL_OK);
    assert_eq!(
        unsafe { tendril_group_v2_poll_event(g.0, 0, &raw mut out) },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe { tendril_group_v2_sync(g.0, &raw mut out) },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe { tendril_group_v2_set_mesh_routes_edges(g.0, 1) },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe { tendril_group_v2_verified_member_pins_json(g.0, &raw mut out) },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe { tendril_group_v2_broadcast(g.0, ptr::null(), ptr::null(), 0, &raw mut out) },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_send_to(g.0, cstr(&node.id).as_ptr(), ptr::null(), ptr::null(), 0)
        },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe {
            tendril_group_v2_authorize_peer(g.0, cstr(&node.id).as_ptr(), cstr("x").as_ptr())
        },
        TENDRIL_ERR_CLOSED
    );
    assert_eq!(
        unsafe { tendril_group_v2_close(ptr::null_mut()) },
        TENDRIL_ERR_INVALID_ARG
    );
    unsafe { tendril_group_v2_free(ptr::null_mut()) };

    // Confirm parked poll returns TENDRIL_EOF when closed concurrently.
    let g2 = node.open_v2(&gid, None, false);
    let g2_ptr = g2.0 as usize;
    // Scoped: `g2` is freed only after the poll has returned.
    let (polled, closed) = thread::scope(|scope| {
        let poll = scope.spawn(move || {
            let mut ev = ptr::null_mut();
            unsafe {
                tendril_group_v2_poll_event(g2_ptr as *mut TendrilGroupV2, 30_000, &raw mut ev)
            }
        });
        thread::sleep(Duration::from_millis(150));
        let closed = unsafe { tendril_group_v2_close(g2.0) };
        (poll.join().unwrap(), closed)
    });
    assert_eq!(closed, TENDRIL_OK);
    assert_eq!(polled, TENDRIL_EOF);
}

#[test]
fn remove_member_single_root_multi_root_and_error_codes() {
    let r1 = Node::new();
    let r2 = Node::new();
    let member = Node::new();

    // 1. Single-root wire_v2: add member at seq=2, remove at seq=3 with rv_seq 1->2 rotation.
    let m1_json = r1.init_single("ffi-rm-v2", 2, &[], 86_400);
    let m1: GroupManifestV2 = serde_json::from_str(&m1_json).unwrap();
    let gid = m1.group_id.clone();
    let mut add_body = m1.unsigned();
    add_body.seq = 2;
    add_body.genesis = None;
    add_body.root_signing_pubs = None;
    add_body
        .members
        .push(member.member("mesh", GroupMemberMode::Mesh, &gid, Vec::new()));
    add_body
        .members
        .sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let add_json = serde_json::to_string(&add_body).unwrap();
    let add_share = r1.prepare_sign(&add_json, None).unwrap();
    let m2_json = assemble_manifest(&add_json, &[add_share]);
    r1.ingest_manifest(&m2_json);

    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                &raw mut out,
            )
        },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let rm_raw = unsafe { take_cstr(out) };
    assert_no_secrets(&rm_raw);
    let rm_val: Value = serde_json::from_str(&rm_raw).unwrap();
    assert_eq!(rm_val["status"], "signed");
    assert_eq!(rm_val["manifest"]["seq"], 3);
    assert_eq!(rm_val["manifest"]["rv_seq"], 2);
    assert_eq!(
        rm_val["manifest"]["revoked_members"],
        serde_json::json!([member.id])
    );
    assert_ne!(
        rm_val["manifest"]["rendezvous_key_hash"].as_str(),
        m1.rendezvous_key_hash.as_deref()
    );
    assert_ne!(
        rm_val["manifest"]["edge_bootstrap_hash"].as_str(),
        m1.edge_bootstrap_hash.as_deref()
    );

    // Error code mapping checks.
    out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_member_revoked");
    assert!(out.is_null());

    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr(&r1.id).as_ptr(),
                3600,
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_unauthorized");

    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr("dev_0000000000000000").as_ptr(),
                3600,
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_NOT_FOUND
    );
    assert_eq!(last_err_code(), "peer_not_found");

    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr("grp_missing").as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_NOT_FOUND
    );
    assert_eq!(last_err_code(), "group_not_found");

    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                0,
                0,
                &raw mut out,
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(last_err_code(), "invalid_group_manifest");

    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                ptr::null_mut(),
            )
        },
        TENDRIL_ERR_INVALID_ARG
    );

    // 2. Multi-root wire_v1 returns proposal envelope; multi-root wire_v2 refuses.
    let now = now_unix();
    let make_council = |salt: [u8; 16], wire: u8| -> String {
        let mut init_roots = vec![
            GenesisRoot {
                device_id: r1.id.clone(),
                signing_pub_hash: r1.signing_pub_hash_b64.clone(),
                votes: 1,
            },
            GenesisRoot {
                device_id: r2.id.clone(),
                signing_pub_hash: r2.signing_pub_hash_b64.clone(),
                votes: 1,
            },
        ];
        init_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&salt),
            threshold: 2,
            initial_roots: init_roots,
            recovery_commitment: None,
        };
        let c_anchor = cstr(&serde_json::to_string(&anchor).unwrap());
        let mut derived_out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_derive_genesis_json(c_anchor.as_ptr(), &raw mut derived_out)
            },
            TENDRIL_OK
        );
        let derived: Value = serde_json::from_str(&unsafe { take_cstr(derived_out) }).unwrap();
        let c_gid = derived["group_id"].as_str().unwrap().to_owned();
        let c_gh_b64 = derived["genesis_hash"].as_str().unwrap().to_owned();
        let c_gh = b64url_decode_array::<32>(&c_gh_b64).unwrap();
        let mut roots = vec![
            GroupRootV2 {
                device_id: r1.id.clone(),
                votes: 1,
            },
            GroupRootV2 {
                device_id: r2.id.clone(),
                votes: 1,
            },
        ];
        roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let mut members = vec![
            r1.member("r1", GroupMemberMode::Root, &c_gid, Vec::new()),
            r2.member("r2", GroupMemberMode::Root, &c_gid, Vec::new()),
            member.member("mesh", GroupMemberMode::Mesh, &c_gid, Vec::new()),
        ];
        members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let (rv_seq, rv_hash, edge_hash) = if wire == 2 {
            let sec = V2GroupSecrets::generate(1).unwrap();
            let edge = derive_edge_bootstrap(sec.group_rendezvous_key(), &c_gh, &c_gid).unwrap();
            (
                1,
                Some(rendezvous_key_hash_b64url(&c_gid, sec.group_rendezvous_key()).unwrap()),
                Some(edge_bootstrap_hash_b64url(&c_gid, &edge).unwrap()),
            )
        } else {
            (0, None, None)
        };
        let body = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: c_gid.clone(),
            genesis_hash: c_gh_b64.clone(),
            name: format!("ffi-council-v{wire}"),
            seq: 1,
            root_epoch: 1,
            rv_seq,
            min_wire_version: wire,
            ts: rfc3339(now),
            expires_at: rfc3339(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 2,
            roots,
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([
                (r1.id.clone(), r1.signing_pub_b64.clone()),
                (r2.id.clone(), r2.signing_pub_b64.clone()),
            ])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: rv_hash,
            edge_bootstrap_hash: edge_hash,
            members,
            revoked_members: Vec::new(),
        };
        let body_json = serde_json::to_string(&body).unwrap();
        r1.pin_genesis(&c_gh_b64, 0, None);
        r2.pin_genesis(&c_gh_b64, 0, None);
        let s1 = r1.prepare_sign(&body_json, None).unwrap();
        let s2 = r2.prepare_sign(&body_json, None).unwrap();
        let signed = assemble_manifest(&body_json, &[s1, s2]);
        r1.ingest_manifest(&signed);
        r2.ingest_manifest(&signed);
        c_gid
    };

    let c1_gid = make_council([0x31; 16], 1);
    let mut prop_out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&c1_gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                &raw mut prop_out,
            )
        },
        TENDRIL_OK,
        "{}",
        last_err()
    );
    let prop_raw = unsafe { take_cstr(prop_out) };
    assert_no_secrets(&prop_raw);
    let prop_val: Value = serde_json::from_str(&prop_raw).unwrap();
    assert_eq!(prop_val["status"], "proposal");
    assert_eq!(prop_val["proposal"]["seq"], 2);
    assert_eq!(prop_val["proposal"]["rv_seq"], 0);
    assert_eq!(
        prop_val["proposal"]["revoked_members"],
        serde_json::json!([member.id])
    );
    let prop_str = serde_json::to_string(&prop_val["proposal"]).unwrap();
    let ps1 = r1.prepare_sign(&prop_str, None).unwrap();
    let ps2 = r2.prepare_sign(&prop_str, None).unwrap();
    let m2_council = assemble_manifest(&prop_str, &[ps1, ps2]);
    let ingested = r1.ingest_manifest(&m2_council);
    assert_eq!(ingested["seq"], 2);

    let c2_gid = make_council([0x32; 16], 2);
    let mut v2_out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_group_v2_remove_member(
                r1.ep,
                cstr(&c2_gid).as_ptr(),
                cstr(&member.id).as_ptr(),
                3600,
                0,
                &raw mut v2_out,
            )
        },
        TENDRIL_ERR_PROTOCOL
    );
    assert_eq!(last_err_code(), "group_unauthorized");
    assert!(v2_out.is_null());
}
