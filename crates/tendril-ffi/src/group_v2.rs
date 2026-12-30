//! Multi-root quorum groups v2 C ABI (`spec/groups-v2.md`).
//!
//! All signing, quorum verification, R12 equivocation guards, R11 secret rules, and policy checks
//! live in `tendril-core` and `tendril-runtime`. Raw rendezvous keys, edge bootstrap secrets,
//! pairwise secrets, and private keys never cross this boundary.

use std::ffi::c_char;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::group_v2::{
    EpochBatch, EpochBatchOutcome, EvictedSquatV2, GenesisAnchor, GrantReplacementAction,
    GroupManifestV2, GroupManifestV2Unsigned, GroupV2IngestOutcome, GroupV2IngestStatus,
    MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_MANIFEST_LEN, MAX_QUORUM_CRL_LEN, MAX_QUORUM_GRANT_LEN,
    QuorumGrant, QuorumGrantUnsigned, QuorumRevocationList, QuorumRevocationListUnsigned,
    QuorumSignature, assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest,
    derive_genesis_hash, group_id_from_genesis_hash, sign_quorum_crl, sign_quorum_grant,
};
use tendril_runtime::redact::redact_text;
use tendril_runtime::{
    DirectListener, GroupHub, GroupPoolConfig, GroupPoolV2, GroupV2Event, GroupV2FrameKind,
    GroupV2FrameOutcome, GroupV2GrantSender, GroupV2Removal, PathListener, RuntimeError,
    SessionEvent, StateStore, group_v2_forget, group_v2_ingest_crl, group_v2_ingest_epoch_batch,
    group_v2_ingest_local_grant, group_v2_ingest_manifest, group_v2_init_single,
    group_v2_install_secrets, group_v2_prepare_and_sign_manifest, group_v2_register_pinned_genesis,
    group_v2_remove_member, group_v2_validate_proposal, handle_session_group_frame,
    handle_session_group_v2_frame,
};
use tokio::runtime::Runtime;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    HandleListener, TENDRIL_EOF, TENDRIL_ERR_CLOSED, TENDRIL_ERR_INTERNAL, TENDRIL_ERR_INVALID_ARG,
    TENDRIL_ERR_NOT_FOUND, TENDRIL_ERR_PROTOCOL, TENDRIL_OK, TENDRIL_WOULD_BLOCK, TendrilEndpoint,
    cstr_to_str, fail_group, ffi_i32, group_admin_ep, group_frame_outcome_json, json_error,
    json_string_list, now_unix, opt_cstr_to_str, set_last_error, set_last_typed_error,
    write_out_cstring,
};

/// Opaque v2 group handle over one endpoint-scoped [`GroupPoolV2`], sharing the endpoint's runtime.
pub struct TendrilGroupV2 {
    rt: Arc<Runtime>,
    hub: Arc<GroupHub>,
    pool: GroupPoolV2,
    local_endpoint: Option<String>,
    listener: Option<HandleListener>,
    closed: AtomicBool,
    close_notify: tokio::sync::Notify,
}

impl TendrilGroupV2 {
    fn close_once(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
            let _guard = self.rt.enter();
            self.pool.disconnect_all();
            if let Some(listener) = &self.listener {
                self.rt.block_on(listener.stop());
            }
        }
    }

    fn live(&self) -> Result<(), i32> {
        if self.closed.load(Ordering::Acquire) {
            set_last_error("group v2 handle is closed");
            return Err(TENDRIL_ERR_CLOSED);
        }
        Ok(())
    }
}

impl Drop for TendrilGroupV2 {
    fn drop(&mut self) {
        self.close_once();
    }
}

fn fail_core_group(err: &CoreError) -> i32 {
    set_last_typed_error(err.to_string(), err.code());
    match err {
        CoreError::GroupNotFound(_) | CoreError::PeerNotFound(_) => TENDRIL_ERR_NOT_FOUND,
        _ => TENDRIL_ERR_PROTOCOL,
    }
}

fn parse_json_limited<T: serde::de::DeserializeOwned>(
    raw: &str,
    max_len: usize,
    name: &str,
    too_large_code: &'static str,
) -> Result<T, i32> {
    if raw.len() > max_len {
        set_last_typed_error(
            format!("{name} length {} exceeds maximum {max_len}", raw.len()),
            too_large_code,
        );
        return Err(TENDRIL_ERR_INVALID_ARG);
    }
    serde_json::from_str(raw).map_err(|e| {
        set_last_error(json_error(name, &e));
        TENDRIL_ERR_INVALID_ARG
    })
}

fn parse_shares(raw: &str, name: &str) -> Result<Vec<QuorumSignature>, i32> {
    if raw.len() > MAX_GROUP_V2_BUNDLE_LEN {
        set_last_typed_error(
            format!(
                "{name} length {} exceeds maximum {MAX_GROUP_V2_BUNDLE_LEN}",
                raw.len()
            ),
            "group_bundle_too_large",
        );
        return Err(TENDRIL_ERR_INVALID_ARG);
    }
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<QuorumSignature>>(raw).map_err(|e| {
        set_last_error(format!(
            "{} (expected a JSON array of QuorumSignature)",
            json_error(name, &e)
        ));
        TENDRIL_ERR_INVALID_ARG
    })
}

unsafe fn opt_shares(ptr: *const c_char, name: &str) -> Result<Vec<QuorumSignature>, i32> {
    let Some(raw) = (unsafe { opt_cstr_to_str(ptr, name) })? else {
        return Ok(Vec::new());
    };
    parse_shares(raw, name)
}

fn decode_hash32(raw: &str, name: &str) -> Result<[u8; 32], i32> {
    b64url_decode_array::<32>(raw).map_err(|_| {
        set_last_error(format!("{name} must be 32 bytes base64url"));
        TENDRIL_ERR_INVALID_ARG
    })
}

fn write_serde_json(out: *mut *mut c_char, val: &impl serde::Serialize, label: &str) -> i32 {
    match serde_json::to_string(val) {
        Ok(json) => unsafe { write_out_cstring(out, &json) },
        Err(e) => {
            set_last_error(format!("failed to serialize {label}: {e}"));
            TENDRIL_ERR_INTERNAL
        }
    }
}

fn write_wire_json(out: *mut *mut c_char, bytes: Vec<u8>) -> i32 {
    match String::from_utf8(bytes) {
        Ok(json) => unsafe { write_out_cstring(out, &json) },
        Err(e) => {
            set_last_error(format!("serialized wire JSON is not UTF-8: {e}"));
            TENDRIL_ERR_INTERNAL
        }
    }
}

fn status_str(status: GroupV2IngestStatus) -> &'static str {
    match status {
        GroupV2IngestStatus::Created => "created",
        GroupV2IngestStatus::Updated => "updated",
        GroupV2IngestStatus::Unchanged => "unchanged",
    }
}

fn action_str(action: GrantReplacementAction) -> &'static str {
    match action {
        GrantReplacementAction::Replace => "replace",
        GrantReplacementAction::IdempotentSync => "idempotent_sync",
    }
}

fn evicted_squat_json(evicted: Option<&EvictedSquatV2>) -> serde_json::Value {
    match evicted {
        None => serde_json::Value::Null,
        Some(EvictedSquatV2::V1 { group_id }) => serde_json::json!({
            "kind": "v1",
            "group_id": group_id,
        }),
        Some(EvictedSquatV2::V2 {
            group_id,
            genesis_hash,
        }) => serde_json::json!({
            "kind": "v2",
            "group_id": group_id,
            "genesis_hash": b64url_encode(genesis_hash),
        }),
    }
}

fn manifest_outcome_json(outcome: &GroupV2IngestOutcome) -> serde_json::Value {
    serde_json::json!({
        "group_id": outcome.group_id,
        "root_epoch": outcome.root_epoch,
        "seq": outcome.seq,
        "rv_seq": outcome.rv_seq,
        "status": status_str(outcome.status),
        "promoted_to_hub": outcome.promoted_to_hub,
        "newly_joined": outcome.newly_joined,
        "newly_revoked": outcome.newly_revoked,
        "removed": outcome.removed,
    })
}

fn group_v2_frame_outcome_json(outcome: &GroupV2FrameOutcome) -> serde_json::Value {
    let kind = match outcome.kind {
        GroupV2FrameKind::ManifestV2 => "manifest_v2",
        GroupV2FrameKind::EpochBatch => "epoch_batch",
        GroupV2FrameKind::QuorumCrl => "quorum_crl",
        GroupV2FrameKind::QuorumGrant => "quorum_grant",
        GroupV2FrameKind::GroupSyncSummary => "group_sync_summary",
        GroupV2FrameKind::EdgeBootstrap => "edge_bootstrap",
    };
    let verdict = if outcome.ingested {
        "ingested"
    } else {
        "rejected"
    };
    let mut val = serde_json::json!({
        "event": format!("group_v2_{kind}_{verdict}"),
        "group_id": outcome.group_id,
    });
    if let Some(error) = &outcome.error {
        val["error"] = serde_json::Value::String(redact_text(error));
    }
    val
}

fn group_v2_rendezvous_outcome_json(
    group_id: &str,
    seq: u64,
    res: Result<(), RuntimeError>,
) -> serde_json::Value {
    match res {
        Ok(()) => serde_json::json!({
            "event": "group_v2_rendezvous_ingested",
            "group_id": group_id,
            "seq": seq,
        }),
        Err(err) => serde_json::json!({
            "event": "group_v2_rendezvous_rejected",
            "group_id": group_id,
            "seq": seq,
            "error": redact_text(&err.to_string()),
        }),
    }
}

pub(crate) fn route_session_group_frame(
    store: &StateStore,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    peer: &str,
    ev: &SessionEvent,
) -> Option<serde_json::Value> {
    match ev {
        SessionEvent::GroupBundleReceived(_) | SessionEvent::GroupEdgeBootstrapReceived(_) => {
            handle_session_group_v2_frame(store, local_device_id, local_static_pub, peer, ev)
                .map(|outcome| group_v2_frame_outcome_json(&outcome))
        }
        SessionEvent::GroupRendezvousReceived(frame) => match store.load_group_book() {
            Ok(book) if book.manifest_v2(&frame.group_id).is_some() => {
                let res = group_v2_install_secrets(
                    store,
                    &frame.group_id,
                    peer,
                    local_device_id,
                    local_static_pub,
                    frame.secrets(),
                    now_unix(),
                );
                Some(group_v2_rendezvous_outcome_json(
                    &frame.group_id,
                    frame.seq,
                    res,
                ))
            }
            Err(err) => Some(group_v2_rendezvous_outcome_json(
                &frame.group_id,
                frame.seq,
                Err(err),
            )),
            Ok(_) => handle_session_group_frame(store, local_device_id, peer, ev)
                .map(|outcome| group_frame_outcome_json(&outcome)),
        },
        _ => handle_session_group_frame(store, local_device_id, peer, ev)
            .map(|outcome| group_frame_outcome_json(&outcome)),
    }
}

fn group_v2_event_json(event: GroupV2Event) -> Zeroizing<String> {
    match event {
        GroupV2Event::AppData {
            sender_device_id,
            mut payload,
        } => {
            let sender_json =
                serde_json::to_string(&sender_device_id).unwrap_or_else(|_| "\"\"".to_owned());
            let encoded = Zeroizing::new(b64url_encode(&payload));
            payload.zeroize();
            let mut out = Zeroizing::new(String::with_capacity(
                57 + sender_json.len() + encoded.len(),
            ));
            out.push_str("{\"event\":\"app_data\",\"sender_device_id\":");
            out.push_str(&sender_json);
            out.push_str(",\"payload_b64\":\"");
            out.push_str(&encoded);
            out.push_str("\"}");
            out
        }
        GroupV2Event::ManifestUpdated { root_epoch, seq } => Zeroizing::new(
            serde_json::json!({
                "event": "manifest_updated",
                "root_epoch": root_epoch,
                "seq": seq,
            })
            .to_string(),
        ),
        GroupV2Event::CrlUpdated { root_epoch, seq } => Zeroizing::new(
            serde_json::json!({
                "event": "crl_updated",
                "root_epoch": root_epoch,
                "seq": seq,
            })
            .to_string(),
        ),
        GroupV2Event::GrantUpdated { mode } => Zeroizing::new(
            serde_json::json!({
                "event": "grant_updated",
                "mode": mode,
            })
            .to_string(),
        ),
        GroupV2Event::MemberJoined { device_id } => Zeroizing::new(
            serde_json::json!({
                "event": "member_joined",
                "device_id": device_id,
            })
            .to_string(),
        ),
        GroupV2Event::MemberRevoked { device_id } => Zeroizing::new(
            serde_json::json!({
                "event": "member_revoked",
                "device_id": device_id,
            })
            .to_string(),
        ),
        GroupV2Event::Audit(audit) => Zeroizing::new(
            serde_json::json!({
                "event": "audit",
                "audit": audit,
            })
            .to_string(),
        ),
    }
}

unsafe fn group_v2_ref<'a>(group: *const TendrilGroupV2) -> Result<&'a TendrilGroupV2, i32> {
    if group.is_null() {
        set_last_error("null group");
        return Err(TENDRIL_ERR_INVALID_ARG);
    }
    let group = unsafe { &*group };
    group.live()?;
    Ok(group)
}

/// Derives `group_id` and `genesis_hash` (base64url) from a `GenesisAnchor` JSON object.
///
/// # Safety
/// `genesis_anchor_json` must be a NUL-terminated UTF-8 string and `out_info_json` non-null
/// (free with [`crate::tendril_string_free`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_derive_genesis_json(
    genesis_anchor_json: *const c_char,
    out_info_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_info_json.is_null() {
            set_last_error("null out_info_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let raw = match unsafe { cstr_to_str(genesis_anchor_json, "genesis_anchor_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let anchor: GenesisAnchor = match parse_json_limited(
            raw,
            MAX_GROUP_V2_MANIFEST_LEN,
            "genesis_anchor_json",
            "group_manifest_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let genesis_hash = match derive_genesis_hash(&anchor) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let group_id = group_id_from_genesis_hash(&genesis_hash);
        let out = serde_json::json!({
            "group_id": group_id,
            "genesis_hash": b64url_encode(&genesis_hash),
        });
        write_serde_json(out_info_json, &out, "genesis info")
    })
}

/// Initializes a 1-of-1 v2 quorum group rooted at the local identity and returns the signed
/// manifest wire JSON. When `min_wire_version == 2`, rendezvous secrets (`rv_seq = 1`) are
/// generated and stored internally and never returned.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `name` NUL-terminated; `endpoints_json` null or a
/// NUL-terminated JSON array of strings; `out_manifest_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_init_single(
    ep: *mut TendrilEndpoint,
    name: *const c_char,
    min_wire_version: u8,
    endpoints_json: *const c_char,
    ttl_secs: u64,
    out_manifest_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_manifest_json.is_null() {
            set_last_error("null out_manifest_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let name = match unsafe { cstr_to_str(name, "name") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let endpoints = match unsafe { json_string_list(endpoints_json, "endpoints_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let result = match group_v2_init_single(
            store,
            &ep.identity,
            name,
            min_wire_version,
            endpoints,
            ttl_secs,
            now_unix(),
        ) {
            Ok(v) => v,
            Err(RuntimeError::Core(
                e @ (CoreError::InvalidGroupManifest(_) | CoreError::InvalidTimestamp(_)),
            )) => {
                set_last_typed_error(e.to_string(), e.code());
                return TENDRIL_ERR_INVALID_ARG;
            }
            Err(e) => return fail_group(&e),
        };
        write_wire_json(out_manifest_json, result.manifest_wire_bytes)
    })
}

/// Removes and permanently revokes a non-root member from a v2 quorum group.
///
/// Writes `{"status":"signed","manifest":<GroupManifestV2>}` when the local root meets quorum
/// (atomically rotating and storing `0x0B` secrets when `min_wire_version == 2`, which never
/// cross FFI), or `{"status":"proposal","proposal":<GroupManifestV2Unsigned>}` on a multi-root
/// `min_wire_version == 1` group. Multi-root `min_wire_version == 2` groups fail closed with
/// `group_unauthorized`.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `group_id` and `peer_id` NUL-terminated;
/// `out_result_json` non-null (free with [`crate::tendril_string_free`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_remove_member(
    ep: *mut TendrilEndpoint,
    group_id: *const c_char,
    peer_id: *const c_char,
    ttl_secs: u64,
    supersede_signed: u8,
    out_result_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_result_json.is_null() {
            set_last_error("null out_result_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let group_id = match unsafe { cstr_to_str(group_id, "group_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let peer_id = match unsafe { cstr_to_str(peer_id, "peer_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let outcome = match group_v2_remove_member(
            store,
            &ep.identity,
            group_id,
            peer_id,
            ttl_secs,
            supersede_signed != 0,
            now_unix(),
        ) {
            Ok(v) => v,
            Err(RuntimeError::Core(
                e @ (CoreError::InvalidGroupManifest(_) | CoreError::InvalidTimestamp(_)),
            )) => {
                set_last_typed_error(e.to_string(), e.code());
                return TENDRIL_ERR_INVALID_ARG;
            }
            Err(e) => return fail_group(&e),
        };
        let envelope = match outcome {
            GroupV2Removal::Signed(manifest) => serde_json::json!({
                "status": "signed",
                "manifest": manifest,
            }),
            GroupV2Removal::Proposal(proposal) => serde_json::json!({
                "status": "proposal",
                "proposal": proposal,
            }),
        };
        write_serde_json(out_result_json, &envelope, "group v2 removal")
    })
}

/// Read-only R12 proposal validation against the stored group book.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `proposal_json` NUL-terminated; `pre_signed_shares_json`
/// null or NUL-terminated; `out_validation_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_validate_proposal(
    ep: *mut TendrilEndpoint,
    proposal_json: *const c_char,
    pre_signed_shares_json: *const c_char,
    out_validation_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_validation_json.is_null() {
            set_last_error("null out_validation_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal_raw = match unsafe { cstr_to_str(proposal_json, "proposal_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: GroupManifestV2Unsigned = match parse_json_limited(
            proposal_raw,
            MAX_GROUP_V2_MANIFEST_LEN,
            "proposal_json",
            "group_manifest_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let pre_signed =
            match unsafe { opt_shares(pre_signed_shares_json, "pre_signed_shares_json") } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
        let validation = match group_v2_validate_proposal(
            store,
            &proposal,
            &ep.identity.device_id(),
            &pre_signed,
            now_unix(),
        ) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        let out = serde_json::json!({
            "required_pre_signed_new_weight": validation.required_pre_signed_new_weight,
            "clamped": validation.clamped,
            "overlap_new_weight_needed": validation.overlap_new_weight_needed,
            "critical_overlap_roots": validation.critical_overlap_roots,
        });
        write_serde_json(out_validation_json, &out, "proposal validation")
    })
}

/// Persists R12 signing guards under `.groups.lock` + `fsync` and signs a manifest share.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `proposal_json` NUL-terminated; `pre_signed_shares_json`
/// null or NUL-terminated; `out_share_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_prepare_and_sign_manifest(
    ep: *mut TendrilEndpoint,
    proposal_json: *const c_char,
    pre_signed_shares_json: *const c_char,
    out_share_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_share_json.is_null() {
            set_last_error("null out_share_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal_raw = match unsafe { cstr_to_str(proposal_json, "proposal_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: GroupManifestV2Unsigned = match parse_json_limited(
            proposal_raw,
            MAX_GROUP_V2_MANIFEST_LEN,
            "proposal_json",
            "group_manifest_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let pre_signed =
            match unsafe { opt_shares(pre_signed_shares_json, "pre_signed_shares_json") } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
        let share = match group_v2_prepare_and_sign_manifest(
            store,
            &proposal,
            &ep.identity,
            &pre_signed,
            now_unix(),
        ) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        write_serde_json(out_share_json, &share, "manifest signature share")
    })
}

/// Assembles a signed `GroupManifestV2` wire JSON from a proposal and signature shares.
///
/// # Safety
/// `proposal_json` and `shares_json` must be NUL-terminated UTF-8 strings and `out_manifest_json`
/// non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_assemble_manifest(
    proposal_json: *const c_char,
    shares_json: *const c_char,
    out_manifest_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_manifest_json.is_null() {
            set_last_error("null out_manifest_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let proposal_raw = match unsafe { cstr_to_str(proposal_json, "proposal_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares_raw = match unsafe { cstr_to_str(shares_json, "shares_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: GroupManifestV2Unsigned = match parse_json_limited(
            proposal_raw,
            MAX_GROUP_V2_MANIFEST_LEN,
            "proposal_json",
            "group_manifest_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares = match parse_shares(shares_raw, "shares_json") {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let manifest = match assemble_quorum_manifest(proposal, shares) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let wire_bytes = match manifest.to_wire_bytes() {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        write_wire_json(out_manifest_json, wire_bytes)
    })
}

/// Signs a `QuorumGrantUnsigned` share with the local endpoint's signing key.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `grant_unsigned_json` NUL-terminated; `out_share_json`
/// non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_sign_grant(
    ep: *mut TendrilEndpoint,
    grant_unsigned_json: *const c_char,
    out_share_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_share_json.is_null() {
            set_last_error("null out_share_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, _store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(grant_unsigned_json, "grant_unsigned_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: QuorumGrantUnsigned = match parse_json_limited(
            raw,
            MAX_QUORUM_GRANT_LEN,
            "grant_unsigned_json",
            "group_bundle_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let share = match sign_quorum_grant(
            &proposal,
            &ep.identity.device_id(),
            ep.identity.signing_key(),
        ) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        write_serde_json(out_share_json, &share, "grant signature share")
    })
}

/// Assembles a signed `QuorumGrant` wire JSON from an unsigned grant and signature shares.
///
/// # Safety
/// `grant_unsigned_json` and `shares_json` must be NUL-terminated UTF-8 strings and
/// `out_grant_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_assemble_grant(
    grant_unsigned_json: *const c_char,
    shares_json: *const c_char,
    out_grant_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_grant_json.is_null() {
            set_last_error("null out_grant_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let raw = match unsafe { cstr_to_str(grant_unsigned_json, "grant_unsigned_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares_raw = match unsafe { cstr_to_str(shares_json, "shares_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: QuorumGrantUnsigned = match parse_json_limited(
            raw,
            MAX_QUORUM_GRANT_LEN,
            "grant_unsigned_json",
            "group_bundle_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares = match parse_shares(shares_raw, "shares_json") {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let grant = match assemble_quorum_grant(proposal, shares) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let wire_bytes = match grant.to_wire_bytes() {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        write_wire_json(out_grant_json, wire_bytes)
    })
}

/// Signs a `QuorumRevocationListUnsigned` share with the local endpoint's signing key.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `crl_unsigned_json` NUL-terminated; `out_share_json`
/// non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_sign_crl(
    ep: *mut TendrilEndpoint,
    crl_unsigned_json: *const c_char,
    out_share_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_share_json.is_null() {
            set_last_error("null out_share_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, _store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(crl_unsigned_json, "crl_unsigned_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: QuorumRevocationListUnsigned = match parse_json_limited(
            raw,
            MAX_QUORUM_CRL_LEN,
            "crl_unsigned_json",
            "group_bundle_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let share = match sign_quorum_crl(
            &proposal,
            &ep.identity.device_id(),
            ep.identity.signing_key(),
        ) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        write_serde_json(out_share_json, &share, "CRL signature share")
    })
}

/// Assembles a signed `QuorumRevocationList` wire JSON from an unsigned CRL and signature shares.
///
/// # Safety
/// `crl_unsigned_json` and `shares_json` must be NUL-terminated UTF-8 strings and `out_crl_json`
/// non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_assemble_crl(
    crl_unsigned_json: *const c_char,
    shares_json: *const c_char,
    out_crl_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_crl_json.is_null() {
            set_last_error("null out_crl_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let raw = match unsafe { cstr_to_str(crl_unsigned_json, "crl_unsigned_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares_raw = match unsafe { cstr_to_str(shares_json, "shares_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let proposal: QuorumRevocationListUnsigned = match parse_json_limited(
            raw,
            MAX_QUORUM_CRL_LEN,
            "crl_unsigned_json",
            "group_bundle_too_large",
        ) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let shares = match parse_shares(shares_raw, "shares_json") {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let crl = match assemble_quorum_crl(proposal, shares) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let wire_bytes = match crl.to_wire_bytes() {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        write_wire_json(out_crl_json, wire_bytes)
    })
}

/// Registers an out-of-band pinned `genesis_hash` and optional checkpoint, returning evicted squat
/// info as JSON (`null`, `{"kind": "v1", ...}`, or `{"kind": "v2", ...}`).
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `genesis_hash_b64` NUL-terminated; `checkpoint_hash_b64`
/// null or NUL-terminated (when non-null, `checkpoint_epoch` must be `>= 1`); `out_evicted_json`
/// non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_register_pinned_genesis(
    ep: *mut TendrilEndpoint,
    genesis_hash_b64: *const c_char,
    checkpoint_epoch: u64,
    checkpoint_hash_b64: *const c_char,
    out_evicted_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_evicted_json.is_null() {
            set_last_error("null out_evicted_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (_ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let genesis_raw = match unsafe { cstr_to_str(genesis_hash_b64, "genesis_hash_b64") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let genesis_hash = match decode_hash32(genesis_raw, "genesis_hash_b64") {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let checkpoint_raw =
            match unsafe { opt_cstr_to_str(checkpoint_hash_b64, "checkpoint_hash_b64") } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
        let checkpoint = match checkpoint_raw {
            Some(raw) => {
                if checkpoint_epoch < 1 {
                    set_last_error("checkpoint_epoch must be >= 1 when checkpoint_hash_b64 is set");
                    return TENDRIL_ERR_INVALID_ARG;
                }
                match decode_hash32(raw, "checkpoint_hash_b64") {
                    Ok(hash) => Some((checkpoint_epoch, hash)),
                    Err(rc) => return rc,
                }
            }
            None => {
                if checkpoint_epoch != 0 {
                    set_last_error("checkpoint_epoch must be 0 when checkpoint_hash_b64 is null");
                    return TENDRIL_ERR_INVALID_ARG;
                }
                None
            }
        };
        let evicted = match group_v2_register_pinned_genesis(store, genesis_hash, checkpoint) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        write_serde_json(
            out_evicted_json,
            &evicted_squat_json(evicted.as_ref()),
            "evicted squat",
        )
    })
}

/// Strictly parses and ingests a signed `GroupManifestV2`.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `manifest_json` NUL-terminated; `bound_group_id` and
/// `paired_sender_id` null or NUL-terminated; `out_outcome_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_ingest_manifest(
    ep: *mut TendrilEndpoint,
    manifest_json: *const c_char,
    bound_group_id: *const c_char,
    paired_sender_id: *const c_char,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_outcome_json.is_null() {
            set_last_error("null out_outcome_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(manifest_json, "manifest_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let bound_group = match unsafe { opt_cstr_to_str(bound_group_id, "bound_group_id") } {
            Ok(v) => v.filter(|s| !s.is_empty()),
            Err(rc) => return rc,
        };
        let paired_sender = match unsafe { opt_cstr_to_str(paired_sender_id, "paired_sender_id") } {
            Ok(v) => v.filter(|s| !s.is_empty()),
            Err(rc) => return rc,
        };
        if raw.len() > MAX_GROUP_V2_MANIFEST_LEN {
            return fail_core_group(&CoreError::GroupManifestTooLarge {
                len: raw.len(),
                max: MAX_GROUP_V2_MANIFEST_LEN,
            });
        }
        let manifest = match GroupManifestV2::from_wire_bytes(raw.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let outcome = match group_v2_ingest_manifest(
            store,
            &manifest,
            &ep.identity.device_id(),
            ep.identity.static_key().public_bytes(),
            now_unix(),
            bound_group,
            paired_sender,
        ) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        write_serde_json(
            out_outcome_json,
            &manifest_outcome_json(&outcome),
            "manifest outcome",
        )
    })
}

/// Strictly parses and ingests a single-page `EpochBatch`.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `batch_json` NUL-terminated; `bound_group_id` and
/// `paired_sender_id` null or NUL-terminated; `out_outcome_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_ingest_epoch_batch(
    ep: *mut TendrilEndpoint,
    batch_json: *const c_char,
    bound_group_id: *const c_char,
    paired_sender_id: *const c_char,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_outcome_json.is_null() {
            set_last_error("null out_outcome_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(batch_json, "batch_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let bound_group = match unsafe { opt_cstr_to_str(bound_group_id, "bound_group_id") } {
            Ok(v) => v.filter(|s| !s.is_empty()),
            Err(rc) => return rc,
        };
        let paired_sender = match unsafe { opt_cstr_to_str(paired_sender_id, "paired_sender_id") } {
            Ok(v) => v.filter(|s| !s.is_empty()),
            Err(rc) => return rc,
        };
        if raw.len() > MAX_GROUP_V2_BUNDLE_LEN {
            return fail_core_group(&CoreError::GroupBundleTooLarge {
                len: raw.len(),
                max: MAX_GROUP_V2_BUNDLE_LEN,
            });
        }
        let batch = match EpochBatch::from_wire_bytes(raw.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let outcome = match group_v2_ingest_epoch_batch(
            store,
            0,
            &batch,
            &ep.identity.device_id(),
            ep.identity.static_key().public_bytes(),
            now_unix(),
            bound_group,
            paired_sender,
            None,
        ) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        let out = match outcome {
            EpochBatchOutcome::CatchupPending {
                group_id,
                genesis_hash,
                staged_root_epoch,
                staged_seq,
                deadline_unix,
            } => serde_json::json!({
                "status": "catchup_pending",
                "group_id": group_id,
                "genesis_hash": b64url_encode(&genesis_hash),
                "staged_root_epoch": staged_root_epoch,
                "staged_seq": staged_seq,
                "deadline_unix": deadline_unix,
            }),
            EpochBatchOutcome::Committed(committed) => manifest_outcome_json(&committed),
        };
        write_serde_json(out_outcome_json, &out, "epoch batch outcome")
    })
}

/// Strictly parses and ingests a signed `QuorumRevocationList`.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `crl_json` NUL-terminated; `out_crl_info_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_ingest_crl(
    ep: *mut TendrilEndpoint,
    crl_json: *const c_char,
    out_crl_info_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_crl_info_json.is_null() {
            set_last_error("null out_crl_info_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(crl_json, "crl_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        if raw.len() > MAX_QUORUM_CRL_LEN {
            return fail_core_group(&CoreError::GroupBundleTooLarge {
                len: raw.len(),
                max: MAX_QUORUM_CRL_LEN,
            });
        }
        let crl = match QuorumRevocationList::from_wire_bytes(raw.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let verified = match group_v2_ingest_crl(store, &crl, &ep.identity.device_id(), now_unix())
        {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        let stored = verified.crl();
        let out = serde_json::json!({
            "group_id": stored.group_id,
            "root_epoch": stored.root_epoch,
            "seq": stored.seq,
            "revoked_devices": stored.revoked_devices,
            "revoked_nonces": stored.revoked_nonces,
        });
        write_serde_json(out_crl_info_json, &out, "CRL info")
    })
}

/// Strictly parses and ingests a local `QuorumGrant`.
///
/// `sender_kind`: `0` = `GroupBound { sender_is_routed_mesh: false }`, `1` = `GroupBound {
/// sender_is_routed_mesh: true }`, `2` = `UnboundPaired`.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `grant_json` and `sender_peer_id` NUL-terminated;
/// `out_outcome_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_ingest_local_grant(
    ep: *mut TendrilEndpoint,
    grant_json: *const c_char,
    sender_peer_id: *const c_char,
    sender_kind: u8,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_outcome_json.is_null() {
            set_last_error("null out_outcome_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(grant_json, "grant_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let sender_peer_id = match unsafe { cstr_to_str(sender_peer_id, "sender_peer_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let sender = match sender_kind {
            0 => GroupV2GrantSender::GroupBound {
                sender_device_id: sender_peer_id,
                sender_is_routed_mesh: false,
            },
            1 => GroupV2GrantSender::GroupBound {
                sender_device_id: sender_peer_id,
                sender_is_routed_mesh: true,
            },
            2 => GroupV2GrantSender::UnboundPaired {
                sender_device_id: sender_peer_id,
            },
            _ => {
                set_last_error("sender_kind must be 0, 1, or 2");
                return TENDRIL_ERR_INVALID_ARG;
            }
        };
        if raw.len() > MAX_QUORUM_GRANT_LEN {
            return fail_core_group(&CoreError::GroupBundleTooLarge {
                len: raw.len(),
                max: MAX_QUORUM_GRANT_LEN,
            });
        }
        let grant = match QuorumGrant::from_wire_bytes(raw.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        let outcome = match group_v2_ingest_local_grant(
            store,
            &grant,
            &ep.identity.device_id(),
            ep.identity.static_key().public_bytes(),
            sender,
            now_unix(),
        ) {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        let out = serde_json::json!({
            "group_id": outcome.group_id,
            "mode": outcome.mode,
            "action": action_str(outcome.action),
            "pruned_pairwise": outcome.pruned_pairwise,
        });
        write_serde_json(out_outcome_json, &out, "grant outcome")
    })
}

/// Removes a stored v2 group record while keeping durable R12 signing guards. Refuses active roots.
///
/// # Safety
/// `ep` must be a valid endpoint pointer and `group_id` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_forget(
    ep: *mut TendrilEndpoint,
    group_id: *const c_char,
) -> i32 {
    ffi_i32(|| {
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let group_id = match unsafe { cstr_to_str(group_id, "group_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        match group_v2_forget(store, &ep.identity.device_id(), group_id) {
            Ok(()) => TENDRIL_OK,
            Err(e) => fail_group(&e),
        }
    })
}

/// Lists stored v2 group ids as a JSON array of strings.
///
/// # Safety
/// `ep` must be a valid endpoint pointer and `out_ids_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_list_json(
    ep: *mut TendrilEndpoint,
    out_ids_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_ids_json.is_null() {
            set_last_error("null out_ids_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (_ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let book = match store.load_group_book() {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        write_serde_json(out_ids_json, &book.group_v2_ids(), "group v2 id list")
    })
}

/// Opens the v2 quorum group pool for `group_id` and returns an opaque handle.
///
/// # Safety
/// `ep` must be a valid endpoint pointer; `group_id` NUL-terminated; `listen_addr` null or
/// NUL-terminated; `out_group` non-null. Release with [`tendril_group_v2_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_open(
    ep: *mut TendrilEndpoint,
    group_id: *const c_char,
    listen_addr: *const c_char,
    mesh_routes_edges: u8,
    out_group: *mut *mut TendrilGroupV2,
) -> i32 {
    ffi_i32(|| {
        if out_group.is_null() {
            set_last_error("null out_group");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let (ep, store) = match unsafe { group_admin_ep(ep) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let group_id = match unsafe { cstr_to_str(group_id, "group_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let listen = match unsafe { opt_cstr_to_str(listen_addr, "listen_addr") } {
            Ok(v) => v.filter(|a| !a.is_empty()),
            Err(rc) => return rc,
        };
        let listen: Option<SocketAddr> = match listen.map(str::parse).transpose() {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid listen_addr: {e}"));
                return TENDRIL_ERR_INVALID_ARG;
            }
        };
        if listen.is_some() && ep.client_only {
            set_last_error("endpoint configured as client_only");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let groups = match ep.ensure_group_runtime() {
            Ok(g) => g,
            Err((rc, msg)) => {
                set_last_error(msg);
                return rc;
            }
        };
        let _guard = ep.rt.enter();
        if let Err(e) = groups.hub.sync_v2() {
            return fail_group(&e);
        }
        let cfg = ep.snapshot_transport_cfg();
        let eff_profile = ep.effective_power_profile(&cfg);
        let pool = match groups.hub.pool_v2(group_id) {
            Some(pool) if !pool.is_closed() => pool,
            _ => {
                return match GroupPoolV2::open(
                    store.clone(),
                    Arc::clone(&ep.identity),
                    group_id,
                    GroupPoolConfig::new(Vec::new()).with_power_profile(eff_profile),
                    None,
                ) {
                    Ok(unregistered) => {
                        unregistered.close();
                        set_last_typed_error(
                            "group v2 pool is not available on this endpoint",
                            "closed",
                        );
                        TENDRIL_ERR_CLOSED
                    }
                    Err(e) => fail_group(&e),
                };
            }
        };
        let mut local_endpoint = None;
        let mut handle_listener = None;
        if let Some(addr) = listen {
            match ep.rt.block_on(DirectListener::bind(addr, None)) {
                Ok(listener) => {
                    local_endpoint = Some(listener.local_endpoint());
                    let (handle, served) = HandleListener::new(Box::new(listener));
                    if let Err(e) = pool.serve(Box::new(served)) {
                        ep.rt.block_on(handle.stop());
                        return fail_group(&e);
                    }
                    handle_listener = Some(handle);
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    return TENDRIL_ERR_PROTOCOL;
                }
            }
        }
        if let Err(e) = groups
            .hub
            .set_mesh_routes_edges(group_id, mesh_routes_edges != 0)
        {
            if let Some(handle) = handle_listener {
                ep.rt.block_on(handle.stop());
            }
            return fail_group(&e);
        }
        let handle = Box::new(TendrilGroupV2 {
            rt: Arc::clone(&ep.rt),
            hub: Arc::clone(&groups.hub),
            pool,
            local_endpoint,
            listener: handle_listener,
            closed: AtomicBool::new(false),
            close_notify: tokio::sync::Notify::new(),
        });
        unsafe {
            *out_group = Box::into_raw(handle);
        }
        TENDRIL_OK
    })
}

/// Writes the endpoint bound by `listen_addr` at open time, or sets `*out_endpoint` to null.
///
/// # Safety
/// `group` must be a valid group v2 pointer and `out_endpoint` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_local_endpoint(
    group: *const TendrilGroupV2,
    out_endpoint: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_endpoint.is_null() {
            set_last_error("null out_endpoint");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        match group.local_endpoint.as_deref() {
            Some(endpoint) => unsafe { write_out_cstring(out_endpoint, endpoint) },
            None => {
                unsafe { *out_endpoint = ptr::null_mut() };
                TENDRIL_OK
            }
        }
    })
}

/// Toggles whether a mesh node routes edge peer traffic.
///
/// # Safety
/// `group` must be a valid group v2 pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_set_mesh_routes_edges(
    group: *mut TendrilGroupV2,
    enabled: u8,
) -> i32 {
    ffi_i32(|| {
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let _guard = group.rt.enter();
        match group
            .hub
            .set_mesh_routes_edges(group.pool.group_id(), enabled != 0)
        {
            Ok(()) => TENDRIL_OK,
            Err(e) => fail_group(&e),
        }
    })
}

/// Returns active verified inline member pins as JSON (public fields only).
///
/// # Safety
/// `group` must be a valid group v2 pointer and `out_pins_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_verified_member_pins_json(
    group: *const TendrilGroupV2,
    out_pins_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_pins_json.is_null() {
            set_last_error("null out_pins_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let _guard = group.rt.enter();
        let verified = match group.pool.verified_member_pins() {
            Ok(v) => v,
            Err(e) => return fail_group(&e),
        };
        let pins: Vec<serde_json::Value> = verified
            .into_iter()
            .map(|pin| {
                serde_json::json!({
                    "device_id": pin.device_id,
                    "mode": pin.mode,
                    "static_pub": b64url_encode(&pin.static_pub),
                    "signing_pub_hash": b64url_encode(&pin.signing_pub_hash),
                    "caps": pin.caps,
                })
            })
            .collect();
        write_serde_json(out_pins_json, &pins, "verified member pins")
    })
}

/// Syncs manifests, CRLs, and eligible secrets across reachable v2 group peers.
///
/// # Safety
/// `group` must be a valid group v2 pointer and `out_report_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_sync(
    group: *mut TendrilGroupV2,
    out_report_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_report_json.is_null() {
            set_last_error("null out_report_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        match group.rt.block_on(group.pool.sync()) {
            Ok(report) => write_serde_json(out_report_json, &report, "sync report"),
            Err(e) => fail_group(&e),
        }
    })
}

/// Sends `data` to one authorized v2 group peer.
///
/// # Safety
/// `group` must be a valid group v2 pointer; `peer_id` NUL-terminated; `required_cap` null or
/// NUL-terminated; if `data_len > 0`, `data_ptr` must point to `data_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_send_to(
    group: *mut TendrilGroupV2,
    peer_id: *const c_char,
    required_cap: *const c_char,
    data_ptr: *const u8,
    data_len: usize,
) -> i32 {
    ffi_i32(|| {
        if data_ptr.is_null() && data_len > 0 {
            set_last_error("null data_ptr with non-zero data_len");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let peer_id = match unsafe { cstr_to_str(peer_id, "peer_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let cap = match unsafe { opt_cstr_to_str(required_cap, "required_cap") } {
            Ok(v) => v.filter(|c| !c.is_empty()),
            Err(rc) => return rc,
        };
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        match group.rt.block_on(group.pool.send_to(peer_id, cap, data)) {
            Ok(()) => TENDRIL_OK,
            Err(e) => fail_group(&e),
        }
    })
}

/// Broadcasts `data` to every reachable authorized v2 group peer and writes `BroadcastReport` JSON.
///
/// # Safety
/// `group` must be a valid group v2 pointer; `required_cap` null or NUL-terminated; if
/// `data_len > 0`, `data_ptr` must point to `data_len` readable bytes; `out_report_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_broadcast(
    group: *mut TendrilGroupV2,
    required_cap: *const c_char,
    data_ptr: *const u8,
    data_len: usize,
    out_report_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_report_json.is_null() || (data_ptr.is_null() && data_len > 0) {
            set_last_error("invalid data or out_report_json pointer");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let cap = match unsafe { opt_cstr_to_str(required_cap, "required_cap") } {
            Ok(v) => v.filter(|c| !c.is_empty()),
            Err(rc) => return rc,
        };
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        match group.rt.block_on(group.pool.broadcast(cap, data)) {
            Ok(report) => write_serde_json(out_report_json, &report, "broadcast report"),
            Err(e) => fail_group(&e),
        }
    })
}

/// Strictly parses a `QuorumGrant` and pushes it to `peer_id`.
///
/// # Safety
/// `group` must be a valid group v2 pointer; `peer_id` and `grant_json` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_push_quorum_grant(
    group: *mut TendrilGroupV2,
    peer_id: *const c_char,
    grant_json: *const c_char,
) -> i32 {
    ffi_i32(|| {
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let peer_id = match unsafe { cstr_to_str(peer_id, "peer_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let raw = match unsafe { cstr_to_str(grant_json, "grant_json") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        if raw.len() > MAX_QUORUM_GRANT_LEN {
            return fail_core_group(&CoreError::GroupBundleTooLarge {
                len: raw.len(),
                max: MAX_QUORUM_GRANT_LEN,
            });
        }
        let grant = match QuorumGrant::from_wire_bytes(raw.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail_core_group(&e),
        };
        match group
            .rt
            .block_on(group.pool.push_quorum_grant(peer_id, &grant))
        {
            Ok(()) => TENDRIL_OK,
            Err(e) => fail_group(&e),
        }
    })
}

/// Waits up to `timeout_ms` for the next v2 group event and writes it as JSON.
///
/// Poll what you need before [`crate::tendril_endpoint_close`], which drops the messages that still
/// wait. An `audit` event then gives their number.
///
/// # Safety
/// `group` must be a valid group v2 pointer and `out_event_json` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_poll_event(
    group: *mut TendrilGroupV2,
    timeout_ms: u64,
    out_event_json: *mut *mut c_char,
) -> i32 {
    ffi_i32(|| {
        if out_event_json.is_null() {
            set_last_error("null out_event_json");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let wait = Duration::from_millis(timeout_ms);
        let polled = group.rt.block_on(async {
            let closed = group.close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if group.closed.load(Ordering::Acquire) {
                return None;
            }
            tokio::select! {
                biased;
                event = group.pool.poll_event(wait) => Some(event),
                () = &mut closed => None,
            }
        });
        match polled {
            Some(Some(event)) => {
                let json = group_v2_event_json(event);
                unsafe { write_out_cstring(out_event_json, &json) }
            }
            Some(None) if group.pool.is_closed() => TENDRIL_EOF,
            Some(None) => TENDRIL_WOULD_BLOCK,
            None => TENDRIL_EOF,
        }
    })
}

/// Checks whether `peer_id` currently holds `cap` in the v2 group.
///
/// # Safety
/// `group` must be a valid group v2 pointer; `peer_id` and `cap` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_authorize_peer(
    group: *const TendrilGroupV2,
    peer_id: *const c_char,
    cap: *const c_char,
) -> i32 {
    ffi_i32(|| {
        let group = match unsafe { group_v2_ref(group) } {
            Ok(g) => g,
            Err(rc) => return rc,
        };
        let peer_id = match unsafe { cstr_to_str(peer_id, "peer_id") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let cap = match unsafe { cstr_to_str(cap, "cap") } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let _guard = group.rt.enter();
        match group.pool.authorize_peer(peer_id, cap) {
            Ok(()) => TENDRIL_OK,
            Err(e) => fail_group(&e),
        }
    })
}

/// Closes the v2 group handle's sessions (without closing the hub-owned pool). Idempotent.
///
/// # Safety
/// `group` must be a valid group v2 pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_close(group: *mut TendrilGroupV2) -> i32 {
    ffi_i32(|| {
        if group.is_null() {
            set_last_error("null group");
            return TENDRIL_ERR_INVALID_ARG;
        }
        unsafe { &*group }.close_once();
        TENDRIL_OK
    })
}

/// Frees a v2 group handle returned by [`tendril_group_v2_open`]; safe after close.
///
/// # Safety
/// `group` must be null or an unfreed pointer from [`tendril_group_v2_open`], with no concurrent
/// calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_group_v2_free(group: *mut TendrilGroupV2) {
    if !group.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            drop(Box::from_raw(group));
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::net::TcpListener;
    use std::time::Instant;

    use tempfile::TempDir;
    use tendril_core::group::V2GroupSecrets;
    use tendril_core::group_v2::{
        GROUP_V2_VERSION, GenesisRoot, GroupMemberMode, GroupMemberV2, GroupRootV2,
        SIG_SCHEME_HYBRID_V1, V2EdgeSecrets, derive_edge_bootstrap, edge_bootstrap_hash_b64url,
        rendezvous_key_hash_b64url,
    };
    use tendril_runtime::{default_group_caps, format_rfc3339_utc, group_v2_install_edge_secrets};

    use crate::{
        tendril_endpoint_free, tendril_endpoint_new, tendril_group_v2_close, tendril_group_v2_free,
        tendril_group_v2_open, tendril_group_v2_send_to, tendril_group_v2_set_mesh_routes_edges,
    };

    fn free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    }

    fn cstr(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    struct Ep {
        _dir: TempDir,
        ptr: *mut TendrilEndpoint,
        store: StateStore,
        id: String,
        static_pub: [u8; 32],
        signing_pub: tendril_core::crypto::HybridSigningPublicKey,
        signing_pub_hash: [u8; 32],
    }

    impl Ep {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let c_dir = cstr(dir.path().to_str().unwrap());
            let ptr = unsafe { tendril_endpoint_new(c_dir.as_ptr(), ptr::null()) };
            assert!(!ptr.is_null());
            let identity = unsafe { &*ptr }.identity.clone();
            let store = StateStore::open_or_create(dir.path()).unwrap();
            Self {
                _dir: dir,
                ptr,
                store,
                id: identity.device_id(),
                static_pub: *identity.static_key().public_bytes(),
                signing_pub: identity.signing_key().public_key().clone(),
                signing_pub_hash: identity.signing_key().signing_pub_hash(),
            }
        }
    }

    impl Drop for Ep {
        fn drop(&mut self) {
            unsafe { tendril_endpoint_free(self.ptr) };
        }
    }

    fn member(
        ep: &Ep,
        name: &str,
        mode: GroupMemberMode,
        gid: &str,
        endpoints: Vec<String>,
    ) -> GroupMemberV2 {
        GroupMemberV2::new(
            &ep.static_pub,
            name,
            mode,
            &ep.signing_pub,
            endpoints,
            default_group_caps(gid),
        )
    }

    fn can_edge_send_after_hub_reopen(
        r2_ep: &Ep,
        r2_addr: &str,
        gid: &str,
        edge_grp: *mut TendrilGroupV2,
        expect_ok: bool,
    ) {
        let rt = unsafe { &*r2_ep.ptr }.rt.clone();
        let hub = unsafe { &*r2_ep.ptr }
            .ensure_group_runtime()
            .unwrap()
            .hub
            .clone();
        let _guard = rt.enter();
        if let Some(old) = hub.pool_v2(gid) {
            old.close();
        }
        hub.sync_v2().unwrap();
        let reopened = hub.pool_v2(gid).unwrap();
        let listener = rt
            .block_on(DirectListener::bind(r2_addr.parse().unwrap(), None))
            .unwrap();
        let (handle, served) = HandleListener::new(Box::new(listener));
        reopened.serve(Box::new(served)).unwrap();

        let c_r2 = cstr(&r2_ep.id);
        let probe = b"hub-sync-probe";
        let deadline = Instant::now() + Duration::from_secs(5);
        let last_rc = loop {
            let rc = unsafe {
                tendril_group_v2_send_to(
                    edge_grp,
                    c_r2.as_ptr(),
                    ptr::null(),
                    probe.as_ptr(),
                    probe.len(),
                )
            };
            if (expect_ok && rc == TENDRIL_OK) || (!expect_ok && rc != TENDRIL_OK) {
                break rc;
            }
            if Instant::now() > deadline {
                break rc;
            }
            std::thread::sleep(Duration::from_millis(80));
        };
        rt.block_on(handle.stop());
        reopened.close();
        if expect_ok {
            assert_eq!(last_rc, TENDRIL_OK);
        } else {
            assert_ne!(last_rc, TENDRIL_OK);
        }
    }

    #[test]
    fn event_json_escapes_sender_id_and_encodes_payload() {
        let ev = GroupV2Event::AppData {
            sender_device_id: "dev\"1\\a\nb".to_owned(),
            payload: b"secret-bytes".to_vec(),
        };
        let raw = group_v2_event_json(ev);
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["event"], "app_data");
        assert_eq!(parsed["sender_device_id"], "dev\"1\\a\nb");
        assert_eq!(parsed["payload_b64"], b64url_encode(b"secret-bytes"));
    }

    #[test]
    fn hub_routed_mesh_groups_stay_in_sync_across_open_and_toggle() {
        let r1 = Ep::new();
        let r2 = Ep::new();
        let edge = Ep::new();
        let r2_addr = free_addr();
        let now = now_unix();

        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&[9u8; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: r1.id.clone(),
                signing_pub_hash: b64url_encode(&r1.signing_pub_hash),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let genesis_hash = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&genesis_hash);
        let gh_b64 = b64url_encode(&genesis_hash);
        let rv_secrets = V2GroupSecrets::generate(1).unwrap();
        let edge_key =
            derive_edge_bootstrap(rv_secrets.group_rendezvous_key(), &genesis_hash, &gid).unwrap();

        let mut members = vec![
            member(&r1, "r1", GroupMemberMode::Root, &gid, Vec::new()),
            member(
                &r2,
                "r2",
                GroupMemberMode::Mesh,
                &gid,
                vec![format!("direct:{r2_addr}")],
            ),
        ];
        members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let body = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: gid.clone(),
            genesis_hash: gh_b64.clone(),
            name: "hub-sync".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: format_rfc3339_utc(now),
            expires_at: format_rfc3339_utc(now + 86_400),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: r1.id.clone(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                r1.id.clone(),
                r1.signing_pub.to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(
                rendezvous_key_hash_b64url(&gid, rv_secrets.group_rendezvous_key()).unwrap(),
            ),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
            members,
            revoked_members: Vec::new(),
        };
        group_v2_register_pinned_genesis(&r1.store, genesis_hash, None).unwrap();
        let share = group_v2_prepare_and_sign_manifest(
            &r1.store,
            &body,
            &unsafe { &*r1.ptr }.identity,
            &[],
            now,
        )
        .unwrap();
        let manifest = assemble_quorum_manifest(body, vec![share]).unwrap();

        let _ = group_v2_register_pinned_genesis(&r2.store, genesis_hash, None).unwrap();
        group_v2_ingest_manifest(
            &r2.store,
            &manifest,
            &r2.id,
            &r2.static_pub,
            now,
            None,
            None,
        )
        .unwrap();
        group_v2_install_secrets(
            &r2.store,
            &gid,
            &r1.id,
            &r2.id,
            &r2.static_pub,
            rv_secrets,
            now,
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
            not_before: format_rfc3339_utc(now.saturating_sub(5)),
            not_after: format_rfc3339_utc(now + 3600),
            nonce: b64url_encode(&[5u8; 16]),
        };
        let g_share = sign_quorum_grant(
            &grant_unsigned,
            &r1.id,
            unsafe { &*r1.ptr }.identity.signing_key(),
        )
        .unwrap();
        let grant = assemble_quorum_grant(grant_unsigned, vec![g_share]).unwrap();

        let _ = group_v2_register_pinned_genesis(&edge.store, genesis_hash, None).unwrap();
        let batch = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: gid.clone(),
            epoch_manifests: Vec::new(),
            checkpoint_signing_pubs: None,
            tip: Some(manifest),
            quorum_grant: Some(grant.clone()),
        };
        group_v2_ingest_epoch_batch(
            &edge.store,
            0,
            &batch,
            &edge.id,
            &edge.static_pub,
            now,
            None,
            None,
            None,
        )
        .unwrap();
        group_v2_install_edge_secrets(
            &edge.store,
            &gid,
            &r1.id,
            &edge.id,
            &edge.static_pub,
            V2EdgeSecrets::new(*edge_key, 1),
            now,
        )
        .unwrap();
        group_v2_ingest_local_grant(
            &edge.store,
            &grant,
            &edge.id,
            &edge.static_pub,
            GroupV2GrantSender::GroupBound {
                sender_device_id: &r1.id,
                sender_is_routed_mesh: false,
            },
            now,
        )
        .unwrap();

        let c_gid = cstr(&gid);
        let mut ge: *mut TendrilGroupV2 = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_open(edge.ptr, c_gid.as_ptr(), ptr::null(), 0, &raw mut ge) },
            TENDRIL_OK
        );

        // open(..., 1) populates hub.routed_mesh_groups.
        let mut g2: *mut TendrilGroupV2 = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_group_v2_open(r2.ptr, c_gid.as_ptr(), ptr::null(), 1, &raw mut g2) },
            TENDRIL_OK
        );
        can_edge_send_after_hub_reopen(&r2, &r2_addr, &gid, ge, true);

        // Failed open(..., 0) on occupied port must not clear hub.routed_mesh_groups.
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_busy = cstr(&busy.local_addr().unwrap().to_string());
        let mut failed: *mut TendrilGroupV2 = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_group_v2_open(r2.ptr, c_gid.as_ptr(), c_busy.as_ptr(), 0, &raw mut failed)
            },
            TENDRIL_ERR_PROTOCOL
        );
        assert!(failed.is_null());
        can_edge_send_after_hub_reopen(&r2, &r2_addr, &gid, ge, true);

        // set_mesh_routes_edges(..., 0) clears hub.routed_mesh_groups (reopen pool first via open).
        unsafe {
            tendril_group_v2_close(g2);
            tendril_group_v2_free(g2);
        }
        assert_eq!(
            unsafe { tendril_group_v2_open(r2.ptr, c_gid.as_ptr(), ptr::null(), 1, &raw mut g2) },
            TENDRIL_OK
        );
        assert_eq!(
            unsafe { tendril_group_v2_set_mesh_routes_edges(g2, 0) },
            TENDRIL_OK
        );
        can_edge_send_after_hub_reopen(&r2, &r2_addr, &gid, ge, false);

        // set_mesh_routes_edges(..., 1) sets hub.routed_mesh_groups again.
        unsafe {
            tendril_group_v2_close(g2);
            tendril_group_v2_free(g2);
        }
        assert_eq!(
            unsafe { tendril_group_v2_open(r2.ptr, c_gid.as_ptr(), ptr::null(), 0, &raw mut g2) },
            TENDRIL_OK
        );
        assert_eq!(
            unsafe { tendril_group_v2_set_mesh_routes_edges(g2, 1) },
            TENDRIL_OK
        );
        can_edge_send_after_hub_reopen(&r2, &r2_addr, &gid, ge, true);

        // Successful open(..., 0) clears hub.routed_mesh_groups.
        unsafe {
            tendril_group_v2_close(g2);
            tendril_group_v2_free(g2);
        }
        assert_eq!(
            unsafe { tendril_group_v2_open(r2.ptr, c_gid.as_ptr(), ptr::null(), 0, &raw mut g2) },
            TENDRIL_OK
        );
        can_edge_send_after_hub_reopen(&r2, &r2_addr, &gid, ge, false);

        unsafe {
            tendril_group_v2_close(g2);
            tendril_group_v2_free(g2);
            tendril_group_v2_close(ge);
            tendril_group_v2_free(ge);
        }
    }
}
