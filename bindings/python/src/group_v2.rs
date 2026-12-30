//! Multi-root quorum groups v2 PyO3 bindings (`spec/groups-v2.md`).
//!
//! Zero `unsafe`. Raw rendezvous keys, edge bootstrap secrets, pairwise secrets, and private keys
//! never cross the Python boundary.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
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
use tendril_core::identity::EndpointIdentity;
use tendril_runtime::redact::{redact_json_error, redact_text};
use tendril_runtime::{
    BrokerDialer, DirectDialer, DirectListener, GroupPoolConfig, GroupPoolV2, GroupV2Event,
    GroupV2FrameKind, GroupV2FrameOutcome, GroupV2GrantSender, GroupV2Removal, LocalDialer,
    OverlayDialer, P2pDialer, P2pOptions, PathDialer, PathListener, PowerProfile, RelayClientAuth,
    RelayDialer, RuntimeError, SessionEvent, StateStore, group_v2_forget, group_v2_ingest_crl,
    group_v2_ingest_epoch_batch, group_v2_ingest_local_grant, group_v2_ingest_manifest,
    group_v2_init_single, group_v2_install_secrets, group_v2_prepare_and_sign_manifest,
    group_v2_register_pinned_genesis, group_v2_remove_member, group_v2_validate_proposal,
    handle_session_group_v2_frame,
};
use tokio::runtime::Runtime;
use zeroize::{Zeroize, Zeroizing};

use super::{now_unix, py_err, report_json, value_err};

pyo3::create_exception!(
    tendril,
    GroupV2Error,
    PyRuntimeError,
    "A groups-v2 call failed with a stable machine code on `.code`."
);

fn coded_err(code: &str, msg: impl AsRef<str>) -> PyErr {
    let err = GroupV2Error::new_err(redact_text(msg.as_ref()));
    Python::attach(|py| {
        let _ = err.value(py).setattr("code", code);
    });
    err
}

fn core_err_v2(err: &CoreError) -> PyErr {
    coded_err(err.code(), err.to_string())
}

fn runtime_err_v2(err: &RuntimeError) -> PyErr {
    match err {
        RuntimeError::Core(c) => coded_err(c.code(), err.to_string()),
        RuntimeError::Closed => coded_err("closed", err.to_string()),
        _ => py_err(err),
    }
}

fn parse_json_limited<T: serde::de::DeserializeOwned>(
    raw: &str,
    max_len: usize,
    name: &str,
    too_large_code: &'static str,
) -> PyResult<T> {
    if raw.len() > max_len {
        return Err(coded_err(
            too_large_code,
            format!("{name} length {} exceeds maximum {max_len}", raw.len()),
        ));
    }
    serde_json::from_str(raw)
        .map_err(|e| PyValueError::new_err(format!("invalid {name}: {}", redact_json_error(&e))))
}

fn parse_shares(raw: Option<&str>, name: &str) -> PyResult<Vec<QuorumSignature>> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    if s.len() > MAX_GROUP_V2_BUNDLE_LEN {
        return Err(coded_err(
            "group_bundle_too_large",
            format!(
                "{name} length {} exceeds maximum {MAX_GROUP_V2_BUNDLE_LEN}",
                s.len()
            ),
        ));
    }
    if s.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<QuorumSignature>>(s).map_err(|e| {
        PyValueError::new_err(format!(
            "invalid {name}: {} (expected a JSON array of QuorumSignature)",
            redact_json_error(&e)
        ))
    })
}

fn decode_hash32(raw: &str, name: &str) -> PyResult<[u8; 32]> {
    b64url_decode_array::<32>(raw)
        .map_err(|_| value_err(format!("{name} must be 32 bytes base64url")))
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

pub(crate) fn group_v2_frame_outcome_json(outcome: &GroupV2FrameOutcome) -> serde_json::Value {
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
        "status": "event",
        "event": format!("group_v2_{kind}_{verdict}"),
        "group_id": outcome.group_id,
    });
    if let Some(error) = &outcome.error {
        val["error"] = serde_json::Value::String(redact_text(error));
    }
    val
}

pub(crate) fn rendezvous_v2_outcome_json(
    group_id: &str,
    seq: u64,
    res: Result<(), RuntimeError>,
) -> serde_json::Value {
    match res {
        Ok(()) => serde_json::json!({
            "status": "event",
            "event": "group_v2_rendezvous_ingested",
            "group_id": group_id,
            "seq": seq,
        }),
        Err(err) => serde_json::json!({
            "status": "event",
            "event": "group_v2_rendezvous_rejected",
            "group_id": group_id,
            "seq": seq,
            "error": redact_text(&err.to_string()),
        }),
    }
}

pub(crate) fn handle_v2_session_event(
    store: &StateStore,
    local_id: &str,
    local_static: &[u8; 32],
    peer: &str,
    ev: &SessionEvent,
) -> Option<serde_json::Value> {
    match ev {
        SessionEvent::GroupBundleReceived(_) | SessionEvent::GroupEdgeBootstrapReceived(_) => {
            handle_session_group_v2_frame(store, local_id, local_static, peer, ev)
                .map(|outcome| group_v2_frame_outcome_json(&outcome))
        }
        SessionEvent::GroupRendezvousReceived(frame) => match store.load_group_book() {
            Ok(book) if book.manifest_v2(&frame.group_id).is_some() => {
                let res = group_v2_install_secrets(
                    store,
                    &frame.group_id,
                    peer,
                    local_id,
                    local_static,
                    frame.secrets(),
                    now_unix(),
                );
                Some(rendezvous_v2_outcome_json(&frame.group_id, frame.seq, res))
            }
            Err(err) => Some(rendezvous_v2_outcome_json(
                &frame.group_id,
                frame.seq,
                Err(err),
            )),
            Ok(_) => None,
        },
        _ => None,
    }
}

fn group_v2_event_json(event: GroupV2Event) -> String {
    let val = match event {
        GroupV2Event::AppData {
            sender_device_id,
            mut payload,
        } => {
            let encoded = Zeroizing::new(b64url_encode(&payload));
            payload.zeroize();
            serde_json::json!({
                "event": "app_data",
                "sender_device_id": sender_device_id,
                "payload_b64": &*encoded,
            })
        }
        GroupV2Event::ManifestUpdated { root_epoch, seq } => serde_json::json!({
            "event": "manifest_updated",
            "root_epoch": root_epoch,
            "seq": seq,
        }),
        GroupV2Event::CrlUpdated { root_epoch, seq } => serde_json::json!({
            "event": "crl_updated",
            "root_epoch": root_epoch,
            "seq": seq,
        }),
        GroupV2Event::GrantUpdated { mode } => serde_json::json!({
            "event": "grant_updated",
            "mode": mode,
        }),
        GroupV2Event::MemberJoined { device_id } => serde_json::json!({
            "event": "member_joined",
            "device_id": device_id,
        }),
        GroupV2Event::MemberRevoked { device_id } => serde_json::json!({
            "event": "member_revoked",
            "device_id": device_id,
        }),
        GroupV2Event::Audit(audit) => serde_json::json!({
            "event": "audit",
            "audit": audit,
        }),
    };
    val.to_string()
}

#[pyfunction]
pub(crate) fn group_v2_derive_genesis(genesis_anchor_json: &str) -> PyResult<String> {
    let anchor: GenesisAnchor = parse_json_limited(
        genesis_anchor_json,
        MAX_GROUP_V2_MANIFEST_LEN,
        "genesis_anchor_json",
        "group_manifest_too_large",
    )?;
    let genesis_hash = derive_genesis_hash(&anchor).map_err(|e| core_err_v2(&e))?;
    let group_id = group_id_from_genesis_hash(&genesis_hash);
    Ok(serde_json::json!({
        "group_id": group_id,
        "genesis_hash": b64url_encode(&genesis_hash),
    })
    .to_string())
}

#[pyfunction]
pub(crate) fn group_v2_assemble_manifest(
    proposal_json: &str,
    shares_json: &str,
) -> PyResult<String> {
    let proposal: GroupManifestV2Unsigned = parse_json_limited(
        proposal_json,
        MAX_GROUP_V2_MANIFEST_LEN,
        "proposal_json",
        "group_manifest_too_large",
    )?;
    let shares = parse_shares(Some(shares_json), "shares_json")?;
    let manifest = assemble_quorum_manifest(proposal, shares).map_err(|e| core_err_v2(&e))?;
    let bytes = manifest.to_wire_bytes().map_err(|e| core_err_v2(&e))?;
    String::from_utf8(bytes).map_err(py_err)
}

#[pyfunction]
pub(crate) fn group_v2_assemble_grant(
    grant_unsigned_json: &str,
    shares_json: &str,
) -> PyResult<String> {
    let proposal: QuorumGrantUnsigned = parse_json_limited(
        grant_unsigned_json,
        MAX_QUORUM_GRANT_LEN,
        "grant_unsigned_json",
        "group_bundle_too_large",
    )?;
    let shares = parse_shares(Some(shares_json), "shares_json")?;
    let grant = assemble_quorum_grant(proposal, shares).map_err(|e| core_err_v2(&e))?;
    let bytes = grant.to_wire_bytes().map_err(|e| core_err_v2(&e))?;
    String::from_utf8(bytes).map_err(py_err)
}

#[pyfunction]
pub(crate) fn group_v2_assemble_crl(
    crl_unsigned_json: &str,
    shares_json: &str,
) -> PyResult<String> {
    let proposal: QuorumRevocationListUnsigned = parse_json_limited(
        crl_unsigned_json,
        MAX_QUORUM_CRL_LEN,
        "crl_unsigned_json",
        "group_bundle_too_large",
    )?;
    let shares = parse_shares(Some(shares_json), "shares_json")?;
    let crl = assemble_quorum_crl(proposal, shares).map_err(|e| core_err_v2(&e))?;
    let bytes = crl.to_wire_bytes().map_err(|e| core_err_v2(&e))?;
    String::from_utf8(bytes).map_err(py_err)
}

pub(crate) fn init_single(
    store: &StateStore,
    identity: &EndpointIdentity,
    name: &str,
    min_wire_version: u8,
    endpoints: Vec<String>,
    ttl_secs: u64,
) -> PyResult<String> {
    let result = group_v2_init_single(
        store,
        identity,
        name,
        min_wire_version,
        endpoints,
        ttl_secs,
        now_unix(),
    )
    .map_err(|e| runtime_err_v2(&e))?;
    String::from_utf8(result.manifest_wire_bytes).map_err(py_err)
}

pub(crate) fn remove_member(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
    peer_id: &str,
    ttl_secs: u64,
    supersede_signed: bool,
) -> PyResult<String> {
    let outcome = group_v2_remove_member(
        store,
        identity,
        group_id,
        peer_id,
        ttl_secs,
        supersede_signed,
        now_unix(),
    )
    .map_err(|e| runtime_err_v2(&e))?;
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
    serde_json::to_string(&envelope).map_err(py_err)
}

pub(crate) fn validate_proposal(
    store: &StateStore,
    identity: &EndpointIdentity,
    proposal_json: &str,
    pre_signed_shares_json: Option<&str>,
) -> PyResult<String> {
    let proposal: GroupManifestV2Unsigned = parse_json_limited(
        proposal_json,
        MAX_GROUP_V2_MANIFEST_LEN,
        "proposal_json",
        "group_manifest_too_large",
    )?;
    let pre_signed = parse_shares(pre_signed_shares_json, "pre_signed_shares_json")?;
    let validation = group_v2_validate_proposal(
        store,
        &proposal,
        &identity.device_id(),
        &pre_signed,
        now_unix(),
    )
    .map_err(|e| runtime_err_v2(&e))?;
    Ok(serde_json::json!({
        "required_pre_signed_new_weight": validation.required_pre_signed_new_weight,
        "clamped": validation.clamped,
        "overlap_new_weight_needed": validation.overlap_new_weight_needed,
        "critical_overlap_roots": validation.critical_overlap_roots,
    })
    .to_string())
}

pub(crate) fn prepare_and_sign_manifest(
    store: &StateStore,
    identity: &EndpointIdentity,
    proposal_json: &str,
    pre_signed_shares_json: Option<&str>,
) -> PyResult<String> {
    let proposal: GroupManifestV2Unsigned = parse_json_limited(
        proposal_json,
        MAX_GROUP_V2_MANIFEST_LEN,
        "proposal_json",
        "group_manifest_too_large",
    )?;
    let pre_signed = parse_shares(pre_signed_shares_json, "pre_signed_shares_json")?;
    let share =
        group_v2_prepare_and_sign_manifest(store, &proposal, identity, &pre_signed, now_unix())
            .map_err(|e| runtime_err_v2(&e))?;
    serde_json::to_string(&share).map_err(py_err)
}

pub(crate) fn sign_grant(
    identity: &EndpointIdentity,
    grant_unsigned_json: &str,
) -> PyResult<String> {
    let proposal: QuorumGrantUnsigned = parse_json_limited(
        grant_unsigned_json,
        MAX_QUORUM_GRANT_LEN,
        "grant_unsigned_json",
        "group_bundle_too_large",
    )?;
    let share = sign_quorum_grant(&proposal, &identity.device_id(), identity.signing_key())
        .map_err(|e| core_err_v2(&e))?;
    serde_json::to_string(&share).map_err(py_err)
}

pub(crate) fn sign_crl(identity: &EndpointIdentity, crl_unsigned_json: &str) -> PyResult<String> {
    let proposal: QuorumRevocationListUnsigned = parse_json_limited(
        crl_unsigned_json,
        MAX_QUORUM_CRL_LEN,
        "crl_unsigned_json",
        "group_bundle_too_large",
    )?;
    let share = sign_quorum_crl(&proposal, &identity.device_id(), identity.signing_key())
        .map_err(|e| core_err_v2(&e))?;
    serde_json::to_string(&share).map_err(py_err)
}

pub(crate) fn register_pinned_genesis(
    store: &StateStore,
    genesis_hash_b64: &str,
    checkpoint_epoch: u64,
    checkpoint_hash_b64: Option<&str>,
) -> PyResult<String> {
    let genesis_hash = decode_hash32(genesis_hash_b64, "genesis_hash_b64")?;
    let checkpoint = match checkpoint_hash_b64 {
        Some(raw) => {
            if checkpoint_epoch < 1 {
                return Err(value_err(
                    "checkpoint_epoch must be >= 1 when checkpoint_hash_b64 is set",
                ));
            }
            Some((checkpoint_epoch, decode_hash32(raw, "checkpoint_hash_b64")?))
        }
        None => {
            if checkpoint_epoch != 0 {
                return Err(value_err(
                    "checkpoint_epoch must be 0 when checkpoint_hash_b64 is None",
                ));
            }
            None
        }
    };
    let evicted = group_v2_register_pinned_genesis(store, genesis_hash, checkpoint)
        .map_err(|e| runtime_err_v2(&e))?;
    Ok(evicted_squat_json(evicted.as_ref()).to_string())
}

pub(crate) fn ingest_manifest(
    store: &StateStore,
    identity: &EndpointIdentity,
    manifest_json: &str,
    bound_group_id: Option<&str>,
    paired_sender_id: Option<&str>,
) -> PyResult<String> {
    if manifest_json.len() > MAX_GROUP_V2_MANIFEST_LEN {
        return Err(core_err_v2(&CoreError::GroupManifestTooLarge {
            len: manifest_json.len(),
            max: MAX_GROUP_V2_MANIFEST_LEN,
        }));
    }
    let manifest =
        GroupManifestV2::from_wire_bytes(manifest_json.as_bytes()).map_err(|e| core_err_v2(&e))?;
    let outcome = group_v2_ingest_manifest(
        store,
        &manifest,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        now_unix(),
        bound_group_id.filter(|s| !s.is_empty()),
        paired_sender_id.filter(|s| !s.is_empty()),
    )
    .map_err(|e| runtime_err_v2(&e))?;
    Ok(manifest_outcome_json(&outcome).to_string())
}

pub(crate) fn ingest_epoch_batch(
    store: &StateStore,
    identity: &EndpointIdentity,
    batch_json: &str,
    bound_group_id: Option<&str>,
    paired_sender_id: Option<&str>,
) -> PyResult<String> {
    if batch_json.len() > MAX_GROUP_V2_BUNDLE_LEN {
        return Err(core_err_v2(&CoreError::GroupBundleTooLarge {
            len: batch_json.len(),
            max: MAX_GROUP_V2_BUNDLE_LEN,
        }));
    }
    let batch = EpochBatch::from_wire_bytes(batch_json.as_bytes()).map_err(|e| core_err_v2(&e))?;
    let outcome = group_v2_ingest_epoch_batch(
        store,
        0,
        &batch,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        now_unix(),
        bound_group_id.filter(|s| !s.is_empty()),
        paired_sender_id.filter(|s| !s.is_empty()),
        None,
    )
    .map_err(|e| runtime_err_v2(&e))?;
    let val = match outcome {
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
    Ok(val.to_string())
}

pub(crate) fn ingest_crl(
    store: &StateStore,
    identity: &EndpointIdentity,
    crl_json: &str,
) -> PyResult<String> {
    if crl_json.len() > MAX_QUORUM_CRL_LEN {
        return Err(core_err_v2(&CoreError::GroupBundleTooLarge {
            len: crl_json.len(),
            max: MAX_QUORUM_CRL_LEN,
        }));
    }
    let crl =
        QuorumRevocationList::from_wire_bytes(crl_json.as_bytes()).map_err(|e| core_err_v2(&e))?;
    let verified = group_v2_ingest_crl(store, &crl, &identity.device_id(), now_unix())
        .map_err(|e| runtime_err_v2(&e))?;
    let stored = verified.crl();
    Ok(serde_json::json!({
        "group_id": stored.group_id,
        "root_epoch": stored.root_epoch,
        "seq": stored.seq,
        "revoked_devices": stored.revoked_devices,
        "revoked_nonces": stored.revoked_nonces,
    })
    .to_string())
}

pub(crate) fn ingest_local_grant(
    store: &StateStore,
    identity: &EndpointIdentity,
    grant_json: &str,
    sender_peer_id: &str,
    sender_kind: u8,
) -> PyResult<String> {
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
        _ => return Err(value_err("sender_kind must be 0, 1, or 2")),
    };
    if grant_json.len() > MAX_QUORUM_GRANT_LEN {
        return Err(core_err_v2(&CoreError::GroupBundleTooLarge {
            len: grant_json.len(),
            max: MAX_QUORUM_GRANT_LEN,
        }));
    }
    let grant = QuorumGrant::from_wire_bytes(grant_json.as_bytes()).map_err(|e| core_err_v2(&e))?;
    let outcome = group_v2_ingest_local_grant(
        store,
        &grant,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        sender,
        now_unix(),
    )
    .map_err(|e| runtime_err_v2(&e))?;
    Ok(serde_json::json!({
        "group_id": outcome.group_id,
        "mode": outcome.mode,
        "action": action_str(outcome.action),
        "pruned_pairwise": outcome.pruned_pairwise,
    })
    .to_string())
}

pub(crate) fn forget(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
) -> PyResult<()> {
    group_v2_forget(store, &identity.device_id(), group_id).map_err(|e| runtime_err_v2(&e))
}

pub(crate) fn list_json(store: &StateStore) -> PyResult<String> {
    let book = store.load_group_book().map_err(|e| runtime_err_v2(&e))?;
    serde_json::to_string(&book.group_v2_ids()).map_err(py_err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_pool_v2(
    rt: Arc<Runtime>,
    store: Arc<StateStore>,
    identity: Arc<EndpointIdentity>,
    group_id: String,
    listen_addr: Option<SocketAddr>,
    relay_listen: bool,
    mesh_routes_edges: bool,
    relay_auth: RelayClientAuth,
    p2p_opts: Option<P2pOptions>,
    p2p_listener_pm: Option<bool>,
    power_profile: PowerProfile,
    served_v1_relays: Vec<String>,
) -> PyResult<GroupV2> {
    let mut dialers: Vec<Arc<dyn PathDialer>> = vec![
        Arc::new(DirectDialer::new()),
        Arc::new(LocalDialer::new()),
        Arc::new(RelayDialer::new().with_auth(relay_auth.clone())),
        Arc::new(OverlayDialer::new()),
        Arc::new(BrokerDialer::new()),
    ];
    let p2p_opts_for_group = p2p_opts.clone();
    if let Some(opts) = p2p_opts {
        dialers.push(Arc::new(
            P2pDialer::bind_with_options(opts)
                .await
                .map_err(|e| runtime_err_v2(&e))?,
        ));
    }
    let mut config = GroupPoolConfig::new(dialers)
        .with_relay_auth(relay_auth)
        .with_relay_listen(relay_listen)
        .with_mesh_routes_edges(mesh_routes_edges)
        .with_served_v1_relays(served_v1_relays)
        .with_power_profile(power_profile)
        .with_p2p_listener_port_mapping(p2p_listener_pm);
    if let Some(opts) = p2p_opts_for_group {
        config = config.with_p2p_options(opts);
    }
    let pool = GroupPoolV2::open((*store).clone(), identity, &group_id, config, None)
        .map_err(|e| runtime_err_v2(&e))?;
    let mut local_endpoint = None;
    if let Some(addr) = listen_addr {
        let listener = match DirectListener::bind(addr, None).await {
            Ok(l) => l,
            Err(e) => {
                pool.close();
                return Err(runtime_err_v2(&e));
            }
        };
        local_endpoint = Some(listener.local_endpoint());
        if let Err(e) = pool.serve(Box::new(listener)) {
            pool.close();
            return Err(runtime_err_v2(&e));
        }
    }
    Ok(GroupV2 {
        rt,
        pool: Arc::new(pool),
        local_endpoint,
    })
}

#[pyclass(frozen)]
pub(crate) struct GroupV2 {
    pub(crate) rt: Arc<Runtime>,
    pub(crate) pool: Arc<GroupPoolV2>,
    local_endpoint: Option<String>,
}

impl GroupV2 {
    fn ensure_open(&self) -> PyResult<()> {
        if self.pool.is_closed() {
            return Err(coded_err("closed", "group v2 is closed"));
        }
        Ok(())
    }
}

#[pymethods]
impl GroupV2 {
    #[getter]
    fn group_id(&self) -> String {
        self.pool.group_id().to_owned()
    }

    #[getter]
    fn local_endpoint(&self) -> Option<String> {
        self.local_endpoint.clone()
    }

    fn set_mesh_routes_edges(&self, enabled: bool) -> PyResult<()> {
        self.ensure_open()?;
        let _guard = self.rt.enter();
        self.pool
            .set_mesh_routes_edges(enabled)
            .map_err(|e| runtime_err_v2(&e))
    }

    fn verified_member_pins_json(&self) -> PyResult<String> {
        self.ensure_open()?;
        let verified = {
            let _guard = self.rt.enter();
            self.pool
                .verified_member_pins()
                .map_err(|e| runtime_err_v2(&e))?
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
        serde_json::to_string(&pins).map_err(py_err)
    }

    fn sync(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_open()?;
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            let report = rt
                .block_on(async move { pool.sync().await })
                .map_err(|e| runtime_err_v2(&e))?;
            report_json(&report)
        })
    }

    #[pyo3(signature = (peer_id, data, required_cap=None))]
    fn send_to(
        &self,
        py: Python<'_>,
        peer_id: &str,
        data: &[u8],
        required_cap: Option<&str>,
    ) -> PyResult<()> {
        self.ensure_open()?;
        let peer_id = peer_id.to_owned();
        let payload = Zeroizing::new(data.to_vec());
        let cap = required_cap
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            rt.block_on(async move { pool.send_to(&peer_id, cap.as_deref(), &payload).await })
                .map_err(|e| runtime_err_v2(&e))
        })
    }

    #[pyo3(signature = (data, required_cap=None))]
    fn broadcast(
        &self,
        py: Python<'_>,
        data: &[u8],
        required_cap: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_open()?;
        let payload = Zeroizing::new(data.to_vec());
        let cap = required_cap
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            let report = rt
                .block_on(async move { pool.broadcast(cap.as_deref(), &payload).await })
                .map_err(|e| runtime_err_v2(&e))?;
            report_json(&report)
        })
    }

    fn push_quorum_grant(&self, py: Python<'_>, peer_id: &str, grant_json: &str) -> PyResult<()> {
        self.ensure_open()?;
        if grant_json.len() > MAX_QUORUM_GRANT_LEN {
            return Err(core_err_v2(&CoreError::GroupBundleTooLarge {
                len: grant_json.len(),
                max: MAX_QUORUM_GRANT_LEN,
            }));
        }
        let grant =
            QuorumGrant::from_wire_bytes(grant_json.as_bytes()).map_err(|e| core_err_v2(&e))?;
        let peer_id = peer_id.to_owned();
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            rt.block_on(async move { pool.push_quorum_grant(&peer_id, &grant).await })
                .map_err(|e| runtime_err_v2(&e))
        })
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn poll_event(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<Option<String>> {
        self.ensure_open()?;
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        let wait = Duration::from_millis(timeout_ms);
        py.detach(move || {
            Ok(rt
                .block_on(async move { pool.poll_event(wait).await })
                .map(group_v2_event_json))
        })
    }

    fn authorize_peer(&self, py: Python<'_>, peer_id: &str, cap: &str) -> PyResult<bool> {
        self.ensure_open()?;
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        let peer_id = peer_id.to_owned();
        let cap = cap.to_owned();
        py.detach(move || {
            let _guard = rt.enter();
            pool.authorize_peer(&peer_id, &cap)
                .map(|()| true)
                .map_err(|e| runtime_err_v2(&e))
        })
    }

    fn close(&self, py: Python<'_>) {
        let pool = Arc::clone(&self.pool);
        let rt = Arc::clone(&self.rt);
        py.detach(move || {
            let _guard = rt.enter();
            pool.close();
        });
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<Py<PyAny>>,
        _exc_value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) {
        self.close(py);
    }
}
