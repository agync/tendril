//! Observer-only multi-root quorum groups v2 bindings over `tendril_core::group_v2`.
//!
//! Browser WASM endpoints are strictly `observer`-only. Root/mesh/spoke/operator grants, inline
//! non-observer operations, manifest signing, and `0x0B` rendezvous installs on v2 groups fail
//! closed with [`CoreError::GroupModeDenied`]. No raw secret bytes leave this module.

use serde_json::{Value, json};
use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::group_v2::{
    EdgeGrantSender, EpochBatch, EpochBatchOutcome, EvictedSquatV2, GrantIngestOutcome,
    GrantReplacementAction, GroupBundleArtifact, GroupBundleKind, GroupEdgeBootstrapFrame,
    GroupManifestV2, GroupMemberMode, GroupV2IngestOutcome, GroupV2IngestStatus, QuorumGrant,
    QuorumRevocationList, VerifiedQuorumCrl, reverify_quorum_grant_live,
};
use tendril_core::roster::Roster;
use wasm_bindgen::prelude::*;

use crate::group::WasmGroupBook;
use crate::{WasmError, WasmRoster, f64_to_u64, to_js_err};

const OBSERVER_ONLY_MSG: &str = "browser WASM supports observer mode only";
const OBSERVER_NO_0X0B_MSG: &str = "browser WASM observer cannot install 0x0B group secrets";

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hash32(raw: &str, label: &str) -> Result<[u8; 32], WasmError> {
    b64url_decode_array::<32>(raw)
        .map_err(|_| WasmError::generic(format!("{label} must be 32 bytes base64url")))
}

pub(crate) fn mode_str(mode: GroupMemberMode) -> &'static str {
    match mode {
        GroupMemberMode::Root => "root",
        GroupMemberMode::Mesh => "mesh",
        GroupMemberMode::Spoke => "spoke",
        GroupMemberMode::Observer => "observer",
        GroupMemberMode::Operator => "operator",
    }
}

pub(crate) fn bundle_kind_str(kind: GroupBundleKind) -> &'static str {
    match kind {
        GroupBundleKind::ManifestV2 => "manifest_v2",
        GroupBundleKind::EpochBatch => "epoch_batch",
        GroupBundleKind::QuorumCrl => "quorum_crl",
        GroupBundleKind::QuorumGrant => "quorum_grant",
        GroupBundleKind::GroupSyncSummary => "group_sync_summary",
    }
}

fn status_str(status: GroupV2IngestStatus) -> &'static str {
    match status {
        GroupV2IngestStatus::Created => "created",
        GroupV2IngestStatus::Updated => "updated",
        GroupV2IngestStatus::Unchanged => "unchanged",
    }
}

fn evicted_squat_json(evicted: Option<&EvictedSquatV2>) -> Value {
    match evicted {
        None => Value::Null,
        Some(EvictedSquatV2::V1 { group_id }) => json!({
            "kind": "v1",
            "group_id": group_id,
        }),
        Some(EvictedSquatV2::V2 {
            group_id,
            genesis_hash,
        }) => json!({
            "kind": "v2",
            "group_id": group_id,
            "genesis_hash": b64url_encode(genesis_hash),
        }),
    }
}

fn manifest_outcome_json(outcome: &GroupV2IngestOutcome) -> Value {
    json!({
        "group_id": outcome.group_id,
        "genesis_hash": b64url_encode(&outcome.genesis_hash),
        "root_epoch": outcome.root_epoch,
        "seq": outcome.seq,
        "rv_seq": outcome.rv_seq,
        "status": status_str(outcome.status),
        "newly_revoked": outcome.newly_revoked,
        "newly_joined": outcome.newly_joined,
        "removed": outcome.removed,
        "dropped_rendezvous_secrets": outcome.dropped_rendezvous_secrets,
        "dropped_edge_secrets": outcome.dropped_edge_secrets,
        "cleared_local_grant": outcome.cleared_local_grant,
        "promoted_to_hub": outcome.promoted_to_hub,
        "self_static_pub_collision": outcome.self_static_pub_collision,
        "evicted_squat": evicted_squat_json(outcome.evicted_squat.as_ref()),
        "grant_updated": outcome.grant_updated,
    })
}

fn batch_outcome_json(outcome: &EpochBatchOutcome) -> Value {
    match outcome {
        EpochBatchOutcome::CatchupPending {
            group_id,
            genesis_hash,
            staged_root_epoch,
            staged_seq,
            deadline_unix,
        } => json!({
            "status": "catchup_pending",
            "group_id": group_id,
            "genesis_hash": b64url_encode(genesis_hash),
            "staged_root_epoch": staged_root_epoch,
            "staged_seq": staged_seq,
            "deadline_unix": deadline_unix,
        }),
        EpochBatchOutcome::Committed(committed) => manifest_outcome_json(committed),
    }
}

fn crl_outcome_json(verified: &VerifiedQuorumCrl) -> Value {
    let crl = verified.crl();
    json!({
        "group_id": crl.group_id,
        "root_epoch": crl.root_epoch,
        "seq": crl.seq,
        "idempotent_replay": verified.is_idempotent_replay(),
        "revoked_devices": crl.revoked_devices,
        "revoked_nonces": crl.revoked_nonces,
    })
}

fn grant_outcome_json(outcome: &GrantIngestOutcome) -> Value {
    json!({
        "group_id": outcome.group_id,
        "action": match outcome.action {
            GrantReplacementAction::Replace => "replace",
            GrantReplacementAction::IdempotentSync => "idempotent_sync",
        },
        "cleared_previous_mode": outcome.cleared_previous_mode.map(mode_str),
        "mode": mode_str(outcome.mode),
        "pruned_pairwise": outcome.pruned_pairwise,
    })
}

fn crl_revokes_device(crl: Option<&QuorumRevocationList>, device_id: &str) -> bool {
    crl.is_some_and(|c| c.revoked_devices.iter().any(|d| d == device_id))
}

fn check_observer_grant_mode(grant: &QuorumGrant) -> Result<(), CoreError> {
    if grant.mode != GroupMemberMode::Observer {
        return Err(CoreError::GroupModeDenied(OBSERVER_ONLY_MSG.to_owned()));
    }
    Ok(())
}

fn parse_sender_kind<'a>(
    sender_device_id: &'a str,
    sender_kind: u8,
    roster: &'a Roster,
) -> Result<EdgeGrantSender<'a>, WasmError> {
    match sender_kind {
        0 => Ok(EdgeGrantSender::GroupBound {
            sender_device_id,
            sender_is_routed_mesh: false,
        }),
        1 => Ok(EdgeGrantSender::GroupBound {
            sender_device_id,
            sender_is_routed_mesh: true,
        }),
        2 => Ok(EdgeGrantSender::UnboundPaired {
            sender_device_id,
            roster,
        }),
        _ => Err(WasmError::generic(
            "sender_kind must be 0 (group-bound direct), 1 (group-bound routed mesh), or 2 (unbound paired)",
        )),
    }
}

pub(crate) fn observer_no_0x0b_error() -> String {
    CoreError::GroupModeDenied(OBSERVER_NO_0X0B_MSG.to_owned()).to_string()
}

impl WasmGroupBook {
    pub(crate) fn register_pinned_genesis_v2_inner(
        &mut self,
        genesis_hash_b64: &str,
        checkpoint_epoch: Option<u64>,
        checkpoint_hash_b64: Option<&str>,
    ) -> Result<Value, WasmError> {
        let genesis_hash = decode_hash32(genesis_hash_b64, "genesis_hash_b64")?;
        if checkpoint_epoch.is_some() != checkpoint_hash_b64.is_some() {
            return Err(WasmError::generic(
                "checkpoint_epoch and checkpoint_hash_b64 must both be provided or both omitted",
            ));
        }
        let checkpoint = match (checkpoint_epoch, checkpoint_hash_b64) {
            (Some(epoch), Some(hash_b64)) => {
                if epoch <= 1 {
                    return Err(WasmError::generic("checkpoint_epoch must be in 2..=2^53-1"));
                }
                let hash = decode_hash32(hash_b64, "checkpoint_hash_b64")?;
                Some((epoch, hash))
            }
            _ => None,
        };
        let evicted = self
            .inner
            .register_pinned_genesis_hash(genesis_hash, checkpoint)
            .map_err(WasmError::from)?;
        Ok(evicted_squat_json(evicted.as_ref()))
    }

    pub(crate) fn ingest_manifest_v2_inner(
        &mut self,
        roster: &Roster,
        manifest: &GroupManifestV2,
        bound_group_id: Option<&str>,
        paired_sender_id: Option<&str>,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        let paired_sender = paired_sender_id.map(|id| (id, roster));
        let outcome = self
            .inner
            .ingest_group_manifest_v2(
                manifest,
                &self.local_device_id,
                &self.local_static_pub,
                now_unix,
                bound_group_id,
                paired_sender,
            )
            .map_err(WasmError::from)?;
        Ok(manifest_outcome_json(&outcome))
    }

    pub(crate) fn ingest_epoch_batch_v2_inner(
        &mut self,
        roster: &Roster,
        peer_session_id: u64,
        batch: &EpochBatch,
        bound_group_id: Option<&str>,
        paired_sender_id: Option<&str>,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        if let Some(grant) = &batch.quorum_grant {
            check_observer_grant_mode(grant).map_err(WasmError::from)?;
        }
        let paired_sender = paired_sender_id.map(|id| (id, roster));
        let bound_sender = if bound_group_id.is_some() {
            paired_sender_id.map(|id| (id, false))
        } else {
            None
        };
        let outcome = self
            .inner
            .ingest_epoch_batch(
                peer_session_id,
                batch,
                &self.local_device_id,
                &self.local_static_pub,
                now_unix,
                bound_group_id,
                paired_sender,
                bound_sender,
            )
            .map_err(WasmError::from)?;
        Ok(batch_outcome_json(&outcome))
    }

    pub(crate) fn ingest_crl_v2_inner(
        &mut self,
        crl: &QuorumRevocationList,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        let verified = self
            .inner
            .ingest_quorum_crl(crl, &self.local_device_id, now_unix)
            .map_err(WasmError::from)?;
        Ok(crl_outcome_json(&verified))
    }

    pub(crate) fn ingest_local_grant_v2_inner(
        &mut self,
        roster: &Roster,
        grant: &QuorumGrant,
        sender_device_id: &str,
        sender_kind: u8,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        check_observer_grant_mode(grant).map_err(WasmError::from)?;
        let sender = parse_sender_kind(sender_device_id, sender_kind, roster)?;
        let outcome = self
            .inner
            .ingest_local_quorum_grant(
                grant,
                &self.local_device_id,
                &self.local_static_pub,
                sender,
                now_unix,
            )
            .map_err(WasmError::from)?;
        Ok(grant_outcome_json(&outcome))
    }

    pub(crate) fn group_v2_info_inner(
        &self,
        group_id: &str,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        let manifest = self
            .inner
            .manifest_v2(group_id)
            .ok_or_else(|| WasmError::from(CoreError::GroupNotFound(group_id.to_owned())))?;
        let active_crl = self.inner.active_crl_v2(group_id);
        let roots: Vec<Value> = manifest
            .roots
            .iter()
            .map(|r| {
                json!({
                    "device_id": r.device_id,
                    "votes": r.votes,
                })
            })
            .collect();
        let members: Vec<Value> = manifest
            .members
            .iter()
            .filter(|m| {
                !manifest.revoked_members.iter().any(|id| id == &m.device_id)
                    && !crl_revokes_device(active_crl, &m.device_id)
            })
            .map(|m| {
                json!({
                    "device_id": m.device_id,
                    "name": m.name,
                    "mode": mode_str(m.mode),
                    "static_pub": m.static_pub,
                    "signing_pub_hash": m.signing_pub_hash,
                    "relay_pub": m.relay_pub,
                    "endpoints": m.endpoints,
                    "caps": m.caps,
                })
            })
            .collect();
        let local_revoked = manifest
            .revoked_members
            .iter()
            .any(|id| id == &self.local_device_id)
            || crl_revokes_device(active_crl, &self.local_device_id);
        let unexpired = self
            .inner
            .manifest_v2_expires_at_unix(group_id)
            .is_some_and(|exp| now_unix < exp);
        let local_mode = if local_revoked || !unexpired {
            None
        } else if let Some(m_self) = manifest
            .members
            .iter()
            .find(|m| m.device_id == self.local_device_id)
        {
            b64url_decode_array::<32>(&m_self.static_pub)
                .ok()
                .filter(|stored| ct_eq_32(stored, &self.local_static_pub))
                .map(|_| mode_str(m_self.mode))
        } else {
            self.inner
                .verified_local_grant_v2(group_id)
                .filter(|vg| {
                    vg.grant().subject == self.local_device_id
                        && ct_eq_32(vg.subject_static_pub(), &self.local_static_pub)
                        && reverify_quorum_grant_live(vg, manifest, active_crl, now_unix).is_ok()
                })
                .map(|vg| mode_str(vg.grant().mode))
        };
        let crl_json = active_crl.map(|c| {
            json!({
                "root_epoch": c.root_epoch,
                "seq": c.seq,
            })
        });
        Ok(json!({
            "group_id": manifest.group_id,
            "genesis_hash": manifest.genesis_hash,
            "name": manifest.name,
            "root_epoch": manifest.root_epoch,
            "seq": manifest.seq,
            "rv_seq": manifest.rv_seq,
            "min_wire_version": manifest.min_wire_version,
            "threshold": manifest.threshold,
            "expires_at": manifest.expires_at,
            "roots": roots,
            "members": members,
            "revoked_members": manifest.revoked_members,
            "active_crl": crl_json,
            "local_mode": local_mode,
        }))
    }

    pub(crate) fn check_local_observer_v2_inner(
        &self,
        group_id: &str,
        now_unix: u64,
    ) -> Result<(), WasmError> {
        let manifest = self
            .inner
            .manifest_v2(group_id)
            .ok_or_else(|| WasmError::from(CoreError::GroupNotFound(group_id.to_owned())))?;
        let expires = self
            .inner
            .manifest_v2_expires_at_unix(group_id)
            .ok_or_else(|| {
                WasmError::from(CoreError::InvalidGroupManifest(
                    "malformed manifest expires_at".to_owned(),
                ))
            })?;
        if now_unix >= expires {
            return Err(WasmError::from(CoreError::GroupUnauthorized(
                "stored manifest has expired".to_owned(),
            )));
        }
        let active_crl = self.inner.active_crl_v2(group_id);
        if manifest
            .revoked_members
            .iter()
            .any(|id| id == &self.local_device_id)
            || crl_revokes_device(active_crl, &self.local_device_id)
        {
            return Err(WasmError::from(CoreError::GroupMemberRevoked(
                self.local_device_id.clone(),
            )));
        }
        if let Some(m_self) = manifest
            .members
            .iter()
            .find(|m| m.device_id == self.local_device_id)
        {
            let stored_static = b64url_decode_array::<32>(&m_self.static_pub).map_err(|_| {
                WasmError::from(CoreError::InvalidGroupManifest(
                    "member static_pub must be 32 bytes b64url".to_owned(),
                ))
            })?;
            if !ct_eq_32(&stored_static, &self.local_static_pub) {
                return Err(WasmError::from(CoreError::GroupUnauthorized(
                    "local device static_pub collision".to_owned(),
                )));
            }
            if m_self.mode != GroupMemberMode::Observer {
                return Err(WasmError::from(CoreError::GroupModeDenied(
                    OBSERVER_ONLY_MSG.to_owned(),
                )));
            }
            return Ok(());
        }
        let vg = self
            .inner
            .verified_local_grant_v2(group_id)
            .ok_or_else(|| {
                WasmError::from(CoreError::GroupUnauthorized(
                    "local device is not authorized as an observer".to_owned(),
                ))
            })?;
        reverify_quorum_grant_live(vg, manifest, active_crl, now_unix).map_err(WasmError::from)?;
        if vg.grant().subject != self.local_device_id
            || !ct_eq_32(vg.subject_static_pub(), &self.local_static_pub)
        {
            return Err(WasmError::from(CoreError::GroupUnauthorized(
                "stored local grant does not match local identity".to_owned(),
            )));
        }
        if vg.grant().mode != GroupMemberMode::Observer {
            return Err(WasmError::from(CoreError::GroupModeDenied(
                OBSERVER_ONLY_MSG.to_owned(),
            )));
        }
        Ok(())
    }

    pub(crate) fn verified_member_pins_v2_inner(
        &self,
        group_id: &str,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        self.check_local_observer_v2_inner(group_id, now_unix)?;
        let pins = self
            .inner
            .verified_member_pins_v2(group_id, now_unix)
            .map_err(WasmError::from)?;
        let out: Vec<Value> = pins
            .into_iter()
            .map(|p| {
                json!({
                    "device_id": p.device_id,
                    "mode": mode_str(p.mode),
                    "static_pub": b64url_encode(&p.static_pub),
                    "signing_pub_hash": b64url_encode(&p.signing_pub_hash),
                    "caps": p.caps,
                })
            })
            .collect();
        Ok(Value::Array(out))
    }

    pub(crate) fn authorize_peer_v2_inner(
        &self,
        group_id: &str,
        peer_device_id: &str,
        cap: &str,
        now_unix: u64,
    ) -> Result<(), WasmError> {
        self.check_local_observer_v2_inner(group_id, now_unix)?;
        self.inner
            .authorize_group_v2(
                group_id,
                &self.local_device_id,
                &self.local_static_pub,
                peer_device_id,
                None,
                cap,
                now_unix,
            )
            .map_err(WasmError::from)
    }

    pub(crate) fn authorize_inbound_v2_inner(
        &self,
        group_id: &str,
        sender_device_id: &str,
        cap: &str,
        now_unix: u64,
    ) -> Result<(), WasmError> {
        self.check_local_observer_v2_inner(group_id, now_unix)?;
        self.inner
            .authorize_group_v2(
                group_id,
                &self.local_device_id,
                &self.local_static_pub,
                sender_device_id,
                None,
                cap,
                now_unix,
            )
            .map_err(WasmError::from)
    }

    /// Applies buffered `0x0E` bundles and `0x0F` edge bootstrap frames from an authenticated
    /// session peer, returning redacted metadata only and enforcing the observer-only gate.
    pub(crate) fn apply_v2_frames_inner(
        &mut self,
        roster: &Roster,
        sender_device_id: Option<&str>,
        peer_session_id: u64,
        bundles: &[(u64, GroupBundleArtifact)],
        edge_frames: &[(u64, GroupEdgeBootstrapFrame)],
        now_unix: u64,
    ) -> Value {
        let mut applied = Vec::new();
        let mut rejected = Vec::new();
        let mut bundle_outcomes = Vec::with_capacity(bundles.len());
        let mut edge_outcomes = Vec::with_capacity(edge_frames.len());

        for (frame_seq, bundle) in bundles {
            let kind = bundle_kind_str(bundle.kind());
            let group_id = bundle.group_id();
            let outcome = match sender_device_id {
                None => Err(WasmError::generic("session has no authenticated peer")),
                Some(sender) => {
                    self.apply_one_v2_bundle(roster, sender, peer_session_id, bundle, now_unix)
                }
            };
            match outcome {
                Ok(summary) => {
                    bundle_outcomes.push(json!({
                        "frame_seq": frame_seq,
                        "status": "applied",
                        "kind": kind,
                        "group_id": group_id,
                        "outcome": summary,
                    }));
                    applied.push(json!({
                        "kind": kind,
                        "group_id": group_id,
                        "outcome": summary,
                    }));
                }
                Err(err) => {
                    bundle_outcomes.push(json!({
                        "frame_seq": frame_seq,
                        "status": "rejected",
                        "kind": kind,
                        "group_id": group_id,
                        "code": err.code,
                        "error": err.message,
                    }));
                    rejected.push(json!({
                        "kind": kind,
                        "group_id": group_id,
                        "code": err.code,
                        "error": err.message,
                    }));
                }
            }
        }

        for (frame_seq, frame) in edge_frames {
            let outcome = match sender_device_id {
                None => Err(WasmError::generic("session has no authenticated peer")),
                Some(sender) => self.apply_one_edge_bootstrap(roster, sender, frame, now_unix),
            };
            match outcome {
                Ok(()) => {
                    edge_outcomes.push(json!({
                        "frame_seq": frame_seq,
                        "status": "applied",
                        "kind": "edge_bootstrap",
                        "group_id": frame.group_id(),
                        "rv_seq": frame.rv_seq(),
                    }));
                    applied.push(json!({
                        "kind": "edge_bootstrap",
                        "group_id": frame.group_id(),
                        "rv_seq": frame.rv_seq(),
                    }));
                }
                Err(err) => {
                    edge_outcomes.push(json!({
                        "frame_seq": frame_seq,
                        "status": "rejected",
                        "kind": "edge_bootstrap",
                        "group_id": frame.group_id(),
                        "rv_seq": frame.rv_seq(),
                        "code": err.code,
                        "error": err.message,
                    }));
                    rejected.push(json!({
                        "kind": "edge_bootstrap",
                        "group_id": frame.group_id(),
                        "rv_seq": frame.rv_seq(),
                        "code": err.code,
                        "error": err.message,
                    }));
                }
            }
        }

        json!({
            "applied": applied,
            "rejected": rejected,
            "bundle_outcomes": bundle_outcomes,
            "edge_outcomes": edge_outcomes,
        })
    }

    fn apply_one_v2_bundle(
        &mut self,
        roster: &Roster,
        sender: &str,
        peer_session_id: u64,
        bundle: &GroupBundleArtifact,
        now_unix: u64,
    ) -> Result<Value, WasmError> {
        super::sender_ok(roster, sender).map_err(WasmError::from)?;
        match bundle {
            GroupBundleArtifact::ManifestV2(manifest) => {
                self.ingest_manifest_v2_inner(roster, manifest, None, Some(sender), now_unix)
            }
            GroupBundleArtifact::EpochBatch(batch) => self.ingest_epoch_batch_v2_inner(
                roster,
                peer_session_id,
                batch,
                None,
                Some(sender),
                now_unix,
            ),
            GroupBundleArtifact::QuorumCrl(crl) => self.ingest_crl_v2_inner(crl, now_unix),
            GroupBundleArtifact::QuorumGrant(grant) => {
                self.ingest_local_grant_v2_inner(roster, grant, sender, 2, now_unix)
            }
            GroupBundleArtifact::GroupSyncSummary(_) => {
                Err(WasmError::from(CoreError::GroupUnauthorized(
                    "group sync summary is rejected on unbound session".to_owned(),
                )))
            }
        }
    }

    fn apply_one_edge_bootstrap(
        &mut self,
        roster: &Roster,
        sender: &str,
        frame: &GroupEdgeBootstrapFrame,
        now_unix: u64,
    ) -> Result<(), WasmError> {
        super::sender_ok(roster, sender).map_err(WasmError::from)?;
        self.check_local_observer_v2_inner(frame.group_id(), now_unix)?;
        self.inner
            .install_edge_secrets_v2(
                frame.group_id(),
                sender,
                &self.local_device_id,
                &self.local_static_pub,
                frame.secrets(),
                now_unix,
            )
            .map_err(WasmError::from)
    }
}

#[wasm_bindgen]
impl WasmGroupBook {
    /// Lists stored v2 group ids as a JSON array.
    #[wasm_bindgen]
    #[must_use]
    pub fn group_v2_ids_json(&self) -> String {
        json!(self.inner.group_v2_ids()).to_string()
    }

    /// Registers an out-of-band pinned genesis hash reservation, returning `null` or evicted squat
    /// metadata as JSON.
    #[wasm_bindgen]
    pub fn register_pinned_genesis_v2(
        &mut self,
        genesis_hash_b64: &str,
        checkpoint_epoch: Option<f64>,
        checkpoint_hash_b64: Option<String>,
    ) -> Result<String, JsValue> {
        let cp_epoch = match checkpoint_epoch {
            Some(v) => Some(f64_to_u64(v, "checkpoint_epoch").map_err(to_js_err)?),
            None => None,
        };
        self.register_pinned_genesis_v2_inner(
            genesis_hash_b64,
            cp_epoch,
            checkpoint_hash_b64.as_deref(),
        )
        .map(|v| v.to_string())
        .map_err(to_js_err)
    }

    /// Verifies and ingests a `GroupManifestV2` wire JSON payload.
    #[wasm_bindgen]
    pub fn ingest_manifest_v2(
        &mut self,
        roster: &WasmRoster,
        manifest_json: &str,
        bound_group_id: Option<String>,
        paired_sender_id: Option<String>,
        now_unix: f64,
    ) -> Result<String, JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        let manifest =
            GroupManifestV2::from_wire_bytes(manifest_json.as_bytes()).map_err(to_js_err)?;
        self.ingest_manifest_v2_inner(
            &roster.inner,
            &manifest,
            bound_group_id.as_deref(),
            paired_sender_id.as_deref(),
            now,
        )
        .map(|v| v.to_string())
        .map_err(to_js_err)
    }

    /// Verifies and ingests an `EpochBatch` wire JSON payload, supporting multi-page catch-up
    /// staging per `peer_session_id`.
    #[wasm_bindgen]
    pub fn ingest_epoch_batch_v2(
        &mut self,
        roster: &WasmRoster,
        peer_session_id: f64,
        batch_json: &str,
        bound_group_id: Option<String>,
        paired_sender_id: Option<String>,
        now_unix: f64,
    ) -> Result<String, JsValue> {
        let sid = f64_to_u64(peer_session_id, "peer_session_id").map_err(to_js_err)?;
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        let batch = EpochBatch::from_wire_bytes(batch_json.as_bytes()).map_err(to_js_err)?;
        self.ingest_epoch_batch_v2_inner(
            &roster.inner,
            sid,
            &batch,
            bound_group_id.as_deref(),
            paired_sender_id.as_deref(),
            now,
        )
        .map(|v| v.to_string())
        .map_err(to_js_err)
    }

    /// Drops staged multi-page epoch catch-ups for `peer_session_id`.
    #[wasm_bindgen]
    pub fn drop_pending_epoch_catchups_v2(&mut self, peer_session_id: f64) -> Result<u32, JsValue> {
        let sid = f64_to_u64(peer_session_id, "peer_session_id").map_err(to_js_err)?;
        let dropped = self.inner.drop_pending_epoch_catchups_for_session(sid);
        Ok(u32::try_from(dropped).unwrap_or(u32::MAX))
    }

    /// Verifies and ingests a `QuorumRevocationList` wire JSON payload.
    #[wasm_bindgen]
    pub fn ingest_crl_v2(&mut self, crl_json: &str, now_unix: f64) -> Result<String, JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        let crl = QuorumRevocationList::from_wire_bytes(crl_json.as_bytes()).map_err(to_js_err)?;
        self.ingest_crl_v2_inner(&crl, now)
            .map(|v| v.to_string())
            .map_err(to_js_err)
    }

    /// Verifies and ingests an observer-only `QuorumGrant` wire JSON payload.
    ///
    /// `sender_kind`: `0` = group-bound direct, `1` = group-bound routed mesh, `2` = unbound
    /// paired. Non-observer grants fail closed before any state mutation.
    #[wasm_bindgen]
    pub fn ingest_local_grant_v2(
        &mut self,
        roster: &WasmRoster,
        grant_json: &str,
        sender_device_id: &str,
        sender_kind: u8,
        now_unix: f64,
    ) -> Result<String, JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        let grant = QuorumGrant::from_wire_bytes(grant_json.as_bytes()).map_err(to_js_err)?;
        self.ingest_local_grant_v2_inner(&roster.inner, &grant, sender_device_id, sender_kind, now)
            .map(|v| v.to_string())
            .map_err(to_js_err)
    }

    /// Returns public metadata for stored v2 group `group_id` as JSON with zero secret bytes.
    #[wasm_bindgen]
    pub fn group_v2_info_json(&self, group_id: &str, now_unix: f64) -> Result<String, JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        self.group_v2_info_inner(group_id, now)
            .map(|v| v.to_string())
            .map_err(to_js_err)
    }

    /// Fails unless `group_id` is stored, unexpired, unrevoked, and the local device holds
    /// strictly `observer` mode matching `local_static_pub`.
    #[wasm_bindgen]
    pub fn check_local_observer_v2(&self, group_id: &str, now_unix: f64) -> Result<(), JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        self.check_local_observer_v2_inner(group_id, now)
            .map_err(to_js_err)
    }

    /// Returns active verified member pins for `group_id` after enforcing observer status.
    #[wasm_bindgen]
    pub fn verified_member_pins_v2_json(
        &self,
        group_id: &str,
        now_unix: f64,
    ) -> Result<String, JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        self.verified_member_pins_v2_inner(group_id, now)
            .map(|v| v.to_string())
            .map_err(to_js_err)
    }

    /// Authorizes `peer_device_id` for `cap` after enforcing local observer status.
    #[wasm_bindgen]
    pub fn authorize_peer_v2(
        &self,
        group_id: &str,
        peer_device_id: &str,
        cap: &str,
        now_unix: f64,
    ) -> Result<(), JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        self.authorize_peer_v2_inner(group_id, peer_device_id, cap, now)
            .map_err(to_js_err)
    }

    /// Authorizes inbound `cap` data from `sender_device_id` after enforcing local observer status.
    #[wasm_bindgen]
    pub fn authorize_inbound_v2(
        &self,
        group_id: &str,
        sender_device_id: &str,
        cap: &str,
        now_unix: f64,
    ) -> Result<(), JsValue> {
        let now = f64_to_u64(now_unix, "now_unix").map_err(to_js_err)?;
        self.authorize_inbound_v2_inner(group_id, sender_device_id, cap, now)
            .map_err(to_js_err)
    }

    /// Forgets v2 group `group_id` and its local state.
    #[wasm_bindgen]
    pub fn forget_group_v2(&mut self, group_id: &str) -> bool {
        self.inner.forget_group_v2(group_id)
    }
}
