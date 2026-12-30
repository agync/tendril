//! `tendril group v2` subcommands for multi-root quorum groups (`spec/groups-v2.md`).
//!
//! All signing, quorum verification, R12 equivocation guards, and R11 secret rules live in
//! `tendril-core` and `tendril-runtime`; this module parses arguments, invokes those APIs, and
//! emits redacted single-line JSON.

use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde::Serialize;
use tendril_core::crypto::{b64url_decode_array, b64url_encode, device_id, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::group::{GroupBook, V2GroupSecrets, resolve_group_peer, roster_revokes_member};
use tendril_core::group_v2::{
    EpochBatch, EpochBatchOutcome, EvictedSquatV2, GROUP_V2_VERSION, GenesisAnchor,
    GrantReplacementAction, GroupBundleKind, GroupEdgeBootstrapFrame, GroupManifestV2,
    GroupManifestV2Unsigned, GroupMemberMode, GroupV2IngestOutcome, GroupV2IngestStatus,
    MAX_EPOCH_BATCH_LEN, MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_MANIFEST_LEN, MAX_GROUP_V2_REVOKED,
    MAX_GROUP_V2_SEQ, MAX_QUORUM_CRL_LEN, MAX_QUORUM_GRANT_LEN, QuorumGrant, QuorumGrantUnsigned,
    QuorumGrantVerifierRole, QuorumRevocationList, QuorumRevocationListUnsigned, QuorumSignature,
    RecoveryAnchor, V2EdgeSecrets, assemble_quorum_crl, assemble_quorum_grant,
    assemble_quorum_manifest, assemble_recovery_manifest, derive_edge_bootstrap,
    derive_genesis_hash, derive_recovery_commitment, epoch_hash_from_signed_bytes,
    group_id_from_genesis_hash, manifest_v2_signed_bytes, quorum_crl_signed_bytes,
    quorum_grant_signed_bytes, recovery_signed_bytes_from_manifest, sign_quorum_crl,
    sign_quorum_grant, sign_recovery_share, validate_genesis_anchor, validate_recovery_anchor,
    verify_quorum_grant,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::is_v2_p2p_hint;
use tendril_core::relay_auth::origin_allowed;
use tendril_core::roster::{Roster, RosterEntry};
use tendril_core::v2::PaddingPolicy;
use tendril_runtime::{
    BroadcastReport, BrokerDialer, DirectDialer, GroupPoolV2, GroupV2GrantSender, GroupV2Removal,
    GroupV2Renewal, LocalDialer, OverlayDialer, P2pDialer, P2pV2Dialer, PathStream,
    RelayClientAuth, RelayDialer, RelayV2Dialer, RuntimeError, SessionDriver, SessionEvent,
    StateStore, V1GroupV2Init, V2GroupV2Init, V2SessionDriver, WtDialer, group_v2_forget,
    group_v2_ingest_crl, group_v2_ingest_epoch_batch, group_v2_ingest_local_grant,
    group_v2_ingest_manifest, group_v2_init_single, group_v2_prepare_and_sign_manifest,
    group_v2_register_pinned_genesis, group_v2_remove_member, group_v2_renew,
    group_v2_validate_proposal, normalize_endpoint_hint,
};
use zeroize::Zeroizing;

use crate::group::{GroupDialArgs, build_pool_config};
use crate::{
    RelayOriginArgs, build_p2p_dialer_options, print_json_line, resolve_relay_auth,
    validate_explicit_p2p_args, validate_relay_auth_origins, write_private_file_bytes,
};

/// The commands that show or store a quorum group say how few places for removed devices are left
/// from here on.
const PLACES_WARNING: usize = 64;

const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 10;
const DEFAULT_SINGLE_TTL_SECS: u64 = 86_400 * 30;
const MAX_SHARE_FILE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Args)]
pub struct GroupV2PoolArgs {
    #[arg(long, default_value_t = DEFAULT_SYNC_TIMEOUT_SECS)]
    timeout: u64,
    #[arg(long)]
    mesh_routes_edges: bool,
    #[command(flatten)]
    dial: GroupDialArgs,
}

#[derive(Debug, Subcommand)]
pub enum GroupV2Command {
    /// Initialize a 1-of-1 v2 quorum group rooted at the local identity.
    InitSingle {
        #[arg(long)]
        name: String,
        #[arg(long)]
        wire_v2: bool,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_SINGLE_TTL_SECS)]
        ttl_secs: u64,
        #[arg(long)]
        out_manifest: Option<PathBuf>,
    },
    /// Give a group a new expiry, keeping the same members and roots. A root that holds a quorum
    /// signs and stores it; otherwise this prints the proposal for `prepare-sign` and
    /// `assemble-manifest`.
    Renew {
        group_id: String,
        /// Lifetime from now in seconds, at most 90 days.
        #[arg(long, default_value_t = DEFAULT_SINGLE_TTL_SECS)]
        ttl_secs: u64,
        /// Also write the signed manifest, or the proposal, to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Renew even though this root signed a change that is not stored yet.
        #[arg(long)]
        supersede_signed: bool,
    },
    /// Remove and permanently revoke a non-root member of a v2 quorum group.
    ///
    /// A root that holds a quorum signs, rotates rendezvous secrets (when `min_wire_version` is
    /// 2), and stores the new manifest in one step. On a multi-root `min_wire_version == 1`
    /// group, this prints an unsigned proposal for `prepare-sign` and `assemble-manifest`.
    /// Multi-root `min_wire_version == 2` groups fail closed because `rv_seq` rotation and
    /// `0x0B` secret distribution must be coordinated across roots.
    Remove {
        group_id: String,
        #[arg(long)]
        peer: String,
        /// Lifetime from now in seconds, at most 90 days.
        #[arg(long, default_value_t = DEFAULT_SINGLE_TTL_SECS)]
        ttl_secs: u64,
        /// Also write the signed manifest, or the proposal, to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Remove even though this root signed a change that is not stored yet.
        #[arg(long)]
        supersede_signed: bool,
    },
    /// Validate a `GenesisAnchor` JSON file and derive its `genesis_hash` and `group_id`.
    DeriveGenesis {
        #[arg(long)]
        anchor_file: PathBuf,
    },
    /// Validate a `RecoveryAnchor` JSON file and derive its `recovery_commitment`.
    DeriveRecovery {
        #[arg(long)]
        anchor_file: PathBuf,
    },
    /// Pin an out-of-band `genesis_hash` (and optional checkpoint) before onboarding.
    PinGenesis {
        #[arg(long, allow_hyphen_values = true)]
        genesis_hash: String,
        #[arg(long)]
        checkpoint_epoch: Option<u64>,
        #[arg(long, allow_hyphen_values = true)]
        checkpoint_hash: Option<String>,
    },
    /// Validate a manifest proposal against R12 epoch-overlap rules without signing.
    ValidateProposal {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long = "pre-signed-share-file")]
        pre_signed_share_files: Vec<PathBuf>,
    },
    /// Persist R12 signing guards under `.groups.lock` + `fsync` and sign a manifest share.
    PrepareSign {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long = "pre-signed-share-file")]
        pre_signed_share_files: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the epoch-change proposal this root signed that no quorum has committed yet.
    PendingProposal {
        group_id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign a break-glass recovery share for a manifest proposal with the local signing key.
    SignRecovery {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Assemble a signed `GroupManifestV2` from a proposal and collected signature shares.
    AssembleManifest {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long = "share-file")]
        share_files: Vec<PathBuf>,
        #[arg(long = "recovery-share-file")]
        recovery_share_files: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Strictly parse and ingest a signed `GroupManifestV2`.
    IngestManifest {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        paired_sender: Option<String>,
        #[arg(long)]
        bound_group: Option<String>,
    },
    /// Export an `EpochBatch` starting after `--from-epoch` up to the stored tip.
    ExportEpochBatch {
        group_id: String,
        #[arg(long, default_value_t = 0)]
        from_epoch: u64,
        #[arg(long)]
        grant_file: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Strictly parse and ingest a single-page `EpochBatch`.
    IngestEpochBatch {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        paired_sender: Option<String>,
        #[arg(long)]
        bound_group: Option<String>,
    },
    /// Sign a `QuorumGrantUnsigned` share with the local signing key.
    SignGrant {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip local `GroupBook` checks (for air-gapped signers).
        #[arg(long)]
        offline: bool,
    },
    /// Assemble a signed `QuorumGrant` from an unsigned grant and signature shares.
    AssembleGrant {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long = "share-file")]
        share_files: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Strictly parse and ingest a local `QuorumGrant`.
    IngestGrant {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        sender: String,
        #[arg(long, conflicts_with = "unbound_paired")]
        bound_mesh: bool,
        #[arg(long, conflicts_with = "bound_mesh")]
        unbound_paired: bool,
    },
    /// Sign a `QuorumRevocationListUnsigned` share with the local signing key.
    SignCrl {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip local `GroupBook` checks (for air-gapped signers).
        #[arg(long)]
        offline: bool,
    },
    /// Assemble a signed `QuorumRevocationList` from an unsigned CRL and signature shares.
    AssembleCrl {
        #[arg(long)]
        proposal_file: PathBuf,
        #[arg(long = "share-file")]
        share_files: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Strictly parse and ingest a signed `QuorumRevocationList`.
    IngestCrl {
        #[arg(long)]
        file: PathBuf,
    },
    /// Revoke a `QuorumGrant` nonce in a 1-of-1 group in one step.
    ///
    /// Multi-root groups fail with instructions to sign, assemble, and ingest a quorum CRL.
    RevokeGrant {
        group_id: String,
        #[arg(allow_hyphen_values = true)]
        nonce: String,
        /// Also write the signed `QuorumRevocationList` to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Push v2 group artifacts (and eligible secrets) to a paired peer over an ordinary session.
    ///
    /// `"delivered":true` means sent, not accepted: the receiving device sends no answer, so a
    /// refused list, manifest, batch or grant looks the same. `group v2 show <group_id>` on that
    /// device shows what it stored.
    PushAdmin {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        manifest_file: Option<PathBuf>,
        #[arg(long)]
        epoch_batch_file: Option<PathBuf>,
        #[arg(long)]
        crl_file: Option<PathBuf>,
        #[arg(long)]
        grant_file: Option<PathBuf>,
        #[arg(long)]
        send_secrets: bool,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_SYNC_TIMEOUT_SECS)]
        timeout: u64,
        #[command(flatten)]
        origins: RelayOriginArgs,
        #[command(flatten)]
        dial: GroupDialArgs,
    },
    /// Sync manifests, CRLs, and eligible secrets across reachable v2 group peers.
    Sync {
        group_id: String,
        #[command(flatten)]
        pool: GroupV2PoolArgs,
    },
    /// Broadcast one message to reachable authorized v2 group peers.
    Broadcast {
        group_id: String,
        #[arg(long, allow_hyphen_values = true)]
        message: String,
        #[arg(long)]
        cap: Option<String>,
        #[command(flatten)]
        pool: GroupV2PoolArgs,
    },
    /// Send one message to a specific authorized v2 group peer.
    Send {
        group_id: String,
        #[arg(long)]
        peer: String,
        #[arg(long, allow_hyphen_values = true)]
        message: String,
        #[arg(long)]
        cap: Option<String>,
        #[command(flatten)]
        pool: GroupV2PoolArgs,
    },
    /// List stored v2 quorum groups without secrets.
    List,
    /// Show one stored v2 quorum group without secrets.
    Show { group_id: String },
    /// Show verified active inline member pins for a v2 quorum group.
    Pins { group_id: String },
    /// Remove a stored v2 group record while retaining durable R12 signing guards.
    Forget { group_id: String },
}

#[derive(Serialize)]
struct SyncV2Out<'a> {
    group_id: &'a str,
    root_epoch: u64,
    seq: u64,
    rv_seq: u64,
    #[serde(flatten)]
    report: &'a BroadcastReport,
}

fn load_identity(store: &StateStore) -> Result<EndpointIdentity, Box<dyn Error>> {
    Ok(store.load_or_generate_identity(None)?)
}

fn now_unix() -> u64 {
    crate::now_unix()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn proposal_hash_hex(signed_bytes: &[u8]) -> String {
    hex_lower(&epoch_hash_from_signed_bytes(signed_bytes))
}

fn print_proposal_digest_stderr(
    proposal_hash: &str,
    group_id: &str,
    root_epoch: u64,
    seq: Option<u64>,
    rv_seq: Option<u64>,
    manifest_proposal_hash: Option<&str>,
) {
    let mut summary = serde_json::json!({
        "proposal_hash": proposal_hash,
        "group_id": group_id,
        "root_epoch": root_epoch,
    });
    if let Some(seq) = seq {
        summary["seq"] = serde_json::json!(seq);
    }
    if let Some(rv_seq) = rv_seq {
        summary["rv_seq"] = serde_json::json!(rv_seq);
    }
    if let Some(mph) = manifest_proposal_hash {
        summary["manifest_proposal_hash"] = serde_json::json!(mph);
    }
    eprintln!("{summary}");
}

fn read_file_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )
        .into());
    }
    Ok(buf)
}

fn read_json_file<T: serde::de::DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> Result<T, Box<dyn Error>> {
    let bytes = read_file_bytes(path, max_bytes)?;
    Ok(serde_json::from_slice(&bytes)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))?)
}

fn read_share_files(paths: &[PathBuf]) -> Result<Vec<QuorumSignature>, Box<dyn Error>> {
    let mut shares = Vec::new();
    for path in paths {
        let value: serde_json::Value = read_json_file(path, MAX_SHARE_FILE_BYTES)?;
        match value {
            serde_json::Value::Array(_) => {
                let mut list: Vec<QuorumSignature> = serde_json::from_value(value)
                    .map_err(|err| format!("invalid share array in {}: {err}", path.display()))?;
                shares.append(&mut list);
            }
            serde_json::Value::Object(_) => {
                let one: QuorumSignature = serde_json::from_value(value)
                    .map_err(|err| format!("invalid share object in {}: {err}", path.display()))?;
                shares.push(one);
            }
            _ => {
                return Err(
                    format!("expected signature object or array in {}", path.display()).into(),
                );
            }
        }
    }
    Ok(shares)
}

fn write_bytes_if_requested(out: Option<&Path>, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    if let Some(path) = out {
        write_private_file_bytes(path, bytes)?;
    }
    Ok(())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hash32(raw: &str, label: &str) -> Result<[u8; 32], Box<dyn Error>> {
    b64url_decode_array::<32>(raw).map_err(|_| format!("{label} must be 32 bytes base64url").into())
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

/// Prints what an ingest stored, with the places left for removed devices in the stored group.
fn print_ingest_outcome(store: &StateStore, outcome: &GroupV2IngestOutcome) {
    let mut out = manifest_outcome_json(outcome);
    // The manifest is stored by now, so a failed read must not report a failed ingest.
    if let Ok(book) = store.load_group_book()
        && let Some(manifest) = book.manifest_v2(&outcome.group_id)
    {
        count_places_left(&mut out, manifest);
    }
    print_json_line(&out);
}

/// Prints a stderr warning once few places for removed devices remain in a quorum group.
fn warn_places_left(group_id: &str, revoked_len: usize) {
    let left = MAX_GROUP_V2_REVOKED.saturating_sub(revoked_len);
    if left <= PLACES_WARNING {
        eprintln!(
            "group {group_id}: {left} of {MAX_GROUP_V2_REVOKED} places for removed devices left. \
             A removed device keeps its place for good, and at 0 no manifest can remove another \
             device. Way out: a new group, which works with the same identity."
        );
    }
}

/// Adds `revoked_places_left` to the output for a quorum group and, once few are left, says so on
/// stderr.
fn count_places_left(out: &mut serde_json::Value, manifest: &GroupManifestV2) {
    let left = MAX_GROUP_V2_REVOKED.saturating_sub(manifest.revoked_members.len());
    out["revoked_places_left"] = left.into();
    warn_places_left(&manifest.group_id, manifest.revoked_members.len());
}

fn local_mode_label(book: &GroupBook, group_id: &str, local_device_id: &str) -> &'static str {
    let Some(manifest) = book.manifest_v2(group_id) else {
        return "none";
    };
    let revoked = manifest
        .revoked_members
        .iter()
        .any(|r| r == local_device_id)
        || book
            .active_crl_v2(group_id)
            .is_some_and(|crl| crl.revoked_devices.iter().any(|r| r == local_device_id));
    if revoked {
        return "revoked";
    }
    if let Some(member) = manifest
        .members
        .iter()
        .find(|m| m.device_id == local_device_id)
    {
        return mode_label(member.mode);
    }
    if let Some(grant) = book.local_grant_v2(group_id)
        && grant.subject == local_device_id
    {
        return mode_label(grant.mode);
    }
    "none"
}

const fn mode_label(mode: GroupMemberMode) -> &'static str {
    match mode {
        GroupMemberMode::Root => "root",
        GroupMemberMode::Mesh => "mesh",
        GroupMemberMode::Spoke => "spoke",
        GroupMemberMode::Observer => "observer",
        GroupMemberMode::Operator => "operator",
    }
}

async fn open_pool_v2(
    store: &StateStore,
    identity: EndpointIdentity,
    group_id: &str,
    pool_args: &GroupV2PoolArgs,
) -> Result<GroupPoolV2, Box<dyn Error>> {
    let config = build_pool_config(
        &pool_args.dial,
        pool_args.timeout,
        pool_args.mesh_routes_edges,
    )
    .await?;
    Ok(GroupPoolV2::open(
        store.clone(),
        Arc::new(identity),
        group_id,
        config,
        None,
    )?)
}

/// Waits for one pool call for `--timeout`. When it runs out and the stored manifest has expired,
/// the error says so.
async fn within<T>(
    store: &StateStore,
    group_id: &str,
    what: &str,
    pool_args: &GroupV2PoolArgs,
    call: impl Future<Output = T>,
) -> Result<T, String> {
    let limit = Duration::from_secs(pool_args.timeout.max(1));
    if let Ok(outcome) = tokio::time::timeout(limit, call).await {
        return Ok(outcome);
    }
    let expired_at = store
        .load_group_book()
        .ok()
        .and_then(|book| book.manifest_v2_expires_at_unix(group_id))
        .filter(|at| *at <= now_unix());
    Err(match expired_at {
        Some(at) => format!(
            "group v2 {what}: group manifest expired at {} and no newer one was reached",
            tendril_runtime::format_rfc3339_utc(at)
        ),
        None => format!("group v2 {what} timed out"),
    })
}

pub async fn run(store: Arc<StateStore>, cmd: GroupV2Command) -> Result<(), Box<dyn Error>> {
    match cmd {
        GroupV2Command::InitSingle {
            name,
            wire_v2,
            endpoints,
            ttl_secs,
            out_manifest,
        } => init_single(
            &store,
            &name,
            wire_v2,
            endpoints,
            ttl_secs,
            out_manifest.as_deref(),
        ),
        GroupV2Command::Renew {
            group_id,
            ttl_secs,
            out,
            supersede_signed,
        } => renew(
            &store,
            &group_id,
            ttl_secs,
            supersede_signed,
            out.as_deref(),
        ),
        GroupV2Command::Remove {
            group_id,
            peer,
            ttl_secs,
            out,
            supersede_signed,
        } => remove(
            &store,
            &group_id,
            &peer,
            ttl_secs,
            supersede_signed,
            out.as_deref(),
        ),
        GroupV2Command::DeriveGenesis { anchor_file } => derive_genesis(&anchor_file),
        GroupV2Command::DeriveRecovery { anchor_file } => derive_recovery(&anchor_file),
        GroupV2Command::PinGenesis {
            genesis_hash,
            checkpoint_epoch,
            checkpoint_hash,
        } => pin_genesis(
            &store,
            &genesis_hash,
            checkpoint_epoch,
            checkpoint_hash.as_deref(),
        ),
        GroupV2Command::ValidateProposal {
            proposal_file,
            pre_signed_share_files,
        } => validate_proposal(&store, &proposal_file, &pre_signed_share_files),
        GroupV2Command::PrepareSign {
            proposal_file,
            pre_signed_share_files,
            out,
        } => prepare_sign(
            &store,
            &proposal_file,
            &pre_signed_share_files,
            out.as_deref(),
        ),
        GroupV2Command::PendingProposal { group_id, out } => {
            pending_proposal(&store, &group_id, out.as_deref())
        }
        GroupV2Command::SignRecovery { proposal_file, out } => {
            sign_recovery(&store, &proposal_file, out.as_deref())
        }
        GroupV2Command::AssembleManifest {
            proposal_file,
            share_files,
            recovery_share_files,
            out,
        } => assemble_manifest(
            &proposal_file,
            &share_files,
            &recovery_share_files,
            out.as_deref(),
        ),
        GroupV2Command::IngestManifest {
            file,
            paired_sender,
            bound_group,
        } => ingest_manifest(
            &store,
            &file,
            paired_sender.as_deref(),
            bound_group.as_deref(),
        ),
        GroupV2Command::ExportEpochBatch {
            group_id,
            from_epoch,
            grant_file,
            out,
        } => export_epoch_batch(
            &store,
            &group_id,
            from_epoch,
            grant_file.as_deref(),
            out.as_deref(),
        ),
        GroupV2Command::IngestEpochBatch {
            file,
            paired_sender,
            bound_group,
        } => ingest_epoch_batch(
            &store,
            &file,
            paired_sender.as_deref(),
            bound_group.as_deref(),
        ),
        GroupV2Command::SignGrant {
            proposal_file,
            out,
            offline,
        } => sign_grant(&store, &proposal_file, out.as_deref(), offline),
        GroupV2Command::AssembleGrant {
            proposal_file,
            share_files,
            out,
        } => assemble_grant(&proposal_file, &share_files, out.as_deref()),
        GroupV2Command::IngestGrant {
            file,
            sender,
            bound_mesh,
            unbound_paired,
        } => ingest_grant(&store, &file, &sender, bound_mesh, unbound_paired),
        GroupV2Command::SignCrl {
            proposal_file,
            out,
            offline,
        } => sign_crl(&store, &proposal_file, out.as_deref(), offline),
        GroupV2Command::AssembleCrl {
            proposal_file,
            share_files,
            out,
        } => assemble_crl(&proposal_file, &share_files, out.as_deref()),
        GroupV2Command::IngestCrl { file } => ingest_crl(&store, &file),
        GroupV2Command::RevokeGrant {
            group_id,
            nonce,
            out,
        } => revoke_grant(&store, &group_id, &nonce, out.as_deref()),
        GroupV2Command::PushAdmin {
            peer,
            manifest_file,
            epoch_batch_file,
            crl_file,
            grant_file,
            send_secrets,
            endpoints,
            timeout,
            origins,
            dial,
        } => {
            push_admin(
                &store,
                PushAdminArgs {
                    peer,
                    manifest_file,
                    epoch_batch_file,
                    crl_file,
                    grant_file,
                    send_secrets,
                    endpoints,
                    timeout,
                    origins,
                    dial,
                },
            )
            .await
        }
        GroupV2Command::Sync { group_id, pool } => {
            let identity = load_identity(&store)?;
            let handle = open_pool_v2(&store, identity, &group_id, &pool).await?;
            let outcome = within(&store, &group_id, "sync", &pool, handle.sync()).await?;
            let tip = handle.manifest_v2();
            handle.close();
            let report = outcome?;
            let manifest = tip?;
            print_json_line(&SyncV2Out {
                group_id: &group_id,
                root_epoch: manifest.root_epoch,
                seq: manifest.seq,
                rv_seq: manifest.rv_seq,
                report: &report,
            });
            Ok(())
        }
        GroupV2Command::Broadcast {
            group_id,
            message,
            cap,
            pool,
        } => {
            let identity = load_identity(&store)?;
            let handle = open_pool_v2(&store, identity, &group_id, &pool).await?;
            let call = handle.broadcast(cap.as_deref(), message.as_bytes());
            let outcome = within(&store, &group_id, "broadcast", &pool, call).await?;
            handle.close();
            print_json_line(&outcome?);
            Ok(())
        }
        GroupV2Command::Send {
            group_id,
            peer,
            message,
            cap,
            pool,
        } => {
            let identity = load_identity(&store)?;
            let handle = open_pool_v2(&store, identity, &group_id, &pool).await?;
            let call = handle.send_to(&peer, cap.as_deref(), message.as_bytes());
            let outcome = within(&store, &group_id, "send", &pool, call).await?;
            handle.close();
            outcome?;
            print_json_line(&serde_json::json!({
                "group_id": group_id,
                "peer_device_id": peer,
                "delivered": true,
            }));
            Ok(())
        }
        GroupV2Command::List => list(&store),
        GroupV2Command::Show { group_id } => show(&store, &group_id),
        GroupV2Command::Pins { group_id } => pins(&store, &group_id),
        GroupV2Command::Forget { group_id } => forget(&store, &group_id),
    }
}

fn init_single(
    store: &StateStore,
    name: &str,
    wire_v2: bool,
    endpoints: Vec<String>,
    ttl_secs: u64,
    out_manifest: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let min_wire_version = if wire_v2 { 2 } else { 1 };
    let result = group_v2_init_single(
        store,
        &identity,
        name,
        min_wire_version,
        endpoints,
        ttl_secs,
        now_unix(),
    )?;
    write_bytes_if_requested(out_manifest, &result.manifest_wire_bytes)?;

    print_json_line(&serde_json::json!({
        "group_id": result.group_id,
        "genesis_hash": result.manifest.genesis_hash,
        "root_epoch": result.manifest.root_epoch,
        "seq": result.manifest.seq,
        "rv_seq": result.manifest.rv_seq,
        "manifest": result.manifest,
    }));
    Ok(())
}

fn renew(
    store: &StateStore,
    group_id: &str,
    ttl_secs: u64,
    supersede_signed: bool,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let renewal = group_v2_renew(
        store,
        &identity,
        group_id,
        ttl_secs,
        supersede_signed,
        now_unix(),
    )?;
    match renewal {
        GroupV2Renewal::Signed(manifest) => {
            write_bytes_if_requested(out, &manifest.to_wire_bytes()?)?;
            print_json_line(&manifest);
        }
        GroupV2Renewal::Proposal(proposal) => {
            write_bytes_if_requested(out, &serde_json::to_vec(&proposal)?)?;
            print_proposal_digest_stderr(
                &proposal_hash_hex(&manifest_v2_signed_bytes(&proposal)?),
                &proposal.group_id,
                proposal.root_epoch,
                Some(proposal.seq),
                Some(proposal.rv_seq),
                None,
            );
            print_json_line(&proposal);
        }
    }
    let book = store.load_group_book()?;
    let listed = book.listed_members_v2(group_id);
    if !listed.is_empty() {
        // A list from an earlier root epoch is neither gossiped nor accepted.
        let send = if book.gossipable_crl_v2(group_id).is_some() {
            "Send the list along with the manifest to any device you load by hand."
        } else {
            "The list is from an earlier root epoch, so no other device can load it: sign a new \
             list for the current epoch with the same entries (sign-crl, assemble-crl, \
             ingest-crl) and send that one with the manifest."
        };
        eprintln!(
            "{}",
            serde_json::json!({
                "listed_in_revocation_list": listed,
                "next": format!(
                    "They are still members and the list still cuts them off. To remove them for \
                     good, sign a manifest that moves them to revoked_members and out of members \
                     (prepare-sign, assemble-manifest, ingest-manifest). {send}"
                ),
            })
        );
    }
    Ok(())
}

fn remove(
    store: &StateStore,
    group_id: &str,
    peer: &str,
    ttl_secs: u64,
    supersede_signed: bool,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let removal = group_v2_remove_member(
        store,
        &identity,
        group_id,
        peer,
        ttl_secs,
        supersede_signed,
        now_unix(),
    )?;
    match removal {
        GroupV2Removal::Signed(manifest) => {
            write_bytes_if_requested(out, &manifest.to_wire_bytes()?)?;
            warn_places_left(&manifest.group_id, manifest.revoked_members.len());
            print_json_line(&manifest);
        }
        GroupV2Removal::Proposal(proposal) => {
            write_bytes_if_requested(out, &serde_json::to_vec(&proposal)?)?;
            print_proposal_digest_stderr(
                &proposal_hash_hex(&manifest_v2_signed_bytes(&proposal)?),
                &proposal.group_id,
                proposal.root_epoch,
                Some(proposal.seq),
                Some(proposal.rv_seq),
                None,
            );
            warn_places_left(&proposal.group_id, proposal.revoked_members.len());
            print_json_line(&proposal);
        }
    }
    Ok(())
}

fn derive_genesis(anchor_file: &Path) -> Result<(), Box<dyn Error>> {
    let anchor: GenesisAnchor = read_json_file(anchor_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    validate_genesis_anchor(&anchor)?;
    let genesis_hash = derive_genesis_hash(&anchor)?;
    let group_id = group_id_from_genesis_hash(&genesis_hash);
    print_json_line(&serde_json::json!({
        "genesis_hash": b64url_encode(&genesis_hash),
        "group_id": group_id,
    }));
    Ok(())
}

fn derive_recovery(anchor_file: &Path) -> Result<(), Box<dyn Error>> {
    let anchor: RecoveryAnchor = read_json_file(anchor_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    validate_recovery_anchor(&anchor)?;
    let recovery_commitment = derive_recovery_commitment(&anchor)?;
    print_json_line(&serde_json::json!({
        "recovery_commitment": b64url_encode(&recovery_commitment),
    }));
    Ok(())
}

fn pin_genesis(
    store: &StateStore,
    genesis_hash_raw: &str,
    checkpoint_epoch: Option<u64>,
    checkpoint_hash_raw: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    if checkpoint_epoch.is_some() != checkpoint_hash_raw.is_some() {
        return Err("--checkpoint-epoch and --checkpoint-hash must be provided together".into());
    }
    let genesis_hash = decode_hash32(genesis_hash_raw, "genesis_hash")?;
    let checkpoint = match (checkpoint_epoch, checkpoint_hash_raw) {
        (Some(epoch), Some(raw)) => Some((epoch, decode_hash32(raw, "checkpoint_hash")?)),
        (None, None) => None,
        _ => unreachable!(),
    };
    let evicted = group_v2_register_pinned_genesis(store, genesis_hash, checkpoint)?;
    let group_id = group_id_from_genesis_hash(&genesis_hash);
    print_json_line(&serde_json::json!({
        "group_id": group_id,
        "genesis_hash": b64url_encode(&genesis_hash),
        "checkpoint_epoch": checkpoint_epoch,
        "evicted_squat": evicted_squat_json(evicted.as_ref()),
    }));
    Ok(())
}

fn validate_proposal(
    store: &StateStore,
    proposal_file: &Path,
    pre_signed_share_files: &[PathBuf],
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let proposal: GroupManifestV2Unsigned =
        read_json_file(proposal_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    let pre_signed = read_share_files(pre_signed_share_files)?;
    let validation = group_v2_validate_proposal(
        store,
        &proposal,
        &identity.device_id(),
        &pre_signed,
        now_unix(),
    )?;
    let proposal_hash = proposal_hash_hex(&manifest_v2_signed_bytes(&proposal)?);
    print_json_line(&serde_json::json!({
        "proposal_hash": proposal_hash,
        "group_id": proposal.group_id,
        "root_epoch": proposal.root_epoch,
        "seq": proposal.seq,
        "rv_seq": proposal.rv_seq,
        "required_pre_signed_new_weight": validation.required_pre_signed_new_weight,
        "clamped": validation.clamped,
        "overlap_new_weight_needed": validation.overlap_new_weight_needed,
        "critical_overlap_roots": validation.critical_overlap_roots,
    }));
    Ok(())
}

fn prepare_sign(
    store: &StateStore,
    proposal_file: &Path,
    pre_signed_share_files: &[PathBuf],
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let proposal: GroupManifestV2Unsigned =
        read_json_file(proposal_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    let pre_signed = read_share_files(pre_signed_share_files)?;
    let proposal_hash = proposal_hash_hex(&manifest_v2_signed_bytes(&proposal)?);
    let share =
        group_v2_prepare_and_sign_manifest(store, &proposal, &identity, &pre_signed, now_unix())?;
    let bytes = serde_json::to_vec(&share)?;
    write_bytes_if_requested(out, &bytes)?;
    print_proposal_digest_stderr(
        &proposal_hash,
        &proposal.group_id,
        proposal.root_epoch,
        Some(proposal.seq),
        Some(proposal.rv_seq),
        None,
    );
    print_json_line(&share);
    Ok(())
}

fn pending_proposal(
    store: &StateStore,
    group_id: &str,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let book = store.load_group_book()?;
    let proposal = book
        .pending_proposal_v2(group_id)
        .ok_or_else(|| format!("no pending proposal is stored for group {group_id}"))?;
    write_bytes_if_requested(out, &serde_json::to_vec(proposal)?)?;
    print_json_line(proposal);
    Ok(())
}

fn sign_recovery(
    store: &StateStore,
    proposal_file: &Path,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let proposal: GroupManifestV2Unsigned =
        read_json_file(proposal_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    let recovery = proposal
        .recovery
        .as_ref()
        .ok_or("recovery proposal requires a recovery section")?;
    validate_recovery_anchor(&recovery.anchor)?;
    let Some(anchor_root) = recovery
        .anchor
        .recovery_roots
        .iter()
        .find(|r| r.device_id == local_id)
    else {
        return Err(format!("local device {local_id} is not listed in recovery anchor").into());
    };
    let anchor_pub_hash =
        decode_hash32(&anchor_root.signing_pub_hash, "recovery signing_pub_hash")?;
    if !ct_eq_32(&anchor_pub_hash, &identity.signing_key().signing_pub_hash()) {
        return Err(format!(
            "local signing key hash does not match recovery anchor entry for {local_id}"
        )
        .into());
    }
    store
        .load_group_book()?
        .check_signable_counters_v2(&proposal)?;
    let manifest_bytes = manifest_v2_signed_bytes(&proposal)?;
    let manifest_hash = proposal_hash_hex(&manifest_bytes);
    let proposal_hash = proposal_hash_hex(&recovery_signed_bytes_from_manifest(&manifest_bytes));
    let share = sign_recovery_share(&proposal, &local_id, identity.signing_key())?;
    let bytes = serde_json::to_vec(&share)?;
    write_bytes_if_requested(out, &bytes)?;
    print_proposal_digest_stderr(
        &proposal_hash,
        &proposal.group_id,
        proposal.root_epoch,
        Some(proposal.seq),
        Some(proposal.rv_seq),
        Some(&manifest_hash),
    );
    print_json_line(&share);
    Ok(())
}

fn assemble_manifest(
    proposal_file: &Path,
    share_files: &[PathBuf],
    recovery_share_files: &[PathBuf],
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let proposal: GroupManifestV2Unsigned =
        read_json_file(proposal_file, MAX_GROUP_V2_MANIFEST_LEN)?;
    let shares = read_share_files(share_files)?;
    let manifest = if recovery_share_files.is_empty() {
        assemble_quorum_manifest(proposal, shares)?
    } else {
        let recovery_shares = read_share_files(recovery_share_files)?;
        assemble_recovery_manifest(proposal, recovery_shares, shares)?
    };
    let wire_bytes = manifest.to_wire_bytes()?;
    write_bytes_if_requested(out, &wire_bytes)?;
    print_json_line(&manifest);
    Ok(())
}

fn ingest_manifest(
    store: &StateStore,
    file: &Path,
    paired_sender: Option<&str>,
    bound_group: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let bytes = read_file_bytes(file, MAX_GROUP_V2_MANIFEST_LEN)?;
    let manifest = GroupManifestV2::from_wire_bytes(&bytes)?;
    let outcome = group_v2_ingest_manifest(
        store,
        &manifest,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        now_unix(),
        bound_group,
        paired_sender,
    )?;
    print_ingest_outcome(store, &outcome);
    Ok(())
}

fn export_epoch_batch(
    store: &StateStore,
    group_id: &str,
    from_epoch: u64,
    grant_file: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let book = store.load_group_book()?;
    let tip = book
        .manifest_v2(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    if from_epoch > tip.root_epoch {
        return Err(format!(
            "from_epoch ({from_epoch}) exceeds stored tip root_epoch ({})",
            tip.root_epoch
        )
        .into());
    }
    let epoch_manifests: Vec<GroupManifestV2> = if from_epoch < tip.root_epoch {
        let mut openings = book.serve_epoch_openings_since(group_id, from_epoch);
        if openings.is_empty() {
            return Err(format!(
                "no contiguous non-checkpoint epoch openings available for {group_id} after epoch {from_epoch}"
            )
            .into());
        }
        if openings
            .last()
            .is_some_and(|last| last.root_epoch == tip.root_epoch && last.seq == tip.seq)
        {
            openings.pop();
        }
        openings.into_iter().cloned().collect()
    } else {
        Vec::new()
    };
    if epoch_manifests.len() > MAX_EPOCH_BATCH_LEN {
        return Err(format!(
            "epoch batch requires {} opening manifests, exceeding MAX_EPOCH_BATCH_LEN ({MAX_EPOCH_BATCH_LEN})",
            epoch_manifests.len()
        )
        .into());
    }
    let quorum_grant = match grant_file {
        Some(path) => {
            let bytes = read_file_bytes(path, MAX_QUORUM_GRANT_LEN)?;
            Some(QuorumGrant::from_wire_bytes(&bytes)?)
        }
        None => None,
    };
    let batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: group_id.to_owned(),
        epoch_manifests,
        checkpoint_signing_pubs: None,
        tip: Some(tip.clone()),
        quorum_grant,
    };
    let wire_bytes = batch.to_wire_bytes()?;
    write_bytes_if_requested(out, &wire_bytes)?;
    print_json_line(&batch);
    Ok(())
}

fn ingest_epoch_batch(
    store: &StateStore,
    file: &Path,
    paired_sender: Option<&str>,
    bound_group: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let bytes = read_file_bytes(file, MAX_GROUP_V2_BUNDLE_LEN)?;
    let batch = EpochBatch::from_wire_bytes(&bytes)?;
    let outcome = group_v2_ingest_epoch_batch(
        store,
        0,
        &batch,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        now_unix(),
        bound_group,
        paired_sender,
        None,
    )?;
    match outcome {
        EpochBatchOutcome::CatchupPending {
            group_id,
            genesis_hash,
            staged_root_epoch,
            staged_seq,
            deadline_unix,
        } => {
            print_json_line(&serde_json::json!({
                "status": "catchup_pending",
                "group_id": group_id,
                "genesis_hash": b64url_encode(&genesis_hash),
                "staged_root_epoch": staged_root_epoch,
                "staged_seq": staged_seq,
                "deadline_unix": deadline_unix,
            }));
        }
        EpochBatchOutcome::Committed(committed) => print_ingest_outcome(store, &committed),
    }
    Ok(())
}

fn verify_local_root_signer(
    store: &StateStore,
    group_id: &str,
    proposal_genesis_hash: &str,
    proposal_root_epoch: u64,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
) -> Result<(), Box<dyn Error>> {
    let book = store.load_group_book()?;
    let manifest = book
        .manifest_v2(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    let local_genesis = book
        .genesis_hash_v2(group_id)
        .ok_or_else(|| format!("missing stored genesis_hash for group {group_id}"))?;
    let proposal_genesis = decode_hash32(proposal_genesis_hash, "genesis_hash")?;
    if !ct_eq_32(&proposal_genesis, local_genesis) {
        return Err(format!("proposal genesis_hash does not match stored group {group_id}").into());
    }
    if proposal_root_epoch != manifest.root_epoch {
        return Err(format!(
            "proposal root_epoch ({proposal_root_epoch}) does not match local manifest root_epoch ({})",
            manifest.root_epoch
        )
        .into());
    }
    let is_revoked = manifest
        .revoked_members
        .iter()
        .any(|r| r == local_device_id)
        || book
            .active_crl_v2(group_id)
            .is_some_and(|crl| crl.revoked_devices.iter().any(|r| r == local_device_id));
    if is_revoked {
        return Err(
            format!("local device {local_device_id} is revoked in group {group_id}").into(),
        );
    }
    let in_roots = manifest
        .roots
        .iter()
        .any(|r| r.device_id == local_device_id);
    let Some(local_member) = manifest
        .members
        .iter()
        .find(|m| m.device_id == local_device_id && m.mode == GroupMemberMode::Root)
    else {
        return Err(format!(
            "local device {local_device_id} is not an active root of group {group_id}"
        )
        .into());
    };
    if !in_roots {
        return Err(format!(
            "local device {local_device_id} is not an active root of group {group_id}"
        )
        .into());
    }
    let member_static = decode_hash32(&local_member.static_pub, "local root static_pub")?;
    if !ct_eq_32(&member_static, local_static_pub) {
        return Err(format!(
            "local root static_pub mismatch for device {local_device_id} in group {group_id}"
        )
        .into());
    }
    Ok(())
}

fn sign_grant(
    store: &StateStore,
    proposal_file: &Path,
    out: Option<&Path>,
    offline: bool,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let proposal: QuorumGrantUnsigned = read_json_file(proposal_file, MAX_QUORUM_GRANT_LEN)?;
    if !offline {
        verify_local_root_signer(
            store,
            &proposal.group_id,
            &proposal.genesis_hash,
            proposal.root_epoch,
            &local_id,
            identity.static_key().public_bytes(),
        )?;
    }
    let proposal_hash = proposal_hash_hex(&quorum_grant_signed_bytes(&proposal)?);
    let share = sign_quorum_grant(&proposal, &local_id, identity.signing_key())?;
    let bytes = serde_json::to_vec(&share)?;
    write_bytes_if_requested(out, &bytes)?;
    print_proposal_digest_stderr(
        &proposal_hash,
        &proposal.group_id,
        proposal.root_epoch,
        None,
        None,
        None,
    );
    print_json_line(&share);
    Ok(())
}

fn assemble_grant(
    proposal_file: &Path,
    share_files: &[PathBuf],
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let proposal: QuorumGrantUnsigned = read_json_file(proposal_file, MAX_QUORUM_GRANT_LEN)?;
    let shares = read_share_files(share_files)?;
    let grant = assemble_quorum_grant(proposal, shares)?;
    let wire_bytes = grant.to_wire_bytes()?;
    write_bytes_if_requested(out, &wire_bytes)?;
    print_json_line(&grant);
    Ok(())
}

fn ingest_grant(
    store: &StateStore,
    file: &Path,
    sender: &str,
    bound_mesh: bool,
    unbound_paired: bool,
) -> Result<(), Box<dyn Error>> {
    if bound_mesh && unbound_paired {
        return Err("--bound-mesh and --unbound-paired are mutually exclusive".into());
    }
    let identity = load_identity(store)?;
    let bytes = read_file_bytes(file, MAX_QUORUM_GRANT_LEN)?;
    let grant = QuorumGrant::from_wire_bytes(&bytes)?;
    let grant_sender = if unbound_paired {
        GroupV2GrantSender::UnboundPaired {
            sender_device_id: sender,
        }
    } else {
        GroupV2GrantSender::GroupBound {
            sender_device_id: sender,
            sender_is_routed_mesh: bound_mesh,
        }
    };
    let outcome = group_v2_ingest_local_grant(
        store,
        &grant,
        &identity.device_id(),
        identity.static_key().public_bytes(),
        grant_sender,
        now_unix(),
    )?;
    print_json_line(&serde_json::json!({
        "group_id": outcome.group_id,
        "mode": outcome.mode,
        "action": action_str(outcome.action),
        "pruned_pairwise": outcome.pruned_pairwise,
    }));
    Ok(())
}

fn sign_crl(
    store: &StateStore,
    proposal_file: &Path,
    out: Option<&Path>,
    offline: bool,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let proposal: QuorumRevocationListUnsigned = read_json_file(proposal_file, MAX_QUORUM_CRL_LEN)?;
    if !offline {
        verify_local_root_signer(
            store,
            &proposal.group_id,
            &proposal.genesis_hash,
            proposal.root_epoch,
            &local_id,
            identity.static_key().public_bytes(),
        )?;
    }
    let proposal_hash = proposal_hash_hex(&quorum_crl_signed_bytes(&proposal)?);
    let share = sign_quorum_crl(&proposal, &local_id, identity.signing_key())?;
    let bytes = serde_json::to_vec(&share)?;
    write_bytes_if_requested(out, &bytes)?;
    print_proposal_digest_stderr(
        &proposal_hash,
        &proposal.group_id,
        proposal.root_epoch,
        Some(proposal.seq),
        None,
        None,
    );
    print_json_line(&share);
    Ok(())
}

fn assemble_crl(
    proposal_file: &Path,
    share_files: &[PathBuf],
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let proposal: QuorumRevocationListUnsigned = read_json_file(proposal_file, MAX_QUORUM_CRL_LEN)?;
    let shares = read_share_files(share_files)?;
    let crl = assemble_quorum_crl(proposal, shares)?;
    let wire_bytes = crl.to_wire_bytes()?;
    write_bytes_if_requested(out, &wire_bytes)?;
    print_json_line(&crl);
    Ok(())
}

fn ingest_crl(store: &StateStore, file: &Path) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let bytes = read_file_bytes(file, MAX_QUORUM_CRL_LEN)?;
    let crl = QuorumRevocationList::from_wire_bytes(&bytes)?;
    let verified = group_v2_ingest_crl(store, &crl, &identity.device_id(), now_unix())?;
    let stored = verified.crl();
    print_json_line(&serde_json::json!({
        "group_id": stored.group_id,
        "root_epoch": stored.root_epoch,
        "seq": stored.seq,
        "revoked_devices": stored.revoked_devices,
        "revoked_nonces": stored.revoked_nonces,
    }));
    Ok(())
}

fn revoke_grant(
    store: &StateStore,
    group_id: &str,
    nonce: &str,
    out: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let decoded =
        b64url_decode_array::<16>(nonce).map_err(|_| "nonce must be 16 bytes base64url")?;
    if b64url_encode(&decoded) != nonce {
        return Err("nonce must be canonical 16-byte base64url".into());
    }
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let local_static_pub = *identity.static_key().public_bytes();
    let now = now_unix();
    let (crl, already_revoked) = store.update_group_book(|book| {
        let manifest = book
            .manifest_v2(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        let local_genesis = book.genesis_hash_v2(group_id).ok_or_else(|| {
            RuntimeError::Storage(format!("missing stored genesis_hash for group {group_id}"))
        })?;
        let is_revoked = manifest.revoked_members.iter().any(|r| r == &local_id)
            || book
                .active_crl_v2(group_id)
                .is_some_and(|crl| crl.revoked_devices.iter().any(|r| r == &local_id));
        if is_revoked {
            return Err(CoreError::GroupUnauthorized(format!(
                "local device {local_id} is revoked in group {group_id}"
            ))
            .into());
        }
        let in_roots = manifest.roots.iter().find(|r| r.device_id == local_id);
        let local_member = manifest
            .members
            .iter()
            .find(|m| m.device_id == local_id && m.mode == GroupMemberMode::Root);
        let (Some(root_entry), Some(local_member)) = (in_roots, local_member) else {
            return Err(CoreError::GroupUnauthorized(format!(
                "local device {local_id} is not an active root of group {group_id}"
            ))
            .into());
        };
        let member_static = b64url_decode_array::<32>(&local_member.static_pub).map_err(|_| {
            CoreError::InvalidGroupManifest(
                "local root static_pub must be 32 bytes b64url".to_owned(),
            )
        })?;
        if !ct_eq_32(&member_static, &local_static_pub) {
            return Err(CoreError::GroupUnauthorized(format!(
                "local root static_pub mismatch for device {local_id} in group {group_id}"
            ))
            .into());
        }
        if manifest.threshold > 1 {
            return Err(CoreError::GroupUnauthorized(format!(
                "group {group_id} requires {} votes across {} roots; quorum approval is \
                 required. Revoke the grant with: group v2 sign-crl -> group v2 assemble-crl \
                 -> group v2 ingest-crl, then run group v2 sync {group_id}",
                manifest.threshold,
                manifest.roots.len()
            ))
            .into());
        }
        if manifest.roots.len() > 1 || root_entry.votes < manifest.threshold {
            return Err(CoreError::GroupUnauthorized(format!(
                "group {group_id} has {} roots; only 1-of-1 groups can revoke a grant in one \
                 step. Revoke the grant with: group v2 sign-crl -> group v2 assemble-crl -> \
                 group v2 ingest-crl, then run group v2 sync {group_id}",
                manifest.roots.len()
            ))
            .into());
        }
        let active = book.active_crl_v2(group_id);
        if let Some(existing) = active
            && existing.root_epoch == manifest.root_epoch
            && existing.revoked_nonces.iter().any(|n| n.as_str() == nonce)
        {
            return Ok((existing.clone(), true));
        }
        let next_seq = match active {
            Some(existing) if existing.root_epoch == manifest.root_epoch => existing
                .seq
                .checked_add(1)
                .filter(|&s| s <= MAX_GROUP_V2_SEQ)
                .ok_or_else(|| {
                    CoreError::InvalidGroupManifest("CRL seq exceeds MAX_GROUP_V2_SEQ".to_owned())
                })?,
            _ => 1,
        };
        let mut revoked_devices = active.map_or_else(Vec::new, |c| c.revoked_devices.clone());
        revoked_devices.sort();
        revoked_devices.dedup();
        let mut revoked_nonces = active.map_or_else(Vec::new, |c| c.revoked_nonces.clone());
        revoked_nonces.push(nonce.to_owned());
        revoked_nonces.sort();
        revoked_nonces.dedup();
        let unsigned = QuorumRevocationListUnsigned {
            v: GROUP_V2_VERSION,
            group_id: manifest.group_id.clone(),
            genesis_hash: b64url_encode(local_genesis),
            root_epoch: manifest.root_epoch,
            seq: next_seq,
            revoked_devices,
            revoked_nonces,
            ts: tendril_runtime::format_rfc3339_utc(now),
        };
        let share = sign_quorum_crl(&unsigned, &local_id, identity.signing_key())?;
        let crl = assemble_quorum_crl(unsigned, vec![share])?;
        let verified = book.ingest_quorum_crl(&crl, &local_id, now)?;
        Ok((verified.crl().clone(), false))
    })?;
    write_bytes_if_requested(out, &crl.to_wire_bytes()?)?;
    print_json_line(&serde_json::json!({
        "group_id": crl.group_id,
        "root_epoch": crl.root_epoch,
        "seq": crl.seq,
        "revoked_nonce": nonce,
        "already_revoked": already_revoked,
        "revoked_devices": crl.revoked_devices,
        "revoked_nonces": crl.revoked_nonces,
    }));
    Ok(())
}

struct PushAdminArgs {
    peer: String,
    manifest_file: Option<PathBuf>,
    epoch_batch_file: Option<PathBuf>,
    crl_file: Option<PathBuf>,
    grant_file: Option<PathBuf>,
    send_secrets: bool,
    endpoints: Vec<String>,
    timeout: u64,
    origins: RelayOriginArgs,
    dial: GroupDialArgs,
}

struct PushedBundles<'a> {
    manifest: Option<&'a GroupManifestV2>,
    batch: Option<&'a EpochBatch>,
    crl: Option<&'a QuorumRevocationList>,
    grant: Option<&'a QuorumGrant>,
}

enum AdminSecretPlan {
    None,
    Withheld(&'static str),
    Rendezvous {
        group_id: String,
        secrets: V2GroupSecrets,
        expires_at_unix: u64,
    },
    EdgeBootstrap {
        frame: GroupEdgeBootstrapFrame,
        expires_at_unix: u64,
    },
}

struct AdminBundle {
    kind: GroupBundleKind,
    label: &'static str,
    payload: Vec<u8>,
}

enum AdminSession {
    V1(SessionDriver),
    V2(V2SessionDriver),
}

fn check_manifest_unexpired(expires_at_unix: Option<u64>) -> Result<(), RuntimeError> {
    if let Some(exp) = expires_at_unix
        && now_unix() >= exp
    {
        return Err(RuntimeError::Protocol(
            "group manifest expired before admin push".to_owned(),
        ));
    }
    Ok(())
}

impl AdminSession {
    async fn send_bundle(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        expires_at_unix: Option<u64>,
    ) -> Result<(), Box<dyn Error>> {
        match self {
            Self::V1(s) => {
                s.send_group_bundle_authorized(kind, payload, || {
                    check_manifest_unexpired(expires_at_unix)
                })
                .await?
            }
            Self::V2(s) => {
                s.send_group_bundle_authorized(kind, payload, || {
                    check_manifest_unexpired(expires_at_unix)
                })
                .await?
            }
        }
        Ok(())
    }

    async fn send_rendezvous(
        &mut self,
        secrets: &V2GroupSecrets,
        group_id: &str,
        expires_at_unix: u64,
    ) -> Result<(), Box<dyn Error>> {
        check_manifest_unexpired(Some(expires_at_unix))?;
        match self {
            Self::V1(s) => s.send_group_rendezvous(secrets, group_id).await?,
            Self::V2(s) => s.send_group_rendezvous(secrets, group_id).await?,
        }
        Ok(())
    }

    async fn send_edge_bootstrap(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        expires_at_unix: u64,
    ) -> Result<(), Box<dyn Error>> {
        match self {
            Self::V1(s) => {
                s.send_group_edge_bootstrap_authorized(frame, || {
                    check_manifest_unexpired(Some(expires_at_unix))
                })
                .await?
            }
            Self::V2(s) => {
                s.send_group_edge_bootstrap_authorized(frame, || {
                    check_manifest_unexpired(Some(expires_at_unix))
                })
                .await?
            }
        }
        Ok(())
    }

    async fn ping_pong(
        &mut self,
        roster: &mut Roster,
        cookie: u64,
        budget: Duration,
    ) -> Result<(), Box<dyn Error>> {
        match self {
            Self::V1(s) => s.send_ping(cookie).await?,
            Self::V2(s) => s.send_ping(cookie).await?,
        }
        let wait = tokio::time::timeout(budget, async {
            loop {
                let ev = match self {
                    Self::V1(s) => s.next_event_now(roster).await?,
                    Self::V2(s) => s.next_event_now(roster).await?,
                };
                match ev {
                    Some(SessionEvent::PongReceived(got)) if got == cookie => {
                        return Ok::<(), Box<dyn Error>>(());
                    }
                    Some(SessionEvent::Closed { code, reason }) => {
                        return Err(format!("peer closed session ({code}): {reason}").into());
                    }
                    Some(_) => continue,
                    None => return Err("peer closed transport before pong".into()),
                }
            }
        })
        .await;
        match wait {
            Ok(inner) => inner,
            Err(_) => Err("timed out waiting for peer pong".into()),
        }
    }

    async fn close(&mut self) {
        match self {
            Self::V1(s) => {
                let _ = s.send_close(1000, "admin push complete").await;
            }
            Self::V2(s) => {
                let _ = s.send_close(1000, "admin push complete").await;
            }
        }
    }
}

fn is_v2_relay_hint(addr: &str) -> bool {
    let without_frag = addr.split_once('#').map_or(addr, |(u, _)| u);
    let without_query = without_frag
        .split_once('?')
        .map_or(without_frag, |(u, _)| u);
    let Some(rest) = without_query
        .strip_prefix("ws://")
        .or_else(|| without_query.strip_prefix("wss://"))
    else {
        return false;
    };
    rest.split_once('/')
        .is_some_and(|(_, path)| path == "v2/relay")
}

async fn dial_admin_candidate(
    hint: &str,
    is_explicit: bool,
    dial: &GroupDialArgs,
    origins: &RelayOriginArgs,
    relay_auth: &RelayClientAuth,
    v2_mailbox_secret: Option<[u8; 32]>,
) -> Result<Box<dyn PathStream>, Box<dyn Error>> {
    use tendril_runtime::PathDialer;

    let normalized = normalize_endpoint_hint(hint.to_owned());
    if let Some(addr) = normalized.strip_prefix("direct:") {
        return Ok(DirectDialer::new().dial(addr).await?);
    }
    if let Some(addr) = normalized
        .strip_prefix("local:")
        .or_else(|| normalized.strip_prefix("unix://"))
    {
        return Ok(LocalDialer::new().dial(addr).await?);
    }
    if normalized.starts_with("overlay://") {
        return Ok(OverlayDialer::new().dial(&normalized).await?);
    }
    if normalized.starts_with("broker+") {
        return Ok(BrokerDialer::new().dial(&normalized).await?);
    }
    if normalized.starts_with("wt://") {
        return Ok(WtDialer::new().dial(&normalized).await?);
    }
    let relay_addr = normalized.strip_prefix("relay:").unwrap_or(&normalized);
    if relay_addr.starts_with("ws://") || relay_addr.starts_with("wss://") {
        // Attach relay admission material only for explicit --endpoint URLs or operator-listed origins.
        let candidate_auth =
            if is_explicit || origin_allowed(relay_addr, &origins.relay_auth_origins) {
                relay_auth.clone()
            } else {
                RelayClientAuth::None
            };
        if is_v2_relay_hint(relay_addr) {
            let secret = v2_mailbox_secret
                .ok_or("cannot dial /v2/relay without peer v2_secrets in roster")?;
            return Ok(RelayV2Dialer::new(secret)
                .with_auth(candidate_auth)
                .dial(relay_addr)
                .await?);
        }
        return Ok(RelayDialer::new()
            .with_auth(candidate_auth)
            .dial(relay_addr)
            .await?);
    }
    let iroh_addr = normalized.strip_prefix("p2p:").unwrap_or(&normalized);
    if iroh_addr.starts_with("iroh://") {
        if !dial.p2p_enabled() {
            return Err("skipping iroh:// candidate because --p2p is not enabled".into());
        }
        let opts = build_p2p_dialer_options(&dial.p2p_args, iroh_addr, None)?;
        if is_v2_p2p_hint(iroh_addr) {
            let secret = Zeroizing::new(
                v2_mailbox_secret
                    .ok_or("cannot dial iroh://v2 without peer v2_secrets in roster")?,
            );
            let dialer = P2pV2Dialer::new(opts, Arc::new(move || Some(secret.clone())));
            return Ok(dialer.dial(iroh_addr).await?);
        }
        let dialer = P2pDialer::bind_with_options(opts).await?;
        return match dialer.dial(iroh_addr).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                dialer.close().await;
                Err(err.into())
            }
        };
    }
    Err(format!("unsupported endpoint hint: {normalized}").into())
}

fn check_pushed_manifest_for_secret(
    pushed: &GroupManifestV2,
    stored: &GroupManifestV2,
    genesis_hash: &[u8; 32],
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    peer_device_id: &str,
    peer_static_pub: &[u8; 32],
) -> Result<(), Box<dyn Error>> {
    let pushed_genesis = decode_hash32(&pushed.genesis_hash, "pushed manifest genesis_hash")?;
    if !ct_eq_32(&pushed_genesis, genesis_hash) {
        return Err("pushed manifest genesis_hash does not match stored group".into());
    }
    if pushed.root_epoch > stored.root_epoch
        || pushed.seq > stored.seq
        || pushed.rv_seq > stored.rv_seq
    {
        return Err(
            "refusing --send-secrets: pushed manifest advances epoch/seq/rv_seq beyond held local secret"
                .into(),
        );
    }
    if pushed.revoked_members.iter().any(|r| r == local_device_id) {
        return Err("refusing --send-secrets: pushed manifest revokes local root".into());
    }
    if pushed.revoked_members.iter().any(|r| r == peer_device_id) {
        return Err("refusing --send-secrets: pushed manifest revokes target peer".into());
    }
    if !pushed.roots.iter().any(|r| r.device_id == local_device_id) {
        return Err("refusing --send-secrets: pushed manifest removes local root".into());
    }
    let pushed_self = pushed
        .members
        .iter()
        .find(|m| m.device_id == local_device_id && m.mode == GroupMemberMode::Root)
        .ok_or("refusing --send-secrets: pushed manifest demotes or removes local root member")?;
    let pushed_self_static = decode_hash32(&pushed_self.static_pub, "pushed local static_pub")?;
    if !ct_eq_32(&pushed_self_static, local_static_pub) {
        return Err("refusing --send-secrets: pushed local root static_pub mismatch".into());
    }

    let stored_peer = stored
        .members
        .iter()
        .find(|m| m.device_id == peer_device_id);
    let pushed_peer = pushed
        .members
        .iter()
        .find(|m| m.device_id == peer_device_id);
    match (stored_peer, pushed_peer) {
        (Some(s), Some(p)) => {
            if s.mode != p.mode {
                return Err(
                    "refusing --send-secrets: pushed manifest changes target peer mode".into(),
                );
            }
            let p_static = decode_hash32(&p.static_pub, "pushed peer static_pub")?;
            if !ct_eq_32(&p_static, peer_static_pub) {
                return Err("refusing --send-secrets: pushed peer static_pub mismatch".into());
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "refusing --send-secrets: pushed manifest changes target inline membership".into(),
            );
        }
        (None, None) => {}
    }
    Ok(())
}

fn plan_admin_secret(
    book: &GroupBook,
    target_group_id: &str,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    peer_entry: &RosterEntry,
    pushed: &PushedBundles<'_>,
    now: u64,
) -> Result<(AdminSecretPlan, Option<u64>), Box<dyn Error>> {
    let peer_device_id = device_id(&peer_entry.static_pub);
    let Some(manifest) = book.manifest_v2(target_group_id) else {
        return Err(format!(
            "refusing --send-secrets: group {target_group_id} is not stored locally"
        )
        .into());
    };
    if manifest.min_wire_version != 2 || manifest.rv_seq == 0 {
        return Ok((AdminSecretPlan::Withheld("not_v2_wire"), None));
    }
    // Fails closed if the local manifest is expired.
    let _pins = book.verified_member_pins_v2(target_group_id, now)?;
    let expires_at_unix = book
        .manifest_v2_expires_at_unix(target_group_id)
        .ok_or("stored group manifest has invalid expires_at")?;
    if now >= expires_at_unix {
        return Err("refusing --send-secrets: local group manifest is expired".into());
    }

    let active_crl = book.active_crl_v2(target_group_id);
    let is_revoked = |id: &str| {
        manifest.revoked_members.iter().any(|r| r == id)
            || active_crl.is_some_and(|crl| crl.revoked_devices.iter().any(|r| r == id))
    };
    if is_revoked(local_device_id) || is_revoked(&peer_device_id) {
        return Err("refusing --send-secrets: local root or target peer is revoked".into());
    }
    let local_is_root = manifest
        .roots
        .iter()
        .any(|r| r.device_id == local_device_id);
    let Some(local_member) = manifest
        .members
        .iter()
        .find(|m| m.device_id == local_device_id && m.mode == GroupMemberMode::Root)
    else {
        return Ok((AdminSecretPlan::Withheld("not_root"), Some(expires_at_unix)));
    };
    if !local_is_root {
        return Ok((AdminSecretPlan::Withheld("not_root"), Some(expires_at_unix)));
    }
    let local_member_static = decode_hash32(&local_member.static_pub, "local member static_pub")?;
    if !ct_eq_32(&local_member_static, local_static_pub) {
        return Err("refusing --send-secrets: local root static_pub mismatch".into());
    }

    let Some(rv_secrets) = book.secrets_v2(target_group_id) else {
        return Ok((
            AdminSecretPlan::Withheld("no_secrets"),
            Some(expires_at_unix),
        ));
    };
    if rv_secrets.seq() != manifest.seq {
        return Err(
            "refusing --send-secrets: held 0x0B secret seq does not match stored manifest seq"
                .into(),
        );
    }
    let Some(genesis_hash) = book.genesis_hash_v2(target_group_id) else {
        return Err("refusing --send-secrets: missing stored genesis_hash".into());
    };
    let Some(pinned_root_pubs) = book.pinned_root_pubs_v2(target_group_id) else {
        return Err("refusing --send-secrets: missing stored pinned root signing keys".into());
    };

    if let Some(m) = pushed.manifest {
        check_pushed_manifest_for_secret(
            m,
            manifest,
            genesis_hash,
            local_device_id,
            local_static_pub,
            &peer_device_id,
            &peer_entry.static_pub,
        )?;
    }
    if let Some(batch) = pushed.batch {
        for opening in &batch.epoch_manifests {
            let og = decode_hash32(&opening.genesis_hash, "epoch opening genesis_hash")?;
            if !ct_eq_32(&og, genesis_hash) {
                return Err(
                    "refusing --send-secrets: epoch batch opening genesis_hash mismatch".into(),
                );
            }
        }
        if let Some(tip) = batch.tip.as_ref() {
            check_pushed_manifest_for_secret(
                tip,
                manifest,
                genesis_hash,
                local_device_id,
                local_static_pub,
                &peer_device_id,
                &peer_entry.static_pub,
            )?;
        } else {
            return Err("refusing --send-secrets: epoch batch is missing tip manifest".into());
        }
    }
    if let Some(crl) = pushed.crl {
        let crl_genesis = decode_hash32(&crl.genesis_hash, "pushed CRL genesis_hash")?;
        if !ct_eq_32(&crl_genesis, genesis_hash) {
            return Err("refusing --send-secrets: pushed CRL genesis_hash mismatch".into());
        }
        if crl.revoked_devices.iter().any(|r| r == local_device_id) {
            return Err("refusing --send-secrets: pushed CRL revokes local root".into());
        }
        if crl.revoked_devices.iter().any(|r| r == &peer_device_id) {
            return Err("refusing --send-secrets: pushed CRL revokes target peer".into());
        }
        for grant in [
            pushed.grant,
            pushed.batch.and_then(|b| b.quorum_grant.as_ref()),
        ]
        .into_iter()
        .flatten()
        {
            if crl.revoked_nonces.iter().any(|n| n == &grant.nonce) {
                return Err(
                    "refusing --send-secrets: pushed CRL revokes target grant nonce".into(),
                );
            }
        }
    }

    if let Some(member) = manifest
        .members
        .iter()
        .find(|m| m.device_id == peer_device_id)
    {
        let member_static = decode_hash32(&member.static_pub, "member static_pub")?;
        if !ct_eq_32(&member_static, &peer_entry.static_pub) {
            return Err("refusing --send-secrets: target inline member static_pub mismatch".into());
        }
        let plan = match member.mode {
            GroupMemberMode::Root | GroupMemberMode::Mesh => AdminSecretPlan::Rendezvous {
                group_id: target_group_id.to_owned(),
                secrets: rv_secrets.clone(),
                expires_at_unix,
            },
            GroupMemberMode::Spoke | GroupMemberMode::Observer => {
                let edge_key = derive_edge_bootstrap(
                    rv_secrets.group_rendezvous_key(),
                    genesis_hash,
                    target_group_id,
                )?;
                let frame =
                    GroupEdgeBootstrapFrame::new(target_group_id, manifest.rv_seq, *edge_key)?;
                AdminSecretPlan::EdgeBootstrap {
                    frame,
                    expires_at_unix,
                }
            }
            GroupMemberMode::Operator => AdminSecretPlan::Withheld("r11_paired_operator"),
        };
        return Ok((plan, Some(expires_at_unix)));
    }

    let role = QuorumGrantVerifierRole::Hub {
        authenticated_remote_device_id: &peer_device_id,
        authenticated_remote_static_pub: &peer_entry.static_pub,
    };
    let mut verified_mode: Option<GroupMemberMode> = None;
    for candidate_grant in [
        pushed.grant,
        pushed.batch.and_then(|b| b.quorum_grant.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        let verified = verify_quorum_grant(
            candidate_grant,
            manifest,
            pinned_root_pubs,
            active_crl,
            role,
            now,
        )?;
        let mode = verified.grant().mode;
        if let Some(prev) = verified_mode
            && prev != mode
        {
            return Err("refusing --send-secrets: conflicting quorum grant modes".into());
        }
        verified_mode = Some(mode);
    }

    let plan = match verified_mode {
        // R11: never push 0x0F to a Roster-paired operator over an ordinary session.
        Some(GroupMemberMode::Operator) => AdminSecretPlan::Withheld("r11_paired_operator"),
        Some(GroupMemberMode::Spoke | GroupMemberMode::Observer) => {
            let edge_key = derive_edge_bootstrap(
                rv_secrets.group_rendezvous_key(),
                genesis_hash,
                target_group_id,
            )?;
            let frame = GroupEdgeBootstrapFrame::new(target_group_id, manifest.rv_seq, *edge_key)?;
            AdminSecretPlan::EdgeBootstrap {
                frame,
                expires_at_unix,
            }
        }
        Some(GroupMemberMode::Root | GroupMemberMode::Mesh) => {
            return Err("refusing --send-secrets: quorum grant cannot authorize hub mode".into());
        }
        None => AdminSecretPlan::Withheld("no_grant"),
    };
    Ok((plan, Some(expires_at_unix)))
}

fn resolve_push_target<'a>(
    roster: &'a Roster,
    peer: &str,
) -> Result<(&'a String, &'a RosterEntry), CoreError> {
    resolve_group_peer(
        roster,
        |e| e.device_id == peer || device_id(&e.static_pub) == peer,
        None,
    )
    .map_err(|err| match err {
        CoreError::PeerNotFound(_) => CoreError::PeerNotFound(peer.to_owned()),
        CoreError::PeerPending(_) => CoreError::PeerPending(peer.to_owned()),
        CoreError::PeerRevoked(_) => CoreError::PeerRevoked(peer.to_owned()),
        CoreError::IncompletePin(_) => CoreError::IncompletePin(peer.to_owned()),
        other => other,
    })
}

/// Whether two plans send the same key, for the same versions of the group.
fn same_secret(a: &AdminSecretPlan, b: &AdminSecretPlan) -> bool {
    match (a, b) {
        (
            AdminSecretPlan::Rendezvous { secrets: a, .. },
            AdminSecretPlan::Rendezvous { secrets: b, .. },
        ) => a.seq() == b.seq() && ct_eq_32(a.group_rendezvous_key(), b.group_rendezvous_key()),
        (
            AdminSecretPlan::EdgeBootstrap { frame: a, .. },
            AdminSecretPlan::EdgeBootstrap { frame: b, .. },
        ) => a.rv_seq == b.rv_seq && ct_eq_32(a.edge_bootstrap(), b.edge_bootstrap()),
        _ => false,
    }
}

/// Looks again at the target of a planned key, with the roster and group book as they are
/// now: opening the link takes time, and the target may have been revoked or removed or the
/// key replaced since.
fn recheck_admin_secret(
    roster: &Roster,
    book: &GroupBook,
    peer: &str,
    peer_static_pub: &[u8; 32],
    planned: &AdminSecretPlan,
    plan: impl FnOnce(&GroupBook, &RosterEntry) -> Result<AdminSecretPlan, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let (_, entry) = resolve_push_target(roster, peer)?;
    if entry.static_pub != *peer_static_pub {
        return Err("the key of the peer changed".into());
    }
    let group_id = match planned {
        AdminSecretPlan::Rendezvous { group_id, .. } => group_id,
        AdminSecretPlan::EdgeBootstrap { frame, .. } => &frame.group_id,
        AdminSecretPlan::None | AdminSecretPlan::Withheld(_) => return Ok(()),
    };
    let peer_device_id = device_id(peer_static_pub);
    let listed_revoked = book.manifest_v2(group_id).is_some_and(|manifest| {
        manifest.members.iter().any(|m| {
            m.device_id == peer_device_id
                && roster_revokes_member(
                    roster,
                    &m.device_id,
                    &m.static_pub,
                    &m.relay_pub,
                    &m.signing_pub_hash,
                )
        })
    });
    if listed_revoked {
        return Err(CoreError::PeerRevoked(peer.to_owned()).into());
    }
    match plan(book, entry)? {
        AdminSecretPlan::Withheld(reason) => {
            Err(format!("the key is now withheld: {reason}").into())
        }
        again if same_secret(planned, &again) => Ok(()),
        _ => Err("the group key changed while the link was open, run the command again".into()),
    }
}

fn push_admin_group_ids<'a>(
    manifest: Option<&'a GroupManifestV2>,
    batch: Option<&'a EpochBatch>,
    crl: Option<&'a QuorumRevocationList>,
    grant: Option<&'a QuorumGrant>,
) -> Vec<&'a str> {
    let mut ids = Vec::new();
    for id in [
        manifest.map(|m| m.group_id.as_str()),
        batch.map(|b| b.group_id.as_str()),
        crl.map(|c| c.group_id.as_str()),
        grant.map(|g| g.group_id.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

async fn push_admin(store: &StateStore, args: PushAdminArgs) -> Result<(), Box<dyn Error>> {
    if args.manifest_file.is_none()
        && args.epoch_batch_file.is_none()
        && args.crl_file.is_none()
        && args.grant_file.is_none()
    {
        return Err(
            "push-admin requires at least one of --manifest-file, --epoch-batch-file, --crl-file, or --grant-file"
                .into(),
        );
    }
    validate_explicit_p2p_args(&args.dial.p2p_args)?;
    validate_relay_auth_origins(&args.origins.relay_auth_origins)?;
    let relay_auth = resolve_relay_auth(&args.dial.relay_auth)?;

    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let local_static_pub = *identity.static_key().public_bytes();
    let roster = store.load_roster()?;
    let (roster_key, entry) = resolve_push_target(&roster, &args.peer)?;
    let roster_key = roster_key.clone();
    let peer_device_id = device_id(&entry.static_pub);
    let peer_entry: RosterEntry = entry.clone();

    let mut bundles: Vec<AdminBundle> = Vec::new();
    let manifest = match args.manifest_file.as_deref() {
        Some(path) => {
            let bytes = read_file_bytes(path, MAX_GROUP_V2_MANIFEST_LEN)?;
            let parsed = GroupManifestV2::from_wire_bytes(&bytes)?;
            let wire = parsed.to_wire_bytes()?;
            bundles.push(AdminBundle {
                kind: GroupBundleKind::ManifestV2,
                label: "manifest_v2",
                payload: wire,
            });
            Some(parsed)
        }
        None => None,
    };
    let batch = match args.epoch_batch_file.as_deref() {
        Some(path) => {
            let bytes = read_file_bytes(path, MAX_GROUP_V2_BUNDLE_LEN)?;
            let parsed = EpochBatch::from_wire_bytes(&bytes)?;
            let wire = parsed.to_wire_bytes()?;
            bundles.push(AdminBundle {
                kind: GroupBundleKind::EpochBatch,
                label: "epoch_batch",
                payload: wire,
            });
            Some(parsed)
        }
        None => None,
    };
    let crl = match args.crl_file.as_deref() {
        Some(path) => {
            let bytes = read_file_bytes(path, MAX_QUORUM_CRL_LEN)?;
            let parsed = QuorumRevocationList::from_wire_bytes(&bytes)?;
            let wire = parsed.to_wire_bytes()?;
            bundles.push(AdminBundle {
                kind: GroupBundleKind::QuorumCrl,
                label: "quorum_crl",
                payload: wire,
            });
            Some(parsed)
        }
        None => None,
    };
    let grant = match args.grant_file.as_deref() {
        Some(path) => {
            let bytes = read_file_bytes(path, MAX_QUORUM_GRANT_LEN)?;
            let parsed = QuorumGrant::from_wire_bytes(&bytes)?;
            let wire = parsed.to_wire_bytes()?;
            bundles.push(AdminBundle {
                kind: GroupBundleKind::QuorumGrant,
                label: "quorum_grant",
                payload: wire,
            });
            Some(parsed)
        }
        None => None,
    };

    let now = now_unix();
    let pushed = PushedBundles {
        manifest: manifest.as_ref(),
        batch: batch.as_ref(),
        crl: crl.as_ref(),
        grant: grant.as_ref(),
    };
    let plan_secret = |book: &GroupBook, entry: &RosterEntry, now: u64| {
        let group_ids =
            push_admin_group_ids(pushed.manifest, pushed.batch, pushed.crl, pushed.grant);
        if group_ids.len() != 1 {
            return Err("--send-secrets requires all pushed bundles to target one group_id".into());
        }
        plan_admin_secret(
            book,
            group_ids[0],
            &local_id,
            &local_static_pub,
            entry,
            &pushed,
            now,
        )
    };
    let (secret_plan, expires_at_unix) = if args.send_secrets {
        plan_secret(&store.load_group_book()?, &peer_entry, now)?
    } else {
        (AdminSecretPlan::None, None)
    };

    let candidates: Vec<(String, bool)> = if args.endpoints.is_empty() {
        peer_entry
            .routes
            .iter()
            .map(|r| (r.hint.clone(), false))
            .collect()
    } else {
        args.endpoints.iter().map(|e| (e.clone(), true)).collect()
    };
    if candidates.is_empty() {
        return Err("no --endpoint supplied and no stored routes for peer".into());
    }

    let use_v1 = peer_entry.min_wire_version <= 1 && peer_entry.v2_secrets.is_none();
    let v2_secrets = peer_entry.v2_secrets.as_ref();
    if !use_v1 && v2_secrets.is_none() {
        return Err("peer requires Wire v2 but lacks v2_secrets in roster".into());
    }
    let mailbox_secret = v2_secrets.map(|s| *s.mailbox_secret());
    let budget = Duration::from_secs(args.timeout.max(1));

    let mut stream = None;
    let mut last_err = None;
    for (hint, is_explicit) in &candidates {
        match tokio::time::timeout(
            budget,
            dial_admin_candidate(
                hint,
                *is_explicit,
                &args.dial,
                &args.origins,
                &relay_auth,
                mailbox_secret,
            ),
        )
        .await
        {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(err)) => last_err = Some(err.to_string()),
            Err(_) => last_err = Some(format!("dial timed out for {hint}")),
        }
    }
    let stream = stream.ok_or_else(|| {
        format!(
            "failed to reach peer {peer_device_id}: {}",
            last_err.unwrap_or_else(|| "no reachable candidate".to_owned())
        )
    })?;

    let roster_mutex = StdMutex::new(roster);
    let mut session = if use_v1 {
        AdminSession::V1(
            SessionDriver::connect_with_group_v2(
                stream,
                &identity,
                &roster_key,
                &roster_mutex,
                V1GroupV2Init::opt_in(),
                now,
            )
            .await?,
        )
    } else {
        let reconnect_secret = *v2_secrets
            .ok_or("missing v2_secrets for Wire v2 peer")?
            .reconnect_secret();
        AdminSession::V2(
            V2SessionDriver::connect_with_group_v2(
                stream,
                &identity,
                &roster_key,
                reconnect_secret,
                PaddingPolicy::v2_default(),
                &roster_mutex,
                V2GroupV2Init::opt_in(),
                now,
            )
            .await?,
        )
    };

    let mut sent_kinds = Vec::with_capacity(bundles.len());
    for bundle in &bundles {
        tokio::time::timeout(
            budget,
            session.send_bundle(bundle.kind, &bundle.payload, expires_at_unix),
        )
        .await
        .map_err(|_| format!("timed out sending {}", bundle.label))??;
        sent_kinds.push(bundle.label);
    }

    // Nothing that waits on the network may come between this look and the key.
    let mut refused = None;
    let secret_plan = match secret_plan {
        planned @ (AdminSecretPlan::Rendezvous { .. } | AdminSecretPlan::EdgeBootstrap { .. }) => {
            let looked = (|| {
                recheck_admin_secret(
                    &store.load_roster()?,
                    &store.load_group_book()?,
                    &args.peer,
                    &peer_entry.static_pub,
                    &planned,
                    |book, entry| Ok(plan_secret(book, entry, now_unix())?.0),
                )
            })();
            match looked {
                Ok(()) => planned,
                Err(err) => {
                    refused = Some(err.to_string());
                    AdminSecretPlan::None
                }
            }
        }
        other => other,
    };

    let (sent_secret, secret_kind, secret_withheld) = match secret_plan {
        AdminSecretPlan::None => (false, None, None),
        AdminSecretPlan::Withheld(reason) => (false, None, Some(reason)),
        AdminSecretPlan::Rendezvous {
            group_id,
            secrets,
            expires_at_unix,
        } => {
            tokio::time::timeout(
                budget,
                session.send_rendezvous(&secrets, &group_id, expires_at_unix),
            )
            .await
            .map_err(|_| "timed out sending group rendezvous secret")??;
            (true, Some("rendezvous"), None)
        }
        AdminSecretPlan::EdgeBootstrap {
            frame,
            expires_at_unix,
        } => {
            tokio::time::timeout(budget, session.send_edge_bootstrap(&frame, expires_at_unix))
                .await
                .map_err(|_| "timed out sending edge bootstrap secret")??;
            (true, Some("edge_bootstrap"), None)
        }
    };

    let raw_cookie = random_bytes::<8>()?;
    let cookie = u64::from_be_bytes(raw_cookie).max(1);
    let mut ping_roster = roster_mutex
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ping = session.ping_pong(&mut ping_roster, cookie, budget).await;
    session.close().await;
    if let Some(why) = refused {
        let before = sent_kinds.join(", ");
        return Err(format!("push-admin: no group key sent (sent before: {before}): {why}").into());
    }
    if let Err(err) = ping {
        return Err(format!(
            "peer confirmation ping failed after sending {sent_kinds:?} (sent_secret={sent_secret}): {err}"
        )
        .into());
    }
    eprintln!(
        "push-admin: sent, not confirmed as accepted: the receiving device does not answer. Run \
         `tendril group v2 show <group_id>` there to see what it stored"
    );

    let mut out = serde_json::json!({
        "peer_device_id": peer_device_id,
        "delivered": true,
        "sent_kinds": sent_kinds,
        "sent_secret": sent_secret,
    });
    if let Some(kind) = secret_kind {
        out["secret_kind"] = serde_json::Value::String(kind.to_owned());
    }
    if let Some(reason) = secret_withheld {
        out["secret_withheld"] = serde_json::Value::String(reason.to_owned());
    }
    print_json_line(&out);
    Ok(())
}

fn list(store: &StateStore) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let book = store.load_group_book()?;
    let groups: Vec<serde_json::Value> = book
        .group_v2_ids()
        .into_iter()
        .filter_map(|id| {
            let m = book.manifest_v2(&id)?;
            let crl = book.active_crl_v2(&id);
            Some(serde_json::json!({
                "group_id": m.group_id,
                "genesis_hash": m.genesis_hash,
                "name": m.name,
                "root_epoch": m.root_epoch,
                "seq": m.seq,
                "rv_seq": m.rv_seq,
                "min_wire_version": m.min_wire_version,
                "threshold": m.threshold,
                "roots": m.roots.len(),
                "members": m.members.len(),
                "revoked": m.revoked_members.len(),
                "local_mode": local_mode_label(&book, &id, &local_id),
                "has_local_grant": book.local_grant_v2(&id).is_some(),
                "expires_at": m.expires_at,
                "crl_epoch": crl.map(|c| c.root_epoch),
                "crl_seq": crl.map(|c| c.seq),
            }))
        })
        .collect();
    print_json_line(&serde_json::json!({ "groups": groups }));
    Ok(())
}

pub(crate) fn show(store: &StateStore, group_id: &str) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let local_id = identity.device_id();
    let book = store.load_group_book()?;
    let manifest = book
        .manifest_v2(group_id)
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    let mut out = serde_json::json!({
        "group_id": manifest.group_id,
        "genesis_hash": manifest.genesis_hash,
        "local_mode": local_mode_label(&book, group_id, &local_id),
        "rendezvous_seq": book.secrets_v2(group_id).map(V2GroupSecrets::seq),
        "edge_bootstrap_rv_seq": book.edge_secrets_v2(group_id).map(V2EdgeSecrets::rv_seq),
        "manifest": manifest,
        "active_crl": book.active_crl_v2(group_id),
        "local_grant": book.local_grant_v2(group_id),
    });
    count_places_left(&mut out, manifest);
    print_json_line(&out);
    Ok(())
}

fn pins(store: &StateStore, group_id: &str) -> Result<(), Box<dyn Error>> {
    let book = store.load_group_book()?;
    let verified = book.verified_member_pins_v2(group_id, now_unix())?;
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
    print_json_line(&serde_json::json!({
        "group_id": group_id,
        "pins": pins,
    }));
    Ok(())
}

fn forget(store: &StateStore, group_id: &str) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    group_v2_forget(store, &identity.device_id(), group_id)?;
    print_json_line(&serde_json::json!({
        "group_id": group_id,
        "forgotten": true,
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendril_core::group_v2::{
        GroupManifestV2Unsigned, GroupMemberV2, GroupRootV2, QuorumGrantUnsigned,
        SIG_SCHEME_HYBRID_V1, edge_bootstrap_hash_b64url, rendezvous_key_hash_b64url,
        sign_manifest_share,
    };
    use tendril_core::roster::RosterEntry;
    use tendril_runtime::default_group_caps;

    fn make_entry(id: &EndpointIdentity) -> RosterEntry {
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                id.device_id(),
                "peer".to_owned(),
                *id.static_key().public_bytes(),
                Some(id.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .expect("insert peer")
            .clone()
    }

    fn book_with(
        root: &EndpointIdentity,
        unsigned: GroupManifestV2Unsigned,
        gh: [u8; 32],
        secrets: Option<&V2GroupSecrets>,
        now: u64,
    ) -> GroupBook {
        let gid = unsigned.group_id.clone();
        let share = sign_manifest_share(&unsigned, &root.device_id(), root.signing_key())
            .expect("sign manifest");
        let manifest = assemble_quorum_manifest(unsigned, vec![share]).expect("assemble manifest");
        let mut book = GroupBook::new();
        book.register_pinned_genesis_hash(gh, None).expect("pin");
        book.ingest_group_manifest_v2(
            &manifest,
            &root.device_id(),
            root.static_key().public_bytes(),
            now,
            None,
            None,
        )
        .expect("ingest");
        if let Some(s) = secrets {
            book.install_secrets_v2(
                &gid,
                &root.device_id(),
                &root.device_id(),
                root.static_key().public_bytes(),
                s.clone(),
                now,
            )
            .expect("install secrets");
        }
        book
    }

    fn init_group_with_members(
        root: &EndpointIdentity,
        min_wire_version: u8,
        members_extra: Vec<GroupMemberV2>,
        install_secret: bool,
        now: u64,
    ) -> (GroupBook, String, [u8; 32], Option<V2GroupSecrets>) {
        let salt = random_bytes::<16>().expect("salt");
        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&salt),
            threshold: 1,
            initial_roots: vec![tendril_core::group_v2::GenesisRoot {
                device_id: root.device_id(),
                signing_pub_hash: b64url_encode(&root.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).expect("genesis hash");
        let gid = group_id_from_genesis_hash(&gh);
        let (rv_seq, secrets, rv_hash, edge_hash) = if min_wire_version == 2 {
            let s = V2GroupSecrets::generate(1).expect("secrets");
            let edge_key =
                derive_edge_bootstrap(s.group_rendezvous_key(), &gh, &gid).expect("edge key");
            let rvh = rendezvous_key_hash_b64url(&gid, s.group_rendezvous_key()).expect("rv hash");
            let eh = edge_bootstrap_hash_b64url(&gid, &edge_key).expect("edge hash");
            (1, Some(s), Some(rvh), Some(eh))
        } else {
            (0, None, None, None)
        };
        let mut members = vec![GroupMemberV2::new(
            root.static_key().public_bytes(),
            "root",
            GroupMemberMode::Root,
            root.signing_key().public_key(),
            Vec::new(),
            default_group_caps(&gid),
        )];
        members.extend(members_extra);
        members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let unsigned = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "unit".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq,
            min_wire_version,
            ts: tendril_runtime::format_rfc3339_utc(now),
            expires_at: tendril_runtime::format_rfc3339_utc(now + 3600),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: root.device_id(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(std::collections::BTreeMap::from([(
                root.device_id(),
                root.signing_key().public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: rv_hash,
            edge_bootstrap_hash: edge_hash,
            members,
            revoked_members: Vec::new(),
        };
        let installed = secrets.as_ref().filter(|_| install_secret);
        let book = book_with(root, unsigned, gh, installed, now);
        (book, gid, gh, secrets)
    }

    #[test]
    fn plan_admin_secret_populates_all_withheld_reasons() {
        let now = 1_700_000_000;
        let root = EndpointIdentity::generate().expect("root");
        let peer = EndpointIdentity::generate().expect("peer");
        let peer_entry = make_entry(&peer);
        let empty = PushedBundles {
            manifest: None,
            batch: None,
            crl: None,
            grant: None,
        };

        // 1. not_v2_wire
        let (v1_book, v1_gid, _, _) = init_group_with_members(&root, 1, Vec::new(), false, now);
        let (plan, _) = plan_admin_secret(
            &v1_book,
            &v1_gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            &peer_entry,
            &empty,
            now,
        )
        .expect("v1 plan");
        assert!(matches!(plan, AdminSecretPlan::Withheld("not_v2_wire")));

        // 2. not_root (non-root peer inspecting a group)
        let (book_nr, gid_nr, _, _) = init_group_with_members(&root, 2, Vec::new(), true, now);
        let (plan, _) = plan_admin_secret(
            &book_nr,
            &gid_nr,
            &peer.device_id(),
            peer.static_key().public_bytes(),
            &peer_entry,
            &empty,
            now,
        )
        .expect("not_root plan");
        assert!(matches!(plan, AdminSecretPlan::Withheld("not_root")));

        // 3. no_secrets
        let (book_ns, gid_ns, _, _) = init_group_with_members(&root, 2, Vec::new(), false, now);
        let (plan, _) = plan_admin_secret(
            &book_ns,
            &gid_ns,
            &root.device_id(),
            root.static_key().public_bytes(),
            &peer_entry,
            &empty,
            now,
        )
        .expect("no_secrets plan");
        assert!(matches!(plan, AdminSecretPlan::Withheld("no_secrets")));

        // 4. no_grant
        let (book_ng, gid_ng, gh_ng, _) = init_group_with_members(&root, 2, Vec::new(), true, now);
        let (plan, _) = plan_admin_secret(
            &book_ng,
            &gid_ng,
            &root.device_id(),
            root.static_key().public_bytes(),
            &peer_entry,
            &empty,
            now,
        )
        .expect("no_grant plan");
        assert!(matches!(plan, AdminSecretPlan::Withheld("no_grant")));

        // 5. r11_paired_operator
        let op_grant_u = QuorumGrantUnsigned {
            v: GROUP_V2_VERSION,
            group_id: gid_ng.clone(),
            genesis_hash: b64url_encode(&gh_ng),
            root_epoch: 1,
            subject: peer.device_id(),
            mode: GroupMemberMode::Operator,
            subject_static_pub: b64url_encode(peer.static_key().public_bytes()),
            caps: default_group_caps(&gid_ng),
            not_before: tendril_runtime::format_rfc3339_utc(now - 10),
            not_after: tendril_runtime::format_rfc3339_utc(now + 3600),
            nonce: b64url_encode(&random_bytes::<16>().expect("nonce")),
        };
        let op_sig = sign_quorum_grant(&op_grant_u, &root.device_id(), root.signing_key())
            .expect("sign operator grant");
        let op_grant = assemble_quorum_grant(op_grant_u, vec![op_sig]).expect("assemble grant");
        let pushed_op = PushedBundles {
            manifest: None,
            batch: None,
            crl: None,
            grant: Some(&op_grant),
        };
        let (plan, _) = plan_admin_secret(
            &book_ng,
            &gid_ng,
            &root.device_id(),
            root.static_key().public_bytes(),
            &peer_entry,
            &pushed_op,
            now,
        )
        .expect("r11 plan");
        assert!(matches!(
            plan,
            AdminSecretPlan::Withheld("r11_paired_operator")
        ));
    }

    #[test]
    fn recheck_admin_secret_wants_the_target_still_allowed() {
        let now = 1_700_000_000;
        let [root, peer, old] = [(); 3].map(|()| EndpointIdentity::generate().expect("identity"));
        // The group lists the peer with a signing key that the roster does not pin for it.
        let member = GroupMemberV2::new(
            peer.static_key().public_bytes(),
            "mesh",
            GroupMemberMode::Mesh,
            old.signing_key().public_key(),
            Vec::new(),
            Vec::new(),
        );
        let (book, gid, gh, _) = init_group_with_members(&root, 2, vec![member], true, now);
        let mut roster = Roster::new();
        for (label, id) in [("peer", &peer), ("old", &old)] {
            roster
                .insert_pinned_host(
                    id.device_id(),
                    label.to_owned(),
                    *id.static_key().public_bytes(),
                    Some(id.signing_key().public_key().clone()),
                    0,
                    Vec::new(),
                )
                .expect("insert");
        }
        let empty = PushedBundles {
            manifest: None,
            batch: None,
            crl: None,
            grant: None,
        };
        let plan = |book: &GroupBook, entry: &RosterEntry| {
            let local = root.static_key().public_bytes();
            plan_admin_secret(book, &gid, &root.device_id(), local, entry, &empty, now)
                .map(|(plan, _)| plan)
        };
        let planned = plan(&book, &make_entry(&peer)).expect("plan");
        assert!(matches!(planned, AdminSecretPlan::Rendezvous { .. }));
        let look_as = |roster: &Roster, book: &GroupBook, target: &EndpointIdentity| {
            let target = target.static_key().public_bytes();
            recheck_admin_secret(roster, book, &peer.device_id(), target, &planned, plan)
                .map_err(|err| err.to_string())
        };
        let look = |roster: &Roster, book: &GroupBook| look_as(roster, book, &peer);
        assert_eq!(look(&roster, &book), Ok(()));

        // The link was opened with a static key that the roster no longer has for the peer.
        let why = look_as(&roster, &book, &old).expect_err("static key changed");
        assert!(why.contains("key of the peer changed"), "{why}");

        // The same group and key sequence, with another key.
        let other = V2GroupSecrets::generate(1).expect("secrets");
        let edge = derive_edge_bootstrap(other.group_rendezvous_key(), &gh, &gid).expect("edge");
        let mut unsigned = book.manifest_v2(&gid).expect("manifest").unsigned();
        unsigned.rendezvous_key_hash =
            Some(rendezvous_key_hash_b64url(&gid, other.group_rendezvous_key()).expect("hash"));
        unsigned.edge_bootstrap_hash =
            Some(edge_bootstrap_hash_b64url(&gid, &edge).expect("edge hash"));
        let replaced = book_with(&root, unsigned, gh, Some(&other), now);
        let why = look(&roster, &replaced).expect_err("key replaced");
        assert!(why.contains("group key changed"), "{why}");

        roster.revoke_peer(&old.device_id()).expect("revoke");
        let why = look(&roster, &book).expect_err("listed key revoked");
        assert!(why.contains("revoked"), "{why}");
    }
}
