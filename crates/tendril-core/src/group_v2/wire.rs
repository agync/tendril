//! Wire framing, `SessionHello` extensions, and session reassembly state for groups v2.

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::group::{GROUP_ID_LEN, is_valid_group_id};

use super::batch::{EpochBatch, GroupSyncSummary};
use super::crl::QuorumRevocationList;
use super::crypto::V2EdgeSecrets;
use super::grant::QuorumGrant;
use super::types::{
    BUNDLE_REASSEMBLY_TIMEOUT_SECS, GROUP_EDGE_BOOTSTRAP_FRAME_LEN, GroupManifestV2,
    GroupMemberMode, MAX_BUNDLE_CHUNK_PAYLOAD, MAX_BUNDLE_CHUNKS, MAX_BUNDLE_COMPLETIONS_PER_10S,
    MAX_GROUP_SYNC_SUMMARY_LEN, MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_SEQ, MIN_NON_FINAL_CHUNK_LEN,
};

/// Binary header size for each `0x0E GROUP_BUNDLE` chunk (`4 + 1 + 4 + 2 + 2`).
pub const BUNDLE_CHUNK_HEADER_LEN: usize = 13;

/// Reassembly timeout in milliseconds for an incomplete `0x0E GROUP_BUNDLE` (`10 s`).
pub const BUNDLE_REASSEMBLY_TIMEOUT_MS: u64 = BUNDLE_REASSEMBLY_TIMEOUT_SECS * 1_000;

/// Rolling rate-limit window in milliseconds for `0x0E` completions and `0x04` grant refreshes.
pub const BUNDLE_RATE_WINDOW_MS: u64 = 10_000;

/// Sender rolling rate-limit window in milliseconds (`1 s` margin over [`BUNDLE_RATE_WINDOW_MS`]).
pub const BUNDLE_TX_RATE_WINDOW_MS: u64 = BUNDLE_RATE_WINDOW_MS + 1_000;

/// Maximum incremental initial allocation for a reassembly buffer (`64 KiB`).
const BUNDLE_PREALLOC_CAP: usize = 65_536;

/// Combined Wire v2 overhead (`4` bytes `0x09 PADDED` + `13` bytes `0x0E` header).
const PADDED_BUNDLE_OVERHEAD: usize = 4 + BUNDLE_CHUNK_HEADER_LEN;

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn check_v2_seq(seq: u64, what: &str) -> Result<(), CoreError> {
    if (1..=MAX_GROUP_V2_SEQ).contains(&seq) {
        Ok(())
    } else {
        Err(invalid(format!("{what} must be in 1..=2^53-1")))
    }
}

/// Single entry of `SessionHello.groups_v2` (`spec/groups-v2.md` Section 7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSeqV2 {
    pub group_id: String,
    pub seq: u64,
    pub root_epoch: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub crl_epoch: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub crl_seq: Option<u64>,
}

impl GroupSeqV2 {
    /// Validates `group_id`, `seq`, `root_epoch`, and paired optional CRL coordinates.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !is_valid_group_id(&self.group_id) {
            return Err(invalid("malformed groups_v2 group_id"));
        }
        check_v2_seq(self.seq, "groups_v2 seq")?;
        check_v2_seq(self.root_epoch, "groups_v2 root_epoch")?;
        if self.crl_epoch.is_some() != self.crl_seq.is_some() {
            return Err(invalid(
                "groups_v2 crl_epoch and crl_seq must appear together",
            ));
        }
        if let (Some(crl_epoch), Some(crl_seq)) = (self.crl_epoch, self.crl_seq) {
            check_v2_seq(crl_epoch, "groups_v2 crl_epoch")?;
            check_v2_seq(crl_seq, "groups_v2 crl_seq")?;
        }
        Ok(())
    }
}

/// Decoded `0x0F GROUP_EDGE_BOOTSTRAP` payload (`60` bytes, zeroized on drop, redacted in `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GroupEdgeBootstrapFrame {
    #[zeroize(skip)]
    pub group_id: String,
    #[zeroize(skip)]
    pub rv_seq: u64,
    edge_bootstrap: [u8; 32],
}

impl GroupEdgeBootstrapFrame {
    /// Constructs a validated `0x0F GROUP_EDGE_BOOTSTRAP` frame.
    pub fn new(
        group_id: impl Into<String>,
        rv_seq: u64,
        edge_bootstrap: [u8; 32],
    ) -> Result<Self, CoreError> {
        let group_id = group_id.into();
        if !is_valid_group_id(&group_id) {
            return Err(invalid("malformed group_id in edge bootstrap frame"));
        }
        check_v2_seq(rv_seq, "edge bootstrap rv_seq")?;
        Ok(Self {
            group_id,
            rv_seq,
            edge_bootstrap,
        })
    }

    #[must_use]
    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    #[must_use]
    pub const fn rv_seq(&self) -> u64 {
        self.rv_seq
    }

    #[must_use]
    pub const fn edge_bootstrap(&self) -> &[u8; 32] {
        &self.edge_bootstrap
    }

    #[must_use]
    pub const fn secrets(&self) -> V2EdgeSecrets {
        V2EdgeSecrets::new(self.edge_bootstrap, self.rv_seq)
    }
}

impl PartialEq for GroupEdgeBootstrapFrame {
    fn eq(&self, other: &Self) -> bool {
        self.group_id == other.group_id
            && self.rv_seq == other.rv_seq
            && bool::from(self.edge_bootstrap.ct_eq(&other.edge_bootstrap))
    }
}

impl Eq for GroupEdgeBootstrapFrame {}

impl fmt::Debug for GroupEdgeBootstrapFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupEdgeBootstrapFrame")
            .field("group_id", &self.group_id)
            .field("rv_seq", &self.rv_seq)
            .field("edge_bootstrap", &"<redacted>")
            .finish()
    }
}

/// Encodes `20 B ASCII group_id || 8 B uint64_be rv_seq || 32 B edge_bootstrap` (60 bytes).
pub fn encode_group_edge_bootstrap_frame(
    frame: &GroupEdgeBootstrapFrame,
) -> Result<Zeroizing<[u8; GROUP_EDGE_BOOTSTRAP_FRAME_LEN]>, CoreError> {
    if !is_valid_group_id(&frame.group_id) {
        return Err(invalid("malformed group_id in edge bootstrap frame"));
    }
    check_v2_seq(frame.rv_seq, "edge bootstrap rv_seq")?;
    let mut out = Zeroizing::new([0u8; GROUP_EDGE_BOOTSTRAP_FRAME_LEN]);
    out[..GROUP_ID_LEN].copy_from_slice(frame.group_id.as_bytes());
    out[GROUP_ID_LEN..GROUP_ID_LEN + 8].copy_from_slice(&frame.rv_seq.to_be_bytes());
    out[GROUP_ID_LEN + 8..].copy_from_slice(&frame.edge_bootstrap);
    Ok(out)
}

/// Strictly decodes a 60-byte `0x0F GROUP_EDGE_BOOTSTRAP` payload.
pub fn decode_group_edge_bootstrap_frame(
    payload: &[u8],
) -> Result<GroupEdgeBootstrapFrame, CoreError> {
    if payload.len() != GROUP_EDGE_BOOTSTRAP_FRAME_LEN {
        return Err(CoreError::InvalidInnerFramePayload(
            "GROUP_EDGE_BOOTSTRAP payload must be exactly 60 bytes",
        ));
    }
    let group_id = std::str::from_utf8(&payload[..GROUP_ID_LEN])
        .map_err(|_| invalid("edge bootstrap group_id is not ASCII"))?;
    if !is_valid_group_id(group_id) {
        return Err(invalid("malformed group_id in edge bootstrap frame"));
    }
    let mut rv_seq_bytes = [0u8; 8];
    rv_seq_bytes.copy_from_slice(&payload[GROUP_ID_LEN..GROUP_ID_LEN + 8]);
    let rv_seq = u64::from_be_bytes(rv_seq_bytes);
    check_v2_seq(rv_seq, "edge bootstrap rv_seq")?;
    let mut edge_bootstrap = Zeroizing::new([0u8; 32]);
    edge_bootstrap.copy_from_slice(&payload[GROUP_ID_LEN + 8..]);
    Ok(GroupEdgeBootstrapFrame {
        group_id: group_id.to_string(),
        rv_seq,
        edge_bootstrap: *edge_bootstrap,
    })
}

/// Artifact tag carried inside `0x0E GROUP_BUNDLE` chunk headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GroupBundleKind {
    ManifestV2 = 0x01,
    EpochBatch = 0x02,
    QuorumCrl = 0x03,
    QuorumGrant = 0x04,
    GroupSyncSummary = 0x05,
}

impl TryFrom<u8> for GroupBundleKind {
    type Error = CoreError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::ManifestV2),
            0x02 => Ok(Self::EpochBatch),
            0x03 => Ok(Self::QuorumCrl),
            0x04 => Ok(Self::QuorumGrant),
            0x05 => Ok(Self::GroupSyncSummary),
            _ => Err(CoreError::InvalidInnerFramePayload(
                "unknown GROUP_BUNDLE kind",
            )),
        }
    }
}

/// Decoded, unverified artifact reassembled from a `0x0E GROUP_BUNDLE` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBundleArtifact {
    ManifestV2(Box<GroupManifestV2>),
    EpochBatch(Box<EpochBatch>),
    QuorumCrl(Box<QuorumRevocationList>),
    QuorumGrant(Box<QuorumGrant>),
    GroupSyncSummary(GroupSyncSummary),
}

impl GroupBundleArtifact {
    #[must_use]
    pub const fn kind(&self) -> GroupBundleKind {
        match self {
            Self::ManifestV2(_) => GroupBundleKind::ManifestV2,
            Self::EpochBatch(_) => GroupBundleKind::EpochBatch,
            Self::QuorumCrl(_) => GroupBundleKind::QuorumCrl,
            Self::QuorumGrant(_) => GroupBundleKind::QuorumGrant,
            Self::GroupSyncSummary(_) => GroupBundleKind::GroupSyncSummary,
        }
    }

    #[must_use]
    pub fn group_id(&self) -> &str {
        match self {
            Self::ManifestV2(m) => &m.group_id,
            Self::EpochBatch(b) => &b.group_id,
            Self::QuorumCrl(c) => &c.group_id,
            Self::QuorumGrant(g) => &g.group_id,
            Self::GroupSyncSummary(s) => &s.group_id,
        }
    }
}

/// Splits `payload` into `0x0E GROUP_BUNDLE` chunk payloads with 13-byte big-endian headers.
pub fn chunk_group_bundle(
    bundle_id: u32,
    kind: GroupBundleKind,
    payload: &[u8],
    max_bucket: Option<usize>,
) -> Result<Vec<Vec<u8>>, CoreError> {
    if bundle_id == 0 {
        return Err(CoreError::InvalidInnerFramePayload(
            "GROUP_BUNDLE bundle_id must be >= 1",
        ));
    }
    if payload.is_empty() {
        return Err(CoreError::InvalidInnerFramePayload(
            "GROUP_BUNDLE payload must be non-empty",
        ));
    }
    if payload.len() > MAX_GROUP_V2_BUNDLE_LEN {
        return Err(CoreError::GroupBundleTooLarge {
            len: payload.len(),
            max: MAX_GROUP_V2_BUNDLE_LEN,
        });
    }
    if kind == GroupBundleKind::GroupSyncSummary && payload.len() > MAX_GROUP_SYNC_SUMMARY_LEN {
        return Err(CoreError::GroupBundleTooLarge {
            len: payload.len(),
            max: MAX_GROUP_SYNC_SUMMARY_LEN,
        });
    }

    let max_chunk = match max_bucket {
        Some(bucket) => {
            if bucket <= PADDED_BUNDLE_OVERHEAD {
                return Err(CoreError::FrameTooLarge {
                    len: PADDED_BUNDLE_OVERHEAD + 1,
                    max: bucket,
                });
            }
            let cap = MAX_BUNDLE_CHUNK_PAYLOAD.min(bucket - PADDED_BUNDLE_OVERHEAD);
            if payload.len() > cap && cap < MIN_NON_FINAL_CHUNK_LEN {
                return Err(CoreError::GroupBundleTooLarge {
                    len: payload.len(),
                    max: cap,
                });
            }
            cap
        }
        None => MAX_BUNDLE_CHUNK_PAYLOAD,
    };

    let total_chunks = payload.len().div_ceil(max_chunk);
    if total_chunks > MAX_BUNDLE_CHUNKS {
        return Err(CoreError::GroupBundleTooLarge {
            len: total_chunks,
            max: MAX_BUNDLE_CHUNKS,
        });
    }

    let total_len_u32 =
        u32::try_from(payload.len()).map_err(|_| CoreError::GroupBundleTooLarge {
            len: payload.len(),
            max: MAX_GROUP_V2_BUNDLE_LEN,
        })?;
    let total_chunks_u16 =
        u16::try_from(total_chunks).map_err(|_| CoreError::GroupBundleTooLarge {
            len: total_chunks,
            max: MAX_BUNDLE_CHUNKS,
        })?;

    let mut out = Vec::with_capacity(total_chunks);
    for (idx, slice) in payload.chunks(max_chunk).enumerate() {
        let idx_u16 = u16::try_from(idx).map_err(|_| CoreError::GroupBundleTooLarge {
            len: idx + 1,
            max: MAX_BUNDLE_CHUNKS,
        })?;
        let mut frame = Vec::with_capacity(BUNDLE_CHUNK_HEADER_LEN + slice.len());
        frame.extend_from_slice(&bundle_id.to_be_bytes());
        frame.push(kind as u8);
        frame.extend_from_slice(&total_len_u32.to_be_bytes());
        frame.extend_from_slice(&idx_u16.to_be_bytes());
        frame.extend_from_slice(&total_chunks_u16.to_be_bytes());
        frame.extend_from_slice(slice);
        out.push(frame);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct InflightBundle {
    bundle_id: u32,
    kind: GroupBundleKind,
    total_len: usize,
    total_chunks: u16,
    next_chunk_idx: u16,
    started_at_ms: u64,
    bytes_seen: usize,
    dropping: bool,
    buf: Vec<u8>,
}

const fn is_edge_mode(mode: Option<GroupMemberMode>) -> bool {
    matches!(
        mode,
        Some(GroupMemberMode::Spoke | GroupMemberMode::Observer | GroupMemberMode::Operator)
    )
}

const fn is_hub_mode(mode: Option<GroupMemberMode>) -> bool {
    matches!(mode, Some(GroupMemberMode::Root | GroupMemberMode::Mesh))
}

/// Per-session state tracking groups-v2 negotiation, mode bindings, `0x0E` reassembly, and limits.
#[derive(Debug, Clone)]
pub struct GroupV2SessionState {
    is_initiator: bool,
    group_v2_supported: bool,
    bound_group_id: Option<String>,
    local_mode: Option<GroupMemberMode>,
    peer_mode: Option<GroupMemberMode>,
    sync_summary_received: bool,
    sync_summary_sent: bool,
    inflight: Option<InflightBundle>,
    rx_completions_ms: Vec<u64>,
    last_grant_ms: Option<u64>,
    next_tx_bundle_id: u32,
    tx_completions_ms: Vec<u64>,
}

impl GroupV2SessionState {
    /// Creates an empty groups-v2 session tracker for the given endpoint role.
    #[must_use]
    pub const fn new(is_initiator: bool) -> Self {
        Self {
            is_initiator,
            group_v2_supported: false,
            bound_group_id: None,
            local_mode: None,
            peer_mode: None,
            sync_summary_received: false,
            sync_summary_sent: false,
            inflight: None,
            rx_completions_ms: Vec::new(),
            last_grant_ms: None,
            next_tx_bundle_id: 1,
            tx_completions_ms: Vec::new(),
        }
    }

    /// Binds or clears the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &mut self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.bound_group_id = group_id;
        self.local_mode = local_mode;
        self.peer_mode = peer_mode;
    }

    /// Records whether groups-v2 framing was negotiated for this session.
    pub fn set_group_v2_supported(&mut self, supported: bool) {
        self.group_v2_supported = supported;
    }

    #[must_use]
    pub const fn supports_group_v2(&self) -> bool {
        self.group_v2_supported
    }

    #[must_use]
    pub fn bound_group_id(&self) -> Option<&str> {
        self.bound_group_id.as_deref()
    }

    /// Rejects a `0x0B GROUP_RENDEZVOUS` frame whose `group_id` mismatches a bound session.
    pub fn check_bound_rendezvous_group(&self, frame_group_id: &str) -> Result<(), CoreError> {
        if let Some(ref bound) = self.bound_group_id
            && frame_group_id != bound
        {
            return Err(CoreError::GroupUnauthorized(
                "GROUP_RENDEZVOUS group_id does not match bound session".into(),
            ));
        }
        Ok(())
    }

    /// Rejects a `0x0F GROUP_EDGE_BOOTSTRAP` frame whose `group_id` mismatches a bound session.
    pub fn check_bound_edge_bootstrap_group(&self, frame_group_id: &str) -> Result<(), CoreError> {
        if let Some(ref bound) = self.bound_group_id
            && frame_group_id != bound
        {
            return Err(CoreError::GroupUnauthorized(
                "GROUP_EDGE_BOOTSTRAP group_id does not match bound session".into(),
            ));
        }
        Ok(())
    }

    /// Drops an incomplete in-flight `0x0E` bundle and errors once [`BUNDLE_REASSEMBLY_TIMEOUT_MS`] elapses.
    pub fn check_timeout(&mut self, now_ms: u64) -> Result<(), CoreError> {
        if let Some(ref inflight) = self.inflight
            && now_ms.saturating_sub(inflight.started_at_ms) >= BUNDLE_REASSEMBLY_TIMEOUT_MS
        {
            self.inflight = None;
            return Err(CoreError::GroupBundleTimeout);
        }
        Ok(())
    }

    fn check_rx_mode(&self, kind: GroupBundleKind) -> Result<(), CoreError> {
        if self.bound_group_id.is_none() {
            return if kind == GroupBundleKind::GroupSyncSummary {
                Err(CoreError::GroupModeDenied(
                    "GroupSyncSummary disallowed on unbound session".into(),
                ))
            } else {
                Ok(())
            };
        }
        match kind {
            GroupBundleKind::ManifestV2
            | GroupBundleKind::EpochBatch
            | GroupBundleKind::QuorumCrl => {
                if !is_hub_mode(self.peer_mode) {
                    return Err(CoreError::GroupModeDenied(
                        "bundle kind requires root or mesh sender".into(),
                    ));
                }
            }
            GroupBundleKind::QuorumGrant => {
                let valid_pair = (is_hub_mode(self.local_mode) && is_edge_mode(self.peer_mode))
                    || (is_edge_mode(self.local_mode) && is_hub_mode(self.peer_mode));
                if !valid_pair {
                    return Err(CoreError::GroupModeDenied(
                        "QuorumGrant refresh requires hub <-> edge modes".into(),
                    ));
                }
            }
            GroupBundleKind::GroupSyncSummary => {
                if !is_hub_mode(self.local_mode) || !is_hub_mode(self.peer_mode) {
                    return Err(CoreError::GroupModeDenied(
                        "GroupSyncSummary requires root or mesh modes".into(),
                    ));
                }
                if !self.is_initiator {
                    return Err(CoreError::GroupModeDenied(
                        "GroupSyncSummary is responder to initiator only".into(),
                    ));
                }
                if self.sync_summary_received {
                    return Err(CoreError::ProtocolViolation(
                        "duplicate GroupSyncSummary on session",
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_tx_mode(&self, kind: GroupBundleKind) -> Result<(), CoreError> {
        if self.bound_group_id.is_none() {
            return if kind == GroupBundleKind::GroupSyncSummary {
                Err(CoreError::GroupModeDenied(
                    "GroupSyncSummary disallowed on unbound session".into(),
                ))
            } else {
                Ok(())
            };
        }
        match kind {
            GroupBundleKind::ManifestV2
            | GroupBundleKind::EpochBatch
            | GroupBundleKind::QuorumCrl => {
                if !is_hub_mode(self.local_mode) {
                    return Err(CoreError::GroupModeDenied(
                        "bundle kind requires root or mesh sender".into(),
                    ));
                }
            }
            GroupBundleKind::QuorumGrant => {
                let valid_pair = (is_hub_mode(self.local_mode) && is_edge_mode(self.peer_mode))
                    || (is_edge_mode(self.local_mode) && is_hub_mode(self.peer_mode));
                if !valid_pair {
                    return Err(CoreError::GroupModeDenied(
                        "QuorumGrant refresh requires hub <-> edge modes".into(),
                    ));
                }
            }
            GroupBundleKind::GroupSyncSummary => {
                if !is_hub_mode(self.local_mode) || !is_hub_mode(self.peer_mode) {
                    return Err(CoreError::GroupModeDenied(
                        "GroupSyncSummary requires root or mesh modes".into(),
                    ));
                }
                if self.is_initiator {
                    return Err(CoreError::GroupModeDenied(
                        "GroupSyncSummary is responder to initiator only".into(),
                    ));
                }
                if self.sync_summary_sent {
                    return Err(CoreError::ProtocolViolation(
                        "duplicate GroupSyncSummary on session",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Pre-validates negotiation, mode/direction, rolling TX rate cap, and chunking before sealing.
    pub fn prepare_send_bundle(
        &self,
        kind: GroupBundleKind,
        payload: &[u8],
        max_bucket: Option<usize>,
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        if !self.group_v2_supported {
            return Err(CoreError::NotReady("peer did not negotiate group_v2"));
        }
        self.check_tx_mode(kind)?;
        let recent_tx = self
            .tx_completions_ms
            .iter()
            .filter(|&&ts| now_ms.saturating_sub(ts) < BUNDLE_TX_RATE_WINDOW_MS)
            .count();
        if recent_tx >= MAX_BUNDLE_COMPLETIONS_PER_10S {
            return Err(CoreError::NotReady(
                "outbound GROUP_BUNDLE rate limit exceeded",
            ));
        }
        chunk_group_bundle(self.next_tx_bundle_id, kind, payload, max_bucket)
    }

    /// Records a completed outbound `0x0E GROUP_BUNDLE` after every chunk seals cleanly.
    pub fn commit_send_bundle(&mut self, kind: GroupBundleKind, now_ms: u64) {
        self.tx_completions_ms
            .retain(|&ts| now_ms.saturating_sub(ts) < BUNDLE_TX_RATE_WINDOW_MS);
        self.tx_completions_ms.push(now_ms);
        self.next_tx_bundle_id = if self.next_tx_bundle_id == u32::MAX {
            1
        } else {
            self.next_tx_bundle_id + 1
        };
        if kind == GroupBundleKind::GroupSyncSummary {
            self.sync_summary_sent = true;
        }
    }

    /// Executes `spec/groups-v2.md` Section 7.3 Steps 2-5 on one decrypted `0x0E` chunk payload.
    pub fn receive_bundle_chunk(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Option<GroupBundleArtifact>, CoreError> {
        // Step 2: negotiation gate runs before inspecting any payload bytes.
        if !self.group_v2_supported {
            return if self.is_initiator {
                Ok(None)
            } else {
                Err(CoreError::InvalidInnerFramePayload(
                    "unsolicited GROUP_BUNDLE from unnegotiated peer",
                ))
            };
        }

        // Step 3: header, bounds, and mode checks.
        if payload.len() < BUNDLE_CHUNK_HEADER_LEN + 1 {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE chunk shorter than header + 1 byte",
            ));
        }
        if payload.len() > BUNDLE_CHUNK_HEADER_LEN + MAX_BUNDLE_CHUNK_PAYLOAD {
            return Err(CoreError::GroupBundleTooLarge {
                len: payload.len(),
                max: BUNDLE_CHUNK_HEADER_LEN + MAX_BUNDLE_CHUNK_PAYLOAD,
            });
        }
        let bundle_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let kind_byte = payload[4];
        let total_len =
            u32::from_be_bytes([payload[5], payload[6], payload[7], payload[8]]) as usize;
        let chunk_idx = u16::from_be_bytes([payload[9], payload[10]]);
        let total_chunks = u16::from_be_bytes([payload[11], payload[12]]);
        let chunk_bytes = &payload[BUNDLE_CHUNK_HEADER_LEN..];

        if bundle_id == 0 {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE bundle_id must be >= 1",
            ));
        }
        let kind = GroupBundleKind::try_from(kind_byte)?;
        if total_len == 0 {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE total_len must be >= 1",
            ));
        }
        if total_len > MAX_GROUP_V2_BUNDLE_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: total_len,
                max: MAX_GROUP_V2_BUNDLE_LEN,
            });
        }
        if kind == GroupBundleKind::GroupSyncSummary && total_len > MAX_GROUP_SYNC_SUMMARY_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: total_len,
                max: MAX_GROUP_SYNC_SUMMARY_LEN,
            });
        }
        if total_chunks == 0 {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE total_chunks must be >= 1",
            ));
        }
        if usize::from(total_chunks) > MAX_BUNDLE_CHUNKS {
            return Err(CoreError::GroupBundleTooLarge {
                len: usize::from(total_chunks),
                max: MAX_BUNDLE_CHUNKS,
            });
        }
        if chunk_idx >= total_chunks {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE chunk_idx out of range",
            ));
        }
        if total_len > usize::from(total_chunks) * MAX_BUNDLE_CHUNK_PAYLOAD {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE total_len exceeds chunk capacity",
            ));
        }
        if chunk_idx + 1 < total_chunks && chunk_bytes.len() < MIN_NON_FINAL_CHUNK_LEN {
            return Err(CoreError::InvalidInnerFramePayload(
                "GROUP_BUNDLE non-final chunk below minimum length",
            ));
        }
        self.check_rx_mode(kind)?;

        // Step 4: timeout, sequential framing/overlap checks, pre-parse grant rate drop, and completion cap.
        self.check_timeout(now_ms)?;
        let drop_excess_grant = kind == GroupBundleKind::QuorumGrant
            && self
                .last_grant_ms
                .is_some_and(|last| now_ms.saturating_sub(last) < BUNDLE_RATE_WINDOW_MS);
        self.rx_completions_ms
            .retain(|&ts| now_ms.saturating_sub(ts) < BUNDLE_RATE_WINDOW_MS);

        let completed_buf;
        let assembled = if chunk_idx == 0 {
            if self.inflight.is_some() {
                return Err(CoreError::ProtocolViolation(
                    "overlapping in-flight GROUP_BUNDLE",
                ));
            }
            if chunk_bytes.len() > total_len {
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE first chunk exceeds total_len",
                ));
            }
            if total_chunks == 1 && chunk_bytes.len() != total_len {
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE final length mismatch",
                ));
            }
            if drop_excess_grant {
                if total_chunks > 1 {
                    self.inflight = Some(InflightBundle {
                        bundle_id,
                        kind,
                        total_len,
                        total_chunks,
                        next_chunk_idx: 1,
                        started_at_ms: now_ms,
                        bytes_seen: chunk_bytes.len(),
                        dropping: true,
                        buf: Vec::new(),
                    });
                }
                return Ok(None);
            }
            if self.rx_completions_ms.len() >= MAX_BUNDLE_COMPLETIONS_PER_10S {
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE completion rate limit exceeded",
                ));
            }
            if total_chunks == 1 {
                chunk_bytes
            } else {
                let mut buf = Vec::with_capacity(total_len.min(BUNDLE_PREALLOC_CAP));
                buf.extend_from_slice(chunk_bytes);
                self.inflight = Some(InflightBundle {
                    bundle_id,
                    kind,
                    total_len,
                    total_chunks,
                    next_chunk_idx: 1,
                    started_at_ms: now_ms,
                    bytes_seen: chunk_bytes.len(),
                    dropping: false,
                    buf,
                });
                return Ok(None);
            }
        } else {
            let Some(ref mut inflight) = self.inflight else {
                return Err(CoreError::ProtocolViolation(
                    "unexpected GROUP_BUNDLE continuation chunk",
                ));
            };
            if inflight.bundle_id != bundle_id
                || inflight.kind != kind
                || inflight.total_len != total_len
                || inflight.total_chunks != total_chunks
                || inflight.next_chunk_idx != chunk_idx
            {
                self.inflight = None;
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE continuation header or index mismatch",
                ));
            }
            let Some(new_len) = inflight.bytes_seen.checked_add(chunk_bytes.len()) else {
                self.inflight = None;
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE reassembled length overflow",
                ));
            };
            if new_len > total_len {
                self.inflight = None;
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE reassembled length exceeds total_len",
                ));
            }
            if chunk_idx + 1 == total_chunks && new_len != total_len {
                self.inflight = None;
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE final length mismatch",
                ));
            }
            inflight.bytes_seen = new_len;
            inflight.next_chunk_idx += 1;
            if inflight.dropping {
                if chunk_idx + 1 == total_chunks {
                    self.inflight = None;
                }
                return Ok(None);
            }
            if self.rx_completions_ms.len() >= MAX_BUNDLE_COMPLETIONS_PER_10S {
                self.inflight = None;
                return Err(CoreError::ProtocolViolation(
                    "GROUP_BUNDLE completion rate limit exceeded",
                ));
            }
            inflight.buf.extend_from_slice(chunk_bytes);
            if chunk_idx + 1 < total_chunks {
                return Ok(None);
            }
            let finished = self
                .inflight
                .take()
                .expect("in-flight bundle checked above");
            completed_buf = finished.buf;
            &completed_buf
        };

        self.rx_completions_ms.push(now_ms);
        if kind == GroupBundleKind::QuorumGrant {
            self.last_grant_ms = Some(now_ms);
        }
        if kind == GroupBundleKind::GroupSyncSummary {
            self.sync_summary_received = true;
        }

        // Step 5: strict typed decode and bound-group check.
        let artifact = match kind {
            GroupBundleKind::ManifestV2 => GroupBundleArtifact::ManifestV2(Box::new(
                GroupManifestV2::from_wire_bytes(assembled)?,
            )),
            GroupBundleKind::EpochBatch => {
                GroupBundleArtifact::EpochBatch(Box::new(EpochBatch::from_wire_bytes(assembled)?))
            }
            GroupBundleKind::QuorumCrl => GroupBundleArtifact::QuorumCrl(Box::new(
                QuorumRevocationList::from_wire_bytes(assembled)?,
            )),
            GroupBundleKind::QuorumGrant => {
                GroupBundleArtifact::QuorumGrant(Box::new(QuorumGrant::from_wire_bytes(assembled)?))
            }
            GroupBundleKind::GroupSyncSummary => {
                GroupBundleArtifact::GroupSyncSummary(GroupSyncSummary::from_wire_bytes(assembled)?)
            }
        };
        if let Some(ref bound) = self.bound_group_id
            && artifact.group_id() != bound
        {
            return Err(CoreError::GroupUnauthorized(
                "GROUP_BUNDLE group_id does not match bound session".into(),
            ));
        }
        Ok(Some(artifact))
    }

    /// Executes Step 2 negotiation gating, strict 60-byte decode, and bound-group check on `0x0F`.
    pub fn receive_edge_bootstrap(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<GroupEdgeBootstrapFrame>, CoreError> {
        if !self.group_v2_supported {
            return if self.is_initiator {
                Ok(None)
            } else {
                Err(CoreError::InvalidInnerFramePayload(
                    "unsolicited GROUP_EDGE_BOOTSTRAP from unnegotiated peer",
                ))
            };
        }
        let frame = decode_group_edge_bootstrap_frame(payload)?;
        self.check_bound_edge_bootstrap_group(&frame.group_id)?;
        Ok(Some(frame))
    }
}
