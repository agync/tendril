//! Wire types and constants for multi-root quorum groups (`spec/groups-v2.md`).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::crypto::{HybridSigningPublicKey, b64url_encode, device_id};
use crate::error::CoreError;

pub const GROUP_V2_VERSION: u8 = 2;
pub const SIG_SCHEME_HYBRID_V1: &str = "hybrid-ed25519-mldsa65-v1";
pub const MAX_GROUP_V2_ROOTS: usize = 9;
pub const MAX_ROOT_WEIGHT: u16 = 100;
pub const MAX_SIGS_PER_MANIFEST: usize = 18;
pub const MAX_GROUP_V2_MEMBERS: usize = 256;
pub const MAX_GROUP_V2_REVOKED: usize = 1024;
pub const MAX_GROUP_V2_MANIFEST_LEN: usize = 262_144;
pub const MAX_QUORUM_GRANT_LEN: usize = 49_152;
pub const MAX_QUORUM_CRL_LEN: usize = 262_144;
pub const MAX_GROUP_SYNC_SUMMARY_LEN: usize = 256;
pub const MAX_GROUP_V2_BUNDLE_LEN: usize = 524_288;
pub const MAX_BUNDLE_CHUNK_PAYLOAD: usize = 65_486;
pub const MAX_BUNDLE_CHUNKS: usize = 32;
pub const MIN_NON_FINAL_CHUNK_LEN: usize = 1024;
pub const MAX_INFLIGHT_BUNDLES_PER_SESSION: usize = 1;
pub const BUNDLE_REASSEMBLY_TIMEOUT_SECS: u64 = 10;
pub const MAX_BUNDLE_COMPLETIONS_PER_10S: usize = 4;
pub const MAX_EPOCH_BATCH_LEN: usize = 16;
pub const MAX_PENDING_CATCHUPS: usize = 8;
pub const MAX_CATCHUP_EPOCHS: usize = 128;
pub const CATCHUP_TIMEOUT_SECS: u64 = 60;
pub const MAX_GROUP_V2_SEQ: u64 = (1 << 53) - 1;
pub const MAX_GROUP_V2_SEQ_JUMP: u64 = 65_536;
pub const MAX_QUORUM_GRANT_VALIDITY_SECS: u64 = 30 * 86_400;
pub const MAX_QUORUM_CRL_DEVICES: usize = 2048;
pub const MAX_QUORUM_CRL_NONCES: usize = 4096;
pub const MAX_EDGE_PEERS_TOTAL: usize = 1024;
pub const MAX_MANIFEST_V2_VALIDITY_SECS: u64 = 90 * 86_400;
pub const GROUP_EDGE_BOOTSTRAP_FRAME_LEN: usize = 60;

/// Topological role of an inline member or edge grant subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupMemberMode {
    Root,
    Mesh,
    Spoke,
    Observer,
    Operator,
}

impl GroupMemberMode {
    /// Reports whether the mode may appear inline in `GroupManifestV2.members`.
    #[must_use]
    pub const fn is_inline_allowed(self) -> bool {
        !matches!(self, Self::Operator)
    }

    /// Reports whether the mode may be the subject of a `QuorumGrant`.
    #[must_use]
    pub const fn is_grant_allowed(self) -> bool {
        matches!(self, Self::Spoke | Self::Observer | Self::Operator)
    }

    /// Reports whether the mode is a group hub that may hold `0x0B` and `0x0F` secrets.
    #[must_use]
    pub const fn is_hub(self) -> bool {
        matches!(self, Self::Root | Self::Mesh)
    }
}

/// Enforces the Section 6.1 mode connectivity matrix.
#[must_use]
pub const fn can_group_peers_connect(local: GroupMemberMode, remote: GroupMemberMode) -> bool {
    match local {
        GroupMemberMode::Root | GroupMemberMode::Mesh => true,
        GroupMemberMode::Spoke | GroupMemberMode::Observer | GroupMemberMode::Operator => {
            matches!(remote, GroupMemberMode::Root | GroupMemberMode::Mesh)
        }
    }
}

/// One initial or recovery root entry in an anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisRoot {
    pub device_id: String,
    pub signing_pub_hash: String,
    pub votes: u16,
}

/// Immutable genesis anchor committed by `genesis_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisAnchor {
    pub v: u8,
    pub salt: String,
    pub threshold: u16,
    pub initial_roots: Vec<GenesisRoot>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub recovery_commitment: Option<String>,
}

/// Optional offline break-glass recovery anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAnchor {
    pub v: u8,
    pub salt: String,
    pub threshold: u16,
    pub recovery_roots: Vec<GenesisRoot>,
}

/// One weighted root in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRootV2 {
    pub device_id: String,
    pub votes: u16,
}

/// One active inline member in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMemberV2 {
    pub device_id: String,
    pub name: String,
    pub mode: GroupMemberMode,
    pub static_pub: String,
    pub signing_pub_hash: String,
    pub relay_pub: String,
    pub endpoints: Vec<String>,
    pub caps: Vec<String>,
}

impl GroupMemberV2 {
    /// Builds a member entry from raw keys, deriving `device_id` and key commitments.
    #[must_use]
    pub fn new(
        static_pub: &[u8; 32],
        name: impl Into<String>,
        mode: GroupMemberMode,
        signing_pub: &HybridSigningPublicKey,
        endpoints: Vec<String>,
        caps: Vec<String>,
    ) -> Self {
        Self {
            device_id: device_id(static_pub),
            name: name.into(),
            mode,
            static_pub: b64url_encode(static_pub),
            signing_pub_hash: b64url_encode(&signing_pub.sha256_hash()),
            relay_pub: b64url_encode(signing_pub.ed25519_bytes()),
            endpoints,
            caps,
        }
    }
}

/// One hybrid quorum signature share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumSignature {
    pub device_id: String,
    pub sig: String,
}

struct UniqueStringMap(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for UniqueStringMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_unique_string_map(deserializer).map(Self)
    }
}

/// Deserializes a JSON object into a string map, rejecting duplicate keys.
pub(crate) fn deserialize_unique_string_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueStringMapVisitor;

    impl<'de> Visitor<'de> for UniqueStringMapVisitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object with unique string keys and string values")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if out.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate key in JSON object"));
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_map(UniqueStringMapVisitor)
}

/// Deserializes an optional JSON object into a string map, rejecting `null` and duplicate keys.
pub(crate) fn deserialize_opt_unique_string_map<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error>
where
    D: Deserializer<'de>,
{
    crate::group::deserialize_some::<D, UniqueStringMap>(deserializer)
        .map(|opt| opt.map(|map| map.0))
}

/// Unsigned body of a break-glass recovery section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecoveryV2Unsigned {
    pub anchor: RecoveryAnchor,
    #[serde(deserialize_with = "deserialize_unique_string_map")]
    pub signing_pubs: BTreeMap<String, String>,
}

/// Signed break-glass recovery section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecoveryV2 {
    pub anchor: RecoveryAnchor,
    #[serde(deserialize_with = "deserialize_unique_string_map")]
    pub signing_pubs: BTreeMap<String, String>,
    pub sigs: Vec<QuorumSignature>,
}

impl GroupRecoveryV2 {
    /// Extracts the unsigned recovery portion.
    #[must_use]
    pub fn unsigned(&self) -> GroupRecoveryV2Unsigned {
        GroupRecoveryV2Unsigned {
            anchor: self.anchor.clone(),
            signing_pubs: self.signing_pubs.clone(),
        }
    }
}

/// Unsigned manifest body used for canonical serialization and co-signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupManifestV2Unsigned {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub name: String,
    pub seq: u64,
    pub root_epoch: u64,
    pub rv_seq: u64,
    pub min_wire_version: u8,
    pub ts: String,
    pub expires_at: String,
    pub sig_scheme: String,
    pub threshold: u16,
    pub roots: Vec<GroupRootV2>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub genesis: Option<GenesisAnchor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub prev_epoch_hash: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_unique_string_map"
    )]
    pub root_signing_pubs: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub recovery_commitment: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub recovery: Option<GroupRecoveryV2Unsigned>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub rendezvous_key_hash: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub edge_bootstrap_hash: Option<String>,
    pub members: Vec<GroupMemberV2>,
    pub revoked_members: Vec<String>,
}

/// Signed multi-root quorum group manifest (`GroupManifestV2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupManifestV2 {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub name: String,
    pub seq: u64,
    pub root_epoch: u64,
    pub rv_seq: u64,
    pub min_wire_version: u8,
    pub ts: String,
    pub expires_at: String,
    pub sig_scheme: String,
    pub threshold: u16,
    pub roots: Vec<GroupRootV2>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub genesis: Option<GenesisAnchor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub prev_epoch_hash: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_unique_string_map"
    )]
    pub root_signing_pubs: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub recovery_commitment: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub recovery: Option<GroupRecoveryV2>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub rendezvous_key_hash: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub edge_bootstrap_hash: Option<String>,
    pub members: Vec<GroupMemberV2>,
    pub revoked_members: Vec<String>,
    pub sigs: Vec<QuorumSignature>,
}

impl GroupManifestV2 {
    /// Extracts the unsigned body without top-level or recovery signatures.
    #[must_use]
    pub fn unsigned(&self) -> GroupManifestV2Unsigned {
        GroupManifestV2Unsigned {
            v: self.v,
            group_id: self.group_id.clone(),
            genesis_hash: self.genesis_hash.clone(),
            name: self.name.clone(),
            seq: self.seq,
            root_epoch: self.root_epoch,
            rv_seq: self.rv_seq,
            min_wire_version: self.min_wire_version,
            ts: self.ts.clone(),
            expires_at: self.expires_at.clone(),
            sig_scheme: self.sig_scheme.clone(),
            threshold: self.threshold,
            roots: self.roots.clone(),
            genesis: self.genesis.clone(),
            prev_epoch_hash: self.prev_epoch_hash.clone(),
            root_signing_pubs: self.root_signing_pubs.clone(),
            recovery_commitment: self.recovery_commitment.clone(),
            recovery: self.recovery.as_ref().map(GroupRecoveryV2::unsigned),
            rendezvous_key_hash: self.rendezvous_key_hash.clone(),
            edge_bootstrap_hash: self.edge_bootstrap_hash.clone(),
            members: self.members.clone(),
            revoked_members: self.revoked_members.clone(),
        }
    }

    /// Serializes this manifest as compact JSON, enforcing `MAX_GROUP_V2_MANIFEST_LEN`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self).map_err(|err| CoreError::Json(err.to_string()))?;
        if bytes.len() > MAX_GROUP_V2_MANIFEST_LEN {
            return Err(CoreError::GroupManifestTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_V2_MANIFEST_LEN,
            });
        }
        Ok(bytes)
    }

    /// Parses a compact manifest payload, checking the size limit before parsing.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_GROUP_V2_MANIFEST_LEN {
            return Err(CoreError::GroupManifestTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_V2_MANIFEST_LEN,
            });
        }
        serde_json::from_slice(bytes)
            .map_err(|err| CoreError::InvalidGroupManifest(err.to_string()))
    }
}

/// Overlap precondition result from `evaluate_epoch_overlap_precondition` (R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalValidation {
    pub required_pre_signed_new_weight: u32,
    pub clamped: bool,
    pub overlap_new_weight_needed: u32,
    pub critical_overlap_roots: Vec<String>,
}

/// Local state required to verify a manifest against a prior v2 manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorManifestContextV2 {
    pub local_manifest: GroupManifestV2,
    pub pinned_root_pubs: BTreeMap<String, HybridSigningPublicKey>,
    pub local_epoch_opening_hash: [u8; 32],
    pub local_recovery_commitment: Option<[u8; 32]>,
}

impl PriorManifestContextV2 {
    #[must_use]
    pub fn new(
        local_manifest: GroupManifestV2,
        pinned_root_pubs: BTreeMap<String, HybridSigningPublicKey>,
        local_epoch_opening_hash: [u8; 32],
        local_recovery_commitment: Option<[u8; 32]>,
    ) -> Self {
        Self {
            local_manifest,
            pinned_root_pubs,
            local_epoch_opening_hash,
            local_recovery_commitment,
        }
    }
}

/// Result of a successful [`crate::group_v2::verify_group_manifest_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGroupManifestV2 {
    pub(crate) manifest: GroupManifestV2,
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) epoch_hash: [u8; 32],
    pub(crate) signed_bytes: Vec<u8>,
    pub(crate) expires_at_unix: u64,
    pub(crate) root_signing_pubs: BTreeMap<String, HybridSigningPublicKey>,
    pub(crate) idempotent_replay: bool,
    pub(crate) epoch_transition: bool,
}

impl VerifiedGroupManifestV2 {
    #[must_use]
    pub const fn manifest(&self) -> &GroupManifestV2 {
        &self.manifest
    }

    #[must_use]
    pub fn into_manifest(self) -> GroupManifestV2 {
        self.manifest
    }

    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    #[must_use]
    pub const fn epoch_hash(&self) -> &[u8; 32] {
        &self.epoch_hash
    }

    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }

    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    #[must_use]
    pub const fn root_signing_pubs(&self) -> &BTreeMap<String, HybridSigningPublicKey> {
        &self.root_signing_pubs
    }

    #[must_use]
    pub const fn is_idempotent_replay(&self) -> bool {
        self.idempotent_replay
    }

    #[must_use]
    pub const fn is_epoch_transition(&self) -> bool {
        self.epoch_transition
    }
}
