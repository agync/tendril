//! `EpochBatch` catch-up staging, checkpoint retention, and sync summaries.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::{HybridSigningPublicKey, b64url_decode_array, b64url_encode};
use crate::error::CoreError;
use crate::group::{deserialize_some, is_valid_group_id};

use super::grant::QuorumGrant;
use super::types::{
    GROUP_V2_VERSION, GroupManifestV2, MAX_GROUP_SYNC_SUMMARY_LEN, MAX_GROUP_V2_BUNDLE_LEN,
    MAX_GROUP_V2_SEQ,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

pub(crate) mod hash32_b64 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url_encode(value))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        let encoded = String::deserialize(deserializer)?;
        b64url_decode_array::<32>(&encoded).map_err(serde::de::Error::custom)
    }
}

pub(crate) mod option_hash32_b64 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&b64url_encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let encoded = Option::<String>::deserialize(deserializer)?
            .ok_or_else(|| serde::de::Error::custom("null hash field must be omitted"))?;
        b64url_decode_array::<32>(&encoded)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}

/// Retained epoch-opening manifest for catch-up service on root nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedEpochOpening {
    pub manifest: GroupManifestV2,
    #[serde(with = "hash32_b64")]
    pub epoch_hash: [u8; 32],
    #[serde(default)]
    pub checkpoint_seeded: bool,
}

/// Paginated epoch catch-up and onboarding bundle (`0x0E kind = 0x02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochBatch {
    pub v: u8,
    pub group_id: String,
    pub epoch_manifests: Vec<GroupManifestV2>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::types::deserialize_opt_unique_string_map"
    )]
    pub checkpoint_signing_pubs: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub tip: Option<GroupManifestV2>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub quorum_grant: Option<QuorumGrant>,
}

impl EpochBatch {
    /// Serializes this batch as compact JSON, enforcing `MAX_GROUP_V2_BUNDLE_LEN`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self).map_err(|err| CoreError::Json(err.to_string()))?;
        if bytes.len() > MAX_GROUP_V2_BUNDLE_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_V2_BUNDLE_LEN,
            });
        }
        Ok(bytes)
    }

    /// Parses a compact batch payload, checking the size limit before parsing.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_GROUP_V2_BUNDLE_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_V2_BUNDLE_LEN,
            });
        }
        serde_json::from_slice(bytes)
            .map_err(|err| CoreError::InvalidGroupManifest(err.to_string()))
    }
}

/// Compact responder sync summary (`0x0E kind = 0x05`, `<= 256` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSyncSummary {
    pub v: u8,
    pub group_id: String,
    pub root_epoch: u64,
    pub seq: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub crl_epoch: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub crl_seq: Option<u64>,
}

impl GroupSyncSummary {
    /// Validates all structural and range rules for a sync summary.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.v != GROUP_V2_VERSION {
            return Err(invalid("unsupported sync summary version"));
        }
        if !is_valid_group_id(&self.group_id) {
            return Err(invalid("malformed sync summary group_id"));
        }
        if !(1..=MAX_GROUP_V2_SEQ).contains(&self.root_epoch)
            || !(1..=MAX_GROUP_V2_SEQ).contains(&self.seq)
        {
            return Err(invalid(
                "sync summary root_epoch and seq must be in 1..=2^53-1",
            ));
        }
        if self.crl_epoch.is_some() != self.crl_seq.is_some() {
            return Err(invalid(
                "sync summary crl_epoch and crl_seq must appear together",
            ));
        }
        if let (Some(epoch), Some(seq)) = (self.crl_epoch, self.crl_seq)
            && (!(1..=MAX_GROUP_V2_SEQ).contains(&epoch) || !(1..=MAX_GROUP_V2_SEQ).contains(&seq))
        {
            return Err(invalid(
                "sync summary crl_epoch and crl_seq must be in 1..=2^53-1",
            ));
        }
        Ok(())
    }

    /// Serializes this summary as compact JSON, enforcing `MAX_GROUP_SYNC_SUMMARY_LEN`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|err| CoreError::Json(err.to_string()))?;
        if bytes.len() > MAX_GROUP_SYNC_SUMMARY_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_SYNC_SUMMARY_LEN,
            });
        }
        Ok(bytes)
    }

    /// Parses and validates a compact sync summary payload.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_GROUP_SYNC_SUMMARY_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_GROUP_SYNC_SUMMARY_LEN,
            });
        }
        let summary: Self = serde_json::from_slice(bytes)
            .map_err(|err| CoreError::InvalidGroupManifest(err.to_string()))?;
        summary.validate()?;
        Ok(summary)
    }
}

/// In-memory staged `EpochBatch` catch-up state keyed by `(peer_session_id, genesis_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCatchupState {
    pub(crate) group_id: String,
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) manifest: GroupManifestV2,
    pub(crate) pinned_root_pubs: BTreeMap<String, HybridSigningPublicKey>,
    pub(crate) local_epoch_opening_hash: [u8; 32],
    pub(crate) local_recovery_commitment: Option<[u8; 32]>,
    pub(crate) opening_epoch_hash: [u8; 32],
    pub(crate) pending_openings: Vec<RetainedEpochOpening>,
    pub(crate) epochs_walked: usize,
    pub(crate) deadline_unix: u64,
    pub(crate) protected: bool,
}

impl EpochCatchupState {
    pub(crate) fn refresh(&mut self, now_unix: u64) {
        self.deadline_unix = now_unix.saturating_add(super::types::CATCHUP_TIMEOUT_SECS);
    }
}
