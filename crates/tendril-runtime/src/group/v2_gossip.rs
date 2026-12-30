//! Gossip planning, `0x0E` pacing, mode/direction admission helpers, and unbound frame handler
//! for Tendril groups v2.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use serde::Serialize;
use subtle::ConstantTimeEq;
use tendril_core::crypto::b64url_decode_array;
use tendril_core::error::CoreError;
use tendril_core::group::{GroupBook, roster_revokes_member};
use tendril_core::group_v2::{
    BUNDLE_TX_RATE_WINDOW_MS, EpochBatch, GROUP_V2_VERSION, GroupBundleArtifact, GroupBundleKind,
    GroupManifestV2, GroupMemberMode, GroupMemberV2, GroupSeqV2, GroupSyncSummary,
    MAX_BUNDLE_COMPLETIONS_PER_10S, MAX_EPOCH_BATCH_LEN, MAX_GROUP_V2_BUNDLE_LEN,
    MAX_GROUP_V2_SEQ_JUMP, QuorumGrant, can_group_peers_connect, reverify_quorum_grant_live,
};
use tendril_core::roster::{PeerState, Roster};
use tendril_core::v2::V2GroupMsg1Candidate;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::admin::{
    GroupV2GrantSender, group_v2_ingest_crl, group_v2_ingest_epoch_batch,
    group_v2_ingest_local_grant, group_v2_ingest_manifest, group_v2_install_edge_secrets,
};
use super::v2_secrets::{EdgePeerSecretCache, Msg1CandidateSource, Msg1MidstateTable};
use super::{MAX_LOCAL_GROUPS, current_unix_secs};
use crate::driver::SessionEvent;
use crate::error::RuntimeError;
use crate::store::StateStore;

const BUNDLE_PACE_WINDOW: Duration = Duration::from_millis(BUNDLE_TX_RATE_WINDOW_MS);

/// Which group-v2 secret or path admitted an inbound or outbound session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum V2AdmitKind {
    WireV1Inline,
    WireV1Roster,
    WireV2InlinePairwise {
        peer_device_id: String,
    },
    WireV2PairBootstrap {
        peer_device_id: String,
        seq: u64,
    },
    WireV2EdgeBootstrap {
        rv_seq: u64,
    },
    WireV2EdgeCache {
        peer_device_id: String,
    },
    WireV2OrdinaryRoster {
        roster_key: String,
        peer_device_id: String,
    },
}

impl V2AdmitKind {
    /// Whether this Wire v2 admission requires the Section 8.1 bootstrap commit frame.
    pub(crate) const fn needs_bootstrap_commit(&self) -> bool {
        matches!(
            self,
            Self::WireV2PairBootstrap { .. }
                | Self::WireV2EdgeBootstrap { .. }
                | Self::WireV2OrdinaryRoster { .. }
        )
    }
}

pub(crate) const fn is_edge_mode(mode: GroupMemberMode) -> bool {
    !mode.is_hub()
}

/// Checks Section 6.1 mode matrix, connection direction, and `mesh` edge-routing policy.
pub(crate) fn direction_allows_connect(
    local_mode: GroupMemberMode,
    local_is_inline: bool,
    peer_mode: GroupMemberMode,
    peer_is_inline: bool,
    is_local_initiator: bool,
    mesh_routes_edges: bool,
) -> Result<(), CoreError> {
    if !can_group_peers_connect(local_mode, peer_mode) {
        return Err(CoreError::GroupModeDenied(format!(
            "group mode connection denied: {local_mode:?} -> {peer_mode:?}"
        )));
    }
    if local_mode == GroupMemberMode::Mesh && !mesh_routes_edges && is_edge_mode(peer_mode) {
        return Err(CoreError::GroupModeDenied(
            "unrouted mesh refuses edge connections".to_owned(),
        ));
    }
    if is_local_initiator {
        match (local_mode, peer_mode) {
            (GroupMemberMode::Root, GroupMemberMode::Root | GroupMemberMode::Mesh) => Ok(()),
            (GroupMemberMode::Root, GroupMemberMode::Spoke) if peer_is_inline => Ok(()),
            (GroupMemberMode::Root, _) => Err(CoreError::GroupModeDenied(
                "root may only dial root, mesh, or inline spoke".to_owned(),
            )),
            (GroupMemberMode::Mesh, GroupMemberMode::Root | GroupMemberMode::Mesh) => Ok(()),
            (GroupMemberMode::Mesh, _) => Err(CoreError::GroupModeDenied(
                "mesh may only dial root or mesh".to_owned(),
            )),
            (
                GroupMemberMode::Spoke | GroupMemberMode::Observer | GroupMemberMode::Operator,
                GroupMemberMode::Root | GroupMemberMode::Mesh,
            ) => Ok(()),
            _ => Err(CoreError::GroupModeDenied(
                "edge cannot dial another edge".to_owned(),
            )),
        }
    } else {
        match local_mode {
            GroupMemberMode::Root => Ok(()),
            GroupMemberMode::Mesh => {
                if peer_mode.is_hub() || (mesh_routes_edges && is_edge_mode(peer_mode)) {
                    Ok(())
                } else {
                    Err(CoreError::GroupModeDenied(
                        "unrouted mesh rejects inbound edge".to_owned(),
                    ))
                }
            }
            GroupMemberMode::Spoke if local_is_inline && peer_mode == GroupMemberMode::Root => {
                Ok(())
            }
            GroupMemberMode::Spoke => Err(CoreError::GroupModeDenied(
                "spoke accepts inbound connections from root only when inline".to_owned(),
            )),
            GroupMemberMode::Observer | GroupMemberMode::Operator => {
                Err(CoreError::GroupModeDenied(
                    "observer and operator cannot accept inbound".to_owned(),
                ))
            }
        }
    }
}

/// Checks constant-time equality between `member.static_pub` and `expected`.
pub(crate) fn member_static_matches_v2(member: &GroupMemberV2, expected: &[u8; 32]) -> bool {
    b64url_decode_array::<32>(&member.static_pub)
        .is_ok_and(|stored| bool::from(stored.ct_eq(expected)))
}

/// Resolves `(local_mode, is_inline)` if `local_id` actively holds `group_id` at `now_unix`.
pub(crate) fn local_group_mode(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    local_static_pub: &[u8; 32],
    now_unix: u64,
) -> Option<(GroupMemberMode, bool)> {
    let manifest = book.manifest_v2(group_id)?;
    book.verified_member_pins_v2(group_id, now_unix).ok()?;
    let active_crl = book.active_crl_v2(group_id);
    if manifest.revoked_members.iter().any(|r| r == local_id)
        || active_crl.is_some_and(|c| c.revoked_devices.iter().any(|r| r == local_id))
    {
        return None;
    }
    if let Some(m_self) = manifest.members.iter().find(|m| m.device_id == local_id) {
        return member_static_matches_v2(m_self, local_static_pub).then_some((m_self.mode, true));
    }
    let vg = book.verified_local_grant_v2(group_id)?;
    if vg.grant().subject != local_id
        || !bool::from(vg.subject_static_pub().ct_eq(local_static_pub))
    {
        return None;
    }
    reverify_quorum_grant_live(vg, manifest, active_crl, now_unix)
        .ok()
        .map(|()| (vg.grant().mode, false))
}

/// Resolves `(local_mode, is_inline)` if the stored manifest has expired and is all that keeps
/// `local_id` from holding `group_id`. Such a device may fetch a newer manifest, nothing else.
pub(crate) fn lapsed_group_mode(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    local_static_pub: &[u8; 32],
    now_unix: u64,
) -> Option<(GroupMemberMode, bool)> {
    let expires = book.manifest_v2_expires_at_unix(group_id)?;
    if now_unix < expires {
        return None;
    }
    let last_valid = expires.saturating_sub(1);
    let (mode, is_inline) =
        local_group_mode(book, group_id, local_id, local_static_pub, last_valid)?;
    let grant_live = || {
        book.verified_local_grant_v2(group_id)
            .is_some_and(|g| now_unix < g.not_after_unix())
    };
    (is_inline || grant_live()).then_some((mode, is_inline))
}

/// V2 group IDs held by `local_id` within the shared `MAX_LOCAL_GROUPS` cap across v1 & v2. Groups
/// whose manifest has expired come last and only take slots that no other group needs.
pub(crate) fn local_v2_groups(
    book: &GroupBook,
    local_id: &str,
    local_static_pub: &[u8; 32],
    now_unix: u64,
) -> Vec<String> {
    let mut all: Vec<(bool, String, bool)> = book
        .group_ids()
        .into_iter()
        .filter(|id| {
            book.manifest(id)
                .is_some_and(|m| tendril_core::group::is_active_member(m, local_id))
        })
        .map(|id| (false, id, false))
        .collect();
    for id in book.group_v2_ids() {
        if book.holds_group_v2_live(&id, local_id, local_static_pub, now_unix) {
            all.push((false, id, true));
        } else if lapsed_group_mode(book, &id, local_id, local_static_pub, now_unix).is_some() {
            all.push((true, id, true));
        }
    }
    all.sort();
    all.truncate(MAX_LOCAL_GROUPS);
    all.into_iter()
        .filter_map(|(_, id, is_v2)| is_v2.then_some(id))
        .collect()
}

/// Validates syntactic well-formedness of a superseded pre-promotion `SessionHello.quorum_grant`.
pub(crate) fn is_syntactically_valid_superseded_grant(
    grant: &QuorumGrant,
    group_id: &str,
    expected_genesis: &[u8; 32],
    member: &GroupMemberV2,
    member_static: &[u8; 32],
) -> bool {
    if grant.v != GROUP_V2_VERSION
        || grant.group_id != group_id
        || !grant.mode.is_grant_allowed()
        || grant.subject != member.device_id
        || grant.to_wire_bytes().is_err()
    {
        return false;
    }
    let genesis_ok = b64url_decode_array::<32>(&grant.genesis_hash)
        .is_ok_and(|g| bool::from(g.ct_eq(expected_genesis)));
    let static_ok = b64url_decode_array::<32>(&grant.subject_static_pub)
        .is_ok_and(|s| bool::from(s.ct_eq(member_static)));
    genesis_ok && static_ok
}

/// Builds `GroupSeqV2` advertising local manifest and gossipable (current-epoch) CRL coordinates.
pub(crate) fn group_seq_v2_for(book: &GroupBook, group_id: &str) -> Option<GroupSeqV2> {
    let manifest = book.manifest_v2(group_id)?;
    let (crl_epoch, crl_seq) = book
        .gossipable_crl_v2(group_id)
        .map_or((None, None), |c| (Some(c.root_epoch), Some(c.seq)));
    Some(GroupSeqV2 {
        group_id: manifest.group_id.clone(),
        seq: manifest.seq,
        root_epoch: manifest.root_epoch,
        crl_epoch,
        crl_seq,
    })
}

/// Whether the local roster revokes `member`, whatever the manifest still lists.
pub(crate) fn roster_revokes(roster: &Roster, member: &GroupMemberV2) -> bool {
    roster_revokes_member(
        roster,
        &member.device_id,
        &member.static_pub,
        &member.relay_pub,
        &member.signing_pub_hash,
    )
}

/// Whether the local roster revokes `peer_id`, as `manifest` lists it or by the static key its
/// link authenticated. A peer known by neither is looked up by its id.
pub(crate) fn peer_revoked_here(
    roster: &Roster,
    manifest: &GroupManifestV2,
    peer_id: &str,
    peer_static: Option<&[u8; 32]>,
) -> bool {
    let member = manifest.members.iter().find(|m| m.device_id == peer_id);
    match (member, peer_static) {
        (None, None) => roster.revokes_device_id(peer_id),
        (member, key) => {
            member.is_some_and(|m| roster_revokes(roster, m))
                || key.is_some_and(|key| roster.revokes_device(peer_id, key, None, None))
        }
    }
}

/// Whether the peer a `msg1` candidate names is revoked in the local roster. An edge bootstrap
/// candidate names no peer; admission checks that one.
pub(crate) fn candidate_revoked(
    roster: &Roster,
    book: &GroupBook,
    (group_id, kind): &(String, V2AdmitKind),
) -> bool {
    match kind {
        V2AdmitKind::WireV2InlinePairwise { peer_device_id }
        | V2AdmitKind::WireV2PairBootstrap { peer_device_id, .. }
        | V2AdmitKind::WireV2EdgeCache { peer_device_id } => book
            .manifest_v2(group_id)
            .is_some_and(|m| peer_revoked_here(roster, m, peer_device_id, None)),
        _ => false,
    }
}

/// Returns the roster key of an `Active`, v1-CRL-clean ordinary entry matching `peer_static`
/// with `min_wire_version <= max_floor`.
pub(crate) fn find_clean_roster_entry(
    roster: &Roster,
    peer_static: &[u8; 32],
    max_floor: u8,
) -> Option<String> {
    roster
        .entries()
        .find(|(_, e)| {
            e.state == PeerState::Active
                && !roster.crl_revokes_entry(e)
                && e.min_wire_version <= max_floor
                && bool::from(e.static_pub.ct_eq(peer_static))
        })
        .map(|(k, _)| k.clone())
}

/// Returns the roster key of an `Active`, v1-CRL-clean ordinary entry whose `v2_secrets`
/// reconnect secret matches `matched_secret` in constant time.
pub(crate) fn find_roster_v2_secret_match(
    roster: &Roster,
    peer_static: &[u8; 32],
    matched_secret: &[u8; 32],
) -> Option<String> {
    roster
        .entries()
        .find(|(_, e)| {
            e.state == PeerState::Active
                && !roster.crl_revokes_entry(e)
                && e.min_wire_version <= 2
                && bool::from(e.static_pub.ct_eq(peer_static))
                && e.v2_secrets
                    .as_ref()
                    .is_some_and(|s| bool::from(s.reconnect_secret().ct_eq(matched_secret)))
        })
        .map(|(k, _)| k.clone())
}

/// Reports whether `roster` contains an `Active`, v1-CRL-clean entry for `peer_static`.
pub(crate) fn has_active_roster_pair(roster: &Roster, peer_static: &[u8; 32]) -> bool {
    roster.entries().any(|(_, e)| {
        e.state == PeerState::Active
            && !roster.crl_revokes_entry(e)
            && bool::from(e.static_pub.ct_eq(peer_static))
    })
}

/// Converts all non-`OrdinaryRoster` entries of `Msg1MidstateTable` into handshake candidates
/// aligned with `(group_id, V2AdmitKind)` metadata.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_group_v2_msg1_candidates(
    book: &GroupBook,
    edge_cache: &EdgePeerSecretCache,
    local_id: &str,
    local_static_pub: &[u8; 32],
    routed_mesh_groups: &BTreeSet<String>,
    group_filter: Option<&str>,
    now_unix: u64,
) -> (Vec<V2GroupMsg1Candidate>, Vec<(String, V2AdmitKind)>) {
    let table = Msg1MidstateTable::build(
        book,
        edge_cache,
        None,
        local_id,
        local_static_pub,
        routed_mesh_groups,
        group_filter,
        now_unix,
    );
    let mut candidates = Vec::new();
    let mut meta = Vec::new();
    for entry in table.candidates() {
        let (group_id, expected_static_pub, kind) = match entry.source() {
            Msg1CandidateSource::InlineMember {
                group_id,
                peer_device_id,
                ..
            } => {
                let Some(static_pub) = book
                    .manifest_v2(group_id)
                    .and_then(|m| m.members.iter().find(|x| &x.device_id == peer_device_id))
                    .and_then(|m| b64url_decode_array::<32>(&m.static_pub).ok())
                else {
                    continue;
                };
                (
                    group_id.clone(),
                    Some(static_pub),
                    V2AdmitKind::WireV2InlinePairwise {
                        peer_device_id: peer_device_id.clone(),
                    },
                )
            }
            Msg1CandidateSource::PairBootstrap {
                group_id,
                peer_device_id,
                seq,
                ..
            } => {
                let Some(static_pub) = book
                    .manifest_v2(group_id)
                    .and_then(|m| m.members.iter().find(|x| &x.device_id == peer_device_id))
                    .and_then(|m| b64url_decode_array::<32>(&m.static_pub).ok())
                else {
                    continue;
                };
                (
                    group_id.clone(),
                    Some(static_pub),
                    V2AdmitKind::WireV2PairBootstrap {
                        peer_device_id: peer_device_id.clone(),
                        seq: *seq,
                    },
                )
            }
            Msg1CandidateSource::EdgeBootstrap { group_id, rv_seq } => (
                group_id.clone(),
                None,
                V2AdmitKind::WireV2EdgeBootstrap { rv_seq: *rv_seq },
            ),
            Msg1CandidateSource::EdgeCache {
                group_id,
                peer_device_id,
                ..
            } => {
                let Some(cached) = edge_cache.peek(group_id, peer_device_id) else {
                    continue;
                };
                (
                    group_id.clone(),
                    Some(cached.peer_static_pub),
                    V2AdmitKind::WireV2EdgeCache {
                        peer_device_id: peer_device_id.clone(),
                    },
                )
            }
            Msg1CandidateSource::OrdinaryRoster { .. } => continue,
        };
        candidates.push(V2GroupMsg1Candidate::new(
            Zeroizing::new(*entry.secret()),
            entry.midstate().clone(),
            expected_static_pub,
        ));
        meta.push((group_id, kind));
    }
    (candidates, meta)
}

/// Outbound `0x0E` bundle serializer and rolling-window pacer.
#[derive(Debug, Default)]
pub(crate) struct BundlePacer {
    sent_at: VecDeque<Instant>,
    last_grant_at: Option<Instant>,
}

impl BundlePacer {
    /// Sleeps until sending `kind` stays inside `MAX_BUNDLE_COMPLETIONS_PER_10S` (and `1 / 10 s`
    /// for `QuorumGrant` refreshes).
    pub(crate) async fn wait_slot(&mut self, kind: GroupBundleKind) {
        loop {
            let now = Instant::now();
            while self
                .sent_at
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= BUNDLE_PACE_WINDOW)
            {
                self.sent_at.pop_front();
            }
            let wait_bundle = if self.sent_at.len() >= MAX_BUNDLE_COMPLETIONS_PER_10S {
                self.sent_at
                    .front()
                    .map(|t| (*t + BUNDLE_PACE_WINDOW).saturating_duration_since(now))
            } else {
                None
            };
            let wait_grant = if kind == GroupBundleKind::QuorumGrant {
                self.last_grant_at.and_then(|t| {
                    let due = t + BUNDLE_PACE_WINDOW;
                    (due > now).then(|| due.saturating_duration_since(now))
                })
            } else {
                None
            };
            let delay = wait_bundle.into_iter().chain(wait_grant).max();
            match delay {
                Some(d) if !d.is_zero() => tokio::time::sleep(d).await,
                _ => return,
            }
        }
    }

    pub(crate) fn record_sent(&mut self, kind: GroupBundleKind) {
        let now = Instant::now();
        self.sent_at.push_back(now);
        if kind == GroupBundleKind::QuorumGrant {
            self.last_grant_at = Some(now);
        }
    }

    #[cfg(test)]
    pub(crate) fn last_grant_at_for_test(&mut self, at: Instant) {
        self.last_grant_at = Some(at);
    }
}

/// Serialized outbound `0x0E` bundle ready for transmission.
pub(crate) struct PlannedBundle {
    pub(crate) kind: GroupBundleKind,
    pub(crate) payload: Vec<u8>,
}

/// Paginates `openings` and final `tip` into `EpochBatch` JSON pages within `512 KiB` and `16`
/// manifests per page.
pub(crate) fn paginate_epoch_batches(
    group_id: &str,
    openings: &[&GroupManifestV2],
    tip: &GroupManifestV2,
) -> Result<Vec<EpochBatch>, RuntimeError> {
    let skip_last = openings
        .last()
        .is_some_and(|last| last.root_epoch == tip.root_epoch && last.seq == tip.seq);
    let slice = if skip_last {
        &openings[..openings.len() - 1]
    } else {
        openings
    };
    let mut pages = Vec::new();
    let mut current: Vec<GroupManifestV2> = Vec::new();
    for opening in slice {
        if current.len() >= MAX_EPOCH_BATCH_LEN {
            pages.push(EpochBatch {
                v: GROUP_V2_VERSION,
                group_id: group_id.to_owned(),
                epoch_manifests: std::mem::take(&mut current),
                checkpoint_signing_pubs: None,
                tip: None,
                quorum_grant: None,
            });
        }
        current.push((*opening).clone());
        let probe = EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: group_id.to_owned(),
            epoch_manifests: current.clone(),
            checkpoint_signing_pubs: None,
            tip: None,
            quorum_grant: None,
        };
        if probe.to_wire_bytes().is_err() {
            let overflow = current.pop().expect("just pushed");
            if !current.is_empty() {
                pages.push(EpochBatch {
                    v: GROUP_V2_VERSION,
                    group_id: group_id.to_owned(),
                    epoch_manifests: std::mem::take(&mut current),
                    checkpoint_signing_pubs: None,
                    tip: None,
                    quorum_grant: None,
                });
            }
            current.push(overflow);
        }
    }
    let combined = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: group_id.to_owned(),
        epoch_manifests: current.clone(),
        checkpoint_signing_pubs: None,
        tip: Some(tip.clone()),
        quorum_grant: None,
    };
    if combined
        .to_wire_bytes()
        .is_ok_and(|b| b.len() <= MAX_GROUP_V2_BUNDLE_LEN)
    {
        pages.push(combined);
    } else {
        if !current.is_empty() {
            pages.push(EpochBatch {
                v: GROUP_V2_VERSION,
                group_id: group_id.to_owned(),
                epoch_manifests: current,
                checkpoint_signing_pubs: None,
                tip: None,
                quorum_grant: None,
            });
        }
        pages.push(EpochBatch {
            v: GROUP_V2_VERSION,
            group_id: group_id.to_owned(),
            epoch_manifests: Vec::new(),
            checkpoint_signing_pubs: None,
            tip: Some(tip.clone()),
            quorum_grant: None,
        });
    }
    Ok(pages)
}

/// Whether a bundle of this kind can bring the peer a newer manifest.
pub(crate) const fn carries_manifest(kind: GroupBundleKind) -> bool {
    matches!(
        kind,
        GroupBundleKind::ManifestV2 | GroupBundleKind::EpochBatch
    )
}

pub(crate) fn plan_manifest_and_crl_delta(
    book: &GroupBook,
    group_id: &str,
    peer_epoch: u64,
    peer_seq: u64,
    peer_crl_epoch: Option<u64>,
    peer_crl_seq: Option<u64>,
) -> Result<Vec<PlannedBundle>, RuntimeError> {
    let Some(local_manifest) = book.manifest_v2(group_id) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut queued_epoch_batch = false;

    if local_manifest.root_epoch > peer_epoch {
        let openings = book.serve_epoch_openings_since(group_id, peer_epoch);
        if !openings.is_empty() {
            for page in paginate_epoch_batches(group_id, &openings, local_manifest)? {
                out.push(PlannedBundle {
                    kind: GroupBundleKind::EpochBatch,
                    payload: page.to_wire_bytes()?,
                });
            }
            queued_epoch_batch = true;
        }
    } else if local_manifest.root_epoch == peer_epoch && local_manifest.seq > peer_seq {
        if local_manifest.seq - peer_seq <= MAX_GROUP_V2_SEQ_JUMP {
            out.push(PlannedBundle {
                kind: GroupBundleKind::ManifestV2,
                payload: local_manifest.to_wire_bytes()?,
            });
        } else {
            let batch = EpochBatch {
                v: GROUP_V2_VERSION,
                group_id: group_id.to_owned(),
                epoch_manifests: Vec::new(),
                checkpoint_signing_pubs: None,
                tip: Some(local_manifest.clone()),
                quorum_grant: None,
            };
            out.push(PlannedBundle {
                kind: GroupBundleKind::EpochBatch,
                payload: batch.to_wire_bytes()?,
            });
        }
    }

    if let Some(crl) = book.gossipable_crl_v2(group_id) {
        let epoch_reachable = local_manifest.root_epoch == peer_epoch
            || (local_manifest.root_epoch > peer_epoch && queued_epoch_batch);
        let peer_crl = (peer_crl_epoch.unwrap_or(0), peer_crl_seq.unwrap_or(0));
        if epoch_reachable && (crl.root_epoch, crl.seq) > peer_crl {
            out.push(PlannedBundle {
                kind: GroupBundleKind::QuorumCrl,
                payload: crl.to_wire_bytes()?,
            });
        }
    }
    Ok(out)
}

/// Plans Section 7.1 responder initial gossip bundles after session establishment/commit.
pub(crate) fn plan_responder_gossip(
    book: &GroupBook,
    group_id: &str,
    local_mode: GroupMemberMode,
    peer_mode: GroupMemberMode,
    peer_seq: &GroupSeqV2,
) -> Result<Vec<PlannedBundle>, RuntimeError> {
    let Some(local_manifest) = book.manifest_v2(group_id) else {
        return Ok(Vec::new());
    };
    let mut out = plan_manifest_and_crl_delta(
        book,
        group_id,
        peer_seq.root_epoch,
        peer_seq.seq,
        peer_seq.crl_epoch,
        peer_seq.crl_seq,
    )?;
    if local_mode.is_hub() && peer_mode.is_hub() {
        let local_crl = book
            .gossipable_crl_v2(group_id)
            .map(|c| (c.root_epoch, c.seq));
        let peer_ahead_manifest =
            (peer_seq.root_epoch, peer_seq.seq) > (local_manifest.root_epoch, local_manifest.seq);
        let max_epoch = local_manifest.root_epoch.max(peer_seq.root_epoch);
        let peer_ahead_crl = peer_seq.crl_epoch == Some(max_epoch)
            && (
                peer_seq.crl_epoch.unwrap_or(0),
                peer_seq.crl_seq.unwrap_or(0),
            ) > local_crl.unwrap_or((0, 0));
        if peer_ahead_manifest || peer_ahead_crl {
            let summary = GroupSyncSummary {
                v: GROUP_V2_VERSION,
                group_id: group_id.to_owned(),
                root_epoch: local_manifest.root_epoch,
                seq: local_manifest.seq,
                crl_epoch: local_crl.map(|(e, _)| e),
                crl_seq: local_crl.map(|(_, s)| s),
            };
            out.push(PlannedBundle {
                kind: GroupBundleKind::GroupSyncSummary,
                payload: summary.to_wire_bytes()?,
            });
        }
    }
    Ok(out)
}

/// Plans Section 7.1 initiator push bundles in response to `GroupSyncSummary` (`0x0E kind = 0x05`).
pub(crate) fn plan_summary_reply(
    book: &GroupBook,
    group_id: &str,
    summary: &GroupSyncSummary,
) -> Result<Vec<PlannedBundle>, RuntimeError> {
    plan_manifest_and_crl_delta(
        book,
        group_id,
        summary.root_epoch,
        summary.seq,
        summary.crl_epoch,
        summary.crl_seq,
    )
}

/// Artifact kind reported by [`GroupV2FrameOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupV2FrameKind {
    ManifestV2,
    EpochBatch,
    QuorumCrl,
    QuorumGrant,
    GroupSyncSummary,
    EdgeBootstrap,
}

/// Redacted result of [`handle_session_group_v2_frame`]. Never carries secret key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupV2FrameOutcome {
    pub kind: GroupV2FrameKind,
    pub group_id: String,
    pub ingested: bool,
    pub error: Option<String>,
}

/// Handles `0x0E`/`0x0F` events on an unbound ordinary `1:1` `group_v2: true` session without
/// binding or closing the session. Returns `None` for non-groups-v2 events.
pub fn handle_session_group_v2_frame(
    store: &StateStore,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    sender_device_id: &str,
    event: &SessionEvent,
) -> Option<GroupV2FrameOutcome> {
    let now = current_unix_secs();
    let admit = || {
        store
            .load_roster()
            .and_then(|roster| super::sender_ok(&roster, sender_device_id))
    };
    let (kind, group_id, res): (GroupV2FrameKind, String, Result<(), RuntimeError>) = match event {
        SessionEvent::GroupBundleReceived(artifact) => match artifact.as_ref() {
            GroupBundleArtifact::ManifestV2(manifest) => (
                GroupV2FrameKind::ManifestV2,
                manifest.group_id.clone(),
                admit().and_then(|()| {
                    group_v2_ingest_manifest(
                        store,
                        manifest,
                        local_device_id,
                        local_static_pub,
                        now,
                        None,
                        Some(sender_device_id),
                    )
                    .map(|_| ())
                }),
            ),
            GroupBundleArtifact::EpochBatch(batch) => (
                GroupV2FrameKind::EpochBatch,
                batch.group_id.clone(),
                admit().and_then(|()| {
                    group_v2_ingest_epoch_batch(
                        store,
                        0,
                        batch,
                        local_device_id,
                        local_static_pub,
                        now,
                        None,
                        Some(sender_device_id),
                        None,
                    )
                    .map(|_| ())
                }),
            ),
            GroupBundleArtifact::QuorumCrl(crl) => (
                GroupV2FrameKind::QuorumCrl,
                crl.group_id.clone(),
                admit().and_then(|()| {
                    group_v2_ingest_crl(store, crl, local_device_id, now).map(|_| ())
                }),
            ),
            GroupBundleArtifact::QuorumGrant(grant) => (
                GroupV2FrameKind::QuorumGrant,
                grant.group_id.clone(),
                admit().and_then(|()| {
                    group_v2_ingest_local_grant(
                        store,
                        grant,
                        local_device_id,
                        local_static_pub,
                        GroupV2GrantSender::UnboundPaired { sender_device_id },
                        now,
                    )
                    .map(|_| ())
                }),
            ),
            GroupBundleArtifact::GroupSyncSummary(summary) => (
                GroupV2FrameKind::GroupSyncSummary,
                summary.group_id.clone(),
                Err(CoreError::GroupModeDenied(
                    "GroupSyncSummary disallowed on unbound session".to_owned(),
                )
                .into()),
            ),
        },
        SessionEvent::GroupEdgeBootstrapReceived(frame) => (
            GroupV2FrameKind::EdgeBootstrap,
            frame.group_id().to_owned(),
            admit().and_then(|()| {
                group_v2_install_edge_secrets(
                    store,
                    frame.group_id(),
                    sender_device_id,
                    local_device_id,
                    local_static_pub,
                    frame.secrets(),
                    now,
                )
            }),
        ),
        _ => return None,
    };
    Some(GroupV2FrameOutcome {
        kind,
        group_id,
        ingested: res.is_ok(),
        error: res.err().map(|e| e.to_string()),
    })
}
