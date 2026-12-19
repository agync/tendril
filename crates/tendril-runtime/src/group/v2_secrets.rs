//! Endpoint-wide edge peer secret LRU cache, inline-promotion migration, and `msg1` midstate table.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use subtle::ConstantTimeEq;
use tendril_core::crypto::{b64url_decode_array, device_id};
use tendril_core::error::CoreError;
use tendril_core::group::{GroupBook, derive_pair_bootstrap, is_valid_group_id};
use tendril_core::group_v2::{
    GroupMemberMode, GroupMemberV2, MAX_EDGE_PEERS_TOTAL, QuorumRevocationList,
    can_group_peers_connect, derive_edge_bootstrap, reverify_quorum_grant_live,
};
use tendril_core::roster::{PeerState, Roster, V2PeerSecrets};
use tendril_core::v2::{RendezvousMacInput, RendezvousMacMidstate};
use zeroize::Zeroizing;

fn crl_revokes_device(crl: Option<&QuorumRevocationList>, id: &str) -> bool {
    crl.is_some_and(|list| list.revoked_devices.iter().any(|entry| entry == id))
}

fn crl_revokes_nonce(crl: Option<&QuorumRevocationList>, nonce: &str) -> bool {
    crl.is_some_and(|list| list.revoked_nonces.iter().any(|entry| entry == nonce))
}

fn member_static_matches(member: &GroupMemberV2, expected_static_pub: &[u8; 32]) -> bool {
    b64url_decode_array::<32>(&member.static_pub)
        .is_ok_and(|stored| bool::from(stored.ct_eq(expected_static_pub)))
}

/// Cached per-edge-peer Wire v2 secrets and precomputed `msg1` HMAC midstate.
#[derive(Clone)]
pub struct EdgePeerSecretEntry {
    pub group_id: String,
    pub peer_device_id: String,
    pub peer_static_pub: [u8; 32],
    pub peer_mode: GroupMemberMode,
    pub secrets: V2PeerSecrets,
    pub grant_nonce: String,
    pub grant_not_after: u64,
    pub midstate: RendezvousMacMidstate,
    pub last_used_seq: u64,
}

impl fmt::Debug for EdgePeerSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgePeerSecretEntry")
            .field("group_id", &self.group_id)
            .field("peer_device_id", &self.peer_device_id)
            .field("peer_mode", &self.peer_mode)
            .field("secrets", &"<redacted>")
            .field("grant_nonce", &"<redacted>")
            .field("grant_not_after", &self.grant_not_after)
            .field("midstate", &"<redacted>")
            .field("last_used_seq", &self.last_used_seq)
            .finish()
    }
}

/// Outcome of migrating or purging an edge-cache entry for a promoted inline member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgePromotionAction {
    MigratedToInline,
    DiscardedDuplicateInline,
    PurgedStaticCollision,
    PurgedModeDisallowed,
    NotFound,
}

/// Counters emitted by [`EdgePeerSecretCache::sweep_for_group`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdgeCacheSweepReport {
    pub migrated_to_inline: usize,
    pub discarded_duplicate_inline: usize,
    pub purged_static_collision: usize,
    pub purged_expired: usize,
    pub purged_revoked: usize,
    pub purged_mode_disallowed: usize,
    pub purged_group: usize,
}

/// Endpoint-wide bounded LRU cache of `QuorumGrant` edge peer `V2PeerSecrets`.
#[derive(Debug)]
pub struct EdgePeerSecretCache {
    entries: BTreeMap<(String, String), EdgePeerSecretEntry>,
    capacity: usize,
    next_seq: u64,
}

impl Default for EdgePeerSecretCache {
    fn default() -> Self {
        Self::with_capacity(MAX_EDGE_PEERS_TOTAL)
    }
}

impl EdgePeerSecretCache {
    /// Creates an empty cache capped at [`MAX_EDGE_PEERS_TOTAL`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty cache with capacity clamped to `1..=MAX_EDGE_PEERS_TOTAL`.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: cap.clamp(1, MAX_EDGE_PEERS_TOTAL),
            next_seq: 0,
        }
    }

    /// Returns the configured maximum number of cached entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    /// Validates and inserts or refreshes an edge peer entry.
    ///
    /// At capacity for a new key, purges expired entries first before evicting the
    /// least-recently-used live entry.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        group_id: &str,
        peer_device_id: &str,
        peer_static_pub: [u8; 32],
        peer_mode: GroupMemberMode,
        secrets: V2PeerSecrets,
        grant_nonce: &str,
        grant_not_after: u64,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        if !is_valid_group_id(group_id) {
            return Err(CoreError::InvalidGroupManifest(
                "malformed group_id".to_owned(),
            ));
        }
        if !peer_mode.is_grant_allowed() {
            return Err(CoreError::GroupModeDenied(
                "edge cache peer_mode must be spoke, observer, or operator".to_owned(),
            ));
        }
        if device_id(&peer_static_pub) != peer_device_id {
            return Err(CoreError::GroupUnauthorized(
                "edge cache peer_device_id does not match peer_static_pub".to_owned(),
            ));
        }
        if grant_not_after <= now_unix {
            return Err(CoreError::GroupUnauthorized(
                "edge cache grant is expired".to_owned(),
            ));
        }
        if grant_nonce.is_empty() {
            return Err(CoreError::GroupUnauthorized(
                "edge cache grant_nonce must not be empty".to_owned(),
            ));
        }

        let key = (group_id.to_owned(), peer_device_id.to_owned());
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            self.purge_expired(now_unix);
            if self.entries.len() >= self.capacity
                && let Some(evict_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
            }
        }

        let midstate = RendezvousMacMidstate::new(secrets.reconnect_secret());
        let last_used_seq = self.bump_seq();
        self.entries.insert(
            key,
            EdgePeerSecretEntry {
                group_id: group_id.to_owned(),
                peer_device_id: peer_device_id.to_owned(),
                peer_static_pub,
                peer_mode,
                secrets,
                grant_nonce: grant_nonce.to_owned(),
                grant_not_after,
                midstate,
                last_used_seq,
            },
        );
        Ok(())
    }

    /// Looks up `(group_id, peer_device_id)`, purging it if expired or refreshing recency on hit.
    pub fn get_and_touch(
        &mut self,
        group_id: &str,
        peer_device_id: &str,
        now_unix: u64,
    ) -> Option<&EdgePeerSecretEntry> {
        let key = (group_id.to_owned(), peer_device_id.to_owned());
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| now_unix >= entry.grant_not_after)
        {
            self.entries.remove(&key);
            return None;
        }
        if !self.entries.contains_key(&key) {
            return None;
        }
        let seq = self.bump_seq();
        let entry = self.entries.get_mut(&key)?;
        entry.last_used_seq = seq;
        Some(entry)
    }

    /// Returns a read-only view of `(group_id, peer_device_id)` without changing recency.
    #[must_use]
    pub fn peek(&self, group_id: &str, peer_device_id: &str) -> Option<&EdgePeerSecretEntry> {
        self.entries
            .get(&(group_id.to_owned(), peer_device_id.to_owned()))
    }

    /// Removes one `(group_id, peer_device_id)` entry if present.
    pub fn purge_peer(&mut self, group_id: &str, peer_device_id: &str) -> bool {
        self.entries
            .remove(&(group_id.to_owned(), peer_device_id.to_owned()))
            .is_some()
    }

    /// Removes all entries belonging to `group_id` and returns how many were removed.
    pub fn purge_group(&mut self, group_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(gid, _), _| gid != group_id);
        before.saturating_sub(self.entries.len())
    }

    /// Removes all entries with `now_unix >= grant_not_after` and returns how many were removed.
    pub fn purge_expired(&mut self, now_unix: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now_unix < entry.grant_not_after);
        before.saturating_sub(self.entries.len())
    }

    /// Unconditionally removes `(group_id, member.device_id)` from the cache and migrates it into
    /// `book`'s inline pairwise slot when static key and mode policy allow.
    ///
    /// Callers MUST persist the mutated `book` inside the same
    /// [`StateStore::update_group_book`](crate::StateStore::update_group_book) transaction;
    /// otherwise a failed save drops the migrated secrets from both this cache and disk.
    pub fn migrate_or_purge_promoted(
        &mut self,
        book: &mut GroupBook,
        group_id: &str,
        member: &GroupMemberV2,
        local_mode: GroupMemberMode,
        mesh_routes_edges: bool,
    ) -> EdgePromotionAction {
        let key = (group_id.to_owned(), member.device_id.clone());
        let Some(entry) = self.entries.remove(&key) else {
            return EdgePromotionAction::NotFound;
        };
        let Ok(member_static) = b64url_decode_array::<32>(&member.static_pub) else {
            return EdgePromotionAction::PurgedStaticCollision;
        };
        if !bool::from(entry.peer_static_pub.ct_eq(&member_static)) {
            return EdgePromotionAction::PurgedStaticCollision;
        }
        if !can_group_peers_connect(local_mode, member.mode)
            || (local_mode == GroupMemberMode::Mesh && !mesh_routes_edges && !member.mode.is_hub())
        {
            return EdgePromotionAction::PurgedModeDisallowed;
        }
        if book
            .pairwise_secrets_v2(group_id, &member.device_id)
            .is_some()
        {
            return EdgePromotionAction::DiscardedDuplicateInline;
        }
        if book
            .set_pairwise_secrets_v2(group_id, &member.device_id, entry.secrets)
            .is_ok()
        {
            EdgePromotionAction::MigratedToInline
        } else {
            EdgePromotionAction::PurgedModeDisallowed
        }
    }

    /// Runs the Section 6.3 edge-cache migration and sweep for `group_id`.
    ///
    /// Callers MUST persist the mutated `book` inside the same
    /// [`StateStore::update_group_book`](crate::StateStore::update_group_book) transaction;
    /// otherwise a failed save drops migrated secrets from both this cache and disk.
    pub fn sweep_for_group(
        &mut self,
        book: &mut GroupBook,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        mesh_routes_edges: bool,
        now_unix: u64,
    ) -> EdgeCacheSweepReport {
        let mut report = EdgeCacheSweepReport::default();

        let Some(manifest) = book.manifest_v2(group_id).cloned() else {
            report.purged_group = self.purge_group(group_id);
            return report;
        };
        if book.verified_member_pins_v2(group_id, now_unix).is_err() {
            report.purged_group = self.purge_group(group_id);
            return report;
        }

        let active_crl = book.active_crl_v2(group_id).cloned();
        if manifest
            .revoked_members
            .iter()
            .any(|r| r == local_device_id)
            || crl_revokes_device(active_crl.as_ref(), local_device_id)
        {
            report.purged_group = self.purge_group(group_id);
            return report;
        }

        let (local_mode, local_is_inline) = if let Some(m_self) = manifest
            .members
            .iter()
            .find(|m| m.device_id == local_device_id)
        {
            if !member_static_matches(m_self, local_static_pub) {
                report.purged_group = self.purge_group(group_id);
                return report;
            }
            (m_self.mode, true)
        } else if let Some(vg) = book.verified_local_grant_v2(group_id) {
            if vg.grant().subject != local_device_id
                || !bool::from(vg.subject_static_pub().ct_eq(local_static_pub))
                || reverify_quorum_grant_live(vg, &manifest, active_crl.as_ref(), now_unix).is_err()
            {
                report.purged_group = self.purge_group(group_id);
                return report;
            }
            (vg.grant().mode, false)
        } else {
            report.purged_group = self.purge_group(group_id);
            return report;
        };

        if local_is_inline {
            for member in &manifest.members {
                if member.device_id == local_device_id {
                    continue;
                }
                if manifest
                    .revoked_members
                    .iter()
                    .any(|r| r == &member.device_id)
                    || crl_revokes_device(active_crl.as_ref(), &member.device_id)
                {
                    continue;
                }
                match self.migrate_or_purge_promoted(
                    book,
                    group_id,
                    member,
                    local_mode,
                    mesh_routes_edges,
                ) {
                    EdgePromotionAction::MigratedToInline => report.migrated_to_inline += 1,
                    EdgePromotionAction::DiscardedDuplicateInline => {
                        report.discarded_duplicate_inline += 1;
                    }
                    EdgePromotionAction::PurgedStaticCollision => {
                        report.purged_static_collision += 1;
                    }
                    EdgePromotionAction::PurgedModeDisallowed => report.purged_mode_disallowed += 1,
                    EdgePromotionAction::NotFound => {}
                }
            }
        }

        let keys_for_group: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(gid, _)| gid == group_id)
            .cloned()
            .collect();
        for key in keys_for_group {
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if now_unix >= entry.grant_not_after {
                self.entries.remove(&key);
                report.purged_expired += 1;
            } else if manifest
                .revoked_members
                .iter()
                .any(|r| r == &entry.peer_device_id)
                || crl_revokes_device(active_crl.as_ref(), &entry.peer_device_id)
                || crl_revokes_nonce(active_crl.as_ref(), &entry.grant_nonce)
            {
                self.entries.remove(&key);
                report.purged_revoked += 1;
            } else if !local_mode.is_hub()
                || (local_mode == GroupMemberMode::Mesh && !mesh_routes_edges)
                || !entry.peer_mode.is_grant_allowed()
                || !can_group_peers_connect(local_mode, entry.peer_mode)
            {
                self.entries.remove(&key);
                report.purged_mode_disallowed += 1;
            }
        }

        report
    }
}

/// Source class of a candidate secret in [`Msg1MidstateTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg1CandidateSource {
    InlineMember {
        group_id: String,
        peer_device_id: String,
        peer_mode: GroupMemberMode,
    },
    PairBootstrap {
        group_id: String,
        peer_device_id: String,
        peer_mode: GroupMemberMode,
        seq: u64,
    },
    EdgeBootstrap {
        group_id: String,
        rv_seq: u64,
    },
    EdgeCache {
        group_id: String,
        peer_device_id: String,
        peer_mode: GroupMemberMode,
    },
    OrdinaryRoster {
        host_id: String,
        device_id: String,
    },
}

/// One zeroizing, debug-redacted candidate inside [`Msg1MidstateTable`].
pub struct Msg1MidstateCandidate {
    pub source: Msg1CandidateSource,
    secret: Zeroizing<[u8; 32]>,
    midstate: RendezvousMacMidstate,
}

impl Msg1MidstateCandidate {
    /// Returns the source classification for this candidate.
    #[must_use]
    pub const fn source(&self) -> &Msg1CandidateSource {
        &self.source
    }

    /// Returns the 32-byte rendezvous secret associated with this candidate.
    #[must_use]
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Returns the precomputed HMAC midstate for this candidate.
    #[must_use]
    pub const fn midstate(&self) -> &RendezvousMacMidstate {
        &self.midstate
    }
}

impl fmt::Debug for Msg1MidstateCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Msg1MidstateCandidate")
            .field("source", &self.source)
            .field("secret", &"<redacted>")
            .field("midstate", &"<redacted>")
            .finish()
    }
}

/// Precomputed table of active `msg1` rendezvous candidates across all authorized classes.
#[derive(Debug, Default)]
pub struct Msg1MidstateTable {
    candidates: Vec<Msg1MidstateCandidate>,
}

impl Msg1MidstateTable {
    /// Builds a fresh candidate table from `book`, `edge_cache`, and optional ordinary `roster`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn build(
        book: &GroupBook,
        edge_cache: &EdgePeerSecretCache,
        roster: Option<&Roster>,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        routed_mesh_groups: &BTreeSet<String>,
        group_filter: Option<&str>,
        now_unix: u64,
    ) -> Self {
        let mut candidates = Vec::new();
        let mut filtered_group_eligible = false;

        for group_id in book.group_v2_ids() {
            if group_filter.is_some_and(|filter| filter != group_id) {
                continue;
            }
            let Some(manifest) = book.manifest_v2(&group_id) else {
                continue;
            };
            if book.verified_member_pins_v2(&group_id, now_unix).is_err() {
                continue;
            }
            let active_crl = book.active_crl_v2(&group_id);
            if manifest
                .revoked_members
                .iter()
                .any(|r| r == local_device_id)
                || crl_revokes_device(active_crl, local_device_id)
            {
                continue;
            }
            let Some(m_self) = manifest
                .members
                .iter()
                .find(|m| m.device_id == local_device_id)
            else {
                continue;
            };
            if !member_static_matches(m_self, local_static_pub) {
                continue;
            }
            let local_mode = m_self.mode;
            if !matches!(
                local_mode,
                GroupMemberMode::Root | GroupMemberMode::Mesh | GroupMemberMode::Spoke
            ) {
                continue;
            }
            if group_filter.is_some() {
                filtered_group_eligible = true;
            }
            let is_routed_mesh =
                local_mode == GroupMemberMode::Mesh && routed_mesh_groups.contains(&group_id);
            let accepts_edges = local_mode == GroupMemberMode::Root || is_routed_mesh;

            let allows_inline_inbound = |peer_mode: GroupMemberMode| match local_mode {
                GroupMemberMode::Root => true,
                GroupMemberMode::Mesh if is_routed_mesh => true,
                GroupMemberMode::Mesh => peer_mode.is_hub(),
                GroupMemberMode::Spoke => peer_mode == GroupMemberMode::Root,
                GroupMemberMode::Observer | GroupMemberMode::Operator => false,
            };

            let rv_secrets = book
                .secrets_v2(&group_id)
                .filter(|s| s.seq() == manifest.seq);

            for member in &manifest.members {
                if member.device_id == local_device_id {
                    continue;
                }
                if manifest
                    .revoked_members
                    .iter()
                    .any(|r| r == &member.device_id)
                    || crl_revokes_device(active_crl, &member.device_id)
                {
                    continue;
                }
                if allows_inline_inbound(member.mode)
                    && let Some(pw) = book.pairwise_secrets_v2(&group_id, &member.device_id)
                {
                    let secret = Zeroizing::new(*pw.reconnect_secret());
                    let midstate = RendezvousMacMidstate::new(&secret);
                    candidates.push(Msg1MidstateCandidate {
                        source: Msg1CandidateSource::InlineMember {
                            group_id: group_id.clone(),
                            peer_device_id: member.device_id.clone(),
                            peer_mode: member.mode,
                        },
                        secret,
                        midstate,
                    });
                }
                if manifest.min_wire_version == 2
                    && local_mode.is_hub()
                    && member.mode.is_hub()
                    && let Some(rv) = rv_secrets
                {
                    let secret = derive_pair_bootstrap(
                        rv.group_rendezvous_key(),
                        rv.seq(),
                        local_device_id,
                        &member.device_id,
                    );
                    let midstate = RendezvousMacMidstate::new(&secret);
                    candidates.push(Msg1MidstateCandidate {
                        source: Msg1CandidateSource::PairBootstrap {
                            group_id: group_id.clone(),
                            peer_device_id: member.device_id.clone(),
                            peer_mode: member.mode,
                            seq: rv.seq(),
                        },
                        secret,
                        midstate,
                    });
                }
            }

            if manifest.min_wire_version == 2 {
                if accepts_edges {
                    if let (Some(rv), Some(genesis_hash)) =
                        (rv_secrets, book.genesis_hash_v2(&group_id))
                        && let Ok(edge_secret) = derive_edge_bootstrap(
                            rv.group_rendezvous_key(),
                            genesis_hash,
                            &group_id,
                        )
                    {
                        let midstate = RendezvousMacMidstate::new(&edge_secret);
                        candidates.push(Msg1MidstateCandidate {
                            source: Msg1CandidateSource::EdgeBootstrap {
                                group_id: group_id.clone(),
                                rv_seq: manifest.rv_seq,
                            },
                            secret: edge_secret,
                            midstate,
                        });
                    }
                } else if local_mode == GroupMemberMode::Spoke
                    && !book.edge_secrets_outbound_only(&group_id)
                    && let Some(edge) = book
                        .edge_secrets_v2(&group_id)
                        .filter(|s| s.rv_seq() == manifest.rv_seq)
                {
                    let edge_secret = Zeroizing::new(*edge.edge_bootstrap());
                    let midstate = RendezvousMacMidstate::new(&edge_secret);
                    candidates.push(Msg1MidstateCandidate {
                        source: Msg1CandidateSource::EdgeBootstrap {
                            group_id: group_id.clone(),
                            rv_seq: edge.rv_seq(),
                        },
                        secret: edge_secret,
                        midstate,
                    });
                }
            }

            if accepts_edges {
                for entry in edge_cache.entries.values() {
                    if entry.group_id != group_id {
                        continue;
                    }
                    if now_unix >= entry.grant_not_after {
                        continue;
                    }
                    if manifest
                        .revoked_members
                        .iter()
                        .any(|r| r == &entry.peer_device_id)
                        || crl_revokes_device(active_crl, &entry.peer_device_id)
                        || crl_revokes_nonce(active_crl, &entry.grant_nonce)
                    {
                        continue;
                    }
                    if manifest
                        .members
                        .iter()
                        .any(|m| m.device_id == entry.peer_device_id)
                    {
                        continue;
                    }
                    if !entry.peer_mode.is_grant_allowed()
                        || !can_group_peers_connect(local_mode, entry.peer_mode)
                    {
                        continue;
                    }
                    candidates.push(Msg1MidstateCandidate {
                        source: Msg1CandidateSource::EdgeCache {
                            group_id: group_id.clone(),
                            peer_device_id: entry.peer_device_id.clone(),
                            peer_mode: entry.peer_mode,
                        },
                        secret: Zeroizing::new(*entry.secrets.reconnect_secret()),
                        midstate: entry.midstate.clone(),
                    });
                }
            }
        }

        if (group_filter.is_none() || filtered_group_eligible)
            && let Some(roster) = roster
        {
            for (host_id, entry) in roster.entries() {
                if entry.state != PeerState::Active
                    || roster.crl_revokes_entry(entry)
                    || entry.min_wire_version > 2
                {
                    continue;
                }
                let Some(v2) = entry.v2_secrets.as_ref() else {
                    continue;
                };
                let secret = Zeroizing::new(*v2.reconnect_secret());
                let midstate = RendezvousMacMidstate::new(&secret);
                candidates.push(Msg1MidstateCandidate {
                    source: Msg1CandidateSource::OrdinaryRoster {
                        host_id: host_id.clone(),
                        device_id: entry.device_id.clone(),
                    },
                    secret,
                    midstate,
                });
            }
        }

        Self { candidates }
    }

    /// Returns the number of candidates in this table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    /// Reports whether this table contains no candidates.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Returns all candidates in build order.
    #[must_use]
    pub fn candidates(&self) -> &[Msg1MidstateCandidate] {
        &self.candidates
    }

    /// Evaluates every candidate without short-circuiting, returning matches only when
    /// `payload_valid_len` is `true`.
    #[must_use]
    pub fn scan_constant_time(
        &self,
        input: &RendezvousMacInput,
        candidate_mac: &[u8; 32],
        payload_valid_len: bool,
    ) -> Vec<&Msg1MidstateCandidate> {
        let mut matches = Vec::new();
        for candidate in &self.candidates {
            let ok = candidate.midstate.verify_input(input, candidate_mac);
            if ok && payload_valid_len {
                matches.push(candidate);
            }
        }
        matches
    }
}
