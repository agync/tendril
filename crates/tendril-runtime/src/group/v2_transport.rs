//! Transport mailbox planning and wall-clock expiry scheduling for `GroupPoolV2`.

use std::time::Duration;

use subtle::ConstantTimeEq;
use tendril_core::group::{GroupBook, derive_group_mailbox_secret};
use tendril_core::group_v2::{
    GroupManifestV2, GroupMemberMode, derive_edge_bootstrap, derive_group_edge_mailbox_secret,
    edge_bootstrap_hash_b64url, rendezvous_key_hash_b64url,
};
use zeroize::Zeroizing;

#[cfg(feature = "p2p-iroh")]
use std::collections::HashSet;
#[cfg(feature = "p2p-iroh")]
use tendril_core::pairing::is_v2_p2p_hint;

use super::{
    MailboxPlan, is_v2_relay_url, relay_url, relay_url_host,
    v2_gossip::{local_group_mode, member_static_matches_v2},
};
#[cfg(feature = "p2p-iroh")]
use super::{P2pMailboxPlan, p2p_relay_mode_key};
#[cfg(feature = "p2p-iroh")]
use crate::providers::p2p::{MAX_P2P_CUSTOM_RELAYS, parse_v2_p2p_relays};
#[cfg(feature = "p2p-iroh")]
use crate::providers::{P2pOptions, P2pRelayMode, parse_p2p_relay_modes};

struct ReadySecretsV2 {
    hub_secret: Option<Zeroizing<[u8; 32]>>,
    edge_secret: Option<Zeroizing<[u8; 32]>>,
}

fn ready_secrets_v2(
    book: &GroupBook,
    group_id: &str,
    manifest: &GroupManifestV2,
    local_id: &str,
    local_mode: GroupMemberMode,
    mesh_routes_edges: bool,
) -> Option<ReadySecretsV2> {
    match local_mode {
        GroupMemberMode::Root | GroupMemberMode::Mesh => {
            let rv = book
                .secrets_v2(group_id)
                .filter(|s| s.seq() == manifest.seq)?;
            let gh = book.genesis_hash_v2(group_id)?;
            if let Some(expected) = manifest.rendezvous_key_hash.as_deref() {
                let actual =
                    rendezvous_key_hash_b64url(group_id, rv.group_rendezvous_key()).ok()?;
                if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
                    return None;
                }
            }
            let edge_key = derive_edge_bootstrap(rv.group_rendezvous_key(), gh, group_id).ok()?;
            if let Some(expected) = manifest.edge_bootstrap_hash.as_deref() {
                let actual = edge_bootstrap_hash_b64url(group_id, &edge_key).ok()?;
                if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
                    return None;
                }
            }
            let hub_secret = Some(derive_group_mailbox_secret(
                rv.group_rendezvous_key(),
                rv.seq(),
                local_id,
            ));
            let edge_secret = if local_mode == GroupMemberMode::Root || mesh_routes_edges {
                Some(derive_group_edge_mailbox_secret(&edge_key, manifest.rv_seq, local_id).ok()?)
            } else {
                None
            };
            Some(ReadySecretsV2 {
                hub_secret,
                edge_secret,
            })
        }
        GroupMemberMode::Spoke => {
            if book.edge_secrets_outbound_only(group_id) {
                return None;
            }
            let edge = book
                .edge_secrets_v2(group_id)
                .filter(|s| s.rv_seq() == manifest.rv_seq)?;
            if let Some(expected) = manifest.edge_bootstrap_hash.as_deref() {
                let actual = edge_bootstrap_hash_b64url(group_id, edge.edge_bootstrap()).ok()?;
                if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
                    return None;
                }
            }
            let edge_secret =
                derive_group_edge_mailbox_secret(edge.edge_bootstrap(), edge.rv_seq(), local_id)
                    .ok()?;
            Some(ReadySecretsV2 {
                hub_secret: None,
                edge_secret: Some(edge_secret),
            })
        }
        GroupMemberMode::Observer | GroupMemberMode::Operator => None,
    }
}

fn eligible_local_member<'a>(
    book: &'a GroupBook,
    group_id: &str,
    local_id: &str,
    local_static: &[u8; 32],
    now: u64,
    relay_listen: bool,
) -> Option<(
    &'a GroupManifestV2,
    GroupMemberMode,
    &'a tendril_core::group_v2::GroupMemberV2,
)> {
    if !relay_listen {
        return None;
    }
    let manifest = book.manifest_v2(group_id)?;
    if book.verified_member_pins_v2(group_id, now).is_err() {
        return None;
    }
    let (local_mode, true) = local_group_mode(book, group_id, local_id, local_static, now)? else {
        return None;
    };
    if !matches!(
        local_mode,
        GroupMemberMode::Root | GroupMemberMode::Mesh | GroupMemberMode::Spoke
    ) {
        return None;
    }
    let member = manifest
        .members
        .iter()
        .find(|m| m.device_id == local_id && member_static_matches_v2(m, local_static))?;
    Some((manifest, local_mode, member))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn relay_mailbox_plan_v2(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    local_static: &[u8; 32],
    now: u64,
    relay_listen: bool,
    mesh_routes_edges: bool,
    served_v1_relays: &[String],
) -> MailboxPlan {
    let Some((manifest, local_mode, member)) =
        eligible_local_member(book, group_id, local_id, local_static, now, relay_listen)
    else {
        return Vec::new();
    };
    let ready = ready_secrets_v2(
        book,
        group_id,
        manifest,
        local_id,
        local_mode,
        mesh_routes_edges,
    );
    let mut plan: MailboxPlan = Vec::new();

    if manifest.min_wire_version == 2
        && let Some(ref ready) = ready
    {
        let mut seen_v2_hosts: Vec<String> = Vec::new();
        for hint in member.endpoints.iter().filter(|h| is_v2_relay_url(h)) {
            let Some(host) = relay_url_host(hint) else {
                continue;
            };
            if seen_v2_hosts.iter().any(|h| h == &host) {
                continue;
            }
            seen_v2_hosts.push(host.clone());
            let url = hint.strip_prefix("relay:").unwrap_or(hint).to_owned();
            if let Some(ref hub_secret) = ready.hub_secret {
                plan.push((
                    format!("v2:hub:{host}"),
                    url.clone(),
                    Some(hub_secret.clone()),
                ));
            }
            if let Some(ref edge_secret) = ready.edge_secret {
                plan.push((format!("v2:edge:{host}"), url, Some(edge_secret.clone())));
            }
        }
    }

    let allow_v1 = manifest.min_wire_version == 1
        || (manifest.min_wire_version == 2
            && ready
                .as_ref()
                .is_some_and(|r| r.hub_secret.is_some() || r.edge_secret.is_some()));
    if allow_v1 {
        let served: Vec<String> = served_v1_relays
            .iter()
            .filter_map(|u| relay_url_host(u))
            .collect();
        let mut seen_v1_hosts: Vec<String> = Vec::new();
        for hint in &member.endpoints {
            if relay_url(hint).is_none() || is_v2_relay_url(hint) {
                continue;
            }
            let Some(host) = relay_url_host(hint) else {
                continue;
            };
            if served.contains(&host) || seen_v1_hosts.iter().any(|h| h == &host) {
                continue;
            }
            seen_v1_hosts.push(host.clone());
            let url = hint.strip_prefix("relay:").unwrap_or(hint).to_owned();
            plan.push((format!("v1:{host}"), url, None));
        }
    }

    plan
}

#[cfg(feature = "p2p-iroh")]
#[allow(clippy::too_many_arguments)]
pub(super) fn p2p_v2_plan_v2(
    book: &GroupBook,
    group_id: &str,
    local_id: &str,
    local_static: &[u8; 32],
    now: u64,
    relay_listen: bool,
    mesh_routes_edges: bool,
    default_options: Option<&P2pOptions>,
) -> P2pMailboxPlan {
    let Some((manifest, local_mode, member)) =
        eligible_local_member(book, group_id, local_id, local_static, now, relay_listen)
    else {
        return Vec::new();
    };
    if manifest.min_wire_version != 2 {
        return Vec::new();
    }
    let Some(ready) = ready_secrets_v2(
        book,
        group_id,
        manifest,
        local_id,
        local_mode,
        mesh_routes_edges,
    ) else {
        return Vec::new();
    };
    let mut saw_valid = false;
    let mut explicit_urls: Vec<String> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    for hint in member.endpoints.iter().filter(|h| is_v2_p2p_hint(h)) {
        let Ok(relays) = parse_v2_p2p_relays(hint) else {
            continue;
        };
        saw_valid = true;
        for u in relays {
            let s = u.to_string();
            if seen_urls.insert(s.clone()) {
                explicit_urls.push(s);
            }
        }
    }
    if !saw_valid {
        return Vec::new();
    }
    let default_mode = default_options.map_or(P2pRelayMode::N0Public, |o| o.relay_mode.clone());
    let (key, mode) = if explicit_urls.is_empty() {
        (p2p_relay_mode_key(&default_mode), default_mode)
    } else {
        explicit_urls.truncate(MAX_P2P_CUSTOM_RELAYS);
        explicit_urls.sort();
        let Ok(mode) = parse_p2p_relay_modes(&explicit_urls) else {
            return Vec::new();
        };
        (format!("custom:{}", explicit_urls.join(" ")), mode)
    };
    let mut plan = Vec::new();
    if let Some(hub_secret) = ready.hub_secret {
        plan.push((format!("p2p:hub:{key}"), mode.clone(), hub_secret));
    }
    if let Some(edge_secret) = ready.edge_secret {
        plan.push((format!("p2p:edge:{key}"), mode, edge_secret));
    }
    plan
}

pub(super) fn next_expiry_delay_v2(
    book: &GroupBook,
    group_id: &str,
    slot_grant_deadlines: impl IntoIterator<Item = u64>,
    has_active_state: bool,
    now: u64,
) -> Option<Duration> {
    let min_ts = book
        .manifest_v2_expires_at_unix(group_id)
        .into_iter()
        .chain(
            book.verified_local_grant_v2(group_id)
                .map(|g| g.not_after_unix()),
        )
        .chain(slot_grant_deadlines)
        .min()?;
    if min_ts <= now {
        return has_active_state.then_some(Duration::from_millis(50));
    }
    Some(Duration::from_secs(min_ts - now).saturating_add(Duration::from_millis(50)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
    use tendril_core::group::{GroupBook, V2GroupSecrets};
    use tendril_core::group_v2::{
        EdgeGrantSender, GenesisAnchor, GenesisRoot, GroupManifestV2, GroupManifestV2Unsigned,
        GroupMemberMode, GroupMemberV2, GroupRootV2, QuorumGrant, QuorumGrantUnsigned,
        QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets, assemble_quorum_crl,
        assemble_quorum_grant, assemble_quorum_manifest, derive_edge_bootstrap,
        derive_genesis_hash, derive_group_edge_mailbox_secret, edge_bootstrap_hash_b64url,
        group_id_from_genesis_hash, rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
        sign_quorum_crl_deterministic, sign_quorum_grant_deterministic,
    };
    use tendril_core::identity::EndpointIdentity;

    use super::*;

    const BASE_NOW: u64 = 1_750_000_000;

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

    fn make_id(seed: u8) -> EndpointIdentity {
        let mut scalar = [seed; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(scalar),
            SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
        )
    }

    fn member(
        id: &EndpointIdentity,
        mode: GroupMemberMode,
        gid: &str,
        endpoints: Vec<String>,
    ) -> GroupMemberV2 {
        GroupMemberV2::new(
            id.static_key().public_bytes(),
            "n",
            mode,
            id.signing_key().public_key(),
            endpoints,
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn build_genesis(
        root: &EndpointIdentity,
        min_wire_version: u8,
        rv: Option<[u8; 32]>,
        members: &[(&EndpointIdentity, GroupMemberMode, Vec<String>)],
        expires_at: u64,
    ) -> ([u8; 32], String, GroupManifestV2) {
        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0x55; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.device_id(),
                signing_pub_hash: b64url_encode(&root.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&gh);
        let (rv_hash, edge_hash) = match rv {
            Some(key) => {
                let ek = derive_edge_bootstrap(&key, &gh, &gid).unwrap();
                (
                    Some(rendezvous_key_hash_b64url(&gid, &key).unwrap()),
                    Some(edge_bootstrap_hash_b64url(&gid, &ek).unwrap()),
                )
            }
            None => (None, None),
        };
        let mut list: Vec<GroupMemberV2> = members
            .iter()
            .map(|(id, mode, eps)| member(id, *mode, &gid, eps.clone()))
            .collect();
        list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let body = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "t".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: if min_wire_version == 1 { 0 } else { 1 },
            min_wire_version,
            ts: rfc3339(BASE_NOW),
            expires_at: rfc3339(expires_at),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: root.device_id(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                root.device_id(),
                root.signing_key().public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: rv_hash,
            edge_bootstrap_hash: edge_hash,
            members: list,
            revoked_members: Vec::new(),
        };
        let share = sign_manifest_share_deterministic(&body, &root.device_id(), root.signing_key())
            .unwrap();
        (
            gh,
            gid,
            assemble_quorum_manifest(body, vec![share]).unwrap(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_next(
        prev: &GroupManifestV2,
        root: &EndpointIdentity,
        gh: &[u8; 32],
        rv_seq: u64,
        rv: [u8; 32],
        members: &[(&EndpointIdentity, GroupMemberMode, Vec<String>)],
        revoked: Vec<String>,
        expires_at: u64,
    ) -> GroupManifestV2 {
        let ek = derive_edge_bootstrap(&rv, gh, &prev.group_id).unwrap();
        let mut list: Vec<GroupMemberV2> = members
            .iter()
            .map(|(id, mode, eps)| member(id, *mode, &prev.group_id, eps.clone()))
            .collect();
        list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let body = GroupManifestV2Unsigned {
            v: 2,
            group_id: prev.group_id.clone(),
            genesis_hash: prev.genesis_hash.clone(),
            name: prev.name.clone(),
            seq: prev.seq + 1,
            root_epoch: prev.root_epoch,
            rv_seq,
            min_wire_version: prev.min_wire_version,
            ts: rfc3339(BASE_NOW),
            expires_at: rfc3339(expires_at),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: prev.roots.clone(),
            genesis: None,
            prev_epoch_hash: None,
            root_signing_pubs: None,
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&prev.group_id, &rv).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&prev.group_id, &ek).unwrap()),
            members: list,
            revoked_members: revoked,
        };
        let share = sign_manifest_share_deterministic(&body, &root.device_id(), root.signing_key())
            .unwrap();
        assemble_quorum_manifest(body, vec![share]).unwrap()
    }

    fn build_grant(
        m: &GroupManifestV2,
        root: &EndpointIdentity,
        subject: &EndpointIdentity,
        mode: GroupMemberMode,
        nonce: [u8; 16],
        not_after: u64,
    ) -> QuorumGrant {
        let body = QuorumGrantUnsigned {
            v: 2,
            group_id: m.group_id.clone(),
            genesis_hash: m.genesis_hash.clone(),
            root_epoch: m.root_epoch,
            subject: subject.device_id(),
            mode,
            subject_static_pub: b64url_encode(subject.static_key().public_bytes()),
            caps: vec![
                format!("group.recv:{}", m.group_id),
                format!("group.send:{}", m.group_id),
            ],
            not_before: rfc3339(BASE_NOW.saturating_sub(10)),
            not_after: rfc3339(not_after),
            nonce: b64url_encode(&nonce),
        };
        let share =
            sign_quorum_grant_deterministic(&body, &root.device_id(), root.signing_key()).unwrap();
        assemble_quorum_grant(body, vec![share]).unwrap()
    }

    fn seed_book(
        gh: &[u8; 32],
        m: &GroupManifestV2,
        local: &EndpointIdentity,
        rv: Option<([u8; 32], u64)>,
        edge_from: Option<(&EndpointIdentity, [u8; 32], u64)>,
    ) -> GroupBook {
        let mut book = GroupBook::new();
        book.register_pinned_genesis_hash(*gh, None).unwrap();
        book.ingest_group_manifest_v2(
            m,
            &local.device_id(),
            local.static_key().public_bytes(),
            BASE_NOW,
            None,
            None,
        )
        .unwrap();
        if let Some((key, seq)) = rv {
            book.install_secrets_v2(
                &m.group_id,
                &m.roots[0].device_id,
                &local.device_id(),
                local.static_key().public_bytes(),
                V2GroupSecrets::new(key, seq),
                BASE_NOW,
            )
            .unwrap();
        }
        if let Some((sender, ek, rv_seq)) = edge_from {
            book.install_edge_secrets_v2(
                &m.group_id,
                &sender.device_id(),
                &local.device_id(),
                local.static_key().public_bytes(),
                V2EdgeSecrets::new(ek, rv_seq),
                BASE_NOW,
            )
            .unwrap();
        }
        book
    }

    #[test]
    fn root_and_routed_mesh_plan_dual_hub_and_edge_mailboxes() {
        let root = make_id(1);
        let mesh = make_id(2);
        let rv = [0x11; 32];
        let hints = vec![
            "relay:ws://127.0.0.1:9001/v2/relay".to_owned(),
            "ws://127.0.0.1:9002/v2/relay".to_owned(),
            "ws://127.0.0.1:9003/v1/relay".to_owned(),
        ];
        let (gh, gid, m) = build_genesis(
            &root,
            2,
            Some(rv),
            &[
                (&root, GroupMemberMode::Root, hints.clone()),
                (&mesh, GroupMemberMode::Mesh, hints),
            ],
            BASE_NOW + 3600,
        );
        let ek = derive_edge_bootstrap(&rv, &gh, &gid).unwrap();

        let root_book = seed_book(&gh, &m, &root, Some((rv, 1)), None);
        let root_plan = relay_mailbox_plan_v2(
            &root_book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );
        assert_eq!(root_plan.len(), 3);
        assert_eq!(root_plan[0].0, "v2:hub:127.0.0.1");
        assert_eq!(
            root_plan[0].2.as_deref(),
            Some(&*derive_group_mailbox_secret(&rv, 1, &root.device_id()))
        );
        assert_eq!(root_plan[1].0, "v2:edge:127.0.0.1");
        assert_eq!(
            root_plan[1].2.as_deref(),
            Some(&*derive_group_edge_mailbox_secret(&ek, 1, &root.device_id()).unwrap())
        );
        assert_eq!(root_plan[2].0, "v1:127.0.0.1");
        assert!(root_plan[2].2.is_none());

        let mesh_book = seed_book(&gh, &m, &mesh, Some((rv, 1)), None);
        let unrouted = relay_mailbox_plan_v2(
            &mesh_book,
            &gid,
            &mesh.device_id(),
            mesh.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &["ws://127.0.0.1:9003/v1/relay".to_owned()],
        );
        assert_eq!(unrouted.len(), 1);
        assert_eq!(unrouted[0].0, "v2:hub:127.0.0.1");

        let routed = relay_mailbox_plan_v2(
            &mesh_book,
            &gid,
            &mesh.device_id(),
            mesh.static_key().public_bytes(),
            BASE_NOW,
            true,
            true,
            &["ws://127.0.0.1:9003/v1/relay".to_owned()],
        );
        assert_eq!(routed.len(), 2);
        assert_eq!(routed[0].0, "v2:hub:127.0.0.1");
        assert_eq!(routed[1].0, "v2:edge:127.0.0.1");
    }

    #[test]
    fn spoke_plans_edge_only_and_observer_operator_grant_empty() {
        let root = make_id(3);
        let spoke = make_id(4);
        let obs = make_id(5);
        let grant_spoke = make_id(7);
        let grant_obs = make_id(8);
        let grant_op = make_id(9);
        let rv = [0x22; 32];
        let hints = vec![
            "ws://127.0.0.1:9010/v2/relay".to_owned(),
            "ws://127.0.0.1:9011/v1/relay".to_owned(),
        ];
        let (gh, gid, m) = build_genesis(
            &root,
            2,
            Some(rv),
            &[
                (&root, GroupMemberMode::Root, hints.clone()),
                (&spoke, GroupMemberMode::Spoke, hints.clone()),
                (&obs, GroupMemberMode::Observer, hints),
            ],
            BASE_NOW + 3600,
        );
        let ek = derive_edge_bootstrap(&rv, &gh, &gid).unwrap();

        let spoke_book = seed_book(&gh, &m, &spoke, None, Some((&root, *ek, 1)));
        let spoke_plan = relay_mailbox_plan_v2(
            &spoke_book,
            &gid,
            &spoke.device_id(),
            spoke.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );
        assert_eq!(spoke_plan.len(), 2);
        assert_eq!(spoke_plan[0].0, "v2:edge:127.0.0.1");
        assert_eq!(
            spoke_plan[0].2.as_deref(),
            Some(&*derive_group_edge_mailbox_secret(&ek, 1, &spoke.device_id()).unwrap())
        );
        assert_eq!(spoke_plan[1].0, "v1:127.0.0.1");

        // Spoke without 0x0F is empty for both v2 and v1 at floor 2.
        let spoke_no_edge = seed_book(&gh, &m, &spoke, None, None);
        assert!(
            relay_mailbox_plan_v2(
                &spoke_no_edge,
                &gid,
                &spoke.device_id(),
                spoke.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                &[],
            )
            .is_empty()
        );

        let obs_book = seed_book(&gh, &m, &obs, None, Some((&root, *ek, 1)));
        assert!(
            relay_mailbox_plan_v2(
                &obs_book,
                &gid,
                &obs.device_id(),
                obs.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                &[],
            )
            .is_empty()
        );
        assert!(
            ready_secrets_v2(
                &obs_book,
                &gid,
                &m,
                &obs.device_id(),
                GroupMemberMode::Operator,
                false
            )
            .is_none()
        );

        for (i, (node, mode)) in [
            (&grant_spoke, GroupMemberMode::Spoke),
            (&grant_obs, GroupMemberMode::Observer),
            (&grant_op, GroupMemberMode::Operator),
        ]
        .into_iter()
        .enumerate()
        {
            let mut b = GroupBook::new();
            b.register_pinned_genesis_hash(gh, None).unwrap();
            let g = build_grant(&m, &root, node, mode, [i as u8 + 1; 16], BASE_NOW + 600);
            let batch = tendril_core::group_v2::EpochBatch {
                v: 2,
                group_id: gid.clone(),
                epoch_manifests: Vec::new(),
                checkpoint_signing_pubs: None,
                tip: Some(m.clone()),
                quorum_grant: Some(g),
            };
            b.ingest_epoch_batch(
                1,
                &batch,
                &node.device_id(),
                node.static_key().public_bytes(),
                BASE_NOW,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                relay_mailbox_plan_v2(
                    &b,
                    &gid,
                    &node.device_id(),
                    node.static_key().public_bytes(),
                    BASE_NOW,
                    true,
                    false,
                    &[],
                )
                .is_empty()
            );
        }
    }

    #[test]
    fn promoted_hub_awaiting_0x0b_expired_crl_disabled_and_mismatch_are_empty() {
        let root = make_id(10);
        let peer = make_id(11);
        let rv1 = [0x33; 32];
        let rv2 = [0x44; 32];
        let hints = vec![
            "ws://127.0.0.1:9020/v2/relay".to_owned(),
            "ws://127.0.0.1:9021/v1/relay".to_owned(),
        ];
        let (gh, gid, m1) = build_genesis(
            &root,
            2,
            Some(rv1),
            &[
                (&root, GroupMemberMode::Root, hints.clone()),
                (&peer, GroupMemberMode::Spoke, hints.clone()),
            ],
            BASE_NOW + 3600,
        );
        let ek1 = derive_edge_bootstrap(&rv1, &gh, &gid).unwrap();

        // Promoted spoke -> mesh awaiting 0x0B.
        let mut book = seed_book(&gh, &m1, &peer, None, Some((&root, *ek1, 1)));
        let m2 = build_next(
            &m1,
            &root,
            &gh,
            1,
            rv1,
            &[
                (&root, GroupMemberMode::Root, hints.clone()),
                (&peer, GroupMemberMode::Mesh, hints.clone()),
            ],
            Vec::new(),
            BASE_NOW + 3600,
        );
        let out = book
            .ingest_group_manifest_v2(
                &m2,
                &peer.device_id(),
                peer.static_key().public_bytes(),
                BASE_NOW,
                None,
                None,
            )
            .unwrap();
        assert!(out.promoted_to_hub);
        assert!(book.edge_secrets_outbound_only(&gid));
        assert!(
            relay_mailbox_plan_v2(
                &book,
                &gid,
                &peer.device_id(),
                peer.static_key().public_bytes(),
                BASE_NOW,
                true,
                true,
                &[],
            )
            .is_empty()
        );

        // relay_listen == false.
        let root_book = seed_book(&gh, &m1, &root, Some((rv1, 1)), None);
        assert!(
            relay_mailbox_plan_v2(
                &root_book,
                &gid,
                &root.device_id(),
                root.static_key().public_bytes(),
                BASE_NOW,
                false,
                false,
                &[],
            )
            .is_empty()
        );
        // Expired manifest.
        assert!(
            relay_mailbox_plan_v2(
                &root_book,
                &gid,
                &root.device_id(),
                root.static_key().public_bytes(),
                BASE_NOW + 3600,
                true,
                false,
                &[],
            )
            .is_empty()
        );
        // Commitment mismatch: use a mismatched rendezvous key by ingesting m1 without rv,
        // wait - install_secrets_v2 validates commitment, so check missing rv + bad commitment
        // via a manifest without rv or by verifying install rejects mismatch.
        let missing_rv_book = seed_book(&gh, &m1, &root, None, None);
        assert!(
            relay_mailbox_plan_v2(
                &missing_rv_book,
                &gid,
                &root.device_id(),
                root.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                &[],
            )
            .is_empty()
        );
        let mut mismatch_book = seed_book(&gh, &m1, &root, None, None);
        assert!(
            mismatch_book
                .install_secrets_v2(
                    &gid,
                    &root.device_id(),
                    &root.device_id(),
                    root.static_key().public_bytes(),
                    V2GroupSecrets::new(rv2, 1),
                    BASE_NOW,
                )
                .is_err()
        );
        // CRL-revoked local device.
        let mut crl_book = seed_book(&gh, &m1, &peer, None, Some((&root, *ek1, 1)));
        let crl_body = QuorumRevocationListUnsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            root_epoch: 1,
            seq: 1,
            ts: rfc3339(BASE_NOW),
            revoked_devices: vec![peer.device_id()],
            revoked_nonces: Vec::new(),
        };
        let share = sign_quorum_crl_deterministic(&crl_body, &root.device_id(), root.signing_key())
            .unwrap();
        let crl = assemble_quorum_crl(crl_body, vec![share]).unwrap();
        crl_book
            .ingest_quorum_crl(&crl, &peer.device_id(), BASE_NOW)
            .unwrap();
        assert!(
            relay_mailbox_plan_v2(
                &crl_book,
                &gid,
                &peer.device_id(),
                peer.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                &[],
            )
            .is_empty()
        );
    }

    #[test]
    fn seq_advance_rotates_hub_only_and_rv_seq_rotates_both() {
        let root = make_id(12);
        let rv1 = [0x61; 32];
        let rv2 = [0x62; 32];
        let hints = vec!["ws://127.0.0.1:9030/v2/relay".to_owned()];
        let (gh, gid, m1) = build_genesis(
            &root,
            2,
            Some(rv1),
            &[(&root, GroupMemberMode::Root, hints.clone())],
            BASE_NOW + 3600,
        );
        let mut book = seed_book(&gh, &m1, &root, Some((rv1, 1)), None);
        let p1 = relay_mailbox_plan_v2(
            &book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );

        let m2 = build_next(
            &m1,
            &root,
            &gh,
            1,
            rv1,
            &[(&root, GroupMemberMode::Root, hints.clone())],
            Vec::new(),
            BASE_NOW + 3600,
        );
        book.ingest_group_manifest_v2(
            &m2,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            None,
            None,
        )
        .unwrap();
        book.install_secrets_v2(
            &gid,
            &root.device_id(),
            &root.device_id(),
            root.static_key().public_bytes(),
            V2GroupSecrets::new(rv1, 2),
            BASE_NOW,
        )
        .unwrap();
        let p2 = relay_mailbox_plan_v2(
            &book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );
        assert_ne!(p1[0].2, p2[0].2);
        assert_eq!(p1[1].2, p2[1].2);

        let m3 = build_next(
            &m2,
            &root,
            &gh,
            2,
            rv2,
            &[(&root, GroupMemberMode::Root, hints)],
            Vec::new(),
            BASE_NOW + 3600,
        );
        book.ingest_group_manifest_v2(
            &m3,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            None,
            None,
        )
        .unwrap();
        book.install_secrets_v2(
            &gid,
            &root.device_id(),
            &root.device_id(),
            root.static_key().public_bytes(),
            V2GroupSecrets::new(rv2, 3),
            BASE_NOW,
        )
        .unwrap();
        let p3 = relay_mailbox_plan_v2(
            &book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );
        assert_ne!(p2[0].2, p3[0].2);
        assert_ne!(p2[1].2, p3[1].2);
    }

    #[test]
    fn floor_one_emits_v1_relay_only() {
        let root = make_id(13);
        let hints = vec![
            "ws://127.0.0.1:9040/v2/relay".to_owned(),
            "ws://127.0.0.1:9041/v1/relay".to_owned(),
        ];
        let (gh, gid, m) = build_genesis(
            &root,
            1,
            None,
            &[(&root, GroupMemberMode::Root, hints)],
            BASE_NOW + 3600,
        );
        let book = seed_book(&gh, &m, &root, None, None);
        let plan = relay_mailbox_plan_v2(
            &book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &[],
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].0, "v1:127.0.0.1");
        assert!(plan[0].2.is_none());

        let filtered = relay_mailbox_plan_v2(
            &book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            &["ws://127.0.0.1:9041/v1/relay".to_owned()],
        );
        assert!(filtered.is_empty());
    }

    #[test]
    fn next_expiry_delay_handles_manifest_grants_and_busy_spin_guard() {
        let root = make_id(14);
        let edge = make_id(15);
        let (gh, gid, m) = build_genesis(
            &root,
            2,
            Some([0x77; 32]),
            &[(&root, GroupMemberMode::Root, Vec::new())],
            BASE_NOW + 100,
        );
        let mut book = seed_book(&gh, &m, &root, Some(([0x77; 32], 1)), None);
        assert_eq!(
            next_expiry_delay_v2(&book, &gid, [], true, BASE_NOW),
            Some(Duration::from_millis(100_050))
        );
        assert_eq!(
            next_expiry_delay_v2(&book, &gid, [BASE_NOW + 20], true, BASE_NOW),
            Some(Duration::from_millis(20_050))
        );
        assert_eq!(
            next_expiry_delay_v2(&book, &gid, [], true, BASE_NOW + 100),
            Some(Duration::from_millis(50))
        );
        assert_eq!(
            next_expiry_delay_v2(&book, &gid, [], false, BASE_NOW + 100),
            None
        );

        let g = build_grant(
            &m,
            &root,
            &edge,
            GroupMemberMode::Observer,
            [0x91; 16],
            BASE_NOW + 30,
        );
        book.ingest_local_quorum_grant(
            &g,
            &edge.device_id(),
            edge.static_key().public_bytes(),
            EdgeGrantSender::GroupBound {
                sender_device_id: &root.device_id(),
                sender_is_routed_mesh: false,
            },
            BASE_NOW,
        )
        .unwrap();
        assert_eq!(
            next_expiry_delay_v2(&book, &gid, [], true, BASE_NOW),
            Some(Duration::from_millis(30_050))
        );
    }

    #[cfg(feature = "p2p-iroh")]
    #[test]
    fn p2p_v2_plan_mirrors_dual_mailbox_and_readiness_rules() {
        let root = make_id(16);
        let mesh = make_id(17);
        let spoke = make_id(18);
        let rv = [0x88; 32];
        let hints = vec!["iroh://v2?relay=http://127.0.0.1:3340".to_owned()];
        let (gh, gid, m) = build_genesis(
            &root,
            2,
            Some(rv),
            &[
                (&root, GroupMemberMode::Root, hints.clone()),
                (&mesh, GroupMemberMode::Mesh, hints.clone()),
                (&spoke, GroupMemberMode::Spoke, hints.clone()),
            ],
            BASE_NOW + 3600,
        );
        let ek = derive_edge_bootstrap(&rv, &gh, &gid).unwrap();

        let root_book = seed_book(&gh, &m, &root, Some((rv, 1)), None);
        let rp = p2p_v2_plan_v2(
            &root_book,
            &gid,
            &root.device_id(),
            root.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            None,
        );
        assert_eq!(rp.len(), 2);
        assert!(rp[0].0.starts_with("p2p:hub:custom:"));
        assert!(rp[1].0.starts_with("p2p:edge:custom:"));

        let mesh_book = seed_book(&gh, &m, &mesh, Some((rv, 1)), None);
        assert_eq!(
            p2p_v2_plan_v2(
                &mesh_book,
                &gid,
                &mesh.device_id(),
                mesh.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                None,
            )
            .len(),
            1
        );
        assert_eq!(
            p2p_v2_plan_v2(
                &mesh_book,
                &gid,
                &mesh.device_id(),
                mesh.static_key().public_bytes(),
                BASE_NOW,
                true,
                true,
                None,
            )
            .len(),
            2
        );

        let spoke_book = seed_book(&gh, &m, &spoke, None, Some((&root, *ek, 1)));
        let sp = p2p_v2_plan_v2(
            &spoke_book,
            &gid,
            &spoke.device_id(),
            spoke.static_key().public_bytes(),
            BASE_NOW,
            true,
            false,
            None,
        );
        assert_eq!(sp.len(), 1);
        assert!(sp[0].0.starts_with("p2p:edge:custom:"));

        let (gh1, gid1, m1) = build_genesis(
            &root,
            1,
            None,
            &[(&root, GroupMemberMode::Root, hints)],
            BASE_NOW + 3600,
        );
        let b1 = seed_book(&gh1, &m1, &root, None, None);
        assert!(
            p2p_v2_plan_v2(
                &b1,
                &gid1,
                &root.device_id(),
                root.static_key().public_bytes(),
                BASE_NOW,
                true,
                false,
                None,
            )
            .is_empty()
        );
    }
}
