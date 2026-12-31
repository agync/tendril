//! `tendril group` subcommands and the `serve` hook that answers group dials.
//!
//! All membership, signing, and authorization logic lives in `tendril-core` and
//! `tendril-runtime`; this module only parses arguments, calls those APIs, and prints JSON.

use std::error::Error;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde::Serialize;
use tendril_core::error::CoreError;
use tendril_core::grants::Capability;
use tendril_core::group::{
    DEFAULT_MANIFEST_VALIDITY_SECS, GroupBook, GroupManifest, MAX_REVOKED_MEMBERS, V2GroupSecrets,
    root_crl, roster_revokes_member,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::Roster;
use tendril_runtime::{
    BroadcastReport, BrokerDialer, DirectDialer, GroupEvent, GroupFrameKind, GroupHub, GroupPool,
    GroupPoolConfig, GroupPoolV2, GroupV2Event, GroupV2FrameKind, HalfOpenGuard, InboundSession,
    LocalDialer, OverlayDialer, P2pDialer, P2pOptions, PathDialer, PathStream, PowerProfile,
    PreAuthRateLimiter, RelayClientAuth, RelayDialer, RosterStamp, RuntimeError, SessionEvent,
    StateStore, V2ResponderState, group_add_member, group_create, group_remove_member, group_renew,
    group_v2_install_secrets, handle_session_group_frame, handle_session_group_v2_frame,
};
use tokio::task::JoinHandle;

use crate::{
    P2pTransportArgs, RelayAuthArgs, build_p2p_dialer_options_with_profile,
    build_p2p_group_dialer_options, listener_port_mapping_override, print_json_line,
    resolve_p2p_relay_auth, resolve_relay_auth, validate_explicit_p2p_args,
};

const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 10;

/// `group remove` and `group show` say how few places for removed devices are left from here on.
const PLACES_WARNING: usize = 32;

#[derive(Debug, Clone, Args)]
pub struct GroupDialArgs {
    #[command(flatten)]
    pub(crate) relay_auth: RelayAuthArgs,
    /// Enable the p2p (iroh) dialer for `iroh://` member endpoints.
    #[arg(long)]
    p2p: bool,
    #[command(flatten)]
    pub(crate) p2p_args: P2pTransportArgs,
}

impl GroupDialArgs {
    pub(crate) fn p2p_enabled(&self) -> bool {
        self.p2p
            || self.p2p_args.p2p_local
            || !self.p2p_args.p2p_relay.is_empty()
            || self.p2p_args.p2p_pkarr
            || self.p2p_args.p2p_relay_token_file.is_some()
            || self.p2p_args.p2p_api_secret_file.is_some()
    }
}

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// Create a group rooted at the local identity and persist its manifest and rendezvous key.
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        wire_v2: bool,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
    },
    /// Add an already paired peer to a group the local identity roots.
    Add {
        group_id: String,
        #[arg(long)]
        peer: String,
        #[arg(long = "cap")]
        caps: Vec<String>,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
    },
    /// Revoke a member of a group the local identity roots and rotate its rendezvous key.
    Remove {
        group_id: String,
        #[arg(long)]
        peer: String,
    },
    /// Give a group the local identity roots a new expiry, keeping the same members.
    Renew {
        group_id: String,
        /// Lifetime from now in seconds, at most 90 days.
        #[arg(long, default_value_t = DEFAULT_MANIFEST_VALIDITY_SECS)]
        ttl_secs: u64,
    },
    /// Push the latest manifest (and rendezvous key when admin) to reachable members.
    Sync {
        group_id: String,
        #[arg(long, default_value_t = DEFAULT_SYNC_TIMEOUT_SECS)]
        timeout: u64,
        #[command(flatten)]
        dial: GroupDialArgs,
    },
    /// Broadcast one message to every reachable member holding `group.recv`.
    Broadcast {
        group_id: String,
        #[arg(long, allow_hyphen_values = true)]
        message: String,
        #[arg(long)]
        cap: Option<String>,
        #[arg(long, default_value_t = DEFAULT_SYNC_TIMEOUT_SECS)]
        timeout: u64,
        #[command(flatten)]
        dial: GroupDialArgs,
    },
    /// List stored groups without secrets.
    List,
    /// Show one stored group manifest without secrets.
    Show { group_id: String },
    /// Operate multi-root quorum groups v2 (`spec/groups-v2.md`).
    V2 {
        #[command(subcommand)]
        cmd: crate::group_v2::GroupV2Command,
    },
}

fn load_identity(store: &StateStore) -> Result<EndpointIdentity, Box<dyn Error>> {
    Ok(store.load_or_generate_identity(None)?)
}

fn manifest_json(manifest: &GroupManifest) -> Result<serde_json::Value, Box<dyn Error>> {
    Ok(serde_json::to_value(manifest)?)
}

fn is_local_root(book: &GroupBook, group_id: &str, identity: &EndpointIdentity) -> bool {
    book.root_signing_pub(group_id) == Some(identity.signing_key().public_key())
}

fn is_active_member(manifest: &GroupManifest, device_id: &str) -> bool {
    manifest.members.iter().any(|m| m.device_id == device_id)
        && !manifest.revoked_members.iter().any(|r| r == device_id)
}

/// Builds the dialer set shared by `group` subcommands and `serve`: direct, local, relay (with
/// auth), overlay, broker, and p2p when `p2p_args` is `Some`.
pub(crate) async fn build_dialers(
    relay_auth: RelayClientAuth,
    p2p_args: Option<&P2pTransportArgs>,
    power_profile: PowerProfile,
) -> Result<Vec<Arc<dyn PathDialer>>, Box<dyn Error>> {
    let mut dialers: Vec<Arc<dyn PathDialer>> = vec![
        Arc::new(DirectDialer::new()),
        Arc::new(LocalDialer::new()),
        Arc::new(RelayDialer::new().with_auth(relay_auth)),
        Arc::new(OverlayDialer::new()),
        Arc::new(BrokerDialer::new()),
    ];
    if let Some(args) = p2p_args {
        validate_explicit_p2p_args(args)?;
        let opts = build_p2p_dialer_options_with_profile(args, "", None, power_profile)?;
        dialers.push(Arc::new(P2pDialer::bind_with_options(opts).await?));
    }
    Ok(dialers)
}

pub(crate) async fn build_pool_config(
    dial: &GroupDialArgs,
    timeout_secs: u64,
    mesh_routes_edges: bool,
) -> Result<GroupPoolConfig, Box<dyn Error>> {
    validate_explicit_p2p_args(&dial.p2p_args)?;
    let auth = resolve_relay_auth(&dial.relay_auth)?;
    let dialers = build_dialers(
        auth.clone(),
        dial.p2p_enabled().then_some(&dial.p2p_args),
        PowerProfile::Standard,
    )
    .await?;
    let mut config = GroupPoolConfig::new(dialers)
        .with_dial_budget(Duration::from_secs(timeout_secs.max(1)))
        .with_relay_auth(auth)
        .with_mesh_routes_edges(mesh_routes_edges);
    if dial.p2p_enabled() {
        let p2p_auth = resolve_p2p_relay_auth(&dial.p2p_args)?;
        config = config
            .with_p2p_options(build_p2p_group_dialer_options(&dial.p2p_args, p2p_auth)?)
            .with_p2p_listener_port_mapping(listener_port_mapping_override(&dial.p2p_args));
    }
    Ok(config)
}

async fn open_pool(
    store: &StateStore,
    identity: EndpointIdentity,
    group_id: &str,
    dial: &GroupDialArgs,
    timeout_secs: u64,
) -> Result<GroupPool, Box<dyn Error>> {
    let config = build_pool_config(dial, timeout_secs, false).await?;
    Ok(GroupPool::open(
        store.clone(),
        Arc::new(identity),
        group_id,
        config,
        None,
    )?)
}

#[derive(Serialize)]
struct SyncOut<'a> {
    group_id: &'a str,
    seq: u64,
    #[serde(flatten)]
    report: &'a BroadcastReport,
}

pub async fn run(store: Arc<StateStore>, cmd: GroupCommand) -> Result<(), Box<dyn Error>> {
    match cmd {
        GroupCommand::Create {
            name,
            wire_v2,
            endpoints,
        } => create(&store, &name, wire_v2, endpoints),
        GroupCommand::Add {
            group_id,
            peer,
            caps,
            endpoints,
        } => add(&store, &group_id, &peer, caps, endpoints),
        GroupCommand::Remove { group_id, peer } => remove(&store, &group_id, &peer),
        GroupCommand::Renew { group_id, ttl_secs } => renew(&store, &group_id, ttl_secs),
        GroupCommand::Sync {
            group_id,
            timeout,
            dial,
        } => {
            let identity = load_identity(&store)?;
            let pool = open_pool(&store, identity, &group_id, &dial, timeout).await?;
            let outcome = tokio::time::timeout(Duration::from_secs(timeout.max(1)), pool.sync())
                .await
                .map_err(|_| "group sync timed out")?;
            let seq = pool.manifest().map(|m| m.seq);
            pool.close();
            let report = outcome?;
            print_json_line(&SyncOut {
                group_id: &group_id,
                seq: seq?,
                report: &report,
            });
            Ok(())
        }
        GroupCommand::Broadcast {
            group_id,
            message,
            cap,
            timeout,
            dial,
        } => {
            let identity = load_identity(&store)?;
            let pool = open_pool(&store, identity, &group_id, &dial, timeout).await?;
            let limit = Duration::from_secs(timeout.max(1));
            // One limit to dial, one for the answer: the process ends after this.
            let outcome = tokio::time::timeout(
                limit.saturating_mul(2),
                pool.broadcast_acknowledged(cap.as_deref(), message.as_bytes(), limit),
            )
            .await
            .map_err(|_| "group broadcast timed out")?;
            pool.close();
            print_json_line(&outcome?);
            Ok(())
        }
        GroupCommand::List => list(&store),
        GroupCommand::Show { group_id } => show(&store, &group_id),
        GroupCommand::V2 { cmd } => crate::group_v2::run(store, cmd).await,
    }
}

/// Adds `revoked_places_left` to the output for a v1 group and, once few are left, says so on
/// stderr.
fn count_places_left(out: &mut serde_json::Value, group_id: &str, manifest: &GroupManifest) {
    let left = MAX_REVOKED_MEMBERS.saturating_sub(manifest.revoked_members.len());
    out["revoked_places_left"] = left.into();
    if left <= PLACES_WARNING {
        eprintln!(
            "group {group_id}: {left} of {MAX_REVOKED_MEMBERS} places for removed devices left. \
             A removed device keeps its place for good, and at 0 no device can be removed any \
             more. Way out: a new v2 group (`tendril group v2 init-single`), which works with \
             the same identity."
        );
    }
}

fn create(
    store: &StateStore,
    name: &str,
    wire_v2: bool,
    endpoints: Vec<String>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let manifest = group_create(
        store,
        &identity,
        name,
        if wire_v2 { 2 } else { 1 },
        endpoints,
    )?;
    print_json_line(&serde_json::json!({
        "group_id": manifest.group_id,
        "seq": manifest.seq,
        "manifest": manifest_json(&manifest)?,
    }));
    Ok(())
}

fn add(
    store: &StateStore,
    group_id: &str,
    peer: &str,
    caps: Vec<String>,
    endpoints: Vec<String>,
) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let manifest = group_add_member(store, &identity, group_id, peer, caps, endpoints)?;
    print_json_line(&manifest_json(&manifest)?);
    Ok(())
}

fn remove(store: &StateStore, group_id: &str, peer: &str) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let manifest = group_remove_member(store, &identity, group_id, peer)?;
    let mut out = manifest_json(&manifest)?;
    count_places_left(&mut out, group_id, &manifest);
    print_json_line(&out);
    Ok(())
}

fn renew(store: &StateStore, group_id: &str, ttl_secs: u64) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let manifest = group_renew(store, &identity, group_id, ttl_secs)?;
    print_json_line(&manifest_json(&manifest)?);
    crate::note_revoked_members(store, group_id);
    Ok(())
}

fn role_of(
    book: &GroupBook,
    manifest: &GroupManifest,
    identity: &EndpointIdentity,
) -> &'static str {
    if is_local_root(book, &manifest.group_id, identity) {
        "root"
    } else if is_active_member(manifest, &identity.device_id()) {
        "member"
    } else {
        "removed"
    }
}

fn list(store: &StateStore) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let book = store.load_group_book()?;
    let groups: Vec<serde_json::Value> = book
        .group_ids()
        .iter()
        .filter_map(|id| book.manifest(id))
        .map(|m| {
            serde_json::json!({
                "group_id": m.group_id,
                "name": m.name,
                "seq": m.seq,
                "min_wire_version": m.min_wire_version,
                "role": role_of(&book, m, &identity),
                "members": m.members.len(),
                "revoked": m.revoked_members.len(),
                "expires_at": m.expires_at,
            })
        })
        .collect();
    print_json_line(&serde_json::json!({ "groups": groups }));
    Ok(())
}

fn show(store: &StateStore, group_id: &str) -> Result<(), Box<dyn Error>> {
    let identity = load_identity(store)?;
    let book = store.load_group_book()?;
    let Some(manifest) = book.manifest(group_id) else {
        if book.manifest_v2(group_id).is_some() {
            return crate::group_v2::show(store, group_id);
        }
        return Err(CoreError::GroupNotFound(group_id.to_owned()).into());
    };
    let mut out = serde_json::json!({
        "group_id": manifest.group_id,
        "role": role_of(&book, manifest, &identity),
        "rendezvous_seq": book.secrets(group_id).map(V2GroupSecrets::seq),
        "manifest": manifest_json(manifest)?,
    });
    count_places_left(&mut out, group_id, manifest);
    print_json_line(&out);
    Ok(())
}

/// Ingests a `0x0A` or `0x0B` received on an ordinary session during `serve` through the
/// runtime, prints the redacted outcome, and reports whether the frame was ingested.
pub fn handle_group_frame(
    store: &StateStore,
    local_id: &str,
    peer_id: &str,
    event: &SessionEvent,
) -> bool {
    let Some(outcome) = handle_session_group_frame(store, local_id, peer_id, event) else {
        return false;
    };
    let kind = match outcome.kind {
        GroupFrameKind::Manifest => "manifest",
        GroupFrameKind::Rendezvous => "rendezvous",
    };
    let verdict = if outcome.ingested {
        "ingested"
    } else {
        "rejected"
    };
    let mut line = serde_json::json!({
        "event": format!("group_{kind}_{verdict}"),
        "group_id": outcome.group_id,
        "seq": outcome.seq,
        "peer_device_id": peer_id,
    });
    if let Some(error) = outcome.error {
        line["error"] = serde_json::Value::String(error);
    }
    print_json_line(&line);
    outcome.ingested
}

/// Dispatches v1 `0x0A`/`0x0B` and v2 `0x0B`/`0x0E`/`0x0F` frames received on an ordinary session
/// during `serve`, printing a redacted outcome without secret bytes.
pub fn handle_group_or_v2_frame(
    store: &StateStore,
    local_id: &str,
    local_static_pub: &[u8; 32],
    peer_id: &str,
    event: &SessionEvent,
) -> bool {
    match event {
        SessionEvent::GroupRendezvousReceived(frame) => {
            let is_v2 = match store.load_group_book() {
                Ok(book) => book.manifest_v2(&frame.group_id).is_some(),
                Err(err) => {
                    print_json_line(&serde_json::json!({
                        "event": "group_v2_rendezvous_rejected",
                        "group_id": frame.group_id,
                        "seq": frame.seq,
                        "peer_device_id": peer_id,
                        "error": err.to_string(),
                    }));
                    return false;
                }
            };
            if !is_v2 {
                return handle_group_frame(store, local_id, peer_id, event);
            }
            let now = crate::now_unix();
            let res = group_v2_install_secrets(
                store,
                &frame.group_id,
                peer_id,
                local_id,
                local_static_pub,
                frame.secrets(),
                now,
            );
            let ingested = res.is_ok();
            let verdict = if ingested { "ingested" } else { "rejected" };
            let mut line = serde_json::json!({
                "event": format!("group_v2_rendezvous_{verdict}"),
                "group_id": frame.group_id,
                "seq": frame.seq,
                "peer_device_id": peer_id,
            });
            if let Err(err) = res {
                line["error"] = serde_json::Value::String(err.to_string());
            }
            print_json_line(&line);
            ingested
        }
        SessionEvent::GroupBundleReceived(_) | SessionEvent::GroupEdgeBootstrapReceived(_) => {
            let Some(outcome) =
                handle_session_group_v2_frame(store, local_id, local_static_pub, peer_id, event)
            else {
                return false;
            };
            let kind = match outcome.kind {
                GroupV2FrameKind::ManifestV2 => "manifest_v2",
                GroupV2FrameKind::EpochBatch => "epoch_batch",
                GroupV2FrameKind::QuorumCrl => "quorum_crl",
                GroupV2FrameKind::QuorumGrant => "quorum_grant",
                GroupV2FrameKind::GroupSyncSummary => "sync_summary",
                GroupV2FrameKind::EdgeBootstrap => "edge_bootstrap",
            };
            let verdict = if outcome.ingested {
                "ingested"
            } else {
                "rejected"
            };
            let mut line = serde_json::json!({
                "event": format!("group_v2_{kind}_{verdict}"),
                "group_id": outcome.group_id,
                "peer_device_id": peer_id,
            });
            if let Some(error) = outcome.error {
                line["error"] = serde_json::Value::String(error);
            }
            print_json_line(&line);
            outcome.ingested
        }
        SessionEvent::GroupManifestReceived(_) => {
            handle_group_frame(store, local_id, peer_id, event)
        }
        _ => false,
    }
}

/// `serve` glue around the runtime [`GroupHub`]: keeps pools in sync with the stored book and
/// prints each pool's events. `serve` refreshes it at startup, on its 250 ms tick, after each
/// ingested group frame, and before routing an inbound session, so a relay-only member opens its
/// pools (and registers their relay mailboxes) without waiting for an inbound stream.
pub struct ServeGroups {
    hub: GroupHub,
    store: Arc<StateStore>,
    local_id: String,
    redact_logs: bool,
    printers: StdMutex<Vec<JoinHandle<()>>>,
}

/// P2P options forwarded by `serve` into [`ServeGroups::new`].
pub struct ServeP2pConfig {
    pub dialer_options: Option<P2pOptions>,
    pub listener_port_mapping: Option<bool>,
}

impl ServeGroups {
    /// Builds the serving hub. Its pools register the identity's relay mailboxes
    /// (`relay_listen`) with `relay_auth`, except on `served_v1_relay`, the `/v1/relay` URL
    /// whose mailbox `serve` already registers and routes to the hub itself.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<StateStore>,
        identity: Arc<EndpointIdentity>,
        dialers: Vec<Arc<dyn PathDialer>>,
        relay_auth: RelayClientAuth,
        served_v1_relay: Option<String>,
        p2p: ServeP2pConfig,
        redact_logs: bool,
        power_profile: PowerProfile,
        mesh_routes_edges: bool,
    ) -> Arc<Self> {
        let mut config = GroupPoolConfig::new(dialers)
            .with_relay_auth(relay_auth)
            .with_relay_listen(true)
            .with_served_v1_relays(served_v1_relay.into_iter().collect())
            .with_power_profile(power_profile)
            .with_p2p_listener_port_mapping(p2p.listener_port_mapping)
            .with_mesh_routes_edges(mesh_routes_edges);
        if let Some(opts) = p2p.dialer_options {
            config = config.with_p2p_options(opts);
        }
        let local_id = identity.device_id();
        Arc::new(Self {
            hub: GroupHub::new((*store).clone(), identity, config, None),
            store,
            local_id,
            redact_logs,
            printers: StdMutex::new(Vec::new()),
        })
    }

    /// Syncs v1 and v2 pools with the stored book and reports whether any pool is open.
    pub fn refresh(&self) -> bool {
        match self.hub.sync() {
            Ok(opened) => {
                let mut printers = self.printers.lock().unwrap_or_else(|e| e.into_inner());
                printers.retain(|p| !p.is_finished());
                for pool in opened {
                    printers.push(spawn_event_printer(
                        pool,
                        Arc::clone(&self.store),
                        self.local_id.clone(),
                        self.redact_logs,
                    ));
                }
            }
            Err(err) => tracing::debug!(error = %err, "group pools not synced"),
        }
        match self.hub.sync_v2() {
            Ok(opened) => {
                let mut printers = self.printers.lock().unwrap_or_else(|e| e.into_inner());
                printers.retain(|p| !p.is_finished());
                for pool in opened {
                    printers.push(spawn_v2_event_printer(
                        pool,
                        Arc::clone(&self.store),
                        self.local_id.clone(),
                        self.redact_logs,
                    ));
                }
            }
            Err(err) => tracing::debug!(error = %err, "group v2 pools not synced"),
        }
        !self.hub.pools().is_empty() || !self.hub.pools_v2().is_empty()
    }

    /// Authenticates and routes one inbound session through the hub. Ordinary sessions are
    /// returned to the caller; group sessions are installed in their pool.
    pub async fn accept(
        &self,
        stream: Box<dyn PathStream>,
        v2_state: &V2ResponderState,
        rate_limiter: &PreAuthRateLimiter,
        guard: HalfOpenGuard,
    ) -> Option<InboundSession> {
        match self
            .hub
            .accept(stream, v2_state, Some(rate_limiter), Some(guard))
            .await
        {
            Ok(InboundSession::Group {
                group_id,
                peer_device_id,
            }) => {
                print_json_line(&serde_json::json!({
                    "event": "group_session_established",
                    "group_id": group_id,
                    "peer_device_id": peer_device_id,
                }));
                None
            }
            Ok(ordinary) => Some(ordinary),
            Err(err) => {
                tracing::debug!(error = %err, "inbound session refused");
                None
            }
        }
    }

    pub fn shutdown(&self) {
        self.hub.close();
        for printer in std::mem::take(&mut *self.printers.lock().unwrap_or_else(|e| e.into_inner()))
        {
            printer.abort();
        }
    }
}

/// Re-checks stored roster and group state before `serve` prints a queued group data line,
/// matching the ordinary session print check in `main.rs`.
struct GroupPrintGuard {
    store: Arc<StateStore>,
    local_id: String,
    roster: Option<Roster>,
    roster_stamp: Option<RosterStamp>,
    book: Option<GroupBook>,
    groups_stamp: Option<RosterStamp>,
}

impl GroupPrintGuard {
    fn new(store: Arc<StateStore>, local_id: String) -> Self {
        Self {
            store,
            local_id,
            roster: None,
            roster_stamp: None,
            book: None,
            groups_stamp: None,
        }
    }

    fn refresh(&mut self) -> Result<(), RuntimeError> {
        let roster_stamp = self.store.roster_stamp()?;
        if self.roster.is_none() || roster_stamp != self.roster_stamp {
            let (roster, fresh) = self.store.load_roster_with_stamp()?;
            self.roster = Some(roster);
            self.roster_stamp = fresh;
        }
        let groups_stamp = self.store.groups_stamp()?;
        if self.book.is_none() || groups_stamp != self.groups_stamp {
            let book = self.store.load_group_book()?;
            self.book = Some(book);
            self.groups_stamp = groups_stamp;
        }
        Ok(())
    }

    fn allow_v1_sender(&mut self, group_id: &str, sender: &str) -> bool {
        if self.refresh().is_err() {
            tracing::warn!(
                group_id,
                sender,
                "group data not printed: stored state unreadable"
            );
            return false;
        }
        let (Some(roster), Some(book)) = (self.roster.as_ref(), self.book.as_ref()) else {
            return false;
        };
        let Some(manifest) = book.manifest(group_id) else {
            return false;
        };
        if !is_active_member(manifest, &self.local_id) {
            return false;
        }
        let Some(member) = manifest.members.iter().find(|m| m.device_id == sender) else {
            return false;
        };
        if roster_revokes_member(
            roster,
            sender,
            &member.static_pub,
            &member.relay_pub,
            &member.signing_pub_hash,
        ) {
            return false;
        }
        let (Some(root_id), Some(root_pub)) = (
            book.root_device_id(group_id),
            book.root_signing_pub(group_id),
        ) else {
            return false;
        };
        let Ok(crl) = root_crl(roster, &root_id, root_pub, Some(&self.local_id)) else {
            return false;
        };
        if crl
            .as_ref()
            .is_some_and(|c| c.revoked_devices.iter().any(|d| d == &self.local_id))
        {
            return false;
        }
        book.check_accepted_data(group_id, sender, crl.as_ref())
            .is_ok()
    }

    fn allow_v2_sender(
        &mut self,
        group_id: &str,
        sender: &str,
        local_nonce: Option<&str>,
        edge_nonce: Option<&str>,
    ) -> bool {
        if self.refresh().is_err() {
            tracing::warn!(
                group_id,
                sender,
                "group v2 data not printed: stored state unreadable"
            );
            return false;
        }
        let (Some(roster), Some(book)) = (self.roster.as_ref(), self.book.as_ref()) else {
            return false;
        };
        let Some(manifest) = book.manifest_v2(group_id) else {
            return false;
        };
        let crl = book.active_crl_v2(group_id);
        let nonce_revoked = |nonce: &str| {
            crl.is_some_and(|c| c.revoked_nonces.iter().any(|revoked| revoked == nonce))
        };
        let has_revoked_nonces = crl.is_some_and(|c| !c.revoked_nonces.is_empty());
        let revoked_in_group = |id: &str| {
            manifest.revoked_members.iter().any(|r| r == id)
                || crl.is_some_and(|c| c.revoked_devices.iter().any(|r| r == id))
        };
        if revoked_in_group(&self.local_id) || revoked_in_group(sender) {
            return false;
        }
        let stored_local_nonce = book.local_grant_v2(group_id).map(|g| g.nonce.as_str());
        if stored_local_nonce.is_some_and(nonce_revoked) {
            return false;
        }
        if !manifest
            .members
            .iter()
            .any(|m| m.device_id == self.local_id)
        {
            let Some(nonce) = stored_local_nonce.or(local_nonce) else {
                return false;
            };
            if nonce_revoked(nonce) {
                return false;
            }
        }
        if let Some(member) = manifest.members.iter().find(|m| m.device_id == sender) {
            if roster_revokes_member(
                roster,
                sender,
                &member.static_pub,
                &member.relay_pub,
                &member.signing_pub_hash,
            ) {
                return false;
            }
            let Ok(send_cap) = Capability::parse(&format!("group.send:{group_id}")) else {
                return false;
            };
            return member
                .caps
                .iter()
                .any(|raw| Capability::parse(raw).is_ok_and(|held| held.covers(&send_cap)));
        }
        // Senders absent from manifest.members are v2 edge (QuorumGrant) senders; grant and key
        // checks already ran in v2_pool.rs.
        !roster.revokes_device_id(sender)
            && edge_nonce.map_or(!has_revoked_nonces, |n| !nonce_revoked(n))
    }
}

fn spawn_event_printer(
    pool: GroupPool,
    store: Arc<StateStore>,
    local_id: String,
    redact_logs: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let group_id = pool.group_id().to_owned();
        let mut guard = GroupPrintGuard::new(store, local_id);
        loop {
            let Some(event) = pool.poll_event(Duration::from_millis(500)).await else {
                if pool.is_closed() {
                    return;
                }
                continue;
            };
            if let GroupEvent::AppData {
                sender_device_id, ..
            } = &event
                && !guard.allow_v1_sender(&group_id, sender_device_id)
            {
                continue;
            }
            print_group_event(&group_id, &event, redact_logs);
        }
    })
}

fn print_group_event(group_id: &str, event: &GroupEvent, redact_logs: bool) {
    match event {
        GroupEvent::AppData {
            sender_device_id,
            payload,
        } => {
            let shown = if redact_logs {
                "<redacted>".to_owned()
            } else {
                String::from_utf8_lossy(payload).into_owned()
            };
            print_json_line(&serde_json::json!({
                "event": "group_data",
                "group_id": group_id,
                "sender_device_id": sender_device_id,
                "len": payload.len(),
                "utf8": shown,
            }));
        }
        GroupEvent::ManifestUpdated { seq } => print_json_line(&serde_json::json!({
            "event": "group_manifest_updated",
            "group_id": group_id,
            "seq": seq,
        })),
        GroupEvent::MemberJoined { device_id } => print_json_line(&serde_json::json!({
            "event": "group_member_joined",
            "group_id": group_id,
            "device_id": device_id,
        })),
        GroupEvent::MemberRevoked { device_id } => print_json_line(&serde_json::json!({
            "event": "group_member_revoked",
            "group_id": group_id,
            "device_id": device_id,
        })),
        GroupEvent::Audit(audit) => print_json_line(&serde_json::json!({
            "event": "group_audit",
            "group_id": group_id,
            "subject": audit.subject,
            "cap": audit.cap,
            "allow": audit.allow,
            "reason": audit.reason,
        })),
    }
}

fn spawn_v2_event_printer(
    pool: GroupPoolV2,
    store: Arc<StateStore>,
    local_id: String,
    redact_logs: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let group_id = pool.group_id().to_owned();
        let mut guard = GroupPrintGuard::new(store, local_id);
        loop {
            let Some(event) = pool.poll_event(Duration::from_millis(500)).await else {
                if pool.is_closed() {
                    return;
                }
                continue;
            };
            if let GroupV2Event::AppData {
                sender_device_id, ..
            } = &event
            {
                let local_nonce = pool.local_grant_nonce();
                let edge_nonce = pool.edge_grant_nonce(sender_device_id);
                if !guard.allow_v2_sender(
                    &group_id,
                    sender_device_id,
                    local_nonce.as_deref(),
                    edge_nonce.as_deref(),
                ) {
                    continue;
                }
            }
            print_group_v2_event(&group_id, &event, redact_logs);
        }
    })
}

fn print_group_v2_event(group_id: &str, event: &GroupV2Event, redact_logs: bool) {
    match event {
        GroupV2Event::AppData {
            sender_device_id,
            payload,
        } => {
            let shown = if redact_logs {
                "<redacted>".to_owned()
            } else {
                String::from_utf8_lossy(payload).into_owned()
            };
            print_json_line(&serde_json::json!({
                "event": "group_v2_data",
                "group_id": group_id,
                "sender_device_id": sender_device_id,
                "len": payload.len(),
                "utf8": shown,
            }));
        }
        GroupV2Event::ManifestUpdated { root_epoch, seq } => print_json_line(&serde_json::json!({
            "event": "group_v2_manifest_updated",
            "group_id": group_id,
            "root_epoch": root_epoch,
            "seq": seq,
        })),
        GroupV2Event::CrlUpdated { root_epoch, seq } => print_json_line(&serde_json::json!({
            "event": "group_v2_crl_updated",
            "group_id": group_id,
            "root_epoch": root_epoch,
            "seq": seq,
        })),
        GroupV2Event::GrantUpdated { mode } => print_json_line(&serde_json::json!({
            "event": "group_v2_grant_updated",
            "group_id": group_id,
            "mode": mode,
        })),
        GroupV2Event::MemberJoined { device_id } => print_json_line(&serde_json::json!({
            "event": "group_v2_member_joined",
            "group_id": group_id,
            "device_id": device_id,
        })),
        GroupV2Event::MemberRevoked { device_id } => print_json_line(&serde_json::json!({
            "event": "group_v2_member_revoked",
            "group_id": group_id,
            "device_id": device_id,
        })),
        GroupV2Event::Audit(audit) => print_json_line(&serde_json::json!({
            "event": "group_v2_audit",
            "group_id": group_id,
            "subject": audit.subject,
            "cap": audit.cap,
            "allow": audit.allow,
            "reason": audit.reason,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendril_runtime::group_v2_init_single;

    #[test]
    fn print_guard_drops_revoked_v1_and_v2_senders() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Arc::new(StateStore::open_or_create(dir.path()).expect("open store"));
        let root = store.load_or_generate_identity(None).expect("root id");
        let peer = EndpointIdentity::generate().expect("peer id");
        let peer_id = peer.device_id();
        store
            .update_roster(|roster| {
                roster.record_pending_pair(
                    *peer.static_key().public_bytes(),
                    Some(peer.signing_key().public_key().clone()),
                    "peer".to_owned(),
                    "cli".to_owned(),
                    "1234".to_owned(),
                )?;
                roster.confirm_peer(&peer_id, Some("1234"))?;
                Ok(())
            })
            .expect("pair peer");

        let manifest = group_create(&store, &root, "team", 1, vec![]).expect("create v1 group");
        let gid = manifest.group_id;
        group_add_member(&store, &root, &gid, &peer_id, vec![], vec![]).expect("add v1 member");

        let v2 = group_v2_init_single(
            &store,
            &root,
            "team-v2",
            1,
            vec![],
            DEFAULT_MANIFEST_VALIDITY_SECS,
            crate::now_unix(),
        )
        .expect("create v2 group");

        let mut guard = GroupPrintGuard::new(Arc::clone(&store), root.device_id());
        assert!(guard.allow_v1_sender(&gid, &peer_id));
        assert!(guard.allow_v2_sender(&v2.group_id, &peer_id, None, None));

        store
            .update_roster(|roster| {
                roster.revoke_peer_at(&peer_id, true, crate::now_unix())?;
                Ok(())
            })
            .expect("revoke peer");

        assert!(!guard.allow_v1_sender(&gid, &peer_id));
        assert!(!guard.allow_v2_sender(&v2.group_id, &peer_id, None, None));
    }

    #[test]
    fn print_guard_drops_v2_revoked_grant_nonces() {
        use tendril_core::crypto::b64url_encode;
        use tendril_core::group_v2::{
            GROUP_V2_VERSION, GroupMemberMode, QuorumGrantUnsigned, QuorumRevocationListUnsigned,
            assemble_quorum_crl, assemble_quorum_grant, sign_quorum_crl, sign_quorum_grant,
        };
        use tendril_runtime::{default_group_caps, format_rfc3339_utc, group_v2_ingest_crl};

        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Arc::new(StateStore::open_or_create(dir.path()).expect("open store"));
        let root = store.load_or_generate_identity(None).expect("root id");
        let root_id = root.device_id();
        let edge = EndpointIdentity::generate().expect("edge id");
        let edge_id = edge.device_id();
        let now = crate::now_unix();

        let v2 = group_v2_init_single(
            &store,
            &root,
            "team-v2",
            1,
            vec![],
            DEFAULT_MANIFEST_VALIDITY_SECS,
            now,
        )
        .expect("create v2 group");

        let revoked_nonce = b64url_encode(&[0x11; 16]);
        let allowed_nonce = b64url_encode(&[0x22; 16]);
        let crl_unsigned = QuorumRevocationListUnsigned {
            v: GROUP_V2_VERSION,
            group_id: v2.group_id.clone(),
            genesis_hash: v2.manifest.genesis_hash.clone(),
            root_epoch: v2.manifest.root_epoch,
            seq: 1,
            revoked_devices: vec![],
            revoked_nonces: vec![revoked_nonce.clone()],
            ts: format_rfc3339_utc(now),
        };
        let crl_sig =
            sign_quorum_crl(&crl_unsigned, &root_id, root.signing_key()).expect("sign crl");
        let crl = assemble_quorum_crl(crl_unsigned, vec![crl_sig]).expect("assemble crl");

        let grant_unsigned = QuorumGrantUnsigned {
            v: GROUP_V2_VERSION,
            group_id: v2.group_id.clone(),
            genesis_hash: v2.manifest.genesis_hash.clone(),
            root_epoch: v2.manifest.root_epoch,
            subject: edge_id.clone(),
            mode: GroupMemberMode::Spoke,
            subject_static_pub: b64url_encode(edge.static_key().public_bytes()),
            caps: default_group_caps(&v2.group_id),
            not_before: format_rfc3339_utc(now),
            not_after: format_rfc3339_utc(now + 3600),
            nonce: revoked_nonce.clone(),
        };
        let grant_sig =
            sign_quorum_grant(&grant_unsigned, &root_id, root.signing_key()).expect("sign grant");
        let grant = assemble_quorum_grant(grant_unsigned, vec![grant_sig]).expect("assemble grant");

        let mut raw: serde_json::Value =
            serde_json::to_value(store.load_group_book().expect("load groups"))
                .expect("groups json");

        group_v2_ingest_crl(&store, &crl, &root_id, now).expect("ingest crl");
        let mut guard = GroupPrintGuard::new(Arc::clone(&store), root_id.clone());
        assert!(!guard.allow_v2_sender(&v2.group_id, &edge_id, None, Some(&revoked_nonce)));
        assert!(guard.allow_v2_sender(&v2.group_id, &edge_id, None, Some(&allowed_nonce)));
        assert!(!guard.allow_v2_sender(&v2.group_id, &edge_id, None, None));

        // Persist a valid local_grant via StateStore so mode 0o600 is preserved.
        let local_dir = tempfile::TempDir::new().expect("local temp dir");
        let local_store =
            Arc::new(StateStore::open_or_create(local_dir.path()).expect("open local store"));
        raw["groups_v2"][v2.group_id.as_str()]["local_grant"] =
            serde_json::to_value(&grant).expect("grant json");
        let local_book: GroupBook = serde_json::from_value(raw.clone()).expect("local book");
        local_store
            .save_group_book(&local_book)
            .expect("save local groups");

        let mut local_guard = GroupPrintGuard::new(Arc::clone(&local_store), edge_id.clone());
        assert!(local_guard.allow_v2_sender(&v2.group_id, &root_id, None, None));

        // Real CRL ingestion clears local_grant to None; guard must still fail closed.
        let ingested_dir = tempfile::TempDir::new().expect("ingested temp dir");
        let ingested_store =
            Arc::new(StateStore::open_or_create(ingested_dir.path()).expect("open ingested"));
        ingested_store
            .save_group_book(&local_book)
            .expect("save ingested groups");
        group_v2_ingest_crl(&ingested_store, &crl, &edge_id, now).expect("ingest edge crl");
        assert!(
            ingested_store
                .load_group_book()
                .expect("reload ingested")
                .local_grant_v2(&v2.group_id)
                .is_none()
        );
        let mut ingested_guard = GroupPrintGuard::new(Arc::clone(&ingested_store), edge_id.clone());
        assert!(!ingested_guard.allow_v2_sender(
            &v2.group_id,
            &root_id,
            Some(&revoked_nonce),
            None
        ));
        assert!(!ingested_guard.allow_v2_sender(&v2.group_id, &root_id, None, None));
        assert!(ingested_guard.allow_v2_sender(&v2.group_id, &root_id, Some(&allowed_nonce), None));

        // Defensive check for a stale local_grant persisted alongside an active CRL on disk.
        raw["groups_v2"][v2.group_id.as_str()]["active_crl"] =
            serde_json::to_value(&crl).expect("crl json");
        let stale_book: GroupBook = serde_json::from_value(raw).expect("stale book");
        local_store
            .save_group_book(&stale_book)
            .expect("save stale groups");

        let mut stale_guard = GroupPrintGuard::new(Arc::clone(&local_store), edge_id);
        assert!(!stale_guard.allow_v2_sender(&v2.group_id, &root_id, None, None));
    }
}
