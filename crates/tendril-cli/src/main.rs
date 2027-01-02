//! Tendril reference CLI (`tendril`) for identity, pairing, grants, serving, and dialing.

mod group;
mod group_v2;
mod pipe;

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::future::Future;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tendril_core::UPGRADE_CAP_WEBRTC_V1;
use tendril_core::crypto::{
    HYBRID_SIGNING_HASH_LEN, HYBRID_SIGNING_PUB_LEN, HybridSigningPublicKey, SigningKeypair,
    StaticKeypair, b64url_decode, b64url_decode_array, b64url_encode, random_bytes,
};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, canonical_json};
use tendril_core::group::{GroupBook, RevokedMemberAction, RevokedMembership};
use tendril_core::identity::{EndpointIdentity, SigningKeyPin};
use tendril_core::meeting::MeetingCode;
use tendril_core::pairing::{
    DEFAULT_ENROLLMENT_TTL_SECS, EnrollmentPolicy, IssueOptions, PairOutcome, PairingCodeKind,
    PairingConfig, PairingManager, PairingUri, PersistOpts, PinnedHost, RoutePolicy,
    check_host_id_is_not_local, mint_enrollment_token,
};
use tendril_core::policy::ProviderId;
use tendril_core::relay_auth::{RelayAuthRole, RelayAuthSecret, RelayTicket, origin_allowed};
use tendril_core::roster::{
    AlsoRevoked, AnchorState, PeerState, RevokedKind, RevokedReason, Roster, RouteSource,
    StoredRoute,
};
use tendril_core::routes::{MAX_ROUTE_SEQ, MAX_ROUTE_SET_ROUTES};
use tendril_core::session::SessionPeer;
use tendril_core::share::{
    ShareAudience, ShareCreateParams, ShareDroppedHint, ShareSummary, ShareUri, ShareUriAudience,
    build_signed_share_uri, is_valid_share_endpoint_hint, validate_share_caps,
};
use tendril_core::stream::StreamError;
use tendril_core::v2::{V2PairOutcome, canonical_relay_host, derive_epoch_mailbox_window};
use tendril_runtime::provider::DEFAULT_SESSION_WRITE_TIMEOUT;
use tendril_runtime::providers::hints::{
    HintDialerConfig, HintDialers, RouteApplyOpts, apply_signed_route_uri, clear_peer_routes,
    peer_routes, set_peer_routes,
};
use tendril_runtime::redact::{redact_error, redact_hint, redact_text, redact_url_str};
use tendril_runtime::{
    AddressSource, AdvertiseInputs, AdvertiseMode, ApnsPushMode, AttemptError, BrokerListener,
    BrokerServerConfig, CandidateFailure, ConnectOpts, ConnectResult, ConnectShareOptions,
    DEFAULT_PRE_AUTH_TIMEOUT, DEFAULT_WRITE_TIMEOUT, DirectListener, EmbeddedRelay,
    EnrollRouteWarning, HalfOpenGuard, InboundQueue, InboundRouter, InboundSession, LastRouteSet,
    ListAddrSource, M2mEnrollOptions, MeetingAdmission, MeetingEvent, MeetingHost,
    MeetingHostOptions, MeetingIssuer, MeetingPairOptions, OverlayListener, P2pDialer, P2pListener,
    P2pOptions, P2pRelayAuth, P2pRelayMode, P2pV2Listener, PairPolicyOptions, PathDialer,
    PathListener, PathStream, PowerProfile, PreAuthRateLimiter, RecoveryRoutes, RefusalState,
    RelayClientAuth, RelayListener, RelayListenerConfig, RelayV2Dialer, RelayV2Listener,
    RelayV2ListenerConfig, RosterAccess, RouteAnnouncer, RouteSetSink, RuntimeError, SessionDriver,
    SessionEvent, SessionStreamConfig, ShareGuestQuota, ShareHostSupervisor, ShareP2pConfig,
    ShareRelayConfig, StateStore, V2ResponderState, V2SessionDriver, WakeAdapterKind,
    WakeConfigSpec, WakeDialOptions, WakeOutcome, WakeSecret, WebRtcUpgradeEndpoint,
    WebRtcUpgradeHandle, WtListener, await_host_confirmation_until, build_wake_provider,
    check_relay_url, connect_share, connect_with_wake_policy, default_p2p_dialer_port_mapping,
    default_p2p_listener_port_mapping, desired_relay_v2_mailboxes,
    dial_endpoint_with_auth as runtime_dial_endpoint_with_auth,
    drive_m2m_enroll_initiator_with_routes, drive_pair_initiator_with_policy,
    drive_pair_responder_with_store, drive_v2_pair_initiator_with_policy,
    drive_v2_pake_pair_responder_with_store, is_final_relay_error, pair_meeting,
    pairing_path_kind_for_stream, parse_p2p_bind_addrs, parse_p2p_relay_mode,
    parse_p2p_relay_modes, probe_p2p_v2_endpoint, recv_routed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, watch};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Parser)]
#[command(name = "tendril", about = "Tendril private device-to-device CLI")]
struct Cli {
    #[arg(long, default_value = ".tendril")]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PairKindArg {
    Lan,
    Remote,
    /// `remote` whenever a remote-class hint survives, else `lan`.
    Auto,
}

impl PairKindArg {
    const fn requested_kind(self) -> Option<PairingCodeKind> {
        match self {
            Self::Lan => Some(PairingCodeKind::Lan2Group),
            Self::Remote => Some(PairingCodeKind::Remote3Group),
            Self::Auto => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum PowerProfileArg {
    #[default]
    Standard,
    #[value(alias = "low_power")]
    LowPower,
}

impl From<PowerProfileArg> for PowerProfile {
    fn from(profile: PowerProfileArg) -> Self {
        match profile {
            PowerProfileArg::Standard => Self::Standard,
            PowerProfileArg::LowPower => Self::LowPower,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum RoutePolicyArg {
    /// Persist every route of a host-signed pairing URI or route set.
    #[default]
    AllSigned,
    /// Persist only the route that carried the pairing commit.
    CommittedOnly,
    /// Persist no route from a pairing URI, announcement or recovery URI.
    #[value(name = "none")]
    NoRoutes,
}

impl From<RoutePolicyArg> for RoutePolicy {
    fn from(arg: RoutePolicyArg) -> Self {
        match arg {
            RoutePolicyArg::AllSigned => Self::AllSigned,
            RoutePolicyArg::CommittedOnly => Self::CommittedOnly,
            RoutePolicyArg::NoRoutes => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RouteSourceArg {
    Operator,
    Signed,
    Committed,
    All,
}

impl RouteSourceArg {
    const fn source(self) -> Option<RouteSource> {
        match self {
            Self::Operator => Some(RouteSource::Operator),
            Self::Signed => Some(RouteSource::Signed),
            Self::Committed => Some(RouteSource::Committed),
            Self::All => None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RelayRoleArg {
    Register,
    Dial,
    Any,
}

impl From<RelayRoleArg> for RelayAuthRole {
    fn from(role: RelayRoleArg) -> Self {
        match role {
            RelayRoleArg::Register => Self::Register,
            RelayRoleArg::Dial => Self::Dial,
            RelayRoleArg::Any => Self::Any,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WakeAdapterArg {
    UnifiedPush,
    Webhook,
    Apns,
    #[value(alias = "apns_h2")]
    ApnsH2,
    Fcm,
}

impl From<WakeAdapterArg> for WakeAdapterKind {
    fn from(adapter: WakeAdapterArg) -> Self {
        match adapter {
            WakeAdapterArg::UnifiedPush => Self::UnifiedPush,
            WakeAdapterArg::Webhook => Self::Webhook,
            WakeAdapterArg::Apns => Self::Apns,
            WakeAdapterArg::ApnsH2 => Self::ApnsH2,
            WakeAdapterArg::Fcm => Self::Fcm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ApnsPushModeArg {
    Background,
    #[value(alias = "mutable_alert")]
    MutableAlert,
}

impl From<ApnsPushModeArg> for ApnsPushMode {
    fn from(mode: ApnsPushModeArg) -> Self {
        match mode {
            ApnsPushModeArg::Background => Self::Background,
            ApnsPushModeArg::MutableAlert => Self::MutableAlert,
        }
    }
}

#[derive(Debug, Clone, Args)]
struct RelayAuthArgs {
    #[arg(long, value_name = "PATH", conflicts_with = "relay_ticket_file")]
    relay_auth_secret_file: Option<PathBuf>,
    #[arg(long, value_name = "PATH", conflicts_with = "relay_auth_secret_file")]
    relay_ticket_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct RelayOriginArgs {
    /// Relay origin (`scheme://host:port`) that may receive relay admission material
    /// (repeatable). An explicit `--endpoint` is always allowed.
    #[arg(long = "relay-auth-origin", value_name = "ORIGIN")]
    pub(crate) relay_auth_origins: Vec<String>,
}

#[derive(Debug, Clone, Default, Args)]
struct P2pTransportArgs {
    #[arg(long)]
    p2p_local: bool,
    #[arg(
        long = "p2p-relay",
        value_name = "MODE_OR_URL",
        conflicts_with = "p2p_local"
    )]
    p2p_relay: Vec<String>,
    #[arg(long, value_name = "PATH", conflicts_with = "p2p_api_secret_file")]
    p2p_relay_token_file: Option<PathBuf>,
    #[arg(long, value_name = "PATH", conflicts_with = "p2p_relay_token_file")]
    p2p_api_secret_file: Option<PathBuf>,
    #[arg(long, conflicts_with = "no_pkarr")]
    p2p_pkarr: bool,
    #[arg(long, conflicts_with = "p2p_pkarr")]
    no_pkarr: bool,
    /// Do not probe the local router for a UPnP, NAT-PMP or PCP port mapping.
    #[arg(long)]
    p2p_no_port_mapping: bool,
    /// Opt in to probing the local router for a UPnP, NAT-PMP or PCP port mapping on dialers.
    #[arg(long, conflicts_with = "p2p_no_port_mapping")]
    p2p_port_mapping: bool,
    /// Local UDP address the P2P endpoint binds for QUIC (repeatable, at most one IPv4 and one
    /// IPv6, for example `0.0.0.0:0` or `[::]:0`). A family left out gets no socket.
    #[arg(long = "p2p-bind", value_name = "ADDR")]
    p2p_bind: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum AnchorCommand {
    /// Register an active external hybrid signing trust anchor for M2M enrollment.
    Add {
        anchor_id: String,
        #[arg(long, allow_hyphen_values = true)]
        signing_pub: String,
    },
    /// Revoke an external trust anchor (and sibling anchors sharing its signing key).
    Revoke { anchor_id: String },
    /// List configured M2M trust anchors.
    List,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum GroupCli {
    /// Leave a group with one founding root and delete its local state. The root cannot leave.
    Forget { group_id: String },
    #[command(flatten)]
    Other(group::GroupCommand),
}

#[derive(Debug, Subcommand)]
enum PendingCommand {
    /// List the unconfirmed host claims left by unpinned pairing, oldest first.
    List,
    /// Drop every claim naming `host_id`; revokes nothing.
    Remove { host_id: String },
    /// Revoke the keys of the claims whose handshake-derived `device_id` matches (never a `host_id`).
    Revoke { device_id: String },
}

#[derive(Debug, Subcommand)]
enum RouteCommand {
    /// Replace the peer's operator routes (`--endpoint` repeatable; `--clear` with none).
    Set {
        #[arg(long)]
        target: String,
        #[arg(long = "endpoint", value_name = "HINT")]
        endpoints: Vec<String>,
        #[arg(long, conflicts_with = "endpoints")]
        clear: bool,
    },
    /// Show the peer's stored routes, route metadata and last route set outcome.
    #[command(alias = "show")]
    List {
        #[arg(long)]
        target: String,
    },
    /// Remove the peer's routes of one source (default `operator`) or all of them.
    Clear {
        #[arg(long)]
        target: String,
        #[arg(long, value_enum, default_value_t = RouteSourceArg::Operator)]
        source: RouteSourceArg,
    },
    /// Apply a fresh host-signed pairing URI to the matching paired host offline.
    Apply {
        #[arg(long)]
        pairing_uri: String,
        #[arg(long)]
        replace_routes: bool,
        #[arg(long, value_enum, default_value_t)]
        route_policy: RoutePolicyArg,
    },
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum ShareAudienceArg {
    #[default]
    Any,
    Claim,
    Device,
    Anchor,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ShareCommand {
    /// Create a revocable share link and persist it in the local roster.
    Create {
        /// Capability granted by this share link (repeatable; at least one required).
        #[arg(long = "cap", required = true)]
        caps: Vec<String>,
        /// Human-readable operator label (1..=64 bytes, no control chars).
        #[arg(long)]
        label: Option<String>,
        /// Share lifetime in seconds (mutually exclusive with --permanent; default 86400).
        #[arg(long, alias = "ttl-secs", conflicts_with = "permanent")]
        ttl: Option<u64>,
        /// Create a share link without a fixed expiry timestamp.
        #[arg(long, conflicts_with = "ttl")]
        permanent: bool,
        /// Audience policy: any, claim, device, or anchor.
        #[arg(long, value_enum, default_value_t)]
        audience: ShareAudienceArg,
        /// Maximum claimed devices for --audience claim (1..=16, default 1).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=16))]
        max_devices: Option<u8>,
        /// Base64url 32-byte subject key (static_pub for device, signing_pub_hash for anchor).
        #[arg(long, allow_hyphen_values = true)]
        subject: Option<String>,
        /// Maximum simultaneous guest sessions for this share (1..=32, default 8).
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=32))]
        max_concurrent: Option<u16>,
        /// Display name encoded in the share URI host= parameter (defaults to local host_id).
        #[arg(long)]
        host_name: Option<String>,
        /// Include local/direct endpoint hints from stored host routes or --endpoint flags.
        #[arg(long)]
        advertise_local: bool,
        /// Optional endpoint hint to embed in the issued share URI (repeatable).
        #[arg(long = "endpoint", value_name = "HINT")]
        endpoints: Vec<String>,
        /// Emit compact JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List live share links stored in the local roster (read-only; omits sk and transport_seed).
    List {
        /// Emit compact JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Withdraw a share link immediately so new and active sessions are denied.
    Withdraw {
        share_id: String,
        /// Emit compact JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Kick a claimed device from a claim share without revoking any paired peer entry.
    Kick {
        share_id: String,
        device_id: String,
        /// Emit compact JSON output.
        #[arg(long)]
        json: bool,
    },
}

const SHARE_PIPE_REQUEST: u8 = 0x01;
const SHARE_PIPE_ACCEPTED: u8 = 0x00;
const SHARE_PIPE_DENIED: u8 = 0x01;
const SHARE_PIPE_UNREACHABLE: u8 = 0x02;
const SHARE_PIPE_MAX_NAME: usize = 32;

fn parse_pipe_service_name(name: &str) -> Result<String, String> {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let ok = name.len() <= SHARE_PIPE_MAX_NAME
        && name.bytes().next().is_some_and(plain)
        && name.bytes().all(|c| plain(c) || c == b'-');
    if ok {
        Ok(name.to_owned())
    } else {
        Err("a service name is [a-z0-9][a-z0-9-]{0,31}".to_owned())
    }
}

#[derive(Debug, Args)]
struct PipeCliArgs {
    /// Name of a service that the host exposes.
    #[arg(value_name = "NAME", value_parser = parse_pipe_service_name)]
    service: String,
    /// Paired host to reach (mutually exclusive with --share-uri).
    #[arg(
        long,
        required_unless_present = "share_uri",
        conflicts_with = "share_uri"
    )]
    target: Option<String>,
    /// Revocable share link URI to connect to without mutating the local roster.
    #[arg(
        long,
        required_unless_present = "target",
        conflicts_with_all = ["target", "grant"]
    )]
    share_uri: Option<String>,
    /// Optional client display name carried in ShareClaim.name (1..=64 bytes).
    #[arg(long = "name", value_name = "CLIENT_NAME", requires = "share_uri")]
    client_name: Option<String>,
    /// Explicitly request stream/v1 mode (always enabled for pipe).
    #[arg(long, requires = "share_uri")]
    stream: bool,
    /// Base64url-encoded 1984-byte anchor hybrid signing public key (for anchor shares).
    #[arg(long, allow_hyphen_values = true, requires = "share_uri")]
    anchor_pub: Option<String>,
    /// Signed direct share.redeem grant as JSON or @PATH (for anchor shares).
    #[arg(long, allow_hyphen_values = true, requires = "share_uri")]
    anchor_grant: Option<String>,
    /// Use this device's persistent identity instead of an ephemeral identity on any shares.
    #[arg(long, requires = "share_uri")]
    use_identity: bool,
    /// Dial only this endpoint; without it the stored routes (or share URI hints) are used.
    #[arg(long)]
    endpoint: Option<String>,
    /// Grant to present, as JSON or @FILE, in place of the one kept from the host.
    #[arg(long, allow_hyphen_values = true)]
    grant: Option<String>,
    /// Connect over Wire v2.
    #[arg(long)]
    wire_v2: bool,
    /// Most KiB the host may send ahead of what stdout has taken (default 1024).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(64..=16384))]
    window_kib: Option<u32>,
    /// Limit of one write on the session, for slow links (default 30000).
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1000..=120_000))]
    write_timeout_ms: Option<u64>,
    /// Host name that a relay must prove.
    #[arg(long)]
    relay_host: Option<String>,
    #[command(flatten)]
    origins: RelayOriginArgs,
    #[command(flatten)]
    relay_auth: RelayAuthArgs,
    #[command(flatten)]
    p2p_args: P2pTransportArgs,
}

#[derive(Debug, Parser)]
struct PipeDelegator {
    #[command(flatten)]
    args: pipe::PipeArgs,
}

#[derive(Debug, clap::Args)]
struct DialArgs {
    /// Paired host id to dial (mutually exclusive with --share-uri).
    #[arg(
        long,
        required_unless_present = "share_uri",
        conflicts_with = "share_uri"
    )]
    target: Option<String>,
    /// Revocable share link URI to dial without mutating the local roster.
    #[arg(
        long,
        required_unless_present = "target",
        conflicts_with_all = ["target", "pairing_uri", "grant", "await_confirmation_secs", "wake_url"]
    )]
    share_uri: Option<String>,
    /// Optional client display name carried in ShareClaim.name (1..=64 bytes).
    #[arg(long, requires = "share_uri")]
    name: Option<String>,
    /// Request stream/v1 mode on a share session.
    #[arg(long, requires = "share_uri")]
    stream: bool,
    /// Base64url-encoded 1984-byte anchor hybrid signing public key (for anchor shares).
    #[arg(long, allow_hyphen_values = true, requires = "share_uri")]
    anchor_pub: Option<String>,
    /// Signed direct share.redeem grant as JSON or @PATH (for anchor shares).
    #[arg(long, allow_hyphen_values = true, requires = "share_uri")]
    anchor_grant: Option<String>,
    /// Use this device's persistent identity instead of an ephemeral identity on any shares.
    #[arg(long, requires = "share_uri")]
    use_identity: bool,
    /// Dial only this endpoint; without it the stored routes (or share URI hints) are used.
    #[arg(long)]
    endpoint: Option<String>,
    /// Fresh pairing URI of this peer, used as a recovery URI (its code is never sent).
    #[arg(long)]
    pairing_uri: Option<String>,
    /// Approve replacing the signed routes with the recovery URI's routes.
    #[arg(long, requires = "pairing_uri")]
    replace_routes: bool,
    #[arg(long, value_enum, default_value_t)]
    route_policy: RoutePolicyArg,
    #[command(flatten)]
    origins: RelayOriginArgs,
    #[arg(long)]
    relay_host: Option<String>,
    #[arg(long)]
    wire_v2: bool,
    #[arg(long)]
    relay_v2: bool,
    #[arg(long, value_name = "URL")]
    wake_url: Option<String>,
    #[arg(long, value_enum)]
    wake_adapter: Option<WakeAdapterArg>,
    #[arg(long, value_name = "PATH")]
    wake_secret_file: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    wake_auth_header_file: Option<PathBuf>,
    #[arg(long)]
    wake_pre_wake: bool,
    #[arg(long, value_name = "MS")]
    wake_retry_max_delay_ms: Option<u64>,
    #[arg(long, value_enum)]
    wake_apns_mode: Option<ApnsPushModeArg>,
    #[arg(long, value_name = "TOPIC")]
    wake_apns_topic: Option<String>,
    #[arg(long, value_name = "KEY")]
    wake_apns_loc_key: Option<String>,
    #[arg(long, value_name = "TEAM_ID")]
    wake_apns_team_id: Option<String>,
    #[arg(long, value_name = "KEY_ID")]
    wake_apns_key_id: Option<String>,
    #[arg(long, value_name = "PATH")]
    wake_apns_p8_file: Option<PathBuf>,
    #[command(flatten)]
    p2p_args: P2pTransportArgs,
    #[command(flatten)]
    relay_auth: RelayAuthArgs,
    #[arg(long, value_enum, default_value_t)]
    power_profile: PowerProfileArg,
    #[arg(long, value_name = "MS")]
    idle_timeout_ms: Option<u64>,
    /// Limit of one write on an established session, for slow links (default 30000).
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1000..=120_000))]
    write_timeout_ms: Option<u64>,
    /// Wait up to this many seconds for host confirmation (`refused_pending`) on Wire v2.
    #[arg(long, value_name = "SECS")]
    await_confirmation_secs: Option<u64>,
    #[arg(long, allow_hyphen_values = true)]
    grant: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    message: Option<String>,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Initialize or load endpoint identity and roster state directory.
    Init {
        #[arg(long)]
        host_id: Option<String>,
    },
    /// Serve incoming pairing and session connections across configured path providers.
    #[command(group(clap::ArgGroup::new("code_source").args(["issue_code", "meeting"]).multiple(true)))]
    Serve {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long = "relay", conflicts_with = "embedded_relay")]
        relay: Vec<String>,
        #[arg(long)]
        relay_host: Option<String>,
        #[arg(long)]
        embedded_relay: bool,
        #[arg(long)]
        wire_v2: bool,
        #[arg(long)]
        relay_v2: bool,
        #[arg(long)]
        p2p_v2: bool,
        #[arg(long, conflicts_with = "p2p_local")]
        p2p: bool,
        #[command(flatten)]
        p2p_args: P2pTransportArgs,
        #[command(flatten)]
        relay_auth: RelayAuthArgs,
        #[arg(long)]
        ephemeral_p2p: bool,
        #[arg(long)]
        include_direct_addrs: bool,
        #[arg(long)]
        overlay: Option<SocketAddr>,
        #[arg(long)]
        overlay_allow_non_tailnet: bool,
        #[arg(long)]
        broker: Option<SocketAddr>,
        #[arg(long)]
        webtransport: Option<SocketAddr>,
        #[arg(long, value_name = "SOCKET_ADDR")]
        webrtc_upgrade: Option<SocketAddr>,
        #[arg(long, value_enum)]
        issue_code: Option<PairKindArg>,
        /// Write the pairing code and URI, or the meeting code, as JSON to a private `0o600` file
        /// (requires `--issue-code` or `--meeting`).
        #[arg(long, value_name = "PATH", requires = "code_source")]
        pairing_out: Option<PathBuf>,
        /// Extra route to advertise in pairing URIs and route sets (repeatable).
        #[arg(long = "advertise-endpoint", value_name = "HINT")]
        advertise_endpoints: Vec<String>,
        /// Issue pairing URIs without `rq` and `rs` (interop tests only).
        #[arg(long)]
        no_route_signature: bool,
        /// Include advisory `exp=<unix secs>` in issued pairing URIs (opt-in until 1.0).
        #[arg(long)]
        include_exp: bool,
        #[arg(long)]
        allow_enroll: bool,
        #[arg(long)]
        redact_logs: bool,
        /// Allow this node to route edge sessions when acting as a v2 group `mesh` hub.
        #[arg(long)]
        group_mesh_routes_edges: bool,
        #[arg(long, value_enum, default_value_t)]
        power_profile: PowerProfileArg,
        /// Open a meeting on `--relay`: print a typed code that pairs a client holding only the
        /// relay URL.
        #[arg(long, requires = "relay")]
        meeting: bool,
        /// Lifetime of the meeting code in seconds.
        #[arg(
            long,
            default_value_t = 900,
            value_parser = clap::value_parser!(u64).range(1..=900),
            requires = "meeting"
        )]
        meeting_ttl: u64,
        /// File holding a raw 32-byte issuer seed (mode 0600) for the meeting tickets. The
        /// default issuer is the identity key.
        #[arg(long, value_name = "PATH", requires = "meeting")]
        meeting_issuer_seed_file: Option<PathBuf>,
        /// Refuse a relay that admits `register` without a ticket.
        #[arg(long, requires = "meeting")]
        meeting_require_admission: bool,
        /// Limit of one write on an established session, for slow links (default 30000).
        #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1000..=120_000))]
        write_timeout_ms: Option<u64>,
        /// Offer a loopback TCP service to `tendril pipe` under a name (repeatable). A device
        /// needs the capability `pipe.open:NAME`.
        #[arg(long, value_name = "NAME=ADDR", value_parser = pipe::parse_service)]
        expose: Vec<(String, SocketAddr)>,
        /// How long a vanished client may hold its place among the pipes.
        #[arg(
            long,
            value_name = "SECS",
            default_value_t = pipe::HOST_KEEPALIVE_SECS,
            requires = "expose",
            value_parser = clap::value_parser!(u64).range(1..=3600)
        )]
        expose_keepalive_secs: u64,
    },
    /// Connect stdin and stdout to a service that a host exposes with `serve --expose`.
    ///
    /// The grant or share link of the host must allow `pipe.open:NAME`. Exit codes: 0 done, 1
    /// connection lost or host busy, 2 usage, 3 denied, 4 service unreachable, 5 the host offers
    /// no streams.
    Pipe(Box<PipeCliArgs>),
    /// Manage revocable public and scoped share links (`tendril://share`, ADR-0008).
    Share {
        #[command(subcommand)]
        cmd: ShareCommand,
    },
    /// Mint a signed stateless Ed25519 relay admission ticket (`RelayTicket`).
    RelayTicket {
        #[arg(long)]
        relay_host: String,
        #[arg(long, value_enum, default_value_t = RelayRoleArg::Any)]
        role: RelayRoleArg,
        #[arg(long, allow_hyphen_values = true)]
        target_pub: Option<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Pair with a remote host using a one-time pairing code or `tendril://pair?...` URI.
    Pair {
        #[arg(
            long,
            required_unless_present_any = ["pairing_uri", "meeting_relay"],
            conflicts_with = "meeting_relay"
        )]
        endpoint: Option<String>,
        #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["code_stdin", "code_file"])]
        code: Option<String>,
        #[arg(long, conflicts_with_all = ["code", "code_file"])]
        code_stdin: bool,
        #[arg(long, value_name = "PATH", conflicts_with_all = ["code", "code_stdin"])]
        code_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "meeting_relay")]
        pairing_uri: Option<String>,
        /// Pair through a meeting mailbox on this `/v1/relay` URL, with only the typed code.
        /// `--relay-host` names the relay host that salts the mailbox.
        #[arg(long, value_name = "URL")]
        meeting_relay: Option<String>,
        #[arg(long, default_value = "device")]
        name: String,
        #[arg(long, default_value = "cli")]
        kind: String,
        #[arg(long)]
        relay_host: Option<String>,
        #[arg(long)]
        wire_v2: bool,
        /// Rejected: `/v2/relay` is never used for pairing.
        #[arg(long)]
        relay_v2: bool,
        #[arg(long, value_enum, default_value_t)]
        route_policy: RoutePolicyArg,
        /// Persist the route that carried an unsigned pairing.
        #[arg(long)]
        save_route: bool,
        #[command(flatten)]
        relay_auth: RelayAuthArgs,
        #[command(flatten)]
        origins: RelayOriginArgs,
        #[command(flatten)]
        p2p_args: P2pTransportArgs,
    },
    /// Manage external hybrid signing trust anchors for M2M enrollment.
    Anchor {
        #[command(subcommand)]
        cmd: AnchorCommand,
    },
    /// Mint a short-lived, single-use M2M enrollment token (`pair.enroll:<target_host>`).
    EnrollToken {
        #[arg(long)]
        target_host: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long, default_value_t = DEFAULT_ENROLLMENT_TTL_SECS)]
        ttl_secs: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Autonomously enroll with a pinned host using a single-use M2M enrollment token.
    Enroll {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        host_id: String,
        #[arg(long, allow_hyphen_values = true)]
        host_static_pub: String,
        #[arg(long, allow_hyphen_values = true)]
        host_signing_pub: String,
        #[arg(long, default_value_t = 0)]
        host_rotation_seq: u64,
        #[arg(long, value_name = "PATH", conflicts_with = "token_stdin")]
        token_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "token_file")]
        token_stdin: bool,
        #[arg(long, default_value = "machine")]
        name: String,
        #[arg(long, default_value = "machine")]
        kind: String,
        #[arg(long)]
        relay_host: Option<String>,
        /// Which of the host's routes to keep: the host's signed set and the endpoint dialed
        /// (`all-signed`, the default), only the endpoint dialed (`committed-only`), or no
        /// route (`none`: no route set is requested and nothing is stored). `all-signed`
        /// asks the host for its route set, which a host that predates route sets rejects
        /// as a protocol error before it spends the token: enrol against such a host with
        /// `committed-only` or `none`, or upgrade it.
        #[arg(long, value_enum, default_value_t)]
        route_policy: RoutePolicyArg,
        #[command(flatten)]
        p2p_args: P2pTransportArgs,
        #[command(flatten)]
        relay_auth: RelayAuthArgs,
    },
    /// Confirm a pending paired peer (`pair.confirm`), moving it to Active with zero capabilities.
    Confirm {
        peer_id: String,
        #[arg(long)]
        sas: Option<String>,
        #[arg(long, conflicts_with = "sas")]
        allow_no_sas: bool,
    },
    /// Mint a signed capability grant (`pair.mint`) for an Active peer.
    Mint {
        peer_id: String,
        #[arg(long = "cap", required = true)]
        caps: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Open an authenticated session to a pinned host or a revocable share URI and optionally send one payload.
    Dial(Box<DialArgs>),
    /// Revoke an existing peer (`pair.revoke`), failing closed on all future sessions.
    ///
    /// Open sessions of the peer end too: a running `serve` notices within about a quarter of a
    /// second, `pipe` and byte streams within about 2 s, and another application when it loads
    /// its roster again.
    ///
    /// Unless `--no-notify` is given, the roster's refusal policy decides whether the peer is
    /// told it is revoked when it next connects (a zero notice TTL tells it nothing).
    ///
    /// Every other entry and trust anchor with the same signing or static key is revoked too.
    /// `also_revoked` in the output and one line each on stderr name them.
    Revoke {
        peer_id: String,
        /// Revoke silently: record no refusal notice for this peer.
        #[arg(long)]
        no_notify: bool,
    },
    /// Show or set the host refusal policy (`spec/pairing-v1.md` Section 5.1).
    ///
    /// With no flag it prints the stored policy. Each flag given replaces that field and the
    /// resulting policy is persisted and printed. Notices already recorded keep their expiry.
    RefusalPolicy {
        /// Refuse unconfirmed (`Pending`) peers with `4004 peer_pending`.
        #[arg(long)]
        pending: Option<bool>,
        /// Lifetime in seconds of a notice recorded at revocation; `0` records none.
        #[arg(long)]
        revoked_ttl_secs: Option<u64>,
    },
    /// Drop the recorded refusal notice of a peer, which stays revoked.
    ClearRefusalNotice { peer_id: String },
    /// Forget a local initiator-side host pin, its secrets, routes, held grants, and pending claims.
    ForgetHost {
        host_id: String,
        /// Allow forgetting a host pin revoked after a verified rotation fork.
        #[arg(long)]
        force: bool,
    },
    /// List, remove or revoke unconfirmed host claims from unpinned pairing.
    Pending {
        #[command(subcommand)]
        cmd: PendingCommand,
    },
    /// List paired peers in the local roster (read-only).
    ///
    /// Prints active and pending peers by default. Pass `--revoked` or `--all` to include
    /// revoked entries, and `--json` for one JSON line `{"peers": [...]}`. Entries that share a
    /// signing key under a different static key are flagged as a hint, not proof that they are
    /// one device.
    Peers {
        /// Include revoked peers in the output.
        #[arg(long)]
        revoked: bool,
        /// Include all peers regardless of state (active, pending, and revoked).
        #[arg(long)]
        all: bool,
        /// Emit one JSON line `{"peers": [...]}`.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and manage a paired peer's stored Day-2 routes.
    Route {
        #[command(subcommand)]
        cmd: RouteCommand,
    },
    /// Create and operate small peer mesh groups.
    Group {
        #[command(subcommand)]
        cmd: GroupCli,
    },
    /// Revoke a grant between two devices, or an unused enrollment token, by its nonce.
    ///
    /// The nonce goes on the signed local revocation list. This does not end a group v2 grant:
    /// that takes a revocation list (`group v2 sign-crl`, `assemble-crl`, `ingest-crl`). The
    /// command fails and changes nothing when the state directory shows that the nonce belongs to
    /// a group grant that it cannot end. A root keeps no record of the group v2 grants it signed,
    /// so there a success line does not mean that the nonce was not a group grant's.
    RevokeToken {
        #[arg(allow_hyphen_values = true)]
        nonce: String,
    },
    /// Rotate local static and signing identity keys and re-sign any persisted self-CRL.
    Rotate,
}

#[derive(Serialize)]
struct InitOut {
    host_id: String,
    device_id: String,
    static_pub: String,
    signing_pub: String,
    signing_pub_hash: String,
    relay_pub: String,
}

fn parse_signing_pin_b64(encoded: &str) -> Result<SigningKeyPin, tendril_core::error::CoreError> {
    let bytes = b64url_decode(encoded)?;
    if bytes.len() == HYBRID_SIGNING_PUB_LEN {
        Ok(SigningKeyPin::Full(HybridSigningPublicKey::from_bytes(
            &bytes,
        )?))
    } else if bytes.len() == HYBRID_SIGNING_HASH_LEN {
        let hash: [u8; 32] = bytes
            .try_into()
            .map_err(|_| tendril_core::error::CoreError::InvalidSignature)?;
        Ok(SigningKeyPin::Hash(hash))
    } else {
        Err(tendril_core::error::CoreError::InvalidLength {
            expected: HYBRID_SIGNING_PUB_LEN,
            actual: bytes.len(),
        })
    }
}

/// The groups of this device that still list the revoked `peer_id`, with the next step for each.
fn groups_listing_revoked_peer(
    store: &StateStore,
    peer_id: &str,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let book = store.load_group_book()?;
    if book.group_ids().is_empty() && book.group_v2_ids().is_empty() {
        return Ok(Vec::new());
    }
    let local_id = store.load_identity()?.device_id();
    let roster = store.load_roster()?;
    Ok(book
        .revoked_memberships(&roster, &local_id, peer_id)
        .into_iter()
        .map(revoked_membership_json)
        .collect())
}

/// The members of `group_id` that the local roster revokes, with the next step for each.
fn revoked_members_of(
    store: &StateStore,
    group_id: &str,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let book = store.load_group_book()?;
    let local_id = store.load_identity()?.device_id();
    let roster = store.load_roster()?;
    let mut seen = BTreeSet::new();
    Ok(roster
        .entries()
        .filter(|(_, entry)| entry.state == PeerState::Revoked)
        .flat_map(|(key, _)| book.revoked_memberships(&roster, &local_id, key))
        .filter(|g| g.group_id == group_id && seen.insert(g.member.clone()))
        .map(revoked_membership_json)
        .collect())
}

/// Names on stderr the members of `group_id` that this host revoked and the group still lists.
fn note_revoked_members(store: &StateStore, group_id: &str) {
    match revoked_members_of(store, group_id) {
        Ok(members) if members.is_empty() => {}
        Ok(members) => eprintln!("{}", serde_json::json!({ "revoked_here": members })),
        Err(err) => {
            eprintln!("members of {group_id} revoked on this host could not be checked: {err}");
        }
    }
}

/// What `revoke` says about a record it reached beside the named peer.
fn also_revoked_line(also: &AlsoRevoked) -> String {
    let AlsoRevoked { id, name, .. } = also;
    match (also.kind, also.reason) {
        (RevokedKind::TrustAnchor, _) => format!(
            "also revoked trust anchor {id}: it has the same signing key; to trust a signer \
             again, add a new key under another id"
        ),
        (RevokedKind::Peer, RevokedReason::SameStaticKey) => format!(
            "also revoked {id} ({name:?}): it has the same static key, so it is another entry of \
             the same device"
        ),
        (RevokedKind::Peer, RevokedReason::SameSigningKey) => format!(
            "also revoked {id} ({name:?}): it has the same signing key; if it is another device, \
             it needs new keys before it can pair again (run `tendril rotate` on it; a host that \
             you dial needs a new identity)"
        ),
    }
}

/// One `groups` entry of `tendril revoke`.
fn revoked_membership_json(g: RevokedMembership) -> serde_json::Value {
    let (gid, member) = (&g.group_id, &g.member);
    let v2 = if g.version == 2 { "v2 " } else { "" };
    let next_step = match (g.action, g.version) {
        (RevokedMemberAction::Remove, 1) => format!(
            "Remove it: tendril group remove {gid} --peer {member}, then tendril group sync {gid}"
        ),
        (RevokedMemberAction::Remove, _) => format!(
            "Sign a manifest without it: tendril group v2 prepare-sign, assemble-manifest and ingest-manifest, then tendril group v2 sync {gid}"
        ),
        (RevokedMemberAction::AskRoot, 1) => format!(
            "Ask the root {} to remove it: tendril group remove {gid} --peer {member}",
            g.roots.join(", ")
        ),
        (RevokedMemberAction::AskRoot, _) => format!(
            "Ask the roots {} to sign a manifest without it",
            g.roots.join(", ")
        ),
        (RevokedMemberAction::Leave, _) => {
            format!("Leave the group: tendril group {v2}forget {gid}")
        }
    };
    serde_json::json!({
        "group_id": gid,
        "name": g.name,
        "version": g.version,
        "member": member,
        "roots": g.roots,
        "action": g.action,
        "next_step": next_step,
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn print_json_line<T: Serialize>(value: &T) {
    if let Ok(line) = serde_json::to_string(value) {
        let line = Zeroizing::new(line);
        println!("{}", *line);
    }
}

/// Strips Unicode control characters (C0, DEL, and C1) from untrusted peer-chosen text.
fn sanitize_peer_text(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Loads `roster.json` for read-only inspection without creating directories, creating lock
/// files, or changing permissions.
fn load_roster_read_only(state_dir: &Path) -> Result<Roster, Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(state_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Roster::new()),
        Err(err) => return Err(err.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "state directory '{}' must be a regular directory, not a symlink",
                    state_dir.display()
                )
                .into());
            }
        }
    }

    // Take a shared advisory lock only if `.roster.lock` already exists as a regular non-symlink
    // file; never create or modify it. Plain writes use atomic temp-file rename, so reading
    // without a lock file is still atomic.
    let lock_path = state_dir.join(".roster.lock");
    let _lock = match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
            std::fs::File::open(&lock_path).ok().inspect(|file| {
                #[cfg(not(target_os = "android"))]
                let _ = file.lock_shared();
            })
        }
        _ => None,
    };

    let roster_path = state_dir.join("roster.json");
    match std::fs::symlink_metadata(&roster_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(state_dir.join("rt-roster.sealed")).is_ok() {
                return Err(
                    "state directory holds a sealed roster (rt-roster.sealed); tendril peers \
                     reads plain CLI state directories only"
                        .into(),
                );
            }
            return Ok(Roster::new());
        }
        Err(err) => return Err(err.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "state file '{}' must be a regular file, not a symlink",
                    roster_path.display()
                )
                .into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(format!(
                        "state file '{}' has insecure mode {mode:#o}; expected group/other zeroed",
                        roster_path.display()
                    )
                    .into());
                }
            }
        }
    }

    let mut file = std::fs::File::open(&roster_path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(format!(
            "state file '{}' must be a regular file",
            roster_path.display()
        )
        .into());
    }
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)?;
    let roster: Roster = serde_json::from_str(&raw).map_err(|err| {
        format!(
            "invalid roster json: {}",
            tendril_runtime::redact::redact_json_error(&err)
        )
    })?;
    Ok(roster)
}

/// Filters `Roster::peers_json()` rows by revocation visibility and strips control characters from
/// peer-chosen text fields (`name`, `kind`).
fn prepare_peer_rows(roster: &Roster, include_revoked: bool) -> (Vec<serde_json::Value>, usize) {
    let mut rows = Vec::new();
    let mut hidden_revoked = 0usize;
    if let Some(items) = roster.peers_json().as_array() {
        for item in items {
            let is_revoked =
                item.get("state").and_then(serde_json::Value::as_str) == Some("revoked");
            if is_revoked && !include_revoked {
                hidden_revoked += 1;
                continue;
            }
            let mut row = item.clone();
            if let Some(obj) = row.as_object_mut() {
                for field in ["name", "kind"] {
                    if let Some(val) = obj.get(field).and_then(serde_json::Value::as_str) {
                        let clean = sanitize_peer_text(val);
                        obj.insert(field.to_owned(), serde_json::Value::String(clean));
                    }
                }
            }
            rows.push(row);
        }
    }
    (rows, hidden_revoked)
}

struct PeerDisplayRow {
    peer_id: String,
    state: String,
    direction: String,
    device_id: String,
    fingerprint: String,
    name: String,
    unlinked_key_hint: bool,
    shared_signing_key_peers: Vec<String>,
}

/// Renders peer rows as a column-aligned table for terminal display.
fn format_peers_table(rows: &[serde_json::Value], hidden_revoked: usize) -> String {
    if rows.is_empty() {
        return if hidden_revoked > 0 {
            format!(
                "No active or pending peers ({hidden_revoked} revoked hidden; pass --all or \
                 --revoked to show)."
            )
        } else {
            "No peers.".to_owned()
        };
    }
    let field_str = |row: &serde_json::Value, key: &str| -> String {
        sanitize_peer_text(
            row.get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
        )
    };
    let parsed: Vec<PeerDisplayRow> = rows
        .iter()
        .map(|row| {
            let shared_signing_key_peers = row
                .get("shared_signing_key_peers")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(sanitize_peer_text)
                        .collect()
                })
                .unwrap_or_default();
            let unlinked_key_hint = row
                .get("unlinked_key_hint")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            PeerDisplayRow {
                peer_id: field_str(row, "peer_id"),
                state: field_str(row, "state"),
                direction: field_str(row, "direction"),
                device_id: field_str(row, "device_id"),
                fingerprint: field_str(row, "fingerprint"),
                name: field_str(row, "name"),
                unlinked_key_hint,
                shared_signing_key_peers,
            }
        })
        .collect();
    let peer_w = parsed
        .iter()
        .fold("PEER_ID".len(), |w, r| w.max(r.peer_id.chars().count()));
    let state_w = parsed
        .iter()
        .fold("STATE".len(), |w, r| w.max(r.state.chars().count()));
    let dir_w = parsed
        .iter()
        .fold("DIRECTION".len(), |w, r| w.max(r.direction.chars().count()));
    let dev_w = parsed
        .iter()
        .fold("DEVICE_ID".len(), |w, r| w.max(r.device_id.chars().count()));
    let fp_w = parsed.iter().fold("FINGERPRINT".len(), |w, r| {
        w.max(r.fingerprint.chars().count())
    });
    let mut lines = Vec::with_capacity(parsed.len() + 1);
    lines.push(format!(
        "{:<peer_w$}  {:<state_w$}  {:<dir_w$}  {:<dev_w$}  {:<fp_w$}  NAME",
        "PEER_ID", "STATE", "DIRECTION", "DEVICE_ID", "FINGERPRINT"
    ));
    for row in parsed {
        let line = format!(
            "{:<peer_w$}  {:<state_w$}  {:<dir_w$}  {:<dev_w$}  {:<fp_w$}  {}",
            row.peer_id, row.state, row.direction, row.device_id, row.fingerprint, row.name
        );
        lines.push(line.trim_end().to_owned());
        if row.unlinked_key_hint && !row.shared_signing_key_peers.is_empty() {
            lines.push(format!(
                "  hint: shares a signing key with {} (different static key; hint only, not \
                 proof they are one device; revoking one blocks the others)",
                row.shared_signing_key_peers.join(", ")
            ));
        }
    }
    lines.join("\n")
}

const MAX_CREDENTIAL_FILE_BYTES: u64 = 16 * 1024;

fn read_private_secret_bytes(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(format!(
            "{label} file '{}' must be a regular non-symlink file",
            path.display()
        )
        .into());
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(format!(
            "{label} file '{}' must be a regular non-symlink file",
            path.display()
        )
        .into());
    }
    if meta.len() > MAX_CREDENTIAL_FILE_BYTES {
        return Err(format!(
            "{label} file '{}' exceeds {MAX_CREDENTIAL_FILE_BYTES} bytes",
            path.display()
        )
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} file '{}' has insecure permissions {mode:04o}; use chmod 0600",
                path.display()
            )
            .into());
        }
    }
    let cap = usize::try_from(meta.len().min(MAX_CREDENTIAL_FILE_BYTES))
        .unwrap_or(0)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        return Err(format!(
            "{label} file '{}' exceeds {MAX_CREDENTIAL_FILE_BYTES} bytes",
            path.display()
        )
        .into());
    }
    Ok(buf)
}

fn read_trimmed_secret_line(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let raw_bytes = read_private_secret_bytes(path, label)?;
    let raw = Zeroizing::new(
        String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| format!("{label} file must be valid UTF-8"))?,
    );
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(
            format!("{label} must be a non-empty single line without control characters").into(),
        );
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn trim_secret_value(
    raw: Zeroizing<String>,
    label: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(
            format!("{label} must be a non-empty single line without control characters").into(),
        );
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn resolve_relay_auth(args: &RelayAuthArgs) -> Result<RelayClientAuth, Box<dyn std::error::Error>> {
    if let Some(path) = &args.relay_auth_secret_file {
        let trimmed = read_trimmed_secret_line(path, "relay auth secret")?;
        let secret = RelayAuthSecret::from_bytes(trimmed.as_bytes())?;
        return Ok(RelayClientAuth::HmacSecret(secret));
    }
    if let Some(path) = &args.relay_ticket_file {
        let raw_bytes = read_private_secret_bytes(path, "relay ticket")?;
        let raw = Zeroizing::new(
            String::from_utf8(raw_bytes.to_vec())
                .map_err(|_| "relay ticket file must be valid UTF-8")?,
        );
        let ticket: RelayTicket = serde_json::from_str(raw.trim())?;
        let _ = canonical_relay_host(&ticket.relay_host)?;
        if ticket.issuer_pub.is_empty() || ticket.target_pub.is_empty() || ticket.sig.is_empty() {
            return Err("relay ticket has empty required fields".into());
        }
        if ticket.spans_multiple_v2_epochs() {
            tracing::warn!(
                "relay ticket spans multiple /v2/relay epochs, allowing cross-epoch mailbox linkability; prefer Tier 2 HMAC admission or single-epoch scoped tickets"
            );
        }
        return Ok(RelayClientAuth::Ticket(ticket));
    }
    if let Ok(val) = std::env::var("TENDRIL_RELAY_AUTH_SECRET") {
        let val = Zeroizing::new(val);
        if !val.is_empty() {
            let trimmed = trim_secret_value(val, "TENDRIL_RELAY_AUTH_SECRET")?;
            let secret = RelayAuthSecret::from_bytes(trimmed.as_bytes())?;
            return Ok(RelayClientAuth::HmacSecret(secret));
        }
    }
    Ok(RelayClientAuth::None)
}

fn resolve_p2p_relay_auth(
    args: &P2pTransportArgs,
) -> Result<Option<P2pRelayAuth>, Box<dyn std::error::Error>> {
    if let Some(path) = &args.p2p_relay_token_file {
        let tok = read_trimmed_secret_line(path, "p2p relay token")?;
        return Ok(Some(P2pRelayAuth::BearerToken(tok)));
    }
    if let Some(path) = &args.p2p_api_secret_file {
        #[cfg(feature = "p2p-iroh-services")]
        {
            let sec = read_trimmed_secret_line(path, "p2p api secret")?;
            return Ok(Some(P2pRelayAuth::IrohServicesSecret(sec)));
        }
        #[cfg(not(feature = "p2p-iroh-services"))]
        {
            let _ = path;
            return Err(
                "--p2p-api-secret-file requires tendril-cli built with p2p-iroh-services feature"
                    .into(),
            );
        }
    }
    let env_tok = std::env::var("TENDRIL_P2P_RELAY_TOKEN")
        .ok()
        .map(Zeroizing::new)
        .filter(|s| !s.is_empty());
    let env_api = std::env::var("TENDRIL_P2P_API_SECRET")
        .ok()
        .map(Zeroizing::new)
        .filter(|s| !s.is_empty());
    if env_tok.is_some() && env_api.is_some() {
        return Err(
            "conflicting TENDRIL_P2P_RELAY_TOKEN and TENDRIL_P2P_API_SECRET env vars".into(),
        );
    }
    if let Some(raw) = env_tok {
        let tok = trim_secret_value(raw, "TENDRIL_P2P_RELAY_TOKEN")?;
        return Ok(Some(P2pRelayAuth::BearerToken(tok)));
    }
    if let Some(raw) = env_api {
        #[cfg(feature = "p2p-iroh-services")]
        {
            let sec = trim_secret_value(raw, "TENDRIL_P2P_API_SECRET")?;
            return Ok(Some(P2pRelayAuth::IrohServicesSecret(sec)));
        }
        #[cfg(not(feature = "p2p-iroh-services"))]
        {
            let _ = raw;
            return Err(
                "TENDRIL_P2P_API_SECRET requires tendril-cli built with p2p-iroh-services feature"
                    .into(),
            );
        }
    }
    Ok(None)
}

fn validate_explicit_p2p_args(args: &P2pTransportArgs) -> Result<(), Box<dyn std::error::Error>> {
    parse_p2p_bind_addrs("--p2p-bind", &args.p2p_bind)?;
    if let Some(ref path) = args.p2p_relay_token_file {
        let _ = read_trimmed_secret_line(path, "p2p relay token")?;
    }
    if let Some(ref path) = args.p2p_api_secret_file {
        #[cfg(feature = "p2p-iroh-services")]
        {
            let _ = read_trimmed_secret_line(path, "p2p api secret")?;
        }
        #[cfg(not(feature = "p2p-iroh-services"))]
        {
            let _ = path;
            return Err(
                "--p2p-api-secret-file requires tendril-cli built with p2p-iroh-services feature"
                    .into(),
            );
        }
    }
    Ok(())
}

fn resolve_pkarr_enabled(mode: &P2pRelayMode, p2p_pkarr: bool, no_pkarr: bool) -> bool {
    if matches!(mode, P2pRelayMode::N0Public) {
        !no_pkarr
    } else {
        p2p_pkarr && !no_pkarr
    }
}

/// The explicit `--p2p-pkarr` / `--no-pkarr` choice; `None` keeps the per-endpoint default.
/// The hint dialer set applies it to operator `iroh://` dials only.
const fn pkarr_override(args: &P2pTransportArgs) -> Option<bool> {
    if args.no_pkarr {
        Some(false)
    } else if args.p2p_pkarr {
        Some(true)
    } else {
        None
    }
}

/// Effective `port_mapping` setting for P2P dialers (`false` by default per D5).
pub(crate) const fn dialer_port_mapping(args: &P2pTransportArgs) -> bool {
    if args.p2p_port_mapping {
        true
    } else if args.p2p_no_port_mapping {
        false
    } else {
        default_p2p_dialer_port_mapping()
    }
}

/// Effective `port_mapping` setting for P2P listeners (respects power profile and mobile OS
/// defaults unless `--p2p-port-mapping` or `--p2p-no-port-mapping` is passed).
const fn listener_port_mapping(args: &P2pTransportArgs, profile: PowerProfile) -> bool {
    if args.p2p_no_port_mapping {
        false
    } else if args.p2p_port_mapping {
        true
    } else {
        profile.p2p_port_mapping_default() && default_p2p_listener_port_mapping()
    }
}

/// Explicit CLI override for listener `port_mapping`, preserving D5 defaults when unset.
pub(crate) const fn listener_port_mapping_override(args: &P2pTransportArgs) -> Option<bool> {
    if args.p2p_no_port_mapping {
        Some(false)
    } else if args.p2p_port_mapping {
        Some(true)
    } else {
        None
    }
}

fn apply_p2p_net_with_mapping(
    opts: P2pOptions,
    args: &P2pTransportArgs,
    port_mapping: bool,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    Ok(opts
        .with_port_mapping(port_mapping)
        .with_bind_addrs(parse_p2p_bind_addrs("--p2p-bind", &args.p2p_bind)?))
}

fn build_p2p_listener_options_with(
    args: &P2pTransportArgs,
    resolved_p2p_auth: Option<P2pRelayAuth>,
    include_direct_addrs: bool,
    ephemeral: bool,
    power_profile: PowerProfile,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    let mode = resolve_p2p_relay_mode(args, None)?;
    let mut opts = if ephemeral {
        let mut o = P2pOptions::for_ephemeral_listener(mode);
        if args.p2p_pkarr && !args.no_pkarr {
            o = o.with_publish_pkarr(true).with_resolve_pkarr(true);
        }
        o
    } else {
        let pkarr = resolve_pkarr_enabled(&mode, args.p2p_pkarr, args.no_pkarr);
        P2pOptions::for_listener(mode)
            .with_publish_pkarr(pkarr)
            .with_resolve_pkarr(pkarr)
    };
    opts = opts.with_relay_auth(resolved_p2p_auth);
    if include_direct_addrs {
        opts = opts.with_advertise_direct_addrs(true);
    }
    apply_p2p_net_with_mapping(opts, args, listener_port_mapping(args, power_profile))
}

#[cfg(test)]
fn build_p2p_listener_options(
    args: &P2pTransportArgs,
    resolved_p2p_auth: Option<P2pRelayAuth>,
    include_direct_addrs: bool,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    build_p2p_listener_options_with(
        args,
        resolved_p2p_auth,
        include_direct_addrs,
        false,
        PowerProfile::Standard,
    )
}

#[cfg(test)]
fn build_p2p_listener_options_with_profile(
    args: &P2pTransportArgs,
    resolved_p2p_auth: Option<P2pRelayAuth>,
    include_direct_addrs: bool,
    power_profile: PowerProfile,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    build_p2p_listener_options_with(
        args,
        resolved_p2p_auth,
        include_direct_addrs,
        false,
        power_profile,
    )
}

fn build_p2p_v2_listener_options(
    args: &P2pTransportArgs,
    resolved_p2p_auth: Option<P2pRelayAuth>,
    power_profile: PowerProfile,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    let mode = resolve_p2p_relay_mode(args, None)?;
    let opts = P2pOptions::for_v2_listener(mode).with_relay_auth(resolved_p2p_auth);
    apply_p2p_net_with_mapping(opts, args, listener_port_mapping(args, power_profile))
}

pub(crate) fn build_p2p_group_dialer_options(
    args: &P2pTransportArgs,
    resolved_p2p_auth: Option<P2pRelayAuth>,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    let mode = resolve_p2p_relay_mode(args, None)?;
    let mut opts = P2pOptions::for_dialer(mode).with_relay_auth(resolved_p2p_auth);
    if matches!(opts.relay_mode, P2pRelayMode::Disabled) {
        opts = opts.with_allow_private_addrs(true);
    }
    apply_p2p_net_with_mapping(opts, args, dialer_port_mapping(args))
}

fn resolve_explicit_p2p_relay_mode(
    args: &P2pTransportArgs,
    relay_host_fallback: Option<&str>,
) -> Result<Option<P2pRelayMode>, Box<dyn std::error::Error>> {
    if !args.p2p_relay.is_empty() {
        if args.p2p_relay.len() == 1 {
            return Ok(Some(parse_p2p_relay_mode(Some(&args.p2p_relay[0]))?));
        }
        return Ok(Some(parse_p2p_relay_modes(&args.p2p_relay)?));
    }
    if let Some(spec) = relay_host_fallback.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(parse_p2p_relay_mode(Some(spec))?));
    }
    if args.p2p_local || std::env::var("TENDRIL_P2P_LOCAL").as_deref() == Ok("1") {
        return Ok(Some(P2pRelayMode::Disabled));
    }
    Ok(None)
}

fn resolve_p2p_relay_mode(
    args: &P2pTransportArgs,
    relay_host_fallback: Option<&str>,
) -> Result<P2pRelayMode, Box<dyn std::error::Error>> {
    Ok(resolve_explicit_p2p_relay_mode(args, relay_host_fallback)?
        .unwrap_or(P2pRelayMode::N0Public))
}

fn ws_path(endpoint: &str) -> &str {
    let without_frag = endpoint.split_once('#').map_or(endpoint, |(u, _)| u);
    let without_query = without_frag
        .split_once('?')
        .map_or(without_frag, |(u, _)| u);
    if let Some(rest) = without_query
        .strip_prefix("ws://")
        .or_else(|| without_query.strip_prefix("wss://"))
    {
        rest.split_once('/').map_or("", |(_, path)| path)
    } else {
        ""
    }
}

fn is_v2_relay_endpoint(endpoint: &str) -> bool {
    (endpoint.starts_with("ws://") || endpoint.starts_with("wss://"))
        && ws_path(endpoint) == "v2/relay"
}

fn dedup_preserve_order(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

fn derive_v2_relay_url(url: &str) -> String {
    let (base, frag) = url
        .split_once('#')
        .map_or((url, None), |(u, f)| (u, Some(f)));
    let (no_q, query) = base
        .split_once('?')
        .map_or((base, None), |(u, q)| (u, Some(q)));
    let updated = if let Some(prefix) = no_q.strip_suffix("/v1/relay") {
        format!("{prefix}/v2/relay")
    } else if no_q.ends_with("/v2/relay") {
        no_q.to_owned()
    } else {
        format!("{}/v2/relay", no_q.trim_end_matches('/'))
    };
    match (query, frag) {
        (Some(q), Some(f)) => format!("{updated}?{q}#{f}"),
        (Some(q), None) => format!("{updated}?{q}"),
        (None, Some(f)) => format!("{updated}#{f}"),
        (None, None) => updated,
    }
}

/// A boxed error whose text went through the shared [`redact_text`]; the typed error is kept
/// when redaction changes nothing.
fn redacted_error<E: std::error::Error + 'static>(err: E) -> Box<dyn std::error::Error> {
    let shown = err.to_string();
    let safe = redact_text(&shown);
    if safe == shown {
        Box::new(err)
    } else {
        safe.into()
    }
}

pub(crate) fn validate_relay_auth_origins(
    origins: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    for origin in origins {
        if !origin_allowed(origin, std::slice::from_ref(origin)) {
            return Err(format!(
                "invalid --relay-auth-origin '{}': expected scheme://host[:port] with scheme ws, wss, http or https",
                redact_url_str(origin)
            )
            .into());
        }
    }
    Ok(())
}

/// The shared pairing and Day-2 dialer set. The `--relay-host` fallback for the Iroh relay mode
/// applies only to an explicit operator `iroh://` endpoint, as before.
fn build_hint_dialers(
    relay_auth: RelayClientAuth,
    relay_host: Option<&str>,
    p2p_args: &P2pTransportArgs,
    operator_endpoint: Option<&str>,
) -> Result<Arc<HintDialers>, Box<dyn std::error::Error>> {
    build_hint_dialers_with_profile(
        relay_auth,
        relay_host,
        p2p_args,
        operator_endpoint,
        PowerProfile::Standard,
    )
}

fn build_hint_dialer_config_with_profile(
    relay_auth: RelayClientAuth,
    relay_host: Option<&str>,
    p2p_args: &P2pTransportArgs,
    operator_endpoint: Option<&str>,
    power_profile: PowerProfile,
) -> Result<HintDialerConfig, Box<dyn std::error::Error>> {
    let relay_host = relay_host.map(str::trim).filter(|s| !s.is_empty());
    let operator_iroh = operator_endpoint
        .is_some_and(|ep| ep.starts_with("iroh://") || ep.starts_with("p2p:iroh://"));
    let p2p_relay_mode =
        resolve_explicit_p2p_relay_mode(p2p_args, relay_host.filter(|_| operator_iroh))?;
    let p2p_allow_private_addrs = matches!(p2p_relay_mode, Some(P2pRelayMode::Disabled));
    Ok(HintDialerConfig {
        relay_auth,
        relay_expected_host: relay_host.map(ToOwned::to_owned),
        p2p_relay_mode: p2p_relay_mode.unwrap_or(P2pRelayMode::N0Public),
        p2p_relay_auth: resolve_p2p_relay_auth(p2p_args)?,
        p2p_allow_private_addrs,
        p2p_pkarr: pkarr_override(p2p_args),
        p2p_port_mapping: dialer_port_mapping(p2p_args),
        p2p_bind_addrs: parse_p2p_bind_addrs("--p2p-bind", &p2p_args.p2p_bind)?,
        ..HintDialerConfig::default().with_power_profile(power_profile)
    })
}

fn build_hint_dialers_with_profile(
    relay_auth: RelayClientAuth,
    relay_host: Option<&str>,
    p2p_args: &P2pTransportArgs,
    operator_endpoint: Option<&str>,
    power_profile: PowerProfile,
) -> Result<Arc<HintDialers>, Box<dyn std::error::Error>> {
    let config = build_hint_dialer_config_with_profile(
        relay_auth,
        relay_host,
        p2p_args,
        operator_endpoint,
        power_profile,
    )?;
    Ok(Arc::new(HintDialers::new(config)))
}

fn share_dropped_json(dropped: &[ShareDroppedHint]) -> serde_json::Value {
    dropped
        .iter()
        .map(|d| serde_json::json!({ "hint": redact_hint(&d.hint), "reason": d.reason }))
        .collect()
}

fn extract_v1_relay_share_url(hint: &str) -> Option<String> {
    let raw = hint.strip_prefix("relay:").unwrap_or(hint);
    if !(raw.starts_with("ws://") || raw.starts_with("wss://")) || is_v2_relay_endpoint(raw) {
        return None;
    }
    let bare = raw.split_once('#').map_or(raw, |(head, _)| head);
    is_valid_share_endpoint_hint(bare).then(|| bare.to_owned())
}

fn is_share_direct_hint_cli(hint: &str) -> bool {
    if hint.starts_with("ws://")
        || hint.starts_with("wss://")
        || hint.starts_with("relay:")
        || hint.starts_with("iroh://")
        || hint.starts_with("p2p:")
    {
        return false;
    }
    if let Some(addr_s) = hint.strip_prefix("direct:")
        && let Ok(addr) = addr_s.parse::<SocketAddr>()
        && addr.ip().is_unspecified()
    {
        return false;
    }
    is_valid_share_endpoint_hint(hint)
}

fn format_shares_table(shares: &[ShareSummary]) -> String {
    if shares.is_empty() {
        return "No active shares.".to_owned();
    }
    let mut out = String::from("SHARE_ID\tAUDIENCE\tEXPIRES\tCLAIMED\tLABEL\tCAPS\n");
    for s in shares {
        let exp = s
            .expires_at
            .map_or_else(|| "never".to_owned(), |ts| ts.to_string());
        let label = s
            .label
            .as_deref()
            .map(sanitize_peer_text)
            .unwrap_or_else(|| "-".to_owned());
        let claimed = match s.max_devices {
            Some(max) => format!("{}/{max}", s.claimed_devices.len()),
            None => "-".to_owned(),
        };
        let caps = s.caps.join(",");
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            s.share_id, s.audience, exp, claimed, label, caps
        ));
    }
    out.trim_end_matches('\n').to_owned()
}

fn parse_cli_share_audience(
    audience: ShareAudienceArg,
    max_devices: Option<u8>,
    subject: Option<&str>,
) -> Result<ShareAudience, Box<dyn std::error::Error>> {
    let resolved = match audience {
        ShareAudienceArg::Any => {
            if max_devices.is_some() || subject.is_some() {
                return Err("--max-devices and --subject are not valid with --audience any".into());
            }
            ShareAudience::Any
        }
        ShareAudienceArg::Claim => {
            if subject.is_some() {
                return Err("--subject is not valid with --audience claim".into());
            }
            ShareAudience::Claim {
                max_devices: max_devices.unwrap_or(1),
            }
        }
        ShareAudienceArg::Device => {
            if max_devices.is_some() {
                return Err("--max-devices is only valid with --audience claim".into());
            }
            let raw = subject.ok_or("--audience device requires --subject <b64>")?;
            let static_pub = b64url_decode_array::<32>(raw)
                .map_err(|_| "invalid base64url 32-byte --subject for device audience")?;
            ShareAudience::Device { static_pub }
        }
        ShareAudienceArg::Anchor => {
            if max_devices.is_some() {
                return Err("--max-devices is only valid with --audience claim".into());
            }
            let raw = subject.ok_or("--audience anchor requires --subject <b64>")?;
            let signing_pub_hash = b64url_decode_array::<32>(raw)
                .map_err(|_| "invalid base64url 32-byte --subject for anchor audience")?;
            ShareAudience::Anchor { signing_pub_hash }
        }
    };
    resolved.validate()?;
    Ok(resolved)
}

fn push_cli_opt(argv: &mut Vec<OsString>, flag: &str, value: OsString) {
    let mut arg = OsString::from(flag);
    arg.push("=");
    arg.push(value);
    argv.push(arg);
}

fn into_paired_pipe_args(args: PipeCliArgs) -> Result<pipe::PipeArgs, clap::Error> {
    let mut argv: Vec<OsString> =
        vec![OsString::from("tendril-pipe"), OsString::from(args.service)];
    if let Some(target) = args.target {
        push_cli_opt(&mut argv, "--target", OsString::from(target));
    }
    if let Some(ep) = args.endpoint {
        push_cli_opt(&mut argv, "--endpoint", OsString::from(ep));
    }
    if let Some(grant) = args.grant {
        argv.push(OsString::from("--grant"));
        argv.push(OsString::from(grant));
    }
    if args.wire_v2 {
        argv.push(OsString::from("--wire-v2"));
    }
    if let Some(kib) = args.window_kib {
        push_cli_opt(&mut argv, "--window-kib", OsString::from(kib.to_string()));
    }
    if let Some(ms) = args.write_timeout_ms {
        push_cli_opt(
            &mut argv,
            "--write-timeout-ms",
            OsString::from(ms.to_string()),
        );
    }
    if let Some(rh) = args.relay_host {
        push_cli_opt(&mut argv, "--relay-host", OsString::from(rh));
    }
    for origin in args.origins.relay_auth_origins {
        push_cli_opt(&mut argv, "--relay-auth-origin", OsString::from(origin));
    }
    if let Some(p) = args.relay_auth.relay_auth_secret_file {
        push_cli_opt(&mut argv, "--relay-auth-secret-file", p.into_os_string());
    }
    if let Some(p) = args.relay_auth.relay_ticket_file {
        push_cli_opt(&mut argv, "--relay-ticket-file", p.into_os_string());
    }
    if args.p2p_args.p2p_local {
        argv.push(OsString::from("--p2p-local"));
    }
    for r in args.p2p_args.p2p_relay {
        push_cli_opt(&mut argv, "--p2p-relay", OsString::from(r));
    }
    if let Some(p) = args.p2p_args.p2p_relay_token_file {
        push_cli_opt(&mut argv, "--p2p-relay-token-file", p.into_os_string());
    }
    if let Some(p) = args.p2p_args.p2p_api_secret_file {
        push_cli_opt(&mut argv, "--p2p-api-secret-file", p.into_os_string());
    }
    if args.p2p_args.p2p_pkarr {
        argv.push(OsString::from("--p2p-pkarr"));
    }
    if args.p2p_args.no_pkarr {
        argv.push(OsString::from("--no-pkarr"));
    }
    if args.p2p_args.p2p_no_port_mapping {
        argv.push(OsString::from("--p2p-no-port-mapping"));
    }
    if args.p2p_args.p2p_port_mapping {
        argv.push(OsString::from("--p2p-port-mapping"));
    }
    for b in args.p2p_args.p2p_bind {
        push_cli_opt(&mut argv, "--p2p-bind", OsString::from(b));
    }
    PipeDelegator::try_parse_from(argv).map(|d| d.args)
}

fn share_pipe_exit_code(err: &RuntimeError) -> i32 {
    if err.refusal().is_some() {
        return 3;
    }
    match err {
        RuntimeError::Stream(StreamError::Unsupported) => 5,
        RuntimeError::Stream(StreamError::Denied | StreamError::PeerRevoked)
        | RuntimeError::Core(
            CoreError::ShareExpired
            | CoreError::ShareClaimLimitReached
            | CoreError::ShareDeviceKicked
            | CoreError::PeerRevoked(_)
            | CoreError::PeerPending(_)
            | CoreError::GrantDenied(_),
        ) => 3,
        RuntimeError::Core(
            CoreError::InvalidShareUri(_)
            | CoreError::ShareCapabilityDisallowed(_)
            | CoreError::PeerNotFound(_),
        ) => 2,
        _ => 1,
    }
}

fn share_pipe_io_exit_code(err: &std::io::Error) -> i32 {
    match err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<StreamError>())
        .copied()
    {
        Some(cause) => share_pipe_exit_code(&RuntimeError::Stream(cause)),
        None => 1,
    }
}

#[cfg(unix)]
fn close_share_pipe_stdout() -> std::io::Result<()> {
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    Ok(rustix::stdio::dup2_stdout(&null)?)
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn close_share_pipe_stdout() -> std::io::Result<()> {
    Ok(())
}

async fn run_share_pipe(store: Arc<StateStore>, args: PipeCliArgs) -> i32 {
    match run_share_pipe_inner(store, args).await {
        Ok(()) => 0,
        Err((code, msg)) => {
            eprintln!("tendril pipe: {msg}");
            code
        }
    }
}

async fn run_share_pipe_inner(
    store: Arc<StateStore>,
    args: PipeCliArgs,
) -> Result<(), (i32, String)> {
    let _ = args.stream;
    validate_explicit_p2p_args(&args.p2p_args).map_err(|e| (2, e.to_string()))?;
    validate_relay_auth_origins(&args.origins.relay_auth_origins)
        .map_err(|e| (2, e.to_string()))?;
    let share_uri = args
        .share_uri
        .ok_or_else(|| (2, "missing --share-uri".to_owned()))?;
    let service = args.service;
    let parsed = ShareUri::parse(&share_uri).map_err(|e| (2, redact_text(&e.to_string())))?;
    let use_ephemeral = !args.use_identity && matches!(parsed.audience, ShareUriAudience::Any);
    let local_identity = if use_ephemeral {
        EndpointIdentity::generate().map_err(|e| (1, e.to_string()))?
    } else {
        store.load_identity().map_err(|e| (2, e.to_string()))?
    };
    let anchor_signing_pub = args
        .anchor_pub
        .as_deref()
        .map(HybridSigningPublicKey::from_b64url)
        .transpose()
        .map_err(|e| (2, format!("--anchor-pub: {e}")))?;
    let anchor_grant = args
        .anchor_grant
        .as_deref()
        .map(load_anchor_grant_arg)
        .transpose()
        .map_err(|e| (2, format!("--anchor-grant: {e}")))?;
    let resolved_relay_auth =
        resolve_relay_auth(&args.relay_auth).map_err(|e| (2, e.to_string()))?;
    let dialer_config = build_hint_dialer_config_with_profile(
        resolved_relay_auth,
        args.relay_host.as_deref(),
        &args.p2p_args,
        args.endpoint.as_deref(),
        PowerProfile::Standard,
    )
    .map_err(|e| (2, e.to_string()))?;
    let opts = ConnectShareOptions {
        endpoint: args.endpoint,
        name: args.client_name,
        stream: true,
        anchor_signing_pub,
        anchor_grant,
        idle_timeout_ms: None,
        ephemeral_identity: Some(false),
        dialer_config,
        relay_auth_origins: args.origins.relay_auth_origins,
    };
    let mut driver = connect_share(&local_identity, &share_uri, opts)
        .await
        .map_err(|e| (share_pipe_exit_code(&e), redact_error(&e)))?;
    if let Some(ms) = args.write_timeout_ms {
        driver.set_write_timeout(Duration::from_millis(ms));
    }
    let session = Arc::new(driver.into_concurrent());
    let mut cfg = SessionStreamConfig::new().keepalive(Duration::from_secs(30));
    if let Some(kib) = args.window_kib {
        cfg = cfg.window(kib * 1024);
    }
    let stream_res: Result<(), (i32, String)> = async {
        let mut stream = session
            .open_stream(RosterAccess::memory(Roster::new()), cfg)
            .await
            .map_err(|e| (share_pipe_exit_code(&e), redact_error(&e)))?;
        let len = u8::try_from(service.len()).map_err(|e| (2, e.to_string()))?;
        let mut request = Vec::with_capacity(2 + service.len());
        request.push(SHARE_PIPE_REQUEST);
        request.push(len);
        request.extend_from_slice(service.as_bytes());
        stream
            .write_all(&request)
            .await
            .map_err(|e| (share_pipe_io_exit_code(&e), e.to_string()))?;
        let mut reply = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut reply))
            .await
            .map_err(|_| (1, "the host did not answer".to_owned()))?
            .map_err(|e| (share_pipe_io_exit_code(&e), e.to_string()))?;
        match reply[0] {
            SHARE_PIPE_ACCEPTED => {}
            SHARE_PIPE_DENIED => {
                let _ = stream.close(Duration::from_secs(10)).await;
                return Err((
                    3,
                    format!("denied: the share must grant pipe.open:{service}"),
                ));
            }
            SHARE_PIPE_UNREACHABLE => {
                let _ = stream.close(Duration::from_secs(10)).await;
                return Err((4, "the host cannot reach the service".to_owned()));
            }
            _ => {
                let _ = stream.close(Duration::from_secs(10)).await;
                return Err((1, "the host answered with an unknown reply".to_owned()));
            }
        }
        let inbound = async {
            let mut theirs = &stream;
            let mut stdout = tokio::io::stdout();
            tokio::io::copy(&mut theirs, &mut stdout).await?;
            stdout.flush().await?;
            close_share_pipe_stdout()
        };
        let outbound = async {
            let mut stdin = tokio::io::stdin();
            let mut theirs = &stream;
            tokio::io::copy(&mut stdin, &mut theirs).await?;
            theirs.shutdown().await
        };
        let over = async {
            stream.ended().await.map_err(|err| match err {
                RuntimeError::Stream(cause) => std::io::Error::other(cause),
                other => std::io::Error::other(other),
            })
        };
        tokio::pin!(inbound, outbound, over);
        let (mut received, mut sent, mut ended) = (false, false, false);
        while !(received && sent && ended) {
            let err = tokio::select! {
                done = &mut inbound, if !received => {
                    done.map_err(|e| (share_pipe_io_exit_code(&e), e.to_string()))?;
                    received = true;
                    continue;
                }
                done = &mut outbound, if !sent => match done {
                    Ok(()) => {
                        sent = true;
                        continue;
                    }
                    Err(err) => err,
                },
                done = &mut over, if !ended => match done {
                    Ok(()) => {
                        ended = true;
                        continue;
                    }
                    Err(err) => err,
                },
            };
            stream.abort();
            return Err((share_pipe_io_exit_code(&err), err.to_string()));
        }
        stream
            .close(Duration::from_secs(30))
            .await
            .map_err(|e| (share_pipe_exit_code(&e), redact_error(&e)))
    }
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(1), session.send_close(1000, "")).await;
    session.shutdown();
    stream_res
}

/// Parses a scanned pairing URI; the error is its redacted display text (`invalid pairing
/// URI: ...`), never the URI or its parameters.
fn parse_pairing_uri(raw: &str) -> Result<PairingUri, Box<dyn std::error::Error>> {
    PairingUri::parse(raw).map_err(|err| redact_text(&err.to_string()).into())
}

/// Skipped hints for diagnostics, with [`redact_hint`] applied.
fn skipped_json(skipped: &[tendril_runtime::providers::SkippedHint]) -> serde_json::Value {
    skipped
        .iter()
        .map(|s| serde_json::json!({ "hint": redact_hint(&s.hint), "reason": s.reason }))
        .collect()
}

/// Dropped advertised hints for the listening line, each only as
/// [`tendril_core::pairing::DroppedHint::redacted_hint`]: an operator hint may carry
/// credentials or a code.
fn dropped_json(dropped: &[tendril_core::pairing::DroppedHint]) -> serde_json::Value {
    dropped
        .iter()
        .map(|d| serde_json::json!({ "hint": d.redacted_hint(), "reason": d.reason }))
        .collect()
}

/// Candidates that were dialed and failed, in the order they failed.
fn candidate_failures_json(failures: &[CandidateFailure]) -> Vec<serde_json::Value> {
    failures
        .iter()
        .map(|f| {
            serde_json::json!({
                "hint": redact_hint(&f.hint),
                "provider": format!("{:?}", f.provider),
                "error": redact_error(&f.error),
            })
        })
        .collect()
}

/// The `error_code` of an `attempt_failed` line: the stable [`RuntimeError::code`] of an
/// authenticated refusal (`refused_revoked`, `refused_pending`, `refused`), otherwise the
/// bounded pairing code or egress reason.
fn attempt_error_code(error: &RuntimeError) -> Option<&'static str> {
    if error.refusal().is_some() {
        return Some(error.code());
    }
    match error {
        RuntimeError::Core(core) => Some(core.pair_error_code()),
        RuntimeError::Egress { reason, .. } => Some(reason.as_str()),
        _ => None,
    }
}

/// Reports a failed pairing or connect attempt as one JSON line on stderr and returns its error.
fn attempt_failed(err: AttemptError) -> Box<dyn std::error::Error> {
    let error_code = attempt_error_code(&err.error);
    let failures = candidate_failures_json(&err.failures);
    eprintln!(
        "{}",
        serde_json::json!({
            "event": "attempt_failed",
            "error": redact_error(&err.error),
            "error_code": error_code,
            "committed": err.committed,
            "skipped": skipped_json(&err.skipped),
            "failures": failures,
        })
    );
    redacted_error(err.error)
}

/// Wakes the peer and runs the Wire v2 policy connect. With `pre_wake` the wake
/// hint goes first, then the connect runs with retries; otherwise the connect runs first and
/// only a miss a wake can fix ([`AttemptError::is_wakeable_miss`]) sends the wake hint and
/// retries. Any other failure ends the dial at once, without a wake.
async fn wake_connect_v2(
    identity: &Arc<tendril_core::identity::EndpointIdentity>,
    target: &str,
    access: &RosterAccess,
    make_opts: impl Fn() -> ConnectOpts,
    wake: &WakeDialOptions,
) -> Result<(ConnectResult<V2SessionDriver>, Option<WakeOutcome>), AttemptError> {
    let connect = || {
        V2SessionDriver::connect_with_policy_and_store(
            Arc::clone(identity),
            target,
            access,
            make_opts(),
        )
    };
    connect_with_wake_policy(wake, connect).await
}

const ROUTE_STATUS_FILE: &str = "route-status.json";

/// The last route set outcome per peer, recorded by `dial` for `route list`.
fn load_route_status(state_dir: &Path) -> serde_json::Map<String, serde_json::Value> {
    std::fs::read(state_dir.join(ROUTE_STATUS_FILE))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn record_route_status(
    state_dir: &Path,
    peer_id: &str,
    last: LastRouteSet,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut status = load_route_status(state_dir);
    status.insert(peer_id.to_owned(), serde_json::to_value(last)?);
    let body = serde_json::to_vec(&status)?;
    let tmp = state_dir.join(format!(
        ".{ROUTE_STATUS_FILE}.tmp.{}",
        b64url_encode(&random_bytes::<8>()?)
    ));
    let res = std::fs::write(&tmp, body)
        .and_then(|()| std::fs::rename(&tmp, state_dir.join(ROUTE_STATUS_FILE)));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(res?)
}

fn clear_route_status(state_dir: &Path, peer_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut status = load_route_status(state_dir);
    if status.remove(peer_id).is_none() {
        return Ok(());
    }
    let body = serde_json::to_vec(&status)?;
    let tmp = state_dir.join(format!(
        ".{ROUTE_STATUS_FILE}.tmp.{}",
        b64url_encode(&random_bytes::<8>()?)
    ));
    let res = std::fs::write(&tmp, body)
        .and_then(|()| std::fs::rename(&tmp, state_dir.join(ROUTE_STATUS_FILE)));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(res?)
}

fn peer_routes_json(
    roster: &Roster,
    state_dir: &Path,
    peer_id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let last = load_route_status(state_dir).remove(peer_id);
    let view = peer_routes(roster, peer_id, last)?;
    Ok(serde_json::json!({
        "target": peer_id,
        "routes": view.routes,
        "route_meta": view.route_meta,
        "last_route_set": view.last_route_set,
    }))
}

/// Adds the multi-route pairing fields to a `pair` result line.
fn add_pair_route_fields(
    out: &mut serde_json::Value,
    route: &tendril_core::policy::CandidateEndpoint,
    committed: bool,
    route_check: &str,
    routes_persisted: &[StoredRoute],
    routes_reason: Option<&str>,
    skipped: &[tendril_runtime::providers::SkippedHint],
) {
    if let Some(obj) = out.as_object_mut() {
        obj.insert("provider".into(), format!("{:?}", route.provider).into());
        obj.insert("endpoint".into(), route.addr.clone().into());
        obj.insert("committed".into(), committed.into());
        obj.insert("route_check".into(), route_check.into());
        obj.insert(
            "routes_persisted".into(),
            serde_json::to_value(routes_persisted).unwrap_or_default(),
        );
        obj.insert("routes_reason".into(), routes_reason.into());
        obj.insert("skipped".into(), skipped_json(skipped));
    }
}

const fn recovery_routes_str(outcome: RecoveryRoutes) -> &'static str {
    match outcome {
        RecoveryRoutes::Replaced => "replaced",
        RecoveryRoutes::Approved => "approved",
        RecoveryRoutes::Unchanged(reason) => reason,
    }
}

pub(crate) fn build_p2p_dialer_options_with_profile(
    p2p_args: &P2pTransportArgs,
    endpoint: &str,
    relay_host: Option<&str>,
    _power_profile: PowerProfile,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    let explicit_mode = resolve_explicit_p2p_relay_mode(p2p_args, relay_host)?;
    let p2p_auth = resolve_p2p_relay_auth(p2p_args)?;
    let allow_private_addrs = matches!(explicit_mode, Some(P2pRelayMode::Disabled));
    let mut opts = if endpoint.starts_with("iroh://") || endpoint.starts_with("p2p:iroh://") {
        P2pOptions::for_endpoint(endpoint, explicit_mode, allow_private_addrs)?
    } else {
        let mode = explicit_mode.unwrap_or(P2pRelayMode::N0Public);
        let is_disabled = matches!(mode, P2pRelayMode::Disabled);
        P2pOptions::for_dialer(mode).with_allow_private_addrs(allow_private_addrs || is_disabled)
    };
    let pkarr = resolve_pkarr_enabled(&opts.relay_mode, p2p_args.p2p_pkarr, p2p_args.no_pkarr);
    opts = opts.with_resolve_pkarr(pkarr).with_relay_auth(p2p_auth);
    apply_p2p_net_with_mapping(opts, p2p_args, dialer_port_mapping(p2p_args))
}

fn build_p2p_dialer_options(
    p2p_args: &P2pTransportArgs,
    endpoint: &str,
    relay_host: Option<&str>,
) -> Result<P2pOptions, Box<dyn std::error::Error>> {
    build_p2p_dialer_options_with_profile(p2p_args, endpoint, relay_host, PowerProfile::Standard)
}

async fn dial_endpoint_cli(
    endpoint: &str,
    relay_host: Option<&str>,
    p2p_args: &P2pTransportArgs,
    relay_auth: &RelayClientAuth,
    v2_mailbox_secret: Option<[u8; 32]>,
) -> Result<Box<dyn PathStream>, Box<dyn std::error::Error>> {
    let normalized_host = relay_host.map(str::trim).filter(|s| !s.is_empty());
    if endpoint.starts_with("iroh://") {
        let opts = build_p2p_dialer_options(p2p_args, endpoint, normalized_host)?;
        let dialer = P2pDialer::bind_with_options(opts).await?;
        return match dialer.dial(endpoint).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                dialer.close().await;
                Err(err.into())
            }
        };
    }
    if let Some(secret) = v2_mailbox_secret {
        let mut dialer = RelayV2Dialer::new(secret).with_auth(relay_auth.clone());
        if let Some(host) = normalized_host {
            dialer = dialer.with_expected_host(host);
        }
        return Ok(dialer.dial(endpoint).await?);
    }
    Ok(runtime_dial_endpoint_with_auth(endpoint, normalized_host, relay_auth.clone()).await?)
}

fn resolve_wake_secret(path: Option<&Path>) -> Result<WakeSecret, Box<dyn std::error::Error>> {
    let bytes = if let Some(p) = path {
        read_private_secret_bytes(p, "wake secret")?
    } else if let Ok(val) = std::env::var("TENDRIL_WAKE_SECRET") {
        let val = Zeroizing::new(val);
        if val.is_empty() {
            return Err(
                "--wake-secret-file or TENDRIL_WAKE_SECRET is required with --wake-url".into(),
            );
        }
        Zeroizing::new(val.as_bytes().to_vec())
    } else {
        return Err("--wake-secret-file or TENDRIL_WAKE_SECRET is required with --wake-url".into());
    };
    if bytes.len() == 32 {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&bytes);
        return Ok(WakeSecret::from_bytes(*arr));
    }
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let trimmed = text.trim_end_matches(['\r', '\n']).trim();
        if let Ok(arr) = b64url_decode_array::<32>(trimmed) {
            let arr = Zeroizing::new(arr);
            return Ok(WakeSecret::from_bytes(*arr));
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut arr = Zeroizing::new([0u8; 32]);
            for (i, slot) in arr.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16)?;
            }
            return Ok(WakeSecret::from_bytes(*arr));
        }
    }
    Err("wake secret must be 32 raw bytes, 32-byte b64url, or 64-char hex".into())
}

fn resolve_wake_auth_token(path: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let line = read_trimmed_secret_line(path, "wake auth header")?;
    let trimmed = line.trim();
    let after_header = trimmed
        .strip_prefix("Authorization:")
        .or_else(|| trimmed.strip_prefix("authorization:"))
        .map_or(trimmed, str::trim);
    let token = after_header
        .strip_prefix("Bearer ")
        .or_else(|| after_header.strip_prefix("bearer "))
        .map_or(after_header, str::trim);
    if token.is_empty() {
        return Err("wake auth header token must not be empty".into());
    }
    Ok(Zeroizing::new(token.to_owned()))
}

fn resolve_wake_p8_pem(path: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let raw = read_private_secret_bytes(path, "wake apns p8")?;
    let text = Zeroizing::new(
        String::from_utf8(raw.to_vec()).map_err(|_| "wake apns p8 file must be valid UTF-8")?,
    );
    if text.trim().is_empty() {
        return Err("wake apns p8 file must not be empty".into());
    }
    Ok(text)
}

fn trim_secret_code(mut raw: String) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let trimmed = raw.trim_end_matches(['\r', '\n']).trim().to_owned();
    raw.zeroize();
    if trimmed.is_empty() {
        return Err("pairing code input is empty".into());
    }
    Ok(Zeroizing::new(trimmed))
}

fn resolve_pair_code(
    code: Option<String>,
    code_stdin: bool,
    code_file: Option<PathBuf>,
    uri_code: Option<&str>,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let env_raw = match std::env::var("TENDRIL_PAIR_CODE") {
        Ok(val) if !val.is_empty() => Some(Zeroizing::new(val)),
        Ok(_) | Err(_) => None,
    };
    let explicit_count = usize::from(code.is_some())
        + usize::from(code_stdin)
        + usize::from(code_file.is_some())
        + usize::from(env_raw.is_some());
    if explicit_count > 1 {
        return Err(
            "conflicting pairing code sources: supply only one of --code, --code-stdin, --code-file, or TENDRIL_PAIR_CODE"
                .into(),
        );
    }
    if let Some(c) = code {
        return trim_secret_code(c);
    }
    if code_stdin {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        let out = trim_secret_code(std::mem::take(&mut *buf))?;
        return Ok(out);
    }
    if let Some(path) = code_file {
        let raw_bytes = read_private_secret_bytes(&path, "pairing code")?;
        let text =
            std::str::from_utf8(&raw_bytes).map_err(|_| "pairing code file must be valid UTF-8")?;
        return trim_secret_code(text.to_owned());
    }
    if let Some(env_val) = env_raw {
        return trim_secret_code(env_val.as_str().to_owned());
    }
    if let Some(u_code) = uri_code {
        return trim_secret_code(u_code.to_owned());
    }
    Err("pairing code (--code, --code-stdin, --code-file, TENDRIL_PAIR_CODE, or --pairing-uri) is required".into())
}

pub(crate) fn write_private_file_bytes(
    path: &Path,
    content: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "refusing to overwrite non-regular file or symlink '{}'",
                path.display()
            )
            .into());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("token");
        let nonce = random_bytes::<8>()?;
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", b64url_encode(&nonce)));
        let res = (|| -> Result<(), Box<dyn std::error::Error>> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(content)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)?;
        Ok(())
    }
}

pub(crate) fn write_private_token_file(
    path: &Path,
    content: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    write_private_file_bytes(path, content.as_bytes())
}

fn resolve_enroll_token(
    token_file: Option<PathBuf>,
    token_stdin: bool,
) -> Result<Grant, Box<dyn std::error::Error>> {
    let env_raw = match std::env::var("TENDRIL_ENROLL_TOKEN") {
        Ok(val) if !val.trim().is_empty() => Some(Zeroizing::new(val)),
        Ok(_) | Err(_) => None,
    };
    let sources = usize::from(token_file.is_some())
        + usize::from(token_stdin)
        + usize::from(env_raw.is_some());
    if sources > 1 {
        return Err(
            "conflicting enrollment token sources: supply only one of --token-file, --token-stdin, or TENDRIL_ENROLL_TOKEN"
                .into(),
        );
    }
    let raw = if let Some(path) = token_file {
        let raw_bytes = read_private_secret_bytes(&path, "enrollment token")?;
        let text = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "enrollment token file must be valid UTF-8")?;
        Zeroizing::new(text.to_owned())
    } else if token_stdin {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else if let Some(env_val) = env_raw {
        env_val
    } else {
        return Err(
            "enrollment token (--token-file, --token-stdin, or TENDRIL_ENROLL_TOKEN) is required"
                .into(),
        );
    };
    Ok(serde_json::from_str(raw.trim())?)
}

struct CancelableListener {
    inner: Box<dyn PathListener>,
    stop_rx: watch::Receiver<bool>,
}

impl PathListener for CancelableListener {
    fn accept<'life0, 'async_trait>(
        &'life0 mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Box<dyn PathStream>, tendril_runtime::RuntimeError>,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if *self.stop_rx.borrow() {
                return Err(tendril_runtime::RuntimeError::Closed);
            }
            tokio::select! {
                biased;
                _ = self.stop_rx.changed() => Err(tendril_runtime::RuntimeError::Closed),
                res = self.inner.accept() => res,
            }
        })
    }

    fn local_endpoint(&self) -> String {
        self.inner.local_endpoint()
    }
}

const RELAY_RETRY_INITIAL: Duration = Duration::from_millis(250);
const RELAY_RETRY_MAX: Duration = Duration::from_secs(5);

type RelayBound = Result<Box<dyn PathListener>, RuntimeError>;
type RelayBind =
    Box<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = RelayBound> + Send>> + Send + Sync>;

/// A relay route that is not registered yet. `accept` tries until it is, then serves it.
struct PendingRelayListener {
    bind: RelayBind,
    bound: Option<Box<dyn PathListener>>,
    endpoint: String,
    /// A warning has already said that the clock is off.
    clock_warned: bool,
}

/// A refusal caused by the clock, which only the user can put right.
fn is_clock_skew(err: &RuntimeError) -> bool {
    err.to_string().contains("epoch_skew")
}

impl PathListener for PendingRelayListener {
    fn accept<'life0, 'async_trait>(
        &'life0 mut self,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Box<dyn PathStream>, RuntimeError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut delay = RELAY_RETRY_INITIAL;
            loop {
                if let Some(bound) = self.bound.as_mut() {
                    return bound.accept().await;
                }
                // Spread the retries of several routes to one relay.
                let jitter = u32::from(random_bytes::<1>().map_or(0, |b| b[0]));
                tokio::time::sleep(delay + delay * jitter / 1024).await;
                delay = (delay * 2).min(RELAY_RETRY_MAX);
                match (self.bind)().await {
                    Ok(listener) => {
                        tracing::info!("relay route registered");
                        self.bound = Some(listener);
                    }
                    Err(err) if is_final_relay_error(&err) => {
                        tracing::warn!(error = %err, "relay route stopped");
                        return Err(RuntimeError::Closed);
                    }
                    Err(err) if !self.clock_warned && is_clock_skew(&err) => {
                        self.clock_warned = true;
                        tracing::warn!(error = %err, "relay route still not registered");
                    }
                    Err(err) => tracing::debug!(error = %err, "relay route still not registered"),
                }
            }
        })
    }

    fn local_endpoint(&self) -> String {
        self.endpoint.clone()
    }
}

/// Registers a relay route now, or returns it pending when the relay is unreachable or refuses
/// only for the moment. With `defer` the first try is left to the pending listener. The second
/// value is `true` for a pending route.
async fn relay_route(
    bind: RelayBind,
    endpoint: String,
    defer: bool,
) -> Result<(Box<dyn PathListener>, bool), RuntimeError> {
    let mut clock_warned = false;
    if !defer {
        match bind().await {
            Ok(listener) => return Ok((listener, false)),
            Err(err) if is_final_relay_error(&err) => return Err(err),
            Err(err) => {
                clock_warned = is_clock_skew(&err);
                tracing::warn!(
                    error = %err,
                    "relay route is not registered yet; retrying in the background"
                );
            }
        }
    }
    let pending = PendingRelayListener {
        bind,
        bound: None,
        endpoint,
        clock_warned,
    };
    Ok((Box::new(pending), true))
}

fn spawn_routed_worker<F, Fut>(queue: InboundQueue, handler: F) -> tokio::task::JoinHandle<()>
where
    F: Fn(Box<dyn PathStream>, HalfOpenGuard) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            match recv_routed(&queue, Duration::from_secs(3600)).await {
                Ok(Some((stream, guard))) => {
                    tokio::spawn(handler(stream, guard));
                }
                Ok(None) => break,
                Err(()) => continue,
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_v1_pair(
    mut stream: Box<dyn PathStream>,
    pre_auth_guard: HalfOpenGuard,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    pair_mgr: Arc<StdMutex<PairingManager>>,
    rate_limiter: PreAuthRateLimiter,
    allow_enroll: bool,
    redact_logs: bool,
) {
    let now = now_unix();
    let path_kind = pairing_path_kind_for_stream(stream.as_ref());
    let policy = if allow_enroll {
        EnrollmentPolicy::enabled_default()
    } else {
        EnrollmentPolicy::default()
    };
    match drive_pair_responder_with_store(
        stream.as_mut(),
        &identity,
        &pair_mgr,
        &store,
        &store_lock,
        path_kind,
        now,
        policy,
        Some(&rate_limiter),
        Some(pre_auth_guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await
    {
        Ok(res) => match res.outcome {
            PairOutcome::ResponderPending {
                device_id,
                pairing_sas,
                ..
            } => {
                print_json_line(&serde_json::json!({
                    "event": "paired",
                    "device_id": device_id,
                    "sas": pairing_sas,
                }));
            }
            PairOutcome::ResponderEnrolled {
                device_id,
                token_nonce,
                name,
                kind,
                ..
            } => {
                let shown_nonce = if redact_logs {
                    "<redacted>"
                } else {
                    token_nonce.as_str()
                };
                print_json_line(&serde_json::json!({
                    "event": "enrolled",
                    "device_id": device_id,
                    "name": name,
                    "kind": kind,
                    "token_nonce": shown_nonce,
                }));
            }
            PairOutcome::Rejected { error } => {
                print_json_line(&serde_json::json!({
                    "event": "pair_rejected",
                    "error": error,
                }));
            }
            PairOutcome::InitiatorPending { .. } | PairOutcome::InitiatorEnrolled { .. } => {}
        },
        Err(err) => {
            tracing::debug!(error = %err, "pair responder error");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_pair(
    mut stream: Box<dyn PathStream>,
    pre_auth_guard: HalfOpenGuard,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    pair_mgr: Arc<StdMutex<PairingManager>>,
    v2_state: Arc<V2ResponderState>,
    rate_limiter: PreAuthRateLimiter,
) {
    let now = now_unix();
    let path_kind = pairing_path_kind_for_stream(stream.as_ref());
    match drive_v2_pake_pair_responder_with_store(
        stream.as_mut(),
        &identity,
        &pair_mgr,
        &store,
        &store_lock,
        path_kind,
        now,
        &v2_state,
        Some(&rate_limiter),
        Some(pre_auth_guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await
    {
        Ok(res) => match res.outcome {
            V2PairOutcome::ResponderPending {
                device_id,
                pairing_sas,
                ..
            } => {
                print_json_line(&serde_json::json!({
                    "event": "paired",
                    "device_id": device_id,
                    "sas": pairing_sas,
                    "wire_version": 2,
                }));
            }
            V2PairOutcome::Rejected { error } => {
                print_json_line(&serde_json::json!({
                    "event": "pair_rejected",
                    "error": error,
                    "wire_version": 2,
                }));
            }
            V2PairOutcome::InitiatorPending { .. } => {}
        },
        Err(err) => {
            tracing::debug!(error = %err, "v2 pair responder error");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v1_session(
    stream: Box<dyn PathStream>,
    pre_auth_guard: HalfOpenGuard,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    rate_limiter: PreAuthRateLimiter,
    redact_logs: bool,
    write_timeout: Duration,
    groups: Arc<group::ServeGroups>,
    announcer: Arc<RouteAnnouncer>,
    webrtc_handle: Option<WebRtcUpgradeHandle>,
    pipes: Option<Arc<pipe::Host>>,
) {
    let now = now_unix();
    let (mut roster, initial_stamp) = {
        let _guard = store_lock.lock().await;
        match store.load_roster_with_stamp() {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to load roster before session");
                return;
            }
        }
    };
    let allow_upgrade = stream.provider_id() != ProviderId::P2p && webrtc_handle.is_some();
    let upgrade_caps = if allow_upgrade {
        vec![UPGRADE_CAP_WEBRTC_V1.to_owned()]
    } else {
        Vec::new()
    };
    let accepted = if let Some(pipes) = &pipes {
        pipes
            .accept_v1(
                stream,
                &mut roster,
                &rate_limiter,
                pre_auth_guard,
                upgrade_caps,
            )
            .await
    } else {
        SessionDriver::accept_with_upgrade_caps(
            stream,
            &identity,
            &mut roster,
            now,
            Some(&rate_limiter),
            Some(pre_auth_guard),
            DEFAULT_PRE_AUTH_TIMEOUT,
            upgrade_caps,
        )
        .await
    };
    let Ok(mut driver) = accepted else {
        tracing::debug!("inbound session rejected");
        return;
    };
    if allow_upgrade {
        driver.set_webrtc_upgrade_handle(webrtc_handle);
    }
    run_v1_session(
        driver,
        roster,
        initial_stamp,
        store,
        store_lock,
        identity,
        redact_logs,
        write_timeout,
        groups,
        announcer,
        pipes,
    )
    .await;
}

/// Registers a responder session with the route announcer before any other host-initiated
/// frame; a client that sent `route_seq` receives the current signed route set if it is newer.
/// A failed registration (the initial set could not be sent) fails the session:
/// the caller closes it rather than run a session that missed its route set.
async fn register_route_sink(
    announcer: &RouteAnnouncer,
    sink: Arc<dyn RouteSetSink>,
    peer_route_seq: Option<u64>,
) -> Result<(), RuntimeError> {
    announcer
        .on_session_established(&sink, peer_route_seq, tendril_runtime::announce::unix_ms())
        .await
        .inspect_err(|err| {
            tracing::warn!(error = %redact_error(err), "route announcer registration failed");
        })
}

/// The `closed` line of a session whose route announcer registration failed.
const ROUTE_REGISTRATION_FAILED: &str = "route set delivery failed";

/// Persists the session CRL of `issuer` held by the shared session roster.
///
/// The written roster replaces the shared one only by compare-and-swap on the stamp it was
/// cloned at: when the tick reloaded the shared roster meanwhile, the newer copy stays (the
/// next reload picks up this write). CRLs the shared copy accepted after the clone are carried
/// into the swapped-in roster, so the swap never rolls revocation state back.
async fn persist_shared_session_crl(
    store: &StateStore,
    store_lock: &AsyncMutex<()>,
    identity: &tendril_core::identity::EndpointIdentity,
    roster_arc: &StdMutex<Roster>,
    last_stamp_arc: &StdMutex<Option<tendril_runtime::RosterStamp>>,
    issuer: &str,
) {
    let (mut roster, before) = {
        let memory = roster_arc.lock().expect("roster lock");
        let stamp = last_stamp_arc.lock().expect("stamp lock").clone();
        (memory.clone(), stamp)
    };
    let mut stamp = before.clone();
    persist_session_crl(store, store_lock, identity, &mut roster, issuer, &mut stamp).await;
    if stamp != before {
        swap_if_stamp_unchanged(identity, roster_arc, last_stamp_arc, &before, roster, stamp);
    }
}

/// Replaces the shared roster and stamp with `written` / `stamp` only while the shared stamp
/// is still `expected`; CRLs the shared roster holds beyond `written` are carried over first.
/// Returns whether the swap happened.
fn swap_if_stamp_unchanged(
    identity: &tendril_core::identity::EndpointIdentity,
    roster_arc: &StdMutex<Roster>,
    last_stamp_arc: &StdMutex<Option<tendril_runtime::RosterStamp>>,
    expected: &Option<tendril_runtime::RosterStamp>,
    mut written: Roster,
    stamp: Option<tendril_runtime::RosterStamp>,
) -> bool {
    let mut memory = roster_arc.lock().expect("roster lock");
    let mut current = last_stamp_arc.lock().expect("stamp lock");
    if *current != *expected {
        return false;
    }
    carry_held_revocations(&memory, &mut written, identity);
    *memory = written;
    *current = stamp;
    true
}

/// Runs an accepted ordinary Wire v1 session admitted against `roster` at `initial_stamp`.
/// An ingested group frame re-syncs the serving group pools in `groups`. The session is
/// registered with `announcer` for route set delivery.
#[allow(clippy::too_many_arguments)]
async fn run_v1_session(
    mut driver: SessionDriver,
    mut roster: tendril_core::roster::Roster,
    initial_stamp: Option<tendril_runtime::RosterStamp>,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    redact_logs: bool,
    write_timeout: Duration,
    groups: Arc<group::ServeGroups>,
    announcer: Arc<RouteAnnouncer>,
    pipes: Option<Arc<pipe::Host>>,
) {
    let peer_id = driver.peer_device_id().unwrap_or_default().to_owned();
    let peer_static = driver.peer_static_pub().copied().unwrap_or_default();
    let mut last_stamp = initial_stamp;
    {
        let _guard = store_lock.lock().await;
        match store.roster_stamp() {
            Ok(curr_stamp) if curr_stamp != last_stamp => match store.load_roster_with_stamp() {
                Ok((mut disk, fresh_stamp)) => {
                    // Disk wins for everything but the revocation state the accept added.
                    carry_held_revocations(&roster, &mut disk, &identity);
                    roster = disk;
                    last_stamp = fresh_stamp;
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to reload roster after v1 accept");
                    let _ = driver.send_close(1000, "roster error").await;
                    return;
                }
            },
            Ok(_) => {}
            Err(err) => {
                tracing::error!(error = %err, "failed to check roster stamp after v1 accept");
                let _ = driver.send_close(1000, "roster error").await;
                return;
            }
        }
    }
    if driver.tick(now_unix(), &roster).await.is_err() {
        return;
    }
    print_json_line(&serde_json::json!({
        "event": "session_established",
        "peer_device_id": peer_id,
        "provider": format!("{:?}", driver.provider_id()),
    }));
    let session = Arc::new(driver.into_concurrent());
    session.set_write_timeout(write_timeout);
    if register_route_sink(&announcer, session.clone(), session.peer_route_seq())
        .await
        .is_err()
    {
        let _ = session.send_close(1000, ROUTE_REGISTRATION_FAILED).await;
        print_json_line(&serde_json::json!({
            "event": "closed",
            "code": 1000,
            "reason": ROUTE_REGISTRATION_FAILED,
        }));
        session.shutdown();
        return;
    }
    if session.is_stream() {
        match pipes {
            Some(pipes) => pipes.serve(pipe::Session::V1(session)).await,
            None => session.shutdown(),
        }
        return;
    }
    let roster_arc = Arc::new(StdMutex::new(roster));
    let last_stamp_arc = Arc::new(StdMutex::new(last_stamp));

    let session_tick = Arc::clone(&session);
    let roster_tick = Arc::clone(&roster_arc);
    let last_stamp_tick = Arc::clone(&last_stamp_arc);
    let store_tick = Arc::clone(&store);
    let store_lock_tick = Arc::clone(&store_lock);
    let identity_tick = Arc::clone(&identity);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let tick_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {
                    if let Err(err) = refresh_roster_if_changed(
                        &store_tick,
                        &store_lock_tick,
                        &identity_tick,
                        &roster_tick,
                        &last_stamp_tick,
                    )
                    .await
                    {
                        tracing::error!(error = %err, "failed to refresh roster during v1 tick");
                        let _ = session_tick.send_close(1000, "roster error").await;
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": "roster error",
                        }));
                        session_tick.shutdown();
                        break;
                    }
                    if let Err(err) = session_tick.tick_locked(now_unix(), &roster_tick).await {
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": err.to_string(),
                        }));
                        session_tick.shutdown();
                        break;
                    }
                }
            }
        }
    });

    loop {
        match session.next_event_locked_now(&roster_arc).await {
            Ok(Some(SessionEvent::AppData(data))) => {
                if let Err(err) = refresh_roster_if_changed(
                    &store,
                    &store_lock,
                    &identity,
                    &roster_arc,
                    &last_stamp_arc,
                )
                .await
                {
                    tracing::error!(error = %err, "failed to reload roster during v1 session");
                    let _ = session.send_close(1000, "roster error").await;
                    print_json_line(&serde_json::json!({
                        "event": "closed",
                        "code": 1000,
                        "reason": "roster error",
                    }));
                    break;
                }
                let still_active = SessionPeer::Device(&peer_static)
                    .check_active(&roster_arc.lock().expect("roster lock"))
                    .is_ok();
                if !still_active {
                    // Finds the same and sends the CLOSE the peer may see.
                    let _ = session.tick_locked(now_unix(), &roster_arc).await;
                    print_json_line(&serde_json::json!({
                        "event": "closed",
                        "code": 1000,
                        "reason": "peer revoked",
                    }));
                    break;
                }
                let shown_utf8 = if redact_logs {
                    "<redacted>".to_owned()
                } else {
                    String::from_utf8_lossy(&data).into_owned()
                };
                print_json_line(&serde_json::json!({
                    "event": "data",
                    "len": data.len(),
                    "utf8": shown_utf8,
                }));
            }
            Ok(Some(SessionEvent::RevocationUpdated { issuer, seq })) => {
                persist_shared_session_crl(
                    store.as_ref(),
                    store_lock.as_ref(),
                    identity.as_ref(),
                    &roster_arc,
                    &last_stamp_arc,
                    &issuer,
                )
                .await;
                print_json_line(&serde_json::json!({
                    "event": "revocation_updated",
                    "issuer": issuer,
                    "seq": seq,
                }));
                if let Err(err) = session.tick_locked(now_unix(), &roster_arc).await {
                    print_json_line(&serde_json::json!({
                        "event": "closed",
                        "code": 1000,
                        "reason": err.to_string(),
                    }));
                    break;
                }
            }
            Ok(Some(
                event @ (SessionEvent::GroupManifestReceived(_)
                | SessionEvent::GroupRendezvousReceived(_)
                | SessionEvent::GroupBundleReceived(_)
                | SessionEvent::GroupEdgeBootstrapReceived(_)),
            )) => {
                if group::handle_group_or_v2_frame(
                    store.as_ref(),
                    &identity.device_id(),
                    identity.static_key().public_bytes(),
                    &peer_id,
                    &event,
                ) {
                    groups.refresh();
                }
            }
            Ok(Some(SessionEvent::Closed { code, reason })) => {
                print_json_line(&serde_json::json!({
                    "event": "closed",
                    "code": code,
                    "reason": reason,
                }));
                break;
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                for issuer in [identity.host_id(), peer_id.as_str()] {
                    persist_shared_session_crl(
                        store.as_ref(),
                        store_lock.as_ref(),
                        identity.as_ref(),
                        &roster_arc,
                        &last_stamp_arc,
                        issuer,
                    )
                    .await;
                }
                print_json_line(&serde_json::json!({
                    "event": "closed",
                    "code": 1000,
                    "reason": err.to_string(),
                }));
                break;
            }
        }
    }
    let _ = stop_tx.send(true);
    let _ = tick_task.await;
    session.shutdown();
}

async fn refresh_roster_if_changed(
    store: &StateStore,
    store_lock: &AsyncMutex<()>,
    identity: &tendril_core::identity::EndpointIdentity,
    roster_arc: &StdMutex<tendril_core::roster::Roster>,
    last_stamp_arc: &StdMutex<Option<tendril_runtime::RosterStamp>>,
) -> Result<(), tendril_runtime::RuntimeError> {
    let prev_stamp = last_stamp_arc.lock().expect("stamp lock").clone();
    let curr_stamp = match store.roster_stamp() {
        Ok(stamp) => stamp,
        Err(err) => return Err(err),
    };
    if curr_stamp != prev_stamp {
        let loaded = {
            let _g = store_lock.lock().await;
            store.load_roster_with_stamp()
        };
        match loaded {
            Ok((mut disk, fresh_stamp)) => {
                // One lock for carry and swap: a CRL the session ingested but has not yet
                // persisted survives the reload, and the reader persists it afterwards. The
                // stamp moves under the same lock (roster, then stamp), so a concurrent CRL
                // persist's compare-and-swap sees roster and stamp change together.
                let mut memory = roster_arc.lock().expect("roster lock");
                carry_held_revocations(&memory, &mut disk, identity);
                *memory = disk;
                *last_stamp_arc.lock().expect("stamp lock") = fresh_stamp;
                drop(memory);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_session(
    stream: Box<dyn PathStream>,
    pre_auth_guard: HalfOpenGuard,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    v2_state: Arc<V2ResponderState>,
    rate_limiter: PreAuthRateLimiter,
    redact_logs: bool,
    write_timeout: Duration,
    groups: Arc<group::ServeGroups>,
    announcer: Arc<RouteAnnouncer>,
    pipes: Option<Arc<pipe::Host>>,
) {
    let Ok(driver) = V2SessionDriver::accept_with_store(
        stream,
        &identity,
        &store,
        &store_lock,
        now_unix(),
        &v2_state,
        Some(&rate_limiter),
        Some(pre_auth_guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await
    else {
        tracing::debug!("inbound v2 session rejected");
        return;
    };
    run_v2_session(
        driver,
        store,
        store_lock,
        identity,
        redact_logs,
        write_timeout,
        groups,
        announcer,
        pipes,
    )
    .await;
}

/// Runs an accepted, store-backed ordinary Wire v2 session. An ingested group frame re-syncs
/// the serving group pools in `groups`. The session is registered with `announcer` for route
/// set delivery.
#[allow(clippy::too_many_arguments)]
async fn run_v2_session(
    mut driver: V2SessionDriver,
    store: Arc<StateStore>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    redact_logs: bool,
    write_timeout: Duration,
    groups: Arc<group::ServeGroups>,
    announcer: Arc<RouteAnnouncer>,
    pipes: Option<Arc<pipe::Host>>,
) {
    let peer_id = driver.peer_device_id().to_owned();
    let peer_static = *driver.peer_static_pub();
    let is_share = driver.is_share_session();
    let share_id = driver.matched_share_sid().map(ToOwned::to_owned);
    let provider = format!("{:?}", driver.provider_id());
    let (initial_roster, initial_stamp) = {
        let _guard = store_lock.lock().await;
        match store.load_roster_with_stamp() {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to load roster after v2 session accept");
                return;
            }
        }
    };
    if driver.tick(now_unix(), &initial_roster).await.is_err() {
        return;
    }
    let mut est = serde_json::json!({
        "event": "session_established",
        "peer_device_id": peer_id,
        "provider": provider,
        "wire_version": 2,
    });
    if let Some(ref sid) = share_id {
        est["share_id"] = serde_json::Value::String(sid.clone());
    }
    print_json_line(&est);
    let session = Arc::new(driver.into_concurrent());
    session.set_write_timeout(write_timeout);
    if register_route_sink(&announcer, session.clone(), session.peer_route_seq())
        .await
        .is_err()
    {
        let _ = session.send_close(1000, ROUTE_REGISTRATION_FAILED).await;
        print_json_line(&serde_json::json!({
            "event": "closed",
            "code": 1000,
            "reason": ROUTE_REGISTRATION_FAILED,
        }));
        session.shutdown();
        return;
    }
    if session.is_stream() {
        match pipes {
            Some(pipes) => pipes.serve(pipe::Session::V2(session)).await,
            None => session.shutdown(),
        }
        return;
    }
    let roster_arc = Arc::new(StdMutex::new(initial_roster));
    let last_stamp_arc = Arc::new(StdMutex::new(initial_stamp));

    let session_tick = Arc::clone(&session);
    let roster_tick = Arc::clone(&roster_arc);
    let last_stamp_tick = Arc::clone(&last_stamp_arc);
    let store_tick = Arc::clone(&store);
    let store_lock_tick = Arc::clone(&store_lock);
    let identity_tick = Arc::clone(&identity);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let tick_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {
                    match refresh_roster_if_changed(
                        &store_tick,
                        &store_lock_tick,
                        &identity_tick,
                        &roster_tick,
                        &last_stamp_tick,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(err) => {
                            tracing::error!(error = %err, "failed to refresh roster during v2 tick");
                            let _ = session_tick.send_close(1000, "roster error").await;
                            print_json_line(&serde_json::json!({
                                "event": "closed",
                                "code": 1000,
                                "reason": "roster error",
                            }));
                            session_tick.shutdown();
                            break;
                        }
                    }
                    if let Err(err) = session_tick.tick_locked(now_unix(), &roster_tick).await {
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": err.to_string(),
                        }));
                        session_tick.shutdown();
                        break;
                    }
                }
            }
        }
    });

    loop {
        match session.next_event_locked_now(&roster_arc).await {
            Ok(Some(SessionEvent::AppData(data))) => {
                match refresh_roster_if_changed(
                    &store,
                    &store_lock,
                    &identity,
                    &roster_arc,
                    &last_stamp_arc,
                )
                .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::error!(error = %err, "failed to refresh roster during v2 app data");
                        let _ = session.send_close(1000, "roster error").await;
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": "roster error",
                        }));
                        break;
                    }
                }
                if is_share {
                    if let Err(err) = session.tick_locked(now_unix(), &roster_arc).await {
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": err.to_string(),
                        }));
                        break;
                    }
                } else {
                    let still_active = SessionPeer::Device(&peer_static)
                        .check_active(&roster_arc.lock().expect("roster lock"))
                        .is_ok();
                    if !still_active {
                        // Finds the same and sends the CLOSE the peer may see.
                        let _ = session.tick_locked(now_unix(), &roster_arc).await;
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": "peer revoked",
                        }));
                        break;
                    }
                }
                let shown_utf8 = if redact_logs {
                    "<redacted>".to_owned()
                } else {
                    String::from_utf8_lossy(&data).into_owned()
                };
                print_json_line(&serde_json::json!({
                    "event": "data",
                    "len": data.len(),
                    "utf8": shown_utf8,
                }));
            }
            Ok(Some(SessionEvent::RevocationUpdated { issuer, seq })) => {
                let loaded = {
                    let _g = store_lock.lock().await;
                    store.load_roster_with_stamp()
                };
                match loaded {
                    Ok((mut disk, fresh_stamp)) => {
                        let mut memory = roster_arc.lock().expect("roster lock");
                        carry_held_revocations(&memory, &mut disk, &identity);
                        *memory = disk;
                        *last_stamp_arc.lock().expect("stamp lock") = fresh_stamp;
                        drop(memory);
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to reload roster after v2 revocation update");
                        let _ = session.send_close(1000, "roster error").await;
                        print_json_line(&serde_json::json!({
                            "event": "closed",
                            "code": 1000,
                            "reason": "roster error",
                        }));
                        break;
                    }
                }
                print_json_line(&serde_json::json!({
                    "event": "revocation_updated",
                    "issuer": issuer,
                    "seq": seq,
                }));
                if let Err(err) = session.tick_locked(now_unix(), &roster_arc).await {
                    print_json_line(&serde_json::json!({
                        "event": "closed",
                        "code": 1000,
                        "reason": err.to_string(),
                    }));
                    break;
                }
            }
            Ok(Some(
                event @ (SessionEvent::GroupManifestReceived(_)
                | SessionEvent::GroupRendezvousReceived(_)
                | SessionEvent::GroupBundleReceived(_)
                | SessionEvent::GroupEdgeBootstrapReceived(_)),
            )) => {
                if group::handle_group_or_v2_frame(
                    store.as_ref(),
                    &identity.device_id(),
                    identity.static_key().public_bytes(),
                    &peer_id,
                    &event,
                ) {
                    groups.refresh();
                }
            }
            Ok(Some(SessionEvent::Closed { code, reason })) => {
                print_json_line(&serde_json::json!({
                    "event": "closed",
                    "code": code,
                    "reason": reason,
                }));
                break;
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                print_json_line(&serde_json::json!({
                    "event": "closed",
                    "code": 1000,
                    "reason": err.to_string(),
                }));
                break;
            }
        }
    }
    let _ = stop_tx.send(true);
    let _ = tick_task.await;
    session.shutdown();
}

/// Folds into `disk` the revocation state `memory` holds (CRLs, revoked entries and anchors a
/// session accepted but the store lacks), so a roster reload never drops it. Verification keys
/// and notice rules are those of `Roster::absorb_held_revocations`, with this host's own key
/// for its own CRL.
fn carry_held_revocations(
    memory: &Roster,
    disk: &mut Roster,
    identity: &tendril_core::identity::EndpointIdentity,
) {
    disk.absorb_held_revocations(
        memory,
        Some((identity.host_id(), identity.signing_key().public_key())),
    );
}

fn persist_crl_for_issuer(
    store: &StateStore,
    identity: &tendril_core::identity::EndpointIdentity,
    roster: &tendril_core::roster::Roster,
    issuer: &str,
) -> Result<
    Option<(
        tendril_core::roster::Roster,
        Option<tendril_runtime::RosterStamp>,
    )>,
    tendril_runtime::RuntimeError,
> {
    if roster.crl(issuer).is_none() {
        return Ok(None);
    }
    let ((), disk, stamp) = store.update_roster_with_state(|disk| {
        // Every held revocation goes in the same write as the CRL of `issuer`, so swapping the
        // session roster for the written one never drops any.
        carry_held_revocations(roster, disk, identity);
        Ok(())
    })?;
    Ok(Some((disk, stamp)))
}

async fn persist_session_crl(
    store: &StateStore,
    store_lock: &AsyncMutex<()>,
    identity: &tendril_core::identity::EndpointIdentity,
    roster: &mut tendril_core::roster::Roster,
    issuer: &str,
    last_stamp: &mut Option<tendril_runtime::RosterStamp>,
) {
    let _guard = store_lock.lock().await;
    match persist_crl_for_issuer(store, identity, roster, issuer) {
        Ok(Some((disk, stamp))) => {
            *roster = disk;
            *last_stamp = stamp;
        }
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "failed to persist session CRL update");
        }
    }
}

async fn await_pong(
    driver: &mut SessionDriver,
    roster: &mut tendril_core::roster::Roster,
    cookie: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    driver.send_ping(cookie).await?;
    let wait = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match driver.next_event_now(roster).await? {
                Some(SessionEvent::PongReceived(got)) if got == cookie => {
                    return Ok::<(), Box<dyn std::error::Error>>(());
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

async fn await_pong_v2(
    driver: &mut V2SessionDriver,
    roster: &mut tendril_core::roster::Roster,
    cookie: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    driver.send_ping(cookie).await?;
    let wait = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match driver.next_event_now(roster).await? {
                Some(SessionEvent::PongReceived(got)) if got == cookie => {
                    return Ok::<(), Box<dyn std::error::Error>>(());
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

/// The `/v2/relay` routes a sync added: every endpoint, and those not registered yet.
#[derive(Default)]
struct V2RelaySync {
    added: Vec<String>,
    pending: Vec<String>,
    next_pending_expiry: Option<u64>,
}

/// Adds and removes `/v2/relay` listeners to match `roster`. With `defer` the relay is known to
/// be away, so new routes are registered in the background.
#[allow(clippy::too_many_arguments)]
async fn sync_v2_relay_listeners_with_profile(
    router: &InboundRouter,
    v2_relay_url: &str,
    expected_host: Option<&str>,
    relay_auth: &RelayClientAuth,
    roster: &Roster,
    active: &mut HashMap<String, ([u8; 32], watch::Sender<bool>)>,
    power_profile: PowerProfile,
    mut defer: bool,
) -> Result<V2RelaySync, Box<dyn std::error::Error>> {
    let relay_url = tendril_runtime::validate_relay_v2_url(v2_relay_url, expected_host, false)?;
    let desired_set = desired_relay_v2_mailboxes(roster, now_unix());
    let desired: HashMap<String, [u8; 32]> = desired_set
        .entries
        .into_iter()
        .map(|(pid, entry)| (pid, *entry.secret))
        .collect();
    let to_remove: Vec<String> = active
        .iter()
        .filter(|(pid, (sec, _))| desired.get(*pid) != Some(sec))
        .map(|(pid, _)| pid.clone())
        .collect();
    for pid in to_remove {
        if let Some((_, stop_tx)) = active.remove(&pid) {
            let _ = stop_tx.send(true);
        }
    }
    let mut sync = V2RelaySync {
        next_pending_expiry: desired_set.next_pending_expiry,
        ..V2RelaySync::default()
    };
    let handle = tokio::runtime::Handle::current();
    for (pid, secret) in desired {
        if active.contains_key(&pid) {
            continue;
        }
        if !defer && !sync.added.is_empty() {
            let jitter_byte = random_bytes::<1>()?[0];
            let delay_ms = 25 + u64::from(jitter_byte) % 126;
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let cfg = RelayV2ListenerConfig {
            expected_host: expected_host.map(ToOwned::to_owned),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_insecure_ws: false,
            replay_cache: None,
            unix_secs: None,
            auth: relay_auth.clone(),
            power_profile,
        };
        let endpoint = format!(
            "{relay_url}#{}",
            derive_epoch_mailbox_window(&secret, now_unix())
                .current
                .mailbox_id_b64url()
        );
        let (url, secret_c) = (relay_url.clone(), Zeroizing::new(secret));
        let bind: RelayBind = Box::new(move || {
            let (url, secret, cfg) = (url.clone(), secret_c.clone(), cfg.clone());
            Box::pin(async move {
                let listener = RelayV2Listener::bind_with_config(url, *secret, cfg).await?;
                Ok(Box::new(listener) as Box<dyn PathListener>)
            })
        });
        let (listener, pending) = relay_route(bind, endpoint, defer).await?;
        sync.added.push(listener.local_endpoint());
        if pending {
            defer = true;
            sync.pending.push(listener.local_endpoint());
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        let cancelable = CancelableListener {
            inner: listener,
            stop_rx,
        };
        router.spawn_listener(&handle, Box::new(cancelable));
        active.insert(pid, (secret, stop_tx));
    }
    Ok(sync)
}

type ActiveV2P2pMap = HashMap<
    String,
    (
        Zeroizing<[u8; 32]>,
        Arc<StdMutex<Option<Zeroizing<[u8; 32]>>>>,
        watch::Sender<bool>,
    ),
>;

fn eq_32_ct(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    diff == 0
}

async fn sync_v2_p2p_listeners(
    router: &InboundRouter,
    p2p_opts: &P2pOptions,
    roster: &Roster,
    active: &mut ActiveV2P2pMap,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let mut desired: HashMap<String, Zeroizing<[u8; 32]>> = HashMap::new();
    for (peer_id, entry) in roster.entries() {
        if entry.state == PeerState::Active
            && !roster.crl_revokes_entry(entry)
            && let Some(ref secrets) = entry.v2_secrets
        {
            desired.insert(peer_id.clone(), Zeroizing::new(*secrets.mailbox_secret()));
        }
    }
    let to_remove: Vec<String> = active
        .iter()
        .filter(|(pid, (sec, _, _))| desired.get(*pid).is_none_or(|want| !eq_32_ct(want, sec)))
        .map(|(pid, _)| pid.clone())
        .collect();
    for pid in to_remove {
        if let Some((_, secret_cell, stop_tx)) = active.remove(&pid) {
            *secret_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            let _ = stop_tx.send(true);
        }
    }
    let mut advertised: Option<String> = None;
    let handle = tokio::runtime::Handle::current();
    for (pid, secret) in desired {
        if active.contains_key(&pid) {
            continue;
        }
        let secret_cell = Arc::new(StdMutex::new(Some(secret.clone())));
        let cell_c = Arc::clone(&secret_cell);
        let secret_source = Arc::new(move || {
            cell_c
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        });
        let listener = P2pV2Listener::bind(p2p_opts.clone(), secret_source).await?;
        if advertised.is_none() {
            advertised = Some(listener.advertised_endpoint().to_owned());
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        let cancelable = CancelableListener {
            inner: Box::new(listener),
            stop_rx,
        };
        router.spawn_listener(&handle, Box::new(cancelable));
        active.insert(pid, (secret, secret_cell, stop_tx));
    }
    if advertised.is_none() && active.is_empty() {
        advertised = Some(probe_p2p_v2_endpoint(p2p_opts.clone()).await?);
    }
    Ok(advertised)
}

/// `tendril confirm`: the core refuses a missing, wrong or bypassed SAS for a `sas_required`
/// entry, so a meeting pairing never confirms on a fingerprint alone. A host named like this
/// device, which only an older version stored, is refused.
fn confirm_peer_in_store(
    store: &StateStore,
    peer_id: &str,
    sas: Option<&str>,
    allow_no_sas: bool,
) -> Result<(), RuntimeError> {
    // A store without a readable identity, such as one with an external signer, still confirms.
    let local_device_id = store.load_identity().ok().map(|id| id.device_id());
    store.update_roster(|roster| {
        let peer = if allow_no_sas {
            roster.confirm_peer_without_sas(peer_id)
        } else {
            roster.confirm_peer(peer_id, sas)
        }?;
        if let Some(local) = &local_device_id {
            check_host_id_is_not_local(&peer.device_id, local)?;
        }
        Ok(())
    })
}

fn read_meeting_issuer_seed(
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
    let raw = read_private_secret_bytes(path, "meeting issuer seed")?;
    let seed: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
        format!(
            "meeting issuer seed file '{}' must hold exactly 32 bytes",
            path.display()
        )
    })?;
    Ok(Zeroizing::new(seed))
}

/// Opens a meeting, prints its code, and reports its events on stdout until it ends.
async fn start_meeting(
    identity: Arc<tendril_core::identity::EndpointIdentity>,
    access: RosterAccess,
    options: MeetingHostOptions,
    redact_logs: bool,
    // The `--pairing-out` path and the JSON object the meeting fields are added to.
    pairing_out: Option<(&Path, Zeroizing<String>)>,
) -> Result<(Arc<MeetingHost>, Zeroizing<String>), Box<dyn std::error::Error>> {
    let host = Arc::new(MeetingHost::new(identity, access, options));
    let opened = host
        .open()
        .await
        .map_err(|err| format!("meeting failed: {} ({})", redact_error(&err), err.code()))?;
    if let Some((path, base)) = pairing_out {
        let mut fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&base)?;
        fields.insert("meeting_code".into(), opened.code.as_str().into());
        fields.insert("meeting_id".into(), opened.id.to_string().into());
        fields.insert("expires_at".into(), opened.expires_at.into());
        let mut payload = Zeroizing::new(serde_json::to_string(&fields)?);
        payload.push('\n');
        write_private_token_file(path, &payload)?;
    }
    let code = Zeroizing::new(if redact_logs {
        "<redacted>".to_owned()
    } else {
        opened.code.clone()
    });
    let open_line = Zeroizing::new(serde_json::to_string(&serde_json::json!({
        "event": "meeting_open",
        "meeting_id": opened.id.to_string(),
        "meeting_code": code.as_str(),
        "issued_at": opened.issued_at,
        "expires_at": opened.expires_at,
        "epochs": opened.epochs,
        "admission": match opened.admission {
            MeetingAdmission::Ticket => "ticket",
            MeetingAdmission::Open => "open",
        },
    }))?);
    println!("{}", *open_line);
    let watcher = Arc::clone(&host);
    let id = opened.id;
    tokio::spawn(async move {
        loop {
            match watcher.next_event(&id, Duration::from_secs(30)).await {
                Ok(MeetingEvent::Paired(outcome)) => {
                    if let V2PairOutcome::ResponderPending {
                        device_id,
                        pairing_sas,
                        ..
                    } = *outcome
                    {
                        print_json_line(&serde_json::json!({
                            "event": "paired",
                            "device_id": device_id,
                            "sas": pairing_sas,
                            "wire_version": 2,
                            "via": "meeting",
                        }));
                    }
                }
                Ok(MeetingEvent::Failed(reason)) => {
                    print_json_line(&serde_json::json!({
                        "event": "meeting_failed",
                        "reason": reason.reason(),
                    }));
                    return;
                }
                Ok(MeetingEvent::Expired) => {
                    print_json_line(&serde_json::json!({ "event": "meeting_expired" }));
                    return;
                }
                Err(RuntimeError::Timeout(_)) => {}
                Err(_) => return,
            }
        }
    });
    Ok((host, open_line))
}

async fn run_meeting_pair(
    identity: &tendril_core::identity::EndpointIdentity,
    access: RosterAccess,
    code: &str,
    options: MeetingPairOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let code = MeetingCode::parse_typed(code)?;
    let paired = pair_meeting(identity, access, code, options)
        .await
        .map_err(attempt_failed)?;
    print_json_line(&serde_json::json!({
        "paired_host_id": paired.host_id,
        "host_device_id": paired.host_device_id,
        "sas": paired.sas,
        "status": match paired.state {
            PeerState::Active => "active",
            _ => "pending",
        },
        "host_confirmed": paired.state == PeerState::Active,
        "wire_version": 2,
        "via": "meeting",
    }));
    Ok(())
}

fn load_grant_arg(arg: &str) -> Result<Grant, Box<dyn std::error::Error>> {
    if let Some(path) = arg.strip_prefix('@') {
        let raw_bytes = read_private_secret_bytes(Path::new(path), "grant")?;
        let text = std::str::from_utf8(&raw_bytes).map_err(|_| "grant file must be valid UTF-8")?;
        Ok(serde_json::from_str(text.trim())?)
    } else {
        Ok(serde_json::from_str(arg)?)
    }
}

fn load_anchor_grant_arg(arg: &str) -> Result<Grant, Box<dyn std::error::Error>> {
    if let Some(path) = arg.strip_prefix('@') {
        let raw_bytes = read_private_secret_bytes(Path::new(path), "anchor-grant")?;
        let text =
            std::str::from_utf8(&raw_bytes).map_err(|_| "anchor-grant file must be valid UTF-8")?;
        return Ok(serde_json::from_str(text.trim())?);
    }
    let trimmed = arg.trim_start();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(arg)?);
    }
    let path = Path::new(arg);
    if path.is_file() {
        let raw_bytes = read_private_secret_bytes(path, "anchor-grant")?;
        let text =
            std::str::from_utf8(&raw_bytes).map_err(|_| "anchor-grant file must be valid UTF-8")?;
        return Ok(serde_json::from_str(text.trim())?);
    }
    Ok(serde_json::from_str(arg)?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let pipe_client = matches!(cli.cmd, Command::Pipe(_));
    if pipe_client {
        pipe::init_log();
    } else {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .init();
    }
    if let Command::Peers { revoked, all, json } = &cli.cmd {
        let roster = load_roster_read_only(&cli.state_dir)?;
        let (rows, hidden_revoked) = prepare_peer_rows(&roster, *revoked || *all);
        if *json {
            print_json_line(&serde_json::json!({ "peers": rows }));
        } else {
            println!("{}", format_peers_table(&rows, hidden_revoked));
        }
        return Ok(());
    }
    if let Command::Share {
        cmd: ShareCommand::List { json },
    } = &cli.cmd
    {
        let roster = load_roster_read_only(&cli.state_dir)?;
        let shares = roster.shares().list_live_summaries(now_unix());
        if *json {
            print_json_line(&shares);
        } else {
            println!("{}", format_shares_table(&shares));
        }
        return Ok(());
    }
    let store = match StateStore::open_or_create(&cli.state_dir) {
        Ok(store) => Arc::new(store),
        // For `pipe` an unusable state directory is wrong usage, as its exit codes say.
        Err(err) if pipe_client => {
            eprintln!("tendril pipe: --state-dir: {err}");
            std::process::exit(2);
        }
        Err(err) => return Err(err.into()),
    };

    match cli.cmd {
        Command::Init { host_id } => {
            if host_id.as_deref() == Some("") {
                return Err("--host-id must not be empty".into());
            }
            let id = store.load_or_generate_identity(host_id.as_deref())?;
            store.init_roster_if_absent()?;
            print_json_line(&InitOut {
                host_id: id.host_id().to_owned(),
                device_id: id.device_id(),
                static_pub: b64url_encode(id.static_key().public_bytes()),
                signing_pub: id.signing_key().public_key().to_b64url(),
                signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
                relay_pub: b64url_encode(id.signing_key().ed25519_public_bytes()),
            });
        }
        Command::RelayTicket {
            relay_host,
            role,
            target_pub,
            ttl_secs,
        } => {
            let identity = store.load_identity()?;
            let ticket = identity.mint_relay_ticket(
                &relay_host,
                role.into(),
                target_pub.as_deref().unwrap_or("*"),
                now_unix(),
                ttl_secs,
            )?;
            if ticket.spans_multiple_v2_epochs() {
                tracing::warn!(
                    "minted relay ticket spans multiple /v2/relay epochs, allowing cross-epoch mailbox linkability; prefer Tier 2 HMAC admission or single-epoch scoped tickets"
                );
            }
            let json = Zeroizing::new(canonical_json(&ticket)?);
            println!("{}", *json);
        }
        Command::Serve {
            listen,
            relay,
            relay_host,
            embedded_relay,
            wire_v2,
            relay_v2,
            p2p_v2,
            p2p,
            p2p_args,
            relay_auth,
            ephemeral_p2p,
            include_direct_addrs,
            overlay,
            overlay_allow_non_tailnet,
            broker,
            webtransport,
            webrtc_upgrade,
            issue_code,
            pairing_out,
            advertise_endpoints,
            no_route_signature,
            include_exp,
            allow_enroll,
            redact_logs,
            group_mesh_routes_edges,
            power_profile,
            meeting,
            meeting_ttl,
            meeting_issuer_seed_file,
            meeting_require_admission,
            write_timeout_ms,
            expose,
            expose_keepalive_secs,
        } => {
            let services = pipe::services(expose).unwrap_or_else(|err| {
                eprintln!("error: {err}");
                std::process::exit(2);
            });
            let write_timeout =
                write_timeout_ms.map_or(DEFAULT_SESSION_WRITE_TIMEOUT, Duration::from_millis);
            if meeting && embedded_relay {
                return Err("--meeting needs --relay, not --embedded-relay".into());
            }
            let serve_power_profile: PowerProfile = power_profile.into();
            let identity = Arc::new(store.load_or_generate_identity(None)?);
            let store_lock = Arc::new(AsyncMutex::new(()));
            let pair_mgr = Arc::new(StdMutex::new(PairingManager::new(PairingConfig::default())));
            let router = Arc::new(InboundRouter::new().with_refusal_state(
                RefusalState::with_audit_sink(|audit| {
                    print_json_line(&serde_json::json!({
                        "event": "session_refused",
                        "peer_device_id": audit.peer_id,
                        "code": audit.code,
                    }));
                }),
            ));
            let (webrtc_handle, webrtc_listener, webrtc_addr) = if let Some(addr) = webrtc_upgrade {
                let (wh, wl) = WebRtcUpgradeEndpoint::bind(addr).await?;
                let bound = wl.local_addr();
                (Some(wh), Some(wl), Some(bound))
            } else {
                (None, None, None)
            };
            let share_guest_quota = ShareGuestQuota::new();
            let v2_state = Arc::new(
                V2ResponderState::with_config(tendril_runtime::V2ResponderConfig {
                    jitter: serve_power_profile.v2_jitter(),
                    webrtc_upgrade_handle: webrtc_handle.clone(),
                    ..Default::default()
                })
                .with_refusal_state(router.refusal_state().clone())
                .with_share_guest_quota(share_guest_quota.clone()),
            );
            let pipes = (!services.is_empty()).then(|| {
                v2_state.set_accept_streams(true);
                Arc::new(pipe::Host {
                    services,
                    state: Arc::clone(&v2_state),
                    refusal: router.refusal_state().clone(),
                    keys: pipe::Keys {
                        store: Arc::clone(&store),
                        identity: Arc::clone(&identity),
                    },
                    keepalive: Duration::from_secs(expose_keepalive_secs),
                })
            });
            let pair_enabled = issue_code.is_some() || allow_enroll;
            router.set_pair_enabled(pair_enabled);
            router.set_v2_pair_enabled(wire_v2 && pair_enabled);

            let resolved_relay_auth = resolve_relay_auth(&relay_auth)?;
            let want_p2p = if p2p_v2 {
                p2p
            } else {
                p2p || p2p_args.p2p_local
                    || !p2p_args.p2p_relay.is_empty()
                    || p2p_args.p2p_pkarr
                    || p2p_args.p2p_relay_token_file.is_some()
                    || p2p_args.p2p_api_secret_file.is_some()
            };
            validate_explicit_p2p_args(&p2p_args)?;
            let resolved_p2p_auth = if want_p2p || p2p_v2 {
                resolve_p2p_relay_auth(&p2p_args)?
            } else {
                None
            };

            if relay_v2 && !wire_v2 {
                return Err("--relay-v2 requires --wire-v2".into());
            }
            if p2p_v2 && !wire_v2 {
                return Err("--p2p-v2 requires --wire-v2".into());
            }
            let relay = dedup_preserve_order(
                relay
                    .into_iter()
                    .map(|u| check_relay_url(&u))
                    .collect::<Result<Vec<_>, _>>()?,
            );
            if relay.len() > MAX_ROUTE_SET_ROUTES {
                return Err(format!(
                    "at most {MAX_ROUTE_SET_ROUTES} --relay URLs are supported (got {})",
                    relay.len()
                )
                .into());
            }
            let distinct_relay_origins = {
                let mut origins = Vec::new();
                for u in &relay {
                    let no_frag = u.split('#').next().unwrap_or(u);
                    let no_q = no_frag.split('?').next().unwrap_or(no_frag);
                    let origin = if let Some((scheme, rest)) = no_q.split_once("://") {
                        let authority = rest.split('/').next().unwrap_or(rest);
                        format!(
                            "{}://{}",
                            scheme.to_ascii_lowercase(),
                            authority.to_ascii_lowercase()
                        )
                    } else {
                        no_q.to_owned()
                    };
                    if !origins.contains(&origin) {
                        origins.push(origin);
                    }
                }
                origins.len()
            };
            if distinct_relay_origins > 1 && relay_host.is_some() {
                return Err("--relay-host cannot be combined with multiple --relay origins".into());
            }
            if relay_v2 && !embedded_relay && relay.is_empty() {
                return Err("--relay-v2 requires --relay or --embedded-relay".into());
            }

            let direct_listener = DirectListener::bind(listen, None).await?;
            let direct_ep = direct_listener.local_endpoint();
            let handle = tokio::runtime::Handle::current();
            router.spawn_listener(&handle, Box::new(direct_listener));

            let (
                embedded_relay_handle,
                embedded_relay_url,
                v1_relay_urls,
                v2_relay_urls,
                effective_host,
            ) = if embedded_relay {
                let host_name = relay_host.clone().unwrap_or_else(|| "localhost".to_owned());
                let emb = EmbeddedRelay::bind_local(host_name.clone()).await?;
                let ws_url = emb.ws_url();
                let ws_v2_url = relay_v2.then(|| emb.ws_v2_url()).into_iter().collect();
                (
                    Some(emb),
                    Some(ws_url.clone()),
                    vec![ws_url],
                    ws_v2_url,
                    Some(host_name),
                )
            } else if !relay.is_empty() {
                let mut v1_urls = Vec::new();
                let mut v2_urls = Vec::new();
                for r_url in relay {
                    if is_v2_relay_endpoint(&r_url) {
                        v2_urls.push(r_url);
                    } else {
                        if relay_v2 {
                            v2_urls.push(derive_v2_relay_url(&r_url));
                        }
                        v1_urls.push(r_url);
                    }
                }
                let v2_urls = dedup_preserve_order(v2_urls);
                (None, None, v1_urls, v2_urls, relay_host)
            } else {
                (None, None, Vec::new(), Vec::new(), relay_host)
            };

            if meeting && v1_relay_urls.len() != 1 {
                return Err("--meeting requires exactly one /v1/relay URL in --relay".into());
            }

            let served_v1_relays = v1_relay_urls.clone();
            let mut pending_endpoints = Vec::new();
            let mut relay_endpoints = Vec::new();
            for relay_url in v1_relay_urls {
                let relay_url = check_relay_url(&relay_url)?;
                let endpoint = format!(
                    "{relay_url}#{}",
                    b64url_encode(identity.signing_key().ed25519_public_bytes())
                );
                let (host, auth, id) = (
                    effective_host.clone(),
                    resolved_relay_auth.clone(),
                    Arc::clone(&identity),
                );
                let bind: RelayBind = Box::new(move || {
                    let (url, host, auth) = (relay_url.clone(), host.clone(), auth.clone());
                    let key = id.signing_key().ed25519_signing_key();
                    Box::pin(async move {
                        let listener = RelayListener::bind_with_config(
                            url,
                            host,
                            key,
                            auth,
                            RelayListenerConfig::new()
                                .with_write_timeout(DEFAULT_WRITE_TIMEOUT)
                                .with_power_profile(serve_power_profile),
                        )
                        .await?;
                        Ok(Box::new(listener) as Box<dyn PathListener>)
                    })
                });
                let (listener, pending) = relay_route(bind, endpoint, false).await?;
                let ep = listener.local_endpoint();
                if pending {
                    pending_endpoints.push(ep.clone());
                }
                router.spawn_listener(&handle, listener);
                relay_endpoints.push(ep);
            }
            let relay_ep = relay_endpoints.first().cloned();

            type ActiveV2RelayPool = (String, HashMap<String, ([u8; 32], watch::Sender<bool>)>);
            let mut active_v2_relay_pools: Vec<ActiveV2RelayPool> = v2_relay_urls
                .into_iter()
                .map(|url| (url, HashMap::new()))
                .collect();
            let mut last_v2_roster_stamp = None;
            let mut next_v2_pending_expiry: Option<u64> = None;
            let mut relay_v2_endpoints = Vec::new();
            if !active_v2_relay_pools.is_empty() {
                let (roster_now, stamp_now) = store.load_roster_with_stamp()?;
                last_v2_roster_stamp = stamp_now;
                for (v2_url, active_pool) in &mut active_v2_relay_pools {
                    let defer = pending_endpoints.iter().any(|ep| {
                        let base = ep.split_once('#').map_or(ep.as_str(), |(u, _)| u);
                        let canon = check_relay_url(base).unwrap_or_else(|_| base.to_owned());
                        derive_v2_relay_url(&canon) == *v2_url
                    });
                    let sync = sync_v2_relay_listeners_with_profile(
                        &router,
                        v2_url,
                        effective_host.as_deref(),
                        &resolved_relay_auth,
                        &roster_now,
                        active_pool,
                        serve_power_profile,
                        defer,
                    )
                    .await?;
                    next_v2_pending_expiry = next_v2_pending_expiry
                        .into_iter()
                        .chain(sync.next_pending_expiry)
                        .min();
                    pending_endpoints.extend(sync.pending);
                    relay_v2_endpoints.extend(sync.added);
                }
            }
            let relay_v2_endpoint = relay_v2_endpoints.first().cloned();

            let p2p_ep = if want_p2p {
                let opts = build_p2p_listener_options_with(
                    &p2p_args,
                    resolved_p2p_auth.clone(),
                    include_direct_addrs,
                    ephemeral_p2p,
                    serve_power_profile,
                )?;
                let seed = if ephemeral_p2p {
                    None
                } else {
                    Some(identity.derive_p2p_identity_seed())
                };
                let pl = P2pListener::bind_with_options(opts, seed).await?;
                let ep = pl.local_endpoint();
                router.spawn_listener(&handle, Box::new(pl));
                Some(ep)
            } else {
                None
            };

            let mut active_v2_p2ps: ActiveV2P2pMap = HashMap::new();
            let mut last_v2_p2p_stamp = None;
            let p2p_v2_opts = p2p_v2
                .then(|| {
                    build_p2p_v2_listener_options(
                        &p2p_args,
                        resolved_p2p_auth.clone(),
                        serve_power_profile,
                    )
                })
                .transpose()?;
            let p2p_v2_ep = if let Some(ref opts) = p2p_v2_opts {
                let (roster_now, stamp_now) = store.load_roster_with_stamp()?;
                last_v2_p2p_stamp = stamp_now;
                sync_v2_p2p_listeners(&router, opts, &roster_now, &mut active_v2_p2ps).await?
            } else {
                None
            };

            let overlay_ep = if let Some(overlay_addr) = overlay {
                let ol = OverlayListener::bind(overlay_addr, None)
                    .await?
                    .with_allow_non_tailnet(overlay_allow_non_tailnet);
                let ep = ol.local_endpoint();
                router.spawn_listener(&handle, Box::new(ol));
                Some(ep)
            } else {
                None
            };

            let broker_ep = if let Some(broker_addr) = broker {
                let bl = BrokerListener::bind(BrokerServerConfig {
                    listen_addr: broker_addr,
                    ..BrokerServerConfig::default()
                })
                .await?;
                let ep = bl.local_endpoint();
                router.spawn_listener(&handle, Box::new(bl));
                Some(ep)
            } else {
                None
            };

            let wt_ep = if let Some(wt_addr) = webtransport {
                let wtl = WtListener::bind(wt_addr).await?;
                let ep = if wtl.local_addr().ip().is_unspecified() {
                    tracing::warn!(
                        addr = %wtl.local_addr(),
                        "webtransport bound to unspecified address; bind a concrete address or pass --advertise-endpoint to advertise wt://"
                    );
                    None
                } else {
                    Some(wtl.local_endpoint())
                };
                router.spawn_listener(&handle, Box::new(wtl));
                ep
            } else {
                None
            };
            if let Some(wul) = webrtc_listener {
                router.spawn_listener(&handle, Box::new(wul));
            }

            // Explicit advertising only: concrete listener binds and
            // `--advertise-endpoint`; unspecified binds are dropped, never enumerated.
            let mut served_endpoints = vec![direct_ep.clone()];
            if let Some(ep) = wt_ep.clone() {
                served_endpoints.push(ep);
            }
            served_endpoints.extend(relay_endpoints.iter().cloned());
            served_endpoints.extend(active_v2_relay_pools.iter().map(|(url, _)| url.clone()));
            served_endpoints.extend(
                [
                    p2p_ep.clone(),
                    p2p_v2_ep.clone(),
                    overlay_ep.clone(),
                    broker_ep.clone(),
                ]
                .into_iter()
                .flatten(),
            );
            let announcer = Arc::new(RouteAnnouncer::new(
                (*identity).clone(),
                RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                    identity.host_id(),
                    identity.signing_key().public_key().clone(),
                ),
                AdvertiseInputs {
                    mode: AdvertiseMode::Explicit,
                    served_endpoints,
                    listeners: Vec::new(),
                    advertised_endpoints: advertise_endpoints,
                },
                AddressSource::Custom(Arc::new(ListAddrSource::new(Vec::new()))),
            ));
            let now_ms = tendril_runtime::announce::unix_ms();
            let mut issued = None;
            let mut advertised = None;
            let mut dropped = None;
            let mut route_seq = None;
            if let Some(kind_arg) = issue_code {
                let opts = IssueOptions {
                    requested_kind: kind_arg.requested_kind(),
                    sign_routes: !no_route_signature,
                    include_exp,
                };
                // The announcer takes the manager itself, after its store I/O (lock order).
                let uri =
                    announcer.issue_pairing_uri(&pair_mgr, identity.host_id(), opts, now_ms)?;
                advertised = Some(uri.parsed.endpoints.clone());
                dropped = Some(dropped_json(&uri.dropped));
                route_seq = uri.route_seq;
                issued = Some(uri);
            } else {
                match announcer.publish(now_ms) {
                    Ok(state) => {
                        advertised = Some(state.routes().to_vec());
                        dropped = Some(dropped_json(&announcer.last_dropped()));
                        route_seq = Some(state.seq());
                    }
                    Err(err) => tracing::warn!(error = %err, "route publication failed"),
                }
            }
            let mut issued_json = None;
            if let (Some(out_path), Some(i)) = (pairing_out.as_deref(), issued.as_ref()) {
                #[derive(serde::Serialize)]
                struct PairingOutPayload<'a> {
                    host_id: &'a str,
                    device_id: &'a str,
                    pairing_code: &'a str,
                    pairing_uri: &'a str,
                    advertised_endpoints: &'a Option<Vec<String>>,
                    uri_len: usize,
                    qr_version_m: u8,
                    route_seq: Option<u64>,
                    expires_at: Option<u64>,
                }
                let mut payload = Zeroizing::new(serde_json::to_string(&PairingOutPayload {
                    host_id: identity.host_id(),
                    device_id: &identity.device_id(),
                    pairing_code: i.parsed.code.as_str(),
                    pairing_uri: &i.uri,
                    advertised_endpoints: &advertised,
                    uri_len: i.uri_len,
                    qr_version_m: i.qr_version_m,
                    route_seq,
                    expires_at: i.expires_at,
                })?);
                payload.push('\n');
                if let Err(err) = write_private_token_file(out_path, &payload) {
                    if let Some(mut i) = issued {
                        i.parsed.code.zeroize();
                        i.uri.zeroize();
                    }
                    return Err(err);
                }
                issued_json = Some(payload);
            }
            let announcer_timer = announcer.spawn(None);

            let share_access = RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                identity.host_id(),
                identity.signing_key().public_key().clone(),
            );
            let mut share_sup = ShareHostSupervisor::with_roster_access(
                (*identity).clone(),
                share_access,
                Arc::clone(&router),
                share_guest_quota,
            );
            if let Some(relay_url) = served_v1_relays.first() {
                let mut relay_cfg = ShareRelayConfig::new(relay_url.clone())
                    .with_expected_host(effective_host.clone())
                    .with_listener_config(
                        RelayListenerConfig::new()
                            .with_write_timeout(DEFAULT_WRITE_TIMEOUT)
                            .with_power_profile(serve_power_profile),
                    );
                if !matches!(resolved_relay_auth, RelayClientAuth::None) {
                    relay_cfg = relay_cfg.with_auth(Some(resolved_relay_auth.clone()));
                }
                share_sup = share_sup.with_relay(relay_cfg);
            }
            if want_p2p || p2p_v2 {
                let share_p2p_opts = build_p2p_v2_listener_options(
                    &p2p_args,
                    resolved_p2p_auth.clone(),
                    serve_power_profile,
                )?;
                share_sup = share_sup.with_p2p(ShareP2pConfig::from_options(share_p2p_opts));
            }
            let share_supervisor = Arc::new(share_sup);
            let mut last_share_roster_stamp = store.roster_stamp().ok().flatten();
            if wire_v2 {
                if let Err(err) = share_supervisor.rehydrate_from_roster().await {
                    tracing::warn!(error = %err, "failed to rehydrate share link listeners");
                }
                share_supervisor.start_expiry_sweep();
            }

            let shown = |v: &str| -> String {
                if redact_logs {
                    "<redacted>".to_owned()
                } else {
                    v.to_owned()
                }
            };
            let pairing_code = issued
                .as_ref()
                .map(|i| Zeroizing::new(shown(i.parsed.code.as_str())));
            let pairing_uri = issued.as_ref().map(|i| Zeroizing::new(shown(&i.uri)));
            let mut listening = serde_json::json!({
                "event": "listening",
                "host_id": identity.host_id(),
                "device_id": identity.device_id(),
                "direct_endpoint": direct_ep,
                "relay_endpoint": relay_ep,
                "relay_endpoints": relay_endpoints,
                "relay_v2_endpoint": relay_v2_endpoint,
                "relay_v2_endpoints": relay_v2_endpoints,
                "embedded_relay_url": embedded_relay_url,
                "p2p_endpoint": p2p_ep,
                "p2p_v2_endpoint": p2p_v2_ep,
                "overlay_endpoint": overlay_ep,
                "broker_endpoint": broker_ep,
                "wt_endpoint": wt_ep,
                "webrtc_upgrade": webrtc_addr.map(|a| a.to_string()),
                "pairing_code": pairing_code.as_deref(),
                "pairing_uri": pairing_uri.as_deref(),
                "advertised_endpoints": advertised,
                "dropped_endpoints": dropped,
                "uri_len": issued.as_ref().map(|i| i.uri_len),
                "qr_version_m": issued.as_ref().map(|i| i.qr_version_m),
                "route_seq": route_seq,
                "expires_at": issued.as_ref().and_then(|i| i.expires_at),
                "allow_enroll": allow_enroll,
                "wire_v2": wire_v2,
            });
            if !pending_endpoints.is_empty() {
                listening["pending_endpoints"] = pending_endpoints.into();
            }
            print_json_line(&listening);
            drop(pairing_uri);
            drop(pairing_code);
            if let Some(mut i) = issued {
                i.parsed.code.zeroize();
                i.uri.zeroize();
            }

            let meeting_host = if meeting {
                let relay_url = served_v1_relays
                    .first()
                    .cloned()
                    .ok_or("--meeting needs a /v1/relay URL in --relay")?;
                let access = RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                    identity.host_id(),
                    identity.signing_key().public_key().clone(),
                );
                let mut options = MeetingHostOptions::new(relay_url);
                options.expected_host.clone_from(&effective_host);
                options.config.code_ttl_secs = meeting_ttl;
                options.require_relay_admission = meeting_require_admission;
                if let Some(path) = &meeting_issuer_seed_file {
                    options.issuer = MeetingIssuer::Seed(read_meeting_issuer_seed(path)?);
                }
                let out = pairing_out.as_deref().map(|path| {
                    let base = issued_json.unwrap_or_else(|| {
                        let ids = serde_json::json!({
                            "host_id": identity.host_id(),
                            "device_id": identity.device_id(),
                        });
                        Zeroizing::new(ids.to_string())
                    });
                    (path, base)
                });
                Some(
                    start_meeting(Arc::clone(&identity), access, options, redact_logs, out)
                        .await?
                        .0,
                )
            } else {
                None
            };

            let group_dialers = group::build_dialers(
                resolved_relay_auth.clone(),
                (want_p2p || p2p_v2).then_some(&p2p_args),
                serve_power_profile,
            )
            .await?;
            let group_p2p_opts = (want_p2p || p2p_v2)
                .then(|| build_p2p_group_dialer_options(&p2p_args, resolved_p2p_auth))
                .transpose()?;
            let group_hub = group::ServeGroups::new(
                Arc::clone(&store),
                Arc::clone(&identity),
                group_dialers,
                resolved_relay_auth.clone(),
                served_v1_relays,
                group::ServeP2pConfig {
                    dialer_options: group_p2p_opts,
                    listener_port_mapping: listener_port_mapping_override(&p2p_args),
                },
                redact_logs,
                serve_power_profile,
                group_mesh_routes_edges,
            );
            group_hub.refresh();

            let (v1_pair_q, v1_sess_q) = router.split_queues();
            let (v2_pair_q, v2_sess_q) = router.split_v2_queues();

            let mut worker_handles = Vec::new();
            {
                let store_c = Arc::clone(&store);
                let lock_c = Arc::clone(&store_lock);
                let id_c = Arc::clone(&identity);
                let mgr_c = Arc::clone(&pair_mgr);
                let rl_c = router.pair_rate_limiter().clone();
                worker_handles.push(spawn_routed_worker(v1_pair_q, move |mut stream, guard| {
                    let s = Arc::clone(&store_c);
                    let l = Arc::clone(&lock_c);
                    let id = Arc::clone(&id_c);
                    let m = Arc::clone(&mgr_c);
                    let r = rl_c.clone();
                    async move {
                        if !pair_enabled {
                            let _ = stream.close().await;
                            return;
                        }
                        handle_v1_pair(stream, guard, s, l, id, m, r, allow_enroll, redact_logs)
                            .await;
                    }
                }));
            }
            {
                let store_c = Arc::clone(&store);
                let lock_c = Arc::clone(&store_lock);
                let id_c = Arc::clone(&identity);
                let rl_c = router.session_rate_limiter().clone();
                let hub_c = Arc::clone(&group_hub);
                let v2_c = Arc::clone(&v2_state);
                let ann_c = Arc::clone(&announcer);
                let webrtc_c = webrtc_handle.clone();
                let pipes_c = pipes.clone();
                worker_handles.push(spawn_routed_worker(v1_sess_q, move |stream, guard| {
                    let s = Arc::clone(&store_c);
                    let l = Arc::clone(&lock_c);
                    let id = Arc::clone(&id_c);
                    let r = rl_c.clone();
                    let hub = Arc::clone(&hub_c);
                    let v2 = Arc::clone(&v2_c);
                    let ann = Arc::clone(&ann_c);
                    let webrtc = webrtc_c.clone();
                    let pipes = pipes_c.clone();
                    async move {
                        if !hub.refresh() {
                            handle_v1_session(
                                stream,
                                guard,
                                s,
                                l,
                                id,
                                r,
                                redact_logs,
                                write_timeout,
                                hub,
                                ann,
                                webrtc,
                                pipes,
                            )
                            .await;
                            return;
                        }
                        match hub.accept(stream, &v2, &r, guard).await {
                            Some(InboundSession::OrdinaryV1 {
                                mut session,
                                roster,
                                stamp,
                            }) => {
                                if session.provider_id() == ProviderId::P2p {
                                    session.set_webrtc_upgrade_handle(None);
                                } else if let Some(ref wh) = webrtc {
                                    session.set_webrtc_upgrade_handle(Some(wh.clone()));
                                }
                                run_v1_session(
                                    session,
                                    roster,
                                    stamp,
                                    s,
                                    l,
                                    id,
                                    redact_logs,
                                    write_timeout,
                                    Arc::clone(&hub),
                                    ann,
                                    pipes,
                                )
                                .await;
                            }
                            Some(InboundSession::OrdinaryV2 { session }) => {
                                run_v2_session(
                                    session,
                                    s,
                                    l,
                                    id,
                                    redact_logs,
                                    write_timeout,
                                    Arc::clone(&hub),
                                    ann,
                                    pipes,
                                )
                                .await;
                            }
                            Some(InboundSession::Group { .. }) | None => {}
                        }
                    }
                }));
            }
            {
                let store_c = Arc::clone(&store);
                let lock_c = Arc::clone(&store_lock);
                let id_c = Arc::clone(&identity);
                let mgr_c = Arc::clone(&pair_mgr);
                let v2_c = Arc::clone(&v2_state);
                let rl_c = router.v2_pair_rate_limiter().clone();
                worker_handles.push(spawn_routed_worker(v2_pair_q, move |mut stream, guard| {
                    let s = Arc::clone(&store_c);
                    let l = Arc::clone(&lock_c);
                    let id = Arc::clone(&id_c);
                    let m = Arc::clone(&mgr_c);
                    let v2 = Arc::clone(&v2_c);
                    let r = rl_c.clone();
                    async move {
                        if !wire_v2 || !pair_enabled {
                            let _ = stream.close().await;
                            return;
                        }
                        handle_v2_pair(stream, guard, s, l, id, m, v2, r).await;
                    }
                }));
            }
            {
                let store_c = Arc::clone(&store);
                let lock_c = Arc::clone(&store_lock);
                let id_c = Arc::clone(&identity);
                let v2_c = Arc::clone(&v2_state);
                let rl_c = router.v2_session_rate_limiter().clone();
                let hub_c = Arc::clone(&group_hub);
                let ann_c = Arc::clone(&announcer);
                let webrtc_c = webrtc_handle.clone();
                let pipes_c = pipes.clone();
                worker_handles.push(spawn_routed_worker(v2_sess_q, move |mut stream, guard| {
                    let s = Arc::clone(&store_c);
                    let l = Arc::clone(&lock_c);
                    let id = Arc::clone(&id_c);
                    let v2 = Arc::clone(&v2_c);
                    let r = rl_c.clone();
                    let hub = Arc::clone(&hub_c);
                    let ann = Arc::clone(&ann_c);
                    let webrtc = webrtc_c.clone();
                    let pipes = pipes_c.clone();
                    async move {
                        if !wire_v2 {
                            let _ = stream.close().await;
                            return;
                        }
                        if !hub.refresh() {
                            handle_v2_session(
                                stream,
                                guard,
                                s,
                                l,
                                id,
                                v2,
                                r,
                                redact_logs,
                                write_timeout,
                                hub,
                                ann,
                                pipes,
                            )
                            .await;
                            return;
                        }
                        match hub.accept(stream, &v2, &r, guard).await {
                            Some(InboundSession::OrdinaryV2 { session }) => {
                                run_v2_session(
                                    session,
                                    s,
                                    l,
                                    id,
                                    redact_logs,
                                    write_timeout,
                                    Arc::clone(&hub),
                                    ann,
                                    pipes,
                                )
                                .await;
                            }
                            Some(InboundSession::OrdinaryV1 {
                                mut session,
                                roster,
                                stamp,
                            }) => {
                                if session.provider_id() == ProviderId::P2p {
                                    session.set_webrtc_upgrade_handle(None);
                                } else if let Some(ref wh) = webrtc {
                                    session.set_webrtc_upgrade_handle(Some(wh.clone()));
                                }
                                run_v1_session(
                                    session,
                                    roster,
                                    stamp,
                                    s,
                                    l,
                                    id,
                                    redact_logs,
                                    write_timeout,
                                    Arc::clone(&hub),
                                    ann,
                                    pipes,
                                )
                                .await;
                            }
                            Some(InboundSession::Group { .. }) | None => {}
                        }
                    }
                }));
            }

            let store_notify = tendril_runtime::store_change_notifier();
            let mut last_store_seq = tendril_runtime::store_change_seq();
            let fallback_interval = match serve_power_profile {
                PowerProfile::Standard => Duration::from_millis(250),
                PowerProfile::LowPower => tendril_runtime::HOST_BOOK_WATCH_FALLBACK,
            };
            let mut relay_sync_interval = tokio::time::interval(fallback_interval);
            relay_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let notified = store_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let store_changed = tendril_runtime::store_change_seq() != last_store_seq;
                let expiry_wait = next_v2_pending_expiry
                    .map(|exp| Duration::from_secs(exp.saturating_sub(now_unix())));
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    () = async {
                        if store_changed || expiry_wait.is_some_and(|d| d.is_zero()) {
                            return;
                        }
                        tokio::select! {
                            () = &mut notified => {}
                            _ = relay_sync_interval.tick() => {}
                            () = async {
                                match expiry_wait {
                                    Some(d) => tokio::time::sleep(d).await,
                                    None => std::future::pending().await,
                                }
                            } => {}
                        }
                    } => {
                        last_store_seq = tendril_runtime::store_change_seq();
                        group_hub.refresh();
                        if !active_v2_relay_pools.is_empty() {
                            let now = now_unix();
                            let expiry_due =
                                next_v2_pending_expiry.is_some_and(|exp| now >= exp);
                            let stamp_changed = store
                                .roster_stamp()
                                .ok()
                                .is_some_and(|curr| curr != last_v2_roster_stamp);
                            if (stamp_changed || expiry_due)
                                && let Ok((roster_now, fresh_stamp)) =
                                    store.load_roster_with_stamp()
                            {
                                last_v2_roster_stamp = fresh_stamp;
                                for (v2_url, active_pool) in &mut active_v2_relay_pools {
                                    if let Err(err) = sync_v2_relay_listeners_with_profile(
                                        &router,
                                        v2_url,
                                        effective_host.as_deref(),
                                        &resolved_relay_auth,
                                        &roster_now,
                                        active_pool,
                                        serve_power_profile,
                                        false,
                                    )
                                    .await
                                    {
                                        tracing::warn!(
                                            error = %err,
                                            relay = %redact_url_str(v2_url),
                                            "failed to sync v2 relay listeners"
                                        );
                                    }
                                }
                                next_v2_pending_expiry =
                                    desired_relay_v2_mailboxes(&roster_now, now_unix())
                                        .next_pending_expiry;
                            }
                        }
                        if let Some(ref opts) = p2p_v2_opts
                            && let Ok(curr_stamp) = store.roster_stamp()
                            && curr_stamp != last_v2_p2p_stamp
                            && let Ok((roster_now, fresh_stamp)) = store.load_roster_with_stamp()
                        {
                            last_v2_p2p_stamp = fresh_stamp;
                            if let Err(err) = sync_v2_p2p_listeners(
                                &router,
                                opts,
                                &roster_now,
                                &mut active_v2_p2ps,
                            )
                            .await
                            {
                                tracing::warn!(error = %err, "failed to sync v2 p2p listeners");
                            }
                        }
                        if wire_v2
                            && let Ok(curr_stamp) = store.roster_stamp()
                            && curr_stamp != last_share_roster_stamp
                        {
                            last_share_roster_stamp = curr_stamp;
                            if let Err(err) = share_supervisor.rehydrate_from_roster().await {
                                tracing::warn!(error = %err, "failed to sync share link listeners");
                            }
                        }
                    }
                }
            }

            for (_, (_, secret_cell, stop_tx)) in active_v2_p2ps {
                *secret_cell
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                let _ = stop_tx.send(true);
            }
            for (_, active_pool) in active_v2_relay_pools {
                for (_, stop_tx) in active_pool.into_values() {
                    let _ = stop_tx.send(true);
                }
            }
            share_supervisor.shutdown().await;
            drop(meeting_host);
            router.close();
            group_hub.shutdown();
            announcer_timer.abort();
            for handle in worker_handles {
                handle.abort();
            }
            if let Some(emb) = embedded_relay_handle {
                let _ = emb.shutdown().await;
            }
        }
        Command::Pair {
            endpoint,
            code,
            code_stdin,
            code_file,
            pairing_uri,
            meeting_relay,
            name,
            kind,
            relay_host,
            wire_v2,
            relay_v2,
            route_policy,
            save_route,
            relay_auth,
            origins,
            p2p_args,
        } => {
            const NO_V2_RELAY_PAIRING: &str = "/v2/relay is not used for pairing; pair over another route, then use dial --relay-v2";
            const NO_V2_P2P_PAIRING: &str = "iroh://v2 is not used for pairing; pair over another route, then use dial --wire-v2";
            if relay_v2
                || endpoint
                    .as_deref()
                    .is_some_and(|ep| is_v2_relay_endpoint(ep.strip_prefix("relay:").unwrap_or(ep)))
            {
                return Err(NO_V2_RELAY_PAIRING.into());
            }
            if endpoint
                .as_deref()
                .is_some_and(tendril_core::pairing::is_v2_p2p_hint)
            {
                return Err(NO_V2_P2P_PAIRING.into());
            }
            let persist = PersistOpts {
                operator_endpoint: None,
                policy: route_policy.into(),
                save_committed: save_route,
            };
            persist.validate()?;
            validate_relay_auth_origins(&origins.relay_auth_origins)?;
            let parsed_uri = pairing_uri.as_deref().map(parse_pairing_uri).transpose()?;
            let effective_code = resolve_pair_code(
                code,
                code_stdin,
                code_file,
                parsed_uri.as_ref().map(|u| u.code.as_str()),
            )?;
            let identity = Arc::new(store.load_or_generate_identity(None)?);
            let resolved_relay_auth = resolve_relay_auth(&relay_auth)?;
            if let Some(relay_url) = meeting_relay {
                if save_route {
                    return Err("a meeting pairing persists no route; drop --save-route".into());
                }
                let access = RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                    identity.host_id(),
                    identity.signing_key().public_key().clone(),
                );
                let options = MeetingPairOptions {
                    expected_host: relay_host,
                    device_name: name,
                    device_kind: kind,
                    relay_auth: resolved_relay_auth,
                    relay_auth_origins: origins.relay_auth_origins,
                    ..MeetingPairOptions::new(relay_url)
                };
                return run_meeting_pair(&identity, access, &effective_code, options).await;
            }
            validate_explicit_p2p_args(&p2p_args)?;
            let dialers = build_hint_dialers(
                resolved_relay_auth,
                relay_host.as_deref(),
                &p2p_args,
                endpoint.as_deref(),
            )?;
            let mut opts =
                PairPolicyOptions::new(name, kind, effective_code.as_str().to_owned(), dialers);
            opts.uri = parsed_uri;
            opts.operator_endpoint = endpoint;
            opts.persist = persist;
            opts.relay_auth_origins = origins.relay_auth_origins;
            let access = RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                identity.host_id(),
                identity.signing_key().public_key().clone(),
            );

            if wire_v2 {
                let res = drive_v2_pair_initiator_with_policy(identity, &access, opts)
                    .await
                    .map_err(attempt_failed)?;
                match &res.drive.outcome {
                    V2PairOutcome::InitiatorPending {
                        device_id,
                        host_id,
                        host_static_pub,
                        host_signing_pub,
                        pairing_sas,
                        host_pin_verified,
                        ..
                    } => {
                        let mut out = serde_json::json!({
                            "device_id": device_id,
                            "paired_host_id": host_id,
                            "sas": pairing_sas,
                            "status": if *host_pin_verified { "active" } else { "pending" },
                            "host_confirmed": host_pin_verified,
                            "static_pub": b64url_encode(host_static_pub),
                            "signing_pub": host_signing_pub.to_b64url(),
                            "signing_pub_hash": b64url_encode(&host_signing_pub.sha256_hash()),
                            "wire_version": 2,
                        });
                        add_pair_route_fields(
                            &mut out,
                            &res.route,
                            res.committed,
                            res.route_check.as_str(),
                            &res.routes_persisted,
                            res.routes_reason,
                            &res.skipped,
                        );
                        print_json_line(&out);
                    }
                    V2PairOutcome::Rejected { error } => {
                        return Err(format!("pairing rejected: {error}").into());
                    }
                    V2PairOutcome::ResponderPending { .. } => {
                        return Err("unexpected responder outcome".into());
                    }
                }
            } else {
                let res = drive_pair_initiator_with_policy(identity, &access, opts)
                    .await
                    .map_err(attempt_failed)?;
                match &res.drive.outcome {
                    PairOutcome::InitiatorPending {
                        device_id,
                        host_id,
                        host_static_pub,
                        host_signing_pub,
                        pairing_sas,
                        host_pin_verified,
                        ..
                    } => {
                        let mut out = serde_json::json!({
                            "device_id": device_id,
                            "paired_host_id": host_id,
                            "sas": pairing_sas,
                            "status": if *host_pin_verified { "active" } else { "pending" },
                            "host_confirmed": host_pin_verified,
                            "static_pub": b64url_encode(host_static_pub),
                            "signing_pub": host_signing_pub.to_b64url(),
                            "signing_pub_hash": b64url_encode(&host_signing_pub.sha256_hash()),
                        });
                        add_pair_route_fields(
                            &mut out,
                            &res.route,
                            res.committed,
                            res.route_check.as_str(),
                            &res.routes_persisted,
                            res.routes_reason,
                            &res.skipped,
                        );
                        print_json_line(&out);
                    }
                    PairOutcome::Rejected { error } => {
                        return Err(format!("pairing rejected: {error}").into());
                    }
                    PairOutcome::ResponderPending { .. }
                    | PairOutcome::ResponderEnrolled { .. } => {
                        return Err("unexpected responder outcome".into());
                    }
                    PairOutcome::InitiatorEnrolled { .. } => {
                        return Err("unexpected m2m enrollment outcome".into());
                    }
                }
            }
        }
        Command::Anchor { cmd } => match cmd {
            AnchorCommand::Add {
                anchor_id,
                signing_pub,
            } => {
                let signing_pub_key = HybridSigningPublicKey::from_b64url(&signing_pub)?;
                let id_clone = anchor_id.clone();
                store.update_roster(|roster| {
                    roster
                        .add_trust_anchor(id_clone, signing_pub_key)
                        .map(|_| ())
                        .map_err(Into::into)
                })?;
                print_json_line(&serde_json::json!({
                    "added_anchor": anchor_id,
                    "signing_pub": signing_pub,
                }));
            }
            AnchorCommand::Revoke { anchor_id } => {
                store.update_roster(|roster| {
                    roster.revoke_trust_anchor(&anchor_id).map_err(Into::into)
                })?;
                print_json_line(&serde_json::json!({ "revoked_anchor": anchor_id }));
            }
            AnchorCommand::List => {
                let roster = store.load_roster()?;
                let anchors: Vec<_> = roster
                    .trust_anchors()
                    .map(|(id, anchor)| {
                        serde_json::json!({
                            "anchor_id": id,
                            "signing_pub": anchor.signing_pub.to_b64url(),
                            "state": match anchor.state {
                                AnchorState::Active => "active",
                                AnchorState::Revoked => "revoked",
                            },
                        })
                    })
                    .collect();
                print_json_line(&serde_json::json!({ "anchors": anchors }));
            }
        },
        Command::EnrollToken {
            target_host,
            subject,
            ttl_secs,
            out,
        } => {
            let identity = store.load_identity()?;
            let now = now_unix();
            let nonce = random_bytes::<16>()?;
            let token = mint_enrollment_token(
                &identity,
                &target_host,
                subject.as_deref(),
                now,
                ttl_secs,
                nonce,
            )?;
            if let Some(out_path) = out {
                let mut json = Zeroizing::new(serde_json::to_string_pretty(&token)?);
                json.push('\n');
                write_private_token_file(&out_path, &json)?;
                print_json_line(&serde_json::json!({
                    "wrote": out_path.display().to_string(),
                    "issuer": token.issuer,
                    "subject": token.subject,
                    "nonce": token.nonce,
                    "not_after": token.not_after,
                }));
            } else {
                print_json_line(&token);
            }
        }
        Command::Enroll {
            endpoint,
            host_id,
            host_static_pub,
            host_signing_pub,
            host_rotation_seq,
            token_file,
            token_stdin,
            name,
            kind,
            relay_host,
            route_policy,
            p2p_args,
            relay_auth,
        } => {
            validate_explicit_p2p_args(&p2p_args)?;
            let token = resolve_enroll_token(token_file, token_stdin)?;
            let pinned_host = PinnedHost {
                host_id: Some(host_id),
                static_pub: b64url_decode_array(&host_static_pub)?,
                signing_pin: parse_signing_pin_b64(&host_signing_pub)?,
                rotation_seq: host_rotation_seq,
            };
            let identity = store.load_or_generate_identity(None)?;
            let resolved_relay_auth = resolve_relay_auth(&relay_auth)?;
            let mut stream = dial_endpoint_cli(
                &endpoint,
                relay_host.as_deref(),
                &p2p_args,
                &resolved_relay_auth,
                None,
            )
            .await?;
            let opts = M2mEnrollOptions {
                operator_endpoint: Some(endpoint.clone()),
                policy: route_policy.into(),
                handshake_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
            };
            let res = drive_m2m_enroll_initiator_with_routes(
                stream.as_mut(),
                &identity,
                name,
                kind,
                token,
                pinned_host,
                &store,
                opts,
            )
            .await;
            let _ = stream.close().await;
            let res = res?;
            let routes_persisted = res.routes_persisted;
            let route_warnings: Vec<&str> = res
                .route_warnings
                .iter()
                .map(EnrollRouteWarning::as_str)
                .collect();
            for warning in &res.route_warnings {
                tracing::warn!(reason = warning.as_str(), %warning, "m2m enrolment route not stored");
            }
            match res.drive.outcome {
                PairOutcome::InitiatorEnrolled {
                    device_id,
                    host_id,
                    host_static_pub,
                    host_signing_pub,
                    host_rotation_seq,
                    token_nonce,
                } => {
                    print_json_line(&serde_json::json!({
                        "device_id": device_id,
                        "enrolled_host_id": host_id,
                        "routes_persisted": routes_persisted,
                        "route_warnings": route_warnings,
                        "routes_reason": serde_json::Value::Null,
                        "status": "active",
                        "host_rotation_seq": host_rotation_seq,
                        "token_nonce": token_nonce,
                        "static_pub": b64url_encode(&host_static_pub),
                        "signing_pub": host_signing_pub.to_b64url(),
                        "signing_pub_hash": b64url_encode(&host_signing_pub.sha256_hash()),
                    }));
                }
                PairOutcome::Rejected { error } => {
                    return Err(format!("m2m enrollment rejected: {error}").into());
                }
                PairOutcome::InitiatorPending { .. } => {
                    return Err("unexpected human pending outcome during m2m enrollment".into());
                }
                PairOutcome::ResponderPending { .. } | PairOutcome::ResponderEnrolled { .. } => {
                    return Err("unexpected responder outcome".into());
                }
            }
        }
        Command::Confirm {
            peer_id,
            sas,
            allow_no_sas,
        } => {
            confirm_peer_in_store(&store, &peer_id, sas.as_deref(), allow_no_sas)?;
            print_json_line(&serde_json::json!({ "confirmed": peer_id }));
        }
        Command::Mint {
            peer_id,
            caps,
            ttl_secs,
        } => {
            let identity = store.load_identity()?;
            let now = now_unix();
            let nonce = random_bytes::<16>()?;
            let grant = store.update_roster(|roster| {
                roster
                    .mint_grant(
                        &identity,
                        &peer_id,
                        caps,
                        now,
                        now.saturating_add(ttl_secs),
                        nonce,
                    )
                    .map_err(Into::into)
            })?;
            print_json_line(&grant);
        }
        Command::Share { cmd } => match cmd {
            ShareCommand::Create {
                caps,
                label,
                ttl,
                permanent,
                audience,
                max_devices,
                subject,
                max_concurrent,
                host_name,
                advertise_local,
                endpoints,
                json,
            } => {
                validate_share_caps(&caps)?;
                let share_audience =
                    parse_cli_share_audience(audience, max_devices, subject.as_deref())?;
                let ttl_secs = if permanent {
                    None
                } else {
                    let secs = ttl.unwrap_or(86_400);
                    if secs == 0 {
                        return Err(
                            CoreError::InvalidShareUri("ttl must be at least 1".into()).into()
                        );
                    }
                    Some(secs)
                };
                let identity = store.load_identity()?;
                let host_label = host_name.unwrap_or_else(|| identity.host_id().to_owned());
                let mut uri_endpoints: Vec<String> = Vec::new();
                for ep in endpoints {
                    if let Some(relay_url) = extract_v1_relay_share_url(&ep) {
                        uri_endpoints.push(relay_url);
                    } else {
                        uri_endpoints.push(ep);
                    }
                }
                let existing_roster = store.load_roster()?;
                if let Some(local_routes) = existing_roster.local_routes() {
                    for hint in local_routes.routes() {
                        if let Some(relay_url) = extract_v1_relay_share_url(hint) {
                            uri_endpoints.push(relay_url);
                        } else if advertise_local && is_share_direct_hint_cli(hint) {
                            uri_endpoints.push(hint.clone());
                        }
                    }
                }
                let now = now_unix();
                let params = ShareCreateParams {
                    label,
                    audience: share_audience,
                    caps,
                    ttl_secs,
                    max_concurrent,
                    p2p_active: false,
                };
                let (entry, route_seq) = store.update_roster(|roster| {
                    let entry = roster.shares_mut().create_share(params, now)?.clone();
                    let seq = roster
                        .local_routes()
                        .map_or(0, |s| s.seq())
                        .saturating_add(1)
                        .clamp(1, MAX_ROUTE_SEQ);
                    Ok((entry, seq))
                })?;
                let issued = match build_signed_share_uri(
                    &identity,
                    &entry,
                    &host_label,
                    &uri_endpoints,
                    route_seq,
                ) {
                    Ok(issued) => issued,
                    Err(err) => {
                        let rollback_sid = entry.sid.clone();
                        let _ = store.update_roster(|roster| {
                            let _ = roster.shares_mut().withdraw_share(&rollback_sid);
                            Ok(())
                        });
                        return Err(err.into());
                    }
                };
                if json {
                    let out = Zeroizing::new(
                        serde_json::json!({
                            "share_id": issued.share_id,
                            "uri": issued.uri,
                            "uri_len": issued.uri_len,
                            "qr_version_m": issued.qr_version_m,
                            "route_seq": issued.route_seq,
                            "expires_at": issued.expires_at,
                            "audience": issued.audience.as_str(),
                            "caps": issued.caps,
                            "dropped": share_dropped_json(&issued.dropped),
                        })
                        .to_string(),
                    );
                    println!("{}", *out);
                } else {
                    let exp_str = issued
                        .expires_at
                        .map_or_else(|| "never".to_owned(), |ts| ts.to_string());
                    println!("share_id: {}", issued.share_id);
                    println!("audience: {}", issued.audience.as_str());
                    println!("caps: {}", issued.caps.join(", "));
                    println!("expires_at: {exp_str}");
                    println!("uri: {}", issued.uri);
                }
            }
            ShareCommand::List { .. } => unreachable!("handled before opening writable store"),
            ShareCommand::Withdraw { share_id, json } => {
                let sid = share_id.clone();
                store.update_roster(|roster| {
                    roster.shares_mut().withdraw_share(&sid)?;
                    Ok(())
                })?;
                if json {
                    print_json_line(&serde_json::json!({ "withdrawn": share_id }));
                } else {
                    println!("withdrawn {share_id}");
                }
            }
            ShareCommand::Kick {
                share_id,
                device_id,
                json,
            } => {
                let sid = share_id.clone();
                let dev = device_id.clone();
                store.update_roster(|roster| {
                    roster.shares_mut().kick_share_device(&sid, &dev)?;
                    Ok(())
                })?;
                if json {
                    print_json_line(&serde_json::json!({
                        "share_id": share_id,
                        "kicked": device_id,
                    }));
                } else {
                    println!("kicked {device_id} from {share_id}");
                }
            }
        },
        Command::Dial(args) => {
            let DialArgs {
                target,
                share_uri,
                name,
                stream,
                anchor_pub,
                anchor_grant,
                use_identity,
                endpoint,
                pairing_uri,
                replace_routes,
                route_policy,
                origins,
                relay_host,
                wire_v2,
                relay_v2,
                wake_url,
                wake_adapter,
                wake_secret_file,
                wake_auth_header_file,
                wake_pre_wake,
                wake_retry_max_delay_ms,
                wake_apns_mode,
                wake_apns_topic,
                wake_apns_loc_key,
                wake_apns_team_id,
                wake_apns_key_id,
                wake_apns_p8_file,
                p2p_args,
                relay_auth,
                power_profile,
                idle_timeout_ms,
                write_timeout_ms,
                await_confirmation_secs,
                grant,
                message,
            } = *args;
            validate_explicit_p2p_args(&p2p_args)?;
            if idle_timeout_ms == Some(0) {
                return Err("--idle-timeout-ms must be >= 1".into());
            }
            validate_relay_auth_origins(&origins.relay_auth_origins)?;
            let dial_power_profile: PowerProfile = power_profile.into();

            if let Some(uri) = share_uri {
                let parsed = ShareUri::parse(&uri).map_err(redacted_error)?;
                let use_ephemeral =
                    !use_identity && matches!(parsed.audience, ShareUriAudience::Any);
                let local_identity = if use_ephemeral {
                    EndpointIdentity::generate()?
                } else {
                    store.load_identity()?
                };
                let anchor_signing_pub = anchor_pub
                    .as_deref()
                    .map(HybridSigningPublicKey::from_b64url)
                    .transpose()?;
                let anchor_grant_obj = anchor_grant
                    .as_deref()
                    .map(load_anchor_grant_arg)
                    .transpose()?;
                let resolved_relay_auth = resolve_relay_auth(&relay_auth)?;
                let dialer_config = build_hint_dialer_config_with_profile(
                    resolved_relay_auth,
                    relay_host.as_deref(),
                    &p2p_args,
                    endpoint.as_deref(),
                    dial_power_profile,
                )?;
                let opts = ConnectShareOptions {
                    endpoint,
                    name,
                    stream,
                    anchor_signing_pub,
                    anchor_grant: anchor_grant_obj,
                    idle_timeout_ms,
                    ephemeral_identity: Some(false),
                    dialer_config,
                    relay_auth_origins: origins.relay_auth_origins,
                };
                let mut driver = connect_share(&local_identity, &uri, opts)
                    .await
                    .map_err(redacted_error)?;
                if let Some(ms) = write_timeout_ms {
                    driver.set_write_timeout(Duration::from_millis(ms));
                }
                let connected_peer = driver.peer_device_id().to_owned();
                let provider = format!("{:?}", driver.provider_id());
                let mut empty_roster = Roster::new();
                if !stream {
                    await_pong_v2(&mut driver, &mut empty_roster, 1).await?;
                    if let Some(msg) = message {
                        driver.send_data(msg.as_bytes()).await?;
                        await_pong_v2(&mut driver, &mut empty_roster, 2).await?;
                    }
                }
                driver.send_close(1000, "done").await?;
                print_json_line(&serde_json::json!({
                    "connected": connected_peer,
                    "share_id": parsed.sid,
                    "provider": provider,
                    "wire_version": 2,
                    "stream": stream,
                }));
                return Ok(());
            }

            let target = target.ok_or("--target or --share-uri is required")?;
            if await_confirmation_secs == Some(0) {
                return Err("--await-confirmation-secs must be >= 1".into());
            }
            if await_confirmation_secs.is_some() && !wire_v2 {
                return Err("--await-confirmation-secs requires --wire-v2".into());
            }
            let idle_timeout = idle_timeout_ms.map(Duration::from_millis);
            if relay_v2 && !wire_v2 {
                return Err("--relay-v2 requires --wire-v2".into());
            }
            if wake_url.is_some() && !wire_v2 {
                return Err("--wake-url requires --wire-v2".into());
            }
            if wake_url.is_none()
                && (wake_adapter.is_some()
                    || wake_secret_file.is_some()
                    || wake_auth_header_file.is_some()
                    || wake_pre_wake
                    || wake_retry_max_delay_ms.is_some()
                    || wake_apns_mode.is_some()
                    || wake_apns_topic.is_some()
                    || wake_apns_loc_key.is_some()
                    || wake_apns_team_id.is_some()
                    || wake_apns_key_id.is_some()
                    || wake_apns_p8_file.is_some())
            {
                return Err(
                    "--wake-adapter, --wake-secret-file, --wake-auth-header-file, --wake-pre-wake, --wake-retry-max-delay-ms, and --wake-apns-* require --wake-url"
                        .into(),
                );
            }

            let identity = store.load_identity()?;
            let grant_obj = grant.as_deref().map(load_grant_arg).transpose()?;
            let resolved_relay_auth = resolve_relay_auth(&relay_auth)?;

            // Wake applies to both explicit `--endpoint` dials and stored-route multi-address dials.
            let wake = match wake_url {
                Some(wurl) => {
                    let wake_secret = resolve_wake_secret(wake_secret_file.as_deref())?;
                    let mut auth_token = wake_auth_header_file
                        .as_deref()
                        .map(resolve_wake_auth_token)
                        .transpose()?;
                    let mut p8_pem = wake_apns_p8_file
                        .as_deref()
                        .map(resolve_wake_p8_pem)
                        .transpose()?;
                    let mut secret_b64 = Zeroizing::new(b64url_encode(wake_secret.as_bytes()));
                    let spec = WakeConfigSpec {
                        wake_url: Some(wurl),
                        wake_adapter: Some(wake_adapter.unwrap_or(WakeAdapterArg::Webhook).into()),
                        wake_secret_b64: Some(std::mem::take(&mut *secret_b64)),
                        wake_auth_token: auth_token.as_mut().map(|t| std::mem::take(&mut **t)),
                        wake_pre_wake: Some(wake_pre_wake),
                        wake_retry_delay_ms: None,
                        wake_retry_max_delay_ms,
                        wake_max_attempts: None,
                        wake_timeout_ms: None,
                        wake_coalesce_secs: None,
                        wake_apns_mode: wake_apns_mode.map(Into::into),
                        wake_apns_topic,
                        wake_apns_loc_key,
                        wake_apns_team_id,
                        wake_apns_key_id,
                        wake_apns_p8_pem: p8_pem.as_mut().map(|p| std::mem::take(&mut **p)),
                        wake_apns_client_cert_pem: None,
                        wake_apns_client_key_pem: None,
                    };
                    let settings = build_wake_provider(spec)
                        .map_err(redacted_error)?
                        .ok_or("wake configuration missing")?;
                    Some(settings.to_dial_options())
                }
                None => None,
            };

            if relay_v2
                && !endpoint
                    .as_deref()
                    .is_some_and(|ep| is_v2_relay_endpoint(ep.strip_prefix("relay:").unwrap_or(ep)))
            {
                return Err("--relay-v2 requires a /v2/relay --endpoint".into());
            }
            let dialers = build_hint_dialers_with_profile(
                resolved_relay_auth,
                relay_host.as_deref(),
                &p2p_args,
                endpoint.as_deref(),
                dial_power_profile,
            )?;
            let route_policy: RoutePolicy = route_policy.into();
            let make_opts = || {
                let mut opts = ConnectOpts::new(Arc::clone(&dialers))
                    .with_power_profile(dial_power_profile)
                    .with_idle_timeout(idle_timeout);
                if let Some(ms) = write_timeout_ms {
                    opts = opts.with_write_timeout(Duration::from_millis(ms));
                }
                opts.grant.clone_from(&grant_obj);
                opts.recovery_uri.clone_from(&pairing_uri);
                opts.replace_routes = replace_routes;
                opts.policy = route_policy;
                opts.operator_endpoint.clone_from(&endpoint);
                opts.relay_auth_origins
                    .clone_from(&origins.relay_auth_origins);
                opts
            };
            let access = RosterAccess::from_store(Arc::clone(&store))?.with_local_signer(
                identity.host_id(),
                identity.signing_key().public_key().clone(),
            );
            let identity = Arc::new(identity);

            let mut out = if wire_v2 {
                let connect_once = || async {
                    match &wake {
                        Some(wake) => {
                            wake_connect_v2(&identity, &target, &access, make_opts, wake).await
                        }
                        None => V2SessionDriver::connect_with_policy_and_store(
                            Arc::clone(&identity),
                            &target,
                            &access,
                            make_opts(),
                        )
                        .await
                        .map(|res| (res, None)),
                    }
                };
                let (res, wake_outcome) = match await_confirmation_secs {
                    Some(secs) => {
                        let (cancel_tx, cancel_rx) = watch::channel(false);
                        let ctrl = tokio::spawn(async move {
                            if tokio::signal::ctrl_c().await.is_ok() {
                                let _ = cancel_tx.send(true);
                            }
                        });
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
                        let awaited =
                            await_host_confirmation_until(deadline, cancel_rx, connect_once).await;
                        ctrl.abort();
                        awaited
                    }
                    None => connect_once().await,
                }
                .map_err(attempt_failed)?;
                let mut roster = store.load_roster()?;
                let mut driver = res.session;
                let provider = format!("{:?}", driver.provider_id());
                let session_res: Result<(), Box<dyn std::error::Error>> = async {
                    await_pong_v2(&mut driver, &mut roster, 1).await?;
                    if let Some(msg) = message {
                        driver.send_data(msg.as_bytes()).await?;
                        await_pong_v2(&mut driver, &mut roster, 2).await?;
                    }
                    driver.send_close(1000, "done").await?;
                    Ok(())
                }
                .await;
                let persist_res = persist_crl_for_issuer(&store, &identity, &roster, &target);
                if let Err(err) = &persist_res {
                    tracing::error!(error = %err, "failed to persist v2 dial session CRL update");
                }
                session_res?;
                let _ = persist_res?;
                serde_json::json!({
                    "connected": target,
                    "provider": provider,
                    "endpoint": res.route.addr,
                    "wire_version": 2,
                    "wake_outcome": wake_outcome.map(|o| format!("{o:?}")),
                    "skipped": skipped_json(&res.skipped),
                    "failures": candidate_failures_json(&res.failures),
                    "recovery_routes": res.recovery_routes.map(recovery_routes_str),
                })
            } else {
                let res = SessionDriver::connect_with_policy_and_store(
                    Arc::clone(&identity),
                    &target,
                    &access,
                    make_opts(),
                )
                .await
                .map_err(attempt_failed)?;
                let mut roster = store.load_roster()?;
                let mut driver = res.session;
                let provider = format!("{:?}", driver.provider_id());
                let session_res: Result<(), Box<dyn std::error::Error>> = async {
                    await_pong(&mut driver, &mut roster, 1).await?;
                    if let Some(msg) = message {
                        driver.send_data(msg.as_bytes()).await?;
                        await_pong(&mut driver, &mut roster, 2).await?;
                    }
                    driver.send_close(1000, "done").await?;
                    Ok(())
                }
                .await;
                let persist_res = persist_crl_for_issuer(&store, &identity, &roster, &target);
                if let Err(err) = &persist_res {
                    tracing::error!(error = %err, "failed to persist dial session CRL update");
                }
                session_res?;
                let _ = persist_res?;
                serde_json::json!({
                    "connected": target,
                    "provider": provider,
                    "endpoint": res.route.addr,
                    "skipped": skipped_json(&res.skipped),
                    "failures": candidate_failures_json(&res.failures),
                    "recovery_routes": res.recovery_routes.map(recovery_routes_str),
                })
            };
            let last = access.last_route_set(&target);
            if let Some(last) = last
                && let Err(err) = record_route_status(store.dir(), &target, last)
            {
                tracing::warn!(error = %err, "failed to record route set status");
            }
            if let Some(obj) = out.as_object_mut() {
                obj.insert("route_set".into(), serde_json::to_value(last)?);
            }
            print_json_line(&out);
        }
        Command::Group {
            cmd: GroupCli::Forget { group_id },
        } => {
            let local_id = store.load_identity()?.device_id();
            tendril_runtime::group_forget(&store, &local_id, &group_id)?;
            print_json_line(&serde_json::json!({ "group_id": group_id, "forgotten": true }));
        }
        Command::Group {
            cmd: GroupCli::Other(cmd),
        } => group::run(Arc::clone(&store), cmd).await?,
        Command::Pipe(args) => {
            let args = *args;
            let code = if args.share_uri.is_some() {
                run_share_pipe(Arc::clone(&store), args).await
            } else {
                match into_paired_pipe_args(args) {
                    Ok(pipe_args) => pipe::run(Arc::clone(&store), pipe_args).await,
                    Err(err) => {
                        eprintln!("tendril pipe: {err}");
                        2
                    }
                }
            };
            std::process::exit(code);
        }
        Command::Revoke { peer_id, no_notify } => {
            let now = now_unix();
            let (notice, also_revoked) = store.update_roster(|roster| {
                let also = roster.revoke_peer_listing_at(&peer_id, !no_notify, now)?;
                let notice = roster
                    .get(&peer_id)
                    .is_some_and(|e| roster.refusal_for_static(&e.static_pub, now).is_some());
                Ok((notice, also))
            })?;
            for also in &also_revoked {
                eprintln!("{}", also_revoked_line(also));
            }
            let groups = match groups_listing_revoked_peer(&store, &peer_id) {
                Ok(groups) => serde_json::Value::Array(groups),
                Err(err) => {
                    eprintln!("{peer_id} is revoked, but its groups could not be read: {err}");
                    serde_json::Value::Null
                }
            };
            print_json_line(&serde_json::json!({
                "revoked": peer_id,
                "notice": notice,
                "groups": groups,
                "also_revoked": also_revoked,
            }));
        }
        Command::RefusalPolicy {
            pending,
            revoked_ttl_secs,
        } => {
            let policy = if pending.is_none() && revoked_ttl_secs.is_none() {
                store.load_roster()?.refusal_policy()
            } else {
                store.update_roster(|roster| {
                    let mut policy = roster.refusal_policy();
                    if let Some(pending) = pending {
                        policy.pending = pending;
                    }
                    if let Some(ttl) = revoked_ttl_secs {
                        policy.revoked_notice_ttl_secs = ttl;
                    }
                    roster.set_refusal_policy(policy);
                    Ok(policy)
                })?
            };
            print_json_line(&policy);
        }
        Command::ClearRefusalNotice { peer_id } => {
            store.update_roster(|roster| {
                roster.clear_refusal_notice(&peer_id)?;
                Ok(())
            })?;
            print_json_line(&serde_json::json!({ "cleared": peer_id }));
        }
        Command::ForgetHost { host_id, force } => {
            store.update_roster(|roster| {
                roster.forget_host(&host_id, force)?;
                Ok(())
            })?;
            clear_route_status(store.dir(), &host_id)?;
            print_json_line(&serde_json::json!({ "forgotten": host_id }));
        }
        Command::Pending { cmd } => match cmd {
            PendingCommand::List => {
                let roster = store.load_roster()?;
                let claims = roster.pending_hosts_json();
                print_json_line(&serde_json::json!({ "pending_hosts": claims }));
            }
            PendingCommand::Remove { host_id } => {
                store.update_roster(|roster| {
                    roster
                        .remove_pending_host_claims(&host_id)
                        .map_err(Into::into)
                })?;
                print_json_line(&serde_json::json!({ "removed_pending": host_id }));
            }
            PendingCommand::Revoke { device_id } => {
                store.update_roster(|roster| {
                    roster.revoke_pending_host(&device_id).map_err(Into::into)
                })?;
                print_json_line(&serde_json::json!({ "revoked_pending": device_id }));
            }
        },
        Command::Peers { .. } => unreachable!("handled before opening writable store"),
        Command::Route { cmd } => {
            let access = RosterAccess::from_store(Arc::clone(&store))?;
            // A store without a readable identity has no host CRL of its own to keep.
            let access = match store.load_identity() {
                Ok(identity) => access.with_local_signer(
                    identity.host_id(),
                    identity.signing_key().public_key().clone(),
                ),
                Err(_) => access,
            };
            match cmd {
                RouteCommand::Set {
                    target,
                    endpoints,
                    clear,
                } => {
                    if endpoints.is_empty() && !clear {
                        return Err(
                            "route set needs at least one --endpoint, or --clear to remove the operator routes"
                                .into(),
                        );
                    }
                    access
                        .update(|roster| set_peer_routes(roster, &target, &endpoints))
                        .map_err(redacted_error)?;
                    let roster = access.load()?;
                    print_json_line(&peer_routes_json(&roster, store.dir(), &target)?);
                }
                RouteCommand::List { target } => {
                    let roster = access.load()?;
                    print_json_line(&peer_routes_json(&roster, store.dir(), &target)?);
                }
                RouteCommand::Clear { target, source } => {
                    access.update(|roster| clear_peer_routes(roster, &target, source.source()))?;
                    let roster = access.load()?;
                    print_json_line(&peer_routes_json(&roster, store.dir(), &target)?);
                }
                RouteCommand::Apply {
                    pairing_uri,
                    replace_routes,
                    route_policy,
                } => {
                    let uri = Zeroizing::new(pairing_uri);
                    let parsed = parse_pairing_uri(&uri)?;
                    let opts = RouteApplyOpts {
                        policy: route_policy.into(),
                        replace_routes,
                    };
                    let res = access
                        .update(|roster| apply_signed_route_uri(roster, &parsed, opts))
                        .map_err(redacted_error)?;
                    print_json_line(&serde_json::json!({
                        "target": res.peer_id,
                        "applied": res.applied,
                        "reason": res.reason,
                        "routes": res.routes,
                        "route_meta": res.route_meta,
                    }));
                }
            }
        }
        Command::RevokeToken { nonce } => {
            eprintln!(
                "tendril revoke-token is for grants between two devices and does not end group v2 \
                 grants: end those with a revocation list (`tendril group v2 sign-crl`, \
                 `assemble-crl`, `ingest-crl`)"
            );
            let identity = store.load_identity()?;
            check_group_nonce(&store, &identity.device_id(), &nonce)?;
            let now = now_unix();
            let crl = store.update_roster(|roster| {
                roster
                    .revoke_nonce(&identity, &nonce, now)
                    .map_err(Into::into)
            })?;
            print_json_line(&serde_json::json!({
                "revoked_nonce": nonce,
                "crl_seq": crl.seq,
            }));
        }
        Command::Rotate => {
            let mut identity = store.load_identity()?;
            let new_static = StaticKeypair::generate()?;
            let new_signing = SigningKeypair::generate()?;
            let now = now_unix();
            identity.rotate(new_static, new_signing, now)?;
            store.save_identity(&identity)?;
            store.update_roster(|roster| {
                roster
                    .resign_crl(&identity, now)
                    .map(|_| ())
                    .map_err(Into::into)
            })?;
            print_json_line(&serde_json::json!({
                "host_id": identity.host_id(),
                "rotation_seq": identity.rotation_seq(),
                "static_pub": b64url_encode(identity.static_key().public_bytes()),
                "signing_pub": identity.signing_key().public_key().to_b64url(),
                "signing_pub_hash": b64url_encode(&identity.signing_key().signing_pub_hash()),
                "relay_pub": b64url_encode(identity.signing_key().ed25519_public_bytes()),
            }));
        }
    }

    Ok(())
}

/// Refuses a nonce that this state directory knows as a group grant which `revoke-token` cannot
/// end. A nonce that also names a grant minted here for one device is let through with a warning,
/// because listing it ends that grant.
fn check_group_nonce(store: &StateStore, local_id: &str, nonce: &str) -> Result<(), String> {
    let book = match store.load_group_book() {
        Ok(book) => book,
        // Never stand in the way of a revocation.
        Err(err) => {
            eprintln!("warning: cannot look for a group grant with this nonce: {err}");
            return Ok(());
        }
    };
    let Some(found) = group_grant_with_nonce(&book, local_id, nonce) else {
        return Ok(());
    };
    let minted_here = store.load_roster().is_ok_and(|roster| {
        roster
            .entries()
            .any(|(_, entry)| entry.grants.iter().any(|grant| grant.nonce == nonce))
    });
    if minted_here {
        eprintln!("warning: the group grant with this nonce stays: {found}");
        Ok(())
    } else {
        Err(format!("{found}. Nothing was changed."))
    }
}

/// Says which group grant has `nonce` and what ends it, if `book` shows one.
fn group_grant_with_nonce(book: &GroupBook, local_id: &str, nonce: &str) -> Option<String> {
    for group_id in book.group_v2_ids() {
        if book
            .local_grant_v2(&group_id)
            .is_some_and(|grant| grant.nonce == nonce)
        {
            return Some(format!(
                "this is the nonce of the group v2 grant held for {group_id}; a root of the group \
                 ends it with a revocation list (`tendril group v2 sign-crl`, `assemble-crl`, \
                 `ingest-crl`)"
            ));
        }
        if book
            .active_crl_v2(&group_id)
            .is_some_and(|list| list.revoked_nonces.iter().any(|n| n == nonce))
        {
            return Some(format!(
                "this nonce is in the revocation list of {group_id}; that list ends the group \
                 grant wherever it is held"
            ));
        }
    }
    book.group_ids().into_iter().find_map(|group_id| {
        let grant = book.manifest(&group_id)?.admin_grant.as_ref()?;
        (grant.nonce == nonce && grant.issuer != local_id).then(|| {
            format!(
                "this is the nonce of an admin grant of the group v1 {group_id}; only its root \
                 ends it: run `tendril revoke-token` on device {}",
                grant.issuer
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_error_code_reports_refusals_by_their_stable_code() {
        use tendril_core::RefusalReason;
        use tendril_core::error::CoreError;
        let refused = |reason| RuntimeError::Core(CoreError::PeerRefused { reason });
        assert_eq!(
            attempt_error_code(&refused(RefusalReason::Revoked)),
            Some("refused_revoked")
        );
        assert_eq!(
            attempt_error_code(&refused(RefusalReason::Pending)),
            Some("refused_pending")
        );
        let closed = |code| RuntimeError::InitiatorClosed {
            code,
            reason: String::new(),
        };
        assert_eq!(attempt_error_code(&closed(4001)), Some("refused_revoked"));
        assert_eq!(attempt_error_code(&closed(4450)), Some("refused"));
        // A close that is not a refusal and other errors keep their bounded pairing codes.
        assert_eq!(attempt_error_code(&closed(1000)), None);
        assert_eq!(
            attempt_error_code(&RuntimeError::Core(CoreError::PairingCodeExpired)),
            Some("unauthorized")
        );
    }

    #[test]
    fn pkarr_default_enabled_only_for_default_relay_mode() {
        let default_args = P2pTransportArgs {
            p2p_local: false,
            p2p_relay: Vec::new(),
            p2p_relay_token_file: None,
            p2p_api_secret_file: None,
            p2p_pkarr: false,
            no_pkarr: false,
            p2p_no_port_mapping: false,
            p2p_port_mapping: false,
            p2p_bind: Vec::new(),
        };
        let listener_default =
            build_p2p_listener_options(&default_args, None, false).expect("default listener");
        assert!(listener_default.publish_pkarr);
        assert!(listener_default.resolve_pkarr);
        let dialer_default = build_p2p_dialer_options(&default_args, "direct://127.0.0.1:1", None)
            .expect("default dialer");
        assert!(dialer_default.resolve_pkarr);

        let no_pkarr_args = P2pTransportArgs {
            no_pkarr: true,
            ..default_args.clone()
        };
        let listener_no_pkarr =
            build_p2p_listener_options(&no_pkarr_args, None, false).expect("no-pkarr listener");
        assert!(!listener_no_pkarr.publish_pkarr);
        assert!(!listener_no_pkarr.resolve_pkarr);

        let custom_args = P2pTransportArgs {
            p2p_relay: vec!["https://relay.example".to_owned()],
            ..default_args.clone()
        };
        let listener_custom =
            build_p2p_listener_options(&custom_args, None, false).expect("custom listener");
        assert!(!listener_custom.publish_pkarr);
        assert!(!listener_custom.resolve_pkarr);
        let dialer_custom = build_p2p_dialer_options(&custom_args, "direct://127.0.0.1:1", None)
            .expect("custom dialer");
        assert!(!dialer_custom.resolve_pkarr);

        let custom_opt_in = P2pTransportArgs {
            p2p_pkarr: true,
            ..custom_args
        };
        let listener_custom_pkarr =
            build_p2p_listener_options(&custom_opt_in, None, false).expect("custom opt-in");
        assert!(listener_custom_pkarr.publish_pkarr);
        assert!(listener_custom_pkarr.resolve_pkarr);
        let dialer_custom_pkarr =
            build_p2p_dialer_options(&custom_opt_in, "direct://127.0.0.1:1", None)
                .expect("custom dialer opt-in");
        assert!(dialer_custom_pkarr.resolve_pkarr);
    }

    #[test]
    fn p2p_net_flags_parse_and_reach_every_option_set() {
        let cli = Cli::try_parse_from([
            "tendril",
            "dial",
            "--target",
            "peer",
            "--p2p-no-port-mapping",
            "--p2p-bind",
            "127.0.0.1:0",
            "--p2p-bind",
            "[::1]:0",
        ])
        .expect("flags parse");
        let Command::Dial(dial_args) = cli.cmd else {
            panic!("expected dial");
        };
        let p2p_args = dial_args.p2p_args;
        assert!(p2p_args.p2p_no_port_mapping);
        assert_eq!(p2p_args.p2p_bind, ["127.0.0.1:0", "[::1]:0"]);
        let only = tendril_runtime::P2pBindAddrs::Only {
            v4: Some("127.0.0.1:0".parse().expect("v4")),
            v6: Some("[::1]:0".parse().expect("v6")),
        };

        let listener = build_p2p_listener_options(&p2p_args, None, false).expect("listener");
        assert!(!listener.port_mapping);
        assert_eq!(listener.bind_addrs, only);
        let dialer =
            build_p2p_dialer_options(&p2p_args, "direct://127.0.0.1:1", None).expect("dialer");
        assert!(!dialer.port_mapping);
        assert_eq!(dialer.bind_addrs, only);
        let ep_id: String = SigningKeypair::generate()
            .expect("gen signing key")
            .ed25519_public_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let endpoint = format!("iroh://{ep_id}");
        let endpoint_dialer =
            build_p2p_dialer_options(&p2p_args, &endpoint, None).expect("endpoint dialer");
        assert!(!endpoint_dialer.port_mapping);
        assert_eq!(endpoint_dialer.bind_addrs, only);
        let hints = build_hint_dialers(RelayClientAuth::None, None, &p2p_args, Some(&endpoint))
            .expect("hint dialers");
        assert!(!hints.config().p2p_port_mapping);
        assert_eq!(hints.config().p2p_bind_addrs, only);
        let operator = hints.operator_p2p_options(&endpoint).expect("operator");
        assert!(!operator.port_mapping);
        assert_eq!(operator.bind_addrs, only);
    }

    #[test]
    fn p2p_net_defaults_split_between_listeners_and_dialers() {
        let args = P2pTransportArgs::default();
        let listener = build_p2p_listener_options(&args, None, false).expect("listener");
        assert_eq!(
            listener.port_mapping,
            tendril_runtime::default_p2p_listener_port_mapping()
        );
        assert_eq!(
            listener.bind_addrs,
            tendril_runtime::P2pBindAddrs::AllInterfaces
        );
        let hints = build_hint_dialers(RelayClientAuth::None, None, &args, None).expect("hints");
        assert!(!hints.config().p2p_port_mapping);
        let group = build_p2p_group_dialer_options(&args, None).expect("group");
        assert!(!group.port_mapping);

        let opt_in = P2pTransportArgs {
            p2p_port_mapping: true,
            ..P2pTransportArgs::default()
        };
        let opt_in_hints =
            build_hint_dialers(RelayClientAuth::None, None, &opt_in, None).expect("hints");
        assert!(opt_in_hints.config().p2p_port_mapping);
        assert!(
            build_p2p_group_dialer_options(&opt_in, None)
                .expect("group")
                .port_mapping
        );
    }

    #[test]
    fn invalid_p2p_bind_is_an_error_naming_the_flag() {
        let args = P2pTransportArgs {
            p2p_bind: vec!["not-an-addr".to_owned()],
            ..P2pTransportArgs::default()
        };
        for err in [
            build_p2p_listener_options(&args, None, false)
                .expect_err("listener")
                .to_string(),
            build_p2p_dialer_options(&args, "direct://127.0.0.1:1", None)
                .expect_err("dialer")
                .to_string(),
            build_hint_dialers(RelayClientAuth::None, None, &args, None)
                .map(|_| ())
                .expect_err("hints")
                .to_string(),
            validate_explicit_p2p_args(&args)
                .expect_err("validate")
                .to_string(),
        ] {
            assert!(err.contains("--p2p-bind"), "{err}");
        }
    }

    #[test]
    fn n0_alias_is_accepted_as_the_relay_mode() {
        let args = P2pTransportArgs {
            p2p_relay: vec!["n0".to_owned()],
            ..P2pTransportArgs::default()
        };
        let opts = build_p2p_listener_options(&args, None, false).expect("listener");
        assert_eq!(opts.relay_mode, P2pRelayMode::N0Public);
    }

    #[test]
    fn low_power_profile_disables_default_p2p_port_mapping_for_serve_and_groups() {
        let args = P2pTransportArgs::default();
        let listener_std =
            build_p2p_listener_options_with_profile(&args, None, false, PowerProfile::Standard)
                .expect("standard listener");
        let listener_lp =
            build_p2p_listener_options_with_profile(&args, None, false, PowerProfile::LowPower)
                .expect("low-power listener");
        assert!(listener_std.port_mapping);
        assert!(!listener_lp.port_mapping);

        let dialer_lp = build_p2p_dialer_options_with_profile(
            &args,
            "direct://127.0.0.1:1",
            None,
            PowerProfile::LowPower,
        )
        .expect("low-power dialer");
        assert!(!dialer_lp.port_mapping);
    }

    fn test_crl(
        issuer: &tendril_core::identity::EndpointIdentity,
        seq: u64,
    ) -> tendril_core::grants::RevocationList {
        tendril_core::grants::sign_crl(
            tendril_core::grants::RevocationListUnsigned {
                v: 1,
                issuer: issuer.host_id().to_owned(),
                seq,
                revoked_devices: vec!["unrelated-device".to_owned()],
                revoked_nonces: Vec::new(),
                ts: "2026-11-23T00:00:00Z".to_owned(),
            },
            issuer.signing_key(),
        )
        .expect("crl")
    }

    #[tokio::test]
    async fn session_crl_survives_a_tick_reload_before_it_is_persisted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open_or_create(dir.path()).expect("store");
        let identity = tendril_core::identity::EndpointIdentity::generate().expect("identity");
        let peer = tendril_core::identity::EndpointIdentity::generate().expect("peer");
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                peer.host_id().to_owned(),
                "peer".to_owned(),
                *peer.static_key().public_bytes(),
                Some(peer.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .expect("pin peer");
        store.save_roster(&roster).expect("save");
        let (mut memory, stamp) = store.load_roster_with_stamp().expect("load");

        // The session reader ingests a peer CRL and a host CRL into the shared roster.
        memory
            .ingest_crl(
                test_crl(&peer, 4),
                peer.host_id(),
                peer.signing_key().public_key(),
            )
            .expect("peer crl");
        memory
            .ingest_crl(
                test_crl(&identity, 2),
                identity.host_id(),
                identity.signing_key().public_key(),
            )
            .expect("host crl");
        let roster_arc = StdMutex::new(memory);
        let stamp_arc = StdMutex::new(stamp);
        let store_lock = AsyncMutex::new(());

        // An unrelated roster write lands, and the tick reloads before the reader persists.
        let other = tendril_core::identity::EndpointIdentity::generate().expect("other");
        store
            .update_roster_with_state(|disk| {
                disk.insert_pinned_host(
                    other.host_id().to_owned(),
                    "other".to_owned(),
                    *other.static_key().public_bytes(),
                    None,
                    0,
                    Vec::new(),
                )
                .map_err(RuntimeError::Core)?;
                Ok(())
            })
            .expect("unrelated write");
        refresh_roster_if_changed(&store, &store_lock, &identity, &roster_arc, &stamp_arc)
            .await
            .expect("reload");
        {
            let reloaded = roster_arc.lock().expect("roster lock");
            assert!(reloaded.get(other.host_id()).is_some(), "reload took disk");
            assert_eq!(reloaded.crl(peer.host_id()).map(|c| c.seq), Some(4));
            assert_eq!(reloaded.crl(identity.host_id()).map(|c| c.seq), Some(2));
        }

        // The reader then handles RevocationUpdated and persists both CRLs.
        for issuer in [peer.host_id(), identity.host_id()] {
            persist_shared_session_crl(
                &store,
                &store_lock,
                &identity,
                &roster_arc,
                &stamp_arc,
                issuer,
            )
            .await;
        }
        let disk = store.load_roster().expect("disk");
        assert_eq!(disk.crl(peer.host_id()).map(|c| c.seq), Some(4));
        assert_eq!(disk.crl(identity.host_id()).map(|c| c.seq), Some(2));
        assert!(disk.get(other.host_id()).is_some());
    }

    #[test]
    fn diagnostics_never_echo_credential_bearing_input() {
        let secret_origin = "wss://user:hunter2@relay.example:8443/v1/relay?token=s3cret#frag";
        let err = validate_relay_auth_origins(&[secret_origin.to_owned()])
            .expect_err("a path is not an origin")
            .to_string();
        assert!(err.contains("invalid --relay-auth-origin"), "{err}");
        for leaked in ["hunter2", "s3cret", "user", "/v1/relay", "frag"] {
            assert!(!err.contains(leaked), "{leaked} leaked: {err}");
        }

        let uri_err = parse_pairing_uri("tendril://pair?v=1&host=h&code=TND-ABCD-EFGH&s3cret=1")
            .expect_err("unknown parameter")
            .to_string();
        assert!(uri_err.contains("invalid pairing URI"), "{uri_err}");
        assert!(!uri_err.contains("s3cret"), "{uri_err}");
        assert!(!uri_err.contains("TND-ABCD-EFGH"), "{uri_err}");

        let failure = CandidateFailure {
            hint: secret_origin.to_owned(),
            provider: tendril_core::policy::ProviderId::Relay,
            error: RuntimeError::Protocol(format!("relay refused '{secret_origin}': closed")),
        };
        let skipped = tendril_runtime::providers::SkippedHint::new(
            "https://user:hunter2@broker.example/x?k=s3cret".to_owned(),
            tendril_runtime::providers::SkipReason::BlockedAddress,
        );
        let shown = serde_json::json!({
            "failures": candidate_failures_json(std::slice::from_ref(&failure)),
            "skipped": skipped_json(std::slice::from_ref(&skipped)),
        })
        .to_string();
        assert!(shown.contains("wss://relay.example:8443"), "{shown}");
        assert!(shown.contains("https://broker.example"), "{shown}");
        assert!(shown.contains("blocked_address"), "{shown}");
        for leaked in ["hunter2", "s3cret", "user", "/v1/relay", "frag"] {
            assert!(!shown.contains(leaked), "{leaked} leaked: {shown}");
        }

        let returned = attempt_failed(AttemptError::from(failure.error)).to_string();
        assert!(
            !returned.contains("hunter2") && !returned.contains("s3cret"),
            "{returned}"
        );
    }

    #[test]
    fn wake_retries_only_misses_a_wake_can_fix() {
        let attempt =
            |error: RuntimeError, committed: bool, failures: Vec<RuntimeError>| AttemptError {
                error,
                committed,
                skipped: Vec::new(),
                failures: failures
                    .into_iter()
                    .map(|error| CandidateFailure {
                        hint: "ws://127.0.0.1:1/v2/relay".to_owned(),
                        provider: tendril_core::policy::ProviderId::Relay,
                        error,
                    })
                    .collect(),
            };
        let offline = || RuntimeError::RelayOffline(tendril_runtime::RelayOffline::V2Dial);
        let pinned_offline =
            || RuntimeError::RelayOffline(tendril_runtime::RelayOffline::PinnedKey);
        let refused =
            || RuntimeError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(attempt(refused(), false, vec![refused()]).is_wakeable_miss());
        assert!(attempt(RuntimeError::Closed, false, Vec::new()).is_wakeable_miss());
        assert!(attempt(pinned_offline(), false, vec![offline()]).is_wakeable_miss());
        assert!(attempt(offline(), false, vec![refused()]).is_wakeable_miss());
        assert!(!attempt(offline(), true, vec![offline()]).is_wakeable_miss());
        assert!(!attempt(refused(), true, Vec::new()).is_wakeable_miss());
        for permanent in [
            RuntimeError::Protocol("relay_auth_unconfigured: relay requires credentials".into()),
            RuntimeError::Protocol("v2 relay dial rejected: unauthorized".into()),
            RuntimeError::Protocol("no dialable stored routes for p".into()),
            RuntimeError::Policy("all candidates exhausted"),
            RuntimeError::Core(tendril_core::error::CoreError::PeerRevoked("p".into())),
        ] {
            assert!(!attempt(permanent, false, Vec::new()).is_wakeable_miss());
        }
        let unauthorized = || RuntimeError::Protocol("v2 relay dial rejected: unauthorized".into());
        assert!(
            !attempt(offline(), false, vec![offline(), unauthorized()]).is_wakeable_miss(),
            "one permanent candidate failure"
        );
        // A look-alike untyped message is no longer an offline refusal.
        assert!(
            !attempt(
                RuntimeError::Protocol("v2 relay dial rejected: offline".into()),
                false,
                Vec::new()
            )
            .is_wakeable_miss()
        );
    }

    #[test]
    fn redacting_runtime_text_again_changes_nothing() {
        // Runtime messages already print redact_host / redact_hint output; the CLI's own
        // pass over them must not mangle it.
        for already in [
            "egress refused (blocked_address): 10.0.0.1".to_owned(),
            format!(
                "egress refused (invalid): {}",
                tendril_runtime::redact::redact_host("bad host!")
            ),
            format!(
                "no dialable route: {}",
                tendril_runtime::redact::redact_hint("wss://u:p@relay.example:8443/v2/relay?t=1")
            ),
            format!(
                "dial failed: {}",
                tendril_runtime::redact::redact_hint("direct:[::1]:4433")
            ),
        ] {
            assert_eq!(
                redact_text(&already),
                already,
                "double redaction changed {already}"
            );
            let boxed = redacted_error(std::io::Error::other(already.clone()));
            assert_eq!(boxed.to_string(), already);
        }
    }

    #[test]
    fn diagnostics_redact_pairing_codes_and_url_tails() {
        let failure = CandidateFailure {
            hint: "direct:TND-ABCD-EFGH:1".to_owned(),
            provider: tendril_core::policy::ProviderId::Direct,
            error: RuntimeError::Protocol(
                "dial https://relay.example/x y?tok=s3cret then tnd-abcd-efgh failed".to_owned(),
            ),
        };
        let dropped = [
            tendril_core::pairing::DroppedHint {
                hint: "local:tnd-wxyz-qrst".to_owned(),
                reason: tendril_core::pairing::DropReason::Invalid,
            },
            tendril_core::pairing::DroppedHint {
                hint: "ws://user:s3cret@relay.example/v1/relay?tok=s3cret".to_owned(),
                reason: tendril_core::pairing::DropReason::InsecureWs,
            },
        ];
        let shown = serde_json::json!({
            "failures": candidate_failures_json(std::slice::from_ref(&failure)),
            "dropped": dropped_json(&dropped),
        })
        .to_string();
        assert!(shown.contains("ws://relay.example"), "{shown}");
        assert!(shown.contains("insecure_ws"), "{shown}");
        let lower = shown.to_ascii_lowercase();
        for leaked in ["abcd-efgh", "wxyz-qrst", "s3cret", "tok=", "/v1/relay"] {
            assert!(!lower.contains(leaked), "{leaked} leaked: {shown}");
        }
        let returned = attempt_failed(AttemptError::from(failure.error))
            .to_string()
            .to_ascii_lowercase();
        assert!(
            !returned.contains("s3cret") && !returned.contains("abcd-efgh"),
            "{returned}"
        );
    }

    #[test]
    fn crl_persist_swap_never_rolls_back_a_newer_reload() {
        let identity = tendril_core::identity::EndpointIdentity::generate().expect("identity");
        let peer = tendril_core::identity::EndpointIdentity::generate().expect("peer");
        let mut base = Roster::new();
        base.insert_pinned_host(
            peer.host_id().to_owned(),
            "peer".to_owned(),
            *peer.static_key().public_bytes(),
            Some(peer.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .expect("pin peer");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open_or_create(dir.path()).expect("store");
        store.save_roster(&base).expect("save");
        let cloned_at = store.roster_stamp().expect("stamp");
        let ingest = |roster: &mut Roster, seq| {
            roster
                .ingest_crl(
                    test_crl(&peer, seq),
                    peer.host_id(),
                    peer.signing_key().public_key(),
                )
                .expect("crl");
        };
        // The persist wrote seq 4; the shared roster accepted seq 5 meanwhile.
        let mut written = base.clone();
        ingest(&mut written, 4);
        let mut shared = base.clone();
        ingest(&mut shared, 5);
        let roster_arc = StdMutex::new(shared);
        let stamp_arc = StdMutex::new(cloned_at.clone());
        assert!(swap_if_stamp_unchanged(
            &identity,
            &roster_arc,
            &stamp_arc,
            &cloned_at,
            written.clone(),
            None,
        ));
        assert_eq!(
            roster_arc
                .lock()
                .unwrap()
                .crl(peer.host_id())
                .map(|c| c.seq),
            Some(5),
            "the swap carries the newer in-memory CRL"
        );

        // A tick reloaded a newer roster after the clone: the written copy does not replace it.
        let reloaded_marker = tendril_core::identity::EndpointIdentity::generate().expect("id");
        let mut reloaded = base;
        reloaded
            .insert_pinned_host(
                reloaded_marker.host_id().to_owned(),
                "newer".to_owned(),
                *reloaded_marker.static_key().public_bytes(),
                None,
                0,
                Vec::new(),
            )
            .expect("pin");
        let roster_arc = StdMutex::new(reloaded);
        let stamp_arc = StdMutex::new(None);
        assert!(!swap_if_stamp_unchanged(
            &identity,
            &roster_arc,
            &stamp_arc,
            &cloned_at,
            written,
            cloned_at.clone(),
        ));
        assert!(
            roster_arc
                .lock()
                .unwrap()
                .get(reloaded_marker.host_id())
                .is_some(),
            "the newer reload stays"
        );
        assert!(stamp_arc.lock().unwrap().is_none());
    }

    #[test]
    fn trust_anchor_crls_survive_a_reload() {
        let identity = tendril_core::identity::EndpointIdentity::generate().expect("identity");
        let anchor = tendril_core::identity::EndpointIdentity::generate().expect("anchor");
        let mut disk = Roster::new();
        disk.add_trust_anchor(
            anchor.host_id().to_owned(),
            anchor.signing_key().public_key().clone(),
        )
        .expect("anchor");
        let mut memory = disk.clone();
        memory
            .ingest_crl(
                test_crl(&anchor, 3),
                anchor.host_id(),
                anchor.signing_key().public_key(),
            )
            .expect("anchor crl");
        carry_held_revocations(&memory, &mut disk, &identity);
        assert_eq!(disk.crl(anchor.host_id()).map(|c| c.seq), Some(3));
    }

    #[test]
    fn a_reload_keeps_the_hosts_own_crl_and_revoked_state() {
        let identity = tendril_core::identity::EndpointIdentity::generate().expect("identity");
        let anchor = tendril_core::identity::EndpointIdentity::generate().expect("anchor");
        let peer = tendril_core::identity::EndpointIdentity::generate().expect("peer");
        let mut disk = Roster::new();
        disk.add_trust_anchor(
            anchor.host_id().to_owned(),
            anchor.signing_key().public_key().clone(),
        )
        .expect("anchor");
        disk.insert_pinned_host(
            peer.host_id().to_owned(),
            "peer".to_owned(),
            *peer.static_key().public_bytes(),
            Some(peer.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .expect("pin peer");
        let mut memory = disk.clone();
        memory
            .ingest_crl(
                test_crl(&anchor, 2),
                anchor.host_id(),
                anchor.signing_key().public_key(),
            )
            .expect("anchor crl");
        memory
            .ingest_crl(
                test_crl(&identity, 1),
                identity.host_id(),
                identity.signing_key().public_key(),
            )
            .expect("own crl");
        // The anchor and the peer are revoked in memory and the anchor also on disk.
        memory
            .revoke_trust_anchor(anchor.host_id())
            .expect("revoke anchor");
        memory.revoke_peer(peer.host_id()).expect("revoke peer");
        disk.revoke_trust_anchor(anchor.host_id())
            .expect("revoke anchor");

        carry_held_revocations(&memory, &mut disk, &identity);
        assert_eq!(disk.crl(anchor.host_id()).map(|c| c.seq), Some(2));
        assert_eq!(disk.crl(identity.host_id()).map(|c| c.seq), Some(1));
        assert_eq!(
            disk.get(peer.host_id()).map(|e| e.state),
            Some(PeerState::Revoked)
        );
    }

    #[test]
    fn operator_iroh_hint_dialers_honour_pkarr_flags() {
        let args = P2pTransportArgs {
            p2p_local: false,
            p2p_relay: Vec::new(),
            p2p_relay_token_file: None,
            p2p_api_secret_file: None,
            p2p_pkarr: false,
            no_pkarr: false,
            p2p_no_port_mapping: false,
            p2p_port_mapping: false,
            p2p_bind: Vec::new(),
        };
        let ep_id: String = SigningKeypair::generate()
            .expect("gen signing key")
            .ed25519_public_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let endpoint = format!("iroh://{ep_id}");
        let resolves = |args: &P2pTransportArgs| {
            build_hint_dialers(RelayClientAuth::None, None, args, Some(&endpoint))
                .expect("dialers")
                .operator_p2p_options(&endpoint)
                .expect("options")
                .resolve_pkarr
        };
        assert!(resolves(&args), "default relays look up");
        assert!(
            !resolves(&P2pTransportArgs {
                no_pkarr: true,
                ..args.clone()
            }),
            "--no-pkarr turns lookup off in default relay mode"
        );
        let custom = P2pTransportArgs {
            p2p_relay: vec!["https://relay.example".to_owned()],
            ..args
        };
        assert!(!resolves(&custom), "custom relays do not look up");
        assert!(
            resolves(&P2pTransportArgs {
                p2p_pkarr: true,
                ..custom
            }),
            "--p2p-pkarr opts in on custom relays"
        );
    }

    #[test]
    fn priv01_p2p_dialer_options_derives_uri_relays_and_disables_pkarr() {
        let default_args = P2pTransportArgs {
            p2p_local: false,
            p2p_relay: Vec::new(),
            p2p_relay_token_file: None,
            p2p_api_secret_file: None,
            p2p_pkarr: false,
            no_pkarr: false,
            p2p_no_port_mapping: false,
            p2p_port_mapping: false,
            p2p_bind: Vec::new(),
        };
        // Valid 32-byte Ed25519 hex iroh endpoint ID.
        let ep_id: String = SigningKeypair::generate()
            .expect("gen signing key")
            .ed25519_public_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let uri = format!("iroh://{ep_id}?relay=https://relay.example:8443");
        let opts = build_p2p_dialer_options(&default_args, &uri, None).expect("uri relay opts");
        assert_eq!(
            opts.relay_mode,
            P2pRelayMode::Custom("https://relay.example:8443/".to_owned())
        );
        assert!(!opts.resolve_pkarr);

        let pkarr_opt_in = P2pTransportArgs {
            p2p_pkarr: true,
            ..default_args.clone()
        };
        let opts_pkarr = build_p2p_dialer_options(&pkarr_opt_in, &uri, None).expect("pkarr opt-in");
        assert!(opts_pkarr.resolve_pkarr);

        // Private/loopback URI relay fails closed when private addrs are not enabled.
        let private_uri = format!("iroh://{ep_id}?relay=https://127.0.0.1:8443");
        assert!(build_p2p_dialer_options(&default_args, &private_uri, None).is_err());
    }

    #[tokio::test]
    async fn priv06_sync_v2_relay_listeners_skips_pending_and_binds_active() {
        let relay = tendril_relay::RelayServer::bind(tendril_relay::RelayConfig::default())
            .await
            .expect("bind relay");
        let relay_handle = relay.spawn();
        let v2_relay_url = derive_v2_relay_url(&relay_handle.ws_url());

        let mut roster = Roster::new();
        let pending_id = tendril_core::identity::EndpointIdentity::generate().unwrap();
        let pending_secrets = tendril_core::roster::V2PeerSecrets::new([0x31; 32], [0x32; 32]);
        roster
            .apply_v2_pair_initiator_outcome(
                &V2PairOutcome::InitiatorPending {
                    device_id: pending_id.device_id(),
                    host_id: "pending-v2-peer".to_owned(),
                    host_static_pub: *pending_id.static_key().public_bytes(),
                    host_signing_pub: pending_id.signing_key().public_key().clone(),
                    pairing_sas: "111111".to_owned(),
                    host_rotation_seq: 0,
                    v2_secrets: pending_secrets,
                    host_pin_verified: false,
                },
                "pending".to_owned(),
                Vec::new(),
            )
            .unwrap();

        let active_id = tendril_core::identity::EndpointIdentity::generate().unwrap();
        let active_secrets = tendril_core::roster::V2PeerSecrets::new([0x41; 32], [0x42; 32]);
        roster
            .apply_v2_pair_initiator_outcome(
                &V2PairOutcome::InitiatorPending {
                    device_id: active_id.device_id(),
                    host_id: "active-v2-peer".to_owned(),
                    host_static_pub: *active_id.static_key().public_bytes(),
                    host_signing_pub: active_id.signing_key().public_key().clone(),
                    pairing_sas: "222222".to_owned(),
                    host_rotation_seq: 0,
                    v2_secrets: active_secrets,
                    host_pin_verified: false,
                },
                "active".to_owned(),
                Vec::new(),
            )
            .unwrap();
        roster
            .confirm_peer("active-v2-peer", Some("222222"))
            .unwrap();

        let router = InboundRouter::new();
        let mut active = HashMap::new();
        let bound = sync_v2_relay_listeners_with_profile(
            &router,
            &v2_relay_url,
            Some("localhost"),
            &RelayClientAuth::None,
            &roster,
            &mut active,
            PowerProfile::Standard,
            false,
        )
        .await
        .expect("sync v2 relay listeners")
        .added;

        assert_eq!(bound.len(), 1, "only Active peer must bind a v2 mailbox");
        assert!(active.contains_key("active-v2-peer"));
        assert!(!active.contains_key("pending-v2-peer"));

        for (_, (_, stop_tx)) in active.drain() {
            let _ = stop_tx.send(true);
        }
        relay_handle.stop().await.expect("stop relay");
    }

    #[test]
    fn serve_p2p_v2_and_ephemeral_listener_flags_parse_and_disable_pkarr() {
        let cli = Cli::try_parse_from([
            "tendril",
            "serve",
            "--wire-v2",
            "--p2p-v2",
            "--p2p-port-mapping",
        ])
        .expect("serve --p2p-v2");
        let Command::Serve {
            wire_v2,
            p2p_v2,
            p2p_args,
            ..
        } = cli.cmd
        else {
            panic!("expected Serve");
        };
        assert!(wire_v2);
        assert!(p2p_v2);
        assert!(p2p_args.p2p_port_mapping);
        let v2_opts = build_p2p_v2_listener_options(&p2p_args, None, PowerProfile::Standard)
            .expect("v2 opts");
        assert!(!v2_opts.publish_pkarr && !v2_opts.resolve_pkarr);

        let args = P2pTransportArgs::default();
        let eph_opts =
            build_p2p_listener_options_with(&args, None, false, true, PowerProfile::Standard)
                .expect("eph");
        assert!(!eph_opts.publish_pkarr);
        assert!(!eph_opts.resolve_pkarr);
        assert!(!eph_opts.advertise_direct_addrs);
        assert_eq!(
            eph_opts.port_mapping,
            tendril_runtime::default_p2p_listener_port_mapping()
        );

        let eph_opt_in = build_p2p_listener_options_with(
            &P2pTransportArgs {
                p2p_pkarr: true,
                ..args
            },
            None,
            false,
            true,
            PowerProfile::Standard,
        )
        .expect("eph pkarr opt-in");
        assert!(eph_opt_in.publish_pkarr && eph_opt_in.resolve_pkarr);
    }

    #[tokio::test]
    async fn sync_v2_p2p_listeners_handles_zero_peers_activation_and_revocation() {
        let args = P2pTransportArgs {
            p2p_local: true,
            p2p_no_port_mapping: true,
            p2p_bind: vec!["127.0.0.1:0".to_owned()],
            ..P2pTransportArgs::default()
        };
        let opts =
            build_p2p_v2_listener_options(&args, None, PowerProfile::Standard).expect("opts");
        let router = InboundRouter::new();
        let mut active = HashMap::new();
        let mut roster = Roster::new();

        // 0 active peers still probes and advertises iroh://v2 cleanly.
        let adv0 = sync_v2_p2p_listeners(&router, &opts, &roster, &mut active)
            .await
            .expect("zero peer sync");
        assert_eq!(adv0.as_deref(), Some("iroh://v2"));
        assert!(active.is_empty());

        let peer_id_key = tendril_core::identity::EndpointIdentity::generate().unwrap();
        roster
            .apply_v2_pair_initiator_outcome(
                &V2PairOutcome::InitiatorPending {
                    device_id: peer_id_key.device_id(),
                    host_id: "active-v2-p2p".to_owned(),
                    host_static_pub: *peer_id_key.static_key().public_bytes(),
                    host_signing_pub: peer_id_key.signing_key().public_key().clone(),
                    pairing_sas: "333333".to_owned(),
                    host_rotation_seq: 0,
                    v2_secrets: tendril_core::roster::V2PeerSecrets::new([0x51; 32], [0x52; 32]),
                    host_pin_verified: false,
                },
                "active".to_owned(),
                Vec::new(),
            )
            .unwrap();
        roster
            .confirm_peer("active-v2-p2p", Some("333333"))
            .unwrap();

        let adv1 = sync_v2_p2p_listeners(&router, &opts, &roster, &mut active)
            .await
            .expect("active sync");
        assert_eq!(adv1.as_deref(), Some("iroh://v2"));
        assert!(active.contains_key("active-v2-p2p"));

        roster.revoke_peer("active-v2-p2p").unwrap();
        sync_v2_p2p_listeners(&router, &opts, &roster, &mut active)
            .await
            .expect("revoke sync");
        assert!(active.is_empty());
    }

    #[test]
    fn reject_v2_p2p_endpoint_for_pair_command() {
        assert!(tendril_core::pairing::is_v2_p2p_hint(
            "iroh://v2?relay=https://127.0.0.1/"
        ));
        assert!(tendril_core::pairing::is_v2_p2p_hint("p2p:iroh://v2"));
    }

    #[test]
    fn serve_meeting_flags_parse_and_need_a_relay() {
        let cli = Cli::try_parse_from([
            "tendril",
            "serve",
            "--relay",
            "wss://relay.example/v1/relay",
            "--meeting",
            "--meeting-ttl",
            "300",
            "--meeting-issuer-seed-file",
            "/path/to/seed",
            "--meeting-require-admission",
        ])
        .expect("serve --meeting");
        let Command::Serve {
            meeting,
            meeting_ttl,
            meeting_issuer_seed_file,
            meeting_require_admission,
            ..
        } = cli.cmd
        else {
            panic!("expected Serve");
        };
        assert!(meeting && meeting_require_admission);
        assert_eq!(meeting_ttl, 300);
        assert_eq!(
            meeting_issuer_seed_file.as_deref(),
            Some(Path::new("/path/to/seed"))
        );

        for args in [
            vec!["tendril", "serve", "--meeting"],
            vec![
                "tendril",
                "serve",
                "--relay",
                "wss://relay.example/v1/relay",
                "--meeting-ttl",
                "300",
            ],
            vec![
                "tendril",
                "serve",
                "--relay",
                "wss://relay.example/v1/relay",
                "--meeting",
                "--meeting-ttl",
                "901",
            ],
            vec![
                "tendril",
                "serve",
                "--relay",
                "wss://relay.example/v1/relay",
                "--meeting",
                "--meeting-ttl",
                "0",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn write_timeout_flag_is_bounded_on_serve_and_dial() {
        for command in [
            ["serve", "--listen", "127.0.0.1:0"].as_slice(),
            ["dial", "--target", "host"].as_slice(),
        ] {
            for (ms, ok) in [
                ("999", false),
                ("1000", true),
                ("120000", true),
                ("120001", false),
            ] {
                let args = [&["tendril"], command, &["--write-timeout-ms", ms]].concat();
                assert_eq!(Cli::try_parse_from(&args).is_ok(), ok, "{args:?}");
            }
        }
    }

    #[test]
    fn pair_meeting_relay_replaces_the_endpoint_and_conflicts_with_uri_and_endpoint() {
        let cli = Cli::try_parse_from([
            "tendril",
            "pair",
            "--meeting-relay",
            "wss://relay.example/v1/relay",
            "--relay-host",
            "relay.example",
            "--code",
            "TND-4F9K-22XQ-8N3P",
        ])
        .expect("pair --meeting-relay");
        let Command::Pair {
            meeting_relay,
            endpoint,
            relay_host,
            ..
        } = cli.cmd
        else {
            panic!("expected Pair");
        };
        assert_eq!(
            meeting_relay.as_deref(),
            Some("wss://relay.example/v1/relay")
        );
        assert!(endpoint.is_none());
        assert_eq!(relay_host.as_deref(), Some("relay.example"));

        for extra in [
            ["--endpoint", "direct:127.0.0.1:1"],
            ["--pairing-uri", "tendril://pair?x=1"],
        ] {
            assert!(
                Cli::try_parse_from([
                    "tendril",
                    "pair",
                    "--meeting-relay",
                    "wss://relay.example/v1/relay",
                    extra[0],
                    extra[1],
                ])
                .is_err(),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn confirm_keeps_allow_no_sas_for_the_core_to_refuse() {
        let cli = Cli::try_parse_from(["tendril", "confirm", "peer", "--allow-no-sas"])
            .expect("confirm --allow-no-sas");
        let Command::Confirm { allow_no_sas, .. } = cli.cmd else {
            panic!("expected Confirm");
        };
        assert!(allow_no_sas);
    }

    #[test]
    fn confirm_refuses_a_stored_host_named_like_this_device() {
        let dir = tempfile::tempdir().expect("dir");
        let store = StateStore::open_or_create(dir.path()).expect("store");
        let own_id = store
            .load_or_generate_identity(None)
            .expect("id")
            .device_id();
        let host = tendril_core::identity::EndpointIdentity::generate().expect("host");
        for name in [own_id.as_str(), "studio"] {
            store
                .update_roster(|r| {
                    r.record_pending_host(
                        name.to_owned(),
                        "Studio".to_owned(),
                        *host.static_key().public_bytes(),
                        host.signing_key().public_key().clone(),
                        1,
                        "123456".to_owned(),
                        Vec::new(),
                    )?;
                    Ok(())
                })
                .expect("claim");
        }
        for (sas, bypass) in [(Some("123456"), false), (None, true)] {
            let err = confirm_peer_in_store(&store, &own_id, sas, bypass).expect_err("refused");
            assert!(err.to_string().contains("own device id"), "{err}");
            let roster = store.load_roster().expect("roster");
            assert_eq!(roster.entries().count(), 0, "nothing is stored");
        }
        std::fs::remove_file(store.identity_path()).expect("remove the identity");
        assert!(store.load_identity().is_err());
        confirm_peer_in_store(&store, "studio", Some("123456"), false)
            .expect("another name, and no readable identity");
    }

    #[cfg(unix)]
    #[test]
    fn meeting_issuer_seed_must_be_32_private_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("seed");
        std::fs::write(&path, [7u8; 32]).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_meeting_issuer_seed(&path).is_err(), "group-readable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(*read_meeting_issuer_seed(&path).expect("seed"), [7u8; 32]);
        std::fs::write(&path, [7u8; 31]).expect("write");
        assert!(read_meeting_issuer_seed(&path).is_err(), "short seed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn start_meeting_prints_a_meeting_open_line_a_client_can_pair_with() {
        use tendril_relay::server::MeetingTicketConfig;
        use tendril_relay::{RelayConfig, RelayServer};

        let host_dir = tempfile::tempdir().expect("host dir");
        let client_dir = tempfile::tempdir().expect("client dir");
        let host_store = Arc::new(StateStore::open_or_create(host_dir.path()).expect("store"));
        let client_store = Arc::new(StateStore::open_or_create(client_dir.path()).expect("store"));
        let host_identity = Arc::new(host_store.load_or_generate_identity(None).expect("id"));
        let client_identity = client_store.load_or_generate_identity(None).expect("id");
        let relay = RelayServer::bind(RelayConfig {
            host: "localhost".to_owned(),
            allowed_mailboxes: vec![*host_identity.signing_key().ed25519_public_bytes()],
            auth_scope: tendril_core::relay_auth::RelayAuthScope::RegisterOnly,
            meeting: Some(MeetingTicketConfig::default()),
            ..RelayConfig::default()
        })
        .await
        .expect("relay")
        .spawn();

        let access = RosterAccess::from_store(Arc::clone(&host_store)).expect("access");
        let mut options = MeetingHostOptions::new(relay.ws_url());
        options.expected_host = Some("localhost".to_owned());
        options.config.code_ttl_secs = 300;
        let (host, line) = start_meeting(Arc::clone(&host_identity), access, options, false, None)
            .await
            .expect("start meeting");
        let line: serde_json::Value = serde_json::from_str(&line).expect("one JSON line");
        assert_eq!(line["event"], "meeting_open");
        assert_eq!(line["admission"], "ticket");
        assert_eq!(line["meeting_id"].as_str().map(str::len), Some(32));
        assert!(line["expires_at"].as_u64() > line["issued_at"].as_u64());
        assert!(line["epochs"].as_array().is_some_and(|e| !e.is_empty()));
        let code = line["meeting_code"].as_str().expect("code").to_owned();

        let client_access = RosterAccess::from_store(Arc::clone(&client_store)).expect("access");
        run_meeting_pair(
            &client_identity,
            client_access,
            &code,
            MeetingPairOptions {
                expected_host: Some("localhost".to_owned()),
                ..MeetingPairOptions::new(relay.ws_url())
            },
        )
        .await
        .expect("the printed code pairs a client");
        assert!(
            host_store
                .load_roster()
                .expect("roster")
                .get(&client_identity.device_id())
                .is_some_and(|peer| peer.sas_required)
        );

        let redacted = {
            let access = RosterAccess::from_store(Arc::clone(&host_store)).expect("access");
            let mut options = MeetingHostOptions::new(relay.ws_url());
            options.expected_host = Some("localhost".to_owned());
            let (second, line) =
                start_meeting(Arc::clone(&host_identity), access, options, true, None)
                    .await
                    .expect("second meeting");
            drop(second);
            line
        };
        assert!(redacted.contains("<redacted>") && !redacted.contains("TND-"));
        drop(host);
        relay.stop().await.expect("stop relay");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn meeting_host_and_pair_helpers_run_end_to_end_and_confirm_needs_the_sas() {
        use tendril_relay::server::MeetingTicketConfig;
        use tendril_relay::{RelayConfig, RelayServer};

        let host_dir = tempfile::tempdir().expect("host dir");
        let client_dir = tempfile::tempdir().expect("client dir");
        let host_store = Arc::new(StateStore::open_or_create(host_dir.path()).expect("store"));
        let client_store = Arc::new(StateStore::open_or_create(client_dir.path()).expect("store"));
        let host_identity = Arc::new(host_store.load_or_generate_identity(None).expect("id"));
        let client_identity = client_store.load_or_generate_identity(None).expect("id");

        let relay = RelayServer::bind(RelayConfig {
            host: "localhost".to_owned(),
            allowed_mailboxes: vec![*host_identity.signing_key().ed25519_public_bytes()],
            auth_scope: tendril_core::relay_auth::RelayAuthScope::RegisterOnly,
            meeting: Some(MeetingTicketConfig::default()),
            ..RelayConfig::default()
        })
        .await
        .expect("relay")
        .spawn();

        let host_access = RosterAccess::from_store(Arc::clone(&host_store))
            .expect("access")
            .with_local_signer(
                host_identity.host_id(),
                host_identity.signing_key().public_key().clone(),
            );
        let mut options = MeetingHostOptions::new(relay.ws_url());
        options.expected_host = Some("localhost".to_owned());
        options.config.code_ttl_secs = 300;
        let meeting = MeetingHost::new(Arc::clone(&host_identity), host_access, options);
        let opened = meeting.open().await.expect("open");

        let client_access = RosterAccess::from_store(Arc::clone(&client_store))
            .expect("access")
            .with_local_signer(
                client_identity.host_id(),
                client_identity.signing_key().public_key().clone(),
            );
        run_meeting_pair(
            &client_identity,
            client_access,
            &opened.code,
            MeetingPairOptions {
                expected_host: Some("localhost".to_owned()),
                ..MeetingPairOptions::new(relay.ws_url())
            },
        )
        .await
        .expect("meeting pair");

        let host_roster = host_store.load_roster().expect("roster");
        let client_peer = host_roster
            .get(&client_identity.device_id())
            .expect("the host recorded the client");
        assert!(client_peer.sas_required);
        let client_roster = client_store.load_roster().expect("roster");
        let claims = client_roster.pending_hosts_json();
        assert_eq!(claims[0]["sas_required"], true);
        let json = serde_json::to_string(&client_roster).expect("serialize");
        assert!(!json.contains(&relay.local_addr().port().to_string()));

        let host_peer = client_identity.device_id();
        let host_sas = host_roster
            .get(&host_peer)
            .and_then(|e| e.last_pairing_sas.clone())
            .expect("the host recorded the SAS");
        let paired_host = host_identity.host_id().to_owned();
        for (what, sas, bypass) in [
            ("--allow-no-sas", None, true),
            ("no --sas", None, false),
            ("a wrong --sas", Some("000000"), false),
        ] {
            let host = confirm_peer_in_store(&host_store, &host_peer, sas, bypass);
            assert!(host.is_err(), "host confirm with {what} must fail");
            let client = confirm_peer_in_store(&client_store, &paired_host, sas, bypass);
            assert!(client.is_err(), "client confirm with {what} must fail");
        }
        confirm_peer_in_store(&host_store, &host_peer, Some(&host_sas), false)
            .expect("the host confirms with the SAS");
        confirm_peer_in_store(&client_store, &paired_host, Some(&host_sas), false)
            .expect("the client confirms with the same SAS");
        meeting.close(&opened.id).await.expect("close");
        relay.stop().await.expect("stop relay");
    }

    #[test]
    fn sanitize_peer_text_strips_c0_del_and_c1_controls() {
        assert_eq!(
            sanitize_peer_text("Tab\u{1b}[31m\u{9b}2J\x07\r\n\x7flet"),
            "Tab[31m2Jlet"
        );
        assert_eq!(sanitize_peer_text("Laptop (home)"), "Laptop (home)");
    }

    #[test]
    fn peers_cli_parses_read_only_flags() {
        let parsed = Cli::try_parse_from(["tendril", "peers"]).expect("default peers");
        assert!(matches!(
            parsed.cmd,
            Command::Peers {
                revoked: false,
                all: false,
                json: false,
            }
        ));
        let parsed =
            Cli::try_parse_from(["tendril", "peers", "--revoked", "--json"]).expect("revoked json");
        assert!(matches!(
            parsed.cmd,
            Command::Peers {
                revoked: true,
                all: false,
                json: true,
            }
        ));
        let parsed = Cli::try_parse_from(["tendril", "peers", "--all"]).expect("all peers");
        assert!(matches!(
            parsed.cmd,
            Command::Peers {
                revoked: false,
                all: true,
                json: false,
            }
        ));
    }
}
