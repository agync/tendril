//! Line-delimited JSON stdin/stdout conformance peer driving `tendril-runtime`.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tendril_core::crypto::{
    HYBRID_SIGNING_HASH_LEN, HYBRID_SIGNING_PUB_LEN, HybridSigningPublicKey, b64url_decode,
    b64url_decode_array, b64url_encode, random_bytes,
};
use tendril_core::grants::{Grant, canonical_json};
use tendril_core::group_v2::{
    EpochBatch, EpochBatchOutcome, EvictedSquatV2, GrantReplacementAction, GroupManifestV2,
    GroupManifestV2Unsigned, GroupV2IngestOutcome, GroupV2IngestStatus, QuorumGrant,
    QuorumGrantUnsigned, QuorumRevocationList, QuorumRevocationListUnsigned, QuorumSignature,
    assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest,
    group_id_from_genesis_hash, sign_quorum_crl, sign_quorum_grant,
};
use tendril_core::identity::{EndpointIdentity, SigningKeyPin};
use tendril_core::pairing::{
    EnrollmentPolicy, PairAction, PairOutcome, PairingCodeKind, PairingConfig, PairingInitiator,
    PairingManager, PinnedHost, mint_enrollment_token as core_mint_enrollment_token,
};
use tendril_core::policy::ProviderId;
use tendril_core::relay_auth::{RelayAuthRole, RelayAuthSecret, RelayTicket};
use tendril_core::roster::{AnchorState, Roster};
use tendril_core::v2::{V2PairOutcome, V2PinnedHost, canonical_relay_host};
use tendril_core::wire::{FLAG_PAKE_PAIR, Intent, Preamble, WIRE_VERSION, WIRE_VERSION_V2};
use tendril_core::{PREAMBLE_LEN, UPGRADE_CAP_WEBRTC_V1};
use tendril_runtime::{
    ApnsPushMode, BrokerDialer, BrokerListener, BrokerServerConfig, DEFAULT_PRE_AUTH_TIMEOUT,
    DEFAULT_WRITE_TIMEOUT, DirectDialer, DirectListener, GroupPoolConfig, GroupPoolV2,
    GroupV2Event, GroupV2GrantSender, InboundRouter, LocalDialer, MAX_OUTER_FRAME_LEN,
    OverlayDialer, P2pDialer, P2pOptions, P2pRelayAuth, P2pRelayMode, P2pV2Listener, PathDialer,
    PathListener, PathStream, PowerProfile, PrefixedPathStream, RelayClientAuth, RelayDialer,
    RelayListener, RelayV2Dialer, RelayV2RosterSync, RelayV2SlotOptions, SessionDriver,
    SessionEvent, StateStore, V2ResponderState, V2SessionDriver, WakeAdapterKind, WakeConfigSpec,
    WakeTransportSettings, WebRtcUpgradeEndpoint, WebRtcUpgradeHandle, WtDialer, WtListener,
    active_v2_mailbox_secrets, build_wake_provider, drive_pair_responder_with_policy,
    drive_v2_pake_pair_initiator, drive_v2_pake_pair_responder, group_v2_ingest_crl,
    group_v2_ingest_epoch_batch, group_v2_ingest_local_grant, group_v2_ingest_manifest,
    group_v2_init_single, group_v2_prepare_and_sign_manifest, group_v2_register_pinned_genesis,
    group_v2_validate_proposal, lookup_v2_mailbox_secret_for_pair,
    lookup_v2_mailbox_secret_for_target, pairing_path_kind_for_stream, parse_p2p_relay_mode,
    parse_p2p_relay_modes, peek_exact, pinned_pairing_floor, probe_p2p_v2_endpoint, recv_routed,
    wake_and_connect_v2_session,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct TransportConfigInput {
    relay_auth_secret: Option<String>,
    #[zeroize(skip)]
    relay_ticket: Option<RelayTicket>,
    #[zeroize(skip)]
    p2p_relay_mode: Option<String>,
    #[zeroize(skip)]
    p2p_relay_urls: Option<Vec<String>>,
    #[zeroize(skip)]
    p2p_pkarr: Option<bool>,
    #[zeroize(skip)]
    p2p_advertise_direct_addrs: Option<bool>,
    #[zeroize(skip)]
    p2p_allow_private_addrs: Option<bool>,
    #[zeroize(skip)]
    p2p_port_mapping: Option<bool>,
    #[zeroize(skip)]
    p2p_ephemeral: Option<bool>,
    p2p_relay_auth_token: Option<String>,
    p2p_api_secret: Option<String>,
    #[zeroize(skip)]
    wake_url: Option<String>,
    #[zeroize(skip)]
    wake_adapter: Option<WakeAdapterKind>,
    wake_secret_b64: Option<String>,
    wake_auth_token: Option<String>,
    #[zeroize(skip)]
    wake_pre_wake: Option<bool>,
    #[zeroize(skip)]
    wake_retry_delay_ms: Option<u64>,
    #[zeroize(skip)]
    wake_retry_max_delay_ms: Option<u64>,
    #[zeroize(skip)]
    wake_max_attempts: Option<usize>,
    #[zeroize(skip)]
    wake_timeout_ms: Option<u64>,
    #[zeroize(skip)]
    wake_coalesce_secs: Option<u64>,
    #[zeroize(skip)]
    wake_apns_mode: Option<ApnsPushMode>,
    #[zeroize(skip)]
    wake_apns_topic: Option<String>,
    #[zeroize(skip)]
    wake_apns_loc_key: Option<String>,
    #[zeroize(skip)]
    wake_apns_team_id: Option<String>,
    #[zeroize(skip)]
    wake_apns_key_id: Option<String>,
    wake_apns_p8_pem: Option<String>,
    #[zeroize(skip)]
    wake_apns_client_cert_pem: Option<String>,
    wake_apns_client_key_pem: Option<String>,
}

#[derive(Clone, Default)]
struct PeerTransportConfig {
    relay_auth: RelayClientAuth,
    p2p_relay_mode: Option<P2pRelayMode>,
    p2p_pkarr: Option<bool>,
    p2p_allow_private_addrs: Option<bool>,
    p2p_port_mapping: Option<bool>,
    p2p_relay_auth: Option<P2pRelayAuth>,
    wake: Option<WakeTransportSettings>,
}

impl PeerTransportConfig {
    fn from_input(mut input: TransportConfigInput) -> Result<Self, String> {
        if input.relay_auth_secret.is_some() && input.relay_ticket.is_some() {
            return Err("relay_auth_secret and relay_ticket are mutually exclusive".to_owned());
        }
        if input.p2p_relay_auth_token.is_some() && input.p2p_api_secret.is_some() {
            return Err(
                "p2p_relay_auth_token and p2p_api_secret are mutually exclusive".to_owned(),
            );
        }
        if input.p2p_relay_mode.is_some() && input.p2p_relay_urls.is_some() {
            return Err("p2p_relay_mode and p2p_relay_urls are mutually exclusive".to_owned());
        }

        let relay_auth = if let Some(sec) = input.relay_auth_secret.take().map(Zeroizing::new) {
            let trimmed = sec.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err("invalid relay_auth_secret".to_owned());
            }
            let parsed = RelayAuthSecret::from_bytes(trimmed.as_bytes())
                .map_err(|_| "invalid relay_auth_secret".to_owned())?;
            RelayClientAuth::HmacSecret(parsed)
        } else if let Some(ticket) = input.relay_ticket.take() {
            canonical_relay_host(&ticket.relay_host).map_err(|e| e.to_string())?;
            if ticket.issuer_pub.is_empty() || ticket.target_pub.is_empty() || ticket.sig.is_empty()
            {
                return Err("relay_ticket has empty required fields".to_owned());
            }
            RelayClientAuth::Ticket(ticket)
        } else {
            RelayClientAuth::None
        };

        let p2p_relay_mode = if let Some(ref mode) = input.p2p_relay_mode {
            Some(parse_p2p_relay_mode(Some(mode)).map_err(|e| e.to_string())?)
        } else if let Some(ref urls) = input.p2p_relay_urls {
            Some(parse_p2p_relay_modes(urls).map_err(|e| e.to_string())?)
        } else {
            None
        };

        let p2p_relay_auth =
            if let Some(tok) = input.p2p_relay_auth_token.take().map(Zeroizing::new) {
                if tok.is_empty() || tok.chars().any(char::is_control) {
                    return Err("invalid p2p_relay_auth_token".to_owned());
                }
                Some(P2pRelayAuth::BearerToken(tok))
            } else if let Some(sec) = input.p2p_api_secret.take().map(Zeroizing::new) {
                #[cfg(feature = "p2p-iroh-services")]
                {
                    if sec.is_empty() || sec.chars().any(char::is_control) {
                        return Err("invalid p2p_api_secret".to_owned());
                    }
                    Some(P2pRelayAuth::IrohServicesSecret(sec))
                }
                #[cfg(not(feature = "p2p-iroh-services"))]
                {
                    let _ = sec;
                    return Err(
                        "p2p_api_secret requires tendril-cli built with p2p-iroh-services feature"
                            .to_owned(),
                    );
                }
            } else {
                None
            };

        if p2p_relay_auth.is_some() && matches!(p2p_relay_mode, Some(P2pRelayMode::Disabled)) {
            return Err("p2p relay auth is invalid when p2p_relay_mode is disabled".to_owned());
        }

        let has_wake_url = input.wake_url.is_some();
        let wake = build_wake_provider(WakeConfigSpec {
            wake_url: input.wake_url.take(),
            wake_adapter: input.wake_adapter.take(),
            wake_secret_b64: input.wake_secret_b64.take(),
            wake_auth_token: input.wake_auth_token.take(),
            wake_pre_wake: input.wake_pre_wake.take(),
            wake_retry_delay_ms: input.wake_retry_delay_ms.take(),
            wake_retry_max_delay_ms: input.wake_retry_max_delay_ms.take(),
            wake_max_attempts: input.wake_max_attempts.take(),
            wake_timeout_ms: input.wake_timeout_ms.take(),
            wake_coalesce_secs: input
                .wake_coalesce_secs
                .take()
                .or_else(|| has_wake_url.then_some(0)),
            wake_apns_mode: input.wake_apns_mode.take(),
            wake_apns_topic: input.wake_apns_topic.take(),
            wake_apns_loc_key: input.wake_apns_loc_key.take(),
            wake_apns_team_id: input.wake_apns_team_id.take(),
            wake_apns_key_id: input.wake_apns_key_id.take(),
            wake_apns_p8_pem: input.wake_apns_p8_pem.take(),
            wake_apns_client_cert_pem: input.wake_apns_client_cert_pem.take(),
            wake_apns_client_key_pem: input.wake_apns_client_key_pem.take(),
        })
        .map_err(|e| e.to_string())?;

        // conformance_peer implements serve_p2p_v2 rather than Day-1 serve_p2p.
        let _ = (input.p2p_advertise_direct_addrs, input.p2p_ephemeral);
        Ok(Self {
            relay_auth,
            p2p_relay_mode,
            p2p_pkarr: input.p2p_pkarr,
            p2p_allow_private_addrs: input.p2p_allow_private_addrs,
            p2p_port_mapping: input.p2p_port_mapping,
            p2p_relay_auth,
            wake,
        })
    }

    fn build_p2p_v2_listener_options(
        &self,
        relay_mode_override: Option<&str>,
    ) -> Result<P2pOptions, String> {
        let mode = match relay_mode_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_p2p_relay_mode(Some(raw)).map_err(|e| e.to_string())?,
            None => self
                .p2p_relay_mode
                .clone()
                .unwrap_or(P2pRelayMode::N0Public),
        };
        let mut opts =
            P2pOptions::for_v2_listener(mode).with_relay_auth(self.p2p_relay_auth.clone());
        if let Some(allow_priv) = self.p2p_allow_private_addrs {
            opts = opts.with_allow_private_addrs(allow_priv);
        }
        if let Some(pm) = self.p2p_port_mapping {
            opts = opts.with_port_mapping(pm);
        }
        Ok(opts)
    }

    fn build_p2p_dialer_options(
        &self,
        endpoint: &str,
        relay_host: Option<&str>,
    ) -> Result<P2pOptions, String> {
        let explicit_mode = if let Some(ref m) = self.p2p_relay_mode {
            Some(m.clone())
        } else if let Some(spec) = relay_host.map(str::trim).filter(|s| !s.is_empty()) {
            Some(parse_p2p_relay_mode(Some(spec)).map_err(|e| e.to_string())?)
        } else if std::env::var("TENDRIL_P2P_LOCAL").as_deref() == Ok("1") {
            Some(P2pRelayMode::Disabled)
        } else {
            None
        };
        let allow_private = self
            .p2p_allow_private_addrs
            .unwrap_or(matches!(explicit_mode, Some(P2pRelayMode::Disabled)));
        let mut opts = if endpoint.starts_with("iroh://") || endpoint.starts_with("p2p:iroh://") {
            P2pOptions::for_endpoint(endpoint, explicit_mode, allow_private)
                .map_err(|e| e.to_string())?
        } else {
            let mode = explicit_mode.unwrap_or(P2pRelayMode::N0Public);
            P2pOptions::for_dialer(mode).with_allow_private_addrs(allow_private)
        };
        opts = opts
            .with_resolve_pkarr(self.p2p_pkarr.unwrap_or(false))
            .with_relay_auth(self.p2p_relay_auth.clone());
        if let Some(pm) = self.p2p_port_mapping {
            opts = opts.with_port_mapping(pm);
        }
        Ok(opts)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedHostInput {
    host_id: Option<String>,
    #[serde(alias = "static_pub")]
    static_pub_b64: String,
    #[serde(alias = "signing_pub", alias = "signing_pin")]
    signing_pin_b64: String,
    #[serde(default)]
    rotation_seq: u64,
    #[serde(default)]
    min_wire_version: Option<u8>,
}

fn parse_signing_pin(encoded: &str) -> Result<SigningKeyPin, String> {
    let bytes = b64url_decode(encoded).map_err(|e| e.to_string())?;
    if bytes.len() == HYBRID_SIGNING_PUB_LEN {
        HybridSigningPublicKey::from_bytes(&bytes)
            .map(SigningKeyPin::Full)
            .map_err(|e| e.to_string())
    } else if bytes.len() == HYBRID_SIGNING_HASH_LEN {
        let hash: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "invalid signing key hash length".to_owned())?;
        Ok(SigningKeyPin::Hash(hash))
    } else {
        Err(format!("invalid signing pin length {}", bytes.len()))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ListenDirectArg {
    Bool(bool),
    Addr(SocketAddr),
}

impl ListenDirectArg {
    fn resolve(self) -> Option<SocketAddr> {
        match self {
            Self::Bool(true) => Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            Self::Bool(false) => None,
            Self::Addr(addr) => Some(addr),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum PeerCmd {
    Init {
        state_dir: Option<PathBuf>,
        host_id: Option<String>,
    },
    ConfigureTransports {
        config: Option<serde_json::Value>,
        #[serde(flatten)]
        flat: serde_json::Map<String, serde_json::Value>,
    },
    MintRelayTicket {
        relay_host: String,
        role: Option<String>,
        target_pub: Option<String>,
        ttl_secs: Option<u64>,
    },
    ServeDirect {
        listen: Option<SocketAddr>,
    },
    ServeRelay {
        relay_url: String,
        expected_host: Option<String>,
        #[serde(default)]
        webrtc_upgrade_bind: Option<String>,
    },
    ServeRelayV2 {
        relay_url: String,
        expected_host: Option<String>,
        peer_id: Option<String>,
        #[serde(default)]
        webrtc_upgrade_bind: Option<String>,
    },
    #[serde(rename = "serve_p2p_v2")]
    ServeP2pV2 {
        relay_mode: Option<String>,
        peer_id: Option<String>,
    },
    #[serde(rename = "serve_webrtc")]
    ServeWebRtc {
        #[serde(alias = "bind_addr")]
        bind: Option<String>,
    },
    #[serde(rename = "serve_broker")]
    ServeBroker {
        bind: Option<String>,
        path: Option<String>,
    },
    #[serde(rename = "serve_wt")]
    ServeWt {
        bind: Option<String>,
    },
    IssueCode {
        kind: Option<String>,
    },
    AddTrustAnchor {
        anchor_id: String,
        signing_pub: String,
    },
    RevokeTrustAnchor {
        anchor_id: String,
    },
    MintEnrollmentToken {
        target_host_id: String,
        subject: Option<String>,
        ttl_secs: Option<u64>,
    },
    Pair {
        endpoint: Option<String>,
        relay_host: Option<String>,
        code: Option<String>,
        name: Option<String>,
        kind: Option<String>,
    },
    PairV2Initiate {
        endpoint: String,
        relay_host: Option<String>,
        code: String,
        name: Option<String>,
        kind: Option<String>,
        pinned_host: Option<PinnedHostInput>,
    },
    PairV2Accept {
        timeout_ms: Option<u64>,
    },
    Confirm {
        peer_id: String,
        sas: Option<String>,
    },
    Mint {
        peer_id: String,
        caps: Vec<String>,
        ttl_secs: Option<u64>,
    },
    Connect {
        endpoint: Option<String>,
        relay_host: Option<String>,
        target_host_id: Option<String>,
        grant: Option<Grant>,
    },
    ConnectV2 {
        endpoint: String,
        relay_host: Option<String>,
        target_host_id: String,
        grant: Option<Grant>,
    },
    AcceptV2 {
        timeout_ms: Option<u64>,
    },
    #[serde(rename = "accept_upgraded_session")]
    AcceptUpgradedSession {
        timeout_ms: Option<u64>,
        v2: Option<bool>,
    },
    Send {
        data_b64: Option<String>,
        data_utf8: Option<String>,
    },
    Recv {
        timeout_ms: Option<u64>,
    },
    Authorize {
        cap: String,
    },
    Rekey,
    Revoke {
        peer_id: String,
    },
    Close {
        code: Option<u16>,
        reason: Option<String>,
    },
    GroupV2InitSingle {
        name: String,
        min_wire_version: Option<u8>,
        #[serde(default)]
        endpoints: Vec<String>,
        ttl_secs: Option<u64>,
    },
    GroupV2PinGenesis {
        genesis_hash_b64: String,
        checkpoint_epoch: Option<u64>,
        checkpoint_hash_b64: Option<String>,
    },
    GroupV2ValidateProposal {
        proposal: Box<GroupManifestV2Unsigned>,
        #[serde(default)]
        pre_signed_shares: Vec<QuorumSignature>,
    },
    GroupV2PrepareSignManifest {
        proposal: Box<GroupManifestV2Unsigned>,
        #[serde(default)]
        pre_signed_shares: Vec<QuorumSignature>,
    },
    GroupV2AssembleManifest {
        proposal: Box<GroupManifestV2Unsigned>,
        shares: Vec<QuorumSignature>,
    },
    GroupV2IngestManifest {
        manifest: Box<GroupManifestV2>,
        bound_group_id: Option<String>,
        paired_sender_device_id: Option<String>,
    },
    GroupV2IngestEpochBatch {
        batch: Box<EpochBatch>,
        bound_group_id: Option<String>,
        paired_sender_device_id: Option<String>,
    },
    GroupV2SignGrant {
        proposal: QuorumGrantUnsigned,
    },
    GroupV2AssembleGrant {
        proposal: QuorumGrantUnsigned,
        shares: Vec<QuorumSignature>,
    },
    GroupV2IngestLocalGrant {
        grant: QuorumGrant,
        sender_device_id: String,
        #[serde(default)]
        bound_mesh: bool,
        #[serde(default)]
        unbound_paired: bool,
    },
    GroupV2SignCrl {
        proposal: QuorumRevocationListUnsigned,
    },
    GroupV2AssembleCrl {
        proposal: QuorumRevocationListUnsigned,
        shares: Vec<QuorumSignature>,
    },
    GroupV2IngestCrl {
        crl: QuorumRevocationList,
    },
    GroupV2OpenPool {
        group_id: String,
        #[serde(default)]
        mesh_routes_edges: bool,
        #[serde(default)]
        relay_listen: bool,
        listen_direct: Option<ListenDirectArg>,
    },
    GroupV2Send {
        group_id: String,
        peer_device_id: String,
        cap: Option<String>,
        data_utf8: Option<String>,
        data_b64: Option<String>,
    },
    GroupV2Broadcast {
        group_id: String,
        cap: Option<String>,
        data_utf8: Option<String>,
        data_b64: Option<String>,
    },
    GroupV2Sync {
        group_id: String,
    },
    GroupV2PushGrant {
        group_id: String,
        peer_device_id: String,
        grant: QuorumGrant,
    },
    GroupV2PollEvent {
        group_id: String,
        timeout_ms: Option<u64>,
    },
    GroupV2Pins {
        group_id: String,
    },
    GroupV2ClosePool {
        group_id: String,
    },
    Shutdown,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

enum SessionBackend {
    V1(SessionDriver),
    V2(V2SessionDriver),
}

impl SessionBackend {
    async fn send_data(&mut self, payload: &[u8]) -> Result<(), String> {
        match self {
            Self::V1(s) => s.send_data(payload).await.map_err(|e| e.to_string()),
            Self::V2(s) => s.send_data(payload).await.map_err(|e| e.to_string()),
        }
    }

    async fn next_event_now(
        &mut self,
        roster: &mut Roster,
    ) -> Result<Option<SessionEvent>, String> {
        match self {
            Self::V1(s) => s.next_event_now(roster).await.map_err(|e| e.to_string()),
            Self::V2(s) => s.next_event_now(roster).await.map_err(|e| e.to_string()),
        }
    }

    fn authorize(
        &self,
        cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (
        Result<(), tendril_core::error::CoreError>,
        tendril_core::grants::AuditEvent,
    ) {
        match self {
            Self::V1(s) => s.authorize(cap, now_unix, roster),
            Self::V2(s) => s.authorize(cap, now_unix, roster),
        }
    }

    async fn send_rekey(&mut self) -> Result<(), String> {
        match self {
            Self::V1(s) => s.send_rekey().await.map_err(|e| e.to_string()),
            Self::V2(s) => s.send_rekey().await.map_err(|e| e.to_string()),
        }
    }

    async fn send_close(&mut self, code: u16, reason: &str) -> Result<(), String> {
        match self {
            Self::V1(s) => s.send_close(code, reason).await.map_err(|e| e.to_string()),
            Self::V2(s) => s.send_close(code, reason).await.map_err(|e| e.to_string()),
        }
    }
}

struct PeerState {
    store: Option<StateStore>,
    identity: Option<EndpointIdentity>,
    roster: Roster,
    pair_mgr: PairingManager,
    v2_state: Arc<V2ResponderState>,
    transport_cfg: PeerTransportConfig,
    self_m2m_enabled: bool,
    accepted_tx: mpsc::Sender<Box<dyn PathStream>>,
    accepted_rx: mpsc::Receiver<Box<dyn PathStream>>,
    webrtc_handle: Option<WebRtcUpgradeHandle>,
    webrtc_tx: mpsc::Sender<Box<dyn PathStream>>,
    webrtc_rx: mpsc::Receiver<Box<dyn PathStream>>,
    listener_tasks: Vec<JoinHandle<()>>,
    relay_v2_router: Arc<InboundRouter>,
    relay_v2_roster_mirror: Arc<StdMutex<Roster>>,
    relay_v2_sync: Arc<RelayV2RosterSync>,
    session: Option<SessionBackend>,
    v2_pools: HashMap<String, GroupPoolV2>,
}

impl PeerState {
    fn new() -> Self {
        let (accepted_tx, accepted_rx) = mpsc::channel(32);
        let (webrtc_tx, webrtc_rx) = mpsc::channel(8);
        let relay_v2_router = Arc::new(InboundRouter::new());
        let (v2_pair_q, v2_sess_q) = relay_v2_router.split_v2_queues();
        let mut listener_tasks = Vec::new();
        for q in [v2_pair_q, v2_sess_q] {
            let tx = accepted_tx.clone();
            listener_tasks.push(tokio::spawn(async move {
                while let Ok(Some((stream, _guard))) =
                    recv_routed(&q, Duration::from_secs(3600)).await
                {
                    if tx.send(stream).await.is_err() {
                        break;
                    }
                }
            }));
        }
        Self {
            store: None,
            identity: None,
            roster: Roster::new(),
            pair_mgr: PairingManager::new(PairingConfig::default()),
            v2_state: Arc::new(V2ResponderState::new()),
            transport_cfg: PeerTransportConfig::default(),
            self_m2m_enabled: false,
            accepted_tx,
            accepted_rx,
            webrtc_handle: None,
            webrtc_tx,
            webrtc_rx,
            listener_tasks,
            relay_v2_router,
            relay_v2_roster_mirror: Arc::new(StdMutex::new(Roster::new())),
            relay_v2_sync: Arc::new(RelayV2RosterSync::new()),
            session: None,
            v2_pools: HashMap::new(),
        }
    }

    async fn bind_webrtc(&mut self, addr: SocketAddr) -> Result<SocketAddr, String> {
        let (handle, mut listener) = WebRtcUpgradeEndpoint::bind(addr)
            .await
            .map_err(|e| e.to_string())?;
        let bound = listener.local_addr();
        self.webrtc_handle = Some(handle.clone());
        self.v2_state = Arc::new(self.v2_state.with_webrtc_upgrade_handle(handle));
        let tx = self.webrtc_tx.clone();
        let task = tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                if tx.send(stream).await.is_err() {
                    break;
                }
            }
        });
        self.listener_tasks.push(task);
        Ok(bound)
    }

    fn sync_relay_v2_mirror(&self) {
        *self
            .relay_v2_roster_mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.roster.clone();
        let mirror = Arc::clone(&self.relay_v2_roster_mirror);
        self.relay_v2_sync.stop_unusable_with(move || {
            mirror
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        });
        self.relay_v2_sync.notify();
    }

    fn persist_roster(&self) -> Result<(), String> {
        self.sync_relay_v2_mirror();
        if let Some(store) = &self.store {
            store.save_roster(&self.roster).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn spawn_listener(&self, mut listener: Box<dyn PathListener>) -> JoinHandle<()> {
        let tx = self.accepted_tx.clone();
        tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                if tx.send(stream).await.is_err() {
                    break;
                }
            }
        })
    }

    fn shutdown_listeners(&mut self) {
        for handle in self.listener_tasks.drain(..) {
            handle.abort();
        }
    }

    fn close_v2_pools(&mut self) {
        for (_, pool) in self.v2_pools.drain() {
            pool.close();
        }
    }
}

impl Drop for PeerState {
    fn drop(&mut self) {
        self.relay_v2_sync.stop_all();
        self.relay_v2_router.close();
        self.close_v2_pools();
        self.shutdown_listeners();
    }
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

async fn dial_endpoint_with_cfg(
    endpoint: &str,
    relay_host: Option<&str>,
    cfg: &PeerTransportConfig,
    v2_mailbox_secret: Option<[u8; 32]>,
) -> Result<Box<dyn PathStream>, String> {
    let normalized_host = relay_host.map(str::trim).filter(|s| !s.is_empty());
    if endpoint.starts_with("iroh://") {
        let opts = cfg.build_p2p_dialer_options(endpoint, normalized_host)?;
        let dialer = P2pDialer::bind_with_options(opts)
            .await
            .map_err(|e| e.to_string())?;
        return match dialer.dial(endpoint).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                dialer.close().await;
                Err(err.to_string())
            }
        };
    }
    if endpoint.starts_with("overlay://") {
        return OverlayDialer::new()
            .dial(endpoint)
            .await
            .map_err(|e| e.to_string());
    }
    if endpoint.starts_with("broker+ws://") || endpoint.starts_with("broker+wss://") {
        return BrokerDialer::new()
            .dial(endpoint)
            .await
            .map_err(|e| e.to_string());
    }
    if endpoint.starts_with("ws://") || endpoint.starts_with("wss://") {
        if let Some(secret) = v2_mailbox_secret {
            let mut dialer = RelayV2Dialer::new(secret).with_auth(cfg.relay_auth.clone());
            if let Some(host) = normalized_host {
                dialer = dialer.with_expected_host(host);
            }
            return dialer.dial(endpoint).await.map_err(|e| e.to_string());
        }
        let mut dialer = RelayDialer::new().with_auth(cfg.relay_auth.clone());
        if let Some(host) = normalized_host {
            dialer = dialer.with_expected_host(host);
        }
        return dialer.dial(endpoint).await.map_err(|e| e.to_string());
    }
    if endpoint.starts_with("wt://") {
        return WtDialer::new()
            .dial(endpoint)
            .await
            .map_err(|e| e.to_string());
    }
    if endpoint.starts_with("unix://") || endpoint.starts_with('/') {
        return LocalDialer::new()
            .dial(endpoint)
            .await
            .map_err(|e| e.to_string());
    }
    DirectDialer::new()
        .dial(endpoint)
        .await
        .map_err(|e| e.to_string())
}

async fn build_dialer_with_cfg(
    endpoint: &str,
    relay_host: Option<&str>,
    cfg: &PeerTransportConfig,
    v2_mailbox_secret: Option<[u8; 32]>,
) -> Result<Box<dyn PathDialer>, String> {
    let normalized_host = relay_host.map(str::trim).filter(|s| !s.is_empty());
    if endpoint.starts_with("iroh://") {
        let opts = cfg.build_p2p_dialer_options(endpoint, normalized_host)?;
        return Ok(Box::new(
            P2pDialer::bind_with_options(opts)
                .await
                .map_err(|e| e.to_string())?,
        ));
    }
    if endpoint.starts_with("overlay://") {
        return Ok(Box::new(OverlayDialer::new()));
    }
    if endpoint.starts_with("broker+ws://") || endpoint.starts_with("broker+wss://") {
        return Ok(Box::new(BrokerDialer::new()));
    }
    if endpoint.starts_with("ws://") || endpoint.starts_with("wss://") {
        if let Some(secret) = v2_mailbox_secret {
            let mut dialer = RelayV2Dialer::new(secret).with_auth(cfg.relay_auth.clone());
            if let Some(host) = normalized_host {
                dialer = dialer.with_expected_host(host);
            }
            return Ok(Box::new(dialer));
        }
        let mut dialer = RelayDialer::new().with_auth(cfg.relay_auth.clone());
        if let Some(host) = normalized_host {
            dialer = dialer.with_expected_host(host);
        }
        return Ok(Box::new(dialer));
    }
    if endpoint.starts_with("wt://") {
        return Ok(Box::new(WtDialer::new()));
    }
    if endpoint.starts_with("unix://") || endpoint.starts_with('/') {
        return Ok(Box::new(LocalDialer::new()));
    }
    Ok(Box::new(DirectDialer::new()))
}

async fn drive_v1_pair_initiator_with_roster(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: String,
    roster: &Roster,
) -> Result<(PairOutcome, Option<String>), String> {
    let mut machine = PairingInitiator::new_with_min_wire_version(
        identity,
        device_name,
        device_kind,
        code,
        None,
        WIRE_VERSION,
        None,
    )
    .map_err(|e| e.to_string())?
    .with_roster_floors(roster);
    let mut observed_sas = None;
    let init_actions = machine.start().map_err(|e| e.to_string())?;
    let mut should_close = false;
    for action in init_actions {
        match action {
            PairAction::WriteBytes(bytes) => {
                for chunk in bytes.chunks(MAX_OUTER_FRAME_LEN) {
                    stream.send_chunk(chunk).await.map_err(|e| e.to_string())?;
                }
            }
            PairAction::SasReady { pairing_sas, .. } => {
                observed_sas = Some(pairing_sas);
            }
            PairAction::Completed(outcome) => return Ok((outcome, observed_sas)),
            PairAction::CloseTransport(_) => {
                should_close = true;
            }
        }
    }
    if should_close {
        let _ = stream.close().await;
    }
    let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
    loop {
        let n = timeout(DEFAULT_PRE_AUTH_TIMEOUT, stream.recv_chunk(&mut buf))
            .await
            .map_err(|_| "pairing handshake timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("pairing transport closed".to_owned());
        }
        let actions = machine.feed_bytes(&buf[..n]).map_err(|e| e.to_string())?;
        let mut completed = None;
        let mut close_now = false;
        for action in actions {
            match action {
                PairAction::WriteBytes(bytes) => {
                    for chunk in bytes.chunks(MAX_OUTER_FRAME_LEN) {
                        stream.send_chunk(chunk).await.map_err(|e| e.to_string())?;
                    }
                }
                PairAction::SasReady { pairing_sas, .. } => {
                    observed_sas = Some(pairing_sas);
                }
                PairAction::Completed(outcome) => completed = Some(outcome),
                PairAction::CloseTransport(_) => close_now = true,
            }
        }
        if close_now {
            let _ = stream.close().await;
        }
        if let Some(outcome) = completed {
            return Ok((outcome, observed_sas));
        }
    }
}

fn ok_json<T: Serialize>(v: T) -> serde_json::Value {
    serde_json::to_value(v)
        .unwrap_or_else(|e| serde_json::json!({ "ok": false, "error": e.to_string() }))
}

fn err_json(msg: impl Into<String>) -> serde_json::Value {
    serde_json::json!({ "ok": false, "error": msg.into() })
}

fn require_store_and_identity(
    state: &PeerState,
) -> Result<(&StateStore, &EndpointIdentity), String> {
    let id = state
        .identity
        .as_ref()
        .ok_or_else(|| "init required before group_v2 command".to_owned())?;
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| "state_dir required in init for group_v2 commands".to_owned())?;
    Ok((store, id))
}

fn decode_data_payload(
    data_utf8: Option<String>,
    data_b64: Option<String>,
) -> Result<Vec<u8>, String> {
    match (data_utf8, data_b64) {
        (Some(s), None) => Ok(s.into_bytes()),
        (None, Some(b)) => b64url_decode(&b).map_err(|e| e.to_string()),
        (Some(_), Some(_)) => Err("data_utf8 and data_b64 are mutually exclusive".to_owned()),
        (None, None) => Err("either data_utf8 or data_b64 is required".to_owned()),
    }
}

fn v2_status_str(status: GroupV2IngestStatus) -> &'static str {
    match status {
        GroupV2IngestStatus::Created => "created",
        GroupV2IngestStatus::Updated => "updated",
        GroupV2IngestStatus::Unchanged => "unchanged",
    }
}

fn v2_action_str(action: GrantReplacementAction) -> &'static str {
    match action {
        GrantReplacementAction::Replace => "replace",
        GrantReplacementAction::IdempotentSync => "idempotent_sync",
    }
}

fn v2_evicted_squat_json(evicted: Option<&EvictedSquatV2>) -> serde_json::Value {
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

fn v2_manifest_outcome_json(outcome: &GroupV2IngestOutcome) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "group_id": outcome.group_id,
        "root_epoch": outcome.root_epoch,
        "seq": outcome.seq,
        "rv_seq": outcome.rv_seq,
        "status": v2_status_str(outcome.status),
        "promoted_to_hub": outcome.promoted_to_hub,
        "newly_joined": outcome.newly_joined,
        "newly_revoked": outcome.newly_revoked,
        "removed": outcome.removed,
    })
}

fn handle_group_v2_init_single(
    state: &PeerState,
    name: String,
    min_wire_version: Option<u8>,
    endpoints: Vec<String>,
    ttl_secs: Option<u64>,
) -> serde_json::Value {
    let (store, identity) = match require_store_and_identity(state) {
        Ok(pair) => pair,
        Err(e) => return err_json(e),
    };
    let wire_ver = min_wire_version.unwrap_or(2);
    let ttl = ttl_secs.unwrap_or(86_400 * 30);
    match group_v2_init_single(store, identity, &name, wire_ver, endpoints, ttl, now_unix()) {
        Ok(result) => serde_json::json!({
            "ok": true,
            "group_id": result.group_id,
            "genesis_hash": result.manifest.genesis_hash,
            "root_epoch": result.manifest.root_epoch,
            "seq": result.manifest.seq,
            "rv_seq": result.manifest.rv_seq,
            "manifest": ok_json(result.manifest),
        }),
        Err(e) => err_json(e.to_string()),
    }
}

async fn dispatch_cmd(state: &mut PeerState, cmd: PeerCmd) -> (serde_json::Value, bool) {
    match cmd {
        PeerCmd::Init { state_dir, host_id } => {
            if host_id.as_deref() == Some("") {
                return (err_json("host_id must not be empty"), false);
            }
            let identity_res = if let Some(dir) = state_dir {
                match StateStore::open_or_create(&dir) {
                    Ok(store) => {
                        let id = store.load_or_generate_identity(host_id.as_deref());
                        match id {
                            Ok(id) => {
                                state.roster = store.load_roster().unwrap_or_default();
                                state.store = Some(store);
                                Ok(id)
                            }
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            } else {
                EndpointIdentity::generate()
                    .and_then(|id| match host_id {
                        Some(h) => id.try_with_host_id(h),
                        None => Ok(id),
                    })
                    .map_err(|e| e.to_string())
            };
            match identity_res {
                Ok(id) => {
                    let resp = serde_json::json!({
                        "ok": true,
                        "host_id": id.host_id(),
                        "device_id": id.device_id(),
                        "static_pub": b64url_encode(id.static_key().public_bytes()),
                        "signing_pub": id.signing_key().public_key().to_b64url(),
                        "signing_pub_hash": b64url_encode(&id.signing_key().signing_pub_hash()),
                        "relay_pub": b64url_encode(id.signing_key().ed25519_public_bytes()),
                    });
                    state.identity = Some(id);
                    (resp, false)
                }
                Err(e) => (err_json(e), false),
            }
        }
        PeerCmd::ConfigureTransports { config, flat } => {
            let input_res: Result<TransportConfigInput, serde_json::Error> =
                if let Some(cfg_val) = config {
                    if !flat.is_empty() {
                        return (
                            err_json("configure_transports cannot mix 'config' with flat fields"),
                            false,
                        );
                    }
                    serde_json::from_value(cfg_val)
                } else {
                    serde_json::from_value(serde_json::Value::Object(flat))
                };
            let input = match input_res {
                Ok(v) => v,
                Err(e) => return (err_json(format!("invalid transport config: {e}")), false),
            };
            match PeerTransportConfig::from_input(input) {
                Ok(cfg) => {
                    state.transport_cfg = cfg;
                    (serde_json::json!({ "ok": true }), false)
                }
                Err(e) => (err_json(e), false),
            }
        }
        PeerCmd::MintRelayTicket {
            relay_host,
            role,
            target_pub,
            ttl_secs,
        } => {
            let Some(id) = state.identity.as_ref() else {
                return (err_json("init required before mint_relay_ticket"), false);
            };
            let role_enum = match role.as_deref() {
                None | Some("" | "any") => RelayAuthRole::Any,
                Some("register") => RelayAuthRole::Register,
                Some("dial") => RelayAuthRole::Dial,
                Some(other) => return (err_json(format!("invalid relay role '{other}'")), false),
            };
            let target = target_pub
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("*");
            let ticket = match id.mint_relay_ticket(
                &relay_host,
                role_enum,
                target,
                now_unix(),
                ttl_secs.unwrap_or(3600),
            ) {
                Ok(t) => t,
                Err(e) => return (err_json(e.to_string()), false),
            };
            let ticket_json = match canonical_json(&ticket) {
                Ok(j) => Zeroizing::new(j),
                Err(e) => return (err_json(e.to_string()), false),
            };
            (
                serde_json::json!({
                    "ok": true,
                    "ticket": ok_json(ticket),
                    "ticket_json": *ticket_json,
                }),
                false,
            )
        }
        PeerCmd::ServeDirect { listen } => {
            let addr = listen.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
            match DirectListener::bind(addr, None).await {
                Ok(listener) => {
                    let ep = listener.local_endpoint();
                    let task = state.spawn_listener(Box::new(listener));
                    state.listener_tasks.push(task);
                    (serde_json::json!({ "ok": true, "endpoint": ep }), false)
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::ServeRelay {
            relay_url,
            expected_host,
            webrtc_upgrade_bind,
        } => {
            if state.identity.is_none() {
                return (err_json("init required before serve_relay"), false);
            }
            let webrtc_addr = match webrtc_upgrade_bind {
                Some(raw) => {
                    let parsed = match raw.trim().parse::<SocketAddr>() {
                        Ok(a) => a,
                        Err(e) => {
                            return (err_json(format!("invalid webrtc bind address: {e}")), false);
                        }
                    };
                    match state.bind_webrtc(parsed).await {
                        Ok(a) => Some(a.to_string()),
                        Err(e) => return (err_json(e), false),
                    }
                }
                None => None,
            };
            let Some(id) = state.identity.as_ref() else {
                return (err_json("init required before serve_relay"), false);
            };
            match RelayListener::bind_with_auth(
                relay_url,
                expected_host,
                id.signing_key().ed25519_signing_key(),
                DEFAULT_WRITE_TIMEOUT,
                state.transport_cfg.relay_auth.clone(),
            )
            .await
            {
                Ok(listener) => {
                    let ep = listener.local_endpoint();
                    let task = state.spawn_listener(Box::new(listener));
                    state.listener_tasks.push(task);
                    (
                        serde_json::json!({
                            "ok": true,
                            "endpoint": ep,
                            "webrtc_upgrade_addr": webrtc_addr,
                        }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::ServeRelayV2 {
            relay_url,
            expected_host,
            peer_id,
            webrtc_upgrade_bind,
        } => {
            let Some(_) = state.identity.as_ref() else {
                return (err_json("init required before serve_relay_v2"), false);
            };
            let webrtc_addr = match webrtc_upgrade_bind {
                Some(raw) => {
                    let parsed = match raw.trim().parse::<SocketAddr>() {
                        Ok(a) => a,
                        Err(e) => {
                            return (err_json(format!("invalid webrtc bind address: {e}")), false);
                        }
                    };
                    match state.bind_webrtc(parsed).await {
                        Ok(a) => Some(a.to_string()),
                        Err(e) => return (err_json(e), false),
                    }
                }
                None => None,
            };
            state.sync_relay_v2_mirror();
            let opts = RelayV2SlotOptions {
                expected_host,
                auth: state.transport_cfg.relay_auth.clone(),
                power_profile: PowerProfile::Standard,
                allow_insecure_ws: false,
            };
            let mirror = Arc::clone(&state.relay_v2_roster_mirror);
            let read_roster = Arc::new(move || {
                mirror
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
            let bound_ep = if let Some(ref pid) = peer_id.filter(|s| !s.is_empty()) {
                let secret = match lookup_v2_mailbox_secret_for_target(&state.roster, pid) {
                    Ok(sec) => sec,
                    Err(e) => return (err_json(e.to_string()), false),
                };
                match state
                    .relay_v2_sync
                    .bind_explicit(
                        &relay_url,
                        opts,
                        pid,
                        secret,
                        &state.relay_v2_router,
                        &tokio::runtime::Handle::current(),
                        || {
                            state
                                .relay_v2_roster_mirror
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone()
                        },
                    )
                    .await
                {
                    Ok(ep) => Some(ep),
                    Err(e) => return (err_json(e.to_string()), false),
                }
            } else {
                match state
                    .relay_v2_sync
                    .register_dynamic_and_sync(
                        &relay_url,
                        opts,
                        Arc::clone(&state.relay_v2_router),
                        tokio::runtime::Handle::current(),
                        None,
                        None,
                        read_roster,
                    )
                    .await
                {
                    Ok((_, returned)) => Some(returned),
                    Err(e) => return (err_json(e.to_string()), false),
                }
            };
            (
                serde_json::json!({
                    "ok": true,
                    "endpoint": bound_ep,
                    "webrtc_upgrade_addr": webrtc_addr,
                }),
                false,
            )
        }
        PeerCmd::ServeP2pV2 {
            relay_mode,
            peer_id,
        } => {
            if state.identity.is_none() {
                return (err_json("init required before serve_p2p_v2"), false);
            }
            let opts = match state
                .transport_cfg
                .build_p2p_v2_listener_options(relay_mode.as_deref())
            {
                Ok(o) => o,
                Err(e) => return (err_json(e), false),
            };
            let secrets: Vec<[u8; 32]> = if let Some(ref pid) = peer_id.filter(|s| !s.is_empty()) {
                match lookup_v2_mailbox_secret_for_target(&state.roster, pid) {
                    Ok(sec) => vec![*sec],
                    Err(e) => return (err_json(e.to_string()), false),
                }
            } else {
                active_v2_mailbox_secrets(&state.roster)
                    .into_iter()
                    .map(|(_, sec)| *sec)
                    .collect()
            };
            if secrets.is_empty() {
                return match probe_p2p_v2_endpoint(opts).await {
                    Ok(ep) => (serde_json::json!({ "ok": true, "endpoint": ep }), false),
                    Err(e) => (err_json(e.to_string()), false),
                };
            }
            let mut first_ep = None;
            for secret in secrets {
                let sec = Zeroizing::new(secret);
                match P2pV2Listener::bind(opts.clone(), Arc::new(move || Some(sec.clone()))).await {
                    Ok(listener) => {
                        if first_ep.is_none() {
                            first_ep = Some(listener.advertised_endpoint().to_owned());
                        }
                        let task = state.spawn_listener(Box::new(listener));
                        state.listener_tasks.push(task);
                    }
                    Err(e) => return (err_json(e.to_string()), false),
                }
            }
            (
                serde_json::json!({ "ok": true, "endpoint": first_ep }),
                false,
            )
        }
        PeerCmd::ServeWebRtc { bind } => {
            let listen_addr = match bind {
                Some(raw) => match raw.trim().parse::<SocketAddr>() {
                    Ok(addr) => addr,
                    Err(e) => {
                        return (err_json(format!("invalid webrtc bind address: {e}")), false);
                    }
                },
                None => SocketAddr::from(([127, 0, 0, 1], 0)),
            };
            match state.bind_webrtc(listen_addr).await {
                Ok(bound) => (
                    serde_json::json!({
                        "ok": true,
                        "addr": bound.to_string(),
                        "endpoint": format!("webrtc://{bound}"),
                    }),
                    false,
                ),
                Err(e) => (err_json(e), false),
            }
        }
        PeerCmd::ServeBroker { bind, path } => {
            let listen_addr = match bind {
                Some(raw) => match raw.trim().parse::<SocketAddr>() {
                    Ok(addr) => addr,
                    Err(e) => {
                        return (err_json(format!("invalid broker bind address: {e}")), false);
                    }
                },
                None => SocketAddr::from(([127, 0, 0, 1], 0)),
            };
            if !listen_addr.ip().is_loopback() {
                return (
                    err_json("serve_broker only permits loopback bind addresses"),
                    false,
                );
            }
            let broker_path = match path {
                Some(p) => {
                    if !p.starts_with('/')
                        || p.chars()
                            .any(|c| c.is_control() || c.is_whitespace() || c == '?' || c == '#')
                    {
                        return (err_json("invalid broker path"), false);
                    }
                    p
                }
                None => BrokerServerConfig::default().path,
            };
            match BrokerListener::bind(BrokerServerConfig {
                listen_addr,
                path: broker_path,
                ..BrokerServerConfig::default()
            })
            .await
            {
                Ok(listener) => {
                    let ep = listener.local_endpoint();
                    let addr = listener.local_addr().to_string();
                    let task = state.spawn_listener(Box::new(listener));
                    state.listener_tasks.push(task);
                    (
                        serde_json::json!({ "ok": true, "endpoint": ep, "addr": addr }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::ServeWt { bind } => {
            let listen_addr = match bind {
                Some(raw) => match raw.trim().parse::<SocketAddr>() {
                    Ok(addr) => addr,
                    Err(e) => {
                        return (err_json(format!("invalid wt bind address: {e}")), false);
                    }
                },
                None => SocketAddr::from(([127, 0, 0, 1], 0)),
            };
            if !listen_addr.ip().is_loopback() {
                return (
                    err_json("serve_wt only permits loopback bind addresses"),
                    false,
                );
            }
            match WtListener::bind(listen_addr).await {
                Ok(listener) => {
                    let ep = listener.local_endpoint();
                    let addr = listener.local_addr().to_string();
                    let task = state.spawn_listener(Box::new(listener));
                    state.listener_tasks.push(task);
                    (
                        serde_json::json!({ "ok": true, "endpoint": ep, "addr": addr }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::IssueCode { kind } => {
            let pk = match kind.as_deref() {
                Some("remote") => PairingCodeKind::Remote3Group,
                _ => PairingCodeKind::Lan2Group,
            };
            match state.pair_mgr.issue_code(pk, now_unix()) {
                Ok(code) => (serde_json::json!({ "ok": true, "code": code }), false),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::AddTrustAnchor {
            anchor_id,
            signing_pub,
        } => {
            let signing_key = match HybridSigningPublicKey::from_b64url(&signing_pub) {
                Ok(k) => k,
                Err(e) => return (err_json(e.to_string()), false),
            };
            if let Err(e) = state.roster.add_trust_anchor(anchor_id, signing_key) {
                return (err_json(e.to_string()), false);
            }
            if let Err(e) = state.persist_roster() {
                return (err_json(e), false);
            }
            (serde_json::json!({ "ok": true }), false)
        }
        PeerCmd::RevokeTrustAnchor { anchor_id } => {
            if let Err(e) = state.roster.revoke_trust_anchor(&anchor_id) {
                return (err_json(e.to_string()), false);
            }
            if let Err(e) = state.persist_roster() {
                return (err_json(e), false);
            }
            (serde_json::json!({ "ok": true }), false)
        }
        PeerCmd::MintEnrollmentToken {
            target_host_id,
            subject,
            ttl_secs,
        } => {
            let Some(id) = state.identity.as_ref() else {
                return (
                    err_json("init required before mint_enrollment_token"),
                    false,
                );
            };
            let nonce = match random_bytes::<16>() {
                Ok(n) => n,
                Err(e) => return (err_json(e.to_string()), false),
            };
            let token = match core_mint_enrollment_token(
                id,
                &target_host_id,
                subject.as_deref(),
                now_unix(),
                ttl_secs.unwrap_or(900),
                nonce,
            ) {
                Ok(t) => t,
                Err(e) => return (err_json(e.to_string()), false),
            };
            if target_host_id == id.host_id() {
                state.self_m2m_enabled = true;
            }
            let json = Zeroizing::new(serde_json::to_string(&token).expect("serialize token"));
            (
                serde_json::json!({ "ok": true, "token_json": *json }),
                false,
            )
        }
        PeerCmd::Pair {
            endpoint,
            relay_host,
            code,
            name,
            kind,
        } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before pair"), false);
            };
            if let Some(ep) = endpoint {
                let Some(code_str) = code else {
                    return (err_json("initiator pair requires 'code'"), false);
                };
                let v2_sec = if is_v2_relay_endpoint(&ep) {
                    match lookup_v2_mailbox_secret_for_pair(&state.roster, None, &ep, now_unix()) {
                        Ok(s) => Some(*s),
                        Err(e) => return (err_json(e.to_string()), false),
                    }
                } else {
                    None
                };
                let mut stream = match dial_endpoint_with_cfg(
                    &ep,
                    relay_host.as_deref(),
                    &state.transport_cfg,
                    v2_sec,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => return (err_json(e), false),
                };
                let res = drive_v1_pair_initiator_with_roster(
                    stream.as_mut(),
                    &id,
                    name.unwrap_or_else(|| "peer-client".to_owned()),
                    kind.unwrap_or_else(|| "cli".to_owned()),
                    code_str,
                    &state.roster,
                )
                .await;
                let _ = stream.close().await;
                match res {
                    Ok((outcome, _)) => match outcome {
                        PairOutcome::InitiatorPending {
                            device_id,
                            host_id,
                            host_static_pub,
                            host_signing_pub,
                            host_rotation_seq,
                            pairing_sas,
                            host_pin_verified,
                        } => {
                            let pin_res = if host_pin_verified {
                                state.roster.insert_pinned_host(
                                    host_id.clone(),
                                    host_id.clone(),
                                    host_static_pub,
                                    Some(host_signing_pub),
                                    host_rotation_seq,
                                    Vec::new(),
                                )
                            } else {
                                state.roster.record_pending_host(
                                    host_id.clone(),
                                    host_id.clone(),
                                    host_static_pub,
                                    host_signing_pub,
                                    host_rotation_seq,
                                    pairing_sas.clone(),
                                    Vec::new(),
                                )
                            };
                            if let Err(e) = pin_res {
                                return (err_json(e.to_string()), false);
                            }
                            if let Err(e) = state.persist_roster() {
                                return (err_json(e), false);
                            }
                            (
                                serde_json::json!({
                                    "ok": true,
                                    "role": "initiator",
                                    "device_id": device_id,
                                    "host_id": host_id,
                                    "sas": pairing_sas,
                                    "host_confirmed": host_pin_verified,
                                }),
                                false,
                            )
                        }
                        PairOutcome::Rejected { error } => (err_json(error), false),
                        PairOutcome::ResponderPending { .. }
                        | PairOutcome::ResponderEnrolled { .. } => {
                            (err_json("unexpected responder outcome"), false)
                        }
                        PairOutcome::InitiatorEnrolled { .. } => {
                            (err_json("unexpected m2m enrollment outcome"), false)
                        }
                    },
                    Err(e) => (err_json(e), false),
                }
            } else {
                let Ok(Some(mut stream)) =
                    timeout(Duration::from_secs(10), state.accepted_rx.recv()).await
                else {
                    return (err_json("timed out accepting pairing connection"), false);
                };
                let Ok(Ok(peeked)) = timeout(
                    Duration::from_secs(10),
                    peek_exact(stream.as_mut(), PREAMBLE_LEN),
                )
                .await
                else {
                    return (err_json("timed out reading pairing preamble"), false);
                };
                if let Err(e) = Preamble::decode(&peeked[..PREAMBLE_LEN])
                    .map_err(|e| e.to_string())
                    .and_then(|p| {
                        (p.intent == Intent::Pair)
                            .then_some(())
                            .ok_or_else(|| "expected pair preamble".to_owned())
                    })
                {
                    return (err_json(e), false);
                }
                let mut wrapped = PrefixedPathStream::new(stream, peeked);
                let path_kind = pairing_path_kind_for_stream(&wrapped);
                let policy = if state.self_m2m_enabled
                    || state
                        .roster
                        .trust_anchors()
                        .any(|(_, a)| a.state == AnchorState::Active)
                {
                    EnrollmentPolicy::enabled_default()
                } else {
                    EnrollmentPolicy::default()
                };
                let mgr_lock = StdMutex::new(std::mem::replace(
                    &mut state.pair_mgr,
                    PairingManager::new(PairingConfig::default()),
                ));
                let roster_lock = StdMutex::new(std::mem::take(&mut state.roster));
                let pair_res = drive_pair_responder_with_policy(
                    &mut wrapped,
                    &id,
                    &mgr_lock,
                    &roster_lock,
                    path_kind,
                    now_unix(),
                    policy,
                    None,
                    None,
                    tendril_runtime::DEFAULT_PRE_AUTH_TIMEOUT,
                )
                .await;
                state.pair_mgr = mgr_lock.into_inner().expect("lock");
                state.roster = roster_lock.into_inner().expect("lock");
                match pair_res {
                    Ok(res) => match res.outcome {
                        PairOutcome::ResponderPending {
                            device_id,
                            pairing_sas,
                            name,
                            kind,
                            ..
                        } => {
                            if let Err(e) = state.persist_roster() {
                                return (err_json(e), false);
                            }
                            (
                                serde_json::json!({
                                    "ok": true,
                                    "role": "responder",
                                    "device_id": device_id,
                                    "sas": pairing_sas,
                                    "name": name,
                                    "kind": kind,
                                }),
                                false,
                            )
                        }
                        PairOutcome::ResponderEnrolled {
                            device_id,
                            token_nonce,
                            name,
                            kind,
                            ..
                        } => {
                            if let Err(e) = state.persist_roster() {
                                return (err_json(e), false);
                            }
                            (
                                serde_json::json!({
                                    "ok": true,
                                    "role": "responder",
                                    "status": "active",
                                    "device_id": device_id,
                                    "token_nonce": token_nonce,
                                    "name": name,
                                    "kind": kind,
                                }),
                                false,
                            )
                        }
                        PairOutcome::Rejected { error } => (err_json(error), false),
                        PairOutcome::InitiatorPending { .. }
                        | PairOutcome::InitiatorEnrolled { .. } => {
                            (err_json("unexpected initiator outcome"), false)
                        }
                    },
                    Err(e) => (err_json(e.to_string()), false),
                }
            }
        }
        PeerCmd::PairV2Initiate {
            endpoint,
            relay_host,
            code,
            name,
            kind,
            pinned_host,
        } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before pair_v2_initiate"), false);
            };
            let v2_pinned = match pinned_host {
                Some(pin_in) => {
                    let static_pub = match b64url_decode_array::<32>(&pin_in.static_pub_b64) {
                        Ok(k) => k,
                        Err(e) => return (err_json(e.to_string()), false),
                    };
                    let signing_pin = match parse_signing_pin(&pin_in.signing_pin_b64) {
                        Ok(p) => p,
                        Err(e) => return (err_json(e), false),
                    };
                    let pinned = PinnedHost {
                        host_id: pin_in.host_id,
                        static_pub,
                        signing_pin,
                        rotation_seq: pin_in.rotation_seq,
                    };
                    let base = pinned_pairing_floor(&state.roster, &pinned);
                    let floor = pin_in.min_wire_version.map_or(base, |v| base.max(v));
                    match V2PinnedHost::new(pinned, floor) {
                        Ok(v) => Some(v),
                        Err(e) => return (err_json(e.to_string()), false),
                    }
                }
                None => None,
            };
            let v2_sec = if is_v2_relay_endpoint(&endpoint) {
                match lookup_v2_mailbox_secret_for_pair(
                    &state.roster,
                    v2_pinned.as_ref().map(|p| &p.pinned),
                    &endpoint,
                    now_unix(),
                ) {
                    Ok(s) => Some(*s),
                    Err(e) => return (err_json(e.to_string()), false),
                }
            } else {
                None
            };
            let mut stream = match dial_endpoint_with_cfg(
                &endpoint,
                relay_host.as_deref(),
                &state.transport_cfg,
                v2_sec,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => return (err_json(e), false),
            };
            let res = drive_v2_pake_pair_initiator(
                stream.as_mut(),
                &id,
                name.unwrap_or_else(|| "peer-client".to_owned()),
                kind.unwrap_or_else(|| "cli".to_owned()),
                code,
                v2_pinned,
            )
            .await;
            let _ = stream.close().await;
            match res {
                Ok(res) => match res.outcome {
                    V2PairOutcome::InitiatorPending {
                        ref device_id,
                        ref host_id,
                        ref pairing_sas,
                        host_pin_verified,
                        ..
                    } => {
                        let dev_id = device_id.clone();
                        let h_id = host_id.clone();
                        let sas = pairing_sas.clone();
                        if let Err(e) = state.roster.apply_v2_pair_initiator_outcome(
                            &res.outcome,
                            h_id.clone(),
                            Vec::new(),
                        ) {
                            return (err_json(e.to_string()), false);
                        }
                        if let Err(e) = state.persist_roster() {
                            return (err_json(e), false);
                        }
                        (
                            serde_json::json!({
                                "ok": true,
                                "role": "initiator",
                                "device_id": dev_id,
                                "host_id": h_id,
                                "sas": sas,
                                "host_confirmed": host_pin_verified,
                                "wire_version": 2,
                            }),
                            false,
                        )
                    }
                    V2PairOutcome::Rejected { error } => (err_json(error), false),
                    V2PairOutcome::ResponderPending { .. } => {
                        (err_json("unexpected responder outcome"), false)
                    }
                },
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::PairV2Accept { timeout_ms } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before pair_v2_accept"), false);
            };
            let wait = Duration::from_millis(timeout_ms.unwrap_or(10_000));
            let Ok(Some(mut stream)) = timeout(wait, state.accepted_rx.recv()).await else {
                return (err_json("timed out accepting v2 pairing connection"), false);
            };
            let Ok(Ok(peeked)) = timeout(
                DEFAULT_PRE_AUTH_TIMEOUT,
                peek_exact(stream.as_mut(), PREAMBLE_LEN),
            )
            .await
            else {
                return (err_json("timed out reading v2 pairing preamble"), false);
            };
            if let Err(e) = Preamble::decode(&peeked[..PREAMBLE_LEN])
                .map_err(|e| e.to_string())
                .and_then(|p| {
                    (p.version == WIRE_VERSION_V2
                        && p.intent == Intent::Pair
                        && p.flags == FLAG_PAKE_PAIR)
                        .then_some(())
                        .ok_or_else(|| "expected v2 PAKE pair preamble".to_owned())
                })
            {
                return (err_json(e), false);
            }
            let mut wrapped = PrefixedPathStream::new(stream, peeked);
            let path_kind = pairing_path_kind_for_stream(&wrapped);
            let mgr_arc = Arc::new(StdMutex::new(std::mem::replace(
                &mut state.pair_mgr,
                PairingManager::new(PairingConfig::default()),
            )));
            let roster_lock = StdMutex::new(std::mem::take(&mut state.roster));
            let pair_res = drive_v2_pake_pair_responder(
                &mut wrapped,
                &id,
                &mgr_arc,
                &roster_lock,
                path_kind,
                now_unix(),
                &state.v2_state,
                None,
            )
            .await;
            state.pair_mgr = match Arc::try_unwrap(mgr_arc) {
                Ok(m) => m.into_inner().expect("lock"),
                Err(a) => std::mem::replace(
                    &mut *a.lock().expect("lock"),
                    PairingManager::new(PairingConfig::default()),
                ),
            };
            state.roster = roster_lock.into_inner().expect("lock");
            match pair_res {
                Ok(res) => match res.outcome {
                    V2PairOutcome::ResponderPending {
                        device_id,
                        pairing_sas,
                        name,
                        kind,
                        ..
                    } => {
                        if let Err(e) = state.persist_roster() {
                            return (err_json(e), false);
                        }
                        (
                            serde_json::json!({
                                "ok": true,
                                "role": "responder",
                                "device_id": device_id,
                                "sas": pairing_sas,
                                "name": name,
                                "kind": kind,
                                "wire_version": 2,
                            }),
                            false,
                        )
                    }
                    V2PairOutcome::Rejected { error } => (err_json(error), false),
                    V2PairOutcome::InitiatorPending { .. } => {
                        (err_json("unexpected initiator outcome"), false)
                    }
                },
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::Confirm { peer_id, sas } => {
            if let Err(e) = state.roster.confirm_peer(&peer_id, sas.as_deref()) {
                return (err_json(e.to_string()), false);
            }
            if let Err(e) = state.persist_roster() {
                return (err_json(e), false);
            }
            (serde_json::json!({ "ok": true, "peer_id": peer_id }), false)
        }
        PeerCmd::Mint {
            peer_id,
            caps,
            ttl_secs,
        } => {
            let Some(id) = state.identity.as_ref() else {
                return (err_json("init required before mint"), false);
            };
            let nonce = match random_bytes::<16>() {
                Ok(n) => n,
                Err(e) => return (err_json(e.to_string()), false),
            };
            let now = now_unix();
            match state.roster.mint_grant(
                id,
                &peer_id,
                caps,
                now,
                now.saturating_add(ttl_secs.unwrap_or(3600)),
                nonce,
            ) {
                Ok(grant) => {
                    if let Err(e) = state.persist_roster() {
                        return (err_json(e), false);
                    }
                    (
                        serde_json::json!({ "ok": true, "grant": ok_json(grant) }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::Connect {
            endpoint,
            relay_host,
            target_host_id,
            grant,
        } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before connect"), false);
            };
            let driver_res = if let Some(ep) = endpoint {
                let Some(target) = target_host_id else {
                    return (
                        err_json("initiator connect requires 'target_host_id'"),
                        false,
                    );
                };
                if let Err(e) =
                    tendril_core::session::check_peer_allows_wire_v1(&state.roster, &target)
                {
                    return (err_json(e.to_string()), false);
                }
                let v2_sec = if is_v2_relay_endpoint(&ep) {
                    match lookup_v2_mailbox_secret_for_target(&state.roster, &target) {
                        Ok(s) => Some(*s),
                        Err(e) => return (err_json(e.to_string()), false),
                    }
                } else {
                    None
                };
                let stream = match dial_endpoint_with_cfg(
                    &ep,
                    relay_host.as_deref(),
                    &state.transport_cfg,
                    v2_sec,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => return (err_json(e), false),
                };
                SessionDriver::connect(stream, &id, &target, grant, &mut state.roster, now_unix())
                    .await
            } else {
                let Ok(Some(stream)) =
                    timeout(Duration::from_secs(10), state.accepted_rx.recv()).await
                else {
                    return (err_json("timed out accepting session connection"), false);
                };
                let allow_upgrade =
                    stream.provider_id() != ProviderId::P2p && state.webrtc_handle.is_some();
                let caps = if allow_upgrade {
                    vec![UPGRADE_CAP_WEBRTC_V1.to_owned()]
                } else {
                    Vec::new()
                };
                match SessionDriver::accept_with_upgrade_caps(
                    stream,
                    &id,
                    &mut state.roster,
                    now_unix(),
                    None,
                    None,
                    DEFAULT_PRE_AUTH_TIMEOUT,
                    caps,
                )
                .await
                {
                    Ok(mut d) => {
                        if allow_upgrade {
                            d.set_webrtc_upgrade_handle(state.webrtc_handle.clone());
                        }
                        Ok(d)
                    }
                    Err(e) => Err(e),
                }
            };
            match driver_res {
                Ok(driver) => {
                    let peer_device_id = driver.peer_device_id().map(ToOwned::to_owned);
                    let peer_crl_seq = driver.peer_crl_seq();
                    let provider = format!("{:?}", driver.provider_id());
                    let negotiated_upgrade_caps = driver.negotiated_upgrade_caps().to_vec();
                    state.session = Some(SessionBackend::V1(driver));
                    let _ = state.persist_roster();
                    (
                        serde_json::json!({
                            "ok": true,
                            "peer_device_id": peer_device_id,
                            "peer_crl_seq": peer_crl_seq,
                            "provider": provider,
                            "negotiated_upgrade_caps": negotiated_upgrade_caps,
                        }),
                        false,
                    )
                }
                Err(e) => {
                    let _ = state.persist_roster();
                    (err_json(e.to_string()), false)
                }
            }
        }
        PeerCmd::ConnectV2 {
            endpoint,
            relay_host,
            target_host_id,
            grant,
        } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before connect_v2"), false);
            };
            let v2_sec = if is_v2_relay_endpoint(&endpoint) {
                match lookup_v2_mailbox_secret_for_target(&state.roster, &target_host_id) {
                    Ok(s) => Some(*s),
                    Err(e) => return (err_json(e.to_string()), false),
                }
            } else {
                None
            };
            let driver_res = if let Some(ref wake_cfg) = state.transport_cfg.wake {
                let dialer = match build_dialer_with_cfg(
                    &endpoint,
                    relay_host.as_deref(),
                    &state.transport_cfg,
                    v2_sec,
                )
                .await
                {
                    Ok(d) => d,
                    Err(e) => return (err_json(e), false),
                };
                let wake_opts = wake_cfg.to_dial_options();
                wake_and_connect_v2_session(
                    &*dialer,
                    &endpoint,
                    &wake_opts,
                    &id,
                    &target_host_id,
                    grant,
                    &mut state.roster,
                    now_unix(),
                )
                .await
                .map(|(drv, _)| drv)
            } else {
                let stream = match dial_endpoint_with_cfg(
                    &endpoint,
                    relay_host.as_deref(),
                    &state.transport_cfg,
                    v2_sec,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => return (err_json(e), false),
                };
                V2SessionDriver::connect(
                    stream,
                    &id,
                    &target_host_id,
                    grant,
                    &mut state.roster,
                    now_unix(),
                )
                .await
            };
            match driver_res {
                Ok(driver) => {
                    let peer_device_id = driver.peer_device_id().to_owned();
                    let peer_crl_seq = driver.peer_crl_seq();
                    let provider = format!("{:?}", driver.provider_id());
                    if driver.exported_v2_secrets().is_some() {
                        let _ = state
                            .roster
                            .set_peer_min_wire_version(&target_host_id, WIRE_VERSION_V2);
                    }
                    let _ = state.persist_roster();
                    state.session = Some(SessionBackend::V2(driver));
                    (
                        serde_json::json!({
                            "ok": true,
                            "peer_device_id": peer_device_id,
                            "peer_crl_seq": peer_crl_seq,
                            "provider": provider,
                            "wire_version": 2,
                        }),
                        false,
                    )
                }
                Err(e) => {
                    let _ = state.persist_roster();
                    (err_json(e.to_string()), false)
                }
            }
        }
        PeerCmd::AcceptV2 { timeout_ms } => {
            let Some(id) = state.identity.clone() else {
                return (err_json("init required before accept_v2"), false);
            };
            let wait = Duration::from_millis(timeout_ms.unwrap_or(10_000));
            let Ok(Some(stream)) = timeout(wait, state.accepted_rx.recv()).await else {
                return (err_json("timed out accepting v2 session connection"), false);
            };
            match V2SessionDriver::accept(
                stream,
                &id,
                &mut state.roster,
                now_unix(),
                &state.v2_state,
                None,
            )
            .await
            {
                Ok(driver) => {
                    let peer_device_id = driver.peer_device_id().to_owned();
                    let peer_crl_seq = driver.peer_crl_seq();
                    let provider = format!("{:?}", driver.provider_id());
                    let negotiated_upgrade_caps = driver.negotiated_upgrade_caps().to_vec();
                    if driver.exported_v2_secrets().is_some() {
                        let _ = state
                            .roster
                            .set_peer_min_wire_version(&peer_device_id, WIRE_VERSION_V2);
                    }
                    let _ = state.persist_roster();
                    state.session = Some(SessionBackend::V2(driver));
                    (
                        serde_json::json!({
                            "ok": true,
                            "peer_device_id": peer_device_id,
                            "peer_crl_seq": peer_crl_seq,
                            "provider": provider,
                            "wire_version": 2,
                            "negotiated_upgrade_caps": negotiated_upgrade_caps,
                        }),
                        false,
                    )
                }
                Err(e) => {
                    let _ = state.persist_roster();
                    (err_json(e.to_string()), false)
                }
            }
        }
        PeerCmd::AcceptUpgradedSession { timeout_ms, v2 } => {
            let Some(id) = state.identity.clone() else {
                return (
                    err_json("init required before accept_upgraded_session"),
                    false,
                );
            };
            let mut old_session = state.session.take();
            let use_v2 = v2.unwrap_or(matches!(old_session, Some(SessionBackend::V2(_))));
            let deadline =
                tokio::time::Instant::now() + Duration::from_millis(timeout_ms.unwrap_or(15_000));
            let sleep_fut = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep_fut);

            let upgraded_stream = loop {
                tokio::select! {
                    biased;
                    maybe_stream = state.webrtc_rx.recv() => {
                        match maybe_stream {
                            Some(s) => break Ok(s),
                            None => break Err("webrtc upgrade listener closed".to_owned()),
                        }
                    }
                    ev_res = async {
                        if let Some(ref mut sess) = old_session {
                            Some(sess.next_event_now(&mut state.roster).await)
                        } else {
                            std::future::pending::<Option<Result<Option<SessionEvent>, String>>>().await
                        }
                    }, if old_session.is_some() => {
                        match ev_res {
                            Some(Ok(Some(_))) => {}
                            Some(Ok(None)) | Some(Err(_)) | None => {
                                old_session = None;
                            }
                        }
                    }
                    () = &mut sleep_fut => {
                        break Err("timed out waiting for upgraded WebRTC session".to_owned());
                    }
                }
            };
            drop(old_session);
            let stream = match upgraded_stream {
                Ok(s) => s,
                Err(e) => return (err_json(e), false),
            };
            if use_v2 {
                match V2SessionDriver::accept(
                    stream,
                    &id,
                    &mut state.roster,
                    now_unix(),
                    &state.v2_state,
                    None,
                )
                .await
                {
                    Ok(driver) => {
                        let peer_device_id = driver.peer_device_id().to_owned();
                        let provider = format!("{:?}", driver.provider_id());
                        let route = driver.route();
                        let negotiated_upgrade_caps = driver.negotiated_upgrade_caps().to_vec();
                        let _ = state.persist_roster();
                        state.session = Some(SessionBackend::V2(driver));
                        (
                            serde_json::json!({
                                "ok": true,
                                "peer_device_id": peer_device_id,
                                "provider": provider,
                                "route": route,
                                "wire_version": 2,
                                "negotiated_upgrade_caps": negotiated_upgrade_caps,
                            }),
                            false,
                        )
                    }
                    Err(e) => {
                        let _ = state.persist_roster();
                        (err_json(e.to_string()), false)
                    }
                }
            } else {
                match SessionDriver::accept(stream, &id, &mut state.roster, now_unix(), None).await
                {
                    Ok(driver) => {
                        let peer_device_id = driver.peer_device_id().map(ToOwned::to_owned);
                        let provider = format!("{:?}", driver.provider_id());
                        let route = driver.route();
                        let negotiated_upgrade_caps = driver.negotiated_upgrade_caps().to_vec();
                        let _ = state.persist_roster();
                        state.session = Some(SessionBackend::V1(driver));
                        (
                            serde_json::json!({
                                "ok": true,
                                "peer_device_id": peer_device_id,
                                "provider": provider,
                                "route": route,
                                "wire_version": 1,
                                "negotiated_upgrade_caps": negotiated_upgrade_caps,
                            }),
                            false,
                        )
                    }
                    Err(e) => {
                        let _ = state.persist_roster();
                        (err_json(e.to_string()), false)
                    }
                }
            }
        }
        PeerCmd::Send {
            data_b64,
            data_utf8,
        } => {
            let Some(session) = state.session.as_mut() else {
                return (err_json("no active session"), false);
            };
            let payload = if let Some(b64) = data_b64 {
                match b64url_decode(&b64) {
                    Ok(bytes) => bytes,
                    Err(e) => return (err_json(e.to_string()), false),
                }
            } else if let Some(text) = data_utf8 {
                text.into_bytes()
            } else {
                return (err_json("send requires 'data_b64' or 'data_utf8'"), false);
            };
            match session.send_data(&payload).await {
                Ok(()) => (
                    serde_json::json!({ "ok": true, "sent_bytes": payload.len() }),
                    false,
                ),
                Err(e) => (err_json(e), false),
            }
        }
        PeerCmd::Recv { timeout_ms } => {
            let Some(session) = state.session.as_mut() else {
                return (err_json("no active session"), false);
            };
            let wait = Duration::from_millis(timeout_ms.unwrap_or(5_000));
            match timeout(wait, session.next_event_now(&mut state.roster)).await {
                Ok(Ok(Some(SessionEvent::AppData(data)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "data",
                        "data_b64": b64url_encode(&data),
                        "data_utf8": String::from_utf8_lossy(&data),
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::Rekeyed { direction }))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "rekeyed",
                        "direction": format!("{direction:?}"),
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GrantUpdated(grant)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "grant_updated",
                        "grant": ok_json(grant),
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GrantRejected { reason }))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "grant_rejected",
                        "reason": reason,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::RevocationUpdated { issuer, seq }))) => {
                    let _ = state.persist_roster();
                    (
                        serde_json::json!({
                            "ok": true,
                            "event": "revocation_updated",
                            "issuer": issuer,
                            "seq": seq,
                        }),
                        false,
                    )
                }
                Ok(Ok(Some(SessionEvent::PongReceived(cookie)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "pong",
                        "cookie": cookie,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::Audit(audit)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "audit",
                        "audit": ok_json(audit),
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GroupManifestReceived(manifest)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "group_manifest_unverified",
                        "group_id": manifest.group_id,
                        "seq": manifest.seq,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GroupRendezvousReceived(_)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "group_rendezvous_unverified",
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GroupBundleReceived(artifact)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "group_bundle_unverified",
                        "group_id": artifact.group_id(),
                        "kind": artifact.kind() as u8,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::GroupEdgeBootstrapReceived(frame)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "group_edge_bootstrap_unverified",
                        "group_id": frame.group_id(),
                        "rv_seq": frame.rv_seq(),
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::PathUpgrade(msg)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "path_upgrade",
                        "msg": msg,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::RouteChanged(route)))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "route_changed",
                        "route": route,
                    }),
                    false,
                ),
                Ok(Ok(Some(SessionEvent::Closed { code, reason }))) => (
                    serde_json::json!({
                        "ok": true,
                        "event": "closed",
                        "code": code,
                        "reason": reason,
                    }),
                    false,
                ),
                Ok(Ok(None)) => (serde_json::json!({ "ok": true, "event": "eof" }), false),
                Ok(Err(e)) => (err_json(e), false),
                Err(_) => (err_json("recv timed out"), false),
            }
        }
        PeerCmd::Authorize { cap } => {
            let Some(session) = state.session.as_ref() else {
                return (err_json("no active session"), false);
            };
            let (res, audit) = session.authorize(&cap, now_unix(), &state.roster);
            (
                serde_json::json!({
                    "ok": true,
                    "allowed": res.is_ok(),
                    "audit": ok_json(audit),
                }),
                false,
            )
        }
        PeerCmd::Rekey => {
            let Some(session) = state.session.as_mut() else {
                return (err_json("no active session"), false);
            };
            match session.send_rekey().await {
                Ok(()) => (serde_json::json!({ "ok": true }), false),
                Err(e) => (err_json(e), false),
            }
        }
        PeerCmd::Revoke { peer_id } => {
            if let Err(e) = state.roster.revoke_peer(&peer_id) {
                return (err_json(e.to_string()), false);
            }
            if let Err(e) = state.persist_roster() {
                return (err_json(e), false);
            }
            (serde_json::json!({ "ok": true, "revoked": peer_id }), false)
        }
        PeerCmd::Close { code, reason } => {
            if let Some(mut session) = state.session.take() {
                match session
                    .send_close(code.unwrap_or(1000), reason.as_deref().unwrap_or("normal"))
                    .await
                {
                    Ok(()) => (serde_json::json!({ "ok": true }), false),
                    Err(e) => (err_json(e), false),
                }
            } else {
                (serde_json::json!({ "ok": true }), false)
            }
        }
        PeerCmd::GroupV2InitSingle {
            name,
            min_wire_version,
            endpoints,
            ttl_secs,
        } => (
            handle_group_v2_init_single(state, name, min_wire_version, endpoints, ttl_secs),
            false,
        ),
        PeerCmd::GroupV2PinGenesis {
            genesis_hash_b64,
            checkpoint_epoch,
            checkpoint_hash_b64,
        } => {
            let (store, _) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if checkpoint_epoch.is_some() != checkpoint_hash_b64.is_some() {
                return (
                    err_json("checkpoint_epoch and checkpoint_hash_b64 must be provided together"),
                    false,
                );
            }
            let genesis_hash = match b64url_decode_array::<32>(&genesis_hash_b64) {
                Ok(h) => h,
                Err(e) => return (err_json(format!("invalid genesis_hash_b64: {e}")), false),
            };
            let checkpoint = match (checkpoint_epoch, checkpoint_hash_b64) {
                (Some(epoch), Some(raw)) => match b64url_decode_array::<32>(&raw) {
                    Ok(h) => Some((epoch, h)),
                    Err(e) => {
                        return (err_json(format!("invalid checkpoint_hash_b64: {e}")), false);
                    }
                },
                (None, None) => None,
                _ => unreachable!(),
            };
            match group_v2_register_pinned_genesis(store, genesis_hash, checkpoint) {
                Ok(evicted) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": group_id_from_genesis_hash(&genesis_hash),
                        "genesis_hash": b64url_encode(&genesis_hash),
                        "checkpoint_epoch": checkpoint_epoch,
                        "evicted_squat": v2_evicted_squat_json(evicted.as_ref()),
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2ValidateProposal {
            proposal,
            pre_signed_shares,
        } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            match group_v2_validate_proposal(
                store,
                &proposal,
                &identity.device_id(),
                &pre_signed_shares,
                now_unix(),
            ) {
                Ok(v) => (
                    serde_json::json!({
                        "ok": true,
                        "required_pre_signed_new_weight": v.required_pre_signed_new_weight,
                        "clamped": v.clamped,
                        "overlap_new_weight_needed": v.overlap_new_weight_needed,
                        "critical_overlap_roots": v.critical_overlap_roots,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2PrepareSignManifest {
            proposal,
            pre_signed_shares,
        } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            match group_v2_prepare_and_sign_manifest(
                store,
                &proposal,
                identity,
                &pre_signed_shares,
                now_unix(),
            ) {
                Ok(share) => (
                    serde_json::json!({ "ok": true, "share": ok_json(share) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2AssembleManifest { proposal, shares } => {
            match assemble_quorum_manifest(*proposal, shares)
                .and_then(|m| m.to_wire_bytes().map(|_| m))
            {
                Ok(manifest) => (
                    serde_json::json!({ "ok": true, "manifest": ok_json(manifest) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2IngestManifest {
            manifest,
            bound_group_id,
            paired_sender_device_id,
        } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if let Err(e) = manifest.to_wire_bytes() {
                return (err_json(e.to_string()), false);
            }
            match group_v2_ingest_manifest(
                store,
                &manifest,
                &identity.device_id(),
                identity.static_key().public_bytes(),
                now_unix(),
                bound_group_id.as_deref(),
                paired_sender_device_id.as_deref(),
            ) {
                Ok(outcome) => (v2_manifest_outcome_json(&outcome), false),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2IngestEpochBatch {
            batch,
            bound_group_id,
            paired_sender_device_id,
        } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if let Err(e) = batch.to_wire_bytes() {
                return (err_json(e.to_string()), false);
            }
            match group_v2_ingest_epoch_batch(
                store,
                0,
                &batch,
                &identity.device_id(),
                identity.static_key().public_bytes(),
                now_unix(),
                bound_group_id.as_deref(),
                paired_sender_device_id.as_deref(),
                None,
            ) {
                Ok(EpochBatchOutcome::CatchupPending {
                    group_id,
                    genesis_hash,
                    staged_root_epoch,
                    staged_seq,
                    deadline_unix,
                }) => (
                    serde_json::json!({
                        "ok": true,
                        "status": "catchup_pending",
                        "group_id": group_id,
                        "genesis_hash": b64url_encode(&genesis_hash),
                        "staged_root_epoch": staged_root_epoch,
                        "staged_seq": staged_seq,
                        "deadline_unix": deadline_unix,
                    }),
                    false,
                ),
                Ok(EpochBatchOutcome::Committed(outcome)) => {
                    (v2_manifest_outcome_json(&outcome), false)
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2SignGrant { proposal } => {
            let (_, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            match sign_quorum_grant(&proposal, &identity.device_id(), identity.signing_key()) {
                Ok(share) => (
                    serde_json::json!({ "ok": true, "share": ok_json(share) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2AssembleGrant { proposal, shares } => {
            match assemble_quorum_grant(proposal, shares).and_then(|g| g.to_wire_bytes().map(|_| g))
            {
                Ok(grant) => (
                    serde_json::json!({ "ok": true, "grant": ok_json(grant) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2IngestLocalGrant {
            grant,
            sender_device_id,
            bound_mesh,
            unbound_paired,
        } => {
            if bound_mesh && unbound_paired {
                return (
                    err_json("bound_mesh and unbound_paired are mutually exclusive"),
                    false,
                );
            }
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if let Err(e) = grant.to_wire_bytes() {
                return (err_json(e.to_string()), false);
            }
            let sender = if unbound_paired {
                GroupV2GrantSender::UnboundPaired {
                    sender_device_id: &sender_device_id,
                }
            } else {
                GroupV2GrantSender::GroupBound {
                    sender_device_id: &sender_device_id,
                    sender_is_routed_mesh: bound_mesh,
                }
            };
            match group_v2_ingest_local_grant(
                store,
                &grant,
                &identity.device_id(),
                identity.static_key().public_bytes(),
                sender,
                now_unix(),
            ) {
                Ok(outcome) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": outcome.group_id,
                        "mode": outcome.mode,
                        "action": v2_action_str(outcome.action),
                        "pruned_pairwise": outcome.pruned_pairwise,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2SignCrl { proposal } => {
            let (_, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            match sign_quorum_crl(&proposal, &identity.device_id(), identity.signing_key()) {
                Ok(share) => (
                    serde_json::json!({ "ok": true, "share": ok_json(share) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2AssembleCrl { proposal, shares } => {
            match assemble_quorum_crl(proposal, shares).and_then(|c| c.to_wire_bytes().map(|_| c)) {
                Ok(crl) => (
                    serde_json::json!({ "ok": true, "crl": ok_json(crl) }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2IngestCrl { crl } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if let Err(e) = crl.to_wire_bytes() {
                return (err_json(e.to_string()), false);
            }
            match group_v2_ingest_crl(store, &crl, &identity.device_id(), now_unix()) {
                Ok(verified) => {
                    let stored = verified.crl();
                    (
                        serde_json::json!({
                            "ok": true,
                            "group_id": stored.group_id,
                            "root_epoch": stored.root_epoch,
                            "seq": stored.seq,
                            "revoked_devices": stored.revoked_devices,
                            "revoked_nonces": stored.revoked_nonces,
                        }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2OpenPool {
            group_id,
            mesh_routes_edges,
            relay_listen,
            listen_direct,
        } => {
            let (store, identity) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            if state.v2_pools.contains_key(&group_id) {
                return (
                    err_json(format!("v2 pool already open for {group_id}")),
                    false,
                );
            }
            let dialers: Vec<Arc<dyn PathDialer>> = vec![
                Arc::new(DirectDialer::new()),
                Arc::new(LocalDialer::new()),
                Arc::new(RelayDialer::new().with_auth(state.transport_cfg.relay_auth.clone())),
            ];
            let config = GroupPoolConfig::new(dialers)
                .with_relay_auth(state.transport_cfg.relay_auth.clone())
                .with_relay_listen(relay_listen)
                .with_mesh_routes_edges(mesh_routes_edges);
            let pool = match GroupPoolV2::open(
                store.clone(),
                Arc::new(identity.clone()),
                &group_id,
                config,
                None,
            ) {
                Ok(p) => p,
                Err(e) => return (err_json(e.to_string()), false),
            };
            let direct_endpoint =
                if let Some(addr) = listen_direct.and_then(ListenDirectArg::resolve) {
                    let listener = match DirectListener::bind(addr, None).await {
                        Ok(l) => l,
                        Err(e) => {
                            pool.close();
                            return (err_json(e.to_string()), false);
                        }
                    };
                    let ep = listener.local_endpoint();
                    if let Err(e) = pool.serve(Box::new(listener)) {
                        pool.close();
                        return (err_json(e.to_string()), false);
                    }
                    Some(ep)
                } else {
                    None
                };
            state.v2_pools.insert(group_id.clone(), pool);
            let mut resp = serde_json::json!({
                "ok": true,
                "group_id": group_id,
            });
            if let Some(ep) = direct_endpoint {
                resp["direct_endpoint"] = serde_json::Value::String(ep);
            }
            (resp, false)
        }
        PeerCmd::GroupV2Send {
            group_id,
            peer_device_id,
            cap,
            data_utf8,
            data_b64,
        } => {
            let Some(pool) = state.v2_pools.get(&group_id).cloned() else {
                return (err_json(format!("v2 pool not open for {group_id}")), false);
            };
            let payload = match decode_data_payload(data_utf8, data_b64) {
                Ok(p) => p,
                Err(e) => return (err_json(e), false),
            };
            match pool
                .send_to(&peer_device_id, cap.as_deref(), &payload)
                .await
            {
                Ok(()) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": group_id,
                        "peer_device_id": peer_device_id,
                        "delivered": true,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2Broadcast {
            group_id,
            cap,
            data_utf8,
            data_b64,
        } => {
            let Some(pool) = state.v2_pools.get(&group_id).cloned() else {
                return (err_json(format!("v2 pool not open for {group_id}")), false);
            };
            let payload = match decode_data_payload(data_utf8, data_b64) {
                Ok(p) => p,
                Err(e) => return (err_json(e), false),
            };
            match pool.broadcast(cap.as_deref(), &payload).await {
                Ok(report) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": group_id,
                        "delivered": report.delivered,
                        "offline": report.offline,
                        "failed": report.failed,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2Sync { group_id } => {
            let Some(pool) = state.v2_pools.get(&group_id).cloned() else {
                return (err_json(format!("v2 pool not open for {group_id}")), false);
            };
            match pool.sync().await {
                Ok(report) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": group_id,
                        "delivered": report.delivered,
                        "offline": report.offline,
                        "failed": report.failed,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2PushGrant {
            group_id,
            peer_device_id,
            grant,
        } => {
            let Some(pool) = state.v2_pools.get(&group_id).cloned() else {
                return (err_json(format!("v2 pool not open for {group_id}")), false);
            };
            if let Err(e) = grant.to_wire_bytes() {
                return (err_json(e.to_string()), false);
            }
            match pool.push_quorum_grant(&peer_device_id, &grant).await {
                Ok(()) => (
                    serde_json::json!({
                        "ok": true,
                        "group_id": group_id,
                        "peer_device_id": peer_device_id,
                    }),
                    false,
                ),
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2PollEvent {
            group_id,
            timeout_ms,
        } => {
            let Some(pool) = state.v2_pools.get(&group_id).cloned() else {
                return (err_json(format!("v2 pool not open for {group_id}")), false);
            };
            let wait = Duration::from_millis(timeout_ms.unwrap_or(5_000));
            let resp = match pool.poll_event(wait).await {
                Some(GroupV2Event::AppData {
                    sender_device_id,
                    payload,
                }) => serde_json::json!({
                    "ok": true,
                    "event": "app_data",
                    "group_id": group_id,
                    "sender_device_id": sender_device_id,
                    "len": payload.len(),
                    "utf8": String::from_utf8_lossy(&payload).into_owned(),
                    "data_b64": b64url_encode(&payload),
                }),
                Some(GroupV2Event::ManifestUpdated { root_epoch, seq }) => serde_json::json!({
                    "ok": true,
                    "event": "manifest_updated",
                    "group_id": group_id,
                    "root_epoch": root_epoch,
                    "seq": seq,
                }),
                Some(GroupV2Event::CrlUpdated { root_epoch, seq }) => serde_json::json!({
                    "ok": true,
                    "event": "crl_updated",
                    "group_id": group_id,
                    "root_epoch": root_epoch,
                    "seq": seq,
                }),
                Some(GroupV2Event::GrantUpdated { mode }) => serde_json::json!({
                    "ok": true,
                    "event": "grant_updated",
                    "group_id": group_id,
                    "mode": mode,
                }),
                Some(GroupV2Event::MemberJoined { device_id }) => serde_json::json!({
                    "ok": true,
                    "event": "member_joined",
                    "group_id": group_id,
                    "device_id": device_id,
                }),
                Some(GroupV2Event::MemberRevoked { device_id }) => serde_json::json!({
                    "ok": true,
                    "event": "member_revoked",
                    "group_id": group_id,
                    "device_id": device_id,
                }),
                Some(GroupV2Event::Audit(audit)) => serde_json::json!({
                    "ok": true,
                    "event": "audit",
                    "group_id": group_id,
                    "audit": ok_json(audit),
                }),
                None => serde_json::json!({
                    "ok": true,
                    "event": "timeout",
                    "group_id": group_id,
                }),
            };
            (resp, false)
        }
        PeerCmd::GroupV2Pins { group_id } => {
            let (store, _) = match require_store_and_identity(state) {
                Ok(pair) => pair,
                Err(e) => return (err_json(e), false),
            };
            let book = match store.load_group_book() {
                Ok(b) => b,
                Err(e) => return (err_json(e.to_string()), false),
            };
            match book.verified_member_pins_v2(&group_id, now_unix()) {
                Ok(verified) => {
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
                    (
                        serde_json::json!({
                            "ok": true,
                            "group_id": group_id,
                            "pins": pins,
                        }),
                        false,
                    )
                }
                Err(e) => (err_json(e.to_string()), false),
            }
        }
        PeerCmd::GroupV2ClosePool { group_id } => {
            let closed = if let Some(pool) = state.v2_pools.remove(&group_id) {
                pool.close();
                true
            } else {
                false
            };
            (
                serde_json::json!({
                    "ok": true,
                    "group_id": group_id,
                    "closed": closed,
                }),
                false,
            )
        }
        PeerCmd::Shutdown => {
            state.close_v2_pools();
            if let Some(mut session) = state.session.take() {
                let _ = session.send_close(1000, "shutdown").await;
            }
            state.shutdown_listeners();
            (serde_json::json!({ "ok": true }), true)
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (line_tx, mut line_rx) = mpsc::channel::<String>(32);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(text) => {
                    if line_tx.blocking_send(text).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut state = PeerState::new();
    let stdout = std::io::stdout();

    while let Some(line) = line_rx.recv().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (resp, should_exit) = match serde_json::from_str::<PeerCmd>(trimmed) {
            Ok(cmd) => dispatch_cmd(&mut state, cmd).await,
            Err(err) => (err_json(format!("invalid command json: {err}")), false),
        };
        let encoded = serde_json::to_string(&resp)?;
        {
            let mut out = stdout.lock();
            out.write_all(encoded.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
        if should_exit {
            break;
        }
    }

    state.shutdown_listeners();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priv01_conformance_peer_dialer_options_derives_uri_relays() {
        let ep_id: String = tendril_core::crypto::SigningKeypair::generate()
            .expect("gen signing key")
            .ed25519_public_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let private_uri = format!("iroh://{ep_id}?relay=https://127.0.0.1:8443");

        let cfg = PeerTransportConfig {
            p2p_allow_private_addrs: Some(true),
            ..PeerTransportConfig::default()
        };
        let opts = cfg
            .build_p2p_dialer_options(&private_uri, None)
            .expect("derive uri relay with allow_private_addrs");
        assert_eq!(
            opts.relay_mode,
            P2pRelayMode::Custom("https://127.0.0.1:8443/".to_owned())
        );
        assert!(!opts.resolve_pkarr);

        let default_cfg = PeerTransportConfig::default();
        assert!(
            default_cfg
                .build_p2p_dialer_options(&private_uri, None)
                .is_err()
        );
    }
}
