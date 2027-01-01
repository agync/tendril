//! Async Tokio runtime, pluggable untrusted path providers, rate limiters, and persistence.

/// The integration tests' link helpers, which unit tests share, name this crate from outside.
#[cfg(test)]
extern crate self as tendril_runtime;

pub mod accept_pump;
pub mod advertise;
pub mod announce;
pub mod driver;
pub mod error;
pub mod group;
mod hand_out;
mod held_grant;
pub mod meeting;
pub mod pair_accept;
mod peer_check;
pub mod pending_retry;
pub mod power;
pub mod provider;
pub mod providers;
pub mod rate_limit;
pub mod redact;
pub mod router;
mod session_jobs;
mod session_stream;
pub mod share_host;
pub mod store;
mod stream_slots;
#[cfg(test)]
mod test_log;
pub mod v2_driver;
pub mod wake;
pub mod wake_retry;

pub use accept_pump::{AcceptPump, PairPump, PumpNext};
pub use advertise::{
    AdvertiseInputs, AdvertiseMode, ListAddrSource, LocalAddr, LocalAddrSource, NativeAddrSource,
    NetworkSnapshot, ServedListener, SnapshotNetwork, Transport, auto_endpoints,
};
pub use announce::{
    AddressSource, AnnounceEvent, CLIENT_ROUTE_SET_INTERVAL_MS, DEFAULT_ROUTE_REFRESH_INTERVAL,
    EMPTY_SNAPSHOT_DEBOUNCE_MS, HOST_ROUTE_SET_DEBOUNCE_MS, HOST_ROUTE_SET_INTERVAL_MS,
    IngestIgnored, IngestOutcome, LastRouteSet, RefreshOutcome, RosterAccess, RouteAnnouncer,
    RouteSetLimiter, RouteSetSink, ingest_route_sets,
};
pub use driver::{
    AttemptError, CandidateFailure, ConcurrentSession, ConnectOpts, ConnectResult,
    DEFAULT_PRE_AUTH_TIMEOUT, EnrollRouteWarning, M2mEnrollOptions, M2mEnrollResult,
    PairDriveResult, PairPolicyOptions, PairPolicyResult, RecoveryRoutes, SessionDriver,
    SessionEvent, V1GroupV2Init, dial_with_policy, dial_with_policy_verified,
    drive_m2m_enroll_initiator_with_floor, drive_m2m_enroll_initiator_with_routes,
    drive_m2m_enroll_initiator_with_store, drive_pair_initiator_with_floor,
    drive_pair_initiator_with_policy, drive_pair_initiator_with_store, drive_pair_responder,
    drive_pair_responder_with_options, drive_pair_responder_with_policy,
    drive_pair_responder_with_policy_and_store, drive_pair_responder_with_store,
    pairing_path_kind_for_peer, pairing_path_kind_for_stream, pinned_pairing_floor,
};
#[allow(deprecated)]
pub use driver::{
    drive_m2m_enroll_initiator, drive_m2m_enroll_initiator_with_timeout, drive_pair_initiator,
    drive_pair_initiator_with_timeout, pairing_path_kind_for_provider,
};
pub use error::{RelayOffline, RuntimeError};
pub use group::{
    ADMIN_SESSION_IDLE_TIMEOUT, BOOTSTRAP_COMMIT_TIMEOUT, BroadcastReport,
    DEFAULT_GROUP_DIAL_BUDGET, DEFAULT_STREAM_READ_QUEUE_BYTES, EdgeCacheSweepReport,
    EdgePeerSecretCache, EdgePeerSecretEntry, EdgePromotionAction, GroupEvent, GroupFrameKind,
    GroupFrameOutcome, GroupHub, GroupPool, GroupPoolConfig, GroupPoolV2, GroupV2Event,
    GroupV2FrameKind, GroupV2FrameOutcome, GroupV2GrantSender, GroupV2InitResult, GroupV2Removal,
    GroupV2Renewal, InboundSession, MAX_ADMIN_SESSIONS, MAX_CONCURRENT_GROUP_DIALS,
    MAX_GROUPS_PER_SIGNER, MAX_LOCAL_GROUPS, MAX_PENDING_BOOTSTRAP_COMMITS, MAX_STORED_GROUPS,
    Msg1CandidateSource, Msg1MidstateCandidate, Msg1MidstateTable, TendrilStream,
    TendrilStreamConfig, VerifiedMemberPinV2, check_group_capacity, default_group_caps,
    format_rfc3339_utc, group_add_member, group_create, group_forget, group_ingest_manifest,
    group_remove_member, group_renew, group_v2_forget, group_v2_ingest_crl,
    group_v2_ingest_epoch_batch, group_v2_ingest_local_grant, group_v2_ingest_manifest,
    group_v2_init_single, group_v2_install_edge_secrets, group_v2_install_secrets,
    group_v2_prepare_and_sign_manifest, group_v2_register_pinned_genesis, group_v2_remove_member,
    group_v2_renew, group_v2_validate_proposal, handle_session_group_frame,
    handle_session_group_v2_frame, ingest_pushed_manifest, ingest_pushed_rendezvous,
    normalize_endpoint_hint,
};
pub use meeting::{
    MeetingAdmission, MeetingBudget, MeetingEvent, MeetingHost, MeetingHostOptions, MeetingIssuer,
    MeetingPairOptions, MeetingPairResult, OpenedMeeting, pair_meeting, validate_meeting_relay_url,
};
pub use pair_accept::{
    BurnExit, PairAccepted, PairAttempt, PairDrive, PairStream, accept_pair_until,
};
pub use pending_retry::{
    HOST_CONFIRM_DECOY_WINDOW, await_host_confirmation, await_host_confirmation_until,
    is_rate_limited_pending_decoy, should_retry_host_confirmation,
};
pub use power::{
    HOST_BOOK_WATCH_FALLBACK, LOW_POWER_EPOCH_OVERLAP_SECS, LOW_POWER_P2P_IDLE_TIMEOUT,
    PowerProfile,
};
pub use provider::{
    DEFAULT_WRITE_TIMEOUT, MAX_OUTER_FRAME_LEN, PathDialer, PathListener, PathReader, PathStream,
    PathWriter, PrefixedPathStream, peek_exact, recv_tendril_frame, send_tendril_frame,
    split_path_stream_fallback,
};
pub use providers::{
    BrokerDialer, BrokerListener, BrokerServerConfig, DesiredRelayV2Peer, DesiredRelayV2Set,
    DirectDialer, DirectListener, EmbeddedRelay, LocalDialer, LocalListener, LocalReachability,
    MAX_PENDING_RELAY_V2_LISTENERS, OverlayConfig, OverlayDialer, OverlayListener, OverlayMode,
    OverlayResolvedMode, PENDING_RELAY_V2_TTL_SECS, RelayClientAuth, RelayDialer, RelayListener,
    RelayListenerConfig, RelayV2Dialer, RelayV2Listener, RelayV2ListenerConfig, RelayV2ReloadFn,
    RelayV2RosterSync, RelayV2SlotOptions, active_v2_mailbox_secrets, check_relay_url,
    desired_relay_v2_mailboxes, dial_endpoint, dial_endpoint_with_auth, is_final_relay_error,
    is_loopback_host, is_metadata_or_link_local_ip, is_tailnet_ip, is_usable_v2_entry,
    lookup_v2_mailbox_secret_for_pair, lookup_v2_mailbox_secret_for_target, select_overlay_mode,
    usable_v2_mailbox_map, validate_relay_v2_url,
};
#[cfg(feature = "p2p-iroh")]
pub use providers::{
    MAX_P2P_CUSTOM_RELAYS, P2pBindAddrs, P2pDialer, P2pListener, P2pOptions, P2pRelayAuth,
    P2pRelayMode, P2pV2Dialer, P2pV2Listener, P2pV2RosterSync, P2pV2SyncPlan, TENDRIL_P2P_ALPN,
    default_p2p_dialer_port_mapping, default_p2p_listener_port_mapping, format_p2p_endpoint,
    format_p2p_endpoint_with_addrs, parse_p2p_bind_addrs, parse_p2p_endpoint,
    parse_p2p_endpoint_filtered, parse_p2p_relay_mode, parse_p2p_relay_modes,
    probe_p2p_v2_endpoint,
};
#[cfg(feature = "webrtc")]
pub use providers::{
    MAX_WEBRTC_QUEUED_BYTES, MAX_WEBRTC_SESSIONS, WEBRTC_HANDSHAKE_TIMEOUT, WebRtcActiveDialer,
    WebRtcReadHalf, WebRtcStream, WebRtcUpgradeEndpoint, WebRtcUpgradeHandle,
    WebRtcUpgradeListener, WebRtcWriteHalf,
};
pub use providers::{OverlayHelperDialer, OverlayHelperListener};
#[cfg(feature = "webtransport")]
pub use providers::{WtDialer, WtListener};
pub use rate_limit::{
    HalfOpenGuard, MAX_REFUSAL_DRAINS, PreAuthConfig, PreAuthRateLimiter, REFUSAL_LINGER,
    RefusalAudit, RefusalState,
};
pub use router::{InboundQueue, InboundRouter, RoutedInbound, recv_routed};
pub use session_stream::{SessionStream, SessionStreamConfig};
#[cfg(feature = "p2p-iroh")]
pub use share_host::ShareP2pConfig;
pub use share_host::{
    ConnectShareOptions, IssueShareOptions, MAX_DEDICATED_SHARE_P2P_ENDPOINTS,
    MAX_GUEST_SESSIONS_TOTAL, SHARE_EXPIRY_SWEEP_INTERVAL, ShareGuestPermit, ShareGuestQuota,
    ShareHostSupervisor, ShareRelayConfig, connect_share,
};
pub use store::{
    RosterStamp, StateStore, deserialize_identity_json, deserialize_identity_json_with_signer,
    serialize_identity_json, store_change_notifier, store_change_seq,
};
pub use tendril_core::SessionRoute;
pub use v2_driver::{
    ConcurrentV2Session, DEFAULT_ARGON2_ACQUIRE_TIMEOUT, DEFAULT_ARGON2_CONCURRENCY,
    DEFAULT_INITIATOR_ARGON2_PERMITS, MeetingInitiatorFailure, MeetingInitiatorOutcome,
    MeetingResponderEnv, V2_RUNG_BUDGET_FAR, V2_RUNG_BUDGET_NEAR, V2GroupV2Init, V2PairDriveResult,
    V2ResponderConfig, V2ResponderState, V2SessionDriver, WakeDialOptions,
    drive_v2_meeting_initiator, drive_v2_meeting_responder, drive_v2_pair_initiator_with_policy,
    drive_v2_pake_pair_initiator, drive_v2_pake_pair_initiator_with_store,
    drive_v2_pake_pair_initiator_with_timeout, drive_v2_pake_pair_responder,
    drive_v2_pake_pair_responder_with_options, drive_v2_pake_pair_responder_with_store,
    drive_v2_session_initiator, drive_v2_session_responder, initiator_argon2_available,
    initiator_argon2_peak, set_initiator_argon2_permits, wake_and_connect_v2_session,
    wake_and_dial_v2,
};
pub use wake::{
    APNS_JWT_REFRESH_SECS, ApnsAlert, ApnsAps, ApnsH2Auth, ApnsH2WakeProvider, ApnsOptions,
    ApnsPayload, ApnsPushMode, DEFAULT_APNS_LOC_KEY, DEFAULT_WAKE_COALESCE_INTERVAL_SECS,
    DEFAULT_WAKE_TIMEOUT, FcmAndroidConfig, FcmDataFields, FcmMessage, FcmPayload,
    HttpWakeProvider, MAX_WAKE_COALESCE_TARGETS, MAX_WAKE_ENDPOINT_URL_LEN, MAX_WAKE_PEM_BYTES,
    MemoryWakeProvider, NoopWakeProvider, ParsedWakeConfig, RecordedWake, WAKE_EPOCH_SECS,
    WAKE_TAG_LEN, WakeAdapterKind, WakeChannel, WakeCoalescer, WakeConfigSpec, WakeEnvelope,
    WakeOutcome, WakeProvider, WakeSecret, WakeTag, WakeTarget, WakeTransportSettings,
    build_wake_payload, build_wake_payload_for_target, build_wake_provider,
    build_wake_provider_with_root_certs, default_wake_root_certs, derive_epoch_wake_tag,
    validate_apns_h2_endpoint_url, validate_apns_loc_key, validate_apns_topic,
    validate_wake_endpoint_url, verify_epoch_wake_tag_window, wake_epoch, wake_epoch_start_secs,
};
pub use wake_retry::{connect_with_wake, connect_with_wake_policy};
