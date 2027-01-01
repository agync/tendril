//! Node.js N-API native addon over `tendril-core` and `tendril-runtime`.

pub mod group_v2;
pub mod meeting;
pub mod route_set;
pub mod stream;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meeting::{
    MeetingEventInfo, MeetingOpenOptions, MeetingPairOptionsInput, MeetingState, OpenedMeeting,
    PairMeetingResult,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use serde::Deserialize;
use tendril_core::crypto::{
    HYBRID_SIGNING_HASH_LEN, HYBRID_SIGNING_PUB_LEN, HybridSigningPublicKey, b64url_decode,
    b64url_decode_array, b64url_encode, compute_code_mac as core_compute_code_mac,
    device_id as core_device_id, fingerprint_device as core_fingerprint_device,
    fingerprint_host as core_fingerprint_host, pairing_sas as core_pairing_sas, random_bytes,
};
use tendril_core::error::{CoreError, RefusalReason};
use tendril_core::grants::{Grant, RevocationList, authorize_grant, canonical_json};
use tendril_core::group::GroupManifest;
use tendril_core::identity::{
    EndpointIdentity, RotationRecord, SigningKeyPin, is_valid_host_id, verify_rotation_chain,
};
use tendril_core::pairing::{
    EnrollmentPolicy, IssueOptions, PairAction, PairOutcome, PairingCodeKind, PairingConfig,
    PairingInitiator, PairingManager, PairingUri, PersistOpts, PinnedHost, RoutePolicy,
    mint_enrollment_token as core_mint_enrollment_token, pair_reject_code,
};
use tendril_core::policy::ProviderId;
use tendril_core::relay_auth::{RelayAuthRole, RelayAuthSecret, RelayTicket, origin_allowed};
use tendril_core::roster::{AnchorState, RefusalPolicy, Roster, RouteSource, StoredRoute};
use tendril_core::session::SessionCloseCode;
use tendril_core::share::{ShareAudience, ShareUri};
use tendril_core::v2::{V2PairOutcome, V2PinnedHost, canonical_relay_host};
use tendril_runtime::advertise::{AdvertiseInputs, AdvertiseMode, NetworkSnapshot, ServedListener};
use tendril_runtime::announce::{
    AddressSource, DEFAULT_ROUTE_REFRESH_INTERVAL, RosterAccess, RouteAnnouncer, RouteSetSink,
    unix_ms,
};
use tendril_runtime::driver::{
    AttemptError, ConnectOpts, PairPolicyOptions, PairPolicyResult,
    drive_pair_initiator_with_policy,
};
use tendril_runtime::provider::{DEFAULT_SESSION_WRITE_TIMEOUT, session_write_timeout_from_ms};
use tendril_runtime::providers::SkippedHint;
use tendril_runtime::providers::hints::{
    HintDialerConfig, HintDialers, RouteApplyOpts, apply_signed_route_uri, clear_peer_routes,
    peer_routes, set_peer_routes,
};
use tendril_runtime::redact::{redact_error, redact_hint, redact_json_error, redact_text};
use tendril_runtime::v2_driver::drive_v2_pair_initiator_with_policy;
use tendril_runtime::{
    AcceptPump, ApnsPushMode, BroadcastReport, BrokerDialer, BurnExit, ConcurrentSession,
    ConcurrentV2Session, ConnectShareOptions, DEFAULT_PRE_AUTH_TIMEOUT, DEFAULT_WRITE_TIMEOUT,
    DirectDialer, DirectListener, GroupEvent, GroupFrameKind, GroupFrameOutcome, GroupPool,
    GroupPoolConfig, GroupPoolV2, HalfOpenGuard, InboundRouter, IssueShareOptions, LocalDialer,
    LocalReachability, M2mEnrollOptions, MAX_OUTER_FRAME_LEN, OverlayDialer, P2pDialer,
    P2pListener, P2pOptions, P2pRelayAuth, P2pRelayMode, P2pV2RosterSync, PairAccepted,
    PairAttempt, PairDriveResult, PairPump, PairStream, PathDialer, PathListener, PathStream,
    PowerProfile, PreAuthRateLimiter, PumpNext, RelayClientAuth, RelayDialer, RelayListener,
    RelayListenerConfig, RelayV2Dialer, RelayV2ReloadFn, RelayV2RosterSync, RelayV2SlotOptions,
    RoutedInbound, RuntimeError, SessionDriver, SessionEvent, SessionStream, SessionStreamConfig,
    ShareGuestQuota, ShareHostSupervisor, ShareP2pConfig, ShareRelayConfig, StateStore,
    V2PairDriveResult, V2ResponderState, V2SessionDriver, WakeAdapterKind, WakeConfigSpec, WakeTag,
    WakeTransportSettings, accept_pair_until, await_host_confirmation_until, build_wake_provider,
    connect_share as rt_connect_share, connect_with_wake_policy, default_p2p_dialer_port_mapping,
    default_p2p_listener_port_mapping, dial_endpoint_with_auth,
    drive_m2m_enroll_initiator_with_floor, drive_m2m_enroll_initiator_with_routes,
    drive_pair_initiator_with_store, drive_pair_responder_with_policy_and_store,
    drive_pair_responder_with_store, drive_v2_pake_pair_initiator_with_store,
    drive_v2_pake_pair_initiator_with_timeout, drive_v2_pake_pair_responder_with_options,
    drive_v2_pake_pair_responder_with_store, group_add_member as rt_group_add_member,
    group_create as rt_group_create, group_ingest_manifest as rt_group_ingest_manifest,
    group_remove_member as rt_group_remove_member, handle_session_group_frame,
    lookup_v2_mailbox_secret_for_pair, lookup_v2_mailbox_secret_for_target,
    pairing_path_kind_for_stream, parse_p2p_relay_mode, parse_p2p_relay_modes,
    pinned_pairing_floor, probe_p2p_v2_endpoint, usable_v2_mailbox_map, validate_relay_v2_url,
    verify_epoch_wake_tag_window,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

fn f64_to_u64(v: f64, name: &str) -> Result<u64> {
    if !(0.0..=MAX_SAFE_INTEGER_F64).contains(&v) || v.fract() != 0.0 {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{name} must be a non-negative safe integer"),
        ));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(v as u64)
}

fn f64_to_timeout_ms(v: Option<f64>, default_ms: u64) -> Result<u64> {
    let Some(raw) = v else {
        return Ok(default_ms);
    };
    let ms = f64_to_u64(raw, "timeout_ms")?;
    if ms > u64::from(u32::MAX) {
        return Err(Error::new(
            Status::InvalidArg,
            "timeout_ms exceeds u32 maximum",
        ));
    }
    Ok(ms)
}

fn f64_to_u16(v: Option<f64>, default_val: u16, name: &str) -> Result<u16> {
    let Some(raw) = v else {
        return Ok(default_val);
    };
    let n = f64_to_u64(raw, name)?;
    u16::try_from(n)
        .map_err(|_| Error::new(Status::InvalidArg, format!("{name} must be in 0..=65535")))
}

fn f64_to_u8(v: f64, name: &str) -> Result<u8> {
    let n = f64_to_u64(v, name)?;
    u8::try_from(n)
        .map_err(|_| Error::new(Status::InvalidArg, format!("{name} must be in 0..=255")))
}

fn u64_to_f64(v: u64) -> Result<f64> {
    if v > 9_007_199_254_740_991 {
        return Err(Error::new(
            Status::GenericFailure,
            "sequence exceeds JavaScript safe integer range",
        ));
    }
    #[allow(clippy::cast_precision_loss)]
    Ok(v as f64)
}

fn lock_roster(roster: &StdMutex<Roster>) -> std::sync::MutexGuard<'_, Roster> {
    roster
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The roster handle live sessions share: the state directory and the in-memory roster they
/// write to, with the local signer, so the host's own CRL is kept.
///
/// Every read of the store folds the revocation state `roster` holds into the stored roster,
/// and every write persists it, under the roster file lock. Callers must hold `store_lock`.
/// Lock order (`tendril_runtime::announce`): store lock, roster file lock, pairing manager,
/// in-memory roster mutex.
fn session_access(
    store: Option<&Arc<StateStore>>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &EndpointIdentity,
) -> RosterAccess {
    RosterAccess::new(store.cloned(), Arc::clone(roster)).with_local_signer(
        identity.host_id(),
        identity.signing_key().public_key().clone(),
    )
}

/// Mutates the roster under the `store_lock` -> roster lock order from a Tokio worker without
/// blocking the runtime thread on file locks, then stops unusable `iroh://v2` listeners once locks
/// drop.
async fn update_roster_async<T, F>(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &Arc<EndpointIdentity>,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Roster) -> std::result::Result<T, RuntimeError> + Send + 'static,
{
    commit_roster_async(
        store,
        store_lock,
        roster,
        identity,
        p2p_v2_sync,
        relay_v2_sync,
        f,
    )
    .await
    .map_err(to_generic_err)
}

/// [`update_roster_async`] keeping the typed error.
async fn commit_roster_async<T, F>(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &Arc<EndpointIdentity>,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
    f: F,
) -> std::result::Result<T, RuntimeError>
where
    T: Send + 'static,
    F: FnOnce(&mut Roster) -> std::result::Result<T, RuntimeError> + Send + 'static,
{
    let res = if let Some(store) = store {
        let _guard = store_lock.lock().await;
        let access = session_access(Some(store), roster, identity);
        tokio::task::spawn_blocking(move || access.update(f))
            .await
            .map_err(|e| RuntimeError::Storage(e.to_string()))
            .and_then(|res| res)
    } else {
        session_access(None, roster, identity).update(f)
    };
    p2p_v2_sync.stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(roster)));
    relay_v2_sync.stop_unusable_with(|| lock_roster(roster).clone());
    res
}

/// Commits the revocations and CRLs live sessions learned in memory to the store and reloads
/// the shared roster from the result, then stops unusable `iroh://v2` and `/v2/relay` listeners
/// once locks drop. Nothing is written when the store already holds them: no `roster.json` is
/// created and an existing one keeps its mtime. Call it before any driver reads the store and
/// after any session event or driver result that can revoke.
async fn sync_roster_async(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &Arc<EndpointIdentity>,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
) -> Result<()> {
    let res = if let Some(store) = store {
        let _guard = store_lock.lock().await;
        let access = session_access(Some(store), roster, identity);
        tokio::task::spawn_blocking(move || access.commit_held_revocations().map(|_| ()))
            .await
            .map_err(to_generic_err)?
            .map_err(to_generic_err)
    } else {
        Ok(())
    };
    p2p_v2_sync.stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(roster)));
    relay_v2_sync.stop_unusable_with(|| lock_roster(roster).clone());
    res
}

fn refresh_m2m_flags(self_m2m: &AtomicBool, m2m: &AtomicBool, roster: &Roster) {
    let enabled = self_m2m.load(Ordering::Acquire)
        || roster
            .trust_anchors()
            .any(|(_, a)| a.state == AnchorState::Active);
    m2m.store(enabled, Ordering::Release);
}

fn accepted_driver<T>(next: PumpNext<T, Error>, timed_out: &'static str) -> Result<T> {
    match next {
        PumpNext::Ready(driver) => Ok(driver),
        PumpNext::Failed(err) => Err(err),
        PumpNext::TimedOut => Err(to_generic_err(timed_out)),
        PumpNext::Closed => Err(to_generic_err("listener closed")),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn as_32(bytes: &[u8], name: &str) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| {
        Error::new(
            Status::InvalidArg,
            format!("{name} must be exactly 32 bytes"),
        )
    })
}

fn parse_hybrid_signing_pub(bytes: &[u8], name: &str) -> Result<HybridSigningPublicKey> {
    if bytes.len() != HYBRID_SIGNING_PUB_LEN {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{name} must be exactly {HYBRID_SIGNING_PUB_LEN} bytes"),
        ));
    }
    HybridSigningPublicKey::from_bytes(bytes)
        .map_err(|e| to_invalid_arg(format!("invalid {name}: {e}")))
}

fn parse_signing_pin(bytes: &[u8], name: &str) -> Result<SigningKeyPin> {
    if bytes.len() == HYBRID_SIGNING_PUB_LEN {
        parse_hybrid_signing_pub(bytes, name).map(SigningKeyPin::Full)
    } else if bytes.len() == HYBRID_SIGNING_HASH_LEN {
        let mut hash = [0u8; HYBRID_SIGNING_HASH_LEN];
        hash.copy_from_slice(bytes);
        Ok(SigningKeyPin::Hash(hash))
    } else {
        Err(Error::new(
            Status::InvalidArg,
            format!("{name} must be {HYBRID_SIGNING_PUB_LEN} or {HYBRID_SIGNING_HASH_LEN} bytes"),
        ))
    }
}

fn to_generic_err(err: impl std::fmt::Display) -> Error {
    Error::new(Status::GenericFailure, redact_text(&err.to_string()))
}

fn to_invalid_arg(err: impl std::fmt::Display) -> Error {
    Error::new(Status::InvalidArg, redact_text(&err.to_string()))
}

/// The failure of a session call or connect.
///
/// An async N-API method can reject only with a napi status code, so a refusal carries its
/// stable machine code and close code in a `[tendril:CODE:CLOSE]` prefix of the message. The
/// package entry point (`index.js`) moves them to the `code` and `closeCode` properties of the
/// error and strips the prefix.
fn session_err(err: &RuntimeError, msg: String) -> Error {
    match err.refusal() {
        Some(reason) => Error::new(
            Status::GenericFailure,
            format!(
                "[tendril:{}:{}] {}",
                reason.code(),
                reason.close_code(),
                redact_text(&msg)
            ),
        ),
        None if matches!(err, RuntimeError::Stream(_)) || is_share_core_err(err) => {
            meeting::coded(err.code(), msg)
        }
        None => to_generic_err(msg),
    }
}

/// The error of a failed accept. A stream session over a limit has the code `capacity_exceeded`.
fn accept_err(err: RuntimeError) -> Error {
    match err {
        RuntimeError::CapacityExceeded(_) => meeting::runtime_err(&err),
        ref other if is_share_core_err(other) => meeting::runtime_err(other),
        other => to_generic_err(other),
    }
}

/// The error of a failed pairing or confirm. It carries the stable `code` the way a meeting
/// error does; an authenticated refusal keeps its own tag.
fn pairing_err(err: &RuntimeError) -> Error {
    match err.refusal() {
        Some(_) => session_err(err, redact_error(err)),
        None => meeting::runtime_err(err),
    }
}

/// The error of a claim the host refused. The code comes from the known wire reasons only.
fn pairing_rejected_err(error: &str) -> Error {
    meeting::coded(pair_reject_code(error), error)
}

/// The drive of a finished accept call. A timeout and a closed listener carry no code.
fn pair_accept_result<T>(
    res: std::result::Result<PairAccepted<T>, RuntimeError>,
    timed_out: &str,
) -> Result<T> {
    match res {
        Ok(PairAccepted::Done(drive)) => Ok(drive),
        Ok(PairAccepted::ListenerClosed) => Err(to_generic_err("listener closed")),
        Ok(PairAccepted::TimedOut) => Err(to_generic_err(timed_out)),
        Err(err) => Err(pairing_err(&err)),
    }
}

/// The error of a failed `grant`, with the stable code. The refusal of a dialed session is an
/// invalid argument without one.
fn grant_err(err: &RuntimeError) -> Error {
    if matches!(err, RuntimeError::Core(CoreError::NotReady(_))) {
        return to_invalid_arg("only an accepted session grants");
    }
    meeting::runtime_err(err)
}

fn rt_err(err: RuntimeError) -> Error {
    Error::new(Status::GenericFailure, redact_error(&err))
}

fn rt_invalid_arg(err: RuntimeError) -> Error {
    Error::new(Status::InvalidArg, redact_error(&err))
}

const fn is_share_core_err(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Core(
            CoreError::InvalidShareUri(_)
                | CoreError::ShareCapabilityDisallowed(_)
                | CoreError::ShareNotFound(_)
                | CoreError::ShareLimitReached
                | CoreError::ShareExpired
                | CoreError::ShareClaimLimitReached
                | CoreError::ShareDeviceKicked
        )
    )
}

fn share_core_err(err: &CoreError) -> Error {
    meeting::core_err(err)
}

fn share_rt_err(err: &RuntimeError) -> Error {
    match err.refusal() {
        Some(_) => session_err(err, redact_error(err)),
        None => meeting::runtime_err(err),
    }
}

/// An `InvalidArg` error naming the JSON error's category and position, never its input.
fn json_err(what: &str, err: &serde_json::Error) -> Error {
    Error::new(
        Status::InvalidArg,
        format!("invalid {what}: {}", redact_json_error(err)),
    )
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct TransportConfigInput {
    #[serde(alias = "relayAuthSecret")]
    relay_auth_secret: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "relayTicket")]
    relay_ticket: Option<RelayTicket>,
    #[zeroize(skip)]
    #[serde(alias = "p2pRelayMode")]
    p2p_relay_mode: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "p2pRelayUrls")]
    p2p_relay_urls: Option<Vec<String>>,
    #[zeroize(skip)]
    #[serde(alias = "p2pPkarr")]
    p2p_pkarr: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "p2pAdvertiseDirectAddrs")]
    p2p_advertise_direct_addrs: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "p2pAllowPrivateAddrs")]
    p2p_allow_private_addrs: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "p2pPortMapping")]
    p2p_port_mapping: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "p2pEphemeral")]
    p2p_ephemeral: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "p2pBindAddrs")]
    p2p_bind_addrs: Option<Vec<String>>,
    #[serde(alias = "p2pRelayAuthToken")]
    p2p_relay_auth_token: Option<String>,
    #[serde(alias = "p2pApiSecret")]
    p2p_api_secret: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "wakeUrl")]
    wake_url: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "wakeAdapter")]
    wake_adapter: Option<WakeAdapterKind>,
    #[serde(alias = "wakeSecretB64")]
    wake_secret_b64: Option<String>,
    #[serde(alias = "wakeAuthToken")]
    wake_auth_token: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "wakePreWake")]
    wake_pre_wake: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "wakeRetryDelayMs")]
    wake_retry_delay_ms: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "wakeRetryMaxDelayMs")]
    wake_retry_max_delay_ms: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "wakeMaxAttempts")]
    wake_max_attempts: Option<usize>,
    #[zeroize(skip)]
    #[serde(alias = "wakeTimeoutMs")]
    wake_timeout_ms: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "wakeCoalesceSecs")]
    wake_coalesce_secs: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "wakeApnsMode")]
    wake_apns_mode: Option<ApnsPushMode>,
    #[serde(alias = "wakeApnsTopic")]
    wake_apns_topic: Option<String>,
    #[serde(alias = "wakeApnsLocKey")]
    wake_apns_loc_key: Option<String>,
    #[serde(alias = "wakeApnsTeamId")]
    wake_apns_team_id: Option<String>,
    #[serde(alias = "wakeApnsKeyId")]
    wake_apns_key_id: Option<String>,
    #[serde(alias = "wakeApnsP8Pem")]
    wake_apns_p8_pem: Option<String>,
    #[serde(alias = "wakeApnsClientCertPem")]
    wake_apns_client_cert_pem: Option<String>,
    #[serde(alias = "wakeApnsClientKeyPem")]
    wake_apns_client_key_pem: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "relayAuthOrigins")]
    relay_auth_origins: Option<Vec<String>>,
    #[zeroize(skip)]
    advertise: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "advertisedEndpoints")]
    advertised_endpoints: Option<Vec<String>>,
    #[zeroize(skip)]
    #[serde(alias = "routePolicy")]
    route_policy: Option<String>,
    #[zeroize(skip)]
    #[serde(alias = "signRoutes")]
    sign_routes: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "powerProfile")]
    power_profile: Option<PowerProfile>,
    #[zeroize(skip)]
    #[serde(alias = "sessionWriteTimeoutMs")]
    session_write_timeout_ms: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "acceptStreams")]
    accept_streams: Option<bool>,
    #[zeroize(skip)]
    #[serde(alias = "maxStreams")]
    max_streams: Option<u64>,
    #[zeroize(skip)]
    #[serde(alias = "maxStreamsPerPeer")]
    max_streams_per_peer: Option<u64>,
}

#[derive(Clone)]
struct EndpointTransportConfig {
    relay_auth: RelayClientAuth,
    p2p_relay_mode: Option<P2pRelayMode>,
    p2p_pkarr: Option<bool>,
    p2p_advertise_direct_addrs: Option<bool>,
    p2p_allow_private_addrs: Option<bool>,
    /// `None` uses the split role defaults (`power_profile` + platform default for listeners,
    /// `false` for dialers).
    p2p_port_mapping: Option<bool>,
    p2p_ephemeral: Option<bool>,
    p2p_bind_addrs: tendril_runtime::P2pBindAddrs,
    p2p_relay_auth: Option<P2pRelayAuth>,
    wake: Option<WakeTransportSettings>,
    relay_auth_origins: Vec<String>,
    advertise: AdvertiseMode,
    advertised_endpoints: Vec<String>,
    route_policy: RoutePolicy,
    sign_routes: bool,
    power_profile: PowerProfile,
    session_write_timeout: Duration,
    accept_streams: bool,
    /// Accepted stream sessions at once: in total, and of one peer.
    stream_limits: (usize, usize),
}

/// The defaults of the runtime.
const MAX_STREAMS: u64 = 64;
const MAX_STREAMS_PER_PEER: u64 = 8;

/// `max_streams` (1 to 4096) and `max_streams_per_peer` (1 to `max_streams`).
fn stream_limits(total: Option<u64>, per_peer: Option<u64>) -> Result<(usize, usize)> {
    let total = total.unwrap_or(MAX_STREAMS);
    if !(1..=4096).contains(&total) {
        return Err(to_invalid_arg("max_streams must be 1 to 4096"));
    }
    let per_peer = per_peer.unwrap_or_else(|| MAX_STREAMS_PER_PEER.min(total));
    if !(1..=total).contains(&per_peer) {
        return Err(to_invalid_arg(
            "max_streams_per_peer must be 1 to max_streams",
        ));
    }
    let count = |n: u64| usize::try_from(n).map_err(to_invalid_arg);
    Ok((count(total)?, count(per_peer)?))
}

impl Default for EndpointTransportConfig {
    fn default() -> Self {
        Self {
            relay_auth: RelayClientAuth::default(),
            p2p_relay_mode: None,
            p2p_pkarr: None,
            p2p_advertise_direct_addrs: None,
            p2p_allow_private_addrs: None,
            p2p_port_mapping: None,
            p2p_ephemeral: None,
            p2p_bind_addrs: tendril_runtime::P2pBindAddrs::AllInterfaces,
            p2p_relay_auth: None,
            wake: None,
            relay_auth_origins: Vec::new(),
            advertise: AdvertiseMode::Auto,
            advertised_endpoints: Vec::new(),
            route_policy: RoutePolicy::AllSigned,
            sign_routes: true,
            power_profile: PowerProfile::platform_default(),
            session_write_timeout: DEFAULT_SESSION_WRITE_TIMEOUT,
            accept_streams: false,
            stream_limits: (MAX_STREAMS as usize, MAX_STREAMS_PER_PEER as usize),
        }
    }
}

impl fmt::Debug for EndpointTransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointTransportConfig")
            .field("relay_auth", &self.relay_auth)
            .field("p2p_relay_mode", &self.p2p_relay_mode)
            .field("p2p_pkarr", &self.p2p_pkarr)
            .field(
                "p2p_advertise_direct_addrs",
                &self.p2p_advertise_direct_addrs,
            )
            .field("p2p_allow_private_addrs", &self.p2p_allow_private_addrs)
            .field("p2p_port_mapping", &self.p2p_port_mapping)
            .field("p2p_ephemeral", &self.p2p_ephemeral)
            .field("p2p_bind_addrs", &self.p2p_bind_addrs)
            .field("p2p_relay_auth", &self.p2p_relay_auth)
            .field("wake", &self.wake)
            .field("relay_auth_origins", &self.relay_auth_origins)
            .field("advertise", &self.advertise)
            .field("advertised_endpoints", &self.advertised_endpoints)
            .field("route_policy", &self.route_policy)
            .field("sign_routes", &self.sign_routes)
            .field("power_profile", &self.power_profile)
            .field("session_write_timeout", &self.session_write_timeout)
            .finish()
    }
}

impl Drop for EndpointTransportConfig {
    fn drop(&mut self) {
        self.relay_auth = RelayClientAuth::None;
        self.p2p_relay_auth = None;
        self.wake = None;
    }
}

impl EndpointTransportConfig {
    fn from_input(mut input: TransportConfigInput) -> Result<Self> {
        if input.relay_auth_secret.is_some() && input.relay_ticket.is_some() {
            return Err(to_invalid_arg(
                "relay_auth_secret and relay_ticket are mutually exclusive",
            ));
        }
        if input.p2p_relay_auth_token.is_some() && input.p2p_api_secret.is_some() {
            return Err(to_invalid_arg(
                "p2p_relay_auth_token and p2p_api_secret are mutually exclusive",
            ));
        }
        if input.p2p_relay_mode.is_some() && input.p2p_relay_urls.is_some() {
            return Err(to_invalid_arg(
                "p2p_relay_mode and p2p_relay_urls are mutually exclusive",
            ));
        }

        let session_write_timeout = input
            .session_write_timeout_ms
            .map(session_write_timeout_from_ms)
            .transpose()
            .map_err(to_invalid_arg)?
            .unwrap_or(DEFAULT_SESSION_WRITE_TIMEOUT);

        let relay_auth = if let Some(sec) = input.relay_auth_secret.take().map(Zeroizing::new) {
            let trimmed = sec.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(to_invalid_arg("invalid relay_auth_secret"));
            }
            let parsed = RelayAuthSecret::from_bytes(trimmed.as_bytes())
                .map_err(|_| to_invalid_arg("invalid relay_auth_secret"))?;
            RelayClientAuth::HmacSecret(parsed)
        } else if let Some(ticket) = input.relay_ticket.take() {
            canonical_relay_host(&ticket.relay_host).map_err(to_invalid_arg)?;
            if ticket.issuer_pub.is_empty() || ticket.target_pub.is_empty() || ticket.sig.is_empty()
            {
                return Err(to_invalid_arg("relay_ticket has empty required fields"));
            }
            RelayClientAuth::Ticket(ticket)
        } else {
            RelayClientAuth::None
        };

        let p2p_bind_addrs = tendril_runtime::parse_p2p_bind_addrs(
            "p2p_bind_addrs",
            input.p2p_bind_addrs.as_deref().unwrap_or_default(),
        )
        .map_err(to_invalid_arg)?;

        let p2p_relay_mode = if let Some(ref mode_s) = input.p2p_relay_mode {
            Some(parse_p2p_relay_mode(Some(mode_s)).map_err(to_invalid_arg)?)
        } else if let Some(ref urls) = input.p2p_relay_urls {
            Some(parse_p2p_relay_modes(urls).map_err(to_invalid_arg)?)
        } else {
            None
        };

        let p2p_relay_auth =
            if let Some(tok) = input.p2p_relay_auth_token.take().map(Zeroizing::new) {
                if tok.is_empty() || tok.chars().any(char::is_control) {
                    return Err(to_invalid_arg("invalid p2p_relay_auth_token"));
                }
                Some(P2pRelayAuth::BearerToken(tok))
            } else if let Some(sec) = input.p2p_api_secret.take().map(Zeroizing::new) {
                #[cfg(feature = "p2p-iroh-services")]
                {
                    if sec.is_empty() || sec.chars().any(char::is_control) {
                        return Err(to_invalid_arg("invalid p2p_api_secret"));
                    }
                    Some(P2pRelayAuth::IrohServicesSecret(sec))
                }
                #[cfg(not(feature = "p2p-iroh-services"))]
                {
                    let _ = sec;
                    return Err(to_generic_err(
                        "tendril-node built without p2p-iroh-services feature",
                    ));
                }
            } else {
                None
            };

        if p2p_relay_auth.is_some() && matches!(p2p_relay_mode, Some(P2pRelayMode::Disabled)) {
            return Err(to_invalid_arg(
                "p2p relay auth is invalid when p2p_relay_mode is disabled",
            ));
        }

        let wake_coalesce_secs = match (input.wake_url.as_ref(), input.wake_adapter) {
            (Some(_), Some(WakeAdapterKind::ApnsH2)) => input.wake_coalesce_secs,
            (Some(_), _) => Some(input.wake_coalesce_secs.unwrap_or(0)),
            (None, _) => input.wake_coalesce_secs,
        };
        let wake_spec = WakeConfigSpec {
            wake_url: input.wake_url.take(),
            wake_adapter: input.wake_adapter.take(),
            wake_secret_b64: input.wake_secret_b64.take(),
            wake_auth_token: input.wake_auth_token.take(),
            wake_pre_wake: input.wake_pre_wake.take(),
            wake_retry_delay_ms: input.wake_retry_delay_ms.take(),
            wake_retry_max_delay_ms: input.wake_retry_max_delay_ms.take(),
            wake_max_attempts: input.wake_max_attempts.take(),
            wake_timeout_ms: input.wake_timeout_ms.take(),
            wake_coalesce_secs,
            wake_apns_mode: input.wake_apns_mode.take(),
            wake_apns_topic: input.wake_apns_topic.take(),
            wake_apns_loc_key: input.wake_apns_loc_key.take(),
            wake_apns_team_id: input.wake_apns_team_id.take(),
            wake_apns_key_id: input.wake_apns_key_id.take(),
            wake_apns_p8_pem: input.wake_apns_p8_pem.take(),
            wake_apns_client_cert_pem: input.wake_apns_client_cert_pem.take(),
            wake_apns_client_key_pem: input.wake_apns_client_key_pem.take(),
        };
        let wake = build_wake_provider(wake_spec).map_err(to_invalid_arg)?;

        let relay_auth_origins = input.relay_auth_origins.take().unwrap_or_default();
        if let Some(index) = relay_auth_origins
            .iter()
            .position(|o| !origin_allowed(o, std::slice::from_ref(o)))
        {
            return Err(to_invalid_arg(format!(
                "invalid relay_auth_origins entry #{index}: expected scheme://host[:port]"
            )));
        }
        let advertise = match input.advertise.as_deref() {
            None | Some("auto") => AdvertiseMode::Auto,
            Some("explicit") => AdvertiseMode::Explicit,
            Some(other) => {
                return Err(to_invalid_arg(format!(
                    "invalid advertise '{other}': expected 'auto' or 'explicit'"
                )));
            }
        };
        let route_policy = input
            .route_policy
            .as_deref()
            .map(str::parse::<RoutePolicy>)
            .transpose()
            .map_err(to_invalid_arg)?
            .unwrap_or_default();

        let power_profile = input
            .power_profile
            .unwrap_or_else(PowerProfile::platform_default);
        Ok(Self {
            relay_auth,
            p2p_relay_mode,
            p2p_pkarr: input.p2p_pkarr,
            p2p_advertise_direct_addrs: input.p2p_advertise_direct_addrs,
            p2p_allow_private_addrs: input.p2p_allow_private_addrs,
            p2p_port_mapping: input.p2p_port_mapping,
            p2p_ephemeral: input.p2p_ephemeral,
            p2p_bind_addrs,
            p2p_relay_auth,
            wake,
            relay_auth_origins,
            advertise,
            advertised_endpoints: input.advertised_endpoints.take().unwrap_or_default(),
            route_policy,
            sign_routes: input.sign_routes.unwrap_or(true),
            power_profile,
            session_write_timeout,
            accept_streams: input.accept_streams.unwrap_or(false),
            stream_limits: stream_limits(input.max_streams, input.max_streams_per_peer)?,
        })
    }

    fn effective_listener_port_mapping(&self) -> bool {
        self.p2p_port_mapping.unwrap_or_else(|| {
            self.power_profile.p2p_port_mapping_default() && default_p2p_listener_port_mapping()
        })
    }

    fn effective_dialer_port_mapping(&self) -> bool {
        self.p2p_port_mapping
            .unwrap_or_else(default_p2p_dialer_port_mapping)
    }

    /// The dialer set behind policy pairing and Day-2 connects. `relay_host` is the expected
    /// relay challenge host for an explicit operator relay endpoint; for an explicit `iroh://`
    /// endpoint it also selects the Iroh relay mode when none is configured.
    fn hint_dialers(
        &self,
        relay_host: Option<&str>,
        operator_endpoint: Option<&str>,
    ) -> std::result::Result<Arc<HintDialers>, RuntimeError> {
        let host = relay_host.map(str::trim).filter(|s| !s.is_empty());
        let mut p2p_relay_mode = self.p2p_relay_mode.clone();
        if p2p_relay_mode.is_none() && operator_endpoint.is_some_and(|e| e.starts_with("iroh://")) {
            if let Some(spec) = host {
                p2p_relay_mode = Some(parse_p2p_relay_mode(Some(spec))?);
            } else if std::env::var("TENDRIL_P2P_LOCAL").as_deref() == Ok("1") {
                p2p_relay_mode = Some(P2pRelayMode::Disabled);
            }
        }
        Ok(Arc::new(HintDialers::new(HintDialerConfig {
            relay_auth: self.relay_auth.clone(),
            relay_expected_host: host.map(ToOwned::to_owned),
            p2p_relay_mode: p2p_relay_mode.unwrap_or(P2pRelayMode::N0Public),
            p2p_relay_auth: self.p2p_relay_auth.clone(),
            p2p_allow_private_addrs: self.p2p_allow_private_addrs.unwrap_or(false),
            p2p_pkarr: self.p2p_pkarr,
            p2p_port_mapping: self.effective_dialer_port_mapping(),
            p2p_bind_addrs: self.p2p_bind_addrs.clone(),
            ..HintDialerConfig::default().with_power_profile(self.power_profile)
        })))
    }

    fn build_p2p_listener_options(
        &self,
        relay_mode_override: Option<&str>,
    ) -> std::result::Result<P2pOptions, RuntimeError> {
        let mode = match relay_mode_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_p2p_relay_mode(Some(raw))?,
            None => self
                .p2p_relay_mode
                .clone()
                .unwrap_or(P2pRelayMode::N0Public),
        };
        let mut opts = if self.p2p_ephemeral == Some(true) {
            P2pOptions::for_ephemeral_listener(mode)
        } else {
            P2pOptions::for_listener(mode)
        };
        if let Some(pkarr) = self.p2p_pkarr {
            opts = opts.with_publish_pkarr(pkarr).with_resolve_pkarr(pkarr);
        }
        if let Some(adv) = self.p2p_advertise_direct_addrs {
            opts = opts.with_advertise_direct_addrs(adv);
        }
        if let Some(allow_priv) = self.p2p_allow_private_addrs {
            opts = opts.with_allow_private_addrs(allow_priv);
        }
        opts = opts.with_relay_auth(self.p2p_relay_auth.clone());
        Ok(self.with_p2p_listener_net(opts))
    }

    fn build_p2p_v2_listener_options(
        &self,
        relay_mode_override: Option<&str>,
    ) -> std::result::Result<P2pOptions, RuntimeError> {
        let mode = match relay_mode_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_p2p_relay_mode(Some(raw))?,
            None => self
                .p2p_relay_mode
                .clone()
                .unwrap_or(P2pRelayMode::N0Public),
        };
        let mut opts = P2pOptions::for_v2_listener(mode);
        if let Some(allow_priv) = self.p2p_allow_private_addrs {
            opts = opts.with_allow_private_addrs(allow_priv);
        }
        opts = opts.with_relay_auth(self.p2p_relay_auth.clone());
        Ok(self.with_p2p_listener_net(opts))
    }

    /// Applies listener `p2p_port_mapping` (power-profile + platform default when unset) and
    /// `p2p_bind_addrs` to `opts`.
    fn with_p2p_listener_net(&self, opts: P2pOptions) -> P2pOptions {
        opts.with_port_mapping(self.effective_listener_port_mapping())
            .with_bind_addrs(self.p2p_bind_addrs.clone())
    }

    /// Applies dialer `p2p_port_mapping` (default `false` when unset) and `p2p_bind_addrs` to `opts`.
    fn with_p2p_dialer_net(&self, opts: P2pOptions) -> P2pOptions {
        opts.with_port_mapping(self.effective_dialer_port_mapping())
            .with_bind_addrs(self.p2p_bind_addrs.clone())
    }

    fn build_p2p_dialer_options(
        &self,
        endpoint: &str,
        relay_host: Option<&str>,
    ) -> std::result::Result<P2pOptions, RuntimeError> {
        let explicit_mode = if let Some(ref m) = self.p2p_relay_mode {
            Some(m.clone())
        } else if let Some(spec) = relay_host.map(str::trim).filter(|s| !s.is_empty()) {
            Some(parse_p2p_relay_mode(Some(spec))?)
        } else if std::env::var("TENDRIL_P2P_LOCAL").as_deref() == Ok("1") {
            Some(P2pRelayMode::Disabled)
        } else {
            None
        };
        let allow_private = self.p2p_allow_private_addrs.unwrap_or(false);
        let mut opts = P2pOptions::for_endpoint(endpoint, explicit_mode, allow_private)?;
        if let Some(pkarr) = self.p2p_pkarr {
            opts = opts.with_resolve_pkarr(pkarr);
        }
        Ok(self.with_p2p_dialer_net(opts.with_relay_auth(self.p2p_relay_auth.clone())))
    }

    /// Options for the shared group `P2pDialer`, present only when a relay mode is configured
    /// explicitly (or `TENDRIL_P2P_LOCAL=1`). Other p2p settings never imply public relays.
    fn build_p2p_group_options(&self) -> Option<P2pOptions> {
        P2pOptions::for_group_dialer(
            self.p2p_relay_mode.clone(),
            std::env::var("TENDRIL_P2P_LOCAL").as_deref() == Ok("1"),
            self.p2p_pkarr,
            self.p2p_allow_private_addrs,
            self.p2p_relay_auth.clone(),
        )
        .map(|opts| self.with_p2p_dialer_net(opts))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodePinnedHostInput {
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

fn parse_signing_pin_b64(encoded: &str) -> std::result::Result<SigningKeyPin, String> {
    let bytes = b64url_decode(encoded).map_err(|e| e.to_string())?;
    parse_signing_pin(&bytes, "signing_pin").map_err(|e| e.reason)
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

async fn dial_endpoint_v2_with_options(
    endpoint: &str,
    relay_host: Option<&str>,
    cfg: &EndpointTransportConfig,
    v2_mailbox_secret: Option<[u8; 32]>,
) -> std::result::Result<Box<dyn PathStream>, RuntimeError> {
    let normalized_host = relay_host.map(str::trim).filter(|s| !s.is_empty());
    if endpoint.starts_with("iroh://") {
        let opts = cfg.build_p2p_dialer_options(endpoint, normalized_host)?;
        let dialer = P2pDialer::bind_with_options(opts).await?;
        return match dialer.dial(endpoint).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                dialer.close().await;
                Err(err)
            }
        };
    }
    if let Some(secret) = v2_mailbox_secret {
        let mut dialer = RelayV2Dialer::new(secret).with_auth(cfg.relay_auth.clone());
        if let Some(host) = normalized_host {
            dialer = dialer.with_expected_host(host);
        }
        return dialer.dial(endpoint).await;
    }
    dial_endpoint_with_auth(endpoint, normalized_host, cfg.relay_auth.clone()).await
}

async fn drive_v1_pair_initiator_with_roster_floors(
    stream: &mut dyn PathStream,
    identity: &EndpointIdentity,
    device_name: String,
    device_kind: String,
    code: String,
    roster: &Roster,
) -> std::result::Result<PairOutcome, RuntimeError> {
    let mut machine = PairingInitiator::new_with_min_wire_version(
        identity,
        device_name,
        device_kind,
        code,
        None,
        tendril_core::WIRE_VERSION,
        None,
    )?
    .with_roster_floors(roster);
    timeout(DEFAULT_PRE_AUTH_TIMEOUT, async {
        let init_actions = machine.start()?;
        let mut should_close = false;
        for action in init_actions {
            match action {
                PairAction::WriteBytes(bytes) => {
                    for chunk in bytes.chunks(MAX_OUTER_FRAME_LEN) {
                        stream.send_chunk(chunk).await?;
                    }
                }
                PairAction::SasReady { .. } => {}
                PairAction::Completed(outcome) => return Ok(outcome),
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
            let n = stream.recv_chunk(&mut buf).await?;
            if n == 0 {
                return Err(RuntimeError::Closed);
            }
            let actions = machine.feed_bytes(&buf[..n])?;
            let mut completed = None;
            let mut close_now = false;
            for action in actions {
                match action {
                    PairAction::WriteBytes(bytes) => {
                        for chunk in bytes.chunks(MAX_OUTER_FRAME_LEN) {
                            stream.send_chunk(chunk).await?;
                        }
                    }
                    PairAction::SasReady { .. } => {}
                    PairAction::Completed(outcome) => completed = Some(outcome),
                    PairAction::CloseTransport(_) => close_now = true,
                }
            }
            if close_now {
                let _ = stream.close().await;
            }
            if let Some(outcome) = completed {
                return Ok(outcome);
            }
        }
    })
    .await
    .map_err(|_| RuntimeError::Timeout("pre-auth pairing handshake timed out"))?
}

#[napi]
pub fn device_id(static_pub: Buffer) -> Result<String> {
    Ok(core_device_id(&as_32(static_pub.as_ref(), "static_pub")?))
}

#[napi]
pub fn fingerprint_host(static_pub: Buffer) -> Result<String> {
    Ok(core_fingerprint_host(&as_32(
        static_pub.as_ref(),
        "static_pub",
    )?))
}

#[napi]
pub fn fingerprint_device(static_pub: Buffer) -> Result<String> {
    Ok(core_fingerprint_device(&as_32(
        static_pub.as_ref(),
        "static_pub",
    )?))
}

#[napi]
pub fn pairing_sas(handshake_hash: Buffer) -> Result<String> {
    Ok(core_pairing_sas(&as_32(
        handshake_hash.as_ref(),
        "handshake_hash",
    )?))
}

#[napi]
pub async fn compute_code_mac(code: String, handshake_hash: Buffer) -> Result<Buffer> {
    let hh = as_32(handshake_hash.as_ref(), "handshake_hash")?;
    let mac = tokio::task::spawn_blocking(move || core_compute_code_mac(&code, &hh))
        .await
        .map_err(to_generic_err)?
        .map_err(to_generic_err)?;
    Ok(Buffer::from(mac.to_vec()))
}

#[napi]
pub fn verify_rotation_chain_json(
    pinned_signing_b64: String,
    pinned_static_b64: String,
    pinned_seq: f64,
    chain_json: String,
    cur_static_b64: String,
    cur_signing_b64: String,
) -> Result<f64> {
    let pinned_seq_u64 = f64_to_u64(pinned_seq, "pinned_seq")?;
    let psig = HybridSigningPublicKey::from_b64url(&pinned_signing_b64).map_err(to_generic_err)?;
    let pstat = b64url_decode_array::<32>(&pinned_static_b64).map_err(to_generic_err)?;
    let cstat = b64url_decode_array::<32>(&cur_static_b64).map_err(to_generic_err)?;
    let csig = HybridSigningPublicKey::from_b64url(&cur_signing_b64).map_err(to_generic_err)?;
    let chain: Vec<RotationRecord> =
        serde_json::from_str(&chain_json).map_err(|e| json_err("chain_json", &e))?;
    let seq = verify_rotation_chain(&psig, &pstat, pinned_seq_u64, &chain, &cstat, &csig)
        .map_err(to_generic_err)?;
    u64_to_f64(seq)
}

#[napi]
pub fn verify_grant_json(
    grant_json: String,
    issuer_keys_json: String,
    expected_subject: String,
    expected_root_issuer: String,
    requested_cap: String,
    now_unix_secs: f64,
    crl_json: Option<String>,
) -> Result<bool> {
    let now_u64 = f64_to_u64(now_unix_secs, "now_unix_secs")?;
    let grant: Grant = serde_json::from_str(&grant_json).map_err(|e| json_err("grant_json", &e))?;
    let key_map_raw: HashMap<String, String> =
        serde_json::from_str(&issuer_keys_json).map_err(|e| json_err("issuer_keys_json", &e))?;
    let mut key_map = HashMap::with_capacity(key_map_raw.len());
    for (id, b64) in key_map_raw {
        let k = HybridSigningPublicKey::from_b64url(&b64).map_err(to_generic_err)?;
        key_map.insert(id, k);
    }
    let crl: Option<RevocationList> = match crl_json {
        Some(s) if !s.is_empty() => {
            Some(serde_json::from_str(&s).map_err(|e| json_err("crl_json", &e))?)
        }
        _ => None,
    };
    let (res, _) = authorize_grant(
        Some(&grant),
        &expected_subject,
        &expected_root_issuer,
        &requested_cap,
        now_u64,
        crl.as_ref(),
        |id| key_map.get(id).cloned(),
    );
    Ok(res.is_ok())
}

#[napi]
pub fn verify_wake_tag(
    wake_secret: Buffer,
    wake_tag_b64: String,
    now_unix_secs: f64,
) -> Result<bool> {
    let secret = Zeroizing::new(as_32(wake_secret.as_ref(), "wake_secret")?);
    let now_u64 = f64_to_u64(now_unix_secs, "now_unix_secs")?;
    let tag = WakeTag::from_b64url(&wake_tag_b64).map_err(to_invalid_arg)?;
    Ok(verify_epoch_wake_tag_window(&secret, &tag, now_u64))
}

/// Parses a `tendril://share` URI (raw or fragment-wrapped) and returns redacted JSON omitting `sk`.
#[napi(js_name = "parseShareUri")]
pub fn parse_share_uri(uri: String) -> Result<String> {
    let parsed = ShareUri::parse(&uri).map_err(|e| share_core_err(&e))?;
    parsed.to_redacted_json().map_err(|e| share_core_err(&e))
}

/// Arguments of one Day-2 connect.
#[derive(Default)]
struct ConnectArgs {
    wire: u8,
    endpoint: Option<String>,
    grant: Option<Grant>,
    recovery_uri: Option<String>,
    replace_routes: bool,
    policy: Option<RoutePolicy>,
    relay_host: Option<String>,
    idle_timeout: Option<Duration>,
    skip_held_grant: bool,
    stream: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ConnectOptionsInput {
    wire: Option<u8>,
    grant: Option<Grant>,
    #[serde(alias = "skipHeldGrant")]
    skip_held_grant: Option<bool>,
    endpoint: Option<String>,
    #[serde(alias = "recoveryUri")]
    recovery_uri: Option<String>,
    #[serde(alias = "replaceRoutes")]
    replace_routes: Option<bool>,
    #[serde(alias = "routePolicy")]
    route_policy: Option<String>,
    #[serde(alias = "relayHost")]
    relay_host: Option<String>,
    #[serde(alias = "idleTimeoutMs")]
    idle_timeout_ms: Option<u64>,
    stream: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IssueUriOptions {
    kind: Option<String>,
    host_name: Option<String>,
    sign_routes: Option<bool>,
    #[serde(alias = "includeExp")]
    include_exp: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PairUriOptions {
    route_policy: Option<String>,
    save_route: Option<bool>,
    endpoint: Option<String>,
    code: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ApplyRouteOptions {
    replace_routes: Option<bool>,
    route_policy: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareIssueOptionsInput {
    caps: Vec<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default, alias = "ttlSecs")]
    ttl_secs: Option<u64>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default, alias = "maxDevices")]
    max_devices: Option<u8>,
    #[serde(default, alias = "subjectB64")]
    subject_b64: Option<String>,
    #[serde(default, alias = "maxConcurrent")]
    max_concurrent: Option<u16>,
    #[serde(default, alias = "hostName")]
    host_name: Option<String>,
    #[serde(default, alias = "advertiseLocal")]
    advertise_local: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ShareConnectOptionsInput {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default, alias = "anchorSigningPubB64")]
    anchor_signing_pub_b64: Option<String>,
    #[serde(default, alias = "anchorGrantJson")]
    anchor_grant_json: Option<String>,
    #[serde(default, alias = "idleTimeoutMs")]
    idle_timeout_ms: Option<u64>,
    #[serde(default, alias = "ephemeralIdentity")]
    ephemeral_identity: Option<bool>,
}

fn parse_share_audience(
    audience: Option<&str>,
    max_devices: Option<u8>,
    subject_b64: Option<&str>,
) -> std::result::Result<ShareAudience, CoreError> {
    match audience.unwrap_or("any") {
        "any" => {
            if max_devices.is_some() {
                return Err(CoreError::InvalidShareUri(
                    "max_devices is only valid for claim audience".into(),
                ));
            }
            if subject_b64.is_some() {
                return Err(CoreError::InvalidShareUri(
                    "subject_b64 is forbidden for any audience".into(),
                ));
            }
            Ok(ShareAudience::Any)
        }
        "claim" => {
            if subject_b64.is_some() {
                return Err(CoreError::InvalidShareUri(
                    "subject_b64 is forbidden for claim audience".into(),
                ));
            }
            let aud = ShareAudience::Claim {
                max_devices: max_devices.unwrap_or(1),
            };
            aud.validate()?;
            Ok(aud)
        }
        "device" => {
            if max_devices.is_some() {
                return Err(CoreError::InvalidShareUri(
                    "max_devices is only valid for claim audience".into(),
                ));
            }
            let raw = subject_b64.ok_or_else(|| {
                CoreError::InvalidShareUri("device audience requires subject_b64".into())
            })?;
            let static_pub = b64url_decode_array::<32>(raw)
                .map_err(|_| CoreError::InvalidShareUri("invalid device subject_b64".into()))?;
            let aud = ShareAudience::Device { static_pub };
            aud.validate()?;
            Ok(aud)
        }
        "anchor" => {
            if max_devices.is_some() {
                return Err(CoreError::InvalidShareUri(
                    "max_devices is only valid for claim audience".into(),
                ));
            }
            let raw = subject_b64.ok_or_else(|| {
                CoreError::InvalidShareUri("anchor audience requires subject_b64".into())
            })?;
            let signing_pub_hash = b64url_decode_array::<32>(raw)
                .map_err(|_| CoreError::InvalidShareUri("invalid anchor subject_b64".into()))?;
            Ok(ShareAudience::Anchor { signing_pub_hash })
        }
        _ => Err(CoreError::InvalidShareUri("unknown audience".into())),
    }
}

/// Parses an optional JSON options object; `None` and `""` mean all defaults.
fn parse_options<T: serde::de::DeserializeOwned + Default>(
    raw: Option<&str>,
    name: &str,
) -> Result<T> {
    match raw.filter(|s| !s.trim().is_empty()) {
        None => Ok(T::default()),
        Some(s) => serde_json::from_str(s).map_err(|e| json_err(name, &e)),
    }
}

fn parse_grant(grant_json: Option<&str>) -> Result<Option<Grant>> {
    match grant_json {
        Some(s) if !s.is_empty() => Ok(Some(
            serde_json::from_str(s).map_err(|e| json_err("grant_json", &e))?,
        )),
        _ => Ok(None),
    }
}

fn parse_route_policy(raw: Option<&str>, default: RoutePolicy) -> Result<RoutePolicy> {
    raw.filter(|s| !s.is_empty())
        .map_or(Ok(default), str::parse::<RoutePolicy>)
        .map_err(to_invalid_arg)
}

const fn code_kind_name(kind: PairingCodeKind) -> &'static str {
    match kind {
        PairingCodeKind::Lan2Group => "lan",
        PairingCodeKind::Remote3Group => "remote",
    }
}

fn routes_json_array(routes: &[StoredRoute]) -> serde_json::Value {
    routes
        .iter()
        .map(|r| serde_json::json!({ "hint": r.hint, "source": r.source.as_str() }))
        .collect()
}

fn skip_reason_name(skipped: &SkippedHint) -> String {
    serde_json::to_value(skipped.reason)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

/// One policy connect over the chosen wire.
async fn policy_connect(
    wire: u8,
    identity: &Arc<EndpointIdentity>,
    target: &str,
    access: &RosterAccess,
    opts: ConnectOpts,
) -> std::result::Result<(SessionBackend, String), AttemptError> {
    if wire == 2 {
        V2SessionDriver::connect_with_policy_and_store(Arc::clone(identity), target, access, opts)
            .await
            .map(|r| {
                (
                    SessionBackend::V2(Arc::new(r.session.into_concurrent())),
                    r.route.addr,
                )
            })
    } else {
        SessionDriver::connect_with_policy_and_store(Arc::clone(identity), target, access, opts)
            .await
            .map(|r| {
                (
                    SessionBackend::V1(Arc::new(r.session.into_concurrent())),
                    r.route.addr,
                )
            })
    }
}

/// Folds an exhausted attempt into one error: the most severe cause, then the hints that were
/// never dialed and each candidate's failure. `committed` means the pairing code may be spent.
fn attempt_err(err: AttemptError) -> Error {
    let msg = attempt_message(&err);
    session_err(&err.error, msg)
}

/// The text of [`attempt_err`] without its typing, for callers that have no refusal to report.
fn attempt_message(err: &AttemptError) -> String {
    use std::fmt::Write as _;
    let mut msg = redact_error(&err.error);
    if err.committed {
        msg.push_str("; committed: the pairing code may be spent");
    }
    if !err.skipped.is_empty() {
        let list: Vec<String> = err
            .skipped
            .iter()
            .map(|s| format!("{} ({})", redact_hint(&s.hint), skip_reason_name(s)))
            .collect();
        let _ = write!(msg, "; skipped: {}", list.join(", "));
    }
    if !err.failures.is_empty() {
        let list: Vec<String> = err
            .failures
            .iter()
            .map(|f| {
                format!(
                    "{} [{}]: {}",
                    redact_hint(&f.hint),
                    f.provider.as_str(),
                    redact_error(&f.error)
                )
            })
            .collect();
        let _ = write!(msg, "; candidates: {}", list.join("; "));
    }
    msg
}

/// The identity fields of a Wire v1 pairing outcome, or the rejection text.
fn pair_outcome_json_v1(outcome: &PairOutcome) -> std::result::Result<serde_json::Value, String> {
    match outcome {
        PairOutcome::InitiatorPending {
            device_id,
            host_id,
            pairing_sas,
            host_pin_verified,
            ..
        } => Ok(serde_json::json!({
            "device_id": device_id,
            "host_id": host_id,
            "sas": pairing_sas,
            "status": if *host_pin_verified { "active" } else { "pending" },
            "host_confirmed": host_pin_verified,
        })),
        PairOutcome::Rejected { error } => Err(error.clone()),
        _ => Err("unexpected pairing outcome".to_owned()),
    }
}

/// The identity fields of a Wire v2 pairing outcome, or the rejection text.
fn pair_outcome_json_v2(outcome: &V2PairOutcome) -> std::result::Result<serde_json::Value, String> {
    match outcome {
        V2PairOutcome::InitiatorPending {
            device_id,
            host_id,
            pairing_sas,
            host_pin_verified,
            ..
        } => Ok(serde_json::json!({
            "device_id": device_id,
            "host_id": host_id,
            "sas": pairing_sas,
            "status": if *host_pin_verified { "active" } else { "pending" },
            "host_confirmed": host_pin_verified,
        })),
        V2PairOutcome::Rejected { error } => Err(error.clone()),
        V2PairOutcome::ResponderPending { .. } => Err("unexpected responder outcome".to_owned()),
    }
}

/// The route report of a policy pairing, shared by both wires.
struct PairReport {
    provider: &'static str,
    endpoint: String,
    committed: bool,
    route_check: &'static str,
    routes_persisted: Vec<StoredRoute>,
    routes_reason: Option<&'static str>,
    skipped: Vec<SkippedHint>,
}

impl PairReport {
    fn from_result<D>(res: &PairPolicyResult<D>) -> Self {
        Self {
            provider: res.route.provider.as_str(),
            endpoint: res.route.addr.clone(),
            committed: res.committed,
            route_check: res.route_check.as_str(),
            routes_persisted: res.routes_persisted.clone(),
            routes_reason: res.routes_reason,
            skipped: res.skipped.clone(),
        }
    }

    fn merge_into(self, json: &mut serde_json::Value) {
        json["provider"] = serde_json::json!(self.provider);
        json["endpoint"] = serde_json::json!(self.endpoint);
        json["committed"] = serde_json::json!(self.committed);
        json["route_check"] = serde_json::json!(self.route_check);
        json["routes_persisted"] = routes_json_array(&self.routes_persisted);
        json["routes_reason"] = serde_json::json!(self.routes_reason);
        json["skipped"] = serde_json::json!(self.skipped);
    }
}

/// What a hosting endpoint advertises and the `RouteAnnouncer` built from it (created on first
/// use: pairing URI issuance, a route refresh, or an accepted session whose client opted in).
struct AnnouncerSlot {
    identity: Arc<EndpointIdentity>,
    access: RosterAccess,
    transport_cfg: Arc<StdMutex<EndpointTransportConfig>>,
    served_endpoints: StdMutex<Vec<String>>,
    served_listeners: StdMutex<Vec<ServedListener>>,
    announcer: StdMutex<AnnouncerState>,
    external_monitor: AtomicBool,
    /// Publishes `configureTransportsJson` started on blocking threads and nobody awaited yet.
    pending_publishes: StdMutex<Vec<JoinHandle<()>>>,
}

/// The announcer slot's life cycle. `Closed` is terminal: closing the endpoint ends the timer
/// and nothing (an accept that raced the close, a later refresh) can start another one.
enum AnnouncerState {
    Idle,
    Running(Arc<RouteAnnouncer>, JoinHandle<()>),
    Closed,
}

impl AnnouncerSlot {
    fn inputs(&self) -> AdvertiseInputs {
        let cfg = self
            .transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AdvertiseInputs {
            mode: cfg.advertise,
            served_endpoints: self
                .served_endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            listeners: self
                .served_listeners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            advertised_endpoints: cfg.advertised_endpoints.clone(),
        }
    }

    fn existing(&self) -> Option<Arc<RouteAnnouncer>> {
        match &*self
            .announcer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AnnouncerState::Running(announcer, _) => Some(Arc::clone(announcer)),
            AnnouncerState::Idle | AnnouncerState::Closed => None,
        }
    }

    /// The live announcer, created with its 60 s timer on first use; fails once the endpoint is
    /// closed. Must run inside the Tokio runtime (every caller is an async N-API method).
    fn announcer(&self) -> Result<Arc<RouteAnnouncer>> {
        let mut guard = self
            .announcer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            AnnouncerState::Running(announcer, _) => return Ok(Arc::clone(announcer)),
            AnnouncerState::Closed => {
                return Err(to_generic_err("endpoint is closed"));
            }
            AnnouncerState::Idle => {}
        }
        let announcer = Arc::new(RouteAnnouncer::new(
            (*self.identity).clone(),
            self.access.clone(),
            self.inputs(),
            AddressSource::platform_default(),
        ));
        announcer.set_external_monitor(self.external_monitor.load(Ordering::Acquire));
        let timer = announcer.spawn(Some(DEFAULT_ROUTE_REFRESH_INTERVAL));
        *guard = AnnouncerState::Running(Arc::clone(&announcer), timer);
        Ok(announcer)
    }

    fn set_external_monitor(&self, active: bool) -> Result<()> {
        self.external_monitor.store(active, Ordering::Release);
        let guard = self
            .announcer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            AnnouncerState::Closed => Err(to_generic_err("endpoint is closed")),
            AnnouncerState::Running(announcer, _) => {
                announcer.set_external_monitor(active);
                Ok(())
            }
            AnnouncerState::Idle => Ok(()),
        }
    }

    fn served_endpoints_snapshot(&self) -> Vec<String> {
        self.served_endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Re-reads the advertising inputs into a live announcer and publishes them.
    fn inputs_changed(&self) {
        if let Some(announcer) = self.existing() {
            announcer.set_inputs(self.inputs());
            // A failed publish (for example an exhausted sequence) surfaces on the next issuance.
            let _ = announcer.publish(unix_ms());
        }
    }

    /// Applies the current inputs to a live announcer at once, so a call that follows never
    /// publishes stale ones, and starts the publish on a blocking thread (it waits on the state
    /// directory lock, so it never runs on the JS thread). The handle is kept: the next
    /// issuance, refresh or [`Self::settle`] waits for it. A failed publish (for example an
    /// exhausted sequence) is not an error of the configuration call, as in Python; the
    /// issuance or refresh that follows publishes again and reports it.
    fn publish_detached(&self) {
        let Some(announcer) = self.existing() else {
            return;
        };
        announcer.set_inputs(self.inputs());
        let handle = within_runtime_if_available(move || {
            tokio::task::spawn_blocking(move || {
                let _ = announcer.publish(unix_ms());
            })
        });
        let mut pending = self
            .pending_publishes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.retain(|h| !h.is_finished());
        pending.push(handle);
    }

    /// Waits for every publish [`Self::publish_detached`] started.
    async fn settle(&self) {
        let pending = std::mem::take(
            &mut *self
                .pending_publishes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for handle in pending {
            let _ = handle.await;
        }
    }

    /// [`Self::inputs_changed`] on a blocking thread: publishing waits on the state directory
    /// lock, which must never park a Tokio worker.
    async fn inputs_changed_async(self: &Arc<Self>) {
        let slot = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || slot.inputs_changed()).await;
    }

    async fn record_served(self: &Arc<Self>, endpoint: &str, listener: Option<ServedListener>) {
        self.served_endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(endpoint.to_owned());
        if let Some(l) = listener {
            self.served_listeners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(l);
        }
        self.inputs_changed_async().await;
    }

    /// Ends the timer for good: the slot never creates another announcer.
    fn stop(&self) {
        let previous = std::mem::replace(
            &mut *self
                .announcer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            AnnouncerState::Closed,
        );
        if let AnnouncerState::Running(_, timer) = previous {
            timer.abort();
        }
    }
}

#[derive(Clone)]
struct P2pV2SyncCtx {
    roster: Arc<StdMutex<Roster>>,
    router: Arc<InboundRouter>,
    sync: Arc<P2pV2RosterSync>,
    relay_sync: Arc<RelayV2RosterSync>,
}

impl P2pV2SyncCtx {
    async fn try_sync_async(&self, new_dynamic_opts: Option<P2pOptions>) -> Result<Option<String>> {
        let Some(plan) = self
            .sync
            .prepare_sync_with(
                || usable_v2_mailbox_map(&lock_roster(&self.roster)),
                new_dynamic_opts,
            )
            .map_err(to_generic_err)?
        else {
            return Ok(None);
        };
        let handle = tokio::runtime::Handle::current();
        self.sync
            .bind_missing(plan, &self.router, &handle)
            .await
            .map_err(to_generic_err)
    }

    async fn sync_listeners_async(&self) {
        let _ = self.try_sync_async(None).await;
        self.relay_sync.notify();
    }

    fn sync_listeners_blocking(&self) {
        self.relay_sync.notify();
        let Ok(Some(plan)) = self
            .sync
            .prepare_sync_with(|| usable_v2_mailbox_map(&lock_roster(&self.roster)), None)
        else {
            return;
        };
        if plan.is_empty() {
            return;
        }
        let ctx = self.clone();
        within_runtime_if_available(move || {
            tokio::spawn(async move {
                let handle = tokio::runtime::Handle::current();
                let _ = ctx.sync.bind_missing(plan, &ctx.router, &handle).await;
            });
        });
    }
}

/// A peer or trust anchor that `revokePeer` revoked beside the named peer.
#[napi(object)]
pub struct AlsoRevoked {
    pub id: String,
    /// Chosen by the peer: untrusted display text.
    pub name: String,
    /// `"peer"` or `"trust_anchor"`.
    pub kind: String,
    /// `"same_static_key"` or `"same_signing_key"`.
    pub reason: String,
}

#[napi]
pub struct Endpoint {
    store: Option<Arc<StateStore>>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<EndpointIdentity>,
    roster: Arc<StdMutex<Roster>>,
    pair_mgr: Arc<StdMutex<PairingManager>>,
    router: Arc<InboundRouter>,
    v2_state: Arc<V2ResponderState>,
    transport_cfg: Arc<StdMutex<EndpointTransportConfig>>,
    cached_dialers: StdMutex<Option<Arc<HintDialers>>>,
    lkg_routes: StdMutex<HashMap<String, String>>,
    latest_snapshot: StdMutex<Option<NetworkSnapshot>>,
    self_m2m_enabled: Arc<AtomicBool>,
    m2m_enabled: Arc<AtomicBool>,
    groups: StdMutex<Vec<Weak<GroupPool>>>,
    groups_v2: StdMutex<Vec<Weak<GroupPoolV2>>>,
    /// URLs bound by `serveRelay`, so a group pool never displaces their identity mailbox.
    served_v1_relays: StdMutex<Vec<String>>,
    /// Store-or-memory roster handle shared by the policy drivers, the route setter and the
    /// announcer. With a state directory it keeps its own in-memory copy, so a driver write never
    /// replaces the roster live sessions share; `sync_roster_from_store` reloads that one.
    access: RosterAccess,
    /// Over `roster`, shared by all open streams so that they load the store once.
    stream_access: RosterAccess,
    announce: Arc<AnnouncerSlot>,
    p2p_v2_sync: Arc<P2pV2RosterSync>,
    relay_v2_sync: Arc<RelayV2RosterSync>,
    meetings: MeetingState,
    share_guest_quota: ShareGuestQuota,
    share_relay_cfg: StdMutex<Option<ShareRelayConfig>>,
    share_p2p_cfg: StdMutex<Option<ShareP2pConfig>>,
    share_cfg_gen: AtomicU64,
    share_supervisor_lock: AsyncMutex<()>,
    share_supervisor: StdMutex<Option<ShareSupervisorSlot>>,
    share_closed: AtomicBool,
    v1_pairs: PairPump<PairDriveResult>,
    v2_pairs: PairPump<V2PairDriveResult>,
    v1_sessions: AcceptPump<SessionDriver, Error>,
    v2_sessions: AcceptPump<V2SessionDriver, Error>,
}

struct ShareSupervisorSlot {
    cfg_gen: u64,
    supervisor: Arc<ShareHostSupervisor>,
}

/// What one inbound handshake needs.
#[derive(Clone)]
struct Responder {
    store: Option<Arc<StateStore>>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<EndpointIdentity>,
    roster: Arc<StdMutex<Roster>>,
    pair_mgr: Arc<StdMutex<PairingManager>>,
    v2_state: Arc<V2ResponderState>,
    self_m2m: Arc<AtomicBool>,
    m2m: Arc<AtomicBool>,
    p2p_v2_sync: Arc<P2pV2RosterSync>,
    relay_v2_sync: Arc<RelayV2RosterSync>,
}

impl Responder {
    /// The store-backed drivers read the stored roster, so held revocations are committed before
    /// each handshake. One that a handshake adds is committed after it.
    async fn sync(&self) -> Result<()> {
        sync_roster_async(
            self.store.as_ref(),
            &self.store_lock,
            &self.roster,
            &self.identity,
            &self.p2p_v2_sync,
            &self.relay_v2_sync,
        )
        .await
    }

    async fn pair_v1(
        self,
        mut stream: PairStream,
        guard: HalfOpenGuard,
        limiter: PreAuthRateLimiter,
    ) -> PairAttempt<PairDriveResult> {
        let path_kind = pairing_path_kind_for_stream(&stream);
        if let Err(err) = self.sync().await {
            return PairAttempt::Local(RuntimeError::Storage(err.reason.to_string()));
        }
        // Read when the stream arrives: anchors can change while the call waits.
        refresh_m2m_flags(&self.self_m2m, &self.m2m, &lock_roster(&self.roster));
        let policy = if self.m2m.load(Ordering::Acquire) {
            EnrollmentPolicy::enabled_default()
        } else {
            EnrollmentPolicy::default()
        };
        let driven = if let Some(store) = &self.store {
            drive_pair_responder_with_store(
                &mut stream,
                &self.identity,
                &self.pair_mgr,
                store,
                &self.store_lock,
                path_kind,
                now_unix(),
                policy,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        } else {
            drive_pair_responder_with_policy_and_store(
                &mut stream,
                &self.identity,
                &self.pair_mgr,
                &self.roster,
                None,
                path_kind,
                now_unix(),
                policy,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        };
        // The accept call reports a store that fails.
        let _ = self.sync().await;
        stream.classify(driven)
    }

    async fn pair_v2(
        self,
        mut stream: PairStream,
        guard: HalfOpenGuard,
        limiter: PreAuthRateLimiter,
    ) -> PairAttempt<V2PairDriveResult> {
        let path_kind = pairing_path_kind_for_stream(&stream);
        if let Err(err) = self.sync().await {
            return PairAttempt::Local(RuntimeError::Storage(err.reason.to_string()));
        }
        let driven = if let Some(store) = &self.store {
            drive_v2_pake_pair_responder_with_store(
                &mut stream,
                &self.identity,
                &self.pair_mgr,
                store,
                &self.store_lock,
                path_kind,
                now_unix(),
                &self.v2_state,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        } else {
            drive_v2_pake_pair_responder_with_options(
                &mut stream,
                &self.identity,
                &self.pair_mgr,
                &self.roster,
                path_kind,
                now_unix(),
                &self.v2_state,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        };
        // The accept call reports a store that fails.
        let _ = self.sync().await;
        stream.classify(driven)
    }

    async fn session_v1(
        self,
        (stream, guard): RoutedInbound,
        limiter: PreAuthRateLimiter,
    ) -> Result<SessionDriver> {
        self.sync().await?;
        // The one v1 accept that can offer a stream; it refuses as `accept_locked` does.
        let accepted = SessionDriver::accept_locked_with_state(
            stream,
            &self.identity,
            &self.roster,
            now_unix(),
            &self.v2_state,
            Some(&limiter),
            Some(guard),
            DEFAULT_PRE_AUTH_TIMEOUT,
            Vec::new(),
            Some(limiter.refusal_state()),
        )
        .await
        .map_err(accept_err);
        let synced = self.sync().await;
        let driver = accepted?;
        synced?;
        Ok(driver)
    }

    async fn session_v2(
        self,
        (stream, guard): RoutedInbound,
        limiter: PreAuthRateLimiter,
    ) -> Result<V2SessionDriver> {
        self.sync().await?;
        let accepted = if let Some(store) = &self.store {
            V2SessionDriver::accept_with_store(
                stream,
                &self.identity,
                store,
                &self.store_lock,
                now_unix(),
                &self.v2_state,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        } else {
            V2SessionDriver::accept_locked(
                stream,
                &self.identity,
                &self.roster,
                now_unix(),
                &self.v2_state,
                Some(&limiter),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        }
        .map_err(accept_err);
        let synced = self.sync().await;
        let driver = accepted?;
        synced?;
        Ok(driver)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.p2p_v2_sync.stop_all();
        self.relay_v2_sync.stop_all();
    }
}

impl Endpoint {
    fn responder(&self) -> Responder {
        Responder {
            store: self.store.clone(),
            store_lock: Arc::clone(&self.store_lock),
            identity: Arc::clone(&self.identity),
            roster: Arc::clone(&self.roster),
            pair_mgr: Arc::clone(&self.pair_mgr),
            v2_state: Arc::clone(&self.v2_state),
            self_m2m: Arc::clone(&self.self_m2m_enabled),
            m2m: Arc::clone(&self.m2m_enabled),
            p2p_v2_sync: Arc::clone(&self.p2p_v2_sync),
            relay_v2_sync: Arc::clone(&self.relay_v2_sync),
        }
    }

    fn update_roster_sync<T>(
        &self,
        f: impl FnOnce(&mut Roster) -> std::result::Result<T, RuntimeError>,
    ) -> Result<T> {
        self.commit_roster_sync(f).map_err(to_generic_err)
    }

    /// [`Self::update_roster_sync`] keeping the typed error.
    fn commit_roster_sync<T>(
        &self,
        f: impl FnOnce(&mut Roster) -> std::result::Result<T, RuntimeError>,
    ) -> std::result::Result<T, RuntimeError> {
        let res = {
            let store = self.store.as_ref();
            let _guard = store.map(|_| self.store_lock.blocking_lock());
            session_access(store, &self.roster, &self.identity).update(f)
        };
        self.stop_unusable_p2p_v2_listeners();
        self.relay_v2_sync
            .stop_unusable_with(|| lock_roster(&self.roster).clone());
        self.relay_v2_sync.notify();
        res
    }

    async fn sync_roster_from_store(&self) -> Result<()> {
        sync_roster_async(
            self.store.as_ref(),
            &self.store_lock,
            &self.roster,
            &self.identity,
            &self.p2p_v2_sync,
            &self.relay_v2_sync,
        )
        .await
    }

    fn stop_unusable_p2p_v2_listeners(&self) {
        self.p2p_v2_sync
            .stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(&self.roster)));
    }
    fn new_session(&self, backend: SessionBackend, initiator: bool) -> Session {
        // A dial follows the copy in `access`, which a revoke on this endpoint does not change.
        backend.follow_roster(&self.stream_access);
        Session {
            initiator,
            store: self.store.clone(),
            store_lock: Arc::clone(&self.store_lock),
            identity: Arc::clone(&self.identity),
            roster: Arc::clone(&self.roster),
            p2p_v2_sync: Arc::clone(&self.p2p_v2_sync),
            relay_v2_sync: Arc::clone(&self.relay_v2_sync),
            access: self.access.clone(),
            stream_access: self.stream_access.clone(),
            session: Arc::new(backend),
        }
    }

    /// Wraps an accepted responder session and, when the client opted in with `route_seq`,
    /// registers it with the announcer so it receives the host's signed route sets.
    ///
    /// A registration that fails (the route set cannot be loaded or signed) or an endpoint that
    /// closed meanwhile fails the accept and closes the session, so no accepted session ever
    /// skips its initial route set. A sealed route set the peer cannot take (no padding bucket
    /// fits) stays the announcer's non-fatal outcome.
    async fn accepted_session(&self, backend: SessionBackend) -> Result<Session> {
        backend.set_write_timeout(self.snapshot_transport_cfg().session_write_timeout);
        backend.follow_roster(&self.stream_access);
        if let Some(peer_seq) = backend.peer_route_seq() {
            let sink = backend.route_sink();
            let announce = Arc::clone(&self.announce);
            let handle = tokio::runtime::Handle::current();
            // Registration reads the roster under the state directory lock: blocking thread.
            let registered = tokio::task::spawn_blocking(move || {
                let announcer = announce.announcer()?;
                handle
                    .block_on(announcer.on_session_established(&sink, Some(peer_seq), unix_ms()))
                    .map_err(to_generic_err)
            })
            .await
            .map_err(to_generic_err)
            .and_then(|outcome| outcome);
            if let Err(err) = registered {
                // The accept already failed; a close that cannot be sent changes nothing.
                let _ = backend
                    .send_close(
                        SessionCloseCode::INTERNAL_ERROR,
                        "route registration failed",
                    )
                    .await;
                return Err(err);
            }
        }
        Ok(self.new_session(backend, false))
    }

    fn dialers_for(
        &self,
        cfg: &EndpointTransportConfig,
        relay_host: Option<&str>,
        operator_endpoint: Option<&str>,
    ) -> Result<Arc<HintDialers>> {
        let has_host = relay_host.map(str::trim).is_some_and(|s| !s.is_empty());
        let has_ep = operator_endpoint
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_host && !has_ep {
            let mut guard = self
                .cached_dialers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(d) = guard.as_ref() {
                return Ok(Arc::clone(d));
            }
            let d = cfg.hint_dialers(None, None).map_err(to_generic_err)?;
            *guard = Some(Arc::clone(&d));
            return Ok(d);
        }
        cfg.hint_dialers(relay_host, operator_endpoint)
            .map_err(to_generic_err)
    }

    fn close_cached_dialers(&self) {
        let prev = self
            .cached_dialers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(dialers) = prev {
            within_runtime_if_available(|| {
                drop(tokio::spawn(async move {
                    dialers.close().await;
                }));
            });
        }
    }

    fn share_base_direct_hints(&self) -> Vec<String> {
        let mut out = Vec::new();
        let cfg_endpoints = self
            .transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .advertised_endpoints
            .clone();
        for ep in self.announce.served_endpoints_snapshot() {
            if let Ok(addr) = ep.parse::<SocketAddr>() {
                if !addr.ip().is_unspecified() {
                    let hint = format!("direct:{addr}");
                    if !out.contains(&hint) {
                        out.push(hint);
                    }
                }
            } else if (ep.starts_with("direct:")
                || ep.starts_with("overlay://")
                || ep.starts_with("wt://"))
                && !out.contains(&ep)
            {
                out.push(ep);
            }
        }
        for ep in cfg_endpoints {
            if (ep.starts_with("direct:")
                || ep.starts_with("overlay://")
                || ep.starts_with("wt://"))
                && !out.contains(&ep)
            {
                out.push(ep);
            }
        }
        out
    }

    fn existing_share_supervisor(&self) -> Option<Arc<ShareHostSupervisor>> {
        self.share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|slot| Arc::clone(&slot.supervisor))
    }

    fn temp_share_supervisor(&self) -> ShareHostSupervisor {
        ShareHostSupervisor::with_roster_access(
            (*self.identity).clone(),
            self.stream_access.clone(),
            Arc::clone(&self.router),
            self.share_guest_quota.clone(),
        )
    }

    fn bump_share_cfg_gen(&self) {
        self.share_cfg_gen.fetch_add(1, Ordering::AcqRel);
    }

    async fn has_live_shares_async(&self) -> Result<bool> {
        let access_c = self.stream_access.clone();
        if access_c.store().is_some() {
            tokio::task::spawn_blocking(move || {
                access_c
                    .load()
                    .map(|r| !r.shares().list_live_summaries(now_unix()).is_empty())
            })
            .await
            .map_err(to_generic_err)?
            .map_err(|e| share_rt_err(&e))
        } else {
            access_c
                .load()
                .map(|r| !r.shares().list_live_summaries(now_unix()).is_empty())
                .map_err(|e| share_rt_err(&e))
        }
    }

    fn build_share_supervisor_from_cfg(&self) -> Arc<ShareHostSupervisor> {
        let relay_cfg = self
            .share_relay_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let p2p_cfg = self
            .share_p2p_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut sup = self.temp_share_supervisor();
        if let Some(rcfg) = relay_cfg {
            sup = sup.with_relay(rcfg);
        }
        if let Some(pcfg) = p2p_cfg {
            sup = sup.with_p2p(pcfg);
        }
        Arc::new(sup)
    }

    async fn ensure_share_supervisor(
        &self,
        force_rehydrate: bool,
    ) -> Result<Arc<ShareHostSupervisor>> {
        let _guard = self.share_supervisor_lock.lock().await;
        if self.share_closed.load(Ordering::Acquire) {
            return Err(meeting::coded("closed", "endpoint is closed"));
        }
        let current_gen = self.share_cfg_gen.load(Ordering::Acquire);
        let existing = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|slot| (slot.cfg_gen, Arc::clone(&slot.supervisor)));
        if let Some((cfg_gen, sup)) = existing.as_ref()
            && *cfg_gen == current_gen
            && !force_rehydrate
        {
            return Ok(Arc::clone(sup));
        }
        let had_existing = existing.is_some();
        let need_rehydrate =
            force_rehydrate || had_existing || self.has_live_shares_async().await?;
        let old = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|slot| slot.supervisor);
        if let Some(prev) = old {
            prev.shutdown().await;
        }
        if self.share_closed.load(Ordering::Acquire) {
            return Err(meeting::coded("closed", "endpoint is closed"));
        }
        let sup = self.build_share_supervisor_from_cfg();
        if need_rehydrate {
            sup.rehydrate_from_roster()
                .await
                .map_err(|e| share_rt_err(&e))?;
            sup.start_expiry_sweep();
        }
        let (installed, displaced) = {
            let mut guard = self
                .share_supervisor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.share_closed.load(Ordering::Acquire) {
                (false, None)
            } else {
                let prev = guard
                    .replace(ShareSupervisorSlot {
                        cfg_gen: current_gen,
                        supervisor: Arc::clone(&sup),
                    })
                    .map(|slot| slot.supervisor);
                (true, prev)
            }
        };
        if installed {
            if let Some(old) = displaced {
                old.shutdown().await;
            }
            Ok(sup)
        } else {
            sup.shutdown().await;
            Err(meeting::coded("closed", "endpoint is closed"))
        }
    }

    fn shutdown_share_supervisor(&self) {
        let prev = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|slot| slot.supervisor);
        if let Some(sup) = prev {
            within_runtime_if_available(|| {
                drop(tokio::spawn(async move {
                    sup.shutdown().await;
                }));
            });
        }
    }

    async fn refresh_share_supervisor(&self) -> Result<()> {
        let _guard = self.share_supervisor_lock.lock().await;
        if self.share_closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let current_gen = self.share_cfg_gen.load(Ordering::Acquire);
        let existing = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|slot| slot.supervisor);
        let has_live_shares = if existing.is_some() {
            true
        } else {
            self.has_live_shares_async().await?
        };
        if !has_live_shares {
            return Ok(());
        }
        if let Some(prev) = existing {
            prev.shutdown().await;
        }
        if self.share_closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let sup = self.build_share_supervisor_from_cfg();
        sup.rehydrate_from_roster()
            .await
            .map_err(|e| share_rt_err(&e))?;
        let (installed, displaced) = {
            let mut guard = self
                .share_supervisor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.share_closed.load(Ordering::Acquire) {
                (false, None)
            } else {
                let prev = guard
                    .replace(ShareSupervisorSlot {
                        cfg_gen: current_gen,
                        supervisor: Arc::clone(&sup),
                    })
                    .map(|slot| slot.supervisor);
                (true, prev)
            }
        };
        if installed {
            sup.start_expiry_sweep();
            if let Some(old) = displaced {
                old.shutdown().await;
            }
        } else {
            sup.shutdown().await;
        }
        Ok(())
    }

    fn lkg_route(&self, peer_id: &str) -> Option<String> {
        self.lkg_routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
    }

    fn record_lkg_route(&self, peer_id: &str, hint: String) {
        self.lkg_routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer_id.to_owned(), hint);
    }

    fn clear_lkg_route(&self, peer_id: &str) {
        self.lkg_routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer_id);
    }

    fn snapshot_reachability(&self) -> Option<LocalReachability> {
        self.latest_snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(LocalReachability::from_snapshot)
    }

    /// Day-2 connect through the runtime policy drivers.
    async fn connect_policy(
        &self,
        target_host_id: &str,
        args: ConnectArgs,
        await_timeout: Option<Duration>,
    ) -> Result<Session> {
        let cfg = self.snapshot_transport_cfg();
        let is_stored = args.endpoint.is_none();
        let dialers =
            self.dialers_for(&cfg, args.relay_host.as_deref(), args.endpoint.as_deref())?;
        let mut opts = ConnectOpts::new(dialers)
            .with_power_profile(cfg.power_profile)
            .with_idle_timeout(args.idle_timeout)
            .with_write_timeout(cfg.session_write_timeout)
            .with_skip_held_grant(args.skip_held_grant)
            .with_stream(args.stream);
        opts.grant = args.grant;
        opts.recovery_uri = args.recovery_uri;
        opts.replace_routes = args.replace_routes;
        opts.policy = args.policy.unwrap_or(cfg.route_policy);
        opts.operator_endpoint = args.endpoint;
        opts.relay_auth_origins = cfg.relay_auth_origins.clone();
        if is_stored {
            opts.preferred_hint = self.lkg_route(target_host_id);
            opts.reachability = self.snapshot_reachability();
        }

        // A configured wake target applies to Wire v2 connects (explicit endpoint or stored
        // routes): `wake_pre_wake` decides whether the wake hint or the first connect goes first.
        let wake = (args.wire == 2).then(|| cfg.wake.clone()).flatten();

        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let access = self.access.clone();
        let target = target_host_id.to_owned();
        let wire = args.wire;
        let cancel_rx = self.router.subscribe_shutdown();
        let handle = tokio::runtime::Handle::current();
        // The drivers read and write the roster under the state directory lock: they run on a
        // blocking thread, never on a Tokio worker.
        let res = tokio::task::spawn_blocking(move || {
            handle.block_on(async move {
                let connect = || policy_connect(wire, &identity, &target, &access, opts.clone());
                let attempt = || async {
                    match &wake {
                        Some(w) => connect_with_wake_policy(&w.to_dial_options(), connect)
                            .await
                            .map(|(out, _)| out),
                        None => connect().await,
                    }
                };
                match await_timeout {
                    Some(timeout_dur) => {
                        let deadline = tokio::time::Instant::now() + timeout_dur;
                        await_host_confirmation_until(deadline, cancel_rx, attempt).await
                    }
                    None => attempt().await,
                }
            })
        })
        .await
        .map_err(to_generic_err)?;
        let synced = self.sync_roster_from_store().await;
        match res {
            Ok((backend, winning_addr)) => {
                synced?;
                if is_stored {
                    self.record_lkg_route(target_host_id, winning_addr);
                }
                Ok(self.new_session(backend, true))
            }
            Err(err) => {
                if is_stored {
                    self.clear_lkg_route(target_host_id);
                }
                Err(attempt_err(err))
            }
        }
    }

    /// Pairing from a scanned URI through the runtime policy drivers.
    async fn pair_uri_impl(
        &self,
        v2: bool,
        pairing_uri: &str,
        name: Option<String>,
        kind: Option<String>,
        options_json: Option<String>,
    ) -> Result<String> {
        let opts_in: PairUriOptions = parse_options(options_json.as_deref(), "options_json")?;
        let uri = PairingUri::parse(pairing_uri).map_err(to_invalid_arg)?;
        let cfg = self.snapshot_transport_cfg();
        let policy = parse_route_policy(opts_in.route_policy.as_deref(), cfg.route_policy)?;
        let endpoint = opts_in.endpoint.filter(|e| !e.is_empty());
        let dialers = self.dialers_for(&cfg, None, endpoint.as_deref())?;
        // An explicit empty code is rejected before any dial; it never falls back to the URI code.
        let code = opts_in.code.unwrap_or_else(|| uri.code.clone());
        let mut opts = PairPolicyOptions::new(
            name.unwrap_or_else(|| "node-device".to_owned()),
            kind.unwrap_or_else(|| "node".to_owned()),
            code,
            dialers,
        );
        opts.uri = Some(uri);
        opts.operator_endpoint = endpoint;
        opts.persist = PersistOpts {
            operator_endpoint: None,
            policy,
            save_committed: opts_in.save_route.unwrap_or(false),
        };
        opts.relay_auth_origins = cfg.relay_auth_origins.clone();

        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let access = self.access.clone();
        let handle = tokio::runtime::Handle::current();
        // The drivers persist routes under the state directory lock: blocking thread.
        let res = tokio::task::spawn_blocking(move || {
            handle.block_on(async move {
                if v2 {
                    drive_v2_pair_initiator_with_policy(identity, &access, opts)
                        .await
                        .map(|r| {
                            let outcome = pair_outcome_json_v2(&r.drive.outcome);
                            (outcome, PairReport::from_result(&r))
                        })
                } else {
                    drive_pair_initiator_with_policy(identity, &access, opts)
                        .await
                        .map(|r| {
                            let outcome = pair_outcome_json_v1(&r.drive.outcome);
                            (outcome, PairReport::from_result(&r))
                        })
                }
            })
        })
        .await
        .map_err(to_generic_err)?;
        let synced = self.sync_roster_from_store().await;
        let (outcome, report) = res.map_err(|e| match e.error.refusal() {
            Some(_) => attempt_err(e),
            None => meeting::coded(e.error.code(), attempt_message(&e)),
        })?;
        synced?;
        self.v2_sync_ctx().sync_listeners_async().await;
        let mut json = outcome.map_err(|e| pairing_rejected_err(&e))?;
        if v2 {
            json["wire_version"] = serde_json::json!(2);
        }
        report.merge_into(&mut json);
        Ok(json.to_string())
    }

    fn group_store(&self) -> Result<Arc<StateStore>> {
        self.store.clone().ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                "group operations require a state_dir",
            )
        })
    }

    fn snapshot_transport_cfg(&self) -> EndpointTransportConfig {
        self.transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn refresh_m2m_enabled(&self, roster: &Roster) {
        refresh_m2m_flags(&self.self_m2m_enabled, &self.m2m_enabled, roster);
    }

    fn spawn_listener(&self, listener: Box<dyn PathListener>) {
        self.router
            .spawn_listener(&tokio::runtime::Handle::current(), listener);
    }

    fn v2_sync_ctx(&self) -> P2pV2SyncCtx {
        P2pV2SyncCtx {
            roster: Arc::clone(&self.roster),
            router: Arc::clone(&self.router),
            sync: Arc::clone(&self.p2p_v2_sync),
            relay_sync: Arc::clone(&self.relay_v2_sync),
        }
    }
}

#[napi]
impl Endpoint {
    #[napi(constructor)]
    pub fn new(state_dir: Option<String>, host_id: Option<String>) -> Result<Self> {
        let host_opt = host_id.as_deref();
        let (store, identity, roster) = if let Some(dir) = state_dir.filter(|s| !s.is_empty()) {
            let store = Arc::new(StateStore::open_or_create(dir).map_err(to_generic_err)?);
            let identity = store
                .load_or_generate_identity(host_opt)
                .map_err(to_generic_err)?;
            let roster = store.load_roster().map_err(to_generic_err)?;
            (Some(store), identity, roster)
        } else {
            let mut identity = EndpointIdentity::generate().map_err(to_generic_err)?;
            if let Some(h) = host_opt
                && !h.is_empty()
            {
                identity = identity.try_with_host_id(h).map_err(to_generic_err)?;
            }
            (None, identity, Roster::new())
        };

        let has_active_anchor = roster
            .trust_anchors()
            .any(|(_, a)| a.state == AnchorState::Active);
        if !is_valid_host_id(identity.host_id()) {
            return Err(to_generic_err("invalid local host_id"));
        }
        let identity = Arc::new(identity);
        let roster = Arc::new(StdMutex::new(roster));
        let access_roster = if store.is_some() {
            Arc::new(StdMutex::new(lock_roster(&roster).clone()))
        } else {
            Arc::clone(&roster)
        };
        let access = RosterAccess::new(store.clone(), access_roster).with_local_signer(
            identity.host_id(),
            identity.signing_key().public_key().clone(),
        );
        let transport_cfg = Arc::new(StdMutex::new(EndpointTransportConfig::default()));
        let announce = Arc::new(AnnouncerSlot {
            identity: Arc::clone(&identity),
            access: access.clone(),
            transport_cfg: Arc::clone(&transport_cfg),
            served_endpoints: StdMutex::new(Vec::new()),
            served_listeners: StdMutex::new(Vec::new()),
            announcer: StdMutex::new(AnnouncerState::Idle),
            external_monitor: AtomicBool::new(false),
            pending_publishes: StdMutex::new(Vec::new()),
        });
        let p2p_v2_roster = Arc::clone(&roster);
        let stream_access = session_access(store.as_ref(), &roster, &identity);
        let router = Arc::new(InboundRouter::new());
        let (v1_pairs, v1_sessions) = router.split_queues();
        let (v2_pairs, v2_sessions) = router.split_v2_queues();
        let share_guest_quota = ShareGuestQuota::new();
        Ok(Self {
            v1_pairs: PairPump::pairings(v1_pairs),
            v2_pairs: PairPump::pairings(v2_pairs),
            v1_sessions: AcceptPump::sessions(v1_sessions),
            v2_sessions: AcceptPump::sessions(v2_sessions),
            stream_access,
            store,
            store_lock: Arc::new(AsyncMutex::new(())),
            identity,
            roster,
            pair_mgr: Arc::new(StdMutex::new(PairingManager::new(PairingConfig::default()))),
            router,
            v2_state: Arc::new(
                V2ResponderState::with_config(tendril_runtime::V2ResponderConfig {
                    jitter: PowerProfile::platform_default().v2_jitter(),
                    ..Default::default()
                })
                .with_share_guest_quota(share_guest_quota.clone()),
            ),
            transport_cfg,
            cached_dialers: StdMutex::new(None),
            lkg_routes: StdMutex::new(HashMap::new()),
            latest_snapshot: StdMutex::new(None),
            self_m2m_enabled: Arc::new(AtomicBool::new(false)),
            m2m_enabled: Arc::new(AtomicBool::new(has_active_anchor)),
            groups: StdMutex::new(Vec::new()),
            groups_v2: StdMutex::new(Vec::new()),
            served_v1_relays: StdMutex::new(Vec::new()),
            access,
            announce,
            p2p_v2_sync: Arc::new(P2pV2RosterSync::new_with_roster_check(Arc::new(
                move |pid| {
                    lookup_v2_mailbox_secret_for_target(&lock_roster(&p2p_v2_roster), pid).ok()
                },
            ))),
            relay_v2_sync: Arc::new(RelayV2RosterSync::new()),
            meetings: MeetingState::new(),
            share_guest_quota,
            share_relay_cfg: StdMutex::new(None),
            share_p2p_cfg: StdMutex::new(None),
            share_cfg_gen: AtomicU64::new(0),
            share_supervisor_lock: AsyncMutex::new(()),
            share_supervisor: StdMutex::new(None),
            share_closed: AtomicBool::new(false),
        })
    }

    #[napi]
    pub async fn group_create(
        &self,
        name: String,
        min_wire_version: f64,
        endpoints: Option<Vec<String>>,
    ) -> Result<String> {
        let store = self.group_store()?;
        let wire = f64_to_u8(min_wire_version, "min_wire_version")?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let endpoints = endpoints.unwrap_or_default();
        let manifest = tokio::task::spawn_blocking(move || {
            rt_group_create(&store, &identity, &name, wire, endpoints)
        })
        .await
        .map_err(to_generic_err)?
        .map_err(to_generic_err)?;
        manifest_json(&manifest)
    }

    #[napi]
    pub async fn group_add_member(
        &self,
        group_id: String,
        peer_id: String,
        caps: Option<Vec<String>>,
        endpoints: Option<Vec<String>>,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let (caps, endpoints) = (caps.unwrap_or_default(), endpoints.unwrap_or_default());
        let manifest = tokio::task::spawn_blocking(move || {
            rt_group_add_member(&store, &identity, &group_id, &peer_id, caps, endpoints)
        })
        .await
        .map_err(to_generic_err)?
        .map_err(to_generic_err)?;
        manifest_json(&manifest)
    }

    #[napi]
    pub async fn group_remove_member(&self, group_id: String, peer_id: String) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let manifest = tokio::task::spawn_blocking(move || {
            rt_group_remove_member(&store, &identity, &group_id, &peer_id)
        })
        .await
        .map_err(to_generic_err)?
        .map_err(to_generic_err)?;
        manifest_json(&manifest)
    }

    #[napi]
    pub async fn group_ingest_manifest(
        &self,
        manifest_json: String,
        sender_peer_id: String,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let local_id = self.identity.device_id();
        tokio::task::spawn_blocking(move || {
            rt_group_ingest_manifest(&store, &local_id, &sender_peer_id, &manifest_json)
        })
        .await
        .map_err(to_generic_err)?
        .map(|outcome| outcome.group_id)
        .map_err(to_generic_err)
    }

    #[napi]
    pub async fn group_open(
        &self,
        group_id: String,
        listen_addr: Option<String>,
        relay_listen: Option<bool>,
    ) -> Result<Group> {
        let store = self.group_store()?;
        let addr: Option<SocketAddr> = listen_addr
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|e| to_invalid_arg(format!("invalid address: {e}")))
            })
            .transpose()?;
        self.sync_roster_from_store().await?;
        let transport_cfg = self.snapshot_transport_cfg();
        let mut dialers: Vec<Arc<dyn PathDialer>> = vec![
            Arc::new(DirectDialer::new()),
            Arc::new(LocalDialer::new()),
            Arc::new(RelayDialer::new().with_auth(transport_cfg.relay_auth.clone())),
            Arc::new(OverlayDialer::new()),
            Arc::new(BrokerDialer::new()),
        ];
        let p2p_opts = transport_cfg.build_p2p_group_options();
        let p2p_opts_for_group = p2p_opts.clone();
        if let Some(opts) = p2p_opts {
            let dialer = P2pDialer::bind_with_options(opts)
                .await
                .map_err(to_generic_err)?;
            dialers.push(Arc::new(dialer));
        }
        let served_v1_relays = self
            .served_v1_relays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut config = GroupPoolConfig::new(dialers)
            .with_relay_auth(transport_cfg.relay_auth.clone())
            .with_relay_listen(relay_listen.unwrap_or(false))
            .with_served_v1_relays(served_v1_relays)
            .with_power_profile(transport_cfg.power_profile)
            .with_p2p_listener_port_mapping(transport_cfg.p2p_port_mapping);
        if let Some(opts) = p2p_opts_for_group {
            config = config.with_p2p_options(opts);
        }
        let pool = GroupPool::open(
            (*store).clone(),
            Arc::clone(&self.identity),
            &group_id,
            config,
            None,
        )
        .map_err(to_generic_err)?;
        let mut local_endpoint = None;
        if let Some(addr) = addr {
            let listener = match DirectListener::bind(addr, None).await {
                Ok(l) => l,
                Err(e) => {
                    pool.close();
                    return Err(to_generic_err(e));
                }
            };
            local_endpoint = Some(listener.local_endpoint());
            pool.serve(Box::new(listener));
        }
        let pool = Arc::new(pool);
        {
            let mut groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
            groups.retain(|w| w.upgrade().is_some_and(|p| !p.is_closed()));
            groups.push(Arc::downgrade(&pool));
        }
        Ok(Group {
            pool,
            local_endpoint,
        })
    }

    #[napi]
    pub async fn group_v2_init_single(
        &self,
        name: String,
        min_wire_version: f64,
        endpoints: Option<Vec<String>>,
        ttl_secs: Option<f64>,
    ) -> Result<String> {
        let store = self.group_store()?;
        let wire = f64_to_u8(min_wire_version, "minWireVersion")?;
        let ttl = group_v2::parse_ttl_secs(ttl_secs)?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        let endpoints = endpoints.unwrap_or_default();
        tokio::task::spawn_blocking(move || {
            group_v2::init_single(&store, &identity, &name, wire, endpoints, ttl)
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_remove_member(
        &self,
        group_id: String,
        peer_id: String,
        ttl_secs: Option<f64>,
        supersede_signed: Option<bool>,
    ) -> Result<String> {
        let store = self.group_store()?;
        let ttl = group_v2::parse_ttl_secs(ttl_secs)?;
        let supersede = supersede_signed.unwrap_or(false);
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::remove_member(&store, &identity, &group_id, &peer_id, ttl, supersede)
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_validate_proposal(
        &self,
        proposal_json: String,
        pre_signed_shares_json: Option<String>,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::validate_proposal(
                &store,
                &identity,
                &proposal_json,
                pre_signed_shares_json.as_deref(),
            )
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_prepare_and_sign_manifest(
        &self,
        proposal_json: String,
        pre_signed_shares_json: Option<String>,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::prepare_and_sign_manifest(
                &store,
                &identity,
                &proposal_json,
                pre_signed_shares_json.as_deref(),
            )
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_sign_grant(&self, grant_unsigned_json: String) -> Result<String> {
        let _store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || group_v2::sign_grant(&identity, &grant_unsigned_json))
            .await
            .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_sign_crl(&self, crl_unsigned_json: String) -> Result<String> {
        let _store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || group_v2::sign_crl(&identity, &crl_unsigned_json))
            .await
            .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_register_pinned_genesis(
        &self,
        genesis_hash_b64: String,
        checkpoint_epoch: Option<f64>,
        checkpoint_hash_b64: Option<String>,
    ) -> Result<String> {
        let store = self.group_store()?;
        let epoch = match checkpoint_epoch {
            Some(v) => f64_to_u64(v, "checkpointEpoch")?,
            None => 0,
        };
        self.sync_roster_from_store().await?;
        tokio::task::spawn_blocking(move || {
            group_v2::register_pinned_genesis(
                &store,
                &genesis_hash_b64,
                epoch,
                checkpoint_hash_b64.as_deref(),
            )
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_ingest_manifest(
        &self,
        manifest_json: String,
        bound_group_id: Option<String>,
        paired_sender_id: Option<String>,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::ingest_manifest(
                &store,
                &identity,
                &manifest_json,
                bound_group_id.as_deref(),
                paired_sender_id.as_deref(),
            )
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_ingest_epoch_batch(
        &self,
        batch_json: String,
        bound_group_id: Option<String>,
        paired_sender_id: Option<String>,
    ) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::ingest_epoch_batch(
                &store,
                &identity,
                &batch_json,
                bound_group_id.as_deref(),
                paired_sender_id.as_deref(),
            )
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_ingest_crl(&self, crl_json: String) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || group_v2::ingest_crl(&store, &identity, &crl_json))
            .await
            .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_ingest_local_grant(
        &self,
        grant_json: String,
        sender_peer_id: String,
        sender_kind: f64,
    ) -> Result<String> {
        let store = self.group_store()?;
        let kind = f64_to_u8(sender_kind, "senderKind")?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || {
            group_v2::ingest_local_grant(&store, &identity, &grant_json, &sender_peer_id, kind)
        })
        .await
        .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_forget(&self, group_id: String) -> Result<()> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || group_v2::forget(&store, &identity, &group_id))
            .await
            .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_list_json(&self) -> Result<String> {
        let store = self.group_store()?;
        self.sync_roster_from_store().await?;
        tokio::task::spawn_blocking(move || group_v2::list_json(&store))
            .await
            .map_err(to_generic_err)?
    }

    #[napi]
    pub async fn group_v2_open(
        &self,
        group_id: String,
        listen_addr: Option<String>,
        relay_listen: Option<bool>,
        mesh_routes_edges: Option<bool>,
    ) -> Result<group_v2::GroupV2> {
        let store = self.group_store()?;
        let addr: Option<SocketAddr> = listen_addr
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|e| to_invalid_arg(format!("invalid address: {e}")))
            })
            .transpose()?;
        self.sync_roster_from_store().await?;
        let transport_cfg = self.snapshot_transport_cfg();
        let p2p_opts = transport_cfg.build_p2p_group_options();
        let served_v1_relays = self
            .served_v1_relays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let (pool, local_endpoint) = group_v2::open_pool_v2(
            store,
            Arc::clone(&self.identity),
            group_id,
            addr,
            relay_listen.unwrap_or(false),
            mesh_routes_edges.unwrap_or(false),
            transport_cfg.relay_auth.clone(),
            p2p_opts,
            transport_cfg.p2p_port_mapping,
            transport_cfg.power_profile,
            served_v1_relays,
        )
        .await?;
        {
            let mut groups = self.groups_v2.lock().unwrap_or_else(|e| e.into_inner());
            groups.retain(|w| w.upgrade().is_some_and(|p| !p.is_closed()));
            groups.push(Arc::downgrade(&pool));
        }
        Ok(group_v2::GroupV2 {
            pool,
            local_endpoint,
        })
    }

    #[napi]
    pub fn info_json(&self) -> String {
        serde_json::json!({
            "host_id": self.identity.host_id(),
            "device_id": self.identity.device_id(),
            "static_pub": b64url_encode(self.identity.static_key().public_bytes()),
            "signing_pub": self.identity.signing_key().public_key().to_b64url(),
            "signing_pub_hash": b64url_encode(&self.identity.signing_key().signing_pub_hash()),
            "relay_pub": b64url_encode(self.identity.signing_key().ed25519_public_bytes()),
        })
        .to_string()
    }

    #[napi]
    pub async fn serve_direct(&self, listen_addr: Option<String>) -> Result<String> {
        let addr: SocketAddr = listen_addr
            .as_deref()
            .unwrap_or("127.0.0.1:0")
            .parse()
            .map_err(|e| to_invalid_arg(format!("invalid address: {e}")))?;
        let listener = DirectListener::bind(addr, None)
            .await
            .map_err(to_generic_err)?;
        let ep = listener.local_endpoint();
        let served =
            ServedListener::from_listener(listener.tcp_listener()).map_err(to_generic_err)?;
        self.spawn_listener(Box::new(listener));
        self.announce.record_served(&ep, Some(served)).await;
        self.refresh_share_supervisor().await?;
        Ok(ep)
    }

    #[napi]
    pub async fn serve_relay(
        &self,
        relay_url: String,
        expected_host: Option<String>,
    ) -> Result<String> {
        let cfg = self.snapshot_transport_cfg();
        let key = self.identity.signing_key().ed25519_signing_key();
        let lcfg = RelayListenerConfig::new()
            .with_write_timeout(DEFAULT_WRITE_TIMEOUT)
            .with_power_profile(cfg.power_profile);
        let share_auth =
            (!matches!(cfg.relay_auth, RelayClientAuth::None)).then(|| cfg.relay_auth.clone());
        let share_relay = ShareRelayConfig::new(relay_url.clone())
            .with_auth(share_auth)
            .with_expected_host(expected_host.clone())
            .with_listener_config(lcfg);
        let listener = RelayListener::bind_with_config(
            relay_url.clone(),
            expected_host,
            key,
            cfg.relay_auth.clone(),
            lcfg,
        )
        .await
        .map_err(to_generic_err)?;
        let ep = listener.local_endpoint();
        self.spawn_listener(Box::new(listener));
        *self
            .share_relay_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_relay);
        self.bump_share_cfg_gen();
        self.served_v1_relays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(relay_url);
        self.announce.record_served(&ep, None).await;
        self.refresh_share_supervisor().await?;
        Ok(ep)
    }

    #[napi(js_name = "serveP2p")]
    pub async fn serve_p2p(&self, relay_mode: Option<String>) -> Result<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = cfg
            .build_p2p_listener_options(relay_mode.as_deref())
            .map_err(to_invalid_arg)?;
        let seed = if cfg.p2p_ephemeral == Some(true) {
            None
        } else {
            Some(self.identity.derive_p2p_identity_seed())
        };
        let share_p2p = ShareP2pConfig::from_options(opts.clone());
        let listener = P2pListener::bind_with_options(opts, seed)
            .await
            .map_err(to_generic_err)?;
        let ep = listener.local_endpoint();
        self.spawn_listener(Box::new(listener));
        *self
            .share_p2p_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_p2p);
        self.bump_share_cfg_gen();
        self.announce.record_served(&ep, None).await;
        self.refresh_share_supervisor().await?;
        Ok(ep)
    }

    #[napi(js_name = "serveP2pV2")]
    pub async fn serve_p2p_v2(
        &self,
        relay_mode: Option<String>,
        peer_id: Option<String>,
    ) -> Result<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = cfg
            .build_p2p_v2_listener_options(relay_mode.as_deref())
            .map_err(to_invalid_arg)?;
        let share_p2p = ShareP2pConfig::from_options(opts.clone());
        self.sync_roster_from_store().await?;
        let peer_opt = peer_id.filter(|s| !s.is_empty());
        let local_ep = if let Some(pid) = peer_opt {
            let secret = {
                let guard = lock_roster(&self.roster);
                lookup_v2_mailbox_secret_for_target(&guard, &pid).map_err(to_generic_err)?
            };
            self.p2p_v2_sync
                .bind_explicit_with(
                    pid,
                    opts,
                    secret,
                    || usable_v2_mailbox_map(&lock_roster(&self.roster)),
                    &self.router,
                    &tokio::runtime::Handle::current(),
                )
                .await
                .map_err(to_generic_err)?
        } else {
            let bound_adv = self
                .v2_sync_ctx()
                .try_sync_async(Some(opts.clone()))
                .await?;
            match bound_adv {
                Some(adv) => adv,
                None => probe_p2p_v2_endpoint(opts).await.map_err(to_generic_err)?,
            }
        };
        *self
            .share_p2p_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_p2p);
        self.bump_share_cfg_gen();
        self.announce.record_served(&local_ep, None).await;
        self.refresh_share_supervisor().await?;
        Ok(local_ep)
    }

    #[napi]
    pub fn issue_code(&self, kind: Option<String>) -> Result<String> {
        let pk = match kind.as_deref() {
            None | Some("") => PairingCodeKind::Lan2Group,
            Some(k) => k.parse::<PairingCodeKind>().map_err(to_invalid_arg)?,
        };
        let mut mgr = self.pair_mgr.lock().expect("pair_mgr mutex poisoned");
        mgr.issue_code(pk, now_unix()).map_err(to_generic_err)
    }

    #[napi]
    pub async fn pair_initiate(
        &self,
        endpoint: String,
        code: String,
        relay_host: Option<String>,
        name: Option<String>,
        kind: Option<String>,
    ) -> Result<String> {
        // A mistyped code must not reach a host, where it would count as a guess.
        PairingCodeKind::from_typed(&code).map_err(|e| meeting::core_err(&e))?;
        let cfg = self.snapshot_transport_cfg();
        self.sync_roster_from_store().await?;
        let roster_snapshot = lock_roster(&self.roster).clone();
        let v2_secret = if is_v2_relay_endpoint(&endpoint) {
            Some(
                *lookup_v2_mailbox_secret_for_pair(&roster_snapshot, None, &endpoint, now_unix())
                    .map_err(|e| pairing_err(&e))?,
            )
        } else {
            None
        };
        let mut stream =
            dial_endpoint_v2_with_options(&endpoint, relay_host.as_deref(), &cfg, v2_secret)
                .await
                .map_err(|e| pairing_err(&e))?;
        let device_name = name.unwrap_or_else(|| "node-device".to_owned());
        let device_kind = kind.unwrap_or_else(|| "node".to_owned());
        let outcome = if let Some(ref store) = self.store {
            drive_pair_initiator_with_store(
                stream.as_mut(),
                &self.identity,
                device_name,
                device_kind,
                code,
                None,
                store,
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
            .map(|r| r.outcome)
        } else {
            drive_v1_pair_initiator_with_roster_floors(
                stream.as_mut(),
                &self.identity,
                device_name,
                device_kind,
                code,
                &roster_snapshot,
            )
            .await
        };
        let _ = stream.close().await;
        let outcome = outcome.map_err(|e| pairing_err(&e))?;

        match &outcome {
            PairOutcome::InitiatorPending {
                device_id,
                host_id,
                pairing_sas,
                host_pin_verified,
                ..
            } => {
                let host_pin_verified = *host_pin_verified;
                let applied = outcome.clone();
                let host_name = host_id.clone();
                commit_roster_async(
                    self.store.as_ref(),
                    &self.store_lock,
                    &self.roster,
                    &self.identity,
                    &self.p2p_v2_sync,
                    &self.relay_v2_sync,
                    move |roster| {
                        roster
                            .apply_pair_initiator_outcome(&applied, host_name, Vec::new())
                            .map(|_| ())
                            .map_err(RuntimeError::from)
                    },
                )
                .await
                .map_err(|e| pairing_err(&e))?;
                if host_pin_verified {
                    self.v2_sync_ctx().sync_listeners_async().await;
                }
                Ok(serde_json::json!({
                    "device_id": device_id,
                    "host_id": host_id,
                    "sas": pairing_sas,
                    "status": if host_pin_verified { "active" } else { "pending" },
                    "host_confirmed": host_pin_verified,
                })
                .to_string())
            }
            PairOutcome::Rejected { error } => Err(pairing_rejected_err(error)),
            PairOutcome::ResponderPending { .. } | PairOutcome::ResponderEnrolled { .. } => {
                Err(to_generic_err("unexpected responder outcome"))
            }
            PairOutcome::InitiatorEnrolled { .. } => {
                Err(to_generic_err("unexpected m2m enrollment outcome"))
            }
        }
    }

    #[napi]
    pub async fn pair_accept(&self, timeout_ms: Option<f64>) -> Result<String> {
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        self.sync_roster_from_store().await?;
        self.refresh_m2m_enabled(&lock_roster(&self.roster));
        let accepted = AtomicBool::new(false);
        let limiter = self.router.rate_limiter();
        let responder = self.responder();
        let call = self.v1_pairs.call();
        let res = accept_pair_until(
            wait,
            &self.pair_mgr,
            BurnExit::UnlessEnrolling(&|| self.m2m_enabled.load(Ordering::Acquire)),
            |left| {
                call.next_attempt(left, |stream, guard| {
                    accepted.store(true, Ordering::Release);
                    responder.clone().pair_v1(stream, guard, limiter.clone())
                })
            },
        )
        .await;
        // A pairing from the handshake of an earlier call counts as well.
        let finished = matches!(res, Ok(PairAccepted::Done(_)));
        let synced = if finished || accepted.load(Ordering::Acquire) {
            self.sync_roster_from_store().await
        } else {
            Ok(())
        };
        // A commit that failed wins over the result: it must not read as a timeout.
        synced.map_err(|e| meeting::coded("storage", &e.reason))?;
        let res = pair_accept_result(res, "timed out accepting pair")?;

        match res.outcome {
            PairOutcome::ResponderPending {
                device_id,
                pairing_sas,
                name,
                kind,
                ..
            } => Ok(serde_json::json!({
                "device_id": device_id,
                "sas": pairing_sas,
                "name": name,
                "kind": kind,
            })
            .to_string()),
            PairOutcome::ResponderEnrolled {
                device_id,
                token_nonce,
                name,
                kind,
                ..
            } => {
                self.v2_sync_ctx().sync_listeners_async().await;
                Ok(serde_json::json!({
                    "device_id": device_id,
                    "status": "active",
                    "token_nonce": token_nonce,
                    "name": name,
                    "kind": kind,
                })
                .to_string())
            }
            PairOutcome::Rejected { error } => Err(pairing_rejected_err(&error)),
            PairOutcome::InitiatorPending { .. } | PairOutcome::InitiatorEnrolled { .. } => {
                Err(to_generic_err("unexpected initiator outcome"))
            }
        }
    }

    #[napi]
    pub fn confirm_peer(&self, peer_id: String, sas: Option<String>) -> Result<()> {
        self.commit_roster_sync(|roster| {
            roster
                .confirm_peer(&peer_id, sas.as_deref())
                .map(|_| ())
                .map_err(RuntimeError::from)
        })
        .map_err(|e| pairing_err(&e))?;
        self.v2_sync_ctx().sync_listeners_blocking();
        Ok(())
    }

    /// The roster as a JSON array ordered by `peer_id`, including `direction`,
    /// `unlinked_key_hint` and `shared_signing_key_peers` (a hint, not proof of one device).
    #[napi]
    pub async fn peers(&self) -> Result<String> {
        let access = self.access.clone();
        tokio::task::spawn_blocking(move || access.load().map(|r| r.peers_json().to_string()))
            .await
            .map_err(to_generic_err)?
            .map_err(rt_err)
    }

    #[napi]
    pub fn mint_grant(
        &self,
        peer_id: String,
        caps: Vec<String>,
        ttl_secs: Option<f64>,
    ) -> Result<String> {
        let ttl = match ttl_secs {
            Some(v) => f64_to_u64(v, "ttl_secs")?,
            None => 3600,
        };
        let nonce = random_bytes::<16>().map_err(to_generic_err)?;
        let grant = self.update_roster_sync(|roster| {
            let now = now_unix();
            roster
                .mint_grant(
                    &self.identity,
                    &peer_id,
                    caps,
                    now,
                    now.saturating_add(ttl),
                    nonce,
                )
                .map_err(RuntimeError::from)
        })?;
        serde_json::to_string(&grant).map_err(to_generic_err)
    }

    /// Marks `peerId` revoked and clears its grants. `notify` unset follows the refusal policy
    /// (a notice unless `revokedNoticeTtlSecs` is `0`); `false` revokes silently and clears an
    /// earlier notice, so the peer's next connect is no longer told why.
    ///
    /// Returns what else that revoked: every other peer and trust anchor that was usable before
    /// and shares a key with `peerId`.
    #[napi]
    pub fn revoke_peer(&self, peer_id: String, notify: Option<bool>) -> Result<Vec<AlsoRevoked>> {
        let notify = notify.unwrap_or(true);
        let also = self.update_roster_sync(|roster| {
            roster
                .revoke_peer_listing_at(&peer_id, notify, now_unix())
                .map_err(RuntimeError::from)
        })?;
        self.refresh_m2m_enabled(&lock_roster(&self.roster));
        self.v2_sync_ctx().sync_listeners_blocking();
        Ok(also
            .into_iter()
            .map(|also| AlsoRevoked {
                id: also.id,
                name: also.name,
                kind: also.kind.as_str().to_owned(),
                reason: also.reason.as_str().to_owned(),
            })
            .collect())
    }

    /// Sets the host refusal policy and persists it with the roster. `pending` refuses
    /// unconfirmed peers with `4004` (default `true`); `revokedNoticeTtlSecs` is the lifetime of
    /// a notice recorded at revocation (default 30 days) and `0` records none. Notices already
    /// recorded keep their expiry.
    #[napi]
    pub fn set_refusal_policy(
        &self,
        pending: Option<bool>,
        revoked_notice_ttl_secs: Option<f64>,
    ) -> Result<()> {
        let defaults = RefusalPolicy::default();
        let ttl = match revoked_notice_ttl_secs {
            None => defaults.revoked_notice_ttl_secs,
            Some(v) => f64_to_u64(v, "revokedNoticeTtlSecs")?,
        };
        let policy = RefusalPolicy {
            pending: pending.unwrap_or(defaults.pending),
            revoked_notice_ttl_secs: ttl,
        };
        self.update_roster_sync(|roster| {
            roster.set_refusal_policy(policy);
            Ok(())
        })
    }

    /// Drops the refusal notice of `peerId`, which stays revoked: its next connect is no longer
    /// told why. Throws for an unknown peer.
    #[napi]
    pub fn clear_refusal_notice(&self, peer_id: String) -> Result<()> {
        self.update_roster_sync(|roster| {
            roster
                .clear_refusal_notice(&peer_id)
                .map_err(RuntimeError::from)
        })
    }

    /// The unconfirmed host claims left by unpinned pairing, oldest first, as a JSON array of
    /// `{"host_id", "device_id", "name", "static_pub", "signing_pub_hash", "rotation_seq",
    /// "min_wire_version", "pairing_sas"}`. `host_id` is the unauthenticated label a claim names
    /// and `device_id` the id derived from its static key in the handshake.
    #[napi]
    pub async fn pending_hosts(&self) -> Result<String> {
        self.sync_roster_from_store().await?;
        Ok(lock_roster(&self.roster).pending_hosts_json().to_string())
    }

    /// Drops every unconfirmed host claim naming `host_id` and revokes nothing.
    #[napi]
    pub fn remove_pending_host(&self, host_id: String) -> Result<()> {
        self.update_roster_sync(|roster| {
            roster
                .remove_pending_host_claims(&host_id)
                .map_err(RuntimeError::from)
        })
    }

    /// Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
    /// Host-side entries are refused even when `force` is `true`; hosts revoked for a rotation
    /// fork throw an error with code `rotation_fork_detected` unless `force` is `true`.
    #[napi]
    pub fn forget_host(&self, host_id: String, force: Option<bool>) -> Result<()> {
        let force = force.unwrap_or(false);
        let res = {
            let store = self.store.as_ref();
            let _guard = store.map(|_| self.store_lock.blocking_lock());
            session_access(store, &self.roster, &self.identity).forget_host_with_secondary(
                &host_id,
                force,
                Some(&self.access),
            )
        };
        self.stop_unusable_p2p_v2_listeners();
        self.relay_v2_sync
            .stop_unusable_with(|| lock_roster(&self.roster).clone());
        res.map_err(|e| pairing_err(&e))?;
        self.clear_lkg_route(&host_id);
        Ok(())
    }

    /// Revokes the keys of the unconfirmed host claims whose handshake-derived `device_id`
    /// equals `device_id`; a claimed `host_id` never matches.
    #[napi]
    pub fn revoke_pending_host(&self, device_id: String) -> Result<()> {
        self.update_roster_sync(|roster| {
            roster
                .revoke_pending_host(&device_id)
                .map_err(RuntimeError::from)
        })?;
        // Revoking a claim's keys also revokes trust anchors sharing its signing key.
        self.refresh_m2m_enabled(&lock_roster(&self.roster));
        Ok(())
    }

    #[napi]
    pub fn add_trust_anchor(&self, anchor_id: String, signing_pub: Buffer) -> Result<()> {
        let key = parse_hybrid_signing_pub(signing_pub.as_ref(), "signing_pub")?;
        self.update_roster_sync(|roster| {
            roster
                .add_trust_anchor(anchor_id, key)
                .map(|_| ())
                .map_err(RuntimeError::from)
        })?;
        self.refresh_m2m_enabled(&lock_roster(&self.roster));
        self.router.set_pair_enabled(true);
        Ok(())
    }

    #[napi]
    pub fn revoke_trust_anchor(&self, anchor_id: String) -> Result<()> {
        self.update_roster_sync(|roster| {
            roster
                .revoke_trust_anchor(&anchor_id)
                .map_err(RuntimeError::from)
        })?;
        self.refresh_m2m_enabled(&lock_roster(&self.roster));
        Ok(())
    }

    #[napi]
    pub fn mint_enrollment_token(
        &self,
        target_host_id: String,
        subject: Option<String>,
        ttl_secs: Option<f64>,
    ) -> Result<String> {
        let ttl = match ttl_secs {
            Some(v) => f64_to_u64(v, "ttl_secs")?,
            None => 900,
        };
        let nonce = random_bytes::<16>().map_err(to_generic_err)?;
        let token = core_mint_enrollment_token(
            &self.identity,
            &target_host_id,
            subject.as_deref(),
            now_unix(),
            ttl,
            nonce,
        )
        .map_err(to_invalid_arg)?;
        if target_host_id == self.identity.host_id() {
            self.self_m2m_enabled.store(true, Ordering::Release);
            let roster = self
                .roster
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.refresh_m2m_enabled(&roster);
            self.router.set_pair_enabled(true);
        }
        serde_json::to_string(&token).map_err(to_generic_err)
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub async fn enroll_initiate(
        &self,
        endpoint: String,
        host_id: String,
        host_static_pub: Buffer,
        host_signing_pub: Buffer,
        token_json: String,
        relay_host: Option<String>,
        host_rotation_seq: Option<f64>,
        name: Option<String>,
        kind: Option<String>,
    ) -> Result<String> {
        let static_pub = as_32(host_static_pub.as_ref(), "host_static_pub")?;
        let signing_pin = parse_signing_pin(host_signing_pub.as_ref(), "host_signing_pub")?;
        let rot_seq = match host_rotation_seq {
            Some(v) => f64_to_u64(v, "host_rotation_seq")?,
            None => 0,
        };
        let token: Grant =
            serde_json::from_str(&token_json).map_err(|e| json_err("token_json", &e))?;
        let pinned_host = PinnedHost {
            host_id: Some(host_id),
            static_pub,
            signing_pin,
            rotation_seq: rot_seq,
        };

        let cfg = self.snapshot_transport_cfg();
        // The store-backed driver reads the on-disk roster for its pin checks: persist the
        // revocation state only this endpoint's sessions hold first, so the driver sees it.
        self.sync_roster_from_store().await?;
        let (fallback_floor, v2_secret) = {
            let roster = self
                .roster
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let floor = pinned_pairing_floor(&roster, &pinned_host);
            let sec = if is_v2_relay_endpoint(&endpoint) {
                Some(
                    *lookup_v2_mailbox_secret_for_pair(
                        &roster,
                        Some(&pinned_host),
                        &endpoint,
                        now_unix(),
                    )
                    .map_err(|e| pairing_err(&e))?,
                )
            } else {
                None
            };
            (floor, sec)
        };
        let mut stream =
            dial_endpoint_v2_with_options(&endpoint, relay_host.as_deref(), &cfg, v2_secret)
                .await
                .map_err(|e| pairing_err(&e))?;
        let device_name = name.unwrap_or_else(|| "node-machine".to_owned());
        let device_kind = kind.unwrap_or_else(|| "machine".to_owned());
        let res = if let Some(store) = self.store.clone() {
            // With a state directory the runtime pins the host and stores its routes in one
            // roster transaction, under this endpoint's route policy. The driver takes the
            // state directory lock and does disk I/O, so it runs on a blocking thread, never on
            // a Tokio worker.
            let opts = M2mEnrollOptions {
                operator_endpoint: Some(endpoint.clone()),
                policy: cfg.route_policy,
                handshake_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
            };
            let identity = Arc::clone(&self.identity);
            let handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                handle.block_on(async move {
                    let res = drive_m2m_enroll_initiator_with_routes(
                        stream.as_mut(),
                        &identity,
                        device_name,
                        device_kind,
                        token,
                        pinned_host,
                        &store,
                        opts,
                    )
                    .await
                    .map(|r| {
                        let warnings: Vec<&'static str> =
                            r.route_warnings.iter().map(|w| w.as_str()).collect();
                        (r.drive, r.routes_persisted, warnings)
                    });
                    let _ = stream.close().await;
                    res
                })
            })
            .await
            .map_err(to_generic_err)?
        } else {
            // A memory-only endpoint has no store to hold routes: it pins the host in memory
            // below and requests and stores no route, whatever the route policy.
            let res = drive_m2m_enroll_initiator_with_floor(
                stream.as_mut(),
                &self.identity,
                device_name,
                device_kind,
                token,
                pinned_host,
                fallback_floor,
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
            .map(|drive| (drive, Vec::new(), Vec::new()));
            let _ = stream.close().await;
            res
        };
        let (res, routes_persisted, route_warnings) = res.map_err(|e| pairing_err(&e))?;

        match res.outcome {
            PairOutcome::InitiatorEnrolled {
                device_id,
                host_id,
                host_static_pub,
                host_signing_pub,
                host_rotation_seq,
                token_nonce,
            } => {
                if self.store.is_some() {
                    self.sync_roster_from_store().await?;
                } else {
                    let host_id_c = host_id.clone();
                    commit_roster_async(
                        self.store.as_ref(),
                        &self.store_lock,
                        &self.roster,
                        &self.identity,
                        &self.p2p_v2_sync,
                        &self.relay_v2_sync,
                        move |roster| {
                            roster
                                .insert_pinned_host(
                                    host_id_c.clone(),
                                    host_id_c,
                                    host_static_pub,
                                    Some(host_signing_pub),
                                    host_rotation_seq,
                                    Vec::new(),
                                )
                                .map(|_| ())
                                .map_err(RuntimeError::from)
                        },
                    )
                    .await
                    .map_err(|e| pairing_err(&e))?;
                }
                self.v2_sync_ctx().sync_listeners_async().await;
                Ok(serde_json::json!({
                    "device_id": device_id,
                    "host_id": host_id,
                    "status": "active",
                    "host_rotation_seq": host_rotation_seq,
                    "token_nonce": token_nonce,
                    "routes_persisted": routes_json_array(&routes_persisted),
                    "route_warnings": route_warnings,
                    "routes_reason": self.store.is_none().then_some("no_state_dir"),
                })
                .to_string())
            }
            PairOutcome::Rejected { error } => Err(pairing_rejected_err(&error)),
            PairOutcome::InitiatorPending { .. } => {
                Err(to_generic_err("unexpected human pending outcome"))
            }
            PairOutcome::ResponderPending { .. } | PairOutcome::ResponderEnrolled { .. } => {
                Err(to_generic_err("unexpected responder outcome"))
            }
        }
    }

    /// Wire v1 Day-2 connect. A missing or empty `endpoint` dials the stored routes of the target.
    /// A non-empty one is normalized and dialed alone. Without `grant_json` the grant kept from
    /// the host is presented; `connectWithOptions` can leave it out.
    #[napi]
    pub async fn connect(
        &self,
        endpoint: Option<String>,
        target_host_id: String,
        grant_json: Option<String>,
        relay_host: Option<String>,
    ) -> Result<Session> {
        let args = ConnectArgs {
            wire: 1,
            endpoint: endpoint.filter(|e| !e.is_empty()),
            grant: parse_grant(grant_json.as_deref())?,
            relay_host,
            ..ConnectArgs::default()
        };
        self.connect_policy(&target_host_id, args, None).await
    }

    #[napi]
    pub async fn accept_session(&self, timeout_ms: Option<f64>) -> Result<Session> {
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        let limiter = self.router.rate_limiter();
        let responder = self.responder();
        let next = self.v1_sessions.next(wait, |inbound| {
            let accepting = responder.clone().session_v1(inbound, limiter.clone());
            async { Some(accepting.await) }
        });
        let driver = accepted_driver(next.await, "timed out accepting session")?;
        self.accepted_session(SessionBackend::V1(Arc::new(driver.into_concurrent())))
            .await
    }

    #[napi(js_name = "configureTransportsJson")]
    pub fn configure_transports_json(&self, transport_config_json: String) -> Result<()> {
        let input: TransportConfigInput = serde_json::from_str(&transport_config_json)
            .map_err(|e| json_err("transport_config_json", &e))?;
        let parsed = EndpointTransportConfig::from_input(input)?;
        self.v2_state.set_jitter(parsed.power_profile.v2_jitter());
        self.v2_state.set_accept_streams(parsed.accept_streams);
        let (total, per_peer) = parsed.stream_limits;
        self.v2_state.set_stream_limits(total, per_peer);
        let new_share_auth = (!matches!(parsed.relay_auth, RelayClientAuth::None))
            .then(|| parsed.relay_auth.clone());
        let new_lcfg = RelayListenerConfig::new()
            .with_write_timeout(DEFAULT_WRITE_TIMEOUT)
            .with_power_profile(parsed.power_profile);
        if let Some(ref mut rcfg) = *self
            .share_relay_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            rcfg.auth = new_share_auth;
            rcfg.listener_config = new_lcfg;
        }
        *self
            .transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = parsed;
        self.bump_share_cfg_gen();
        self.close_cached_dialers();
        // Publishing waits on the state directory lock: it never runs on the JS thread.
        self.announce.publish_detached();
        Ok(())
    }

    #[napi(js_name = "mintRelayTicket")]
    pub fn mint_relay_ticket(
        &self,
        relay_host: String,
        role: Option<String>,
        target_pub_or_wildcard: Option<String>,
        ttl_secs: Option<f64>,
    ) -> Result<String> {
        let ttl = match ttl_secs {
            Some(v) => f64_to_u64(v, "ttl_secs")?,
            None => 3600,
        };
        let role_enum = match role.as_deref().map(str::trim) {
            None | Some("" | "any") => RelayAuthRole::Any,
            Some("register") => RelayAuthRole::Register,
            Some("dial") => RelayAuthRole::Dial,
            Some(other) => {
                return Err(to_invalid_arg(format!(
                    "invalid relay ticket role '{other}'"
                )));
            }
        };
        let target_s = target_pub_or_wildcard
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("*");
        let ticket = self
            .identity
            .mint_relay_ticket(&relay_host, role_enum, target_s, now_unix(), ttl)
            .map_err(to_invalid_arg)?;
        let json = Zeroizing::new(canonical_json(&ticket).map_err(to_generic_err)?);
        Ok(json.to_string())
    }

    #[napi(js_name = "serveRelayV2")]
    pub async fn serve_relay_v2(
        &self,
        relay_url: String,
        expected_host: Option<String>,
        peer_id: Option<String>,
    ) -> Result<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = RelayV2SlotOptions {
            expected_host,
            auth: cfg.relay_auth.clone(),
            power_profile: cfg.power_profile,
            allow_insecure_ws: false,
        };
        validate_relay_v2_url(&relay_url, opts.expected_host.as_deref(), false)
            .map_err(to_generic_err)?;
        self.sync_roster_from_store().await?;
        let handle = tokio::runtime::Handle::current();
        if let Some(pid) = peer_id.as_deref().filter(|s| !s.is_empty()) {
            let secret = {
                let roster = lock_roster(&self.roster);
                lookup_v2_mailbox_secret_for_target(&roster, pid).map_err(to_generic_err)?
            };
            let local_ep = self
                .relay_v2_sync
                .bind_explicit(&relay_url, opts, pid, secret, &self.router, &handle, || {
                    lock_roster(&self.roster).clone()
                })
                .await
                .map_err(to_generic_err)?;
            self.announce.record_served(&local_ep, None).await;
            return Ok(local_ep);
        }
        let roster_arc = Arc::clone(&self.roster);
        let reload_fn: Option<RelayV2ReloadFn> = self.store.as_ref().map(|store| {
            let store = Arc::clone(store);
            let store_lock = Arc::clone(&self.store_lock);
            let roster = Arc::clone(&self.roster);
            let identity = Arc::clone(&self.identity);
            Arc::new(move || {
                let store = Arc::clone(&store);
                let store_lock = Arc::clone(&store_lock);
                let roster = Arc::clone(&roster);
                let identity = Arc::clone(&identity);
                Box::pin(async move {
                    let _guard = store_lock.lock().await;
                    let access = session_access(Some(&store), &roster, &identity);
                    tokio::task::spawn_blocking(move || access.reload())
                        .await
                        .map_err(|e| RuntimeError::Protocol(e.to_string()))?
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
            }) as RelayV2ReloadFn
        });
        let read_roster = Arc::new(move || lock_roster(&roster_arc).clone());
        let (canonical_url, returned_ep) = self
            .relay_v2_sync
            .register_dynamic_and_sync(
                &relay_url,
                opts,
                Arc::clone(&self.router),
                handle,
                self.store.clone(),
                reload_fn,
                read_roster,
            )
            .await
            .map_err(to_generic_err)?;
        self.announce.record_served(&canonical_url, None).await;
        Ok(returned_ep)
    }

    #[napi(js_name = "pairV2Initiate")]
    pub async fn pair_v2_initiate(
        &self,
        endpoint: String,
        code: String,
        relay_host: Option<String>,
        name: Option<String>,
        kind: Option<String>,
        pinned_host_json: Option<String>,
    ) -> Result<String> {
        let cfg = self.snapshot_transport_cfg();
        self.sync_roster_from_store().await?;
        let roster_snapshot = lock_roster(&self.roster).clone();

        let v2_pinned = match pinned_host_json.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => {
                let pin_in: NodePinnedHostInput =
                    serde_json::from_str(raw).map_err(|e| json_err("pinned_host_json", &e))?;
                let static_pub =
                    b64url_decode_array::<32>(&pin_in.static_pub_b64).map_err(to_invalid_arg)?;
                let signing_pin =
                    parse_signing_pin_b64(&pin_in.signing_pin_b64).map_err(to_invalid_arg)?;
                let pinned = PinnedHost {
                    host_id: pin_in.host_id,
                    static_pub,
                    signing_pin,
                    rotation_seq: pin_in.rotation_seq,
                };
                let base_floor = pinned_pairing_floor(&roster_snapshot, &pinned);
                let floor = pin_in
                    .min_wire_version
                    .map_or(base_floor, |v| base_floor.max(v));
                Some(V2PinnedHost::new(pinned, floor).map_err(to_invalid_arg)?)
            }
            None => None,
        };

        // A mistyped code must not reach a host, where it would count as a guess.
        PairingCodeKind::from_typed(&code).map_err(|e| meeting::core_err(&e))?;

        let v2_secret = if is_v2_relay_endpoint(&endpoint) {
            Some(
                *lookup_v2_mailbox_secret_for_pair(
                    &roster_snapshot,
                    v2_pinned.as_ref().map(|p| &p.pinned),
                    &endpoint,
                    now_unix(),
                )
                .map_err(|e| pairing_err(&e))?,
            )
        } else {
            None
        };

        let device_name = name.unwrap_or_else(|| "node-device".to_owned());
        let device_kind = kind.unwrap_or_else(|| "node".to_owned());
        let mut stream =
            dial_endpoint_v2_with_options(&endpoint, relay_host.as_deref(), &cfg, v2_secret)
                .await
                .map_err(|e| pairing_err(&e))?;
        let pair_res = if let Some(ref store) = self.store {
            drive_v2_pake_pair_initiator_with_store(
                stream.as_mut(),
                &self.identity,
                device_name,
                device_kind,
                code,
                v2_pinned,
                "paired-host".to_owned(),
                Vec::new(),
                store,
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        } else {
            drive_v2_pake_pair_initiator_with_timeout(
                stream.as_mut(),
                &self.identity,
                device_name,
                device_kind,
                code,
                v2_pinned,
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        };
        let _ = stream.close().await;
        let pair_res = pair_res.map_err(|e| pairing_err(&e))?;

        match pair_res.outcome {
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
                if self.store.is_some() {
                    self.sync_roster_from_store().await?;
                } else {
                    let mut roster = self
                        .roster
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    roster
                        .apply_v2_pair_initiator_outcome(
                            &pair_res.outcome,
                            h_id.clone(),
                            Vec::new(),
                        )
                        .map_err(|e| meeting::core_err(&e))?;
                }
                if host_pin_verified {
                    self.v2_sync_ctx().sync_listeners_async().await;
                }
                Ok(serde_json::json!({
                    "device_id": dev_id,
                    "host_id": h_id,
                    "sas": sas,
                    "status": if host_pin_verified { "active" } else { "pending" },
                    "host_confirmed": host_pin_verified,
                    "wire_version": 2,
                })
                .to_string())
            }
            V2PairOutcome::Rejected { error } => Err(pairing_rejected_err(&error)),
            V2PairOutcome::ResponderPending { .. } => {
                Err(to_generic_err("unexpected responder outcome"))
            }
        }
    }

    #[napi(js_name = "pairV2Accept")]
    pub async fn pair_v2_accept(&self, timeout_ms: Option<f64>) -> Result<String> {
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        let accepted = AtomicBool::new(false);
        let limiter = self.router.v2_pair_rate_limiter();
        let responder = self.responder();
        let call = self.v2_pairs.call();
        let res = accept_pair_until(wait, &self.pair_mgr, BurnExit::Never, |left| {
            call.next_attempt(left, |stream, guard| {
                accepted.store(true, Ordering::Release);
                responder.clone().pair_v2(stream, guard, limiter.clone())
            })
        })
        .await;
        // A pairing from the handshake of an earlier call counts as well.
        let finished = matches!(res, Ok(PairAccepted::Done(_)));
        let synced = if finished || accepted.load(Ordering::Acquire) {
            self.sync_roster_from_store().await
        } else {
            Ok(())
        };
        synced.map_err(|e| meeting::coded("storage", &e.reason))?;
        let pair_res = pair_accept_result(res, "timed out accepting v2 pair")?;

        match pair_res.outcome {
            V2PairOutcome::ResponderPending {
                device_id,
                pairing_sas,
                name,
                kind,
                ..
            } => Ok(serde_json::json!({
                "device_id": device_id,
                "sas": pairing_sas,
                "name": name,
                "kind": kind,
                "wire_version": 2,
            })
            .to_string()),
            V2PairOutcome::Rejected { error } => Err(pairing_rejected_err(&error)),
            V2PairOutcome::InitiatorPending { .. } => {
                Err(to_generic_err("unexpected initiator outcome"))
            }
        }
    }

    /// Wire v2 Day-2 connect; `endpoint` as in `connect`. A configured wake target with an
    /// explicit endpoint wakes the host first, then connects through the same policy path.
    #[napi(js_name = "connectV2")]
    pub async fn connect_v2(
        &self,
        endpoint: Option<String>,
        target_host_id: String,
        grant_json: Option<String>,
        relay_host: Option<String>,
    ) -> Result<Session> {
        let endpoint = endpoint.filter(|e| !e.is_empty());
        let grant = parse_grant(grant_json.as_deref())?;
        let args = ConnectArgs {
            wire: 2,
            endpoint,
            grant,
            relay_host,
            ..ConnectArgs::default()
        };
        self.connect_policy(&target_host_id, args, None).await
    }

    /// Day-2 connect with every option in one JSON object: `wire` (`1` or `2`),
    /// `grant` (object), `skipHeldGrant`, `endpoint`, `recovery_uri`, `replace_routes`,
    /// `route_policy` and `relay_host` (the expected relay challenge host of an explicit relay
    /// endpoint). `stream` asks for a byte stream in place of messages.
    #[napi]
    pub async fn connect_with_options(
        &self,
        target_host_id: String,
        options_json: String,
    ) -> Result<Session> {
        let opts: ConnectOptionsInput = parse_options(Some(&options_json), "options_json")?;
        let wire = opts.wire.unwrap_or(1);
        if wire != 1 && wire != 2 {
            return Err(to_invalid_arg("wire must be 1 or 2"));
        }
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        if opts.idle_timeout_ms == Some(0) {
            return Err(to_invalid_arg("idle_timeout_ms must be >= 1"));
        }
        let args = ConnectArgs {
            wire,
            endpoint: opts.endpoint.filter(|e| !e.is_empty()),
            grant: opts.grant,
            recovery_uri: opts.recovery_uri.filter(|u| !u.is_empty()),
            replace_routes: opts.replace_routes.unwrap_or(false),
            policy: Some(policy),
            relay_host: opts.relay_host,
            idle_timeout: opts.idle_timeout_ms.map(Duration::from_millis),
            skip_held_grant: opts.skip_held_grant.unwrap_or(false),
            stream: opts.stream.unwrap_or(false),
        };
        self.connect_policy(&target_host_id, args, None).await
    }

    /// Waits up to `timeoutMs` for host confirmation (`refused_pending`) on Wire v2.
    /// `optionsJson` defaults `wire` to `2`; `wire != 2` or `timeoutMs <= 0` rejects.
    #[napi(js_name = "awaitHostConfirmation")]
    pub async fn await_host_confirmation(
        &self,
        target_host_id: String,
        timeout_ms: f64,
        options_json: Option<String>,
    ) -> Result<Session> {
        let timeout_ms = f64_to_u64(timeout_ms, "timeout_ms")?;
        if timeout_ms == 0 {
            return Err(to_invalid_arg("timeout_ms must be >= 1"));
        }
        let opts: ConnectOptionsInput = parse_options(options_json.as_deref(), "options_json")?;
        let wire = opts.wire.unwrap_or(2);
        if wire != 2 {
            return Err(to_invalid_arg(format!(
                "invalid wire {wire}: awaitHostConfirmation requires wire 2"
            )));
        }
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        if opts.idle_timeout_ms == Some(0) {
            return Err(to_invalid_arg("idle_timeout_ms must be >= 1"));
        }
        let args = ConnectArgs {
            wire,
            endpoint: opts.endpoint.filter(|e| !e.is_empty()),
            grant: opts.grant,
            recovery_uri: opts.recovery_uri.filter(|u| !u.is_empty()),
            replace_routes: opts.replace_routes.unwrap_or(false),
            policy: Some(policy),
            relay_host: opts.relay_host,
            idle_timeout: opts.idle_timeout_ms.map(Duration::from_millis),
            skip_held_grant: opts.skip_held_grant.unwrap_or(false),
            stream: opts.stream.unwrap_or(false),
        };
        self.connect_policy(
            &target_host_id,
            args,
            Some(Duration::from_millis(timeout_ms)),
        )
        .await
    }

    /// Issues a pairing URI from the current announced route set.
    /// Options `{"kind": "auto"|"lan"|"remote", "host_name": str, "sign_routes": bool, "include_exp": bool}`.
    #[napi]
    pub async fn issue_pairing_uri(&self, options_json: Option<String>) -> Result<String> {
        let opts: IssueUriOptions = parse_options(options_json.as_deref(), "options_json")?;
        let requested_kind = match opts.kind.as_deref() {
            None | Some("") => None,
            Some(k) if k.eq_ignore_ascii_case("auto") => None,
            Some(k) => Some(k.parse::<PairingCodeKind>().map_err(to_invalid_arg)?),
        };
        let sign_routes = opts
            .sign_routes
            .unwrap_or(self.snapshot_transport_cfg().sign_routes);
        let host_name = opts
            .host_name
            .unwrap_or_else(|| self.identity.host_id().to_owned());
        self.announce.settle().await;
        let announcer = self.announce.announcer()?;
        let mgr = Arc::clone(&self.pair_mgr);
        // The announcer publishes before it takes the manager (runtime lock order); this call
        // must not hold the manager.
        let issued = tokio::task::spawn_blocking(move || {
            announcer.issue_pairing_uri(
                &mgr,
                &host_name,
                IssueOptions {
                    requested_kind,
                    sign_routes,
                    include_exp: opts.include_exp.unwrap_or(false),
                },
                unix_ms(),
            )
        })
        .await
        .map_err(to_generic_err)?
        .map_err(rt_err)?;
        let dropped: Vec<serde_json::Value> = issued
            .dropped
            .iter()
            .map(|d| serde_json::json!({ "hint": d.redacted_hint(), "reason": d.reason }))
            .collect();
        Ok(serde_json::json!({
            "uri": issued.uri,
            "code_kind": code_kind_name(issued.code_kind),
            "dropped": dropped,
            "uri_len": issued.uri_len,
            "qr_version_m": issued.qr_version_m,
            "route_seq": issued.route_seq,
            "expires_at": issued.expires_at,
        })
        .to_string())
    }

    /// Pairs over Wire v1 from a scanned pairing URI: races its hints (or only
    /// `options.endpoint`) and persists the routes `options.route_policy` allows.
    /// Options `{"route_policy", "save_route", "endpoint", "code"}`.
    #[napi]
    pub async fn pair_uri(
        &self,
        pairing_uri: String,
        name: Option<String>,
        kind: Option<String>,
        options_json: Option<String>,
    ) -> Result<String> {
        self.pair_uri_impl(false, &pairing_uri, name, kind, options_json)
            .await
    }

    /// As `pairUri` over Wire v2 PAKE, one rung at a time.
    #[napi(js_name = "pairV2Uri")]
    pub async fn pair_v2_uri(
        &self,
        pairing_uri: String,
        name: Option<String>,
        kind: Option<String>,
        options_json: Option<String>,
    ) -> Result<String> {
        self.pair_uri_impl(true, &pairing_uri, name, kind, options_json)
            .await
    }

    /// Replaces the peer's `operator` routes. `routes_json` is a JSON array of endpoint strings
    /// (at most six; an empty array clears them). Returns the peer's full route list.
    #[napi]
    pub async fn set_peer_routes(&self, peer_id: String, routes_json: String) -> Result<String> {
        let raw: Vec<String> = serde_json::from_str(&routes_json)
            .map_err(|e| json_err("routes_json (expected an array of strings)", &e))?;
        let clear_id = peer_id.clone();
        let routes = update_roster_async(
            self.store.as_ref(),
            &self.store_lock,
            &self.roster,
            &self.identity,
            &self.p2p_v2_sync,
            &self.relay_v2_sync,
            move |roster| set_peer_routes(roster, &peer_id, &raw),
        )
        .await?;
        self.clear_lkg_route(&clear_id);
        Ok(routes_json_array(&routes).to_string())
    }

    /// `{"routes": [{"hint", "source"}], "route_meta": {"seq", "issued_at", "origin"} | null,
    /// "last_route_set": {"outcome", "seq"} | null}` for one peer.
    #[napi]
    pub async fn peer_routes(&self, peer_id: String) -> Result<String> {
        self.sync_roster_from_store().await?;
        let last = self.access.last_route_set(&peer_id);
        let view =
            peer_routes(&lock_roster(&self.roster), &peer_id, last).map_err(to_generic_err)?;
        Ok(serde_json::json!({
            "routes": routes_json_array(&view.routes),
            "route_meta": view.route_meta.map(|m| serde_json::json!({
                "seq": m.seq,
                "issued_at": m.issued_at,
                "origin": m.origin,
            })),
            "last_route_set": view.last_route_set.map(|l| serde_json::json!({
                "outcome": l.outcome,
                "seq": l.seq,
            })),
        })
        .to_string())
    }

    /// Removes the peer's routes of `source` (`"operator"` when omitted, `"signed"`,
    /// `"committed"` or `"all"`).
    #[napi]
    pub async fn clear_peer_routes(&self, peer_id: String, source: Option<String>) -> Result<()> {
        let source = match source.as_deref() {
            None | Some("" | "operator") => Some(RouteSource::Operator),
            Some("signed") => Some(RouteSource::Signed),
            Some("committed") => Some(RouteSource::Committed),
            Some("all") => None,
            Some(other) => {
                return Err(to_invalid_arg(format!("invalid route source '{other}'")));
            }
        };
        let clear_id = peer_id.clone();
        update_roster_async(
            self.store.as_ref(),
            &self.store_lock,
            &self.roster,
            &self.identity,
            &self.p2p_v2_sync,
            &self.relay_v2_sync,
            move |roster| clear_peer_routes(roster, &peer_id, source),
        )
        .await?;
        self.clear_lkg_route(&clear_id);
        Ok(())
    }

    /// Applies a fresh signed pairing URI to the matching paired host offline. Options
    /// `{"replace_routes", "route_policy"}`. Returns `{"peer_id", "applied", "reason",
    /// "route_seq"}`.
    #[napi]
    pub async fn apply_route_uri(
        &self,
        pairing_uri: String,
        options_json: Option<String>,
    ) -> Result<String> {
        let opts: ApplyRouteOptions = parse_options(options_json.as_deref(), "options_json")?;
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        let uri = PairingUri::parse(&pairing_uri).map_err(to_invalid_arg)?;
        let apply = RouteApplyOpts {
            policy,
            replace_routes: opts.replace_routes.unwrap_or(false),
        };
        let res = update_roster_async(
            self.store.as_ref(),
            &self.store_lock,
            &self.roster,
            &self.identity,
            &self.p2p_v2_sync,
            &self.relay_v2_sync,
            move |roster| apply_signed_route_uri(roster, &uri, apply),
        )
        .await?;
        if res.applied {
            self.clear_lkg_route(&res.peer_id);
        }
        Ok(serde_json::json!({
            "peer_id": res.peer_id,
            "applied": res.applied,
            "reason": res.reason,
            "route_seq": res.route_meta.map(|m| m.seq),
        })
        .to_string())
    }

    /// Re-scans the host's addresses and publishes the announced route set. `snapshot_json` is
    /// the complete current network snapshot `{"networks": [{"id", "iface", "if_index",
    /// "transports", "addrs"}]}`; `null` re-enumerates natively (or reuses the retained
    /// snapshot after one was passed). Returns `{"route_seq", "changed"}`.
    #[napi]
    pub async fn refresh_routes(&self, snapshot_json: Option<String>) -> Result<String> {
        let snapshot = snapshot_json
            .filter(|s| !s.is_empty())
            .map(|s| NetworkSnapshot::from_json(&s))
            .transpose()
            .map_err(rt_invalid_arg)?;
        if let Some(ref snap) = snapshot {
            *self
                .latest_snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snap.clone());
        }
        self.announce.settle().await;
        let announcer = self.announce.announcer()?;
        let out = tokio::task::spawn_blocking(move || announcer.refresh(unix_ms(), snapshot))
            .await
            .map_err(to_generic_err)?
            .map_err(to_generic_err)?;
        Ok(serde_json::json!({
            "route_seq": out.route_seq(),
            "changed": out.changed,
        })
        .to_string())
    }

    #[napi(js_name = "setExternalPathMonitor")]
    pub fn set_external_path_monitor(&self, active: bool) -> Result<()> {
        self.announce.set_external_monitor(active)
    }

    #[napi(js_name = "acceptV2")]
    pub async fn accept_v2(&self, timeout_ms: Option<f64>) -> Result<Session> {
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        let limiter = self.router.v2_session_rate_limiter();
        let responder = self.responder();
        let next = self.v2_sessions.next(wait, |inbound| {
            let accepting = responder.clone().session_v2(inbound, limiter.clone());
            async { Some(accepting.await) }
        });
        let driver = accepted_driver(next.await, "timed out accepting v2 session")?;
        self.accepted_session(SessionBackend::V2(Arc::new(driver.into_concurrent())))
            .await
    }

    /// Opens a meeting on `relay_url`. `cancel_id` is the switch `index.js` registered for an
    /// `AbortSignal`.
    #[napi(js_name = "openMeeting")]
    pub async fn open_meeting(
        &self,
        relay_url: String,
        options: Option<MeetingOpenOptions>,
        cancel_id: Option<f64>,
    ) -> Result<OpenedMeeting> {
        self.open_meeting_impl(relay_url, options, cancel_id).await
    }

    #[napi(js_name = "waitMeeting")]
    pub async fn wait_meeting(
        &self,
        meeting_id: String,
        timeout_ms: Option<f64>,
        cancel_id: Option<f64>,
    ) -> Result<MeetingEventInfo> {
        self.wait_meeting_impl(meeting_id, timeout_ms, cancel_id)
            .await
    }

    #[napi(js_name = "closeMeeting")]
    pub async fn close_meeting(&self, meeting_id: String) -> Result<()> {
        self.close_meeting_impl(meeting_id).await
    }

    #[napi(js_name = "pairMeeting")]
    pub async fn pair_meeting(
        &self,
        relay_url: String,
        code: String,
        options: Option<MeetingPairOptionsInput>,
        cancel_id: Option<f64>,
    ) -> Result<PairMeetingResult> {
        self.pair_meeting_impl(relay_url, code, options, cancel_id)
            .await
    }

    #[napi]
    pub fn close(&self) {
        self.meetings.close();
        self.share_closed.store(true, Ordering::Release);
        self.p2p_v2_sync.stop_all();
        self.relay_v2_sync.stop_all();
        self.announce.stop();
        self.shutdown_share_supervisor();
        self.router.close();
        self.close_cached_dialers();
        let pools: Vec<Arc<GroupPool>> = self
            .groups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .filter_map(|w| w.upgrade())
            .collect();
        let pools_v2: Vec<Arc<GroupPoolV2>> = self
            .groups_v2
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .filter_map(|w| w.upgrade())
            .collect();
        within_runtime_if_available(|| {
            for pool in pools {
                pool.close();
            }
            for pool in pools_v2 {
                pool.close();
            }
        });
    }

    /// Creates a revocable share link and returns its signed URI and metadata JSON.
    #[napi(js_name = "issueShareUri")]
    pub async fn issue_share_uri(&self, options_json: String) -> Result<String> {
        let input: ShareIssueOptionsInput =
            serde_json::from_str(&options_json).map_err(|e| json_err("options_json", &e))?;
        let audience = parse_share_audience(
            input.audience.as_deref(),
            input.max_devices,
            input.subject_b64.as_deref(),
        )
        .map_err(|e| share_core_err(&e))?;
        let opts = IssueShareOptions {
            caps: input.caps,
            label: input.label,
            ttl_secs: input.ttl_secs,
            audience,
            max_concurrent: input.max_concurrent,
            host_name: input.host_name,
            advertise_local: input.advertise_local.unwrap_or(false),
        };
        let base_direct_hints = self.share_base_direct_hints();
        let sup = self.ensure_share_supervisor(false).await?;
        sup.start_expiry_sweep();
        let issued = sup
            .issue_share_uri(opts, base_direct_hints)
            .await
            .map_err(|e| share_rt_err(&e))?;
        let dropped: Vec<serde_json::Value> = issued
            .dropped
            .iter()
            .map(|d| serde_json::json!({ "hint": redact_hint(&d.hint), "reason": d.reason }))
            .collect();
        Ok(serde_json::json!({
            "share_id": issued.share_id,
            "uri": issued.uri,
            "uri_len": issued.uri_len,
            "qr_version_m": issued.qr_version_m,
            "route_seq": issued.route_seq,
            "expires_at": issued.expires_at,
            "audience": issued.audience.as_str(),
            "caps": issued.caps,
            "dropped": dropped,
        })
        .to_string())
    }

    /// Lists live share summaries as a JSON array without exposing `sk` or `transport_seed`.
    #[napi(js_name = "listShares")]
    pub async fn list_shares(&self) -> Result<String> {
        let sup = self.existing_share_supervisor();
        let access = self.stream_access.clone();
        let list = tokio::task::spawn_blocking(move || match sup {
            Some(sup) => sup.list_shares(),
            None => access
                .load()
                .map(|r| r.shares().list_live_summaries(now_unix())),
        })
        .await
        .map_err(to_generic_err)?
        .map_err(|e| share_rt_err(&e))?;
        serde_json::to_string(&list).map_err(to_generic_err)
    }

    /// Withdraws a share link immediately and cuts open guest sessions.
    #[napi(js_name = "withdrawShare")]
    pub async fn withdraw_share(&self, share_id: String) -> Result<()> {
        let sup = self
            .existing_share_supervisor()
            .unwrap_or_else(|| Arc::new(self.temp_share_supervisor()));
        sup.withdraw_share(&share_id)
            .await
            .map_err(|e| share_rt_err(&e))
    }

    /// Marks `deviceId` as kicked on a `claim` share without revoking any paired entry.
    #[napi(js_name = "kickShareDevice")]
    pub async fn kick_share_device(&self, share_id: String, device_id: String) -> Result<()> {
        let sup = self
            .existing_share_supervisor()
            .unwrap_or_else(|| Arc::new(self.temp_share_supervisor()));
        sup.kick_share_device(&share_id, &device_id)
            .await
            .map_err(|e| share_rt_err(&e))
    }

    /// Connects to a revocable `tendril://share` URI without mutating the caller roster.
    #[napi(js_name = "connectShare")]
    pub async fn connect_share(
        &self,
        share_uri: String,
        options_json: Option<String>,
    ) -> Result<Session> {
        let input: ShareConnectOptionsInput =
            parse_options(options_json.as_deref(), "options_json")?;
        if input.idle_timeout_ms == Some(0) {
            return Err(to_invalid_arg("idle_timeout_ms must be >= 1"));
        }
        let anchor_signing_pub = match input.anchor_signing_pub_b64.as_deref() {
            None | Some("") => None,
            Some(raw) => Some(HybridSigningPublicKey::from_b64url(raw).map_err(|_| {
                share_core_err(&CoreError::InvalidShareUri(
                    "invalid anchor_signing_pub_b64".into(),
                ))
            })?),
        };
        let anchor_grant = match input.anchor_grant_json.as_deref() {
            None | Some("") => None,
            Some(raw) => Some(
                serde_json::from_str::<Grant>(raw)
                    .map_err(|e| json_err("anchor_grant_json", &e))?,
            ),
        };
        let endpoint = input.endpoint.filter(|e| !e.is_empty());
        let (dialer_config, relay_auth_origins, write_timeout) = {
            let cfg = self.snapshot_transport_cfg();
            let dialer_config = cfg
                .hint_dialers(None, endpoint.as_deref())
                .map_err(|e| share_rt_err(&e))?
                .config()
                .clone();
            (
                dialer_config,
                cfg.relay_auth_origins.clone(),
                cfg.session_write_timeout,
            )
        };
        let opts = ConnectShareOptions {
            endpoint,
            name: input.name,
            stream: input.stream.unwrap_or(false),
            anchor_signing_pub,
            anchor_grant,
            idle_timeout_ms: input.idle_timeout_ms,
            ephemeral_identity: input.ephemeral_identity,
            dialer_config,
            relay_auth_origins,
        };
        let driver = rt_connect_share(&self.identity, &share_uri, opts)
            .await
            .map_err(|e| share_rt_err(&e))?;
        let backend = SessionBackend::V2(Arc::new(driver.into_concurrent()));
        backend.set_write_timeout(write_timeout);
        Ok(self.new_session(backend, true))
    }
}

enum SessionBackend {
    V1(Arc<ConcurrentSession>),
    V2(Arc<ConcurrentV2Session>),
}

impl SessionBackend {
    /// The `route_seq` the client sent in `SessionHello` (responder sessions).
    fn peer_route_seq(&self) -> Option<u64> {
        match self {
            Self::V1(s) => s.peer_route_seq(),
            Self::V2(s) => s.peer_route_seq(),
        }
    }

    /// Lets a send notice that the roster of `access` no longer admits the peer.
    fn follow_roster(&self, access: &RosterAccess) {
        match self {
            Self::V1(s) => s.follow_roster(access),
            Self::V2(s) => s.follow_roster(access),
        }
    }

    fn set_write_timeout(&self, limit: Duration) {
        match self {
            Self::V1(s) => s.set_write_timeout(limit),
            Self::V2(s) => s.set_write_timeout(limit),
        }
    }

    fn route_sink(&self) -> Arc<dyn RouteSetSink> {
        match self {
            Self::V1(s) => Arc::clone(s) as Arc<dyn RouteSetSink>,
            Self::V2(s) => Arc::clone(s) as Arc<dyn RouteSetSink>,
        }
    }

    fn peer_device_id(&self) -> Option<String> {
        match self {
            Self::V1(s) => s.peer_device_id(),
            Self::V2(s) => Some(s.peer_device_id().to_owned()),
        }
    }

    fn is_stream(&self) -> bool {
        match self {
            Self::V1(s) => s.is_stream(),
            Self::V2(s) => s.is_stream(),
        }
    }

    async fn open_stream(
        &self,
        access: RosterAccess,
        cfg: SessionStreamConfig,
    ) -> std::result::Result<SessionStream, RuntimeError> {
        match self {
            Self::V1(s) => s.open_stream(access, cfg).await,
            Self::V2(s) => s.open_stream(access, cfg).await,
        }
    }

    async fn send_data(&self, payload: &[u8]) -> std::result::Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data(payload).await,
            Self::V2(s) => s.send_data(payload).await,
        }
    }

    async fn next_event_locked_now(
        &self,
        roster: &StdMutex<Roster>,
    ) -> std::result::Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(s) => s.next_event_locked_now(roster).await,
            Self::V2(s) => s.next_event_locked_now(roster).await,
        }
    }

    fn authorize_locked(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &StdMutex<Roster>,
    ) -> (
        std::result::Result<(), CoreError>,
        tendril_core::grants::AuditEvent,
    ) {
        match self {
            Self::V1(s) => s.authorize_locked(requested_cap, now_unix, roster),
            Self::V2(s) => s.authorize_locked(requested_cap, now_unix, roster),
        }
    }

    fn authorize_path_locked(
        &self,
        action: &str,
        path: &str,
        now_unix: u64,
        roster: &StdMutex<Roster>,
    ) -> (
        std::result::Result<(), CoreError>,
        tendril_core::grants::AuditEvent,
    ) {
        match self {
            Self::V1(s) => s.authorize_path_locked(action, path, now_unix, roster),
            Self::V2(s) => s.authorize_path_locked(action, path, now_unix, roster),
        }
    }

    fn provider_id(&self) -> ProviderId {
        match self {
            Self::V1(s) => s.provider_id(),
            Self::V2(s) => s.provider_id(),
        }
    }

    fn route(&self) -> tendril_core::SessionRoute {
        match self {
            Self::V1(s) => s.route(),
            Self::V2(s) => s.route(),
        }
    }

    async fn grant(
        &self,
        access: &RosterAccess,
        identity: &EndpointIdentity,
        caps: Vec<String>,
        ttl_secs: u64,
    ) -> std::result::Result<Grant, RuntimeError> {
        match self {
            Self::V1(s) => s.grant(access, identity, caps, ttl_secs).await,
            Self::V2(s) => s.grant(access, identity, caps, ttl_secs).await,
        }
    }

    async fn send_rekey(&self) -> std::result::Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_rekey().await,
            Self::V2(s) => s.send_rekey().await,
        }
    }

    async fn send_close(&self, code: u16, reason: &str) -> std::result::Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_close(code, reason).await,
            Self::V2(s) => s.send_close(code, reason).await,
        }
    }
}

#[napi]
pub struct Session {
    store: Option<Arc<StateStore>>,
    store_lock: Arc<AsyncMutex<()>>,
    identity: Arc<EndpointIdentity>,
    roster: Arc<StdMutex<Roster>>,
    p2p_v2_sync: Arc<P2pV2RosterSync>,
    relay_v2_sync: Arc<RelayV2RosterSync>,
    access: RosterAccess,
    /// The roster of the live sessions, for the checks of an open stream.
    stream_access: RosterAccess,
    session: Arc<SessionBackend>,
    /// `true` for a session this endpoint dialed: only an initiator maps a refusal close.
    initiator: bool,
}

impl Session {
    /// Hands an ordinary-session `0x0A`/`0x0B`/`0x0E`/`0x0F` to the runtime when the endpoint
    /// has a state store and reports the redacted outcome. Store-less endpoints surface the
    /// unverified event instead.
    async fn group_frame_json(&self, ev: SessionEvent) -> Result<serde_json::Value> {
        if let Some(store) = self.store.as_ref() {
            // The runtime reads the stored roster: commit held revocations first.
            sync_roster_async(
                self.store.as_ref(),
                &self.store_lock,
                &self.roster,
                &self.identity,
                &self.p2p_v2_sync,
                &self.relay_v2_sync,
            )
            .await?;
            let peer = self.session.peer_device_id().ok_or_else(|| {
                Error::new(Status::GenericFailure, "session peer is not authenticated")
            })?;
            let store = Arc::clone(store);
            let local_id = self.identity.device_id();
            let local_static = *self.identity.static_key().public_bytes();
            let probe = ev.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                if let Some(val) = group_v2::handle_v2_session_event(
                    &store,
                    &local_id,
                    &local_static,
                    &peer,
                    &probe,
                ) {
                    return Some(val);
                }
                handle_session_group_frame(&store, &local_id, &peer, &probe)
                    .map(|o| group_frame_outcome_json(&o))
            })
            .await
            .map_err(to_generic_err)?;
            if let Some(outcome) = outcome {
                return Ok(outcome);
            }
        }
        match &ev {
            SessionEvent::GroupManifestReceived(manifest) => Ok(serde_json::json!({
                "status": "event",
                "event": "group_manifest_unverified",
                "group_id": manifest.group_id,
                "seq": manifest.seq,
                "manifest_json": manifest_json(manifest)?,
            })),
            SessionEvent::GroupRendezvousReceived(frame) => Ok(serde_json::json!({
                "status": "event",
                "event": "group_rendezvous_unverified",
                "group_id": frame.group_id,
                "seq": frame.seq,
            })),
            SessionEvent::GroupBundleReceived(artifact) => Ok(serde_json::json!({
                "status": "event",
                "event": "group_bundle_unverified",
                "group_id": artifact.group_id(),
                "kind": artifact.kind() as u8,
            })),
            SessionEvent::GroupEdgeBootstrapReceived(frame) => Ok(serde_json::json!({
                "status": "event",
                "event": "group_edge_bootstrap_unverified",
                "group_id": frame.group_id(),
                "rv_seq": frame.rv_seq(),
            })),
            _ => Err(Error::new(
                Status::GenericFailure,
                "not a group frame event",
            )),
        }
    }
}

fn group_frame_outcome_json(outcome: &GroupFrameOutcome) -> serde_json::Value {
    let kind = match outcome.kind {
        GroupFrameKind::Manifest => "manifest",
        GroupFrameKind::Rendezvous => "rendezvous",
    };
    let verdict = if outcome.ingested {
        "ingested"
    } else {
        "rejected"
    };
    let mut val = serde_json::json!({
        "status": "event",
        "event": format!("group_{kind}_{verdict}"),
        "group_id": outcome.group_id,
        "seq": outcome.seq,
    });
    if let Some(error) = &outcome.error {
        val["error"] = serde_json::Value::String(error.clone());
    }
    val
}

#[napi]
impl Session {
    #[napi(getter)]
    pub fn peer_id(&self) -> Result<String> {
        self.session
            .peer_device_id()
            .ok_or_else(|| Error::new(Status::GenericFailure, "session peer is not authenticated"))
    }

    /// The path provider: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`.
    #[napi(getter)]
    pub fn path(&self) -> String {
        self.session.provider_id().as_str().to_owned()
    }

    /// Privacy-preserving route descriptor JSON
    /// `{"provider", "path_class": "lan"|"remote", "upgraded"}` with no remote address.
    #[napi]
    pub fn route_json(&self) -> Result<String> {
        serde_json::to_string(&self.session.route())
            .map_err(|e| Error::from_reason(format!("route serialization failed: {e}")))
    }

    /// Whether the grant of this session covers `action` on `path`.
    #[napi]
    pub fn authorize_path(&self, action: String, path: String) -> bool {
        self.session
            .authorize_path_locked(&action, &path, now_unix(), &self.roster)
            .0
            .is_ok()
    }

    /// Grants `caps` to the peer of this accepted session and resolves to the grant JSON. The
    /// grant is saved, made the grant of this session and sent; the client keeps it. A dialed
    /// session rejects and mints nothing. `index.d.ts` holds the whole contract.
    #[napi]
    pub async fn grant(&self, caps: Vec<String>, ttl_secs: Option<f64>) -> Result<String> {
        let ttl = match ttl_secs {
            Some(v) => f64_to_u64(v, "ttl_secs")?,
            None => 3600,
        };
        let grant = self
            .session
            .grant(&self.access, &self.identity, caps, ttl)
            .await
            .map_err(|e| grant_err(&e))?;
        serde_json::to_string(&grant).map_err(to_generic_err)
    }

    /// `true` for a session that carries a byte stream and no messages.
    #[napi(getter)]
    pub fn is_stream(&self) -> bool {
        self.session.is_stream()
    }

    /// Opens the byte stream of a stream session. `index.js` wraps it in a `Duplex`.
    #[napi]
    pub async fn open_stream(
        &self,
        options: Option<stream::StreamOptions>,
    ) -> Result<stream::NativeStream> {
        let cfg = stream::config(options)?;
        self.session
            .open_stream(self.stream_access.clone(), cfg)
            .await
            .map(stream::NativeStream::new)
            .map_err(|e| stream::stream_err(&e))
    }

    #[napi]
    pub async fn send_data(&self, payload: Buffer) -> Result<()> {
        self.session
            .send_data(payload.as_ref())
            .await
            .map_err(|e| session_err(&e, e.to_string()))
    }

    #[napi]
    pub async fn poll_event(&self, timeout_ms: Option<f64>) -> Result<String> {
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        match timeout(wait, self.session.next_event_locked_now(&self.roster)).await {
            Ok(Ok(Some(ev))) => {
                let json = match ev {
                    SessionEvent::AppData(data) => serde_json::json!({
                        "status": "event",
                        "event": "data",
                        "data_b64": b64url_encode(&data),
                    }),
                    SessionEvent::Rekeyed { direction } => serde_json::json!({
                        "status": "event",
                        "event": "rekeyed",
                        "direction": format!("{direction:?}"),
                    }),
                    SessionEvent::GrantUpdated(g) => serde_json::json!({
                        "status": "event",
                        "event": "grant_updated",
                        "grant": g,
                    }),
                    SessionEvent::GrantRejected { reason } => serde_json::json!({
                        "status": "event",
                        "event": "grant_rejected",
                        "reason": reason,
                    }),
                    SessionEvent::RevocationUpdated { issuer, seq } => {
                        sync_roster_async(
                            self.store.as_ref(),
                            &self.store_lock,
                            &self.roster,
                            &self.identity,
                            &self.p2p_v2_sync,
                            &self.relay_v2_sync,
                        )
                        .await?;
                        serde_json::json!({
                            "status": "event",
                            "event": "revocation_updated",
                            "issuer": issuer,
                            "seq": seq,
                        })
                    }
                    SessionEvent::PongReceived(cookie) => serde_json::json!({
                        "status": "event",
                        "event": "pong",
                        "cookie": cookie,
                    }),
                    SessionEvent::Audit(audit) => serde_json::json!({
                        "status": "event",
                        "event": "audit",
                        "audit": audit,
                    }),
                    ev @ (SessionEvent::GroupManifestReceived(_)
                    | SessionEvent::GroupRendezvousReceived(_)
                    | SessionEvent::GroupBundleReceived(_)
                    | SessionEvent::GroupEdgeBootstrapReceived(_)) => {
                        self.group_frame_json(ev).await?
                    }
                    SessionEvent::PathUpgrade(msg) => serde_json::json!({
                        "status": "event",
                        "event": "path_upgrade",
                        "upgrade": msg,
                    }),
                    SessionEvent::RouteChanged(route) => serde_json::json!({
                        "status": "event",
                        "event": "route_changed",
                        "route": route,
                    }),
                    SessionEvent::Closed { code, reason } => serde_json::json!({
                        "status": "event",
                        "event": "closed",
                        "code": code,
                        "reason": reason,
                        "refusal": self
                            .initiator
                            .then(|| RefusalReason::from_close_code(code))
                            .flatten()
                            .map(RefusalReason::name),
                    }),
                };
                Ok(json.to_string())
            }
            Ok(Ok(None)) => Ok(serde_json::json!({ "status": "eof" }).to_string()),
            Ok(Err(e)) => {
                // A failed event can leave a revocation in memory only (a fork, say).
                let commit_err = sync_roster_async(
                    self.store.as_ref(),
                    &self.store_lock,
                    &self.roster,
                    &self.identity,
                    &self.p2p_v2_sync,
                    &self.relay_v2_sync,
                )
                .await
                .err();
                match commit_err {
                    None => Err(session_err(&e, e.to_string())),
                    Some(pe) => Err(session_err(&e, format!("{e} ({pe})"))),
                }
            }
            Err(_) => Ok(serde_json::json!({ "status": "would_block" }).to_string()),
        }
    }

    #[napi]
    pub fn authorize(&self, requested_cap: String) -> bool {
        self.session
            .authorize_locked(&requested_cap, now_unix(), &self.roster)
            .0
            .is_ok()
    }

    #[napi]
    pub async fn rekey(&self) -> Result<()> {
        self.session
            .send_rekey()
            .await
            .map_err(|e| session_err(&e, e.to_string()))
    }

    #[napi]
    pub async fn close(&self, code: Option<f64>, reason: Option<String>) -> Result<()> {
        let close_code = f64_to_u16(code, 1000, "code")?;
        self.session
            .send_close(close_code, reason.as_deref().unwrap_or("normal"))
            .await
            .map_err(|e| session_err(&e, e.to_string()))
    }
}

fn manifest_json(manifest: &GroupManifest) -> Result<String> {
    let bytes = manifest.to_wire_bytes().map_err(to_generic_err)?;
    String::from_utf8(bytes).map_err(to_generic_err)
}

fn report_json(report: &BroadcastReport) -> Result<String> {
    serde_json::to_string(report).map_err(to_generic_err)
}

fn group_event_json(event: &GroupEvent) -> String {
    match event {
        GroupEvent::AppData {
            sender_device_id,
            payload,
        } => serde_json::json!({
            "event": "app_data",
            "sender_device_id": sender_device_id,
            "payload_b64": b64url_encode(payload),
        }),
        GroupEvent::ManifestUpdated { seq } => serde_json::json!({
            "event": "manifest_updated",
            "seq": seq,
        }),
        GroupEvent::MemberJoined { device_id } => serde_json::json!({
            "event": "member_joined",
            "device_id": device_id,
        }),
        GroupEvent::MemberRevoked { device_id } => serde_json::json!({
            "event": "member_revoked",
            "device_id": device_id,
        }),
        GroupEvent::Audit(audit) => serde_json::json!({
            "event": "audit",
            "audit": audit,
        }),
    }
    .to_string()
}

#[napi]
pub struct Group {
    pool: Arc<GroupPool>,
    local_endpoint: Option<String>,
}

impl Group {
    fn ensure_open(&self) -> Result<()> {
        if self.pool.is_closed() {
            return Err(Error::new(Status::GenericFailure, "group is closed"));
        }
        Ok(())
    }
}

#[napi]
impl Group {
    #[napi(getter)]
    pub fn group_id(&self) -> String {
        self.pool.group_id().to_owned()
    }

    #[napi(getter)]
    pub fn local_endpoint(&self) -> Option<String> {
        self.local_endpoint.clone()
    }

    #[napi]
    pub async fn broadcast(&self, data: Buffer, required_cap: Option<String>) -> Result<String> {
        self.ensure_open()?;
        let cap = required_cap.filter(|s| !s.is_empty());
        let report = self
            .pool
            .broadcast(cap.as_deref(), data.as_ref())
            .await
            .map_err(to_generic_err)?;
        report_json(&report)
    }

    #[napi]
    pub async fn sync(&self) -> Result<String> {
        self.ensure_open()?;
        let report = self.pool.sync().await.map_err(to_generic_err)?;
        report_json(&report)
    }

    #[napi]
    pub async fn poll_event(&self, timeout_ms: Option<f64>) -> Result<Option<String>> {
        self.ensure_open()?;
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        Ok(self
            .pool
            .poll_event(wait)
            .await
            .map(|ev| group_event_json(&ev)))
    }

    #[napi]
    pub fn authorize_peer(&self, peer_id: String, cap: String) -> Result<bool> {
        self.ensure_open()?;
        self.pool
            .authorize_peer(&peer_id, &cap)
            .map(|()| true)
            .map_err(to_generic_err)
    }

    #[napi]
    pub async fn close(&self) {
        self.pool.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendril_core::grants::{RevocationListUnsigned, sign_crl};

    fn attempt(error: RuntimeError, committed: bool, failures: Vec<RuntimeError>) -> AttemptError {
        AttemptError {
            error,
            committed,
            skipped: Vec::new(),
            failures: failures
                .into_iter()
                .map(|error| tendril_runtime::driver::CandidateFailure {
                    hint: "direct:127.0.0.1:9".to_owned(),
                    provider: ProviderId::Direct,
                    error,
                })
                .collect(),
        }
    }

    fn wake_config(pre_wake: bool, max_attempts: usize) -> WakeTransportSettings {
        let mut spec = WakeConfigSpec::default();
        spec.wake_url = Some("http://127.0.0.1:9/".to_owned());
        spec.wake_adapter = Some(WakeAdapterKind::Webhook);
        spec.wake_secret_b64 = Some(b64url_encode(&[7u8; 32]));
        spec.wake_pre_wake = Some(pre_wake);
        spec.wake_retry_delay_ms = Some(0);
        spec.wake_max_attempts = Some(max_attempts);
        spec.wake_timeout_ms = Some(50);
        spec.wake_coalesce_secs = Some(0);
        build_wake_provider(spec).unwrap().unwrap()
    }

    /// Runs `connect_with_wake_policy` against a connect that always fails with `attempts`'
    /// outcome and returns how many connects ran: the call site's retry decision.
    async fn connects_run(wake: &WakeTransportSettings, make: impl Fn() -> AttemptError) -> usize {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let res: std::result::Result<((), _), AttemptError> =
            connect_with_wake_policy(&wake.to_dial_options(), || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let err = make();
                async move { Err(err) }
            })
            .await;
        assert!(res.is_err());
        calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn wake_retries_transport_misses_and_relay_offline_only() {
        let offline = || RuntimeError::RelayOffline(tendril_runtime::RelayOffline::V2Dial);
        let io = || RuntimeError::Io(std::io::Error::other("refused"));
        let wake = wake_config(false, 3);
        // Wakeable: retried up to max_attempts after the first connect.
        assert_eq!(
            connects_run(&wake, || attempt(io(), false, vec![io()])).await,
            4
        );
        assert_eq!(
            connects_run(&wake, || attempt(RuntimeError::Closed, false, vec![])).await,
            4
        );
        assert_eq!(
            connects_run(&wake, || attempt(offline(), false, vec![offline()])).await,
            4
        );
        // Fail fast: one connect, no wake: committed, auth, policy and other refusals.
        assert_eq!(
            connects_run(&wake, || attempt(offline(), true, vec![offline()])).await,
            1
        );
        assert_eq!(
            connects_run(&wake, || attempt(
                offline(),
                false,
                vec![
                    offline(),
                    RuntimeError::Protocol("relay_auth_unconfigured: x".to_owned())
                ]
            ))
            .await,
            1
        );
        assert_eq!(
            connects_run(&wake, || attempt(
                RuntimeError::Protocol("relay dial rejected: unauthorized".to_owned()),
                false,
                vec![]
            ))
            .await,
            1
        );
        assert_eq!(
            connects_run(&wake, || attempt(
                RuntimeError::Core(tendril_core::error::CoreError::IncompletePin(
                    "x".to_owned()
                )),
                false,
                vec![]
            ))
            .await,
            1
        );
    }

    fn net_config(json: &str) -> EndpointTransportConfig {
        let input: TransportConfigInput = serde_json::from_str(json).expect("json");
        EndpointTransportConfig::from_input(input).expect("config")
    }

    #[test]
    fn p2p_net_keys_reach_every_option_set() {
        let only = tendril_runtime::P2pBindAddrs::Only {
            v4: Some("127.0.0.1:0".parse().unwrap()),
            v6: None,
        };
        let defaults = net_config("{}");
        let opts = defaults.build_p2p_listener_options(None).unwrap();
        assert_eq!(
            opts.port_mapping,
            tendril_runtime::default_p2p_listener_port_mapping()
        );
        assert_eq!(
            opts.bind_addrs,
            tendril_runtime::P2pBindAddrs::AllInterfaces
        );
        assert!(
            !defaults
                .hint_dialers(None, None)
                .unwrap()
                .config()
                .p2p_port_mapping
        );

        let opt_in = net_config(r#"{"p2p_port_mapping":true}"#);
        assert!(
            opt_in
                .hint_dialers(None, None)
                .unwrap()
                .config()
                .p2p_port_mapping
        );

        for raw in [
            r#"{"p2p_relay_mode":"disabled","p2p_port_mapping":false,
                "p2p_bind_addrs":["127.0.0.1:0"]}"#,
            r#"{"p2pRelayMode":"disabled","p2pPortMapping":false,
                "p2pBindAddrs":["127.0.0.1:0"]}"#,
        ] {
            let cfg = net_config(raw);
            let id = "58".to_owned() + &"66".repeat(31);
            let endpoint = format!("iroh://{id}");
            let sets = [
                ("listener", cfg.build_p2p_listener_options(None).unwrap()),
                (
                    "dialer",
                    cfg.build_p2p_dialer_options(&endpoint, None).unwrap(),
                ),
                ("group", cfg.build_p2p_group_options().unwrap()),
                (
                    "hint operator",
                    cfg.hint_dialers(None, Some(&endpoint))
                        .unwrap()
                        .operator_p2p_options(&endpoint)
                        .unwrap(),
                ),
            ];
            for (name, opts) in sets {
                assert!(!opts.port_mapping, "{name}");
                assert_eq!(opts.bind_addrs, only, "{name}");
            }
            let hints = cfg.hint_dialers(None, None).unwrap();
            assert!(!hints.config().p2p_port_mapping);
            assert_eq!(hints.config().p2p_bind_addrs, only);
        }
    }

    #[test]
    fn invalid_bind_addr_is_a_config_error_naming_the_key() {
        let input: TransportConfigInput =
            serde_json::from_str(r#"{"p2p_bind_addrs":["nope"]}"#).expect("json");
        let err = EndpointTransportConfig::from_input(input).expect_err("bad");
        assert!(err.reason.contains("p2p_bind_addrs"), "{}", err.reason);
    }

    #[test]
    fn n0_alias_selects_the_public_relays() {
        let cfg = net_config(r#"{"p2p_relay_mode":"n0"}"#);
        let opts = cfg.build_p2p_listener_options(None).unwrap();
        assert!(matches!(opts.relay_mode, P2pRelayMode::N0Public));
    }

    #[test]
    fn custom_relay_uri_disables_default_relays_and_pkarr() {
        let id = "58".to_owned() + &"66".repeat(31);
        let uri = format!("iroh://{id}?relay=http://127.0.0.1:9/");
        let uri = uri.as_str();
        let mut cfg = EndpointTransportConfig::default();
        cfg.p2p_allow_private_addrs = Some(true);
        let opts = cfg.build_p2p_dialer_options(uri, None).unwrap();
        assert!(matches!(opts.relay_mode, P2pRelayMode::Custom(_)));
        assert!(!opts.resolve_pkarr);
        assert!(!opts.publish_pkarr);

        let plain = cfg
            .build_p2p_dialer_options(&format!("iroh://{id}"), None)
            .unwrap();
        assert!(matches!(plain.relay_mode, P2pRelayMode::N0Public));
        assert!(plain.resolve_pkarr);

        let mut pinned = EndpointTransportConfig::default();
        pinned.p2p_relay_mode = Some(P2pRelayMode::Disabled);
        let opts = pinned.build_p2p_dialer_options(uri, None).unwrap();
        assert!(matches!(opts.relay_mode, P2pRelayMode::Disabled));
    }

    #[test]
    fn group_dialer_needs_an_explicit_relay_mode() {
        let mut cfg = EndpointTransportConfig::default();
        cfg.p2p_pkarr = Some(true);
        cfg.p2p_advertise_direct_addrs = Some(true);
        cfg.p2p_allow_private_addrs = Some(true);
        cfg.p2p_relay_auth = Some(P2pRelayAuth::BearerToken("tok".to_owned().into()));
        assert!(cfg.build_p2p_group_options().is_none());

        cfg.p2p_relay_mode = Some(P2pRelayMode::Custom("https://relay.example/".to_owned()));
        let opts = cfg.build_p2p_group_options().expect("explicit mode");
        assert!(matches!(opts.relay_mode, P2pRelayMode::Custom(_)));
        assert!(opts.relay_auth.is_some());
    }

    #[test]
    fn dialer_options_reject_untrusted_relay_uri_without_private_opt_in() {
        let cfg = EndpointTransportConfig::default();
        assert!(
            cfg.build_p2p_dialer_options(
                &format!(
                    "iroh://{}?relay=http://127.0.0.1:9/",
                    "58".to_owned() + &"66".repeat(31)
                ),
                None
            )
            .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v1_host_rotation_persists_to_disk_and_memory() {
        use tendril_core::crypto::{SigningKeypair, StaticKeypair};

        let uniq = format!(
            "tendril-node-rot-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let base_dir = std::env::temp_dir().join(uniq);
        let host_dir = base_dir.join("host");
        let cli_dir = base_dir.join("cli");
        std::fs::create_dir_all(&host_dir).unwrap();
        std::fs::create_dir_all(&cli_dir).unwrap();

        let host_ep = Endpoint::new(
            Some(host_dir.to_string_lossy().into_owned()),
            Some("rot-host".to_owned()),
        )
        .unwrap();
        let cli_ep = Endpoint::new(
            Some(cli_dir.to_string_lossy().into_owned()),
            Some("rot-cli".to_owned()),
        )
        .unwrap();

        let addr = host_ep
            .serve_direct(Some("127.0.0.1:0".to_owned()))
            .await
            .unwrap();
        let code = host_ep.issue_code(Some("lan".to_owned())).unwrap();
        let (cli_pair_raw, host_acc_raw) = tokio::join!(
            cli_ep.pair_initiate(
                addr,
                code,
                None,
                Some("rot-cli".to_owned()),
                Some("node".to_owned()),
            ),
            host_ep.pair_accept(Some(5000.0)),
        );
        let cli_pair: serde_json::Value = serde_json::from_str(&cli_pair_raw.unwrap()).unwrap();
        let host_acc: serde_json::Value = serde_json::from_str(&host_acc_raw.unwrap()).unwrap();
        let sas = cli_pair["sas"].as_str().unwrap().to_owned();
        let dev_id = host_acc["device_id"].as_str().unwrap().to_owned();

        tokio::task::block_in_place(|| {
            host_ep
                .confirm_peer(dev_id.clone(), Some(sas.clone()))
                .unwrap();
            cli_ep
                .confirm_peer("rot-host".to_owned(), Some(sas))
                .unwrap();
        });
        host_ep.close();

        let host_store = StateStore::open_or_create(&host_dir).unwrap();
        let mut host_id = host_store.load_or_generate_identity(None).unwrap();
        host_id
            .rotate(
                StaticKeypair::generate().unwrap(),
                SigningKeypair::generate().unwrap(),
                now_unix(),
            )
            .unwrap();
        let expected_static = *host_id.static_key().public_bytes();
        let expected_signing = host_id.signing_key().public_key().clone();
        let mut host_roster = host_store.load_roster().unwrap();
        let grant = host_roster
            .mint_grant(
                &host_id,
                &dev_id,
                vec!["fs.read".to_owned()],
                now_unix(),
                now_unix() + 3600,
                random_bytes::<16>().unwrap(),
            )
            .unwrap();
        let grant_json = serde_json::to_string(&grant).unwrap();
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let v1_ep = listener.local_endpoint();
        let accept_task = tokio::spawn(async move {
            let mut r = host_roster;
            let stream = listener.accept().await.unwrap();
            SessionDriver::accept(stream, &host_id, &mut r, now_unix(), None)
                .await
                .unwrap()
        });

        let sess = cli_ep
            .connect(Some(v1_ep), "rot-host".to_owned(), Some(grant_json), None)
            .await
            .unwrap();
        let _host_drv = accept_task.await.unwrap();
        drop(sess);

        let mem_entry = lock_roster(&cli_ep.roster)
            .get("rot-host")
            .cloned()
            .expect("rot-host in memory");
        assert_eq!(mem_entry.rotation_seq, 1);
        assert_eq!(mem_entry.static_pub, expected_static);
        assert_eq!(mem_entry.signing_pub.as_ref(), Some(&expected_signing));

        let disk_roster = StateStore::open_or_create(&cli_dir)
            .unwrap()
            .load_roster()
            .unwrap();
        let disk_entry = disk_roster.get("rot-host").expect("rot-host on disk");
        assert_eq!(disk_entry.rotation_seq, 1);
        assert_eq!(disk_entry.static_pub, expected_static);
        assert_eq!(disk_entry.signing_pub.as_ref(), Some(&expected_signing));

        cli_ep.close();
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_mid_session_crl_revocation_closes_session() {
        let uniq = format!(
            "tendril-node-crl-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let base_dir = std::env::temp_dir().join(uniq);
        let host_dir = base_dir.join("host");
        let cli_dir = base_dir.join("cli");
        std::fs::create_dir_all(&host_dir).unwrap();
        std::fs::create_dir_all(&cli_dir).unwrap();

        let host_ep = Endpoint::new(
            Some(host_dir.to_string_lossy().into_owned()),
            Some("crl-host".to_owned()),
        )
        .unwrap();
        let cli_ep = Endpoint::new(
            Some(cli_dir.to_string_lossy().into_owned()),
            Some("crl-cli".to_owned()),
        )
        .unwrap();

        let addr = host_ep
            .serve_direct(Some("127.0.0.1:0".to_owned()))
            .await
            .unwrap();
        let code = host_ep.issue_code(Some("lan".to_owned())).unwrap();
        let (cli_pair_raw, host_acc_raw) = tokio::join!(
            cli_ep.pair_v2_initiate(
                addr.clone(),
                code,
                None,
                Some("crl-cli".to_owned()),
                Some("node".to_owned()),
                None,
            ),
            host_ep.pair_v2_accept(Some(5000.0)),
        );
        let cli_pair: serde_json::Value = serde_json::from_str(&cli_pair_raw.unwrap()).unwrap();
        let host_acc: serde_json::Value = serde_json::from_str(&host_acc_raw.unwrap()).unwrap();
        let sas = cli_pair["sas"].as_str().unwrap().to_owned();
        let dev_id = host_acc["device_id"].as_str().unwrap().to_owned();

        let grant_json = tokio::task::block_in_place(|| {
            host_ep
                .confirm_peer(dev_id.clone(), Some(sas.clone()))
                .unwrap();
            cli_ep
                .confirm_peer("crl-host".to_owned(), Some(sas))
                .unwrap();
            host_ep
                .mint_grant(dev_id, vec!["fs.read".to_owned()], Some(3600.0))
                .unwrap()
        });
        let grant: Grant = serde_json::from_str(&grant_json).unwrap();
        let crl_ts = grant.not_before.clone();
        let revoked_nonce = grant.nonce.clone();
        host_ep.close();

        let host_store = StateStore::open_or_create(&host_dir).unwrap();
        let host_id = host_store.load_or_generate_identity(None).unwrap();
        let mut host_roster = host_store.load_roster().unwrap();
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let v2_ep = listener.local_endpoint();
        let accept_handle = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let mut drv = V2SessionDriver::accept(
                stream,
                &host_id,
                &mut host_roster,
                now_unix(),
                &Default::default(),
                None,
            )
            .await
            .unwrap();
            let crl = sign_crl(
                RevocationListUnsigned {
                    v: 1,
                    issuer: host_id.host_id().to_owned(),
                    seq: 1,
                    revoked_devices: Vec::new(),
                    revoked_nonces: vec![revoked_nonce],
                    ts: crl_ts,
                },
                host_id.signing_key(),
            )
            .unwrap();
            drv.send_revocation(&crl).await.unwrap();
            drv
        });

        let cli_sess = cli_ep
            .connect_v2(Some(v2_ep), "crl-host".to_owned(), Some(grant_json), None)
            .await
            .unwrap();
        let mut closed_or_err = false;
        for _ in 0..4 {
            match cli_sess.poll_event(Some(2000.0)).await {
                Ok(ev_raw) => {
                    let ev: serde_json::Value = serde_json::from_str(&ev_raw).unwrap();
                    if ev["event"] == "closed" || ev["status"] == "eof" {
                        closed_or_err = true;
                        break;
                    }
                }
                Err(_) => {
                    closed_or_err = true;
                    break;
                }
            }
        }
        assert!(
            closed_or_err,
            "expected mid-session CRL revocation to close or error session"
        );
        assert!(!cli_sess.authorize("fs.read".to_owned()));
        let _ = accept_handle.await;
        cli_ep.close();

        let reloaded_roster = StateStore::open_or_create(&cli_dir)
            .unwrap()
            .load_roster()
            .unwrap();
        let persisted_crl = reloaded_roster
            .crl("crl-host")
            .expect("persisted CRL across reload");
        assert_eq!(persisted_crl.seq, 1);
        assert_eq!(persisted_crl.revoked_nonces, vec![grant.nonce]);

        let _ = std::fs::remove_dir_all(&base_dir);
    }
    #[test]
    fn p2p_v2_and_ephemeral_options_disable_pkarr_unless_opted_in() {
        let eph = net_config(r#"{"p2pEphemeral":true}"#);
        let eph_opts = eph.build_p2p_listener_options(None).unwrap();
        assert!(!eph_opts.publish_pkarr);
        assert!(!eph_opts.resolve_pkarr);

        let eph_pkarr = net_config(r#"{"p2p_ephemeral":true,"p2pPkarr":true}"#);
        let pkarr_opts = eph_pkarr.build_p2p_listener_options(None).unwrap();
        assert!(pkarr_opts.publish_pkarr && pkarr_opts.resolve_pkarr);

        let v2 = net_config(r#"{"p2pPortMapping":false}"#);
        let v2_opts = v2.build_p2p_v2_listener_options(None).unwrap();
        assert!(!v2_opts.publish_pkarr);
        assert!(!v2_opts.resolve_pkarr);
        assert!(!v2_opts.port_mapping);
    }
}
