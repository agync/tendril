//! Python PyO3 bindings over `tendril-core` and `tendril-runtime` with GIL release.

mod group_v2;
mod meeting;
mod route_set;
mod stream;

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meeting::{MeetingError, MeetingState, OpenArgs, PairArgs};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde::Deserialize;
use tendril_core::crypto::{
    HYBRID_SIGNING_HASH_LEN, HYBRID_SIGNING_PUB_LEN, HybridSigningPublicKey, b64url_decode,
    b64url_decode_array, b64url_encode, compute_code_mac as core_compute_code_mac,
    device_id as core_device_id, fingerprint_device as core_fingerprint_device,
    fingerprint_host as core_fingerprint_host, pairing_sas as core_pairing_sas, random_bytes,
};
use tendril_core::error::{CoreError, RefusalReason};
use tendril_core::grants::{AuditEvent, Grant, RevocationList, authorize_grant, canonical_json};
use tendril_core::group::GroupManifest;
use tendril_core::identity::{
    EndpointIdentity, RotationRecord, SigningKeyPin, is_valid_host_id, verify_rotation_chain,
};
use tendril_core::pairing::{
    EnrollmentPolicy, IssueOptions, PairAction, PairOutcome, PairingCodeKind, PairingConfig,
    PairingManager, PairingUri, PersistOpts, PinnedHost, RoutePolicy,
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
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn py_err(err: impl fmt::Display) -> PyErr {
    PyRuntimeError::new_err(redact_text(&err.to_string()))
}

fn value_err(err: impl fmt::Display) -> PyErr {
    PyValueError::new_err(redact_text(&err.to_string()))
}

pyo3::create_exception!(
    tendril,
    RefusedError,
    PyRuntimeError,
    "A host that knows this device refused the session over an authenticated channel.\n\n\
     `reason` is `\"revoked\"` (the host blocks this device key for good: re-pairing needs a new \
     device identity), `\"pending\"` (the host has not confirmed this device yet: retry with \
     backoff) or `\"other\"`. `close_code` is the wire close code and `code` the stable machine \
     code (`refused_revoked`, `refused_pending` or `refused`)."
);

/// A [`RefusedError`] carrying the typed `reason`, `close_code` and `code` of `reason`.
fn refused_err(reason: RefusalReason, msg: &str) -> PyErr {
    let err = RefusedError::new_err(redact_text(msg));
    Python::attach(|py| {
        let value = err.value(py);
        // A fresh exception instance has a dict, so these attributes cannot fail to set.
        let _ = value.setattr("reason", reason.name());
        let _ = value.setattr("close_code", reason.close_code());
        let _ = value.setattr("code", reason.code());
    });
    err
}

pyo3::create_exception!(
    tendril,
    PairingError,
    PyRuntimeError,
    "A pairing or confirm call failed.\n\n`code` is the stable machine code, such as \
     `pairing_code_invalid`, `pairing_auth_failed`, `pairing_code_burned`, \
     `pairing_sas_mismatch`, `pairing_sas_required`, `peer_revoked` or `storage`."
);

/// A [`PairingError`] carrying the stable `code`.
fn pairing_err(code: &str, msg: &str) -> PyErr {
    let err = PairingError::new_err(redact_text(msg));
    Python::attach(|py| {
        // A fresh exception instance has a dict, so the attribute cannot fail to set.
        let _ = err.value(py).setattr("code", code);
    });
    err
}

fn pairing_core_err(err: &CoreError) -> PyErr {
    pairing_err(err.code(), &err.to_string())
}

/// The error of a failed pairing or confirm; an authenticated refusal stays a [`RefusedError`].
fn pairing_rt_err(err: &RuntimeError) -> PyErr {
    match err.refusal() {
        Some(reason) => refused_err(reason, &err.to_string()),
        None => pairing_err(err.code(), &err.to_string()),
    }
}

/// The error of a claim the host refused. The code comes from the known wire reasons only.
fn pairing_rejected_err(error: &str) -> PyErr {
    pairing_err(pair_reject_code(error), error)
}

/// The drive of a finished accept call. A timeout and a closed listener carry no code.
fn pair_accept_result<T>(
    res: Result<PairAccepted<T>, RuntimeError>,
    timed_out: &'static str,
) -> PyResult<T> {
    match res {
        Ok(PairAccepted::Done(drive)) => Ok(drive),
        Ok(PairAccepted::ListenerClosed) => Err(PyRuntimeError::new_err("listener closed")),
        Ok(PairAccepted::TimedOut) => Err(PyRuntimeError::new_err(timed_out)),
        Err(err) => Err(pairing_rt_err(&err)),
    }
}

/// The error of a failed session call: a [`RefusedError`] for an authenticated refusal.
fn session_err(err: &RuntimeError) -> PyErr {
    session_err_msg(err, &err.to_string())
}

/// [`session_err`] with `msg` as the text, typed by the refusal of `err`.
fn session_err_msg(err: &RuntimeError, msg: &str) -> PyErr {
    match (err.refusal(), err) {
        (Some(reason), _) => refused_err(reason, msg),
        (None, RuntimeError::Stream(_)) => stream::coded_err(err, msg),
        (None, other) if is_share_core_err(other) => coded_py_err(other.code(), msg),
        (None, _) => PyRuntimeError::new_err(redact_text(msg)),
    }
}

/// The error of a failed accept. A stream session over a limit has the code `capacity_exceeded`.
fn accept_err(err: RuntimeError) -> PyErr {
    match err {
        RuntimeError::CapacityExceeded(_) => stream::coded_err(&err, &redact_error(&err)),
        ref other if is_share_core_err(other) => coded_py_err(other.code(), &redact_error(other)),
        other => py_err(other),
    }
}

fn rt_err(err: RuntimeError) -> PyErr {
    PyRuntimeError::new_err(redact_error(&err))
}

/// The error of a failed `grant`: a `RuntimeError` with the stable `code`. The refusal of a
/// dialed session has none.
fn grant_err(err: &RuntimeError) -> PyErr {
    if matches!(err, RuntimeError::Core(CoreError::NotReady(_))) {
        return PyRuntimeError::new_err("only an accepted session grants");
    }
    let out = PyRuntimeError::new_err(redact_error(err));
    Python::attach(|py| {
        // A fresh exception instance has a dict, so the attribute cannot fail to set.
        let _ = out.value(py).setattr("code", err.code());
    });
    out
}

fn rt_value_err(err: RuntimeError) -> PyErr {
    PyValueError::new_err(redact_error(&err))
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

fn coded_py_err(code: &str, msg: &str) -> PyErr {
    let err = PyRuntimeError::new_err(redact_text(msg));
    Python::attach(|py| {
        let _ = err.value(py).setattr("code", code);
    });
    err
}

fn share_core_err(err: &CoreError) -> PyErr {
    coded_py_err(err.code(), &err.to_string())
}

fn share_rt_err(err: &RuntimeError) -> PyErr {
    match err.refusal() {
        Some(reason) => refused_err(reason, &err.to_string()),
        None => coded_py_err(err.code(), &redact_error(err)),
    }
}

/// A `ValueError` naming the JSON error's category and position, never its input.
fn json_err(what: &str, err: &serde_json::Error) -> PyErr {
    PyValueError::new_err(format!("invalid {what}: {}", redact_json_error(err)))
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
/// and every write persists it, under the roster file lock (`tendril_runtime::announce`).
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

/// Mutates the roster under the `store_lock` -> roster lock order and stops unusable `iroh://v2`
/// listeners once locks drop. Must run outside any Tokio runtime thread.
fn update_roster_blocking<T>(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &EndpointIdentity,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
    f: impl FnOnce(&mut Roster) -> Result<T, RuntimeError>,
) -> PyResult<T> {
    commit_roster_blocking(
        store,
        store_lock,
        roster,
        identity,
        p2p_v2_sync,
        relay_v2_sync,
        f,
    )
    .map_err(py_err)
}

/// [`update_roster_blocking`] keeping the typed error.
fn commit_roster_blocking<T>(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &EndpointIdentity,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
    f: impl FnOnce(&mut Roster) -> Result<T, RuntimeError>,
) -> Result<T, RuntimeError> {
    let res = {
        let _guard = store.map(|_| store_lock.blocking_lock());
        session_access(store, roster, identity).update(f)
    };
    p2p_v2_sync.stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(roster)));
    relay_v2_sync.stop_unusable_with(|| lock_roster(roster).clone());
    res
}

/// Commits the revocations and CRLs live sessions learned in memory to the store and reloads
/// the shared roster from the result, under the `store_lock` -> roster lock order, then stops
/// unusable `iroh://v2` and `/v2/relay` listeners once locks drop. Nothing is written when the
/// store already holds them: no `roster.json` is created and an existing one keeps its mtime.
/// Call it before any driver reads the store and after any session event or driver result that
/// can revoke.
fn sync_roster_blocking(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &EndpointIdentity,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
) -> PyResult<()> {
    commit_held_blocking(
        store,
        store_lock,
        roster,
        identity,
        p2p_v2_sync,
        relay_v2_sync,
    )
    .map_err(py_err)
}

/// [`sync_roster_blocking`] keeping the typed error.
fn commit_held_blocking(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &EndpointIdentity,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
) -> Result<(), RuntimeError> {
    let res = if let Some(store) = store {
        let _guard = store_lock.blocking_lock();
        session_access(Some(store), roster, identity)
            .commit_held_revocations()
            .map(|_| ())
    } else {
        Ok(())
    };
    p2p_v2_sync.stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(roster)));
    relay_v2_sync.stop_unusable_with(|| lock_roster(roster).clone());
    res
}

/// [`sync_roster_blocking`] for async callers: the commit runs on a blocking thread.
async fn sync_roster_async(
    store: Option<&Arc<StateStore>>,
    store_lock: &AsyncMutex<()>,
    roster: &Arc<StdMutex<Roster>>,
    identity: &Arc<EndpointIdentity>,
    p2p_v2_sync: &P2pV2RosterSync,
    relay_v2_sync: &RelayV2RosterSync,
) -> Result<(), RuntimeError> {
    let res = if let Some(store) = store {
        let _guard = store_lock.lock().await;
        let access = session_access(Some(store), roster, identity);
        tokio::task::spawn_blocking(move || access.commit_held_revocations().map(|_| ()))
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?
    } else {
        Ok(())
    };
    p2p_v2_sync.stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(roster)));
    relay_v2_sync.stop_unusable_with(|| lock_roster(roster).clone());
    res
}

fn accepted_driver<T>(next: PumpNext<T, PyErr>, timed_out: &'static str) -> PyResult<T> {
    match next {
        PumpNext::Ready(driver) => Ok(driver),
        PumpNext::Failed(err) => Err(err),
        PumpNext::TimedOut => Err(PyRuntimeError::new_err(timed_out)),
        PumpNext::Closed => Err(PyRuntimeError::new_err("listener closed")),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn as_32(bytes: &[u8], name: &str) -> PyResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{name} must be exactly 32 bytes")))
}

fn parse_hybrid_signing_pub(bytes: &[u8], name: &str) -> PyResult<HybridSigningPublicKey> {
    if bytes.len() != HYBRID_SIGNING_PUB_LEN {
        return Err(PyValueError::new_err(format!(
            "{name} must be exactly {HYBRID_SIGNING_PUB_LEN} bytes"
        )));
    }
    HybridSigningPublicKey::from_bytes(bytes).map_err(|e| value_err(format!("invalid {name}: {e}")))
}

fn parse_signing_pin(bytes: &[u8], name: &str) -> PyResult<SigningKeyPin> {
    if bytes.len() == HYBRID_SIGNING_PUB_LEN {
        parse_hybrid_signing_pub(bytes, name).map(SigningKeyPin::Full)
    } else if bytes.len() == HYBRID_SIGNING_HASH_LEN {
        let mut hash = [0u8; HYBRID_SIGNING_HASH_LEN];
        hash.copy_from_slice(bytes);
        Ok(SigningKeyPin::Hash(hash))
    } else {
        Err(PyValueError::new_err(format!(
            "{name} must be {HYBRID_SIGNING_PUB_LEN} or {HYBRID_SIGNING_HASH_LEN} bytes"
        )))
    }
}

fn parse_signing_pin_b64(encoded: &str) -> Result<SigningKeyPin, String> {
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
    #[zeroize(skip)]
    p2p_bind_addrs: Option<Vec<String>>,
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
    wake_apns_topic: Option<String>,
    wake_apns_loc_key: Option<String>,
    wake_apns_team_id: Option<String>,
    wake_apns_key_id: Option<String>,
    wake_apns_p8_pem: Option<String>,
    wake_apns_client_cert_pem: Option<String>,
    wake_apns_client_key_pem: Option<String>,
    #[zeroize(skip)]
    relay_auth_origins: Option<Vec<String>>,
    #[zeroize(skip)]
    advertise: Option<String>,
    #[zeroize(skip)]
    advertised_endpoints: Option<Vec<String>>,
    #[zeroize(skip)]
    route_policy: Option<String>,
    #[zeroize(skip)]
    sign_routes: Option<bool>,
    #[zeroize(skip)]
    power_profile: Option<PowerProfile>,
    #[zeroize(skip)]
    session_write_timeout_ms: Option<u64>,
    #[zeroize(skip)]
    accept_streams: Option<bool>,
    #[zeroize(skip)]
    max_streams: Option<u64>,
    #[zeroize(skip)]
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
fn stream_limits(total: Option<u64>, per_peer: Option<u64>) -> PyResult<(usize, usize)> {
    let total = total.unwrap_or(MAX_STREAMS);
    if !(1..=4096).contains(&total) {
        return Err(PyValueError::new_err("max_streams must be 1 to 4096"));
    }
    let per_peer = per_peer.unwrap_or_else(|| MAX_STREAMS_PER_PEER.min(total));
    if !(1..=total).contains(&per_peer) {
        return Err(PyValueError::new_err(
            "max_streams_per_peer must be 1 to max_streams",
        ));
    }
    Ok((usize::try_from(total)?, usize::try_from(per_peer)?))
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
    fn from_input(mut input: TransportConfigInput) -> PyResult<Self> {
        if input.relay_auth_secret.is_some() && input.relay_ticket.is_some() {
            return Err(PyValueError::new_err(
                "relay_auth_secret and relay_ticket are mutually exclusive",
            ));
        }
        if input.p2p_relay_auth_token.is_some() && input.p2p_api_secret.is_some() {
            return Err(PyValueError::new_err(
                "p2p_relay_auth_token and p2p_api_secret are mutually exclusive",
            ));
        }
        if input.p2p_relay_mode.is_some() && input.p2p_relay_urls.is_some() {
            return Err(PyValueError::new_err(
                "p2p_relay_mode and p2p_relay_urls are mutually exclusive",
            ));
        }

        let session_write_timeout = input
            .session_write_timeout_ms
            .map(session_write_timeout_from_ms)
            .transpose()
            .map_err(value_err)?
            .unwrap_or(DEFAULT_SESSION_WRITE_TIMEOUT);

        let relay_auth = if let Some(sec) = input.relay_auth_secret.take().map(Zeroizing::new) {
            let trimmed = sec.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(PyValueError::new_err("invalid relay_auth_secret"));
            }
            let parsed = RelayAuthSecret::from_bytes(trimmed.as_bytes())
                .map_err(|_| PyValueError::new_err("invalid relay_auth_secret"))?;
            RelayClientAuth::HmacSecret(parsed)
        } else if let Some(ticket) = input.relay_ticket.take() {
            canonical_relay_host(&ticket.relay_host).map_err(value_err)?;
            if ticket.issuer_pub.is_empty() || ticket.target_pub.is_empty() || ticket.sig.is_empty()
            {
                return Err(PyValueError::new_err(
                    "relay_ticket has empty required fields",
                ));
            }
            RelayClientAuth::Ticket(ticket)
        } else {
            RelayClientAuth::None
        };

        let p2p_bind_addrs = tendril_runtime::parse_p2p_bind_addrs(
            "p2p_bind_addrs",
            input.p2p_bind_addrs.as_deref().unwrap_or_default(),
        )
        .map_err(value_err)?;

        let p2p_relay_mode = if let Some(ref mode_s) = input.p2p_relay_mode {
            Some(parse_p2p_relay_mode(Some(mode_s)).map_err(value_err)?)
        } else if let Some(ref urls) = input.p2p_relay_urls {
            Some(parse_p2p_relay_modes(urls).map_err(value_err)?)
        } else {
            None
        };

        let p2p_relay_auth =
            if let Some(tok) = input.p2p_relay_auth_token.take().map(Zeroizing::new) {
                if tok.is_empty() || tok.chars().any(char::is_control) {
                    return Err(PyValueError::new_err("invalid p2p_relay_auth_token"));
                }
                Some(P2pRelayAuth::BearerToken(tok))
            } else if let Some(sec) = input.p2p_api_secret.take().map(Zeroizing::new) {
                #[cfg(feature = "p2p-iroh-services")]
                {
                    if sec.is_empty() || sec.chars().any(char::is_control) {
                        return Err(PyValueError::new_err("invalid p2p_api_secret"));
                    }
                    Some(P2pRelayAuth::IrohServicesSecret(sec))
                }
                #[cfg(not(feature = "p2p-iroh-services"))]
                {
                    let _ = sec;
                    return Err(PyRuntimeError::new_err(
                        "tendril-py built without p2p-iroh-services feature",
                    ));
                }
            } else {
                None
            };

        if p2p_relay_auth.is_some() && matches!(p2p_relay_mode, Some(P2pRelayMode::Disabled)) {
            return Err(PyValueError::new_err(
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
        let wake = build_wake_provider(wake_spec).map_err(rt_value_err)?;

        let relay_auth_origins = input.relay_auth_origins.take().unwrap_or_default();
        if let Some(index) = relay_auth_origins
            .iter()
            .position(|o| !origin_allowed(o, std::slice::from_ref(o)))
        {
            return Err(PyValueError::new_err(format!(
                "invalid relay_auth_origins entry #{index}: expected scheme://host[:port]"
            )));
        }
        let advertise = match input.advertise.as_deref() {
            None | Some("auto") => AdvertiseMode::Auto,
            Some("explicit") => AdvertiseMode::Explicit,
            Some(other) => {
                return Err(PyValueError::new_err(format!(
                    "invalid advertise '{other}': expected 'auto' or 'explicit'"
                )));
            }
        };
        let route_policy = input
            .route_policy
            .as_deref()
            .map(str::parse::<RoutePolicy>)
            .transpose()
            .map_err(value_err)?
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
    ) -> Result<Arc<HintDialers>, RuntimeError> {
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
    ) -> Result<P2pOptions, RuntimeError> {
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
    ) -> Result<P2pOptions, RuntimeError> {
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
    ) -> Result<P2pOptions, RuntimeError> {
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
struct PyPinnedHostInput {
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
) -> Result<Box<dyn PathStream>, RuntimeError> {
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
) -> Result<PairOutcome, RuntimeError> {
    let mut machine = tendril_core::pairing::PairingInitiator::new_with_min_wire_version(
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

#[pyfunction]
fn device_id(static_pub: &[u8]) -> PyResult<String> {
    Ok(core_device_id(&as_32(static_pub, "static_pub")?))
}

#[pyfunction]
fn fingerprint_host(static_pub: &[u8]) -> PyResult<String> {
    Ok(core_fingerprint_host(&as_32(static_pub, "static_pub")?))
}

#[pyfunction]
fn fingerprint_device(static_pub: &[u8]) -> PyResult<String> {
    Ok(core_fingerprint_device(&as_32(static_pub, "static_pub")?))
}

#[pyfunction]
fn pairing_sas(handshake_hash: &[u8]) -> PyResult<String> {
    Ok(core_pairing_sas(&as_32(handshake_hash, "handshake_hash")?))
}

#[pyfunction]
fn compute_code_mac(py: Python<'_>, code: &str, handshake_hash: &[u8]) -> PyResult<Py<PyBytes>> {
    let hh = as_32(handshake_hash, "handshake_hash")?;
    let code_owned = code.to_owned();
    let mac = py
        .detach(move || core_compute_code_mac(&code_owned, &hh))
        .map_err(py_err)?;
    Ok(PyBytes::new(py, &mac).unbind())
}

#[pyfunction]
fn verify_rotation_chain_json(
    pinned_signing_b64: &str,
    pinned_static_b64: &str,
    pinned_seq: u64,
    chain_json: &str,
    cur_static_b64: &str,
    cur_signing_b64: &str,
) -> PyResult<u64> {
    let psig = HybridSigningPublicKey::from_b64url(pinned_signing_b64).map_err(value_err)?;
    let pstat = b64url_decode_array::<32>(pinned_static_b64).map_err(value_err)?;
    let cstat = b64url_decode_array::<32>(cur_static_b64).map_err(value_err)?;
    let csig = HybridSigningPublicKey::from_b64url(cur_signing_b64).map_err(value_err)?;
    let chain: Vec<RotationRecord> =
        serde_json::from_str(chain_json).map_err(|e| json_err("chain_json", &e))?;
    verify_rotation_chain(&psig, &pstat, pinned_seq, &chain, &cstat, &csig).map_err(py_err)
}

#[pyfunction]
#[pyo3(signature = (grant_json, issuer_keys_json, expected_subject, expected_root_issuer, requested_cap, now_unix_secs, crl_json=None))]
fn verify_grant_json(
    grant_json: &str,
    issuer_keys_json: &str,
    expected_subject: &str,
    expected_root_issuer: &str,
    requested_cap: &str,
    now_unix_secs: u64,
    crl_json: Option<&str>,
) -> PyResult<bool> {
    let grant: Grant = serde_json::from_str(grant_json).map_err(|e| json_err("grant_json", &e))?;
    let key_map_raw: HashMap<String, String> =
        serde_json::from_str(issuer_keys_json).map_err(|e| json_err("issuer_keys_json", &e))?;
    let mut key_map = HashMap::with_capacity(key_map_raw.len());
    for (id, b64) in key_map_raw {
        let k = HybridSigningPublicKey::from_b64url(&b64)
            .map_err(|e| value_err(format!("invalid key for {id}: {e}")))?;
        key_map.insert(id, k);
    }
    let crl: Option<RevocationList> = match crl_json {
        Some(s) if !s.is_empty() => {
            Some(serde_json::from_str(s).map_err(|e| json_err("crl_json", &e))?)
        }
        _ => None,
    };
    let (res, _) = authorize_grant(
        Some(&grant),
        expected_subject,
        expected_root_issuer,
        requested_cap,
        now_unix_secs,
        crl.as_ref(),
        |id| key_map.get(id).cloned(),
    );
    Ok(res.is_ok())
}

#[pyfunction]
fn verify_wake_tag(wake_secret: &[u8], wake_tag_b64: &str, now_unix_secs: u64) -> PyResult<bool> {
    let secret = Zeroizing::new(as_32(wake_secret, "wake_secret")?);
    let tag = WakeTag::from_b64url(wake_tag_b64).map_err(rt_value_err)?;
    Ok(verify_epoch_wake_tag_window(&secret, &tag, now_unix_secs))
}

/// Parses a `tendril://share` URI (raw or fragment-wrapped) and returns redacted JSON omitting `sk`.
#[pyfunction]
fn parse_share_uri(uri: &str) -> PyResult<String> {
    let parsed = ShareUri::parse(uri).map_err(|e| share_core_err(&e))?;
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
    skip_held_grant: Option<bool>,
    endpoint: Option<String>,
    recovery_uri: Option<String>,
    replace_routes: Option<bool>,
    route_policy: Option<String>,
    relay_host: Option<String>,
    idle_timeout_ms: Option<u64>,
    stream: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IssueUriOptions {
    kind: Option<String>,
    host_name: Option<String>,
    sign_routes: Option<bool>,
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
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    max_devices: Option<u8>,
    #[serde(default)]
    subject_b64: Option<String>,
    #[serde(default)]
    max_concurrent: Option<u16>,
    #[serde(default)]
    host_name: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    anchor_signing_pub_b64: Option<String>,
    #[serde(default)]
    anchor_grant_json: Option<String>,
    #[serde(default)]
    idle_timeout_ms: Option<u64>,
    #[serde(default)]
    ephemeral_identity: Option<bool>,
}

fn parse_share_audience(
    audience: Option<&str>,
    max_devices: Option<u8>,
    subject_b64: Option<&str>,
) -> Result<ShareAudience, CoreError> {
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
) -> PyResult<T> {
    match raw.filter(|s| !s.trim().is_empty()) {
        None => Ok(T::default()),
        Some(s) => serde_json::from_str(s).map_err(|e| json_err(name, &e)),
    }
}

fn parse_grant(grant_json: Option<&str>) -> PyResult<Option<Grant>> {
    match grant_json {
        Some(s) if !s.is_empty() => Ok(Some(
            serde_json::from_str(s).map_err(|e| json_err("grant_json", &e))?,
        )),
        _ => Ok(None),
    }
}

fn parse_route_policy(raw: Option<&str>, default: RoutePolicy) -> PyResult<RoutePolicy> {
    raw.filter(|s| !s.is_empty())
        .map_or(Ok(default), str::parse::<RoutePolicy>)
        .map_err(value_err)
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

/// One policy connect over the chosen wire.
async fn policy_connect(
    wire: u8,
    identity: &Arc<EndpointIdentity>,
    target: &str,
    access: &RosterAccess,
    opts: ConnectOpts,
) -> Result<(SessionBackend, String), AttemptError> {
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
fn attempt_err(err: AttemptError) -> PyErr {
    let msg = attempt_message(&err);
    session_err_msg(&err.error, &msg)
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

fn skip_reason_name(skipped: &SkippedHint) -> String {
    serde_json::to_value(skipped.reason)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

/// The identity fields of a Wire v1 pairing outcome, or the rejection text.
fn pair_outcome_json_v1(outcome: &PairOutcome) -> Result<serde_json::Value, String> {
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
fn pair_outcome_json_v2(outcome: &V2PairOutcome) -> Result<serde_json::Value, String> {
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

fn refresh_m2m_flags(self_m2m: &AtomicBool, m2m: &AtomicBool, roster: &Roster) {
    let enabled = self_m2m.load(Ordering::Acquire)
        || roster
            .trust_anchors()
            .any(|(_, a)| a.state == AnchorState::Active);
    m2m.store(enabled, Ordering::Release);
}

/// What a hosting endpoint advertises and the `RouteAnnouncer` built from it (created on first
/// use: pairing URI issuance, a route refresh, or an accepted session whose client opted in).
struct AnnouncerSlot {
    rt: Arc<Runtime>,
    identity: Arc<EndpointIdentity>,
    access: RosterAccess,
    transport_cfg: Arc<StdMutex<EndpointTransportConfig>>,
    served_endpoints: StdMutex<Vec<String>>,
    served_listeners: StdMutex<Vec<ServedListener>>,
    announcer: StdMutex<AnnouncerState>,
    external_monitor: AtomicBool,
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

    /// The live announcer, created on first use; fails once the endpoint is closed.
    fn announcer(&self) -> PyResult<Arc<RouteAnnouncer>> {
        let mut guard = self
            .announcer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            AnnouncerState::Running(announcer, _) => return Ok(Arc::clone(announcer)),
            AnnouncerState::Closed => {
                return Err(PyRuntimeError::new_err("endpoint is closed"));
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
        let _enter = self.rt.enter();
        let timer = announcer.spawn(Some(DEFAULT_ROUTE_REFRESH_INTERVAL));
        *guard = AnnouncerState::Running(Arc::clone(&announcer), timer);
        Ok(announcer)
    }

    fn set_external_monitor(&self, active: bool) -> PyResult<()> {
        self.external_monitor.store(active, Ordering::Release);
        let guard = self
            .announcer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            AnnouncerState::Closed => Err(PyRuntimeError::new_err("endpoint is closed")),
            AnnouncerState::Running(announcer, _) => {
                announcer.set_external_monitor(active);
                Ok(())
            }
            AnnouncerState::Idle => Ok(()),
        }
    }

    /// Re-reads the advertising inputs into a live announcer and publishes them.
    fn inputs_changed(&self) {
        if let Some(announcer) = self.existing() {
            announcer.set_inputs(self.inputs());
            // A failed publish (for example an exhausted sequence) surfaces on the next issuance.
            let _ = announcer.publish(unix_ms());
        }
    }

    fn record_served(&self, endpoint: &str, listener: Option<ServedListener>) {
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
        self.inputs_changed();
    }

    fn served_endpoints_snapshot(&self) -> Vec<String> {
        self.served_endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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
    rt: Arc<Runtime>,
    roster: Arc<StdMutex<Roster>>,
    router: Arc<InboundRouter>,
    sync: Arc<P2pV2RosterSync>,
    relay_sync: Arc<RelayV2RosterSync>,
}

impl P2pV2SyncCtx {
    fn sync_listeners(&self) {
        let _ = self.try_sync_listeners(None);
        self.relay_sync.notify();
    }

    fn try_sync_listeners(&self, new_dynamic_opts: Option<P2pOptions>) -> PyResult<Option<String>> {
        let Some(plan) = self
            .sync
            .prepare_sync_with(
                || usable_v2_mailbox_map(&lock_roster(&self.roster)),
                new_dynamic_opts,
            )
            .map_err(py_err)?
        else {
            return Ok(None);
        };
        let handle = self.rt.handle();
        self.rt
            .block_on(self.sync.bind_missing(plan, &self.router, handle))
            .map_err(py_err)
    }
}

#[pyclass(frozen)]
struct Endpoint {
    rt: Arc<Runtime>,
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
    /// URLs bound by `serve_relay`, so a group pool never displaces their identity mailbox.
    served_v1_relays: Arc<StdMutex<Vec<String>>>,
    /// Store-or-memory roster handle shared by the policy drivers, the route setter and the
    /// announcer. With a state directory it keeps its own in-memory copy, so a driver write never
    /// replaces the roster live sessions share; `sync_roster_blocking` reloads that one.
    access: RosterAccess,
    /// Over `roster`, shared by all open streams so that they load the store once.
    stream_access: RosterAccess,
    announce: Arc<AnnouncerSlot>,
    p2p_v2_sync: Arc<P2pV2RosterSync>,
    relay_v2_sync: Arc<RelayV2RosterSync>,
    meetings: MeetingState,
    share_guest_quota: ShareGuestQuota,
    share_relay_cfg: Arc<StdMutex<Option<ShareRelayConfig>>>,
    share_p2p_cfg: Arc<StdMutex<Option<ShareP2pConfig>>>,
    share_supervisor: Arc<StdMutex<Option<Arc<ShareHostSupervisor>>>>,
    share_closed: Arc<AtomicBool>,
    v1_pairs: Arc<PairPump<PairDriveResult>>,
    v2_pairs: Arc<PairPump<V2PairDriveResult>>,
    v1_sessions: Arc<AcceptPump<SessionDriver, PyErr>>,
    v2_sessions: Arc<AcceptPump<V2SessionDriver, PyErr>>,
}

/// What one inbound handshake needs. It runs as a task and may be the last to hold these, so it
/// holds no `Runtime`: one that drops inside a task panics.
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
    async fn sync(&self) -> Result<(), RuntimeError> {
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
            return PairAttempt::Local(RuntimeError::Storage(err.to_string()));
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
            return PairAttempt::Local(RuntimeError::Storage(err.to_string()));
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
    ) -> PyResult<SessionDriver> {
        self.sync().await.map_err(py_err)?;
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
        synced.map_err(py_err)?;
        Ok(driver)
    }

    async fn session_v2(
        self,
        (stream, guard): RoutedInbound,
        limiter: PreAuthRateLimiter,
    ) -> PyResult<V2SessionDriver> {
        self.sync().await.map_err(py_err)?;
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
        synced.map_err(py_err)?;
        Ok(driver)
    }
}

#[allow(clippy::too_many_arguments)]
async fn refresh_share_supervisor(
    identity: &EndpointIdentity,
    access: &RosterAccess,
    router: &Arc<InboundRouter>,
    guest_quota: &ShareGuestQuota,
    share_relay_cfg: &StdMutex<Option<ShareRelayConfig>>,
    share_p2p_cfg: &StdMutex<Option<ShareP2pConfig>>,
    share_supervisor: &StdMutex<Option<Arc<ShareHostSupervisor>>>,
    share_closed: &AtomicBool,
) -> Result<(), RuntimeError> {
    if share_closed.load(Ordering::Acquire) {
        return Ok(());
    }
    let existing = share_supervisor
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let has_live_shares = if existing.is_some() {
        true
    } else {
        let access_c = access.clone();
        if access_c.store().is_some() {
            tokio::task::spawn_blocking(move || {
                access_c
                    .load()
                    .map(|r| !r.shares().list_live_summaries(now_unix()).is_empty())
            })
            .await
            .map_err(|e| RuntimeError::Storage(format!("share roster load failed: {e}")))??
        } else {
            access_c
                .load()
                .map(|r| !r.shares().list_live_summaries(now_unix()).is_empty())?
        }
    };
    if !has_live_shares {
        return Ok(());
    }
    if let Some(prev) = existing {
        prev.shutdown().await;
    }
    if share_closed.load(Ordering::Acquire) {
        return Ok(());
    }
    let relay_cfg = share_relay_cfg
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let p2p_cfg = share_p2p_cfg
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut sup = ShareHostSupervisor::with_roster_access(
        identity.clone(),
        access.clone(),
        Arc::clone(router),
        guest_quota.clone(),
    );
    if let Some(rcfg) = relay_cfg {
        sup = sup.with_relay(rcfg);
    }
    if let Some(pcfg) = p2p_cfg {
        sup = sup.with_p2p(pcfg);
    }
    let sup = Arc::new(sup);
    sup.rehydrate_from_roster().await?;
    let (installed, displaced) = {
        let mut guard = share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if share_closed.load(Ordering::Acquire) {
            (false, None)
        } else {
            (true, guard.replace(Arc::clone(&sup)))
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
            .clone()
    }

    fn temp_share_supervisor(&self) -> ShareHostSupervisor {
        ShareHostSupervisor::with_roster_access(
            (*self.identity).clone(),
            self.stream_access.clone(),
            Arc::clone(&self.router),
            self.share_guest_quota.clone(),
        )
    }

    fn get_or_init_share_supervisor(&self) -> PyResult<Arc<ShareHostSupervisor>> {
        if self.share_closed.load(Ordering::Acquire) {
            return Err(coded_py_err("closed", "endpoint is closed"));
        }
        if let Some(existing) = self.existing_share_supervisor() {
            return Ok(existing);
        }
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
        let sup = Arc::new(sup);
        let mut guard = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.share_closed.load(Ordering::Acquire) {
            return Err(coded_py_err("closed", "endpoint is closed"));
        }
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&sup));
        Ok(sup)
    }

    fn v2_sync_ctx(&self) -> P2pV2SyncCtx {
        P2pV2SyncCtx {
            rt: Arc::clone(&self.rt),
            roster: Arc::clone(&self.roster),
            router: Arc::clone(&self.router),
            sync: Arc::clone(&self.p2p_v2_sync),
            relay_sync: Arc::clone(&self.relay_v2_sync),
        }
    }

    fn new_session(&self, backend: SessionBackend, initiator: bool) -> Session {
        // A dial follows the copy in `access`, which a revoke on this endpoint does not change.
        backend.follow_roster(&self.stream_access);
        Session {
            initiator,
            rt: Arc::clone(&self.rt),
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
    fn accepted_session(&self, py: Python<'_>, backend: SessionBackend) -> PyResult<Session> {
        backend.set_write_timeout(self.snapshot_transport_cfg().session_write_timeout);
        backend.follow_roster(&self.stream_access);
        if let Some(peer_seq) = backend.peer_route_seq() {
            let sink = backend.route_sink();
            let rt = Arc::clone(&self.rt);
            let announce = Arc::clone(&self.announce);
            let registered = py.detach(move || {
                let announcer = announce.announcer()?;
                rt.block_on(announcer.on_session_established(&sink, Some(peer_seq), unix_ms()))
                    .map_err(py_err)
            });
            if let Err(err) = registered {
                let rt = Arc::clone(&self.rt);
                let closing = Arc::new(backend);
                py.detach(move || {
                    // The accept already failed; a close that cannot be sent changes nothing.
                    let _ = rt.block_on(closing.send_close(
                        SessionCloseCode::INTERNAL_ERROR,
                        "route registration failed",
                    ));
                });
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
    ) -> PyResult<Arc<HintDialers>> {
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
            let d = cfg.hint_dialers(None, None).map_err(py_err)?;
            *guard = Some(Arc::clone(&d));
            return Ok(d);
        }
        cfg.hint_dialers(relay_host, operator_endpoint)
            .map_err(py_err)
    }

    fn take_cached_dialers(&self) -> Option<Arc<HintDialers>> {
        self.cached_dialers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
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
    fn connect_policy(
        &self,
        py: Python<'_>,
        target_host_id: &str,
        args: ConnectArgs,
        await_timeout: Option<Duration>,
    ) -> PyResult<Session> {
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
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let roster = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let access = self.access.clone();
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let cancel_rx = self.router.subscribe_shutdown();
        let target = target_host_id.to_owned();
        let wire = args.wire;
        // A configured wake target applies to Wire v2 connects (explicit endpoint or stored
        // routes): `wake_pre_wake` decides whether the wake hint or the first connect goes first.
        let wake = (wire == 2).then(|| cfg.wake.clone()).flatten();

        let out = py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )?;
            let res = rt.block_on(async {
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
            });
            let synced = sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            );
            let out = res.map_err(attempt_err)?;
            synced?;
            Ok::<_, PyErr>(out)
        });
        match out {
            Ok((backend, winning_addr)) => {
                if is_stored {
                    self.record_lkg_route(target_host_id, winning_addr);
                }
                Ok(self.new_session(backend, true))
            }
            Err(err) => {
                if is_stored {
                    self.clear_lkg_route(target_host_id);
                }
                Err(err)
            }
        }
    }

    /// Pairing from a scanned URI through the runtime policy drivers.
    fn pair_uri_impl(
        &self,
        py: Python<'_>,
        v2: bool,
        pairing_uri: &str,
        name: Option<&str>,
        kind: Option<&str>,
        options_json: Option<&str>,
    ) -> PyResult<String> {
        let opts_in: PairUriOptions = parse_options(options_json, "options_json")?;
        let uri = PairingUri::parse(pairing_uri).map_err(value_err)?;
        let cfg = self.snapshot_transport_cfg();
        let policy = parse_route_policy(opts_in.route_policy.as_deref(), cfg.route_policy)?;
        let endpoint = opts_in.endpoint.filter(|e| !e.is_empty());
        let dialers = self.dialers_for(&cfg, None, endpoint.as_deref())?;
        // An explicit empty code is rejected before any dial; it never falls back to the URI code.
        let code = opts_in.code.unwrap_or_else(|| uri.code.clone());
        let mut opts = PairPolicyOptions::new(
            name.unwrap_or("py-device"),
            kind.unwrap_or("python"),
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
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let roster = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let access = self.access.clone();

        let sync_ctx = self.v2_sync_ctx();

        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )?;
            let res = rt.block_on(async {
                if v2 {
                    drive_v2_pair_initiator_with_policy(Arc::clone(&identity), &access, opts)
                        .await
                        .map(|r| {
                            let outcome = pair_outcome_json_v2(&r.drive.outcome);
                            (outcome, PairReport::from_result(&r))
                        })
                } else {
                    drive_pair_initiator_with_policy(Arc::clone(&identity), &access, opts)
                        .await
                        .map(|r| {
                            let outcome = pair_outcome_json_v1(&r.drive.outcome);
                            (outcome, PairReport::from_result(&r))
                        })
                }
            });
            let synced = sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            );
            let (outcome, report) = res.map_err(|e| match e.error.refusal() {
                Some(reason) => refused_err(reason, &attempt_message(&e)),
                None => pairing_err(e.error.code(), &attempt_message(&e)),
            })?;
            synced?;
            sync_ctx.sync_listeners();
            let mut json = outcome.map_err(|e| pairing_rejected_err(&e))?;
            if v2 {
                json["wire_version"] = serde_json::json!(2);
            }
            report.merge_into(&mut json);
            Ok(json.to_string())
        })
    }

    fn group_store(&self) -> PyResult<Arc<StateStore>> {
        self.store
            .clone()
            .ok_or_else(|| PyRuntimeError::new_err("group operations require a state_dir"))
    }

    /// A commit of the revocation state live sessions hold, to run (outside the GIL) before a
    /// group call reads the store.
    fn held_commit(&self) -> impl FnOnce() -> PyResult<()> + Send + 'static {
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )
        }
    }

    fn snapshot_transport_cfg(&self) -> EndpointTransportConfig {
        self.transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[pymethods]
impl Endpoint {
    #[new]
    #[pyo3(signature = (state_dir=None, host_id=None))]
    fn new(py: Python<'_>, state_dir: Option<&str>, host_id: Option<&str>) -> PyResult<Self> {
        let dir_owned = state_dir.filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let host_owned = host_id.map(ToOwned::to_owned);
        py.detach(move || {
            let rt = Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(py_err)?,
            );
            let (store, identity, roster) = if let Some(dir) = dir_owned {
                let store = Arc::new(StateStore::open_or_create(dir).map_err(py_err)?);
                let identity = store
                    .load_or_generate_identity(host_owned.as_deref())
                    .map_err(py_err)?;
                let roster = store.load_roster().map_err(py_err)?;
                (Some(store), identity, roster)
            } else {
                let mut identity = EndpointIdentity::generate().map_err(py_err)?;
                if let Some(h) = host_owned.as_deref()
                    && !h.is_empty()
                {
                    identity = identity.try_with_host_id(h).map_err(py_err)?;
                }
                (None, identity, Roster::new())
            };

            let has_active_anchor = roster
                .trust_anchors()
                .any(|(_, a)| a.state == AnchorState::Active);
            if !is_valid_host_id(identity.host_id()) {
                return Err(PyValueError::new_err("invalid local host_id"));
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
                rt: Arc::clone(&rt),
                identity: Arc::clone(&identity),
                access: access.clone(),
                transport_cfg: Arc::clone(&transport_cfg),
                served_endpoints: StdMutex::new(Vec::new()),
                served_listeners: StdMutex::new(Vec::new()),
                announcer: StdMutex::new(AnnouncerState::Idle),
                external_monitor: AtomicBool::new(false),
            });
            let p2p_v2_roster = Arc::clone(&roster);
            let stream_access = session_access(store.as_ref(), &roster, &identity);
            let router = Arc::new(InboundRouter::new());
            let (v1_pairs, v1_sessions) = router.split_queues();
            let (v2_pairs, v2_sessions) = router.split_v2_queues();
            let share_guest_quota = ShareGuestQuota::new();
            Ok(Self {
                v1_pairs: Arc::new(PairPump::pairings(v1_pairs)),
                v2_pairs: Arc::new(PairPump::pairings(v2_pairs)),
                v1_sessions: Arc::new(AcceptPump::sessions(v1_sessions)),
                v2_sessions: Arc::new(AcceptPump::sessions(v2_sessions)),
                stream_access,
                rt,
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
                served_v1_relays: Arc::new(StdMutex::new(Vec::new())),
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
                share_relay_cfg: Arc::new(StdMutex::new(None)),
                share_p2p_cfg: Arc::new(StdMutex::new(None)),
                share_supervisor: Arc::new(StdMutex::new(None)),
                share_closed: Arc::new(AtomicBool::new(false)),
            })
        })
    }

    #[pyo3(signature = (name, min_wire_version, endpoints=None))]
    fn group_create(
        &self,
        py: Python<'_>,
        name: &str,
        min_wire_version: u8,
        endpoints: Option<Vec<String>>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let name = name.to_owned();
        let endpoints = endpoints.unwrap_or_default();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            let manifest = rt_group_create(&store, &identity, &name, min_wire_version, endpoints)
                .map_err(py_err)?;
            manifest_json(&manifest)
        })
    }

    #[pyo3(signature = (group_id, peer_id, caps=None, endpoints=None))]
    fn group_add_member(
        &self,
        py: Python<'_>,
        group_id: &str,
        peer_id: &str,
        caps: Option<Vec<String>>,
        endpoints: Option<Vec<String>>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let group_id = group_id.to_owned();
        let peer_id = peer_id.to_owned();
        let caps = caps.unwrap_or_default();
        let endpoints = endpoints.unwrap_or_default();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            let manifest =
                rt_group_add_member(&store, &identity, &group_id, &peer_id, caps, endpoints)
                    .map_err(py_err)?;
            manifest_json(&manifest)
        })
    }

    fn group_remove_member(
        &self,
        py: Python<'_>,
        group_id: &str,
        peer_id: &str,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let group_id = group_id.to_owned();
        let peer_id = peer_id.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            let manifest =
                rt_group_remove_member(&store, &identity, &group_id, &peer_id).map_err(py_err)?;
            manifest_json(&manifest)
        })
    }

    fn group_ingest_manifest(
        &self,
        py: Python<'_>,
        manifest_json: &str,
        sender_peer_id: &str,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let local_id = self.identity.device_id();
        let manifest_json = manifest_json.to_owned();
        let sender = sender_peer_id.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            rt_group_ingest_manifest(&store, &local_id, &sender, &manifest_json)
                .map(|outcome| outcome.group_id)
                .map_err(py_err)
        })
    }

    #[pyo3(signature = (group_id, listen_addr=None, relay_listen=false))]
    fn group_open(
        &self,
        py: Python<'_>,
        group_id: &str,
        listen_addr: Option<&str>,
        relay_listen: bool,
    ) -> PyResult<Group> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let rt = Arc::clone(&self.rt);
        let transport_cfg = self.snapshot_transport_cfg();
        let relay_auth = transport_cfg.relay_auth.clone();
        let p2p_opts = transport_cfg.build_p2p_group_options();
        let power_profile = transport_cfg.power_profile;
        let p2p_opts_for_group = p2p_opts.clone();
        let served_v1_relays = self
            .served_v1_relays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let group_id = group_id.to_owned();
        let addr: Option<SocketAddr> = listen_addr
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|e| value_err(format!("invalid address: {e}")))
            })
            .transpose()?;
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            let rt_for_pool = Arc::clone(&rt);
            rt_for_pool.block_on(async move {
                let mut dialers: Vec<Arc<dyn PathDialer>> = vec![
                    Arc::new(DirectDialer::new()),
                    Arc::new(LocalDialer::new()),
                    Arc::new(RelayDialer::new().with_auth(relay_auth.clone())),
                    Arc::new(OverlayDialer::new()),
                    Arc::new(BrokerDialer::new()),
                ];
                if let Some(opts) = p2p_opts {
                    dialers.push(Arc::new(
                        P2pDialer::bind_with_options(opts).await.map_err(py_err)?,
                    ));
                }
                let p2p_listener_pm = transport_cfg.p2p_port_mapping;
                let mut config = GroupPoolConfig::new(dialers)
                    .with_relay_auth(relay_auth)
                    .with_relay_listen(relay_listen)
                    .with_served_v1_relays(served_v1_relays)
                    .with_power_profile(power_profile)
                    .with_p2p_listener_port_mapping(p2p_listener_pm);
                if let Some(opts) = p2p_opts_for_group {
                    config = config.with_p2p_options(opts);
                }
                let pool = GroupPool::open((*store).clone(), identity, &group_id, config, None)
                    .map_err(py_err)?;
                let mut local_endpoint = None;
                if let Some(addr) = addr {
                    let listener = match DirectListener::bind(addr, None).await {
                        Ok(l) => l,
                        Err(e) => {
                            pool.close();
                            return Err(py_err(e));
                        }
                    };
                    local_endpoint = Some(listener.local_endpoint());
                    pool.serve(Box::new(listener));
                }
                Ok(Group {
                    rt,
                    pool: Arc::new(pool),
                    local_endpoint,
                })
            })
        })
        .inspect(|group| {
            let mut groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
            groups.retain(|w| w.upgrade().is_some_and(|p| !p.is_closed()));
            groups.push(Arc::downgrade(&group.pool));
        })
    }

    #[pyo3(signature = (name, min_wire_version, endpoints=None, ttl_secs=2592000))]
    fn group_v2_init_single(
        &self,
        py: Python<'_>,
        name: &str,
        min_wire_version: u8,
        endpoints: Option<Vec<String>>,
        ttl_secs: u64,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let name = name.to_owned();
        let endpoints = endpoints.unwrap_or_default();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::init_single(
                &store,
                &identity,
                &name,
                min_wire_version,
                endpoints,
                ttl_secs,
            )
        })
    }

    #[pyo3(signature = (group_id, peer_id, ttl_secs=2592000, supersede_signed=false))]
    fn group_v2_remove_member(
        &self,
        py: Python<'_>,
        group_id: &str,
        peer_id: &str,
        ttl_secs: u64,
        supersede_signed: bool,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let group_id = group_id.to_owned();
        let peer_id = peer_id.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::remove_member(
                &store,
                &identity,
                &group_id,
                &peer_id,
                ttl_secs,
                supersede_signed,
            )
        })
    }

    #[pyo3(signature = (proposal_json, pre_signed_shares_json=None))]
    fn group_v2_validate_proposal(
        &self,
        py: Python<'_>,
        proposal_json: &str,
        pre_signed_shares_json: Option<&str>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let proposal_json = proposal_json.to_owned();
        let pre_signed = pre_signed_shares_json.map(ToOwned::to_owned);
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::validate_proposal(&store, &identity, &proposal_json, pre_signed.as_deref())
        })
    }

    #[pyo3(signature = (proposal_json, pre_signed_shares_json=None))]
    fn group_v2_prepare_and_sign_manifest(
        &self,
        py: Python<'_>,
        proposal_json: &str,
        pre_signed_shares_json: Option<&str>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let proposal_json = proposal_json.to_owned();
        let pre_signed = pre_signed_shares_json.map(ToOwned::to_owned);
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::prepare_and_sign_manifest(
                &store,
                &identity,
                &proposal_json,
                pre_signed.as_deref(),
            )
        })
    }

    fn group_v2_sign_grant(&self, py: Python<'_>, grant_unsigned_json: &str) -> PyResult<String> {
        let _store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let grant_unsigned_json = grant_unsigned_json.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::sign_grant(&identity, &grant_unsigned_json)
        })
    }

    fn group_v2_sign_crl(&self, py: Python<'_>, crl_unsigned_json: &str) -> PyResult<String> {
        let _store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let crl_unsigned_json = crl_unsigned_json.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::sign_crl(&identity, &crl_unsigned_json)
        })
    }

    #[pyo3(signature = (genesis_hash_b64, checkpoint_epoch=0, checkpoint_hash_b64=None))]
    fn group_v2_register_pinned_genesis(
        &self,
        py: Python<'_>,
        genesis_hash_b64: &str,
        checkpoint_epoch: u64,
        checkpoint_hash_b64: Option<&str>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let genesis_hash_b64 = genesis_hash_b64.to_owned();
        let checkpoint_hash_b64 = checkpoint_hash_b64.map(ToOwned::to_owned);
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::register_pinned_genesis(
                &store,
                &genesis_hash_b64,
                checkpoint_epoch,
                checkpoint_hash_b64.as_deref(),
            )
        })
    }

    #[pyo3(signature = (manifest_json, bound_group_id=None, paired_sender_id=None))]
    fn group_v2_ingest_manifest(
        &self,
        py: Python<'_>,
        manifest_json: &str,
        bound_group_id: Option<&str>,
        paired_sender_id: Option<&str>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let manifest_json = manifest_json.to_owned();
        let bound_group_id = bound_group_id.map(ToOwned::to_owned);
        let paired_sender_id = paired_sender_id.map(ToOwned::to_owned);
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::ingest_manifest(
                &store,
                &identity,
                &manifest_json,
                bound_group_id.as_deref(),
                paired_sender_id.as_deref(),
            )
        })
    }

    #[pyo3(signature = (batch_json, bound_group_id=None, paired_sender_id=None))]
    fn group_v2_ingest_epoch_batch(
        &self,
        py: Python<'_>,
        batch_json: &str,
        bound_group_id: Option<&str>,
        paired_sender_id: Option<&str>,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let batch_json = batch_json.to_owned();
        let bound_group_id = bound_group_id.map(ToOwned::to_owned);
        let paired_sender_id = paired_sender_id.map(ToOwned::to_owned);
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::ingest_epoch_batch(
                &store,
                &identity,
                &batch_json,
                bound_group_id.as_deref(),
                paired_sender_id.as_deref(),
            )
        })
    }

    fn group_v2_ingest_crl(&self, py: Python<'_>, crl_json: &str) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let crl_json = crl_json.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::ingest_crl(&store, &identity, &crl_json)
        })
    }

    fn group_v2_ingest_local_grant(
        &self,
        py: Python<'_>,
        grant_json: &str,
        sender_peer_id: &str,
        sender_kind: u8,
    ) -> PyResult<String> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let grant_json = grant_json.to_owned();
        let sender_peer_id = sender_peer_id.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::ingest_local_grant(
                &store,
                &identity,
                &grant_json,
                &sender_peer_id,
                sender_kind,
            )
        })
    }

    fn group_v2_forget(&self, py: Python<'_>, group_id: &str) -> PyResult<()> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let group_id = group_id.to_owned();
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::forget(&store, &identity, &group_id)
        })
    }

    fn group_v2_list_json(&self, py: Python<'_>) -> PyResult<String> {
        let store = self.group_store()?;
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            group_v2::list_json(&store)
        })
    }

    #[pyo3(signature = (group_id, listen_addr=None, relay_listen=false, mesh_routes_edges=false))]
    fn group_v2_open(
        &self,
        py: Python<'_>,
        group_id: &str,
        listen_addr: Option<&str>,
        relay_listen: bool,
        mesh_routes_edges: bool,
    ) -> PyResult<group_v2::GroupV2> {
        let store = self.group_store()?;
        let identity = Arc::clone(&self.identity);
        let rt = Arc::clone(&self.rt);
        let transport_cfg = self.snapshot_transport_cfg();
        let relay_auth = transport_cfg.relay_auth.clone();
        let p2p_opts = transport_cfg.build_p2p_group_options();
        let power_profile = transport_cfg.power_profile;
        let p2p_listener_pm = transport_cfg.p2p_port_mapping;
        let served_v1_relays = self
            .served_v1_relays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let group_id = group_id.to_owned();
        let addr: Option<SocketAddr> = listen_addr
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|e| value_err(format!("invalid address: {e}")))
            })
            .transpose()?;
        let commit = self.held_commit();
        py.detach(move || {
            commit()?;
            let rt_for_pool = Arc::clone(&rt);
            rt_for_pool.block_on(group_v2::open_pool_v2(
                rt,
                store,
                identity,
                group_id,
                addr,
                relay_listen,
                mesh_routes_edges,
                relay_auth,
                p2p_opts,
                p2p_listener_pm,
                power_profile,
                served_v1_relays,
            ))
        })
        .inspect(|group| {
            let mut groups = self.groups_v2.lock().unwrap_or_else(|e| e.into_inner());
            groups.retain(|w| w.upgrade().is_some_and(|p| !p.is_closed()));
            groups.push(Arc::downgrade(&group.pool));
        })
    }

    fn info_json(&self) -> String {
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

    fn configure_transports_json(
        &self,
        py: Python<'_>,
        transport_config_json: &str,
    ) -> PyResult<()> {
        let input: TransportConfigInput = serde_json::from_str(transport_config_json)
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
        let share_relay_present = {
            let mut guard = self
                .share_relay_cfg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref mut rcfg) = *guard {
                rcfg.auth = new_share_auth;
                rcfg.listener_config = new_lcfg;
                true
            } else {
                false
            }
        };
        let share_p2p_present = self
            .share_p2p_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        let share_supervisor_present = self.existing_share_supervisor().is_some();
        let should_refresh_shares =
            share_relay_present || share_p2p_present || share_supervisor_present;
        *self
            .transport_cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = parsed;
        let prev_dialers = self.take_cached_dialers();
        // Publishing waits on the state directory lock; other Python threads keep running.
        let announce = Arc::clone(&self.announce);
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let share_relay_cfg = Arc::clone(&self.share_relay_cfg);
        let share_p2p_cfg = Arc::clone(&self.share_p2p_cfg);
        let share_supervisor = Arc::clone(&self.share_supervisor);
        let share_closed = Arc::clone(&self.share_closed);
        let share_guest_quota = self.share_guest_quota.clone();
        let identity = Arc::clone(&self.identity);
        let stream_access = self.stream_access.clone();
        py.detach(move || -> PyResult<()> {
            if let Some(d) = prev_dialers {
                rt.block_on(d.close());
            }
            announce.inputs_changed();
            if should_refresh_shares {
                rt.block_on(refresh_share_supervisor(
                    &identity,
                    &stream_access,
                    &router,
                    &share_guest_quota,
                    &share_relay_cfg,
                    &share_p2p_cfg,
                    &share_supervisor,
                    &share_closed,
                ))
                .map_err(|e| share_rt_err(&e))?;
            }
            Ok(())
        })
    }

    #[pyo3(signature = (relay_host, role=None, target_pub_or_wildcard=None, ttl_secs=None))]
    fn mint_relay_ticket(
        &self,
        py: Python<'_>,
        relay_host: &str,
        role: Option<&str>,
        target_pub_or_wildcard: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> PyResult<String> {
        let role_enum = match role.map(str::trim) {
            None | Some("" | "any") => RelayAuthRole::Any,
            Some("register") => RelayAuthRole::Register,
            Some("dial") => RelayAuthRole::Dial,
            Some(other) => {
                return Err(PyValueError::new_err(format!(
                    "invalid relay ticket role '{other}'"
                )));
            }
        };
        let host_s = relay_host.to_owned();
        let target_s = target_pub_or_wildcard
            .filter(|s| !s.is_empty())
            .unwrap_or("*")
            .to_owned();
        let ttl = ttl_secs.unwrap_or(300);
        let identity = Arc::clone(&self.identity);
        py.detach(move || {
            let ticket = identity
                .mint_relay_ticket(&host_s, role_enum, &target_s, now_unix(), ttl)
                .map_err(value_err)?;
            let json = Zeroizing::new(canonical_json(&ticket).map_err(py_err)?);
            Ok((*json).clone())
        })
    }

    #[pyo3(signature = (listen_addr="127.0.0.1:0"))]
    fn serve_direct(&self, py: Python<'_>, listen_addr: &str) -> PyResult<String> {
        let addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| value_err(format!("invalid address: {e}")))?;
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let announce = Arc::clone(&self.announce);
        let share_relay_cfg = Arc::clone(&self.share_relay_cfg);
        let share_p2p_cfg = Arc::clone(&self.share_p2p_cfg);
        let share_supervisor = Arc::clone(&self.share_supervisor);
        let share_closed = Arc::clone(&self.share_closed);
        let share_guest_quota = self.share_guest_quota.clone();
        let identity = Arc::clone(&self.identity);
        let stream_access = self.stream_access.clone();
        py.detach(move || {
            let listener = rt
                .block_on(DirectListener::bind(addr, None))
                .map_err(py_err)?;
            let ep = listener.local_endpoint();
            let served = ServedListener::from_listener(listener.tcp_listener()).map_err(py_err)?;
            router.spawn_listener(rt.handle(), Box::new(listener));
            announce.record_served(&ep, Some(served));
            rt.block_on(refresh_share_supervisor(
                &identity,
                &stream_access,
                &router,
                &share_guest_quota,
                &share_relay_cfg,
                &share_p2p_cfg,
                &share_supervisor,
                &share_closed,
            ))
            .map_err(|e| share_rt_err(&e))?;
            Ok(ep)
        })
    }

    #[pyo3(signature = (relay_url, expected_host=None))]
    fn serve_relay(
        &self,
        py: Python<'_>,
        relay_url: &str,
        expected_host: Option<&str>,
    ) -> PyResult<String> {
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let url = relay_url.to_owned();
        let exp = expected_host.map(ToOwned::to_owned);
        let key = self.identity.signing_key().ed25519_signing_key();
        let cfg = self.snapshot_transport_cfg();
        let served = Arc::clone(&self.served_v1_relays);
        let share_relay_cfg = Arc::clone(&self.share_relay_cfg);
        let share_p2p_cfg = Arc::clone(&self.share_p2p_cfg);
        let share_supervisor = Arc::clone(&self.share_supervisor);
        let share_closed = Arc::clone(&self.share_closed);
        let share_guest_quota = self.share_guest_quota.clone();
        let identity = Arc::clone(&self.identity);
        let stream_access = self.stream_access.clone();
        let announce = Arc::clone(&self.announce);
        py.detach(move || {
            let lcfg = RelayListenerConfig::new()
                .with_write_timeout(DEFAULT_WRITE_TIMEOUT)
                .with_power_profile(cfg.power_profile);
            let share_auth =
                (!matches!(cfg.relay_auth, RelayClientAuth::None)).then(|| cfg.relay_auth.clone());
            let share_relay = ShareRelayConfig::new(url.clone())
                .with_auth(share_auth)
                .with_expected_host(exp.clone())
                .with_listener_config(lcfg);
            let listener = rt
                .block_on(RelayListener::bind_with_config(
                    url.clone(),
                    exp,
                    key,
                    cfg.relay_auth.clone(),
                    lcfg,
                ))
                .map_err(py_err)?;
            let ep = listener.local_endpoint();
            router.spawn_listener(rt.handle(), Box::new(listener));
            *share_relay_cfg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_relay);
            served
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(url);
            announce.record_served(&ep, None);
            rt.block_on(refresh_share_supervisor(
                &identity,
                &stream_access,
                &router,
                &share_guest_quota,
                &share_relay_cfg,
                &share_p2p_cfg,
                &share_supervisor,
                &share_closed,
            ))
            .map_err(|e| share_rt_err(&e))?;
            Ok(ep)
        })
    }

    #[pyo3(signature = (relay_url, expected_host=None, peer_id=None))]
    fn serve_relay_v2(
        &self,
        py: Python<'_>,
        relay_url: &str,
        expected_host: Option<&str>,
        peer_id: Option<&str>,
    ) -> PyResult<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = RelayV2SlotOptions {
            expected_host: expected_host.map(ToOwned::to_owned),
            auth: cfg.relay_auth.clone(),
            power_profile: cfg.power_profile,
            allow_insecure_ws: false,
        };
        validate_relay_v2_url(relay_url, opts.expected_host.as_deref(), false).map_err(py_err)?;
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let url_s = relay_url.to_owned();
        let announce = Arc::clone(&self.announce);
        let peer_opt = peer_id.filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )?;
            if let Some(pid) = peer_opt {
                let secret = {
                    let guard = lock_roster(&roster);
                    lookup_v2_mailbox_secret_for_target(&guard, &pid).map_err(py_err)?
                };
                let local_ep = rt
                    .block_on(relay_v2_sync.bind_explicit(
                        &url_s,
                        opts,
                        &pid,
                        secret,
                        &router,
                        rt.handle(),
                        || lock_roster(&roster).clone(),
                    ))
                    .map_err(py_err)?;
                announce.record_served(&local_ep, None);
                return Ok(local_ep);
            }
            let reload_fn: Option<RelayV2ReloadFn> = store.as_ref().map(|s| {
                let store_c = Arc::clone(s);
                let store_lock_c = Arc::clone(&store_lock);
                let roster_c = Arc::clone(&roster);
                let identity_c = Arc::clone(&identity);
                Arc::new(move || {
                    let store_c = Arc::clone(&store_c);
                    let store_lock_c = Arc::clone(&store_lock_c);
                    let roster_c = Arc::clone(&roster_c);
                    let identity_c = Arc::clone(&identity_c);
                    Box::pin(async move {
                        let _guard = store_lock_c.lock().await;
                        let access = session_access(Some(&store_c), &roster_c, &identity_c);
                        tokio::task::spawn_blocking(move || access.reload())
                            .await
                            .map_err(|e| RuntimeError::Protocol(e.to_string()))?
                    })
                        as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
                }) as RelayV2ReloadFn
            });
            let roster_c = Arc::clone(&roster);
            let read_roster = Arc::new(move || lock_roster(&roster_c).clone());
            let (canonical_url, returned_ep) = rt
                .block_on(relay_v2_sync.register_dynamic_and_sync(
                    &url_s,
                    opts,
                    router,
                    rt.handle().clone(),
                    store,
                    reload_fn,
                    read_roster,
                ))
                .map_err(py_err)?;
            announce.record_served(&canonical_url, None);
            Ok(returned_ep)
        })
    }

    #[pyo3(signature = (relay_mode=None))]
    fn serve_p2p(&self, py: Python<'_>, relay_mode: Option<&str>) -> PyResult<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = cfg
            .build_p2p_listener_options(relay_mode)
            .map_err(value_err)?;
        let seed = if cfg.p2p_ephemeral == Some(true) {
            None
        } else {
            Some(self.identity.derive_p2p_identity_seed())
        };
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let share_relay_cfg = Arc::clone(&self.share_relay_cfg);
        let share_p2p_cfg = Arc::clone(&self.share_p2p_cfg);
        let share_supervisor = Arc::clone(&self.share_supervisor);
        let share_closed = Arc::clone(&self.share_closed);
        let share_guest_quota = self.share_guest_quota.clone();
        let identity = Arc::clone(&self.identity);
        let stream_access = self.stream_access.clone();
        let announce = Arc::clone(&self.announce);
        py.detach(move || {
            let share_p2p = ShareP2pConfig::from_options(opts.clone());
            let listener = rt
                .block_on(P2pListener::bind_with_options(opts, seed))
                .map_err(py_err)?;
            let ep = listener.local_endpoint();
            router.spawn_listener(rt.handle(), Box::new(listener));
            *share_p2p_cfg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_p2p);
            announce.record_served(&ep, None);
            rt.block_on(refresh_share_supervisor(
                &identity,
                &stream_access,
                &router,
                &share_guest_quota,
                &share_relay_cfg,
                &share_p2p_cfg,
                &share_supervisor,
                &share_closed,
            ))
            .map_err(|e| share_rt_err(&e))?;
            Ok(ep)
        })
    }

    #[pyo3(signature = (relay_mode=None, peer_id=None))]
    fn serve_p2p_v2(
        &self,
        py: Python<'_>,
        relay_mode: Option<&str>,
        peer_id: Option<&str>,
    ) -> PyResult<String> {
        let cfg = self.snapshot_transport_cfg();
        let opts = cfg
            .build_p2p_v2_listener_options(relay_mode)
            .map_err(value_err)?;
        let share_p2p = ShareP2pConfig::from_options(opts.clone());
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let rt = Arc::clone(&self.rt);
        let router = Arc::clone(&self.router);
        let announce = Arc::clone(&self.announce);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let sync_ctx = self.v2_sync_ctx();
        let share_relay_cfg = Arc::clone(&self.share_relay_cfg);
        let share_p2p_cfg = Arc::clone(&self.share_p2p_cfg);
        let share_supervisor = Arc::clone(&self.share_supervisor);
        let share_closed = Arc::clone(&self.share_closed);
        let share_guest_quota = self.share_guest_quota.clone();
        let stream_access = self.stream_access.clone();
        let peer_opt = peer_id.filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )?;
            let local_ep = if let Some(pid) = peer_opt {
                let secret = {
                    let guard = lock_roster(&roster);
                    lookup_v2_mailbox_secret_for_target(&guard, &pid).map_err(py_err)?
                };
                rt.block_on(p2p_v2_sync.bind_explicit_with(
                    pid,
                    opts,
                    secret,
                    || usable_v2_mailbox_map(&lock_roster(&roster)),
                    &router,
                    rt.handle(),
                ))
                .map_err(py_err)?
            } else {
                let bound_adv = sync_ctx.try_sync_listeners(Some(opts.clone()))?;
                match bound_adv {
                    Some(adv) => adv,
                    None => rt.block_on(probe_p2p_v2_endpoint(opts)).map_err(py_err)?,
                }
            };
            *share_p2p_cfg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(share_p2p);
            announce.record_served(&local_ep, None);
            rt.block_on(refresh_share_supervisor(
                &identity,
                &stream_access,
                &router,
                &share_guest_quota,
                &share_relay_cfg,
                &share_p2p_cfg,
                &share_supervisor,
                &share_closed,
            ))
            .map_err(|e| share_rt_err(&e))?;
            Ok(local_ep)
        })
    }

    #[pyo3(signature = (kind="lan"))]
    fn issue_code(&self, py: Python<'_>, kind: &str) -> PyResult<String> {
        let pk = if kind.is_empty() {
            PairingCodeKind::Lan2Group
        } else {
            kind.parse::<PairingCodeKind>().map_err(value_err)?
        };
        let mgr = Arc::clone(&self.pair_mgr);
        py.detach(move || {
            let mut guard = mgr.lock().expect("pair_mgr mutex poisoned");
            guard.issue_code(pk, now_unix()).map_err(py_err)
        })
    }

    #[pyo3(signature = (endpoint, code, relay_host=None, name="py-device", kind="python"))]
    fn pair_initiate(
        &self,
        py: Python<'_>,
        endpoint: &str,
        code: &str,
        relay_host: Option<&str>,
        name: &str,
        kind: &str,
    ) -> PyResult<String> {
        // A mistyped code must not reach a host, where it would count as a guess.
        PairingCodeKind::from_typed(code).map_err(|e| pairing_core_err(&e))?;
        let identity_sync = Arc::clone(&self.identity);
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let cfg = self.snapshot_transport_cfg();
        let ep_s = endpoint.to_owned();
        let rh_s = relay_host.map(ToOwned::to_owned);
        let code_s = code.to_owned();
        let name_s = name.to_owned();
        let kind_s = kind.to_owned();
        let sync_ctx = self.v2_sync_ctx();

        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity_sync,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )?;
            let roster_snapshot = lock_roster(&roster_arc).clone();
            let v2_secret = if is_v2_relay_endpoint(&ep_s) {
                Some(
                    *lookup_v2_mailbox_secret_for_pair(&roster_snapshot, None, &ep_s, now_unix())
                        .map_err(|e| pairing_rt_err(&e))?,
                )
            } else {
                None
            };
            let store_for_pair = store.clone();
            let outcome = rt.block_on(async move {
                let mut stream =
                    dial_endpoint_v2_with_options(&ep_s, rh_s.as_deref(), &cfg, v2_secret)
                        .await
                        .map_err(|e| pairing_rt_err(&e))?;
                let pair_res = if let Some(ref s) = store_for_pair {
                    drive_pair_initiator_with_store(
                        stream.as_mut(),
                        &identity,
                        name_s,
                        kind_s,
                        code_s,
                        None,
                        s,
                        DEFAULT_PRE_AUTH_TIMEOUT,
                    )
                    .await
                    .map(|r| r.outcome)
                } else {
                    drive_v1_pair_initiator_with_roster_floors(
                        stream.as_mut(),
                        &identity,
                        name_s,
                        kind_s,
                        code_s,
                        &roster_snapshot,
                    )
                    .await
                }
                .map_err(|e| pairing_rt_err(&e));
                let _ = stream.close().await;
                pair_res
            })?;

            match &outcome {
                PairOutcome::InitiatorPending {
                    device_id,
                    host_id,
                    pairing_sas,
                    host_pin_verified,
                    ..
                } => {
                    let host_pin_verified = *host_pin_verified;
                    commit_roster_blocking(
                        store.as_ref(),
                        &store_lock,
                        &roster_arc,
                        &identity_sync,
                        &sync_ctx.sync,
                        &sync_ctx.relay_sync,
                        |roster| {
                            roster
                                .apply_pair_initiator_outcome(&outcome, host_id.clone(), Vec::new())
                                .map(|_| ())
                                .map_err(RuntimeError::from)
                        },
                    )
                    .map_err(|e| pairing_rt_err(&e))?;
                    if host_pin_verified {
                        sync_ctx.sync_listeners();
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
                    Err(PyRuntimeError::new_err("unexpected responder outcome"))
                }
                PairOutcome::InitiatorEnrolled { .. } => {
                    Err(PyRuntimeError::new_err("unexpected m2m enrollment outcome"))
                }
            }
        })
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn pair_accept(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<String> {
        let rt = Arc::clone(&self.rt);
        let pump = Arc::clone(&self.v1_pairs);
        let limiter = self.router.rate_limiter().clone();
        let responder = self.responder();
        let sync_ctx = self.v2_sync_ctx();
        let wait = Duration::from_millis(timeout_ms);

        py.detach(move || {
            let Responder {
                store,
                store_lock,
                identity,
                roster: roster_arc,
                pair_mgr,
                self_m2m,
                m2m,
                ..
            } = &responder;
            sync_roster_blocking(
                store.as_ref(),
                store_lock,
                roster_arc,
                identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )?;
            refresh_m2m_flags(self_m2m, m2m, &lock_roster(roster_arc));
            let accepted = Cell::new(false);
            let call = pump.call();
            let res = rt.block_on(accept_pair_until(
                wait,
                pair_mgr,
                BurnExit::UnlessEnrolling(&|| m2m.load(Ordering::Acquire)),
                |left| {
                    call.next_attempt(left, |stream, guard| {
                        accepted.set(true);
                        responder.clone().pair_v1(stream, guard, limiter.clone())
                    })
                },
            ));
            // A pairing from the handshake of an earlier call counts as well.
            let synced = if accepted.get() || matches!(res, Ok(PairAccepted::Done(_))) {
                commit_held_blocking(
                    store.as_ref(),
                    store_lock,
                    roster_arc,
                    identity,
                    &sync_ctx.sync,
                    &sync_ctx.relay_sync,
                )
            } else {
                Ok(())
            };
            // A commit that failed wins over the result: it must not read as a timeout.
            synced.map_err(|e| pairing_err("storage", &e.to_string()))?;
            let driven = pair_accept_result(res, "timed out accepting pair")?;

            match driven.outcome {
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
                    sync_ctx.sync_listeners();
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
                    Err(PyRuntimeError::new_err("unexpected initiator outcome"))
                }
            }
        })
    }

    #[pyo3(signature = (peer_id, sas=None))]
    fn confirm_peer(&self, py: Python<'_>, peer_id: &str, sas: Option<&str>) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let pid = peer_id.to_owned();
        let sas_owned = sas.map(ToOwned::to_owned);
        let sync_ctx = self.v2_sync_ctx();
        py.detach(move || {
            commit_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
                |roster| {
                    roster
                        .confirm_peer(&pid, sas_owned.as_deref())
                        .map(|_| ())
                        .map_err(RuntimeError::from)
                },
            )
            .map_err(|e| pairing_rt_err(&e))?;
            sync_ctx.sync_listeners();
            Ok(())
        })
    }

    /// The roster as a JSON array ordered by `peer_id`, including `direction`,
    /// `unlinked_key_hint` and `shared_signing_key_peers` (a hint, not proof of one device).
    fn peers(&self, py: Python<'_>) -> PyResult<String> {
        let access = self.access.clone();
        py.detach(move || Ok(access.load().map_err(rt_err)?.peers_json().to_string()))
    }

    #[pyo3(signature = (peer_id, caps, ttl_secs=3600))]
    fn mint_grant(
        &self,
        py: Python<'_>,
        peer_id: &str,
        caps: Vec<String>,
        ttl_secs: u64,
    ) -> PyResult<String> {
        let roster_arc = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let pid = peer_id.to_owned();
        py.detach(move || {
            let nonce = random_bytes::<16>().map_err(py_err)?;
            let grant = update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    let now = now_unix();
                    roster
                        .mint_grant(
                            &identity,
                            &pid,
                            caps,
                            now,
                            now.saturating_add(ttl_secs),
                            nonce,
                        )
                        .map_err(RuntimeError::from)
                },
            )?;
            serde_json::to_string(&grant).map_err(py_err)
        })
    }

    /// Marks `peer_id` revoked and clears its grants. `notify=None` follows the refusal policy
    /// (a notice unless `revoked_notice_ttl_secs` is `0`), `notify=False` revokes silently and
    /// clears an earlier notice, so the peer's next connect is no longer told why.
    ///
    /// Returns what else that revoked: a list of `{"id", "name", "kind", "reason"}` for every
    /// other peer and trust anchor that was usable before and shares a key with `peer_id`.
    #[pyo3(signature = (peer_id, notify=None))]
    fn revoke_peer<'py>(
        &self,
        py: Python<'py>,
        peer_id: &str,
        notify: Option<bool>,
    ) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let pid = peer_id.to_owned();
        let self_m2m = Arc::clone(&self.self_m2m_enabled);
        let m2m = Arc::clone(&self.m2m_enabled);
        let sync_ctx = self.v2_sync_ctx();
        let also = py.detach(move || {
            let also = update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
                |roster| {
                    roster
                        .revoke_peer_listing_at(&pid, notify.unwrap_or(true), now_unix())
                        .map_err(RuntimeError::from)
                },
            )?;
            refresh_m2m_flags(&self_m2m, &m2m, &lock_roster(&roster_arc));
            sync_ctx.sync_listeners();
            PyResult::Ok(also)
        })?;
        also.into_iter()
            .map(|also| {
                let row = PyDict::new(py);
                row.set_item("id", also.id)?;
                row.set_item("name", also.name)?;
                row.set_item("kind", also.kind.as_str())?;
                row.set_item("reason", also.reason.as_str())?;
                Ok(row)
            })
            .collect()
    }

    /// Sets the host refusal policy and persists it with the roster. `pending` refuses
    /// unconfirmed peers with `4004` (default `True`); `revoked_notice_ttl_secs` is the lifetime
    /// of a notice recorded at revocation (default 30 days) and `0` records none. Notices
    /// already recorded keep their expiry.
    #[pyo3(signature = (pending=None, revoked_notice_ttl_secs=None))]
    fn set_refusal_policy(
        &self,
        py: Python<'_>,
        pending: Option<bool>,
        revoked_notice_ttl_secs: Option<u64>,
    ) -> PyResult<()> {
        let defaults = RefusalPolicy::default();
        let policy = RefusalPolicy {
            pending: pending.unwrap_or(defaults.pending),
            revoked_notice_ttl_secs: revoked_notice_ttl_secs
                .unwrap_or(defaults.revoked_notice_ttl_secs),
        };
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    roster.set_refusal_policy(policy);
                    Ok(())
                },
            )
        })
    }

    /// Drops the refusal notice of `peer_id`, which stays revoked: its next connect is no
    /// longer told why. Raises `RuntimeError` for an unknown peer.
    fn clear_refusal_notice(&self, py: Python<'_>, peer_id: &str) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let pid = peer_id.to_owned();
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    roster
                        .clear_refusal_notice(&pid)
                        .map_err(RuntimeError::from)
                },
            )
        })
    }

    /// The unconfirmed host claims left by unpinned pairing, oldest first, as a JSON array of
    /// `{"host_id", "device_id", "name", "static_pub", "signing_pub_hash", "rotation_seq",
    /// "min_wire_version", "pairing_sas"}`. `host_id` is the unauthenticated label a claim names
    /// and `device_id` the id derived from its static key in the handshake.
    fn pending_hosts(&self, py: Python<'_>) -> PyResult<String> {
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )?;
            Ok(lock_roster(&roster).pending_hosts_json().to_string())
        })
    }

    /// Drops every unconfirmed host claim naming `host_id` and revokes nothing.
    fn remove_pending_host(&self, py: Python<'_>, host_id: &str) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let host = host_id.to_owned();
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    roster
                        .remove_pending_host_claims(&host)
                        .map_err(RuntimeError::from)
                },
            )
        })
    }

    /// Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
    /// Host-side entries are refused even when `force` is `True`; hosts revoked for a rotation
    /// fork raise `PairingError` with code `rotation_fork_detected` unless `force` is `True`.
    #[pyo3(signature = (host_id, force=false))]
    fn forget_host(&self, py: Python<'_>, host_id: &str, force: bool) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let access = self.access.clone();
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let sync_ctx = self.v2_sync_ctx();
        let host = host_id.to_owned();
        py.detach(move || {
            let res =
                {
                    let _guard = store.as_ref().map(|_| store_lock.blocking_lock());
                    session_access(store.as_ref(), &roster_arc, &identity)
                        .forget_host_with_secondary(&host, force, Some(&access))
                };
            sync_ctx
                .sync
                .stop_unusable_with(|| usable_v2_mailbox_map(&lock_roster(&roster_arc)));
            sync_ctx
                .relay_sync
                .stop_unusable_with(|| lock_roster(&roster_arc).clone());
            res.map_err(|e| pairing_rt_err(&e))
        })?;
        self.clear_lkg_route(host_id);
        Ok(())
    }

    /// Revokes the keys of the unconfirmed host claims whose handshake-derived `device_id`
    /// equals `device_id`; a claimed `host_id` never matches.
    fn revoke_pending_host(&self, py: Python<'_>, device_id: &str) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let device = device_id.to_owned();
        let self_m2m = Arc::clone(&self.self_m2m_enabled);
        let m2m = Arc::clone(&self.m2m_enabled);
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    roster
                        .revoke_pending_host(&device)
                        .map_err(RuntimeError::from)
                },
            )?;
            // Revoking a claim's keys also revokes trust anchors sharing its signing key.
            refresh_m2m_flags(&self_m2m, &m2m, &lock_roster(&roster_arc));
            Ok(())
        })
    }

    fn add_trust_anchor(
        &self,
        py: Python<'_>,
        anchor_id: &str,
        signing_pub: &[u8],
    ) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let key = parse_hybrid_signing_pub(signing_pub, "signing_pub")?;
        let aid = anchor_id.to_owned();
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let self_m2m = Arc::clone(&self.self_m2m_enabled);
        let m2m = Arc::clone(&self.m2m_enabled);
        let router = Arc::clone(&self.router);
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| {
                    roster
                        .add_trust_anchor(aid, key)
                        .map(|_| ())
                        .map_err(RuntimeError::from)
                },
            )?;
            refresh_m2m_flags(&self_m2m, &m2m, &lock_roster(&roster_arc));
            router.set_pair_enabled(true);
            Ok(())
        })
    }

    fn revoke_trust_anchor(&self, py: Python<'_>, anchor_id: &str) -> PyResult<()> {
        let identity = Arc::clone(&self.identity);
        let aid = anchor_id.to_owned();
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let self_m2m = Arc::clone(&self.self_m2m_enabled);
        let m2m = Arc::clone(&self.m2m_enabled);
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| roster.revoke_trust_anchor(&aid).map_err(RuntimeError::from),
            )?;
            refresh_m2m_flags(&self_m2m, &m2m, &lock_roster(&roster_arc));
            Ok(())
        })
    }

    #[pyo3(signature = (target_host_id, subject=None, ttl_secs=900))]
    fn mint_enrollment_token(
        &self,
        py: Python<'_>,
        target_host_id: &str,
        subject: Option<&str>,
        ttl_secs: u64,
    ) -> PyResult<String> {
        let target_s = target_host_id.to_owned();
        let subject_s = subject.map(ToOwned::to_owned);
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let self_m2m = Arc::clone(&self.self_m2m_enabled);
        let m2m = Arc::clone(&self.m2m_enabled);
        let router = Arc::clone(&self.router);
        py.detach(move || {
            let nonce = random_bytes::<16>().map_err(py_err)?;
            let token = core_mint_enrollment_token(
                &identity,
                &target_s,
                subject_s.as_deref(),
                now_unix(),
                ttl_secs,
                nonce,
            )
            .map_err(value_err)?;
            if target_s == identity.host_id() {
                let roster = roster_arc.lock().expect("roster mutex poisoned");
                self_m2m.store(true, Ordering::Release);
                refresh_m2m_flags(&self_m2m, &m2m, &roster);
                router.set_pair_enabled(true);
            }
            serde_json::to_string(&token).map_err(py_err)
        })
    }

    #[pyo3(signature = (endpoint, host_id, host_static_pub, host_signing_pub, token_json, relay_host=None, host_rotation_seq=0, name="py-machine", kind="machine"))]
    #[allow(clippy::too_many_arguments)]
    fn enroll_initiate(
        &self,
        py: Python<'_>,
        endpoint: &str,
        host_id: &str,
        host_static_pub: &[u8],
        host_signing_pub: &[u8],
        token_json: &str,
        relay_host: Option<&str>,
        host_rotation_seq: u64,
        name: &str,
        kind: &str,
    ) -> PyResult<String> {
        let identity_sync = Arc::clone(&self.identity);
        let static_pub = as_32(host_static_pub, "host_static_pub")?;
        let signing_pin = parse_signing_pin(host_signing_pub, "host_signing_pub")?;
        let token: Grant =
            serde_json::from_str(token_json).map_err(|e| json_err("token_json", &e))?;
        let pinned_host = PinnedHost {
            host_id: Some(host_id.to_owned()),
            static_pub,
            signing_pin,
            rotation_seq: host_rotation_seq,
        };
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let ep_s = endpoint.to_owned();
        let rh_s = relay_host.map(ToOwned::to_owned);
        let name_s = name.to_owned();
        let kind_s = kind.to_owned();

        let cfg = self.snapshot_transport_cfg();
        let sync_ctx = self.v2_sync_ctx();
        py.detach(move || {
            // The store-backed driver reads the on-disk roster for its pin checks: persist the
            // revocation state only this endpoint's sessions hold first, so the driver sees it.
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity_sync,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )?;
            let fallback_floor = pinned_pairing_floor(&lock_roster(&roster_arc), &pinned_host);
            let store_for_enroll = store.clone();
            let route_policy = cfg.route_policy;
            let (res, routes_persisted, route_warnings) = rt.block_on(async move {
                let mut stream = dial_endpoint_v2_with_options(&ep_s, rh_s.as_deref(), &cfg, None)
                    .await
                    .map_err(|e| pairing_rt_err(&e))?;
                let pair_res = if let Some(ref s) = store_for_enroll {
                    // With a state directory the runtime pins the host and stores its routes in
                    // one roster transaction, under this endpoint's route policy.
                    let opts = M2mEnrollOptions {
                        operator_endpoint: Some(ep_s.clone()),
                        policy: route_policy,
                        handshake_timeout: DEFAULT_PRE_AUTH_TIMEOUT,
                    };
                    drive_m2m_enroll_initiator_with_routes(
                        stream.as_mut(),
                        &identity,
                        name_s,
                        kind_s,
                        token,
                        pinned_host,
                        s,
                        opts,
                    )
                    .await
                    .map(|r| {
                        let warnings: Vec<&'static str> =
                            r.route_warnings.iter().map(|w| w.as_str()).collect();
                        (r.drive, r.routes_persisted, warnings)
                    })
                } else {
                    // A memory-only endpoint has no store to hold routes: it pins the host in
                    // memory below and requests and stores no route, whatever the route policy.
                    drive_m2m_enroll_initiator_with_floor(
                        stream.as_mut(),
                        &identity,
                        name_s,
                        kind_s,
                        token,
                        pinned_host,
                        fallback_floor,
                        DEFAULT_PRE_AUTH_TIMEOUT,
                    )
                    .await
                    .map(|drive| (drive, Vec::new(), Vec::new()))
                }
                .map_err(|e| pairing_rt_err(&e));
                let _ = stream.close().await;
                pair_res
            })?;

            match res.outcome {
                PairOutcome::InitiatorEnrolled {
                    device_id,
                    host_id,
                    host_static_pub,
                    host_signing_pub,
                    host_rotation_seq,
                    token_nonce,
                } => {
                    if store.is_some() {
                        sync_roster_blocking(
                            store.as_ref(),
                            &store_lock,
                            &roster_arc,
                            &identity_sync,
                            &sync_ctx.sync,
                            &sync_ctx.relay_sync,
                        )?;
                    } else {
                        commit_roster_blocking(
                            store.as_ref(),
                            &store_lock,
                            &roster_arc,
                            &identity_sync,
                            &sync_ctx.sync,
                            &sync_ctx.relay_sync,
                            |roster| {
                                roster
                                    .insert_pinned_host(
                                        host_id.clone(),
                                        host_id.clone(),
                                        host_static_pub,
                                        Some(host_signing_pub),
                                        host_rotation_seq,
                                        Vec::new(),
                                    )
                                    .map(|_| ())
                                    .map_err(RuntimeError::from)
                            },
                        )
                        .map_err(|e| pairing_rt_err(&e))?;
                    }
                    sync_ctx.sync_listeners();
                    Ok(serde_json::json!({
                        "device_id": device_id,
                        "host_id": host_id,
                        "status": "active",
                        "host_rotation_seq": host_rotation_seq,
                        "token_nonce": token_nonce,
                        "routes_persisted": routes_json_array(&routes_persisted),
                        "route_warnings": route_warnings,
                        "routes_reason": store.is_none().then_some("no_state_dir"),
                    })
                    .to_string())
                }
                PairOutcome::Rejected { error } => Err(pairing_rejected_err(&error)),
                PairOutcome::InitiatorPending { .. } => {
                    Err(PyRuntimeError::new_err("unexpected human pending outcome"))
                }
                PairOutcome::ResponderPending { .. } | PairOutcome::ResponderEnrolled { .. } => {
                    Err(PyRuntimeError::new_err("unexpected responder outcome"))
                }
            }
        })
    }

    #[pyo3(signature = (endpoint, code, relay_host=None, name=None, kind=None, pinned_host_json=None))]
    #[allow(clippy::too_many_arguments)]
    fn pair_v2_initiate(
        &self,
        py: Python<'_>,
        endpoint: &str,
        code: &str,
        relay_host: Option<&str>,
        name: Option<&str>,
        kind: Option<&str>,
        pinned_host_json: Option<&str>,
    ) -> PyResult<String> {
        let identity_sync = Arc::clone(&self.identity);
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let roster_arc = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let cfg = self.snapshot_transport_cfg();
        let ep_s = endpoint.to_owned();
        let rh_s = relay_host.map(ToOwned::to_owned);
        let code_s = code.to_owned();
        let device_name = name.unwrap_or("py-device").to_owned();
        let device_kind = kind.unwrap_or("python").to_owned();
        let pinned_opt = pinned_host_json
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let sync_ctx = self.v2_sync_ctx();

        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster_arc,
                &identity_sync,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )?;
            let roster_snapshot = lock_roster(&roster_arc).clone();

            let v2_pinned = match pinned_opt {
                Some(raw) => {
                    let pin_in: PyPinnedHostInput =
                        serde_json::from_str(&raw).map_err(|e| json_err("pinned_host_json", &e))?;
                    let static_pub =
                        b64url_decode_array::<32>(&pin_in.static_pub_b64).map_err(value_err)?;
                    let signing_pin = parse_signing_pin_b64(&pin_in.signing_pin_b64)
                        .map_err(PyValueError::new_err)?;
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
                    Some(V2PinnedHost::new(pinned, floor).map_err(value_err)?)
                }
                None => None,
            };

            // A mistyped code must not reach a host, where it would count as a guess.
            PairingCodeKind::from_typed(&code_s).map_err(|e| pairing_core_err(&e))?;

            let v2_secret = if is_v2_relay_endpoint(&ep_s) {
                Some(
                    *lookup_v2_mailbox_secret_for_pair(
                        &roster_snapshot,
                        v2_pinned.as_ref().map(|p| &p.pinned),
                        &ep_s,
                        now_unix(),
                    )
                    .map_err(|e| pairing_rt_err(&e))?,
                )
            } else {
                None
            };

            let store_for_pair = store.clone();
            let pair_res = rt.block_on(async move {
                let mut stream =
                    dial_endpoint_v2_with_options(&ep_s, rh_s.as_deref(), &cfg, v2_secret)
                        .await
                        .map_err(|e| pairing_rt_err(&e))?;
                let res = if let Some(ref s) = store_for_pair {
                    drive_v2_pake_pair_initiator_with_store(
                        stream.as_mut(),
                        &identity,
                        device_name,
                        device_kind,
                        code_s,
                        v2_pinned,
                        "paired-host".to_owned(),
                        Vec::new(),
                        s,
                        DEFAULT_PRE_AUTH_TIMEOUT,
                    )
                    .await
                } else {
                    drive_v2_pake_pair_initiator_with_timeout(
                        stream.as_mut(),
                        &identity,
                        device_name,
                        device_kind,
                        code_s,
                        v2_pinned,
                        DEFAULT_PRE_AUTH_TIMEOUT,
                    )
                    .await
                }
                .map_err(|e| pairing_rt_err(&e));
                let _ = stream.close().await;
                res
            })?;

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
                    if store.is_some() {
                        sync_roster_blocking(
                            store.as_ref(),
                            &store_lock,
                            &roster_arc,
                            &identity_sync,
                            &sync_ctx.sync,
                            &sync_ctx.relay_sync,
                        )?;
                    } else {
                        let mut roster = roster_arc
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        roster
                            .apply_v2_pair_initiator_outcome(
                                &pair_res.outcome,
                                h_id.clone(),
                                Vec::new(),
                            )
                            .map_err(|e| pairing_core_err(&e))?;
                    }
                    if host_pin_verified {
                        sync_ctx.sync_listeners();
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
                    Err(PyRuntimeError::new_err("unexpected responder outcome"))
                }
            }
        })
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn pair_v2_accept(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<String> {
        let rt = Arc::clone(&self.rt);
        let pump = Arc::clone(&self.v2_pairs);
        let limiter = self.router.v2_pair_rate_limiter().clone();
        let responder = self.responder();
        let wait = Duration::from_millis(timeout_ms);

        py.detach(move || {
            let accepted = Cell::new(false);
            let call = pump.call();
            let res = rt.block_on(accept_pair_until(
                wait,
                &responder.pair_mgr,
                BurnExit::Never,
                |left| {
                    call.next_attempt(left, |stream, guard| {
                        accepted.set(true);
                        responder.clone().pair_v2(stream, guard, limiter.clone())
                    })
                },
            ));
            // A pairing from the handshake of an earlier call counts as well.
            let synced = if accepted.get() || matches!(res, Ok(PairAccepted::Done(_))) {
                commit_held_blocking(
                    responder.store.as_ref(),
                    &responder.store_lock,
                    &responder.roster,
                    &responder.identity,
                    &responder.p2p_v2_sync,
                    &responder.relay_v2_sync,
                )
            } else {
                Ok(())
            };
            synced.map_err(|e| pairing_err("storage", &e.to_string()))?;
            let driven = pair_accept_result(res, "timed out accepting v2 pair")?;

            match driven.outcome {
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
                    Err(PyRuntimeError::new_err("unexpected initiator outcome"))
                }
            }
        })
    }

    /// Wire v1 Day-2 connect. An empty or `None` `endpoint` dials the stored routes of the target.
    /// A non-empty one is normalized and dialed alone. Without `grant_json` the grant kept from
    /// the host is presented, unless `skip_held_grant`.
    #[pyo3(signature = (endpoint, target_host_id, grant_json=None, relay_host=None, *, skip_held_grant=false, stream=false))]
    #[allow(clippy::too_many_arguments)]
    fn connect(
        &self,
        py: Python<'_>,
        endpoint: Option<&str>,
        target_host_id: &str,
        grant_json: Option<&str>,
        relay_host: Option<&str>,
        skip_held_grant: bool,
        stream: bool,
    ) -> PyResult<Session> {
        let args = ConnectArgs {
            wire: 1,
            endpoint: endpoint.filter(|e| !e.is_empty()).map(ToOwned::to_owned),
            grant: parse_grant(grant_json)?,
            relay_host: relay_host.map(ToOwned::to_owned),
            skip_held_grant,
            stream,
            ..ConnectArgs::default()
        };
        self.connect_policy(py, target_host_id, args, None)
    }

    /// Wire v2 Day-2 connect; `endpoint` as in [`Self::connect`]. A configured wake target with an
    /// explicit endpoint wakes the host first, then connects through the same policy path.
    #[pyo3(signature = (endpoint, target_host_id, grant_json=None, relay_host=None, *, skip_held_grant=false, stream=false))]
    #[allow(clippy::too_many_arguments)]
    fn connect_v2(
        &self,
        py: Python<'_>,
        endpoint: Option<&str>,
        target_host_id: &str,
        grant_json: Option<&str>,
        relay_host: Option<&str>,
        skip_held_grant: bool,
        stream: bool,
    ) -> PyResult<Session> {
        let endpoint = endpoint.filter(|e| !e.is_empty());
        let args = ConnectArgs {
            wire: 2,
            endpoint: endpoint.map(ToOwned::to_owned),
            grant: parse_grant(grant_json)?,
            relay_host: relay_host.map(ToOwned::to_owned),
            skip_held_grant,
            stream,
            ..ConnectArgs::default()
        };
        self.connect_policy(py, target_host_id, args, None)
    }

    /// Day-2 connect with every option in one JSON object: `wire` (`1` or `2`),
    /// `grant` (object), `skip_held_grant`, `endpoint`, `recovery_uri`, `replace_routes`,
    /// `route_policy` and `relay_host` (the expected relay challenge host of an explicit relay
    /// endpoint). The keyword `skip_held_grant` is the same as that key.
    #[pyo3(signature = (target_host_id, options_json, *, skip_held_grant=false, stream=false))]
    fn connect_with_options(
        &self,
        py: Python<'_>,
        target_host_id: &str,
        options_json: &str,
        skip_held_grant: bool,
        stream: bool,
    ) -> PyResult<Session> {
        let opts: ConnectOptionsInput = parse_options(Some(options_json), "options_json")?;
        let wire = opts.wire.unwrap_or(1);
        if wire != 1 && wire != 2 {
            return Err(PyValueError::new_err("wire must be 1 or 2"));
        }
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        if opts.idle_timeout_ms == Some(0) {
            return Err(PyValueError::new_err("idle_timeout_ms must be >= 1"));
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
            skip_held_grant: skip_held_grant || opts.skip_held_grant.unwrap_or(false),
            stream: stream || opts.stream.unwrap_or(false),
        };
        self.connect_policy(py, target_host_id, args, None)
    }

    /// Wait up to `timeout_ms` for host confirmation (`refused_pending`) on Wire v2.
    /// `options_json` defaults `wire` to `2`; `wire != 2` or `timeout_ms == 0` raises `ValueError`.
    #[pyo3(signature = (target_host_id, timeout_ms, options_json=None, *, skip_held_grant=false, stream=false))]
    fn await_host_confirmation(
        &self,
        py: Python<'_>,
        target_host_id: &str,
        timeout_ms: u64,
        options_json: Option<&str>,
        skip_held_grant: bool,
        stream: bool,
    ) -> PyResult<Session> {
        if timeout_ms == 0 {
            return Err(PyValueError::new_err("timeout_ms must be >= 1"));
        }
        let opts: ConnectOptionsInput = parse_options(options_json, "options_json")?;
        let wire = opts.wire.unwrap_or(2);
        if wire != 2 {
            return Err(PyValueError::new_err(format!(
                "invalid wire {wire}: await_host_confirmation requires wire 2"
            )));
        }
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        if opts.idle_timeout_ms == Some(0) {
            return Err(PyValueError::new_err("idle_timeout_ms must be >= 1"));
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
            skip_held_grant: skip_held_grant || opts.skip_held_grant.unwrap_or(false),
            stream: stream || opts.stream.unwrap_or(false),
        };
        self.connect_policy(
            py,
            target_host_id,
            args,
            Some(Duration::from_millis(timeout_ms)),
        )
    }

    /// Issues a pairing URI from the current announced route set.
    /// Options `{"kind": "auto"|"lan"|"remote", "host_name": str, "sign_routes": bool, "include_exp": bool}`.
    #[pyo3(signature = (options_json=None))]
    fn issue_pairing_uri(&self, py: Python<'_>, options_json: Option<&str>) -> PyResult<String> {
        let opts: IssueUriOptions = parse_options(options_json, "options_json")?;
        let requested_kind = match opts.kind.as_deref() {
            None | Some("") => None,
            Some(k) if k.eq_ignore_ascii_case("auto") => None,
            Some(k) => Some(k.parse::<PairingCodeKind>().map_err(value_err)?),
        };
        let sign_routes = opts
            .sign_routes
            .unwrap_or(self.snapshot_transport_cfg().sign_routes);
        let host_name = opts
            .host_name
            .unwrap_or_else(|| self.identity.host_id().to_owned());
        let announce = Arc::clone(&self.announce);
        let mgr = Arc::clone(&self.pair_mgr);
        py.detach(move || {
            let announcer = announce.announcer()?;
            // The announcer publishes before it takes the manager (runtime lock order); this
            // call must not hold the manager.
            let issued = announcer
                .issue_pairing_uri(
                    &mgr,
                    &host_name,
                    IssueOptions {
                        requested_kind,
                        sign_routes,
                        include_exp: opts.include_exp.unwrap_or(false),
                    },
                    unix_ms(),
                )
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
        })
    }

    /// Pairs over Wire v1 from a scanned pairing URI: races its hints (or only
    /// `options.endpoint`) and persists the routes `options.route_policy` allows.
    /// Options `{"route_policy", "save_route", "endpoint", "code"}`.
    #[pyo3(signature = (pairing_uri, name=None, kind=None, options_json=None))]
    fn pair_uri(
        &self,
        py: Python<'_>,
        pairing_uri: &str,
        name: Option<&str>,
        kind: Option<&str>,
        options_json: Option<&str>,
    ) -> PyResult<String> {
        self.pair_uri_impl(py, false, pairing_uri, name, kind, options_json)
    }

    /// As [`Self::pair_uri`] over Wire v2 PAKE, one rung at a time.
    #[pyo3(signature = (pairing_uri, name=None, kind=None, options_json=None))]
    fn pair_v2_uri(
        &self,
        py: Python<'_>,
        pairing_uri: &str,
        name: Option<&str>,
        kind: Option<&str>,
        options_json: Option<&str>,
    ) -> PyResult<String> {
        self.pair_uri_impl(py, true, pairing_uri, name, kind, options_json)
    }

    /// Replaces the peer's `operator` routes. `routes_json` is a JSON array of endpoint strings
    /// (at most six; an empty array clears them). Returns the peer's full route list.
    fn set_peer_routes(
        &self,
        py: Python<'_>,
        peer_id: &str,
        routes_json: &str,
    ) -> PyResult<String> {
        let raw: Vec<String> = serde_json::from_str(routes_json)
            .map_err(|e| json_err("routes_json (expected an array of strings)", &e))?;
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let peer = peer_id.to_owned();
        let routes = py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| set_peer_routes(roster, &peer, &raw),
            )
        })?;
        self.clear_lkg_route(peer_id);
        Ok(routes_json_array(&routes).to_string())
    }

    /// `{"routes": [{"hint", "source"}], "route_meta": {"seq", "issued_at", "origin"} | null,
    /// "last_route_set": {"outcome", "seq"} | null}` for one peer.
    fn peer_routes(&self, py: Python<'_>, peer_id: &str) -> PyResult<String> {
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let access = self.access.clone();
        let peer = peer_id.to_owned();
        py.detach(move || {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
            )?;
            let last = access.last_route_set(&peer);
            let view = peer_routes(&lock_roster(&roster), &peer, last).map_err(py_err)?;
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
        })
    }

    /// Removes the peer's routes of `source` (`"operator"` when omitted, `"signed"`,
    /// `"committed"` or `"all"`).
    #[pyo3(signature = (peer_id, source=None))]
    fn clear_peer_routes(
        &self,
        py: Python<'_>,
        peer_id: &str,
        source: Option<&str>,
    ) -> PyResult<()> {
        let source = match source {
            None | Some("" | "operator") => Some(RouteSource::Operator),
            Some("signed") => Some(RouteSource::Signed),
            Some("committed") => Some(RouteSource::Committed),
            Some("all") => None,
            Some(other) => {
                return Err(PyValueError::new_err(format!(
                    "invalid route source '{other}'"
                )));
            }
        };
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let peer = peer_id.to_owned();
        py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| clear_peer_routes(roster, &peer, source),
            )
        })?;
        self.clear_lkg_route(peer_id);
        Ok(())
    }

    /// Applies a fresh signed pairing URI to the matching paired host offline. Options
    /// `{"replace_routes", "route_policy"}`. Returns `{"peer_id", "applied", "reason",
    /// "route_seq"}`.
    #[pyo3(signature = (pairing_uri, options_json=None))]
    fn apply_route_uri(
        &self,
        py: Python<'_>,
        pairing_uri: &str,
        options_json: Option<&str>,
    ) -> PyResult<String> {
        let opts: ApplyRouteOptions = parse_options(options_json, "options_json")?;
        let policy = parse_route_policy(
            opts.route_policy.as_deref(),
            self.snapshot_transport_cfg().route_policy,
        )?;
        let uri = PairingUri::parse(pairing_uri).map_err(value_err)?;
        let apply = RouteApplyOpts {
            policy,
            replace_routes: opts.replace_routes.unwrap_or(false),
        };
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let res = py.detach(move || {
            update_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &p2p_v2_sync,
                &relay_v2_sync,
                |roster| apply_signed_route_uri(roster, &uri, apply),
            )
        })?;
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
    /// "transports", "addrs"}]}`; `None` re-enumerates natively (or reuses the retained
    /// snapshot after one was passed). Returns `{"route_seq", "changed"}`.
    #[pyo3(signature = (snapshot_json=None))]
    fn refresh_routes(&self, py: Python<'_>, snapshot_json: Option<&str>) -> PyResult<String> {
        let snapshot = snapshot_json
            .filter(|s| !s.is_empty())
            .map(NetworkSnapshot::from_json)
            .transpose()
            .map_err(rt_value_err)?;
        if let Some(ref snap) = snapshot {
            *self
                .latest_snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snap.clone());
        }
        let announce = Arc::clone(&self.announce);
        py.detach(move || {
            let out = announce
                .announcer()?
                .refresh(unix_ms(), snapshot)
                .map_err(py_err)?;
            Ok(serde_json::json!({
                "route_seq": out.route_seq(),
                "changed": out.changed,
            })
            .to_string())
        })
    }

    fn set_external_path_monitor(&self, active: bool) -> PyResult<()> {
        self.announce.set_external_monitor(active)
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn accept_session(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<Session> {
        let rt = Arc::clone(&self.rt);
        let pump = Arc::clone(&self.v1_sessions);
        let limiter = self.router.rate_limiter().clone();
        let responder = self.responder();
        let wait = Duration::from_millis(timeout_ms);

        let next = py.detach(move || {
            rt.block_on(pump.next(wait, |inbound| {
                let accepting = responder.clone().session_v1(inbound, limiter.clone());
                async { Some(accepting.await) }
            }))
        });
        let driver = accepted_driver(next, "timed out accepting session")?;

        self.accepted_session(py, SessionBackend::V1(Arc::new(driver.into_concurrent())))
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn accept_v2(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<Session> {
        let rt = Arc::clone(&self.rt);
        let pump = Arc::clone(&self.v2_sessions);
        let limiter = self.router.v2_session_rate_limiter().clone();
        let responder = self.responder();
        let wait = Duration::from_millis(timeout_ms);

        let next = py.detach(move || {
            rt.block_on(pump.next(wait, |inbound| {
                let accepting = responder.clone().session_v2(inbound, limiter.clone());
                async { Some(accepting.await) }
            }))
        });
        let driver = accepted_driver(next, "timed out accepting v2 session")?;

        self.accepted_session(py, SessionBackend::V2(Arc::new(driver.into_concurrent())))
    }

    /// Issues a typed meeting code and registers its mailbox on the relay at `relay_url`. Returns
    /// a dict `meeting_id`, `code`, `issued_at`, `expires_at`, `epochs` and `admission`
    /// (`"ticket"` or `"open"`) only after the relay admitted every epoch. Blocks with the GIL
    /// released; a signal such as Ctrl-C drops the call and releases the meeting it had started.
    /// `issuer_seed` is a dedicated 32-byte issuer seed (the endpoint identity signs otherwise).
    #[pyo3(signature = (relay_url, *, expected_host=None, ttl_secs=None, issuer_seed=None, require_relay_admission=false))]
    fn open_meeting<'py>(
        &self,
        py: Python<'py>,
        relay_url: &str,
        expected_host: Option<&str>,
        ttl_secs: Option<u64>,
        issuer_seed: Option<&[u8]>,
        require_relay_admission: bool,
    ) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
        self.open_meeting_impl(
            py,
            relay_url.to_owned(),
            OpenArgs {
                expected_host: expected_host.map(ToOwned::to_owned),
                ttl_secs,
                issuer_seed: issuer_seed.map(<[u8]>::to_vec),
                require_relay_admission,
            },
        )
    }

    /// Waits for the next event of a meeting: `{"event": "paired", "peer_id", "sas"}`,
    /// `{"event": "failed", "reason"}` or `{"event": "expired"}`. Raises `MeetingError` with code
    /// `timeout` when none arrives and `meeting_not_found` for an unknown meeting.
    #[pyo3(signature = (meeting_id, timeout_ms=5000))]
    fn wait_meeting<'py>(
        &self,
        py: Python<'py>,
        meeting_id: &str,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
        self.wait_meeting_impl(py, meeting_id, timeout_ms)
    }

    /// Releases a meeting at once. An unknown meeting is a no-op.
    fn close_meeting(&self, py: Python<'_>, meeting_id: &str) -> PyResult<()> {
        self.close_meeting_impl(py, meeting_id)
    }

    /// Pairs with the host of a meeting `code` over the relay at `relay_url`. Returns a dict
    /// `host_id`, `host_device_id`, `sas` and `state` (`"pending"`, or `"active"` for a host
    /// already confirmed under the same keys). No route is saved. Blocks with the GIL released.
    #[pyo3(signature = (relay_url, code, *, expected_host=None, name=None, kind=None, allow_insecure_ws=false, timeout_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn pair_meeting<'py>(
        &self,
        py: Python<'py>,
        relay_url: &str,
        code: &str,
        expected_host: Option<&str>,
        name: Option<&str>,
        kind: Option<&str>,
        allow_insecure_ws: bool,
        timeout_ms: Option<u64>,
    ) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
        self.pair_meeting_impl(
            py,
            relay_url.to_owned(),
            code,
            PairArgs {
                expected_host: expected_host.map(ToOwned::to_owned),
                name: name.map(ToOwned::to_owned),
                kind: kind.map(ToOwned::to_owned),
                allow_insecure_ws,
                timeout_ms,
            },
        )
    }

    fn close(&self, py: Python<'_>) {
        self.meetings.close();
        self.share_closed.store(true, Ordering::Release);
        let share_supervisor = self
            .share_supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        self.p2p_v2_sync.stop_all();
        self.relay_v2_sync.stop_all();
        let router = Arc::clone(&self.router);
        let rt = Arc::clone(&self.rt);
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
        let announce = Arc::clone(&self.announce);
        let cached_dialers = self.take_cached_dialers();
        py.detach(move || {
            announce.stop();
            if let Some(sup) = share_supervisor {
                rt.block_on(sup.shutdown());
            }
            router.close();
            if let Some(d) = cached_dialers {
                rt.block_on(d.close());
            }
            let _guard = rt.enter();
            for pool in pools {
                pool.close();
            }
            for pool in pools_v2 {
                pool.close();
            }
        });
    }

    /// Creates a revocable share link and returns its signed URI and metadata JSON.
    fn issue_share_uri(&self, py: Python<'_>, options_json: &str) -> PyResult<String> {
        let input: ShareIssueOptionsInput =
            serde_json::from_str(options_json).map_err(|e| json_err("options_json", &e))?;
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
        let sup = self.get_or_init_share_supervisor()?;
        let rt = Arc::clone(&self.rt);
        py.detach(move || {
            let issued = rt
                .block_on(async move {
                    sup.start_expiry_sweep();
                    sup.issue_share_uri(opts, base_direct_hints).await
                })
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
        })
    }

    /// Lists live share summaries as a JSON array without exposing `sk` or `transport_seed`.
    fn list_shares(&self, py: Python<'_>) -> PyResult<String> {
        let sup = self.existing_share_supervisor();
        let access = self.stream_access.clone();
        py.detach(move || {
            let list = match sup {
                Some(sup) => sup.list_shares().map_err(|e| share_rt_err(&e))?,
                None => access
                    .load()
                    .map_err(|e| share_rt_err(&e))?
                    .shares()
                    .list_live_summaries(now_unix()),
            };
            serde_json::to_string(&list).map_err(py_err)
        })
    }

    /// Withdraws a share link immediately and cuts open guest sessions.
    fn withdraw_share(&self, py: Python<'_>, share_id: &str) -> PyResult<()> {
        let sup = self
            .existing_share_supervisor()
            .unwrap_or_else(|| Arc::new(self.temp_share_supervisor()));
        let rt = Arc::clone(&self.rt);
        let sid = share_id.to_owned();
        py.detach(move || {
            rt.block_on(sup.withdraw_share(&sid))
                .map_err(|e| share_rt_err(&e))
        })
    }

    /// Marks `device_id` as kicked on a `claim` share without revoking any paired entry.
    fn kick_share_device(&self, py: Python<'_>, share_id: &str, device_id: &str) -> PyResult<()> {
        let sup = self
            .existing_share_supervisor()
            .unwrap_or_else(|| Arc::new(self.temp_share_supervisor()));
        let rt = Arc::clone(&self.rt);
        let sid = share_id.to_owned();
        let dev = device_id.to_owned();
        py.detach(move || {
            rt.block_on(sup.kick_share_device(&sid, &dev))
                .map_err(|e| share_rt_err(&e))
        })
    }

    /// Connects to a revocable `tendril://share` URI without mutating the caller roster.
    #[pyo3(signature = (share_uri, options_json=None))]
    fn connect_share(
        &self,
        py: Python<'_>,
        share_uri: &str,
        options_json: Option<&str>,
    ) -> PyResult<Session> {
        let input: ShareConnectOptionsInput = parse_options(options_json, "options_json")?;
        if input.idle_timeout_ms == Some(0) {
            return Err(PyValueError::new_err("idle_timeout_ms must be >= 1"));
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
        let cfg = self.snapshot_transport_cfg();
        let dialer_config = cfg
            .hint_dialers(None, endpoint.as_deref())
            .map_err(|e| share_rt_err(&e))?
            .config()
            .clone();
        let relay_auth_origins = cfg.relay_auth_origins.clone();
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
        let rt = Arc::clone(&self.rt);
        let identity = Arc::clone(&self.identity);
        let uri = share_uri.to_owned();
        let driver = py.detach(move || {
            rt.block_on(rt_connect_share(&identity, &uri, opts))
                .map_err(|e| share_rt_err(&e))
        })?;
        let backend = SessionBackend::V2(Arc::new(driver.into_concurrent()));
        backend.set_write_timeout(cfg.session_write_timeout);
        Ok(self.new_session(backend, true))
    }
}

enum SessionBackend {
    V1(Arc<ConcurrentSession>),
    V2(Arc<ConcurrentV2Session>),
}

impl SessionBackend {
    fn peer_device_id(&self) -> Option<String> {
        match self {
            Self::V1(s) => s.peer_device_id(),
            Self::V2(s) => Some(s.peer_device_id().to_owned()),
        }
    }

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
    ) -> Result<SessionStream, RuntimeError> {
        match self {
            Self::V1(s) => s.open_stream(access, cfg).await,
            Self::V2(s) => s.open_stream(access, cfg).await,
        }
    }

    async fn send_data(&self, payload: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data(payload).await,
            Self::V2(s) => s.send_data(payload).await,
        }
    }

    async fn next_event_locked_now(
        &self,
        roster: &StdMutex<Roster>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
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
    ) -> (Result<(), CoreError>, AuditEvent) {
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
    ) -> (Result<(), CoreError>, AuditEvent) {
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
    ) -> Result<Grant, RuntimeError> {
        match self {
            Self::V1(s) => s.grant(access, identity, caps, ttl_secs).await,
            Self::V2(s) => s.grant(access, identity, caps, ttl_secs).await,
        }
    }

    async fn send_rekey(&self) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_rekey().await,
            Self::V2(s) => s.send_rekey().await,
        }
    }

    async fn send_close(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_close(code, reason).await,
            Self::V2(s) => s.send_close(code, reason).await,
        }
    }
}

#[pyclass(frozen)]
struct Session {
    rt: Arc<Runtime>,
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

#[pymethods]
impl Session {
    #[getter]
    fn peer_id(&self, py: Python<'_>) -> PyResult<String> {
        let sess = Arc::clone(&self.session);
        py.detach(move || {
            sess.peer_device_id()
                .ok_or_else(|| PyRuntimeError::new_err("session peer is not authenticated"))
        })
    }

    /// The path provider: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`.
    #[getter]
    fn path(&self) -> &'static str {
        self.session.provider_id().as_str()
    }

    /// Whether the grant of this session covers `action` on `path`.
    fn authorize_path(&self, py: Python<'_>, action: &str, path: &str) -> bool {
        let sess = Arc::clone(&self.session);
        let roster = Arc::clone(&self.roster);
        let action = action.to_owned();
        let path = path.to_owned();
        py.detach(move || {
            sess.authorize_path_locked(&action, &path, now_unix(), &roster)
                .0
                .is_ok()
        })
    }

    /// Privacy-preserving route descriptor JSON
    /// `{"provider", "path_class": "lan"|"remote", "upgraded"}` with no remote address.
    fn route_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.session.route()).map_err(|e| py_err(e.to_string()))
    }

    /// `True` for a session that carries a byte stream and no messages.
    #[getter]
    fn is_stream(&self) -> bool {
        self.session.is_stream()
    }

    /// Opens the byte stream of a stream session, once; the peer must open it too. `keepalive`
    /// and `timeout` are in seconds.
    #[pyo3(signature = (*, window=None, max_send_window=None, required_cap=None, keepalive=None, timeout=10.0))]
    fn open_stream<'py>(
        &self,
        py: Python<'py>,
        window: Option<Bound<'py, PyAny>>,
        max_send_window: Option<Bound<'py, PyAny>>,
        required_cap: Option<String>,
        keepalive: Option<Bound<'py, PyAny>>,
        timeout: f64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let coded = |err: RuntimeError| stream::coded_err(&err, &redact_error(&err));
        let cfg = stream::config(
            window.as_ref(),
            max_send_window.as_ref(),
            required_cap,
            keepalive.as_ref(),
            timeout,
        )
        .map_err(coded)?;
        let sess = Arc::clone(&self.session);
        let access = self.stream_access.clone();
        let opened = meeting::block_interruptible(py, &self.rt, async move {
            sess.open_stream(access, cfg).await.map_err(coded)
        })?;
        let native = stream::NativeStream::new(opened, Arc::clone(&self.rt));
        py.import("tendril")?.getattr("Stream")?.call1((native,))
    }

    fn send_data(&self, py: Python<'_>, payload: &[u8]) -> PyResult<()> {
        let data = payload.to_vec();
        let rt = Arc::clone(&self.rt);
        let sess = Arc::clone(&self.session);
        py.detach(move || {
            rt.block_on(async move { sess.send_data(&data).await.map_err(|e| session_err(&e)) })
        })
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn poll_event(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<String> {
        let rt = Arc::clone(&self.rt);
        let sess = Arc::clone(&self.session);
        let roster = Arc::clone(&self.roster);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let wait = Duration::from_millis(timeout_ms);
        let initiator = self.initiator;

        py.detach(move || {
            rt.block_on(async move {
                match timeout(wait, sess.next_event_locked_now(&roster)).await {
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
                                    store.as_ref(),
                                    &store_lock,
                                    &roster,
                                    &identity,
                                    &p2p_v2_sync,
                                    &relay_v2_sync,
                                )
                                .await
                                .map_err(py_err)?;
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
                                // The runtime reads the stored roster: commit held revocations.
                                sync_roster_async(
                                    store.as_ref(),
                                    &store_lock,
                                    &roster,
                                    &identity,
                                    &p2p_v2_sync,
                                    &relay_v2_sync,
                                )
                                .await
                                .map_err(py_err)?;
                                group_frame_json(store.as_ref(), &identity, &sess, ev).await?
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
                                "refusal": initiator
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
                        let sync_res = sync_roster_async(
                            store.as_ref(),
                            &store_lock,
                            &roster,
                            &identity,
                            &p2p_v2_sync,
                            &relay_v2_sync,
                        )
                        .await;
                        match sync_res {
                            Ok(()) => Err(session_err(&e)),
                            Err(pe) => Err(session_err_msg(&e, &format!("{e} ({pe})"))),
                        }
                    }
                    Err(_) => Ok(serde_json::json!({ "status": "would_block" }).to_string()),
                }
            })
        })
    }

    fn authorize(&self, py: Python<'_>, requested_cap: &str) -> bool {
        let sess = Arc::clone(&self.session);
        let roster = Arc::clone(&self.roster);
        let cap = requested_cap.to_owned();
        py.detach(move || sess.authorize_locked(&cap, now_unix(), &roster).0.is_ok())
    }

    /// Grants `caps` to the peer of this accepted session and returns the grant JSON. The grant
    /// is saved, made the grant of this session and sent, so `authorize` allows `caps` when the
    /// call returns. The client keeps it and presents it on later connects by itself.
    ///
    /// Call it in the accept loop when `authorize` says no, with capabilities chosen by
    /// `peer_id`. A new grant revokes nothing: use short lifetimes. A client's `authorize` is no
    /// decision for the host. For a grant handed over by other means, use `mint_grant`.
    ///
    /// Raises `RuntimeError` with `code` `peer_revoked`, `peer_pending`, `peer_not_found`,
    /// `invalid_capability`, `invalid_timestamp`, `frame_too_large`, `storage`, `closed`,
    /// `timeout` or `io`. A dialed session raises without a code and mints nothing.
    #[pyo3(signature = (caps, ttl_secs=3600))]
    fn grant(&self, py: Python<'_>, caps: Vec<String>, ttl_secs: u64) -> PyResult<String> {
        let rt = Arc::clone(&self.rt);
        let sess = Arc::clone(&self.session);
        let access = self.access.clone();
        let identity = Arc::clone(&self.identity);
        py.detach(move || {
            let grant = rt
                .block_on(sess.grant(&access, &identity, caps, ttl_secs))
                .map_err(|e| grant_err(&e))?;
            serde_json::to_string(&grant).map_err(py_err)
        })
    }

    fn rekey(&self, py: Python<'_>) -> PyResult<()> {
        let rt = Arc::clone(&self.rt);
        let sess = Arc::clone(&self.session);
        py.detach(move || {
            rt.block_on(async move { sess.send_rekey().await.map_err(|e| session_err(&e)) })
        })
    }

    #[pyo3(signature = (code=1000, reason="normal"))]
    fn close(&self, py: Python<'_>, code: u16, reason: &str) -> PyResult<()> {
        let rt = Arc::clone(&self.rt);
        let sess = Arc::clone(&self.session);
        let reason_s = reason.to_owned();
        py.detach(move || {
            rt.block_on(async move {
                sess.send_close(code, &reason_s)
                    .await
                    .map_err(|e| session_err(&e))
            })
        })
    }
}

/// Hands an ordinary-session `0x0A`/`0x0B`/`0x0E`/`0x0F` to the runtime when the endpoint has
/// a state store and reports the redacted outcome. Store-less endpoints surface the unverified
/// event instead.
async fn group_frame_json(
    store: Option<&Arc<StateStore>>,
    identity: &EndpointIdentity,
    session: &SessionBackend,
    ev: SessionEvent,
) -> PyResult<serde_json::Value> {
    if let Some(store) = store {
        let peer = session
            .peer_device_id()
            .ok_or_else(|| PyRuntimeError::new_err("session peer is not authenticated"))?;
        let store = Arc::clone(store);
        let local_id = identity.device_id();
        let local_static = *identity.static_key().public_bytes();
        let probe = ev.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            if let Some(val) =
                group_v2::handle_v2_session_event(&store, &local_id, &local_static, &peer, &probe)
            {
                return Some(val);
            }
            handle_session_group_frame(&store, &local_id, &peer, &probe)
                .map(|o| group_frame_outcome_json(&o))
        })
        .await
        .map_err(py_err)?;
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
        _ => Err(PyRuntimeError::new_err("not a group frame event")),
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

fn manifest_json(manifest: &GroupManifest) -> PyResult<String> {
    let bytes = manifest.to_wire_bytes().map_err(py_err)?;
    String::from_utf8(bytes).map_err(py_err)
}

fn report_json(report: &BroadcastReport) -> PyResult<String> {
    serde_json::to_string(report).map_err(py_err)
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

#[pyclass(frozen)]
struct Group {
    rt: Arc<Runtime>,
    pool: Arc<GroupPool>,
    local_endpoint: Option<String>,
}

impl Group {
    fn ensure_open(&self) -> PyResult<()> {
        if self.pool.is_closed() {
            return Err(PyRuntimeError::new_err("group is closed"));
        }
        Ok(())
    }
}

#[pymethods]
impl Group {
    #[getter]
    fn group_id(&self) -> String {
        self.pool.group_id().to_owned()
    }

    #[getter]
    fn local_endpoint(&self) -> Option<String> {
        self.local_endpoint.clone()
    }

    #[pyo3(signature = (data, required_cap=None))]
    fn broadcast(
        &self,
        py: Python<'_>,
        data: &[u8],
        required_cap: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_open()?;
        let payload = data.to_vec();
        let cap = required_cap
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let rt = Arc::clone(&self.rt);
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            let report = rt
                .block_on(async move { pool.broadcast(cap.as_deref(), &payload).await })
                .map_err(py_err)?;
            report_json(&report)
        })
    }

    fn sync(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_open()?;
        let rt = Arc::clone(&self.rt);
        let pool = self.pool.clone();
        py.detach(move || {
            let report = rt
                .block_on(async move { pool.sync().await })
                .map_err(py_err)?;
            report_json(&report)
        })
    }

    #[pyo3(signature = (timeout_ms=5000))]
    fn poll_event(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<Option<String>> {
        self.ensure_open()?;
        let rt = Arc::clone(&self.rt);
        let pool = self.pool.clone();
        let wait = Duration::from_millis(timeout_ms);
        py.detach(move || {
            Ok(rt
                .block_on(async move { pool.poll_event(wait).await })
                .map(|ev| group_event_json(&ev)))
        })
    }

    fn authorize_peer(&self, py: Python<'_>, peer_id: &str, cap: &str) -> PyResult<bool> {
        self.ensure_open()?;
        let pool = self.pool.clone();
        let peer_id = peer_id.to_owned();
        let cap = cap.to_owned();
        py.detach(move || {
            pool.authorize_peer(&peer_id, &cap)
                .map(|()| true)
                .map_err(py_err)
        })
    }

    fn close(&self, py: Python<'_>) {
        let pool = self.pool.clone();
        let rt = Arc::clone(&self.rt);
        py.detach(move || {
            let _guard = rt.enter();
            pool.close();
        });
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<Py<PyAny>>,
        _exc_value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) {
        self.close(py);
    }
}

#[pymodule]
fn _tendril(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(device_id, m)?)?;
    m.add_function(wrap_pyfunction!(fingerprint_host, m)?)?;
    m.add_function(wrap_pyfunction!(fingerprint_device, m)?)?;
    m.add_function(wrap_pyfunction!(pairing_sas, m)?)?;
    m.add_function(wrap_pyfunction!(compute_code_mac, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rotation_chain_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_grant_json, m)?)?;
    m.add_function(wrap_pyfunction!(route_set::verify_route_set, m)?)?;
    m.add_function(wrap_pyfunction!(verify_wake_tag, m)?)?;
    m.add_function(wrap_pyfunction!(parse_share_uri, m)?)?;
    m.add_function(wrap_pyfunction!(meeting::meeting_mailbox_pub, m)?)?;
    m.add_function(wrap_pyfunction!(
        meeting::meeting_mailbox_pub_for_url_py,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(group_v2::group_v2_derive_genesis, m)?)?;
    m.add_function(wrap_pyfunction!(group_v2::group_v2_assemble_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(group_v2::group_v2_assemble_grant, m)?)?;
    m.add_function(wrap_pyfunction!(group_v2::group_v2_assemble_crl, m)?)?;
    m.add_class::<Endpoint>()?;
    m.add_class::<Session>()?;
    m.add_class::<stream::NativeStream>()?;
    m.add_class::<Group>()?;
    m.add_class::<group_v2::GroupV2>()?;
    m.add("RefusedError", m.py().get_type::<RefusedError>())?;
    m.add("MeetingError", m.py().get_type::<MeetingError>())?;
    m.add("PairingError", m.py().get_type::<PairingError>())?;
    m.add("GroupV2Error", m.py().get_type::<group_v2::GroupV2Error>())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASEPOINT_ID: &str = "5866666666666666666666666666666666666666666666666666666666666666";

    fn net_config(json: &str) -> EndpointTransportConfig {
        let input: TransportConfigInput = serde_json::from_str(json).expect("json");
        EndpointTransportConfig::from_input(input)
            .map_err(|_| "config rejected")
            .expect("config")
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

        let cfg = net_config(
            r#"{"p2p_relay_mode":"disabled","p2p_port_mapping":false,
                "p2p_bind_addrs":["127.0.0.1:0"]}"#,
        );
        let endpoint = format!("iroh://{BASEPOINT_ID}");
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

    #[test]
    fn n0_alias_selects_the_public_relays() {
        let cfg = net_config(r#"{"p2p_relay_mode":"n0"}"#);
        let opts = cfg.build_p2p_listener_options(None).unwrap();
        assert!(matches!(opts.relay_mode, P2pRelayMode::N0Public));
    }
    #[test]
    fn p2p_v2_and_ephemeral_options_disable_pkarr_unless_opted_in() {
        let eph = net_config(r#"{"p2p_ephemeral":true}"#);
        let eph_opts = eph.build_p2p_listener_options(None).unwrap();
        assert!(!eph_opts.publish_pkarr);
        assert!(!eph_opts.resolve_pkarr);

        let eph_pkarr = net_config(r#"{"p2p_ephemeral":true,"p2p_pkarr":true}"#);
        let pkarr_opts = eph_pkarr.build_p2p_listener_options(None).unwrap();
        assert!(pkarr_opts.publish_pkarr && pkarr_opts.resolve_pkarr);

        let v2 = net_config(r#"{"p2p_port_mapping":false}"#);
        let v2_opts = v2.build_p2p_v2_listener_options(None).unwrap();
        assert!(!v2_opts.publish_pkarr);
        assert!(!v2_opts.resolve_pkarr);
        assert!(!v2_opts.port_mapping);
    }
}
