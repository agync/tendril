//! Sans-I/O Noise XX session state machine with grant enforcement, auto-rekey, and CRL checks.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::crypto::{
    HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_encode, device_id,
    has_control_chars, is_valid_x25519_public_key,
};
use crate::error::{CoreError, RefusalReason};
use crate::grants::{
    AuditEvent, Grant, RevocationList, authorize_grant, authorize_path_capability,
    check_delivered_size, verify_grant_with_chain,
};
use crate::group::{
    GroupManifest, GroupRendezvousFrame, GroupSeq, decode_group_rendezvous_frame,
    validate_group_seqs,
};
use crate::group_v2::{
    GroupBundleArtifact, GroupBundleKind, GroupEdgeBootstrapFrame, GroupMemberMode, GroupSeqV2,
    GroupV2SessionState, QuorumGrant, encode_group_edge_bootstrap_frame,
};
#[cfg(any(test, feature = "test-utils"))]
use crate::identity::sign_host_key_proof_deterministic;
use crate::identity::{
    EndpointIdentity, RotationRecord, sign_host_key_proof, verify_host_key_proof,
};
use crate::noise::{NoiseHfsHandshake, NoiseHfsHandshakeBuilder, NoiseTransport};
use crate::pairing::{PairingUri, RouteCheck, VerifiedRouteStatement};
use crate::refusal::{RefusalLimiter, RefusalMode};
use crate::roster::{PeerState, Roster, StaticResolution};
use crate::routes::{MAX_ROUTE_SEQ, RouteSet};
use crate::share::{ShareSessionAuth, check_share_session_active};
use crate::stream::{ByteStream, StreamError, StreamFrame, StreamIntake};
use crate::wire::{
    HostHello, InnerFrameType, Intent, PathUpgradeMsg, PathUpgradeState, Preamble,
    ResumableFrameReader, STREAM_EXCLUSIVE, SessionHello, WIRE_VERSION, check_stream_request,
    decode_inner_frame, encode_frame, encode_inner_frame, negotiate_upgrade_caps, split_stream_cap,
    validate_upgrade_caps,
};

/// Maximum encrypted transport frames sent before triggering automatic `0x04 REKEY` (`2^20`).
pub const REKEY_MAX_FRAMES: u64 = 1_048_576;

/// Maximum elapsed session duration in milliseconds before triggering automatic `0x04 REKEY` (`15m`).
pub const REKEY_MAX_AGE_MS: u64 = 15 * 60 * 1_000;

/// Maximum decoded `0x0C ROUTE_SET` frames queued per session; older entries are dropped.
pub const MAX_QUEUED_ROUTE_SETS: usize = 4;

/// Maximum `0x05 PING` cookies a [`PongQueue`] holds; the oldest is dropped.
pub const MAX_QUEUED_PONGS: usize = 8;

/// Close text for a `0x0D` frame on a stream session.
pub(crate) const STREAM_PATH_UPGRADE: &str = "path upgrade on a stream session";

/// Canonical `0x07 CLOSE` reason codes.
pub struct SessionCloseCode;

impl SessionCloseCode {
    pub const NORMAL: u16 = 1000;
    pub const PROTOCOL_ERROR: u16 = 1002;
    pub const POLICY_VIOLATION: u16 = 1008;
    /// The responder hit an internal failure (`spec/wire-v1.md` Section 5.4.1).
    pub const INTERNAL_ERROR: u16 = 1011;
    /// Refusal: the responder knows the peer and it is revoked (`spec/wire-v1.md` Section 5.4.1).
    pub const PEER_REVOKED: u16 = 4001;
    /// Alias of [`Self::PEER_REVOKED`], kept for existing callers.
    pub const REVOKED: u16 = Self::PEER_REVOKED;
    /// Reserved, never a refusal.
    pub const GRANT_EXPIRED: u16 = 4002;
    /// Reserved, never a refusal.
    pub const KEY_UNVERIFIED: u16 = 4003;
    /// Refusal: the responder knows the peer and it is still pending confirmation.
    pub const PEER_PENDING: u16 = 4004;
}

/// Direction of a completed Noise `CipherState::rekey()` transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyDirection {
    Outgoing,
    Incoming,
}

/// Role played by a [`SessionMachine`] endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Initiator,
    Responder,
}

/// The authenticated peer of an established session, as its roster lookup needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPeer<'a> {
    /// The host an initiator dialed, by its roster key.
    Host(&'a str),
    /// The device a responder accepted, by its Noise static key.
    Device(&'a [u8; 32]),
    /// The guest device a responder accepted via a share link (`ADR-0008`).
    Share(&'a ShareSessionAuth),
    /// The host a share initiator dialed (never stored in the local roster).
    ShareHost { expires_at: Option<u64> },
}

impl SessionPeer<'_> {
    /// Checks that `roster` still admits this peer. Never looks at a grant.
    pub fn check_active(self, roster: &Roster) -> Result<(), CoreError> {
        let host_id = match self {
            Self::Device(static_pub) => {
                return roster.lookup_active_by_static(static_pub).map(|_| ());
            }
            Self::Share(auth) => return check_share_session_active(auth, roster, None),
            Self::ShareHost { .. } => return Ok(()),
            Self::Host(host_id) => host_id,
        };
        let entry = roster
            .get(host_id)
            .ok_or_else(|| roster.missing_peer_error(host_id))?;
        match entry.state {
            PeerState::Pending => Err(CoreError::PeerPending(host_id.to_string())),
            PeerState::Revoked => Err(CoreError::PeerRevoked(host_id.to_string())),
            PeerState::Active => {
                if roster.revokes_entry(entry) {
                    return Err(CoreError::PeerRevoked(host_id.to_string()));
                }
                entry.require_complete_pin()?;
                Ok(())
            }
        }
    }

    /// Checks that `roster` still admits this peer at `now_unix`, enforcing share TTLs and
    /// anchor grant validity for share sessions.
    pub fn check_active_at(self, roster: &Roster, now_unix: u64) -> Result<(), CoreError> {
        match self {
            Self::Host(_) | Self::Device(_) => self.check_active(roster),
            Self::Share(auth) => check_share_session_active(auth, roster, Some(now_unix)),
            Self::ShareHost { expires_at } => {
                if expires_at.is_some_and(|exp| now_unix >= exp) {
                    Err(CoreError::ShareExpired)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The subject of a grant for this peer, which the roster names `peer_id`.
    ///
    /// A client takes only a grant for its own device id. A peer that never paired as a client
    /// and is known by a custom host id goes by that id, so no grant for it can work: this fails
    /// with [`CoreError::PeerNotFound`]. Fails with [`CoreError::NotReady`] on a dialed session
    /// ([`Self::Host`]): only a host delivers a grant. Fails with [`CoreError::ProtocolViolation`]
    /// on share sessions.
    pub fn grant_subject(self, peer_id: &str) -> Result<&str, CoreError> {
        match self {
            Self::Host(_) => Err(CoreError::NotReady("only a host delivers a grant")),
            Self::Share(_) | Self::ShareHost { .. } => Err(CoreError::ProtocolViolation(
                "grants are disallowed on share sessions",
            )),
            Self::Device(static_pub) if device_id(static_pub) != peer_id => {
                Err(CoreError::PeerNotFound(format!(
                    "{peer_id} is known only as a host; pair it as a device to grant to it"
                )))
            }
            Self::Device(_) => Ok(peer_id),
        }
    }

    /// The checks a host makes before it installs `grant` on a session with this peer and sends
    /// it: the roster admits the peer now, it can take a grant ([`Self::grant_subject`]), and
    /// `grant` has at most [`crate::grants::MAX_DELIVERED_GRANT_LEN`] bytes and verifies for the
    /// peer under the host's own key and CRL. The session's previous grant plays no part, so a
    /// lapsed one can be renewed.
    pub fn check_delivery(
        self,
        grant: &Grant,
        peer_device_id: &str,
        local_host_id: &str,
        local_signing_pub: &HybridSigningPublicKey,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        let peer_device_id = self.grant_subject(peer_device_id)?;
        self.check_active(roster)?;
        roster.require_active(peer_device_id)?;
        check_delivered_size(grant)?;
        verify_grant_with_chain(
            grant,
            peer_device_id,
            local_host_id,
            now_unix,
            roster.crl(local_host_id),
            |issuer| {
                if issuer == local_host_id {
                    Some(local_signing_pub.clone())
                } else {
                    roster.lookup_active_signing_key(issuer)
                }
            },
        )
    }

    /// The `0x07 CLOSE` code to send when [`Self::check_active`] fails on an open session that
    /// was accepted under `mode`.
    ///
    /// A host sends `4001` only when its listener may refuse and the entry holds a live refusal
    /// notice. With [`RefusalMode::Off`] and after a silent revocation it sends a plain `1000`:
    /// a group listener must not show that it knows the device. A client that revoked its host
    /// sends `1008` in every mode, because `4001` is for responders only
    /// (`spec/wire-v1.md` Section 5.4.1).
    #[must_use]
    pub fn inactive_close_code(self, roster: &Roster, now_unix: u64, mode: RefusalMode) -> u16 {
        match self {
            Self::Host(_) | Self::Share(_) | Self::ShareHost { .. } => {
                SessionCloseCode::POLICY_VIOLATION
            }
            Self::Device(static_pub)
                if mode.is_enabled()
                    && roster.refusal_for_static(static_pub, now_unix)
                        == Some(RefusalReason::Revoked) =>
            {
                SessionCloseCode::PEER_REVOKED
            }
            Self::Device(_) => SessionCloseCode::NORMAL,
        }
    }

    /// The close to request when [`Self::check_active`] fails: no text that says more.
    pub(crate) fn inactive_close(
        self,
        roster: &Roster,
        now_unix: u64,
        mode: RefusalMode,
    ) -> StreamClose {
        StreamClose {
            code: self.inactive_close_code(roster, now_unix, mode),
            reason: "",
        }
    }
}

/// The `0x07 CLOSE` a session must send because its stream cannot continue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamClose {
    pub code: u16,
    pub reason: &'static str,
}

impl StreamClose {
    /// The `1002` close for a violation reported by a [`StreamIntake`].
    #[must_use]
    pub const fn violation(err: StreamError) -> Self {
        Self {
            code: SessionCloseCode::PROTOCOL_ERROR,
            reason: match err {
                StreamError::Protocol(reason) => reason,
                _ => "stream frame",
            },
        }
    }
}

/// Error of every seal once a close is pending ([`SessionMachine::request_close`]).
pub(crate) const SESSION_CLOSING: CoreError = CoreError::NotReady("session is closing");

/// Receives one `0x01 DATA` payload of a stream session: checks the peer, then hands the payload
/// to `intake`. On failure `intake` records the cause and the caller requests the returned close.
pub(crate) fn receive_stream_data(
    intake: &mut StreamIntake,
    payload: Vec<u8>,
    peer: SessionPeer<'_>,
    roster: &Roster,
    now_unix: u64,
    mode: RefusalMode,
) -> Result<(), StreamClose> {
    if peer.check_active_at(roster, now_unix).is_err() {
        intake.fail(StreamError::PeerRevoked);
        return Err(peer.inactive_close(roster, now_unix, mode));
    }
    intake.on_data(payload).map_err(StreamClose::violation)
}

/// Refuses an application message on a stream session, before anything is sealed.
pub(crate) fn refuse_message_on_stream(intake: &StreamIntake) -> Result<(), CoreError> {
    if intake.is_stream() {
        return Err(NO_MESSAGES);
    }
    Ok(())
}

/// Error of an application message on a stream session.
pub(crate) const NO_MESSAGES: CoreError =
    CoreError::NotReady("application messages are not available on a stream session");

/// Error of a stream frame on a message session.
pub(crate) const NO_STREAM: CoreError = CoreError::NotReady("session did not negotiate a stream");

/// Cookies of received `0x05 PING` frames whose `0x06 PONG` is not sealed yet.
#[derive(Debug, Default)]
pub struct PongQueue {
    cookies: VecDeque<u64>,
}

impl PongQueue {
    /// Queues a cookie, dropping the oldest above [`MAX_QUEUED_PONGS`].
    pub fn push(&mut self, cookie: u64) {
        if self.cookies.len() >= MAX_QUEUED_PONGS {
            self.cookies.pop_front();
        }
        self.cookies.push_back(cookie);
    }

    /// Takes the oldest cookie.
    pub fn pop(&mut self) -> Option<u64> {
        self.cookies.pop_front()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

/// Outbound bytes and protocol events produced by [`SessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAction {
    WriteBytes(Vec<u8>),
    Established {
        peer_device_id: String,
        peer_static_pub: [u8; 32],
        final_handshake_hash: [u8; 32],
    },
    AppData(Vec<u8>),
    GrantUpdated(Grant),
    /// A grant failed its check and counts as no grant; the session goes on. `reason` is
    /// [`CoreError::code`].
    GrantRejected {
        reason: &'static str,
    },
    RevocationUpdated {
        issuer: String,
        seq: u64,
    },
    /// Received `0x0A` manifest, parsed but not verified or ingested.
    GroupManifestReceived(Box<GroupManifest>),
    /// Received `0x0B` rendezvous frame, not yet authorized or ingested.
    GroupRendezvousReceived(GroupRendezvousFrame),
    /// Received `0x0D PATH_UPGRADE` signaling frame after directional and capability checks.
    PathUpgradeReceived(PathUpgradeMsg),
    /// Received reassembled `0x0E GROUP_BUNDLE` artifact, not yet verified or ingested.
    GroupBundleReceived(Box<GroupBundleArtifact>),
    /// Received `0x0F GROUP_EDGE_BOOTSTRAP` frame, not yet authorized or ingested.
    GroupEdgeBootstrapReceived(GroupEdgeBootstrapFrame),
    Rekeyed {
        direction: RekeyDirection,
    },
    PongReceived(u64),
    Audit(AuditEvent),
    CloseTransport {
        code: u16,
        reason: String,
    },
    /// The responder refused a known revoked or pending peer (`spec/wire-v1.md` Section 3.3).
    ///
    /// Follows the `WriteBytes` carrying the one encrypted `0x07 CLOSE` frame. The session is
    /// closed and never emitted `Established`; the caller writes the frame and runs the refusal
    /// close sequence (`spec/wire-v1.md` Section 5.4.4).
    Refused {
        peer_device_id: String,
        code: u16,
    },
}

/// What a Day-2 connect expects of the host it reaches, checked before session `msg3`.
///
/// Built only by [`RouteExpectation::for_connect`]. After `HostHello` verifies against the pin
/// and before the rotation is applied or `msg3` is written, the session initiator checks that
/// `relay_pub` names the presented signing key, that the recovery URI's `k` and `sh` name the
/// presented keys (signed or not), and that its route statement, if any, verifies.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RouteExpectation {
    relay_pub: Option<[u8; 32]>,
    recovery_uri: Option<PairingUri>,
}

impl fmt::Debug for RouteExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteExpectation")
            .field("relay_pub", &self.relay_pub)
            .field("recovery_uri", &self.recovery_uri)
            .finish()
    }
}

impl RouteExpectation {
    /// Builds the expectation for a connect to `target_peer_id`.
    ///
    /// Parses `recovery_uri` and rejects it when its `id` names another host. The relay key is
    /// the one agreed by `operator_relay_key` (an operator `URL#key`), `uri_rp` and the recovery
    /// URI's `rp`; any two that differ are rejected.
    pub fn for_connect(
        target_peer_id: &str,
        recovery_uri: Option<&str>,
        operator_relay_key: Option<[u8; 32]>,
        uri_rp: Option<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let recovery_uri = recovery_uri.map(PairingUri::parse).transpose()?;
        if let Some(id) = recovery_uri.as_ref().and_then(|u| u.host_id.as_deref())
            && id != target_peer_id
        {
            return Err(CoreError::InvalidPairingUri(
                "recovery URI is for a different host".into(),
            ));
        }
        let mut relay_pub = None;
        let keys = [
            operator_relay_key,
            uri_rp,
            recovery_uri.as_ref().and_then(|u| u.relay_pub),
        ];
        for key in keys.into_iter().flatten() {
            match relay_pub {
                Some(prev) if prev != key => {
                    return Err(CoreError::InvalidPairingUri(
                        "operator relay key does not match the URI rp".into(),
                    ));
                }
                _ => relay_pub = Some(key),
            }
        }
        Ok(Self {
            relay_pub,
            recovery_uri,
        })
    }

    /// The expected Ed25519 relay mailbox key.
    #[must_use]
    pub const fn relay_pub(&self) -> Option<&[u8; 32]> {
        self.relay_pub.as_ref()
    }

    /// The parsed recovery URI, if any.
    #[must_use]
    pub const fn recovery_uri(&self) -> Option<&PairingUri> {
        self.recovery_uri.as_ref()
    }

    fn check(
        &self,
        presented_static: &[u8; 32],
        presented_signing: &HybridSigningPublicKey,
    ) -> Result<Option<VerifiedRouteStatement>, CoreError> {
        if self
            .relay_pub
            .is_some_and(|rp| rp != *presented_signing.ed25519_bytes())
        {
            return Err(CoreError::HostKeyUnverified);
        }
        let Some(uri) = &self.recovery_uri else {
            return Ok(None);
        };
        if uri.host_static_pub != *presented_static
            || uri.host_signing_pub_hash != presented_signing.sha256_hash()
        {
            return Err(CoreError::HostKeyUnverified);
        }
        match uri.verify_route_statement_for_session(presented_signing) {
            RouteCheck::Verified(statement) => Ok(Some(statement)),
            RouteCheck::Unsigned(_) => Ok(None),
            RouteCheck::Invalid => Err(CoreError::InvalidPairingUri(
                "route statement does not verify".into(),
            )),
        }
    }
}

/// Result of [`verify_session_host`].
pub(crate) struct VerifiedSessionHost {
    pub(crate) rotation_applied: bool,
    pub(crate) recovery_statement: Option<VerifiedRouteStatement>,
}

/// Verifies a session `HostHello` against `target_id`'s pin, then `expectation`.
///
/// With an expectation the pin is verified on a staged roster, so a failed expectation leaves
/// `roster` unchanged; a failed pin check keeps its evidence (resolved hash pin, fork
/// revocation) as without an expectation.
pub(crate) fn verify_session_host(
    roster: &mut Roster,
    target_id: &str,
    rotation: &[RotationRecord],
    peer_static: &[u8; 32],
    host_signing_pub: &HybridSigningPublicKey,
    negotiated_wire: u8,
    expectation: Option<&RouteExpectation>,
) -> Result<VerifiedSessionHost, CoreError> {
    let Some(expectation) = expectation else {
        let rotation_applied = verify_host_pin(
            roster,
            target_id,
            rotation,
            peer_static,
            host_signing_pub,
            negotiated_wire,
        )?;
        return Ok(VerifiedSessionHost {
            rotation_applied,
            recovery_statement: None,
        });
    };
    let mut staged = roster.clone();
    let rotation_applied = match verify_host_pin(
        &mut staged,
        target_id,
        rotation,
        peer_static,
        host_signing_pub,
        negotiated_wire,
    ) {
        Ok(applied) => applied,
        Err(err) => {
            *roster = staged;
            return Err(err);
        }
    };
    let recovery_statement = expectation.check(peer_static, host_signing_pub)?;
    *roster = staged;
    Ok(VerifiedSessionHost {
        rotation_applied,
        recovery_statement,
    })
}

/// Checks `target_id`'s pin against the presented keys and applies a verified rotation.
///
/// Returns `true` when a non-empty rotation chain was applied.
fn verify_host_pin(
    roster: &mut Roster,
    target_id: &str,
    rotation: &[RotationRecord],
    peer_static: &[u8; 32],
    host_signing_pub: &HybridSigningPublicKey,
    negotiated_wire: u8,
) -> Result<bool, CoreError> {
    roster.resolve_signing_pin(target_id, host_signing_pub)?;
    let (pinned_static, pinned_signing) = match roster.get(target_id) {
        Some(entry) => {
            if entry.min_wire_version > negotiated_wire {
                return Err(CoreError::VersionDowngrade {
                    peer_min: entry.min_wire_version,
                    negotiated: negotiated_wire,
                });
            }
            match entry.state {
                PeerState::Pending => {
                    return Err(CoreError::PeerPending(target_id.to_string()));
                }
                PeerState::Revoked => {
                    return Err(CoreError::PeerRevoked(target_id.to_string()));
                }
                PeerState::Active => {
                    if roster.revokes_entry(entry) {
                        return Err(CoreError::PeerRevoked(target_id.to_string()));
                    }
                    entry.require_complete_pin()?
                }
            }
        }
        None => {
            return Err(match roster.missing_peer_error(target_id) {
                CoreError::PeerNotFound(_) => CoreError::HostKeyUnverified,
                pending => pending,
            });
        }
    };

    if roster.is_manifest_pinned(target_id) {
        if *peer_static != pinned_static || *host_signing_pub != pinned_signing {
            return Err(CoreError::HostKeyUnverified);
        }
        return Ok(false);
    }
    if rotation.is_empty() && *peer_static == pinned_static && *host_signing_pub != pinned_signing {
        return Err(CoreError::HostKeyUnverified);
    }
    match roster.apply_verified_rotation(target_id, rotation, peer_static, host_signing_pub) {
        Ok(_) => Ok(!rotation.is_empty()),
        Err(
            err @ (CoreError::RotationForkDetected { .. }
            | CoreError::IncompletePin(_)
            | CoreError::PeerPending(_)
            | CoreError::PeerRevoked(_)),
        ) => Err(err),
        Err(_) => Err(CoreError::HostKeyUnverified),
    }
}

/// Rejects a `SessionHello.route_seq` above `2^53 - 1`.
pub(crate) fn check_route_seq(route_seq: Option<u64>) -> Result<(), CoreError> {
    if route_seq.is_some_and(|seq| seq > MAX_ROUTE_SEQ) {
        return Err(CoreError::ProtocolViolation(
            "route_seq must be at most 2^53 - 1",
        ));
    }
    Ok(())
}

/// Checks that a responder may send `payload` as `0x0C`: the initiator negotiated route sets and
/// the payload is a well-formed route set.
pub(crate) fn check_route_set_send(
    peer_route_seq: Option<u64>,
    payload: &[u8],
) -> Result<(), CoreError> {
    if peer_route_seq.is_none() {
        return Err(CoreError::NotReady("peer did not negotiate route sets"));
    }
    RouteSet::decode(payload).map(|_| ())
}

/// Receive pipeline steps 2 to 5 for one decrypted `0x0C` payload: a responder closes, an
/// initiator that did not negotiate route sets drops it unparsed, otherwise it is decoded
/// (structural errors close) and queued.
pub(crate) fn receive_route_set(
    role: SessionRole,
    negotiated: bool,
    payload: &[u8],
    queue: &mut Vec<RouteSet>,
) -> Result<(), CoreError> {
    if role == SessionRole::Responder {
        return Err(CoreError::InvalidInnerFramePayload(
            "route set from initiator",
        ));
    }
    if !negotiated {
        return Ok(());
    }
    let set = RouteSet::decode(payload)?;
    if queue.len() >= MAX_QUEUED_ROUTE_SETS {
        queue.remove(0);
    }
    queue.push(set);
    Ok(())
}

enum SessionPhase {
    Init(Box<NoiseHfsHandshake>),
    AwaitMsg2(Box<NoiseHfsHandshake>),
    AwaitPreamble(Box<NoiseHfsHandshake>),
    AwaitMsg1(Box<NoiseHfsHandshake>),
    AwaitMsg3(Box<NoiseHfsHandshake>),
    Transport(Box<NoiseTransport>),
    Closed,
}

struct SessionGroupV2 {
    local_group_v2: Option<bool>,
    local_groups_v2: Option<Vec<GroupSeqV2>>,
    local_quorum_grant: Option<QuorumGrant>,
    peer_group_v2: Option<bool>,
    peer_groups_v2: Option<Vec<GroupSeqV2>>,
    peer_quorum_grant: Option<QuorumGrant>,
    state: GroupV2SessionState,
}

impl SessionGroupV2 {
    const fn new(is_initiator: bool) -> Self {
        Self {
            local_group_v2: None,
            local_groups_v2: None,
            local_quorum_grant: None,
            peer_group_v2: None,
            peer_groups_v2: None,
            peer_quorum_grant: None,
            state: GroupV2SessionState::new(is_initiator),
        }
    }
}

/// Undoes one grant delivery whose frame could not be written
/// ([`SessionMachine::deliver_grant`] and its v2 form). It acts only on the session that made
/// it, and only while that delivery is still the latest.
#[derive(Debug)]
pub struct GrantRestore {
    delivery: Arc<()>,
    installed: Grant,
    previous: Option<Grant>,
}

impl GrantRestore {
    /// `latest` is the session's marker of its latest delivery. Each delivery takes a new one,
    /// so a token of another session or of an earlier delivery never matches.
    pub(crate) fn install(active: &mut Option<Grant>, latest: &mut Arc<()>, grant: &Grant) -> Self {
        *latest = Arc::new(());
        Self {
            delivery: Arc::clone(latest),
            installed: grant.clone(),
            previous: active.replace(grant.clone()),
        }
    }

    /// Also leaves alone a grant that a received frame put in place of the delivered one.
    pub(crate) fn undo(self, active: &mut Option<Grant>, latest: &Arc<()>) {
        if Arc::ptr_eq(&self.delivery, latest) && active.as_ref() == Some(&self.installed) {
            *active = self.previous;
        }
    }
}

/// The first delivered grant a client session ignored. Only that one is reported, so a host
/// cannot fill a log.
#[derive(Default)]
pub(crate) struct IgnoredGrant {
    seen: bool,
    why: Option<Box<CoreError>>,
}

impl IgnoredGrant {
    pub(crate) fn note(&mut self, err: CoreError) {
        if !std::mem::replace(&mut self.seen, true) {
            self.why = Some(Box::new(err));
        }
    }

    pub(crate) fn take(&mut self) -> Option<CoreError> {
        self.why.take().map(|err| *err)
    }
}

struct HostKeyProofSigner {
    static_pub: [u8; 32],
    signing_key: SigningKeypair,
    #[cfg(any(test, feature = "test-utils"))]
    deterministic: bool,
}

/// Pure Sans-I/O `intent = session` protocol driver (`Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256`).
pub struct SessionMachine {
    role: SessionRole,
    phase: SessionPhase,
    reader: ResumableFrameReader,
    local_host_id: String,
    local_device_id: String,
    local_signing_pub: HybridSigningPublicKey,
    /// Boxed to keep the machine small inside driver enums; taken and zeroized when `msg2` is sent.
    host_key_proof: Option<Box<HostKeyProofSigner>>,
    local_rotation_chain: Vec<RotationRecord>,
    applied_rotation: Vec<RotationRecord>,
    target_host_id: Option<String>,
    initial_grant: Option<Grant>,
    /// `initial_grant` came from storage, so it is checked again before the hello is built.
    grant_is_held: bool,
    ignored_grant: IgnoredGrant,
    /// Why a check dropped the active grant, until it is reported.
    rejected_grant: Option<&'static str>,
    /// Marks the latest grant delivery, for [`GrantRestore`].
    latest_delivery: Arc<()>,
    initial_crl_seq: Option<u64>,
    initial_groups: Option<Vec<GroupSeq>>,
    peer_crl_seq: Option<u64>,
    peer_groups: Option<Vec<GroupSeq>>,
    peer_device_id: Option<String>,
    peer_static_pub: Option<[u8; 32]>,
    active_grant: Option<Grant>,
    frames_sent: u64,
    last_rekey_outgoing_ms: u64,
    rekey_max_frames: u64,
    rekey_max_age_ms: u64,
    route_expectation: Option<Box<RouteExpectation>>,
    local_route_seq: Option<u64>,
    peer_route_seq: Option<u64>,
    presented_rotation: Vec<RotationRecord>,
    verified_recovery: Option<Box<VerifiedRouteStatement>>,
    route_sets: Vec<RouteSet>,
    local_upgrade_caps: Vec<String>,
    peer_upgrade_caps: Vec<String>,
    upgrade_state: PathUpgradeState,
    group_v2: Box<SessionGroupV2>,
    refusal_mode: RefusalMode,
    remote_refusal: Option<u16>,
    /// Boxed to keep the machine small inside the enums of its drivers.
    stream: Box<StreamIntake>,
    deferred_pongs: Option<PongQueue>,
    pending_close: Option<StreamClose>,
}

impl fmt::Debug for SessionMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionMachine")
            .field("role", &self.role)
            .field("established", &self.is_established())
            .field("closed", &self.is_closed())
            .field("peer_device_id", &self.peer_device_id)
            .finish()
    }
}

impl SessionMachine {
    /// Creates an initiator session targeting `target_host_id`.
    pub fn new_initiator(
        local_identity: &EndpointIdentity,
        target_host_id: impl Into<String>,
        initial_grant: Option<Grant>,
        crl_seq: Option<u64>,
        fixed_ephemeral: Option<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let hs = build_handshake(true, local_identity, fixed_ephemeral)?;
        Ok(Self {
            role: SessionRole::Initiator,
            phase: SessionPhase::Init(Box::new(hs)),
            reader: ResumableFrameReader::new(),
            local_host_id: local_identity.host_id().to_string(),
            local_device_id: local_identity.device_id(),
            local_signing_pub: local_identity.signing_key().public_key().clone(),
            host_key_proof: None,
            local_rotation_chain: local_identity.rotation_chain().to_vec(),
            applied_rotation: Vec::new(),
            target_host_id: Some(target_host_id.into()),
            initial_grant: initial_grant.clone(),
            grant_is_held: false,
            ignored_grant: IgnoredGrant::default(),
            rejected_grant: None,
            latest_delivery: Arc::default(),
            initial_crl_seq: crl_seq,
            initial_groups: None,
            peer_crl_seq: None,
            peer_groups: None,
            peer_device_id: None,
            peer_static_pub: None,
            active_grant: initial_grant,
            frames_sent: 0,
            last_rekey_outgoing_ms: 0,
            rekey_max_frames: REKEY_MAX_FRAMES,
            rekey_max_age_ms: REKEY_MAX_AGE_MS,
            route_expectation: None,
            local_route_seq: None,
            peer_route_seq: None,
            presented_rotation: Vec::new(),
            verified_recovery: None,
            route_sets: Vec::new(),
            local_upgrade_caps: Vec::new(),
            peer_upgrade_caps: Vec::new(),
            upgrade_state: PathUpgradeState::new(true),
            group_v2: Box::new(SessionGroupV2::new(true)),
            refusal_mode: RefusalMode::Off,
            remote_refusal: None,
            stream: Box::new(StreamIntake::new(false)),
            deferred_pongs: None,
            pending_close: None,
        })
    }

    /// Creates an initiator after verifying `roster` does not pin `target_host_id` to a
    /// `min_wire_version` above Wire v1, so no v1 preamble or `msg1` is ever emitted to such a peer.
    pub fn new_initiator_with_roster(
        local_identity: &EndpointIdentity,
        target_host_id: impl Into<String>,
        initial_grant: Option<Grant>,
        crl_seq: Option<u64>,
        fixed_ephemeral: Option<[u8; 32]>,
        roster: &Roster,
    ) -> Result<Self, CoreError> {
        let target_host_id = target_host_id.into();
        check_peer_allows_wire_v1(roster, &target_host_id)?;
        Self::new_initiator(
            local_identity,
            target_host_id,
            initial_grant,
            crl_seq,
            fixed_ephemeral,
        )
    }

    /// Creates a responder session listening for an inbound initiator preamble.
    ///
    /// Never refuses: a known revoked or pending peer is dropped silently, as with
    /// [`RefusalMode::Off`].
    pub fn new_responder(
        local_identity: &EndpointIdentity,
        fixed_ephemeral: Option<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        Self::new_responder_with_refusal(local_identity, fixed_ephemeral, RefusalMode::Off)
    }

    /// Creates a responder session whose listener may refuse known revoked or pending peers
    /// (`spec/wire-v1.md` Section 5.4.3).
    ///
    /// With [`RefusalMode::Enabled`], refusals are sent only when the session is fed through
    /// [`Self::feed_bytes_with_limiter`]; [`Self::feed_bytes`] keeps the silent drop.
    pub fn new_responder_with_refusal(
        local_identity: &EndpointIdentity,
        fixed_ephemeral: Option<[u8; 32]>,
        refusal_mode: RefusalMode,
    ) -> Result<Self, CoreError> {
        let hs = build_handshake(false, local_identity, fixed_ephemeral)?;
        Ok(Self {
            role: SessionRole::Responder,
            phase: SessionPhase::AwaitPreamble(Box::new(hs)),
            reader: ResumableFrameReader::with_preamble(),
            local_host_id: local_identity.host_id().to_string(),
            local_device_id: local_identity.device_id(),
            local_signing_pub: local_identity.signing_key().public_key().clone(),
            host_key_proof: Some(Box::new(HostKeyProofSigner {
                static_pub: *local_identity.static_key().public_bytes(),
                signing_key: local_identity.signing_key().clone(),
                #[cfg(any(test, feature = "test-utils"))]
                deterministic: false,
            })),
            local_rotation_chain: local_identity.rotation_chain().to_vec(),
            applied_rotation: Vec::new(),
            target_host_id: None,
            initial_grant: None,
            grant_is_held: false,
            ignored_grant: IgnoredGrant::default(),
            rejected_grant: None,
            latest_delivery: Arc::default(),
            initial_crl_seq: None,
            initial_groups: None,
            peer_crl_seq: None,
            peer_groups: None,
            peer_device_id: None,
            peer_static_pub: None,
            active_grant: None,
            frames_sent: 0,
            last_rekey_outgoing_ms: 0,
            rekey_max_frames: REKEY_MAX_FRAMES,
            rekey_max_age_ms: REKEY_MAX_AGE_MS,
            route_expectation: None,
            local_route_seq: None,
            peer_route_seq: None,
            presented_rotation: Vec::new(),
            verified_recovery: None,
            route_sets: Vec::new(),
            local_upgrade_caps: Vec::new(),
            peer_upgrade_caps: Vec::new(),
            upgrade_state: PathUpgradeState::new(false),
            group_v2: Box::new(SessionGroupV2::new(false)),
            refusal_mode,
            remote_refusal: None,
            stream: Box::new(StreamIntake::new(false)),
            deferred_pongs: None,
            pending_close: None,
        })
    }

    /// Signs `HostHello.key_proof` deterministically (zero ML-DSA hedging seed) for test vectors.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_deterministic_host_key_proof_for_testing_only(mut self) -> Self {
        if let Some(signer) = self.host_key_proof.as_deref_mut() {
            signer.deterministic = true;
        }
        self
    }

    /// Configures advertised upgrade capabilities before handshake start (`HostHello` / `SessionHello`).
    pub fn with_upgrade_caps(mut self, caps: Vec<String>) -> Result<Self, CoreError> {
        if !matches!(
            self.phase,
            SessionPhase::Init(_) | SessionPhase::AwaitPreamble(_)
        ) {
            return Err(CoreError::NotReady(
                "upgrade capabilities must be set before handshake starts",
            ));
        }
        validate_upgrade_caps(&caps)?;
        self.local_upgrade_caps = caps;
        Ok(self)
    }

    /// Returns the negotiated path upgrade capabilities for this session.
    #[must_use]
    pub fn negotiated_upgrade_caps(&self) -> &[String] {
        self.upgrade_state.negotiated_caps()
    }

    /// `true` when both sides negotiated `stream/v1`: every `0x01 DATA` payload is a stream
    /// frame and never [`SessionAction::AppData`].
    #[must_use]
    pub fn stream_mode(&self) -> bool {
        self.stream.is_stream()
    }

    /// Connects the application's `stream`, once; see [`StreamIntake::attach`] for the errors.
    ///
    /// A violation received before this has already recorded its close.
    pub fn attach_stream(&mut self, stream: &mut ByteStream) -> Result<(), StreamError> {
        self.stream.attach(stream)
    }

    /// Moves received payloads, then a recorded end, into the attached `stream`. Call it after
    /// every feed, after a failed [`Self::send_stream_frame`] and at the end of input.
    ///
    /// On a violation `stream` has failed and the `1002` close is recorded
    /// ([`Self::pending_close`]).
    pub fn drain_stream(&mut self, stream: &mut ByteStream) -> Result<(), StreamError> {
        let res = self.stream.drain(stream);
        if let Err(err @ StreamError::Protocol(_)) = res {
            self.request_close(StreamClose::violation(err));
        }
        res
    }

    /// Records a local end of the stream (denied, timeout) for the next attach or drain. The
    /// first cause stays.
    pub fn fail_stream(&mut self, err: StreamError) {
        self.stream.fail(err);
    }

    /// Records that the transport ended or failed without a `0x07 CLOSE`: the stream was cut,
    /// but input that the peer finished with `FIN` stays readable.
    pub fn disconnect_stream(&mut self) {
        self.stream.disconnect(StreamError::Reset);
    }

    /// Seals one stream frame after checking that `roster` still admits the peer.
    ///
    /// When it does not, this seals nothing, records [`StreamError::PeerRevoked`] for the next
    /// [`Self::drain_stream`], records the close ([`Self::pending_close`]) and returns the
    /// roster error.
    pub fn send_stream_frame(
        &mut self,
        frame: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Vec<SessionAction>, CoreError> {
        if !self.stream_mode() {
            return Err(NO_STREAM);
        }
        self.check_not_closing()?;
        let peer = self.session_peer()?;
        if let Err(err) = peer.check_active(roster) {
            let close = peer.inactive_close(roster, now_unix, self.refusal_mode);
            self.stream.fail(StreamError::PeerRevoked);
            self.request_close(close);
            return Err(err);
        }
        let actions = self.send_inner(InnerFrameType::Data, frame, now_ms)?;
        if let Ok(StreamFrame::Reset(code)) = StreamFrame::decode(frame) {
            self.stream.reset_sent(code);
        }
        Ok(actions)
    }

    /// The mode this session was accepted under, for [`SessionPeer::inactive_close_code`].
    #[must_use]
    pub const fn refusal_mode(&self) -> RefusalMode {
        self.refusal_mode
    }

    /// The authenticated peer once established.
    pub fn session_peer(&self) -> Result<SessionPeer<'_>, CoreError> {
        session_peer(
            self.role,
            self.target_host_id.as_deref(),
            self.peer_static_pub.as_ref(),
        )
    }

    /// Queues received `0x05 PING` cookies instead of sealing each `0x06 PONG` inside
    /// [`Self::feed_bytes`]. The caller then sends them with [`Self::send_next_pong`] under the
    /// lock that orders its writes.
    pub fn defer_pongs(&mut self) {
        self.deferred_pongs.get_or_insert_with(PongQueue::default);
    }

    /// `true` when [`Self::send_next_pong`] has a cookie to answer.
    #[must_use]
    pub fn has_deferred_pong(&self) -> bool {
        self.deferred_pongs.as_ref().is_some_and(|q| !q.is_empty())
    }

    /// Seals the oldest deferred `0x06 PONG`, or returns no action.
    pub fn send_next_pong(&mut self, now_ms: u64) -> Result<Vec<SessionAction>, CoreError> {
        match self.deferred_pongs.as_mut().and_then(PongQueue::pop) {
            Some(cookie) => self.send_inner(InnerFrameType::Pong, &cookie.to_be_bytes(), now_ms),
            None => Ok(Vec::new()),
        }
    }

    /// Records the `0x07 CLOSE` that ends this session, without sealing it. The first one stays.
    ///
    /// A stream violation or a revoked peer does the same. From then on feeding does nothing and
    /// every seal fails, except the one [`Self::send_pending_close`], which the caller runs under
    /// the lock that orders its writes.
    pub fn request_close(&mut self, close: StreamClose) {
        if self.is_established() {
            self.pending_close.get_or_insert(close);
        }
    }

    /// The recorded close that [`Self::send_pending_close`] has not sealed yet.
    #[must_use]
    pub const fn pending_close(&self) -> Option<StreamClose> {
        self.pending_close
    }

    /// Seals the recorded close as the last frame of the session. Works once.
    pub fn send_pending_close(&mut self) -> Result<Vec<SessionAction>, CoreError> {
        let close = self
            .pending_close
            .take()
            .ok_or(CoreError::NotReady("no close is pending"))?;
        self.send_close(close.code, close.reason)
    }

    /// Closes the session without sealing a `0x07 CLOSE`; a pending close is dropped.
    ///
    /// An attached stream ends with [`StreamError::Closed`] unless a cause was recorded before
    /// ([`Self::fail_stream`], [`Self::disconnect_stream`]).
    pub fn mark_closed(&mut self) {
        self.phase = SessionPhase::Closed;
        self.pending_close = None;
        self.stream.fail(StreamError::Closed);
    }

    const fn check_not_closing(&self) -> Result<(), CoreError> {
        if self.pending_close.is_some() {
            return Err(SESSION_CLOSING);
        }
        Ok(())
    }

    /// Returns the raw upgrade capabilities advertised by the peer during handshake.
    #[must_use]
    pub fn peer_upgrade_caps(&self) -> &[String] {
        &self.peer_upgrade_caps
    }

    /// Sends an encrypted `0x0D PATH_UPGRADE` frame enforcing directional, capability, and offer limits.
    pub fn send_path_upgrade(
        &mut self,
        msg: &PathUpgradeMsg,
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.check_not_refused()?;
        self.check_not_closing()?;
        if !self.is_established() {
            return Err(CoreError::NotReady("session not in transport mode"));
        }
        let payload = self.upgrade_state.prepare_send(msg)?;
        let actions = self.send_inner(InnerFrameType::PathUpgrade, &payload, now_ms)?;
        self.upgrade_state.commit_send(msg);
        Ok(actions)
    }

    /// Sets the route expectation checked against `HostHello` before `msg3` (initiator, before
    /// [`Self::start`]).
    pub fn with_route_expectation(
        mut self,
        expectation: RouteExpectation,
    ) -> Result<Self, CoreError> {
        self.require_unstarted_initiator()?;
        self.route_expectation = Some(Box::new(expectation));
        Ok(self)
    }

    /// Sets `SessionHello.route_seq` (initiator, before [`Self::start`]). `Some` opts in to
    /// `0x0C ROUTE_SET` frames; `None` keeps the pre-route-set behaviour.
    pub fn with_route_seq(mut self, route_seq: Option<u64>) -> Result<Self, CoreError> {
        self.require_unstarted_initiator()?;
        check_route_seq(route_seq)?;
        self.local_route_seq = route_seq;
        Ok(self)
    }

    fn require_unstarted_initiator(&self) -> Result<(), CoreError> {
        if self.role != SessionRole::Initiator || !matches!(self.phase, SessionPhase::Init(_)) {
            return Err(CoreError::NotReady(
                "route options are set on an initiator before start()",
            ));
        }
        Ok(())
    }

    /// Returns the `route_seq` the initiator sent in `SessionHello` (responder, after `msg3`).
    #[must_use]
    pub const fn peer_route_seq(&self) -> Option<u64> {
        self.peer_route_seq
    }

    /// Returns the `HostHello.rotation` records the host presented, kept on every outcome.
    #[must_use]
    pub fn presented_rotation(&self) -> &[RotationRecord] {
        &self.presented_rotation
    }

    /// Returns the recovery URI's route statement verified under the presented host key.
    #[must_use]
    pub fn verified_recovery_statement(&self) -> Option<&VerifiedRouteStatement> {
        self.verified_recovery.as_deref()
    }

    /// Drains the decoded, not yet verified `0x0C` route sets received so far.
    pub fn take_route_sets(&mut self) -> Vec<RouteSet> {
        std::mem::take(&mut self.route_sets)
    }

    /// Sends a `0x0C ROUTE_SET` payload (responder only, to an initiator that sent
    /// `SessionHello.route_seq`). The payload must decode as a [`RouteSet`].
    pub fn send_route_set(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        if self.role != SessionRole::Responder {
            return Err(CoreError::NotReady("only a responder sends route sets"));
        }
        check_route_set_send(self.peer_route_seq, payload)?;
        self.send_inner(InnerFrameType::RouteSet, payload, now_ms)
    }

    /// Overrides the automatic rekey thresholds (`frames`, `age_ms`).
    pub fn set_rekey_thresholds(&mut self, max_frames: u64, max_age_ms: u64) {
        self.rekey_max_frames = max_frames.max(1);
        self.rekey_max_age_ms = max_age_ms.max(1);
    }

    /// Sets the gossip summary advertised in the initiator `SessionHello` (before `msg3`).
    pub fn set_local_groups(&mut self, groups: Vec<GroupSeq>) -> Result<(), CoreError> {
        if !groups.is_empty()
            && (self.group_v2.local_groups_v2.is_some()
                || self.group_v2.local_quorum_grant.is_some())
        {
            return Err(CoreError::InvalidInnerFramePayload(
                "groups_v2 cannot coexist with v1 groups",
            ));
        }
        validate_group_seqs(&groups)?;
        self.initial_groups = (!groups.is_empty()).then_some(groups);
        Ok(())
    }

    /// Returns the group gossip summary advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups(&self) -> Option<&[GroupSeq]> {
        self.peer_groups.as_deref()
    }

    /// Returns true once the Noise XX handshake has entered transport mode.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self.phase, SessionPhase::Transport(_))
    }

    /// Returns true once the session has closed cleanly or aborted due to error.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, SessionPhase::Closed)
    }

    /// Returns the authenticated peer identifier once established.
    #[must_use]
    pub fn peer_device_id(&self) -> Option<&str> {
        self.peer_device_id.as_deref()
    }

    /// Returns the authenticated peer Noise static key once established.
    #[must_use]
    pub const fn peer_static_pub(&self) -> Option<&[u8; 32]> {
        self.peer_static_pub.as_ref()
    }

    /// Returns the `crl_seq` advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_crl_seq(&self) -> Option<u64> {
        self.peer_crl_seq
    }

    /// Returns the currently verified capability grant associated with this session, if any.
    #[must_use]
    pub const fn active_grant(&self) -> Option<&Grant> {
        self.active_grant.as_ref()
    }

    /// Returns the verified host rotation chain applied during handshake, if any.
    #[must_use]
    pub fn applied_rotation(&self) -> &[RotationRecord] {
        &self.applied_rotation
    }

    /// Configures `SessionHello.group_v2` opt-in (initiator, before [`Self::start`]).
    pub fn with_group_v2_opt_in(mut self, enabled: bool) -> Result<Self, CoreError> {
        self.require_unstarted_initiator()?;
        if enabled {
            self.group_v2.local_group_v2 = Some(true);
        } else {
            self.group_v2.local_group_v2 = None;
            self.group_v2.local_groups_v2 = None;
            self.group_v2.local_quorum_grant = None;
        }
        Ok(self)
    }

    /// Configures a single-group v2 dial in `SessionHello` (initiator, before [`Self::start`]).
    pub fn with_groups_v2(
        mut self,
        seq: GroupSeqV2,
        quorum_grant: Option<QuorumGrant>,
    ) -> Result<Self, CoreError> {
        self.require_unstarted_initiator()?;
        let hello = SessionHello {
            device_id: self.local_device_id.clone(),
            grant: self.initial_grant.clone(),
            crl_seq: self.initial_crl_seq,
            groups: self.initial_groups.clone(),
            route_seq: self.local_route_seq,
            upgrade: self.local_upgrade_caps.clone(),
            group_v2: Some(true),
            groups_v2: Some(vec![seq]),
            quorum_grant,
            share_claim: None,
        };
        hello.validate()?;
        self.group_v2.local_group_v2 = hello.group_v2;
        self.group_v2.local_groups_v2 = hello.groups_v2;
        self.group_v2.local_quorum_grant = hello.quorum_grant;
        Ok(self)
    }

    /// Binds the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &mut self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.group_v2
            .state
            .set_group_session_binding(group_id, local_mode, peer_mode);
    }

    /// Overrides whether groups-v2 framing is considered negotiated on this session.
    pub fn set_group_v2_supported(&mut self, supported: bool) {
        self.group_v2.state.set_group_v2_supported(supported);
    }

    /// Reports whether groups-v2 framing is negotiated on this session.
    #[must_use]
    pub const fn supports_group_v2(&self) -> bool {
        self.group_v2.state.supports_group_v2()
    }

    /// Returns the `group_v2` flag advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_group_v2(&self) -> Option<bool> {
        self.group_v2.peer_group_v2
    }

    /// Returns the `groups_v2` state advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups_v2(&self) -> Option<&[GroupSeqV2]> {
        self.group_v2.peer_groups_v2.as_deref()
    }

    /// Returns the `quorum_grant` presented by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_quorum_grant(&self) -> Option<&QuorumGrant> {
        self.group_v2.peer_quorum_grant.as_ref()
    }

    /// Closes the session with [`CoreError::GroupBundleTimeout`] if an incomplete `0x0E` bundle expired.
    pub fn check_bundle_timeout(&mut self, now_ms: u64) -> Result<(), CoreError> {
        if let Err(err) = self.group_v2.state.check_timeout(now_ms) {
            self.phase = SessionPhase::Closed;
            return Err(err);
        }
        Ok(())
    }

    /// Chunks and sends a `0x0E GROUP_BUNDLE`, pre-validating every chunk before sealing chunk 0.
    pub fn send_group_bundle(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.check_not_refused()?;
        self.check_not_closing()?;
        if !self.is_established() {
            return Err(CoreError::NotReady("session not in transport mode"));
        }
        let chunks = self
            .group_v2
            .state
            .prepare_send_bundle(kind, payload, None, now_ms)?;
        for chunk in &chunks {
            encode_inner_frame(InnerFrameType::GroupBundle, chunk)?;
        }
        let mut actions = Vec::new();
        for chunk in &chunks {
            match self.send_inner(InnerFrameType::GroupBundle, chunk, now_ms) {
                Ok(mut chunk_actions) => actions.append(&mut chunk_actions),
                Err(err) => {
                    if !actions.is_empty() {
                        self.phase = SessionPhase::Closed;
                    }
                    return Err(err);
                }
            }
        }
        self.group_v2.state.commit_send_bundle(kind, now_ms);
        Ok(actions)
    }

    /// Sends a 60-byte `0x0F GROUP_EDGE_BOOTSTRAP` frame on a groups-v2-negotiated session.
    pub fn send_group_edge_bootstrap(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.check_not_refused()?;
        self.check_not_closing()?;
        if !self.is_established() {
            return Err(CoreError::NotReady("session not in transport mode"));
        }
        if !self.group_v2.state.supports_group_v2() {
            return Err(CoreError::NotReady("peer did not negotiate group_v2"));
        }
        self.group_v2
            .state
            .check_bound_edge_bootstrap_group(&frame.group_id)?;
        let encoded = encode_group_edge_bootstrap_frame(frame)?;
        self.send_inner(InnerFrameType::GroupEdgeBootstrap, &encoded[..], now_ms)
    }

    /// Emits the initial 6-byte `Intent::Session` preamble + empty Noise `msg1` (initiator only).
    pub fn start(&mut self) -> Result<Vec<SessionAction>, CoreError> {
        if self.role != SessionRole::Initiator {
            return Err(CoreError::NotReady("only initiator calls start()"));
        }
        let has_groups = self.initial_groups.is_some()
            || self.group_v2.local_group_v2.is_some()
            || self.group_v2.local_groups_v2.is_some()
            || self.group_v2.local_quorum_grant.is_some();
        check_stream_request(&self.local_upgrade_caps, has_groups)?;
        let prev = std::mem::replace(&mut self.phase, SessionPhase::Closed);
        let SessionPhase::Init(mut hs) = prev else {
            return Err(CoreError::NotReady("initiator already started"));
        };
        let msg1 = hs.write_message_vec(&[])?;
        let frame = encode_frame(&msg1)?;
        let preamble = Preamble::v1(Intent::Session).encode();
        let mut wire_bytes = Vec::with_capacity(preamble.len() + frame.len());
        wire_bytes.extend_from_slice(&preamble);
        wire_bytes.extend_from_slice(&frame);
        self.group_v2.state.set_group_v2_supported(
            self.group_v2.local_group_v2 == Some(true) || self.group_v2.local_groups_v2.is_some(),
        );
        if self.group_v2.state.bound_group_id().is_none()
            && let Some([entry]) = self.group_v2.local_groups_v2.as_deref()
        {
            self.group_v2
                .state
                .set_group_session_binding(Some(entry.group_id.clone()), None, None);
        }
        self.phase = SessionPhase::AwaitMsg2(hs);
        Ok(vec![SessionAction::WriteBytes(wire_bytes)])
    }

    /// Feeds raw transport bytes into the session state machine under explicit virtual time.
    /// Does nothing while a close is pending ([`Self::pending_close`]), as [`Self::tick`].
    ///
    /// A responder fed this way never refuses; see [`Self::feed_bytes_with_limiter`].
    pub fn feed_bytes(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.feed_inner(chunk, now_unix, now_ms, roster, None)
    }

    /// Feeds raw transport bytes as [`Self::feed_bytes`] does, consulting the endpoint's shared
    /// refusal limiter (`spec/wire-v1.md` Section 5.4.2) before a refusal is sent.
    pub fn feed_bytes_with_limiter(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        limiter: &mut RefusalLimiter,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.feed_inner(chunk, now_unix, now_ms, roster, Some(limiter))
    }

    /// `SessionClosed` with the refusal code once a received refusal closed the session.
    fn check_not_refused(&self) -> Result<(), CoreError> {
        if self.remote_refusal.is_some() && self.is_closed() {
            return Err(self.closed_error("session closed"));
        }
        Ok(())
    }

    fn closed_error(&self, reason: &str) -> CoreError {
        CoreError::SessionClosed {
            code: self.remote_refusal.unwrap_or(SessionCloseCode::NORMAL),
            reason: reason.to_string(),
        }
    }

    fn feed_inner(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        limiter: Option<&mut RefusalLimiter>,
    ) -> Result<Vec<SessionAction>, CoreError> {
        if self.pending_close.is_some() {
            return Ok(Vec::new());
        }
        let res = self.feed_frames(chunk, now_unix, now_ms, roster, limiter);
        if let Err(ref err) = res {
            self.stream.session_failed(err);
        }
        res
    }

    fn feed_frames(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        mut limiter: Option<&mut RefusalLimiter>,
    ) -> Result<Vec<SessionAction>, CoreError> {
        if self.is_closed() {
            return Err(self.closed_error("session is closed"));
        }
        if let Err(err) = self.reader.push(chunk) {
            self.phase = SessionPhase::Closed;
            self.disconnect_stream();
            return Err(err);
        }

        let mut actions = Vec::new();
        if matches!(self.phase, SessionPhase::AwaitPreamble(_)) {
            match self.reader.take_preamble() {
                Ok(Some(preamble)) => {
                    if preamble.version != WIRE_VERSION {
                        self.phase = SessionPhase::Closed;
                        return Err(CoreError::UnsupportedVersion(preamble.version));
                    }
                    if preamble.intent != Intent::Session {
                        self.phase = SessionPhase::Closed;
                        return Err(CoreError::ProtocolViolation(
                            "expected session preamble intent",
                        ));
                    }
                    let prev = std::mem::replace(&mut self.phase, SessionPhase::Closed);
                    if let SessionPhase::AwaitPreamble(hs) = prev {
                        self.phase = SessionPhase::AwaitMsg1(hs);
                    }
                }
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = SessionPhase::Closed;
                    self.disconnect_stream();
                    return Err(err);
                }
            }
        }

        loop {
            let body = match self.reader.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = SessionPhase::Closed;
                    self.disconnect_stream();
                    return Err(err);
                }
            };

            if let Err(err) = self.handle_frame(
                &body,
                now_unix,
                now_ms,
                roster,
                limiter.as_deref_mut(),
                &mut actions,
            ) {
                self.phase = SessionPhase::Closed;
                return Err(err);
            }
            if self.is_closed() || self.pending_close.is_some() {
                return Ok(actions);
            }
        }
    }

    /// Sends an encrypted `0x01 DATA` payload, automatically triggering `0x04 REKEY` when due.
    ///
    /// Refused before sealing on a stream session ([`Self::stream_mode`]).
    pub fn send_data(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        refuse_message_on_stream(&self.stream)?;
        self.send_inner(InnerFrameType::Data, payload, now_ms)
    }

    /// Sends an encrypted `0x02 GRANT` payload to refresh or present a signed grant.
    pub fn send_grant(
        &mut self,
        grant: &Grant,
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        self.send_inner(InnerFrameType::Grant, &json, now_ms)
    }

    /// Presents `grant`, one this device holds from the target host ([`Roster::held_grant`]),
    /// in `SessionHello` (initiator, before [`Self::start`]). A grant given to the constructor
    /// wins: this call then changes nothing.
    ///
    /// The grant is checked again once the host's rotation chain is applied. When it no longer
    /// passes, the hello carries no grant and [`Self::active_grant`] is `None`.
    pub fn set_held_grant(&mut self, grant: Grant) -> Result<(), CoreError> {
        self.require_unstarted_initiator()?;
        if self.initial_grant.is_none() || self.grant_is_held {
            self.initial_grant = Some(grant.clone());
            self.active_grant = Some(grant);
            self.grant_is_held = true;
        }
        Ok(())
    }

    /// Makes `grant` this host session's grant and returns the `0x02 GRANT` frame that carries it
    /// to the client. [`Self::authorize`] sees it as soon as this returns.
    ///
    /// Write the frame before any later one. If the write fails, hand the [`GrantRestore`] to
    /// [`Self::restore_grant`]. Nothing changes when [`SessionPeer::check_delivery`] refuses, or
    /// on a dialed session ([`CoreError::NotReady`]). Replacing a grant does not revoke the
    /// earlier one, which stays valid until it expires or its nonce is revoked.
    pub fn deliver_grant(
        &mut self,
        grant: &Grant,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(Vec<SessionAction>, GrantRestore), CoreError> {
        let peer_id = self
            .peer_device_id
            .as_deref()
            .ok_or(CoreError::NotReady("session not established"))?;
        self.session_peer()?.check_delivery(
            grant,
            peer_id,
            &self.local_host_id,
            &self.local_signing_pub,
            now_unix,
            roster,
        )?;
        let actions = self.send_grant(grant, now_ms)?;
        Ok((
            actions,
            GrantRestore::install(&mut self.active_grant, &mut self.latest_delivery, grant),
        ))
    }

    /// Puts back the grant that was active before a delivery whose frame was not written.
    pub fn restore_grant(&mut self, restore: GrantRestore) {
        restore.undo(&mut self.active_grant, &self.latest_delivery);
    }

    /// Why the first delivered grant that did not verify was ignored, once per session, for a
    /// warning (initiator). Log its [`CoreError::code`]: the text can quote the grant, which the
    /// host chose.
    pub fn take_ignored_grant(&mut self) -> Option<CoreError> {
        self.ignored_grant.take()
    }

    /// Why [`Self::tick`] or [`Self::drop_failed_grant`] dropped the active grant
    /// ([`CoreError::code`]), once per dropped grant.
    pub const fn take_rejected_grant(&mut self) -> Option<&'static str> {
        self.rejected_grant.take()
    }

    /// The initiator rule for `0x02`: a grant that does not verify is ignored and the previous
    /// one stays.
    fn receive_delivered_grant(
        &mut self,
        payload: &[u8],
        now_unix: u64,
        roster: &Roster,
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), CoreError> {
        let grant: Grant =
            serde_json::from_slice(payload).map_err(|err| CoreError::Json(err.to_string()))?;
        let root_id = self.authoritative_root_id()?;
        let verdict = verify_grant_with_chain(
            &grant,
            &self.local_device_id,
            root_id,
            now_unix,
            roster.crl(root_id),
            |issuer| self.lookup_issuer_key(roster, issuer),
        );
        match verdict {
            Ok(()) => {
                self.active_grant = Some(grant.clone());
                actions.push(SessionAction::GrantUpdated(grant));
            }
            Err(err) => self.ignored_grant.note(err),
        }
        Ok(())
    }

    /// Sends an encrypted `0x03 REVOCATION` CRL update.
    pub fn send_revocation(
        &mut self,
        crl: &RevocationList,
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        let json = Zeroizing::new(
            serde_json::to_vec(crl).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        self.send_inner(InnerFrameType::Revocation, &json, now_ms)
    }

    /// Sends an encrypted `0x0A GROUP_MANIFEST` frame.
    pub fn send_group_manifest(
        &mut self,
        manifest: &GroupManifest,
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        let json = manifest.to_wire_bytes()?;
        self.send_inner(InnerFrameType::GroupManifest, &json, now_ms)
    }

    /// Sends an encrypted `0x0B GROUP_RENDEZVOUS` frame carrying exactly 60 bytes.
    pub fn send_group_rendezvous(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        self.send_inner(InnerFrameType::GroupRendezvous, payload, now_ms)
    }

    /// Explicitly initiates a Noise `0x04 REKEY` transition on the outgoing cipher state.
    pub fn send_rekey(&mut self, now_ms: u64) -> Result<Vec<SessionAction>, CoreError> {
        self.check_not_refused()?;
        self.check_not_closing()?;
        let SessionPhase::Transport(ref mut tx) = self.phase else {
            return Err(CoreError::NotReady("session not in transport mode"));
        };
        let frame = encrypt_inner(tx, InnerFrameType::Rekey, &[])?;
        tx.rekey_outgoing()?;
        self.frames_sent = 0;
        self.last_rekey_outgoing_ms = now_ms;
        Ok(vec![
            SessionAction::WriteBytes(frame),
            SessionAction::Rekeyed {
                direction: RekeyDirection::Outgoing,
            },
        ])
    }

    /// Sends an encrypted `0x05 PING` liveness probe with an 8-byte cookie.
    pub fn send_ping(&mut self, cookie: u64, now_ms: u64) -> Result<Vec<SessionAction>, CoreError> {
        self.send_inner(InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
    }

    /// Sends an encrypted `0x07 CLOSE` frame and transitions to terminal closed state.
    pub fn send_close(&mut self, code: u16, reason: &str) -> Result<Vec<SessionAction>, CoreError> {
        self.check_not_refused()?;
        self.check_not_closing()?;
        if !matches!(self.phase, SessionPhase::Transport(_)) {
            return Err(CoreError::NotReady("session not in transport mode"));
        }
        let payload = close_payload(code, reason);
        let inner = Zeroizing::new(encode_inner_frame(InnerFrameType::Close, &payload)?);
        let prev = std::mem::replace(&mut self.phase, SessionPhase::Closed);
        let SessionPhase::Transport(mut tx) = prev else {
            unreachable!("validated transport phase above");
        };
        self.stream.fail(StreamError::Closed);
        let frame = encrypt_encoded_inner(&mut tx, &inner)?;
        Ok(vec![
            SessionAction::WriteBytes(frame),
            SessionAction::CloseTransport {
                code,
                reason: reason.to_string(),
            },
        ])
    }

    /// Advances virtual timers: fails closed if the peer is no longer admitted, drops a grant that
    /// no longer verifies ([`Self::take_rejected_grant`]), or triggers `0x04 REKEY` when
    /// `REKEY_MAX_AGE_MS` elapses.
    pub fn tick(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Vec<SessionAction>, CoreError> {
        if !self.is_established() || self.pending_close.is_some() {
            return Ok(Vec::new());
        }
        if let Err(err) = self.recheck_authority(now_unix, roster) {
            self.phase = SessionPhase::Closed;
            self.stream.session_failed(&err);
            return Err(err);
        }
        self.check_bundle_timeout(now_ms)?;
        if now_ms.saturating_sub(self.last_rekey_outgoing_ms) >= self.rekey_max_age_ms {
            return self.send_rekey(now_ms);
        }
        Ok(Vec::new())
    }

    /// Drops the active grant of an open session when it no longer verifies, as [`Self::tick`]
    /// does ([`Self::take_rejected_grant`]). It does not check the peer and never ends the session.
    pub fn drop_failed_grant(&mut self, now_unix: u64, roster: &Roster) {
        if self.is_established() {
            // An error means that the session has no peer yet, so it has no grant either.
            let _ = self.recheck_grant(now_unix, roster);
        }
    }

    /// Authorizes `requested_cap` against the verified session grant, roster state, and active CRL
    /// (default-deny), returning both the typed result and a structured [`AuditEvent`].
    pub fn authorize(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(requested_cap, None, now_unix, roster)
    }

    /// Authorizes path-scoped `action` on `raw_path` after strictly canonicalizing `raw_path`
    /// and enforcing segment-boundary wildcards (default-deny).
    pub fn authorize_path(
        &self,
        action: &str,
        raw_path: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(action, Some(raw_path), now_unix, roster)
    }

    /// Whether the session's grant allows `cap`, only for input that was received while the
    /// session was open. It works on a closed session too.
    ///
    /// This is no [`Self::authorize`]: it does not say that the peer is still admitted. Check the
    /// peer on `roster` first. Without a grant nothing is allowed.
    pub fn check_grant_for_received_input(
        &self,
        cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        let root_id = self.authoritative_root_id()?;
        authorize_grant(
            self.active_grant.as_ref(),
            self.incoming_grant_subject()?,
            root_id,
            cap,
            now_unix,
            roster.crl(root_id),
            |issuer| self.lookup_issuer_key(roster, issuer),
        )
        .0
    }

    fn authorize_inner(
        &self,
        action_or_cap: &str,
        raw_path: Option<&str>,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let peer_subj = self.peer_device_id.as_deref().unwrap_or("");
        let audit_subj = self.incoming_grant_subject().unwrap_or(peer_subj);
        let audit_cap = match raw_path {
            Some(path) => format!("{action_or_cap}:{path}"),
            None => action_or_cap.to_string(),
        };
        let deny = |err: CoreError| -> (Result<(), CoreError>, AuditEvent) {
            (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: audit_subj.to_string(),
                    cap: audit_cap.clone(),
                    grant_nonce: self.active_grant.as_ref().map(|g| g.nonce.clone()),
                    allow: false,
                    reason: err.to_string(),
                },
            )
        };
        if !self.is_established() {
            return deny(CoreError::NotReady("session not established"));
        }
        if let Err(err) = self.ensure_peer_active_in_roster(roster) {
            return deny(err);
        }
        let Ok(root_id) = self.authoritative_root_id() else {
            return (
                Err(CoreError::NotReady("missing authoritative root")),
                AuditEvent {
                    ts: now_unix,
                    subject: audit_subj.to_string(),
                    cap: audit_cap,
                    grant_nonce: None,
                    allow: false,
                    reason: CoreError::NotReady("missing authoritative root").to_string(),
                },
            );
        };
        let crl = roster.crl(root_id);
        match raw_path {
            Some(path) => authorize_path_capability(
                self.active_grant.as_ref(),
                audit_subj,
                root_id,
                action_or_cap,
                path,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
            None => authorize_grant(
                self.active_grant.as_ref(),
                audit_subj,
                root_id,
                action_or_cap,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
        }
    }

    fn send_inner(
        &mut self,
        kind: InnerFrameType,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SessionAction>, CoreError> {
        let mut actions = Vec::new();
        if self.is_closed() {
            return Err(self.closed_error("session closed"));
        }
        self.check_not_closing()?;
        if !matches!(self.phase, SessionPhase::Transport(_)) {
            return Err(CoreError::NotReady("session not in transport mode"));
        }
        // Validate and encode the requested frame BEFORE mutating outgoing rekey state.
        let inner = Zeroizing::new(encode_inner_frame(kind, payload)?);
        let SessionPhase::Transport(ref mut tx) = self.phase else {
            return Err(CoreError::NotReady("session not in transport mode"));
        };
        if self.frames_sent >= self.rekey_max_frames
            || now_ms.saturating_sub(self.last_rekey_outgoing_ms) >= self.rekey_max_age_ms
        {
            let rekey_frame = encrypt_inner(tx, InnerFrameType::Rekey, &[])?;
            tx.rekey_outgoing()?;
            self.frames_sent = 0;
            self.last_rekey_outgoing_ms = now_ms;
            actions.push(SessionAction::WriteBytes(rekey_frame));
            actions.push(SessionAction::Rekeyed {
                direction: RekeyDirection::Outgoing,
            });
        }

        let SessionPhase::Transport(ref mut tx) = self.phase else {
            return Err(CoreError::NotReady("session not in transport mode"));
        };
        let frame = encrypt_encoded_inner(tx, &inner)?;
        self.frames_sent = self.frames_sent.saturating_add(1);
        actions.push(SessionAction::WriteBytes(frame));
        Ok(actions)
    }

    fn handle_frame(
        &mut self,
        body: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        limiter: Option<&mut RefusalLimiter>,
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), CoreError> {
        let phase = std::mem::replace(&mut self.phase, SessionPhase::Closed);
        match phase {
            SessionPhase::AwaitMsg2(mut hs) => {
                let (pt, h_pre) = hs.read_msg2_with_pre_payload_hash(body)?;
                let host_hello: HostHello =
                    serde_json::from_slice(&pt).map_err(|err| CoreError::Json(err.to_string()))?;
                if host_hello.proto_version != 1 {
                    return Err(CoreError::UnsupportedVersion(host_hello.proto_version));
                }
                if host_hello.host_id.is_empty() || has_control_chars(&host_hello.host_id) {
                    return Err(CoreError::ProtocolViolation("invalid host_id in HostHello"));
                }
                let host_signing_pub = HybridSigningPublicKey::from_b64url(&host_hello.signing_pub)
                    .map_err(|_| {
                        CoreError::ProtocolViolation("invalid signing_pub in HostHello")
                    })?;

                let target_id = self
                    .target_host_id
                    .as_deref()
                    .ok_or(CoreError::HostKeyUnverified)?;
                if host_hello.host_id != target_id {
                    return Err(CoreError::HostKeyUnverified);
                }

                let peer_static: [u8; 32] =
                    *hs.get_remote_static().ok_or(CoreError::HostKeyUnverified)?;
                if !is_valid_x25519_public_key(&peer_static) {
                    return Err(CoreError::HostKeyUnverified);
                }

                let key_proof = b64url_decode(&host_hello.key_proof)
                    .map_err(|_| CoreError::ProtocolViolation("invalid key_proof in HostHello"))?;
                verify_host_key_proof(&host_signing_pub, &h_pre, &peer_static, &key_proof)?;
                self.presented_rotation.clone_from(&host_hello.rotation);

                let verified = verify_session_host(
                    roster,
                    target_id,
                    &host_hello.rotation,
                    &peer_static,
                    &host_signing_pub,
                    WIRE_VERSION,
                    self.route_expectation.as_deref(),
                )?;
                if verified.rotation_applied {
                    self.applied_rotation = host_hello.rotation;
                }
                self.verified_recovery = verified.recovery_statement.map(Box::new);

                let negotiated_upgrade =
                    negotiate_upgrade_caps(&self.local_upgrade_caps, &host_hello.upgrade);
                self.peer_upgrade_caps = host_hello.upgrade;
                if self.grant_is_held
                    && self.initial_grant.as_ref().is_some_and(|grant| {
                        !roster.may_present_grant(grant, target_id, &self.local_device_id, now_unix)
                    })
                {
                    self.initial_grant = None;
                    self.active_grant = None;
                }
                let hello = SessionHello {
                    device_id: self.local_device_id.clone(),
                    grant: self.initial_grant.clone(),
                    crl_seq: self.initial_crl_seq,
                    groups: self.initial_groups.clone(),
                    route_seq: self.local_route_seq,
                    upgrade: negotiated_upgrade.clone(),
                    group_v2: self.group_v2.local_group_v2,
                    groups_v2: self.group_v2.local_groups_v2.clone(),
                    quorum_grant: self.group_v2.local_quorum_grant.clone(),
                    share_claim: None,
                };
                hello.validate()?;
                let (stream_mode, path_caps) = split_stream_cap(negotiated_upgrade);
                *self.stream = StreamIntake::new(stream_mode);
                self.upgrade_state.set_negotiated(path_caps);
                self.group_v2.state.set_group_v2_supported(
                    hello.group_v2 == Some(true) || hello.groups_v2.is_some(),
                );
                let hello_json = Zeroizing::new(
                    serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))?,
                );
                let msg3 = hs.write_message_vec(&hello_json)?;
                let final_hash = *hs.get_handshake_hash();
                let tx = hs.into_transport_mode()?;

                self.peer_device_id = Some(target_id.to_string());
                self.peer_static_pub = Some(peer_static);
                self.last_rekey_outgoing_ms = now_ms;
                self.phase = SessionPhase::Transport(Box::new(tx));

                actions.push(SessionAction::WriteBytes(encode_frame(&msg3)?));
                actions.push(SessionAction::Established {
                    peer_device_id: target_id.to_string(),
                    peer_static_pub: peer_static,
                    final_handshake_hash: final_hash,
                });
                Ok(())
            }
            SessionPhase::AwaitMsg1(mut hs) => {
                let pt = hs.read_message_vec(body)?;
                if !pt.is_empty() {
                    return Err(CoreError::ProtocolViolation(
                        "msg1 must carry empty payload",
                    ));
                }
                let signer = self
                    .host_key_proof
                    .take()
                    .ok_or(CoreError::NotReady("host key proof signer unavailable"))?;
                let msg2 = hs.write_msg2_with_hash(|h_pre| {
                    #[cfg(any(test, feature = "test-utils"))]
                    let proof = if signer.deterministic {
                        sign_host_key_proof_deterministic(
                            &signer.signing_key,
                            h_pre,
                            &signer.static_pub,
                        )?
                    } else {
                        sign_host_key_proof(&signer.signing_key, h_pre, &signer.static_pub)?
                    };
                    #[cfg(not(any(test, feature = "test-utils")))]
                    let proof =
                        sign_host_key_proof(&signer.signing_key, h_pre, &signer.static_pub)?;
                    let hello = HostHello {
                        host_id: self.local_host_id.clone(),
                        proto_version: 1,
                        signing_pub: self.local_signing_pub.to_b64url(),
                        key_proof: b64url_encode(&proof),
                        rotation: self.local_rotation_chain.clone(),
                        upgrade: self.local_upgrade_caps.clone(),
                    };
                    serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))
                })?;
                actions.push(SessionAction::WriteBytes(encode_frame(&msg2)?));
                self.phase = SessionPhase::AwaitMsg3(hs);
                Ok(())
            }
            SessionPhase::AwaitMsg3(mut hs) => {
                let pt = hs.read_message_vec(body)?;
                let peer_static: [u8; 32] = *hs.get_remote_static().ok_or(
                    CoreError::ProtocolViolation("missing initiator static key in msg3"),
                )?;
                if !is_valid_x25519_public_key(&peer_static) {
                    return Err(CoreError::ProtocolViolation(
                        "invalid or low-order initiator static key",
                    ));
                }
                let hello: SessionHello =
                    serde_json::from_slice(&pt).map_err(|err| CoreError::Json(err.to_string()))?;
                if hello.share_claim.is_some() {
                    return Err(CoreError::ProtocolViolation(
                        "share_claim is disallowed on Wire v1 sessions",
                    ));
                }
                if hello.device_id != device_id(&peer_static) {
                    return Err(CoreError::ProtocolViolation(
                        "SessionHello device_id does not match static key",
                    ));
                }
                if hello
                    .upgrade
                    .iter()
                    .any(|c| !self.local_upgrade_caps.contains(c))
                {
                    return Err(CoreError::ProtocolViolation(
                        "unoffered upgrade capability in session hello",
                    ));
                }
                let mixes_stream = hello.mixes_stream();

                // Floor first: a peer whose floor forbids `0x01` never gets a transport frame.
                let floor = roster.pairing_floor(&peer_static);
                if floor > WIRE_VERSION {
                    return Err(CoreError::VersionDowngrade {
                        peer_min: floor,
                        negotiated: WIRE_VERSION,
                    });
                }
                roster.prune_expired_refusal_notices(now_unix);
                let silent = match roster.resolve_static(&peer_static) {
                    StaticResolution::Active(entry) => {
                        entry.require_static_pin()?;
                        None
                    }
                    StaticResolution::Revoked(entry) => {
                        Some(CoreError::PeerRevoked(entry.device_id.clone()))
                    }
                    StaticResolution::Pending(entry) => {
                        Some(CoreError::PeerPending(entry.device_id.clone()))
                    }
                    StaticResolution::NotFound => {
                        return Err(CoreError::PeerNotFound(device_id(&peer_static)));
                    }
                };
                if let Some(silent) = silent {
                    if hello.groups_v2.is_some() {
                        return Err(silent);
                    }
                    // Keyed on the canonical id so every alias of one key shares a window.
                    let canonical = device_id(&peer_static);
                    let Some(reason) = refusal_decision(
                        self.refusal_mode,
                        roster,
                        &peer_static,
                        &canonical,
                        now_unix,
                        limiter,
                    ) else {
                        return Err(silent);
                    };
                    let mut tx = hs.into_transport_mode()?;
                    let code = reason.close_code();
                    let frame = encrypt_inner(&mut tx, InnerFrameType::Close, &code.to_be_bytes())?;
                    actions.push(SessionAction::WriteBytes(frame));
                    actions.push(SessionAction::Refused {
                        peer_device_id: canonical,
                        code,
                    });
                    return Ok(());
                }
                let peer_entry = roster.lookup_active_by_static(&peer_static)?;
                let canonical_peer_id = peer_entry.device_id.clone();
                let crl = roster.crl(&self.local_host_id);
                if mixes_stream {
                    // Only an admitted peer learns why: everyone else took a branch above.
                    let mut tx = hs.into_transport_mode()?;
                    let code = SessionCloseCode::PROTOCOL_ERROR;
                    let frame = encrypt_inner(
                        &mut tx,
                        InnerFrameType::Close,
                        &close_payload(code, STREAM_EXCLUSIVE),
                    )?;
                    actions.push(SessionAction::WriteBytes(frame));
                    actions.push(SessionAction::CloseTransport {
                        code,
                        reason: STREAM_EXCLUSIVE.to_string(),
                    });
                    return Ok(());
                }

                let mut rejected = None;
                if let Some(grant) = hello.grant {
                    match verify_grant_with_chain(
                        &grant,
                        &canonical_peer_id,
                        &self.local_host_id,
                        now_unix,
                        crl,
                        |issuer| self.lookup_issuer_key(roster, issuer),
                    ) {
                        Ok(()) => self.active_grant = Some(grant),
                        Err(err) => rejected = Some(err.code()),
                    }
                }

                let final_hash = *hs.get_handshake_hash();
                let tx = hs.into_transport_mode()?;

                self.peer_crl_seq = hello.crl_seq;
                self.peer_groups = hello.groups;
                self.peer_route_seq = hello.route_seq;
                self.peer_upgrade_caps = hello.upgrade.clone();
                let (stream_mode, path_caps) = split_stream_cap(hello.upgrade);
                *self.stream = StreamIntake::new(stream_mode);
                self.upgrade_state.set_negotiated(path_caps);
                self.group_v2.state.set_group_v2_supported(
                    hello.group_v2 == Some(true) || hello.groups_v2.is_some(),
                );
                self.group_v2.peer_group_v2 = hello.group_v2;
                self.group_v2.peer_groups_v2 = hello.groups_v2;
                self.group_v2.peer_quorum_grant = hello.quorum_grant;
                if self.group_v2.state.bound_group_id().is_none()
                    && let Some([entry]) = self.group_v2.peer_groups_v2.as_deref()
                {
                    self.group_v2.state.set_group_session_binding(
                        Some(entry.group_id.clone()),
                        None,
                        None,
                    );
                }
                self.peer_device_id = Some(canonical_peer_id.clone());
                self.peer_static_pub = Some(peer_static);
                self.last_rekey_outgoing_ms = now_ms;
                self.phase = SessionPhase::Transport(Box::new(tx));

                actions.push(SessionAction::Established {
                    peer_device_id: canonical_peer_id,
                    peer_static_pub: peer_static,
                    final_handshake_hash: final_hash,
                });
                actions.extend(rejected.map(|reason| SessionAction::GrantRejected { reason }));
                Ok(())
            }
            SessionPhase::Transport(mut tx) => {
                let pt = Zeroizing::new(tx.read_message_vec(body)?);
                let (kind, payload) = decode_inner_frame(&pt)?;
                self.phase = SessionPhase::Transport(tx);

                match kind {
                    InnerFrameType::Data if self.stream_mode() => {
                        let peer = session_peer(
                            self.role,
                            self.target_host_id.as_deref(),
                            self.peer_static_pub.as_ref(),
                        )?;
                        if let Err(close) = receive_stream_data(
                            &mut self.stream,
                            payload.to_vec(),
                            peer,
                            roster,
                            now_unix,
                            self.refusal_mode,
                        ) {
                            self.request_close(close);
                        }
                    }
                    InnerFrameType::Data => actions.push(SessionAction::AppData(payload.to_vec())),
                    InnerFrameType::Grant if self.role == SessionRole::Initiator => {
                        self.receive_delivered_grant(payload, now_unix, roster, actions)?;
                    }
                    InnerFrameType::Grant => {
                        let grant: Grant = serde_json::from_slice(payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = self.authoritative_root_id()?.to_string();
                        let subject = self.incoming_grant_subject()?.to_string();
                        let verdict = verify_grant_with_chain(
                            &grant,
                            &subject,
                            &root_id,
                            now_unix,
                            roster.crl(&root_id),
                            |issuer| self.lookup_issuer_key(roster, issuer),
                        );
                        match verdict {
                            Ok(()) => {
                                self.active_grant = Some(grant.clone());
                                self.latest_delivery = Arc::default();
                                actions.push(SessionAction::GrantUpdated(grant));
                            }
                            Err(err) => {
                                actions.push(SessionAction::GrantRejected { reason: err.code() });
                            }
                        }
                    }
                    InnerFrameType::Revocation => {
                        let crl: RevocationList = serde_json::from_slice(payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = self.authoritative_root_id()?.to_string();
                        // A host with this host's own label: that slot holds the list signed here.
                        if self.role == SessionRole::Initiator && root_id == self.local_host_id {
                            return Ok(());
                        }
                        let root_pub = self
                            .lookup_issuer_key(roster, &root_id)
                            .ok_or_else(|| CoreError::IncompletePin(root_id.clone()))?;
                        let seq = crl.seq;
                        match self.role {
                            SessionRole::Initiator => {
                                if !roster.ingest_received_crl(crl, &root_id, &root_pub)? {
                                    return Ok(());
                                }
                            }
                            // Signed by this host's own key.
                            SessionRole::Responder => {
                                roster.ingest_crl(crl, &root_id, &root_pub)?;
                            }
                        }
                        actions.push(SessionAction::RevocationUpdated {
                            issuer: root_id,
                            seq,
                        });
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| SessionAction::GrantRejected { reason }),
                        );
                    }
                    InnerFrameType::GroupManifest => {
                        let manifest = GroupManifest::from_wire_bytes(payload)?;
                        actions.push(SessionAction::GroupManifestReceived(Box::new(manifest)));
                    }
                    InnerFrameType::GroupRendezvous => {
                        let frame = decode_group_rendezvous_frame(payload)?;
                        self.group_v2
                            .state
                            .check_bound_rendezvous_group(&frame.group_id)?;
                        actions.push(SessionAction::GroupRendezvousReceived(frame));
                    }
                    InnerFrameType::GroupBundle => {
                        if let Some(artifact) =
                            self.group_v2.state.receive_bundle_chunk(payload, now_ms)?
                        {
                            actions.push(SessionAction::GroupBundleReceived(Box::new(artifact)));
                        }
                    }
                    InnerFrameType::GroupEdgeBootstrap => {
                        if let Some(frame) = self.group_v2.state.receive_edge_bootstrap(payload)? {
                            actions.push(SessionAction::GroupEdgeBootstrapReceived(frame));
                        }
                    }
                    InnerFrameType::Rekey => {
                        if let SessionPhase::Transport(ref mut tx_mut) = self.phase {
                            tx_mut.rekey_incoming()?;
                        }
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| SessionAction::GrantRejected { reason }),
                        );
                        actions.push(SessionAction::Rekeyed {
                            direction: RekeyDirection::Incoming,
                        });
                    }
                    InnerFrameType::Ping => {
                        let cookie: [u8; 8] = payload.try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PING must be 8 bytes")
                        })?;
                        if let Some(queue) = self.deferred_pongs.as_mut() {
                            queue.push(u64::from_be_bytes(cookie));
                        } else {
                            let mut reply =
                                self.send_inner(InnerFrameType::Pong, &cookie, now_ms)?;
                            actions.append(&mut reply);
                        }
                    }
                    InnerFrameType::Pong => {
                        let cookie: [u8; 8] = payload.try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PONG must be 8 bytes")
                        })?;
                        actions.push(SessionAction::PongReceived(u64::from_be_bytes(cookie)));
                    }
                    InnerFrameType::Close => {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| {
                            CoreError::InvalidInnerFramePayload("CLOSE reason must be UTF-8")
                        })?;
                        self.phase = SessionPhase::Closed;
                        if self.role == SessionRole::Initiator
                            && RefusalReason::from_close_code(code).is_some()
                        {
                            self.remote_refusal = Some(code);
                        }
                        self.stream
                            .disconnect(StreamError::from_close(code, self.role));
                        actions.push(SessionAction::CloseTransport { code, reason });
                    }
                    InnerFrameType::RouteSet => receive_route_set(
                        self.role,
                        self.local_route_seq.is_some(),
                        payload,
                        &mut self.route_sets,
                    )?,
                    InnerFrameType::PathUpgrade if self.stream_mode() => {
                        self.stream.fail(StreamError::Protocol(STREAM_PATH_UPGRADE));
                        self.request_close(StreamClose {
                            code: SessionCloseCode::PROTOCOL_ERROR,
                            reason: STREAM_PATH_UPGRADE,
                        });
                    }
                    InnerFrameType::PathUpgrade => {
                        let msg = self.upgrade_state.receive(payload)?;
                        actions.push(SessionAction::PathUpgradeReceived(msg));
                    }
                    InnerFrameType::Padding | InnerFrameType::Padded => {
                        return Err(CoreError::UnknownInnerFrameType(kind as u8));
                    }
                }
                Ok(())
            }
            SessionPhase::Init(_) => Err(CoreError::NotReady("initiator must call start() first")),
            SessionPhase::AwaitPreamble(_) => Err(CoreError::NotReady("session preamble missing")),
            SessionPhase::Closed => Err(self.closed_error("session closed")),
        }
    }

    /// Fails when the authenticated peer is no longer an active, unrevoked roster entry, or
    /// when the root revocation list revokes this device or its root.
    pub fn check_peer_active(&self, roster: &Roster) -> Result<(), CoreError> {
        self.ensure_peer_active_in_roster(roster)?;
        let root_id = self.authoritative_root_id()?.to_string();
        let crl = roster.crl(&root_id);
        let local_revoked = crl.is_some_and(|list| {
            list.revoked_devices
                .iter()
                .any(|d| *d == self.local_device_id || *d == root_id)
        });
        if local_revoked {
            return Err(CoreError::PeerRevoked(
                self.peer_device_id
                    .clone()
                    .unwrap_or_else(|| self.local_device_id.clone()),
            ));
        }
        Ok(())
    }

    /// Fails when the peer is no longer admitted. A grant that no longer verifies is dropped and
    /// left for [`Self::take_rejected_grant`]; the session goes on without it.
    fn recheck_authority(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        self.check_peer_active(roster)?;
        self.recheck_grant(now_unix, roster)
    }

    /// The part of [`Self::recheck_authority`] that looks at the grant only.
    fn recheck_grant(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        if let Some(ref grant) = self.active_grant {
            let subject = self.incoming_grant_subject()?;
            let root_id = self.authoritative_root_id()?;
            let crl = roster.crl(root_id);
            let verdict =
                verify_grant_with_chain(grant, subject, root_id, now_unix, crl, |issuer| {
                    self.lookup_issuer_key(roster, issuer)
                });
            if let Err(err) = verdict {
                self.active_grant = None;
                self.latest_delivery = Arc::default();
                self.rejected_grant = Some(err.code());
            }
        }
        Ok(())
    }

    fn ensure_peer_active_in_roster(&self, roster: &Roster) -> Result<(), CoreError> {
        self.session_peer()?.check_active(roster)
    }

    fn authoritative_root_id(&self) -> Result<&str, CoreError> {
        match self.role {
            SessionRole::Responder => Ok(&self.local_host_id),
            SessionRole::Initiator => self
                .target_host_id
                .as_deref()
                .ok_or(CoreError::NotReady("missing target host")),
        }
    }

    fn incoming_grant_subject(&self) -> Result<&str, CoreError> {
        match self.role {
            SessionRole::Responder => self
                .peer_device_id
                .as_deref()
                .ok_or(CoreError::NotReady("missing peer device_id")),
            SessionRole::Initiator => Ok(&self.local_device_id),
        }
    }

    fn lookup_issuer_key(
        &self,
        roster: &Roster,
        issuer_id: &str,
    ) -> Option<HybridSigningPublicKey> {
        if self.role == SessionRole::Responder && issuer_id == self.local_host_id {
            Some(self.local_signing_pub.clone())
        } else {
            roster.lookup_active_signing_key(issuer_id)
        }
    }
}

/// Decides whether a responder refuses the known peer `peer_static` (`peer_id`) at `now_unix`.
///
/// Runs the checks in the spec order: the listener mode, the roster's notice and policy rules
/// ([`Roster::refusal_for_static`]), then the shared limiter, which is charged only when every
/// other check passed. A missing limiter means no refusal. The caller checks the floor first.
pub(crate) fn refusal_decision(
    mode: RefusalMode,
    roster: &Roster,
    peer_static: &[u8; 32],
    peer_id: &str,
    now_unix: u64,
    limiter: Option<&mut RefusalLimiter>,
) -> Option<RefusalReason> {
    if !mode.is_enabled() {
        return None;
    }
    let reason = roster.refusal_for_static(peer_static, now_unix)?;
    limiter?.allow(peer_id, now_unix).then_some(reason)
}

/// Fails closed with [`CoreError::VersionDowngrade`] when `roster` pins `target_host_id` to a
/// `min_wire_version` above Wire v1, before any v1 bytes are emitted.
pub fn check_peer_allows_wire_v1(roster: &Roster, target_host_id: &str) -> Result<(), CoreError> {
    if let Some(entry) = roster.get(target_host_id) {
        let floor = entry
            .min_wire_version
            .max(roster.pairing_floor(&entry.static_pub));
        if floor > WIRE_VERSION {
            return Err(CoreError::VersionDowngrade {
                peer_min: floor,
                negotiated: WIRE_VERSION,
            });
        }
    }
    Ok(())
}

fn build_handshake(
    initiator: bool,
    identity: &EndpointIdentity,
    fixed_ephemeral: Option<[u8; 32]>,
) -> Result<NoiseHfsHandshake, CoreError> {
    let preamble = Preamble::v1(Intent::Session).encode();
    let mut builder = NoiseHfsHandshakeBuilder::new()
        .local_private_key(identity.static_key().secret_bytes())
        .prologue(&preamble);
    if let Some(eph) = fixed_ephemeral {
        builder = builder.fixed_ephemeral_for_testing_only(eph);
    }
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
}

fn session_peer<'a>(
    role: SessionRole,
    target_host_id: Option<&'a str>,
    peer_static_pub: Option<&'a [u8; 32]>,
) -> Result<SessionPeer<'a>, CoreError> {
    match role {
        SessionRole::Responder => peer_static_pub
            .map(SessionPeer::Device)
            .ok_or(CoreError::NotReady("peer static missing")),
        SessionRole::Initiator => target_host_id
            .map(SessionPeer::Host)
            .ok_or(CoreError::NotReady("target host missing")),
    }
}

/// The payload of a `0x07 CLOSE` frame.
pub(crate) fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());
    payload
}

fn encrypt_encoded_inner(tx: &mut NoiseTransport, inner: &[u8]) -> Result<Vec<u8>, CoreError> {
    let ct = tx.write_message_vec(inner)?;
    encode_frame(&ct)
}

fn encrypt_inner(
    tx: &mut NoiseTransport,
    kind: InnerFrameType,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let inner = Zeroizing::new(encode_inner_frame(kind, payload)?);
    encrypt_encoded_inner(tx, &inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningKeypair, StaticKeypair};

    #[test]
    fn close_code_registry_matches_spec() {
        assert_eq!(SessionCloseCode::PEER_REVOKED, 4001);
        assert_eq!(SessionCloseCode::PEER_PENDING, 4004);
        assert_eq!(SessionCloseCode::INTERNAL_ERROR, 1011);
        assert_eq!(SessionCloseCode::REVOKED, SessionCloseCode::PEER_REVOKED);
        assert_eq!(SessionCloseCode::GRANT_EXPIRED, 4002);
        assert_eq!(SessionCloseCode::KEY_UNVERIFIED, 4003);
    }

    fn established_pair() -> (SessionMachine, SessionMachine) {
        established_pair_with(None)
    }

    fn established_pair_with(route_seq: Option<u64>) -> (SessionMachine, SessionMachine) {
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        );
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x53; 32]),
            SigningKeypair::from_seed([0x54; 32]),
        );
        let mut host_roster = Roster::new();
        host_roster
            .record_pending_pair(
                *cli.static_key().public_bytes(),
                None,
                "Cli".to_string(),
                "cli".to_string(),
                "abcd".to_string(),
            )
            .unwrap();
        host_roster
            .confirm_peer(&cli.device_id(), Some("abcd"))
            .unwrap();

        let mut cli_roster = Roster::new();
        cli_roster
            .insert_pinned_host(
                host.host_id().to_string(),
                "Host".to_string(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();

        let mut init = SessionMachine::new_initiator(&cli, host.host_id(), None, Some(7), None)
            .unwrap()
            .with_route_seq(route_seq)
            .unwrap();
        let mut resp = SessionMachine::new_responder(&host, None).unwrap();

        let mut m1 = Vec::new();
        for a in init.start().unwrap() {
            if let SessionAction::WriteBytes(b) = a {
                m1.extend_from_slice(&b);
            }
        }
        let mut m2 = Vec::new();
        for a in resp
            .feed_bytes(&m1, 1_795_564_800, 1, &mut host_roster)
            .unwrap()
        {
            if let SessionAction::WriteBytes(b) = a {
                m2.extend_from_slice(&b);
            }
        }
        let mut m3 = Vec::new();
        for a in init
            .feed_bytes(&m2, 1_795_564_800, 2, &mut cli_roster)
            .unwrap()
        {
            if let SessionAction::WriteBytes(b) = a {
                m3.extend_from_slice(&b);
            }
        }
        resp.feed_bytes(&m3, 1_795_564_800, 3, &mut host_roster)
            .unwrap();
        (init, resp)
    }

    fn host_identity() -> EndpointIdentity {
        EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        )
    }

    fn route_set_payload(seq: u64) -> Vec<u8> {
        RouteSet::sign(
            &host_identity(),
            seq,
            1_795_564_800,
            vec!["direct:192.168.1.20:9100".into()],
        )
        .unwrap()
        .encode()
    }

    fn malformed_route_sets() -> [Vec<u8>; 2] {
        let mut trailing = route_set_payload(1);
        trailing.push(0);
        [vec![0; crate::routes::MIN_ROUTE_SET_PAYLOAD - 1], trailing]
    }

    /// Encrypts a raw inner frame from `m`, bypassing the send-side checks.
    fn raw_frame(m: &mut SessionMachine, kind: InnerFrameType, payload: &[u8]) -> Vec<u8> {
        let SessionPhase::Transport(ref mut tx) = m.phase else {
            panic!("not established");
        };
        encrypt_inner(tx, kind, payload).unwrap()
    }

    fn feed(m: &mut SessionMachine, bytes: &[u8]) -> Result<Vec<SessionAction>, CoreError> {
        m.feed_bytes(bytes, 1_795_564_800, 10, &mut Roster::new())
    }

    #[test]
    fn a_grant_is_checked_for_received_input_after_the_close() {
        const NOW: u64 = 1_795_564_800;
        let host = host_identity();
        let key = |seed| StaticKeypair::from_scalar([seed; 32]);
        let cli = EndpointIdentity::from_keys(key(0x53), SigningKeypair::from_seed([0x54; 32]));
        let delegate =
            EndpointIdentity::from_keys(key(0x55), SigningKeypair::from_seed([0x56; 32]));
        let mut roster = Roster::new();
        for peer in [&cli, &delegate] {
            roster
                .record_pending_pair(
                    *peer.static_key().public_bytes(),
                    Some(peer.signing_key().public_key().clone()),
                    "Peer".into(),
                    "cli".into(),
                    "sas".into(),
                )
                .unwrap();
            roster.confirm_peer(&peer.device_id(), Some("sas")).unwrap();
        }
        let parent = roster
            .mint_grant(
                &host,
                &delegate.device_id(),
                vec!["pair.mint".into(), "notes.sync".into()],
                NOW,
                NOW + 600,
                [4; 16],
            )
            .unwrap();
        let child = crate::grants::sign_grant(
            crate::grants::GrantUnsigned {
                issuer: delegate.host_id().to_string(),
                subject: cli.device_id(),
                caps: vec!["notes.sync".into()],
                nonce: crate::crypto::b64url_encode(&[5; 16]),
                delegated_from: vec![parent.clone()],
                ..parent.unsigned()
            },
            delegate.signing_key(),
        )
        .unwrap();

        let (_, mut session) = established_pair();
        session.mark_closed();
        let check = |session: &SessionMachine, cap, now, roster: &Roster| {
            session
                .check_grant_for_received_input(cap, now, roster)
                .is_ok()
        };
        assert!(!check(&session, "notes.sync", NOW, &roster), "no grant");
        session.active_grant = Some(child);
        assert!(session.authorize("notes.sync", NOW, &roster).0.is_err());
        assert!(check(&session, "notes.sync", NOW, &roster));
        assert!(!check(&session, "pair.mint", NOW, &roster));
        assert!(!check(&session, "notes.sync", NOW + 100_000, &roster));
        roster.revoke_nonce(&host, &parent.nonce, NOW).unwrap();
        assert!(!check(&session, "notes.sync", NOW, &roster), "revoked");
    }

    #[test]
    fn a_grant_that_is_not_json_still_ends_the_initiator_session() {
        let (mut init, mut resp) = established_pair();
        let frame = raw_frame(&mut resp, InnerFrameType::Grant, b"{");
        assert!(matches!(feed(&mut init, &frame), Err(CoreError::Json(_))));
    }

    #[test]
    fn route_set_negotiation_send_and_queue() {
        let (mut init, mut resp) = established_pair_with(Some(3));
        assert_eq!(resp.peer_route_seq(), Some(3));
        for seq in 1..=5 {
            let mut wire = Vec::new();
            for a in resp.send_route_set(&route_set_payload(seq), 10).unwrap() {
                if let SessionAction::WriteBytes(b) = a {
                    wire.extend_from_slice(&b);
                }
            }
            assert_eq!(feed(&mut init, &wire), Ok(vec![]));
        }
        let seqs: Vec<u64> = init.take_route_sets().iter().map(|r| r.seq).collect();
        assert_eq!(seqs, vec![2, 3, 4, 5]);
        assert!(init.take_route_sets().is_empty());
        assert!(init.is_established());
        assert!(matches!(
            init.send_route_set(&route_set_payload(1), 10),
            Err(CoreError::NotReady(_))
        ));
        assert_eq!(
            resp.send_route_set(&[0; 8], 10),
            Err(CoreError::InvalidInnerFramePayload("route set"))
        );
        assert!(resp.is_established());

        let (_init, mut plain_resp) = established_pair();
        assert_eq!(plain_resp.peer_route_seq(), None);
        assert!(matches!(
            plain_resp.send_route_set(&route_set_payload(1), 10),
            Err(CoreError::NotReady(_))
        ));
    }

    #[test]
    fn negotiated_malformed_route_set_closes() {
        for payload in malformed_route_sets() {
            let (mut init, mut resp) = established_pair_with(Some(0));
            let wire = raw_frame(&mut resp, InnerFrameType::RouteSet, &payload);
            assert_eq!(
                feed(&mut init, &wire),
                Err(CoreError::InvalidInnerFramePayload("route set"))
            );
            assert!(init.is_closed());
        }
    }

    #[test]
    fn unnegotiated_initiator_drops_route_sets_unparsed() {
        let (mut init, mut resp) = established_pair();
        let [short, trailing] = malformed_route_sets();
        for payload in [route_set_payload(1), short, trailing] {
            let wire = raw_frame(&mut resp, InnerFrameType::RouteSet, &payload);
            assert_eq!(feed(&mut init, &wire), Ok(vec![]));
            assert!(init.is_established());
        }
        assert!(init.take_route_sets().is_empty());
        let wire = raw_frame(&mut resp, InnerFrameType::Data, b"open");
        assert_eq!(
            feed(&mut init, &wire),
            Ok(vec![SessionAction::AppData(b"open".to_vec())])
        );
    }

    #[test]
    fn responder_closes_on_route_set() {
        let [short, _] = malformed_route_sets();
        for payload in [route_set_payload(1), short] {
            let (mut init, mut resp) = established_pair_with(Some(0));
            let wire = raw_frame(&mut init, InnerFrameType::RouteSet, &payload);
            assert_eq!(
                feed(&mut resp, &wire),
                Err(CoreError::InvalidInnerFramePayload(
                    "route set from initiator"
                ))
            );
            assert!(resp.is_closed());
        }
    }

    #[test]
    fn responder_records_peer_crl_seq_from_session_hello() {
        let (_init, resp) = established_pair();
        assert_eq!(resp.peer_crl_seq(), Some(7));
    }

    #[test]
    fn send_close_rejects_oversized_reason_without_closing_session() {
        let (mut init, _resp) = established_pair();
        let oversized = "x".repeat(crate::wire::MAX_APP_DATA_LEN);
        assert!(matches!(
            init.send_close(1000, &oversized),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(init.is_established());
        assert!(!init.is_closed());
        let actions = init.send_close(1000, "ok").expect("subsequent valid close");
        assert!(init.is_closed());
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, SessionAction::WriteBytes(_)))
        );
    }

    #[test]
    fn priv04_preflight_rejects_v2_floor_before_any_v1_bytes() {
        use crate::wire::WIRE_VERSION_V2;

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x61; 32]),
            SigningKeypair::from_seed([0x62; 32]),
        )
        .with_host_id("host-floor");
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x63; 32]),
            SigningKeypair::from_seed([0x64; 32]),
        );
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "host-floor".to_string(),
                "Host".to_string(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        assert_eq!(check_peer_allows_wire_v1(&roster, "host-floor"), Ok(()));
        assert_eq!(check_peer_allows_wire_v1(&roster, "unknown-host"), Ok(()));
        assert!(
            SessionMachine::new_initiator_with_roster(
                &cli,
                "host-floor",
                None,
                None,
                None,
                &roster
            )
            .is_ok()
        );

        roster
            .set_peer_min_wire_version("host-floor", WIRE_VERSION_V2)
            .unwrap();
        let expected = CoreError::VersionDowngrade {
            peer_min: WIRE_VERSION_V2,
            negotiated: WIRE_VERSION,
        };
        assert_eq!(
            check_peer_allows_wire_v1(&roster, "host-floor"),
            Err(expected.clone())
        );
        assert_eq!(
            SessionMachine::new_initiator_with_roster(
                &cli,
                "host-floor",
                None,
                None,
                None,
                &roster
            )
            .err(),
            Some(expected.clone())
        );

        // A sibling alias pinning the same static key inherits the stricter floor.
        roster
            .insert_pinned_host(
                "host-floor-alias".to_string(),
                "Alias".to_string(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        assert_eq!(
            check_peer_allows_wire_v1(&roster, "host-floor-alias"),
            Err(expected)
        );
    }
}
