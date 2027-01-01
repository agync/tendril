//! Peer roster state machine, pin verification, minting, rotation, and CRL tracking.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    HybridSigningPublicKey, b64url_decode_array, b64url_encode, device_id, fingerprint_device,
    has_control_chars, is_valid_x25519_public_key,
};
use crate::error::{CoreError, RefusalReason};
use crate::grants::{
    Capability, Grant, GrantUnsigned, RevocationList, RevocationListUnsigned, check_delivered_size,
    check_minted_path, sign_crl, sign_grant, verify_crl_signature, verify_grant_signature,
    verify_grant_with_chain,
};
use crate::identity::{
    EndpointIdentity, RotationRecord, format_rfc3339_utc, is_valid_host_id, parse_rfc3339_utc,
    verify_rotation_chain,
};
use crate::identity::{detect_rotation_fork, verify_rotation_record};
use crate::pairing::{
    AnnouncedRouteSet, LocalRouteState, MAX_PAIRING_ENDPOINT_HINT_LEN, PersistPlan, RoutePolicy,
    VerifiedRouteStatement, announce_rank, is_ipc_hint, is_v2_p2p_hint, is_v2_relay_hint,
    is_valid_pairing_endpoint_hint, provider_of_valid_hint,
};
use crate::policy::ProviderId;
use crate::routes::{MAX_ROUTE_SEQ, RouteSet};
use crate::share::ShareTable;
use crate::tracked::Tracked;
use crate::wire::{WIRE_VERSION, WIRE_VERSION_V2};

/// A held grant with less than this left before `not_after` is not presented, to cover small
/// clock differences.
const HELD_GRANT_MARGIN_SECS: u64 = 60;

/// How many grants minted for one peer its entry keeps. Nothing decides by them, and a client that
/// keeps no grant is granted one on every connect.
const MAX_MINTED_COPIES: usize = 8;

/// The root link of `grant`'s delegation chain.
fn root_link(grant: &Grant) -> &Grant {
    grant.delegated_from.first().map_or(grant, root_link)
}

/// `true` for a grant the host of `entry`, stored under `host_id`, issued to this device and
/// this endpoint therefore holds. A grant minted for the peer of that entry names `host_id` as
/// its subject. A host whose id equals `local_device_id` makes the two read the same, and then
/// only the host's signature makes a grant a held one.
fn is_held_from(entry: &RosterEntry, grant: &Grant, host_id: &str, local_device_id: &str) -> bool {
    let root = root_link(grant);
    grant.subject == local_device_id
        && root.issuer == host_id
        && (host_id != local_device_id
            || entry
                .signing_pub
                .as_ref()
                .is_some_and(|key| verify_grant_signature(root, key).is_ok()))
}

fn default_min_wire_version() -> u8 {
    WIRE_VERSION
}

fn deserialize_min_wire_version<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let v = u8::deserialize(deserializer)?;
    if v != WIRE_VERSION && v != WIRE_VERSION_V2 {
        return Err(serde::de::Error::custom(format!(
            "unsupported min_wire_version {v}; expected 1 or 2"
        )));
    }
    Ok(v)
}

/// Zeroizing, debug-redacted v2 shared secrets persisted per paired peer.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct V2PeerSecrets {
    reconnect_secret: [u8; 32],
    mailbox_secret: [u8; 32],
}

impl V2PeerSecrets {
    /// Constructs a [`V2PeerSecrets`] pair from 32-byte reconnect and mailbox secrets.
    #[must_use]
    pub const fn new(reconnect_secret: [u8; 32], mailbox_secret: [u8; 32]) -> Self {
        Self {
            reconnect_secret,
            mailbox_secret,
        }
    }

    /// Returns the 32-byte pseudonymous reconnect secret.
    #[must_use]
    pub const fn reconnect_secret(&self) -> &[u8; 32] {
        &self.reconnect_secret
    }

    /// Returns the 32-byte blinded relay mailbox secret.
    #[must_use]
    pub const fn mailbox_secret(&self) -> &[u8; 32] {
        &self.mailbox_secret
    }
}

impl PartialEq for V2PeerSecrets {
    fn eq(&self, other: &Self) -> bool {
        bool::from(
            self.reconnect_secret.ct_eq(&other.reconnect_secret)
                & self.mailbox_secret.ct_eq(&other.mailbox_secret),
        )
    }
}

impl Eq for V2PeerSecrets {}

impl fmt::Debug for V2PeerSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2PeerSecrets")
            .field("reconnect_secret", &"<redacted>")
            .field("mailbox_secret", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct V2PeerSecretsSerde {
    reconnect_secret: String,
    mailbox_secret: String,
}

impl Serialize for V2PeerSecrets {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let repr = V2PeerSecretsSerde {
            reconnect_secret: b64url_encode(&self.reconnect_secret),
            mailbox_secret: b64url_encode(&self.mailbox_secret),
        };
        repr.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V2PeerSecrets {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = V2PeerSecretsSerde::deserialize(deserializer)?;
        let reconnect_secret = Zeroizing::new(
            b64url_decode_array::<32>(&repr.reconnect_secret).map_err(serde::de::Error::custom)?,
        );
        let mailbox_secret = Zeroizing::new(
            b64url_decode_array::<32>(&repr.mailbox_secret).map_err(serde::de::Error::custom)?,
        );
        Ok(Self {
            reconnect_secret: *reconnect_secret,
            mailbox_secret: *mailbox_secret,
        })
    }
}

/// Lifecycle state of a peer entry on a Tendril endpoint roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerState {
    Pending,
    Active,
    Revoked,
}

/// Default lifetime of a refusal notice recorded at revocation: 30 days.
pub const DEFAULT_REVOKED_NOTICE_TTL_SECS: u64 = 2_592_000;

/// Whether and how long a host tells known peers that it refuses them
/// (`spec/pairing-v1.md` Section 5.1). Stored and sealed with the [`Roster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RefusalPolicy {
    /// Refuse `Pending` peers with `4004 peer_pending`.
    pub pending: bool,
    /// Lifetime of a notice recorded at revocation. `0` records none.
    pub revoked_notice_ttl_secs: u64,
}

impl Default for RefusalPolicy {
    fn default() -> Self {
        Self {
            pending: true,
            revoked_notice_ttl_secs: DEFAULT_REVOKED_NOTICE_TTL_SECS,
        }
    }
}

impl RefusalPolicy {
    /// Returns `true` when revocations may record refusal notices.
    #[must_use]
    pub const fn revoked_notices_enabled(&self) -> bool {
        self.revoked_notice_ttl_secs != 0
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A revoked peer's former `reconnect_secret`, kept only to verify its Wire v2 `msg1` and seal
/// a refusal (`spec/wire-v2.md` Section 3.1.1).
///
/// Zeroized on drop and redacted in `Debug`. It has no public constructor and no public
/// accessor, so it can never authenticate a session or leave the core:
///
/// ```compile_fail
/// fn leak(n: &tendril_core::roster::RefusalNotice) -> [u8; 32] {
///     *n.secret().unwrap().expose()
/// }
/// ```
///
/// ```compile_fail
/// fn leak(s: &tendril_core::roster::RefusalSecret) -> [u8; 32] {
///     s.0
/// }
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RefusalSecret([u8; 32]);

impl RefusalSecret {
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for RefusalSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for RefusalSecret {}

impl fmt::Debug for RefusalSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefusalSecret(<redacted>)")
    }
}

impl Serialize for RefusalSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Zeroizing::new(b64url_encode(&self.0)).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RefusalSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = Zeroizing::new(String::deserialize(deserializer)?);
        let bytes =
            Zeroizing::new(b64url_decode_array::<32>(&repr).map_err(serde::de::Error::custom)?);
        Ok(Self(*bytes))
    }
}

/// A refusal notice on a `Revoked` entry (`spec/pairing-v1.md` Section 5.1).
///
/// The notice is live while `now_unix < until_unix`. A notice compiles fine to inspect:
///
/// ```
/// fn live(n: &tendril_core::roster::RefusalNotice, now: u64) -> bool {
///     n.is_live(now) && n.until_unix() > now
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalNotice {
    until_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<RefusalSecret>,
}

impl RefusalNotice {
    /// Unix second at which the notice stops being live.
    #[must_use]
    pub const fn until_unix(&self) -> u64 {
        self.until_unix
    }

    /// Returns `true` while `now_unix < until_unix`.
    #[must_use]
    pub const fn is_live(&self, now_unix: u64) -> bool {
        now_unix < self.until_unix
    }

    /// Returns `true` when the notice holds a Wire v2 refusal secret.
    #[must_use]
    pub const fn has_secret(&self) -> bool {
        self.secret.is_some()
    }

    pub(crate) const fn secret(&self) -> Option<&RefusalSecret> {
        self.secret.as_ref()
    }
}

/// How a peer static key resolves on a responder (`spec/wire-v1.md` Section 3.3 step 3).
///
/// "Revoked wins" across every entry holding the key, so roster key order never decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticResolution<'a> {
    /// An `Active` entry, not revoked by a stored CRL or a revoked signing sibling.
    Active(&'a RosterEntry),
    /// No entry is active or revoked, and an entry is `Pending`.
    Pending(&'a RosterEntry),
    /// An entry is `Revoked`, or an `Active` entry is revoked by a CRL or a revoked sibling.
    Revoked(&'a RosterEntry),
    /// No entry holds the key.
    NotFound,
}

/// Authenticated local provenance of a [`RosterEntry`]. Never populated from wire `PairClaim.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EntryOrigin {
    /// Created locally by pinning or pairing with a remote host as initiator.
    HostPin,
    /// Created locally by accepting an inbound device pairing or enrollment as host.
    InboundPeer,
    /// Entry holds both initiator-side host pin state and host-side peer/grant authority.
    Both,
}

impl EntryOrigin {
    const fn with_host_pin(existing: Option<Self>) -> Option<Self> {
        match existing {
            Some(Self::InboundPeer | Self::Both) => Some(Self::Both),
            Some(Self::HostPin) => Some(Self::HostPin),
            None => None,
        }
    }

    const fn with_inbound(existing: Option<Self>) -> Self {
        match existing {
            Some(Self::HostPin | Self::Both) => Self::Both,
            Some(Self::InboundPeer) | None => Self::InboundPeer,
        }
    }
}

/// Persistent trust state for one paired peer or pinned host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    pub device_id: String,
    pub name: String,
    pub kind: String,
    pub static_pub: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_pub: Option<HybridSigningPublicKey>,
    pub rotation_seq: u64,
    pub state: PeerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_pairing_sas: Option<String>,
    /// A meeting pairing recorded this `Pending` entry (`spec/pairing-v1.md` Section 5): the
    /// confirmation MUST present a SAS that matches the recorded one, so neither a missing SAS
    /// argument nor [`Roster::confirm_peer_without_sas`] can promote it. Cleared when the entry
    /// becomes `Active`, and never set on an entry that stays `Active`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sas_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_hints: Vec<String>,
    #[serde(
        default = "default_min_wire_version",
        deserialize_with = "deserialize_min_wire_version"
    )]
    pub min_wire_version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2_secrets: Option<V2PeerSecrets>,
    /// Day-2 routes, unique per `(hint, source)`. Legacy `relay_hints` are never dialed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<StoredRoute>,
    /// Freshness of the `signed` routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_meta: Option<RouteMeta>,
    /// The `signed` hints an explicit approval wrote; only these are protected from
    /// equal-sequence displacement while `route_meta.origin` is `Approved`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approved_signed: Vec<String>,
    /// Refusal notice of a `Revoked` entry (`spec/pairing-v1.md` Section 5.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refusal: Option<RefusalNotice>,
    /// Authenticated local provenance of this entry (absent on pre-0.8.1 rosters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<EntryOrigin>,
    /// Sequence number at which a verified rotation fork revoked this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotation_fork_seq: Option<u64>,
    /// Unix seconds when this inbound pairing entry was recorded as `Pending` (absent on legacy
    /// rosters or entries created without a clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<u64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl RosterEntry {
    /// Applies the `spec/pairing-v1.md` Section 5.1 notice rules for a revocation of this entry
    /// at `notify_at` (`None` for a silent revocation). Call before changing `state`.
    fn apply_revocation_notice(&mut self, policy: RefusalPolicy, notify_at: Option<u64>) {
        if self.state == PeerState::Revoked {
            if notify_at.is_none() {
                self.refusal = None;
            }
            return;
        }
        self.refusal = match notify_at {
            Some(now_unix) if policy.revoked_notices_enabled() => Some(RefusalNotice {
                until_unix: now_unix.saturating_add(policy.revoked_notice_ttl_secs),
                secret: self
                    .v2_secrets
                    .as_ref()
                    .map(|s| RefusalSecret(*s.reconnect_secret())),
            }),
            _ => None,
        };
    }

    /// The refusal notice recorded when this entry was revoked, if any.
    #[must_use]
    pub const fn refusal_notice(&self) -> Option<&RefusalNotice> {
        self.refusal.as_ref()
    }

    /// The rotation sequence at which a verified fork revoked this entry, if any.
    #[must_use]
    pub const fn rotation_fork_seq(&self) -> Option<u64> {
        self.rotation_fork_seq
    }

    /// Confirms this entry pins a valid full-order X25519 static public key.
    pub fn require_static_pin(&self) -> Result<[u8; 32], CoreError> {
        if !is_valid_x25519_public_key(&self.static_pub) {
            return Err(CoreError::IncompletePin(self.device_id.clone()));
        }
        Ok(self.static_pub)
    }

    /// Confirms both X25519 `static_pub` and hybrid `signing_pub` pins are present and valid.
    pub fn require_complete_pin(&self) -> Result<([u8; 32], HybridSigningPublicKey), CoreError> {
        let static_pub = self.require_static_pin()?;
        let Some(signing_pub) = self.signing_pub.clone() else {
            return Err(CoreError::IncompletePin(self.device_id.clone()));
        };
        Ok((static_pub, signing_pub))
    }
}

impl RosterEntry {
    /// Hints of the stored routes from `source`, in stored order.
    pub fn routes_from(&self, source: RouteSource) -> impl Iterator<Item = &str> {
        self.routes
            .iter()
            .filter(move |r| r.source == source)
            .map(|r| r.hint.as_str())
    }

    /// The `SessionHello.route_seq` a client sends to this host under `policy`.
    ///
    /// `None` unless the policy is `AllSigned` and the entry holds `route_meta`. The stored
    /// sequence for `Session` and `Approved` metadata, `0` for metadata from a URI.
    #[must_use]
    pub fn hello_route_seq(&self, policy: RoutePolicy) -> Option<u64> {
        if policy != RoutePolicy::AllSigned {
            return None;
        }
        self.route_meta.map(|m| match m.origin {
            RouteOrigin::Session | RouteOrigin::Approved => m.seq,
            RouteOrigin::Uri => 0,
        })
    }

    fn hints_from(&self, source: RouteSource) -> Vec<String> {
        self.routes_from(source).map(str::to_owned).collect()
    }

    /// The explicitly approved `signed` hints protected at an equal sequence.
    #[must_use]
    pub fn approved_signed_routes(&self) -> &[String] {
        &self.approved_signed
    }

    /// Replaces the `signed` routes with a set that was not explicitly approved.
    fn replace_signed_unapproved(&mut self, hints: Vec<String>) {
        self.approved_signed.clear();
        self.replace_source(RouteSource::Signed, hints);
    }

    fn replace_source(&mut self, source: RouteSource, hints: Vec<String>) {
        self.routes.retain(|r| r.source != source);
        for hint in hints {
            if !self.has_route(&hint, source) {
                self.routes.push(StoredRoute { hint, source });
            }
        }
    }

    fn has_route(&self, hint: &str, source: RouteSource) -> bool {
        self.routes
            .iter()
            .any(|r| r.source == source && r.hint == hint)
    }
}

/// Who authorized a stored route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSource {
    /// Typed by the local operator or developer.
    Operator,
    /// Listed in a verified host route statement or route set, including the route set of an
    /// M2M enrolment reply.
    Signed,
    /// The route that carried an unsigned pairing commit, kept on opt-in, or the explicit
    /// operator endpoint that carried an M2M enrolment.
    Committed,
}

impl RouteSource {
    /// Snake-case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Signed => "signed",
            Self::Committed => "committed",
        }
    }

    const fn cap(self) -> usize {
        match self {
            Self::Operator => MAX_OPERATOR_ROUTES,
            Self::Signed => MAX_SIGNED_ROUTES,
            Self::Committed => MAX_COMMITTED_ROUTES,
        }
    }
}

/// One persisted Day-2 route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRoute {
    pub hint: String,
    pub source: RouteSource,
}

/// Where the current `signed` routes came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteOrigin {
    /// A signed pairing URI.
    Uri,
    /// A `0x0C ROUTE_SET` announcement.
    Session,
    /// An explicitly approved stale or equal-sequence URI.
    Approved,
}

/// High-water mark of the `signed` routes. `seq` never decreases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMeta {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    pub origin: RouteOrigin,
}

/// Maximum `operator` routes per peer.
pub const MAX_OPERATOR_ROUTES: usize = 6;
/// Maximum `signed` routes per peer.
pub const MAX_SIGNED_ROUTES: usize = 6;
/// Maximum `committed` routes per peer.
pub const MAX_COMMITTED_ROUTES: usize = 1;
/// Maximum stored routes per peer across all sources.
pub const MAX_STORED_ROUTES: usize = MAX_OPERATOR_ROUTES + MAX_SIGNED_ROUTES + MAX_COMMITTED_ROUTES;

/// A normalized operator endpoint for [`Roster::set_routes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorEndpoint {
    /// Normalized hint, persisted as an `operator` route.
    pub hint: String,
    /// Ed25519 relay mailbox key from a `URL#key` input; checked against the pin, never stored.
    pub relay_key: Option<[u8; 32]>,
}

/// Result of [`Roster::merge_pair_plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairMergeOutcome {
    /// Plan routes stored after the merge.
    pub persisted: Vec<StoredRoute>,
    /// `stale_route_seq` when the plan's `rq` was below the high-water mark, else the plan's
    /// own reason.
    pub reason: Option<&'static str>,
}

/// Why [`Roster::apply_route_announcement`] ignored a route set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteSetIgnored {
    PeerInactive,
    KeyMismatch,
    BadSignature,
    FutureIssuedAt,
    StaleSeq,
}

impl RouteSetIgnored {
    /// Snake-case reason recorded as `route_set_ignored{reason}`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerInactive => "peer_inactive",
            Self::KeyMismatch => "key_mismatch",
            Self::BadSignature => "bad_signature",
            Self::FutureIssuedAt => "future_issued_at",
            Self::StaleSeq => "stale_seq",
        }
    }
}

/// Result of [`Roster::apply_route_announcement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteSetOutcome {
    /// The set replaced the `signed` routes.
    Applied {
        added: Vec<String>,
        removed: Vec<String>,
    },
    Ignored(RouteSetIgnored),
}

/// Largest accepted `issued_at` lead over the local clock (clock-skew bound, not replay).
pub const MAX_ROUTE_SET_FUTURE_SECS: u64 = 86_400;

/// The pinned keys of one entry when a Day-2 connect started, taken by [`Roster::pin_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinSnapshot {
    peer_id: String,
    static_pub: [u8; 32],
    signing_pub: HybridSigningPublicKey,
    rotation_seq: u64,
    min_wire_version: u8,
    route_meta: Option<RouteMeta>,
}

impl PinSnapshot {
    /// The roster key this snapshot was taken of.
    #[must_use]
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    #[must_use]
    pub const fn static_pub(&self) -> &[u8; 32] {
        &self.static_pub
    }

    #[must_use]
    pub const fn signing_pub(&self) -> &HybridSigningPublicKey {
        &self.signing_pub
    }

    #[must_use]
    pub const fn rotation_seq(&self) -> u64 {
        self.rotation_seq
    }

    #[must_use]
    pub const fn min_wire_version(&self) -> u8 {
        self.min_wire_version
    }

    #[must_use]
    pub const fn route_meta(&self) -> Option<RouteMeta> {
        self.route_meta
    }
}

fn invalid_route(msg: &str) -> CoreError {
    CoreError::InvalidPairingUri(msg.to_owned())
}

/// Validation of one route for `entry`.
fn validate_route(hint: &str, source: RouteSource, entry: &RosterEntry) -> Result<(), CoreError> {
    if hint.len() > MAX_PAIRING_ENDPOINT_HINT_LEN
        || hint.contains('#')
        || !is_valid_pairing_endpoint_hint(hint)
    {
        return Err(invalid_route("invalid route hint"));
    }
    if is_ipc_hint(hint) && source != RouteSource::Operator {
        return Err(invalid_route("IPC routes are operator-only"));
    }
    if is_v2_relay_hint(hint) {
        match source {
            RouteSource::Committed => {
                return Err(invalid_route("/v2/relay cannot be a committed route"));
            }
            RouteSource::Operator if entry.v2_secrets.is_none() => {
                return Err(invalid_route(
                    "/v2/relay route needs a Wire v2 pairing with this peer",
                ));
            }
            _ => {}
        }
    }
    if is_v2_p2p_hint(hint) {
        match source {
            RouteSource::Committed => {
                return Err(invalid_route("iroh://v2 cannot be a committed route"));
            }
            RouteSource::Operator if entry.v2_secrets.is_none() => {
                return Err(invalid_route(
                    "iroh://v2 route needs a Wire v2 pairing with this peer",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates, deduplicates and caps a full replacement list for one source.
fn checked_source_list(
    hints: impl IntoIterator<Item = String>,
    source: RouteSource,
    entry: &RosterEntry,
) -> Result<Vec<String>, CoreError> {
    let mut out: Vec<String> = Vec::new();
    for hint in hints {
        validate_route(&hint, source, entry)?;
        if !out.contains(&hint) {
            out.push(hint);
        }
    }
    if out.len() > source.cap() {
        return Err(CoreError::InvalidPairingUri(format!(
            "at most {} {} routes",
            source.cap(),
            source.as_str()
        )));
    }
    Ok(out)
}

/// Applies the route caps to an equal-sequence union: `protected` routes are always kept, then the
/// best-ranked of `others` while two per provider and six in total allow.
fn cap_signed_union(protected: Vec<String>, others: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut per_provider: BTreeMap<ProviderId, usize> = BTreeMap::new();
    for hint in protected {
        if out.len() < MAX_SIGNED_ROUTES && !out.contains(&hint) {
            *per_provider
                .entry(provider_of_valid_hint(&hint))
                .or_default() += 1;
            out.push(hint);
        }
    }
    let mut ranked: Vec<(usize, String)> = others.into_iter().enumerate().collect();
    ranked.sort_by_key(|(i, h)| (announce_rank(h), *i));
    for (_, hint) in ranked {
        if out.len() >= MAX_SIGNED_ROUTES {
            break;
        }
        if out.contains(&hint) {
            continue;
        }
        let count = per_provider
            .entry(provider_of_valid_hint(&hint))
            .or_default();
        if *count >= MAX_ANNOUNCED_PER_PROVIDER {
            continue;
        }
        *count += 1;
        out.push(hint);
    }
    out
}

const MAX_ANNOUNCED_PER_PROVIDER: usize = crate::pairing::MAX_ANNOUNCED_HINTS_PER_PROVIDER;

pub(crate) fn signing_keys_share_identity(
    a: &HybridSigningPublicKey,
    b: &HybridSigningPublicKey,
) -> bool {
    a == b || a.ed25519_bytes() == b.ed25519_bytes()
}

/// Hard cap on tracked active burned M2M enrollment nonces in [`Roster`].
pub const MAX_BURNED_ENROLLMENT_NONCES: usize = 16_384;

/// Lifecycle state of an external M2M trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnchorState {
    Active,
    Revoked,
}

/// Trusted hybrid root signer authorized to issue M2M enrollment tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub anchor_id: String,
    pub signing_pub: HybridSigningPublicKey,
    pub state: AnchorState,
}

/// What an [`AlsoRevoked`] record was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokedKind {
    /// A roster entry.
    Peer,
    /// A [`TrustAnchor`].
    TrustAnchor,
}

impl RevokedKind {
    /// Snake-case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::TrustAnchor => "trust_anchor",
        }
    }
}

/// Why a revocation reached a record the caller did not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokedReason {
    /// It holds the static key of the revoked device: another entry of that device.
    SameStaticKey,
    /// It holds the signing key, but not the static key, of the revoked device.
    SameSigningKey,
}

impl RevokedReason {
    /// Snake-case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameStaticKey => "same_static_key",
            Self::SameSigningKey => "same_signing_key",
        }
    }
}

/// A peer or trust anchor that [`Roster::revoke_peer_listing_at`] revoked beside the named one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlsoRevoked {
    /// The roster key of a peer, or the id of a trust anchor.
    pub id: String,
    /// The name the peer chose (untrusted display text). The anchor id for a trust anchor.
    pub name: String,
    pub kind: RevokedKind,
    pub reason: RevokedReason,
}

/// Most unconfirmed host claims a roster holds; a new claim evicts the oldest.
pub const MAX_PENDING_HOSTS: usize = 64;

/// Where a host record lives: an entry under its key, or an unconfirmed claim by index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostSlot {
    Entry(String),
    Pending(usize),
}

/// Refuses a second signing key for a paired static key.
const SECOND_SIGNING_KEY: CoreError = CoreError::ProtocolViolation(
    "static key already paired with another signing key; connect to that peer, or let it connect, \
     to follow its new key; do not revoke it",
);

/// The stored form of a [`Roster`]; loading it normalizes unconfirmed host entries.
#[derive(Deserialize)]
struct StoredRoster {
    entries: BTreeMap<String, RosterEntry>,
    crls: BTreeMap<String, RevocationList>,
    #[serde(default)]
    trust_anchors: BTreeMap<String, TrustAnchor>,
    #[serde(default)]
    burned_enrollment_nonces: BTreeMap<String, u64>,
    #[serde(default, deserialize_with = "crate::pairing::deserialize_local_routes")]
    local_routes: Option<Box<LocalRouteState>>,
    #[serde(default)]
    pending_hosts: Vec<RosterEntry>,
    #[serde(default)]
    refusal_policy: RefusalPolicy,
    #[serde(default)]
    crl_scopes: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    shares: ShareTable,
}

impl From<StoredRoster> for Roster {
    /// Moves every `Pending` entry stored under a key other than `device_id(static_pub)` into the
    /// pending host store under that label, then admits each stored claim that is `Pending`, has
    /// a valid `host_id` and static key, and holds no revoked label or key. `Active` and `Revoked`
    /// entries, and `Pending` entries under their own `device_id`, keep their keys and are never
    /// overwritten.
    fn from(stored: StoredRoster) -> Self {
        let mut roster = Self {
            entries: stored.entries.into(),
            crls: stored.crls.into(),
            trust_anchors: stored.trust_anchors.into(),
            burned_enrollment_nonces: stored.burned_enrollment_nonces,
            local_routes: stored.local_routes,
            refusal_policy: stored.refusal_policy,
            crl_scopes: stored.crl_scopes.into(),
            shares: stored.shares.into(),
            ..Self::default()
        };
        // A notice and fork marker belong only to a `Revoked` entry.
        for entry in roster.entries.values_mut() {
            if entry.state != PeerState::Revoked {
                entry.refusal = None;
                entry.rotation_fork_seq = None;
            }
        }
        let legacy: Vec<String> = roster
            .entries
            .iter()
            .filter(|(key, e)| e.state == PeerState::Pending && **key != device_id(&e.static_pub))
            .map(|(key, _)| key.clone())
            .collect();
        let mut claims = Vec::with_capacity(legacy.len() + stored.pending_hosts.len());
        for label in legacy {
            if let Some(mut entry) = roster.entries.remove(&label) {
                entry.device_id = label;
                claims.push(entry);
            }
        }
        claims.extend(stored.pending_hosts);
        for mut entry in claims {
            entry.refusal = None;
            entry.rotation_fork_seq = None;
            entry.origin = Some(EntryOrigin::HostPin);
            if entry.state == PeerState::Pending
                && is_valid_host_id(&entry.device_id)
                && is_valid_x25519_public_key(&entry.static_pub)
                && !roster.revoked_key_conflict(
                    "",
                    &entry.device_id,
                    &entry.static_pub,
                    entry.signing_pub.as_ref(),
                )
            {
                roster.push_pending_host(entry);
            }
        }
        roster
    }
}

fn shares_tracked_is_empty(shares: &Tracked<ShareTable>) -> bool {
    shares.is_empty()
}

/// Authoritative in-memory peer roster, trust anchors, burn log, and verified CRL store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "StoredRoster")]
pub struct Roster {
    entries: Tracked<BTreeMap<String, RosterEntry>>,
    crls: Tracked<BTreeMap<String, RevocationList>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    trust_anchors: Tracked<BTreeMap<String, TrustAnchor>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    burned_enrollment_nonces: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_routes: Option<Box<LocalRouteState>>,
    /// Unconfirmed host claims from unpinned pairings, oldest first, each labelled by the
    /// `host_id` it names (its `device_id` field) and unique per `(device_id(static_pub),
    /// host_id)`. They hold no label until `pair.confirm` moves one into `entries`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_hosts: Vec<RosterEntry>,
    /// Host refusal policy (`spec/pairing-v1.md` Section 5.1); omitted while default.
    #[serde(default, skip_serializing_if = "RefusalPolicy::is_default")]
    refusal_policy: RefusalPolicy,
    /// Issuers whose stored CRL came from the issuer itself over a session, with the device ids
    /// in it that a list fed locally also revoked. A received list revokes only its issuer among
    /// the entries here (`spec/pairing-v1.md` Section 5.2). A list without a record is wide.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    crl_scopes: Tracked<BTreeMap<String, BTreeSet<String>>>,
    /// Revocable host share links tracked for admission revision changes (`ADR-0008`).
    #[serde(default, skip_serializing_if = "shares_tracked_is_empty")]
    shares: Tracked<ShareTable>,
    #[serde(skip)]
    signing_hash_pins: BTreeMap<String, [u8; 32]>,
    #[serde(skip)]
    rendezvous_alternates: BTreeMap<String, Vec<V2PeerSecrets>>,
}

impl Roster {
    /// Creates an empty default-deny roster.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Names the state that decides which peers are admitted: entries, revocation lists, trust
    /// anchors, and share links. While it stays the same, also on another copy, a peer that
    /// [`SessionPeer::check_active`](crate::session::SessionPeer::check_active) admitted is still
    /// admitted.
    ///
    /// The number means nothing outside this process and is never stored. A clone keeps it. A
    /// change of an entry moves it, also one that admits the same peers, unless
    /// [`Self::adopt_revision`] takes it back.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.entries
            .revision()
            .max(self.crls.revision())
            .max(self.crl_scopes.revision())
            .max(self.trust_anchors.revision())
            .max(self.shares.revision())
    }

    /// Moves whenever the [`Self::revision`] of a roster of this process can have moved, for a
    /// reader that has none at hand. The number rises before the change is made.
    #[doc(hidden)]
    #[must_use]
    pub fn last_revision() -> u64 {
        crate::tracked::last()
    }

    /// Takes the revision of `previous`, the roster this one replaces, when both admit the same
    /// peers. Returns whether they do. A new grant, route, name or secret, and a roster that was
    /// only read again, then costs an open session no new look at its peer.
    pub fn adopt_revision(&mut self, previous: &Self) -> bool {
        if self.revision() == previous.revision() {
            return true;
        }
        if !self.admits_as(previous) {
            return false;
        }
        self.entries.adopt_revision(&previous.entries);
        self.crls.adopt_revision(&previous.crls);
        self.crl_scopes.adopt_revision(&previous.crl_scopes);
        self.trust_anchors.adopt_revision(&previous.trust_anchors);
        self.shares.adopt_revision(&previous.shares);
        true
    }

    /// Whether everything a peer check reads is equal in both rosters.
    fn admits_as(&self, other: &Self) -> bool {
        let same_peer = |(a, b): ((&String, &RosterEntry), (&String, &RosterEntry))| {
            let ((key, a), (other_key, b)) = (a, b);
            key == other_key
                && a.device_id == b.device_id
                && a.state == b.state
                && a.static_pub == b.static_pub
                && a.signing_pub == b.signing_pub
                && a.rotation_seq == b.rotation_seq
        };
        self.entries.len() == other.entries.len()
            && self.entries.iter().zip(other.entries.iter()).all(same_peer)
            && *self.crls == *other.crls
            && *self.crl_scopes == *other.crl_scopes
            && *self.trust_anchors == *other.trust_anchors
            && self.shares.admits_as(&other.shares)
    }

    /// Returns the host's revocable share link table.
    #[must_use]
    pub fn shares(&self) -> &ShareTable {
        &self.shares
    }

    /// Returns a mutable reference to the host's share link table, advancing [`Self::revision`].
    pub fn shares_mut(&mut self) -> &mut ShareTable {
        &mut self.shares
    }

    /// Pins `peer_id` to the SHA-256 hash of its hybrid signing key for this in-memory roster only.
    ///
    /// Initiator handshakes resolve the full key from `HostHello` through
    /// [`Self::resolve_signing_pin`]. The pin is never serialized.
    pub fn pin_signing_hash(&mut self, peer_id: &str, hash: [u8; 32]) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if let Some(signing) = &entry.signing_pub
            && !bool::from(signing.sha256_hash().ct_eq(&hash))
        {
            return Err(CoreError::HostKeyUnverified);
        }
        self.signing_hash_pins.insert(peer_id.to_string(), hash);
        Ok(())
    }

    /// Reports whether `peer_id` carries an in-memory signing hash pin (a manifest-pinned sibling).
    ///
    /// Handshakes to such a peer accept exactly the pinned Noise static and signing key: a
    /// `HostHello` rotation chain never advances the pin.
    #[must_use]
    pub fn is_manifest_pinned(&self, peer_id: &str) -> bool {
        self.signing_hash_pins.contains_key(peer_id)
    }

    /// Registers an extra in-memory Wire v2 rendezvous secret under which a responder accepts
    /// `msg1` from `peer_id`, in addition to the entry's own `v2_secrets`. Never serialized.
    pub fn add_rendezvous_alternate(
        &mut self,
        peer_id: &str,
        secrets: V2PeerSecrets,
    ) -> Result<(), CoreError> {
        if !self.entries.contains_key(peer_id) {
            return Err(CoreError::PeerNotFound(peer_id.to_string()));
        }
        self.rendezvous_alternates
            .entry(peer_id.to_string())
            .or_default()
            .push(secrets);
        Ok(())
    }

    /// Drops every `Active` entry for which `keep(key, entry)` returns `false`, with its
    /// in-memory signing hash pin and rendezvous alternates. `Pending` and `Revoked` entries are
    /// always kept, so this only narrows trust and never undoes a revocation.
    pub fn retain_active(&mut self, mut keep: impl FnMut(&str, &RosterEntry) -> bool) {
        let dropped: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| e.state == PeerState::Active && !keep(k, e))
            .map(|(k, _)| k.clone())
            .collect();
        for key in dropped {
            self.entries.remove(&key);
            self.signing_hash_pins.remove(&key);
            self.rendezvous_alternates.remove(&key);
        }
    }

    /// Returns the in-memory alternate rendezvous secrets registered for `peer_id`.
    #[must_use]
    pub fn rendezvous_alternates(&self, peer_id: &str) -> &[V2PeerSecrets] {
        self.rendezvous_alternates
            .get(peer_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Completes a hash-only signing pin for `peer_id` from the key presented in `HostHello`.
    ///
    /// A no-op when the entry already carries a full signing key or has no hash pin. A presented
    /// key that does not hash to the pin is [`CoreError::HostKeyUnverified`].
    pub fn resolve_signing_pin(
        &mut self,
        peer_id: &str,
        presented: &HybridSigningPublicKey,
    ) -> Result<(), CoreError> {
        // Every dial calls this, so it leaves the revision alone when there is nothing to fill.
        if !self.get(peer_id).is_some_and(|e| e.signing_pub.is_none()) {
            return Ok(());
        }
        let Some(hash) = self.signing_hash_pins.get(peer_id) else {
            return Ok(());
        };
        if !bool::from(presented.sha256_hash().ct_eq(hash)) {
            return Err(CoreError::HostKeyUnverified);
        }
        if let Some(entry) = self.entries.get_mut(peer_id) {
            entry.signing_pub = Some(presented.clone());
        }
        Ok(())
    }

    /// The host's published announced route set, if any.
    #[must_use]
    pub fn local_routes(&self) -> Option<&LocalRouteState> {
        self.local_routes.as_deref()
    }

    /// Publishes `set` as the host's announced route set `C(seq)`.
    ///
    /// An unchanged set returns the stored state. A changed (or first) set takes the next
    /// sequence (first value `1`) and `issued_at = now_unix`. The caller persists the roster
    /// before signing or sending anything. A changed set at `seq = 2^53-1` fails with
    /// `ProtocolViolation("route sequence exhausted")` and changes nothing.
    pub fn bump_local_routes(
        &mut self,
        set: &AnnouncedRouteSet,
        now_unix: u64,
    ) -> Result<LocalRouteState, CoreError> {
        let digest = LocalRouteState::digest_of(set.routes());
        let next_seq = match &self.local_routes {
            Some(state) if *state.digest() == digest => return Ok(LocalRouteState::clone(state)),
            Some(state) if state.seq() >= MAX_ROUTE_SEQ => {
                return Err(CoreError::ProtocolViolation("route sequence exhausted"));
            }
            Some(state) => state.seq() + 1,
            None => 1,
        };
        let state = LocalRouteState::new(next_seq, now_unix, set.routes().to_vec());
        self.local_routes = Some(Box::new(state.clone()));
        Ok(state)
    }

    /// Looks up an entry by roster key (`host_id` or `device_id`).
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&RosterEntry> {
        self.entries.get(id)
    }

    /// Returns the entry under `id`, else the one unconfirmed host entry naming `id` as its
    /// `host_id`. For operator display only: trust and routing lookups use [`Self::get`].
    #[must_use]
    pub fn get_or_pending_host(&self, id: &str) -> Option<&RosterEntry> {
        self.get(id)
            .or_else(|| match self.pending_host_claims(id).as_slice() {
                [only] => self.pending_hosts.get(*only),
                _ => None,
            })
    }

    /// Iterates over the unconfirmed host claims, oldest first. Each entry's `device_id` is the
    /// `host_id` it names.
    pub fn pending_hosts(&self) -> impl Iterator<Item = &RosterEntry> {
        self.pending_hosts.iter()
    }

    /// The error for a session or lookup target with no entry of its own: `PeerPending` while an
    /// unconfirmed host entry names it, else `PeerNotFound`.
    #[must_use]
    pub fn missing_peer_error(&self, id: &str) -> CoreError {
        if self.pending_host_claims(id).is_empty() {
            CoreError::PeerNotFound(id.to_string())
        } else {
            CoreError::PeerPending(id.to_string())
        }
    }

    /// Iterates over all entries ordered by key.
    pub fn entries(&self) -> impl Iterator<Item = (&String, &RosterEntry)> {
        self.entries.iter()
    }

    /// Returns the highest verified [`RevocationList`] persisted for `issuer`.
    #[must_use]
    pub fn crl(&self, issuer: &str) -> Option<&RevocationList> {
        self.crls.get(issuer)
    }

    /// Iterates over every stored list, ordered by the label it is stored under.
    pub(crate) fn crls(&self) -> impl Iterator<Item = &RevocationList> {
        self.crls.values()
    }

    /// Returns `true` if any ingested CRL revokes `id`, matching either the supplied roster key or
    /// device identifier and the canonical `device_id` derived from `static_pub`. A list received
    /// from its issuer ([`Self::ingest_received_crl`]) matches only that issuer.
    #[must_use]
    pub fn crl_revokes_identity(&self, id: &str, static_pub: &[u8; 32]) -> bool {
        let derived = device_id(static_pub);
        self.crl_revokes_widely(id)
            || self.crl_revokes_widely(&derived)
            || self.crls.iter().any(|(issuer, crl)| {
                let holds_key = |e: &RosterEntry| e.static_pub == *static_pub;
                // The issuer chose its label, so a key pinned under another label outranks it.
                // An id derived from this key names the key, not an issuer that took it as label.
                let pinned = self.entries.get(issuer);
                let is_issuer = pinned.is_some_and(holds_key)
                    || (issuer == id
                        && (pinned.is_none() || id != derived)
                        && !self.entries.values().any(holds_key));
                // Naming one entry of the issuer's key names them all.
                let names_key = |d: &String| {
                    self.entries
                        .iter()
                        .any(|(label, e)| holds_key(e) && (label == d || e.device_id == *d))
                };
                is_issuer
                    && crl
                        .revoked_devices
                        .iter()
                        .any(|d| d == issuer || d == id || *d == derived || names_key(d))
            })
    }

    /// Returns `true` if any ingested CRL lists exactly `id` in `revoked_devices`. A list received
    /// from its issuer ([`Self::ingest_received_crl`]) matches only that issuer.
    #[must_use]
    pub fn crl_revokes_id(&self, id: &str) -> bool {
        let holds_id = |e: &RosterEntry| device_id(&e.static_pub) == id;
        self.crl_revokes_widely(id)
            || self.crls.iter().any(|(issuer, crl)| {
                crl.revoked_devices.iter().any(|d| d == id)
                    && (self.entries.get(issuer).is_some_and(holds_id)
                        // A label another entry's key derives names that entry, not the issuer.
                        || (issuer == id && !self.entries.values().any(holds_id)))
            })
    }

    /// Whether a list signed here or fed in by the application revokes `id`.
    pub(crate) fn crl_revokes_widely(&self, id: &str) -> bool {
        self.crls
            .iter()
            .any(|(issuer, crl)| match self.crl_scopes.get(issuer) {
                Some(wide) => wide.contains(id),
                None => crl.revoked_devices.iter().any(|d| d == id),
            })
    }

    /// Whether any `Revoked` trust anchor or roster entry shares identity with `anchor_pub`, or a
    /// wide CRL revokes `anchor_id`.
    pub(crate) fn is_anchor_revoked(
        &self,
        anchor_pub: &HybridSigningPublicKey,
        anchor_id: &str,
    ) -> bool {
        self.trust_anchors.values().any(|a| {
            a.state == AnchorState::Revoked
                && signing_keys_share_identity(&a.signing_pub, anchor_pub)
        }) || self.entries.values().any(|e| {
            e.state == PeerState::Revoked
                && e.signing_pub
                    .as_ref()
                    .is_some_and(|s| signing_keys_share_identity(s, anchor_pub))
        }) || self.crl_revokes_widely(anchor_id)
    }

    /// The device ids the list stored for `issuer` revokes for every entry here.
    fn wide_revocations(&self, issuer: &str) -> BTreeSet<String> {
        self.crl_scopes.get(issuer).cloned().unwrap_or_else(|| {
            self.crls
                .get(issuer)
                .map(|crl| crl.revoked_devices.iter().cloned().collect())
                .unwrap_or_default()
        })
    }

    /// Records which ids of the list stored for `issuer` stay wide. A list that is wide
    /// throughout needs no record.
    fn set_wide_revocations(&mut self, issuer: &str, wide: BTreeSet<String>) {
        let whole = self.crls.get(issuer).is_none_or(|crl| {
            crl.revoked_devices.iter().all(|d| wide.contains(d))
                && wide.iter().all(|d| crl.revoked_devices.contains(d))
        });
        if whole {
            self.crl_scopes.remove(issuer);
        } else {
            self.crl_scopes.insert(issuer.to_string(), wide);
        }
    }

    /// Whether the `Revoked` entry `entry` was named by a list its own host sent
    /// ([`Self::ingest_received_crl`]). Such a list speaks for that host's keys only, and the host
    /// chose its label, so the label must not count against another peer or anchor.
    fn revoked_by_its_own_list(&self, entry: &RosterEntry) -> bool {
        let same_host = |a: &RosterEntry, b: &RosterEntry| {
            a.static_pub == b.static_pub
                || matches!(
                    (&a.signing_pub, &b.signing_pub),
                    (Some(a), Some(b)) if signing_keys_share_identity(a, b)
                )
        };
        self.crl_scopes.iter().any(|(issuer, wide)| {
            let (Some(host), Some(crl)) = (self.entries.get(issuer), self.crls.get(issuer)) else {
                return false;
            };
            same_host(host, entry)
                && crl.revoked_devices.iter().any(|d| {
                    !wide.contains(d)
                        && self.entries.values().any(|e| {
                            same_host(host, e)
                                && (e.device_id == *d || device_id(&e.static_pub) == *d)
                        })
                })
        })
    }

    /// Adds `ids` to the wide revocations of the received list stored for `issuer` and applies
    /// them. Returns whether any was new.
    fn widen_received_crl(
        &mut self,
        issuer: &str,
        ids: &BTreeSet<String>,
        notify_at: Option<u64>,
    ) -> bool {
        let Some(wide) = self.crl_scopes.get(issuer) else {
            return false;
        };
        let added: Vec<String> = ids.difference(wide).cloned().collect();
        if added.is_empty() {
            return false;
        }
        let mut wide = wide.clone();
        wide.extend(added.iter().cloned());
        self.apply_revoked_devices(&added, notify_at);
        self.set_wide_revocations(issuer, wide);
        true
    }

    /// Returns `true` if any ingested CRL revokes `entry` by its stored `device_id` or by the
    /// canonical `device_id` derived from its `static_pub`.
    #[must_use]
    pub fn crl_revokes_entry(&self, entry: &RosterEntry) -> bool {
        self.crl_revokes_identity(&entry.device_id, &entry.static_pub)
    }

    /// Whether this roster revokes the device that `device_id`, `static_pub`, and the Ed25519 half
    /// or SHA-256 hash of its signing key describe. One match is enough, so a revoked device stays
    /// revoked under another label, after a key rotation, or as a former trust anchor. A list
    /// received from another host ([`Self::ingest_received_crl`]) counts only against that host.
    #[must_use]
    pub fn revokes_device(
        &self,
        device_id: &str,
        static_pub: &[u8; 32],
        signing_ed25519: Option<&[u8; 32]>,
        signing_hash: Option<&[u8; 32]>,
    ) -> bool {
        let same_signer = |key: &HybridSigningPublicKey| {
            signing_ed25519.is_some_and(|sig| key.ed25519_bytes() == sig)
                || signing_hash.is_some_and(|hash| key.sha256_hash() == *hash)
        };
        // A host chooses its label, so a label counts only for the key an entry had before it
        // rotated, and only while no entry pins that key.
        let known = self.entries.values().any(|e| e.static_pub == *static_pub);
        self.crl_revokes_identity(device_id, static_pub)
            || self.entries.values().any(|e| {
                e.state == PeerState::Revoked
                    && (e.static_pub == *static_pub
                        || (!known
                            && e.rotation_seq > 0
                            && e.device_id == device_id
                            && !self.revoked_by_its_own_list(e))
                        || e.signing_pub.as_ref().is_some_and(same_signer))
            })
            || self
                .trust_anchors
                .values()
                .any(|a| a.state == AnchorState::Revoked && same_signer(&a.signing_pub))
    }

    /// Whether this roster revokes the paired peer known here as `id`, by its label or by the
    /// `device_id` of its key ([`Self::revokes_device`]).
    #[must_use]
    pub fn revokes_peer(&self, id: &str) -> bool {
        self.entries.iter().any(|(label, e)| {
            (label == id || device_id(&e.static_pub) == id) && self.revokes_entry(e)
        })
    }

    /// Whether this roster revokes the device whose key derives `id`, for a caller that knows no
    /// key. A label another host chose does not count.
    #[must_use]
    pub fn revokes_device_id(&self, id: &str) -> bool {
        self.crl_revokes_widely(id)
            || self.entries.values().any(|e| {
                let derived = device_id(&e.static_pub) == id;
                (derived || (e.rotation_seq > 0 && e.device_id == id)) && self.revokes_entry(e)
            })
    }

    /// Whether the device of `entry` is revoked here ([`Self::revokes_device`]): the one rule for
    /// a connect, an open session and its stream. An `Active` entry can be, by a list or by
    /// another entry or trust anchor with one of its keys. A `Revoked` entry that only has the
    /// same label does not count: a peer picks its label.
    pub(crate) fn revokes_entry(&self, entry: &RosterEntry) -> bool {
        let signing = entry.signing_pub.as_ref();
        self.revokes_device(
            &entry.device_id,
            &entry.static_pub,
            signing.map(HybridSigningPublicKey::ed25519_bytes),
            None,
        )
    }

    fn revoked_key_conflict(
        &self,
        skip_key: &str,
        id: &str,
        static_pub: &[u8; 32],
        signing_pub: Option<&HybridSigningPublicKey>,
    ) -> bool {
        self.crl_revokes_identity(id, static_pub)
            || self.entries.iter().any(|(k, other)| {
                k != skip_key
                    && other.state == PeerState::Revoked
                    && (other.static_pub == *static_pub
                        || other.device_id == id
                        || matches!(
                            (signing_pub, &other.signing_pub),
                            (Some(a), Some(b)) if signing_keys_share_identity(a, b)
                        ))
            })
            || signing_pub.is_some_and(|sig| {
                self.trust_anchors.values().any(|a| {
                    a.state == AnchorState::Revoked
                        && signing_keys_share_identity(&a.signing_pub, sig)
                })
            })
    }

    /// Fails when `signing_pub` would be new for the host `label` while another live entry pins
    /// its static key with a different signing key.
    fn check_one_signing_key(
        &self,
        label: &str,
        static_pub: &[u8; 32],
        signing_pub: Option<&HybridSigningPublicKey>,
    ) -> Result<(), CoreError> {
        let known = self.entries.get(label).is_some_and(|e| {
            e.state == PeerState::Active
                && e.static_pub == *static_pub
                && e.signing_pub.as_ref() == signing_pub
        });
        let differs = self.entries.iter().any(|(key, e)| {
            key != label
                && e.state != PeerState::Revoked
                && e.static_pub == *static_pub
                && matches!((&e.signing_pub, signing_pub), (Some(a), Some(b)) if a != b)
        });
        if differs && !known {
            return Err(SECOND_SIGNING_KEY);
        }
        Ok(())
    }

    /// Inserts or updates a verified client-side `Active` pin for a remote host before session connect.
    ///
    /// Refuses an invalid `host_id` ([`is_valid_host_id`]), a `Revoked` entry, and an `Active`
    /// entry whose `static_pub`, `signing_pub`, or `rotation_seq` conflicts with the supplied
    /// pin, and never retains grants across differing keys. An unconfirmed `Pending` entry under
    /// the label is promoted when its keys match and replaced otherwise; its rotation is not
    /// enforced. A signing key that differs from the one another live entry pins for the same
    /// static key is refused with [`CoreError::ProtocolViolation`]. Drops the unconfirmed host
    /// claims naming `host_id`.
    pub fn insert_pinned_host(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: Option<HybridSigningPublicKey>,
        rotation_seq: u64,
        relay_hints: Vec<String>,
    ) -> Result<&RosterEntry, CoreError> {
        if host_id.is_empty() || !is_valid_x25519_public_key(&static_pub) {
            return Err(CoreError::IncompletePin(host_id));
        }
        if !is_valid_host_id(&host_id) {
            return Err(CoreError::ProtocolViolation("invalid host_id"));
        }
        if self.revoked_key_conflict(&host_id, &host_id, &static_pub, signing_pub.as_ref()) {
            return Err(CoreError::PeerRevoked(host_id));
        }
        self.check_one_signing_key(&host_id, &static_pub, signing_pub.as_ref())?;
        let claim_floor = self
            .pending_hosts
            .iter()
            .filter(|e| e.static_pub == static_pub)
            .map(|e| e.min_wire_version)
            .fold(WIRE_VERSION, u8::max);
        if let Some(existing) = self.entries.get_mut(&host_id) {
            let signing_conflict = match (&existing.signing_pub, &signing_pub) {
                (Some(prev), Some(next)) => prev != next,
                (Some(_), None) => true,
                _ => false,
            };
            let same_keys = existing.static_pub == static_pub && !signing_conflict;
            match existing.state {
                PeerState::Revoked => return Err(CoreError::PeerRevoked(host_id)),
                PeerState::Active if !same_keys || rotation_seq < existing.rotation_seq => {
                    return Err(CoreError::ProtocolViolation(
                        "cannot overwrite pinned host keys; rotate or revoke existing pin first",
                    ));
                }
                PeerState::Pending if !same_keys => {
                    self.entries.remove(&host_id);
                }
                PeerState::Active | PeerState::Pending => {
                    existing.rotation_seq = if existing.state == PeerState::Active {
                        existing.rotation_seq.max(rotation_seq)
                    } else {
                        rotation_seq
                    };
                    existing.name = name;
                    if existing.signing_pub.is_none() {
                        existing.signing_pub = signing_pub;
                    }
                    existing.state = PeerState::Active;
                    existing.sas_required = false;
                    existing.origin = EntryOrigin::with_host_pin(existing.origin);
                    existing.min_wire_version = existing.min_wire_version.max(claim_floor);
                    if !relay_hints.is_empty() {
                        existing.relay_hints = relay_hints;
                    }
                    self.drop_pending_host_claims(&host_id);
                    return Ok(&self.entries[&host_id]);
                }
            }
        }

        let entry = RosterEntry {
            device_id: host_id.clone(),
            name,
            kind: "host".to_string(),
            static_pub,
            signing_pub,
            rotation_seq,
            state: PeerState::Active,
            last_pairing_sas: None,
            sas_required: false,
            grants: Vec::new(),
            relay_hints,
            min_wire_version: claim_floor,
            v2_secrets: None,
            routes: Vec::new(),
            route_meta: None,
            approved_signed: Vec::new(),
            refusal: None,
            origin: Some(EntryOrigin::HostPin),
            rotation_fork_seq: None,
            paired_at: None,
        };
        self.drop_pending_host_claims(&host_id);
        self.entries.insert(host_id.clone(), entry);
        Ok(&self.entries[&host_id])
    }

    /// Records the SAS of a pairing that pinned `peer_id` directly, so a later `pair.confirm`
    /// can check it.
    pub(crate) fn record_pairing_sas(&mut self, peer_id: &str, sas: &str) -> Result<(), CoreError> {
        self.entry_mut(peer_id)?.last_pairing_sas = Some(sas.to_owned());
        Ok(())
    }

    /// Records an unpinned host from manual pairing as an unconfirmed claim awaiting SAS
    /// confirmation.
    ///
    /// The `host_id` from `HostHello` is unauthenticated until confirmed, so the claim goes to the
    /// pending host store, never `entries`: it holds no label, and [`Self::confirm_peer`] with the
    /// `host_id` and its SAS moves it there. A later claim for the same `(static_pub, host_id)`
    /// replaces it, and past [`MAX_PENDING_HOSTS`] the oldest claim is evicted. Refuses an invalid
    /// `host_id`, a revoked label or keys, and a label held by an `Active` entry with distinct
    /// keys; an `Active` entry with the same keys is updated in place instead.
    #[allow(clippy::too_many_arguments)]
    pub fn record_pending_host(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: HybridSigningPublicKey,
        rotation_seq: u64,
        pairing_sas: String,
        relay_hints: Vec<String>,
    ) -> Result<&RosterEntry, CoreError> {
        match self.record_pending_host_slot(
            host_id,
            name,
            static_pub,
            signing_pub,
            rotation_seq,
            pairing_sas,
            relay_hints,
        )? {
            HostSlot::Entry(id) => Ok(&self.entries[&id]),
            HostSlot::Pending(i) => Ok(&self.pending_hosts[i]),
        }
    }

    /// [`Self::record_pending_host`], returning where the host was written.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_pending_host_slot(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: HybridSigningPublicKey,
        rotation_seq: u64,
        pairing_sas: String,
        relay_hints: Vec<String>,
    ) -> Result<HostSlot, CoreError> {
        self.record_pending_host_slot_with(
            host_id,
            name,
            static_pub,
            signing_pub,
            rotation_seq,
            pairing_sas,
            relay_hints,
            false,
        )
    }

    /// [`Self::record_pending_host_slot`] with `requiring_sas`: a meeting pairing, whose new
    /// claim carries `sas_required`. A host that is already `Active` with the same keys stays
    /// `Active` and is never flagged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_pending_host_slot_with(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: HybridSigningPublicKey,
        rotation_seq: u64,
        pairing_sas: String,
        relay_hints: Vec<String>,
        requiring_sas: bool,
    ) -> Result<HostSlot, CoreError> {
        if host_id.is_empty() || !is_valid_x25519_public_key(&static_pub) {
            return Err(CoreError::IncompletePin(host_id));
        }
        if !is_valid_host_id(&host_id) {
            return Err(CoreError::ProtocolViolation("invalid host_id"));
        }
        if self.revoked_key_conflict(&host_id, &host_id, &static_pub, Some(&signing_pub)) {
            return Err(CoreError::PeerRevoked(host_id));
        }
        if self.entries.get(&host_id).is_some_and(|e| {
            e.state == PeerState::Active && e.static_pub == static_pub && e.signing_pub.is_none()
        }) {
            self.check_one_signing_key(&host_id, &static_pub, Some(&signing_pub))?;
        }
        if let Some(existing) = self.entries.get_mut(&host_id) {
            match existing.state {
                PeerState::Revoked => return Err(CoreError::PeerRevoked(host_id)),
                PeerState::Active => {
                    let signing_conflict = existing
                        .signing_pub
                        .as_ref()
                        .is_some_and(|prev| prev != &signing_pub);
                    if existing.static_pub != static_pub
                        || signing_conflict
                        || rotation_seq < existing.rotation_seq
                    {
                        return Err(CoreError::ProtocolViolation(
                            "host_id collision with distinct pinned keys",
                        ));
                    }
                    existing.name = name;
                    existing.signing_pub = Some(signing_pub);
                    existing.rotation_seq = existing.rotation_seq.max(rotation_seq);
                    existing.last_pairing_sas = Some(pairing_sas);
                    existing.origin = EntryOrigin::with_host_pin(existing.origin);
                    if !relay_hints.is_empty() {
                        existing.relay_hints = relay_hints;
                    }
                    return Ok(HostSlot::Entry(host_id));
                }
                PeerState::Pending => {}
            }
        }
        self.push_pending_host(RosterEntry {
            device_id: host_id,
            name,
            kind: "host".to_string(),
            static_pub,
            signing_pub: Some(signing_pub),
            rotation_seq,
            state: PeerState::Pending,
            last_pairing_sas: Some(pairing_sas),
            sas_required: requiring_sas,
            grants: Vec::new(),
            relay_hints,
            min_wire_version: WIRE_VERSION,
            v2_secrets: None,
            routes: Vec::new(),
            route_meta: None,
            approved_signed: Vec::new(),
            refusal: None,
            origin: Some(EntryOrigin::HostPin),
            rotation_fork_seq: None,
            paired_at: None,
        });
        Ok(HostSlot::Pending(self.pending_hosts.len() - 1))
    }

    /// Appends `claim`, replacing any claim for the same `(static_pub, host_id)` and evicting the
    /// oldest claims past [`MAX_PENDING_HOSTS`].
    ///
    /// A replaced claim that required a SAS passes the requirement on, so recording the same host
    /// again never clears it.
    fn push_pending_host(&mut self, mut claim: RosterEntry) {
        let replaced =
            |e: &RosterEntry| e.device_id == claim.device_id && e.static_pub == claim.static_pub;
        claim.sas_required |= self
            .pending_hosts
            .iter()
            .any(|e| replaced(e) && e.sas_required);
        self.pending_hosts.retain(|e| !replaced(e));
        self.pending_hosts.push(claim);
        let excess = self.pending_hosts.len().saturating_sub(MAX_PENDING_HOSTS);
        self.pending_hosts.drain(..excess);
    }

    /// Runs `f` against the host at `slot` under the label it names, so roster operations that
    /// address an entry by key also apply to an unconfirmed claim.
    pub(crate) fn with_host_slot<R>(
        &mut self,
        slot: &HostSlot,
        f: impl FnOnce(&mut Self, &str) -> Result<R, CoreError>,
    ) -> Result<R, CoreError> {
        let i = match slot {
            HostSlot::Entry(id) => return f(self, id),
            HostSlot::Pending(i) => *i,
        };
        let claim = self
            .pending_hosts
            .get(i)
            .cloned()
            .ok_or(CoreError::NotReady("pending host claim missing"))?;
        let label = claim.device_id.clone();
        let mut scratch = Self {
            crls: self.crls.clone(),
            crl_scopes: self.crl_scopes.clone(),
            ..Self::default()
        };
        scratch.entries.insert(label.clone(), claim);
        let out = f(&mut scratch, &label)?;
        self.pending_hosts[i] = scratch
            .entries
            .remove(&label)
            .ok_or(CoreError::NotReady("pending host claim missing"))?;
        Ok(out)
    }

    /// Indexes of the unconfirmed host claims naming `host_id`.
    fn pending_host_claims(&self, host_id: &str) -> Vec<usize> {
        self.pending_hosts
            .iter()
            .enumerate()
            .filter(|(_, e)| e.device_id == host_id)
            .map(|(i, _)| i)
            .collect()
    }

    /// Drops the unconfirmed host claims naming `host_id`.
    fn drop_pending_host_claims(&mut self, host_id: &str) {
        self.pending_hosts.retain(|e| e.device_id != host_id);
    }

    /// Resolves an operator-supplied id. An `Active` or `Revoked` entry under `id` wins;
    /// otherwise the candidates are a `Pending` entry under `id` and the claims naming it, and
    /// exactly one (with `sas`, exactly one recording that SAS) must remain.
    fn resolve_peer(&self, id: &str, sas: Option<&str>) -> Result<HostSlot, CoreError> {
        let mut candidates = Vec::new();
        match self.entries.get(id) {
            Some(e) if e.state != PeerState::Pending => return Ok(HostSlot::Entry(id.to_string())),
            Some(_) => candidates.push(HostSlot::Entry(id.to_string())),
            None => {}
        }
        candidates.extend(
            self.pending_host_claims(id)
                .into_iter()
                .map(HostSlot::Pending),
        );
        if candidates.is_empty() {
            return Err(CoreError::PeerNotFound(id.to_string()));
        }
        let total = candidates.len();
        if let Some(sas) = sas {
            candidates
                .retain(|slot| self.slot_entry(slot).last_pairing_sas.as_deref() == Some(sas));
        }
        match candidates.len() {
            1 => Ok(candidates.remove(0)),
            0 if total > 0 => Err(CoreError::PairingSasMismatch),
            _ => Err(CoreError::ProtocolViolation(
                "several unconfirmed entries name this id",
            )),
        }
    }

    fn slot_entry(&self, slot: &HostSlot) -> &RosterEntry {
        match slot {
            HostSlot::Entry(id) => &self.entries[id],
            HostSlot::Pending(i) => &self.pending_hosts[*i],
        }
    }

    /// Drops every unconfirmed host claim naming `host_id` and nothing else: no roster entry is
    /// touched or removed, whatever its state, and nothing is revoked. Fails with
    /// [`CoreError::PeerNotFound`] when no claim names `host_id`.
    pub fn remove_pending_host_claims(&mut self, host_id: &str) -> Result<(), CoreError> {
        if self.pending_host_claims(host_id).is_empty() {
            return Err(CoreError::PeerNotFound(host_id.to_string()));
        }
        self.drop_pending_host_claims(host_id);
        Ok(())
    }

    /// The unconfirmed host claims, oldest first, as the JSON array every binding lists:
    /// `host_id` is the unauthenticated label a claim names and `device_id` the id derived from
    /// its static key in the handshake (the only id a claim revocation matches).
    #[must_use]
    pub fn pending_hosts_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.pending_hosts
                .iter()
                .map(|claim| {
                    serde_json::json!({
                        "host_id": claim.device_id,
                        "device_id": device_id(&claim.static_pub),
                        "name": claim.name,
                        "static_pub": b64url_encode(&claim.static_pub),
                        "signing_pub_hash": claim
                            .signing_pub
                            .as_ref()
                            .map(|k| b64url_encode(&k.sha256_hash())),
                        "rotation_seq": claim.rotation_seq,
                        "min_wire_version": claim.min_wire_version,
                        "pairing_sas": claim.last_pairing_sas,
                        "sas_required": claim.sas_required,
                    })
                })
                .collect(),
        )
    }

    /// The peers of this roster as the JSON array every binding lists, ordered by `peer_id`.
    /// Each row is built from a fixed set of fields, so keys, SAS, secrets, routes and grants
    /// never appear. `direction` is `"host"` when `entry.kind == "host"` and `"device"`
    /// otherwise; this reflects the stored `kind` field rather than an authenticated host-pin
    /// distinction (an inbound peer can choose `kind: "host"`). `name` and `kind` are chosen by
    /// the peer: untrusted display text.
    ///
    /// `shared_signing_key_peers` lists, in sorted `peer_id` order, every other non-manifest-pinned
    /// entry in this roster (in any state: `active`, `pending` or `revoked`) that pins the same
    /// signing key identity with a different `static_pub`. `unlinked_key_hint` is `true` when that
    /// list is non-empty. Entries that share the same `static_pub` are excluded because they
    /// already share `device_id` and `fingerprint`. A shared signing key with a different static
    /// key is a hint, not proof that two entries belong to the same device; revoking either entry
    /// still revokes the other.
    ///
    /// Unconfirmed host claims are listed by [`Self::pending_hosts_json`] instead, and group
    /// siblings pinned from a manifest are not listed.
    #[must_use]
    pub fn peers_json(&self) -> serde_json::Value {
        self.entries
            .iter()
            .filter(|(key, _)| !self.is_manifest_pinned(key))
            .map(|(key, entry)| {
                let state = match entry.state {
                    _ if self.effectively_revoked(key, entry) => "revoked",
                    PeerState::Pending => "pending",
                    PeerState::Active => "active",
                    PeerState::Revoked => "revoked",
                };
                let direction = if entry.kind == "host" {
                    "host"
                } else {
                    "device"
                };
                let shared_signing_key_peers: Vec<&str> =
                    entry.signing_pub.as_ref().map_or_else(Vec::new, |signing| {
                        self.entries
                            .iter()
                            .filter(|(other_key, other)| {
                                other_key.as_str() != key.as_str()
                                    && !self.is_manifest_pinned(other_key)
                                    && other.static_pub != entry.static_pub
                                    && other.signing_pub.as_ref().is_some_and(|other_sig| {
                                        signing_keys_share_identity(signing, other_sig)
                                    })
                            })
                            .map(|(other_key, _)| other_key.as_str())
                            .collect()
                    });
                let unlinked_key_hint = !shared_signing_key_peers.is_empty();
                serde_json::json!({
                    "peer_id": key,
                    "device_id": device_id(&entry.static_pub),
                    "name": entry.name,
                    "kind": entry.kind,
                    "direction": direction,
                    "state": state,
                    "fingerprint": fingerprint_device(&entry.static_pub),
                    "min_wire_version": entry.min_wire_version,
                    "has_routes": !entry.routes.is_empty(),
                    "unlinked_key_hint": unlinked_key_hint,
                    "shared_signing_key_peers": shared_signing_key_peers,
                })
            })
            .collect()
    }

    /// Drops a local host pin and its secrets, routes, held grants, and pending claims.
    ///
    /// Initiator-only: entries created by inbound pairing, enrollment, or grant minting are
    /// always refused, even with `force`. A host revoked for a verified rotation fork is refused
    /// with [`CoreError::RotationForkDetected`] unless `force` is `true`. Stored CRLs, trust
    /// anchors, and sibling roster entries are never modified.
    pub fn forget_host(&mut self, host_id: &str, force: bool) -> Result<(), CoreError> {
        if !is_valid_host_id(host_id) {
            return Err(CoreError::PeerNotFound(host_id.to_string()));
        }
        let Some(entry) = self.entries.get(host_id) else {
            if self.pending_host_claims(host_id).is_empty() {
                return Err(CoreError::PeerNotFound(host_id.to_string()));
            }
            self.drop_pending_host_claims(host_id);
            return Ok(());
        };
        if self.is_manifest_pinned(host_id) {
            return Err(CoreError::ProtocolViolation(
                "cannot forget manifest-pinned group member",
            ));
        }
        let initiator_owned = match entry.origin {
            Some(EntryOrigin::HostPin) => true,
            Some(EntryOrigin::InboundPeer | EntryOrigin::Both) => false,
            None => {
                let has_minted_grant = entry.grants.iter().any(|g| {
                    if g.subject != host_id {
                        return false;
                    }
                    let root = root_link(g);
                    !(root.issuer == host_id
                        && entry
                            .signing_pub
                            .as_ref()
                            .is_some_and(|key| verify_grant_signature(root, key).is_ok()))
                });
                entry.kind == "host"
                    && entry.refusal.is_none()
                    && !has_minted_grant
                    && (entry.state != PeerState::Revoked || entry.rotation_fork_seq.is_some())
            }
        };
        if !initiator_owned {
            return Err(CoreError::ProtocolViolation(
                "cannot forget host-side peer entry",
            ));
        }
        if let Some(seq) = entry.rotation_fork_seq
            && !force
        {
            return Err(CoreError::RotationForkDetected { seq });
        }
        self.entries.remove(host_id);
        self.drop_pending_host_claims(host_id);
        self.rendezvous_alternates.remove(host_id);
        Ok(())
    }

    /// Removes a `Pending` (unconfirmed) peer or host entry and every unconfirmed host claim
    /// naming `peer_id`, refusing to drop `Active` or `Revoked` entries. Nothing is revoked.
    pub fn remove_pending_peer(&mut self, peer_id: &str) -> Result<(), CoreError> {
        let claims = self.pending_host_claims(peer_id).len();
        self.drop_pending_host_claims(peer_id);
        match self.entries.get(peer_id).map(|e| e.state) {
            Some(PeerState::Pending) => {
                self.entries.remove(peer_id);
                Ok(())
            }
            _ if claims > 0 => Ok(()),
            None => Err(CoreError::PeerNotFound(peer_id.to_string())),
            Some(PeerState::Revoked) => Err(CoreError::PeerRevoked(peer_id.to_string())),
            Some(PeerState::Active) => Err(CoreError::ProtocolViolation(
                "cannot remove active peer; revoke instead",
            )),
        }
    }

    /// Records a newly paired device in `Pending` state after verifying `code_mac`.
    ///
    /// Never promotes a `Pending` peer to `Active` and never un-revokes a `Revoked` peer.
    /// A `signing_pub` claimed for an existing entry follows the pinning rules of
    /// `spec/pairing-v1.md` Section 4.1: it fills a keyless entry and returns an `Active` one to
    /// `Pending` until [`Self::confirm_peer`] with the new SAS. A key differing from one pinned by
    /// any entry with the same static key, or a keyless claim for a `Pending` entry holding a key,
    /// fails with [`CoreError::ProtocolViolation`] before any field changes.
    pub fn record_pending_pair(
        &mut self,
        static_pub: [u8; 32],
        signing_pub: Option<HybridSigningPublicKey>,
        name: String,
        kind: String,
        pairing_sas: String,
    ) -> Result<&RosterEntry, CoreError> {
        self.record_pending_pair_with_at(
            static_pub,
            signing_pub,
            name,
            kind,
            pairing_sas,
            false,
            None,
        )
    }

    /// [`Self::record_pending_pair`] recording `paired_at = Some(now_unix)` for pending `/v2/relay`
    /// age checks (`spec/pairing-v1.md` Section 5.1).
    pub fn record_pending_pair_at(
        &mut self,
        static_pub: [u8; 32],
        signing_pub: Option<HybridSigningPublicKey>,
        name: String,
        kind: String,
        pairing_sas: String,
        now_unix: u64,
    ) -> Result<&RosterEntry, CoreError> {
        self.record_pending_pair_with_at(
            static_pub,
            signing_pub,
            name,
            kind,
            pairing_sas,
            false,
            Some(now_unix),
        )
    }

    /// [`Self::record_pending_pair`] with `requiring_sas`: a meeting pairing. An entry that is
    /// `Pending` when the call returns carries `sas_required`; one that stays `Active` is never
    /// flagged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_pending_pair_with_at(
        &mut self,
        static_pub: [u8; 32],
        signing_pub: Option<HybridSigningPublicKey>,
        name: String,
        kind: String,
        pairing_sas: String,
        requiring_sas: bool,
        paired_at: Option<u64>,
    ) -> Result<&RosterEntry, CoreError> {
        if !is_valid_x25519_public_key(&static_pub) {
            return Err(CoreError::IncompletePin(
                "invalid or low-order static_pub".to_string(),
            ));
        }
        let id = device_id(&static_pub);
        if self.revoked_key_conflict(&id, &id, &static_pub, signing_pub.as_ref()) {
            return Err(CoreError::PeerRevoked(id));
        }
        if let Some(existing) = self.entries.get(&id)
            && existing.state == PeerState::Revoked
            && existing.static_pub == static_pub
        {
            return Err(CoreError::PeerRevoked(id));
        }
        if let Some(claimed) = signing_pub.as_ref()
            && self.entries.values().chain(&self.pending_hosts).any(|e| {
                e.state != PeerState::Revoked
                    && e.static_pub == static_pub
                    && e.signing_pub
                        .as_ref()
                        .is_some_and(|pinned| pinned != claimed)
            })
        {
            return Err(CoreError::ProtocolViolation(
                "cannot replace pinned signing key; rotate or revoke",
            ));
        }
        if let Some(existing) = self.entries.get_mut(&id) {
            if existing.static_pub != static_pub {
                return Err(CoreError::ProtocolViolation(
                    "device_id collision with distinct static key",
                ));
            }
            let enrich = match (&existing.signing_pub, &signing_pub) {
                (Some(_), None) if existing.state == PeerState::Pending => {
                    return Err(CoreError::ProtocolViolation(
                        "keyless claim cannot supersede an unconfirmed signing key",
                    ));
                }
                (None, Some(_)) => true,
                _ => false,
            };
            existing.name = name;
            existing.kind = kind;
            existing.last_pairing_sas = Some(pairing_sas);
            existing.origin = Some(EntryOrigin::with_inbound(existing.origin));
            if enrich {
                existing.signing_pub = signing_pub;
                existing.state = PeerState::Pending;
            }
            if existing.state == PeerState::Pending {
                existing.sas_required |= requiring_sas;
                existing.paired_at = paired_at;
            }
            return Ok(&self.entries[&id]);
        }

        let entry = RosterEntry {
            device_id: id.clone(),
            name,
            kind,
            static_pub,
            signing_pub,
            rotation_seq: 0,
            state: PeerState::Pending,
            last_pairing_sas: Some(pairing_sas),
            sas_required: requiring_sas,
            grants: Vec::new(),
            relay_hints: Vec::new(),
            min_wire_version: WIRE_VERSION,
            v2_secrets: None,
            routes: Vec::new(),
            route_meta: None,
            approved_signed: Vec::new(),
            refusal: None,
            origin: Some(EntryOrigin::InboundPeer),
            rotation_fork_seq: None,
            paired_at,
        };
        self.entries.insert(id.clone(), entry);
        Ok(&self.entries[&id])
    }

    fn confirm_peer_inner(
        &mut self,
        peer_id: &str,
        expected_sas: Option<&str>,
        allow_skip_sas: bool,
    ) -> Result<&RosterEntry, CoreError> {
        let slot = self.resolve_peer(peer_id, expected_sas)?;
        let entry = self.slot_entry(&slot);
        let label = match &slot {
            HostSlot::Entry(key) => key.clone(),
            HostSlot::Pending(_) => entry.device_id.clone(),
        };
        if entry.state == PeerState::Revoked {
            return Err(CoreError::PeerRevoked(label));
        }
        entry.require_static_pin()?;
        let skip_key = match &slot {
            HostSlot::Entry(key) => key.as_str(),
            HostSlot::Pending(_) => "",
        };
        if self.revoked_key_conflict(
            skip_key,
            &entry.device_id,
            &entry.static_pub,
            entry.signing_pub.as_ref(),
        ) || self.crl_revokes_identity(&label, &entry.static_pub)
        {
            return Err(CoreError::PeerRevoked(label));
        }
        let recorded = entry.last_pairing_sas.as_deref();
        if entry.sas_required && (allow_skip_sas || expected_sas.is_none() || recorded.is_none()) {
            return Err(CoreError::PairingSasRequired);
        }
        // An `Active` entry is not promoted, so it needs no SAS; one that is named must match.
        if !allow_skip_sas
            && entry.state == PeerState::Pending
            && recorded.is_some()
            && expected_sas.is_none()
        {
            return Err(CoreError::PairingSasRequired);
        }
        if let Some(sas) = expected_sas
            && recorded != Some(sas)
        {
            return Err(CoreError::PairingSasMismatch);
        }

        match slot {
            HostSlot::Entry(_) => {
                if let Some(entry) = self.entries.get_mut(&label) {
                    entry.state = PeerState::Active;
                    entry.sas_required = false;
                }
            }
            HostSlot::Pending(i) => {
                let static_pub = self.pending_hosts[i].static_pub;
                match self.entries.get(&label) {
                    Some(e) if e.state == PeerState::Revoked => {
                        return Err(CoreError::PeerRevoked(label));
                    }
                    Some(e) if e.state == PeerState::Active || e.static_pub != static_pub => {
                        return Err(CoreError::ProtocolViolation(
                            "host_id collision with distinct pinned keys",
                        ));
                    }
                    _ => {}
                }
                let signing_pub = self.pending_hosts[i].signing_pub.as_ref();
                self.check_one_signing_key(&label, &static_pub, signing_pub)?;
                let mut entry = self.pending_hosts.remove(i);
                entry.state = PeerState::Active;
                entry.sas_required = false;
                entry.origin = Some(EntryOrigin::HostPin);
                if let Some(replaced) = self.entries.remove(&label) {
                    if replaced.origin != Some(EntryOrigin::HostPin) {
                        entry.origin = Some(EntryOrigin::Both);
                    }
                    if replaced.signing_pub == entry.signing_pub {
                        entry.grants = replaced.grants;
                    }
                }
                self.entries.insert(label.clone(), entry);
            }
        }
        self.drop_pending_host_claims(&label);
        Ok(&self.entries[&label])
    }

    /// Confirms a `Pending` peer (`pair.confirm`) and moves it to `Active` with zero
    /// non-session capabilities (default deny).
    ///
    /// Whenever a live pairing SAS is recorded on a `Pending` entry, `expected_sas` MUST be
    /// `Some(...)` and match; omitting it fails with [`CoreError::PairingSasRequired`]. Use
    /// [`Self::confirm_peer_without_sas`] only for explicit out-of-band fingerprint approval.
    /// Confirming an `Active` entry again changes nothing: it succeeds without a SAS, and a SAS
    /// that is not the recorded one fails with [`CoreError::PairingSasMismatch`].
    pub fn confirm_peer(
        &mut self,
        peer_id: &str,
        expected_sas: Option<&str>,
    ) -> Result<&RosterEntry, CoreError> {
        self.confirm_peer_inner(peer_id, expected_sas, false)
    }

    /// Confirms a `Pending` peer explicitly bypassing live SAS verification (for example after
    /// out-of-band fingerprint verification).
    pub fn confirm_peer_without_sas(&mut self, peer_id: &str) -> Result<&RosterEntry, CoreError> {
        self.confirm_peer_inner(peer_id, None, true)
    }

    /// Mints a signed [`Grant`] (`pair.mint`) for an already `Active` peer on this roster.
    ///
    /// `not_before_unix` is taken as the present: copies minted for this peer that have expired
    /// by then are dropped from the entry. It keeps the 8 newest of the others. A dropped copy
    /// stays valid at the peer until it expires or its nonce is revoked.
    pub fn mint_grant(
        &mut self,
        issuer: &EndpointIdentity,
        subject_device_id: &str,
        caps: Vec<String>,
        not_before_unix: u64,
        not_after_unix: u64,
        nonce: [u8; 16],
    ) -> Result<Grant, CoreError> {
        self.require_active(subject_device_id)?
            .require_static_pin()?;

        if not_before_unix >= not_after_unix {
            return Err(CoreError::InvalidTimestamp(
                "not_before must be strictly earlier than not_after".to_string(),
            ));
        }
        for cap in &caps {
            check_minted_path(&Capability::parse(cap)?)?;
        }

        let grant = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: issuer.host_id().to_string(),
                subject: subject_device_id.to_string(),
                caps,
                not_before: format_rfc3339_utc(not_before_unix)?,
                not_after: format_rfc3339_utc(not_after_unix)?,
                nonce: b64url_encode(&nonce),
                delegated_from: Vec::new(),
                uses: None,
                machine: None,
            },
            issuer.signing_key(),
        )?;
        let local = issuer.device_id();
        let entry = self.entry_mut(subject_device_id)?;
        let (copies, mut kept): (Vec<Grant>, Vec<Grant>) =
            entry.grants.iter().cloned().partition(|g| {
                g.subject == subject_device_id && !is_held_from(entry, g, subject_device_id, &local)
            });
        let mut copies: Vec<Grant> = copies
            .into_iter()
            .filter(|g| parse_rfc3339_utc(&g.not_after).is_ok_and(|end| end > not_before_unix))
            .collect();
        copies.push(grant.clone());
        kept.extend(copies.split_off(copies.len().saturating_sub(MAX_MINTED_COPIES)));
        entry.grants = kept;
        entry.origin = Some(EntryOrigin::with_inbound(entry.origin));
        Ok(grant)
    }

    /// The grant this device (`local_device_id`) holds from the host `host_id` and may present
    /// at `now_unix` (`spec/grants-v1.md` Section 6.2), if any.
    #[must_use]
    pub fn held_grant(&self, host_id: &str, local_device_id: &str, now_unix: u64) -> Option<Grant> {
        let entry = self.entries.get(host_id)?;
        entry
            .grants
            .iter()
            .find(|g| {
                is_held_from(entry, g, host_id, local_device_id)
                    && self.may_present_grant(g, host_id, local_device_id, now_unix)
            })
            .cloned()
    }

    /// Whether `grant` passes [`Self::check_held_grant`] with the margin still left.
    pub(crate) fn may_present_grant(
        &self,
        grant: &Grant,
        host_id: &str,
        local_device_id: &str,
        now_unix: u64,
    ) -> bool {
        self.check_held_grant(grant, host_id, local_device_id, now_unix)
            .is_ok()
            && parse_rfc3339_utc(&grant.not_after)
                .is_ok_and(|end| end >= now_unix.saturating_add(HELD_GRANT_MARGIN_SECS))
    }

    /// The host is admitted, and `grant` is small enough, for this device, rooted at that host and
    /// valid now under its pinned key and stored CRL.
    fn check_held_grant(
        &self,
        grant: &Grant,
        host_id: &str,
        local_device_id: &str,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        self.require_active(host_id)?;
        check_delivered_size(grant)?;
        verify_grant_with_chain(
            grant,
            local_device_id,
            host_id,
            now_unix,
            self.crl(host_id),
            |issuer| self.lookup_active_signing_key(issuer),
        )
    }

    /// Makes `grant` the one grant held from the host `host_id`, after checking it as
    /// [`Self::held_grant`] does (without the margin). Grants minted for that peer are kept.
    /// Returns `false` when it already was the held grant, so nothing needs to be stored.
    pub fn store_held_grant(
        &mut self,
        host_id: &str,
        local_device_id: &str,
        grant: Grant,
        now_unix: u64,
    ) -> Result<bool, CoreError> {
        self.check_held_grant(&grant, host_id, local_device_id, now_unix)?;
        let entry = self.entry_mut(host_id)?;
        let (held, mut kept): (Vec<Grant>, Vec<Grant>) = entry
            .grants
            .iter()
            .cloned()
            .partition(|g| is_held_from(entry, g, host_id, local_device_id));
        if held == std::slice::from_ref(&grant) {
            return Ok(false);
        }
        kept.push(grant);
        entry.grants = kept;
        Ok(true)
    }

    /// Updates cached `relay_hints` for an existing non-revoked peer without modifying cryptographic pins or grants.
    pub fn update_relay_hints(
        &mut self,
        peer_id: &str,
        relay_hints: Vec<String>,
    ) -> Result<&RosterEntry, CoreError> {
        let entry = self
            .entries
            .get_mut(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.state == PeerState::Revoked {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        entry.relay_hints = relay_hints;
        Ok(&self.entries[peer_id])
    }

    /// Revokes every entry sharing the revoked keys. With `clear_notices` (a silent revocation,
    /// a fork, or a revoked claim) it also drops their refusal notices, so no alias keeps
    /// refusing for keys the host revoked without a notice.
    fn revoke_siblings_by_keys(
        &mut self,
        revoked_static: [u8; 32],
        revoked_signing: Option<&HybridSigningPublicKey>,
        clear_notices: bool,
    ) {
        self.revoke_siblings_by_keys_with_fork(
            revoked_static,
            revoked_signing,
            clear_notices,
            None,
        );
    }

    fn revoke_siblings_by_keys_with_fork(
        &mut self,
        revoked_static: [u8; 32],
        revoked_signing: Option<&HybridSigningPublicKey>,
        clear_notices: bool,
        fork_seq: Option<u64>,
    ) {
        for other in self.entries.values_mut() {
            let shares_static = revoked_static != [0u8; 32] && other.static_pub == revoked_static;
            let shares_signing = revoked_signing.is_some_and(|r| {
                other
                    .signing_pub
                    .as_ref()
                    .is_some_and(|o| signing_keys_share_identity(r, o))
            });
            if shares_static || shares_signing {
                other.state = PeerState::Revoked;
                other.grants.clear();
                other.v2_secrets = None;
                if clear_notices {
                    other.refusal = None;
                }
                if let Some(seq) = fork_seq {
                    other.rotation_fork_seq = other.rotation_fork_seq.or(Some(seq));
                }
            }
        }
        self.pending_hosts.retain(|claim| {
            let shares_static = revoked_static != [0u8; 32] && claim.static_pub == revoked_static;
            let shares_signing = revoked_signing.is_some_and(|r| {
                claim
                    .signing_pub
                    .as_ref()
                    .is_some_and(|o| signing_keys_share_identity(r, o))
            });
            !(shares_static || shares_signing)
        });
        if let Some(sig) = revoked_signing {
            for anchor in self.trust_anchors.values_mut() {
                if signing_keys_share_identity(&anchor.signing_pub, sig) {
                    anchor.state = AnchorState::Revoked;
                }
            }
        }
    }

    /// Marks `peer_id` (and any sibling entry sharing its cryptographic keys) as `Revoked`
    /// and clears any stored grants and v2 secrets.
    ///
    /// An `Active` or `Revoked` entry under `peer_id` is revoked directly. Otherwise `peer_id`
    /// first names the unconfirmed host claims whose handshake-authenticated
    /// `device_id(static_pub)` equals it ([`Self::revoke_pending_host`]); only when none does is
    /// it resolved as in [`Self::confirm_peer`], against a `Pending` entry under it and the claims
    /// naming it as their `host_id`. Revoking a claim drops it and revokes its keys, never the
    /// `host_id` it named or an entry holding other keys. Unconfirmed claims sharing the revoked
    /// keys are dropped.
    ///
    /// Silent: it records no refusal notice and clears any notice an earlier revocation
    /// recorded. [`Self::revoke_peer_at`] with `notify: true` records one per the policy.
    pub fn revoke_peer(&mut self, peer_id: &str) -> Result<(), CoreError> {
        self.revoke_peer_noticed(peer_id, None).map(drop)
    }

    /// Revokes `peer_id` as [`Self::revoke_peer`] does, and records a refusal notice at
    /// `now_unix` when `notify` is set (`spec/pairing-v1.md` Section 5.1).
    ///
    /// A notice is recorded only when an `Active` or `Pending` entry under `peer_id` becomes
    /// `Revoked` and [`RefusalPolicy::revoked_notice_ttl_secs`] is not `0`. It expires at
    /// `now_unix + ttl` (saturating) and keeps the entry's v2 `reconnect_secret` as its refusal
    /// secret; `mailbox_secret` is zeroized. Re-revoking a `Revoked` entry never creates or
    /// extends a notice: `notify: false` clears it, `notify: true` leaves it unchanged. Siblings
    /// sharing the revoked keys and unconfirmed host claims never get a notice.
    pub fn revoke_peer_at(
        &mut self,
        peer_id: &str,
        notify: bool,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        self.revoke_peer_noticed(peer_id, notify.then_some(now_unix))
            .map(drop)
    }

    /// Revokes `peer_id` exactly as [`Self::revoke_peer_at`] does, and returns what else the
    /// call reached: every other peer and trust anchor that was usable before it and is revoked
    /// after it, peers first, each in id order. Unconfirmed host claims are not listed.
    pub fn revoke_peer_listing_at(
        &mut self,
        peer_id: &str,
        notify: bool,
        now_unix: u64,
    ) -> Result<Vec<AlsoRevoked>, CoreError> {
        let peers: Vec<String> = self
            .entries
            .iter()
            .filter(|(key, entry)| {
                key.as_str() != peer_id
                    && entry.state != PeerState::Revoked
                    && !self.revokes_entry(entry)
            })
            .map(|(key, _)| key.clone())
            .collect();
        let anchors: Vec<String> = self
            .trust_anchors
            .keys()
            .filter(|id| self.lookup_active_anchor_key(id).is_some())
            .cloned()
            .collect();
        let static_pub = self.revoke_peer_noticed(peer_id, notify.then_some(now_unix))?;
        let peers = peers.into_iter().filter_map(|id| {
            let entry = self.entries.get(&id)?;
            let reason = if static_pub != [0u8; 32] && entry.static_pub == static_pub {
                RevokedReason::SameStaticKey
            } else {
                RevokedReason::SameSigningKey
            };
            (entry.state == PeerState::Revoked).then(|| AlsoRevoked {
                name: entry.name.clone(),
                kind: RevokedKind::Peer,
                reason,
                id,
            })
        });
        // An anchor has no static key: only the signing key reaches it.
        let anchors = anchors.into_iter().filter_map(|id| {
            let anchor = self.trust_anchors.get(&id)?;
            (anchor.state == AnchorState::Revoked).then(|| AlsoRevoked {
                name: id.clone(),
                kind: RevokedKind::TrustAnchor,
                reason: RevokedReason::SameSigningKey,
                id,
            })
        });
        Ok(peers.chain(anchors).collect())
    }

    /// Returns the static key it revoked.
    fn revoke_peer_noticed(
        &mut self,
        peer_id: &str,
        notify_at: Option<u64>,
    ) -> Result<[u8; 32], CoreError> {
        if self
            .entries
            .get(peer_id)
            .is_some_and(|e| e.state != PeerState::Pending)
        {
            return self.revoke_entry(peer_id, notify_at);
        }
        if let Some(static_pub) = self
            .pending_hosts
            .iter()
            .map(|e| e.static_pub)
            .find(|key| device_id(key) == peer_id)
        {
            self.revoke_pending_host(peer_id)?;
            return Ok(static_pub);
        }
        match self.resolve_peer(peer_id, None)? {
            HostSlot::Entry(key) => self.revoke_entry(&key, notify_at),
            HostSlot::Pending(i) => {
                let claim = self.pending_hosts.remove(i);
                let static_pub = claim.static_pub;
                self.revoke_claim_keys(claim);
                Ok(static_pub)
            }
        }
    }

    /// Revokes the keys of every unconfirmed host claim whose `device_id(static_pub)` equals
    /// `static_device_id`, matching only that handshake-authenticated id, never a claimed
    /// `host_id`, and never revoking an entry that holds other keys or any label.
    pub fn revoke_pending_host(&mut self, static_device_id: &str) -> Result<(), CoreError> {
        let mut removed = Vec::new();
        self.pending_hosts.retain(|e| {
            let hit = device_id(&e.static_pub) == static_device_id;
            if hit {
                removed.push(e.clone());
            }
            !hit
        });
        if removed.is_empty() {
            return Err(CoreError::PeerNotFound(static_device_id.to_string()));
        }
        for claim in removed {
            self.revoke_claim_keys(claim);
        }
        Ok(())
    }

    fn revoke_entry(&mut self, key: &str, notify_at: Option<u64>) -> Result<[u8; 32], CoreError> {
        let policy = self.refusal_policy;
        let (revoked_static, revoked_signing) = {
            let entry = self
                .entries
                .get_mut(key)
                .ok_or_else(|| CoreError::PeerNotFound(key.to_string()))?;
            entry.apply_revocation_notice(policy, notify_at);
            entry.state = PeerState::Revoked;
            entry.grants.clear();
            entry.v2_secrets = None;
            (entry.static_pub, entry.signing_pub.clone())
        };
        self.revoke_siblings_by_keys(
            revoked_static,
            revoked_signing.as_ref(),
            notify_at.is_none(),
        );
        Ok(revoked_static)
    }

    /// Records the keys of a dropped claim as `Revoked`. The entry under
    /// `device_id(static_pub)` carries them only when it holds the same static key and no other
    /// signing key (a missing one is filled from the claim, and a claim without one is covered
    /// by any); otherwise a revoked record is kept
    /// under a key no `host_id` can take, so no label and no entry holding other keys is revoked.
    fn revoke_claim_keys(&mut self, claim: RosterEntry) {
        let (static_pub, signing_pub) = (claim.static_pub, claim.signing_pub.clone());
        self.record_revoked_keys(claim);
        self.revoke_siblings_by_keys(static_pub, signing_pub.as_ref(), true);
    }

    /// The first half of [`Self::revoke_claim_keys`]: the record alone, without its siblings.
    fn record_revoked_keys(&mut self, mut claim: RosterEntry) {
        let own = device_id(&claim.static_pub);
        match self.entries.get_mut(&own) {
            Some(entry)
                if entry.static_pub == claim.static_pub
                    && (entry.signing_pub.is_none()
                        || claim.signing_pub.is_none()
                        || entry.signing_pub == claim.signing_pub) =>
            {
                if entry.signing_pub.is_none() {
                    entry.signing_pub.clone_from(&claim.signing_pub);
                }
                entry.state = PeerState::Revoked;
                entry.grants.clear();
                entry.v2_secrets = None;
                entry.refusal = None;
            }
            _ => {
                let signing = claim.signing_pub.as_ref().map_or_else(
                    || "none".to_string(),
                    |k| hex::encode(&k.sha256_hash()[..8]),
                );
                let key = format!("{own}#revoked-{signing}");
                claim.device_id.clone_from(&key);
                claim.state = PeerState::Revoked;
                claim.grants.clear();
                claim.v2_secrets = None;
                claim.refusal = None;
                claim.last_pairing_sas = None;
                claim.sas_required = false;
                claim.origin = Some(EntryOrigin::InboundPeer);
                claim.rotation_fork_seq = None;
                self.entries.insert(key, claim);
            }
        }
    }

    /// Raises the minimum wire protocol version required for `peer_id` (anti-downgrade floor).
    ///
    /// Refuses decreasing `min_wire_version` below the already-persisted floor and rejects
    /// revoked or unknown peers.
    pub fn set_peer_min_wire_version(
        &mut self,
        peer_id: &str,
        min_wire_version: u8,
    ) -> Result<(), CoreError> {
        if min_wire_version != WIRE_VERSION && min_wire_version != WIRE_VERSION_V2 {
            return Err(CoreError::UnsupportedVersion(min_wire_version));
        }
        let entry = self
            .entries
            .get_mut(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.state == PeerState::Revoked {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        if min_wire_version < entry.min_wire_version {
            return Err(CoreError::VersionDowngrade {
                peer_min: entry.min_wire_version,
                negotiated: min_wire_version,
            });
        }
        entry.min_wire_version = min_wire_version;
        Ok(())
    }

    /// Returns the persisted anti-downgrade wire version floor (`1` or `2`) for `static_pub`.
    #[must_use]
    pub fn pairing_floor(&self, static_pub: &[u8; 32]) -> u8 {
        self.entries
            .values()
            .chain(&self.pending_hosts)
            .filter(|e| &e.static_pub == static_pub)
            .map(|e| e.min_wire_version)
            .max()
            .unwrap_or(WIRE_VERSION)
    }

    /// Enforces `peer_id`'s persisted `min_wire_version` floor against `negotiated_version`.
    ///
    /// Fails closed with [`CoreError::PeerNotFound`] if `peer_id` is absent from the roster.
    pub fn enforce_min_wire_version(
        &self,
        peer_id: &str,
        negotiated_version: u8,
    ) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.min_wire_version > negotiated_version {
            return Err(CoreError::VersionDowngrade {
                peer_min: entry.min_wire_version,
                negotiated: negotiated_version,
            });
        }
        Ok(())
    }

    /// Stores zeroizing v2 reconnect and blinded mailbox secrets on a non-revoked peer entry.
    pub fn set_peer_v2_secrets(
        &mut self,
        peer_id: &str,
        secrets: V2PeerSecrets,
    ) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.state == PeerState::Revoked {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        entry.v2_secrets = Some(secrets);
        Ok(())
    }

    /// Upgrades a non-revoked peer to Wire v2 (`min_wire_version >= 2`) and stores its v2 secrets.
    pub fn upgrade_peer_to_v2(
        &mut self,
        peer_id: &str,
        secrets: V2PeerSecrets,
    ) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.state == PeerState::Revoked {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        entry.min_wire_version = entry.min_wire_version.max(WIRE_VERSION_V2);
        entry.v2_secrets = Some(secrets);
        Ok(())
    }

    /// The `Active`, unrevoked entries the verified `chain` speaks for: they pin a signing key it
    /// replaces together with the static key of that time, which the record before gives, or
    /// `pinned` for the keys the chain was verified from. Neither a record nor a first pairing
    /// with a host proves who owns a signing key, so an equal signing key alone does not make an
    /// entry the same device, and a first key with an unknown static key moves nothing.
    fn entries_rotated_by(
        &self,
        chain: &[RotationRecord],
        pinned: (&HybridSigningPublicKey, &[u8; 32]),
    ) -> BTreeSet<String> {
        let mut linked = BTreeSet::new();
        let mut before = None;
        for record in chain {
            let Ok(signing) = HybridSigningPublicKey::from_b64url(&record.prev_signing_pub) else {
                break;
            };
            let old_static = before.or_else(|| (signing == *pinned.0).then_some(*pinned.1));
            before = b64url_decode_array::<32>(&record.new_static_pub).ok();
            let entries = self.entries.iter().filter(|(key, e)| {
                e.state == PeerState::Active
                    && e.signing_pub.as_ref() == Some(&signing)
                    && Some(e.static_pub) == old_static
                    && e.rotation_seq < record.seq
                    && !self.is_manifest_pinned(key)
                    && !self.revokes_entry(e)
            });
            linked.extend(entries.map(|(key, _)| key.clone()));
        }
        linked
    }

    /// Verifies `HostHello.rotation` against `peer_id`'s pinned keys and advances pins on success.
    ///
    /// Every other `Active` entry that pins keys the verified chain replaces gets the new keys
    /// in the same step, so a two-way pair stays one device and revoking either entry reaches
    /// both. That includes an entry an earlier rotation left behind when the chain shows its keys,
    /// also when it brings `peer_id` nothing new. Labels, grants and wire floors stay as they are.
    /// Without v2 secrets of its own the entry of `peer_id` takes over those of another `Active`
    /// entry with the old static key.
    ///
    /// Fails with [`CoreError::PeerRevoked`], changing nothing, when an entry, revocation list or
    /// trust anchor here revokes the pinned keys or any key the chain adds after them. A revoked
    /// key from before the pin does not count: the device was paired again since.
    ///
    /// A confirmed trust-root rotation fork immediately transitions the entry to `Revoked` and
    /// clears its grants before returning [`CoreError::RotationForkDetected`].
    pub fn apply_verified_rotation(
        &mut self,
        peer_id: &str,
        chain: &[RotationRecord],
        presented_static: &[u8; 32],
        presented_signing: &HybridSigningPublicKey,
    ) -> Result<u64, CoreError> {
        let (pinned_static, pinned_signing, pinned_seq) = {
            let entry = self
                .entries
                .get(peer_id)
                .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
            match entry.state {
                PeerState::Pending => return Err(CoreError::PeerPending(peer_id.to_string())),
                PeerState::Revoked => return Err(CoreError::PeerRevoked(peer_id.to_string())),
                PeerState::Active => {}
            }
            let (stat, sig) = entry.require_complete_pin()?;
            (stat, sig, entry.rotation_seq)
        };

        match verify_rotation_chain(
            &pinned_signing,
            &pinned_static,
            pinned_seq,
            chain,
            presented_static,
            presented_signing,
        ) {
            Ok(new_seq) => {
                let mut linked = self.entries_rotated_by(chain, (&pinned_signing, &pinned_static));
                if new_seq > pinned_seq {
                    linked.insert(peer_id.to_string());
                }
                let mut keys = Vec::new();
                for record in chain.iter().filter(|r| r.seq > pinned_seq) {
                    keys.push((
                        b64url_decode_array(&record.new_static_pub)?,
                        HybridSigningPublicKey::from_b64url(&record.new_signing_pub)?,
                    ));
                }
                let revoked = |(static_pub, signing_pub): &([u8; 32], HybridSigningPublicKey)| {
                    linked.iter().any(|key| {
                        self.revoked_key_conflict(key, key, static_pub, Some(signing_pub))
                    })
                };
                if self.lookup_active_by_static(&pinned_static).is_err() || keys.iter().any(revoked)
                {
                    return Err(CoreError::PeerRevoked(peer_id.to_string()));
                }
                if new_seq > pinned_seq {
                    let shared = self
                        .entries
                        .values()
                        .filter(|e| e.state == PeerState::Active && e.static_pub == pinned_static)
                        .find_map(|e| e.v2_secrets.clone());
                    let entry = self.entry_mut(peer_id)?;
                    if entry.v2_secrets.is_none() {
                        entry.v2_secrets = shared;
                    }
                }
                for key in &linked {
                    if let Some(entry) = self.entries.get_mut(key) {
                        entry.static_pub = *presented_static;
                        entry.signing_pub = Some(presented_signing.clone());
                        entry.rotation_seq = new_seq;
                    }
                }
                Ok(new_seq)
            }
            Err(err @ CoreError::RotationForkDetected { seq }) => {
                let keys = self.entries.get_mut(peer_id).map(|entry| {
                    entry.refusal = None;
                    entry.state = PeerState::Revoked;
                    entry.rotation_fork_seq = entry.rotation_fork_seq.or(Some(seq));
                    entry.grants.clear();
                    entry.v2_secrets = None;
                    (entry.static_pub, entry.signing_pub.clone())
                });
                if let Some((revoked_static, revoked_signing)) = keys {
                    self.revoke_siblings_by_keys_with_fork(
                        revoked_static,
                        revoked_signing.as_ref(),
                        true,
                        Some(seq),
                    );
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Validates a signed [`RevocationList`], enforces monotonic `seq`, updates revoked peers, and
    /// persists the latest CRL for `expected_issuer`.
    ///
    /// Silent: entries it revokes get no refusal notice, and entries it lists that are already
    /// `Revoked` lose theirs. See [`Self::ingest_crl_at`].
    ///
    /// For lists signed by this host or fed in by the application: every listed device is
    /// revoked here, whoever issued the list, also when the same list or a newer one was already
    /// received from the issuer. A list a peer sends goes to [`Self::ingest_received_crl`].
    pub fn ingest_crl(
        &mut self,
        crl: RevocationList,
        expected_issuer: &str,
        issuer_signing_pub: &HybridSigningPublicKey,
    ) -> Result<(), CoreError> {
        self.ingest_crl_noticed(crl, expected_issuer, issuer_signing_pub, false, None)
            .map(|_| ())
    }

    /// Ingests `crl` as [`Self::ingest_crl`] does. When `notify` is set, each `Active` or
    /// `Pending` entry it revokes records a refusal notice at `now_unix`, as
    /// [`Self::revoke_peer_at`] does. Pass `notify: true` only for the host's own CRL
    /// (`spec/pairing-v1.md` Section 5.1).
    pub fn ingest_crl_at(
        &mut self,
        crl: RevocationList,
        expected_issuer: &str,
        issuer_signing_pub: &HybridSigningPublicKey,
        notify: bool,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        self.ingest_crl_noticed(
            crl,
            expected_issuer,
            issuer_signing_pub,
            false,
            notify.then_some(now_unix),
        )
        .map(|_| ())
    }

    /// Ingests a [`RevocationList`] the peer `expected_issuer` sent over a session
    /// (`spec/pairing-v1.md` Section 5.2).
    ///
    /// Validated and stored in full as [`Self::ingest_crl`] does, so it governs this device's
    /// access at the issuer, the grants the issuer signed and the groups it is the root of. Of
    /// the entries and trust anchors here it revokes only the issuer's own. Silent.
    ///
    /// Returns whether the list was taken. One from a host whose label is also the id of a trust
    /// anchor with another signing key is not: that slot holds the anchor's own list.
    pub fn ingest_received_crl(
        &mut self,
        crl: RevocationList,
        expected_issuer: &str,
        issuer_signing_pub: &HybridSigningPublicKey,
    ) -> Result<bool, CoreError> {
        self.ingest_crl_noticed(crl, expected_issuer, issuer_signing_pub, true, None)
    }

    fn ingest_crl_noticed(
        &mut self,
        crl: RevocationList,
        expected_issuer: &str,
        issuer_signing_pub: &HybridSigningPublicKey,
        received: bool,
        notify_at: Option<u64>,
    ) -> Result<bool, CoreError> {
        if crl.v != 1 {
            return Err(CoreError::CrlUnsupportedVersion(crl.v));
        }
        if crl.issuer != expected_issuer {
            return Err(CoreError::CrlIssuerMismatch {
                expected: expected_issuer.to_string(),
                got: crl.issuer,
            });
        }
        verify_crl_signature(&crl, issuer_signing_pub)?;
        let anchor = self.trust_anchors.get(expected_issuer);
        if received
            && anchor
                .is_some_and(|a| !signing_keys_share_identity(&a.signing_pub, issuer_signing_pub))
        {
            return Ok(false);
        }

        if let Some(existing) = self.crls.get(expected_issuer) {
            let identical = existing == &crl;
            let current = existing.seq;
            if crl.seq <= current {
                let widened = !received && {
                    let listed = crl.revoked_devices.iter().cloned().collect();
                    self.widen_received_crl(expected_issuer, &listed, notify_at)
                };
                if identical || widened {
                    return Ok(true);
                }
                return Err(CoreError::CrlStaleSeq {
                    current,
                    got: crl.seq,
                });
            }
            // Revocation is permanent (`spec/pairing-v1.md` Section 5.2): a newer list never
            // drops a device or nonce an older one revoked.
            if !existing
                .revoked_devices
                .iter()
                .all(|d| crl.revoked_devices.contains(d))
                || !existing
                    .revoked_nonces
                    .iter()
                    .all(|n| crl.revoked_nonces.contains(n))
            {
                return Err(CoreError::ProtocolViolation(
                    "CRL must not drop previously revoked devices or nonces",
                ));
            }
        }

        let mut wide = self.wide_revocations(expected_issuer);
        if received {
            self.revoke_sender(&crl.revoked_devices, expected_issuer, issuer_signing_pub);
        } else {
            wide.extend(crl.revoked_devices.iter().cloned());
            self.apply_revoked_devices(&crl.revoked_devices, notify_at);
        }
        self.crls.insert(expected_issuer.to_string(), crl);
        self.set_wide_revocations(expected_issuer, wide);
        Ok(true)
    }

    /// Revokes the peer that sent a list under `label`, signed by `signing`, when `ids` name an
    /// entry with its static key or a trust anchor with its signing key. An entry that pins the
    /// static key with another signing key is not marked: [`Self::revokes_device`] refuses its
    /// static key all the same.
    fn revoke_sender(&mut self, ids: &[String], label: &str, signing: &HybridSigningPublicKey) {
        let static_pub = self.entries.get(label).map(|e| e.static_pub);
        let named = self.entries.iter().any(|(key, e)| {
            Some(e.static_pub) == static_pub
                && ids
                    .iter()
                    .any(|id| id == key || *id == e.device_id || *id == device_id(&e.static_pub))
        }) || ids.iter().any(|id| {
            self.trust_anchors
                .get(id)
                .is_some_and(|a| signing_keys_share_identity(&a.signing_pub, signing))
        });
        if named {
            let static_pub = static_pub.unwrap_or_default();
            self.revoke_sender_keys(&static_pub, Some(signing));
        }
    }

    /// Revokes what is proven to be the sender of a list: every entry and trust anchor with the
    /// key that signed it, and the entries that share its static key and pin no signing key.
    ///
    /// A host does not prove the signing key it names at pairing. An entry with the static key and
    /// another signing key would, once `Revoked`, refuse the owner of that key too.
    fn revoke_sender_keys(
        &mut self,
        static_pub: &[u8; 32],
        signing: Option<&HybridSigningPublicKey>,
    ) {
        self.revoke_siblings_by_keys([0u8; 32], signing, true);
        self.pending_hosts.retain(|c| c.static_pub != *static_pub);
        for entry in self.entries.values_mut() {
            if entry.static_pub == *static_pub && entry.signing_pub.is_none() {
                entry.state = PeerState::Revoked;
                entry.grants.clear();
                entry.v2_secrets = None;
                entry.refusal = None;
            }
        }
    }

    /// Revokes the entries and trust anchors `ids` name, with their siblings.
    fn apply_revoked_devices(&mut self, ids: &[String], notify_at: Option<u64>) {
        let policy = self.refusal_policy;
        let mut revoked_keys = Vec::new();
        for revoked_id in ids {
            for (key, entry) in self.entries.iter_mut() {
                let named = key == revoked_id
                    || &entry.device_id == revoked_id
                    || &device_id(&entry.static_pub) == revoked_id;
                if named {
                    entry.apply_revocation_notice(policy, notify_at);
                    entry.state = PeerState::Revoked;
                    entry.grants.clear();
                    entry.v2_secrets = None;
                    revoked_keys.push((entry.static_pub, entry.signing_pub.clone()));
                }
            }
            if let Some(anchor) = self.trust_anchors.get_mut(revoked_id) {
                anchor.state = AnchorState::Revoked;
                revoked_keys.push(([0u8; 32], Some(anchor.signing_pub.clone())));
            }
        }
        for (revoked_static, revoked_signing) in revoked_keys {
            self.revoke_siblings_by_keys(
                revoked_static,
                revoked_signing.as_ref(),
                notify_at.is_none(),
            );
        }
    }

    /// Finds an active peer matching `static_pub`, rejecting unknown, pending, or revoked peers.
    ///
    /// A wrapper over [`Self::resolve_static`] that maps each non-active resolution to its error.
    pub fn lookup_active_by_static(
        &self,
        static_pub: &[u8; 32],
    ) -> Result<&RosterEntry, CoreError> {
        if !is_valid_x25519_public_key(static_pub) {
            return Err(CoreError::IncompletePin(
                "invalid or low-order static_pub".to_string(),
            ));
        }
        match self.resolve_static(static_pub) {
            StaticResolution::Active(entry) => {
                entry.require_static_pin()?;
                Ok(entry)
            }
            StaticResolution::Revoked(entry) => {
                Err(CoreError::PeerRevoked(entry.device_id.clone()))
            }
            StaticResolution::Pending(entry) => {
                Err(CoreError::PeerPending(entry.device_id.clone()))
            }
            StaticResolution::NotFound => Err(CoreError::PeerNotFound(device_id(static_pub))),
        }
    }

    /// Resolves `static_pub` across every entry holding it (`spec/wire-v1.md` Section 3.3).
    ///
    /// Revoked wins: any matching `Revoked` entry, or a matching `Active` entry that
    /// [`Self::revokes_device`] covers, makes the key revoked. Otherwise an `Active` entry wins
    /// over a `Pending` one. Among several `Active` entries the one keyed by the key's device id
    /// names the peer (a two-way pair under a custom host id has both). After a rotation no entry
    /// may have that key, and the first by roster key that is not a pinned host names it, else the
    /// first. Unconfirmed host claims are not entries and never match; they count only toward the
    /// wire floor ([`Self::pairing_floor`]).
    #[must_use]
    pub fn resolve_static(&self, static_pub: &[u8; 32]) -> StaticResolution<'_> {
        let mut revoked: Option<&RosterEntry> = None;
        let mut revoked_active: Option<&RosterEntry> = None;
        let mut active: Option<&RosterEntry> = None;
        let mut pending: Option<&RosterEntry> = None;
        let own_id = device_id(static_pub);
        let rank = |entry: &RosterEntry| (entry.device_id == own_id, entry.kind != "host");
        for (_, entry) in self
            .entries
            .iter()
            .filter(|(_, e)| e.static_pub == *static_pub)
        {
            match entry.state {
                PeerState::Revoked => {
                    revoked.get_or_insert(entry);
                }
                PeerState::Pending => pending = Some(entry),
                PeerState::Active => {
                    if self.revokes_entry(entry) {
                        revoked_active.get_or_insert(entry);
                    }
                    if active.is_none_or(|best| rank(entry) > rank(best)) {
                        active = Some(entry);
                    }
                }
            }
        }
        if let Some(entry) = revoked.or(revoked_active) {
            return StaticResolution::Revoked(entry);
        }
        if let Some(entry) = active {
            return StaticResolution::Active(entry);
        }
        pending.map_or(StaticResolution::NotFound, StaticResolution::Pending)
    }

    /// Returns the refusal a responder may send to `static_pub` at `now_unix`, before the
    /// listener mode and the refusal limiter are applied (`spec/wire-v1.md` Section 3.3).
    ///
    /// `Revoked` when the key resolves as revoked and any matching entry that is not
    /// manifest-pinned carries a live notice; an `Active` entry a stored CRL revokes counts as
    /// carrying one while revoked notices are enabled. `Pending` when the key resolves as pending,
    /// pending notices are on, and no matching `Pending` entry is manifest-pinned. Otherwise
    /// `None`. The caller checks the wire floor first.
    #[must_use]
    pub fn refusal_for_static(
        &self,
        static_pub: &[u8; 32],
        now_unix: u64,
    ) -> Option<RefusalReason> {
        let matching = || {
            self.entries
                .iter()
                .filter(move |(_, e)| e.static_pub == *static_pub)
        };
        match self.resolve_static(static_pub) {
            StaticResolution::Revoked(_) => matching()
                .filter(|(key, _)| !self.is_manifest_pinned(key))
                .any(|(_, e)| match e.state {
                    PeerState::Revoked => e.refusal.as_ref().is_some_and(|n| n.is_live(now_unix)),
                    PeerState::Active => {
                        self.refusal_policy.revoked_notices_enabled() && self.crl_revokes_entry(e)
                    }
                    PeerState::Pending => false,
                })
                .then_some(RefusalReason::Revoked),
            StaticResolution::Pending(_) => (self.refusal_policy.pending
                && !matching()
                    .any(|(key, e)| e.state == PeerState::Pending && self.is_manifest_pinned(key)))
            .then_some(RefusalReason::Pending),
            StaticResolution::Active(_) | StaticResolution::NotFound => None,
        }
    }

    /// The host refusal policy (`spec/pairing-v1.md` Section 5.1).
    #[must_use]
    pub const fn refusal_policy(&self) -> RefusalPolicy {
        self.refusal_policy
    }

    /// Replaces the host refusal policy. Notices already recorded keep their expiry.
    pub fn set_refusal_policy(&mut self, policy: RefusalPolicy) {
        self.refusal_policy = policy;
    }

    /// Drops every refusal notice that is no longer live at `now_unix`, zeroizing its secret.
    /// Returns the number dropped. Call on roster load and save and before classifying an
    /// inbound connection.
    pub fn prune_expired_refusal_notices(&mut self, now_unix: u64) -> usize {
        let expired = |e: &RosterEntry| e.refusal.as_ref().is_some_and(|n| !n.is_live(now_unix));
        // Every inbound connection calls this, so it leaves the revision alone.
        if !self.entries.values().any(expired) {
            return 0;
        }
        let mut pruned = 0;
        for entry in self.entries.values_mut() {
            if expired(entry) {
                entry.refusal = None;
                pruned += 1;
            }
        }
        pruned
    }

    /// Drops the refusal notice of the entry under `peer_id`, which stays `Revoked`
    /// (`spec/pairing-v1.md` Section 5.2: a host never re-admits a revoked key).
    pub fn clear_refusal_notice(&mut self, peer_id: &str) -> Result<(), CoreError> {
        self.entry_mut(peer_id)?.refusal = None;
        Ok(())
    }

    /// Returns the pinned hybrid signing public key of an `Active` peer for grant verification,
    /// enforcing revocation precedence across sibling entries and ingested CRLs.
    #[must_use]
    pub fn lookup_active_signing_key(&self, issuer_id: &str) -> Option<HybridSigningPublicKey> {
        if self.entries.iter().any(|(k, e)| {
            (k == issuer_id || e.device_id == issuer_id) && e.state == PeerState::Revoked
        }) {
            return None;
        }
        let entry = self
            .entries
            .get(issuer_id)
            .filter(|e| e.state == PeerState::Active)
            .or_else(|| {
                self.entries
                    .values()
                    .find(|e| e.device_id == issuer_id && e.state == PeerState::Active)
            })?;
        let sig_pub = entry.signing_pub.clone()?;
        let cand_derived_id = device_id(&entry.static_pub);

        let sibling_revoked = self.entries.values().any(|other| {
            other.state == PeerState::Revoked
                && (other.device_id == issuer_id
                    || other.device_id == entry.device_id
                    || (other.device_id == cand_derived_id && !self.revoked_by_its_own_list(other))
                    || other.static_pub == entry.static_pub
                    || other
                        .signing_pub
                        .as_ref()
                        .is_some_and(|o| signing_keys_share_identity(&sig_pub, o)))
        }) || self.trust_anchors.values().any(|a| {
            a.state == AnchorState::Revoked && signing_keys_share_identity(&a.signing_pub, &sig_pub)
        });
        if sibling_revoked {
            return None;
        }

        if self.crl_revokes_identity(issuer_id, &entry.static_pub) || self.crl_revokes_entry(entry)
        {
            return None;
        }

        Some(sig_pub)
    }

    /// Registers an active external hybrid trust anchor for autonomous M2M enrollment.
    ///
    /// Fails closed if `anchor_id` is empty/malformed, `signing_pub` is invalid, any sibling
    /// sharing `signing_pub` (or `anchor_id`) is revoked, or an existing entry pins a differing key.
    pub fn add_trust_anchor(
        &mut self,
        anchor_id: String,
        signing_pub: HybridSigningPublicKey,
    ) -> Result<&TrustAnchor, CoreError> {
        if anchor_id.is_empty() || anchor_id == "*" || has_control_chars(&anchor_id) {
            return Err(CoreError::IncompletePin(anchor_id));
        }

        let sibling_revoked = self.trust_anchors.values().any(|a| {
            a.state == AnchorState::Revoked
                && (a.anchor_id == anchor_id
                    || signing_keys_share_identity(&a.signing_pub, &signing_pub))
        }) || self.entries.values().any(|e| {
            e.state == PeerState::Revoked
                && ((e.device_id == anchor_id && !self.revoked_by_its_own_list(e))
                    || e.signing_pub
                        .as_ref()
                        .is_some_and(|s| signing_keys_share_identity(s, &signing_pub)))
        }) || self.crl_revokes_widely(&anchor_id);
        if sibling_revoked {
            return Err(CoreError::PeerRevoked(anchor_id));
        }

        if let Some(existing) = self.trust_anchors.get(&anchor_id) {
            if existing.signing_pub != signing_pub {
                return Err(CoreError::ProtocolViolation("trust anchor key conflict"));
            }
            return Ok(&self.trust_anchors[&anchor_id]);
        }

        self.trust_anchors.insert(
            anchor_id.clone(),
            TrustAnchor {
                anchor_id: anchor_id.clone(),
                signing_pub,
                state: AnchorState::Active,
            },
        );
        Ok(&self.trust_anchors[&anchor_id])
    }

    /// Marks `anchor_id` (and any sibling anchors or peers sharing its `signing_pub`) as `Revoked`.
    pub fn revoke_trust_anchor(&mut self, anchor_id: &str) -> Result<(), CoreError> {
        let revoked_pub = {
            let anchor = self
                .trust_anchors
                .get_mut(anchor_id)
                .ok_or_else(|| CoreError::PeerNotFound(anchor_id.to_string()))?;
            anchor.state = AnchorState::Revoked;
            anchor.signing_pub.clone()
        };
        self.revoke_siblings_by_keys([0u8; 32], Some(&revoked_pub), true);
        Ok(())
    }

    /// Returns a trust anchor record by identifier.
    #[must_use]
    pub fn trust_anchor(&self, anchor_id: &str) -> Option<&TrustAnchor> {
        self.trust_anchors.get(anchor_id)
    }

    /// Iterates over all trust anchors ordered by `anchor_id`.
    pub fn trust_anchors(&self) -> impl Iterator<Item = (&String, &TrustAnchor)> {
        self.trust_anchors.iter()
    }

    /// Returns the hybrid signing public key of an active trust anchor, enforcing sibling and
    /// CRL revocation checks.
    #[must_use]
    pub fn lookup_active_anchor_key(&self, anchor_id: &str) -> Option<HybridSigningPublicKey> {
        let anchor = self.trust_anchors.get(anchor_id)?;
        if anchor.state != AnchorState::Active {
            return None;
        }
        let sibling_anchor_revoked = self.trust_anchors.values().any(|other| {
            other.state == AnchorState::Revoked
                && signing_keys_share_identity(&other.signing_pub, &anchor.signing_pub)
        });
        if sibling_anchor_revoked {
            return None;
        }
        let peer_revoked = self.entries.values().any(|other| {
            other.state == PeerState::Revoked
                && ((other.device_id == anchor_id && !self.revoked_by_its_own_list(other))
                    || other
                        .signing_pub
                        .as_ref()
                        .is_some_and(|s| signing_keys_share_identity(s, &anchor.signing_pub)))
        });
        if peer_revoked {
            return None;
        }
        if self.crl_revokes_widely(anchor_id) {
            return None;
        }
        Some(anchor.signing_pub.clone())
    }

    /// Returns `true` if `nonce` has already been burned in an M2M enrollment claim.
    #[must_use]
    pub fn is_enrollment_nonce_burned(&self, nonce: &str) -> bool {
        self.burned_enrollment_nonces.contains_key(nonce)
    }

    /// Returns the count of tracked burned enrollment nonces.
    #[must_use]
    pub fn burned_enrollment_nonce_count(&self) -> usize {
        self.burned_enrollment_nonces.len()
    }

    /// Prunes expired burned enrollment nonces (`not_after <= now_unix`) and returns how many
    /// entries were removed.
    pub fn prune_expired_enrollment_nonces(&mut self, now_unix: u64) -> usize {
        let before = self.burned_enrollment_nonces.len();
        self.burned_enrollment_nonces
            .retain(|_, &mut not_after| not_after > now_unix);
        before.saturating_sub(self.burned_enrollment_nonces.len())
    }

    /// Atomically checks and burns a single-use M2M enrollment token `nonce`, pruning expired
    /// entries first and enforcing [`MAX_BURNED_ENROLLMENT_NONCES`].
    pub fn burn_enrollment_nonce(
        &mut self,
        nonce: &str,
        not_after_unix: u64,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        if nonce.is_empty() {
            return Err(CoreError::EnrollmentTokenInvalid(
                "empty enrollment nonce".to_string(),
            ));
        }
        if self.burned_enrollment_nonces.contains_key(nonce) {
            return Err(CoreError::EnrollmentTokenReplayed);
        }
        self.prune_expired_enrollment_nonces(now_unix);
        if self.burned_enrollment_nonces.len() >= MAX_BURNED_ENROLLMENT_NONCES {
            return Err(CoreError::EnrollmentBurnLogFull);
        }
        self.burned_enrollment_nonces
            .insert(nonce.to_string(), not_after_unix);
        Ok(())
    }

    /// Records a newly verified M2M peer directly in `Active` state with zero application grants
    /// (`pair.mint` remains a separate step).
    ///
    /// Fails closed if `static_pub`, `signing_pub`, or any revoked sibling/CRL indicates
    /// revocation, or if an existing entry has conflicting keys.
    pub fn record_enrolled_machine(
        &mut self,
        static_pub: [u8; 32],
        signing_pub: HybridSigningPublicKey,
        name: String,
        kind: String,
    ) -> Result<&RosterEntry, CoreError> {
        if !is_valid_x25519_public_key(&static_pub) {
            return Err(CoreError::IncompletePin(
                "invalid or low-order static_pub".to_string(),
            ));
        }
        if name.is_empty()
            || kind.is_empty()
            || has_control_chars(&name)
            || has_control_chars(&kind)
        {
            return Err(CoreError::ProtocolViolation(
                "invalid device metadata in enrollment",
            ));
        }

        let id = device_id(&static_pub);
        let sibling_or_crl_revoked = self.entries.values().any(|other| {
            other.state == PeerState::Revoked
                && (other.device_id == id
                    || other.static_pub == static_pub
                    || other
                        .signing_pub
                        .as_ref()
                        .is_some_and(|s| signing_keys_share_identity(s, &signing_pub)))
        }) || self.trust_anchors.values().any(|a| {
            a.state == AnchorState::Revoked
                && signing_keys_share_identity(&a.signing_pub, &signing_pub)
        }) || self.crl_revokes_identity(&id, &static_pub);
        if sibling_or_crl_revoked {
            return Err(CoreError::PeerRevoked(id));
        }

        if let Some(existing) = self.entries.get_mut(&id) {
            if existing.static_pub != static_pub {
                return Err(CoreError::ProtocolViolation(
                    "device_id collision with distinct static key",
                ));
            }
            if existing.state == PeerState::Revoked {
                return Err(CoreError::PeerRevoked(id));
            }
            if let Some(ref prev_sig) = existing.signing_pub
                && prev_sig != &signing_pub
            {
                return Err(CoreError::ProtocolViolation(
                    "signing_pub mismatch on existing peer",
                ));
            }
            existing.name = name;
            existing.kind = kind;
            existing.signing_pub = Some(signing_pub);
            existing.state = PeerState::Active;
            existing.last_pairing_sas = None;
            existing.sas_required = false;
            existing.origin = Some(EntryOrigin::with_inbound(existing.origin));
            self.drop_pending_host_claims(&id);
            return Ok(&self.entries[&id]);
        }

        let entry = RosterEntry {
            device_id: id.clone(),
            name,
            kind,
            static_pub,
            signing_pub: Some(signing_pub),
            rotation_seq: 0,
            state: PeerState::Active,
            last_pairing_sas: None,
            sas_required: false,
            grants: Vec::new(),
            relay_hints: Vec::new(),
            min_wire_version: WIRE_VERSION,
            v2_secrets: None,
            routes: Vec::new(),
            route_meta: None,
            approved_signed: Vec::new(),
            refusal: None,
            origin: Some(EntryOrigin::InboundPeer),
            rotation_fork_seq: None,
            paired_at: None,
        };
        self.drop_pending_host_claims(&id);
        self.entries.insert(id.clone(), entry);
        Ok(&self.entries[&id])
    }

    fn crl_belongs_to_issuer(crl: &RevocationList, issuer: &EndpointIdentity) -> bool {
        if verify_crl_signature(crl, issuer.signing_key().public_key()).is_ok() {
            return true;
        }
        let mut next_signing = issuer.signing_key().public_key().clone();
        let mut next_seq: Option<u64> = None;
        for rec in issuer.rotation_chain().iter().rev() {
            let Ok(verified) = verify_rotation_record(rec) else {
                break;
            };
            if verified.new_signing_pub != next_signing
                || next_seq.is_some_and(|s| verified.seq >= s)
            {
                break;
            }
            if verify_crl_signature(crl, &verified.prev_signing_pub).is_ok() {
                return true;
            }
            next_signing = verified.prev_signing_pub;
            next_seq = Some(verified.seq);
        }
        false
    }

    fn mint_crl_update(
        &mut self,
        issuer: &EndpointIdentity,
        extra_nonce: Option<&str>,
        now_unix: u64,
    ) -> Result<RevocationList, CoreError> {
        let issuer_id = issuer.host_id().to_string();
        let existing = self.crls.get(&issuer_id);
        if let Some(existing) = existing
            && !Self::crl_belongs_to_issuer(existing, issuer)
        {
            return Err(CoreError::ProtocolViolation(
                "existing CRL slot is signed by a different key",
            ));
        }
        let seq = existing.map_or(1, |c| c.seq.saturating_add(1));
        let revoked_devices = existing.map_or_else(Vec::new, |c| c.revoked_devices.clone());
        let mut revoked_nonces = existing.map_or_else(Vec::new, |c| c.revoked_nonces.clone());
        if let Some(nonce) = extra_nonce
            && !revoked_nonces.iter().any(|n| n == nonce)
        {
            revoked_nonces.push(nonce.to_string());
        }
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: issuer_id.clone(),
                seq,
                revoked_devices,
                revoked_nonces,
                ts: format_rfc3339_utc(now_unix)?,
            },
            issuer.signing_key(),
        )?;
        self.ingest_crl(crl.clone(), &issuer_id, issuer.signing_key().public_key())?;
        Ok(crl)
    }

    /// Mints and ingests a monotonic signed [`RevocationList`] adding `nonce` to `revoked_nonces`.
    pub fn revoke_nonce(
        &mut self,
        issuer: &EndpointIdentity,
        nonce: &str,
        now_unix: u64,
    ) -> Result<RevocationList, CoreError> {
        if nonce.is_empty() {
            return Err(CoreError::EnrollmentTokenInvalid(
                "empty nonce to revoke".to_string(),
            ));
        }
        self.mint_crl_update(issuer, Some(nonce), now_unix)
    }

    /// Re-signs any existing self-issued CRL under `issuer`'s current signing key after key rotation.
    pub fn resign_crl(
        &mut self,
        issuer: &EndpointIdentity,
        now_unix: u64,
    ) -> Result<Option<RevocationList>, CoreError> {
        if !self.crls.contains_key(issuer.host_id()) {
            return Ok(None);
        }
        self.mint_crl_update(issuer, None, now_unix).map(Some)
    }
}

/// Day-2 routes, route metadata and session authorization.
impl Roster {
    fn entry_mut(&mut self, peer_id: &str) -> Result<&mut RosterEntry, CoreError> {
        self.entries
            .get_mut(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))
    }

    pub(crate) fn require_active(&self, peer_id: &str) -> Result<&RosterEntry, CoreError> {
        let entry = self
            .entries
            .get(peer_id)
            .ok_or_else(|| self.missing_peer_error(peer_id))?;
        match entry.state {
            PeerState::Pending => Err(CoreError::PeerPending(peer_id.to_string())),
            _ if self.effectively_revoked(peer_id, entry) => {
                Err(CoreError::PeerRevoked(peer_id.to_string()))
            }
            _ => Ok(entry),
        }
    }

    /// `true` when the entry under `key` is revoked for every purpose: by its own state, by a
    /// stored CRL, or by a revoked entry or trust anchor that shares its id or keys.
    fn effectively_revoked(&self, key: &str, entry: &RosterEntry) -> bool {
        entry.state == PeerState::Revoked
            || self.crl_revokes_identity(key, &entry.static_pub)
            || self.revoked_key_conflict(
                key,
                &entry.device_id,
                &entry.static_pub,
                entry.signing_pub.as_ref(),
            )
    }

    /// `SHA-256` of the entry's pinned signing key, or its in-memory hash pin.
    fn pinned_signing_hash(&self, peer_id: &str, entry: &RosterEntry) -> Option<[u8; 32]> {
        entry
            .signing_pub
            .as_ref()
            .map(HybridSigningPublicKey::sha256_hash)
            .or_else(|| self.signing_hash_pins.get(peer_id).copied())
    }

    /// Fails with `HostKeyUnverified` unless `(k, sh)` name the entry's pinned keys.
    fn check_signed_keys(
        &self,
        peer_id: &str,
        entry: &RosterEntry,
        k: &[u8; 32],
        sh: &[u8; 32],
    ) -> Result<(), CoreError> {
        let pinned = self
            .pinned_signing_hash(peer_id, entry)
            .ok_or(CoreError::HostKeyUnverified)?;
        if entry.static_pub != *k || !bool::from(pinned.ct_eq(sh)) {
            return Err(CoreError::HostKeyUnverified);
        }
        Ok(())
    }

    /// Takes a [`PinSnapshot`] of a complete pin of an `Active` entry no CRL revokes, for a Day-2
    /// connect.
    pub fn pin_snapshot(&self, peer_id: &str) -> Result<PinSnapshot, CoreError> {
        let entry = self
            .entries
            .get(peer_id)
            .ok_or_else(|| self.missing_peer_error(peer_id))?;
        match entry.state {
            PeerState::Pending => return Err(CoreError::PeerPending(peer_id.to_string())),
            PeerState::Revoked => return Err(CoreError::PeerRevoked(peer_id.to_string())),
            PeerState::Active if self.revokes_entry(entry) => {
                return Err(CoreError::PeerRevoked(peer_id.to_string()));
            }
            PeerState::Active => {}
        }
        let (static_pub, signing_pub) = entry.require_complete_pin()?;
        Ok(PinSnapshot {
            peer_id: peer_id.to_owned(),
            static_pub,
            signing_pub,
            rotation_seq: entry.rotation_seq,
            min_wire_version: entry.min_wire_version,
            route_meta: entry.route_meta,
        })
    }

    /// [`Self::insert_pinned_host`] followed by [`Self::merge_pair_plan`] as one transaction:
    /// on any error the roster is unchanged.
    pub fn insert_pinned_host_with_plan(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: Option<HybridSigningPublicKey>,
        rotation_seq: u64,
        plan: &PersistPlan,
    ) -> Result<PairMergeOutcome, CoreError> {
        let mut staged = self.clone();
        staged.insert_pinned_host(
            host_id.clone(),
            name,
            static_pub,
            signing_pub,
            rotation_seq,
            Vec::new(),
        )?;
        let outcome = staged.merge_pair_plan(&host_id, plan)?;
        *self = staged;
        Ok(outcome)
    }

    /// [`Self::record_pending_host`] followed by [`Self::merge_pair_plan`] as one transaction:
    /// on any error the roster is unchanged.
    #[allow(clippy::too_many_arguments)]
    pub fn record_pending_host_with_plan(
        &mut self,
        host_id: String,
        name: String,
        static_pub: [u8; 32],
        signing_pub: HybridSigningPublicKey,
        rotation_seq: u64,
        pairing_sas: String,
        plan: &PersistPlan,
    ) -> Result<PairMergeOutcome, CoreError> {
        let mut staged = self.clone();
        let slot = staged.record_pending_host_slot(
            host_id,
            name,
            static_pub,
            signing_pub,
            rotation_seq,
            pairing_sas,
            Vec::new(),
        )?;
        let outcome = staged.with_host_slot(&slot, |r, id| r.merge_pair_plan(id, plan))?;
        *self = staged;
        Ok(outcome)
    }

    /// Merges a pairing's [`PersistPlan`] into the latest entry under the route high-water rule.
    ///
    /// `signed` routes are replaced when the plan's `rq` is above `route_meta.seq` (or there is
    /// no meta), unioned and capped at an equal `rq` (only the routes an explicit approval wrote
    /// are always kept; routes later equal-sequence merges added compete by rank), and kept with
    /// reason `stale_route_seq` below it. `committed` is replaced only by a
    /// plan `committed`; `operator` is added, never removed. `route_meta.seq` never decreases.
    /// Every plan route is validated first; on error nothing changes.
    pub fn merge_pair_plan(
        &mut self,
        peer_id: &str,
        plan: &PersistPlan,
    ) -> Result<PairMergeOutcome, CoreError> {
        let entry = self
            .entries
            .get(peer_id)
            .ok_or_else(|| CoreError::PeerNotFound(peer_id.to_string()))?;
        if entry.state == PeerState::Revoked || self.crl_revokes_entry(entry) {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        let plan_signed =
            checked_source_list(plan.signed().iter().cloned(), RouteSource::Signed, entry)?;
        if let Some(rq) = plan.route_seq() {
            if !(1..=MAX_ROUTE_SEQ).contains(&rq) {
                return Err(invalid_route("route sequence out of range"));
            }
            let (k, sh) = plan
                .signed_host_keys()
                .ok_or(CoreError::HostKeyUnverified)?;
            self.check_signed_keys(peer_id, entry, k, sh)?;
        }
        let committed = checked_source_list(plan.committed.clone(), RouteSource::Committed, entry)?;
        let operator = checked_source_list(plan.operator.clone(), RouteSource::Operator, entry)?;
        if let Some(op) = operator.first()
            && !entry.has_route(op, RouteSource::Operator)
            && entry.routes_from(RouteSource::Operator).count() >= MAX_OPERATOR_ROUTES
        {
            return Err(invalid_route("at most 6 operator routes"));
        }

        let entry = self.entry_mut(peer_id)?;
        let mut reason = plan.reason;
        if let Some(rq) = plan.route_seq() {
            match entry.route_meta {
                Some(m) if rq < m.seq => reason = Some("stale_route_seq"),
                Some(m) if rq == m.seq => {
                    let approved = m.origin == RouteOrigin::Approved;
                    let (protected, mut others): (Vec<String>, Vec<String>) = entry
                        .hints_from(RouteSource::Signed)
                        .into_iter()
                        .partition(|h| approved && entry.approved_signed.contains(h));
                    others.extend(plan_signed);
                    let merged = cap_signed_union(protected, others);
                    entry.replace_source(RouteSource::Signed, merged);
                }
                _ => {
                    entry.replace_signed_unapproved(plan_signed);
                    entry.route_meta = Some(RouteMeta {
                        seq: rq,
                        issued_at: None,
                        origin: RouteOrigin::Uri,
                    });
                }
            }
        }
        if !committed.is_empty() {
            entry.replace_source(RouteSource::Committed, committed);
        }
        for hint in operator {
            if !entry.has_route(&hint, RouteSource::Operator) {
                entry.routes.push(StoredRoute {
                    hint,
                    source: RouteSource::Operator,
                });
            }
        }

        let planned = plan
            .signed()
            .iter()
            .map(|h| (h, RouteSource::Signed))
            .chain(plan.committed.iter().map(|h| (h, RouteSource::Committed)))
            .chain(plan.operator.iter().map(|h| (h, RouteSource::Operator)));
        let persisted = planned
            .filter(|(h, src)| entry.has_route(h, *src))
            .map(|(h, source)| StoredRoute {
                hint: h.clone(),
                source,
            })
            .collect();
        Ok(PairMergeOutcome { persisted, reason })
    }

    /// Replaces the `operator` routes of an `Active` peer with already-normalized endpoints.
    ///
    /// A `relay_key` must equal the Ed25519 component of this entry's pinned signing key, checked
    /// on the same pin this call writes under. A non-empty list also removes the `committed`
    /// record: the operator's routes supersede the route a past commit carried, so a stale
    /// enrolment endpoint never sticks. `signed` routes and `route_meta` are untouched. Returns
    /// the entry's full route list.
    pub fn set_routes(
        &mut self,
        peer_id: &str,
        endpoints: Vec<OperatorEndpoint>,
    ) -> Result<&[StoredRoute], CoreError> {
        let entry = self.require_active(peer_id)?;
        for ep in &endpoints {
            if let Some(key) = &ep.relay_key {
                let matches = entry
                    .signing_pub
                    .as_ref()
                    .is_some_and(|s| bool::from(s.ed25519_bytes().ct_eq(key)));
                if !matches {
                    return Err(invalid_route(
                        "relay key does not match the pinned host key",
                    ));
                }
            }
        }
        let hints = checked_source_list(
            endpoints.into_iter().map(|ep| ep.hint),
            RouteSource::Operator,
            entry,
        )?;
        let entry = self.entry_mut(peer_id)?;
        if !hints.is_empty() {
            entry.routes.retain(|r| r.source != RouteSource::Committed);
        }
        entry.replace_source(RouteSource::Operator, hints);
        Ok(&entry.routes)
    }

    /// Removes the routes of one source, or all routes. `route_meta` is kept so stale
    /// announcements stay rejected.
    pub fn clear_routes(
        &mut self,
        peer_id: &str,
        source: Option<RouteSource>,
    ) -> Result<(), CoreError> {
        let entry = self.entry_mut(peer_id)?;
        entry
            .routes
            .retain(|r| source.is_some_and(|s| r.source != s));
        if source.is_none_or(|s| s == RouteSource::Signed) {
            entry.approved_signed.clear();
        }
        Ok(())
    }

    fn statement_signed_list(
        &self,
        peer_id: &str,
        statement: &VerifiedRouteStatement,
    ) -> Result<Vec<String>, CoreError> {
        let entry = self.require_active(peer_id)?;
        self.check_signed_keys(peer_id, entry, statement.host_static_pub(), statement.sh())?;
        checked_source_list(
            statement
                .hints()
                .iter()
                .filter(|h| !is_ipc_hint(h))
                .cloned(),
            RouteSource::Signed,
            entry,
        )
    }

    /// Applies a fresh signed URI's routes: requires `rq > route_meta.seq` (or no meta), then
    /// replaces the `signed` routes and sets `route_meta = {rq, None, Uri}`.
    ///
    /// The statement must name this entry's pinned keys (`HostKeyUnverified`). Returns `false`
    /// without change when `rq` is not newer.
    pub fn replace_signed_routes(
        &mut self,
        peer_id: &str,
        statement: &VerifiedRouteStatement,
    ) -> Result<bool, CoreError> {
        let hints = self.statement_signed_list(peer_id, statement)?;
        let entry = self.entry_mut(peer_id)?;
        let rq = statement.route_seq();
        if entry.route_meta.is_some_and(|m| rq <= m.seq) {
            return Ok(false);
        }
        entry.replace_signed_unapproved(hints);
        entry.route_meta = Some(RouteMeta {
            seq: rq,
            issued_at: None,
            origin: RouteOrigin::Uri,
        });
        Ok(true)
    }

    /// Explicitly approved replacement: replaces the `signed` routes whatever the sequence and
    /// sets `route_meta = {max(stored, rq), None, Approved}`, so equal-sequence sets cannot
    /// undo it.
    pub fn replace_routes_approved(
        &mut self,
        peer_id: &str,
        statement: &VerifiedRouteStatement,
    ) -> Result<(), CoreError> {
        let hints = self.statement_signed_list(peer_id, statement)?;
        let entry = self.entry_mut(peer_id)?;
        let seq = entry
            .route_meta
            .map_or(0, |m| m.seq)
            .max(statement.route_seq());
        entry.replace_source(RouteSource::Signed, hints.clone());
        entry.approved_signed = hints;
        entry.route_meta = Some(RouteMeta {
            seq,
            issued_at: None,
            origin: RouteOrigin::Approved,
        });
        Ok(())
    }

    /// Ingests CRLs a candidate roster clone accepted from its peer, verifying each against the
    /// issuer key this roster holds: an active paired peer's, as [`Self::ingest_received_crl`]
    /// does, or an active trust anchor's, as [`Self::ingest_crl`] does. Unverifiable, stale or
    /// unknown-issuer lists are skipped. Returns the number ingested.
    pub fn merge_crl_evidence(&mut self, crls: &[(String, RevocationList)]) -> usize {
        let mut ingested = 0;
        for (issuer, crl) in crls {
            let outcome = if let Some(key) = self.lookup_active_signing_key(issuer) {
                self.ingest_received_crl(crl.clone(), issuer, &key)
            } else if let Some(key) = self.lookup_active_anchor_key(issuer) {
                self.ingest_crl(crl.clone(), issuer, &key).map(|()| true)
            } else {
                continue;
            };
            if outcome.is_ok_and(|taken| taken) {
                ingested += 1;
            }
        }
        ingested
    }

    /// Folds the revocation state `held` (an in-memory copy of this roster) records into `self`
    /// (the on-disk copy) and returns whether `self` changed.
    ///
    /// `held` is trusted local state, not network evidence. The fold carries only revocations,
    /// never anything else: no revoked state, notice or CRL `self` holds is lost or lowered, and no
    /// route, grant, secret, nonce, pending claim or `Active` entry crosses over. `local` is the
    /// local host id and signing key, the only key that verifies the local host's own CRL.
    ///
    /// In order: `Revoked` entries (a record disk rotated or replaced keeps the held keys
    /// revoked through a tombstone), `Revoked` anchors, held CRLs (verified against the keys of
    /// [`Self::crl_issuer_keys`], skipping any `self` already holds at an equal or higher
    /// `seq`, repeated until none more verifies, each keeping the scope `held` gives it, and never
    /// narrowing what `self` already revokes), and a last, deterministic pass that sets each
    /// refusal notice from the pair (`self` before the fold, `held`) alone, so map and replay
    /// order never decide it
    /// (`spec/pairing-v1.md` Section 5.1). Folding the same `held` twice changes nothing.
    pub fn absorb_held_revocations(
        &mut self,
        held: &Roster,
        local: Option<(&str, &HybridSigningPublicKey)>,
    ) -> bool {
        self.absorb_held_revocations_except(held, local, None)
    }

    /// Like [`Self::absorb_held_revocations`], skipping any revoked entry under `skip_host` so a
    /// concurrent `forget_host` does not resurrect the host it just removed.
    pub fn absorb_held_revocations_except(
        &mut self,
        held: &Roster,
        local: Option<(&str, &HybridSigningPublicKey)>,
        skip_host: Option<&str>,
    ) -> bool {
        let holds_state = !held.crls.is_empty()
            || held
                .entries
                .iter()
                .any(|(k, e)| e.state == PeerState::Revoked && skip_host != Some(k.as_str()))
            || held
                .trust_anchors
                .values()
                .any(|a| a.state == AnchorState::Revoked);
        if !holds_state {
            return false;
        }
        let fingerprint = |roster: &Self| serde_json::to_vec(roster).ok();
        let before = fingerprint(self);
        let original = self.entries.clone();

        // Entries and anchors first: a record the fold inserts or completes (a tombstone, a
        // key filled into a keyless entry) can be the issuer key a held CRL verifies against.
        self.absorb_held_entries(held, &original, skip_host);
        self.absorb_held_anchors(held);
        self.absorb_held_crls(held, local);
        self.set_absorbed_notices(held, &original);

        before.is_none() || before != fingerprint(self)
    }

    /// The keys that may verify a held CRL of `issuer`, in order and without duplicates.
    ///
    /// The local host's own CRL is verified only by the local key: no peer whose label or
    /// `device_id` equals the local host id can write it. Otherwise: an active peer's key, an
    /// active anchor's key, a non-`Pending` entry's key in any state (by map key or `device_id`),
    /// an anchor's key in any state, then the same entry and anchor keys in `held`. Keys of
    /// `Pending` entries never verify a CRL.
    fn crl_issuer_keys(
        &self,
        issuer: &str,
        held: &Roster,
        local: Option<(&str, &HybridSigningPublicKey)>,
    ) -> Vec<HybridSigningPublicKey> {
        if let Some((local_id, local_pub)) = local
            && local_id == issuer
        {
            return vec![local_pub.clone()];
        }
        let entry_keys = |roster: &'_ Self| -> Vec<HybridSigningPublicKey> {
            roster
                .entries
                .iter()
                .filter(|(key, e)| {
                    e.state != PeerState::Pending && (*key == issuer || e.device_id == issuer)
                })
                .filter_map(|(_, e)| e.signing_pub.clone())
                .collect()
        };
        let candidates = [
            self.lookup_active_signing_key(issuer).into_iter().collect(),
            self.lookup_active_anchor_key(issuer).into_iter().collect(),
            entry_keys(self),
            self.trust_anchor(issuer)
                .map(|a| a.signing_pub.clone())
                .into_iter()
                .collect(),
            entry_keys(held),
            held.trust_anchor(issuer)
                .map(|a| a.signing_pub.clone())
                .into_iter()
                .collect(),
        ];
        // The key of a sender that has rotated is left only in the record beside its entry.
        let sender_keys = held.entries.values().filter_map(|e| {
            let received = held.crl_scopes.contains_key(issuer);
            (received && e.state == PeerState::Revoked).then(|| e.signing_pub.clone())?
        });
        let mut keys: Vec<HybridSigningPublicKey> = Vec::new();
        for key in candidates.into_iter().flatten().chain(sender_keys) {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        keys
    }

    /// Ingests every held CRL a key allowed by [`Self::crl_issuer_keys`] verifies, repeating
    /// until a pass ingests none: one CRL can revoke the issuer of another (a `Pending` entry
    /// has no usable key until it is revoked), so the result never depends on map order.
    /// Each ingest raises a stored `seq` or adds a held wide id, which `held` bounds, so the loop
    /// ends.
    fn absorb_held_crls(&mut self, held: &Roster, local: Option<(&str, &HybridSigningPublicKey)>) {
        loop {
            let mut ingested = false;
            for (issuer, crl) in held.crls.iter() {
                if self.crls.get(issuer).is_some_and(|d| d.seq >= crl.seq) {
                    ingested |=
                        self.widen_received_crl(issuer, &held.wide_revocations(issuer), None);
                    continue;
                }
                let received = held.crl_scopes.contains_key(issuer);
                // It would count against another peer that has the label here. One that was also
                // fed in locally keeps its reach.
                if received
                    && held.wide_revocations(issuer).is_empty()
                    && let Some(sender) = held.entries.get(issuer)
                    && self.holds_another_peer(issuer, sender)
                {
                    continue;
                }
                for key in self.crl_issuer_keys(issuer, held, local) {
                    match self.ingest_crl_noticed(crl.clone(), issuer, &key, received, None) {
                        Ok(true) => {
                            ingested = true;
                            break;
                        }
                        Ok(false) | Err(CoreError::CrlStaleSeq { .. }) => break,
                        Err(_) => {}
                    }
                }
            }
            if !ingested {
                return;
            }
        }
    }

    /// Whether a received list revoked the record `entry` because its own peer sent it: the
    /// signing key of the record verifies the list, and the list names its issuer, an entry with
    /// the static key of the record, or a trust anchor with its signing key.
    ///
    /// A record without a signing key counts when it shares its static key with such a record, or
    /// with the issuer: [`Self::absorb_held_sender`] drops the key of a sender that has rotated.
    /// A revoke of the user also marks the entries that share the static key under another signing
    /// key. That key verifies no list of the sender, so those records keep the full reach. When
    /// this roster has no such entry, a revoke of the user after the list cannot be told from it.
    fn signed_its_own_revocation(&self, entry: &RosterEntry) -> bool {
        self.crl_scopes.iter().any(|(issuer, wide)| {
            let Some(crl) = self.crls.get(issuer) else {
                return false;
            };
            let signed = |e: &RosterEntry| {
                let Some(key) = e.signing_pub.as_ref() else {
                    return false;
                };
                let names = |d: &String| {
                    d == issuer
                        || *d == device_id(&e.static_pub)
                        || self.entries.iter().any(|(label, other)| {
                            other.static_pub == e.static_pub
                                && (label == d || other.device_id == *d)
                        })
                        || self
                            .trust_anchors
                            .get(d)
                            .is_some_and(|a| signing_keys_share_identity(&a.signing_pub, key))
                };
                let mut own = crl.revoked_devices.iter().filter(|d| !wide.contains(*d));
                own.any(names) && verify_crl_signature(crl, key).is_ok()
            };
            if entry.signing_pub.is_some() {
                return signed(entry);
            }
            let holds_key = |e: &RosterEntry| e.static_pub == entry.static_pub;
            let is_issuer = self.entries.get(issuer).is_some_and(holds_key);
            self.entries
                .values()
                .any(|e| e.state == PeerState::Revoked && (is_issuer || holds_key(e)) && signed(e))
        })
    }

    /// Two passes, so the result never depends on map order: the first inserts or revokes the
    /// record under every held key, the second keeps the held keys of every record disk
    /// replaced revoked (`revoke_claim_keys`), keyed claims before keyless ones.
    fn absorb_held_entries(
        &mut self,
        held: &Roster,
        original: &BTreeMap<String, RosterEntry>,
        skip_host: Option<&str>,
    ) {
        let mut replaced: Vec<RosterEntry> = Vec::new();
        for (key, h) in held.entries.iter() {
            if h.state != PeerState::Revoked || skip_host == Some(key.as_str()) {
                continue;
            }
            // A revoke of the user marks every entry with the static key, a list of the sender
            // leaves those with another signing key. `held` may not have that list any more.
            let left_active =
                |e: &RosterEntry| e.state != PeerState::Revoked && e.static_pub == h.static_pub;
            // What `record_revoked_static` filed reaches that static key only.
            if *key == Self::static_record_key(&h.static_pub)
                || held.entries.values().any(left_active)
                || held.signed_its_own_revocation(h)
            {
                self.absorb_held_sender(key, h);
                continue;
            }
            let Some(disk) = self.entries.get(key) else {
                self.entries.insert(key.clone(), Self::sanitized_revoked(h));
                self.revoke_siblings_by_keys_with_fork(
                    h.static_pub,
                    h.signing_pub.as_ref(),
                    true,
                    h.rotation_fork_seq,
                );
                continue;
            };
            // A held record without a signing key is covered by any disk record of its static
            // key: revoking that record revokes the static key.
            let same_keys = disk.static_pub == h.static_pub
                && (h.signing_pub.is_none() || disk.signing_pub == h.signing_pub);
            // Gated on the state before the fold, not the live one: an earlier entry may have
            // revoked this one as a sibling by static key without revoking its signing key.
            if original
                .get(key)
                .is_none_or(|d| d.state != PeerState::Revoked)
            {
                let _ = self.revoke_entry(key, None);
            }
            if let Some(entry) = self.entries.get_mut(key) {
                if matches!(h.origin, Some(EntryOrigin::InboundPeer | EntryOrigin::Both))
                    && entry.origin != Some(EntryOrigin::InboundPeer)
                {
                    entry.origin = Some(EntryOrigin::Both);
                }
                if let Some(seq) = h.rotation_fork_seq {
                    entry.rotation_fork_seq = entry.rotation_fork_seq.or(Some(seq));
                    let (st, sig) = (entry.static_pub, entry.signing_pub.clone());
                    self.revoke_siblings_by_keys_with_fork(st, sig.as_ref(), true, Some(seq));
                }
            }
            if !same_keys {
                replaced.push(Self::sanitized_revoked(h));
            }
        }
        replaced.sort_by_key(|claim| claim.signing_pub.is_none());
        for claim in replaced {
            // A record of the static key alone does not cover the claim: it reaches less in the
            // next copy.
            let narrow = Self::static_record_key(&claim.static_pub);
            let covered = claim.signing_pub.is_none()
                && self
                    .entries
                    .iter()
                    .any(|(k, e)| e.static_pub == claim.static_pub && *k != narrow);
            if covered {
                self.revoke_siblings_by_keys(claim.static_pub, None, true);
            } else {
                self.revoke_claim_keys(claim);
            }
        }
    }

    /// Folds in `h`, which a list from its own host revoked, reaching no further than that list
    /// did. When disk has another signing key under `key` by now, the list does not speak for that
    /// key: the record is revoked without it, by its static key only.
    ///
    /// Another peer can have the label here. It stays as it is, and the sender goes beside it.
    ///
    /// The static key of `h` is refused from then on, also when no entry here has it.
    fn absorb_held_sender(&mut self, key: &str, h: &RosterEntry) {
        if self.holds_another_peer(key, h) {
            if h.signing_pub.is_some() {
                self.record_revoked_keys(Self::sanitized_revoked(h));
            }
            self.revoke_sender_keys(&h.static_pub, h.signing_pub.as_ref());
            self.record_revoked_static(h);
            return;
        }
        let disk = self.entries.entry(key.to_owned());
        let disk = disk.or_insert_with(|| Self::sanitized_revoked(h));
        let same_signing = matches!(
            (&disk.signing_pub, &h.signing_pub),
            (Some(a), Some(b)) if signing_keys_share_identity(a, b)
        );
        // A held record without a signing key is left to `record_revoked_static`.
        let replaced =
            h.signing_pub.is_some() && !(same_signing && disk.static_pub == h.static_pub);
        if disk.state != PeerState::Revoked {
            if !same_signing {
                disk.signing_pub = None;
            }
            disk.state = PeerState::Revoked;
            disk.grants.clear();
            disk.v2_secrets = None;
        }
        if replaced {
            self.record_revoked_keys(Self::sanitized_revoked(h));
        }
        self.revoke_sender_keys(&h.static_pub, h.signing_pub.as_ref());
        self.record_revoked_static(h);
    }

    /// The key, which no `host_id` can take, of a record that revokes a static key alone. It is
    /// never a key of [`Self::record_revoked_keys`], whose records reach every entry with the
    /// static key. It has the whole static key, because two can share a `device_id`.
    fn static_record_key(static_pub: &[u8; 32]) -> String {
        format!(
            "{}#revoked-static-{}",
            device_id(static_pub),
            hex::encode(static_pub)
        )
    }

    /// Keeps the static key of the revoked record `h` refused when no `Revoked` entry here has it.
    /// The record names no signing key, and an entry that has the static key with another signing
    /// key is not marked: that key can belong to another peer.
    fn record_revoked_static(&mut self, h: &RosterEntry) {
        let refused =
            |e: &RosterEntry| e.state == PeerState::Revoked && e.static_pub == h.static_pub;
        if self.entries.values().any(refused) {
            return;
        }
        let key = Self::static_record_key(&h.static_pub);
        let mut record = Self::sanitized_revoked(h);
        record.device_id.clone_from(&key);
        record.signing_pub = None;
        record.origin = Some(EntryOrigin::InboundPeer);
        self.entries.insert(key, record);
    }

    /// Whether the entry under `key` belongs to another peer than the held record `h`: it has
    /// another static key, and no rotation accounts for that. Two `Active` entries at different
    /// rotations count as one peer, because nothing stored tells them apart.
    fn holds_another_peer(&self, key: &str, h: &RosterEntry) -> bool {
        self.entries.get(key).is_some_and(|disk| {
            disk.static_pub != h.static_pub
                && (disk.state == PeerState::Pending || disk.rotation_seq == h.rotation_seq)
        })
    }

    /// `h` as a `Revoked` record that carries only its identity and keys.
    fn sanitized_revoked(h: &RosterEntry) -> RosterEntry {
        let mut entry = h.clone();
        entry.state = PeerState::Revoked;
        entry.grants.clear();
        entry.v2_secrets = None;
        entry.refusal = None;
        entry.last_pairing_sas = None;
        entry.sas_required = false;
        entry.routes.clear();
        entry.route_meta = None;
        entry.approved_signed.clear();
        entry.relay_hints.clear();
        entry
    }

    fn absorb_held_anchors(&mut self, held: &Roster) {
        for (id, h) in held.trust_anchors.iter() {
            if h.state != AnchorState::Revoked {
                continue;
            }
            let key = &h.signing_pub;
            let Some(disk) = self.trust_anchors.get(id) else {
                self.trust_anchors.insert(id.clone(), h.clone());
                self.revoke_siblings_by_keys([0u8; 32], Some(key), true);
                continue;
            };
            let same_key = disk.signing_pub == *key;
            if disk.state == AnchorState::Active {
                let _ = self.revoke_trust_anchor(id);
            }
            if !same_key {
                self.revoke_siblings_by_keys([0u8; 32], Some(key), true);
                let tomb_id = format!("{id}#revoked-{}", hex::encode(&key.sha256_hash()[..8]));
                self.trust_anchors
                    .entry(tomb_id.clone())
                    .or_insert_with(|| TrustAnchor {
                        anchor_id: tomb_id,
                        signing_pub: key.clone(),
                        state: AnchorState::Revoked,
                    });
            }
        }
    }

    /// Sets the refusal notice of every `Revoked` entry from `original` (the entries before the
    /// fold) and `held` alone, per the `spec/pairing-v1.md` Section 5.1 clearing rules:
    ///
    /// * `Revoked` in `original` with a notice: kept, unless `held` revoked the entry silently
    ///   (a clearing event), which clears it. It is never created or extended.
    /// * `Active` or `Pending` in `original`, `Revoked` with a notice in `held`: that notice's
    ///   expiry, with the refusal secret from the `original` entry's `reconnect_secret`.
    /// * Anything else: none.
    fn set_absorbed_notices(&mut self, held: &Roster, original: &BTreeMap<String, RosterEntry>) {
        for (key, entry) in self.entries.iter_mut() {
            if entry.state != PeerState::Revoked {
                continue;
            }
            let memory = held
                .entries
                .get(key)
                .filter(|m| m.state == PeerState::Revoked);
            entry.refusal = match original.get(key) {
                Some(disk) if disk.state == PeerState::Revoked => {
                    if memory.is_some_and(|m| m.refusal.is_none()) {
                        None
                    } else {
                        disk.refusal.clone()
                    }
                }
                Some(disk) => memory
                    .and_then(|m| m.refusal.as_ref())
                    .map(|notice| RefusalNotice {
                        until_unix: notice.until_unix,
                        secret: disk
                            .v2_secrets
                            .as_ref()
                            .map(|s| RefusalSecret(*s.reconnect_secret()))
                            .or_else(|| notice.secret.clone()),
                    }),
                None => None,
            };
        }
    }

    /// Client acceptance of a host route set, in order: active
    /// peer, key binding, signature, issue time, sequence, then an atomic replacement of the
    /// `signed` routes. `operator` and `committed` routes are never touched.
    pub fn apply_route_announcement(
        &mut self,
        peer_id: &str,
        set: &RouteSet,
        now_unix: u64,
    ) -> Result<RouteSetOutcome, CoreError> {
        let ignored = |r| Ok(RouteSetOutcome::Ignored(r));
        let Ok(entry) = self.require_active(peer_id) else {
            return ignored(RouteSetIgnored::PeerInactive);
        };
        let Some(signing_pub) = entry.signing_pub.as_ref() else {
            return ignored(RouteSetIgnored::KeyMismatch);
        };
        if set.static_pub != entry.static_pub
            || !bool::from(signing_pub.sha256_hash().ct_eq(&set.sh))
        {
            return ignored(RouteSetIgnored::KeyMismatch);
        }
        if set.verify(signing_pub).is_err() {
            return ignored(RouteSetIgnored::BadSignature);
        }
        if set.issued_at > now_unix.saturating_add(MAX_ROUTE_SET_FUTURE_SECS) {
            return ignored(RouteSetIgnored::FutureIssuedAt);
        }
        if let Some(m) = entry.route_meta
            && !(set.seq > m.seq || (set.seq == m.seq && m.origin == RouteOrigin::Uri))
        {
            return ignored(RouteSetIgnored::StaleSeq);
        }
        let hints = checked_source_list(set.routes.iter().cloned(), RouteSource::Signed, entry)?;
        let entry = self.entry_mut(peer_id)?;
        let before = entry.hints_from(RouteSource::Signed);
        let added = hints
            .iter()
            .filter(|h| !before.contains(h))
            .cloned()
            .collect();
        let removed = before
            .iter()
            .filter(|h| !hints.contains(h))
            .cloned()
            .collect();
        entry.replace_signed_unapproved(hints);
        entry.route_meta = Some(RouteMeta {
            seq: set.seq,
            issued_at: Some(set.issued_at),
            origin: RouteOrigin::Session,
        });
        Ok(RouteSetOutcome::Applied { added, removed })
    }

    /// Final authorization of an established session (shared by native and WASM): the entry
    /// exists, is `Active` and not CRL-revoked, its wire floor allows `negotiated_wire`, and the
    /// session's keys equal the pin.
    pub fn check_established_session(
        &self,
        peer_id: &str,
        static_pub: &[u8; 32],
        signing_pub: &HybridSigningPublicKey,
        negotiated_wire: u8,
    ) -> Result<(), CoreError> {
        let entry = self.require_active(peer_id)?;
        if entry.min_wire_version > negotiated_wire {
            return Err(CoreError::VersionDowngrade {
                peer_min: entry.min_wire_version,
                negotiated: negotiated_wire,
            });
        }
        let signing_matches = entry.signing_pub.as_ref() == Some(signing_pub);
        if !bool::from(entry.static_pub.ct_eq(static_pub)) || !signing_matches {
            return Err(CoreError::HostKeyUnverified);
        }
        Ok(())
    }

    /// Reconciles rotation records every Day-2 candidate was shown against the pin the connect
    /// started from.
    ///
    /// Keeps records that verify individually and are reachable from `original`'s signing key at
    /// `seq > original.rotation_seq`, then runs fork detection over them. A fork revokes the
    /// entry and its siblings as [`Self::apply_verified_rotation`] does and returns
    /// `RotationForkDetected`. A snapshot taken of another roster key fails with
    /// `HostKeyUnverified` before any change.
    pub fn reconcile_rotation_evidence(
        &mut self,
        peer_id: &str,
        original: &PinSnapshot,
        records: &[RotationRecord],
    ) -> Result<(), CoreError> {
        if !self.entries.contains_key(peer_id) {
            return Err(CoreError::PeerNotFound(peer_id.to_string()));
        }
        if original.peer_id != peer_id {
            return Err(CoreError::HostKeyUnverified);
        }
        let verified: Vec<(&RotationRecord, _)> = records
            .iter()
            .filter_map(|r| verify_rotation_record(r).ok().map(|v| (r, v)))
            .filter(|(_, v)| v.seq > original.rotation_seq)
            .collect();
        let mut trusted = vec![original.signing_pub.clone()];
        loop {
            let before = trusted.len();
            for (_, v) in &verified {
                if trusted.contains(&v.prev_signing_pub) && !trusted.contains(&v.new_signing_pub) {
                    trusted.push(v.new_signing_pub.clone());
                }
            }
            if trusted.len() == before {
                break;
            }
        }
        let reachable: Vec<RotationRecord> = verified
            .iter()
            .filter(|(_, v)| trusted.contains(&v.prev_signing_pub))
            .map(|(r, _)| (*r).clone())
            .collect();
        match detect_rotation_fork(&reachable) {
            Err(err @ CoreError::RotationForkDetected { seq }) => {
                let entry = self.entry_mut(peer_id)?;
                entry.refusal = None;
                entry.state = PeerState::Revoked;
                entry.rotation_fork_seq = entry.rotation_fork_seq.or(Some(seq));
                entry.grants.clear();
                entry.v2_secrets = None;
                let current = (entry.static_pub, entry.signing_pub.clone());
                self.revoke_siblings_by_keys_with_fork(
                    current.0,
                    current.1.as_ref(),
                    true,
                    Some(seq),
                );
                self.revoke_siblings_by_keys_with_fork(
                    original.static_pub,
                    Some(&original.signing_pub),
                    true,
                    Some(seq),
                );
                Err(err)
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `Active` peer that shares its signing key with a `Revoked` entry, as a roster written
    /// before revocation propagated to siblings can hold.
    fn sibling_revoked_roster() -> (Roster, String) {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let key = SigningKeypair::from_seed([0x21u8; 32]).public_key().clone();
        let mut roster = Roster::new();
        let mut ids = Vec::new();
        for seed in [0x22u8, 0x23] {
            let st = *StaticKeypair::from_scalar([seed; 32]).public_bytes();
            roster
                .record_pending_pair(st, None, "Peer".into(), "cli".into(), "s".into())
                .unwrap();
            roster.confirm_peer(&device_id(&st), Some("s")).unwrap();
            ids.push(device_id(&st));
        }
        for id in &ids {
            roster.entries.get_mut(id).unwrap().signing_pub = Some(key.clone());
        }
        roster.entries.get_mut(&ids[1]).unwrap().state = PeerState::Revoked;
        (roster, ids.swap_remove(0))
    }

    #[test]
    fn a_peer_with_the_signing_key_of_a_revoked_trust_anchor_is_revoked() {
        let (mut roster, id) = sibling_revoked_roster();
        roster.entries.retain(|key, _| *key == id);
        let peer = roster.entries[&id].clone();
        let anchor = TrustAnchor {
            anchor_id: "anchor".into(),
            signing_pub: peer.signing_pub.clone().unwrap(),
            state: AnchorState::Active,
        };
        roster.trust_anchors.insert("anchor".into(), anchor);
        assert!(roster.lookup_active_by_static(&peer.static_pub).is_ok());

        roster.trust_anchors.get_mut("anchor").unwrap().state = AnchorState::Revoked;
        assert_eq!(
            roster.lookup_active_by_static(&peer.static_pub),
            Err(CoreError::PeerRevoked(id))
        );
    }

    /// An `Active` peer that a stored CRL lists without the entry having been rewritten.
    fn crl_revoked_roster() -> (Roster, String) {
        use crate::crypto::StaticKeypair;

        let st = *StaticKeypair::from_scalar([0x24u8; 32]).public_bytes();
        let id = device_id(&st);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(st, None, "Peer".into(), "cli".into(), "s".into())
            .unwrap();
        roster.confirm_peer(&id, Some("s")).unwrap();
        roster.crls.insert(
            "issuer".into(),
            RevocationList {
                v: 1,
                issuer: "issuer".into(),
                seq: 1,
                revoked_devices: vec![id.clone()],
                revoked_nonces: Vec::new(),
                ts: String::new(),
                sig: String::new(),
            },
        );
        (roster, id)
    }

    #[test]
    fn peers_json_lists_entries_in_id_order_with_effective_states() {
        use crate::crypto::StaticKeypair;

        let (mut roster, active) = sibling_revoked_roster();
        roster.entries.get_mut(&active).unwrap().signing_pub = None;
        let (crl_roster, listed) = crl_revoked_roster();
        roster.entries.extend((*crl_roster.entries).clone());
        roster.crls.extend((*crl_roster.crls).clone());
        let st = *StaticKeypair::from_scalar([0x25u8; 32]).public_bytes();
        roster
            .record_pending_pair(st, None, "Waiting".into(), "web".into(), "s".into())
            .unwrap();
        let pending = device_id(&st);

        let peers = roster.peers_json();
        let rows = peers.as_array().unwrap();
        let ids: Vec<&str> = rows
            .iter()
            .map(|p| p["peer_id"].as_str().unwrap())
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        assert_eq!(ids.len(), 4);
        let state = |id: &str| {
            rows.iter().find(|p| p["peer_id"] == id).unwrap()["state"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(state(&active), "active");
        assert_eq!(state(&pending), "pending");
        assert_eq!(state(&listed), "revoked");

        let (mut sibling, id) = sibling_revoked_roster();
        let peers = sibling.peers_json();
        let row = peers
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["peer_id"] == id);
        assert_eq!(row.unwrap()["state"], "revoked");

        // A group member pinned from a manifest is not a peer of this endpoint.
        sibling.signing_hash_pins.insert(id.clone(), [0; 32]);
        let peers = sibling.peers_json();
        assert!(!peers.as_array().unwrap().iter().any(|p| p["peer_id"] == id));
    }

    #[test]
    fn peers_json_reports_direction_and_never_leaks_secrets() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::identity::EndpointIdentity;

        let mut roster = Roster::new();
        let host_static = *StaticKeypair::from_scalar([0x31u8; 32]).public_bytes();
        let host_signing = SigningKeypair::from_seed([0x32u8; 32]);
        roster
            .insert_pinned_host(
                "studio".into(),
                "Studio".into(),
                host_static,
                Some(host_signing.public_key().clone()),
                0,
                vec!["direct:127.0.0.1:7000".into()],
            )
            .unwrap();
        roster
            .set_routes(
                "studio",
                vec![OperatorEndpoint {
                    hint: "direct:127.0.0.1:7000".into(),
                    relay_key: None,
                }],
            )
            .unwrap();

        let pending_host_static = *StaticKeypair::from_scalar([0x33u8; 32]).public_bytes();
        let pending_host_signing = SigningKeypair::from_seed([0x34u8; 32]);
        roster
            .record_pending_host(
                "lab".into(),
                "Lab".into(),
                pending_host_static,
                pending_host_signing.public_key().clone(),
                0,
                "998877".into(),
                vec![],
            )
            .unwrap();
        roster.confirm_peer("lab", Some("998877")).unwrap();

        let dev_static = *StaticKeypair::from_scalar([0x35u8; 32]).public_bytes();
        let dev_signing = SigningKeypair::from_seed([0x36u8; 32]);
        let dev_id = device_id(&dev_static);
        roster
            .record_pending_pair(
                dev_static,
                Some(dev_signing.public_key().clone()),
                "Phone".into(),
                "cli".into(),
                "112233".into(),
            )
            .unwrap();
        roster.confirm_peer(&dev_id, Some("112233")).unwrap();
        roster
            .upgrade_peer_to_v2(&dev_id, V2PeerSecrets::new([0xAA; 32], [0xBB; 32]))
            .unwrap();
        let issuer = EndpointIdentity::generate().unwrap();
        let grant = roster
            .mint_grant(
                &issuer,
                &dev_id,
                vec!["fs.read:/notes/*".into()],
                1,
                9999,
                [7; 16],
            )
            .unwrap();

        let enrolled_static = *StaticKeypair::from_scalar([0x37u8; 32]).public_bytes();
        let enrolled_signing = SigningKeypair::from_seed([0x38u8; 32]);
        let enrolled_id = device_id(&enrolled_static);
        roster
            .record_enrolled_machine(
                enrolled_static,
                enrolled_signing.public_key().clone(),
                "Runner".into(),
                "machine".into(),
            )
            .unwrap();

        let peers = roster.peers_json();
        let rows = peers.as_array().unwrap();
        let row_for = |id: &str| rows.iter().find(|r| r["peer_id"] == id).unwrap();

        assert_eq!(row_for("studio")["direction"], "host");
        assert_eq!(row_for("studio")["device_id"], device_id(&host_static));
        assert_eq!(row_for("studio")["has_routes"], true);
        assert_eq!(row_for("lab")["direction"], "host");
        assert_eq!(row_for(&dev_id)["direction"], "device");
        assert_eq!(row_for(&enrolled_id)["direction"], "device");

        let rendered = peers.to_string();
        for leaked in [
            "112233",
            "998877",
            "127.0.0.1:7000",
            "fs.read:/notes/*",
            grant.nonce.as_str(),
            &b64url_encode(&[0xAA; 32]),
            &b64url_encode(&[0xBB; 32]),
            &b64url_encode(&host_static),
            &host_signing.public_key().to_b64url(),
        ] {
            assert!(!rendered.contains(leaked), "leaked {leaked} in {rendered}");
        }
    }

    #[test]
    fn peers_json_flags_shared_signing_key_with_different_static_key() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut roster = Roster::new();
        let shared_sig = SigningKeypair::from_seed([0x51u8; 32]).public_key().clone();
        let distinct_sig = SigningKeypair::from_seed([0x52u8; 32]).public_key().clone();

        // Two-way pair (same static_pub) under custom host_id and device_id.
        let s1 = *StaticKeypair::from_scalar([0x41u8; 32]).public_bytes();
        let d1 = device_id(&s1);
        roster
            .insert_pinned_host(
                "laptop".into(),
                "Laptop".into(),
                s1,
                Some(shared_sig.clone()),
                0,
                vec![],
            )
            .unwrap();
        roster
            .record_pending_pair(
                s1,
                Some(shared_sig.clone()),
                "Laptop".into(),
                "cli".into(),
                "s".into(),
            )
            .unwrap();
        roster.confirm_peer(&d1, Some("s")).unwrap();

        // Distinct static_pub, distinct signing_pub, plus a keyless entry.
        let s_distinct = *StaticKeypair::from_scalar([0x42u8; 32]).public_bytes();
        let d_distinct = device_id(&s_distinct);
        roster
            .record_pending_pair(
                s_distinct,
                Some(distinct_sig),
                "Phone".into(),
                "ios".into(),
                "s".into(),
            )
            .unwrap();
        roster.confirm_peer(&d_distinct, Some("s")).unwrap();

        let s_keyless = *StaticKeypair::from_scalar([0x43u8; 32]).public_bytes();
        let d_keyless = device_id(&s_keyless);
        roster
            .record_pending_pair(s_keyless, None, "Legacy".into(), "cli".into(), "s".into())
            .unwrap();

        // Same-static two-way pair alone must NOT trigger unlinked_key_hint.
        let initial = roster.peers_json();
        let rows = initial.as_array().unwrap();
        for id in [
            "laptop",
            d1.as_str(),
            d_distinct.as_str(),
            d_keyless.as_str(),
        ] {
            let row = rows.iter().find(|r| r["peer_id"] == id).unwrap();
            assert_eq!(row["unlinked_key_hint"], false, "{id}: {row}");
            assert_eq!(
                row["shared_signing_key_peers"],
                serde_json::json!([]),
                "{id}: {row}"
            );
        }

        // Manifest-pinned sibling sharing the signing key with a different static_pub is excluded.
        let s_manifest = *StaticKeypair::from_scalar([0x44u8; 32]).public_bytes();
        let d_manifest = device_id(&s_manifest);
        roster
            .record_pending_pair(
                s_manifest,
                Some(shared_sig.clone()),
                "GroupMember".into(),
                "cli".into(),
                "s".into(),
            )
            .unwrap();
        roster.confirm_peer(&d_manifest, Some("s")).unwrap();
        roster
            .pin_signing_hash(&d_manifest, shared_sig.sha256_hash())
            .unwrap();

        let with_manifest = roster.peers_json();
        let rows = with_manifest.as_array().unwrap();
        assert!(!rows.iter().any(|r| r["peer_id"] == d_manifest));
        for id in ["laptop", d1.as_str()] {
            let row = rows.iter().find(|r| r["peer_id"] == id).unwrap();
            assert_eq!(row["unlinked_key_hint"], false, "{id}: {row}");
            assert_eq!(
                row["shared_signing_key_peers"],
                serde_json::json!([]),
                "{id}: {row}"
            );
        }

        // Add a non-manifest-pinned entry with a different static_pub sharing shared_sig (Pending).
        let s2 = *StaticKeypair::from_scalar([0x45u8; 32]).public_bytes();
        let d2 = device_id(&s2);
        roster
            .record_pending_pair(
                s2,
                Some(shared_sig.clone()),
                "Tablet".into(),
                "cli".into(),
                "s".into(),
            )
            .unwrap();

        let split = roster.peers_json();
        let rows = split.as_array().unwrap();
        let row_for = |id: &str| rows.iter().find(|r| r["peer_id"] == id).unwrap();

        // Two-way entries list only d2 (different static_pub), not each other or d_manifest.
        for id in ["laptop", d1.as_str()] {
            assert_eq!(row_for(id)["unlinked_key_hint"], true);
            assert_eq!(
                row_for(id)["shared_signing_key_peers"],
                serde_json::json!([d2])
            );
        }
        // d2 lists both two-way entries in sorted peer_id order.
        let mut expected_for_d2 = vec![d1.clone(), "laptop".to_owned()];
        expected_for_d2.sort();
        assert_eq!(row_for(&d2)["state"], "pending");
        assert_eq!(row_for(&d2)["unlinked_key_hint"], true);
        assert_eq!(
            row_for(&d2)["shared_signing_key_peers"],
            serde_json::json!(expected_for_d2)
        );
        // Distinct and keyless entries stay clean.
        assert_eq!(row_for(&d_distinct)["unlinked_key_hint"], false);
        assert_eq!(row_for(&d_keyless)["unlinked_key_hint"], false);

        // After revocation, the hint remains symmetrical across revoked entries.
        roster.revoke_peer(&d2).unwrap();
        let revoked = roster.peers_json();
        let rows = revoked.as_array().unwrap();
        let row_for = |id: &str| rows.iter().find(|r| r["peer_id"] == id).unwrap();
        assert_eq!(row_for(&d2)["state"], "revoked");
        assert_eq!(row_for(&d2)["unlinked_key_hint"], true);
        assert_eq!(
            row_for(&d2)["shared_signing_key_peers"],
            serde_json::json!(expected_for_d2)
        );
        assert_eq!(row_for("laptop")["state"], "revoked");
        assert_eq!(row_for("laptop")["unlinked_key_hint"], true);
        assert_eq!(
            row_for("laptop")["shared_signing_key_peers"],
            serde_json::json!([d2])
        );
    }

    #[test]
    fn minting_refuses_a_path_with_a_refused_escape() {
        use crate::identity::EndpointIdentity;

        let host = EndpointIdentity::generate().unwrap();
        let (mut roster, id) = crl_revoked_roster();
        roster.crls.clear();
        let mut mint = |cap: &str| roster.mint_grant(&host, &id, vec![cap.into()], 1, 2, [0; 16]);
        for cap in [
            "fs.read:/photos/%c3%a9",
            "fs.read:/photos/%2F*",
            "fs.read:/photos/%*",
        ] {
            let err = mint(cap).unwrap_err().to_string();
            assert!(err.contains("percent escape "), "{cap}: {err}");
        }
        for cap in [
            "fs.read:/photos/a?b",
            "fs.read:/photos/..#x",
            "fs.read:/photos/a?*",
            "fs.read:/photos/#/*",
        ] {
            let err = mint(cap).unwrap_err().to_string();
            assert!(err.contains("write percent escape "), "{cap}: {err}");
        }
        for cap in [
            "fs.read:/.",
            "fs.read:/photos/...",
            "fs.read:/photos/..%20",
            "fs.read:/photos/%20/x",
            "fs.read:/photos/../*",
        ] {
            let err = mint(cap).unwrap_err().to_string();
            assert!(err.contains("only dots and spaces"), "{cap}: {err}");
            assert_eq!(crate::redact::redact_text(&err), err);
        }
        for cap in [
            "fs.read:/",
            "fs.read:/*",
            "fs.read:/photos/",
            "fs.read:/photos/.*",
            "fs.read:/photos/..a",
            "fs.read:/photos/a%20/*",
            "fs.read:/photos/%C3%A9/*",
            "fs.read:/photos/a%3Fb%23c",
            "http.get:https://h/%2f?q#f",
        ] {
            mint(cap).unwrap();
        }
    }

    #[test]
    fn every_effective_revocation_refuses_a_grant() {
        use crate::identity::EndpointIdentity;

        let host = EndpointIdentity::generate().unwrap();
        for (mut roster, id) in [sibling_revoked_roster(), crl_revoked_roster()] {
            assert_eq!(
                roster.mint_grant(&host, &id, vec!["fs.read".into()], 1, 2, [0; 16]),
                Err(CoreError::PeerRevoked(id.clone()))
            );
        }
    }

    #[test]
    fn an_active_peer_confirms_again_without_a_sas() {
        use crate::crypto::StaticKeypair;

        let st = *StaticKeypair::from_scalar([0x25u8; 32]).public_bytes();
        let id = device_id(&st);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(st, None, "Peer".into(), "cli".into(), "s1".into())
            .unwrap();
        roster.confirm_peer(&id, Some("s1")).unwrap();
        assert_eq!(
            roster.confirm_peer(&id, None).map(|e| e.state),
            Ok(PeerState::Active)
        );
        assert!(roster.confirm_peer(&id, Some("s2")).is_err());
    }

    #[test]
    fn record_pending_pair_key_rules() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let st = *StaticKeypair::from_scalar([0x61u8; 32]).public_bytes();
        let id = device_id(&st);
        let key = SigningKeypair::from_seed([0x62u8; 32]).public_key().clone();
        let other = SigningKeypair::from_seed([0x63u8; 32]).public_key().clone();
        let rec = |r: &mut Roster, k: Option<HybridSigningPublicKey>, sas: &str| {
            r.record_pending_pair(st, k, "Peer".into(), "cli".into(), sas.into())
                .map(|e| (e.state, e.signing_pub.clone()))
        };

        // New entry with a key.
        let mut fresh = Roster::new();
        assert_eq!(
            rec(&mut fresh, Some(key.clone()), "s1"),
            Ok((PeerState::Pending, Some(key.clone())))
        );

        // Pending keyless: key set, stays Pending.
        let mut pending = Roster::new();
        rec(&mut pending, None, "s1").unwrap();
        assert_eq!(
            rec(&mut pending, Some(key.clone()), "s2"),
            Ok((PeerState::Pending, Some(key.clone())))
        );

        // Pending keyed: a keyless claim cannot move the SAS that guards the unconfirmed key.
        let before = serde_json::to_value(&pending).unwrap();
        assert_eq!(
            rec(&mut pending, None, "s3"),
            Err(CoreError::ProtocolViolation(
                "keyless claim cannot supersede an unconfirmed signing key"
            ))
        );
        assert_eq!(serde_json::to_value(&pending).unwrap(), before);
        assert!(pending.confirm_peer(&id, Some("s3")).is_err());
        assert_eq!(pending.lookup_active_signing_key(&id), None);
        pending.confirm_peer(&id, Some("s2")).unwrap();
        assert_eq!(pending.lookup_active_signing_key(&id), Some(key.clone()));

        // Active keyless: enrichment returns it to Pending until the new SAS is confirmed.
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x64u8; 32]),
            SigningKeypair::from_seed([0x65u8; 32]),
        );
        let mut active = Roster::new();
        rec(&mut active, None, "s1").unwrap();
        active.confirm_peer(&id, Some("s1")).unwrap();
        let grant = active
            .mint_grant(&host, &id, vec!["file.read:*".into()], 10, 20, [1u8; 16])
            .unwrap();
        assert_eq!(active.lookup_active_signing_key(&id), None);
        assert_eq!(
            rec(&mut active, Some(key.clone()), "s2"),
            Ok((PeerState::Pending, Some(key.clone())))
        );
        assert_eq!(active.get(&id).unwrap().grants, vec![grant.clone()]);
        assert_eq!(active.lookup_active_signing_key(&id), None);
        assert!(active.confirm_peer(&id, Some("s1")).is_err());
        active.confirm_peer(&id, Some("s2")).unwrap();
        assert_eq!(active.lookup_active_signing_key(&id), Some(key.clone()));
        assert_eq!(active.get(&id).unwrap().grants, vec![grant]);

        // Equal key keeps state.
        assert_eq!(
            rec(&mut active, Some(key.clone()), "s3"),
            Ok((PeerState::Active, Some(key.clone())))
        );
        assert_eq!(active.lookup_active_signing_key(&id), Some(key.clone()));
        // Keyless claim on a keyed entry keeps the pin and state.
        assert_eq!(
            rec(&mut active, None, "s4"),
            Ok((PeerState::Active, Some(key.clone())))
        );

        // Differing key is refused with no mutation.
        let before = serde_json::to_value(&active).unwrap();
        assert_eq!(
            rec(&mut active, Some(other.clone()), "s5"),
            Err(CoreError::ProtocolViolation(
                "cannot replace pinned signing key; rotate or revoke"
            ))
        );
        assert_eq!(serde_json::to_value(&active).unwrap(), before);
        assert_eq!(active.lookup_active_signing_key(&id), Some(key.clone()));

        // An entry with the same static key under another label (a `host_id`, or a label kept
        // across rotation) pins its key too.
        let mut labelled = Roster::new();
        labelled
            .insert_pinned_host(
                "stable-host-id".into(),
                "Host".into(),
                st,
                Some(key.clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        let before = serde_json::to_value(&labelled).unwrap();
        assert_eq!(
            rec(&mut labelled, Some(other.clone()), "s1"),
            Err(CoreError::ProtocolViolation(
                "cannot replace pinned signing key; rotate or revoke"
            ))
        );
        assert_eq!(serde_json::to_value(&labelled).unwrap(), before);

        // Revoked stays revoked, with either key.
        active.revoke_peer(&id).unwrap();
        assert_eq!(
            rec(&mut active, Some(key.clone()), "s6"),
            Err(CoreError::PeerRevoked(id.clone()))
        );
        let before = serde_json::to_value(&active).unwrap();
        assert_eq!(
            rec(&mut active, Some(other.clone()), "s7"),
            Err(CoreError::PeerRevoked(id.clone()))
        );
        assert_eq!(serde_json::to_value(&active).unwrap(), before);
        assert_eq!(active.get(&id).unwrap().state, PeerState::Revoked);

        // A key that shares identity with a revoked sibling entry or anchor is revoked.
        let sibling_st = *StaticKeypair::from_scalar([0x66u8; 32]).public_bytes();
        let mut sibling = Roster::new();
        sibling
            .record_pending_pair(
                sibling_st,
                Some(key.clone()),
                "S".into(),
                "cli".into(),
                "x".into(),
            )
            .unwrap();
        sibling.revoke_peer(&device_id(&sibling_st)).unwrap();
        assert_eq!(
            rec(&mut sibling, Some(key.clone()), "s1"),
            Err(CoreError::PeerRevoked(id.clone()))
        );
        assert!(sibling.get(&id).is_none());
        let mut anchored = Roster::new();
        anchored
            .add_trust_anchor("anchor".into(), other.clone())
            .unwrap();
        anchored.revoke_trust_anchor("anchor").unwrap();
        assert_eq!(
            rec(&mut anchored, Some(other), "s1"),
            Err(CoreError::PeerRevoked(id.clone()))
        );
        assert!(anchored.get(&id).is_none());
    }

    #[test]
    fn revoked_duplicate_static_pub_takes_precedence_and_blocks_session_lookup() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut roster = Roster::new();
        let pub_k = *StaticKeypair::from_scalar([0x33u8; 32]).public_bytes();
        let sig_k = SigningKeypair::from_seed([0x44u8; 32]).public_key().clone();
        roster
            .insert_pinned_host(
                "aa_revoked_host".to_string(),
                "Revoked".to_string(),
                pub_k,
                Some(sig_k.clone()),
                0,
                vec![],
            )
            .unwrap();
        roster.revoke_peer("aa_revoked_host").unwrap();

        assert!(matches!(
            roster.insert_pinned_host(
                "zz_active_host".to_string(),
                "Active".to_string(),
                pub_k,
                Some(sig_k),
                0,
                vec![],
            ),
            Err(CoreError::PeerRevoked(_))
        ));
        assert!(roster.get("zz_active_host").is_none());

        // A tampered or legacy serialized roster can still carry an Active duplicate beside the
        // Revoked entry, so lookups must keep revocation precedence.
        let mut tampered = serde_json::to_value(&roster).unwrap();
        let mut dup = serde_json::to_value(roster.get("aa_revoked_host").unwrap()).unwrap();
        dup["device_id"] = "zz_active_host".into();
        dup["state"] = "active".into();
        tampered["entries"]["zz_active_host"] = dup;
        let tampered: Roster = serde_json::from_value(tampered).unwrap();
        assert_eq!(
            tampered.get("zz_active_host").unwrap().state,
            PeerState::Active
        );
        assert!(matches!(
            tampered.lookup_active_by_static(&pub_k),
            Err(CoreError::PeerRevoked(_))
        ));
        assert_eq!(tampered.lookup_active_signing_key("zz_active_host"), None);
    }

    #[test]
    fn retain_active_drops_only_active_entries_and_their_pins() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut roster = Roster::new();
        for (key, n) in [("active", 0x41), ("revoked", 0x42)] {
            roster
                .insert_pinned_host(
                    key.to_string(),
                    key.to_string(),
                    *StaticKeypair::from_scalar([n; 32]).public_bytes(),
                    None,
                    0,
                    vec![],
                )
                .unwrap();
            roster
                .pin_signing_hash(
                    key,
                    SigningKeypair::from_seed([n; 32])
                        .public_key()
                        .sha256_hash(),
                )
                .unwrap();
            roster
                .add_rendezvous_alternate(key, V2PeerSecrets::new([n; 32], [n; 32]))
                .unwrap();
        }
        roster.revoke_peer("revoked").unwrap();
        roster.retain_active(|_, _| false);
        assert!(roster.get("active").is_none());
        assert!(!roster.is_manifest_pinned("active"));
        assert!(roster.rendezvous_alternates("active").is_empty());
        assert_eq!(roster.get("revoked").unwrap().state, PeerState::Revoked);
    }

    #[test]
    fn sec01_rotation_onto_crl_revoked_identity_is_refused() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::grants::{RevocationListUnsigned, sign_crl};
        use crate::identity::sign_rotation;

        let root_sk = SigningKeypair::from_seed([0x11; 32]);
        let old_static = *StaticKeypair::from_scalar([0x21; 32]).public_bytes();
        let old_sk = SigningKeypair::from_seed([0x22; 32]);
        let next_static = *StaticKeypair::from_scalar([0x31; 32]).public_bytes();
        let next_sk = SigningKeypair::from_seed([0x32; 32]);
        let next_sig = next_sk.public_key().clone();

        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "rotating-host".into(),
                "Host".into(),
                old_static,
                Some(old_sk.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: "root-id".into(),
                seq: 1,
                revoked_devices: vec![device_id(&next_static)],
                revoked_nonces: vec![],
                ts: "2026-11-20T00:00:00Z".into(),
            },
            &root_sk,
        )
        .unwrap();
        roster
            .ingest_crl(crl, "root-id", root_sk.public_key())
            .unwrap();

        let rec = sign_rotation(1, &old_sk, &next_sk, &next_static, 1_795_133_000).unwrap();
        assert!(matches!(
            roster.apply_verified_rotation("rotating-host", &[rec], &next_static, &next_sig),
            Err(CoreError::PeerRevoked(_))
        ));
        let entry = roster.get("rotating-host").unwrap();
        assert_eq!(entry.static_pub, old_static);
        assert_eq!(entry.rotation_seq, 0);
    }

    #[test]
    fn update_relay_hints_preserves_pins_and_rejects_revoked_or_missing() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut roster = Roster::new();
        let pub_k = *StaticKeypair::from_scalar([0x55u8; 32]).public_bytes();
        let sig_k = SigningKeypair::from_seed([0x66u8; 32]).public_key().clone();
        roster
            .insert_pinned_host(
                "host-a".to_string(),
                "Host A".to_string(),
                pub_k,
                Some(sig_k.clone()),
                3,
                vec!["wss://relay1.example/v1/relay".to_string()],
            )
            .unwrap();

        let updated = roster
            .update_relay_hints("host-a", vec!["wss://relay2.example/v1/relay".to_string()])
            .unwrap();
        assert_eq!(updated.static_pub, pub_k);
        assert_eq!(updated.signing_pub, Some(sig_k));
        assert_eq!(updated.rotation_seq, 3);
        assert_eq!(
            updated.relay_hints,
            vec!["wss://relay2.example/v1/relay".to_string()]
        );

        assert!(matches!(
            roster.update_relay_hints("missing", vec![]),
            Err(CoreError::PeerNotFound(_))
        ));
        roster.revoke_peer("host-a").unwrap();
        assert!(matches!(
            roster.update_relay_hints("host-a", vec![]),
            Err(CoreError::PeerRevoked(_))
        ));
    }

    #[test]
    fn sec01_insert_and_pending_host_refuse_overwrite_and_gate_on_confirm() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut roster = Roster::new();
        let k1 = *StaticKeypair::from_scalar([0x21; 32]).public_bytes();
        let s1 = SigningKeypair::from_seed([0x22; 32]).public_key().clone();
        let k2 = *StaticKeypair::from_scalar([0x23; 32]).public_bytes();
        let s2 = SigningKeypair::from_seed([0x24; 32]).public_key().clone();

        roster
            .insert_pinned_host(
                "host-x".into(),
                "Host X".into(),
                k1,
                Some(s1.clone()),
                0,
                vec![],
            )
            .unwrap();
        assert!(matches!(
            roster.insert_pinned_host(
                "host-x".into(),
                "Evil".into(),
                k2,
                Some(s2.clone()),
                0,
                vec![]
            ),
            Err(CoreError::ProtocolViolation(_))
        ));
        assert!(matches!(
            roster.record_pending_host(
                "host-x".into(),
                "Evil".into(),
                k2,
                s2.clone(),
                0,
                "evil sas1".into(),
                vec![],
            ),
            Err(CoreError::ProtocolViolation(_))
        ));
        assert_eq!(roster.get("host-x").unwrap().static_pub, k1);

        // Fresh unpinned manual host enters Pending and requires matching SAS confirm_peer.
        let pend = roster
            .record_pending_host(
                "host-y".into(),
                "Host Y".into(),
                k1,
                s1,
                0,
                "abcd 1234 efgh 5678".into(),
                vec![],
            )
            .unwrap();
        assert_eq!(pend.state, PeerState::Pending);
        assert!(matches!(
            roster.confirm_peer("host-y", Some("wrong sas")),
            Err(CoreError::PairingSasMismatch)
        ));
        assert!(matches!(
            roster.remove_pending_peer("host-x"),
            Err(CoreError::ProtocolViolation(_))
        ));
        roster
            .confirm_peer("host-y", Some("abcd 1234 efgh 5678"))
            .unwrap();
        assert_eq!(roster.get("host-y").unwrap().state, PeerState::Active);

        // Unconfirmed pending host can be cleanly discarded via remove_pending_peer.
        roster
            .record_pending_host(
                "host-z".into(),
                "Host Z".into(),
                k2,
                s2,
                0,
                "bad sas".into(),
                vec![],
            )
            .unwrap();
        roster.remove_pending_peer("host-z").unwrap();
        assert!(roster.get("host-z").is_none());
    }

    #[test]
    fn rejects_weak_ed25519_keys_across_roster_pins() {
        use crate::crypto::{HYBRID_SIGNING_PUB_LEN, SigningKeypair, StaticKeypair};

        let valid = SigningKeypair::from_seed([0x29; 32]);
        let mut zero_hybrid = vec![0u8; HYBRID_SIGNING_PUB_LEN];
        zero_hybrid[32..].copy_from_slice(valid.public_key().mldsa65_bytes());
        assert_eq!(
            HybridSigningPublicKey::from_bytes(&zero_hybrid),
            Err(CoreError::InvalidSignature)
        );

        let mut weak_hybrid = zero_hybrid;
        weak_hybrid[0] = 1;
        assert_eq!(
            HybridSigningPublicKey::from_bytes(&weak_hybrid),
            Err(CoreError::InvalidSignature)
        );
        assert_eq!(
            HybridSigningPublicKey::from_bytes(&valid.public_bytes()[..32]),
            Err(CoreError::InvalidLength {
                expected: HYBRID_SIGNING_PUB_LEN,
                actual: 32
            })
        );

        // Revocation propagates across entries sharing the same 32-byte Ed25519 relay prefix.
        let same_ed_diff_pq = SigningKeypair::from_seeds(*valid.seed_bytes(), [0x99u8; 32]);
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "host-a".into(),
                "Host A".into(),
                *StaticKeypair::from_scalar([0x21; 32]).public_bytes(),
                Some(valid.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        roster.revoke_peer("host-a").unwrap();
        assert!(matches!(
            roster.record_enrolled_machine(
                *StaticKeypair::from_scalar([0x22; 32]).public_bytes(),
                same_ed_diff_pq.public_key().clone(),
                "Sibling".into(),
                "cli".into(),
            ),
            Err(CoreError::PeerRevoked(_))
        ));
    }

    #[test]
    fn crl_and_rotation_fork_propagate_revocation_to_sibling_entries() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::grants::{RevocationListUnsigned, sign_crl};
        use crate::identity::sign_rotation;

        let root_sk = SigningKeypair::from_seed([0x11; 32]);
        let root_pub = root_sk.public_key().clone();

        let alias_static = *StaticKeypair::from_scalar([0x22; 32]).public_bytes();
        let alias_sk = SigningKeypair::from_seed([0x23; 32]);
        let alias_sig = alias_sk.public_key().clone();

        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "alias-a".into(),
                "Alias A".into(),
                alias_static,
                Some(alias_sig.clone()),
                0,
                vec![],
            )
            .unwrap();
        roster
            .insert_pinned_host(
                "alias-b".into(),
                "Alias B".into(),
                alias_static,
                Some(alias_sig),
                0,
                vec![],
            )
            .unwrap();

        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: "root-id".into(),
                seq: 1,
                revoked_devices: vec!["alias-a".into()],
                revoked_nonces: vec![],
                ts: "2026-11-20T00:00:00Z".into(),
            },
            &root_sk,
        )
        .unwrap();
        roster.ingest_crl(crl, "root-id", &root_pub).unwrap();
        assert_eq!(roster.get("alias-a").unwrap().state, PeerState::Revoked);
        assert_eq!(roster.get("alias-b").unwrap().state, PeerState::Revoked);

        let fork_static = *StaticKeypair::from_scalar([0x31; 32]).public_bytes();
        let fork_sk = SigningKeypair::from_seed([0x32; 32]);
        let fork_pub = fork_sk.public_key().clone();
        roster
            .insert_pinned_host(
                "fork-a".into(),
                "Fork A".into(),
                fork_static,
                Some(fork_pub.clone()),
                0,
                vec![],
            )
            .unwrap();
        roster
            .insert_pinned_host(
                "fork-b".into(),
                "Fork B".into(),
                fork_static,
                Some(fork_pub),
                0,
                vec![],
            )
            .unwrap();

        let next_stat_1 = *StaticKeypair::from_scalar([0x41; 32]).public_bytes();
        let next_sk_1 = SigningKeypair::from_seed([0x42; 32]);
        let next_sig_1 = next_sk_1.public_key().clone();
        let next_stat_2 = *StaticKeypair::from_scalar([0x51; 32]).public_bytes();
        let next_sk_2 = SigningKeypair::from_seed([0x52; 32]);
        let rec1 = sign_rotation(1, &fork_sk, &next_sk_1, &next_stat_1, 1_795_133_000).unwrap();
        let rec2 = sign_rotation(1, &fork_sk, &next_sk_2, &next_stat_2, 1_795_133_001).unwrap();

        let fork_res =
            roster.apply_verified_rotation("fork-a", &[rec1, rec2], &next_stat_1, &next_sig_1);
        assert!(matches!(
            fork_res,
            Err(CoreError::RotationForkDetected { seq: 1 })
        ));
        assert_eq!(roster.get("fork-a").unwrap().state, PeerState::Revoked);
        assert_eq!(roster.get("fork-b").unwrap().state, PeerState::Revoked);
    }

    fn host_keys(seed: u8) -> ([u8; 32], HybridSigningPublicKey) {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        (
            *StaticKeypair::from_scalar([seed; 32]).public_bytes(),
            SigningKeypair::from_seed([seed.wrapping_add(1); 32])
                .public_key()
                .clone(),
        )
    }

    #[test]
    fn unconfirmed_host_claim_does_not_block_pairing_with_the_real_host() {
        let (real_st, real_sig) = host_keys(0x71);
        let (other_st, other_sig) = host_keys(0x73);

        let mut base = Roster::new();
        base.record_pending_host(
            "host-x".into(),
            "Host X".into(),
            other_st,
            other_sig,
            0,
            "other sas".into(),
            vec![],
        )
        .unwrap();

        // A later unpinned pairing with the real host records and confirms under its host_id.
        let mut unpinned = base.clone();
        unpinned
            .record_pending_host(
                "host-x".into(),
                "Host X".into(),
                real_st,
                real_sig.clone(),
                0,
                "real sas".into(),
                vec![],
            )
            .unwrap();
        assert!(matches!(
            unpinned.confirm_peer("host-x", Some("wrong sas")),
            Err(CoreError::PairingSasMismatch)
        ));
        let confirmed = unpinned.confirm_peer("host-x", Some("real sas")).unwrap();
        assert_eq!(confirmed.state, PeerState::Active);
        assert_eq!(confirmed.static_pub, real_st);
        assert_eq!(confirmed.device_id, "host-x");
        assert_eq!(unpinned.get("host-x").unwrap().static_pub, real_st);

        // A later pinned pairing with the real host pins it directly.
        let mut pinned = base;
        pinned
            .insert_pinned_host(
                "host-x".into(),
                "Host X".into(),
                real_st,
                Some(real_sig),
                0,
                vec![],
            )
            .unwrap();
        let entry = pinned.get("host-x").unwrap();
        assert_eq!(
            (entry.state, entry.static_pub),
            (PeerState::Active, real_st)
        );
    }

    #[test]
    fn rejecting_an_unconfirmed_host_claim_never_revokes_its_host_id() {
        let (real_st, real_sig) = host_keys(0x75);
        let (other_st, other_sig) = host_keys(0x77);
        let claim = |r: &mut Roster| {
            r.record_pending_host(
                "host-x".into(),
                "Host X".into(),
                other_st,
                other_sig.clone(),
                0,
                "other sas".into(),
                vec![],
            )
            .map(|_| ())
        };

        // Revoking the claim revokes its keys, not the host_id it named.
        let mut revoked = Roster::new();
        claim(&mut revoked).unwrap();
        revoked.revoke_peer("host-x").unwrap();
        assert!(matches!(
            revoked.record_pending_host(
                "host-y".into(),
                "Host Y".into(),
                other_st,
                other_sig.clone(),
                0,
                "again".into(),
                vec![],
            ),
            Err(CoreError::PeerRevoked(_))
        ));
        revoked
            .insert_pinned_host(
                "host-x".into(),
                "Host X".into(),
                real_st,
                Some(real_sig.clone()),
                0,
                vec![],
            )
            .unwrap();
        assert_eq!(revoked.get("host-x").unwrap().state, PeerState::Active);

        // Removing the claim leaves no trace.
        let mut removed = Roster::new();
        claim(&mut removed).unwrap();
        removed.remove_pending_peer("host-x").unwrap();
        assert_eq!(removed.entries().count(), 0);
        removed
            .record_pending_host(
                "host-x".into(),
                "Host X".into(),
                real_st,
                real_sig,
                0,
                "real sas".into(),
                vec![],
            )
            .unwrap();
        removed.confirm_peer("host-x", Some("real sas")).unwrap();
        assert_eq!(removed.get("host-x").unwrap().static_pub, real_st);
    }

    #[test]
    fn removing_host_claims_never_touches_entries() {
        let claimed = host_keys(0x3d);
        let inbound = host_keys(0x3f);
        let label = device_id(&inbound.0);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(
                inbound.0,
                Some(inbound.1.clone()),
                "Inbound".into(),
                "cli".into(),
                "sas".into(),
            )
            .unwrap();
        // A hostile host names the id of a real inbound device.
        record_claim(&mut roster, &label, &claimed, "sas c").unwrap();
        assert_eq!(roster.pending_hosts().count(), 1);

        roster.remove_pending_host_claims(&label).unwrap();
        assert_eq!(roster.pending_hosts().count(), 0);
        assert_eq!(
            roster.get(&label).map(|e| e.state),
            Some(PeerState::Pending),
            "the inbound device survives"
        );
        assert_eq!(
            roster.remove_pending_host_claims(&label),
            Err(CoreError::PeerNotFound(label.clone()))
        );

        // An active or revoked entry is no claim: not found, and untouched.
        let active = host_keys(0x41);
        roster
            .insert_pinned_host(
                "act".into(),
                "A".into(),
                active.0,
                Some(active.1),
                0,
                vec![],
            )
            .unwrap();
        assert_eq!(
            roster.remove_pending_host_claims("act"),
            Err(CoreError::PeerNotFound("act".into()))
        );
        roster.revoke_peer("act").unwrap();
        assert_eq!(
            roster.remove_pending_host_claims("act"),
            Err(CoreError::PeerNotFound("act".into()))
        );
        assert_eq!(roster.get("act").map(|e| e.state), Some(PeerState::Revoked));
    }

    #[test]
    fn a_claim_coexisting_with_a_rotated_active_entry_is_removed_alone() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::identity::sign_rotation;

        let k0 = *StaticKeypair::from_scalar([0xF1; 32]).public_bytes();
        let s0 = SigningKeypair::from_seed([0xF2; 32]);
        let k1 = *StaticKeypair::from_scalar([0xF3; 32]).public_bytes();
        let s1 = SigningKeypair::from_seed([0xF4; 32]);
        let mut active = Roster::new();
        active
            .insert_pinned_host(
                "act".into(),
                "Active".into(),
                k0,
                Some(s0.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        let rec = sign_rotation(1, &s0, &s1, &k1, 1_795_133_000).unwrap();
        active
            .apply_verified_rotation("act", &[rec], &k1, s1.public_key())
            .unwrap();
        let mut claimed = Roster::new();
        record_claim(&mut claimed, "act", &host_keys(0xF5), "sas").unwrap();
        let claims = serde_json::to_value(&claimed).unwrap()["pending_hosts"].clone();

        // A stored roster holding both: the claim never replaces the active entry.
        let mut roster = reload(&active, |j| j["pending_hosts"] = claims);
        assert_eq!(roster.pending_hosts().count(), 1);
        assert_eq!(roster.get("act").unwrap().state, PeerState::Active);

        roster.remove_pending_host_claims("act").unwrap();
        assert_eq!(roster.pending_hosts().count(), 0);
        let kept = roster.get("act").unwrap();
        assert_eq!((kept.state, kept.static_pub), (PeerState::Active, k1));
        assert_eq!(kept.rotation_seq, 1);
    }

    #[test]
    fn host_claims_wait_outside_entries_and_confirm_by_sas() {
        let real = host_keys(0x79);
        let other = host_keys(0x7b);
        let mut roster = Roster::new();
        record_claim(&mut roster, "named", &real, "sas n").unwrap();
        record_claim(&mut roster, "named", &other, "sas o").unwrap();
        assert_eq!(roster.entries().count(), 0);
        assert_eq!(roster.pending_hosts().count(), 2);
        assert!(roster.get("named").is_none());
        assert!(roster.get_or_pending_host("named").is_none());
        assert_eq!(
            roster.missing_peer_error("named"),
            CoreError::PeerPending("named".into())
        );

        // A repeat claim from the same key replaces its earlier one.
        record_claim(&mut roster, "named", &real, "sas n2").unwrap();
        assert_eq!(roster.pending_hosts().count(), 2);
        assert!(matches!(
            roster.confirm_peer("named", Some("sas n")),
            Err(CoreError::PairingSasMismatch)
        ));

        let promoted = roster.confirm_peer("named", Some("sas n2")).unwrap();
        assert_eq!(
            (promoted.state, promoted.static_pub),
            (PeerState::Active, real.0)
        );
        assert_eq!(promoted.device_id, "named");
        assert_eq!(roster.pending_hosts().count(), 0);

        // The pending store survives a reload.
        let mut stored = Roster::new();
        record_claim(&mut stored, "named", &other, "sas o").unwrap();
        let loaded = reload(&stored, |_| {});
        assert_eq!(loaded.pending_hosts().count(), 1);
        assert_eq!(
            loaded.get_or_pending_host("named").unwrap().static_pub,
            other.0
        );
    }

    fn record_claim(
        r: &mut Roster,
        host_id: &str,
        keys: &([u8; 32], HybridSigningPublicKey),
        sas: &str,
    ) -> Result<(), CoreError> {
        r.record_pending_host(
            host_id.into(),
            "Host".into(),
            keys.0,
            keys.1.clone(),
            0,
            sas.into(),
            vec![],
        )
        .map(|_| ())
    }

    /// `roster` as stored JSON with `edit` applied, loaded back.
    fn reload(roster: &Roster, edit: impl FnOnce(&mut serde_json::Value)) -> Roster {
        let mut json = serde_json::to_value(roster).unwrap();
        edit(&mut json);
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn default_host_id_claims_are_held_like_any_other() {
        let real = host_keys(0x81);
        let other = host_keys(0x83);
        let label = device_id(&real.0);
        let mut base = Roster::new();
        record_claim(&mut base, &label, &real, "real sas").unwrap();
        record_claim(&mut base, &label, &other, "other sas").unwrap();
        let other_id = device_id(&other.0);

        let mut ambiguous = base.clone();
        assert!(matches!(
            ambiguous.confirm_peer_without_sas(&label),
            Err(CoreError::ProtocolViolation(_))
        ));
        // Revoking by the id derived from a static key reaches only that key's claim.
        ambiguous.revoke_peer(&label).unwrap();
        let left: Vec<_> = ambiguous.pending_hosts().map(|e| e.static_pub).collect();
        assert_eq!(left, vec![other.0]);

        let mut removed = base.clone();
        removed.remove_pending_peer(&label).unwrap();
        assert!(removed.get_or_pending_host(&label).is_none());
        assert_eq!(
            removed.missing_peer_error(&label),
            CoreError::PeerNotFound(label.clone())
        );

        let mut confirmed = base.clone();
        confirmed.confirm_peer(&label, Some("real sas")).unwrap();
        assert_eq!(confirmed.get(&label).unwrap().state, PeerState::Active);
        assert!(
            !serde_json::to_string(&confirmed)
                .unwrap()
                .contains(&other_id)
        );

        let mut enrolled = base;
        enrolled
            .record_enrolled_machine(real.0, real.1.clone(), "Host".into(), "host".into())
            .unwrap();
        assert!(
            !serde_json::to_string(&enrolled)
                .unwrap()
                .contains(&other_id)
        );
    }

    #[test]
    fn host_ids_are_hash_free_and_bounded() {
        let keys = host_keys(0x85);
        let longest = "h".repeat(256);
        for bad in ["a#b".to_string(), "h".repeat(257)] {
            let mut r = Roster::new();
            assert!(record_claim(&mut r, &bad, &keys, "sas").is_err(), "{bad}");
            assert!(
                r.insert_pinned_host(
                    bad.clone(),
                    "H".into(),
                    keys.0,
                    Some(keys.1.clone()),
                    0,
                    vec![]
                )
                .is_err(),
                "{bad}"
            );
        }
        let mut r = Roster::new();
        record_claim(&mut r, &longest, &keys, "sas").unwrap();
        r.confirm_peer(&longest, Some("sas")).unwrap();
    }

    #[test]
    fn pin_snapshot_requires_an_active_unrevoked_pin() {
        use crate::crypto::SigningKeypair;
        use crate::grants::{RevocationListUnsigned, sign_crl};

        let peer = host_keys(0x87);
        let id = device_id(&peer.0);
        let mut pending = Roster::new();
        pending
            .record_pending_pair(
                peer.0,
                Some(peer.1.clone()),
                "P".into(),
                "cli".into(),
                "s".into(),
            )
            .unwrap();
        assert_eq!(
            pending.pin_snapshot(&id),
            Err(CoreError::PeerPending(id.clone()))
        );

        let root = SigningKeypair::from_seed([0x89; 32]);
        let mut revoked = Roster::new();
        revoked
            .insert_pinned_host(
                "h".into(),
                "H".into(),
                peer.0,
                Some(peer.1.clone()),
                0,
                vec![],
            )
            .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: "root".into(),
                seq: 1,
                revoked_devices: vec!["h".into()],
                revoked_nonces: vec![],
                ts: "2026-11-20T00:00:00Z".into(),
            },
            &root,
        )
        .unwrap();
        revoked.ingest_crl(crl, "root", root.public_key()).unwrap();
        let crl_only = reload(&revoked, |j| j["entries"]["h"]["state"] = "active".into());
        assert_eq!(crl_only.get("h").unwrap().state, PeerState::Active);
        assert_eq!(
            crl_only.pin_snapshot("h"),
            Err(CoreError::PeerRevoked("h".into()))
        );
    }

    #[test]
    fn stored_pending_host_entries_are_normalized_on_load() {
        let named = host_keys(0x8b);
        let default = host_keys(0x8d);
        let active = host_keys(0x8f);
        let default_id = device_id(&default.0);
        let mut seed = Roster::new();
        for (label, keys) in [
            ("named", &named),
            (default_id.as_str(), &default),
            ("bad", &named),
        ] {
            seed.insert_pinned_host(
                label.into(),
                "H".into(),
                keys.0,
                Some(keys.1.clone()),
                0,
                vec![],
            )
            .unwrap();
        }
        seed.insert_pinned_host(
            "kept".into(),
            "K".into(),
            active.0,
            Some(active.1.clone()),
            0,
            vec![],
        )
        .unwrap();
        let loaded = reload(&seed, |j| {
            let entries = j["entries"].as_object_mut().unwrap();
            for label in ["named", default_id.as_str(), "bad"] {
                entries[label]["state"] = "pending".into();
                entries[label]["last_pairing_sas"] = "sas".into();
            }
            let bad = entries.remove("bad").unwrap();
            entries.insert("bad#x".into(), bad);
        });
        assert!(loaded.get("named").is_none());
        assert_eq!(
            loaded.get_or_pending_host("named").unwrap().state,
            PeerState::Pending
        );
        // A Pending entry under its own device_id holds no foreign label and stays put.
        assert_eq!(loaded.get(&default_id).unwrap().state, PeerState::Pending);
        assert!(loaded.get("bad#x").is_none());
        assert!(loaded.get_or_pending_host("bad#x").is_none());
        assert_eq!(loaded.get("kept").unwrap().state, PeerState::Active);
        let mut confirmed = loaded;
        confirmed.confirm_peer("named", Some("sas")).unwrap();
        assert_eq!(confirmed.get("named").unwrap().static_pub, named.0);
    }

    #[test]
    fn pending_host_claims_are_capped_oldest_first() {
        use crate::crypto::StaticKeypair;

        let sig = host_keys(0x91).1;
        let mut r = Roster::new();
        for i in 0..=64u8 {
            let st = *StaticKeypair::from_scalar([i.wrapping_add(0x10); 32]).public_bytes();
            record_claim(&mut r, &format!("h{i}"), &(st, sig.clone()), "sas").unwrap();
        }
        assert!(r.get_or_pending_host("h0").is_none());
        assert!(r.get_or_pending_host("h1").is_some());
        assert!(r.get_or_pending_host("h64").is_some());
    }

    #[test]
    fn revoking_a_claim_never_revokes_an_entry_holding_other_keys() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::identity::sign_rotation;

        let k0 = *StaticKeypair::from_scalar([0xA1; 32]).public_bytes();
        let s0 = SigningKeypair::from_seed([0xA2; 32]);
        let k1 = *StaticKeypair::from_scalar([0xA3; 32]).public_bytes();
        let s1 = SigningKeypair::from_seed([0xA4; 32]);
        let label = device_id(&k0);
        let other_sig = host_keys(0xA5).1;

        // The genuine host rotated from k0 to k1 and keeps its label.
        let mut rotated = Roster::new();
        rotated
            .insert_pinned_host(
                label.clone(),
                "Studio".into(),
                k0,
                Some(s0.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        let rec = sign_rotation(1, &s0, &s1, &k1, 1_795_133_000).unwrap();
        rotated
            .apply_verified_rotation(&label, &[rec], &k1, s1.public_key())
            .unwrap();
        record_claim(&mut rotated, "studio", &(k0, other_sig.clone()), "sas").unwrap();
        rotated.revoke_peer("studio").unwrap();
        let genuine = rotated.get(&label).unwrap();
        assert_eq!((genuine.state, genuine.static_pub), (PeerState::Active, k1));
        assert_eq!(
            record_claim(&mut rotated, "x", &(k0, host_keys(0xA7).1), "s"),
            Err(CoreError::PeerRevoked("x".into()))
        );
        assert_eq!(
            record_claim(
                &mut rotated,
                "y",
                &(host_keys(0xA9).0, other_sig.clone()),
                "s"
            ),
            Err(CoreError::PeerRevoked("y".into()))
        );
        rotated
            .insert_pinned_host(
                label.clone(),
                "Studio".into(),
                k1,
                Some(s1.public_key().clone()),
                1,
                vec![],
            )
            .unwrap();

        // A keyless entry for the claim's static key takes the claim's signing key when revoked.
        let peer = host_keys(0xB1);
        let mut keyless = Roster::new();
        keyless
            .record_pending_pair(peer.0, None, "P".into(), "cli".into(), "p".into())
            .unwrap();
        record_claim(&mut keyless, "studio", &(peer.0, other_sig.clone()), "sas").unwrap();
        keyless.revoke_peer("studio").unwrap();
        assert_eq!(
            record_claim(&mut keyless, "z", &(host_keys(0xB3).0, other_sig), "s"),
            Err(CoreError::PeerRevoked("z".into()))
        );
    }

    #[test]
    fn migration_keeps_own_label_entries_and_drops_revoked_claims() {
        let client = host_keys(0xB5);
        let gone = host_keys(0xB7);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(
                client.0,
                Some(client.1.clone()),
                "C".into(),
                "host".into(),
                "s".into(),
            )
            .unwrap();
        roster
            .insert_pinned_host(
                "gone".into(),
                "G".into(),
                gone.0,
                Some(gone.1.clone()),
                0,
                vec![],
            )
            .unwrap();
        roster.revoke_peer("gone").unwrap();
        let mut claims = Roster::new();
        record_claim(&mut claims, "other", &gone, "s").unwrap();
        let claim = serde_json::to_value(&claims).unwrap()["pending_hosts"][0].clone();
        let loaded = reload(&roster, |j| j["pending_hosts"] = serde_json::json!([claim]));
        assert_eq!(
            loaded.get(&device_id(&client.0)).unwrap().state,
            PeerState::Pending
        );
        assert!(loaded.get_or_pending_host("other").is_none());
    }

    #[test]
    fn responder_pairing_respects_a_claimed_signing_key() {
        let host = host_keys(0xB9);
        let mut roster = Roster::new();
        record_claim(&mut roster, "studio", &host, "s").unwrap();
        assert!(matches!(
            roster.record_pending_pair(
                host.0,
                Some(host_keys(0xBB).1),
                "P".into(),
                "cli".into(),
                "p".into()
            ),
            Err(CoreError::ProtocolViolation(_))
        ));
    }

    #[test]
    fn a_claim_is_revocable_by_its_device_id() {
        let real = host_keys(0xC1);
        let other = host_keys(0xC3);
        let mut roster = Roster::new();
        record_claim(&mut roster, "studio", &real, "real").unwrap();
        record_claim(&mut roster, "studio", &other, "other").unwrap();
        roster.revoke_peer(&device_id(&other.0)).unwrap();
        assert_eq!(
            record_claim(&mut roster, "q", &(other.0, host_keys(0xC5).1), "s"),
            Err(CoreError::PeerRevoked("q".into()))
        );
        assert_eq!(
            roster.get_or_pending_host("studio").unwrap().static_pub,
            real.0
        );
        roster.confirm_peer("studio", Some("real")).unwrap();
        assert_eq!(roster.get("studio").unwrap().state, PeerState::Active);
    }

    #[test]
    fn claims_carry_their_wire_floor_by_static_key() {
        let host = host_keys(0xC7);
        let mut roster = Roster::new();
        let slot = roster
            .record_pending_host_slot(
                "studio".into(),
                "S".into(),
                host.0,
                host.1.clone(),
                0,
                "s".into(),
                vec![],
            )
            .unwrap();
        roster
            .with_host_slot(&slot, |r, id| {
                r.upgrade_peer_to_v2(id, V2PeerSecrets::new([1; 32], [2; 32]))
            })
            .unwrap();
        assert_eq!(roster.pairing_floor(&host.0), WIRE_VERSION_V2);
        let pinned = roster
            .insert_pinned_host("other".into(), "O".into(), host.0, Some(host.1), 0, vec![])
            .unwrap();
        assert_eq!(pinned.min_wire_version, WIRE_VERSION_V2);
    }

    #[test]
    fn revoking_by_device_id_never_follows_a_claimed_label() {
        let k2 = host_keys(0xD1);
        let k3 = host_keys(0xD3);
        let k4 = host_keys(0xD5);
        let id2 = device_id(&k2.0);

        // Other keys claim the label equal to k2's device id: k2 is still revocable by it.
        let mut cycle = Roster::new();
        record_claim(&mut cycle, "studio", &k2, "a").unwrap();
        record_claim(&mut cycle, &id2, &k3, "b").unwrap();
        record_claim(&mut cycle, &id2, &k4, "c").unwrap();
        cycle.revoke_peer(&id2).unwrap();
        assert_eq!(
            record_claim(&mut cycle, "q", &(k2.0, host_keys(0xD7).1), "s"),
            Err(CoreError::PeerRevoked("q".into()))
        );
        assert_eq!(cycle.pending_hosts().count(), 2);

        // A single decoy claiming that label is not what gets revoked.
        let mut decoy = Roster::new();
        record_claim(&mut decoy, "studio", &k2, "a").unwrap();
        record_claim(&mut decoy, &id2, &k3, "b").unwrap();
        decoy.revoke_peer(&id2).unwrap();
        let left: Vec<_> = decoy.pending_hosts().map(|e| e.static_pub).collect();
        assert_eq!(left, vec![k3.0]);
    }

    #[test]
    fn revoke_pending_host_touches_only_claims_of_that_key() {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::identity::sign_rotation;

        let k0 = *StaticKeypair::from_scalar([0xE1; 32]).public_bytes();
        let s0 = SigningKeypair::from_seed([0xE2; 32]);
        let k1 = *StaticKeypair::from_scalar([0xE3; 32]).public_bytes();
        let s1 = SigningKeypair::from_seed([0xE4; 32]);
        let label = device_id(&k0);
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                label.clone(),
                "Studio".into(),
                k0,
                Some(s0.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        let rec = sign_rotation(1, &s0, &s1, &k1, 1_795_133_000).unwrap();
        roster
            .apply_verified_rotation(&label, &[rec], &k1, s1.public_key())
            .unwrap();
        let other_sig = host_keys(0xE5).1;
        record_claim(&mut roster, "studio", &(k0, other_sig.clone()), "s").unwrap();

        roster.revoke_pending_host(&label).unwrap();
        let genuine = roster.get(&label).unwrap();
        assert_eq!((genuine.state, genuine.static_pub), (PeerState::Active, k1));
        assert_eq!(roster.pending_hosts().count(), 0);
        assert_eq!(
            record_claim(&mut roster, "x", &(k0, host_keys(0xE7).1), "s"),
            Err(CoreError::PeerRevoked("x".into()))
        );
        assert_eq!(
            roster.revoke_pending_host(&label),
            Err(CoreError::PeerNotFound(label.clone()))
        );
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use crate::crypto::{SigningKeypair, StaticKeypair};
    use crate::error::RefusalReason;
    use crate::grants::{RevocationListUnsigned, sign_crl};
    use crate::identity::sign_rotation;

    const NOW: u64 = 1_795_000_000;
    const TTL: u64 = DEFAULT_REVOKED_NOTICE_TTL_SECS;

    fn keys(seed: u8) -> ([u8; 32], HybridSigningPublicKey) {
        (
            *StaticKeypair::from_scalar([seed; 32]).public_bytes(),
            SigningKeypair::from_seed([seed.wrapping_add(1); 32])
                .public_key()
                .clone(),
        )
    }

    /// An `Active` client entry under its own `device_id`, holding v2 secrets.
    fn active_client(roster: &mut Roster, seed: u8, secret: u8) -> String {
        let (static_pub, _) = keys(seed);
        let id = device_id(&static_pub);
        roster
            .record_pending_pair(static_pub, None, "c".into(), "cli".into(), "sas".into())
            .unwrap();
        roster.confirm_peer(&id, Some("sas")).unwrap();
        roster
            .set_peer_v2_secrets(&id, V2PeerSecrets::new([secret; 32], [secret ^ 0xFF; 32]))
            .unwrap();
        id
    }

    fn notice(roster: &Roster, id: &str) -> Option<RefusalNotice> {
        roster.get(id).unwrap().refusal_notice().cloned()
    }

    fn notice_secret(roster: &Roster, id: &str) -> Option<[u8; 32]> {
        notice(roster, id).and_then(|n| n.secret().map(|s| *s.expose()))
    }

    #[test]
    fn default_policy_is_pending_on_and_thirty_days() {
        let policy = RefusalPolicy::default();
        assert!(policy.pending);
        assert_eq!(policy.revoked_notice_ttl_secs, 2_592_000);
        assert_eq!(Roster::new().refusal_policy(), policy);
    }

    #[test]
    fn revoke_with_notice_keeps_only_the_reconnect_secret() {
        let mut roster = Roster::new();
        let id = active_client(&mut roster, 0x21, 0x31);
        roster.revoke_peer_at(&id, true, NOW).unwrap();
        let entry = roster.get(&id).unwrap();
        assert_eq!(entry.state, PeerState::Revoked);
        assert!(entry.v2_secrets.is_none());
        assert!(entry.grants.is_empty());
        let n = entry.refusal_notice().unwrap();
        assert_eq!(n.until_unix(), NOW + TTL);
        assert!(n.has_secret());
        assert!(n.is_live(NOW + TTL - 1));
        assert!(!n.is_live(NOW + TTL));
        assert_eq!(notice_secret(&roster, &id), Some([0x31; 32]));
        let json = serde_json::to_string(entry).unwrap();
        let mailbox = b64url_encode(&[0x31 ^ 0xFF; 32]);
        assert!(
            !json.contains(&mailbox),
            "mailbox_secret must not survive revocation"
        );
        assert!(!format!("{entry:?}").contains(&b64url_encode(&[0x31; 32])));
    }

    #[test]
    fn silent_revoke_and_zero_ttl_store_nothing() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x22, 0x32);
        roster.revoke_peer(&a).unwrap();
        assert_eq!(notice(&roster, &a), None);

        let b = active_client(&mut roster, 0x23, 0x33);
        roster.revoke_peer_at(&b, false, NOW).unwrap();
        assert_eq!(notice(&roster, &b), None);

        let c = active_client(&mut roster, 0x24, 0x34);
        roster.set_refusal_policy(RefusalPolicy {
            pending: true,
            revoked_notice_ttl_secs: 0,
        });
        roster.revoke_peer_at(&c, true, NOW).unwrap();
        assert_eq!(notice(&roster, &c), None);
        assert_eq!(roster.get(&c).unwrap().state, PeerState::Revoked);
    }

    #[test]
    fn re_revoking_never_creates_or_extends_a_notice() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x25, 0x35);
        roster.revoke_peer(&a).unwrap();
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        assert_eq!(
            notice(&roster, &a),
            None,
            "re-revoke must not create a notice"
        );

        let b = active_client(&mut roster, 0x26, 0x36);
        roster.revoke_peer_at(&b, true, NOW).unwrap();
        roster.revoke_peer_at(&b, true, NOW + 1_000).unwrap();
        assert_eq!(notice(&roster, &b).unwrap().until_unix(), NOW + TTL);
        roster.revoke_peer_at(&b, false, NOW + 2_000).unwrap();
        assert_eq!(notice(&roster, &b), None, "notify false clears the notice");
        assert_eq!(roster.get(&b).unwrap().state, PeerState::Revoked);
    }

    #[test]
    fn notice_expiry_saturates() {
        let mut roster = Roster::new();
        roster.set_refusal_policy(RefusalPolicy {
            pending: true,
            revoked_notice_ttl_secs: u64::MAX,
        });
        let a = active_client(&mut roster, 0x27, 0x37);
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        assert_eq!(notice(&roster, &a).unwrap().until_unix(), u64::MAX);
    }

    #[test]
    fn pending_to_revoked_records_a_notice_without_v2_secret() {
        let mut roster = Roster::new();
        let (static_pub, _) = keys(0x28);
        let id = device_id(&static_pub);
        roster
            .record_pending_pair(static_pub, None, "c".into(), "cli".into(), "sas".into())
            .unwrap();
        roster.revoke_peer_at(&id, true, NOW).unwrap();
        let n = notice(&roster, &id).unwrap();
        assert_eq!(n.until_unix(), NOW + TTL);
        assert!(!n.has_secret());
    }

    #[test]
    fn notice_and_policy_round_trip_and_old_rosters_load() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x29, 0x39);
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        let policy = RefusalPolicy {
            pending: false,
            revoked_notice_ttl_secs: 77,
        };
        roster.set_refusal_policy(policy);
        let json = serde_json::to_string(&roster).unwrap();
        let back: Roster = serde_json::from_str(&json).unwrap();
        assert_eq!(back.refusal_policy(), policy);
        assert_eq!(notice(&back, &a), notice(&roster, &a));
        assert_eq!(notice_secret(&back, &a), Some([0x39; 32]));

        let mut plain = Roster::new();
        active_client(&mut plain, 0x2A, 0x3A);
        let plain_json = serde_json::to_value(&plain).unwrap();
        assert!(plain_json.get("refusal_policy").is_none());
        let entry_json = serde_json::to_value(plain.entries().next().unwrap().1).unwrap();
        assert!(entry_json.get("refusal").is_none());
        let old: Roster = serde_json::from_value(plain_json).unwrap();
        assert_eq!(old.refusal_policy(), RefusalPolicy::default());
    }

    #[test]
    fn fork_revocations_store_no_notice() {
        let (fork_static, _) = keys(0x41);
        let fork_sk = SigningKeypair::from_seed([0x42; 32]);
        let mut roster = Roster::new();
        for label in ["fork-a", "fork-b"] {
            roster
                .insert_pinned_host(
                    label.into(),
                    "F".into(),
                    fork_static,
                    Some(fork_sk.public_key().clone()),
                    0,
                    vec![],
                )
                .unwrap();
            roster
                .set_peer_v2_secrets(label, V2PeerSecrets::new([0x43; 32], [0x44; 32]))
                .unwrap();
        }
        let snapshot = roster.pin_snapshot("fork-b").unwrap();
        let (n1, s1) = keys(0x45);
        let sk1 = SigningKeypair::from_seed([0x46; 32]);
        let (n2, _) = keys(0x47);
        let sk2 = SigningKeypair::from_seed([0x48; 32]);
        let rec1 = sign_rotation(1, &fork_sk, &sk1, &n1, NOW).unwrap();
        let rec2 = sign_rotation(1, &fork_sk, &sk2, &n2, NOW + 1).unwrap();
        let res = roster.apply_verified_rotation("fork-a", &[rec1.clone(), rec2.clone()], &n1, &s1);
        assert!(matches!(res, Err(CoreError::RotationForkDetected { .. })));
        for label in ["fork-a", "fork-b"] {
            assert_eq!(roster.get(label).unwrap().state, PeerState::Revoked);
            assert_eq!(notice(&roster, label), None, "{label}");
        }

        // A fork found later clears a notice an operator revoke recorded.
        roster.entries.get_mut("fork-b").unwrap().refusal = Some(RefusalNotice {
            until_unix: NOW + TTL,
            secret: None,
        });
        let res = roster.reconcile_rotation_evidence("fork-b", &snapshot, &[rec1, rec2]);
        assert!(matches!(res, Err(CoreError::RotationForkDetected { .. })));
        assert_eq!(notice(&roster, "fork-b"), None);
    }

    #[test]
    fn siblings_claims_and_anchors_store_no_notice() {
        let (alias_static, alias_sig) = keys(0x51);
        let mut roster = Roster::new();
        for label in ["alias-a", "alias-b"] {
            roster
                .insert_pinned_host(
                    label.into(),
                    "A".into(),
                    alias_static,
                    Some(alias_sig.clone()),
                    0,
                    vec![],
                )
                .unwrap();
            roster
                .set_peer_v2_secrets(label, V2PeerSecrets::new([0x53; 32], [0x54; 32]))
                .unwrap();
        }
        roster.revoke_peer_at("alias-a", true, NOW).unwrap();
        assert!(notice(&roster, "alias-a").is_some());
        assert_eq!(roster.get("alias-b").unwrap().state, PeerState::Revoked);
        assert_eq!(notice(&roster, "alias-b"), None);

        let claim = keys(0x55);
        roster
            .record_pending_host(
                "studio".into(),
                "S".into(),
                claim.0,
                claim.1.clone(),
                0,
                "sas".into(),
                vec![],
            )
            .unwrap();
        roster
            .revoke_peer_at(&device_id(&claim.0), true, NOW)
            .unwrap();
        assert!(
            roster
                .entries()
                .filter(|(_, e)| e.static_pub == claim.0)
                .all(|(_, e)| e.state == PeerState::Revoked && e.refusal_notice().is_none())
        );

        let anchor_sk = SigningKeypair::from_seed([0x57; 32]);
        let (m_static, _) = keys(0x58);
        roster
            .insert_pinned_host(
                "machine".into(),
                "M".into(),
                m_static,
                Some(anchor_sk.public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        roster
            .add_trust_anchor("anchor".into(), anchor_sk.public_key().clone())
            .unwrap();
        roster.revoke_trust_anchor("anchor").unwrap();
        assert_eq!(roster.get("machine").unwrap().state, PeerState::Revoked);
        assert_eq!(notice(&roster, "machine"), None);
    }

    fn crl_revoking(root: &SigningKeypair, issuer: &str, seq: u64, ids: &[&str]) -> RevocationList {
        sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: issuer.into(),
                seq,
                revoked_devices: ids.iter().map(|s| (*s).to_string()).collect(),
                revoked_nonces: vec![],
                ts: "2026-11-20T00:00:00Z".into(),
            },
            root,
        )
        .unwrap()
    }

    #[test]
    fn ingest_crl_at_records_notices_only_when_asked() {
        let root = SigningKeypair::from_seed([0x61; 32]);
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x62, 0x63);
        let b = active_client(&mut roster, 0x64, 0x65);
        roster
            .ingest_crl(
                crl_revoking(&root, "host", 1, &[&a]),
                "host",
                root.public_key(),
            )
            .unwrap();
        assert_eq!(notice(&roster, &a), None);
        roster
            .ingest_crl_at(
                crl_revoking(&root, "host", 2, &[&a, &b]),
                "host",
                root.public_key(),
                true,
                NOW,
            )
            .unwrap();
        assert_eq!(notice(&roster, &a), None, "already revoked: no new notice");
        assert_eq!(notice(&roster, &b).unwrap().until_unix(), NOW + TTL);
        assert_eq!(notice_secret(&roster, &b), Some([0x65; 32]));
    }

    #[test]
    fn prune_drops_only_expired_notices() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x71, 0x72);
        let b = active_client(&mut roster, 0x73, 0x74);
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        roster.revoke_peer_at(&b, true, NOW + 100).unwrap();
        assert_eq!(roster.prune_expired_refusal_notices(NOW + TTL - 1), 0);
        assert_eq!(roster.prune_expired_refusal_notices(NOW + TTL), 1);
        assert_eq!(notice(&roster, &a), None);
        assert!(notice(&roster, &b).is_some());
        assert_eq!(roster.get(&a).unwrap().state, PeerState::Revoked);
    }

    #[test]
    fn clear_refusal_notice_keeps_the_entry_revoked() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x75, 0x76);
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        roster.clear_refusal_notice(&a).unwrap();
        assert_eq!(notice(&roster, &a), None);
        assert_eq!(roster.get(&a).unwrap().state, PeerState::Revoked);
        assert_eq!(
            roster.clear_refusal_notice("nope"),
            Err(CoreError::PeerNotFound("nope".into()))
        );
    }

    fn entry(id: &str, static_pub: [u8; 32], state: PeerState, floor: u8) -> RosterEntry {
        RosterEntry {
            device_id: id.into(),
            name: id.into(),
            kind: "cli".into(),
            static_pub,
            signing_pub: None,
            rotation_seq: 0,
            state,
            last_pairing_sas: None,
            sas_required: false,
            grants: Vec::new(),
            relay_hints: Vec::new(),
            min_wire_version: floor,
            v2_secrets: None,
            routes: Vec::new(),
            route_meta: None,
            approved_signed: Vec::new(),
            refusal: None,
            origin: Some(EntryOrigin::InboundPeer),
            rotation_fork_seq: None,
            paired_at: None,
        }
    }

    fn live_notice() -> Option<RefusalNotice> {
        Some(RefusalNotice {
            until_unix: NOW + 10,
            secret: None,
        })
    }

    #[test]
    fn resolve_static_is_independent_of_key_order() {
        let (s, _) = keys(0x81);
        for (active_key, revoked_key) in [("a-active", "z-revoked"), ("z-active", "a-revoked")] {
            let mut roster = Roster::new();
            roster.entries.insert(
                active_key.into(),
                entry(active_key, s, PeerState::Active, 1),
            );
            let mut revoked = entry(revoked_key, s, PeerState::Revoked, 1);
            revoked.refusal = live_notice();
            roster.entries.insert(revoked_key.into(), revoked);
            assert!(matches!(
                roster.resolve_static(&s),
                StaticResolution::Revoked(_)
            ));
            assert_eq!(
                roster.refusal_for_static(&s, NOW),
                Some(RefusalReason::Revoked)
            );
            assert_eq!(roster.refusal_for_static(&s, NOW + 10), None, "expired");
            assert!(matches!(
                roster.lookup_active_by_static(&s),
                Err(CoreError::PeerRevoked(_))
            ));
        }

        // Two revoked entries, only one carries a live notice: liveness ignores key order.
        for (with_notice, without) in [("a-r", "z-r"), ("z-r", "a-r")] {
            let mut roster = Roster::new();
            let mut n = entry(with_notice, s, PeerState::Revoked, 1);
            n.refusal = live_notice();
            roster.entries.insert(with_notice.into(), n);
            roster
                .entries
                .insert(without.into(), entry(without, s, PeerState::Revoked, 1));
            assert_eq!(
                roster.refusal_for_static(&s, NOW),
                Some(RefusalReason::Revoked)
            );
        }
    }

    #[test]
    fn resolve_static_floor_spans_entries_and_claims() {
        let (s, sig) = keys(0x83);
        let mut roster = Roster::new();
        roster
            .entries
            .insert("p".into(), entry("p", s, PeerState::Pending, 1));
        assert!(matches!(
            roster.resolve_static(&s),
            StaticResolution::Pending(_)
        ));
        assert_eq!(roster.pairing_floor(&s), 1);
        roster
            .record_pending_host("studio".into(), "S".into(), s, sig, 0, "x".into(), vec![])
            .unwrap();
        roster.pending_hosts[0].min_wire_version = 2;
        assert_eq!(roster.pairing_floor(&s), 2);
    }

    #[test]
    fn crl_revoked_active_and_manifest_pins_follow_the_notice_rules() {
        let root = SigningKeypair::from_seed([0x85; 32]);
        let (s, _) = keys(0x86);
        let id = device_id(&s);
        let mut roster = Roster::new();
        roster
            .entries
            .insert(id.clone(), entry(&id, s, PeerState::Active, 1));
        roster
            .crls
            .insert("host".into(), crl_revoking(&root, "host", 1, &[&id]));
        assert!(matches!(
            roster.resolve_static(&s),
            StaticResolution::Revoked(_)
        ));
        assert_eq!(
            roster.refusal_for_static(&s, NOW),
            Some(RefusalReason::Revoked)
        );
        roster.set_refusal_policy(RefusalPolicy {
            pending: true,
            revoked_notice_ttl_secs: 0,
        });
        assert_eq!(roster.refusal_for_static(&s, NOW), None);

        let (p, _) = keys(0x87);
        let pid = device_id(&p);
        let mut roster = Roster::new();
        roster
            .entries
            .insert(pid.clone(), entry(&pid, p, PeerState::Pending, 1));
        assert_eq!(
            roster.refusal_for_static(&p, NOW),
            Some(RefusalReason::Pending)
        );
        roster.set_refusal_policy(RefusalPolicy {
            pending: false,
            revoked_notice_ttl_secs: TTL,
        });
        assert_eq!(roster.refusal_for_static(&p, NOW), None);
        roster.set_refusal_policy(RefusalPolicy::default());
        roster.signing_hash_pins.insert(pid.clone(), [0u8; 32]);
        assert_eq!(roster.refusal_for_static(&p, NOW), None, "manifest-pinned");

        let mut roster = Roster::new();
        let mut r = entry(&pid, p, PeerState::Revoked, 1);
        r.refusal = live_notice();
        roster.entries.insert(pid.clone(), r);
        roster.signing_hash_pins.insert(pid.clone(), [0u8; 32]);
        assert_eq!(roster.refusal_for_static(&p, NOW), None, "manifest-pinned");
    }

    fn all_notices(roster: &Roster) -> Vec<(String, RefusalNotice)> {
        roster
            .entries()
            .filter_map(|(k, e)| e.refusal_notice().map(|n| (k.clone(), n.clone())))
            .collect()
    }

    fn alias_pair(roster: &mut Roster, seed: u8) -> ([u8; 32], SigningKeypair) {
        let (static_pub, _) = keys(seed);
        let sk = SigningKeypair::from_seed([seed.wrapping_add(1); 32]);
        for label in ["alias-a", "alias-b"] {
            roster
                .insert_pinned_host(
                    label.into(),
                    "A".into(),
                    static_pub,
                    Some(sk.public_key().clone()),
                    0,
                    vec![],
                )
                .unwrap();
            roster
                .set_peer_v2_secrets(label, V2PeerSecrets::new([seed; 32], [seed ^ 0xFF; 32]))
                .unwrap();
        }
        (static_pub, sk)
    }

    #[test]
    fn a_fork_leaves_no_live_notice_on_any_sibling() {
        let mut roster = Roster::new();
        let (static_pub, sk) = alias_pair(&mut roster, 0x91);
        roster.revoke_peer_at("alias-b", true, NOW).unwrap();
        assert!(notice(&roster, "alias-b").is_some());
        // Re-activate alias-a so a fork can be detected on it; alias-b keeps its notice.
        roster.entries.get_mut("alias-a").unwrap().state = PeerState::Active;
        let (n1, s1) = keys(0x93);
        let sk1 = SigningKeypair::from_seed([0x94; 32]);
        let (n2, _) = keys(0x95);
        let sk2 = SigningKeypair::from_seed([0x96; 32]);
        let rec1 = sign_rotation(1, &sk, &sk1, &n1, NOW).unwrap();
        let rec2 = sign_rotation(1, &sk, &sk2, &n2, NOW + 1).unwrap();
        let res = roster.apply_verified_rotation("alias-a", &[rec1, rec2], &n1, &s1);
        assert!(matches!(res, Err(CoreError::RotationForkDetected { .. })));
        assert!(
            all_notices(&roster).is_empty(),
            "{:?}",
            all_notices(&roster)
        );
        assert_eq!(roster.refusal_for_static(&static_pub, NOW), None);
    }

    #[test]
    fn a_silent_revoke_of_an_alias_clears_the_sibling_notice() {
        let mut roster = Roster::new();
        let (static_pub, _) = alias_pair(&mut roster, 0x97);
        roster.revoke_peer_at("alias-b", true, NOW).unwrap();
        assert_eq!(
            roster.refusal_for_static(&static_pub, NOW),
            Some(RefusalReason::Revoked)
        );
        roster.revoke_peer("alias-a").unwrap();
        assert!(all_notices(&roster).is_empty());
        assert_eq!(roster.refusal_for_static(&static_pub, NOW), None);

        // A noticed revoke leaves an already noticed sibling alone.
        let mut roster = Roster::new();
        alias_pair(&mut roster, 0x99);
        roster.revoke_peer_at("alias-b", true, NOW).unwrap();
        roster.revoke_peer_at("alias-a", true, NOW + 5).unwrap();
        assert_eq!(notice(&roster, "alias-b").unwrap().until_unix(), NOW + TTL);
    }

    #[test]
    fn revoking_a_claim_clears_notices_on_entries_holding_its_keys() {
        let mut roster = Roster::new();
        let (static_pub, sig) = keys(0x9B);
        let own = device_id(&static_pub);
        let mut e = entry(&own, static_pub, PeerState::Revoked, 1);
        e.refusal = live_notice();
        roster.entries.insert(own.clone(), e);
        let mut claim = entry("studio", static_pub, PeerState::Pending, 1);
        claim.signing_pub = Some(sig);
        claim.refusal = live_notice();
        roster.revoke_claim_keys(claim);
        assert!(
            all_notices(&roster).is_empty(),
            "{:?}",
            all_notices(&roster)
        );
    }

    #[test]
    fn stored_notices_outside_revoked_entries_are_dropped_on_load() {
        let mut roster = Roster::new();
        let a = active_client(&mut roster, 0x9D, 0x9E);
        let b = active_client(&mut roster, 0xA1, 0xA2);
        roster.revoke_peer_at(&a, true, NOW).unwrap();
        roster.revoke_peer_at(&b, true, NOW).unwrap();
        let (host_static, host_sig) = keys(0xA3);
        roster
            .record_pending_host(
                "studio".into(),
                "S".into(),
                host_static,
                host_sig,
                0,
                "sas".into(),
                vec![],
            )
            .unwrap();
        let mut json = serde_json::to_value(&roster).unwrap();
        let notice_json = json["entries"][&a]["refusal"].clone();
        assert!(notice_json.is_object());
        json["entries"][&a]["state"] = serde_json::json!("active");
        json["pending_hosts"][0]["refusal"] = notice_json;
        let loaded: Roster = serde_json::from_value(json).unwrap();
        assert_eq!(loaded.get(&a).unwrap().state, PeerState::Active);
        assert!(loaded.get(&a).unwrap().refusal_notice().is_none());
        assert!(loaded.pending_hosts().all(|c| c.refusal_notice().is_none()));
        assert!(loaded.get(&b).unwrap().refusal_notice().is_some());
    }
    /// Two paired clients, a pinned host, a trust anchor and one revocation list.
    fn mixed_roster() -> (Roster, String, SigningKeypair) {
        let mut roster = Roster::new();
        let client = active_client(&mut roster, 0xB1, 0xB2);
        active_client(&mut roster, 0xB3, 0xB4);
        let (host_static, host_sig) = keys(0xB5);
        roster
            .insert_pinned_host(
                "studio".into(),
                "S".into(),
                host_static,
                Some(host_sig),
                0,
                vec![],
            )
            .unwrap();
        let root = SigningKeypair::from_seed([0xB7; 32]);
        roster
            .add_trust_anchor("root".into(), root.public_key().clone())
            .unwrap();
        roster
            .ingest_crl(
                crl_revoking(&root, "lists", 1, &["nobody"]),
                "lists",
                root.public_key(),
            )
            .unwrap();
        (roster, client, root)
    }

    fn read_again(roster: &Roster) -> Roster {
        serde_json::from_slice(&serde_json::to_vec(roster).unwrap()).unwrap()
    }

    #[test]
    fn a_change_of_who_is_admitted_always_moves_the_revision() {
        type Change = fn(&mut Roster, &str, &SigningKeypair);
        let changes: [(&str, Change); 12] = [
            ("revoke", |r, id, _| r.revoke_peer(id).unwrap()),
            ("revoke with a notice", |r, id, _| {
                r.revoke_peer_at(id, true, NOW).unwrap();
            }),
            ("remove", |r, id, _| r.retain_active(|key, _| key != id)),
            ("revoke by a list", |r, id, root| {
                r.ingest_crl(
                    crl_revoking(root, "lists", 2, &["nobody", id]),
                    "lists",
                    root.public_key(),
                )
                .unwrap();
            }),
            ("a received list", |r, _, _| {
                let host = SigningKeypair::from_seed([0xB6; 32]);
                let list = crl_revoking(&host, "studio", 1, &["studio"]);
                assert!(
                    r.ingest_received_crl(list, "studio", host.public_key())
                        .unwrap()
                );
            }),
            ("revoke an anchor", |r, _, _| {
                r.revoke_trust_anchor("root").unwrap();
            }),
            ("add an anchor", |r, _, _| {
                r.add_trust_anchor("other".into(), keys(0xB9).1).unwrap();
            }),
            ("start to pair", |r, _, _| {
                let (key, _) = keys(0xBA);
                r.record_pending_pair(key, None, "n".into(), "cli".into(), "sas".into())
                    .unwrap();
            }),
            ("pair", |r, _, _| {
                active_client(r, 0xBA, 0xBB);
            }),
            ("pin a host", |r, _, _| {
                let (key, sig) = keys(0xBC);
                r.insert_pinned_host("lab".into(), "L".into(), key, Some(sig), 0, vec![])
                    .unwrap();
            }),
            ("fold in what a session learned", |r, id, _| {
                let mut held = r.clone();
                held.revoke_peer(id).unwrap();
                assert!(r.absorb_held_revocations(&held, None));
            }),
            ("replace the keys of an entry", |r, id, _| {
                r.entry_mut(id).unwrap().static_pub = keys(0xBD).0;
            }),
        ];
        for (name, change) in changes {
            let (before, client, root) = mixed_roster();
            let mut after = before.clone();
            assert_eq!(after.revision(), before.revision(), "{name}: a clone");
            change(&mut after, &client, &root);
            let moved = after.revision();
            assert_ne!(moved, before.revision(), "{name}");
            assert!(!after.adopt_revision(&before), "{name}");
            assert_eq!(after.revision(), moved, "{name}: not taken back");
        }
    }

    #[test]
    fn a_change_that_admits_the_same_peers_can_keep_the_revision() {
        type Change = fn(&mut Roster, &str);
        let changes: [(&str, Change); 6] = [
            ("read again", |r, _| *r = read_again(r)),
            ("new secrets", |r, id| {
                r.set_peer_v2_secrets(id, V2PeerSecrets::new([1; 32], [2; 32]))
                    .unwrap();
            }),
            ("new route", |r, _| {
                r.update_relay_hints("studio", vec!["direct:127.0.0.1:9".into()])
                    .unwrap();
            }),
            ("new grant", |r, id| {
                let host = EndpointIdentity::from_keys(
                    StaticKeypair::from_scalar([0xC1; 32]),
                    SigningKeypair::from_seed([0xC2; 32]),
                );
                r.mint_grant(&host, id, vec!["fs.read".into()], NOW, NOW + 60, [3; 16])
                    .unwrap();
            }),
            ("new name", |r, id| {
                r.entry_mut(id).unwrap().name = "x".into()
            }),
            ("new policy", |r, _| {
                r.set_refusal_policy(RefusalPolicy {
                    pending: false,
                    ..RefusalPolicy::default()
                });
            }),
        ];
        for (name, change) in changes {
            let (before, client, _) = mixed_roster();
            let mut after = before.clone();
            change(&mut after, &client);
            assert!(after.adopt_revision(&before), "{name}");
            assert_eq!(after.revision(), before.revision(), "{name}");
            after.revoke_peer(&client).unwrap();
            assert_ne!(after.revision(), before.revision(), "{name}: then a revoke");
        }
    }

    #[test]
    fn a_connection_leaves_the_revision_alone() {
        let (mut roster, client, _) = mixed_roster();
        let dialed = roster.revision();
        roster.resolve_signing_pin("studio", &keys(0xB5).1).unwrap();
        assert_eq!(roster.revision(), dialed);
        roster.revoke_peer_at(&client, true, NOW).unwrap();
        let revision = roster.revision();
        assert_eq!(roster.prune_expired_refusal_notices(NOW + 1), 0);
        assert_eq!(roster.revision(), revision);
        assert_eq!(roster.prune_expired_refusal_notices(NOW + TTL + 1), 1);
    }

    #[test]
    fn the_revision_is_not_stored() {
        let (roster, ..) = mixed_roster();
        let json = serde_json::to_value(&roster).unwrap();
        assert!(json["entries"].is_object() && json["crls"].is_object());
        assert!(!json.to_string().contains("revision"));
        assert_ne!(read_again(&roster).revision(), roster.revision());
    }

    #[test]
    fn mint_crl_update_refuses_foreign_signed_slot() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let local = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xD1; 32]),
            SigningKeypair::from_seed([0xD2; 32]),
        )
        .with_host_id("studio");
        let foreign = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xD3; 32]),
            SigningKeypair::from_seed([0xD4; 32]),
        )
        .with_host_id("studio");
        let foreign_crl = crl_revoking(foreign.signing_key(), "studio", 4, &["dev_a"]);
        let mut roster = Roster::new();
        roster
            .ingest_crl(
                foreign_crl.clone(),
                "studio",
                foreign.signing_key().public_key(),
            )
            .unwrap();

        let err = roster.revoke_nonce(&local, "nonce-1", NOW).unwrap_err();
        assert_eq!(
            err,
            CoreError::ProtocolViolation("existing CRL slot is signed by a different key")
        );
        assert_eq!(roster.crl("studio"), Some(&foreign_crl));

        let err = roster.resign_crl(&local, NOW).unwrap_err();
        assert_eq!(
            err,
            CoreError::ProtocolViolation("existing CRL slot is signed by a different key")
        );
        assert_eq!(roster.crl("studio"), Some(&foreign_crl));
    }

    #[test]
    fn mint_crl_update_allows_same_key_and_rotated_key() {
        use crate::crypto::{SigningKeypair, StaticKeypair};

        let mut issuer = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xD5; 32]),
            SigningKeypair::from_seed([0xD6; 32]),
        )
        .with_host_id("studio");
        let mut roster = Roster::new();
        let first = roster.revoke_nonce(&issuer, "nonce-1", NOW).unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.revoked_nonces, ["nonce-1"]);

        let second = roster.revoke_nonce(&issuer, "nonce-2", NOW).unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(second.revoked_nonces, ["nonce-1", "nonce-2"]);

        issuer
            .rotate(
                StaticKeypair::from_scalar([0xD7; 32]),
                SigningKeypair::from_seed([0xD8; 32]),
                NOW,
            )
            .unwrap();
        issuer
            .rotate(
                StaticKeypair::from_scalar([0xD9; 32]),
                SigningKeypair::from_seed([0xDA; 32]),
                NOW,
            )
            .unwrap();
        let resigned = roster.resign_crl(&issuer, NOW).unwrap().unwrap();
        assert_eq!(resigned.seq, 3);
        assert_eq!(resigned.revoked_nonces, ["nonce-1", "nonce-2"]);
        verify_crl_signature(&resigned, issuer.signing_key().public_key()).unwrap();
    }

    fn make_host_keys(static_seed: u8, sign_seed: u8) -> ([u8; 32], HybridSigningPublicKey) {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        (
            *StaticKeypair::from_scalar([static_seed; 32]).public_bytes(),
            SigningKeypair::from_seed([sign_seed; 32])
                .public_key()
                .clone(),
        )
    }

    fn make_signed_fork(
        host_id: &str,
    ) -> (
        [u8; 32],
        HybridSigningPublicKey,
        RotationRecord,
        RotationRecord,
        [u8; 32],
        HybridSigningPublicKey,
    ) {
        use crate::crypto::{SigningKeypair, StaticKeypair};
        use crate::identity::sign_rotation;

        let init_static = *StaticKeypair::from_scalar([0xE1; 32]).public_bytes();
        let init_sign = SigningKeypair::from_seed([0xE2; 32]);
        let next_s1 = *StaticKeypair::from_scalar([0xE3; 32]).public_bytes();
        let next_k1 = SigningKeypair::from_seed([0xE4; 32]);
        let next_s2 = *StaticKeypair::from_scalar([0xE5; 32]).public_bytes();
        let next_k2 = SigningKeypair::from_seed([0xE6; 32]);
        let r1 = sign_rotation(1, &init_sign, &next_k1, &next_s1, NOW).unwrap();
        let r2 = sign_rotation(1, &init_sign, &next_k2, &next_s2, NOW + 1).unwrap();
        let _ = host_id;
        (
            init_static,
            init_sign.public_key().clone(),
            r1,
            r2,
            next_s1,
            next_k1.public_key().clone(),
        )
    }

    #[test]
    fn forget_host_drops_active_host_pin_and_keeps_crls_and_anchors() {
        let local = EndpointIdentity::generate().unwrap();
        let host = EndpointIdentity::generate().unwrap().with_host_id("srv-a");
        let anchor_pub = make_host_keys(0xA1, 0xA2).1;
        let (host_static, host_sig) = (
            *host.static_key().public_bytes(),
            host.signing_key().public_key().clone(),
        );
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "srv-a".into(),
                "Server A".into(),
                host_static,
                Some(host_sig.clone()),
                0,
                vec!["wss://relay.example/v1/relay".into()],
            )
            .unwrap();
        roster
            .upgrade_peer_to_v2("srv-a", V2PeerSecrets::new([0x11; 32], [0x22; 32]))
            .unwrap();
        let grant = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: "srv-a".into(),
                subject: local.device_id(),
                caps: vec!["chat.send".into()],
                not_before: format_rfc3339_utc(NOW - 60).unwrap(),
                not_after: format_rfc3339_utc(NOW + 3600).unwrap(),
                nonce: b64url_encode(&[0x33; 16]),
                delegated_from: Vec::new(),
                uses: None,
                machine: None,
            },
            host.signing_key(),
        )
        .unwrap();
        roster
            .store_held_grant("srv-a", &local.device_id(), grant, NOW)
            .unwrap();
        roster
            .set_routes(
                "srv-a",
                vec![OperatorEndpoint {
                    hint: "wss://relay.example/v1/relay".into(),
                    relay_key: None,
                }],
            )
            .unwrap();
        roster.add_trust_anchor("anc-1".into(), anchor_pub).unwrap();
        roster.revoke_nonce(&host, "n-1", NOW).unwrap();
        let rev_before = roster.revision();

        roster.forget_host("srv-a", false).unwrap();
        assert!(roster.get("srv-a").is_none());
        assert!(roster.revision() > rev_before);
        assert!(roster.crl("srv-a").is_some());
        assert!(roster.trust_anchor("anc-1").is_some());

        // Re-pinning the same host_id with fresh keys succeeds.
        let (new_static, new_sig) = make_host_keys(0xB1, 0xB2);
        roster
            .insert_pinned_host(
                "srv-a".into(),
                "Server A Reborn".into(),
                new_static,
                Some(new_sig),
                0,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(roster.get("srv-a").unwrap().static_pub, new_static);

        // A pure HostPin locally revoked with default notify=true (carrying a RefusalNotice)
        // must still be forgettable.
        roster.revoke_peer_at("srv-a", true, NOW).unwrap();
        assert!(roster.get("srv-a").unwrap().refusal_notice().is_some());
        roster.forget_host("srv-a", false).unwrap();
        assert!(roster.get("srv-a").is_none());
    }

    #[test]
    fn forget_host_drops_pending_host_claims_and_rejects_unknown_or_tombstone() {
        let (s, sig) = make_host_keys(0xC1, 0xC2);
        let mut roster = Roster::new();
        roster
            .record_pending_host(
                "pend-h".into(),
                "H".into(),
                s,
                sig,
                0,
                "1234".into(),
                vec![],
            )
            .unwrap();
        assert!(roster.get_or_pending_host("pend-h").is_some());
        roster.forget_host("pend-h", false).unwrap();
        assert!(roster.get_or_pending_host("pend-h").is_none());

        assert_eq!(
            roster.forget_host("missing", false),
            Err(CoreError::PeerNotFound("missing".into()))
        );
        let tomb = Roster::static_record_key(&s);
        assert_eq!(
            roster.forget_host(&tomb, true),
            Err(CoreError::PeerNotFound(tomb))
        );
        assert_eq!(
            roster.forget_host("", true),
            Err(CoreError::PeerNotFound(String::new()))
        );
    }

    #[test]
    fn forget_host_refuses_rotation_fork_unless_forced() {
        let (init_s, init_k, r1, r2, next_s1, next_k1) = make_signed_fork("fork-h");
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                "fork-h".into(),
                "Fork".into(),
                init_s,
                Some(init_k.clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        let err = roster
            .apply_verified_rotation("fork-h", &[r1.clone(), r2.clone()], &next_s1, &next_k1)
            .unwrap_err();
        assert_eq!(err, CoreError::RotationForkDetected { seq: 1 });
        assert_eq!(roster.get("fork-h").unwrap().rotation_fork_seq(), Some(1));

        // Fold into a pre-fork disk snapshot preserves rotation_fork_seq.
        let mut disk = Roster::new();
        disk.insert_pinned_host(
            "fork-h".into(),
            "Fork".into(),
            init_s,
            Some(init_k.clone()),
            0,
            Vec::new(),
        )
        .unwrap();
        assert!(disk.absorb_held_revocations(&roster, None));
        assert_eq!(disk.get("fork-h").unwrap().rotation_fork_seq(), Some(1));
        assert_eq!(
            disk.forget_host("fork-h", false),
            Err(CoreError::RotationForkDetected { seq: 1 })
        );
        assert!(disk.get("fork-h").is_some());

        disk.forget_host("fork-h", true).unwrap();
        assert!(disk.get("fork-h").is_none());

        // Also cover reconcile_rotation_evidence path.
        let mut r_rec = Roster::new();
        r_rec
            .insert_pinned_host(
                "fork-r".into(),
                "ForkR".into(),
                init_s,
                Some(init_k),
                0,
                Vec::new(),
            )
            .unwrap();
        let snap = r_rec.pin_snapshot("fork-r").unwrap();
        let err = r_rec
            .reconcile_rotation_evidence("fork-r", &snap, &[r1, r2])
            .unwrap_err();
        assert_eq!(err, CoreError::RotationForkDetected { seq: 1 });
        assert_eq!(
            r_rec.forget_host("fork-r", false),
            Err(CoreError::RotationForkDetected { seq: 1 })
        );
        r_rec.forget_host("fork-r", true).unwrap();
        assert!(r_rec.get("fork-r").is_none());
    }

    #[test]
    fn forget_host_refuses_inbound_peer_even_with_kind_host_or_force() {
        let issuer = EndpointIdentity::generate().unwrap().with_host_id("local");
        let (s1, k1) = make_host_keys(0xF1, 0xF2);
        let id1 = device_id(&s1);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(s1, Some(k1), "Evil".into(), "host".into(), "sas".into())
            .unwrap();
        assert!(matches!(
            roster.forget_host(&id1, true),
            Err(CoreError::ProtocolViolation(_))
        ));
        roster.confirm_peer(&id1, Some("sas")).unwrap();
        assert!(matches!(
            roster.forget_host(&id1, true),
            Err(CoreError::ProtocolViolation(_))
        ));
        roster.revoke_peer(&id1).unwrap();
        assert!(matches!(
            roster.forget_host(&id1, true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Minted grant upgrades a HostPin entry to Both and blocks forget_host.
        let (s2, k2) = make_host_keys(0xF3, 0xF4);
        roster
            .insert_pinned_host("host-g".into(), "HG".into(), s2, Some(k2), 0, vec![])
            .unwrap();
        roster
            .mint_grant(
                &issuer,
                "host-g",
                vec!["chat.send".into()],
                NOW,
                NOW + 60,
                [7; 16],
            )
            .unwrap();
        assert!(matches!(
            roster.forget_host("host-g", true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Enrolled machine is InboundPeer and refused.
        let (s3, k3) = make_host_keys(0xF5, 0xF6);
        let id3 = device_id(&s3);
        roster
            .record_enrolled_machine(s3, k3, "M".into(), "host".into())
            .unwrap();
        assert!(matches!(
            roster.forget_host(&id3, true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Manifest-pinned sibling is refused.
        let (s4, k4) = make_host_keys(0xF7, 0xF8);
        roster
            .insert_pinned_host("sib".into(), "Sib".into(), s4, Some(k4.clone()), 0, vec![])
            .unwrap();
        roster.pin_signing_hash("sib", k4.sha256_hash()).unwrap();
        assert!(matches!(
            roster.forget_host("sib", true),
            Err(CoreError::ProtocolViolation(_))
        ));
    }

    #[test]
    fn forget_host_two_way_distinct_keys_keeps_inbound_peer() {
        let (s, k) = make_host_keys(0x51, 0x52);
        let dev_id = device_id(&s);
        let mut roster = Roster::new();
        roster
            .record_pending_pair(s, Some(k.clone()), "Peer".into(), "cli".into(), "s1".into())
            .unwrap();
        roster.confirm_peer(&dev_id, Some("s1")).unwrap();
        roster
            .insert_pinned_host("host-b".into(), "Host B".into(), s, Some(k), 0, vec![])
            .unwrap();
        roster.revoke_peer(&dev_id).unwrap();

        roster.forget_host("host-b", false).unwrap();
        assert!(roster.get("host-b").is_none());
        assert_eq!(roster.get(&dev_id).unwrap().state, PeerState::Revoked);
    }

    #[test]
    fn forget_host_legacy_entry_rules() {
        let (s, k) = make_host_keys(0x61, 0x62);
        let issuer = EndpointIdentity::generate().unwrap().with_host_id("local");
        let legacy_active = serde_json::json!({
            "entries": {
                "old-host": {
                    "device_id": "old-host",
                    "name": "Old",
                    "kind": "host",
                    "static_pub": s.to_vec(),
                    "signing_pub": k,
                    "rotation_seq": 0,
                    "state": "active"
                }
            },
            "crls": {}
        });
        let mut r: Roster = serde_json::from_value(legacy_active).unwrap();
        r.forget_host("old-host", false).unwrap();
        assert!(r.get("old-host").is_none());

        // Legacy revoked host without fork marker fails closed.
        let legacy_revoked = serde_json::json!({
            "entries": {
                "old-rev": {
                    "device_id": "old-rev",
                    "name": "OldRev",
                    "kind": "host",
                    "static_pub": s.to_vec(),
                    "signing_pub": k,
                    "rotation_seq": 0,
                    "state": "revoked"
                }
            },
            "crls": {}
        });
        let mut r_rev: Roster = serde_json::from_value(legacy_revoked).unwrap();
        assert!(matches!(
            r_rev.forget_host("old-rev", true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Legacy entry carrying a minted grant fails closed.
        let minted = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: issuer.host_id().to_string(),
                subject: "old-g".into(),
                caps: vec!["chat.send".into()],
                not_before: format_rfc3339_utc(NOW - 60).unwrap(),
                not_after: format_rfc3339_utc(NOW + 60).unwrap(),
                nonce: b64url_encode(&[9; 16]),
                delegated_from: Vec::new(),
                uses: None,
                machine: None,
            },
            issuer.signing_key(),
        )
        .unwrap();
        let legacy_granted = serde_json::json!({
            "entries": {
                "old-g": {
                    "device_id": "old-g",
                    "name": "OldG",
                    "kind": "host",
                    "static_pub": s.to_vec(),
                    "signing_pub": k,
                    "rotation_seq": 0,
                    "state": "active",
                    "grants": [minted]
                }
            },
            "crls": {}
        });
        let mut r_g: Roster = serde_json::from_value(legacy_granted).unwrap();
        assert!(matches!(
            r_g.forget_host("old-g", true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Legacy entry carrying a refusal notice fails closed.
        let legacy_noticed = serde_json::json!({
            "entries": {
                "old-n": {
                    "device_id": "old-n",
                    "name": "OldN",
                    "kind": "host",
                    "static_pub": s.to_vec(),
                    "signing_pub": k,
                    "rotation_seq": 0,
                    "state": "revoked",
                    "refusal": { "until_unix": NOW + 60 }
                }
            },
            "crls": {}
        });
        let mut r_n: Roster = serde_json::from_value(legacy_noticed).unwrap();
        assert!(matches!(
            r_n.forget_host("old-n", true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Legacy self-named entry (host_id == device_id) carrying a grant signed by the local key
        // rather than entry.signing_pub fails closed.
        let self_named = EndpointIdentity::generate()
            .unwrap()
            .with_host_id("self-id");
        let (peer_s, peer_k) = make_host_keys(0x63, 0x64);
        let peer_signer = SigningKeypair::from_seed([0x64; 32]);
        let local_minted_same_id = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: "self-id".into(),
                subject: "self-id".into(),
                caps: vec!["chat.send".into()],
                not_before: format_rfc3339_utc(NOW - 60).unwrap(),
                not_after: format_rfc3339_utc(NOW + 60).unwrap(),
                nonce: b64url_encode(&[10; 16]),
                delegated_from: Vec::new(),
                uses: None,
                machine: None,
            },
            self_named.signing_key(),
        )
        .unwrap();
        let legacy_self_minted = serde_json::json!({
            "entries": {
                "self-id": {
                    "device_id": "self-id",
                    "name": "SelfMinted",
                    "kind": "host",
                    "static_pub": peer_s.to_vec(),
                    "signing_pub": peer_k,
                    "rotation_seq": 0,
                    "state": "active",
                    "grants": [local_minted_same_id]
                }
            },
            "crls": {}
        });
        let mut r_sm: Roster = serde_json::from_value(legacy_self_minted).unwrap();
        assert!(matches!(
            r_sm.forget_host("self-id", true),
            Err(CoreError::ProtocolViolation(_))
        ));

        // Legacy self-named entry whose grant is validly signed by entry.signing_pub is a held
        // grant from that host, not a locally minted grant, so forgetting succeeds.
        let host_held_same_id = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: "self-id".into(),
                subject: "self-id".into(),
                caps: vec!["chat.send".into()],
                not_before: format_rfc3339_utc(NOW - 60).unwrap(),
                not_after: format_rfc3339_utc(NOW + 60).unwrap(),
                nonce: b64url_encode(&[11; 16]),
                delegated_from: Vec::new(),
                uses: None,
                machine: None,
            },
            &peer_signer,
        )
        .unwrap();
        let legacy_self_held = serde_json::json!({
            "entries": {
                "self-id": {
                    "device_id": "self-id",
                    "name": "SelfHeld",
                    "kind": "host",
                    "static_pub": peer_s.to_vec(),
                    "signing_pub": peer_k,
                    "rotation_seq": 0,
                    "state": "active",
                    "grants": [host_held_same_id]
                }
            },
            "crls": {}
        });
        let mut r_sh: Roster = serde_json::from_value(legacy_self_held).unwrap();
        r_sh.forget_host("self-id", false).unwrap();
        assert!(r_sh.get("self-id").is_none());
    }

    #[test]
    fn paired_at_serde_default_refresh_and_confirm_preserve() {
        let legacy_static = [0x21u8; 32];
        let legacy_id = device_id(&legacy_static);
        let legacy_json = serde_json::json!({
            "entries": {
                legacy_id.clone(): {
                    "device_id": legacy_id,
                    "name": "Legacy",
                    "kind": "cli",
                    "static_pub": legacy_static,
                    "rotation_seq": 0,
                    "state": "pending"
                }
            },
            "crls": {}
        });
        let legacy: Roster = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.get(&legacy_id).unwrap().paired_at, None);
        assert!(
            !serde_json::to_string(&legacy)
                .unwrap()
                .contains("paired_at")
        );

        let mut roster = Roster::new();
        let st = *crate::crypto::StaticKeypair::from_scalar([0x31; 32]).public_bytes();
        let id = roster
            .record_pending_pair_at(st, None, "P".into(), "cli".into(), "SAS1".into(), 1_000)
            .unwrap()
            .device_id
            .clone();
        assert_eq!(roster.get(&id).unwrap().paired_at, Some(1_000));

        // Re-pairing while pending refreshes paired_at.
        roster
            .record_pending_pair_at(st, None, "P".into(), "cli".into(), "SAS2".into(), 1_500)
            .unwrap();
        assert_eq!(roster.get(&id).unwrap().paired_at, Some(1_500));

        // Confirming preserves paired_at across serde round-trips.
        roster.confirm_peer(&id, Some("SAS2")).unwrap();
        assert_eq!(roster.get(&id).unwrap().paired_at, Some(1_500));
        let round: Roster = serde_json::from_str(&serde_json::to_string(&roster).unwrap()).unwrap();
        assert_eq!(round.get(&id).unwrap().paired_at, Some(1_500));

        // Re-pairing an already-active entry without enriching keeps its original paired_at.
        roster
            .record_pending_pair_at(st, None, "P".into(), "cli".into(), "SAS3".into(), 2_000)
            .unwrap();
        assert_eq!(roster.get(&id).unwrap().paired_at, Some(1_500));
        assert_eq!(roster.get(&id).unwrap().state, PeerState::Active);

        // Enriching a keyless Active entry with a signing key moves it to Pending and refreshes.
        let sk = crate::crypto::SigningKeypair::from_seed([0x32; 32]);
        roster
            .record_pending_pair_at(
                st,
                Some(sk.public_key().clone()),
                "P".into(),
                "cli".into(),
                "SAS4".into(),
                2_500,
            )
            .unwrap();
        assert_eq!(roster.get(&id).unwrap().state, PeerState::Pending);
        assert_eq!(roster.get(&id).unwrap().paired_at, Some(2_500));
    }
}
