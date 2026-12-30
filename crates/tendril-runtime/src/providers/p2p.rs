//! Iroh QUIC P2P path provider (`p2p`, zero-config hole-punching + public relay fallback).

use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use iroh::endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream, VarInt, presets};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig as IrohRelayConfig, RelayMap, RelayMode,
    RelayUrl, SecretKey, TransportAddr,
};
use tendril_core::crypto::random_bytes;
use tendril_core::policy::ProviderId;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::egress::{DestClass, SkipReason, classify_destination};
use crate::error::RuntimeError;
use crate::provider::{
    DEFAULT_WRITE_TIMEOUT, MAX_OUTER_FRAME_LEN, PathDialer, PathListener, PathReader, PathStream,
    PathWriter,
};
use crate::redact::{redact_hint, redact_host, redact_text, redact_url_str};

/// ALPN registered on iroh endpoints carrying Tendril `Intent::Pair` and `Intent::Session`.
pub const TENDRIL_P2P_ALPN: &[u8] = b"tendril/p2p/v1";

/// Maximum number of custom `iroh-relay` URLs accepted in [`P2pRelayMode::CustomMany`].
pub const MAX_P2P_CUSTOM_RELAYS: usize = 8;

const MAX_P2P_RELAY_AUTH_BYTES: usize = 4_096;

const P2P_STREAM_MAGIC: u8 = 0x54;
pub(crate) const P2P_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_DNS_TIMEOUT: Duration = Duration::from_secs(3);
const P2P_ACCEPT_BI_TIMEOUT: Duration = Duration::from_secs(3);
const P2P_MAGIC_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_ACCEPTS: usize = 64;
const MAX_CONCURRENT_ACCEPTS_PER_PEER: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IncomingSourceKey {
    Ip(IpAddr),
    Peer(EndpointId),
    Other,
}

fn normalize_incoming_source(addr: &iroh::endpoint::IncomingAddr) -> IncomingSourceKey {
    match addr {
        iroh::endpoint::IncomingAddr::Ip(sock) => {
            let ip = match sock.ip() {
                IpAddr::V4(v4) => IpAddr::V4(v4),
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => {
                        let seg = v6.segments();
                        IpAddr::V6(std::net::Ipv6Addr::new(
                            seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0,
                        ))
                    }
                },
            };
            IncomingSourceKey::Ip(ip)
        }
        iroh::endpoint::IncomingAddr::Relay { endpoint_id, .. } => {
            IncomingSourceKey::Peer(*endpoint_id)
        }
        _ => IncomingSourceKey::Other,
    }
}

struct PeerAcceptGuard<K: Eq + std::hash::Hash> {
    counts: Arc<std::sync::Mutex<std::collections::HashMap<K, usize>>>,
    key: K,
}

impl<K: Eq + std::hash::Hash + Clone> PeerAcceptGuard<K> {
    fn try_acquire(
        counts: Arc<std::sync::Mutex<std::collections::HashMap<K, usize>>>,
        key: K,
        limit: usize,
    ) -> Option<Self> {
        let mut map = counts.lock().unwrap_or_else(|err| err.into_inner());
        let entry = map.entry(key.clone()).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        drop(map);
        Some(Self { counts, key })
    }
}

impl<K: Eq + std::hash::Hash> Drop for PeerAcceptGuard<K> {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(count) = map.get_mut(&self.key) {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Authentication credentials attached to managed `iroh-relay` connections.
#[derive(Clone)]
pub enum P2pRelayAuth {
    /// Static or pre-minted bearer token attached to `iroh::RelayMap::with_auth_token`.
    BearerToken(Zeroizing<String>),
    /// Managed `iroh-services` API secret used to derive an endpoint-scoped `RelayCap::Use` RCAN token.
    #[cfg(feature = "p2p-iroh-services")]
    IrohServicesSecret(Zeroizing<String>),
}

impl fmt::Debug for P2pRelayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BearerToken(_) => f.write_str("P2pRelayAuth::BearerToken(<redacted>)"),
            #[cfg(feature = "p2p-iroh-services")]
            Self::IrohServicesSecret(_) => {
                f.write_str("P2pRelayAuth::IrohServicesSecret(<redacted>)")
            }
        }
    }
}

/// Relay strategy used when constructing [`P2pListener`] and [`P2pDialer`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum P2pRelayMode {
    /// n0's public relays; with [`P2pOptions::for_listener`] also publishes to and resolves from
    /// n0 Pkarr/DNS. This is the documented default.
    #[default]
    N0Public,
    /// Single self-hosted or regional `iroh-relay` URL (`https://...` or loopback `http://...`).
    Custom(String),
    /// Multi-region custom `iroh-relay` URL list (`2..=8` URLs).
    CustomMany(Vec<String>),
    /// Direct UDP socket addresses only (no relay server).
    Disabled,
}

/// Local UDP addresses a P2P endpoint binds for QUIC.
///
/// This controls only the QUIC UDP sockets. It does not bind or restrict relay TCP/TLS
/// connections, DNS lookups, or the port mapping sockets; see "Sockets a P2P endpoint opens" in
/// `docs/design/providers-and-relay-ladder.md`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum P2pBindAddrs {
    /// `0.0.0.0:0` plus a best-effort `[::]:0`: every interface, random ports (the `iroh`
    /// default).
    #[default]
    AllInterfaces,
    /// Exactly the given sockets. A family left `None` gets no socket. Fixed ports are allowed.
    Only {
        v4: Option<SocketAddrV4>,
        v6: Option<SocketAddrV6>,
    },
}

/// Default `port_mapping` policy for P2P listeners (`false` on iOS/Android, `true` elsewhere).
#[must_use]
pub const fn default_p2p_listener_port_mapping() -> bool {
    !cfg!(any(target_os = "ios", target_os = "android"))
}

/// Default `port_mapping` policy for P2P dialers (always `false`).
#[must_use]
pub const fn default_p2p_dialer_port_mapping() -> bool {
    false
}

/// Privacy and discovery options controlling `iroh` P2P endpoint construction.
#[derive(Debug, Clone)]
pub struct P2pOptions {
    pub relay_mode: P2pRelayMode,
    pub publish_pkarr: bool,
    pub resolve_pkarr: bool,
    pub advertise_direct_addrs: bool,
    pub allow_private_addrs: bool,
    pub relay_auth: Option<P2pRelayAuth>,
    /// Ask the local router for a port mapping (UPnP, NAT-PMP, PCP).
    ///
    /// Defaults to `true` on desktop/server listeners, `false` on mobile (`ios`/`android`)
    /// listeners, and `false` on all dialers (`default_p2p_listener_port_mapping` and
    /// `default_p2p_dialer_port_mapping`). When on, the endpoint multicasts UPnP (SSDP) discovery
    /// on the local network and sends NAT-PMP/PCP requests to the default gateway. Turn it off to
    /// keep the endpoint from probing the gateway, at the cost of worse direct connectivity behind
    /// some NATs.
    pub port_mapping: bool,
    /// Local UDP addresses the endpoint binds. Defaults to every interface.
    pub bind_addrs: P2pBindAddrs,
    /// Whether `iroh`'s DNS resolver may fall back to public nameservers when the system DNS
    /// configuration is empty or fails to answer.
    ///
    /// Defaults to `true` (`iroh::dns::FallbackMode::Deferred`). Set to `false` to select
    /// `iroh::dns::FallbackMode::Never` so lookups use only the system DNS configuration.
    pub dns_fallback: bool,
    /// `true` when `relay_mode` was derived from an untrusted peer URI rather than supplied by
    /// the caller, so its relays never count as operator-trusted.
    pub(crate) uri_derived_relays: bool,
    /// `true` for a per-dial endpoint ([`P2pOptions::for_endpoint`]); its bind is logged at
    /// `debug` instead of `info`.
    pub(crate) ephemeral: bool,
    /// `true` for the lookup-free hint dialer: no address lookup service is installed whatever
    /// `publish_pkarr` or `resolve_pkarr` say, and every dial is filtered to the relay map.
    pub(crate) hint_dialer: bool,
    /// Relay host names answered only from these already checked addresses (operator
    /// endpoints); other names resolve with blocked answers removed.
    pub(crate) dns_pins: Vec<(String, Vec<IpAddr>)>,
}

impl Default for P2pOptions {
    fn default() -> Self {
        Self::for_listener(P2pRelayMode::N0Public)
    }
}

impl P2pOptions {
    /// Default privacy-preserving options for a listening [`P2pListener`].
    ///
    /// - [`P2pRelayMode::N0Public`]: publishes and resolves via `n0` Pkarr/DNS; omits direct `?addr=` hints.
    /// - [`P2pRelayMode::Custom`] / [`P2pRelayMode::CustomMany`]: disables `n0` Pkarr/DNS (`presets::Minimal`) and omits direct `?addr=` hints.
    /// - [`P2pRelayMode::Disabled`]: disables `n0` Pkarr/DNS and advertises local `?addr=` hints.
    #[must_use]
    pub fn for_listener(relay_mode: P2pRelayMode) -> Self {
        let is_default = matches!(relay_mode, P2pRelayMode::N0Public);
        let is_disabled = matches!(relay_mode, P2pRelayMode::Disabled);
        Self {
            relay_mode,
            publish_pkarr: is_default,
            resolve_pkarr: is_default,
            advertise_direct_addrs: is_disabled,
            allow_private_addrs: is_disabled,
            relay_auth: None,
            port_mapping: default_p2p_listener_port_mapping(),
            bind_addrs: P2pBindAddrs::AllInterfaces,
            dns_fallback: true,
            uri_derived_relays: false,
            ephemeral: false,
            hint_dialer: false,
            dns_pins: Vec::new(),
        }
    }

    /// Ephemeral Wire v2 listener options (`iroh://v2`): disables `Pkarr` and `?addr=` hints while
    /// keeping the platform's default listener `port_mapping` policy.
    #[must_use]
    pub fn for_v2_listener(relay_mode: P2pRelayMode) -> Self {
        let is_disabled = matches!(relay_mode, P2pRelayMode::Disabled);
        Self {
            relay_mode,
            publish_pkarr: false,
            resolve_pkarr: false,
            advertise_direct_addrs: false,
            allow_private_addrs: is_disabled,
            relay_auth: None,
            port_mapping: default_p2p_listener_port_mapping(),
            bind_addrs: P2pBindAddrs::AllInterfaces,
            dns_fallback: true,
            uri_derived_relays: false,
            ephemeral: false,
            hint_dialer: false,
            dns_pins: Vec::new(),
        }
    }

    /// Ephemeral Day-1 pairing listener options: keeps `Pkarr` off while preserving
    /// listener `port_mapping` and `Disabled`-mode loopback address defaults.
    #[must_use]
    pub fn for_ephemeral_listener(relay_mode: P2pRelayMode) -> Self {
        let mut opts = Self::for_listener(relay_mode);
        opts.publish_pkarr = false;
        opts.resolve_pkarr = false;
        opts.ephemeral = true;
        opts
    }

    /// Default privacy-preserving options for a dialing [`P2pDialer`].
    ///
    /// Never enables `PkarrPublisher` so ephemeral client identities are never published, and
    /// defaults `port_mapping` to [`default_p2p_dialer_port_mapping`] (`false`).
    #[must_use]
    pub fn for_dialer(relay_mode: P2pRelayMode) -> Self {
        let is_default = matches!(relay_mode, P2pRelayMode::N0Public);
        let is_disabled = matches!(relay_mode, P2pRelayMode::Disabled);
        Self {
            relay_mode,
            publish_pkarr: false,
            resolve_pkarr: is_default,
            advertise_direct_addrs: false,
            allow_private_addrs: is_disabled,
            relay_auth: None,
            port_mapping: default_p2p_dialer_port_mapping(),
            bind_addrs: P2pBindAddrs::AllInterfaces,
            dns_fallback: true,
            uri_derived_relays: false,
            ephemeral: false,
            hint_dialer: false,
            dns_pins: Vec::new(),
        }
    }

    /// Options for the lookup-free dialer used for pairing URI hints and stored routes.
    ///
    /// `configured_mode` is the operator's relay mode ([`P2pRelayMode::N0Public`] unless set).
    /// The endpoint never installs `PkarrResolver`, `DnsAddressLookup`, or any other address
    /// lookup service, even if `resolve_pkarr` is later set, and each dial keeps only `relay=`
    /// URLs from this relay map and `addr=` literals outside the always-blocked set (see
    /// [`filter_p2p_hint`]). Hint relays never become a custom relay map.
    #[must_use]
    pub fn for_hint_dialer(configured_mode: P2pRelayMode) -> Self {
        let mut opts = Self::for_dialer(configured_mode)
            .with_resolve_pkarr(false)
            .with_allow_private_addrs(true);
        opts.ephemeral = true;
        opts.hint_dialer = true;
        opts
    }

    /// Options for the shared dialer of a group pool, or `None` when none may be built.
    ///
    /// A shared dialer cannot derive per-peer `?relay=` URLs, so it exists only when `relay_mode`
    /// is set explicitly or `local` (`TENDRIL_P2P_LOCAL=1`) selects [`P2pRelayMode::Disabled`].
    /// Other p2p settings never imply a relay mode, so an endpoint that configured only Pkarr,
    /// private-address, or relay-auth settings never falls back to the public `n0` relays.
    #[must_use]
    pub fn for_group_dialer(
        relay_mode: Option<P2pRelayMode>,
        local: bool,
        resolve_pkarr: Option<bool>,
        allow_private_addrs: Option<bool>,
        relay_auth: Option<P2pRelayAuth>,
    ) -> Option<Self> {
        let mode = match relay_mode {
            Some(mode) => mode,
            None if local => P2pRelayMode::Disabled,
            None => return None,
        };
        let mut opts = Self::for_dialer(mode);
        if let Some(resolve) = resolve_pkarr {
            opts = opts.with_resolve_pkarr(resolve);
        }
        if allow_private_addrs == Some(true) {
            opts = opts.with_allow_private_addrs(true);
        }
        Some(opts.with_relay_auth(relay_auth))
    }

    /// Derives dialer options for dialing `endpoint`.
    ///
    /// `explicit_mode: None` means [`P2pRelayMode::N0Public`]. When the mode is `None` or
    /// [`P2pRelayMode::N0Public`] and the URI carries validated `?relay=` URLs, those relays become [`P2pRelayMode::Custom`] / [`P2pRelayMode::CustomMany`]
    /// so the dialer never contacts `n0` public relays or Pkarr/DNS for that peer. Any other
    /// explicit mode is kept as given.
    pub fn for_endpoint(
        endpoint: &str,
        explicit_mode: Option<P2pRelayMode>,
        allow_private_addrs: bool,
    ) -> Result<Self, RuntimeError> {
        let mut opts = Self::for_endpoint_modes(endpoint, explicit_mode, allow_private_addrs)?;
        opts.ephemeral = true;
        Ok(opts)
    }

    fn for_endpoint_modes(
        endpoint: &str,
        explicit_mode: Option<P2pRelayMode>,
        allow_private_addrs: bool,
    ) -> Result<Self, RuntimeError> {
        if let Some(mode) = explicit_mode
            && !matches!(mode, P2pRelayMode::N0Public)
        {
            let is_disabled = matches!(mode, P2pRelayMode::Disabled);
            return Ok(
                Self::for_dialer(mode).with_allow_private_addrs(allow_private_addrs || is_disabled)
            );
        }
        let urls = extract_p2p_relay_urls_from_endpoint(endpoint, allow_private_addrs)?;
        if urls.is_empty() {
            return Ok(Self::for_dialer(P2pRelayMode::N0Public)
                .with_allow_private_addrs(allow_private_addrs));
        }
        let mut opts = Self::for_dialer(parse_p2p_relay_modes(&urls)?)
            .with_allow_private_addrs(allow_private_addrs);
        opts.uri_derived_relays = true;
        Ok(opts)
    }

    /// Answers these relay host names only from the given, already checked addresses.
    #[must_use]
    pub(crate) fn with_dns_pins(mut self, pins: Vec<(String, Vec<IpAddr>)>) -> Self {
        self.dns_pins = pins;
        self
    }

    /// Enables or disables publishing this endpoint to `n0` Pkarr/DNS.
    #[must_use]
    pub fn with_publish_pkarr(mut self, publish: bool) -> Self {
        self.publish_pkarr = publish;
        self
    }

    /// Enables or disables resolving peer endpoints via `n0` Pkarr/DNS.
    #[must_use]
    pub fn with_resolve_pkarr(mut self, resolve: bool) -> Self {
        self.resolve_pkarr = resolve;
        self
    }

    /// Controls whether [`P2pListener`] serializes non-metadata `?addr=` direct socket hints.
    #[must_use]
    pub fn with_advertise_direct_addrs(mut self, advertise: bool) -> Self {
        self.advertise_direct_addrs = advertise;
        self
    }

    /// Controls whether [`P2pDialer`] accepts private/loopback `?addr=` hints.
    #[must_use]
    pub fn with_allow_private_addrs(mut self, allow: bool) -> Self {
        self.allow_private_addrs = allow;
        self
    }

    /// Enables or disables port mapping (UPnP, NAT-PMP, PCP); see [`P2pOptions::port_mapping`].
    #[must_use]
    pub fn with_port_mapping(mut self, port_mapping: bool) -> Self {
        self.port_mapping = port_mapping;
        self
    }

    /// Selects the local UDP addresses the endpoint binds; see [`P2pBindAddrs`].
    #[must_use]
    pub fn with_bind_addrs(mut self, bind_addrs: P2pBindAddrs) -> Self {
        self.bind_addrs = bind_addrs;
        self
    }

    /// Controls whether `iroh`'s DNS resolver falls back to public nameservers when system DNS
    /// is empty or fails (`false` selects `iroh::dns::FallbackMode::Never`).
    #[must_use]
    pub fn with_dns_fallback(mut self, fallback: bool) -> Self {
        self.dns_fallback = fallback;
        self
    }

    /// Attaches relay authentication credentials for managed `iroh-relay` servers.
    #[must_use]
    pub fn with_relay_auth(mut self, auth: Option<P2pRelayAuth>) -> Self {
        self.relay_auth = auth;
        self
    }
}

/// Connection attempts a loop takes before it lets another task run.
const ATTEMPTS_PER_YIELD: u32 = 32;

/// Counts one attempt and yields every so often. The library's accept takes no part in tokio's
/// cooperative budget, so a loop fed by a flood could otherwise never see that it was aborted.
async fn yield_between_attempts(taken: &mut u32) {
    *taken = taken.wrapping_add(1);
    if taken.is_multiple_of(ATTEMPTS_PER_YIELD) {
        tokio::task::yield_now().await;
    }
}

/// Takes every connection attempt on an endpoint that accepts no more and drops it without an
/// answer. Left alone they wait in the library's queue, and use memory, until the endpoint closes.
/// Returns once it has.
async fn ignore_incoming(endpoint: Endpoint) {
    let mut taken = 0;
    while let Some(incoming) = endpoint.accept().await {
        incoming.ignore();
        yield_between_attempts(&mut taken).await;
    }
}

pub(crate) struct EndpointGuard {
    endpoint: Endpoint,
    closed: AtomicBool,
    /// The [`ignore_incoming`] task, once nothing else accepts.
    ignoring: OnceLock<AbortHandle>,
}

impl EndpointGuard {
    fn new(endpoint: Endpoint) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            closed: AtomicBool::new(false),
            ignoring: OnceLock::new(),
        })
    }

    /// Starts [`ignore_incoming`], after `accepting` has stopped. The task holds the endpoint and
    /// never this guard, so it does not keep the endpoint in use.
    fn ignore_incoming(&self, accepting: Option<JoinHandle<()>>) {
        let endpoint = self.endpoint.clone();
        let task = tokio::spawn(async move {
            if let Some(accepting) = accepting {
                let _ = accepting.await;
            }
            ignore_incoming(endpoint).await;
        });
        let _ = self.ignoring.set(task.abort_handle());
    }

    pub(crate) async fn close_now(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.endpoint.close().await;
        }
    }
}

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        // Outside a runtime the endpoint is not closed below; the task must not keep it.
        if let Some(task) = self.ignoring.get() {
            task.abort();
        }
        if !self.closed.swap(true, Ordering::AcqRel) {
            let ep = self.endpoint.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    ep.close().await;
                });
            }
        }
    }
}

/// Parses an optional P2P relay mode selector (`"default"` or its alias `"n0"` for n0's public
/// relays, `"disabled"`/`"local"`, or `http(s)://...`).
pub fn parse_p2p_relay_mode(mode: Option<&str>) -> Result<P2pRelayMode, RuntimeError> {
    if mode.is_some_and(|raw| raw.chars().any(char::is_control)) {
        return Err(RuntimeError::Protocol(
            "iroh relay URL contains control characters".into(),
        ));
    }
    match mode.map(str::trim) {
        None | Some("" | "default" | "n0") => Ok(P2pRelayMode::N0Public),
        Some("disabled" | "local") => Ok(P2pRelayMode::Disabled),
        Some(url) if url.starts_with("https://") || url.starts_with("http://") => {
            let validated = super::validate_iroh_relay_url(url)?;
            let canonical = validated.as_str().to_owned();
            let _ = RelayUrl::from_str(&canonical).map_err(|err| {
                RuntimeError::Protocol(format!(
                    "invalid iroh relay URL {}: {err}",
                    redact_url_str(url)
                ))
            })?;
            Ok(P2pRelayMode::Custom(canonical))
        }
        Some(other) => Err(RuntimeError::Protocol(format!(
            "invalid p2p relay mode {} (expected default (n0 public relays), n0, disabled, local, or relay URL)",
            redact_hint(other)
        ))),
    }
}

/// Parses the `bind_addrs` setting of a surface into a [`P2pBindAddrs`].
///
/// An empty list is [`P2pBindAddrs::AllInterfaces`]. Otherwise each entry is a `host:port`
/// socket address (`0.0.0.0:0`, `[::]:0`); at most one IPv4 and one IPv6 entry are allowed, and
/// a family left out gets no socket. `key` names the setting in the error (`p2p_bind_addrs`,
/// `--p2p-bind`).
pub fn parse_p2p_bind_addrs(key: &str, addrs: &[String]) -> Result<P2pBindAddrs, RuntimeError> {
    if addrs.is_empty() {
        return Ok(P2pBindAddrs::AllInterfaces);
    }
    let mut v4 = None;
    let mut v6 = None;
    for raw in addrs {
        let addr = SocketAddr::from_str(raw.trim()).map_err(|_| {
            RuntimeError::Protocol(format!(
                "invalid {key} entry: expected a socket address such as 0.0.0.0:0 or [::]:0"
            ))
        })?;
        super::egress::check_bind_addr(addr)?;
        let duplicate = match addr {
            SocketAddr::V4(a) => v4.replace(a).is_some(),
            SocketAddr::V6(a) => v6.replace(a).is_some(),
        };
        if duplicate {
            return Err(RuntimeError::Protocol(format!(
                "invalid {key}: at most one IPv4 and one IPv6 address"
            )));
        }
    }
    Ok(P2pBindAddrs::Only { v4, v6 })
}

/// Parses one or more custom `iroh-relay` URLs (`1..=8`) into [`P2pRelayMode::Custom`] or
/// [`P2pRelayMode::CustomMany`].
pub fn parse_p2p_relay_modes(urls: &[String]) -> Result<P2pRelayMode, RuntimeError> {
    if urls.is_empty() || urls.len() > MAX_P2P_CUSTOM_RELAYS {
        return Err(RuntimeError::Protocol(format!(
            "custom p2p relay list must contain 1..={MAX_P2P_CUSTOM_RELAYS} URLs"
        )));
    }
    let mut validated_urls = Vec::with_capacity(urls.len());
    for raw in urls {
        let validated = super::validate_iroh_relay_url(raw)?;
        let canonical = validated.as_str().to_owned();
        let _ = RelayUrl::from_str(&canonical).map_err(|err| {
            RuntimeError::Protocol(format!(
                "invalid iroh relay URL {}: {err}",
                redact_url_str(raw)
            ))
        })?;
        validated_urls.push(canonical);
    }
    if validated_urls.len() == 1 {
        Ok(P2pRelayMode::Custom(
            validated_urls.into_iter().next().expect("len == 1"),
        ))
    } else {
        Ok(P2pRelayMode::CustomMany(validated_urls))
    }
}

fn validate_p2p_auth_str(raw: &str, label: &str) -> Result<(), RuntimeError> {
    if raw.is_empty() || raw.len() > MAX_P2P_RELAY_AUTH_BYTES {
        return Err(RuntimeError::Protocol(format!(
            "{label} must be 1..={MAX_P2P_RELAY_AUTH_BYTES} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(RuntimeError::Protocol(format!(
            "{label} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_p2p_options(options: &P2pOptions) -> Result<(), RuntimeError> {
    if matches!(
        options.bind_addrs,
        P2pBindAddrs::Only { v4: None, v6: None }
    ) {
        return Err(RuntimeError::Protocol(
            "p2p bind needs at least one address".into(),
        ));
    }
    if let P2pBindAddrs::Only { v4, v6 } = &options.bind_addrs {
        for addr in v4
            .iter()
            .map(|a| SocketAddr::V4(*a))
            .chain(v6.iter().map(|a| SocketAddr::V6(*a)))
        {
            super::egress::check_bind_addr(addr)?;
        }
    }
    if let Some(auth) = &options.relay_auth {
        if matches!(options.relay_mode, P2pRelayMode::Disabled) {
            return Err(RuntimeError::Protocol(
                "relay_auth is invalid when relay_mode is Disabled".into(),
            ));
        }
        if matches!(options.relay_mode, P2pRelayMode::N0Public) {
            return Err(RuntimeError::Protocol(
                "relay_auth requires an explicit custom relay and is never sent to public relays"
                    .into(),
            ));
        }
        if options.uri_derived_relays {
            return Err(RuntimeError::Protocol(
                "relay_auth is never sent to relays taken from a peer URI".into(),
            ));
        }
        match auth {
            P2pRelayAuth::BearerToken(tok) => {
                validate_p2p_auth_str(tok, "p2p relay bearer token")?;
            }
            #[cfg(feature = "p2p-iroh-services")]
            P2pRelayAuth::IrohServicesSecret(sec) => {
                validate_p2p_auth_str(sec, "iroh-services secret")?;
            }
        }
    }
    Ok(())
}

fn build_custom_relay_map(urls: &[String]) -> Result<RelayMap, RuntimeError> {
    if urls.is_empty() || urls.len() > MAX_P2P_CUSTOM_RELAYS {
        return Err(RuntimeError::Protocol(format!(
            "custom p2p relay list must contain 1..={MAX_P2P_CUSTOM_RELAYS} URLs"
        )));
    }
    let mut configs = Vec::with_capacity(urls.len());
    for raw in urls {
        let validated = super::validate_iroh_relay_url(raw)?;
        let url = RelayUrl::from_str(validated.as_str()).map_err(|err| {
            RuntimeError::Protocol(format!(
                "invalid iroh relay URL {}: {err}",
                redact_url_str(raw)
            ))
        })?;
        let cfg = if validated.scheme() == "http" {
            IrohRelayConfig::new(url, None)
        } else {
            IrohRelayConfig::from(url)
        };
        configs.push(cfg);
    }
    Ok(RelayMap::from_iter(configs))
}

fn resolve_p2p_auth_token(
    auth: Option<&P2pRelayAuth>,
    #[cfg_attr(not(feature = "p2p-iroh-services"), allow(unused_variables))]
    endpoint_pub: EndpointId,
) -> Result<Option<Zeroizing<String>>, RuntimeError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    match auth {
        P2pRelayAuth::BearerToken(tok) => Ok(Some(tok.clone())),
        #[cfg(feature = "p2p-iroh-services")]
        P2pRelayAuth::IrohServicesSecret(sec) => {
            let api_secret =
                iroh_services::api_secret::ApiSecret::from_str(sec.trim()).map_err(|err| {
                    RuntimeError::Protocol(format!("invalid iroh-services API secret: {err}"))
                })?;
            let rcan = iroh_services::caps::create_api_token_from_secret_key(
                api_secret.secret,
                endpoint_pub,
                Duration::from_secs(30 * 24 * 3600),
                iroh_services::caps::Caps::relay_use(),
            );
            let encoded = data_encoding::BASE32_NOPAD
                .encode(&rcan.encode())
                .to_ascii_lowercase();
            Ok(Some(Zeroizing::new(encoded)))
        }
    }
}

pub(crate) async fn build_iroh_endpoint(
    options: &P2pOptions,
    role: P2pRole,
    alpns: Vec<Vec<u8>>,
    secret_seed: Option<Zeroizing<[u8; 32]>>,
) -> Result<(Endpoint, DnsPinTable), RuntimeError> {
    validate_p2p_options(options)?;
    let relay_urls = configured_relay_urls(&options.relay_mode);
    let trusted: &[String] = if options.uri_derived_relays {
        &[]
    } else {
        &relay_urls
    };
    let pins = DnsPinTable::new(&options.dns_pins, options.allow_private_addrs);
    check_and_pin_relay_hosts(
        &pins,
        &relay_urls,
        options.allow_private_addrs,
        trusted,
        !options.uri_derived_relays,
    )
    .await?;

    let seed = match secret_seed {
        Some(s) => s,
        None => Zeroizing::new(random_bytes::<32>()?),
    };
    let secret_key = SecretKey::from_bytes(&seed);
    let auth_token = resolve_p2p_auth_token(options.relay_auth.as_ref(), secret_key.public())?;

    let builder = assemble_iroh_builder(
        options,
        secret_key,
        auth_token.as_ref().map(|tok| tok.as_str()),
        alpns,
        &pins,
    )?;
    let endpoint = builder
        .bind()
        .await
        .map_err(|err| RuntimeError::Protocol(format!("iroh endpoint bind failed: {err}")))?;
    log_p2p_endpoint_bound(options, role);
    Ok((endpoint, pins))
}

/// Maps the port mapping switch to the `iroh` portmapper configuration.
fn iroh_portmapper_config(port_mapping: bool) -> iroh::endpoint::PortmapperConfig {
    if port_mapping {
        iroh::endpoint::PortmapperConfig::default()
    } else {
        iroh::endpoint::PortmapperConfig::Disabled
    }
}

/// Builds the inner `iroh::dns::DnsResolver` builder for [`PinnedDnsResolver`].
fn inner_dns_resolver_builder(dns_fallback: bool) -> iroh::dns::Builder {
    let builder = iroh::dns::DnsResolver::builder().with_system_defaults();
    if dns_fallback {
        builder
    } else {
        builder.with_fallback_mode(iroh::dns::FallbackMode::Never)
    }
}

/// Bytes a listener's connection takes unread until its peer is authenticated.
const P2P_PRE_AUTH_WINDOW: u32 = 64 * 1024;

/// The limits on what a peer may open and send: a listener takes the dialer's one stream, a
/// dialer takes none, and neither takes datagrams. The window of one stream stays the library's,
/// which bounds a dialer.
fn p2p_transport_config(listener: bool) -> QuicTransportConfig {
    let mut config = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(u32::from(listener).into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None);
    if listener {
        config = config.receive_window(P2P_PRE_AUTH_WINDOW.into());
    }
    config.build()
}

/// Builds the `iroh` endpoint builder for `options` without binding any socket.
fn assemble_iroh_builder(
    options: &P2pOptions,
    secret_key: SecretKey,
    auth_token: Option<&str>,
    alpns: Vec<Vec<u8>>,
    pins: &DnsPinTable,
) -> Result<iroh::endpoint::Builder, RuntimeError> {
    let relay_mode = match &options.relay_mode {
        P2pRelayMode::N0Public => RelayMode::Default,
        P2pRelayMode::Custom(url_str) => {
            let mut map = build_custom_relay_map(std::slice::from_ref(url_str))?;
            if let Some(tok) = auth_token {
                map = map.with_auth_token(tok);
            }
            RelayMode::Custom(map)
        }
        P2pRelayMode::CustomMany(urls) => {
            let mut map = build_custom_relay_map(urls)?;
            if let Some(tok) = auth_token {
                map = map.with_auth_token(tok);
            }
            RelayMode::Custom(map)
        }
        P2pRelayMode::Disabled => RelayMode::Disabled,
    };

    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(relay_mode)
        .secret_key(secret_key)
        .portmapper_config(iroh_portmapper_config(options.port_mapping))
        // Only a listener has ALPNs to accept.
        .transport_config(p2p_transport_config(!alpns.is_empty()));
    if let P2pBindAddrs::Only { v4, v6 } = &options.bind_addrs {
        builder = builder.clear_ip_transports();
        for addr in v4
            .iter()
            .map(|a| SocketAddr::V4(*a))
            .chain(v6.iter().map(|a| SocketAddr::V6(*a)))
        {
            builder = builder.bind_addr(addr).map_err(|err| {
                RuntimeError::Protocol(format!("invalid p2p bind address: {err}"))
            })?;
        }
    }
    builder = builder.dns_resolver(iroh::dns::DnsResolver::custom(PinnedDnsResolver {
        pins: pins.clone(),
        inner: inner_dns_resolver_builder(options.dns_fallback).build(),
    }));
    if options.publish_pkarr && !options.hint_dialer {
        builder = builder.address_lookup(EgressLookup::new(
            iroh::address_lookup::PkarrPublisher::n0_dns(),
            pins.clone(),
        ));
    }
    if options.resolve_pkarr && !options.hint_dialer {
        builder = builder.address_lookup(EgressLookup::new(
            iroh::address_lookup::PkarrResolver::n0_dns(),
            pins.clone(),
        ));
        builder = builder.address_lookup(EgressLookup::new(
            iroh::address_lookup::DnsAddressLookup::n0_dns(),
            pins.clone(),
        ));
    }
    if !alpns.is_empty() {
        builder = builder.alpns(alpns);
    }
    Ok(builder)
}

/// Pin tables of the lookups installed on each endpoint, so a test can check which table the
/// installed service reads.
#[cfg(test)]
static INSTALLED_LOOKUP_PINS: StdMutex<Vec<(EndpointId, DnsPinTable)>> = StdMutex::new(Vec::new());

/// Wraps an address lookup builder so every resolved item passes the egress policy before iroh
/// inserts it into the remote's candidate paths.
///
/// Deliberately not an `AddressLookup` itself: the iroh blanket builder impl would overlap.
pub(crate) struct EgressLookup<B> {
    inner: B,
    pins: DnsPinTable,
}

impl<B> EgressLookup<B> {
    pub(crate) fn new(inner: B, pins: DnsPinTable) -> Self {
        Self { inner, pins }
    }
}

impl<B> fmt::Debug for EgressLookup<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressLookup")
    }
}

impl<B: iroh::address_lookup::AddressLookupBuilder> iroh::address_lookup::AddressLookupBuilder
    for EgressLookup<B>
{
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<
        impl iroh::address_lookup::AddressLookup,
        iroh::address_lookup::AddressLookupBuilderError,
    > {
        #[cfg(test)]
        INSTALLED_LOOKUP_PINS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((endpoint.id(), self.pins.clone()));
        Ok(EgressLookupService {
            inner: self.inner.into_address_lookup(endpoint)?,
            pins: self.pins,
        })
    }
}

struct EgressLookupService<L> {
    inner: L,
    pins: DnsPinTable,
}

impl<L> fmt::Debug for EgressLookupService<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressLookup")
    }
}

impl<L: iroh::address_lookup::AddressLookup> iroh::address_lookup::AddressLookup
    for EgressLookupService<L>
{
    fn publish(&self, data: &iroh::address_lookup::EndpointData) {
        self.inner.publish(data);
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<
        n0_future::boxed::BoxStream<
            Result<iroh::address_lookup::Item, iroh::address_lookup::Error>,
        >,
    > {
        use n0_future::StreamExt as _;
        let stream = self.inner.resolve(endpoint_id)?;
        let pins = self.pins.clone();
        Some(Box::pin(stream.filter_map(move |res| match res {
            Ok(item) => filter_discovered(item, pins.default_private()).map(Ok),
            Err(err) => Some(Err(err)),
        })))
    }
}

/// Loopback only: `127.0.0.0/8`, `::1` and `::ffff:127.0.0.0/104`. Unlike the classifier, this
/// does not unwrap NAT64, 6to4 or other embeddings.
fn is_host_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Whether a relay URL taken from a discovery result may reach iroh. Host names are screened
/// later by [`PinnedDnsResolver`], which has no scheme context, so a cleartext `http://` relay is
/// kept only as a loopback IP literal on an endpoint that allows private addresses.
fn discovered_relay_allowed(relay: &RelayUrl, allow_private: bool) -> bool {
    let Ok(url) = super::validate_iroh_relay_url(relay.as_str()) else {
        return false;
    };
    let cleartext = url.scheme() == "http";
    let ip_allowed = |ip: IpAddr| {
        relay_answer_allowed(ip, Some(allow_private), allow_private)
            && (!cleartext || (allow_private && is_host_local_ip(ip)))
    };
    match url.host() {
        Some(url::Host::Ipv4(v4)) => ip_allowed(IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => ip_allowed(IpAddr::V6(v6)),
        Some(url::Host::Domain(name)) => {
            !cleartext && (allow_private || !super::is_loopback_host(name))
        }
        None => false,
    }
}

/// Applies the egress policy to one discovery result. Returns `None` when every address of an
/// item that had some was dropped.
fn filter_discovered(
    item: iroh::address_lookup::Item,
    allow_private: bool,
) -> Option<iroh::address_lookup::Item> {
    let mut kept = Vec::new();
    let (mut dropped_ip, mut dropped_relay, mut dropped_other) = (0usize, 0usize, 0usize);
    for addr in item.addrs() {
        match addr {
            TransportAddr::Ip(sock)
                if relay_answer_allowed(sock.ip(), Some(allow_private), allow_private) =>
            {
                kept.push(addr.clone());
            }
            TransportAddr::Ip(_) => dropped_ip += 1,
            TransportAddr::Relay(url) if discovered_relay_allowed(url, allow_private) => {
                kept.push(addr.clone());
            }
            TransportAddr::Relay(_) => dropped_relay += 1,
            _ => dropped_other += 1,
        }
    }
    let dropped = dropped_ip + dropped_relay + dropped_other;
    if dropped == 0 {
        return Some(item);
    }
    tracing::debug!(
        provenance = item.provenance(),
        dropped_ip,
        dropped_relay,
        dropped_other,
        "dropped discovered addresses that failed the egress policy"
    );
    if kept.is_empty() {
        return None;
    }
    let mut data = iroh::address_lookup::EndpointData::new(kept);
    if let Some(user_data) = item.user_data() {
        data = data.with_user_data(user_data);
    }
    Some(iroh::address_lookup::Item::new(
        iroh::address_lookup::EndpointInfo::from_parts(item.endpoint_id(), data),
        item.provenance(),
        item.last_updated(),
    ))
}

/// Which side of a connection an endpoint serves, for the startup summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum P2pRole {
    Listener,
    Dialer,
}

/// What a bound endpoint will contact, for the once-per-bind startup log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct P2pEndpointSummary {
    role: &'static str,
    relays: String,
    pkarr_publish: bool,
    address_lookup: &'static str,
    port_mapping: bool,
    bind: String,
}

impl fmt::Display for P2pEndpointSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "role={} relays={} pkarr_publish={} address_lookup={} port_mapping={} bind={}",
            self.role,
            self.relays,
            self.pkarr_publish,
            self.address_lookup,
            self.port_mapping,
            self.bind
        )
    }
}

/// The host of one relay URL for the startup summary, or the redaction marker when the URL
/// carries userinfo-like or backslash tricks (the same guard as `tendril_core::redact::redact_url`).
fn summary_relay_host(raw: &str) -> String {
    if raw.contains('\\') {
        return crate::redact::REDACTED.to_owned();
    }
    match super::validate_iroh_relay_url(raw) {
        Ok(url) if !url.path().contains('@') => {
            redact_host(url.host_str().unwrap_or_default().trim_end_matches('.'))
        }
        _ => crate::redact::REDACTED.to_owned(),
    }
}

/// Summarizes `options` without any token, URL path, or key material.
fn p2p_endpoint_summary(options: &P2pOptions, role: P2pRole) -> P2pEndpointSummary {
    let relays = match &options.relay_mode {
        P2pRelayMode::N0Public => "n0-public".to_owned(),
        P2pRelayMode::Disabled => "none".to_owned(),
        P2pRelayMode::Custom(_) | P2pRelayMode::CustomMany(_) => {
            let raw: &[String] = match &options.relay_mode {
                P2pRelayMode::Custom(url) => std::slice::from_ref(url),
                P2pRelayMode::CustomMany(urls) => urls,
                _ => &[],
            };
            if options.uri_derived_relays {
                format!("peer({})", raw.len())
            } else {
                let hosts: Vec<String> = raw.iter().map(|url| summary_relay_host(url)).collect();
                format!("custom({})[{}]", hosts.len(), hosts.join(","))
            }
        }
    };
    let lookup = !options.hint_dialer;
    let bind = match &options.bind_addrs {
        P2pBindAddrs::AllInterfaces => "all-interfaces".to_owned(),
        P2pBindAddrs::Only { v4, v6 } => {
            let show = |addr: Option<String>| addr.unwrap_or_else(|| "none".to_owned());
            format!(
                "only(v4={}, v6={})",
                show(v4.map(|a| a.to_string())),
                show(v6.map(|a| a.to_string()))
            )
        }
    };
    P2pEndpointSummary {
        role: match (role, options.hint_dialer) {
            (P2pRole::Listener, _) => "listener",
            (P2pRole::Dialer, true) => "hint-dialer",
            (P2pRole::Dialer, false) => "dialer",
        },
        relays,
        pkarr_publish: lookup && options.publish_pkarr,
        address_lookup: if lookup && options.resolve_pkarr {
            "n0-pkarr+dns"
        } else {
            "none"
        },
        port_mapping: options.port_mapping,
        bind,
    }
}

fn log_p2p_endpoint_bound(options: &P2pOptions, role: P2pRole) {
    let summary = p2p_endpoint_summary(options, role);
    macro_rules! emit {
        ($level:ident) => {
            tracing::$level!(
                role = summary.role,
                relays = %summary.relays,
                pkarr_publish = summary.pkarr_publish,
                address_lookup = summary.address_lookup,
                port_mapping = summary.port_mapping,
                bind = %summary.bind,
                "p2p endpoint bound"
            )
        };
    }
    if options.ephemeral {
        emit!(debug);
    } else {
        emit!(info);
    }
}

/// Formats an [`EndpointAddr`] without direct `?addr=` IP hints (`iroh://<endpoint_id>[?relay=...]`).
#[must_use]
pub fn format_p2p_endpoint(addr: &EndpointAddr) -> String {
    format_p2p_endpoint_with_addrs(addr, false)
}

/// Formats an [`EndpointAddr`] as `iroh://<endpoint_id>[?addr=...&relay=...]`, omitting `?addr=`
/// hints unless `include_addrs` is `true` and unconditionally skipping every always-blocked IP
/// ([`DestClass::Blocked`]).
#[must_use]
pub fn format_p2p_endpoint_with_addrs(addr: &EndpointAddr, include_addrs: bool) -> String {
    let mut query = Vec::new();
    if include_addrs {
        for sock in addr.ip_addrs() {
            if classify_destination(sock.ip()) != DestClass::Blocked {
                query.push(format!("addr={sock}"));
            }
        }
    }
    for relay in addr.relay_urls() {
        query.push(format!("relay={relay}"));
    }
    if query.is_empty() {
        format!("iroh://{}", addr.id)
    } else {
        format!("iroh://{}?{}", addr.id, query.join("&"))
    }
}

/// Parses an `iroh://<endpoint_id>[?addr=...&relay=...]` endpoint string into [`EndpointAddr`].
pub fn parse_p2p_endpoint(endpoint: &str) -> Result<EndpointAddr, RuntimeError> {
    parse_p2p_endpoint_filtered(endpoint, true)
}

/// Parses an `iroh://...` endpoint URI while always stripping metadata/link-local IPs
/// and optionally stripping private/loopback/reserved `?addr=` hints.
pub fn parse_p2p_endpoint_filtered(
    endpoint: &str,
    allow_private_addrs: bool,
) -> Result<EndpointAddr, RuntimeError> {
    parse_p2p_endpoint_trusting(endpoint, allow_private_addrs, &[])
}

/// Returns the validated `?relay=` URLs of an `iroh://` or `p2p:iroh://` endpoint string.
///
/// Metadata and link-local relay hosts always fail closed; loopback, private, CGNAT, and ULA
/// relay hosts also fail closed unless `allow_private_addrs`.
pub fn extract_p2p_relay_urls_from_endpoint(
    endpoint: &str,
    allow_private_addrs: bool,
) -> Result<Vec<String>, RuntimeError> {
    let endpoint = endpoint.strip_prefix("p2p:").unwrap_or(endpoint);
    let addr = parse_p2p_endpoint_filtered(endpoint, allow_private_addrs)?;
    Ok(addr.relay_urls().map(ToString::to_string).collect())
}

/// `true` for an address a peer-supplied hint may use only when private addresses are allowed:
/// anything but [`DestClass::Public`] (so IPv6 forms embedding loopback, LAN or CGNAT addresses
/// count), plus documentation and reserved space.
fn is_non_public_ip(ip: IpAddr) -> bool {
    classify_destination(ip) != DestClass::Public || super::is_private_or_reserved_ip(ip)
}

fn reject_private_relay_host(validated: &url::Url) -> Result<(), RuntimeError> {
    let host = validated.host_str().unwrap_or_default();
    let bare = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let private =
        super::is_loopback_host(bare) || bare.parse::<IpAddr>().is_ok_and(is_non_public_ip);
    if private {
        return Err(RuntimeError::Protocol(format!(
            "private or loopback relay host '{}' requires allow_private_addrs",
            redact_host(bare)
        )));
    }
    Ok(())
}

fn parse_p2p_endpoint_trusting(
    endpoint: &str,
    allow_private_addrs: bool,
    trusted_relays: &[String],
) -> Result<EndpointAddr, RuntimeError> {
    if endpoint.chars().any(char::is_control) {
        return Err(RuntimeError::Protocol(
            "iroh endpoint contains control characters".into(),
        ));
    }
    let raw = endpoint.strip_prefix("iroh://").unwrap_or(endpoint);
    let (id_part, query_part) = raw.split_once('?').unwrap_or((raw, ""));
    let id = EndpointId::from_str(id_part)
        .map_err(|err| RuntimeError::Protocol(format!("invalid iroh endpoint id: {err}")))?;

    let mut addrs = Vec::new();
    let mut relay_seen = std::collections::HashSet::new();
    if !query_part.is_empty() {
        for pair in query_part.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, val) = pair
                .split_once('=')
                .ok_or_else(|| RuntimeError::Protocol("invalid iroh query param".to_owned()))?;
            match key {
                "addr" => {
                    let sock: SocketAddr = val.parse().map_err(|err| {
                        RuntimeError::Protocol(format!("invalid iroh socket addr: {err}"))
                    })?;
                    if classify_destination(sock.ip()) == DestClass::Blocked
                        || super::is_metadata_or_link_local_ip(sock.ip())
                        || (!allow_private_addrs && is_non_public_ip(sock.ip()))
                    {
                        continue;
                    }
                    addrs.push(TransportAddr::Ip(sock));
                }
                "relay" => {
                    let validated = super::validate_iroh_relay_url(val)?;
                    if !relay_seen.contains(validated.as_str()) {
                        if relay_seen.len() >= MAX_P2P_CUSTOM_RELAYS {
                            return Err(RuntimeError::Protocol(format!(
                                "iroh endpoint carries more than {MAX_P2P_CUSTOM_RELAYS} relay URLs"
                            )));
                        }
                        relay_seen.insert(validated.as_str().to_owned());
                    }
                    if !allow_private_addrs
                        && !trusted_relays.iter().any(|t| t == validated.as_str())
                    {
                        reject_private_relay_host(&validated)?;
                    }
                    let url = RelayUrl::from_str(validated.as_str()).map_err(|err| {
                        RuntimeError::Protocol(format!(
                            "invalid iroh relay URL {}: {err}",
                            redact_url_str(val)
                        ))
                    })?;
                    addrs.push(TransportAddr::Relay(url));
                }
                _ => {
                    return Err(RuntimeError::Protocol(
                        "unknown iroh endpoint query parameter".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

/// An `iroh://` hint reduced to what the lookup-free hint dialer may contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pHintAddr {
    /// Filtered endpoint string (`iroh://<id>[?addr=...&relay=...]`).
    pub endpoint: String,
    /// Hint `relay=` URLs dropped because they are not in the configured relay map.
    pub dropped_relays: Vec<String>,
}

/// Returns the URLs of the relay map an endpoint built with `mode` uses.
pub(crate) fn relay_map_urls(mode: &P2pRelayMode) -> Result<Vec<RelayUrl>, RuntimeError> {
    let map = match mode {
        P2pRelayMode::N0Public => RelayMode::Default.relay_map(),
        P2pRelayMode::Custom(url) => build_custom_relay_map(std::slice::from_ref(url))?,
        P2pRelayMode::CustomMany(urls) => build_custom_relay_map(urls)?,
        P2pRelayMode::Disabled => return Ok(Vec::new()),
    };
    Ok(map.urls::<Vec<_>>())
}

fn filter_hint_addr(
    hint: &str,
    relay_map: &[RelayUrl],
) -> Result<(EndpointAddr, Vec<String>), SkipReason> {
    let raw = hint.strip_prefix("p2p:").unwrap_or(hint);
    if raw.chars().any(char::is_control) || raw.contains('#') {
        return Err(SkipReason::Invalid);
    }
    let rest = raw.strip_prefix("iroh://").ok_or(SkipReason::Invalid)?;
    let (id_part, query) = rest.split_once('?').unwrap_or((rest, ""));
    let id = EndpointId::from_str(id_part).map_err(|_| SkipReason::Invalid)?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    let mut relays: Vec<RelayUrl> = Vec::new();
    let mut dropped = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, val) = pair.split_once('=').ok_or(SkipReason::Invalid)?;
        match key {
            "addr" => {
                let sock: SocketAddr = val.parse().map_err(|_| SkipReason::Invalid)?;
                if classify_destination(sock.ip()) != DestClass::Blocked && !addrs.contains(&sock) {
                    addrs.push(sock);
                }
            }
            "relay" => {
                let url = RelayUrl::from_str(val).map_err(|_| SkipReason::Invalid)?;
                if relay_map.contains(&url) {
                    if !relays.contains(&url) {
                        relays.push(url);
                    }
                } else {
                    dropped.push(val.to_owned());
                }
            }
            _ => return Err(SkipReason::Invalid),
        }
    }
    if relays.is_empty() {
        relays = relay_map.to_vec();
    }
    if relays.is_empty() && addrs.is_empty() {
        return Err(SkipReason::IrohRelayNotConfigured);
    }
    let parts = addrs
        .into_iter()
        .map(TransportAddr::Ip)
        .chain(relays.into_iter().map(TransportAddr::Relay));
    Ok((EndpointAddr::from_parts(id, parts), dropped))
}

/// Filters an `iroh://` (or `p2p:iroh://`) hint for the lookup-free hint dialer of `relay_mode`.
///
/// Keeps `relay=` URLs that are members of the relay map of `relay_mode` and `addr=` literals
/// outside the always-blocked set. If no hint relay is in the map, every relay in the map is
/// used. Fails with [`SkipReason::IrohRelayNotConfigured`] when the map is empty and no `addr=`
/// survives, and with [`SkipReason::Invalid`] on a malformed hint.
pub fn filter_p2p_hint(hint: &str, relay_mode: &P2pRelayMode) -> Result<P2pHintAddr, SkipReason> {
    let map = relay_map_urls(relay_mode).map_err(|_| SkipReason::IrohRelayNotConfigured)?;
    let (addr, dropped_relays) = filter_hint_addr(hint, &map)?;
    Ok(P2pHintAddr {
        endpoint: format_p2p_endpoint_with_addrs(&addr, true),
        dropped_relays,
    })
}

struct P2pActiveRef(Arc<AtomicUsize>);

impl P2pActiveRef {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for P2pActiveRef {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Parses an `iroh://v2[?relay=...]` (or `p2p:iroh://v2...`) hint, rejecting any `?addr=`
/// parameter, `#` fragment, empty query, or unknown parameter.
pub(crate) fn parse_v2_p2p_relays(hint: &str) -> Result<Vec<RelayUrl>, SkipReason> {
    let raw = hint.strip_prefix("p2p:").unwrap_or(hint);
    if raw.chars().any(char::is_control) || raw.contains('#') {
        return Err(SkipReason::Invalid);
    }
    let rest = raw.strip_prefix("iroh://").ok_or(SkipReason::Invalid)?;
    let (id_part, query, has_query) = match rest.split_once('?') {
        Some((id, q)) => (id, q, true),
        None => (rest, "", false),
    };
    if id_part != "v2" || (has_query && query.is_empty()) {
        return Err(SkipReason::Invalid);
    }
    let mut relays: Vec<RelayUrl> = Vec::new();
    if has_query {
        for pair in query.split('&') {
            let (key, val) = pair.split_once('=').ok_or(SkipReason::Invalid)?;
            match key {
                "relay" => {
                    let url = RelayUrl::from_str(val).map_err(|_| SkipReason::Invalid)?;
                    if !relays.contains(&url) {
                        if relays.len() >= MAX_P2P_CUSTOM_RELAYS {
                            return Err(SkipReason::Invalid);
                        }
                        relays.push(url);
                    }
                }
                _ => return Err(SkipReason::Invalid),
            }
        }
    }
    Ok(relays)
}

/// Filters an `iroh://v2[?relay=...]` hint for the lookup-free v2 dialer.
///
/// Keeps `relay=` URLs that are members of `relay_mode`'s configured relay map; drops non-members
/// into `dropped_relays`. Fails with [`SkipReason::IrohRelayNotConfigured`] when `relay_mode` has
/// an empty relay map.
pub fn filter_v2_p2p_hint(
    hint: &str,
    relay_mode: &P2pRelayMode,
) -> Result<(String, Vec<String>), SkipReason> {
    let hint_relays = parse_v2_p2p_relays(hint)?;
    let map = relay_map_urls(relay_mode).map_err(|_| SkipReason::IrohRelayNotConfigured)?;
    if map.is_empty() {
        return Err(SkipReason::IrohRelayNotConfigured);
    }
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for url in hint_relays {
        if map.contains(&url) {
            if !kept.contains(&url) {
                kept.push(url);
            }
        } else {
            dropped.push(url.to_string());
        }
    }
    let endpoint = if kept.is_empty() {
        "iroh://v2".to_owned()
    } else {
        let query: Vec<String> = kept.iter().map(|u| format!("relay={u}")).collect();
        format!("iroh://v2?{}", query.join("&"))
    };
    Ok((endpoint, dropped))
}

struct P2pConnDropper {
    guard: StdMutex<Option<Arc<EndpointGuard>>>,
    conn: StdMutex<Option<Connection>>,
    active_ref: StdMutex<Option<P2pActiveRef>>,
}

impl P2pConnDropper {
    fn new(guard: Arc<EndpointGuard>, conn: Connection, active_ref: Option<P2pActiveRef>) -> Self {
        Self {
            guard: StdMutex::new(Some(guard)),
            conn: StdMutex::new(Some(conn)),
            active_ref: StdMutex::new(active_ref),
        }
    }

    async fn close_now(&self) {
        let conn = self.conn.lock().expect("p2p conn mutex poisoned").take();
        drop(conn);
        let guard = self.guard.lock().expect("p2p guard mutex poisoned").take();
        if let Some(g_arc) = guard
            && let Ok(g) = Arc::try_unwrap(g_arc)
        {
            g.close_now().await;
        }
        let active_ref = self
            .active_ref
            .lock()
            .expect("p2p active ref mutex poisoned")
            .take();
        drop(active_ref);
    }
}

impl Drop for P2pConnDropper {
    fn drop(&mut self) {
        let conn = self.conn.get_mut().expect("p2p conn mutex poisoned").take();
        let guard = self
            .guard
            .get_mut()
            .expect("p2p guard mutex poisoned")
            .take();
        let active_ref = self
            .active_ref
            .get_mut()
            .expect("p2p active ref mutex poisoned")
            .take();
        if let (Some(conn), Some(guard)) = (conn, guard)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                // Keep QUIC connection open briefly so flushed stream frames and FIN deliver.
                let _ = timeout(Duration::from_millis(250), conn.closed()).await;
                drop(conn);
                drop(guard);
                drop(active_ref);
            });
        }
    }
}

struct P2pFinishSend(SendStream);

impl Drop for P2pFinishSend {
    fn drop(&mut self) {
        let _ = self.0.finish();
    }
}

/// Bidirectional QUIC stream over an `iroh` P2P connection implementing [`PathStream`].
pub struct P2pStream {
    conn_drop: Arc<P2pConnDropper>,
    peer_ip: Option<IpAddr>,
    peer_transport_id: String,
    send: P2pFinishSend,
    recv: RecvStream,
    write_timeout: Duration,
}

impl P2pStream {
    fn new(
        guard: Arc<EndpointGuard>,
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
        write_timeout: Duration,
        active_ref: Option<P2pActiveRef>,
    ) -> Self {
        let peer_transport_id = conn.remote_id().to_string();
        Self {
            conn_drop: Arc::new(P2pConnDropper::new(guard, conn, active_ref)),
            peer_ip: None,
            peer_transport_id,
            send: P2pFinishSend(send),
            recv,
            write_timeout,
        }
    }
}

async fn p2p_send_chunk(
    send: &mut SendStream,
    write_timeout: Duration,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    if bytes.len() > MAX_OUTER_FRAME_LEN {
        return Err(RuntimeError::FrameTooLarge {
            size: bytes.len(),
            max: MAX_OUTER_FRAME_LEN,
        });
    }
    match timeout(write_timeout, send.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RuntimeError::Protocol(err.to_string())),
        Err(_) => Err(RuntimeError::Timeout("p2p stream write timed out")),
    }
}

async fn p2p_recv_chunk(recv: &mut RecvStream, buf: &mut [u8]) -> Result<usize, RuntimeError> {
    if buf.is_empty() {
        return Ok(0);
    }
    match recv.read(buf).await {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Ok(0),
        Err(err) => Err(RuntimeError::Protocol(err.to_string())),
    }
}

async fn p2p_close_write(send: &mut SendStream, conn_drop: &P2pConnDropper) {
    let _ = send.finish();
    let _ = timeout(Duration::from_millis(50), send.stopped()).await;
    conn_drop.close_now().await;
}

struct P2pReadHalf {
    recv: RecvStream,
    _conn_drop: Arc<P2pConnDropper>,
}

struct P2pWriteHalf {
    send: P2pFinishSend,
    write_timeout: Duration,
    conn_drop: Arc<P2pConnDropper>,
}

#[async_trait]
impl PathReader for P2pReadHalf {
    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        p2p_recv_chunk(&mut self.recv, buf).await
    }
}

#[async_trait]
impl PathWriter for P2pWriteHalf {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        p2p_send_chunk(&mut self.send.0, self.write_timeout, bytes).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        p2p_close_write(&mut self.send.0, &self.conn_drop).await;
        Ok(())
    }

    fn set_write_timeout(&mut self, limit: Duration) {
        self.write_timeout = limit;
    }
}

#[async_trait]
impl PathStream for P2pStream {
    fn provider_id(&self) -> ProviderId {
        ProviderId::P2p
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_ip
    }

    fn peer_transport_id(&self) -> Option<String> {
        Some(self.peer_transport_id.clone())
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        p2p_send_chunk(&mut self.send.0, self.write_timeout, bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        p2p_recv_chunk(&mut self.recv, buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        p2p_close_write(&mut self.send.0, &self.conn_drop).await;
        Ok(())
    }

    async fn shutdown_write(&mut self) -> Result<(), RuntimeError> {
        let _ = self.send.0.finish();
        Ok(())
    }

    fn set_write_timeout(&mut self, limit: Duration) {
        self.write_timeout = limit;
    }

    fn peer_authenticated(&mut self) {
        // A dialer's connection window never was limited, so this changes nothing there.
        if let Some(conn) = self
            .conn_drop
            .conn
            .lock()
            .expect("p2p conn mutex poisoned")
            .as_ref()
        {
            conn.set_receive_window(VarInt::MAX);
        }
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let this = *self;
        (
            Box::new(P2pReadHalf {
                recv: this.recv,
                _conn_drop: Arc::clone(&this.conn_drop),
            }),
            Box::new(P2pWriteHalf {
                send: this.send,
                write_timeout: this.write_timeout,
                conn_drop: this.conn_drop,
            }),
        )
    }
}

/// Listener accepting QUIC peer connections via `iroh` (`p2p`).
pub struct P2pListener {
    guard: Option<Arc<EndpointGuard>>,
    local_ep: String,
    advertise_direct_addrs: bool,
    accepted_rx: mpsc::Receiver<P2pStream>,
    accept_task: Option<JoinHandle<()>>,
    write_timeout: Duration,
}

impl P2pListener {
    fn guard(&self) -> &Arc<EndpointGuard> {
        self.guard
            .as_ref()
            .expect("P2pListener guard present until consumed")
    }

    /// Binds a new `iroh` P2P endpoint listener under `relay_mode` with a fresh ephemeral key.
    pub async fn bind(relay_mode: P2pRelayMode) -> Result<Self, RuntimeError> {
        Self::bind_with_options(P2pOptions::for_listener(relay_mode), None).await
    }

    /// Binds a new `iroh` P2P endpoint listener under `relay_mode` with a deterministic secret seed.
    pub async fn bind_with_secret(
        relay_mode: P2pRelayMode,
        secret_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_options(P2pOptions::for_listener(relay_mode), Some(secret_seed)).await
    }

    /// Local UDP socket addresses this listener's endpoint is bound to.
    #[must_use]
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.guard().endpoint.bound_sockets()
    }

    /// Binds a new `iroh` P2P endpoint listener with explicit privacy and lookup options.
    pub async fn bind_with_options(
        options: P2pOptions,
        secret_seed: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Self, RuntimeError> {
        let (endpoint, _pins) = build_iroh_endpoint(
            &options,
            P2pRole::Listener,
            vec![TENDRIL_P2P_ALPN.to_vec()],
            secret_seed,
        )
        .await?;
        if !matches!(options.relay_mode, P2pRelayMode::Disabled) {
            let _ = timeout(Duration::from_secs(3), endpoint.online()).await;
        }
        let advertise_direct_addrs = options.advertise_direct_addrs;
        let local_ep = format_p2p_endpoint_with_addrs(&endpoint.addr(), advertise_direct_addrs);
        let write_timeout = DEFAULT_WRITE_TIMEOUT;
        let guard = EndpointGuard::new(endpoint);
        let (accepted_tx, accepted_rx) = mpsc::channel(32);
        let incoming_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS));
        let pre_accepts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS));
        let peer_accepts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let guard_clone = Arc::clone(&guard);

        let accept_task = tokio::spawn(async move {
            let mut taken = 0;
            loop {
                // Before the next attempt is taken: every attempt counts, and none is held
                // across the yield, where an abort would drop and so answer it.
                yield_between_attempts(&mut taken).await;
                let Some(incoming) = guard_clone.endpoint.accept().await else {
                    break;
                };
                let source_key = normalize_incoming_source(&incoming.remote_addr());
                let Some(pre_guard) = PeerAcceptGuard::try_acquire(
                    Arc::clone(&pre_accepts),
                    source_key,
                    MAX_CONCURRENT_ACCEPTS_PER_PEER,
                ) else {
                    incoming.ignore();
                    continue;
                };
                let Ok(pre_permit) = Arc::clone(&incoming_sem).try_acquire_owned() else {
                    drop(pre_guard);
                    incoming.ignore();
                    continue;
                };
                let tx_c = accepted_tx.clone();
                let stream_guard = Arc::clone(&guard_clone);
                let peer_counts = Arc::clone(&peer_accepts);
                let post_sem = Arc::clone(&sem);
                tokio::spawn(async move {
                    let conn_res = timeout(P2P_CONNECT_TIMEOUT, incoming).await;
                    drop(pre_permit);
                    drop(pre_guard);
                    let Ok(Ok(conn)) = conn_res else {
                        return;
                    };
                    let Ok(_permit) = post_sem.try_acquire_owned() else {
                        conn.close(0u32.into(), b"rate_limited");
                        return;
                    };
                    let Some(_peer_guard) = PeerAcceptGuard::try_acquire(
                        peer_counts,
                        conn.remote_id(),
                        MAX_CONCURRENT_ACCEPTS_PER_PEER,
                    ) else {
                        conn.close(0u32.into(), b"rate_limited");
                        return;
                    };
                    let Ok(Ok((send, mut recv))) =
                        timeout(P2P_ACCEPT_BI_TIMEOUT, conn.accept_bi()).await
                    else {
                        return;
                    };
                    let mut magic = [0u8; 1];
                    if let Ok(Ok(())) =
                        timeout(P2P_MAGIC_TIMEOUT, recv.read_exact(&mut magic)).await
                        && magic[0] == P2P_STREAM_MAGIC
                    {
                        let stream =
                            P2pStream::new(stream_guard, conn, send, recv, write_timeout, None);
                        let _ = timeout(P2P_ACCEPT_BI_TIMEOUT, tx_c.send(stream)).await;
                    }
                });
            }
        });

        Ok(Self {
            guard: Some(guard),
            local_ep,
            advertise_direct_addrs,
            accepted_rx,
            accept_task: Some(accept_task),
            write_timeout,
        })
    }

    /// Returns the underlying `iroh` endpoint identifier.
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.guard().endpoint.id()
    }

    /// Returns a fresh serialized `iroh://...` address snapshot (useful once relays finish homing).
    #[must_use]
    pub fn current_endpoint(&self) -> String {
        format_p2p_endpoint_with_addrs(&self.guard().endpoint.addr(), self.advertise_direct_addrs)
    }

    /// Accepts a typed [`P2pStream`] (used internally by [`super::p2p_v2::P2pV2Listener`]).
    pub(crate) async fn accept_p2p_stream(&mut self) -> Result<P2pStream, RuntimeError> {
        self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)
    }

    async fn stop_accepting(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    /// Closes this listener's underlying `iroh::Endpoint` immediately, including any live sessions.
    pub(crate) async fn close_now(mut self) {
        self.stop_accepting().await;
        self.accepted_rx.close();
        while let Ok(mut stream) = self.accepted_rx.try_recv() {
            let _ = stream.close().await;
        }
        if let Some(guard) = self.guard.take() {
            guard.close_now().await;
        }
    }

    /// Stops accepting new connections on this listener while allowing already-accepted streams to
    /// finish naturally. Closes the underlying `iroh::Endpoint` immediately if no live streams
    /// remain; otherwise returns a `Weak` handle so the caller can force-close on revocation.
    pub(crate) async fn drain(mut self) -> std::sync::Weak<EndpointGuard> {
        self.stop_accepting().await;
        self.accepted_rx.close();
        while let Ok(mut stream) = self.accepted_rx.try_recv() {
            let _ = stream.close().await;
        }
        let guard = self
            .guard
            .take()
            .expect("P2pListener guard present until consumed");
        let weak = Arc::downgrade(&guard);
        match Arc::try_unwrap(guard) {
            Ok(g) => g.close_now().await,
            Err(shared) => shared.ignore_incoming(None),
        }
        weak
    }

    /// Returns the configured per-write timeout.
    #[must_use]
    pub fn write_timeout(&self) -> Duration {
        self.write_timeout
    }
}

impl Drop for P2pListener {
    fn drop(&mut self) {
        let Some(accepting) = self.accept_task.take() else {
            return;
        };
        accepting.abort();
        // Accepted streams may keep the endpoint open.
        if let Some(guard) = &self.guard
            && tokio::runtime::Handle::try_current().is_ok()
        {
            guard.ignore_incoming(Some(accepting));
        }
    }
}

#[async_trait]
impl PathListener for P2pListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let stream = self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)?;
        Ok(Box::new(stream))
    }

    fn local_endpoint(&self) -> String {
        let endpoint = &self.guard().endpoint;
        let current = format_p2p_endpoint_with_addrs(&endpoint.addr(), self.advertise_direct_addrs);
        if current == format!("iroh://{}", endpoint.id()) {
            self.local_ep.clone()
        } else {
            current
        }
    }
}

/// Dialer opening authenticated Tendril byte streams over `iroh` (`iroh://...`).
pub struct P2pDialer {
    guard: Arc<EndpointGuard>,
    write_timeout: Duration,
    allow_private_addrs: bool,
    trusted_relays: Vec<String>,
    /// Relay map of a lookup-free hint dialer; `None` for every other dialer.
    hint_relay_map: Option<Vec<RelayUrl>>,
    /// Relay host names answered from their checked addresses: the operator pins
    /// ([`P2pOptions::with_dns_pins`]) and the hosts checked at bind and on every dial.
    pins: DnsPinTable,
    active_refs: Arc<AtomicUsize>,
}

pub(crate) fn configured_relay_urls(mode: &P2pRelayMode) -> Vec<String> {
    let raw: &[String] = match mode {
        P2pRelayMode::Custom(url) => std::slice::from_ref(url),
        P2pRelayMode::CustomMany(urls) => urls,
        P2pRelayMode::N0Public | P2pRelayMode::Disabled => &[],
    };
    raw.iter()
        .filter_map(|u| super::validate_iroh_relay_url(u).ok())
        .map(|u| u.as_str().to_owned())
        .collect()
}

/// Resolves each relay URL host and rejects metadata and link-local addresses always, and
/// private, loopback, or reserved addresses unless `allow_private_addrs` or the URL is trusted.
/// A host named in `pins` is answered from its checked addresses without a lookup.
///
/// Fails closed on a lookup error, a lookup timeout, or zero resolved addresses. Returns the
/// checked addresses of every host name that was resolved here, for the caller to pin into the
/// `iroh` DNS resolver ([`check_and_pin_relay_hosts`]).
pub(crate) async fn check_relay_hosts_pinned(
    relay_urls: &[String],
    allow_private_addrs: bool,
    trusted_relays: &[String],
    pins: &[(String, Vec<IpAddr>)],
) -> Result<Vec<CheckedRelayHost>, RuntimeError> {
    let mut checked = Vec::new();
    for raw in relay_urls {
        let parsed = url::Url::parse(raw)
            .map_err(|err| RuntimeError::Protocol(format!("invalid iroh relay URL: {err}")))?;
        let trusted = trusted_relays.iter().any(|t| t == parsed.as_str());
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Protocol("iroh relay URL is missing a host".into()))?;
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if bare.is_empty() {
            return Err(RuntimeError::Protocol(
                "iroh relay URL is missing a host".into(),
            ));
        }
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| RuntimeError::Protocol("iroh relay URL is missing a port".into()))?;
        let shown = redact_host(bare);
        let pinned = pinned_addrs(pins, bare)
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
        let resolved: Vec<SocketAddr> = if let Some(addrs) = pinned {
            addrs
        } else {
            match timeout(RELAY_DNS_TIMEOUT, tokio::net::lookup_host((bare, port))).await {
                Ok(Ok(iter)) => iter.collect(),
                Ok(Err(err)) => {
                    return Err(RuntimeError::Protocol(format!(
                        "iroh relay host '{shown}' failed to resolve: {}",
                        redact_text(&err.to_string().replace(bare, &shown))
                    )));
                }
                Err(_) => {
                    return Err(RuntimeError::Timeout(
                        "iroh relay host resolution timed out",
                    ));
                }
            }
        };
        if resolved.is_empty() {
            return Err(RuntimeError::Protocol(format!(
                "iroh relay host '{shown}' resolved to zero addresses"
            )));
        }
        for sock in &resolved {
            let ip = sock.ip();
            if classify_destination(ip) == DestClass::Blocked
                || super::is_metadata_or_link_local_ip(ip)
                || (!allow_private_addrs && !trusted && is_non_public_ip(ip))
            {
                return Err(RuntimeError::Protocol(format!(
                    "iroh relay host '{shown}' resolved to forbidden address '{ip}'"
                )));
            }
        }
        if parsed.scheme() == "http" && resolved.iter().any(|sock| !is_host_local_ip(sock.ip())) {
            return Err(RuntimeError::Protocol(format!(
                "iroh relay host '{shown}' uses cleartext http:// but resolved to a non-loopback address"
            )));
        }
        if bare.parse::<IpAddr>().is_err() {
            checked.push(CheckedRelayHost {
                host: bare.to_owned(),
                ips: resolved.iter().map(SocketAddr::ip).collect(),
                private_ok: allow_private_addrs || trusted,
            });
        }
    }
    Ok(checked)
}

/// A relay host name and the addresses [`check_relay_hosts_pinned`] accepted for it.
#[derive(Debug, Clone)]
pub(crate) struct CheckedRelayHost {
    pub(crate) host: String,
    pub(crate) ips: Vec<IpAddr>,
    /// Whether private, loopback and LAN addresses were allowed for this host.
    private_ok: bool,
}

/// How long the addresses of a dial-time relay check stay pinned in the `iroh` resolver.
const RELAY_PIN_TTL: Duration = Duration::from_secs(300);
/// Cap on remembered relay hosts, so peer-chosen `?relay=` hosts cannot grow the table forever.
const MAX_RELAY_PIN_ENTRIES: usize = 256;

#[derive(Debug, Clone)]
struct PinEntry {
    host: String,
    ips: Vec<IpAddr>,
    /// `None` for an operator pin, whose addresses never expire.
    expires: Option<std::time::Instant>,
    private_ok: bool,
    /// Never evicted and never replaced by a peer-chosen host: operator pins and the relays the
    /// endpoint was configured with.
    permanent: bool,
}

/// Relay host answers shared by an endpoint's DNS resolver and its dialer. The resolver answers a
/// pinned host from the addresses the egress check accepted, so `iroh` connects to what was
/// checked; any other lookup is filtered by [`relay_answer_allowed`], with `default_private` (the
/// endpoint's `allow_private_addrs`) as the policy of a host that was never checked.
#[derive(Debug, Clone, Default)]
pub(crate) struct DnsPinTable {
    entries: Arc<StdMutex<Vec<PinEntry>>>,
    default_private: Arc<AtomicBool>,
}

impl DnsPinTable {
    /// A table holding `operator` pins, which never expire, for an endpoint whose
    /// `allow_private_addrs` is `default_private`.
    fn new(operator: &[(String, Vec<IpAddr>)], default_private: bool) -> Self {
        let entries = operator
            .iter()
            .map(|(host, ips)| PinEntry {
                host: host.trim_end_matches('.').to_owned(),
                ips: ips.clone(),
                expires: None,
                private_ok: true,
                permanent: true,
            })
            .collect();
        Self {
            entries: Arc::new(StdMutex::new(entries)),
            default_private: Arc::new(AtomicBool::new(default_private)),
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<PinEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The policy of a host that was never checked.
    fn default_private(&self) -> bool {
        self.default_private.load(Ordering::Relaxed)
    }

    fn set_default_private(&self, allow: bool) {
        self.default_private.store(allow, Ordering::Relaxed);
    }

    /// The unexpired pinned addresses of `host`.
    fn live(&self, host: &str) -> Option<Vec<IpAddr>> {
        let host = host.trim_end_matches('.');
        let now = std::time::Instant::now();
        self.entries()
            .iter()
            .find(|e| e.host.eq_ignore_ascii_case(host) && e.expires.is_none_or(|t| t > now))
            .map(|e| e.ips.clone())
    }

    /// Whether private addresses were allowed for `host` when it was last checked, even after
    /// its pin expired; `None` for a host never checked or whose entry was reclaimed.
    fn private_ok(&self, host: &str) -> Option<bool> {
        let host = host.trim_end_matches('.');
        self.entries()
            .iter()
            .find(|e| e.host.eq_ignore_ascii_case(host))
            .map(|e| e.private_ok)
    }

    /// The unexpired pins, as input for [`check_relay_hosts_pinned`].
    fn snapshot(&self) -> Vec<(String, Vec<IpAddr>)> {
        let now = std::time::Instant::now();
        self.entries()
            .iter()
            .filter(|e| e.expires.is_none_or(|t| t > now))
            .map(|e| (e.host.clone(), e.ips.clone()))
            .collect()
    }

    /// Pins freshly checked hosts for [`RELAY_PIN_TTL`]. `permanent` entries (the configured
    /// relays) are never evicted and keep their policy; an operator pin is kept as it is. A new
    /// host reclaims only entries whose pin already expired and is refused once the table holds
    /// [`MAX_RELAY_PIN_ENTRIES`] live or permanent entries, so a peer cannot displace the pins
    /// of the relays in use.
    fn record(&self, checked: Vec<CheckedRelayHost>, permanent: bool) -> Result<(), RuntimeError> {
        let expires = Some(std::time::Instant::now() + RELAY_PIN_TTL);
        let mut entries = self.entries();
        for host in checked {
            let name = host.host.trim_end_matches('.');
            if let Some(existing) = entries
                .iter_mut()
                .find(|e| e.host.eq_ignore_ascii_case(name))
            {
                if existing.expires.is_none() {
                    continue;
                }
                existing.ips = host.ips;
                existing.expires = expires;
                if existing.permanent {
                    continue;
                }
                existing.private_ok = host.private_ok;
                existing.permanent = permanent;
                continue;
            }
            if entries.len() >= MAX_RELAY_PIN_ENTRIES {
                let now = std::time::Instant::now();
                entries.retain(|e| e.permanent || e.expires.is_none_or(|t| t > now));
            }
            if entries.len() >= MAX_RELAY_PIN_ENTRIES {
                return Err(RuntimeError::Protocol(
                    "too many pinned relay hosts; try again later".into(),
                ));
            }
            entries.push(PinEntry {
                host: name.to_owned(),
                ips: host.ips,
                expires,
                private_ok: host.private_ok,
                permanent,
            });
        }
        Ok(())
    }

    #[cfg(test)]
    fn expire_now(&self, host: &str) {
        let host = host.trim_end_matches('.');
        for e in self.entries().iter_mut() {
            if e.host.eq_ignore_ascii_case(host) {
                e.expires = Some(std::time::Instant::now());
            }
        }
    }
}

/// Checks the hosts of `relay_urls` ([`check_relay_hosts_pinned`]) and pins the checked
/// addresses in `pins`, so the `iroh` resolver answers the connect that follows from them.
/// `permanent` marks the endpoint's configured relays, whose entries are never evicted.
async fn check_and_pin_relay_hosts(
    pins: &DnsPinTable,
    relay_urls: &[String],
    allow_private_addrs: bool,
    trusted_relays: &[String],
    permanent: bool,
) -> Result<(), RuntimeError> {
    let checked = check_relay_hosts_pinned(
        relay_urls,
        allow_private_addrs,
        trusted_relays,
        &pins.snapshot(),
    )
    .await?;
    pins.record(checked, permanent)
}

/// Whether the `iroh` resolver may return `ip` for a host it has no live pin for. Always-blocked
/// addresses are never returned; without private allowance (the host's recorded policy, else the
/// endpoint's `default_private`) only public addresses are, the rule
/// [`check_relay_hosts_pinned`] applies.
fn relay_answer_allowed(ip: IpAddr, private_ok: Option<bool>, default_private: bool) -> bool {
    classify_destination(ip) != DestClass::Blocked
        && (private_ok.unwrap_or(default_private) || !is_non_public_ip(ip))
}

fn pinned_addrs<'a>(pins: &'a [(String, Vec<IpAddr>)], host: &str) -> Option<&'a [IpAddr]> {
    let host = host.trim_end_matches('.');
    pins.iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
        .map(|(_, ips)| ips.as_slice())
}

type DnsAnswer<T> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<iroh::dns::BoxIter<T>, iroh::dns::DnsError>>
            + Send
            + 'static,
    >,
>;

const PINNED_DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Iroh DNS of every endpoint: pinned relay host names answer from the addresses the egress layer
/// checked, other names resolve through the default resolver with the answers
/// [`relay_answer_allowed`] refuses removed. A loopback name (`localhost`, `*.localhost`) keeps
/// only loopback answers (RFC 6761), so an expired pin cannot be re-resolved off-host.
#[derive(Debug)]
struct PinnedDnsResolver {
    pins: DnsPinTable,
    inner: iroh::dns::DnsResolver,
}

impl PinnedDnsResolver {
    fn answer<T: Send + 'static>(
        &self,
        host: String,
        pick: fn(IpAddr) -> Option<T>,
        v6: bool,
    ) -> DnsAnswer<T> {
        if let Some(ips) = self.pins.live(&host) {
            let out: Vec<T> = ips.into_iter().filter_map(pick).collect();
            return Box::pin(async move { Ok(Box::new(out.into_iter()) as iroh::dns::BoxIter<T>) });
        }
        let private_ok = self.pins.private_ok(&host);
        let default_private = self.pins.default_private();
        let loopback_name = super::is_loopback_host(&host);
        let inner = self.inner.clone();
        Box::pin(async move {
            let ips: Vec<IpAddr> = if v6 {
                inner
                    .lookup_ipv6(host, PINNED_DNS_LOOKUP_TIMEOUT)
                    .await?
                    .collect()
            } else {
                inner
                    .lookup_ipv4(host, PINNED_DNS_LOOKUP_TIMEOUT)
                    .await?
                    .collect()
            };
            let out: Vec<T> = ips
                .into_iter()
                .filter(|ip| relay_answer_allowed(*ip, private_ok, default_private))
                .filter(|ip| !loopback_name || is_host_local_ip(*ip))
                .filter_map(pick)
                .collect();
            Ok(Box::new(out.into_iter()) as iroh::dns::BoxIter<T>)
        })
    }
}

impl iroh::dns::Resolver for PinnedDnsResolver {
    fn lookup_ipv4(&self, host: String) -> DnsAnswer<std::net::Ipv4Addr> {
        self.answer(
            host,
            |ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            },
            false,
        )
    }

    fn lookup_ipv6(&self, host: String) -> DnsAnswer<std::net::Ipv6Addr> {
        self.answer(
            host,
            |ip| match ip {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            },
            true,
        )
    }

    fn lookup_txt(&self, host: String) -> DnsAnswer<iroh::dns::TxtRecordData> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let records: Vec<_> = inner
                .lookup_txt(host, PINNED_DNS_LOOKUP_TIMEOUT)
                .await?
                .collect();
            Ok(Box::new(records.into_iter()) as iroh::dns::BoxIter<_>)
        })
    }

    fn clear_cache(&self) {
        self.inner.clear_cache();
    }

    fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
        self.inner.reset();
        Box::new(Self {
            pins: self.pins.clone(),
            inner: self.inner.clone(),
        })
    }
}

impl P2pDialer {
    /// Binds a client endpoint for dialing `endpoint`, deriving custom relays from its `?relay=`
    /// URLs per [`P2pOptions::for_endpoint`].
    pub async fn bind_for_endpoint(
        endpoint: &str,
        explicit_mode: Option<P2pRelayMode>,
        allow_private_addrs: bool,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_options(P2pOptions::for_endpoint(
            endpoint,
            explicit_mode,
            allow_private_addrs,
        )?)
        .await
    }

    /// Binds the lookup-free hint dialer for URI hints and stored routes
    /// ([`P2pOptions::for_hint_dialer`]).
    pub async fn bind_hint_dialer(configured_mode: P2pRelayMode) -> Result<Self, RuntimeError> {
        Self::bind_with_options(P2pOptions::for_hint_dialer(configured_mode)).await
    }

    /// Binds a client `iroh` endpoint configured with `relay_mode`.
    pub async fn bind(relay_mode: P2pRelayMode) -> Result<Self, RuntimeError> {
        Self::bind_with_options(P2pOptions::for_dialer(relay_mode)).await
    }

    /// Binds a client `iroh` endpoint with explicit privacy and lookup options.
    pub async fn bind_with_options(options: P2pOptions) -> Result<Self, RuntimeError> {
        let allow_private_addrs = options.allow_private_addrs;
        let trusted_relays = if options.uri_derived_relays {
            Vec::new()
        } else {
            configured_relay_urls(&options.relay_mode)
        };
        let hint_relay_map = if options.hint_dialer {
            Some(relay_map_urls(&options.relay_mode)?)
        } else {
            None
        };
        let (endpoint, pins) =
            build_iroh_endpoint(&options, P2pRole::Dialer, Vec::new(), None).await?;
        let guard = EndpointGuard::new(endpoint);
        // A dialer accepts nothing, ever.
        guard.ignore_incoming(None);
        Ok(Self {
            guard,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_private_addrs,
            trusted_relays,
            hint_relay_map,
            pins,
            active_refs: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Number of active dials and open streams backed by this dialer.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_refs.load(Ordering::Acquire)
    }

    /// Reports whether this dialer's underlying iroh endpoint has been closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.guard.closed.load(Ordering::Acquire)
    }

    /// Closes this dialer's endpoint handle without consuming `self`.
    pub async fn close_ref(&self) {
        self.guard.close_now().await;
    }

    /// Local UDP socket addresses this dialer's endpoint is bound to.
    #[must_use]
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.guard.endpoint.bound_sockets()
    }

    /// Returns `true` for a dialer built with [`P2pOptions::for_hint_dialer`].
    #[must_use]
    pub fn is_hint_dialer(&self) -> bool {
        self.hint_relay_map.is_some()
    }

    /// Returns `true` when the endpoint has any address lookup service installed.
    #[must_use]
    pub fn uses_address_lookup(&self) -> bool {
        self.guard
            .endpoint
            .address_lookup()
            .is_ok_and(|services| !services.is_empty())
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Allows dialing private/loopback `?addr=` hints on relayed P2P connections.
    #[must_use]
    pub fn with_allow_private_addrs(mut self, allow: bool) -> Self {
        self.allow_private_addrs = allow;
        self.pins.set_default_private(allow);
        self
    }

    /// Gracefully closes the client endpoint handle when no active streams still hold it.
    pub async fn close(self) {
        if let Ok(guard) = Arc::try_unwrap(self.guard) {
            guard.close_now().await;
        }
    }
}

impl P2pDialer {
    /// Connects to an already egress-verified [`EndpointAddr`] without any lookup or parsing.
    pub(crate) async fn connect_endpoint_addr(
        &self,
        addr: EndpointAddr,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        let active_ref = P2pActiveRef::enter(&self.active_refs);
        self.connect_endpoint_addr_with_ref(addr, active_ref).await
    }

    async fn connect_endpoint_addr_with_ref(
        &self,
        addr: EndpointAddr,
        active_ref: P2pActiveRef,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        let conn = timeout(
            P2P_HANDSHAKE_TIMEOUT,
            self.guard.endpoint.connect(addr, TENDRIL_P2P_ALPN),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("p2p connect timed out"))?
        .map_err(|err| RuntimeError::Protocol(format!("p2p connect failed: {err}")))?;

        let (mut send, recv) = timeout(P2P_HANDSHAKE_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| RuntimeError::Timeout("p2p open_bi timed out"))?
            .map_err(|err| RuntimeError::Protocol(format!("p2p open_bi failed: {err}")))?;

        // Write a 1-byte stream marker immediately so the peer's QUIC accept_bi() resolves.
        timeout(self.write_timeout, send.write_all(&[P2P_STREAM_MAGIC]))
            .await
            .map_err(|_| RuntimeError::Timeout("p2p stream opener write timed out"))?
            .map_err(|err| RuntimeError::Protocol(format!("p2p stream opener failed: {err}")))?;

        Ok(Box::new(P2pStream::new(
            Arc::clone(&self.guard),
            conn,
            send,
            recv,
            self.write_timeout,
            Some(active_ref),
        )))
    }
}

#[async_trait]
impl PathDialer for P2pDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::P2p
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        let active_ref = P2pActiveRef::enter(&self.active_refs);
        let addr = if let Some(map) = &self.hint_relay_map {
            filter_hint_addr(endpoint, map)
                .map_err(|reason| {
                    RuntimeError::Protocol(format!("iroh hint is not dialable: {reason}"))
                })?
                .0
        } else {
            let addr = parse_p2p_endpoint_trusting(
                endpoint,
                self.allow_private_addrs,
                &self.trusted_relays,
            )?;
            let relay_urls: Vec<String> = addr.relay_urls().map(ToString::to_string).collect();
            check_and_pin_relay_hosts(
                &self.pins,
                &relay_urls,
                self.allow_private_addrs,
                &self.trusted_relays,
                false,
            )
            .await?;
            addr
        };
        self.connect_endpoint_addr_with_ref(addr, active_ref).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    async fn check_relay_hosts_post_dns(
        relay_urls: &[String],
        allow_private_addrs: bool,
        trusted_relays: &[String],
    ) -> Result<(), RuntimeError> {
        check_relay_hosts_pinned(relay_urls, allow_private_addrs, trusted_relays, &[])
            .await
            .map(|_| ())
    }

    #[test]
    fn parse_p2p_endpoint_supports_ipv6_relay_and_rejects_unknown_params() {
        let ep_id = iroh::SecretKey::from_bytes(&[7u8; 32]).public();
        let addr_ipv6 = "[::1]:4433";
        let relay = "https://relay.example/";
        let uri = format!("iroh://{ep_id}?addr={addr_ipv6}&relay={relay}");
        let parsed = parse_p2p_endpoint(&uri).expect("parse ipv6 + relay URI");
        assert_eq!(parsed.id, ep_id);
        assert_eq!(parsed.ip_addrs().count(), 1);
        assert_eq!(parsed.relay_urls().count(), 1);

        let bare = parse_p2p_endpoint(&format!("iroh://{ep_id}")).expect("bare endpoint");
        assert_eq!(bare.id, ep_id);
        assert_eq!(bare.ip_addrs().count(), 0);

        let err = parse_p2p_endpoint(&format!("iroh://{ep_id}?unknown=1"));
        assert!(matches!(err, Err(RuntimeError::Protocol(_))));
    }

    #[test]
    fn incoming_source_key_normalizes_ipv6_prefix_and_caps_concurrent_guards() {
        let counts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let a1 = normalize_incoming_source(&iroh::endpoint::IncomingAddr::Ip(
            "[2001:db8:1:2::10]:4433".parse().expect("sock"),
        ));
        let a2 = normalize_incoming_source(&iroh::endpoint::IncomingAddr::Ip(
            "[2001:db8:1:2:ffff::99]:5555".parse().expect("sock"),
        ));
        assert_eq!(a1, a2);

        let g1 = PeerAcceptGuard::try_acquire(Arc::clone(&counts), a1.clone(), 4).expect("1");
        let g2 = PeerAcceptGuard::try_acquire(Arc::clone(&counts), a1.clone(), 4).expect("2");
        let g3 = PeerAcceptGuard::try_acquire(Arc::clone(&counts), a1.clone(), 4).expect("3");
        let g4 = PeerAcceptGuard::try_acquire(Arc::clone(&counts), a2, 4).expect("4");
        assert!(PeerAcceptGuard::try_acquire(Arc::clone(&counts), a1.clone(), 4).is_none());
        let other = normalize_incoming_source(&iroh::endpoint::IncomingAddr::Ip(
            "192.0.2.50:4433".parse().expect("sock"),
        ));
        let g_other = PeerAcceptGuard::try_acquire(Arc::clone(&counts), other, 4).expect("other");
        drop((g1, g2, g3, g4, g_other));
        assert!(counts.lock().expect("lock").is_empty());
    }

    #[test]
    fn private_relay_hosts_fail_closed_unless_private_addrs_allowed() {
        let ep_id = iroh::SecretKey::from_bytes(&[21u8; 32]).public();
        for host in [
            "http://localhost:8080/",
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "https://10.0.0.5/",
            "https://192.168.1.5/",
            "https://100.64.0.1/",
            "https://[fd00::1]/",
        ] {
            let uri = format!("iroh://{ep_id}?relay={host}");
            assert!(
                parse_p2p_endpoint_filtered(&uri, false).is_err(),
                "{host} must fail closed"
            );
            assert!(
                parse_p2p_endpoint_filtered(&uri, true).is_ok(),
                "{host} must be allowed with allow_private_addrs"
            );
        }
        let public = format!("iroh://{ep_id}?relay=https://relay.example/");
        assert!(parse_p2p_endpoint_filtered(&public, false).is_ok());
        let meta = format!("iroh://{ep_id}?relay=https://169.254.169.254/");
        assert!(parse_p2p_endpoint_filtered(&meta, true).is_err());
    }

    const BLOCKED_ADDRS: [&str; 8] = [
        "[2001::1]:4433",
        "[64:ff9b:1::1]:4433",
        "[fec0::1]:4433",
        "[64:ff9b::a9fe:a9fe]:4433",
        "[2002:a9fe:a9fe::1]:4433",
        "[::ffff:0:a9fe:a9fe]:4433",
        "224.0.0.1:4433",
        "240.0.0.1:4433",
    ];

    #[test]
    fn direct_endpoint_parse_drops_blocked_addr_hints_even_when_private_is_allowed() {
        let ep_id = iroh::SecretKey::from_bytes(&[31u8; 32]).public();
        for sock in BLOCKED_ADDRS {
            for allow_private in [false, true] {
                let uri = format!("iroh://{ep_id}?addr={sock}");
                let parsed = parse_p2p_endpoint_filtered(&uri, allow_private).expect("parse");
                assert_eq!(parsed.ip_addrs().count(), 0, "{sock} allow={allow_private}");
            }
        }
        let uri = format!("iroh://{ep_id}?addr=127.0.0.1:4433&addr=[::1]:4433&addr=10.0.0.5:4433");
        let parsed = parse_p2p_endpoint_filtered(&uri, true).expect("parse");
        assert_eq!(
            parsed.ip_addrs().count(),
            3,
            "loopback and LAN stay allowed"
        );
    }

    #[test]
    fn direct_endpoint_parse_rejects_blocked_relay_literals() {
        let ep_id = iroh::SecretKey::from_bytes(&[32u8; 32]).public();
        for sock in BLOCKED_ADDRS {
            let host = sock.rsplit_once(':').expect("port").0;
            let uri = format!("iroh://{ep_id}?relay=https://{host}/");
            for allow_private in [false, true] {
                assert!(
                    parse_p2p_endpoint_filtered(&uri, allow_private).is_err(),
                    "{host} allow={allow_private}"
                );
            }
        }
    }

    #[tokio::test]
    async fn relay_host_check_rejects_blocked_resolved_addresses() {
        let relay = vec!["https://pinned-relay.invalid/".to_owned()];
        for sock in BLOCKED_ADDRS {
            let ip: IpAddr = sock.parse::<SocketAddr>().expect("sock").ip();
            let pins = [("pinned-relay.invalid".to_owned(), vec![ip])];
            for (allow_private, trusted) in [(false, &[][..]), (true, &[][..]), (true, &relay[..])]
            {
                assert!(
                    check_relay_hosts_pinned(&relay, allow_private, trusted, &pins)
                        .await
                        .is_err(),
                    "{sock} allow={allow_private} trusted={}",
                    !trusted.is_empty()
                );
            }
        }
        for ip in ["127.0.0.1", "::1", "10.0.0.5", "fd34::9"] {
            let ip: IpAddr = ip.parse().expect("ip");
            let pins = [("pinned-relay.invalid".to_owned(), vec![ip])];
            assert!(
                check_relay_hosts_pinned(&relay, true, &relay, &pins)
                    .await
                    .is_ok(),
                "{ip} stays allowed for a trusted relay"
            );
        }
    }

    #[tokio::test]
    async fn custom_relay_binds_refuse_blocked_relay_hosts() {
        for sock in BLOCKED_ADDRS {
            let ip: IpAddr = sock.parse::<SocketAddr>().expect("sock").ip();
            let literal = sock.rsplit_once(':').expect("port").0;
            let by_literal = P2pDialer::bind_with_options(
                P2pOptions::for_dialer(P2pRelayMode::Custom(format!("https://{literal}/")))
                    .with_allow_private_addrs(true)
                    .with_port_mapping(false),
            )
            .await;
            assert!(by_literal.is_err(), "{sock} literal relay");
            let by_pin = P2pDialer::bind_with_options(
                P2pOptions::for_dialer(P2pRelayMode::Custom(
                    "https://pinned-relay.invalid/".to_owned(),
                ))
                .with_allow_private_addrs(true)
                .with_dns_pins(vec![("pinned-relay.invalid".to_owned(), vec![ip])])
                .with_port_mapping(false),
            )
            .await;
            assert!(by_pin.is_err(), "{sock} pinned relay");
            let listener_literal = P2pListener::bind_with_options(
                P2pOptions::for_listener(P2pRelayMode::Custom(format!("https://{literal}/")))
                    .with_allow_private_addrs(true)
                    .with_port_mapping(false),
                None,
            )
            .await;
            assert!(listener_literal.is_err(), "{sock} listener literal relay");
            let listener_pin = P2pListener::bind_with_options(
                P2pOptions::for_listener(P2pRelayMode::Custom(
                    "https://pinned-relay.invalid/".to_owned(),
                ))
                .with_allow_private_addrs(true)
                .with_dns_pins(vec![("pinned-relay.invalid".to_owned(), vec![ip])])
                .with_port_mapping(false),
                None,
            )
            .await;
            assert!(listener_pin.is_err(), "{sock} listener pinned relay");
        }
    }

    /// IPv6 forms that embed a loopback, RFC 1918 or CGNAT address behind a translator prefix.
    const EMBEDDED_PRIVATE: [&str; 6] = [
        "[64:ff9b::7f00:1]",
        "[64:ff9b::a00:1]",
        "[2002:a00:1::1]",
        "[::ffff:0:10.0.0.1]",
        "[::10.0.0.1]",
        "[64:ff9b::6440:1]",
    ];

    #[test]
    fn embedded_private_addr_hints_follow_allow_private_addrs() {
        let ep_id = iroh::SecretKey::from_bytes(&[33u8; 32]).public();
        for host in EMBEDDED_PRIVATE {
            let uri = format!("iroh://{ep_id}?addr={host}:4433");
            let strict = parse_p2p_endpoint_filtered(&uri, false).expect("parse");
            assert_eq!(
                strict.ip_addrs().count(),
                0,
                "{host} dropped unless private is allowed"
            );
            let lax = parse_p2p_endpoint_filtered(&uri, true).expect("parse");
            assert_eq!(
                lax.ip_addrs().count(),
                1,
                "{host} kept when private is allowed"
            );
        }
    }

    #[test]
    fn embedded_private_relay_literals_follow_allow_private_addrs() {
        let ep_id = iroh::SecretKey::from_bytes(&[34u8; 32]).public();
        for host in EMBEDDED_PRIVATE {
            let uri = format!("iroh://{ep_id}?relay=https://{host}/");
            assert!(parse_p2p_endpoint_filtered(&uri, false).is_err(), "{host}");
            assert!(parse_p2p_endpoint_filtered(&uri, true).is_ok(), "{host}");
        }
    }

    #[tokio::test]
    async fn embedded_private_relay_answers_follow_allow_private_addrs() {
        let relay = vec!["https://pinned-relay.invalid/".to_owned()];
        for host in EMBEDDED_PRIVATE {
            let ip: IpAddr = host
                .trim_matches(|c| c == '[' || c == ']')
                .parse()
                .expect("ip");
            let pins = [("pinned-relay.invalid".to_owned(), vec![ip])];
            assert!(
                check_relay_hosts_pinned(&relay, false, &[], &pins)
                    .await
                    .is_err(),
                "{host} refused for an untrusted relay"
            );
            assert!(
                check_relay_hosts_pinned(&relay, true, &[], &pins)
                    .await
                    .is_ok(),
                "{host} allowed with allow_private_addrs"
            );
            assert!(
                check_relay_hosts_pinned(&relay, false, &relay, &pins)
                    .await
                    .is_ok(),
                "{host} allowed for a trusted relay"
            );
        }
    }

    #[test]
    fn formatted_endpoints_omit_blocked_addr_hints() {
        let ep_id = iroh::SecretKey::from_bytes(&[35u8; 32]).public();
        let mut addrs = vec![TransportAddr::Ip("10.0.0.5:4433".parse().expect("sock"))];
        for sock in BLOCKED_ADDRS {
            addrs.push(TransportAddr::Ip(sock.parse().expect("sock")));
        }
        let addr = EndpointAddr::from_parts(ep_id, addrs);
        let text = format_p2p_endpoint_with_addrs(&addr, true);
        assert!(text.contains("addr=10.0.0.5:4433"), "{text}");
        assert_eq!(text.matches("addr=").count(), 1, "{text}");
    }

    #[tokio::test]
    async fn dial_refuses_blocked_relay_hints_and_blocked_addr_hints_without_a_network_wait() {
        let dialer = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Disabled)
                .with_allow_private_addrs(true)
                .with_port_mapping(false),
        )
        .await
        .expect("bind");
        let ep_id = iroh::SecretKey::from_bytes(&[36u8; 32]).public();
        for sock in BLOCKED_ADDRS {
            let host = sock.rsplit_once(':').expect("port").0;
            let relay_hint = format!("iroh://{ep_id}?addr={sock}&relay=https://{host}/");
            let got = timeout(Duration::from_secs(3), dialer.dial(&relay_hint)).await;
            let err = got
                .expect("refused before any connect")
                .err()
                .expect("blocked relay hint must be refused");
            assert!(err.to_string().contains("not permitted"), "{host}: {err}");
            let addr_hint = format!("iroh://{ep_id}?addr={sock}");
            let got = timeout(Duration::from_secs(3), dialer.dial(&addr_hint)).await;
            assert!(
                got.expect("no connect to a blocked address").is_err(),
                "{sock}: the blocked addr hint is dropped, leaving nothing to dial"
            );
        }
        dialer.close().await;
    }

    #[test]
    fn dns_pin_table_pins_checked_hosts_and_remembers_the_private_policy() {
        let table = DnsPinTable::new(
            &[(
                "operator.example".to_owned(),
                vec![IpAddr::from([10, 0, 0, 1])],
            )],
            false,
        );
        let ip = IpAddr::from([203, 0, 113, 7]);
        table
            .record(
                vec![CheckedRelayHost {
                    host: "Relay.Example".to_owned(),
                    ips: vec![ip],
                    private_ok: false,
                }],
                false,
            )
            .expect("record");
        assert_eq!(table.live("relay.example."), Some(vec![ip]));
        assert_eq!(table.private_ok("relay.example"), Some(false));
        assert_eq!(table.live("other.example"), None);
        table
            .record(
                vec![CheckedRelayHost {
                    host: "operator.example".to_owned(),
                    ips: vec![IpAddr::from([203, 0, 113, 9])],
                    private_ok: false,
                }],
                false,
            )
            .expect("record");
        assert_eq!(
            table.live("operator.example"),
            Some(vec![IpAddr::from([10, 0, 0, 1])]),
            "an operator pin is never replaced by a dial-time check"
        );
        table.expire_now("relay.example");
        assert_eq!(table.live("relay.example"), None, "a dial-time pin expires");
        assert_eq!(
            table.private_ok("relay.example"),
            Some(false),
            "the policy outlives the pin"
        );
    }

    #[test]
    fn relay_answer_filter_applies_the_recorded_policy() {
        let public: IpAddr = "8.8.8.8".parse().expect("ip");
        for (ip, private_ok, want) in [
            ("8.8.8.8", Some(false), true),
            ("10.0.0.5", Some(false), false),
            ("127.0.0.1", Some(false), false),
            ("100.64.0.1", Some(false), false),
            ("64:ff9b::7f00:1", Some(false), false),
            ("10.0.0.5", Some(true), true),
            ("2001::1", Some(true), false),
            ("64:ff9b::a9fe:a9fe", Some(true), false),
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            for default_private in [false, true] {
                assert_eq!(
                    relay_answer_allowed(ip, private_ok, default_private),
                    want,
                    "{ip} {private_ok:?} default={default_private}"
                );
            }
        }
        assert!(relay_answer_allowed(public, None, false));
    }

    #[test]
    fn relay_hosts_never_checked_follow_the_endpoint_default() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "100.64.0.1",
            "::1",
            "fd34::9",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!(
                !relay_answer_allowed(ip, None, false),
                "{ip} refused by default"
            );
            assert!(
                relay_answer_allowed(ip, None, true),
                "{ip} allowed when private is"
            );
        }
        for ip in ["2001::1", "fec0::1", "224.0.0.1", "64:ff9b::a9fe:a9fe"] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!(!relay_answer_allowed(ip, None, true), "{ip} never");
        }
        assert!(relay_answer_allowed(
            "8.8.8.8".parse().expect("ip"),
            None,
            false
        ));
    }

    #[tokio::test]
    async fn the_dialer_sets_the_default_policy_of_its_resolver() {
        let dialer = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::N0Public).with_port_mapping(false),
        )
        .await
        .expect("bind");
        assert!(!dialer.pins.default_private());
        let dialer = dialer.with_allow_private_addrs(true);
        assert!(dialer.pins.default_private());
        dialer.close().await;
        let lan = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Disabled).with_port_mapping(false),
        )
        .await
        .expect("bind");
        assert!(
            lan.pins.default_private(),
            "a relay-less dialer allows private addrs"
        );
        lan.close().await;
    }

    fn checked(host: &str) -> CheckedRelayHost {
        CheckedRelayHost {
            host: host.to_owned(),
            ips: vec![IpAddr::from([8, 8, 8, 8])],
            private_ok: false,
        }
    }

    #[test]
    fn a_full_pin_table_refuses_new_hosts_instead_of_evicting_live_pins() {
        let table = DnsPinTable::new(&[], false);
        table
            .record(vec![checked("configured.example")], true)
            .expect("configured");
        for i in 0..MAX_RELAY_PIN_ENTRIES - 1 {
            table
                .record(vec![checked(&format!("peer{i}.example"))], false)
                .expect("room");
        }
        let err = table
            .record(vec![checked("one-too-many.example")], false)
            .expect_err("full");
        assert!(matches!(err, RuntimeError::Protocol(_)), "{err:?}");
        assert_eq!(table.live("one-too-many.example"), None);
        assert!(table.live("configured.example").is_some());
        assert!(
            table.live("peer0.example").is_some(),
            "a live pin is not evicted"
        );
        assert_eq!(table.entries().len(), MAX_RELAY_PIN_ENTRIES);
        table
            .record(vec![checked("peer0.example")], false)
            .expect("an existing host refreshes when full");

        table.expire_now("peer1.example");
        table
            .record(vec![checked("fresh.example")], false)
            .expect("an expired entry is reclaimed");
        assert_eq!(table.private_ok("peer1.example"), None);
        assert_eq!(table.entries().len(), MAX_RELAY_PIN_ENTRIES);
    }

    #[test]
    fn a_table_of_only_permanent_entries_refuses_instead_of_growing() {
        let operator: Vec<(String, Vec<IpAddr>)> = (0..MAX_RELAY_PIN_ENTRIES)
            .map(|i| (format!("op{i}.example"), vec![IpAddr::from([8, 8, 8, 8])]))
            .collect();
        let table = DnsPinTable::new(&operator, false);
        assert!(table.record(vec![checked("extra.example")], false).is_err());
        assert_eq!(table.entries().len(), MAX_RELAY_PIN_ENTRIES);
    }

    #[test]
    fn a_configured_relay_pin_survives_churn_and_keeps_its_policy() {
        let table = DnsPinTable::new(&[], false);
        let mut configured = checked("configured.example");
        configured.private_ok = true;
        table.record(vec![configured], true).expect("configured");
        for round in 0..3 * MAX_RELAY_PIN_ENTRIES {
            let host = format!("peer{round}.example");
            if table.record(vec![checked(&host)], false).is_ok() {
                table.expire_now(&host);
            }
        }
        assert!(table.live("configured.example").is_some(), "pin survives");
        assert_eq!(table.private_ok("configured.example"), Some(true));
        table.expire_now("configured.example");
        assert_eq!(
            table.live("configured.example"),
            None,
            "addresses still expire"
        );
        assert_eq!(
            table.private_ok("configured.example"),
            Some(true),
            "the configured policy is never evicted"
        );
        assert!(table.entries().len() <= MAX_RELAY_PIN_ENTRIES);
    }

    #[tokio::test]
    async fn a_bound_endpoint_pins_its_configured_relay_permanently() {
        let dialer = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Custom("https://localhost:9/".to_owned()))
                .with_allow_private_addrs(true)
                .with_port_mapping(false),
        )
        .await
        .expect("bind");
        assert!(dialer.pins.live("localhost").is_some());
        assert_eq!(dialer.pins.private_ok("localhost"), Some(true));
        dialer.close().await;
    }

    #[tokio::test]
    async fn checked_relay_hosts_are_pinned_before_the_connect() {
        let table = DnsPinTable::new(&[], false);
        let relay = vec!["https://localhost/".to_owned()];
        assert!(
            check_and_pin_relay_hosts(&table, &relay, false, &[], false)
                .await
                .is_err(),
            "an untrusted loopback relay is refused and not pinned"
        );
        assert_eq!(table.live("localhost"), None);
        check_and_pin_relay_hosts(&table, &relay, true, &[], false)
            .await
            .expect("allowed");
        let pinned = table.live("localhost").expect("pinned");
        assert!(pinned.iter().all(IpAddr::is_loopback), "{pinned:?}");
        let resolver = iroh::dns::DnsResolver::custom(PinnedDnsResolver {
            pins: table.clone(),
            inner: iroh::dns::DnsResolver::new(),
        });
        let answered: Vec<IpAddr> = match pinned[0] {
            IpAddr::V4(_) => resolver
                .lookup_ipv4("localhost", Duration::from_secs(1))
                .await
                .expect("pinned")
                .collect(),
            IpAddr::V6(_) => resolver
                .lookup_ipv6("localhost", Duration::from_secs(1))
                .await
                .expect("pinned")
                .collect(),
        };
        assert!(!answered.is_empty());
        assert!(
            answered.iter().all(|ip| pinned.contains(ip)),
            "{answered:?}"
        );
    }

    #[tokio::test]
    async fn dialer_pins_per_dial_relay_hosts_and_endpoints_always_install_the_resolver() {
        let dialer = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Disabled)
                .with_allow_private_addrs(true)
                .with_port_mapping(false),
        )
        .await
        .expect("bind");
        assert_eq!(dialer.pins.live("localhost"), None);
        let ep_id = iroh::SecretKey::from_bytes(&[37u8; 32]).public();
        let uri = format!("iroh://{ep_id}?relay=https://localhost:9/");
        let _ = timeout(Duration::from_secs(2), dialer.dial(&uri)).await;
        assert!(
            dialer.pins.live("localhost").is_some(),
            "per-dial relay is pinned"
        );
        dialer.close().await;

        let render = |opts: &P2pOptions| {
            let key = SecretKey::from_bytes(&[43u8; 32]);
            let builder =
                assemble_iroh_builder(opts, key, None, Vec::new(), &DnsPinTable::new(&[], false))
                    .expect("assemble");
            format!("{builder:?}")
        };
        let plain = render(&P2pOptions::for_listener(P2pRelayMode::Disabled));
        assert!(plain.contains("PinnedDnsResolver"), "{plain}");
    }

    #[tokio::test]
    async fn p2p_bind_addrs_in_the_blocked_set_are_refused_everywhere() {
        for raw in [
            "224.0.0.1:0",
            "240.0.0.1:0",
            "[2001::1]:0",
            "[fec0::1]:0",
            "[64:ff9b:1::1]:0",
        ] {
            let parsed = parse_p2p_bind_addrs("--p2p-bind", &[raw.to_owned()]);
            assert_eq!(
                parsed.err().and_then(|e| e.skip_reason()),
                Some(SkipReason::BlockedAddress),
                "parse {raw}"
            );
            let addr: SocketAddr = raw.parse().expect("addr");
            let only = match addr {
                SocketAddr::V4(a) => P2pBindAddrs::Only {
                    v4: Some(a),
                    v6: None,
                },
                SocketAddr::V6(a) => P2pBindAddrs::Only {
                    v4: None,
                    v6: Some(a),
                },
            };
            let opts = P2pOptions::for_listener(P2pRelayMode::Disabled)
                .with_port_mapping(false)
                .with_bind_addrs(only);
            assert_eq!(
                validate_p2p_options(&opts)
                    .err()
                    .and_then(|e| e.skip_reason()),
                Some(SkipReason::BlockedAddress),
                "validate {raw}"
            );
            let bound = P2pListener::bind_with_options(opts, None).await;
            assert_eq!(
                bound.err().and_then(|e| e.skip_reason()),
                Some(SkipReason::BlockedAddress),
                "bind {raw}"
            );
        }
        for raw in ["0.0.0.0:0", "127.0.0.1:0", "[::]:0"] {
            let parsed = parse_p2p_bind_addrs("--p2p-bind", &[raw.to_owned()]);
            assert!(parsed.is_ok(), "{raw}");
        }
    }

    #[test]
    fn extract_relay_urls_and_for_endpoint_derive_custom_relays() {
        let ep_id = iroh::SecretKey::from_bytes(&[22u8; 32]).public();
        let one = format!("iroh://{ep_id}?relay=https://r1.example/");
        let urls = extract_p2p_relay_urls_from_endpoint(&one, false).expect("extract");
        assert_eq!(urls, vec!["https://r1.example/".to_owned()]);
        let prefixed = format!("p2p:iroh://{ep_id}?relay=https://r1.example/");
        assert_eq!(
            extract_p2p_relay_urls_from_endpoint(&prefixed, false).expect("prefixed"),
            urls
        );
        assert!(
            extract_p2p_relay_urls_from_endpoint(&format!("iroh://{ep_id}"), false)
                .expect("bare")
                .is_empty()
        );

        let opts = P2pOptions::for_endpoint(&one, None, false).expect("derive");
        assert_eq!(
            opts.relay_mode,
            P2pRelayMode::Custom("https://r1.example/".to_owned())
        );
        assert!(!opts.publish_pkarr && !opts.resolve_pkarr);

        let many = format!("iroh://{ep_id}?relay=https://r1.example/&relay=https://r2.example/");
        let opts = P2pOptions::for_endpoint(&many, Some(P2pRelayMode::N0Public), false)
            .expect("derive many");
        assert!(matches!(opts.relay_mode, P2pRelayMode::CustomMany(ref u) if u.len() == 2));
        assert!(!opts.resolve_pkarr);

        let disabled = P2pOptions::for_endpoint(&one, Some(P2pRelayMode::Disabled), false)
            .expect("explicit disabled");
        assert_eq!(disabled.relay_mode, P2pRelayMode::Disabled);

        let bare = P2pOptions::for_endpoint(&format!("iroh://{ep_id}"), None, false)
            .expect("bare default");
        assert_eq!(bare.relay_mode, P2pRelayMode::N0Public);
        assert!(bare.resolve_pkarr);

        let private = format!("iroh://{ep_id}?relay=http://127.0.0.1:9/");
        assert!(P2pOptions::for_endpoint(&private, None, false).is_err());
        assert!(P2pOptions::for_endpoint(&private, None, true).is_ok());
    }

    #[tokio::test]
    async fn relay_auth_is_refused_for_default_public_relays() {
        let opts = P2pOptions::for_dialer(P2pRelayMode::N0Public).with_relay_auth(Some(
            P2pRelayAuth::BearerToken(Zeroizing::new("tok".to_owned())),
        ));
        assert!(matches!(
            P2pDialer::bind_with_options(opts).await,
            Err(RuntimeError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn dial_rejects_private_relay_hint_before_connecting() {
        let dialer = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Disabled)
                .with_allow_private_addrs(false)
                .with_port_mapping(false),
        )
        .await
        .expect("bind");
        let ep_id = iroh::SecretKey::from_bytes(&[23u8; 32]).public();
        let err = dialer
            .dial(&format!("iroh://{ep_id}?relay=https://10.0.0.5/"))
            .await
            .err()
            .expect("private relay hint must be rejected");
        assert!(
            matches!(&err, RuntimeError::Protocol(m) if m.contains("allow_private_addrs")),
            "{err:?}"
        );
        dialer.close().await;
    }

    #[tokio::test]
    async fn post_dns_relay_check_blocks_forbidden_resolved_addresses() {
        let loopback = vec!["https://localhost/".to_owned()];
        assert!(
            check_relay_hosts_post_dns(&loopback, false, &[])
                .await
                .is_err()
        );
        assert!(
            check_relay_hosts_post_dns(&loopback, true, &[])
                .await
                .is_ok()
        );
        assert!(
            check_relay_hosts_post_dns(&loopback, false, &loopback)
                .await
                .is_ok()
        );
        let metadata = vec!["https://169.254.169.254/".to_owned()];
        assert!(
            check_relay_hosts_post_dns(&metadata, true, &metadata)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn uri_derived_relays_are_never_trusted_and_are_checked_before_bind() {
        let ep_id = iroh::SecretKey::from_bytes(&[25u8; 32]).public();
        let uri = format!("iroh://{ep_id}?relay=http://127.0.0.1:9/");
        let derived = P2pDialer::bind_with_options(
            P2pOptions::for_endpoint(&uri, None, true)
                .expect("derive")
                .with_port_mapping(false),
        )
        .await
        .expect("bind derived");
        assert!(derived.trusted_relays.is_empty());
        derived.close().await;

        let explicit = P2pDialer::bind_with_options(
            P2pOptions::for_dialer(P2pRelayMode::Custom("http://127.0.0.1:9/".to_owned()))
                .with_port_mapping(false),
        )
        .await
        .expect("explicit loopback relay stays permitted");
        assert_eq!(
            explicit.trusted_relays,
            vec!["http://127.0.0.1:9/".to_owned()]
        );
        explicit.close().await;

        let mut forged =
            P2pOptions::for_dialer(P2pRelayMode::Custom("http://127.0.0.1:9/".to_owned()));
        forged.uri_derived_relays = true;
        assert!(matches!(
            P2pDialer::bind_with_options(forged).await,
            Err(RuntimeError::Protocol(_))
        ));
    }

    #[test]
    fn for_group_dialer_requires_an_explicit_relay_mode() {
        let auth = Some(P2pRelayAuth::BearerToken("tok".to_owned().into()));
        assert!(
            P2pOptions::for_group_dialer(None, false, Some(true), Some(true), auth.clone())
                .is_none()
        );
        let local = P2pOptions::for_group_dialer(None, true, None, None, None).expect("local");
        assert!(matches!(local.relay_mode, P2pRelayMode::Disabled));
        assert!(local.allow_private_addrs && !local.resolve_pkarr);
        let custom = P2pOptions::for_group_dialer(
            Some(P2pRelayMode::Custom("https://relay.example/".to_owned())),
            false,
            Some(true),
            None,
            auth,
        )
        .expect("custom");
        assert!(matches!(custom.relay_mode, P2pRelayMode::Custom(_)));
        assert!(custom.resolve_pkarr && custom.relay_auth.is_some());
        assert!(!custom.publish_pkarr && !custom.allow_private_addrs);
    }

    #[test]
    fn for_endpoint_keeps_explicit_local_relays_despite_uri_hints() {
        let ep_id = iroh::SecretKey::from_bytes(&[26u8; 32]).public();
        let uri = format!("iroh://{ep_id}?relay=http://127.0.0.1:3340/");
        let custom = P2pOptions::for_endpoint(
            &uri,
            Some(P2pRelayMode::Custom("http://127.0.0.1:3340/".to_owned())),
            false,
        )
        .expect("explicit loopback relay");
        assert!(matches!(custom.relay_mode, P2pRelayMode::Custom(_)));
        assert!(!custom.uri_derived_relays);
        let local = P2pOptions::for_endpoint(&uri, Some(P2pRelayMode::Disabled), false)
            .expect("local mode");
        assert!(local.allow_private_addrs);
        assert!(P2pOptions::for_endpoint(&uri, None, false).is_err());
    }

    /// A dial whose relay host is pinned must pass the relay check without a system lookup
    /// (`.invalid` never resolves), then wait on the connect: no relay listens there.
    pub(crate) async fn assert_pinned_dial_skips_lookup(
        dial: impl std::future::Future<Output = Result<Box<dyn PathStream>, RuntimeError>>,
    ) {
        match timeout(Duration::from_secs(3), dial).await {
            Err(_) => {}
            Ok(Err(err)) => assert!(!err.to_string().contains("resolve"), "{err}"),
            Ok(Ok(_)) => panic!("no relay listens on the pinned address"),
        }
    }

    pub(crate) const PINNED_RELAY: &str = "pinned-relay.invalid";

    #[tokio::test]
    async fn dial_answers_pinned_relay_hosts_without_a_lookup() {
        let ep_id = iroh::SecretKey::from_bytes(&[29u8; 32]).public();
        let uri = format!("iroh://{ep_id}?relay=https://{PINNED_RELAY}/");
        let opts = P2pOptions::for_endpoint(&uri, None, true)
            .expect("derive")
            .with_dns_pins(vec![(
                PINNED_RELAY.to_owned(),
                vec![IpAddr::from([127, 0, 0, 1])],
            )])
            .with_port_mapping(false);
        let dialer = P2pDialer::bind_with_options(opts).await.expect("bind");
        assert_pinned_dial_skips_lookup(dialer.dial(&uri)).await;
        dialer.close().await;
    }

    #[tokio::test]
    async fn relay_host_errors_never_echo_a_raw_host() {
        let unresolvable = vec!["https://x;tok=s3cret.invalid/".to_owned()];
        let pinned_bad = vec!["https://p;s3cret/".to_owned()];
        let pins = [("p;s3cret".to_owned(), vec![IpAddr::from([10, 0, 0, 1])])];
        let errs = [
            check_relay_hosts_post_dns(&unresolvable, true, &[]).await,
            check_relay_hosts_pinned(&pinned_bad, false, &[], &pins)
                .await
                .map(|_| ()),
            reject_private_relay_host(
                &url::Url::parse("https://x;s3cret.localhost/").expect("url"),
            ),
        ];
        for err in errs {
            let text = err.expect_err("refused").to_string();
            assert!(!text.contains("s3cret"), "{text}");
        }
    }

    #[tokio::test]
    async fn post_dns_relay_check_fails_closed_on_unresolvable_or_empty_hosts() {
        let unresolvable = vec!["https://relay-host.invalid/".to_owned()];
        assert!(
            check_relay_hosts_post_dns(&unresolvable, true, &unresolvable)
                .await
                .is_err()
        );
        let dotted = vec!["https://./".to_owned()];
        assert!(matches!(
            check_relay_hosts_post_dns(&dotted, true, &dotted).await,
            Err(RuntimeError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn relay_auth_is_refused_for_uri_derived_relays() {
        let ep_id = iroh::SecretKey::from_bytes(&[27u8; 32]).public();
        let uri = format!("iroh://{ep_id}?relay=http://127.0.0.1:9/");
        let opts = P2pOptions::for_endpoint(&uri, None, true)
            .expect("derive")
            .with_relay_auth(Some(P2pRelayAuth::BearerToken(Zeroizing::new(
                "tok".to_owned(),
            ))));
        assert!(matches!(
            P2pDialer::bind_with_options(opts).await,
            Err(RuntimeError::Protocol(m)) if m.contains("peer URI")
        ));
    }

    #[tokio::test]
    async fn pinned_dns_answers_pinned_relays_only_from_checked_addresses() {
        let pinned = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));
        let resolver = iroh::dns::DnsResolver::custom(PinnedDnsResolver {
            pins: DnsPinTable::new(&[("relay.example".to_owned(), vec![pinned])], false),
            inner: iroh::dns::DnsResolver::new(),
        });
        let v4: Vec<IpAddr> = resolver
            .lookup_ipv4("Relay.Example.", Duration::from_secs(1))
            .await
            .expect("pinned")
            .collect();
        assert_eq!(v4, vec![pinned]);
        let v6: Vec<IpAddr> = resolver
            .lookup_ipv6("relay.example", Duration::from_secs(1))
            .await
            .expect("pinned")
            .collect();
        assert!(v6.is_empty());
        assert_eq!(
            pinned_addrs(
                &[("relay.example".to_owned(), vec![pinned])],
                "other.example"
            ),
            None
        );
    }

    fn all_option_sets() -> Vec<(&'static str, P2pOptions)> {
        let custom = P2pRelayMode::Custom("https://relay.example/".to_owned());
        let ep = iroh::SecretKey::from_bytes(&[41u8; 32]).public();
        vec![
            (
                "listener n0",
                P2pOptions::for_listener(P2pRelayMode::N0Public),
            ),
            ("listener custom", P2pOptions::for_listener(custom.clone())),
            (
                "listener many",
                P2pOptions::for_listener(P2pRelayMode::CustomMany(vec![
                    "https://r1.example/".to_owned(),
                    "https://r2.example/".to_owned(),
                ])),
            ),
            (
                "listener disabled",
                P2pOptions::for_listener(P2pRelayMode::Disabled),
            ),
            ("dialer", P2pOptions::for_dialer(custom)),
            (
                "hint dialer",
                P2pOptions::for_hint_dialer(P2pRelayMode::N0Public),
            ),
            (
                "group dialer",
                P2pOptions::for_group_dialer(Some(P2pRelayMode::Disabled), false, None, None, None)
                    .expect("group dialer"),
            ),
            (
                "endpoint",
                P2pOptions::for_endpoint(&format!("iroh://{ep}"), None, false).expect("endpoint"),
            ),
        ]
    }

    #[test]
    fn port_mapping_defaults_split_between_listeners_and_dialers() {
        for (name, opts) in all_option_sets() {
            let expected = if name.starts_with("listener") {
                default_p2p_listener_port_mapping()
            } else {
                default_p2p_dialer_port_mapping()
            };
            assert_eq!(opts.port_mapping, expected, "{name}");
            assert!(
                !opts.clone().with_port_mapping(false).port_mapping,
                "{name}"
            );
            assert!(opts.with_port_mapping(true).port_mapping, "{name}");
        }
        assert_eq!(
            P2pOptions::default().port_mapping,
            default_p2p_listener_port_mapping()
        );
        let v2_listener = P2pOptions::for_v2_listener(P2pRelayMode::N0Public);
        assert!(!v2_listener.publish_pkarr && !v2_listener.resolve_pkarr);
        assert!(!v2_listener.advertise_direct_addrs);
        assert_eq!(
            v2_listener.port_mapping,
            default_p2p_listener_port_mapping()
        );
        let eph = P2pOptions::for_ephemeral_listener(P2pRelayMode::N0Public);
        assert!(!eph.publish_pkarr && !eph.resolve_pkarr && eph.ephemeral);
        assert_eq!(eph.port_mapping, default_p2p_listener_port_mapping());
    }

    #[test]
    fn iroh_portmapper_config_follows_switch() {
        assert!(matches!(
            iroh_portmapper_config(false),
            iroh::endpoint::PortmapperConfig::Disabled
        ));
        assert!(matches!(
            iroh_portmapper_config(true),
            iroh::endpoint::PortmapperConfig::Enabled { .. }
        ));
    }

    #[test]
    fn dns_fallback_defaults_on_and_selects_never_when_disabled() {
        for (name, opts) in all_option_sets() {
            assert!(opts.dns_fallback, "{name}");
            assert!(
                !opts.clone().with_dns_fallback(false).dns_fallback,
                "{name}"
            );
            assert!(
                opts.with_dns_fallback(false)
                    .with_dns_fallback(true)
                    .dns_fallback,
                "{name}"
            );
        }
        assert!(P2pOptions::default().dns_fallback);

        // Pinned to the iroh `dns::Builder` Debug output; revisit on an iroh upgrade.
        let default_builder = format!("{:?}", inner_dns_resolver_builder(true));
        assert!(
            default_builder.contains("use_system_defaults: true"),
            "{default_builder}"
        );
        assert!(
            default_builder.contains("fallback_mode: Deferred"),
            "{default_builder}"
        );

        let no_fallback_builder = format!("{:?}", inner_dns_resolver_builder(false));
        assert!(
            no_fallback_builder.contains("use_system_defaults: true"),
            "{no_fallback_builder}"
        );
        assert!(
            no_fallback_builder.contains("fallback_mode: Never"),
            "{no_fallback_builder}"
        );

        let key = SecretKey::from_bytes(&[44u8; 32]);
        let assembled = assemble_iroh_builder(
            &P2pOptions::for_listener(P2pRelayMode::Disabled).with_dns_fallback(false),
            key,
            None,
            Vec::new(),
            &DnsPinTable::new(&[], false),
        )
        .expect("assemble");
        assert!(format!("{assembled:?}").contains("PinnedDnsResolver"));
    }

    #[test]
    fn assembled_builder_disables_portmapper() {
        // Pinned to the iroh 1.5 `Builder` Debug output; revisit on an iroh upgrade.
        let render = |opts: &P2pOptions| {
            let key = SecretKey::from_bytes(&[42u8; 32]);
            let builder =
                assemble_iroh_builder(opts, key, None, Vec::new(), &DnsPinTable::new(&[], false))
                    .expect("assemble");
            format!("{builder:?}")
        };
        let off =
            render(&P2pOptions::for_listener(P2pRelayMode::Disabled).with_port_mapping(false));
        assert!(off.contains("portmapper_config: Disabled"), "{off}");
        let on = render(&P2pOptions::for_listener(P2pRelayMode::Disabled).with_port_mapping(true));
        assert!(on.contains("portmapper_config: Enabled"), "{on}");
    }

    #[test]
    fn bind_addrs_default_all_interfaces() {
        assert_eq!(P2pBindAddrs::default(), P2pBindAddrs::AllInterfaces);
        for (name, opts) in all_option_sets() {
            assert_eq!(opts.bind_addrs, P2pBindAddrs::AllInterfaces, "{name}");
        }
    }

    #[tokio::test]
    async fn bind_only_without_addrs_rejected() {
        let opts = P2pOptions::for_listener(P2pRelayMode::Disabled)
            .with_port_mapping(false)
            .with_bind_addrs(P2pBindAddrs::Only { v4: None, v6: None });
        assert!(
            matches!(validate_p2p_options(&opts), Err(RuntimeError::Protocol(m)) if m.contains("at least one address"))
        );
        assert!(
            P2pListener::bind_with_options(opts.clone(), None)
                .await
                .is_err()
        );
        assert!(P2pDialer::bind_with_options(opts).await.is_err());
    }

    #[test]
    fn parse_bind_addrs_empty_is_all_interfaces() {
        assert_eq!(
            parse_p2p_bind_addrs("p2p_bind_addrs", &[]).expect("empty"),
            P2pBindAddrs::AllInterfaces
        );
    }

    #[test]
    fn parse_bind_addrs_selects_families() {
        let v4 = parse_p2p_bind_addrs("p2p_bind_addrs", &["127.0.0.1:0".to_owned()]).expect("v4");
        assert_eq!(
            v4,
            P2pBindAddrs::Only {
                v4: Some("127.0.0.1:0".parse().expect("addr")),
                v6: None
            }
        );
        let both = parse_p2p_bind_addrs(
            "p2p_bind_addrs",
            &["[::1]:4433".to_owned(), "0.0.0.0:0".to_owned()],
        )
        .expect("both");
        assert_eq!(
            both,
            P2pBindAddrs::Only {
                v4: Some("0.0.0.0:0".parse().expect("addr")),
                v6: Some("[::1]:4433".parse().expect("addr"))
            }
        );
    }

    #[test]
    fn parse_bind_addrs_rejects_bad_entries_naming_the_key() {
        for bad in [
            vec!["not-an-addr".to_owned()],
            vec!["127.0.0.1".to_owned()],
            vec!["127.0.0.1:0".to_owned(), "127.0.0.2:0".to_owned()],
            vec!["[::1]:0".to_owned(), "[fd00::2]:0".to_owned()],
        ] {
            let err = parse_p2p_bind_addrs("--p2p-bind", &bad).expect_err("invalid");
            assert!(err.to_string().contains("--p2p-bind"), "{err}");
        }
    }

    #[test]
    fn parse_relay_mode_default_and_n0_alias() {
        for spec in [None, Some(""), Some("default"), Some("n0"), Some(" n0 ")] {
            assert_eq!(
                parse_p2p_relay_mode(spec).expect("n0 public"),
                P2pRelayMode::N0Public,
                "{spec:?}"
            );
        }
        let err = parse_p2p_relay_mode(Some("bogus")).expect_err("invalid");
        assert!(err.to_string().contains("n0"), "{err}");
    }

    #[test]
    fn relay_mode_default_is_n0_public() {
        assert_eq!(P2pRelayMode::default(), P2pRelayMode::N0Public);
        assert_eq!(
            crate::providers::hints::HintDialerConfig::default().p2p_relay_mode,
            P2pRelayMode::N0Public
        );
    }

    #[test]
    fn endpoint_summary_names_relays_and_lookup() {
        let listener = p2p_endpoint_summary(
            &P2pOptions::for_listener(P2pRelayMode::N0Public),
            P2pRole::Listener,
        );
        assert_eq!(listener.relays, "n0-public");
        assert!(listener.pkarr_publish);
        assert_eq!(listener.address_lookup, "n0-pkarr+dns");
        assert!(listener.port_mapping);
        assert_eq!(listener.bind, "all-interfaces");
        let text = listener.to_string();
        assert!(text.contains("n0-public"), "{text}");

        let dialer = p2p_endpoint_summary(
            &P2pOptions::for_dialer(P2pRelayMode::N0Public),
            P2pRole::Dialer,
        );
        assert!(!dialer.pkarr_publish);
        assert_eq!(dialer.address_lookup, "n0-pkarr+dns");

        let hint = p2p_endpoint_summary(
            &P2pOptions::for_hint_dialer(P2pRelayMode::N0Public),
            P2pRole::Dialer,
        );
        assert_eq!(hint.role, "hint-dialer");
        assert_eq!(hint.address_lookup, "none");
        assert!(!hint.pkarr_publish);

        let custom = P2pOptions::for_listener(P2pRelayMode::Custom(
            "https://relay.example/SECRETTOKEN".to_owned(),
        ))
        .with_relay_auth(Some(P2pRelayAuth::BearerToken(Zeroizing::new(
            "SECRETTOKEN".to_owned(),
        ))));
        let custom = p2p_endpoint_summary(&custom, P2pRole::Listener).to_string();
        assert!(custom.contains("custom(1)"), "{custom}");
        assert!(custom.contains("relay.example"), "{custom}");
        assert!(!custom.contains("SECRETTOKEN"), "{custom}");

        let disabled = p2p_endpoint_summary(
            &P2pOptions::for_listener(P2pRelayMode::Disabled).with_port_mapping(false),
            P2pRole::Listener,
        );
        assert_eq!(disabled.relays, "none");
        assert_eq!(disabled.address_lookup, "none");
        assert!(!disabled.port_mapping);

        let only = p2p_endpoint_summary(
            &P2pOptions::for_listener(P2pRelayMode::Disabled).with_bind_addrs(P2pBindAddrs::Only {
                v4: Some(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    0,
                )),
                v6: None,
            }),
            P2pRole::Listener,
        );
        assert_eq!(only.bind, "only(v4=127.0.0.1:0, v6=none)");
    }
    #[test]
    fn endpoint_summary_hides_peer_relays_and_odd_urls() {
        let ep = iroh::SecretKey::from_bytes(&[43u8; 32]).public();
        let uri = format!("iroh://{ep}?relay=https://peer-relay.example/");
        let derived = P2pOptions::for_endpoint(&uri, None, false).expect("derive");
        assert!(derived.ephemeral && derived.uri_derived_relays);
        let text = p2p_endpoint_summary(&derived, P2pRole::Dialer).to_string();
        assert!(text.contains("relays=peer(1)"), "{text}");
        assert!(!text.contains("peer-relay.example"), "{text}");

        for odd in [
            P2pRelayMode::Custom("https://relay.example/a@b".to_owned()),
            P2pRelayMode::Custom("https://relay.example\\@evil.example/".to_owned()),
        ] {
            let text =
                p2p_endpoint_summary(&P2pOptions::for_listener(odd), P2pRole::Listener).to_string();
            assert!(text.contains(crate::redact::REDACTED), "{text}");
            assert!(!text.contains("relay.example"), "{text}");
            assert!(!text.contains("evil.example"), "{text}");
        }

        assert!(!P2pOptions::for_listener(P2pRelayMode::N0Public).ephemeral);
        assert!(!P2pOptions::for_dialer(P2pRelayMode::N0Public).ephemeral);
        assert!(P2pOptions::for_hint_dialer(P2pRelayMode::N0Public).ephemeral);
    }

    mod discovery_filter {
        use super::*;
        use futures_util::StreamExt as _;
        use iroh::address_lookup::{AddressLookup, EndpointData, EndpointInfo, Item, MemoryLookup};

        fn peer() -> EndpointId {
            SecretKey::from_bytes(&[7u8; 32]).public()
        }

        fn ips(raw: &[&str]) -> Vec<TransportAddr> {
            raw.iter()
                .map(|s| TransportAddr::Ip(s.parse().expect("socket addr")))
                .collect()
        }

        fn relays(raw: &[&str]) -> Vec<TransportAddr> {
            raw.iter()
                .map(|s| TransportAddr::Relay(RelayUrl::from_str(s).expect("relay url")))
                .collect()
        }

        #[derive(Debug)]
        struct StubLookup(Vec<Result<Item, iroh::address_lookup::Error>>);

        impl AddressLookup for StubLookup {
            fn resolve(
                &self,
                _endpoint_id: EndpointId,
            ) -> Option<n0_future::boxed::BoxStream<Result<Item, iroh::address_lookup::Error>>>
            {
                Some(Box::pin(futures_util::stream::iter(self.0.clone())))
            }
        }

        fn service(
            addrs: Vec<TransportAddr>,
            pins: &DnsPinTable,
        ) -> EgressLookupService<MemoryLookup> {
            let memory = MemoryLookup::new();
            memory.add_endpoint_info(EndpointInfo::from_parts(peer(), EndpointData::new(addrs)));
            EgressLookupService {
                inner: memory,
                pins: pins.clone(),
            }
        }

        async fn resolved(svc: &EgressLookupService<MemoryLookup>) -> Vec<TransportAddr> {
            let mut stream = svc.resolve(peer()).expect("stream");
            let mut out = Vec::new();
            while let Some(item) = stream.next().await {
                out.extend(item.expect("item").addrs().cloned());
            }
            out
        }

        fn names(addrs: &[TransportAddr]) -> Vec<String> {
            let mut out: Vec<String> = addrs
                .iter()
                .map(|a| match a {
                    TransportAddr::Ip(s) => s.to_string(),
                    TransportAddr::Relay(u) => u.to_string(),
                    other => format!("{other:?}"),
                })
                .collect();
            out.sort();
            out
        }

        fn all_addrs() -> Vec<TransportAddr> {
            let mut addrs = ips(&[
                "169.254.169.254:1",
                "[64:ff9b::a9fe:a9fe]:1",
                "[2001::1]:1",
                "10.0.0.1:1",
                "127.0.0.1:1",
                "8.8.8.8:1",
            ]);
            addrs.extend(relays(&[
                "https://169.254.169.254/",
                "https://10.0.0.5/",
                "https://localhost/",
                "https://metadata.google.internal/",
                "https://relay.example/",
                "http://evil.localhost/",
                "http://10.0.0.5/",
                "http://127.0.0.1:3340/",
            ]));
            addrs
        }

        #[tokio::test]
        async fn discovered_items_follow_the_private_policy_live() {
            let pins = DnsPinTable::new(&[], false);
            let svc = service(all_addrs(), &pins);
            assert_eq!(
                names(&resolved(&svc).await),
                names(&[ips(&["8.8.8.8:1"]), relays(&["https://relay.example/"]),].concat()),
                "private off keeps only public addresses and relay domains"
            );

            pins.set_default_private(true);
            assert_eq!(
                names(&resolved(&svc).await),
                names(
                    &[
                        ips(&["10.0.0.1:1", "127.0.0.1:1", "8.8.8.8:1"]),
                        relays(&[
                            "https://10.0.0.5/",
                            "https://localhost/",
                            "https://relay.example/",
                            "http://127.0.0.1:3340/",
                        ]),
                    ]
                    .concat()
                ),
                "private on adds LAN and loopback, never Blocked, metadata or cleartext domains"
            );

            pins.set_default_private(false);
            assert_eq!(resolved(&svc).await.len(), 2, "the policy is read per item");
        }

        #[tokio::test]
        async fn an_item_with_nothing_left_is_dropped_and_errors_pass() {
            let pins = DnsPinTable::new(&[], false);
            let svc = service(ips(&["169.254.169.254:1", "[2001::1]:1"]), &pins);
            let mut stream = svc.resolve(peer()).expect("stream");
            assert!(stream.next().await.is_none());

            let stub = StubLookup(vec![
                Err(iroh::address_lookup::Error::from_err(
                    "stub",
                    std::io::Error::other("lookup failed"),
                )),
                Ok(Item::new(
                    EndpointInfo::from_parts(peer(), EndpointData::new(ips(&["8.8.8.8:1"]))),
                    "stub",
                    None,
                )),
            ]);
            let svc = EgressLookupService { inner: stub, pins };
            let mut stream = svc.resolve(peer()).expect("stream");
            assert!(stream.next().await.expect("first").is_err());
            assert!(stream.next().await.expect("second").is_ok());
            assert!(stream.next().await.is_none());

            let unknown = EgressLookupService {
                inner: MemoryLookup::new(),
                pins: DnsPinTable::new(&[], false),
            };
            assert!(unknown.resolve(peer()).is_none());
        }

        #[test]
        fn filtering_keeps_user_data_provenance_and_untouched_items() {
            let user: iroh::address_lookup::UserData = "ud".parse().expect("user data");
            let mut data = EndpointData::new(ips(&["8.8.8.8:1", "10.0.0.1:1"]));
            data.set_user_data(Some(user.clone()));
            let item = Item::new(EndpointInfo::from_parts(peer(), data), "unit_test", Some(5));
            let kept = filter_discovered(item, false).expect("public address remains");
            assert_eq!(kept.provenance(), "unit_test");
            assert_eq!(kept.last_updated(), Some(5));
            assert_eq!(kept.user_data(), Some(user));
            assert_eq!(
                names(&kept.addrs().cloned().collect::<Vec<_>>()),
                ["8.8.8.8:1"]
            );

            let empty = Item::new(
                EndpointInfo::from_parts(peer(), EndpointData::new(Vec::new())),
                "unit_test",
                None,
            );
            assert!(filter_discovered(empty, false).is_some());
        }

        #[tokio::test]
        async fn bound_endpoints_install_only_the_wrapped_lookups() {
            let mut options =
                P2pOptions::for_listener(P2pRelayMode::Disabled).with_port_mapping(false);
            options.publish_pkarr = true;
            options.resolve_pkarr = true;
            let listener = P2pListener::bind_with_options(options, None)
                .await
                .expect("bind listener");
            let services = listener
                .guard()
                .endpoint
                .address_lookup()
                .expect("services");
            let text = format!("{services:?}");
            assert_eq!(services.len(), 3, "{text}");
            assert_eq!(text.matches("EgressLookup").count(), 3, "{text}");
            for bare in ["PkarrPublisher", "PkarrResolver", "DnsAddressLookup"] {
                assert!(!text.contains(bare), "{bare} escaped the wrapper: {text}");
            }
            drop(listener);

            let mut options =
                P2pOptions::for_dialer(P2pRelayMode::Disabled).with_port_mapping(false);
            options.resolve_pkarr = true;
            let dialer = P2pDialer::bind_with_options(options)
                .await
                .expect("bind dialer");
            let services = dialer.guard.endpoint.address_lookup().expect("services");
            let text = format!("{services:?}");
            assert_eq!(services.len(), 2, "{text}");
            assert_eq!(text.matches("EgressLookup").count(), 2, "{text}");
            dialer.close().await;

            let hint =
                P2pDialer::bind_with_options(P2pOptions::for_hint_dialer(P2pRelayMode::Disabled))
                    .await
                    .expect("bind hint dialer");
            assert!(!hint.uses_address_lookup());
            hint.close().await;
        }

        async fn quic_long_header_datagrams(pins: DnsPinTable) -> usize {
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("sink");
            let sink_addr = sink.local_addr().expect("sink addr");
            let target = SecretKey::from_bytes(&[9u8; 32]).public();
            let memory = MemoryLookup::new();
            memory.add_endpoint_info(EndpointInfo::from_parts(
                target,
                EndpointData::new(vec![TransportAddr::Ip(sink_addr)]),
            ));
            let endpoint = Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .secret_key(SecretKey::from_bytes(&[8u8; 32]))
                .portmapper_config(iroh_portmapper_config(false))
                .address_lookup(EgressLookup::new(memory, pins))
                .bind()
                .await
                .expect("bind");
            let seen = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&seen);
            let reader = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, _)) = sink.recv_from(&mut buf).await {
                    if n > 0 && buf[0] & 0x80 == 0x80 {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
            let _ = timeout(
                Duration::from_secs(2),
                endpoint.connect(EndpointAddr::new(target), TENDRIL_P2P_ALPN),
            )
            .await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            while seen.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            reader.abort();
            endpoint.close().await;
            seen.load(Ordering::SeqCst)
        }

        #[tokio::test]
        async fn iroh_sends_nothing_to_a_discovered_private_address_unless_allowed() {
            let denied = quic_long_header_datagrams(DnsPinTable::new(&[], false)).await;
            assert_eq!(denied, 0, "a filtered address must never see a QUIC packet");

            let pins = DnsPinTable::new(&[], false);
            pins.set_default_private(true);
            let allowed = quic_long_header_datagrams(pins).await;
            assert!(
                allowed >= 1,
                "the sink must see the dial once private is allowed"
            );
        }

        #[test]
        fn a_ninth_relay_url_is_refused_before_any_lookup() {
            let ep = peer();
            let eight: Vec<String> = (0..8)
                .map(|i| format!("relay=https://r{i}.invalid/"))
                .collect();
            let uri = format!("iroh://{ep}?{}", eight.join("&"));
            let parsed = parse_p2p_endpoint_filtered(&uri, false).expect("eight relays parse");
            assert_eq!(parsed.relay_urls().count(), 8);

            let nine = format!("{uri}&relay=https://r8.invalid/");
            let err = parse_p2p_endpoint_filtered(&nine, false).expect_err("nine relays");
            assert!(err.to_string().contains("more than 8 relay URLs"), "{err}");

            let repeated = format!("{uri}&relay=https://r0.invalid/");
            assert!(
                parse_p2p_endpoint_filtered(&repeated, false).is_ok(),
                "a repeated URL does not count twice"
            );
        }

        #[tokio::test]
        async fn a_nine_relay_dial_leaves_the_pin_table_untouched() {
            let dialer = P2pDialer::bind_with_options(
                P2pOptions::for_dialer(P2pRelayMode::Disabled).with_port_mapping(false),
            )
            .await
            .expect("bind");
            let before = dialer.pins.snapshot();
            let list: Vec<String> = (0..9)
                .map(|i| format!("relay=https://r{i}.invalid/"))
                .collect();
            let uri = format!("iroh://{}?{}", peer(), list.join("&"));
            let started = std::time::Instant::now();
            let err = dialer.dial(&uri).await.err().expect("refused");
            assert!(err.to_string().contains("more than 8 relay URLs"), "{err}");
            assert!(started.elapsed() < RELAY_DNS_TIMEOUT);
            assert_eq!(dialer.pins.snapshot(), before);
            dialer.close().await;
        }

        #[derive(Debug, Default)]
        struct RecordingLookup(Arc<StdMutex<Vec<EndpointData>>>);

        impl AddressLookup for RecordingLookup {
            fn publish(&self, data: &EndpointData) {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(data.clone());
            }
        }

        #[test]
        fn publish_passes_through_the_wrapper_unchanged() {
            let published = Arc::new(StdMutex::new(Vec::new()));
            let svc = EgressLookupService {
                inner: RecordingLookup(Arc::clone(&published)),
                pins: DnsPinTable::new(&[], false),
            };
            let mut data = EndpointData::new(ips(&["10.0.0.1:1", "169.254.169.254:2"]));
            data.add_relay_url(RelayUrl::from_str("https://relay.example/").expect("relay"));
            svc.publish(&data);
            let seen = published.lock().expect("recorded");
            assert_eq!(*seen, vec![data], "publish is not filtered");
        }

        #[tokio::test]
        async fn the_installed_lookups_read_the_dialers_pin_table() {
            let mut options =
                P2pOptions::for_dialer(P2pRelayMode::Disabled).with_port_mapping(false);
            options.allow_private_addrs = false;
            options.resolve_pkarr = true;
            let dialer = P2pDialer::bind_with_options(options).await.expect("bind");
            let id = dialer.guard.endpoint.id();
            let installed = || -> Vec<DnsPinTable> {
                INSTALLED_LOOKUP_PINS
                    .lock()
                    .expect("registry")
                    .iter()
                    .filter(|(ep, _)| *ep == id)
                    .map(|(_, pins)| pins.clone())
                    .collect()
            };
            assert_eq!(installed().len(), 2, "PkarrResolver and DnsAddressLookup");
            assert!(installed().iter().all(|pins| !pins.default_private()));

            let dialer = dialer.with_allow_private_addrs(true);
            assert!(
                installed().iter().all(|pins| pins.default_private()),
                "with_allow_private_addrs reaches every installed lookup"
            );
            let dialer = dialer.with_allow_private_addrs(false);
            assert!(installed().iter().all(|pins| !pins.default_private()));
            dialer.close().await;
        }

        #[test]
        fn a_ninth_v2_relay_is_invalid() {
            let eight: Vec<String> = (0..8)
                .map(|i| format!("relay=https://r{i}.invalid/"))
                .collect();
            let hint = format!("iroh://v2?{}", eight.join("&"));
            assert_eq!(parse_v2_p2p_relays(&hint).expect("eight").len(), 8);
            assert_eq!(
                parse_v2_p2p_relays(&format!("{hint}&relay=https://r0.invalid/"))
                    .expect("repeat")
                    .len(),
                8
            );
            assert_eq!(
                parse_v2_p2p_relays(&format!("{hint}&relay=https://r8.invalid/")).err(),
                Some(SkipReason::Invalid)
            );
        }

        #[derive(Debug, Clone)]
        struct StubDns(Vec<IpAddr>);

        impl iroh::dns::Resolver for StubDns {
            fn lookup_ipv4(&self, _host: String) -> DnsAnswer<std::net::Ipv4Addr> {
                let ips: Vec<_> = self
                    .0
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                Box::pin(async move { Ok(Box::new(ips.into_iter()) as iroh::dns::BoxIter<_>) })
            }

            fn lookup_ipv6(&self, _host: String) -> DnsAnswer<std::net::Ipv6Addr> {
                let ips: Vec<_> = self
                    .0
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V6(v6) => Some(*v6),
                        IpAddr::V4(_) => None,
                    })
                    .collect();
                Box::pin(async move { Ok(Box::new(ips.into_iter()) as iroh::dns::BoxIter<_>) })
            }

            fn lookup_txt(&self, _host: String) -> DnsAnswer<iroh::dns::TxtRecordData> {
                Box::pin(async { Ok(Box::new(std::iter::empty()) as iroh::dns::BoxIter<_>) })
            }

            fn clear_cache(&self) {}

            fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
                Box::new(self.clone())
            }
        }

        #[tokio::test]
        async fn an_expired_loopback_name_re_resolves_to_loopback_only() {
            let answers: Vec<IpAddr> = ["8.8.8.8", "10.0.0.5", "127.0.0.1"]
                .iter()
                .map(|s| s.parse().expect("ip"))
                .collect();
            let pins = DnsPinTable::new(&[], true);
            let checked_names = vec![
                CheckedRelayHost {
                    host: "relay.localhost".to_owned(),
                    ips: vec!["127.0.0.1".parse().expect("ip")],
                    private_ok: true,
                },
                CheckedRelayHost {
                    host: "relay.example".to_owned(),
                    ips: vec!["8.8.8.8".parse().expect("ip")],
                    private_ok: true,
                },
            ];
            pins.record(checked_names, false).expect("record");
            pins.expire_now("relay.localhost");
            pins.expire_now("relay.example");
            let resolver = iroh::dns::DnsResolver::custom(PinnedDnsResolver {
                pins,
                inner: iroh::dns::DnsResolver::custom(StubDns(answers)),
            });
            let lookup = |host: &'static str| {
                let resolver = resolver.clone();
                async move {
                    resolver
                        .lookup_ipv4(host, Duration::from_secs(1))
                        .await
                        .expect("answer")
                        .collect::<Vec<_>>()
                }
            };
            assert_eq!(
                lookup("relay.localhost").await,
                vec!["127.0.0.1".parse::<IpAddr>().expect("ip")],
                "a loopback name never leaves the host"
            );
            assert_eq!(
                lookup("relay.example").await.len(),
                3,
                "other names keep the recorded private policy"
            );
        }

        #[tokio::test]
        async fn cleartext_relays_must_resolve_to_loopback() {
            let url = vec!["http://evil.localhost:3340/".to_owned()];
            for (answer, ok) in [
                ("10.0.0.5", false),
                ("8.8.8.8", false),
                ("127.0.0.1", true),
                ("::1", true),
            ] {
                let pins = [(
                    "evil.localhost".to_owned(),
                    vec![answer.parse().expect("ip")],
                )];
                for allow_private in [false, true] {
                    let got = check_relay_hosts_pinned(&url, allow_private, &[], &pins).await;
                    if ok && !allow_private {
                        continue;
                    }
                    assert_eq!(
                        got.is_ok(),
                        ok,
                        "answer {answer} allow_private {allow_private}: {got:?}"
                    );
                }
                let trusted = check_relay_hosts_pinned(&url, true, &url, &pins).await;
                assert_eq!(trusted.is_ok(), ok, "trusted, answer {answer}");
            }

            let https = vec!["https://evil.localhost/".to_owned()];
            let pins = [(
                "evil.localhost".to_owned(),
                vec!["8.8.8.8".parse().expect("ip")],
            )];
            assert!(
                check_relay_hosts_pinned(&https, false, &[], &pins)
                    .await
                    .is_ok(),
                "https keeps today's rule"
            );
        }
    }
}

#[cfg(test)]
mod incoming_tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::sync::atomic::AtomicBool;

    const WAIT: Duration = Duration::from_secs(10);
    const SETTLE: Duration = Duration::from_millis(300);

    fn loopback() -> P2pBindAddrs {
        P2pBindAddrs::Only {
            v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            v6: None,
        }
    }

    fn offline(options: P2pOptions) -> P2pOptions {
        options
            .with_port_mapping(false)
            .with_allow_private_addrs(true)
            .with_bind_addrs(loopback())
    }

    async fn listener() -> P2pListener {
        let options = offline(P2pOptions::for_listener(P2pRelayMode::Disabled));
        P2pListener::bind_with_options(options, None)
            .await
            .expect("bind listener")
    }

    async fn dialer() -> P2pDialer {
        let options = offline(P2pOptions::for_dialer(P2pRelayMode::Disabled));
        P2pDialer::bind_with_options(options)
            .await
            .expect("bind dialer")
    }

    /// The first datagrams of `n` connection attempts, caught on a plain socket. Sent to any
    /// endpoint, each starts a connection attempt there.
    async fn first_datagrams(n: u8) -> Vec<Vec<u8>> {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sink");
        let to = sink.local_addr().expect("sink address");
        let source = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .expect("bind address")
            .bind()
            .await
            .expect("bind source");
        let mut caught: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0u8; 2048];
        for seed in 1..=n {
            let id = SecretKey::from_bytes(&[seed; 32]).public();
            let addr = EndpointAddr::from_parts(id, [TransportAddr::Ip(to)]);
            let from = source.clone();
            let attempt = tokio::spawn(async move {
                let _ = from.connect(addr, TENDRIL_P2P_ALPN).await;
            });
            loop {
                let (len, _) = timeout(WAIT, sink.recv_from(&mut buf))
                    .await
                    .expect("a first datagram")
                    .expect("receive");
                // A long header of type Initial, not yet seen.
                let datagram = buf[..len].to_vec();
                if len >= 1200
                    && datagram[0] & 0xf0 == 0xc0
                    && caught.iter().all(|c| c[..32] != datagram[..32])
                {
                    caught.push(datagram);
                    break;
                }
            }
            attempt.abort();
        }
        source.close().await;
        caught
    }

    /// Time the drain task gets to work off what a stopped flood left behind.
    const BACKLOG: Duration = Duration::from_secs(2);

    /// Replays connection attempts to `to` from its own thread until stopped or dropped.
    struct Flood {
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<UdpSocket>>,
    }

    impl Flood {
        fn start(to: SocketAddr, datagrams: Vec<Vec<u8>>) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = Arc::clone(&stop);
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind flood socket");
            let thread = std::thread::spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    for datagram in &datagrams {
                        let _ = socket.send_to(datagram, to);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                socket
            });
            Self {
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Flood {
        /// Stops sending and returns the socket, with whatever was sent back to it.
        fn stop(mut self) -> UdpSocket {
            self.stop.store(true, Ordering::Release);
            let thread = self.thread.take().expect("running");
            thread.join().expect("flood thread")
        }
    }

    impl Drop for Flood {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// No attempt of `flood` still waits at `endpoint`, and none was answered. One look at the
    /// queue, after the task had time to empty it.
    async fn assert_dropped_unanswered(flood: Flood, endpoint: &Endpoint) {
        let socket = flood.stop();
        tokio::time::sleep(BACKLOG).await;
        assert!(
            timeout(SETTLE, endpoint.accept()).await.is_err(),
            "a connection attempt waited in the endpoint's queue"
        );
        socket.set_nonblocking(true).expect("nonblocking");
        assert!(
            socket.recv_from(&mut [0u8; 64]).is_err(),
            "a connection attempt was answered"
        );
    }

    async fn pass(from: &mut dyn PathStream, to: &mut dyn PathStream, byte: u8) {
        from.send_chunk(&[byte; 512]).await.expect("send");
        let mut buf = [0u8; 512];
        let mut got = 0;
        while got < buf.len() {
            let n = timeout(WAIT, to.recv_chunk(&mut buf[got..]))
                .await
                .expect("receive in time")
                .expect("receive");
            assert!(n > 0, "the stream ended");
            got += n;
        }
        assert_eq!(buf, [byte; 512]);
    }

    async fn pass_both_ways(a: &mut dyn PathStream, b: &mut dyn PathStream) {
        for byte in 0..20 {
            pass(a, b, byte).await;
            pass(b, a, byte).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn pair() -> (P2pListener, P2pDialer, Box<dyn PathStream>, P2pStream) {
        let mut listener = listener().await;
        let dialer = dialer().await;
        let endpoint = listener.local_endpoint();
        let (dialed, accepted) = tokio::join!(dialer.dial(&endpoint), listener.accept_p2p_stream());
        (
            listener,
            dialer,
            dialed.expect("dial"),
            accepted.expect("accept"),
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dialer_keeps_no_connection_attempt_and_its_session_works() {
        let attempts = first_datagrams(8).await;
        let (_listener, dialer, mut client, mut host) = pair().await;
        let endpoint = dialer.guard.endpoint.clone();
        let flood = Flood::start(endpoint.bound_sockets()[0], attempts);
        pass_both_ways(client.as_mut(), &mut host).await;
        assert_dropped_unanswered(flood, &endpoint).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_drained_listener_keeps_no_connection_attempt_and_its_session_works() {
        let attempts = first_datagrams(8).await;
        let (listener, _dialer, mut client, mut host) = pair().await;
        let endpoint = listener.guard().endpoint.clone();
        let remaining = listener.drain().await;
        assert!(
            remaining.upgrade().is_some(),
            "the stream keeps the endpoint"
        );
        let flood = Flood::start(endpoint.bound_sockets()[0], attempts);
        pass_both_ways(client.as_mut(), &mut host).await;
        assert_dropped_unanswered(flood, &endpoint).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_listener_keeps_no_connection_attempt_and_its_session_works() {
        let attempts = first_datagrams(8).await;
        let (listener, _dialer, mut client, mut host) = pair().await;
        let endpoint = listener.guard().endpoint.clone();
        drop(listener);
        // The accept loop stops first.
        tokio::time::sleep(SETTLE).await;
        let flood = Flood::start(endpoint.bound_sockets()[0], attempts);
        pass_both_ways(client.as_mut(), &mut host).await;
        assert_dropped_unanswered(flood, &endpoint).await;
    }

    async fn finishes(task: &AbortHandle, endpoint: Option<&Endpoint>) {
        timeout(WAIT, async {
            while !task.is_finished() || endpoint.is_some_and(|e| !e.is_closed()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the task ends");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_task_ends_after_the_last_user_of_its_endpoint() {
        let (listener, dialer, client, host) = pair().await;
        let dialing = dialer.guard.endpoint.clone();
        let dialer_task = dialer.guard.ignoring.get().expect("dialer task").clone();
        let listening = listener.guard().endpoint.clone();
        let remaining = listener.drain().await;
        let listener_task = remaining
            .upgrade()
            .and_then(|guard| guard.ignoring.get().cloned())
            .expect("drained listener task");
        assert!(!dialer_task.is_finished() && !listener_task.is_finished());
        drop((client, host, dialer));
        finishes(&dialer_task, Some(&dialing)).await;
        finishes(&listener_task, Some(&listening)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_task_ends_when_its_guard_is_dropped_outside_a_runtime() {
        let dialer = dialer().await;
        let task = dialer.guard.ignoring.get().expect("dialer task").clone();
        let endpoint = dialer.guard.endpoint.clone();
        std::thread::spawn(move || drop(dialer))
            .join()
            .expect("drop outside the runtime");
        finishes(&task, None).await;
        endpoint.close().await;
    }

    /// Two endpoints that meet over a relay move to a direct path, which then carries the
    /// session without the relay. The path is opened on the existing connection, so the
    /// dialer never has to accept anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dialer_still_gets_a_direct_path() {
        let mut config = iroh_relay::server::ServerConfig::default();
        config.relay = Some(iroh_relay::server::RelayConfig::new(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            0,
        ))));
        let relay = iroh_relay::server::Server::spawn(config)
            .await
            .expect("spawn relay");
        let url = format!("http://{}", relay.http_addr().expect("relay address"));
        let mode = parse_p2p_relay_modes(std::slice::from_ref(&url)).expect("relay mode");
        let mut listener = P2pListener::bind_with_options(
            offline(P2pOptions::for_v2_listener(mode.clone())),
            None,
        )
        .await
        .expect("bind listener");
        let dialer = P2pDialer::bind_with_options(offline(P2pOptions::for_dialer(mode)))
            .await
            .expect("bind dialer");
        let endpoint = listener.local_endpoint();
        assert!(!endpoint.contains("addr="), "relay only: {endpoint}");
        let (dialed, accepted) = tokio::join!(dialer.dial(&endpoint), listener.accept_p2p_stream());
        let mut client = dialed.expect("dial");
        let mut host = accepted.expect("accept");
        let conn = host
            .conn_drop
            .conn
            .lock()
            .expect("conn")
            .clone()
            .expect("open connection");
        timeout(WAIT, async {
            loop {
                pass(client.as_mut(), &mut host, 1).await;
                let direct = conn
                    .paths()
                    .iter()
                    .any(|path| path.is_selected() && path.is_ip());
                if direct {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("a direct path");
        relay.shutdown().await.expect("stop relay");
        pass_both_ways(client.as_mut(), &mut host).await;
    }
}
