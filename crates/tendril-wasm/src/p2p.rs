//! Opt-in browser WebAssembly `iroh` P2P stream dialer (`p2p-iroh` feature).

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex};

use futures_util::lock::Mutex as AsyncMutex;
use iroh::address_lookup::{
    AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData, EndpointInfo,
    Error as LookupError, Item,
};
use iroh::endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream, presets};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, TransportAddr,
};
use n0_future::StreamExt as _;
use n0_future::boxed::BoxStream;
use n0_future::time::{Duration, timeout};
use tendril_core::MAX_FRAME_LEN;
use tendril_core::net::{
    DestClass, classify_destination, is_loopback_host, is_metadata_hostname, is_non_public_ip,
};
use url::Url;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const TENDRIL_P2P_ALPN: &[u8] = b"tendril/p2p/v1";
const P2P_STREAM_MAGIC: u8 = 0x54;
const MAX_OUTER_FRAME_LEN: usize = 2 + MAX_FRAME_LEN;

fn to_js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

const PRIVATE_RELAY_MSG: &str = "private or loopback relay host requires allow_private_addrs";

/// Syntax rules of a relay URL: no control characters, userinfo, query or fragment, an
/// `http(s)` scheme and a host. Policy on the host is [`relay_host_policy`].
fn parse_relay_url_syntax(url_str: &str) -> Result<Url, String> {
    if url_str.chars().any(char::is_control) {
        return Err("iroh relay URL contains control characters".to_owned());
    }
    let trimmed = url_str.trim();
    let parsed = Url::parse(trimmed).map_err(|err| format!("invalid iroh relay URL: {err}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("iroh relay URL userinfo credentials are not permitted".to_owned());
    }
    if parsed.fragment().is_some() || parsed.query().is_some() {
        return Err("iroh relay URL query and fragment are not permitted".to_owned());
    }
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err("unsupported iroh relay URL scheme".to_owned());
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("iroh relay URL is missing a host".to_owned());
    }
    Ok(parsed)
}

/// The IP literal a relay host is, including a dotted-quad name with trailing dots that the URL
/// parser keeps as a domain.
fn relay_host_ip(parsed: &Url) -> Option<IpAddr> {
    match parsed.host()? {
        url::Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
        url::Host::Domain(domain) => domain.trim_end_matches('.').parse().ok(),
    }
}

/// Host rules every relay passes: not the metadata host name, no `Blocked` literal, and
/// cleartext `http://` only toward a loopback host.
fn relay_host_policy(parsed: &Url) -> Result<(), String> {
    if let Some(url::Host::Domain(domain)) = parsed.host()
        && is_metadata_hostname(domain)
    {
        return Err("cloud metadata hostname is not permitted".to_owned());
    }
    if let Some(ip) = relay_host_ip(parsed)
        && classify_destination(ip) == DestClass::Blocked
    {
        return Err(format!("blocked address '{ip}' is not permitted"));
    }
    if parsed.scheme() == "http" && !parsed.host_str().is_some_and(is_loopback_host) {
        return Err(
            "cleartext http:// iroh relay URL is permitted only for loopback hosts".to_owned(),
        );
    }
    Ok(())
}

/// `true` for a relay host that is a non-public literal or a loopback name.
fn relay_host_is_private(parsed: &Url) -> bool {
    match relay_host_ip(parsed) {
        Some(ip) => is_non_public_ip(ip),
        None => parsed.host_str().is_some_and(is_loopback_host),
    }
}

pub(crate) fn validate_iroh_relay_url_wasm(url_str: &str) -> Result<Url, String> {
    let parsed = parse_relay_url_syntax(url_str)?;
    relay_host_policy(&parsed)?;
    Ok(parsed)
}

/// What a dial does with the `relay=` URLs of an `iroh://` endpoint.
#[derive(Clone, Copy)]
enum RelayRule<'a> {
    /// Display parsing: host policy applies, no private-host refusal.
    Display,
    /// A dial of a single target: host policy failures refuse it, and a private or loopback
    /// relay refuses it unless it is one of the configured (trusted) relays.
    Dial(&'a [RelayUrl]),
    /// A hint dial: a relay refused by host policy is dropped, never a failure. The relays left
    /// are reduced to the configured or Default map by [`hint_dial`].
    Hint,
}

impl<'a> RelayRule<'a> {
    fn for_dial(hint: bool, trusted: &'a [RelayUrl]) -> Self {
        if hint {
            Self::Hint
        } else {
            Self::Dial(trusted)
        }
    }
}

/// Appends `url` to `seen` when new, failing once a ninth distinct relay appears.
fn count_relay(seen: &mut Vec<RelayUrl>, url: &RelayUrl) -> Result<(), String> {
    if !seen.contains(url) {
        if seen.len() >= MAX_P2P_RELAY_URLS {
            return Err(format!(
                "iroh endpoint URI must contain at most {MAX_P2P_RELAY_URLS} relay URLs"
            ));
        }
        seen.push(url.clone());
    }
    Ok(())
}

/// Parses an `iroh://<endpoint_id>[?addr=...&relay=...]` URI into an [`EndpointAddr`].
pub fn parse_p2p_endpoint_uri(endpoint: &str) -> Result<EndpointAddr, String> {
    parse_p2p_endpoint_filtered(endpoint, true, RelayRule::Display)
}

fn parse_p2p_endpoint_filtered(
    endpoint: &str,
    allow_private_addrs: bool,
    rule: RelayRule<'_>,
) -> Result<EndpointAddr, String> {
    if endpoint.chars().any(char::is_control) {
        return Err("iroh endpoint contains control characters".to_owned());
    }
    let raw = endpoint
        .strip_prefix("iroh://")
        .ok_or_else(|| "iroh endpoint must use iroh:// scheme".to_owned())?;
    let (id_part, query_part) = raw.split_once('?').unwrap_or((raw, ""));
    let id = EndpointId::from_str(id_part).map_err(|_| "invalid iroh endpoint id".to_owned())?;

    let mut addrs = Vec::new();
    let mut seen_relays = Vec::new();
    if !query_part.is_empty() {
        for pair in query_part.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, val) = pair
                .split_once('=')
                .ok_or_else(|| "invalid iroh query param".to_owned())?;
            match key {
                "addr" => {
                    let sock: SocketAddr = val
                        .parse()
                        .map_err(|err| format!("invalid iroh socket addr: {err}"))?;
                    if classify_destination(sock.ip()) == DestClass::Blocked
                        || (!allow_private_addrs && is_non_public_ip(sock.ip()))
                    {
                        continue;
                    }
                    addrs.push(TransportAddr::Ip(sock));
                }
                "relay" => {
                    let parsed = parse_relay_url_syntax(val)?;
                    let url = RelayUrl::from_str(parsed.as_str())
                        .map_err(|err| format!("invalid iroh relay URL: {err}"))?;
                    count_relay(&mut seen_relays, &url)?;
                    let verdict = relay_host_policy(&parsed);
                    match rule {
                        RelayRule::Hint if verdict.is_err() => continue,
                        RelayRule::Hint => {}
                        RelayRule::Display => verdict?,
                        RelayRule::Dial(trusted) => {
                            verdict?;
                            if !allow_private_addrs
                                && !trusted.contains(&url)
                                && relay_host_is_private(&parsed)
                            {
                                return Err(PRIVATE_RELAY_MSG.to_owned());
                            }
                        }
                    }
                    addrs.push(TransportAddr::Relay(url));
                }
                _ => return Err("unknown iroh endpoint query parameter".to_owned()),
            }
        }
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

/// Parses the `relay=` hints of an `iroh://v2` endpoint. With `hint`, a relay refused by host
/// policy is dropped instead of failing the dial.
fn parse_v2_p2p_relays_wasm(endpoint: &str, hint: bool) -> Result<Vec<RelayUrl>, String> {
    if endpoint.chars().any(char::is_control) {
        return Err("iroh v2 endpoint contains control characters".to_owned());
    }
    if endpoint == "iroh://v2" {
        return Ok(Vec::new());
    }
    let Some(query_part) = endpoint.strip_prefix("iroh://v2?") else {
        return Err("iroh v2 endpoint must start with iroh://v2".to_owned());
    };
    if query_part.is_empty() {
        return Err("empty query in iroh://v2 endpoint".to_owned());
    }
    let mut relays = Vec::new();
    let mut seen_relays = Vec::new();
    for pair in query_part.split('&') {
        if pair.is_empty() {
            return Err("empty query segment in iroh://v2 endpoint".to_owned());
        }
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| "invalid iroh v2 query param".to_owned())?;
        if key != "relay" {
            return Err("unsupported query parameter on iroh://v2 endpoint".to_owned());
        }
        let parsed = parse_relay_url_syntax(val)?;
        let url = RelayUrl::from_str(parsed.as_str())
            .map_err(|err| format!("invalid iroh relay URL: {err}"))?;
        count_relay(&mut seen_relays, &url)?;
        match relay_host_policy(&parsed) {
            Ok(()) if !relays.contains(&url) => relays.push(url),
            Ok(()) => {}
            Err(_) if hint => {}
            Err(err) => return Err(err),
        }
    }
    Ok(relays)
}

/// Validates and parses an `iroh://...` URI into JSON metadata for JS callers.
#[wasm_bindgen]
pub fn parse_p2p_endpoint_json(endpoint: &str) -> Result<String, JsValue> {
    let addr = parse_p2p_endpoint_uri(endpoint).map_err(to_js_err)?;
    let addrs: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
    let relays: Vec<String> = addr.relay_urls().map(ToString::to_string).collect();
    Ok(serde_json::json!({
        "endpoint_id": addr.id.to_string(),
        "addrs": addrs,
        "relays": relays,
    })
    .to_string())
}

/// Bidirectional QUIC stream over `iroh` inside browser WASM (`ws_stream_wasm` relay transport).
#[wasm_bindgen]
pub struct WasmIrohStream {
    endpoint: Endpoint,
    conn: StdMutex<Option<Connection>>,
    send: Arc<AsyncMutex<Option<SendStream>>>,
    recv: Arc<AsyncMutex<Option<RecvStream>>>,
}

const MAX_P2P_RELAY_URLS: usize = 8;
const MAX_P2P_AUTH_TOKEN_BYTES: usize = 4_096;

fn validate_p2p_auth_token_wasm(raw: String) -> Result<Zeroizing<String>, String> {
    let token = Zeroizing::new(raw);
    if token.is_empty() || token.len() > MAX_P2P_AUTH_TOKEN_BYTES {
        return Err("iroh relay auth token length must be within 1..=4096 bytes".to_owned());
    }
    if token.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err("iroh relay auth token contains control characters".to_owned());
    }
    Ok(token)
}

fn build_relay_map_wasm(urls: &[String], auth_token: Option<&str>) -> Result<RelayMap, String> {
    if urls.is_empty() || urls.len() > MAX_P2P_RELAY_URLS {
        return Err(format!(
            "p2pRelayUrls must contain 1..={MAX_P2P_RELAY_URLS} URLs"
        ));
    }
    let mut configs = Vec::with_capacity(urls.len());
    for raw in urls {
        let validated = validate_iroh_relay_url_wasm(raw.trim())?;
        let url = RelayUrl::from_str(validated.as_str())
            .map_err(|e| format!("invalid relay URL: {e}"))?;
        configs.push(RelayConfig::from(url));
    }
    let map = RelayMap::from_iter(configs);
    Ok(match auth_token {
        Some(tok) => map.with_auth_token(tok),
        None => map,
    })
}

/// Wraps an address lookup builder so every resolved item passes the egress rules: direct
/// addresses and relay hosts a peer or the discovery service chose never reach iroh unless they
/// are public. Domain relays are kept; the browser's own network rules govern them.
///
/// It is a builder, not an [`AddressLookup`], so the iroh blanket impl does not apply to it.
struct EgressLookup<B>(B);

impl<B> std::fmt::Debug for EgressLookup<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EgressLookup")
    }
}

impl<B: AddressLookupBuilder> AddressLookupBuilder for EgressLookup<B> {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        Ok(EgressLookupService(self.0.into_address_lookup(endpoint)?))
    }
}

struct EgressLookupService<L>(L);

impl<L> std::fmt::Debug for EgressLookupService<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EgressLookup")
    }
}

impl<L: AddressLookup> AddressLookup for EgressLookupService<L> {
    fn publish(&self, data: &EndpointData) {
        self.0.publish(data);
    }

    fn resolve(&self, endpoint_id: EndpointId) -> Option<BoxStream<Result<Item, LookupError>>> {
        let stream = self.0.resolve(endpoint_id)?;
        Some(Box::pin(stream.filter_map(|res| match res {
            Ok(item) => filter_discovered(&item).map(Ok),
            Err(err) => Some(Err(err)),
        })))
    }
}

/// `true` when a discovered relay may be dialed: it passes the relay host rules, a literal host
/// is public, and `http://` never (no DNS screening can vouch for a cleartext name here).
fn discovered_relay_allowed(url: &RelayUrl) -> bool {
    relay_host_policy(url).is_ok() && url.scheme() == "https" && !relay_host_is_private(url)
}

/// Keeps the public direct addresses and permitted relays of `item`, or `None` when none are
/// left. Custom transports are never kept.
fn filter_discovered(item: &Item) -> Option<Item> {
    let kept: Vec<TransportAddr> = item
        .addrs()
        .filter(|addr| match addr {
            TransportAddr::Ip(sock) => !is_non_public_ip(sock.ip()),
            TransportAddr::Relay(url) => discovered_relay_allowed(url),
            _ => false,
        })
        .cloned()
        .collect();
    if kept.is_empty() {
        return None;
    }
    let mut data = EndpointData::new(kept);
    data.set_user_data(item.user_data());
    Some(Item::new(
        EndpointInfo::from_parts(item.endpoint_id(), data),
        item.provenance(),
        item.last_updated(),
    ))
}

/// The host may open no stream and send no datagram; the dialer uses only its own stream.
fn dialer_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .build()
}

async fn dial_with_relay_mode(
    addr: EndpointAddr,
    relay_mode: RelayMode,
    allow_n0_dns: bool,
    timeout_ms: Option<u32>,
) -> Result<WasmIrohStream, JsValue> {
    let budget = Duration::from_millis(u64::from(timeout_ms.unwrap_or(15_000).clamp(100, 120_000)));
    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(relay_mode)
        .transport_config(dialer_transport_config());
    if allow_n0_dns && addr.relay_urls().next().is_none() {
        builder =
            builder.address_lookup(EgressLookup(iroh::address_lookup::PkarrResolver::n0_dns()));
    }
    let ep = timeout(budget, builder.bind())
        .await
        .map_err(|_| to_js_err("iroh endpoint bind timed out"))?
        .map_err(|e| to_js_err(format!("iroh endpoint bind failed: {e}")))?;

    let dial_res = timeout(budget, async {
        let conn = ep
            .connect(addr, TENDRIL_P2P_ALPN)
            .await
            .map_err(|e| format!("iroh connect failed: {e}"))?;

        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("iroh open_bi failed: {e}"))?;

        // Write a 1-byte stream marker immediately so the peer's accept_bi() resolves.
        send.write_all(&[P2P_STREAM_MAGIC])
            .await
            .map_err(|e| format!("iroh opener write failed: {e}"))?;

        Ok::<_, String>((conn, send, recv))
    })
    .await;

    match dial_res {
        Ok(Ok((conn, send, recv))) => Ok(WasmIrohStream {
            endpoint: ep,
            conn: StdMutex::new(Some(conn)),
            send: Arc::new(AsyncMutex::new(Some(send))),
            recv: Arc::new(AsyncMutex::new(Some(recv))),
        }),
        Ok(Err(msg)) => {
            ep.close().await;
            Err(to_js_err(msg))
        }
        Err(_) => {
            ep.close().await;
            Err(to_js_err("timed out connecting to iroh endpoint"))
        }
    }
}

fn resolve_dial_relay_mode(
    addr: &EndpointAddr,
    relay_url_override: Option<&str>,
) -> Result<(RelayMode, bool), String> {
    if relay_url_override.is_some_and(|raw| raw.chars().any(char::is_control)) {
        return Err("iroh relay URL contains control characters".to_owned());
    }
    if let Some(url_str) = relay_url_override.map(str::trim).filter(|s| !s.is_empty()) {
        let validated = validate_iroh_relay_url_wasm(url_str)?;
        let url = RelayUrl::from_str(validated.as_str())
            .map_err(|e| format!("invalid relay URL: {e}"))?;
        return Ok((RelayMode::Custom(url.into()), false));
    }
    let addr_relays: Vec<RelayConfig> = addr.relay_urls().cloned().map(RelayConfig::from).collect();
    if addr_relays.len() > MAX_P2P_RELAY_URLS {
        return Err(format!(
            "iroh endpoint URI must contain at most {MAX_P2P_RELAY_URLS} relay URLs"
        ));
    }
    if !addr_relays.is_empty() {
        return Ok((RelayMode::Custom(RelayMap::from_iter(addr_relays)), false));
    }
    Ok((RelayMode::Default, true))
}

fn resolve_dial_with_options_relay_mode(
    addr: &EndpointAddr,
    relay_urls_json_opt: Option<&str>,
    auth_token: Option<&str>,
) -> Result<(RelayMode, bool), String> {
    if let Some(json_str) = relay_urls_json_opt {
        let urls: Vec<String> =
            serde_json::from_str(json_str).map_err(|e| format!("invalid relay_urls_json: {e}"))?;
        let map = build_relay_map_wasm(&urls, auth_token)?;
        return Ok((RelayMode::Custom(map), false));
    }
    if auth_token.is_some() {
        return Err(
            "p2pRelayAuthToken requires explicit p2pRelayUrls or relayUrlOverride; refusing to attach bearer token to default n0 or peer URI ?relay= hosts"
                .to_owned(),
        );
    }
    let addr_relays: Vec<RelayConfig> = addr.relay_urls().cloned().map(RelayConfig::from).collect();
    if addr_relays.len() > MAX_P2P_RELAY_URLS {
        return Err(format!(
            "iroh endpoint URI must contain at most {MAX_P2P_RELAY_URLS} relay URLs"
        ));
    }
    if !addr_relays.is_empty() {
        return Ok((RelayMode::Custom(RelayMap::from_iter(addr_relays)), false));
    }
    Ok((RelayMode::Default, true))
}

/// Plans a hint dial (spec `pairing-v1.md` 6.8): no address lookup, and a dial address holding
/// the node id, the `addr=` literals and the hint relays that belong to the configured relay map
/// (the Default map when none is configured), or every relay of that map when none does.
fn hint_dial(addr: &EndpointAddr, configured: Option<RelayMap>) -> (EndpointAddr, RelayMode, bool) {
    let (mode, map) = match configured {
        Some(map) => (RelayMode::Custom(map.clone()), map),
        None => (RelayMode::Default, RelayMode::Default.relay_map()),
    };
    let map_urls: Vec<RelayUrl> = map.urls();
    let mut relays: Vec<RelayUrl> = addr
        .relay_urls()
        .filter(|url| map_urls.contains(url))
        .cloned()
        .collect();
    if relays.is_empty() {
        relays = map_urls;
    }
    let parts = addr
        .ip_addrs()
        .copied()
        .map(TransportAddr::Ip)
        .chain(relays.into_iter().map(TransportAddr::Relay));
    (EndpointAddr::from_parts(addr.id, parts), mode, false)
}

fn resolve_dial(
    addr: EndpointAddr,
    relay_url_override: Option<&str>,
    hint: bool,
) -> Result<(EndpointAddr, RelayMode, bool), String> {
    let (mode, lookup) = resolve_dial_relay_mode(&addr, relay_url_override)?;
    if !hint {
        return Ok((addr, mode, lookup));
    }
    let has_override = relay_url_override.is_some_and(|s| !s.trim().is_empty());
    let configured = match mode {
        RelayMode::Custom(map) if has_override => Some(map),
        _ => None,
    };
    Ok(hint_dial(&addr, configured))
}

fn resolve_dial_with_options(
    addr: EndpointAddr,
    relay_urls_json_opt: Option<&str>,
    auth_token: Option<&str>,
    hint: bool,
) -> Result<(EndpointAddr, RelayMode, bool), String> {
    let (mode, lookup) =
        resolve_dial_with_options_relay_mode(&addr, relay_urls_json_opt, auth_token)?;
    if !hint {
        return Ok((addr, mode, lookup));
    }
    let configured = match mode {
        RelayMode::Custom(map) if relay_urls_json_opt.is_some() => Some(map),
        _ => None,
    };
    Ok(hint_dial(&addr, configured))
}

/// The relays the caller configured for a dial: the single `relayUrlOverride`, if any.
fn trusted_override_relays(relay_url_override: Option<&str>) -> Result<Vec<RelayUrl>, String> {
    if relay_url_override.is_some_and(|raw| raw.chars().any(char::is_control)) {
        return Err("iroh relay URL contains control characters".to_owned());
    }
    let Some(url_str) = relay_url_override.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let validated = validate_iroh_relay_url_wasm(url_str)?;
    let url =
        RelayUrl::from_str(validated.as_str()).map_err(|e| format!("invalid relay URL: {e}"))?;
    Ok(vec![url])
}

/// The relays the caller configured for a dial: every URL of `relay_urls_json`, if any.
fn trusted_json_relays(relay_urls_json_opt: Option<&str>) -> Result<Vec<RelayUrl>, String> {
    let Some(json_str) = relay_urls_json_opt else {
        return Ok(Vec::new());
    };
    let urls: Vec<String> =
        serde_json::from_str(json_str).map_err(|e| format!("invalid relay_urls_json: {e}"))?;
    urls.iter()
        .map(|raw| {
            let validated = validate_iroh_relay_url_wasm(raw.trim())?;
            RelayUrl::from_str(validated.as_str()).map_err(|e| format!("invalid relay URL: {e}"))
        })
        .collect()
}

/// Plans a `dial`: the endpoint is parsed against the configured relays, so an untrusted
/// private relay refuses the dial unless `hint` marks it a hint dial, which drops it instead.
fn plan_dial(
    endpoint: &str,
    relay_url_override: Option<&str>,
    hint: bool,
) -> Result<(EndpointAddr, RelayMode, bool), String> {
    let trusted = trusted_override_relays(relay_url_override)?;
    let addr = parse_p2p_endpoint_filtered(endpoint, false, RelayRule::for_dial(hint, &trusted))?;
    resolve_dial(addr, relay_url_override, hint)
}

/// Plans a `dial_with_options`, with the relays of `relay_urls_json_opt` as the trusted set.
fn plan_dial_with_options(
    endpoint: &str,
    relay_urls_json_opt: Option<&str>,
    auth_token: Option<&str>,
    hint: bool,
) -> Result<(EndpointAddr, RelayMode, bool), String> {
    let trusted = trusted_json_relays(relay_urls_json_opt)?;
    let addr = parse_p2p_endpoint_filtered(endpoint, false, RelayRule::for_dial(hint, &trusted))?;
    resolve_dial_with_options(addr, relay_urls_json_opt, auth_token, hint)
}

fn plan_v2_dial_relays(
    hint_relays: &[RelayUrl],
    relay_urls_json_opt: Option<&str>,
    auth_token: Option<&str>,
    hint: bool,
) -> Result<(RelayMode, Vec<RelayUrl>), String> {
    let (mode, map) = if let Some(json_str) = relay_urls_json_opt {
        let urls: Vec<String> =
            serde_json::from_str(json_str).map_err(|e| format!("invalid relay_urls_json: {e}"))?;
        let map = build_relay_map_wasm(&urls, auth_token)?;
        (RelayMode::Custom(map.clone()), map)
    } else if auth_token.is_some() {
        return Err(
            "p2pRelayAuthToken requires explicit p2pRelayUrls or relayUrlOverride; refusing to attach bearer token to default n0 or peer URI ?relay= hosts"
                .to_owned(),
        );
    } else if hint || hint_relays.is_empty() {
        (RelayMode::Default, RelayMode::Default.relay_map())
    } else {
        if hint_relays.iter().any(|url| relay_host_is_private(url)) {
            return Err(PRIVATE_RELAY_MSG.to_owned());
        }
        let configs: Vec<RelayConfig> =
            hint_relays.iter().cloned().map(RelayConfig::from).collect();
        let map = RelayMap::from_iter(configs);
        (RelayMode::Custom(map.clone()), map)
    };
    let map_urls: Vec<RelayUrl> = map.urls();
    let mut ordered = Vec::with_capacity(map_urls.len());
    for h in hint_relays {
        if map_urls.contains(h) && !ordered.contains(h) {
            ordered.push(h.clone());
        }
    }
    for u in map_urls {
        if !ordered.contains(&u) {
            ordered.push(u);
        }
    }
    if ordered.is_empty() {
        return Err("no relay configured for iroh://v2 dial".to_owned());
    }
    Ok((mode, ordered))
}

#[wasm_bindgen]
impl WasmIrohStream {
    /// Connects a fresh ephemeral `iroh` endpoint to `endpoint` and opens a Tendril tunnel stream.
    /// `hint` marks a URI hint or a stored non-operator route, dialed without address lookup.
    #[wasm_bindgen]
    pub async fn dial(
        endpoint: String,
        relay_url_override: Option<String>,
        timeout_ms: Option<u32>,
        hint: Option<bool>,
    ) -> Result<WasmIrohStream, JsValue> {
        let (addr, relay_mode, allow_n0_dns) = plan_dial(
            &endpoint,
            relay_url_override.as_deref(),
            hint.unwrap_or(false),
        )
        .map_err(to_js_err)?;
        dial_with_relay_mode(addr, relay_mode, allow_n0_dns, timeout_ms).await
    }

    /// Connects an ephemeral `iroh` endpoint with multi-relay `RelayMap` and optional bearer auth token.
    /// `hint` marks a URI hint or a stored non-operator route, dialed without address lookup.
    #[wasm_bindgen]
    pub async fn dial_with_options(
        endpoint: String,
        relay_urls_json_opt: Option<String>,
        auth_token_opt: Option<String>,
        timeout_ms: Option<u32>,
        hint: Option<bool>,
    ) -> Result<WasmIrohStream, JsValue> {
        let token = auth_token_opt
            .map(validate_p2p_auth_token_wasm)
            .transpose()
            .map_err(to_js_err)?;
        let (addr, relay_mode, allow_n0_dns) = plan_dial_with_options(
            &endpoint,
            relay_urls_json_opt.as_deref(),
            token.as_deref().map(String::as_str),
            hint.unwrap_or(false),
        )
        .map_err(to_js_err)?;
        dial_with_relay_mode(addr, relay_mode, allow_n0_dns, timeout_ms).await
    }

    /// Connects a fresh ephemeral `iroh` endpoint per `(epoch_id, relay)` attempt for `iroh://v2`,
    /// trying any hint `?relay=` in the configured `RelayMap` before fallback relays, with no
    /// `Pkarr`/DNS address lookup and no client `EndpointId` reuse across attempts.
    #[wasm_bindgen]
    pub async fn dial_v2(
        endpoint: String,
        target_endpoint_ids_json: String,
        relay_urls_json_opt: Option<String>,
        auth_token_opt: Option<String>,
        timeout_ms: Option<u32>,
        hint: Option<bool>,
    ) -> Result<WasmIrohStream, JsValue> {
        let raw_ids: Vec<String> = serde_json::from_str(&target_endpoint_ids_json)
            .map_err(|e| to_js_err(format!("invalid endpoint_ids JSON: {e}")))?;
        if raw_ids.is_empty() || raw_ids.len() > 2 {
            return Err(to_js_err(
                "iroh://v2 requires 1 or 2 derived target endpoint ids",
            ));
        }
        let mut target_ids = Vec::with_capacity(raw_ids.len());
        for raw in raw_ids {
            let id = EndpointId::from_str(&raw)
                .map_err(|_| to_js_err("invalid derived iroh endpoint id"))?;
            if !target_ids.contains(&id) {
                target_ids.push(id);
            }
        }
        let hint = hint.unwrap_or(false);
        let hint_relays = parse_v2_p2p_relays_wasm(&endpoint, hint).map_err(to_js_err)?;
        let token = auth_token_opt
            .map(validate_p2p_auth_token_wasm)
            .transpose()
            .map_err(to_js_err)?;
        let (relay_mode, relays) = plan_v2_dial_relays(
            &hint_relays,
            relay_urls_json_opt.as_deref(),
            token.as_deref().map(String::as_str),
            hint,
        )
        .map_err(to_js_err)?;

        let budget =
            Duration::from_millis(u64::from(timeout_ms.unwrap_or(15_000).clamp(100, 120_000)));
        let total_attempts = u64::try_from(target_ids.len() * relays.len()).unwrap_or(1);
        let total_ms = u64::try_from(budget.as_millis()).unwrap_or(15_000);
        let per_attempt = Duration::from_millis(
            (total_ms / total_attempts.max(1)).clamp(1500, total_ms.max(1500)),
        );

        let mut active_ep: Option<Endpoint> = None;
        let dial_res = timeout(budget, async {
            let mut last_err = "iroh v2 connect failed".to_owned();
            for ep_id in target_ids {
                for relay in &relays {
                    let ep = match timeout(
                        per_attempt,
                        Endpoint::builder(presets::Minimal)
                            .relay_mode(relay_mode.clone())
                            .transport_config(dialer_transport_config())
                            .bind(),
                    )
                    .await
                    {
                        Ok(Ok(ep)) => ep,
                        Ok(Err(e)) => {
                            last_err = format!("iroh endpoint bind failed: {e}");
                            continue;
                        }
                        Err(_) => {
                            last_err = "iroh endpoint bind timed out".to_owned();
                            continue;
                        }
                    };
                    active_ep = Some(ep.clone());
                    let addr =
                        EndpointAddr::from_parts(ep_id, [TransportAddr::Relay(relay.clone())]);
                    let attempt = timeout(per_attempt, async {
                        let conn = ep
                            .connect(addr, TENDRIL_P2P_ALPN)
                            .await
                            .map_err(|e| format!("iroh connect failed: {e}"))?;
                        let (mut send, recv) = conn
                            .open_bi()
                            .await
                            .map_err(|e| format!("iroh open_bi failed: {e}"))?;
                        send.write_all(&[P2P_STREAM_MAGIC])
                            .await
                            .map_err(|e| format!("iroh opener write failed: {e}"))?;
                        Ok::<_, String>((conn, send, recv))
                    })
                    .await;
                    match attempt {
                        Ok(Ok((conn, send, recv))) => {
                            let _ = active_ep.take();
                            return Ok((ep, conn, send, recv));
                        }
                        Ok(Err(msg)) => {
                            ep.close().await;
                            let _ = active_ep.take();
                            last_err = msg;
                        }
                        Err(_) => {
                            ep.close().await;
                            let _ = active_ep.take();
                            last_err = "timed out connecting to iroh endpoint".to_owned();
                        }
                    }
                }
            }
            Err(last_err)
        })
        .await;

        match dial_res {
            Ok(Ok((ep, conn, send, recv))) => Ok(WasmIrohStream {
                endpoint: ep,
                conn: StdMutex::new(Some(conn)),
                send: Arc::new(AsyncMutex::new(Some(send))),
                recv: Arc::new(AsyncMutex::new(Some(recv))),
            }),
            Ok(Err(msg)) => {
                if let Some(ep) = active_ep.take() {
                    ep.close().await;
                }
                Err(to_js_err(msg))
            }
            Err(_) => {
                if let Some(ep) = active_ep.take() {
                    ep.close().await;
                }
                Err(to_js_err("timed out connecting to iroh endpoint"))
            }
        }
    }

    /// Sends one bounded chunk over the open QUIC stream.
    #[wasm_bindgen]
    pub async fn send_chunk(&self, bytes: Vec<u8>) -> Result<(), JsValue> {
        if bytes.len() > MAX_OUTER_FRAME_LEN {
            return Err(to_js_err(format!(
                "frame length {} exceeds {}",
                bytes.len(),
                MAX_OUTER_FRAME_LEN
            )));
        }
        let mut guard = self.send.lock().await;
        let Some(send) = guard.as_mut() else {
            return Err(to_js_err("iroh stream is closed"));
        };
        send.write_all(&bytes)
            .await
            .map_err(|e| to_js_err(format!("iroh write failed: {e}")))
    }

    /// Reads the next chunk from the QUIC stream, or returns `None` on EOF.
    #[wasm_bindgen]
    pub async fn recv_chunk(&self) -> Result<Option<Vec<u8>>, JsValue> {
        let mut guard = self.recv.lock().await;
        let Some(recv) = guard.as_mut() else {
            return Ok(None);
        };
        let mut buf = vec![0u8; MAX_OUTER_FRAME_LEN];
        match recv.read(&mut buf).await {
            Ok(Some(0)) | Ok(None) => Ok(None),
            Ok(Some(n)) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Err(e) => Err(to_js_err(format!("iroh read failed: {e}"))),
        }
    }

    /// Gracefully finishes the stream when idle and closes the ephemeral `iroh` endpoint.
    #[wasm_bindgen]
    pub async fn close(&self) {
        if let Some(mut sg) = self.send.try_lock()
            && let Some(mut s) = sg.take()
        {
            let _ = s.finish();
            let _ = timeout(Duration::from_millis(200), s.stopped()).await;
        }
        if let Some(conn) = self.conn.lock().ok().and_then(|mut cg| cg.take()) {
            conn.close(0u32.into(), b"closed");
        }
        // Close the endpoint before awaiting send/recv locks so parked I/O futures unblock immediately.
        self.endpoint.close().await;
        if let Some(mut s) = self.send.lock().await.take() {
            let _ = s.finish();
        }
        self.recv.lock().await.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_and_relay_url_errors_never_echo_input() {
        const SECRET: &str = "s3cr3tTok";
        let ep_id = iroh::SecretKey::from_bytes(&[9u8; 32]).public();
        for bad in [
            format!("{SECRET}://{ep_id}"),
            format!("iroh://{SECRET}"),
            format!("iroh://{ep_id}?{SECRET}"),
            format!("iroh://{ep_id}?addr={SECRET}"),
            format!("iroh://{ep_id}?relay=https://[{SECRET}/"),
            format!("iroh://{ep_id}?{SECRET}=1"),
        ] {
            let err = parse_p2p_endpoint_uri(&bad).unwrap_err();
            assert!(!err.contains(SECRET), "{bad}: {err}");
        }
        for bad in [
            format!("ftp{SECRET}://relay.example/"),
            format!("https://[{SECRET}/"),
        ] {
            let err = validate_iroh_relay_url_wasm(&bad).unwrap_err();
            assert!(!err.contains(SECRET), "{bad}: {err}");
            let err = build_relay_map_wasm(std::slice::from_ref(&bad), None).unwrap_err();
            assert!(!err.contains(SECRET), "{bad}: {err}");
            let addr = parse_p2p_endpoint_uri(&format!("iroh://{ep_id}")).unwrap();
            let err = resolve_dial_relay_mode(&addr, Some(&bad)).unwrap_err();
            assert!(!err.contains(SECRET), "{bad}: {err}");
        }
    }

    #[test]
    fn parse_p2p_endpoint_uri_validates_scheme_and_query() {
        let ep_id = iroh::SecretKey::from_bytes(&[9u8; 32]).public();
        let bare = parse_p2p_endpoint_uri(&format!("iroh://{ep_id}")).expect("bare");
        assert_eq!(bare.id, ep_id);
        assert_eq!(bare.ip_addrs().count(), 0);
        assert_eq!(bare.relay_urls().count(), 0);

        let full = parse_p2p_endpoint_uri(&format!(
            "iroh://{ep_id}?addr=[::1]:4433&relay=https://relay.example/"
        ))
        .expect("full");
        assert_eq!(full.id, ep_id);
        assert_eq!(full.ip_addrs().count(), 1);
        assert_eq!(full.relay_urls().count(), 1);

        assert!(parse_p2p_endpoint_uri(&format!("{ep_id}")).is_err());
        assert!(parse_p2p_endpoint_uri(&format!("iroh://{ep_id}?bad=1")).is_err());
    }

    #[test]
    fn validate_iroh_relay_url_and_filtered_endpoint_wasm() {
        assert!(is_loopback_host("my-\u{00e9}.localhost"));
        assert!(!is_loopback_host("my-\u{00e9}-host.org"));
        assert!(validate_iroh_relay_url_wasm("https://relay.example/").is_ok());
        assert!(validate_iroh_relay_url_wasm("http://127.0.0.1:8080/").is_ok());
        assert!(validate_iroh_relay_url_wasm("http://[::1]:8080/").is_ok());
        assert!(validate_iroh_relay_url_wasm("http://evil.example/").is_err());
        assert!(validate_iroh_relay_url_wasm("https://169.254.169.254/").is_err());
        assert!(validate_iroh_relay_url_wasm("https://169.254.169.254./").is_err());
        assert!(validate_iroh_relay_url_wasm("https://169.254.169.254../").is_err());
        assert!(validate_iroh_relay_url_wasm("https://metadata.google.internal./").is_err());
        assert!(validate_iroh_relay_url_wasm("javascript:alert(1)").is_err());
        assert!(validate_iroh_relay_url_wasm("https://user@relay.example/").is_err());
        assert!(validate_iroh_relay_url_wasm("https://relay.example/\n").is_err());

        let ep_id = iroh::SecretKey::from_bytes(&[12u8; 32]).public();
        let uri = format!(
            "iroh://{ep_id}?addr=[::1]:4433&addr=192.168.1.5:4433&addr=169.254.169.254:80&addr=93.184.216.34:4433&relay=https://relay.example/"
        );
        let filtered =
            parse_p2p_endpoint_filtered(&uri, false, RelayRule::Dial(&[])).expect("filtered");
        let addrs: Vec<String> = filtered.ip_addrs().map(ToString::to_string).collect();
        assert_eq!(addrs, vec!["93.184.216.34:4433"]);
        assert_eq!(filtered.relay_urls().count(), 1);

        let priv_allowed =
            parse_p2p_endpoint_filtered(&uri, true, RelayRule::Display).expect("priv allowed");
        let priv_addrs: Vec<String> = priv_allowed.ip_addrs().map(ToString::to_string).collect();
        assert!(!priv_addrs.iter().any(|a| a.starts_with("169.254.")));
        assert!(priv_addrs.contains(&"[::1]:4433".to_owned()));
        assert!(priv_addrs.contains(&"192.168.1.5:4433".to_owned()));
    }

    #[test]
    fn priv01_custom_relay_extraction_and_auth_token_fail_closed() {
        let ep_id = iroh::SecretKey::from_bytes(&[21u8; 32]).public();
        let with_relay = parse_p2p_endpoint_filtered(
            &format!("iroh://{ep_id}?relay=https://custom.relay.example/"),
            false,
            RelayRule::Dial(&[]),
        )
        .expect("with relay");
        let bare =
            parse_p2p_endpoint_filtered(&format!("iroh://{ep_id}"), false, RelayRule::Dial(&[]))
                .expect("bare");

        let expected_url = RelayUrl::from_str("https://custom.relay.example/").unwrap();
        // dial() with ?relay= uses RelayMode::Custom and disables n0 DNS
        let (mode, allow_n0) = resolve_dial_relay_mode(&with_relay, None).expect("custom");
        assert!(!allow_n0);
        match mode {
            RelayMode::Custom(map) => {
                assert_eq!(map.len(), 1);
                assert!(map.get(&expected_url).is_some());
            }
            other => panic!("expected RelayMode::Custom, got {other:?}"),
        }

        // dial() without ?relay= or override uses RelayMode::Default
        let (mode_def, allow_n0_def) = resolve_dial_relay_mode(&bare, None).expect("default");
        assert!(allow_n0_def);
        assert!(matches!(mode_def, RelayMode::Default));

        // dial_with_options() with auth_token and NO explicit relay URLs and NO ?relay= MUST fail closed
        let err = resolve_dial_with_options_relay_mode(&bare, None, Some("secret-bearer"))
            .expect_err("must fail closed");
        assert!(err.contains("refusing to attach bearer token"));

        // dial_with_options() with auth_token and ?relay= only (NO explicit p2pRelayUrls) MUST ALSO fail closed
        let err_relay_only =
            resolve_dial_with_options_relay_mode(&with_relay, None, Some("secret-bearer"))
                .expect_err("must fail closed on ?relay= without explicit p2pRelayUrls");
        assert!(err_relay_only.contains("refusing to attach bearer token"));

        // dial_with_options() with explicit p2pRelayUrls and auth_token ignores ?relay= and binds only trusted URLs
        let trusted_url = RelayUrl::from_str("https://trusted.relay.example/").unwrap();
        let (mode_tok, allow_n0_tok) = resolve_dial_with_options_relay_mode(
            &with_relay,
            Some("[\"https://trusted.relay.example/\"]"),
            Some("secret-bearer"),
        )
        .expect("token with explicit p2pRelayUrls");
        assert!(!allow_n0_tok);
        match mode_tok {
            RelayMode::Custom(map) => {
                assert_eq!(map.len(), 1);
                assert!(map.get(&trusted_url).is_some());
                assert!(map.get(&expected_url).is_none());
            }
            other => panic!("expected RelayMode::Custom, got {other:?}"),
        }

        // dial_with_options() without auth_token and with ?relay= builds Custom RelayMap and disables n0 DNS
        let (mode_no_tok, allow_n0_no_tok) =
            resolve_dial_with_options_relay_mode(&with_relay, None, None).expect("no token");
        assert!(!allow_n0_no_tok);
        assert!(matches!(mode_no_tok, RelayMode::Custom(_)));
    }

    fn sorted_relays(addr: &EndpointAddr) -> Vec<RelayUrl> {
        let mut urls: Vec<RelayUrl> = addr.relay_urls().cloned().collect();
        urls.sort();
        urls
    }

    #[test]
    fn hint_dials_skip_lookup_and_use_the_configured_or_default_relay_map() {
        let ep_id = iroh::SecretKey::from_bytes(&[22u8; 32]).public();
        let parse = |q: &str| {
            parse_p2p_endpoint_filtered(&format!("iroh://{ep_id}{q}"), false, RelayRule::Dial(&[]))
        };
        let mut default_urls: Vec<RelayUrl> = RelayMode::Default.relay_map().urls();
        default_urls.sort();
        assert!(!default_urls.is_empty());
        let bare = parse("?addr=93.184.216.34:4433").unwrap();

        // A bare hint dials the Default relay map with no lookup and keeps its addr= literal.
        let (addr, mode, lookup) = resolve_dial(bare.clone(), None, true).unwrap();
        assert!(!lookup);
        assert!(matches!(mode, RelayMode::Default));
        assert_eq!(sorted_relays(&addr), default_urls);
        assert_eq!(addr.ip_addrs().count(), 1);
        let (addr, mode, lookup) =
            resolve_dial_with_options(bare.clone(), None, None, true).unwrap();
        assert!(!lookup);
        assert!(matches!(mode, RelayMode::Default));
        assert_eq!(sorted_relays(&addr), default_urls);

        // An explicit endpoint keeps the lookup and its own address.
        let (addr, _, lookup) = resolve_dial(bare.clone(), None, false).unwrap();
        assert!(lookup);
        assert_eq!(addr.relay_urls().count(), 0);

        // A hint relay outside the map is dropped; one inside it is kept alone.
        let foreign = parse("?relay=https://foreign.relay.example/").unwrap();
        let (addr, _, lookup) = resolve_dial(foreign, None, true).unwrap();
        assert!(!lookup);
        assert_eq!(sorted_relays(&addr), default_urls);
        let member = parse(&format!("?relay={}", default_urls[0])).unwrap();
        let (addr, _, _) = resolve_dial(member, None, true).unwrap();
        assert_eq!(sorted_relays(&addr), vec![default_urls[0].clone()]);

        // Configured relays replace the Default map, with or without a bearer token.
        let mine = RelayUrl::from_str("https://mine.relay.example/").unwrap();
        let (addr, mode, lookup) =
            resolve_dial(bare.clone(), Some("https://mine.relay.example/"), true).unwrap();
        assert!(!lookup);
        assert!(matches!(mode, RelayMode::Custom(_)));
        assert_eq!(sorted_relays(&addr), vec![mine.clone()]);
        let (addr, mode, lookup) = resolve_dial_with_options(
            bare.clone(),
            Some("[\"https://mine.relay.example/\"]"),
            Some("secret-bearer"),
            true,
        )
        .unwrap();
        assert!(!lookup);
        assert!(matches!(mode, RelayMode::Custom(_)));
        assert_eq!(sorted_relays(&addr), vec![mine]);
        let err = resolve_dial_with_options(bare, None, Some("secret-bearer"), true).unwrap_err();
        assert!(err.contains("refusing to attach bearer token"));
    }

    #[test]
    fn v2_p2p_relays_reject_addr_and_order_configured_hint_first() {
        assert!(
            parse_v2_p2p_relays_wasm("iroh://v2", false)
                .unwrap()
                .is_empty()
        );
        assert!(parse_v2_p2p_relays_wasm("iroh://v2?", false).is_err());
        assert!(parse_v2_p2p_relays_wasm("iroh://v2?addr=93.184.216.34:4433", false).is_err());
        assert!(parse_v2_p2p_relays_wasm("iroh://v2?relay=https://a.example/&&", false).is_err());

        let r1 = RelayUrl::from_str("https://r1.example/").unwrap();
        let r2 = RelayUrl::from_str("https://r2.example/").unwrap();
        let foreign = RelayUrl::from_str("https://foreign.example/").unwrap();
        let (mode, ordered) = plan_v2_dial_relays(
            &[foreign, r2.clone()],
            Some("[\"https://r1.example/\",\"https://r2.example/\"]"),
            Some("tok"),
            true,
        )
        .unwrap();
        assert!(matches!(mode, RelayMode::Custom(_)));
        assert_eq!(ordered, vec![r2, r1]);
        assert!(plan_v2_dial_relays(&[], None, Some("tok"), true).is_err());
    }

    const TEREDO: &str = "[2001::1]:1";
    const NAT64_METADATA: &str = "[64:ff9b::a9fe:a9fe]:1";

    fn ep_id() -> EndpointId {
        iroh::SecretKey::from_bytes(&[31u8; 32]).public()
    }

    fn uri(query: &str) -> String {
        format!("iroh://{}{query}", ep_id())
    }

    fn relay(raw: &str) -> RelayUrl {
        RelayUrl::from_str(raw).expect(raw)
    }

    #[test]
    fn addr_literals_drop_teredo_nat64_metadata_and_private_space() {
        let endpoint = uri(&format!(
            "?addr={TEREDO}&addr={NAT64_METADATA}&addr=[64:ff9b:1::1]:1&addr=10.0.0.1:1&addr=[64:ff9b::a00:1]:1&addr=8.8.8.8:1&addr=[2606:4700::1]:1"
        ));
        let dial = parse_p2p_endpoint_filtered(&endpoint, false, RelayRule::Dial(&[])).unwrap();
        let kept: Vec<String> = dial.ip_addrs().map(ToString::to_string).collect();
        assert_eq!(kept, vec!["8.8.8.8:1", "[2606:4700::1]:1"]);

        let hint = parse_p2p_endpoint_filtered(&endpoint, false, RelayRule::Hint).unwrap();
        assert_eq!(hint.ip_addrs().count(), 2);

        let display = parse_p2p_endpoint_uri(&endpoint).unwrap();
        let shown: Vec<String> = display.ip_addrs().map(ToString::to_string).collect();
        assert!(shown.contains(&"10.0.0.1:1".to_owned()));
        assert!(shown.contains(&"[64:ff9b::a00:1]:1".to_owned()));
        assert!(!shown.iter().any(|a| a == TEREDO || a == NAT64_METADATA));
        assert!(!shown.contains(&"[64:ff9b:1::1]:1".to_owned()));
    }

    #[test]
    fn a_dial_refuses_blocked_and_untrusted_private_relays() {
        let dial = |q: &str, trusted: &[RelayUrl]| {
            parse_p2p_endpoint_filtered(&uri(q), false, RelayRule::Dial(trusted))
        };
        for blocked in [
            "?relay=https://[2001::1]/",
            "?relay=https://[64:ff9b:1::1]/",
            "?relay=https://[64:ff9b::a9fe:a9fe]/",
            "?relay=https://169.254.169.254/",
            "?relay=https://metadata.google.internal/",
        ] {
            assert!(dial(blocked, &[]).is_err(), "{blocked}");
            assert!(dial(blocked, &[relay("https://relay.example/")]).is_err());
        }
        for private in [
            "?relay=https://10.0.0.5/",
            "?relay=https://[fd00::5]/",
            "?relay=https://[64:ff9b::a00:5]/",
            "?relay=https://localhost/",
            "?relay=https://foo.localhost/",
            "?relay=http://foo.localhost:1/",
            "?relay=http://127.0.0.1:3340/",
            "?relay=https://192.0.2.1/",
        ] {
            let err = dial(private, &[]).unwrap_err();
            assert_eq!(
                err, "private or loopback relay host requires allow_private_addrs",
                "{private}"
            );
        }
        assert!(dial("?relay=https://relay.example/", &[]).is_ok());

        let trusted = [relay("https://10.0.0.5/"), relay("http://foo.localhost:1/")];
        assert!(dial("?relay=https://10.0.0.5/", &trusted).is_ok());
        assert!(dial("?relay=http://foo.localhost:1/", &trusted).is_ok());
        assert!(dial("?relay=https://10.0.0.6/", &trusted).is_err());
    }

    #[test]
    fn more_than_eight_distinct_relays_refuse_in_every_mode() {
        let many = |n: usize| {
            let q: Vec<String> = (0..n)
                .map(|i| format!("relay=https://r{i}.example/"))
                .collect();
            uri(&format!("?{}", q.join("&")))
        };
        for rule in [RelayRule::Display, RelayRule::Dial(&[]), RelayRule::Hint] {
            assert!(parse_p2p_endpoint_filtered(&many(8), false, rule).is_ok());
            let err = parse_p2p_endpoint_filtered(&many(9), false, rule).unwrap_err();
            assert!(err.contains("at most 8 relay URLs"), "{err}");
        }
        let dup = uri(&format!(
            "?{}",
            ["relay=https://same.example/"; 20].join("&")
        ));
        assert!(parse_p2p_endpoint_filtered(&dup, false, RelayRule::Dial(&[])).is_ok());
        let v2 = |n: usize| {
            let q: Vec<String> = (0..n)
                .map(|i| format!("relay=https://r{i}.example/"))
                .collect();
            format!("iroh://v2?{}", q.join("&"))
        };
        for hint in [false, true] {
            assert_eq!(parse_v2_p2p_relays_wasm(&v2(8), hint).unwrap().len(), 8);
            assert!(parse_v2_p2p_relays_wasm(&v2(9), hint).is_err());
        }
    }

    #[test]
    fn a_hint_drops_blocked_and_private_relays_and_never_refuses_on_class() {
        let default_urls = {
            let mut urls = RelayMode::Default.relay_map().urls::<Vec<RelayUrl>>();
            urls.sort();
            urls
        };
        for class in [
            "https://10.0.0.5/",
            "https://[2001::1]/",
            "https://169.254.169.254/",
            "https://metadata.google.internal/",
            "http://foo.localhost:1/",
            "http://relay.example/",
            "https://localhost/",
        ] {
            let (addr, mode, lookup) =
                plan_dial(&uri(&format!("?addr=8.8.8.8:1&relay={class}")), None, true)
                    .unwrap_or_else(|err| panic!("{class}: {err}"));
            assert!(!lookup && matches!(mode, RelayMode::Default), "{class}");
            assert_eq!(sorted_relays(&addr), default_urls, "{class}");
            assert_eq!(addr.ip_addrs().count(), 1, "{class}");
            let (addr, ..) =
                plan_dial_with_options(&uri(&format!("?relay={class}")), None, None, true)
                    .unwrap_or_else(|err| panic!("{class}: {err}"));
            assert_eq!(sorted_relays(&addr), default_urls, "{class}");
        }
        let (addr, ..) = plan_dial(
            &uri(&format!(
                "?relay=https://10.0.0.5/&relay={}",
                default_urls[0]
            )),
            None,
            true,
        )
        .unwrap();
        assert_eq!(sorted_relays(&addr), vec![default_urls[0].clone()]);

        let (addr, mode, _) = plan_dial(
            &uri("?relay=https://10.0.0.5/"),
            Some("https://mine.relay.example/"),
            true,
        )
        .unwrap();
        assert!(matches!(mode, RelayMode::Custom(_)));
        assert_eq!(
            sorted_relays(&addr),
            vec![relay("https://mine.relay.example/")]
        );

        for bad in [
            "?relay=ftp://relay.example/",
            "?relay=https://user@relay.example/",
            "?relay=https://relay.example/?q=1",
            "?relay=not a url",
            "?bogus=1",
        ] {
            assert!(plan_dial(&uri(bad), None, true).is_err(), "{bad}");
        }
        assert!(plan_dial(&uri("?addr=[2001::1]:1"), None, true).is_ok());
    }

    #[test]
    fn dial_plans_trust_only_the_configured_relays() {
        let private = uri("?relay=https://10.0.0.5/");
        assert!(plan_dial(&private, None, false).is_err());
        assert!(plan_dial(&private, Some("https://other.example/"), false).is_err());
        let (addr, mode, lookup) = plan_dial(&private, Some("https://10.0.0.5/"), false).unwrap();
        assert!(!lookup && matches!(mode, RelayMode::Custom(_)));
        assert_eq!(sorted_relays(&addr), vec![relay("https://10.0.0.5/")]);

        assert!(plan_dial_with_options(&private, None, None, false).is_err());
        assert!(
            plan_dial_with_options(&private, Some(r#"["https://other.example/"]"#), None, false)
                .is_err()
        );
        let (addr, ..) =
            plan_dial_with_options(&private, Some(r#"["https://10.0.0.5/"]"#), None, false)
                .unwrap();
        assert_eq!(sorted_relays(&addr), vec![relay("https://10.0.0.5/")]);
        assert!(
            plan_dial_with_options(
                &uri("?relay=https://[2001::1]/"),
                Some(r#"["https://[2001::1]/"]"#),
                None,
                false
            )
            .is_err()
        );
        let err = plan_dial(&private, None, false).unwrap_err();
        assert!(!err.contains("10.0.0.5"), "{err}");
    }

    #[test]
    fn v2_dial_planning_refuses_untrusted_private_relays_but_never_for_a_hint() {
        let plan = |endpoint: &str, json: Option<&str>, hint: bool| {
            let relays = parse_v2_p2p_relays_wasm(endpoint, hint)?;
            plan_v2_dial_relays(&relays, json, None, hint)
        };
        for private in [
            "iroh://v2?relay=https://10.0.0.5/",
            "iroh://v2?relay=http://foo.localhost:1/",
            "iroh://v2?relay=https://localhost/",
            "iroh://v2?relay=https://[64:ff9b::a00:5]/",
        ] {
            let err = plan(private, None, false).unwrap_err();
            assert_eq!(
                err, "private or loopback relay host requires allow_private_addrs",
                "{private}"
            );
        }
        for blocked in [
            "iroh://v2?relay=https://[2001::1]/",
            "iroh://v2?relay=https://169.254.169.254/",
            "iroh://v2?relay=https://[64:ff9b::a9fe:a9fe]/",
        ] {
            assert!(plan(blocked, None, false).is_err(), "{blocked}");
            assert!(
                plan(blocked, Some(r#"["https://relay.example/"]"#), false).is_err(),
                "{blocked}"
            );
        }
        let (mode, ordered) = plan(
            "iroh://v2?relay=http://foo.localhost:1/",
            Some(r#"["http://foo.localhost:1/"]"#),
            false,
        )
        .unwrap();
        assert!(matches!(mode, RelayMode::Custom(_)));
        assert_eq!(ordered, vec![relay("http://foo.localhost:1/")]);
        let (_, ordered) = plan(
            "iroh://v2?relay=https://10.0.0.5/",
            Some(r#"["https://relay.example/"]"#),
            false,
        )
        .unwrap();
        assert_eq!(ordered, vec![relay("https://relay.example/")]);

        let default_urls = RelayMode::Default.relay_map().urls::<Vec<RelayUrl>>();
        for class in [
            "https://10.0.0.5/",
            "http://foo.localhost:1/",
            "https://[2001::1]/",
            "https://169.254.169.254/",
            "https://metadata.google.internal/",
            "http://relay.example/",
        ] {
            let (mode, ordered) = plan(&format!("iroh://v2?relay={class}"), None, true)
                .unwrap_or_else(|err| panic!("{class}: {err}"));
            assert!(matches!(mode, RelayMode::Default), "{class}");
            assert_eq!(ordered.len(), default_urls.len(), "{class}");
            assert!(ordered.iter().all(|u| default_urls.contains(u)), "{class}");
        }
        assert!(
            plan(
                "iroh://v2?relay=https://10.0.0.5/",
                Some(r#"["https://relay.example/"]"#),
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn wasm_decisions_equal_the_core_classifier() {
        let table = [
            "8.8.8.8",
            "93.184.216.34",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "0.1.2.3",
            "::1",
            "fd00::5",
            "fe80::1",
            "fec0::1",
            "2001::1",
            "2001:db8::1",
            "2001:4860::1",
            "2606:4700::1",
            "64:ff9b::808:808",
            "64:ff9b::a00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2002:0808:0808::1",
            "::ffff:127.0.0.1",
            "::ffff:0:a9fe:a9fe",
            "::a9fe:a9fe",
            "100::1",
        ];
        for raw in table {
            let ip: IpAddr = raw.parse().unwrap();
            let host = match ip {
                IpAddr::V4(_) => raw.to_owned(),
                IpAddr::V6(_) => format!("[{raw}]"),
            };
            let blocked = classify_destination(ip) == DestClass::Blocked;
            let non_public = is_non_public_ip(ip);

            let relay_url = format!("https://{host}/");
            let displayed = parse_p2p_endpoint_uri(&uri(&format!("?relay={relay_url}")));
            assert_eq!(displayed.is_err(), blocked, "display relay {raw}");
            let policy = validate_iroh_relay_url_wasm(&relay_url);
            assert_eq!(policy.is_err(), blocked, "relay policy {raw}");
            if let Ok(parsed) = policy {
                assert_eq!(relay_host_is_private(&parsed), non_public, "private {raw}");
                let dial = parse_p2p_endpoint_filtered(
                    &uri(&format!("?relay={relay_url}")),
                    false,
                    RelayRule::Dial(&[]),
                );
                assert_eq!(dial.is_err(), non_public, "dial relay {raw}");
            }

            let addr = uri(&format!("?addr={host}:1"));
            let kept = parse_p2p_endpoint_filtered(&addr, false, RelayRule::Dial(&[]))
                .unwrap()
                .ip_addrs()
                .count();
            assert_eq!(kept == 1, !non_public, "addr dial {raw}");
            let shown = parse_p2p_endpoint_uri(&addr).unwrap().ip_addrs().count();
            assert_eq!(shown == 1, !blocked, "addr display {raw}");
        }
    }

    #[test]
    fn a_hint_dial_keeps_only_public_addr_literals() {
        let (addr, ..) = plan_dial(&uri("?addr=10.0.0.1:1&addr=8.8.8.8:1"), None, true).unwrap();
        let kept: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
        assert_eq!(kept, vec!["8.8.8.8:1"]);
    }

    #[test]
    fn display_parsing_keeps_private_relays_and_refuses_blocked_ones() {
        let shown = parse_p2p_endpoint_uri(&uri("?relay=https://10.0.0.5/")).unwrap();
        assert_eq!(sorted_relays(&shown), vec![relay("https://10.0.0.5/")]);
        assert!(parse_p2p_endpoint_uri(&uri("?relay=https://[2001::1]/")).is_err());
    }

    fn lookup_item(addrs: Vec<TransportAddr>) -> Item {
        let data = EndpointData::new(addrs).with_user_data("tag".parse().unwrap());
        Item::new(EndpointInfo::from_parts(ep_id(), data), "test", Some(7))
    }

    #[test]
    fn discovered_items_keep_only_public_addresses_and_https_relays() {
        let ip = |s: &str| TransportAddr::Ip(s.parse().unwrap());
        let rl = |s: &str| TransportAddr::Relay(relay(s));
        let item = lookup_item(vec![
            ip("169.254.169.254:1"),
            ip("[64:ff9b::a9fe:a9fe]:1"),
            ip("[2001::1]:1"),
            ip("10.0.0.1:1"),
            ip("127.0.0.1:1"),
            ip("8.8.8.8:1"),
            rl("https://169.254.169.254/"),
            rl("https://10.0.0.5/"),
            rl("https://localhost/"),
            rl("https://foo.localhost/"),
            rl("https://metadata.google.internal/"),
            rl("http://relay.example/"),
            rl("http://evil.localhost:3340/"),
            rl("http://127.0.0.1:3340/"),
            rl("https://relay.example/"),
        ]);
        let kept = filter_discovered(&item).expect("some kept");
        let addrs: Vec<TransportAddr> = kept.addrs().cloned().collect();
        assert_eq!(addrs.len(), 2, "{addrs:?}");
        assert!(addrs.contains(&ip("8.8.8.8:1")));
        assert!(addrs.contains(&rl("https://relay.example/")));
        assert_eq!(kept.endpoint_id(), ep_id());
        assert_eq!(kept.provenance(), "test");
        assert_eq!(kept.last_updated(), Some(7));
        assert_eq!(kept.user_data(), item.user_data());

        let none = lookup_item(vec![ip("10.0.0.1:1"), rl("https://10.0.0.5/")]);
        assert!(filter_discovered(&none).is_none());
    }

    #[test]
    fn egress_lookup_service_filters_resolved_streams() {
        use iroh::address_lookup::MemoryLookup;
        let memory = MemoryLookup::new();
        let id = ep_id();
        memory.add_endpoint_info(EndpointInfo::from_parts(
            id,
            EndpointData::new(vec![
                TransportAddr::Ip("10.0.0.1:1".parse().unwrap()),
                TransportAddr::Ip("8.8.8.8:1".parse().unwrap()),
            ]),
        ));
        let service = EgressLookupService(memory);
        assert_eq!(format!("{service:?}"), "EgressLookup");
        let mut stream = service.resolve(id).expect("stream");
        let item = n0_future::future::block_on(stream.next())
            .expect("an item")
            .expect("not an error");
        let kept: Vec<String> = item.ip_addrs().map(ToString::to_string).collect();
        assert_eq!(kept, vec!["8.8.8.8:1"]);
        assert!(n0_future::future::block_on(stream.next()).is_none());

        let other = iroh::SecretKey::from_bytes(&[32u8; 32]).public();
        let memory = MemoryLookup::new();
        memory.add_endpoint_info(EndpointInfo::from_parts(
            other,
            EndpointData::new(vec![TransportAddr::Ip("127.0.0.1:1".parse().unwrap())]),
        ));
        let service = EgressLookupService(memory);
        let mut stream = service.resolve(other).expect("stream");
        assert!(n0_future::future::block_on(stream.next()).is_none());
        assert_eq!(
            format!("{:?}", EgressLookup(MemoryLookup::new())),
            "EgressLookup"
        );
    }
}
