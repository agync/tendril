//! Standalone Tendril v1 and v2 WebSocket ciphertext relay binary.

use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use tendril_core::crypto::{b64url_decode_array, is_valid_ed25519_public_key};
use tendril_core::relay_auth::validate_relay_auth_secret;
use tendril_core::v2::canonical_relay_host;
use tendril_relay::server::{MAX_AUTH_SECRET_FILE_BYTES, read_private_file};
use tendril_relay::{
    ClusterConfig, ClusterPeer, ClusterTlsConfig, IpCidr, MeetingTicketConfig, RelayAuthScope,
    RelayConfig, RelayServer, TrustedProxyHeader,
};
use zeroize::Zeroizing;

const MAX_ALLOW_MAILBOXES_FILE_BYTES: usize = 1024 * 1024;
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8443";
const DEFAULT_RELAY_HOST: &str = "localhost";
/// The header each platform's proxy sets to the client address, keyed by the variable that
/// identifies the platform.
const PLATFORM_CLIENT_IP_HEADERS: &[(&str, &str)] = &[
    ("RAILWAY_PUBLIC_DOMAIN", "X-Real-IP"),
    ("RENDER_EXTERNAL_HOSTNAME", "CF-Connecting-IP"),
    ("FLY_APP_NAME", "Fly-Client-IP"),
];
const PLATFORM_HOST_ENVS: &[&str] = &[
    "RAILWAY_PUBLIC_DOMAIN",
    "RENDER_EXTERNAL_HOSTNAME",
    "KOYEB_PUBLIC_DOMAIN",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliAuthScope {
    All,
    RegisterOnly,
}

impl From<CliAuthScope> for RelayAuthScope {
    fn from(value: CliAuthScope) -> Self {
        match value {
            CliAuthScope::All => Self::All,
            CliAuthScope::RegisterOnly => Self::RegisterOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliTrustedProxyHeader {
    Xff,
    Forwarded,
}

impl From<CliTrustedProxyHeader> for TrustedProxyHeader {
    fn from(value: CliTrustedProxyHeader) -> Self {
        match value {
            CliTrustedProxyHeader::Xff => Self::Xff,
            CliTrustedProxyHeader::Forwarded => Self::Forwarded,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "tendril-relay",
    about = "Stateless Tendril v1/v2 WebSocket ciphertext relay"
)]
struct Args {
    /// Listen socket address (falls back to TENDRIL_RELAY_LISTEN, 0.0.0.0:$PORT, or 127.0.0.1:8443).
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Canonical relay host name (falls back to TENDRIL_RELAY_HOST, PaaS host env vars, or localhost).
    #[arg(long)]
    host: Option<String>,
    #[arg(long, default_value_t = 8)]
    max_pending: usize,
    #[arg(long, default_value_t = 4096)]
    max_connections: usize,
    #[arg(long, default_value_t = 1024)]
    max_mailboxes: usize,
    #[arg(long, default_value_t = 300)]
    idle_secs: u64,
    #[arg(long, default_value_t = 15)]
    accept_timeout_secs: u64,
    /// Longest wait to forward one frame to a slow receiver before the stream ends (1..=120).
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=120))]
    write_timeout_secs: u64,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<IpCidr>,
    #[arg(long = "trusted-proxy-header", value_enum, default_value_t = CliTrustedProxyHeader::Xff)]
    trusted_proxy_header: CliTrustedProxyHeader,
    /// Sockets one client address may hold at once (falls back to TENDRIL_RELAY_MAX_CONNS_PER_IP,
    /// or 64). With admission on, admitted register and standby sockets do not count.
    #[arg(long = "max-conns-per-ip")]
    max_conns_per_ip: Option<NonZeroUsize>,
    /// Request header a proxy sets to the client address (falls back to
    /// TENDRIL_RELAY_CLIENT_IP_HEADER, then to the header of a detected Fly, Render or Railway
    /// unless --trusted-proxy is set). `none` turns it off.
    #[arg(long = "client-ip-header")]
    client_ip_header: Option<String>,
    #[arg(long = "allow-mailbox", allow_hyphen_values = true)]
    allow_mailboxes: Vec<String>,
    #[arg(long = "allow-mailboxes-file")]
    allow_mailboxes_file: Option<PathBuf>,
    #[arg(long = "auth-secret-file")]
    auth_secret_file: Option<PathBuf>,
    #[arg(long = "issuer-pub", allow_hyphen_values = true)]
    issuer_pubs: Vec<String>,
    #[arg(long = "auth-scope", value_enum)]
    auth_scope: Option<CliAuthScope>,
    /// Accept delegated meeting tickets (needs an allowlist; see docs/usage/relay-hosting.md).
    #[arg(long = "delegated-meeting-tickets")]
    delegated_meeting_tickets: bool,
    /// Longest delegated ticket lifetime in seconds (1140..=86400, default 1200).
    #[arg(long = "max-meeting-ttl")]
    max_meeting_ttl: Option<u64>,
    /// Live delegated registrations and streams per issuer (default 12).
    #[arg(long = "meeting-issuer-live-quota")]
    meeting_issuer_live_quota: Option<usize>,
    /// Delegated admissions and claimed streams per issuer in any rolling 900 s (default 16).
    #[arg(long = "meeting-issuer-window-admits")]
    meeting_issuer_window_admits: Option<usize>,
    /// Graceful drain window on SIGTERM/SIGINT in seconds (0..=300, default 10).
    #[arg(long = "drain-grace-secs", default_value_t = 10, value_parser = clap::value_parser!(u64).range(0..=300))]
    drain_grace_secs: u64,
    /// Stable node identifier in an mTLS HA mesh (falls back to TENDRIL_RELAY_CLUSTER_NODE_ID).
    #[arg(long = "cluster-node-id")]
    cluster_node_id: Option<String>,
    /// Mesh mTLS listen socket address (falls back to TENDRIL_RELAY_CLUSTER_LISTEN).
    #[arg(long = "cluster-listen")]
    cluster_listen: Option<SocketAddr>,
    /// Advertised mesh socket address (falls back to TENDRIL_RELAY_CLUSTER_ADVERTISE).
    #[arg(long = "cluster-advertise")]
    cluster_advertise: Option<SocketAddr>,
    /// Repeatable peer entry `id=ip:port` (falls back to comma-separated TENDRIL_RELAY_CLUSTER_PEERS).
    #[arg(long = "cluster-peer")]
    cluster_peers: Vec<String>,
    /// PEM CA bundle verifying mesh peer certificates (falls back to TENDRIL_RELAY_CLUSTER_CA_CERT).
    #[arg(long = "cluster-ca-cert")]
    cluster_ca_cert: Option<PathBuf>,
    /// PEM certificate chain for this mesh node (falls back to TENDRIL_RELAY_CLUSTER_CERT).
    #[arg(long = "cluster-cert")]
    cluster_cert: Option<PathBuf>,
    /// PEM private key for this mesh node, mode 0600 (falls back to TENDRIL_RELAY_CLUSTER_KEY).
    #[arg(long = "cluster-key")]
    cluster_key: Option<PathBuf>,
}

fn decode_ed25519_key(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let bytes = b64url_decode_array::<32>(trimmed)
        .map_err(|err| format!("invalid {label} base64url 32-byte key: {err}"))?;
    if !is_valid_ed25519_public_key(&bytes) {
        return Err(format!("invalid Ed25519 public key in {label}"));
    }
    Ok(bytes)
}

/// Option 1A default: `register-only` when a mailbox allowlist is the only admission control.
fn default_auth_scope(allowlist_only: bool) -> RelayAuthScope {
    if allowlist_only {
        RelayAuthScope::RegisterOnly
    } else {
        RelayAuthScope::All
    }
}

fn parse_allow_mailboxes_file(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat allow-mailboxes-file: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("allow-mailboxes-file must not be a symlink".to_owned());
    }
    if !meta.file_type().is_file() {
        return Err("allow-mailboxes-file must be a regular file".to_owned());
    }
    if meta.len() > MAX_ALLOW_MAILBOXES_FILE_BYTES as u64 {
        return Err(format!(
            "allow-mailboxes-file exceeds maximum size of {MAX_ALLOW_MAILBOXES_FILE_BYTES} bytes"
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|err| format!("failed to open allow-mailboxes-file: {err}"))?;
    let mut raw = Vec::new();
    file.take((MAX_ALLOW_MAILBOXES_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed to read allow-mailboxes-file: {err}"))?;
    if raw.len() > MAX_ALLOW_MAILBOXES_FILE_BYTES {
        return Err(format!(
            "allow-mailboxes-file exceeds maximum size of {MAX_ALLOW_MAILBOXES_FILE_BYTES} bytes"
        ));
    }
    let contents = String::from_utf8(raw)
        .map_err(|err| format!("allow-mailboxes-file must be valid UTF-8: {err}"))?;
    let mut keys = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let key = decode_ed25519_key(trimmed, &format!("allow-mailboxes-file line {}", idx + 1))?;
        keys.push(key);
    }
    if keys.is_empty() {
        return Err("allow-mailboxes-file must contain at least one mailbox key".to_owned());
    }
    Ok(keys)
}

fn validate_secret_bytes(
    secret: Zeroizing<Vec<u8>>,
    source: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if secret.is_empty() {
        return Err(format!("{source} must not be empty"));
    }
    if secret.last().is_some_and(u8::is_ascii_whitespace) {
        return Err(format!("{source} must not have trailing whitespace"));
    }
    validate_relay_auth_secret(&secret).map_err(|err| format!("{source} length invalid: {err}"))?;
    Ok(secret)
}

fn load_auth_secret(file: Option<&Path>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if let Some(path) = file {
        let bytes = read_private_file(path, MAX_AUTH_SECRET_FILE_BYTES, "auth-secret-file")?;
        return validate_secret_bytes(bytes, "auth-secret-file").map(Some);
    }
    match std::env::var("TENDRIL_RELAY_AUTH_SECRET") {
        Ok(val) => {
            let val = Zeroizing::new(val);
            let bytes = Zeroizing::new(val.as_bytes().to_vec());
            validate_secret_bytes(bytes, "TENDRIL_RELAY_AUTH_SECRET").map(Some)
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("TENDRIL_RELAY_AUTH_SECRET must be valid UTF-8".to_owned())
        }
    }
}

fn read_env_var(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(val) => Ok(Some(val)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8")),
    }
}

fn resolve_listen_addr<F>(
    cli_listen: Option<SocketAddr>,
    mut get_env: F,
) -> Result<SocketAddr, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    if let Some(addr) = cli_listen {
        return Ok(addr);
    }
    if let Some(raw) = get_env("TENDRIL_RELAY_LISTEN")? {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("TENDRIL_RELAY_LISTEN must not be empty".to_owned());
        }
        return trimmed
            .parse::<SocketAddr>()
            .map_err(|err| format!("invalid TENDRIL_RELAY_LISTEN '{trimmed}': {err}"));
    }
    if let Some(raw_port) = get_env("PORT")? {
        let trimmed = raw_port.trim();
        if !trimmed.is_empty() {
            let port: u16 = trimmed
                .parse()
                .map_err(|err| format!("invalid PORT '{trimmed}': {err}"))?;
            if port == 0 {
                return Err("PORT must be in 1..=65535".to_owned());
            }
            return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
        }
    }
    Ok(DEFAULT_LISTEN_ADDR
        .parse()
        .expect("default listen address parses"))
}

fn resolve_relay_host<F>(cli_host: Option<String>, mut get_env: F) -> Result<String, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let candidate = if let Some(host) = cli_host {
        host
    } else if let Some(raw) = get_env("TENDRIL_RELAY_HOST")? {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("TENDRIL_RELAY_HOST must not be empty".to_owned());
        }
        trimmed.to_owned()
    } else {
        let mut detected = None;
        for name in PLATFORM_HOST_ENVS {
            if let Some(raw) = get_env(name)? {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    detected = Some(trimmed.to_owned());
                    break;
                }
            }
        }
        if detected.is_none()
            && let Some(raw) = get_env("FLY_APP_NAME")?
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                detected = Some(format!("{trimmed}.fly.dev"));
            }
        }
        detected.unwrap_or_else(|| DEFAULT_RELAY_HOST.to_owned())
    };
    canonical_relay_host(&candidate)
        .map_err(|err| format!("invalid relay host '{candidate}': {err}"))
}

fn resolve_max_conns_per_ip<F>(
    cli_cap: Option<NonZeroUsize>,
    mut get_env: F,
) -> Result<usize, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    if let Some(cap) = cli_cap {
        return Ok(cap.get());
    }
    let Some(raw) = get_env("TENDRIL_RELAY_MAX_CONNS_PER_IP")? else {
        return Ok(RelayConfig::default().max_active_per_ip);
    };
    raw.trim()
        .parse::<NonZeroUsize>()
        .map(NonZeroUsize::get)
        .map_err(|err| format!("invalid TENDRIL_RELAY_MAX_CONNS_PER_IP '{raw}': {err}"))
}

fn resolve_client_ip_header<F>(
    cli_header: Option<String>,
    has_trusted_proxy: bool,
    mut get_env: F,
) -> Result<Option<String>, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let explicit = match cli_header {
        Some(header) => Some(header),
        None => get_env("TENDRIL_RELAY_CLIENT_IP_HEADER")?,
    };
    if let Some(raw) = explicit {
        let name = raw.trim();
        if name.is_empty() {
            return Err("the client address header name must not be empty".to_owned());
        }
        return Ok((!name.eq_ignore_ascii_case("none")).then(|| name.to_owned()));
    }
    if !has_trusted_proxy {
        for (platform_env, header) in PLATFORM_CLIENT_IP_HEADERS {
            if get_env(platform_env)?.is_some_and(|value| !value.trim().is_empty()) {
                return Ok(Some((*header).to_owned()));
            }
        }
    }
    Ok(None)
}

fn build_relay_config_with_env<F>(
    args: Args,
    auth_secret: Option<Zeroizing<Vec<u8>>>,
    mut get_env: F,
) -> Result<RelayConfig, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let meeting_args = MeetingArgs {
        enabled: args.delegated_meeting_tickets,
        max_ttl_secs: args.max_meeting_ttl,
        live_quota: args.meeting_issuer_live_quota,
        window_admits: args.meeting_issuer_window_admits,
    };
    let listen_addr = resolve_listen_addr(args.listen, &mut get_env)?;
    let host = resolve_relay_host(args.host, &mut get_env)?;
    let max_active_per_ip = resolve_max_conns_per_ip(args.max_conns_per_ip, &mut get_env)?;
    let client_ip_header = resolve_client_ip_header(
        args.client_ip_header,
        !args.trusted_proxies.is_empty(),
        &mut get_env,
    )?;

    let mut allowed_mailboxes = Vec::with_capacity(args.allow_mailboxes.len());
    for raw in &args.allow_mailboxes {
        allowed_mailboxes.push(decode_ed25519_key(raw, "--allow-mailbox")?);
    }
    if let Some(path) = &args.allow_mailboxes_file {
        allowed_mailboxes.extend(parse_allow_mailboxes_file(path)?);
    }

    let mut trusted_issuers = Vec::with_capacity(args.issuer_pubs.len());
    for raw in &args.issuer_pubs {
        trusted_issuers.push(decode_ed25519_key(raw, "--issuer-pub")?);
    }

    let has_proof_tier = auth_secret.is_some() || !trusted_issuers.is_empty();
    let has_admission = !allowed_mailboxes.is_empty() || has_proof_tier;
    let allowlist_only = has_admission && !has_proof_tier;
    if args.auth_scope.is_some() && !has_admission {
        return Err(
            "--auth-scope requires at least one admission option (--allow-mailbox, --allow-mailboxes-file, --auth-secret-file, TENDRIL_RELAY_AUTH_SECRET, or --issuer-pub)"
                .to_owned(),
        );
    }
    if allowlist_only && args.auth_scope == Some(CliAuthScope::All) {
        return Err(
            "--auth-scope all requires --auth-secret-file, TENDRIL_RELAY_AUTH_SECRET, or --issuer-pub; a mailbox allowlist alone admits only register"
                .to_owned(),
        );
    }

    let meeting = build_meeting_config(meeting_args, !allowed_mailboxes.is_empty())?;
    let cluster = resolve_cluster_config(
        ClusterArgs {
            node_id: args.cluster_node_id,
            listen: args.cluster_listen,
            advertise: args.cluster_advertise,
            peers: args.cluster_peers,
            ca_cert: args.cluster_ca_cert,
            cert: args.cluster_cert,
            key: args.cluster_key,
        },
        &mut get_env,
    )?;

    Ok(RelayConfig {
        listen_addr,
        host,
        max_pending_per_mailbox: args.max_pending,
        max_total_connections: args.max_connections,
        max_active_per_ip,
        max_mailboxes: args.max_mailboxes,
        idle_timeout: Duration::from_secs(args.idle_secs),
        accept_timeout: Duration::from_secs(args.accept_timeout_secs),
        bridge_write_timeout: Duration::from_secs(args.write_timeout_secs),
        tls_cert_path: args.tls_cert,
        tls_key_path: args.tls_key,
        trusted_proxies: args.trusted_proxies,
        trusted_proxy_header: args.trusted_proxy_header.into(),
        client_ip_header,
        allowed_mailboxes,
        auth_secret,
        trusted_issuers,
        auth_scope: args
            .auth_scope
            .map_or_else(|| default_auth_scope(allowlist_only), Into::into),
        meeting,
        cluster,
        ..RelayConfig::default()
    })
}

struct ClusterArgs {
    node_id: Option<String>,
    listen: Option<SocketAddr>,
    advertise: Option<SocketAddr>,
    peers: Vec<String>,
    ca_cert: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

fn resolve_non_empty_env<F>(name: &str, get_env: &mut F) -> Result<Option<String>, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let Some(raw) = get_env(name)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(Some(trimmed.to_owned()))
}

fn resolve_cluster_config<F>(
    args: ClusterArgs,
    get_env: &mut F,
) -> Result<Option<ClusterConfig>, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let node_id = match args.node_id {
        Some(v) => Some(v),
        None => resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_NODE_ID", get_env)?,
    };
    let listen = match args.listen {
        Some(v) => Some(v),
        None => match resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_LISTEN", get_env)? {
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid TENDRIL_RELAY_CLUSTER_LISTEN '{raw}': {e}"))?,
            ),
            None => None,
        },
    };
    let advertise = match args.advertise {
        Some(v) => Some(v),
        None => match resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_ADVERTISE", get_env)? {
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid TENDRIL_RELAY_CLUSTER_ADVERTISE '{raw}': {e}"))?,
            ),
            None => None,
        },
    };
    let peer_specs: Vec<String> = if !args.peers.is_empty() {
        args.peers
    } else if let Some(raw) = resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_PEERS", get_env)? {
        raw.split(',').map(|s| s.trim().to_owned()).collect()
    } else {
        Vec::new()
    };
    let ca_cert = match args.ca_cert {
        Some(p) => Some(p),
        None => resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_CA_CERT", get_env)?.map(PathBuf::from),
    };
    let cert = match args.cert {
        Some(p) => Some(p),
        None => resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_CERT", get_env)?.map(PathBuf::from),
    };
    let key = match args.key {
        Some(p) => Some(p),
        None => resolve_non_empty_env("TENDRIL_RELAY_CLUSTER_KEY", get_env)?.map(PathBuf::from),
    };

    let any_cluster_set = node_id.is_some()
        || listen.is_some()
        || advertise.is_some()
        || !peer_specs.is_empty()
        || ca_cert.is_some()
        || cert.is_some()
        || key.is_some();
    if !any_cluster_set {
        return Ok(None);
    }

    let node_id = node_id.ok_or_else(|| {
        "cluster mode requires --cluster-node-id (or TENDRIL_RELAY_CLUSTER_NODE_ID)".to_owned()
    })?;
    if node_id.trim().is_empty()
        || node_id.bytes().any(|b| {
            b == 0 || b.is_ascii_uppercase() || b.is_ascii_control() || b.is_ascii_whitespace()
        })
    {
        return Err(
            "--cluster-node-id must be canonical lowercase non-empty ASCII with no NUL, control, or whitespace bytes"
                .to_owned(),
        );
    }
    let listen_addr = listen.ok_or_else(|| {
        "cluster mode requires --cluster-listen (or TENDRIL_RELAY_CLUSTER_LISTEN)".to_owned()
    })?;
    let ca_cert_path = ca_cert.ok_or_else(|| {
        "cluster mode requires mTLS --cluster-ca-cert (or TENDRIL_RELAY_CLUSTER_CA_CERT)".to_owned()
    })?;
    let cert_path = cert.ok_or_else(|| {
        "cluster mode requires mTLS --cluster-cert (or TENDRIL_RELAY_CLUSTER_CERT)".to_owned()
    })?;
    let key_path = key.ok_or_else(|| {
        "cluster mode requires mTLS --cluster-key (or TENDRIL_RELAY_CLUSTER_KEY)".to_owned()
    })?;

    let mut peers = Vec::new();
    let mut seen: HashMap<String, SocketAddr> = HashMap::new();
    for raw in peer_specs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((id, addr_str)) = trimmed.split_once('=') else {
            return Err(format!(
                "invalid --cluster-peer '{trimmed}': expected id=ip:port"
            ));
        };
        let id = id.trim();
        if id.is_empty()
            || id.bytes().any(|b| {
                b == 0 || b.is_ascii_uppercase() || b.is_ascii_control() || b.is_ascii_whitespace()
            })
        {
            return Err(format!("invalid --cluster-peer node id in '{trimmed}'"));
        }
        let addr: SocketAddr = addr_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid --cluster-peer address in '{trimmed}': {e}"))?;
        if let Some(&prev) = seen.get(id) {
            if prev != addr {
                return Err(format!(
                    "conflicting addresses for cluster peer '{id}': {prev} vs {addr}"
                ));
            }
            continue;
        }
        seen.insert(id.to_owned(), addr);
        // Ignore exact self node_id entry for StatefulSet/peer-list convenience.
        if id != node_id {
            peers.push(ClusterPeer {
                node_id: id.to_owned(),
                addr,
            });
        }
    }

    let mut cfg = ClusterConfig::new(
        node_id,
        listen_addr,
        peers,
        ClusterTlsConfig::Files {
            ca_cert_path,
            cert_path,
            key_path,
        },
    );
    cfg.advertise_addr = advertise;
    Ok(Some(cfg))
}

/// The four `--delegated-meeting-tickets` family flags as parsed.
#[derive(Clone, Copy)]
struct MeetingArgs {
    enabled: bool,
    max_ttl_secs: Option<u64>,
    live_quota: Option<usize>,
    window_admits: Option<usize>,
}

fn build_meeting_config(
    args: MeetingArgs,
    has_allowlist: bool,
) -> Result<Option<MeetingTicketConfig>, String> {
    let tuned =
        args.max_ttl_secs.is_some() || args.live_quota.is_some() || args.window_admits.is_some();
    if !args.enabled {
        if tuned {
            return Err(
                "--max-meeting-ttl, --meeting-issuer-live-quota and --meeting-issuer-window-admits require --delegated-meeting-tickets"
                    .to_owned(),
            );
        }
        return Ok(None);
    }
    if !has_allowlist {
        return Err(
            "--delegated-meeting-tickets requires --allow-mailbox or --allow-mailboxes-file"
                .to_owned(),
        );
    }
    let defaults = MeetingTicketConfig::default();
    Ok(Some(MeetingTicketConfig {
        max_ttl: args
            .max_ttl_secs
            .map_or(defaults.max_ttl, Duration::from_secs),
        issuer_live_quota: args.live_quota.unwrap_or(defaults.issuer_live_quota),
        issuer_window_admits: args.window_admits.unwrap_or(defaults.issuer_window_admits),
    }))
}

fn build_relay_config(
    args: Args,
    auth_secret: Option<Zeroizing<Vec<u8>>>,
) -> Result<RelayConfig, String> {
    build_relay_config_with_env(args, auth_secret, read_env_var)
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let drain_grace = Duration::from_secs(args.drain_grace_secs);
    let auth_secret = load_auth_secret(args.auth_secret_file.as_deref())?;
    let config = build_relay_config(args, auth_secret)?;

    if let Some(header) = &config.client_ip_header {
        tracing::info!(%header, "per-address limits use the client address header");
    }
    let server = RelayServer::bind(config).await?;
    let ws_url = server.ws_url();
    tracing::info!(endpoint = %ws_url, "tendril-relay listening");
    let handle = server.spawn();
    wait_for_shutdown_signal().await;
    tracing::info!(grace_secs = drain_grace.as_secs(), "tendril-relay draining");
    handle.drain(drain_grace).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use tempfile::NamedTempFile;
    use tendril_core::crypto::b64url_encode;

    #[test]
    fn cli_parses_admission_flags_including_hyphenated_keys_and_validates_secrets() {
        let hyphen_key = "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let args = Args::try_parse_from([
            "tendril-relay",
            "--allow-mailbox",
            hyphen_key,
            "--issuer-pub",
            hyphen_key,
            "--auth-scope",
            "register-only",
        ])
        .expect("parse hyphenated b64url args");
        assert_eq!(args.allow_mailboxes, vec![hyphen_key]);
        assert_eq!(args.issuer_pubs, vec![hyphen_key]);
        assert_eq!(args.auth_scope, Some(CliAuthScope::RegisterOnly));

        let scope_only = Args::try_parse_from(["tendril-relay", "--auth-scope", "register-only"])
            .expect("parse scope only");
        assert!(build_relay_config(scope_only, None).is_err());

        let open_args = Args::try_parse_from(["tendril-relay"]).expect("parse open args");
        assert!(build_relay_config(open_args, None).is_ok());

        let f_empty = NamedTempFile::new().unwrap();
        assert!(load_auth_secret(Some(f_empty.path())).is_err());

        let f_ws = NamedTempFile::new().unwrap();
        std::fs::write(f_ws.path(), b"secret-with-newline\n").unwrap();
        assert!(load_auth_secret(Some(f_ws.path())).is_err());

        let f_big = NamedTempFile::new().unwrap();
        std::fs::write(f_big.path(), vec![b'a'; 4097]).unwrap();
        assert!(load_auth_secret(Some(f_big.path())).is_err());

        let f_ok = NamedTempFile::new().unwrap();
        std::fs::write(f_ok.path(), b"valid-shared-secret").unwrap();
        assert_eq!(
            load_auth_secret(Some(f_ok.path()))
                .unwrap()
                .unwrap()
                .as_slice(),
            b"valid-shared-secret"
        );

        let empty_allow_file = NamedTempFile::new().unwrap();
        assert!(parse_allow_mailboxes_file(empty_allow_file.path()).is_err());

        let comment_only_allow_file = NamedTempFile::new().unwrap();
        std::fs::write(comment_only_allow_file.path(), "# comment only\n\n  \n").unwrap();
        assert!(parse_allow_mailboxes_file(comment_only_allow_file.path()).is_err());

        let empty_file_args = Args::try_parse_from([
            "tendril-relay",
            "--allow-mailboxes-file",
            empty_allow_file.path().to_str().unwrap(),
        ])
        .unwrap();
        assert!(build_relay_config(empty_file_args, None).is_err());

        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let pk_b64 = b64url_encode(&sk.verifying_key().to_bytes());
        let allow_file = NamedTempFile::new().unwrap();
        std::fs::write(allow_file.path(), format!("# comment\n\n  {pk_b64}  \n")).unwrap();
        let loaded = parse_allow_mailboxes_file(allow_file.path()).unwrap();
        assert_eq!(loaded, vec![sk.verifying_key().to_bytes()]);

        let valid_scoped = Args::try_parse_from([
            "tendril-relay",
            "--issuer-pub",
            &pk_b64,
            "--auth-scope",
            "register-only",
        ])
        .unwrap();
        let built = build_relay_config(valid_scoped, None).unwrap();
        assert_eq!(built.auth_scope, RelayAuthScope::RegisterOnly);
        assert_eq!(built.trusted_proxy_header, TrustedProxyHeader::Xff);

        let fwd_args =
            Args::try_parse_from(["tendril-relay", "--trusted-proxy-header", "forwarded"])
                .expect("parse forwarded header selector");
        let fwd_cfg = build_relay_config(fwd_args, None).unwrap();
        assert_eq!(fwd_cfg.trusted_proxy_header, TrustedProxyHeader::Forwarded);
    }

    #[test]
    fn allow_mailbox_requires_valid_ed25519_points_and_tier1_defaults_register_only() {
        let no_env = |_: &str| -> Result<Option<String>, String> { Ok(None) };
        let build = |argv: &[&str], secret: Option<&[u8]>| {
            let args = Args::try_parse_from(argv).expect("parse args");
            build_relay_config_with_env(args, secret.map(|s| Zeroizing::new(s.to_vec())), no_env)
        };
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let off_curve = (2u8..=255)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = i;
                b
            })
            .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
            .expect("an off-curve encoding");
        for bad in [[0u8; 32], identity, off_curve] {
            assert!(!is_valid_ed25519_public_key(&bad));
            let bad_b64 = b64url_encode(&bad);
            assert!(
                build(&["tendril-relay", "--allow-mailbox", &bad_b64], None).is_err(),
                "--allow-mailbox must reject {bad_b64}"
            );
            let file = NamedTempFile::new().unwrap();
            std::fs::write(file.path(), format!("{bad_b64}\n")).unwrap();
            assert!(
                parse_allow_mailboxes_file(file.path()).is_err(),
                "--allow-mailboxes-file must reject {bad_b64}"
            );
        }

        let key = b64url_encode(
            &SigningKey::from_bytes(&[0x43; 32])
                .verifying_key()
                .to_bytes(),
        );
        let tier1 = ["tendril-relay", "--allow-mailbox", &key];
        assert_eq!(
            build(&tier1, None).unwrap().auth_scope,
            RelayAuthScope::RegisterOnly
        );
        let tier3 = ["tendril-relay", "--issuer-pub", &key];
        assert_eq!(build(&tier3, None).unwrap().auth_scope, RelayAuthScope::All);
        assert_eq!(
            build(&tier1, Some(b"valid-shared-secret"))
                .unwrap()
                .auth_scope,
            RelayAuthScope::All
        );
        let tier1_all = [
            "tendril-relay",
            "--allow-mailbox",
            &key,
            "--auth-scope",
            "all",
        ];
        assert!(
            build(&tier1_all, None).is_err(),
            "--auth-scope all needs a secret or issuer"
        );
        assert!(build(&tier1_all, Some(b"valid-shared-secret")).is_ok());
    }

    #[test]
    fn meeting_flags_enable_delegated_tickets_and_refuse_orphan_tuning() {
        let no_env = |_: &str| -> Result<Option<String>, String> { Ok(None) };
        let build = |argv: &[&str]| {
            let args = Args::try_parse_from(argv).expect("parse args");
            build_relay_config_with_env(args, None, no_env)
        };
        let key = b64url_encode(
            &SigningKey::from_bytes(&[0x44; 32])
                .verifying_key()
                .to_bytes(),
        );
        let base = ["tendril-relay", "--allow-mailbox", &key];

        assert!(build(&base).unwrap().meeting.is_none());

        let mut on = base.to_vec();
        on.push("--delegated-meeting-tickets");
        let meeting = build(&on).unwrap().meeting.expect("meeting on");
        assert_eq!(meeting, tendril_relay::MeetingTicketConfig::default());

        let mut tuned = on.clone();
        tuned.extend([
            "--max-meeting-ttl",
            "1500",
            "--meeting-issuer-live-quota",
            "5",
            "--meeting-issuer-window-admits",
            "7",
        ]);
        let tuned = build(&tuned).unwrap().meeting.expect("meeting on");
        assert_eq!(tuned.max_ttl, Duration::from_secs(1_500));
        assert_eq!(tuned.issuer_live_quota, 5);
        assert_eq!(tuned.issuer_window_admits, 7);

        for flag in [
            ["--max-meeting-ttl", "1500"],
            ["--meeting-issuer-live-quota", "5"],
            ["--meeting-issuer-window-admits", "7"],
        ] {
            let mut orphan = base.to_vec();
            orphan.extend(flag);
            assert!(build(&orphan).is_err(), "orphan {flag:?} must be refused");
        }

        let no_allowlist = ["tendril-relay", "--delegated-meeting-tickets"];
        assert!(build(&no_allowlist).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sec18_auth_secret_file_rejects_symlink_and_world_readable() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::TempDir::new().unwrap();
        let secret_path = dir.path().join("secret.bin");
        std::fs::write(&secret_path, b"valid-shared-secret").unwrap();

        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_auth_secret(Some(&secret_path)).is_err(),
            "0o644 auth-secret-file must be rejected"
        );

        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_auth_secret(Some(&secret_path)).is_ok());

        let link_path = dir.path().join("secret-link.bin");
        symlink(&secret_path, &link_path).unwrap();
        assert!(
            load_auth_secret(Some(&link_path)).is_err(),
            "symlink auth-secret-file must be rejected"
        );
    }

    #[test]
    fn paas_env_resolution_and_precedence() {
        use std::collections::HashMap;

        let map_lookup = |vars: &HashMap<&str, &str>| {
            let map: HashMap<String, String> = vars
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| -> Result<Option<String>, String> { Ok(map.get(key).cloned()) }
        };

        // Defaults with empty environment.
        let empty = HashMap::new();
        let default_args = Args::try_parse_from(["tendril-relay"]).unwrap();
        let default_cfg =
            build_relay_config_with_env(default_args, None, map_lookup(&empty)).unwrap();
        assert_eq!(default_cfg.listen_addr, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(default_cfg.host, "localhost");

        // PORT binds 0.0.0.0:<PORT>; FLY_APP_NAME maps to <app>.fly.dev.
        let fly_vars = HashMap::from([("PORT", "8080"), ("FLY_APP_NAME", "my-tendril")]);
        let fly_args = Args::try_parse_from(["tendril-relay"]).unwrap();
        let fly_cfg = build_relay_config_with_env(fly_args, None, map_lookup(&fly_vars)).unwrap();
        assert_eq!(fly_cfg.listen_addr, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(fly_cfg.host, "my-tendril.fly.dev");

        // TENDRIL_RELAY_LISTEN beats PORT; RAILWAY_PUBLIC_DOMAIN beats RENDER/KOYEB/FLY.
        let precedence_vars = HashMap::from([
            ("PORT", "8080"),
            ("TENDRIL_RELAY_LISTEN", "127.0.0.1:9443"),
            ("RAILWAY_PUBLIC_DOMAIN", "relay.up.railway.app"),
            ("RENDER_EXTERNAL_HOSTNAME", "relay.onrender.com"),
            ("KOYEB_PUBLIC_DOMAIN", "relay.koyeb.app"),
            ("FLY_APP_NAME", "ignored-fly"),
        ]);
        let p_args = Args::try_parse_from(["tendril-relay"]).unwrap();
        let p_cfg =
            build_relay_config_with_env(p_args, None, map_lookup(&precedence_vars)).unwrap();
        assert_eq!(p_cfg.listen_addr, "127.0.0.1:9443".parse().unwrap());
        assert_eq!(p_cfg.host, "relay.up.railway.app");

        // TENDRIL_RELAY_HOST beats platform domain vars and canonicalizes trailing dots/case.
        let host_override = HashMap::from([
            ("TENDRIL_RELAY_HOST", "RELAY.Example.COM."),
            ("RAILWAY_PUBLIC_DOMAIN", "ignored.up.railway.app"),
        ]);
        let ho_args = Args::try_parse_from(["tendril-relay"]).unwrap();
        let ho_cfg =
            build_relay_config_with_env(ho_args, None, map_lookup(&host_override)).unwrap();
        assert_eq!(ho_cfg.host, "relay.example.com");

        // Explicit CLI flags override all env vars.
        let cli_args = Args::try_parse_from([
            "tendril-relay",
            "--listen",
            "127.0.0.1:7443",
            "--host",
            "cli.example",
        ])
        .unwrap();
        let cli_cfg =
            build_relay_config_with_env(cli_args, None, map_lookup(&precedence_vars)).unwrap();
        assert_eq!(cli_cfg.listen_addr, "127.0.0.1:7443".parse().unwrap());
        assert_eq!(cli_cfg.host, "cli.example");

        // Render and Koyeb fallbacks work when higher-priority platform vars are empty or absent.
        let render_vars = HashMap::from([
            ("RAILWAY_PUBLIC_DOMAIN", "  "),
            ("RENDER_EXTERNAL_HOSTNAME", "relay-svc.onrender.com"),
            ("FLY_APP_NAME", "fallback-fly"),
        ]);
        assert_eq!(
            resolve_relay_host(None, map_lookup(&render_vars)).unwrap(),
            "relay-svc.onrender.com"
        );
        let koyeb_vars = HashMap::from([
            ("KOYEB_PUBLIC_DOMAIN", "relay-svc.koyeb.app"),
            ("FLY_APP_NAME", "fallback-fly"),
        ]);
        assert_eq!(
            resolve_relay_host(None, map_lookup(&koyeb_vars)).unwrap(),
            "relay-svc.koyeb.app"
        );

        // Blank PORT falls through to default; invalid/empty explicit overrides fail closed.
        let blank_port = HashMap::from([("PORT", "  ")]);
        assert_eq!(
            resolve_listen_addr(None, map_lookup(&blank_port)).unwrap(),
            "127.0.0.1:8443".parse::<SocketAddr>().unwrap()
        );
        for bad_port in ["0", "70000", "abc"] {
            let vars = HashMap::from([("PORT", bad_port)]);
            assert!(resolve_listen_addr(None, map_lookup(&vars)).is_err());
        }
        for bad_listen in ["", "   ", "not-an-addr"] {
            let vars = HashMap::from([("TENDRIL_RELAY_LISTEN", bad_listen)]);
            assert!(resolve_listen_addr(None, map_lookup(&vars)).is_err());
        }
        for bad_host in ["", "  ", "https://bad.example", "bad.example:8443"] {
            let vars = HashMap::from([("TENDRIL_RELAY_HOST", bad_host)]);
            assert!(resolve_relay_host(None, map_lookup(&vars)).is_err());
        }
        assert!(
            resolve_relay_host(Some("bad.example/path".to_owned()), map_lookup(&empty)).is_err()
        );
    }

    #[test]
    fn write_timeout_flag_defaults_to_30_seconds_and_is_bounded() {
        let args = Args::try_parse_from(["tendril-relay"]).unwrap();
        assert_eq!(args.write_timeout_secs, 30);
        for (secs, ok) in [("0", false), ("1", true), ("120", true), ("121", false)] {
            let parsed = Args::try_parse_from(["tendril-relay", "--write-timeout-secs", secs]);
            assert_eq!(parsed.is_ok(), ok, "{secs}");
        }
    }

    #[test]
    fn drain_grace_and_cluster_flags_fail_closed_and_ignore_self_peer() {
        let no_env = |_: &str| -> Result<Option<String>, String> { Ok(None) };
        let build = |argv: &[&str]| {
            let args = Args::try_parse_from(argv).expect("parse args");
            build_relay_config_with_env(args, None, no_env)
        };

        let defaults = Args::try_parse_from(["tendril-relay"]).unwrap();
        assert_eq!(defaults.drain_grace_secs, 10);
        for (secs, ok) in [("0", true), ("300", true), ("301", false)] {
            let parsed = Args::try_parse_from(["tendril-relay", "--drain-grace-secs", secs]);
            assert_eq!(parsed.is_ok(), ok, "{secs}");
        }

        // Partial cluster flags fail closed.
        assert!(build(&["tendril-relay", "--cluster-node-id", "node-1"]).is_err());
        assert!(
            build(&[
                "tendril-relay",
                "--cluster-node-id",
                "node-1",
                "--cluster-listen",
                "127.0.0.1:9001",
            ])
            .is_err()
        );

        // Complete cluster flags parse, ignore exact self peer, and reject conflicting duplicates.
        let ok_cfg = build(&[
            "tendril-relay",
            "--cluster-node-id",
            "node-1",
            "--cluster-listen",
            "127.0.0.1:9001",
            "--cluster-peer",
            "node-1=127.0.0.1:9001",
            "--cluster-peer",
            "node-2=127.0.0.1:9002",
            "--cluster-peer",
            "node-3=127.0.0.1:9003",
            "--cluster-ca-cert",
            "ca.pem",
            "--cluster-cert",
            "node1.pem",
            "--cluster-key",
            "node1.key",
        ])
        .expect("complete cluster config");
        let cluster = ok_cfg.cluster.expect("cluster present");
        assert_eq!(cluster.node_id, "node-1");
        assert_eq!(cluster.peers.len(), 2);
        assert!(cluster.peers.iter().all(|p| p.node_id != "node-1"));

        let dup_conflict = build(&[
            "tendril-relay",
            "--cluster-node-id",
            "node-1",
            "--cluster-listen",
            "127.0.0.1:9001",
            "--cluster-peer",
            "node-2=127.0.0.1:9002",
            "--cluster-peer",
            "node-2=127.0.0.1:9999",
            "--cluster-ca-cert",
            "ca.pem",
            "--cluster-cert",
            "node1.pem",
            "--cluster-key",
            "node1.key",
        ]);
        assert!(dup_conflict.is_err());
    }
}
