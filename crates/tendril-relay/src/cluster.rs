//! Mandatory-mTLS 1.3 post-upgrade HRW owner-sharded relay HA mesh (`docs/adr/0009-relay-ha-and-sharding.md`).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::BuildHasher;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use rustls::RootCertStore;
use rustls::client::Resumption;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tendril_core::crypto::random_bytes;
use tendril_core::meeting::{
    MEETING_ISSUER_WINDOW_SECS, MEETING_STREAM_MAX_BYTES, MEETING_STREAM_MAX_SECS,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::protocol::{MAX_RELAY_FRAME_LEN, MAX_STANDBY_PER_MAILBOX};
use crate::server::{
    MAX_TLS_KEY_FILE_BYTES, MeetingTicketConfig, RelayConfig, RelayError, RelayWsStream,
    read_private_file, ring_crypto_provider, unix_deadline,
};
use crate::tables::{
    IncomingV1Notification, IncomingV2Notification, MeetingBinding, deadline_passed,
};

/// Default heartbeat interval for mesh peer liveness and wall-clock skew coherence.
pub const DEFAULT_CLUSTER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// Default dead-peer timeout (3 missed heartbeats).
pub const DEFAULT_CLUSTER_DEAD_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum allowed wall-clock skew from the quorum median (`spec/relay-v1.md` Section 3.1).
pub const DEFAULT_MAX_CLOCK_SKEW: Duration = Duration::from_secs(5);

const HRW_PREFIX: &[u8] = b"tendril-relay-hrw-v1\0";
const STREAM_KIND_CONTROL: u8 = 0x01;
const STREAM_KIND_DATA: u8 = 0x02;
const MAX_CLUSTER_RPC_BYTES: usize = 256 * 1024;
const MAX_PENDING_BRIDGES: usize = 4096;
const PENDING_BRIDGE_TTL: Duration = Duration::from_secs(15);
const MAX_CLUSTER_SIZE: usize = 32;
const RPC_TIMEOUT: Duration = Duration::from_secs(4);
const SPLICE_CREDIT_WINDOW: usize = 2;
const SPLICE_TAG_FRAME: u8 = 0x01;
const SPLICE_TAG_CREDIT_ACK: u8 = 0x02;
const SPLICE_TAG_CLOSE: u8 = 0x03;
const DATA_BRIDGE_READY_BYTE: u8 = 0xAA;
const ASYNC_LOCK_SHARDS: usize = 64;

/// A configured peer node in the mTLS relay mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPeer {
    pub node_id: String,
    pub addr: SocketAddr,
}

/// In-memory PEM mTLS credentials for the relay mesh (primarily for hermetic tests).
#[derive(Clone)]
pub struct ClusterTlsMaterial {
    pub ca_cert_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ClusterTlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterTlsMaterial")
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// Mandatory mTLS 1.3 credential source for inter-node mesh communication.
#[derive(Clone)]
pub enum ClusterTlsConfig {
    Files {
        ca_cert_path: PathBuf,
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    InMemory(ClusterTlsMaterial),
}

impl fmt::Debug for ClusterTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files {
                ca_cert_path,
                cert_path,
                key_path,
            } => f
                .debug_struct("Files")
                .field("ca_cert_path", ca_cert_path)
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
            Self::InMemory(mat) => f.debug_tuple("InMemory").field(mat).finish(),
        }
    }
}

/// Configuration for running a relay node in a multi-node mTLS 1.3 HA mesh.
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    pub node_id: String,
    pub listen_addr: SocketAddr,
    pub advertise_addr: Option<SocketAddr>,
    pub peers: Vec<ClusterPeer>,
    pub tls: ClusterTlsConfig,
    pub heartbeat_interval: Duration,
    pub dead_timeout: Duration,
    pub max_clock_skew: Duration,
}

impl ClusterConfig {
    /// Creates a new cluster configuration with default liveness and clock-skew bounds.
    #[must_use]
    pub fn new(
        node_id: String,
        listen_addr: SocketAddr,
        peers: Vec<ClusterPeer>,
        tls: ClusterTlsConfig,
    ) -> Self {
        Self {
            node_id,
            listen_addr,
            advertise_addr: None,
            peers,
            tls,
            heartbeat_interval: DEFAULT_CLUSTER_HEARTBEAT_INTERVAL,
            dead_timeout: DEFAULT_CLUSTER_DEAD_TIMEOUT,
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
        }
    }
}

/// Fixed NUL-terminated HRW domain separators (`docs/adr/0009-relay-ha-and-sharding.md` Section 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HrwDomain {
    MailboxV1,
    MailboxV2,
    ConnV1,
    ConnV2,
    IssuerV1,
}

impl HrwDomain {
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::MailboxV1 => b"mailbox-v1\0",
            Self::MailboxV2 => b"mailbox-v2\0",
            Self::ConnV1 => b"conn-v1\0",
            Self::ConnV2 => b"conn-v2\0",
            Self::IssuerV1 => b"issuer-v1\0",
        }
    }
}

/// Computes the deterministic HRW score:
/// `uint128_be(SHA-256("tendril-relay-hrw-v1\0" || domain || node_id || "\0" || key)[0..16])`.
#[must_use]
pub fn hrw_score(node_id: &str, domain: HrwDomain, key: &[u8]) -> u128 {
    let mut hasher = Sha256::new();
    hasher.update(HRW_PREFIX);
    hasher.update(domain.as_bytes());
    hasher.update(node_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(key);
    let digest = hasher.finalize();
    let mut head = [0u8; 16];
    head.copy_from_slice(&digest[..16]);
    u128::from_be_bytes(head)
}

fn hrw_rank_cmp(a: &(u128, &str), b: &(u128, &str)) -> std::cmp::Ordering {
    b.0.cmp(&a.0)
        .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
}

/// Selects the highest-ranked `Owner(key)` from `members`, breaking exact score ties by ascending
/// lexicographic UTF-8 byte order of `node_id`.
#[must_use]
pub fn hrw_owner<'a>(members: &'a [String], domain: HrwDomain, key: &[u8]) -> Option<&'a str> {
    let mut best: Option<(u128, &'a str)> = None;
    for member in members {
        let cand = (hrw_score(member, domain, key), member.as_str());
        if best.is_none_or(|cur| hrw_rank_cmp(&cand, &cur).is_lt()) {
            best = Some(cand);
        }
    }
    best.map(|(_, id)| id)
}

/// Selects the second-highest-ranked `Backup(key)` from `members`.
#[must_use]
pub fn hrw_backup<'a>(members: &'a [String], domain: HrwDomain, key: &[u8]) -> Option<&'a str> {
    let mut first: Option<(u128, &'a str)> = None;
    let mut second: Option<(u128, &'a str)> = None;
    for member in members {
        let cand = (hrw_score(member, domain, key), member.as_str());
        if first.is_none_or(|cur| hrw_rank_cmp(&cand, &cur).is_lt()) {
            second = first;
            first = Some(cand);
        } else if second.is_none_or(|cur| hrw_rank_cmp(&cand, &cur).is_lt()) {
            second = Some(cand);
        }
    }
    second.map(|(_, id)| id)
}

fn validate_node_id(node_id: &str) -> Result<(), RelayError> {
    if node_id.is_empty()
        || node_id.bytes().any(|b| {
            b == 0 || b.is_ascii_uppercase() || b.is_ascii_control() || b.is_ascii_whitespace()
        })
    {
        return Err(RelayError::InvalidConfig(
            "cluster node_id must be canonical lowercase non-empty ASCII with no NUL, control, or whitespace bytes"
                .to_owned(),
        ));
    }
    if ServerName::try_from(node_id.to_owned()).is_err() {
        return Err(RelayError::InvalidConfig(format!(
            "cluster node_id '{node_id}' is not a valid TLS DNS/IP server name"
        )));
    }
    Ok(())
}

fn read_public_cert_file(path: &Path, label: &str) -> Result<Vec<u8>, RelayError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| RelayError::Tls(format!("stat {label} '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(RelayError::Tls(format!(
            "{label} '{}' must not be a symlink",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(RelayError::Tls(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_TLS_KEY_FILE_BYTES as u64 {
        return Err(RelayError::Tls(format!(
            "{label} '{}' exceeds maximum size of {MAX_TLS_KEY_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| RelayError::Tls(format!("open {label} '{}': {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take((MAX_TLS_KEY_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| RelayError::Tls(format!("read {label} '{}': {e}", path.display())))?;
    if buf.len() > MAX_TLS_KEY_FILE_BYTES {
        return Err(RelayError::Tls(format!(
            "{label} '{}' exceeds maximum size of {MAX_TLS_KEY_FILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

fn build_cluster_tls(tls: &ClusterTlsConfig) -> Result<(TlsAcceptor, TlsConnector), RelayError> {
    let (ca_pem, cert_pem, key_pem) = match tls {
        ClusterTlsConfig::Files {
            ca_cert_path,
            cert_path,
            key_path,
        } => {
            let ca = read_public_cert_file(ca_cert_path, "cluster-ca-cert")?;
            let cert = read_public_cert_file(cert_path, "cluster-cert")?;
            let key = read_private_file(key_path, MAX_TLS_KEY_FILE_BYTES, "cluster-key")
                .map_err(RelayError::Tls)?;
            (ca, cert, key)
        }
        ClusterTlsConfig::InMemory(mat) => (
            mat.ca_cert_pem.clone(),
            mat.cert_pem.clone(),
            mat.key_pem.clone(),
        ),
    };

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RelayError::Tls(format!("parse cluster CA certs: {e}")))?;
    if ca_certs.is_empty() {
        return Err(RelayError::Tls(
            "cluster CA certificate bundle is empty".to_owned(),
        ));
    }
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| RelayError::Tls(format!("add cluster CA cert: {e}")))?;
    }

    let node_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RelayError::Tls(format!("parse cluster node certs: {e}")))?;
    if node_certs.is_empty() {
        return Err(RelayError::Tls(
            "cluster node certificate chain is empty".to_owned(),
        ));
    }
    let node_key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| RelayError::Tls(format!("parse cluster node private key: {e}")))?;

    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(root_store.clone()),
        ring_crypto_provider(),
    )
    .build()
    .map_err(|e| RelayError::Tls(format!("build cluster mTLS client verifier: {e}")))?;

    let server_cfg = rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RelayError::Tls(format!("configure cluster server TLS 1.3: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(node_certs.clone(), node_key.clone_key())
        .map_err(|e| RelayError::Tls(format!("invalid cluster server cert/key: {e}")))?;

    let mut client_cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RelayError::Tls(format!("configure cluster client TLS 1.3: {e}")))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(node_certs, node_key)
        .map_err(|e| RelayError::Tls(format!("invalid cluster client cert/key: {e}")))?;
    client_cfg.resumption = Resumption::in_memory_sessions(256);

    Ok((
        TlsAcceptor::from(Arc::new(server_cfg)),
        TlsConnector::from(Arc::new(client_cfg)),
    ))
}

/// Strict, bounds-checked ASN.1 DER TLV reader.
fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if (tag & 0x1f) == 0x1f {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte < 0x80 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            return None;
        }
        let (len_slice, after_len) = rest.split_at(num_bytes);
        // Reject non-minimal DER length encodings.
        if len_slice[0] == 0 {
            return None;
        }
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | usize::from(b);
        }
        if val < 0x80 {
            return None;
        }
        (val, after_len)
    };
    if rest.len() < len {
        return None;
    }
    let (value, tail) = rest.split_at(len);
    Some((tag, value, tail))
}

/// Verifies that an X.509 end-entity certificate's Subject Alternative Name (OID `2.5.29.17`:
/// `dNSName` `[2]` or `iPAddress` `[7]`) or, only when no SAN extension is present (RFC 6125
/// Section 6.4.4), Subject CN (OID `2.5.4.3`) matches `expected_node_id`.
///
/// The certificate chain, validity, and signature have already been cryptographically verified by
/// `WebPkiClientVerifier`.
fn peer_cert_matches_node_id(cert_der: &[u8], expected_node_id: &str) -> bool {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

    if expected_node_id.is_empty() || expected_node_id.as_bytes().contains(&0) {
        return false;
    }
    let expected_ip = expected_node_id.parse::<IpAddr>().ok();
    let Some((0x30, cert_body, trail)) = read_der_tlv(cert_der) else {
        return false;
    };
    if !trail.is_empty() {
        return false;
    }
    let Some((0x30, mut tbs, _)) = read_der_tlv(cert_body) else {
        return false;
    };

    // Optional explicit [0] version.
    if tbs.first() == Some(&0xA0) {
        let Some((_, _, rest)) = read_der_tlv(tbs) else {
            return false;
        };
        tbs = rest;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE).
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30] {
        let Some((tag, _, rest)) = read_der_tlv(tbs) else {
            return false;
        };
        if tag != expected_tag {
            return false;
        }
        tbs = rest;
    }
    // subject (Name SEQUENCE).
    let Some((0x30, mut subject, rest)) = read_der_tlv(tbs) else {
        return false;
    };
    tbs = rest;

    let mut cn_matched = false;
    while !subject.is_empty() {
        let Some((0x31, mut rdn_set, next_rdn)) = read_der_tlv(subject) else {
            return false;
        };
        subject = next_rdn;
        while !rdn_set.is_empty() {
            let Some((0x30, atv, next_atv)) = read_der_tlv(rdn_set) else {
                return false;
            };
            rdn_set = next_atv;
            let Some((0x06, oid, val_tlv)) = read_der_tlv(atv) else {
                return false;
            };
            if oid == OID_CN {
                let Some((val_tag, val_bytes, extra)) = read_der_tlv(val_tlv) else {
                    return false;
                };
                if extra.is_empty()
                    && matches!(val_tag, 0x0C | 0x13 | 0x16)
                    && let Ok(cn_str) = std::str::from_utf8(val_bytes)
                    && cn_str.eq_ignore_ascii_case(expected_node_id)
                {
                    cn_matched = true;
                }
            }
        }
    }

    // subjectPublicKeyInfo (SEQUENCE).
    let Some((0x30, _, mut rest)) = read_der_tlv(tbs) else {
        return false;
    };
    // Optional issuerUniqueID [1] (0x81) and subjectUniqueID [2] (0x82).
    if rest.first() == Some(&0x81) {
        let Some((_, _, next)) = read_der_tlv(rest) else {
            return false;
        };
        rest = next;
    }
    if rest.first() == Some(&0x82) {
        let Some((_, _, next)) = read_der_tlv(rest) else {
            return false;
        };
        rest = next;
    }

    let mut has_san = false;
    let mut san_matched = false;
    if rest.first() == Some(&0xA3) {
        let Some((_, ext_wrapper, after_ext)) = read_der_tlv(rest) else {
            return false;
        };
        rest = after_ext;
        let Some((0x30, mut exts, ext_trail)) = read_der_tlv(ext_wrapper) else {
            return false;
        };
        if !ext_trail.is_empty() {
            return false;
        }
        while !exts.is_empty() {
            let Some((0x30, ext_body, next_ext)) = read_der_tlv(exts) else {
                return false;
            };
            exts = next_ext;
            let Some((0x06, oid, mut ext_rest)) = read_der_tlv(ext_body) else {
                return false;
            };
            if ext_rest.first() == Some(&0x01) {
                let Some((_, _, after_bool)) = read_der_tlv(ext_rest) else {
                    return false;
                };
                ext_rest = after_bool;
            }
            let Some((0x04, octets, oct_trail)) = read_der_tlv(ext_rest) else {
                return false;
            };
            if !oct_trail.is_empty() {
                return false;
            }
            if oid == OID_SAN {
                if has_san {
                    return false;
                }
                has_san = true;
                let Some((0x30, mut gnames, gn_trail)) = read_der_tlv(octets) else {
                    return false;
                };
                if !gn_trail.is_empty() {
                    return false;
                }
                while !gnames.is_empty() {
                    let Some((gn_tag, gn_val, next_gn)) = read_der_tlv(gnames) else {
                        return false;
                    };
                    gnames = next_gn;
                    match (gn_tag, expected_ip) {
                        (0x82, None) => {
                            if let Ok(dns) = std::str::from_utf8(gn_val)
                                && dns.eq_ignore_ascii_case(expected_node_id)
                            {
                                san_matched = true;
                            }
                        }
                        (0x87, Some(IpAddr::V4(v4)))
                            if gn_val.len() == 4 && gn_val == v4.octets() =>
                        {
                            san_matched = true;
                        }
                        (0x87, Some(IpAddr::V6(v6)))
                            if gn_val.len() == 16 && gn_val == v6.octets() =>
                        {
                            san_matched = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if !rest.is_empty() {
        return false;
    }

    if has_san { san_matched } else { cn_matched }
}

async fn write_framed_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
    io_timeout: Duration,
) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("serialize mesh msg: {e}"))?;
    if payload.is_empty() || payload.len() > MAX_CLUSTER_RPC_BYTES {
        return Err(format!("mesh frame size {} out of range", payload.len()));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| "mesh frame length overflow".to_owned())?
        .to_be_bytes();
    timeout(io_timeout, async {
        writer.write_all(&len).await?;
        writer.write_all(&payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "mesh write timed out".to_owned())?
    .map_err(|e| format!("mesh write failed: {e}"))
}

async fn read_framed_json<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("mesh read len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CLUSTER_RPC_BYTES {
        return Err(format!("mesh frame length {len} out of range"));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("mesh read payload: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("mesh decode json: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DataBridgeHello {
    node_id: String,
    bridge_token: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ClusterMeetingCap {
    pub(crate) issuer: [u8; 32],
    pub(crate) reg_holder_node: String,
    pub(crate) reg_id: u64,
    pub(crate) deadline_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IssuerLiveHold {
    holder_node: String,
    reg_id: u64,
    mailbox_key: [u8; 32],
    deadline_unix: u64,
    control_open: bool,
    stream_running: bool,
    stream_holder_node: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerIncomingV2Args {
    reg_id: u64,
    mailbox_id: String,
    epoch: u64,
    conn_id: String,
    dial_nonce: String,
    dial_token: String,
    init_frame: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerActivateStandbyV2Args {
    standby_id: u64,
    mailbox_id: String,
    epoch: u64,
    conn_id: String,
    dial_nonce: String,
    dial_token: String,
    init_frame: Option<String>,
    bridge_token: [u8; 16],
    dialer_node: String,
    stream_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirDialArgs {
    is_v2: bool,
    target_key: [u8; 32],
    epoch: u64,
    conn_id: [u8; 16],
    dial_id: u64,
    dialer_node: String,
    conn_id_b64: String,
    target_key_b64: String,
    dial_nonce_b64: Option<String>,
    dial_token_b64: Option<String>,
    init_frame_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum LeafRpc {
    ConnIndexPut {
        is_v2: bool,
        conn_id: [u8; 16],
        dial_id: u64,
        dialer_node: String,
    },
    ConnIndexLookup {
        is_v2: bool,
        conn_id: [u8; 16],
    },
    ConnIndexDelete {
        is_v2: bool,
        conn_id: [u8; 16],
        dial_id: Option<u64>,
    },
    DirSyncBinding {
        key: [u8; 32],
        issuer: [u8; 32],
        deadline_unix: u64,
    },
    DirStreamEnded {
        is_v2: bool,
        key: [u8; 32],
        stream_id: u64,
    },
    IssuerAdmitReg {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
        mailbox_key: [u8; 32],
        deadline_unix: u64,
        exclude_reg: Option<(String, u64)>,
        now_unix: u64,
        #[serde(default)]
        dry_run: bool,
    },
    IssuerControlClosed {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
    },
    IssuerClaimStream {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
        claim_id: String,
        stream_holder_node: String,
        now_unix: u64,
    },
    IssuerRollbackStream {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
        claim_id: String,
    },
    IssuerStreamEnded {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
    },
    IssuerSyncLiveStream {
        issuer: [u8; 32],
        holder_node: String,
        reg_id: u64,
        mailbox_key: [u8; 32],
        deadline_unix: u64,
        stream_holder_node: String,
    },
    IssuerSyncBackup {
        issuer: [u8; 32],
        live: Vec<IssuerLiveHold>,
        window: Vec<(String, u64)>,
        streams: Vec<(String, u64)>,
    },
    IssuerMergeState {
        issuer: [u8; 32],
        live: Vec<IssuerLiveHold>,
        window: Vec<(String, u64)>,
        streams: Vec<(String, u64)>,
    },
    PeerDisplaceReg {
        is_v2: bool,
        reg_id: u64,
        send_replaced: bool,
    },
    PeerCloseStandby {
        is_v2: bool,
        standby_id: u64,
    },
    PeerIncomingV1 {
        reg_id: u64,
        conn_id: String,
        init_frame: Option<String>,
    },
    PeerIncomingV2(Box<PeerIncomingV2Args>),
    PeerActivateStandbyV1 {
        standby_id: u64,
        conn_id: String,
        init_frame: Option<String>,
        bridge_token: [u8; 16],
        dialer_node: String,
        stream_id: u64,
    },
    PeerActivateStandbyV2(Box<PeerActivateStandbyV2Args>),
    PeerCommitDialClaim {
        is_v2: bool,
        conn_id: [u8; 16],
        dial_id: u64,
        acceptor_node: String,
        bridge_token: [u8; 16],
        stream_id: u64,
        meeting_cap: Option<ClusterMeetingCap>,
    },
    PeerFailPendingDial {
        is_v2: bool,
        conn_id: [u8; 16],
        dial_id: Option<u64>,
        code: String,
    },
    PeerMarkRegStreamUsed {
        reg_id: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ClusterRpc {
    DirRegister {
        is_v2: bool,
        key: [u8; 32],
        epoch: u64,
        holder_node: String,
        reg_id: u64,
        fast_open: bool,
        deadline_unix: Option<u64>,
        delegated: Option<([u8; 32], u64)>,
        stream_used: bool,
        reconcile: bool,
        reconcile_gen: u64,
        #[serde(default)]
        at_local_capacity: bool,
    },
    DirUnregister {
        is_v2: bool,
        key: [u8; 32],
        holder_node: String,
        reg_id: u64,
    },
    DirStandbyPark {
        is_v2: bool,
        key: [u8; 32],
        epoch: u64,
        holder_node: String,
        standby_id: u64,
        deadline_unix: Option<u64>,
        reconcile_reg_id: Option<u64>,
    },
    DirStandbyRemove {
        is_v2: bool,
        key: [u8; 32],
        holder_node: String,
        standby_id: u64,
    },
    DirDial(Box<DirDialArgs>),
    DirAccept {
        is_v2: bool,
        acceptor_key: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        acceptor_node: String,
        accepting_issuer: Option<[u8; 32]>,
        bridge_token: [u8; 16],
    },
    DirWithdrawDial {
        is_v2: bool,
        target_key: [u8; 32],
        conn_id: [u8; 16],
        dial_id: u64,
    },
    DirRestorePending {
        is_v2: bool,
        target_key: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        dial_id: u64,
        reg_id: u64,
        dialer_node: String,
    },
    Leaf(Box<LeafRpc>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ClusterRpcResp {
    Ok,
    Registered {
        dir_gen: u64,
    },
    StandbyParked {
        reg_id: u64,
    },
    DialStandbyHit {
        peer_node: String,
        bridge_token: [u8; 16],
        stream_id: u64,
        fast_open: bool,
    },
    DialPending {
        reg_id: u64,
        reg_holder_node: String,
        fast_open: bool,
    },
    AcceptClaimed {
        dialer_node: String,
        stream_id: u64,
        meeting_cap: Option<ClusterMeetingCap>,
    },
    ConnIndexFound {
        found: bool,
    },
    Restored {
        inserted: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ControlEnvelope {
    Hello {
        node_id: String,
        draining: bool,
        advertise_addr: Option<SocketAddr>,
    },
    HelloAck {
        node_id: String,
        wall_ms: u64,
        draining: bool,
        advertise_addr: Option<SocketAddr>,
    },
    Heartbeat {
        seq: u64,
        draining: bool,
    },
    HeartbeatAck {
        seq: u64,
        responder_wall_ms: u64,
        draining: bool,
        seen_peers: Vec<String>,
        #[serde(default)]
        seen_offsets: Vec<(String, i64)>,
        #[serde(default)]
        active_members: Vec<String>,
    },
    Request {
        req_id: u64,
        rpc: Box<ClusterRpc>,
    },
    Response {
        req_id: u64,
        result: Result<ClusterRpcResp, String>,
    },
}

/// Transport carrying a 1-hop binary data splice (remote mTLS 1.3 or in-process duplex).
pub(crate) enum SpliceTransport {
    ClientTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    ServerTls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    Local(DuplexStream),
}

impl AsyncRead for SpliceTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::ClientTls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::ServerTls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::Local(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SpliceTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::ClientTls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::ServerTls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::Local(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::ClientTls(s) => Pin::new(&mut **s).poll_flush(cx),
            Self::ServerTls(s) => Pin::new(&mut **s).poll_flush(cx),
            Self::Local(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::ClientTls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::ServerTls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::Local(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Outcome delivered to a locally waiting clustered standby socket.
pub(crate) struct ClusterStandbyActivation<N> {
    pub(crate) notification: N,
    pub(crate) bridge_token: [u8; 16],
    pub(crate) bridge_rx: oneshot::Receiver<(String, SpliceTransport)>,
    pub(crate) ack_tx: oneshot::Sender<bool>,
    pub(crate) stream_id: u64,
}

/// Outcome delivered to a locally waiting clustered pending dial.
pub(crate) enum ClusterDialMatch {
    Claimed {
        acceptor_node: String,
        bridge_token: [u8; 16],
        stream_id: u64,
        meeting_cap: Option<ClusterMeetingCap>,
    },
    Fail(String),
}

/// Result returned to `server.rs` from `ClusterNode::dial`.
pub(crate) enum ClusterDialResult {
    StandbyHit {
        peer_node: String,
        bridge_token: [u8; 16],
        stream_id: u64,
        fast_open: bool,
    },
    Pending {
        fast_open: bool,
    },
}

/// Result returned to `server.rs` from `ClusterNode::accept`.
pub(crate) struct ClusterAcceptResult {
    pub(crate) dialer_node: String,
    pub(crate) stream_id: u64,
    pub(crate) bridge_token: [u8; 16],
    pub(crate) bridge_rx: oneshot::Receiver<(String, SpliceTransport)>,
    pub(crate) meeting_cap: Option<ClusterMeetingCap>,
}

struct DirStandbySlot {
    standby_id: u64,
    holder_node: String,
    reg_id: u64,
    deadline_unix: Option<u64>,
}

struct DirPendingDial {
    dial_id: u64,
    reg_id: u64,
    dialer_node: String,
    epoch: u64,
}

#[derive(Clone, Copy)]
struct DirMeetingEntry {
    issuer: [u8; 32],
    stream_used: bool,
}

struct DirEntry {
    reg_id: u64,
    dir_gen: u64,
    holder_node: String,
    epoch: u64,
    fast_open: bool,
    deadline_unix: Option<u64>,
    meeting: Option<DirMeetingEntry>,
    standby: VecDeque<DirStandbySlot>,
    pending: HashMap<[u8; 16], DirPendingDial>,
    /// `stream_id -> (dialer_node, acceptor_node)`.
    active_streams: HashMap<u64, (String, String)>,
}

struct ConnIndexEntry {
    dial_id: u64,
    dialer_node: String,
    expires_at: Instant,
}

#[derive(Default)]
struct IssuerState {
    live: HashMap<(String, u64), IssuerLiveHold>,
    window: HashMap<String, u64>,
    streams: HashMap<String, u64>,
}

struct IssuerSnapshot {
    live: Vec<IssuerLiveHold>,
    window: Vec<(String, u64)>,
    streams: Vec<(String, u64)>,
}

impl IssuerState {
    fn prune(&mut self, now_unix: u64) {
        self.live.retain(|_, hold| hold.deadline_unix > now_unix);
        self.window
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) < MEETING_ISSUER_WINDOW_SECS);
        let stream_span = MEETING_ISSUER_WINDOW_SECS + MEETING_STREAM_MAX_SECS;
        self.streams
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) < stream_span);
    }

    fn live_count(&self, now_unix: u64, exclude: Option<&(String, u64)>) -> usize {
        self.live
            .iter()
            .filter(|(k, hold)| {
                exclude != Some(*k)
                    && now_unix < hold.deadline_unix
                    && (hold.control_open || hold.stream_running)
            })
            .count()
    }

    fn snapshot(&self) -> IssuerSnapshot {
        IssuerSnapshot {
            live: self.live.values().cloned().collect(),
            window: self.window.iter().map(|(k, &v)| (k.clone(), v)).collect(),
            streams: self.streams.iter().map(|(k, &v)| (k.clone(), v)).collect(),
        }
    }
}

#[derive(Default)]
struct DirectoryState {
    v1: HashMap<[u8; 32], DirEntry>,
    v2: HashMap<[u8; 32], DirEntry>,
    v1_bindings: HashMap<[u8; 32], MeetingBinding>,
    conn_v1: HashMap<[u8; 16], ConnIndexEntry>,
    conn_v2: HashMap<[u8; 16], ConnIndexEntry>,
    issuers: HashMap<[u8; 32], IssuerState>,
}

struct LocalRegV1 {
    key: [u8; 32],
    reg_id: u64,
    dir_gen: u64,
    fast_open: bool,
    deadline_unix: Option<u64>,
    delegated: Option<([u8; 32], u64)>,
    stream_used: bool,
    incoming_tx: mpsc::Sender<IncomingV1Notification>,
    ended: Arc<Notify>,
    displaced: Arc<AtomicBool>,
}

struct LocalRegV2 {
    key: [u8; 32],
    epoch: u64,
    reg_id: u64,
    dir_gen: u64,
    fast_open: bool,
    deadline_unix: Option<u64>,
    incoming_tx: mpsc::Sender<IncomingV2Notification>,
    ended: Arc<Notify>,
    displaced: Arc<AtomicBool>,
}

struct LocalStandbyV1 {
    key: [u8; 32],
    standby_id: u64,
    reg_id: u64,
    deadline_unix: Option<u64>,
    dispatch_tx: Option<oneshot::Sender<ClusterStandbyActivation<IncomingV1Notification>>>,
    ended: Arc<Notify>,
}

struct LocalStandbyV2 {
    key: [u8; 32],
    epoch: u64,
    standby_id: u64,
    reg_id: u64,
    deadline_unix: Option<u64>,
    dispatch_tx: Option<oneshot::Sender<ClusterStandbyActivation<IncomingV2Notification>>>,
    ended: Arc<Notify>,
}

struct LocalPendingDial {
    dial_id: u64,
    target_key: [u8; 32],
    epoch: u64,
    reg_id: u64,
    reg_holder_node: String,
    match_tx: oneshot::Sender<ClusterDialMatch>,
}

#[derive(Clone)]
struct LocalMeetingStream {
    issuer: [u8; 32],
    reg_holder_node: String,
    reg_id: u64,
    mailbox_key: [u8; 32],
    deadline_unix: u64,
}

struct PendingBridge {
    token: [u8; 16],
    expected_peer: Option<String>,
    created_at: Instant,
    tx: oneshot::Sender<(String, SpliceTransport)>,
}

#[derive(Default)]
struct LocalSocketState {
    regs_v1: HashMap<u64, LocalRegV1>,
    regs_v2: HashMap<u64, LocalRegV2>,
    standby_v1: HashMap<u64, LocalStandbyV1>,
    standby_v2: HashMap<u64, LocalStandbyV2>,
    pending_v1: HashMap<[u8; 16], LocalPendingDial>,
    pending_v2: HashMap<[u8; 16], LocalPendingDial>,
    meeting_streams: HashMap<u64, LocalMeetingStream>,
    pending_bridges: Vec<PendingBridge>,
}

struct PeerStatus {
    last_seen: Option<Instant>,
    offset_ms: i64,
    draining: bool,
    heartbeat_acked: bool,
    seen_peers: HashSet<String>,
    seen_offsets: HashMap<String, i64>,
    active_members: Vec<String>,
}

struct MembershipState {
    peers: HashMap<String, PeerStatus>,
    active_members: Vec<String>,
    draining_peers: HashSet<String>,
    has_quorum: bool,
    reconcile_epoch: u64,
}

struct PeerLink {
    node_id: String,
    control_addr: SocketAddr,
    data_addr: Mutex<SocketAddr>,
    outbound_tx: Mutex<Option<mpsc::Sender<ControlEnvelope>>>,
    inflight: Mutex<HashMap<u64, oneshot::Sender<Result<ClusterRpcResp, String>>>>,
    heartbeat_inflight: Mutex<HashMap<u64, Instant>>,
}

impl PeerLink {
    fn new(node_id: String, addr: SocketAddr) -> Self {
        Self {
            node_id,
            control_addr: addr,
            data_addr: Mutex::new(addr),
            outbound_tx: Mutex::new(None),
            inflight: Mutex::new(HashMap::new()),
            heartbeat_inflight: Mutex::new(HashMap::new()),
        }
    }

    fn data_addr(&self) -> SocketAddr {
        *self
            .data_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_data_addr(&self, addr: SocketAddr) {
        *self
            .data_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = addr;
    }

    fn has_sender(&self) -> bool {
        self.outbound_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn set_sender(&self, tx: Option<mpsc::Sender<ControlEnvelope>>) {
        *self
            .outbound_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tx;
    }

    fn fail_all_inflight(&self, reason: &str) {
        let pending = {
            let mut map = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *map)
        };
        for (_, tx) in pending {
            let _ = tx.send(Err(reason.to_owned()));
        }
        self.heartbeat_inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn try_send_envelope(&self, env: ControlEnvelope) -> bool {
        let tx = self
            .outbound_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        tx.is_some_and(|sender| sender.try_send(env).is_ok())
    }
}

struct ClusterLimits {
    max_mailboxes: usize,
    max_pending_per_mailbox: usize,
    max_active_per_mailbox: usize,
    accept_timeout: Duration,
    write_timeout: Duration,
    bridge_write_timeout: Duration,
    idle_timeout: Duration,
    meeting: Option<MeetingTicketConfig>,
}

/// Active multi-node mTLS 1.3 relay mesh coordinator attached to a `RelayServer`.
pub(crate) struct ClusterNode {
    node_id: String,
    local_addr: SocketAddr,
    advertise_addr: Option<SocketAddr>,
    configured_size: usize,
    heartbeat_interval: Duration,
    dead_timeout: Duration,
    max_clock_skew_ms: i64,
    limits: ClusterLimits,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    draining: Arc<AtomicBool>,
    fence_notify: Arc<Notify>,
    has_quorum: AtomicBool,
    tls_acceptor: TlsAcceptor,
    tls_connector: TlsConnector,
    peer_links: HashMap<String, Arc<PeerLink>>,
    membership: Mutex<MembershipState>,
    dir: Mutex<DirectoryState>,
    local: Mutex<LocalSocketState>,
    hasher: RandomState,
    key_locks: Vec<Arc<AsyncMutex<()>>>,
    issuer_locks: Vec<Arc<AsyncMutex<()>>>,
    next_req_id: AtomicU64,
    next_local_id: AtomicU64,
    next_dir_gen: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

impl ClusterNode {
    /// Validates `cluster_cfg`, binds the mTLS mesh TCP listener, and spawns peer link &
    /// heartbeat background tasks.
    pub(crate) async fn bind_and_start(
        relay_cfg: &RelayConfig,
        cluster_cfg: &ClusterConfig,
        draining: Arc<AtomicBool>,
        fence_notify: Arc<Notify>,
    ) -> Result<Arc<Self>, RelayError> {
        validate_node_id(&cluster_cfg.node_id)?;
        if cluster_cfg.heartbeat_interval < Duration::from_millis(10) {
            return Err(RelayError::InvalidConfig(
                "cluster heartbeat_interval must be >= 10 ms".to_owned(),
            ));
        }
        if cluster_cfg.dead_timeout <= cluster_cfg.heartbeat_interval {
            return Err(RelayError::InvalidConfig(
                "cluster dead_timeout must be greater than heartbeat_interval".to_owned(),
            ));
        }
        if cluster_cfg.max_clock_skew < Duration::from_millis(100) {
            return Err(RelayError::InvalidConfig(
                "cluster max_clock_skew must be >= 100 ms".to_owned(),
            ));
        }

        let mut peer_map: HashMap<String, SocketAddr> = HashMap::new();
        for peer in &cluster_cfg.peers {
            validate_node_id(&peer.node_id)?;
            if peer.node_id == cluster_cfg.node_id {
                continue;
            }
            if let Some(&existing) = peer_map.get(&peer.node_id) {
                if existing != peer.addr {
                    return Err(RelayError::InvalidConfig(format!(
                        "conflicting addresses for cluster peer '{}': {existing} vs {}",
                        peer.node_id, peer.addr
                    )));
                }
            } else {
                peer_map.insert(peer.node_id.clone(), peer.addr);
            }
        }

        if let Some(adv) = cluster_cfg.advertise_addr
            && (adv.port() == 0 || adv.ip().is_unspecified())
        {
            return Err(RelayError::InvalidConfig(format!(
                "cluster advertise_addr '{adv}' must have a routable IP and non-zero port"
            )));
        }

        let (tls_acceptor, tls_connector) = build_cluster_tls(&cluster_cfg.tls)?;
        let listener = TcpListener::bind(cluster_cfg.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let advertise_addr = cluster_cfg.advertise_addr.or_else(|| {
            (!local_addr.ip().is_unspecified() && local_addr.port() != 0).then_some(local_addr)
        });

        let configured_size = 1usize.saturating_add(peer_map.len());
        if configured_size > MAX_CLUSTER_SIZE {
            return Err(RelayError::InvalidConfig(format!(
                "cluster size {configured_size} exceeds maximum {MAX_CLUSTER_SIZE}"
            )));
        }
        let initial_quorum = configured_size == 1;
        let initial_members = if initial_quorum {
            vec![cluster_cfg.node_id.clone()]
        } else {
            Vec::new()
        };

        let mut peer_links = HashMap::with_capacity(peer_map.len());
        let mut peer_statuses = HashMap::with_capacity(peer_map.len());
        for (pid, addr) in peer_map {
            peer_links.insert(pid.clone(), Arc::new(PeerLink::new(pid.clone(), addr)));
            peer_statuses.insert(
                pid,
                PeerStatus {
                    last_seen: None,
                    offset_ms: 0,
                    draining: false,
                    heartbeat_acked: false,
                    seen_peers: HashSet::new(),
                    seen_offsets: HashMap::new(),
                    active_members: Vec::new(),
                },
            );
        }

        #[cfg(feature = "test-hooks")]
        let clock_ms: Arc<dyn Fn() -> u64 + Send + Sync> =
            if let Some(clk) = relay_cfg.clock.clone() {
                Arc::new(move || clk().saturating_mul(1000))
            } else {
                Arc::new(system_unix_ms)
            };
        #[cfg(not(feature = "test-hooks"))]
        let clock_ms: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(system_unix_ms);

        let now_ms = clock_ms();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let key_locks = (0..ASYNC_LOCK_SHARDS)
            .map(|_| Arc::new(AsyncMutex::new(())))
            .collect();
        let issuer_locks = (0..ASYNC_LOCK_SHARDS)
            .map(|_| Arc::new(AsyncMutex::new(())))
            .collect();

        let node = Arc::new(Self {
            node_id: cluster_cfg.node_id.clone(),
            local_addr,
            advertise_addr,
            configured_size,
            heartbeat_interval: cluster_cfg.heartbeat_interval,
            dead_timeout: cluster_cfg.dead_timeout,
            max_clock_skew_ms: i64::try_from(cluster_cfg.max_clock_skew.as_millis())
                .unwrap_or(i64::MAX),
            limits: ClusterLimits {
                max_mailboxes: relay_cfg.max_mailboxes.max(1),
                max_pending_per_mailbox: relay_cfg.max_pending_per_mailbox,
                max_active_per_mailbox: relay_cfg.max_active_per_mailbox,
                accept_timeout: relay_cfg.accept_timeout,
                write_timeout: relay_cfg.write_timeout,
                bridge_write_timeout: relay_cfg.bridge_write_timeout,
                idle_timeout: relay_cfg.idle_timeout,
                meeting: relay_cfg.meeting,
            },
            clock_ms,
            draining,
            fence_notify,
            has_quorum: AtomicBool::new(initial_quorum),
            tls_acceptor,
            tls_connector,
            peer_links,
            membership: Mutex::new(MembershipState {
                peers: peer_statuses,
                active_members: initial_members,
                draining_peers: HashSet::new(),
                has_quorum: initial_quorum,
                reconcile_epoch: 0,
            }),
            dir: Mutex::new(DirectoryState::default()),
            local: Mutex::new(LocalSocketState::default()),
            hasher: RandomState::new(),
            key_locks,
            issuer_locks,
            next_req_id: AtomicU64::new(1),
            next_local_id: AtomicU64::new(1),
            next_dir_gen: AtomicU64::new(now_ms.saturating_mul(1 << 16).max(1)),
            shutdown_tx,
        });

        // Spawn inbound mTLS mesh accept loop.
        {
            let node_c = Arc::clone(&node);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        res = listener.accept() => {
                            let Ok((stream, _peer_addr)) = res else {
                                continue;
                            };
                            let n = Arc::clone(&node_c);
                            let sub_rx = rx.clone();
                            tokio::spawn(async move {
                                n.handle_inbound_mesh_conn(stream, sub_rx).await;
                            });
                        }
                    }
                }
            });
        }

        // Spawn persistent outbound mTLS control link per configured peer.
        for link in node.peer_links.values() {
            let node_c = Arc::clone(&node);
            let link_c = Arc::clone(link);
            let rx = shutdown_rx.clone();
            tokio::spawn(async move {
                node_c.run_peer_outbound_loop(link_c, rx).await;
            });
        }

        // Spawn periodic heartbeat & quorum evaluation loop.
        {
            let node_c = Arc::clone(&node);
            let mut rx = shutdown_rx;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(node_c.heartbeat_interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tick.tick() => {
                            node_c.sweep_expired_conn_index();
                            node_c.send_heartbeats();
                            node_c.recompute_quorum();
                        }
                    }
                }
            });
        }

        Ok(node)
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn has_quorum(&self) -> bool {
        self.has_quorum.load(Ordering::Acquire)
    }

    pub(crate) fn active_member_count(&self) -> usize {
        let mem = self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if mem.has_quorum {
            mem.active_members.len()
        } else {
            0
        }
    }

    pub(crate) fn now_unix_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    pub(crate) fn now_unix_secs(&self) -> u64 {
        self.now_unix_ms() / 1000
    }

    pub(crate) fn alloc_id(&self) -> u64 {
        loop {
            let id = self.next_local_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn alloc_dir_gen(&self) -> u64 {
        let floor = self.now_unix_ms().saturating_mul(1 << 16).max(1);
        loop {
            let cur = self.next_dir_gen.load(Ordering::Relaxed);
            let next = cur.max(floor).saturating_add(1);
            if self
                .next_dir_gen
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return next;
            }
        }
    }

    fn bump_dir_gen(&self, seen: u64) {
        let target = seen.saturating_add(1);
        let mut cur = self.next_dir_gen.load(Ordering::Relaxed);
        while cur < target {
            match self.next_dir_gen.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Signals graceful drain to peers immediately and removes this node from HRW ownership.
    pub(crate) fn notify_draining(self: &Arc<Self>) {
        self.draining.store(true, Ordering::Release);
        self.send_heartbeats();
        self.recompute_quorum();
    }

    /// Stops all background mesh tasks and closes peer links.
    pub(crate) fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        for link in self.peer_links.values() {
            link.set_sender(None);
            link.fail_all_inflight("offline");
        }
    }

    fn key_lock(&self, key: &[u8; 32]) -> Arc<AsyncMutex<()>> {
        let idx = (self.hasher.hash_one(key) as usize) % self.key_locks.len();
        Arc::clone(&self.key_locks[idx])
    }

    fn issuer_lock(&self, issuer: &[u8; 32]) -> Arc<AsyncMutex<()>> {
        let idx = (self.hasher.hash_one(issuer) as usize) % self.issuer_locks.len();
        Arc::clone(&self.issuer_locks[idx])
    }

    fn active_members_snapshot(&self) -> Vec<String> {
        self.membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_members
            .clone()
    }

    fn owner_for(&self, domain: HrwDomain, key: &[u8]) -> Option<String> {
        let members = self.active_members_snapshot();
        hrw_owner(&members, domain, key).map(str::to_owned)
    }

    fn backup_for(&self, domain: HrwDomain, key: &[u8]) -> Option<String> {
        let members = self.active_members_snapshot();
        hrw_backup(&members, domain, key).map(str::to_owned)
    }

    fn seen_peers_snapshot(&self) -> (Vec<String>, Vec<(String, i64)>, Vec<String>) {
        let now = Instant::now();
        let mem = self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut peers = Vec::with_capacity(mem.peers.len() + 1);
        let mut offsets = Vec::with_capacity(mem.peers.len());
        if !self.draining.load(Ordering::Acquire) {
            peers.push(self.node_id.clone());
        }
        for (pid, st) in &mem.peers {
            let link_up = self.peer_links.get(pid).is_some_and(|l| l.has_sender());
            if link_up
                && !st.draining
                && st
                    .last_seen
                    .is_some_and(|t| now.saturating_duration_since(t) <= self.dead_timeout)
            {
                peers.push(pid.clone());
                if st.heartbeat_acked {
                    offsets.push((pid.clone(), st.offset_ms));
                }
            }
        }
        let active = if mem.has_quorum {
            mem.active_members.clone()
        } else {
            Vec::new()
        };
        (peers, offsets, active)
    }

    fn sweep_expired_conn_index(&self) {
        let now = Instant::now();
        let now_unix = self.now_unix_secs();
        let mut dir = self
            .dir
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        dir.conn_v1.retain(|_, entry| entry.expires_at > now);
        dir.conn_v2.retain(|_, entry| entry.expires_at > now);
        dir.v1_bindings.retain(|_, b| b.deadline_unix > now_unix);
        dir.issuers.retain(|_, state| {
            state.prune(now_unix);
            !state.live.is_empty() || !state.window.is_empty() || !state.streams.is_empty()
        });
    }

    fn send_heartbeats(&self) {
        let draining = self.draining.load(Ordering::Acquire);
        for link in self.peer_links.values() {
            let seq = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            {
                let mut hb = link
                    .heartbeat_inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if hb.len() > 64 {
                    let cutoff = Instant::now();
                    hb.retain(|_, t| cutoff.saturating_duration_since(*t) < self.dead_timeout);
                }
                hb.insert(seq, Instant::now());
            }
            let sent = link.try_send_envelope(ControlEnvelope::Heartbeat { seq, draining });
            if !sent {
                link.heartbeat_inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&seq);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outbound_heartbeat_ack(
        self: &Arc<Self>,
        peer_id: &str,
        peer_wall_ms: u64,
        rtt_ms: u64,
        draining: bool,
        seen_peers: Vec<String>,
        seen_offsets: Vec<(String, i64)>,
        active_members: Vec<String>,
    ) {
        let local_ms = self.now_unix_ms();
        let adjusted_local = local_ms.saturating_sub(rtt_ms / 2);
        let diff = i128::from(peer_wall_ms) - i128::from(adjusted_local);
        let offset_ms =
            i64::try_from(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).unwrap_or(0);
        {
            let mut mem = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = mem.peers.get_mut(peer_id) {
                st.last_seen = Some(Instant::now());
                st.offset_ms = offset_ms;
                st.draining = draining;
                st.heartbeat_acked = true;
                st.seen_peers = seen_peers.into_iter().collect();
                st.seen_offsets = seen_offsets.into_iter().collect();
                st.active_members = active_members;
            }
        }
        self.recompute_quorum();
    }

    fn note_peer_draining(self: &Arc<Self>, peer_id: &str) {
        let changed = {
            let mut mem = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = mem.peers.get_mut(peer_id)
                && !st.draining
            {
                st.draining = true;
                true
            } else {
                false
            }
        };
        if changed {
            self.recompute_quorum();
        }
    }

    fn mark_peer_outbound_down(self: &Arc<Self>, peer_id: &str) {
        {
            let mut mem = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = mem.peers.get_mut(peer_id) {
                st.heartbeat_acked = false;
                st.seen_peers.clear();
                st.seen_offsets.clear();
                st.active_members.clear();
            }
        }
        self.recompute_quorum();
    }

    fn is_clique_skew_coherent(
        &self,
        clique: &[usize],
        nodes: &[String],
        mem: &MembershipState,
    ) -> bool {
        let check_perspective = |offsets: &mut Vec<i64>| -> bool {
            offsets.sort_unstable();
            let median = if offsets.len() & 1 == 1 {
                offsets[offsets.len() / 2]
            } else {
                let hi = offsets[offsets.len() / 2];
                let lo = offsets[offsets.len() / 2 - 1];
                lo + (hi - lo) / 2
            };
            let max_skew = self.max_clock_skew_ms as u128;
            if offsets
                .iter()
                .any(|off| i128::from(*off).abs_diff(i128::from(median)) > max_skew)
            {
                return false;
            }
            if offsets.len() == 2 {
                let spread = i128::from(offsets[0]).abs_diff(i128::from(offsets[1]));
                if spread > max_skew {
                    return false;
                }
            }
            true
        };

        let mut offsets = Vec::with_capacity(clique.len());
        for &u in clique {
            let u_id = &nodes[u];
            offsets.clear();
            if u_id == &self.node_id {
                for &v in clique {
                    let v_id = &nodes[v];
                    if v == u {
                        offsets.push(0);
                    } else if let Some(st) = mem.peers.get(v_id) {
                        offsets.push(st.offset_ms);
                    } else {
                        return false;
                    }
                }
            } else {
                let Some(u_st) = mem.peers.get(u_id) else {
                    return false;
                };
                for &v in clique {
                    let v_id = &nodes[v];
                    if v == u {
                        offsets.push(0);
                    } else if let Some(&off) = u_st.seen_offsets.get(v_id) {
                        offsets.push(off);
                    } else if u_st.seen_peers.contains(v_id) && u_st.seen_offsets.is_empty() {
                        let v_off = if v_id == &self.node_id {
                            0
                        } else if let Some(v_st) = mem.peers.get(v_id) {
                            v_st.offset_ms
                        } else {
                            return false;
                        };
                        offsets.push(v_off.saturating_sub(u_st.offset_ms));
                    } else {
                        return false;
                    }
                }
            }
            if !check_perspective(&mut offsets) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn find_best_clique(
        &self,
        nodes: &[String],
        adj: &[Vec<bool>],
        mem: &MembershipState,
        require_self_idx: Option<usize>,
        quorum_needed: usize,
        cur: &mut Vec<usize>,
        candidates: &[usize],
        best: &mut Option<Vec<String>>,
    ) {
        let best_len = best.as_ref().map_or(0, Vec::len);
        if cur.len() + candidates.len() < quorum_needed.max(best_len) {
            return;
        }
        if candidates.is_empty() {
            if cur.len() < quorum_needed {
                return;
            }
            if !self.is_clique_skew_coherent(cur, nodes, mem) {
                return;
            }
            if require_self_idx.is_some() {
                for &u in cur.iter() {
                    let u_id = &nodes[u];
                    if u_id == &self.node_id {
                        continue;
                    }
                    if let Some(st) = mem.peers.get(u_id)
                        && st.active_members.len() >= cur.len()
                        && !st.active_members.contains(&self.node_id)
                    {
                        return;
                    }
                }
            }
            let mut ids: Vec<String> = cur.iter().map(|&i| nodes[i].clone()).collect();
            ids.sort();
            let replace = match best {
                None => true,
                Some(prev) => ids.len() > prev.len() || (ids.len() == prev.len() && ids < *prev),
            };
            if replace {
                *best = Some(ids);
            }
            return;
        }

        let v = candidates[0];
        let rest = &candidates[1..];
        let next_with: Vec<usize> = rest.iter().copied().filter(|&u| adj[v][u]).collect();
        if cur.len() + 1 + next_with.len() >= quorum_needed.max(best_len) {
            cur.push(v);
            self.find_best_clique(
                nodes,
                adj,
                mem,
                require_self_idx,
                quorum_needed,
                cur,
                &next_with,
                best,
            );
            cur.pop();
        }
        self.find_best_clique(
            nodes,
            adj,
            mem,
            require_self_idx,
            quorum_needed,
            cur,
            rest,
            best,
        );
    }

    fn recompute_quorum(self: &Arc<Self>) {
        let now = Instant::now();
        let self_draining = self.draining.load(Ordering::Acquire);
        let quorum_needed = (self.configured_size / 2) + 1;

        let (fence_local, dead_nodes, reconcile_needed, reconcile_epoch) = {
            let mut mem = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            // Gather reachable, non-draining, mutually-seeing peers.
            let mut nodes: Vec<String> = Vec::with_capacity(mem.peers.len() + 1);
            if !self_draining {
                nodes.push(self.node_id.clone());
            }
            for (pid, st) in &mem.peers {
                let link_up = self.peer_links.get(pid).is_some_and(|l| l.has_sender());
                let fresh = link_up
                    && st
                        .last_seen
                        .is_some_and(|t| now.saturating_duration_since(t) <= self.dead_timeout);
                let mutual = st.heartbeat_acked && st.seen_peers.contains(&self.node_id);
                if fresh && !st.draining && mutual {
                    nodes.push(pid.clone());
                }
            }
            nodes.sort();

            let (new_quorum, new_members) = if self.configured_size == 1 {
                if self_draining {
                    (false, Vec::new())
                } else {
                    (true, vec![self.node_id.clone()])
                }
            } else if nodes.len() < quorum_needed {
                (false, Vec::new())
            } else {
                let n = nodes.len();
                let mut adj = vec![vec![false; n]; n];
                let sees = |u_id: &str, v_id: &str| -> bool {
                    if u_id == self.node_id {
                        true
                    } else if let Some(st) = mem.peers.get(u_id) {
                        st.seen_peers.contains(v_id)
                    } else {
                        false
                    }
                };
                for i in 0..n {
                    adj[i][i] = true;
                    for j in (i + 1)..n {
                        let ok = sees(&nodes[i], &nodes[j]) && sees(&nodes[j], &nodes[i]);
                        adj[i][j] = ok;
                        adj[j][i] = ok;
                    }
                }

                let mut best: Option<Vec<String>> = None;
                let mut cur = Vec::with_capacity(n);
                let (require_self_idx, initial_cands): (Option<usize>, Vec<usize>) =
                    if self_draining {
                        (None, (0..n).collect())
                    } else {
                        let self_idx = nodes
                            .iter()
                            .position(|id| id == &self.node_id)
                            .expect("self in nodes when not draining");
                        cur.push(self_idx);
                        let cands = (0..n)
                            .filter(|&i| i != self_idx && adj[self_idx][i])
                            .collect();
                        (Some(self_idx), cands)
                    };
                self.find_best_clique(
                    &nodes,
                    &adj,
                    &mem,
                    require_self_idx,
                    quorum_needed,
                    &mut cur,
                    &initial_cands,
                    &mut best,
                );
                match best {
                    Some(ids) => (!self_draining, ids),
                    None => (false, Vec::new()),
                }
            };

            let prev_quorum = mem.has_quorum;
            let prev_members = std::mem::replace(&mut mem.active_members, new_members.clone());
            mem.has_quorum = new_quorum;
            self.has_quorum.store(new_quorum, Ordering::Release);

            let membership_changed = prev_members != new_members;
            let new_set: HashSet<&str> = new_members.iter().map(String::as_str).collect();
            let mut dead_nodes: Vec<String> = Vec::new();
            for id in prev_members {
                if id == self.node_id || new_set.contains(id.as_str()) {
                    continue;
                }
                let still_draining_alive = mem.peers.get(&id).is_some_and(|st| {
                    st.draining
                        && self.peer_links.get(&id).is_some_and(|l| l.has_sender())
                        && st
                            .last_seen
                            .is_some_and(|t| now.saturating_duration_since(t) <= self.dead_timeout)
                });
                if still_draining_alive {
                    mem.draining_peers.insert(id);
                } else {
                    dead_nodes.push(id);
                }
            }
            let mut finished_draining = Vec::new();
            for id in &mem.draining_peers {
                let alive = mem.peers.get(id).is_some_and(|st| {
                    st.draining
                        && self.peer_links.get(id).is_some_and(|l| l.has_sender())
                        && st
                            .last_seen
                            .is_some_and(|t| now.saturating_duration_since(t) <= self.dead_timeout)
                });
                if !alive {
                    finished_draining.push(id.clone());
                }
            }
            for id in finished_draining {
                mem.draining_peers.remove(&id);
                if !new_set.contains(id.as_str())
                    && !mem.peers.get(&id).is_some_and(|s| !s.draining)
                {
                    dead_nodes.push(id);
                }
            }

            let fence_local = if self_draining {
                new_members.is_empty()
            } else {
                prev_quorum && !new_quorum
            };

            if membership_changed && !new_members.is_empty() {
                mem.reconcile_epoch = mem.reconcile_epoch.saturating_add(1);
                (fence_local, dead_nodes, true, mem.reconcile_epoch)
            } else {
                (fence_local, dead_nodes, false, mem.reconcile_epoch)
            }
        };

        if fence_local {
            self.fence_local_state();
        }
        if !dead_nodes.is_empty() {
            let node = Arc::clone(self);
            tokio::spawn(async move {
                node.purge_dead_nodes(&dead_nodes).await;
            });
        }
        if reconcile_needed {
            let node = Arc::clone(self);
            tokio::spawn(async move {
                node.reconcile_membership(reconcile_epoch).await;
            });
        }
    }

    fn fence_local_state(&self) {
        self.fence_notify.notify_waiters();
        let mut failed_dials = Vec::new();
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (_, reg) in local.regs_v1.drain() {
                reg.ended.notify_one();
            }
            for (_, reg) in local.regs_v2.drain() {
                reg.ended.notify_one();
            }
            for (_, sb) in local.standby_v1.drain() {
                sb.ended.notify_one();
            }
            for (_, sb) in local.standby_v2.drain() {
                sb.ended.notify_one();
            }
            for (_, dial) in local.pending_v1.drain() {
                failed_dials.push(dial.match_tx);
            }
            for (_, dial) in local.pending_v2.drain() {
                failed_dials.push(dial.match_tx);
            }
        }
        for tx in failed_dials {
            let _ = tx.send(ClusterDialMatch::Fail("offline".to_owned()));
        }
    }

    async fn purge_dead_nodes(self: &Arc<Self>, dead_nodes: &[String]) {
        let dead_set: HashSet<&str> = dead_nodes.iter().map(String::as_str).collect();
        let mut fail_remote: Vec<(String, bool, [u8; 16], u64)> = Vec::new();
        let mut del_conn_idx: Vec<(bool, [u8; 16], u64)> = Vec::new();
        let mut local_fails: Vec<oneshot::Sender<ClusterDialMatch>> = Vec::new();

        {
            let mut dir = self
                .dir
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dir = &mut *dir;

            for (is_v2, table) in [(false, &mut dir.v1), (true, &mut dir.v2)] {
                let mut dead_keys = Vec::new();
                for (key, entry) in table.iter_mut() {
                    if dead_set.contains(entry.holder_node.as_str()) {
                        dead_keys.push(*key);
                        for (&cid, p) in &entry.pending {
                            fail_remote.push((p.dialer_node.clone(), is_v2, cid, p.dial_id));
                            del_conn_idx.push((is_v2, cid, p.dial_id));
                        }
                    } else {
                        entry
                            .standby
                            .retain(|slot| !dead_set.contains(slot.holder_node.as_str()));
                        entry.active_streams.retain(|_, (d, a)| {
                            !dead_set.contains(d.as_str()) && !dead_set.contains(a.as_str())
                        });
                        let mut dead_cids = Vec::new();
                        for (&cid, p) in &entry.pending {
                            if dead_set.contains(p.dialer_node.as_str()) {
                                dead_cids.push((cid, p.dial_id));
                            }
                        }
                        for (cid, dial_id) in dead_cids {
                            entry.pending.remove(&cid);
                            del_conn_idx.push((is_v2, cid, dial_id));
                        }
                    }
                }
                for key in dead_keys {
                    table.remove(&key);
                }
            }

            dir.conn_v1
                .retain(|_, entry| !dead_set.contains(entry.dialer_node.as_str()));
            dir.conn_v2
                .retain(|_, entry| !dead_set.contains(entry.dialer_node.as_str()));

            // Drop orphaned live(I) holds anchored to dead nodes so live quotas recover immediately.
            for state in dir.issuers.values_mut() {
                state.live.retain(|_, hold| {
                    if dead_set.contains(hold.holder_node.as_str()) {
                        hold.control_open = false;
                    }
                    if hold
                        .stream_holder_node
                        .as_deref()
                        .is_some_and(|n| dead_set.contains(n))
                    {
                        hold.stream_running = false;
                        hold.stream_holder_node = None;
                    }
                    hold.control_open || hold.stream_running
                });
            }
        }

        // Fail locally parked pending dials targeting registrations held by dead nodes.
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let local = &mut *local;
            for pending_map in [&mut local.pending_v1, &mut local.pending_v2] {
                let cids: Vec<[u8; 16]> = pending_map
                    .iter()
                    .filter(|(_, p)| {
                        !p.reg_holder_node.is_empty()
                            && dead_set.contains(p.reg_holder_node.as_str())
                    })
                    .map(|(cid, _)| *cid)
                    .collect();
                for cid in cids {
                    if let Some(p) = pending_map.remove(&cid) {
                        local_fails.push(p.match_tx);
                    }
                }
            }
        }

        for tx in local_fails {
            let _ = tx.send(ClusterDialMatch::Fail("offline".to_owned()));
        }
        for (dialer_node, is_v2, conn_id, dial_id) in fail_remote {
            let _ = self
                .call_leaf_rpc(
                    &dialer_node,
                    LeafRpc::PeerFailPendingDial {
                        is_v2,
                        conn_id,
                        dial_id: Some(dial_id),
                        code: "offline".to_owned(),
                    },
                )
                .await;
        }
        for (is_v2, conn_id, dial_id) in del_conn_idx {
            let domain = if is_v2 {
                HrwDomain::ConnV2
            } else {
                HrwDomain::ConnV1
            };
            if let Some(owner) = self.owner_for(domain, &conn_id) {
                let _ = self
                    .call_leaf_rpc(
                        &owner,
                        LeafRpc::ConnIndexDelete {
                            is_v2,
                            conn_id,
                            dial_id: Some(dial_id),
                        },
                    )
                    .await;
            }
        }
    }

    async fn reconcile_membership(self: &Arc<Self>, epoch: u64) {
        if !self.has_quorum() {
            return;
        }
        let now = self.now_unix_secs();

        // 1. Push and merge unexpired binding[K] and (live(I), window(I), streams(I)) sets from
        //    surviving OldOwner/Backup nodes to NewOwner/NewBackup.
        let (bindings_snap, issuers_snap) = {
            let mut dir = self
                .dir
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            dir.v1_bindings.retain(|_, b| b.deadline_unix > now);
            let bindings: Vec<([u8; 32], MeetingBinding)> =
                dir.v1_bindings.iter().map(|(&k, &b)| (k, b)).collect();
            let mut issuers = Vec::new();
            for (&issuer, state) in &mut dir.issuers {
                state.prune(now);
                if !state.live.is_empty() || !state.window.is_empty() || !state.streams.is_empty() {
                    issuers.push((issuer, state.snapshot()));
                }
            }
            (bindings, issuers)
        };

        for (key, binding) in bindings_snap {
            let mut targets = Vec::new();
            if let Some(owner) = self.owner_for(HrwDomain::MailboxV1, &key) {
                targets.push(owner);
            }
            if let Some(backup) = self.backup_for(HrwDomain::MailboxV1, &key)
                && !targets.contains(&backup)
            {
                targets.push(backup);
            }
            for target in targets {
                let _ = self
                    .call_leaf_rpc(
                        &target,
                        LeafRpc::DirSyncBinding {
                            key,
                            issuer: binding.issuer,
                            deadline_unix: binding.deadline_unix,
                        },
                    )
                    .await;
            }
        }

        for (issuer, snap) in issuers_snap {
            let mut targets = Vec::new();
            if let Some(owner) = self.owner_for(HrwDomain::IssuerV1, &issuer) {
                targets.push(owner);
            }
            if let Some(backup) = self.backup_for(HrwDomain::IssuerV1, &issuer)
                && !targets.contains(&backup)
            {
                targets.push(backup);
            }
            for target in targets {
                let _ = self
                    .call_leaf_rpc(
                        &target,
                        LeafRpc::IssuerMergeState {
                            issuer,
                            live: snap.live.clone(),
                            window: snap.window.clone(),
                            streams: snap.streams.clone(),
                        },
                    )
                    .await;
            }
        }

        // 2. Re-push locally anchored live register, standby, active meeting stream, and pending
        //    dial bindings to their new HRW owners without dropping live sockets.
        let (v1_regs, v2_regs, v1_sbs, v2_sbs, active_meetings, pending_dials) = {
            let local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let v1_regs: Vec<_> = local
                .regs_v1
                .values()
                .filter(|r| !deadline_passed(r.deadline_unix, now))
                .map(|r| {
                    (
                        r.key,
                        r.reg_id,
                        r.dir_gen,
                        r.fast_open,
                        r.deadline_unix,
                        r.delegated,
                        r.stream_used,
                    )
                })
                .collect();
            let v2_regs: Vec<_> = local
                .regs_v2
                .values()
                .filter(|r| !deadline_passed(r.deadline_unix, now))
                .map(|r| {
                    (
                        r.key,
                        r.epoch,
                        r.reg_id,
                        r.dir_gen,
                        r.fast_open,
                        r.deadline_unix,
                    )
                })
                .collect();
            let v1_sbs: Vec<_> = local
                .standby_v1
                .values()
                .filter(|s| s.reg_id != 0 && !deadline_passed(s.deadline_unix, now))
                .map(|s| (s.key, s.standby_id, s.reg_id, s.deadline_unix))
                .collect();
            let v2_sbs: Vec<_> = local
                .standby_v2
                .values()
                .filter(|s| s.reg_id != 0 && !deadline_passed(s.deadline_unix, now))
                .map(|s| (s.key, s.epoch, s.standby_id, s.reg_id, s.deadline_unix))
                .collect();
            let active_meetings: Vec<_> = local
                .meeting_streams
                .values()
                .filter(|m| m.deadline_unix > now)
                .cloned()
                .collect();
            let mut pending = Vec::new();
            for (&cid, p) in &local.pending_v1 {
                if p.reg_id != 0 {
                    pending.push((false, p.target_key, p.epoch, cid, p.dial_id, p.reg_id));
                }
            }
            for (&cid, p) in &local.pending_v2 {
                if p.reg_id != 0 {
                    pending.push((true, p.target_key, p.epoch, cid, p.dial_id, p.reg_id));
                }
            }
            (v1_regs, v2_regs, v1_sbs, v2_sbs, active_meetings, pending)
        };

        // Bail early if a newer membership change superseded this pass.
        if self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconcile_epoch
            != epoch
        {
            return;
        }

        for (key, reg_id, dir_gen, fast_open, deadline_unix, delegated, stream_used) in v1_regs {
            if let Some(owner) = self.owner_for(HrwDomain::MailboxV1, &key) {
                let res = self
                    .call_rpc(
                        &owner,
                        ClusterRpc::DirRegister {
                            is_v2: false,
                            key,
                            epoch: 0,
                            holder_node: self.node_id.clone(),
                            reg_id,
                            fast_open,
                            deadline_unix,
                            delegated,
                            stream_used,
                            reconcile: true,
                            reconcile_gen: dir_gen,
                            at_local_capacity: false,
                        },
                    )
                    .await;
                if matches!(res, Err(ref code) if code == "replaced") {
                    self.apply_local_displace(false, reg_id, true);
                }
            }
        }

        for (key, ep, reg_id, dir_gen, fast_open, deadline_unix) in v2_regs {
            if let Some(owner) = self.owner_for(HrwDomain::MailboxV2, &key) {
                let res = self
                    .call_rpc(
                        &owner,
                        ClusterRpc::DirRegister {
                            is_v2: true,
                            key,
                            epoch: ep,
                            holder_node: self.node_id.clone(),
                            reg_id,
                            fast_open,
                            deadline_unix,
                            delegated: None,
                            stream_used: false,
                            reconcile: true,
                            reconcile_gen: dir_gen,
                            at_local_capacity: false,
                        },
                    )
                    .await;
                if matches!(res, Err(ref code) if code == "replaced") {
                    self.apply_local_displace(true, reg_id, true);
                }
            }
        }

        for (key, standby_id, reg_id, deadline_unix) in v1_sbs {
            if let Some(owner) = self.owner_for(HrwDomain::MailboxV1, &key) {
                let _ = self
                    .call_rpc(
                        &owner,
                        ClusterRpc::DirStandbyPark {
                            is_v2: false,
                            key,
                            epoch: 0,
                            holder_node: self.node_id.clone(),
                            standby_id,
                            deadline_unix,
                            reconcile_reg_id: Some(reg_id),
                        },
                    )
                    .await;
            }
        }

        for (key, ep, standby_id, reg_id, deadline_unix) in v2_sbs {
            if let Some(owner) = self.owner_for(HrwDomain::MailboxV2, &key) {
                let _ = self
                    .call_rpc(
                        &owner,
                        ClusterRpc::DirStandbyPark {
                            is_v2: true,
                            key,
                            epoch: ep,
                            holder_node: self.node_id.clone(),
                            standby_id,
                            deadline_unix,
                            reconcile_reg_id: Some(reg_id),
                        },
                    )
                    .await;
            }
        }

        for stream in active_meetings {
            if let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &stream.issuer) {
                let _ = self
                    .call_leaf_rpc(
                        &owner_i,
                        LeafRpc::IssuerSyncLiveStream {
                            issuer: stream.issuer,
                            holder_node: stream.reg_holder_node,
                            reg_id: stream.reg_id,
                            mailbox_key: stream.mailbox_key,
                            deadline_unix: stream.deadline_unix,
                            stream_holder_node: self.node_id.clone(),
                        },
                    )
                    .await;
            }
        }

        for (is_v2, target_key, ep, conn_id, dial_id, reg_id) in pending_dials {
            let conn_domain = if is_v2 {
                HrwDomain::ConnV2
            } else {
                HrwDomain::ConnV1
            };
            if let Some(conn_owner) = self.owner_for(conn_domain, &conn_id) {
                let _ = self
                    .call_leaf_rpc(
                        &conn_owner,
                        LeafRpc::ConnIndexPut {
                            is_v2,
                            conn_id,
                            dial_id,
                            dialer_node: self.node_id.clone(),
                        },
                    )
                    .await;
            }
            let domain = if is_v2 {
                HrwDomain::MailboxV2
            } else {
                HrwDomain::MailboxV1
            };
            for attempt in 0..2 {
                let Some(owner) = self.owner_for(domain, &target_key) else {
                    break;
                };
                let res = self
                    .call_rpc(
                        &owner,
                        ClusterRpc::DirRestorePending {
                            is_v2,
                            target_key,
                            epoch: ep,
                            conn_id,
                            dial_id,
                            reg_id,
                            dialer_node: self.node_id.clone(),
                        },
                    )
                    .await;
                if matches!(res, Ok(ClusterRpcResp::Restored { inserted: true })) || attempt == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    async fn run_peer_outbound_loop(
        self: Arc<Self>,
        link: Arc<PeerLink>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut backoff = Duration::from_millis(50);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let connected = self.connect_peer_control(&link).await;
            match connected {
                Ok(tls_stream) => {
                    backoff = Duration::from_millis(50);
                    self.drive_peer_outbound(&link, tls_stream, &mut shutdown_rx)
                        .await;
                    link.set_sender(None);
                    link.fail_all_inflight("offline");
                    self.mark_peer_outbound_down(&link.node_id);
                }
                Err(_) => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_millis(500));
                        }
                    }
                }
            }
        }
    }

    async fn connect_peer_control(
        &self,
        link: &PeerLink,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
        let tcp = timeout(
            Duration::from_secs(2),
            TcpStream::connect(link.control_addr),
        )
        .await
        .map_err(|_| "connect timeout".to_owned())?
        .map_err(|e| format!("tcp connect: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let server_name =
            ServerName::try_from(link.node_id.clone()).map_err(|_| "bad server name".to_owned())?;
        let mut tls = timeout(
            Duration::from_secs(2),
            self.tls_connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "tls connect timeout".to_owned())?
        .map_err(|e| format!("tls connect: {e}"))?;

        timeout(Duration::from_secs(2), async {
            tls.write_all(&[STREAM_KIND_CONTROL]).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| "write stream kind timeout".to_owned())?
        .map_err(|e| format!("write stream kind: {e}"))?;

        let started = Instant::now();
        write_framed_json(
            &mut tls,
            &ControlEnvelope::Hello {
                node_id: self.node_id.clone(),
                draining: self.draining.load(Ordering::Acquire),
                advertise_addr: self.advertise_addr,
            },
            Duration::from_secs(2),
        )
        .await?;

        let ack: ControlEnvelope = timeout(Duration::from_secs(2), read_framed_json(&mut tls))
            .await
            .map_err(|_| "hello ack timeout".to_owned())??;
        let ControlEnvelope::HelloAck {
            node_id,
            wall_ms,
            draining,
            advertise_addr,
        } = ack
        else {
            return Err("unexpected response to Hello".to_owned());
        };
        if node_id != link.node_id {
            return Err("peer HelloAck node_id mismatch".to_owned());
        }
        if let Some(adv) = advertise_addr
            && adv.port() != 0
            && !adv.ip().is_unspecified()
        {
            link.set_data_addr(adv);
        }
        let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
        // Record initial outbound liveness and clock offset so seen_peers advertises this link
        // immediately; quorum still requires a mutual HeartbeatAck round-trip.
        {
            let local_ms = self.now_unix_ms();
            let adjusted = local_ms.saturating_sub(rtt_ms / 2);
            let diff = i128::from(wall_ms) - i128::from(adjusted);
            let offset_ms =
                i64::try_from(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).unwrap_or(0);
            let mut mem = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = mem.peers.get_mut(&link.node_id) {
                st.last_seen = Some(Instant::now());
                st.offset_ms = offset_ms;
                st.draining = draining;
            }
        }
        Ok(tls)
    }

    async fn drive_peer_outbound(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        tls: tokio_rustls::client::TlsStream<TcpStream>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let (mut rd, mut wr) = tokio::io::split(tls);
        let (tx, mut rx) = mpsc::channel::<ControlEnvelope>(256);
        link.set_sender(Some(tx));
        self.recompute_quorum();
        // Send an immediate heartbeat with full seen_peers list right after link setup.
        self.send_heartbeats();

        let writer = async move {
            while let Some(env) = rx.recv().await {
                if write_framed_json(&mut wr, &env, Duration::from_secs(2))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };

        let node_c = Arc::clone(self);
        let link_c = Arc::clone(link);
        let reader = async move {
            while let Ok(env) = read_framed_json::<_, ControlEnvelope>(&mut rd).await {
                match env {
                    ControlEnvelope::Response { req_id, result } => {
                        let waiter = link_c
                            .inflight
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&req_id);
                        if let Some(tx) = waiter {
                            let _ = tx.send(result);
                        }
                    }
                    ControlEnvelope::HeartbeatAck {
                        seq,
                        responder_wall_ms,
                        draining,
                        seen_peers,
                        seen_offsets,
                        active_members,
                    } => {
                        let sent = link_c
                            .heartbeat_inflight
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&seq);
                        let rtt_ms =
                            sent.map_or(0, |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(0));
                        node_c.record_outbound_heartbeat_ack(
                            &link_c.node_id,
                            responder_wall_ms,
                            rtt_ms,
                            draining,
                            seen_peers,
                            seen_offsets,
                            active_members,
                        );
                    }
                    _ => {}
                }
            }
        };

        tokio::select! {
            _ = shutdown_rx.changed() => {}
            _ = writer => {}
            _ = reader => {}
        }
    }

    async fn handle_inbound_mesh_conn(
        self: Arc<Self>,
        stream: TcpStream,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let _ = stream.set_nodelay(true);
        let Ok(Ok(mut tls)) =
            timeout(Duration::from_secs(3), self.tls_acceptor.accept(stream)).await
        else {
            return;
        };
        let leaf_der = {
            let (_, server_conn) = tls.get_ref();
            match server_conn.peer_certificates().and_then(|c| c.first()) {
                Some(cert) => cert.as_ref().to_vec(),
                None => return,
            }
        };

        let mut kind = [0u8; 1];
        if !timeout(Duration::from_secs(2), tls.read_exact(&mut kind))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return;
        }

        match kind[0] {
            STREAM_KIND_CONTROL => {
                let Ok(Ok(ControlEnvelope::Hello {
                    node_id,
                    draining,
                    advertise_addr,
                })) = timeout(Duration::from_secs(2), read_framed_json(&mut tls)).await
                else {
                    return;
                };
                let Some(peer_link) = self.peer_links.get(&node_id) else {
                    return;
                };
                if !peer_cert_matches_node_id(&leaf_der, &node_id) {
                    return;
                }
                if let Some(adv) = advertise_addr
                    && adv.port() != 0
                    && !adv.ip().is_unspecified()
                {
                    peer_link.set_data_addr(adv);
                }
                if write_framed_json(
                    &mut tls,
                    &ControlEnvelope::HelloAck {
                        node_id: self.node_id.clone(),
                        wall_ms: self.now_unix_ms(),
                        draining: self.draining.load(Ordering::Acquire),
                        advertise_addr: self.advertise_addr,
                    },
                    Duration::from_secs(2),
                )
                .await
                .is_err()
                {
                    return;
                }
                if draining {
                    self.note_peer_draining(&node_id);
                }

                let (mut rd, mut wr) = tokio::io::split(tls);
                let (resp_tx, mut resp_rx) = mpsc::channel::<ControlEnvelope>(256);

                let writer = async move {
                    while let Some(env) = resp_rx.recv().await {
                        if write_framed_json(&mut wr, &env, Duration::from_secs(2))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };

                let node_c = Arc::clone(&self);
                let peer_id = node_id;
                let reader = async move {
                    while let Ok(env) = read_framed_json::<_, ControlEnvelope>(&mut rd).await {
                        match env {
                            ControlEnvelope::Heartbeat { seq, draining } => {
                                if draining {
                                    node_c.note_peer_draining(&peer_id);
                                }
                                let (seen_peers, seen_offsets, active_members) =
                                    node_c.seen_peers_snapshot();
                                let ack = ControlEnvelope::HeartbeatAck {
                                    seq,
                                    responder_wall_ms: node_c.now_unix_ms(),
                                    draining: node_c.draining.load(Ordering::Acquire),
                                    seen_peers,
                                    seen_offsets,
                                    active_members,
                                };
                                let _ = resp_tx.try_send(ack);
                            }
                            ControlEnvelope::Request { req_id, rpc } => {
                                let n = Arc::clone(&node_c);
                                let tx = resp_tx.clone();
                                tokio::spawn(async move {
                                    let result = n.handle_rpc_local(*rpc).await;
                                    let _ =
                                        tx.send(ControlEnvelope::Response { req_id, result }).await;
                                });
                            }
                            _ => {}
                        }
                    }
                };

                tokio::select! {
                    _ = shutdown_rx.changed() => {}
                    _ = writer => {}
                    _ = reader => {}
                }
            }
            STREAM_KIND_DATA => {
                let Ok(Ok(hello)) = timeout(
                    Duration::from_secs(2),
                    read_framed_json::<_, DataBridgeHello>(&mut tls),
                )
                .await
                else {
                    return;
                };
                if !self.peer_links.contains_key(&hello.node_id)
                    || !peer_cert_matches_node_id(&leaf_der, &hello.node_id)
                {
                    return;
                }
                if let Some(tx) =
                    self.take_pending_bridge(&hello.bridge_token, Some(&hello.node_id))
                {
                    let _ = tx.send((hello.node_id, SpliceTransport::ServerTls(Box::new(tls))));
                }
            }
            _ => {}
        }
    }

    async fn send_peer_rpc(
        &self,
        target_node: &str,
        rpc: ClusterRpc,
    ) -> Result<ClusterRpcResp, String> {
        let Some(link) = self.peer_links.get(target_node) else {
            return Err("offline".to_owned());
        };
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            link.inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(req_id, tx);
        }
        let sender = link
            .outbound_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(sender) = sender else {
            link.inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&req_id);
            return Err("offline".to_owned());
        };
        if sender
            .send(ControlEnvelope::Request {
                req_id,
                rpc: Box::new(rpc),
            })
            .await
            .is_err()
        {
            link.inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&req_id);
            return Err("offline".to_owned());
        }
        match timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) | Err(_) => {
                link.inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&req_id);
                Err("offline".to_owned())
            }
        }
    }

    async fn call_leaf_rpc(
        self: &Arc<Self>,
        target_node: &str,
        leaf: LeafRpc,
    ) -> Result<ClusterRpcResp, String> {
        if target_node == self.node_id {
            self.handle_leaf_rpc_local(leaf).await
        } else {
            self.send_peer_rpc(target_node, ClusterRpc::Leaf(Box::new(leaf)))
                .await
        }
    }

    async fn call_rpc(
        self: &Arc<Self>,
        target_node: &str,
        rpc: ClusterRpc,
    ) -> Result<ClusterRpcResp, String> {
        if target_node == self.node_id {
            self.handle_rpc_local(rpc).await
        } else {
            self.send_peer_rpc(target_node, rpc).await
        }
    }

    fn register_pending_bridge(
        &self,
        token: [u8; 16],
        expected_peer: Option<String>,
    ) -> Result<oneshot::Receiver<(String, SpliceTransport)>, &'static str> {
        let now = Instant::now();
        let (tx, rx) = oneshot::channel();
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        local
            .pending_bridges
            .retain(|b| now.saturating_duration_since(b.created_at) < PENDING_BRIDGE_TTL);
        if local.pending_bridges.len() >= MAX_PENDING_BRIDGES {
            return Err("capacity_exceeded");
        }
        local.pending_bridges.push(PendingBridge {
            token,
            expected_peer,
            created_at: now,
            tx,
        });
        Ok(rx)
    }

    fn take_pending_bridge(
        &self,
        presented_token: &[u8; 16],
        peer_node: Option<&str>,
    ) -> Option<oneshot::Sender<(String, SpliceTransport)>> {
        let now = Instant::now();
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        local
            .pending_bridges
            .retain(|b| now.saturating_duration_since(b.created_at) < PENDING_BRIDGE_TTL);
        let mut found_idx = None;
        for (i, entry) in local.pending_bridges.iter().enumerate() {
            let token_eq = bool::from(entry.token.ct_eq(presented_token));
            let peer_ok = match (&entry.expected_peer, peer_node) {
                (Some(exp), Some(actual)) => exp == actual,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if token_eq && peer_ok && found_idx.is_none() {
                found_idx = Some(i);
            }
        }
        found_idx.map(|i| local.pending_bridges.swap_remove(i).tx)
    }

    pub(crate) fn remove_pending_bridge(&self, token: &[u8; 16]) {
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        local
            .pending_bridges
            .retain(|b| !bool::from(b.token.ct_eq(token)));
    }

    /// Signals to the connecting dialer node that the acceptor/standby socket has delivered its
    /// control frame (`ready` or `incoming`) and is entering binary splice mode.
    pub(crate) async fn signal_bridge_ready(
        &self,
        transport: &mut SpliceTransport,
    ) -> Result<(), String> {
        timeout(self.limits.write_timeout + Duration::from_secs(1), async {
            transport.write_all(&[DATA_BRIDGE_READY_BYTE]).await?;
            transport.flush().await
        })
        .await
        .map_err(|_| "offline".to_owned())?
        .map_err(|_| "offline".to_owned())
    }

    /// Establishes a direct 1-hop mTLS 1.3 data splice stream to `peer_node` (or a local duplex
    /// pipe when `peer_node == self.node_id`), authenticates with single-use `bridge_token`, and
    /// awaits the peer's ready byte so failed acceptor `ready` writes fail the dialer with
    /// `"offline"`.
    pub(crate) async fn connect_data_bridge(
        &self,
        peer_node: &str,
        bridge_token: [u8; 16],
    ) -> Result<SpliceTransport, String> {
        let mut transport = if peer_node == self.node_id {
            let Some(tx) = self.take_pending_bridge(&bridge_token, Some(&self.node_id)) else {
                return Err("offline".to_owned());
            };
            let (a, b) = tokio::io::duplex(160 * 1024);
            tx.send((self.node_id.clone(), SpliceTransport::Local(b)))
                .map_err(|_| "offline".to_owned())?;
            SpliceTransport::Local(a)
        } else {
            let Some(link) = self.peer_links.get(peer_node) else {
                return Err("offline".to_owned());
            };
            let tcp = timeout(Duration::from_secs(2), TcpStream::connect(link.data_addr()))
                .await
                .map_err(|_| "offline".to_owned())?
                .map_err(|_| "offline".to_owned())?;
            let _ = tcp.set_nodelay(true);
            let server_name =
                ServerName::try_from(link.node_id.clone()).map_err(|_| "offline".to_owned())?;
            let mut tls = timeout(
                Duration::from_secs(2),
                self.tls_connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| "offline".to_owned())?
            .map_err(|_| "offline".to_owned())?;

            timeout(Duration::from_secs(2), async {
                tls.write_all(&[STREAM_KIND_DATA]).await?;
                tls.flush().await
            })
            .await
            .map_err(|_| "offline".to_owned())?
            .map_err(|_| "offline".to_owned())?;

            write_framed_json(
                &mut tls,
                &DataBridgeHello {
                    node_id: self.node_id.clone(),
                    bridge_token,
                },
                Duration::from_secs(2),
            )
            .await?;
            SpliceTransport::ClientTls(Box::new(tls))
        };

        let mut ready = [0u8; 1];
        let ready_wait = self.limits.write_timeout + Duration::from_secs(2);
        timeout(ready_wait, transport.read_exact(&mut ready))
            .await
            .map_err(|_| "offline".to_owned())?
            .map_err(|_| "offline".to_owned())?;
        if ready[0] != DATA_BRIDGE_READY_BYTE {
            return Err("offline".to_owned());
        }
        Ok(transport)
    }

    fn apply_local_displace(&self, is_v2: bool, reg_id: u64, send_replaced: bool) {
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_v2 {
            if let Some(reg) = local.regs_v2.remove(&reg_id) {
                if send_replaced {
                    reg.displaced.store(true, Ordering::Release);
                }
                reg.ended.notify_one();
            }
        } else if let Some(reg) = local.regs_v1.remove(&reg_id) {
            if send_replaced {
                reg.displaced.store(true, Ordering::Release);
            }
            reg.ended.notify_one();
        }
    }

    async fn replicate_issuer_backup(&self, issuer: [u8; 32], snap: IssuerSnapshot) {
        if let Some(backup) = self.backup_for(HrwDomain::IssuerV1, &issuer)
            && backup != self.node_id
        {
            let _ = self
                .send_peer_rpc(
                    &backup,
                    ClusterRpc::Leaf(Box::new(LeafRpc::IssuerSyncBackup {
                        issuer,
                        live: snap.live,
                        window: snap.window,
                        streams: snap.streams,
                    })),
                )
                .await;
        }
    }

    async fn handle_leaf_rpc_local(&self, leaf: LeafRpc) -> Result<ClusterRpcResp, String> {
        match leaf {
            LeafRpc::ConnIndexPut {
                is_v2,
                conn_id,
                dial_id,
                dialer_node,
            } => {
                let now = Instant::now();
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let map = if is_v2 {
                    &mut dir.conn_v2
                } else {
                    &mut dir.conn_v1
                };
                if let Some(existing) = map.get(&conn_id)
                    && existing.expires_at > now
                    && existing.dial_id != dial_id
                {
                    return Err("invalid_request".to_owned());
                }
                map.insert(
                    conn_id,
                    ConnIndexEntry {
                        dial_id,
                        dialer_node,
                        expires_at: now + self.limits.accept_timeout,
                    },
                );
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::ConnIndexLookup { is_v2, conn_id } => {
                let now = Instant::now();
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let map = if is_v2 {
                    &mut dir.conn_v2
                } else {
                    &mut dir.conn_v1
                };
                let found = match map.get(&conn_id) {
                    Some(entry) if entry.expires_at > now => true,
                    Some(_) => {
                        map.remove(&conn_id);
                        false
                    }
                    None => false,
                };
                Ok(ClusterRpcResp::ConnIndexFound { found })
            }
            LeafRpc::ConnIndexDelete {
                is_v2,
                conn_id,
                dial_id,
            } => {
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let map = if is_v2 {
                    &mut dir.conn_v2
                } else {
                    &mut dir.conn_v1
                };
                let should_remove = match (map.get(&conn_id), dial_id) {
                    (Some(entry), Some(id)) => entry.dial_id == id,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                if should_remove {
                    map.remove(&conn_id);
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::DirSyncBinding {
                key,
                issuer,
                deadline_unix,
            } => {
                let now = self.now_unix_secs();
                if deadline_unix > now {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let replace = dir.v1_bindings.get(&key).is_none_or(|cur| {
                        cur.deadline_unix <= now || cur.deadline_unix < deadline_unix
                    });
                    if replace {
                        dir.v1_bindings.insert(
                            key,
                            MeetingBinding {
                                issuer,
                                deadline_unix,
                            },
                        );
                    }
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::DirStreamEnded {
                is_v2,
                key,
                stream_id,
            } => {
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                if let Some(entry) = table.get_mut(&key) {
                    entry.active_streams.remove(&stream_id);
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerAdmitReg {
                issuer,
                holder_node,
                reg_id,
                mailbox_key,
                deadline_unix,
                exclude_reg,
                now_unix,
                dry_run,
            } => {
                let Some(limits) = self.limits.meeting else {
                    return Err("unauthorized".to_owned());
                };
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let state = dir.issuers.entry(issuer).or_default();
                    state.prune(now_unix);
                    let exclude_effective = exclude_reg.as_ref().filter(|key| {
                        !state
                            .live
                            .get(*key)
                            .is_some_and(|h| h.stream_running && now_unix < h.deadline_unix)
                    });
                    if state.live_count(now_unix, exclude_effective) >= limits.issuer_live_quota
                        || state.window.len() >= limits.issuer_window_admits
                    {
                        return Err("rate_limited".to_owned());
                    }
                    if dry_run {
                        return Ok(ClusterRpcResp::Ok);
                    }
                    let event_id = format!("{holder_node}:{reg_id}");
                    state.window.insert(event_id, now_unix);
                    state.live.insert(
                        (holder_node.clone(), reg_id),
                        IssuerLiveHold {
                            holder_node,
                            reg_id,
                            mailbox_key,
                            deadline_unix,
                            control_open: true,
                            stream_running: false,
                            stream_holder_node: None,
                        },
                    );
                    state.snapshot()
                };
                self.replicate_issuer_backup(issuer, snap).await;
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerControlClosed {
                issuer,
                holder_node,
                reg_id,
            } => {
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(state) = dir.issuers.get_mut(&issuer) {
                        let key = (holder_node, reg_id);
                        if let Some(hold) = state.live.get_mut(&key) {
                            hold.control_open = false;
                            if !hold.stream_running {
                                state.live.remove(&key);
                            }
                        }
                        Some(state.snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snap) = snap {
                    self.replicate_issuer_backup(issuer, snap).await;
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerClaimStream {
                issuer,
                holder_node,
                reg_id,
                claim_id,
                stream_holder_node,
                now_unix,
            } => {
                let Some(limits) = self.limits.meeting else {
                    return Err("unauthorized".to_owned());
                };
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let state = dir.issuers.entry(issuer).or_default();
                    state.prune(now_unix);
                    if state.streams.contains_key(&claim_id) {
                        return Err("unauthorized".to_owned());
                    }
                    if state.streams.len() >= limits.issuer_window_admits {
                        return Err("rate_limited".to_owned());
                    }
                    state.streams.insert(claim_id, now_unix);
                    if let Some(hold) = state.live.get_mut(&(holder_node, reg_id)) {
                        hold.stream_running = true;
                        hold.stream_holder_node = Some(stream_holder_node);
                    }
                    state.snapshot()
                };
                self.replicate_issuer_backup(issuer, snap).await;
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerRollbackStream {
                issuer,
                holder_node,
                reg_id,
                claim_id,
            } => {
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(state) = dir.issuers.get_mut(&issuer) {
                        state.streams.remove(&claim_id);
                        let key = (holder_node, reg_id);
                        if let Some(hold) = state.live.get_mut(&key) {
                            hold.stream_running = false;
                            hold.stream_holder_node = None;
                            if !hold.control_open {
                                state.live.remove(&key);
                            }
                        }
                        Some(state.snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snap) = snap {
                    self.replicate_issuer_backup(issuer, snap).await;
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerStreamEnded {
                issuer,
                holder_node,
                reg_id,
            } => {
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(state) = dir.issuers.get_mut(&issuer) {
                        let key = (holder_node, reg_id);
                        if let Some(hold) = state.live.get_mut(&key) {
                            hold.stream_running = false;
                            hold.stream_holder_node = None;
                            if !hold.control_open {
                                state.live.remove(&key);
                            }
                        }
                        Some(state.snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snap) = snap {
                    self.replicate_issuer_backup(issuer, snap).await;
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerSyncLiveStream {
                issuer,
                holder_node,
                reg_id,
                mailbox_key,
                deadline_unix,
                stream_holder_node,
            } => {
                let now = self.now_unix_secs();
                if deadline_unix <= now {
                    return Ok(ClusterRpcResp::Ok);
                }
                let lock = self.issuer_lock(&issuer);
                let _guard = lock.lock().await;
                let snap = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let state = dir.issuers.entry(issuer).or_default();
                    state.prune(now);
                    let key = (holder_node.clone(), reg_id);
                    let hold = state.live.entry(key).or_insert(IssuerLiveHold {
                        holder_node,
                        reg_id,
                        mailbox_key,
                        deadline_unix,
                        control_open: false,
                        stream_running: true,
                        stream_holder_node: Some(stream_holder_node.clone()),
                    });
                    hold.stream_running = true;
                    hold.stream_holder_node = Some(stream_holder_node);
                    state.snapshot()
                };
                self.replicate_issuer_backup(issuer, snap).await;
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerSyncBackup {
                issuer,
                live,
                window,
                streams,
            } => {
                let now = self.now_unix_secs();
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let state = dir.issuers.entry(issuer).or_default();
                state.live.clear();
                for hold in live {
                    if hold.deadline_unix > now {
                        state
                            .live
                            .insert((hold.holder_node.clone(), hold.reg_id), hold);
                    }
                }
                for (id, ts) in window {
                    state.window.entry(id).or_insert(ts);
                }
                for (id, ts) in streams {
                    state.streams.entry(id).or_insert(ts);
                }
                state.prune(now);
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::IssuerMergeState {
                issuer,
                live,
                window,
                streams,
            } => {
                let now = self.now_unix_secs();
                let active: HashSet<String> = self.active_members_snapshot().into_iter().collect();
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let state = dir.issuers.entry(issuer).or_default();
                for mut hold in live {
                    if hold.deadline_unix <= now {
                        continue;
                    }
                    if !active.contains(&hold.holder_node) {
                        hold.control_open = false;
                    }
                    if hold
                        .stream_holder_node
                        .as_ref()
                        .is_some_and(|n| !active.contains(n))
                    {
                        hold.stream_running = false;
                        hold.stream_holder_node = None;
                    }
                    if !(hold.control_open || hold.stream_running) {
                        continue;
                    }
                    let key = (hold.holder_node.clone(), hold.reg_id);
                    state
                        .live
                        .entry(key)
                        .and_modify(|existing| {
                            existing.control_open |= hold.control_open;
                            existing.stream_running |= hold.stream_running;
                            if existing.stream_holder_node.is_none() {
                                existing.stream_holder_node = hold.stream_holder_node.clone();
                            }
                            existing.deadline_unix = existing.deadline_unix.max(hold.deadline_unix);
                        })
                        .or_insert(hold);
                }
                for (id, ts) in window {
                    state.window.entry(id).or_insert(ts);
                }
                for (id, ts) in streams {
                    state.streams.entry(id).or_insert(ts);
                }
                state.prune(now);
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::PeerDisplaceReg {
                is_v2,
                reg_id,
                send_replaced,
            } => {
                self.apply_local_displace(is_v2, reg_id, send_replaced);
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::PeerCloseStandby { is_v2, standby_id } => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if is_v2 {
                    if let Some(sb) = local.standby_v2.remove(&standby_id) {
                        sb.ended.notify_one();
                    }
                } else if let Some(sb) = local.standby_v1.remove(&standby_id) {
                    sb.ended.notify_one();
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::PeerIncomingV1 {
                reg_id,
                conn_id,
                init_frame,
            } => {
                let tx = {
                    let local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    local.regs_v1.get(&reg_id).map(|r| r.incoming_tx.clone())
                };
                let Some(tx) = tx else {
                    return Err("offline".to_owned());
                };
                match tx.try_send(IncomingV1Notification {
                    conn_id,
                    init_frame,
                }) {
                    Ok(()) => Ok(ClusterRpcResp::Ok),
                    Err(mpsc::error::TrySendError::Full(_)) => Err("rate_limited".to_owned()),
                    Err(mpsc::error::TrySendError::Closed(_)) => Err("offline".to_owned()),
                }
            }
            LeafRpc::PeerIncomingV2(args) => {
                let PeerIncomingV2Args {
                    reg_id,
                    mailbox_id,
                    epoch,
                    conn_id,
                    dial_nonce,
                    dial_token,
                    init_frame,
                } = *args;
                let tx = {
                    let local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    local.regs_v2.get(&reg_id).map(|r| r.incoming_tx.clone())
                };
                let Some(tx) = tx else {
                    return Err("offline".to_owned());
                };
                match tx.try_send(IncomingV2Notification {
                    mailbox_id,
                    epoch,
                    conn_id,
                    dial_nonce,
                    dial_token,
                    init_frame,
                }) {
                    Ok(()) => Ok(ClusterRpcResp::Ok),
                    Err(mpsc::error::TrySendError::Full(_)) => Err("rate_limited".to_owned()),
                    Err(mpsc::error::TrySendError::Closed(_)) => Err("offline".to_owned()),
                }
            }
            LeafRpc::PeerActivateStandbyV1 {
                standby_id,
                conn_id,
                init_frame,
                bridge_token,
                dialer_node,
                stream_id,
            } => {
                let dispatch_tx = {
                    let mut local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    local
                        .standby_v1
                        .remove(&standby_id)
                        .and_then(|mut s| s.dispatch_tx.take())
                };
                let Some(dispatch_tx) = dispatch_tx else {
                    return Err("offline".to_owned());
                };
                let bridge_rx = self
                    .register_pending_bridge(bridge_token, Some(dialer_node))
                    .map_err(str::to_owned)?;
                let (ack_tx, ack_rx) = oneshot::channel();
                if dispatch_tx
                    .send(ClusterStandbyActivation {
                        notification: IncomingV1Notification {
                            conn_id,
                            init_frame,
                        },
                        bridge_token,
                        bridge_rx,
                        ack_tx,
                        stream_id,
                    })
                    .is_err()
                {
                    self.remove_pending_bridge(&bridge_token);
                    return Err("offline".to_owned());
                }
                match timeout(
                    self.limits.write_timeout + Duration::from_millis(250),
                    ack_rx,
                )
                .await
                {
                    Ok(Ok(true)) => Ok(ClusterRpcResp::Ok),
                    _ => {
                        self.remove_pending_bridge(&bridge_token);
                        Err("offline".to_owned())
                    }
                }
            }
            LeafRpc::PeerActivateStandbyV2(args) => {
                let PeerActivateStandbyV2Args {
                    standby_id,
                    mailbox_id,
                    epoch,
                    conn_id,
                    dial_nonce,
                    dial_token,
                    init_frame,
                    bridge_token,
                    dialer_node,
                    stream_id,
                } = *args;
                let dispatch_tx = {
                    let mut local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    local
                        .standby_v2
                        .remove(&standby_id)
                        .and_then(|mut s| s.dispatch_tx.take())
                };
                let Some(dispatch_tx) = dispatch_tx else {
                    return Err("offline".to_owned());
                };
                let bridge_rx = self
                    .register_pending_bridge(bridge_token, Some(dialer_node))
                    .map_err(str::to_owned)?;
                let (ack_tx, ack_rx) = oneshot::channel();
                if dispatch_tx
                    .send(ClusterStandbyActivation {
                        notification: IncomingV2Notification {
                            mailbox_id,
                            epoch,
                            conn_id,
                            dial_nonce,
                            dial_token,
                            init_frame,
                        },
                        bridge_token,
                        bridge_rx,
                        ack_tx,
                        stream_id,
                    })
                    .is_err()
                {
                    self.remove_pending_bridge(&bridge_token);
                    return Err("offline".to_owned());
                }
                match timeout(
                    self.limits.write_timeout + Duration::from_millis(250),
                    ack_rx,
                )
                .await
                {
                    Ok(Ok(true)) => Ok(ClusterRpcResp::Ok),
                    _ => {
                        self.remove_pending_bridge(&bridge_token);
                        Err("offline".to_owned())
                    }
                }
            }
            LeafRpc::PeerCommitDialClaim {
                is_v2,
                conn_id,
                dial_id,
                acceptor_node,
                bridge_token,
                stream_id,
                meeting_cap,
            } => {
                let match_tx = {
                    let mut local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let map = if is_v2 {
                        &mut local.pending_v2
                    } else {
                        &mut local.pending_v1
                    };
                    if map.get(&conn_id).is_some_and(|p| p.dial_id == dial_id) {
                        map.remove(&conn_id).map(|p| p.match_tx)
                    } else {
                        None
                    }
                };
                let Some(match_tx) = match_tx else {
                    return Err("invalid_request".to_owned());
                };
                match_tx
                    .send(ClusterDialMatch::Claimed {
                        acceptor_node,
                        bridge_token,
                        stream_id,
                        meeting_cap,
                    })
                    .map_err(|_| "invalid_request".to_owned())?;
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::PeerFailPendingDial {
                is_v2,
                conn_id,
                dial_id,
                code,
            } => {
                let match_tx = {
                    let mut local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let map = if is_v2 {
                        &mut local.pending_v2
                    } else {
                        &mut local.pending_v1
                    };
                    let matches = match (map.get(&conn_id), dial_id) {
                        (Some(p), Some(id)) => p.dial_id == id,
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    if matches {
                        map.remove(&conn_id).map(|p| p.match_tx)
                    } else {
                        None
                    }
                };
                if let Some(tx) = match_tx {
                    let _ = tx.send(ClusterDialMatch::Fail(code));
                }
                Ok(ClusterRpcResp::Ok)
            }
            LeafRpc::PeerMarkRegStreamUsed { reg_id } => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(reg) = local.regs_v1.get_mut(&reg_id) {
                    reg.stream_used = true;
                }
                Ok(ClusterRpcResp::Ok)
            }
        }
    }

    async fn teardown_dir_entry(
        self: &Arc<Self>,
        is_v2: bool,
        previous: DirEntry,
        send_replaced: bool,
        notify_issuer: bool,
    ) {
        let mut pending_items = Vec::with_capacity(previous.pending.len());
        for (cid, p) in previous.pending {
            pending_items.push((cid, p.dial_id, p.dialer_node));
        }
        let standby_items: Vec<(String, u64)> = previous
            .standby
            .into_iter()
            .map(|s| (s.holder_node, s.standby_id))
            .collect();

        for (cid, dial_id, dialer_node) in pending_items {
            let conn_domain = if is_v2 {
                HrwDomain::ConnV2
            } else {
                HrwDomain::ConnV1
            };
            if let Some(owner_cid) = self.owner_for(conn_domain, &cid) {
                let _ = self
                    .call_leaf_rpc(
                        &owner_cid,
                        LeafRpc::ConnIndexDelete {
                            is_v2,
                            conn_id: cid,
                            dial_id: Some(dial_id),
                        },
                    )
                    .await;
            }
            let _ = self
                .call_leaf_rpc(
                    &dialer_node,
                    LeafRpc::PeerFailPendingDial {
                        is_v2,
                        conn_id: cid,
                        dial_id: Some(dial_id),
                        code: "offline".to_owned(),
                    },
                )
                .await;
        }
        for (sb_holder, sb_id) in standby_items {
            let _ = self
                .call_leaf_rpc(
                    &sb_holder,
                    LeafRpc::PeerCloseStandby {
                        is_v2,
                        standby_id: sb_id,
                    },
                )
                .await;
        }
        let _ = self
            .call_leaf_rpc(
                &previous.holder_node,
                LeafRpc::PeerDisplaceReg {
                    is_v2,
                    reg_id: previous.reg_id,
                    send_replaced,
                },
            )
            .await;
        if notify_issuer
            && let Some(meeting) = previous.meeting
            && let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &meeting.issuer)
        {
            let _ = self
                .call_leaf_rpc(
                    &owner_i,
                    LeafRpc::IssuerControlClosed {
                        issuer: meeting.issuer,
                        holder_node: previous.holder_node,
                        reg_id: previous.reg_id,
                    },
                )
                .await;
        }
    }

    async fn handle_rpc_local(self: &Arc<Self>, rpc: ClusterRpc) -> Result<ClusterRpcResp, String> {
        match rpc {
            ClusterRpc::Leaf(leaf) => self.handle_leaf_rpc_local(*leaf).await,
            ClusterRpc::DirRegister {
                is_v2,
                key,
                epoch,
                holder_node,
                reg_id,
                fast_open,
                deadline_unix,
                delegated,
                stream_used,
                reconcile,
                reconcile_gen,
                at_local_capacity,
            } => {
                if !self.has_quorum() {
                    return Err("offline".to_owned());
                }
                let lock = self.key_lock(&key);
                let _guard = lock.lock().await;
                let now = self.now_unix_secs();

                // First reap an expired prior registration on this key if present.
                let expired_prev = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !is_v2
                        && dir
                            .v1_bindings
                            .get(&key)
                            .is_some_and(|b| b.deadline_unix <= now)
                    {
                        dir.v1_bindings.remove(&key);
                    }
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if table
                        .get(&key)
                        .is_some_and(|e| deadline_passed(e.deadline_unix, now))
                    {
                        table.remove(&key)
                    } else {
                        None
                    }
                };
                if let Some(prev) = expired_prev {
                    self.teardown_dir_entry(is_v2, prev, false, true).await;
                }

                if reconcile {
                    self.bump_dir_gen(reconcile_gen);
                    let mut sync_binding = None;
                    let displaced = {
                        let mut dir = self
                            .dir
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                        if let Some(existing) = table.get_mut(&key) {
                            if existing.dir_gen > reconcile_gen
                                || (existing.dir_gen == reconcile_gen
                                    && (existing.holder_node != holder_node
                                        || existing.reg_id != reg_id))
                            {
                                return Err("replaced".to_owned());
                            }
                            if existing.holder_node == holder_node && existing.reg_id == reg_id {
                                if stream_used && let Some(m) = existing.meeting.as_mut() {
                                    m.stream_used = true;
                                }
                                return Ok(ClusterRpcResp::Registered {
                                    dir_gen: existing.dir_gen,
                                });
                            }
                        }
                        let prev = table.insert(
                            key,
                            DirEntry {
                                reg_id,
                                dir_gen: reconcile_gen,
                                holder_node,
                                epoch,
                                fast_open,
                                deadline_unix,
                                meeting: delegated.map(|(issuer, _)| DirMeetingEntry {
                                    issuer,
                                    stream_used,
                                }),
                                standby: VecDeque::new(),
                                pending: HashMap::new(),
                                active_streams: HashMap::new(),
                            },
                        );
                        if !is_v2
                            && let Some((issuer, dl)) = delegated
                            && dl > now
                        {
                            dir.v1_bindings.insert(
                                key,
                                MeetingBinding {
                                    issuer,
                                    deadline_unix: dl,
                                },
                            );
                            sync_binding = Some((issuer, dl));
                        }
                        prev
                    };
                    if let Some((issuer, dl)) = sync_binding
                        && let Some(backup) = self.backup_for(HrwDomain::MailboxV1, &key)
                        && backup != self.node_id
                    {
                        let _ = self
                            .call_leaf_rpc(
                                &backup,
                                LeafRpc::DirSyncBinding {
                                    key,
                                    issuer,
                                    deadline_unix: dl,
                                },
                            )
                            .await;
                    }
                    if let Some(prev) = displaced {
                        let was_live = !deadline_passed(prev.deadline_unix, now);
                        self.teardown_dir_entry(is_v2, prev, was_live, true).await;
                    }
                    return Ok(ClusterRpcResp::Registered {
                        dir_gen: reconcile_gen,
                    });
                }

                // Non-reconcile registration: ADR 0009 Section 4 ordering.
                let replaceable_reg = if !is_v2 {
                    let dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let bound = dir.v1_bindings.get(&key).map(|b| b.issuer);
                    let live = dir.v1.get(&key);
                    match delegated {
                        Some((issuer, _)) => {
                            if bound.is_some_and(|holder| holder != issuer)
                                || live.is_some_and(|e| e.meeting.is_none())
                            {
                                return Err("unauthorized".to_owned());
                            }
                            live.and_then(|e| {
                                e.meeting
                                    .filter(|m| m.issuer == issuer)
                                    .map(|_| (e.holder_node.clone(), e.reg_id))
                            })
                        }
                        None => {
                            if bound.is_some() {
                                return Err("unauthorized".to_owned());
                            }
                            None
                        }
                    }
                } else {
                    None
                };

                // Commit issuer quota at Owner(I) -> Backup(I) BEFORE updating Owner(K) or
                // displacing any prior registration.
                if let Some((issuer, dl)) = delegated {
                    let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &issuer) else {
                        return Err("offline".to_owned());
                    };
                    self.call_leaf_rpc(
                        &owner_i,
                        LeafRpc::IssuerAdmitReg {
                            issuer,
                            holder_node: holder_node.clone(),
                            reg_id,
                            mailbox_key: key,
                            deadline_unix: dl,
                            exclude_reg: replaceable_reg,
                            now_unix: now,
                            dry_run: at_local_capacity,
                        },
                    )
                    .await?;
                }
                if at_local_capacity {
                    return Err("capacity_exceeded".to_owned());
                }

                let dir_gen = self.alloc_dir_gen();
                let previous = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !is_v2 && let Some((issuer, dl)) = delegated {
                        dir.v1_bindings.insert(
                            key,
                            MeetingBinding {
                                issuer,
                                deadline_unix: dl,
                            },
                        );
                    }
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    table.insert(
                        key,
                        DirEntry {
                            reg_id,
                            dir_gen,
                            holder_node,
                            epoch,
                            fast_open,
                            deadline_unix,
                            meeting: delegated.map(|(issuer, _)| DirMeetingEntry {
                                issuer,
                                stream_used: false,
                            }),
                            standby: VecDeque::new(),
                            pending: HashMap::new(),
                            active_streams: HashMap::new(),
                        },
                    )
                };

                if !is_v2
                    && let Some((issuer, dl)) = delegated
                    && let Some(backup) = self.backup_for(HrwDomain::MailboxV1, &key)
                    && backup != self.node_id
                {
                    let _ = self
                        .call_leaf_rpc(
                            &backup,
                            LeafRpc::DirSyncBinding {
                                key,
                                issuer,
                                deadline_unix: dl,
                            },
                        )
                        .await;
                }

                if let Some(prev) = previous {
                    let displaced = !deadline_passed(prev.deadline_unix, now);
                    self.teardown_dir_entry(is_v2, prev, displaced, true).await;
                }

                Ok(ClusterRpcResp::Registered { dir_gen })
            }
            ClusterRpc::DirUnregister {
                is_v2,
                key,
                holder_node,
                reg_id,
            } => {
                let lock = self.key_lock(&key);
                let _guard = lock.lock().await;
                let removed = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if table
                        .get(&key)
                        .is_some_and(|e| e.holder_node == holder_node && e.reg_id == reg_id)
                    {
                        table.remove(&key)
                    } else {
                        None
                    }
                };
                if let Some(prev) = removed {
                    self.teardown_dir_entry(is_v2, prev, false, true).await;
                }
                Ok(ClusterRpcResp::Ok)
            }
            ClusterRpc::DirStandbyPark {
                is_v2,
                key,
                epoch,
                holder_node,
                standby_id,
                deadline_unix,
                reconcile_reg_id,
            } => {
                let lock = self.key_lock(&key);
                let _guard = lock.lock().await;
                let now = self.now_unix_secs();
                let mut expired_entry = None;
                let res = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    match table.get_mut(&key) {
                        None => Err("offline".to_owned()),
                        Some(entry) if deadline_passed(entry.deadline_unix, now) => {
                            expired_entry = table.remove(&key);
                            Err("offline".to_owned())
                        }
                        Some(entry) if !is_v2 && entry.meeting.is_some() => {
                            Err("unauthorized".to_owned())
                        }
                        Some(entry) if is_v2 && entry.epoch != epoch => Err("offline".to_owned()),
                        Some(entry) if reconcile_reg_id.is_some_and(|r| r != entry.reg_id) => {
                            Err("offline".to_owned())
                        }
                        Some(entry) => {
                            let reg_id = entry.reg_id;
                            entry.standby.retain(|slot| {
                                slot.reg_id == reg_id && !deadline_passed(slot.deadline_unix, now)
                            });
                            if entry
                                .standby
                                .iter()
                                .any(|s| s.holder_node == holder_node && s.standby_id == standby_id)
                            {
                                Ok(reg_id)
                            } else if entry.standby.len() >= MAX_STANDBY_PER_MAILBOX {
                                Err("rate_limited".to_owned())
                            } else {
                                entry.standby.push_back(DirStandbySlot {
                                    standby_id,
                                    holder_node,
                                    reg_id,
                                    deadline_unix,
                                });
                                Ok(reg_id)
                            }
                        }
                    }
                };
                if let Some(prev) = expired_entry {
                    self.teardown_dir_entry(is_v2, prev, false, true).await;
                }
                res.map(|reg_id| ClusterRpcResp::StandbyParked { reg_id })
            }
            ClusterRpc::DirStandbyRemove {
                is_v2,
                key,
                holder_node,
                standby_id,
            } => {
                let mut dir = self
                    .dir
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                if let Some(entry) = table.get_mut(&key) {
                    entry
                        .standby
                        .retain(|s| !(s.holder_node == holder_node && s.standby_id == standby_id));
                }
                Ok(ClusterRpcResp::Ok)
            }
            ClusterRpc::DirDial(args) => {
                let DirDialArgs {
                    is_v2,
                    target_key,
                    epoch,
                    conn_id,
                    dial_id,
                    dialer_node,
                    conn_id_b64,
                    target_key_b64,
                    dial_nonce_b64,
                    dial_token_b64,
                    init_frame_b64,
                } = *args;
                if !self.has_quorum() {
                    return Err("offline".to_owned());
                }
                let lock = self.key_lock(&target_key);
                let _guard = lock.lock().await;
                let now = self.now_unix_secs();

                // Reap expired entry on lookup.
                let expired = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !is_v2
                        && dir
                            .v1_bindings
                            .get(&target_key)
                            .is_some_and(|b| b.deadline_unix <= now)
                    {
                        dir.v1_bindings.remove(&target_key);
                    }
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if table
                        .get(&target_key)
                        .is_some_and(|e| deadline_passed(e.deadline_unix, now))
                    {
                        table.remove(&target_key)
                    } else {
                        None
                    }
                };
                if let Some(prev) = expired {
                    self.teardown_dir_entry(is_v2, prev, false, true).await;
                }

                // Loop over standby slots (skipping any dead slot encountered on activation).
                loop {
                    enum DialStep {
                        TryStandby {
                            slot: DirStandbySlot,
                            fast_open: bool,
                        },
                        Classic {
                            reg_id: u64,
                            holder_node: String,
                            fast_open: bool,
                        },
                        Err(&'static str),
                    }

                    let step = {
                        let mut dir = self
                            .dir
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                        match table.get_mut(&target_key) {
                            None => DialStep::Err("offline"),
                            Some(entry)
                                if !is_v2 && entry.meeting.is_some_and(|m| m.stream_used) =>
                            {
                                DialStep::Err("offline")
                            }
                            Some(entry)
                                if !is_v2
                                    && entry.meeting.is_some()
                                    && init_frame_b64.is_some() =>
                            {
                                DialStep::Err("bad_request")
                            }
                            Some(entry) if is_v2 && entry.epoch != epoch => {
                                DialStep::Err("offline")
                            }
                            Some(entry)
                                if entry.active_streams.len()
                                    >= self.limits.max_active_per_mailbox
                                    || entry.pending.len()
                                        >= self.limits.max_pending_per_mailbox =>
                            {
                                DialStep::Err("rate_limited")
                            }
                            Some(entry) if entry.pending.contains_key(&conn_id) => {
                                DialStep::Err("invalid_request")
                            }
                            Some(entry) => {
                                let reg_id = entry.reg_id;
                                let mut popped = None;
                                while let Some(slot) = entry.standby.pop_front() {
                                    if slot.reg_id == reg_id
                                        && !deadline_passed(slot.deadline_unix, now)
                                    {
                                        popped = Some(slot);
                                        break;
                                    }
                                }
                                if let Some(slot) = popped {
                                    DialStep::TryStandby {
                                        slot,
                                        fast_open: entry.fast_open,
                                    }
                                } else {
                                    DialStep::Classic {
                                        reg_id,
                                        holder_node: entry.holder_node.clone(),
                                        fast_open: entry.fast_open,
                                    }
                                }
                            }
                        }
                    };

                    match step {
                        DialStep::Err(code) => return Err(code.to_owned()),
                        DialStep::TryStandby { slot, fast_open } => {
                            let bridge_token =
                                random_bytes::<16>().map_err(|_| "offline".to_owned())?;
                            let stream_id = self.alloc_id();
                            let forwarded_init = if fast_open {
                                init_frame_b64.clone()
                            } else {
                                None
                            };
                            let leaf = if is_v2 {
                                LeafRpc::PeerActivateStandbyV2(Box::new(
                                    PeerActivateStandbyV2Args {
                                        standby_id: slot.standby_id,
                                        mailbox_id: target_key_b64.clone(),
                                        epoch,
                                        conn_id: conn_id_b64.clone(),
                                        dial_nonce: dial_nonce_b64.clone().unwrap_or_default(),
                                        dial_token: dial_token_b64.clone().unwrap_or_default(),
                                        init_frame: forwarded_init,
                                        bridge_token,
                                        dialer_node: dialer_node.clone(),
                                        stream_id,
                                    },
                                ))
                            } else {
                                LeafRpc::PeerActivateStandbyV1 {
                                    standby_id: slot.standby_id,
                                    conn_id: conn_id_b64.clone(),
                                    init_frame: forwarded_init,
                                    bridge_token,
                                    dialer_node: dialer_node.clone(),
                                    stream_id,
                                }
                            };
                            if self.call_leaf_rpc(&slot.holder_node, leaf).await.is_ok() {
                                {
                                    let mut dir = self
                                        .dir
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                                    if let Some(entry) = table.get_mut(&target_key) {
                                        entry.active_streams.insert(
                                            stream_id,
                                            (dialer_node, slot.holder_node.clone()),
                                        );
                                    }
                                }
                                return Ok(ClusterRpcResp::DialStandbyHit {
                                    peer_node: slot.holder_node,
                                    bridge_token,
                                    stream_id,
                                    fast_open,
                                });
                            }
                        }
                        DialStep::Classic {
                            reg_id,
                            holder_node,
                            fast_open,
                        } => {
                            let conn_domain = if is_v2 {
                                HrwDomain::ConnV2
                            } else {
                                HrwDomain::ConnV1
                            };
                            let Some(owner_cid) = self.owner_for(conn_domain, &conn_id) else {
                                return Err("offline".to_owned());
                            };
                            self.call_leaf_rpc(
                                &owner_cid,
                                LeafRpc::ConnIndexPut {
                                    is_v2,
                                    conn_id,
                                    dial_id,
                                    dialer_node: dialer_node.clone(),
                                },
                            )
                            .await?;

                            let inserted = {
                                let mut dir = self
                                    .dir
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                                if let Some(entry) = table.get_mut(&target_key) {
                                    entry.pending.insert(
                                        conn_id,
                                        DirPendingDial {
                                            dial_id,
                                            reg_id,
                                            dialer_node: dialer_node.clone(),
                                            epoch,
                                        },
                                    );
                                    true
                                } else {
                                    false
                                }
                            };
                            if !inserted {
                                let _ = self
                                    .call_leaf_rpc(
                                        &owner_cid,
                                        LeafRpc::ConnIndexDelete {
                                            is_v2,
                                            conn_id,
                                            dial_id: Some(dial_id),
                                        },
                                    )
                                    .await;
                                return Err("offline".to_owned());
                            }

                            let forwarded_init = if fast_open { init_frame_b64 } else { None };
                            let inc_leaf = if is_v2 {
                                LeafRpc::PeerIncomingV2(Box::new(PeerIncomingV2Args {
                                    reg_id,
                                    mailbox_id: target_key_b64,
                                    epoch,
                                    conn_id: conn_id_b64,
                                    dial_nonce: dial_nonce_b64.unwrap_or_default(),
                                    dial_token: dial_token_b64.unwrap_or_default(),
                                    init_frame: forwarded_init,
                                }))
                            } else {
                                LeafRpc::PeerIncomingV1 {
                                    reg_id,
                                    conn_id: conn_id_b64,
                                    init_frame: forwarded_init,
                                }
                            };
                            if let Err(code) = self.call_leaf_rpc(&holder_node, inc_leaf).await {
                                {
                                    let mut dir = self
                                        .dir
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                                    if let Some(entry) = table.get_mut(&target_key) {
                                        entry.pending.remove(&conn_id);
                                    }
                                }
                                let _ = self
                                    .call_leaf_rpc(
                                        &owner_cid,
                                        LeafRpc::ConnIndexDelete {
                                            is_v2,
                                            conn_id,
                                            dial_id: Some(dial_id),
                                        },
                                    )
                                    .await;
                                return Err(code);
                            }

                            return Ok(ClusterRpcResp::DialPending {
                                reg_id,
                                reg_holder_node: holder_node,
                                fast_open,
                            });
                        }
                    }
                }
            }
            ClusterRpc::DirAccept {
                is_v2,
                acceptor_key,
                epoch,
                conn_id,
                acceptor_node,
                accepting_issuer,
                bridge_token,
            } => {
                if !self.has_quorum() {
                    return Err("offline".to_owned());
                }
                let lock = self.key_lock(&acceptor_key);
                let _guard = lock.lock().await;
                let now = self.now_unix_secs();

                enum Lookup {
                    Miss,
                    Expired(DirEntry),
                    WrongOwner,
                    RateLimited,
                    Ready {
                        dial_id: u64,
                        reg_id: u64,
                        reg_holder_node: String,
                        dialer_node: String,
                        meeting: Option<([u8; 32], u64)>,
                    },
                }

                let lookup = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    match table.get(&acceptor_key) {
                        None => Lookup::Miss,
                        Some(entry) => match entry.pending.get(&conn_id) {
                            None => Lookup::Miss,
                            Some(pending) if is_v2 && pending.epoch != epoch => Lookup::WrongOwner,
                            Some(pending)
                                if entry.reg_id != pending.reg_id
                                    || deadline_passed(entry.deadline_unix, now) =>
                            {
                                Lookup::Expired(table.remove(&acceptor_key).expect("checked Some"))
                            }
                            Some(_)
                                if !is_v2
                                    && match entry.meeting {
                                        Some(m) => {
                                            m.stream_used || accepting_issuer != Some(m.issuer)
                                        }
                                        None => accepting_issuer.is_some(),
                                    } =>
                            {
                                Lookup::WrongOwner
                            }
                            Some(_)
                                if entry.active_streams.len()
                                    >= self.limits.max_active_per_mailbox =>
                            {
                                Lookup::RateLimited
                            }
                            Some(pending) => Lookup::Ready {
                                dial_id: pending.dial_id,
                                reg_id: pending.reg_id,
                                reg_holder_node: entry.holder_node.clone(),
                                dialer_node: pending.dialer_node.clone(),
                                meeting: entry
                                    .meeting
                                    .and_then(|m| entry.deadline_unix.map(|dl| (m.issuer, dl))),
                            },
                        },
                    }
                };

                let (dial_id, reg_id, reg_holder_node, dialer_node, meeting_info) = match lookup {
                    Lookup::Miss => {
                        // 1-hop hijack check at Owner(conn_id): live pending dial for another key
                        // or epoch returns "unauthorized" without disturbing it; absent/withdrawn
                        // returns "invalid_request".
                        let conn_domain = if is_v2 {
                            HrwDomain::ConnV2
                        } else {
                            HrwDomain::ConnV1
                        };
                        if let Some(owner_cid) = self.owner_for(conn_domain, &conn_id)
                            && let Ok(ClusterRpcResp::ConnIndexFound { found: true }) = self
                                .call_leaf_rpc(
                                    &owner_cid,
                                    LeafRpc::ConnIndexLookup { is_v2, conn_id },
                                )
                                .await
                        {
                            return Err("unauthorized".to_owned());
                        }
                        return Err("invalid_request".to_owned());
                    }
                    Lookup::Expired(prev) => {
                        self.teardown_dir_entry(is_v2, prev, false, true).await;
                        return Err("invalid_request".to_owned());
                    }
                    Lookup::WrongOwner => return Err("unauthorized".to_owned()),
                    Lookup::RateLimited => return Err("rate_limited".to_owned()),
                    Lookup::Ready {
                        dial_id,
                        reg_id,
                        reg_holder_node,
                        dialer_node,
                        meeting,
                    } => (dial_id, reg_id, reg_holder_node, dialer_node, meeting),
                };

                // If delegated, serialize stream window claim at Owner(I) -> Backup(I).
                let claim_id = format!("{reg_holder_node}:{reg_id}");
                let meeting_cap = if let Some((issuer, reg_deadline_unix)) = meeting_info {
                    let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &issuer) else {
                        return Err("offline".to_owned());
                    };
                    self.call_leaf_rpc(
                        &owner_i,
                        LeafRpc::IssuerClaimStream {
                            issuer,
                            holder_node: reg_holder_node.clone(),
                            reg_id,
                            claim_id: claim_id.clone(),
                            stream_holder_node: acceptor_node.clone(),
                            now_unix: now,
                        },
                    )
                    .await?;
                    Some(ClusterMeetingCap {
                        issuer,
                        reg_holder_node: reg_holder_node.clone(),
                        reg_id,
                        deadline_unix: now
                            .saturating_add(MEETING_STREAM_MAX_SECS)
                            .min(reg_deadline_unix),
                    })
                } else {
                    None
                };

                let stream_id = self.alloc_id();
                // Commit claim atomically against dialer holding node N_D (canceling withdrawal).
                let commit_res = self
                    .call_leaf_rpc(
                        &dialer_node,
                        LeafRpc::PeerCommitDialClaim {
                            is_v2,
                            conn_id,
                            dial_id,
                            acceptor_node: acceptor_node.clone(),
                            bridge_token,
                            stream_id,
                            meeting_cap: meeting_cap.clone(),
                        },
                    )
                    .await;
                if let Err(err) = commit_res {
                    if let Some((issuer, _)) = meeting_info
                        && let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &issuer)
                    {
                        let _ = self
                            .call_leaf_rpc(
                                &owner_i,
                                LeafRpc::IssuerRollbackStream {
                                    issuer,
                                    holder_node: reg_holder_node,
                                    reg_id,
                                    claim_id,
                                },
                            )
                            .await;
                    }
                    {
                        let mut dir = self
                            .dir
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                        if let Some(entry) = table.get_mut(&acceptor_key) {
                            entry.pending.remove(&conn_id);
                        }
                    }
                    let conn_domain = if is_v2 {
                        HrwDomain::ConnV2
                    } else {
                        HrwDomain::ConnV1
                    };
                    if let Some(owner_cid) = self.owner_for(conn_domain, &conn_id) {
                        let _ = self
                            .call_leaf_rpc(
                                &owner_cid,
                                LeafRpc::ConnIndexDelete {
                                    is_v2,
                                    conn_id,
                                    dial_id: Some(dial_id),
                                },
                            )
                            .await;
                    }
                    return Err(err);
                }

                // Commit in directory, eagerly delete Owner(conn_id), and fail sibling pending dials
                // for delegated single-stream registrations.
                let mut sibling_fails = Vec::new();
                {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if let Some(entry) = table.get_mut(&acceptor_key) {
                        entry.pending.remove(&conn_id);
                        entry
                            .active_streams
                            .insert(stream_id, (dialer_node.clone(), acceptor_node));
                        if meeting_cap.is_some() {
                            if let Some(m) = entry.meeting.as_mut() {
                                m.stream_used = true;
                            }
                            let other_cids: Vec<[u8; 16]> = entry
                                .pending
                                .iter()
                                .filter(|(_, p)| p.reg_id == reg_id)
                                .map(|(cid, _)| *cid)
                                .collect();
                            for ocid in other_cids {
                                if let Some(p) = entry.pending.remove(&ocid) {
                                    sibling_fails.push((ocid, p.dial_id, p.dialer_node));
                                }
                            }
                        }
                    }
                }

                let conn_domain = if is_v2 {
                    HrwDomain::ConnV2
                } else {
                    HrwDomain::ConnV1
                };
                if let Some(owner_cid) = self.owner_for(conn_domain, &conn_id) {
                    let _ = self
                        .call_leaf_rpc(
                            &owner_cid,
                            LeafRpc::ConnIndexDelete {
                                is_v2,
                                conn_id,
                                dial_id: Some(dial_id),
                            },
                        )
                        .await;
                }
                for (ocid, odial_id, odialer) in sibling_fails {
                    if let Some(owner_cid) = self.owner_for(conn_domain, &ocid) {
                        let _ = self
                            .call_leaf_rpc(
                                &owner_cid,
                                LeafRpc::ConnIndexDelete {
                                    is_v2,
                                    conn_id: ocid,
                                    dial_id: Some(odial_id),
                                },
                            )
                            .await;
                    }
                    let _ = self
                        .call_leaf_rpc(
                            &odialer,
                            LeafRpc::PeerFailPendingDial {
                                is_v2,
                                conn_id: ocid,
                                dial_id: Some(odial_id),
                                code: "offline".to_owned(),
                            },
                        )
                        .await;
                }

                if meeting_cap.is_some() {
                    let _ = self
                        .call_leaf_rpc(&reg_holder_node, LeafRpc::PeerMarkRegStreamUsed { reg_id })
                        .await;
                }

                Ok(ClusterRpcResp::AcceptClaimed {
                    dialer_node,
                    stream_id,
                    meeting_cap,
                })
            }
            ClusterRpc::DirWithdrawDial {
                is_v2,
                target_key,
                conn_id,
                dial_id,
            } => {
                {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if let Some(entry) = table.get_mut(&target_key)
                        && entry
                            .pending
                            .get(&conn_id)
                            .is_some_and(|p| p.dial_id == dial_id)
                    {
                        entry.pending.remove(&conn_id);
                    }
                }
                let conn_domain = if is_v2 {
                    HrwDomain::ConnV2
                } else {
                    HrwDomain::ConnV1
                };
                if let Some(owner_cid) = self.owner_for(conn_domain, &conn_id) {
                    let _ = self
                        .call_leaf_rpc(
                            &owner_cid,
                            LeafRpc::ConnIndexDelete {
                                is_v2,
                                conn_id,
                                dial_id: Some(dial_id),
                            },
                        )
                        .await;
                }
                Ok(ClusterRpcResp::Ok)
            }
            ClusterRpc::DirRestorePending {
                is_v2,
                target_key,
                epoch,
                conn_id,
                dial_id,
                reg_id,
                dialer_node,
            } => {
                let (present, newly_inserted) = {
                    let mut dir = self
                        .dir
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let table = if is_v2 { &mut dir.v2 } else { &mut dir.v1 };
                    if let Some(entry) = table.get_mut(&target_key)
                        && entry.reg_id == reg_id
                    {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            entry.pending.entry(conn_id)
                        {
                            e.insert(DirPendingDial {
                                dial_id,
                                reg_id,
                                dialer_node: dialer_node.clone(),
                                epoch,
                            });
                            (true, true)
                        } else {
                            (true, false)
                        }
                    } else {
                        (false, false)
                    }
                };
                if newly_inserted {
                    let conn_domain = if is_v2 {
                        HrwDomain::ConnV2
                    } else {
                        HrwDomain::ConnV1
                    };
                    if let Some(owner_cid) = self.owner_for(conn_domain, &conn_id) {
                        let _ = self
                            .call_leaf_rpc(
                                &owner_cid,
                                LeafRpc::ConnIndexPut {
                                    is_v2,
                                    conn_id,
                                    dial_id,
                                    dialer_node,
                                },
                            )
                            .await;
                    }
                }
                Ok(ClusterRpcResp::Restored { inserted: present })
            }
        }
    }

    // ---- Public ingress operations called by server.rs ----

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_v1(
        self: &Arc<Self>,
        key: [u8; 32],
        fast_open: bool,
        deadline_unix: Option<u64>,
        delegated: Option<([u8; 32], u64)>,
        incoming_tx: mpsc::Sender<IncomingV1Notification>,
        ended: Arc<Notify>,
        displaced: Arc<AtomicBool>,
    ) -> Result<u64, String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let reg_id = self.alloc_id();
        let now = self.now_unix_secs();
        let at_local_capacity = {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            local
                .regs_v1
                .retain(|_, r| !deadline_passed(r.deadline_unix, now));
            local
                .regs_v2
                .retain(|_, r| !deadline_passed(r.deadline_unix, now));
            let already_local = local.regs_v1.values().any(|r| r.key == key);
            let at_cap = !already_local
                && local.regs_v1.len().saturating_add(local.regs_v2.len())
                    >= self.limits.max_mailboxes;
            if !at_cap {
                local.regs_v1.insert(
                    reg_id,
                    LocalRegV1 {
                        key,
                        reg_id,
                        dir_gen: 0,
                        fast_open,
                        deadline_unix,
                        delegated,
                        stream_used: false,
                        incoming_tx,
                        ended,
                        displaced,
                    },
                );
            }
            at_cap
        };

        let Some(owner) = self.owner_for(HrwDomain::MailboxV1, &key) else {
            if !at_local_capacity {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .regs_v1
                    .remove(&reg_id);
            }
            return Err("offline".to_owned());
        };
        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirRegister {
                    is_v2: false,
                    key,
                    epoch: 0,
                    holder_node: self.node_id.clone(),
                    reg_id,
                    fast_open,
                    deadline_unix,
                    delegated,
                    stream_used: false,
                    reconcile: false,
                    reconcile_gen: 0,
                    at_local_capacity,
                },
            )
            .await;

        match res {
            Ok(ClusterRpcResp::Registered { dir_gen }) => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = local.regs_v1.get_mut(&reg_id) {
                    entry.dir_gen = dir_gen;
                }
                Ok(reg_id)
            }
            Ok(_) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .regs_v1
                    .remove(&reg_id);
                Err("offline".to_owned())
            }
            Err(code) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .regs_v1
                    .remove(&reg_id);
                Err(code)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_v2(
        self: &Arc<Self>,
        key: [u8; 32],
        epoch: u64,
        fast_open: bool,
        deadline_unix: Option<u64>,
        incoming_tx: mpsc::Sender<IncomingV2Notification>,
        ended: Arc<Notify>,
        displaced: Arc<AtomicBool>,
    ) -> Result<u64, String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let reg_id = self.alloc_id();
        let now = self.now_unix_secs();
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            local
                .regs_v1
                .retain(|_, r| !deadline_passed(r.deadline_unix, now));
            local
                .regs_v2
                .retain(|_, r| !deadline_passed(r.deadline_unix, now));
            let already_local = local.regs_v2.values().any(|r| r.key == key);
            if !already_local
                && local.regs_v1.len().saturating_add(local.regs_v2.len())
                    >= self.limits.max_mailboxes
            {
                return Err("capacity_exceeded".to_owned());
            }
            local.regs_v2.insert(
                reg_id,
                LocalRegV2 {
                    key,
                    epoch,
                    reg_id,
                    dir_gen: 0,
                    fast_open,
                    deadline_unix,
                    incoming_tx,
                    ended,
                    displaced,
                },
            );
        }

        let Some(owner) = self.owner_for(HrwDomain::MailboxV2, &key) else {
            self.local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .regs_v2
                .remove(&reg_id);
            return Err("offline".to_owned());
        };
        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirRegister {
                    is_v2: true,
                    key,
                    epoch,
                    holder_node: self.node_id.clone(),
                    reg_id,
                    fast_open,
                    deadline_unix,
                    delegated: None,
                    stream_used: false,
                    reconcile: false,
                    reconcile_gen: 0,
                    at_local_capacity: false,
                },
            )
            .await;

        match res {
            Ok(ClusterRpcResp::Registered { dir_gen }) => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = local.regs_v2.get_mut(&reg_id) {
                    entry.dir_gen = dir_gen;
                }
                Ok(reg_id)
            }
            Ok(_) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .regs_v2
                    .remove(&reg_id);
                Err("offline".to_owned())
            }
            Err(code) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .regs_v2
                    .remove(&reg_id);
                Err(code)
            }
        }
    }

    pub(crate) async fn unregister(
        self: &Arc<Self>,
        is_v2: bool,
        key: [u8; 32],
        reg_id: u64,
        meeting_issuer: Option<[u8; 32]>,
    ) {
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if is_v2 {
                local.regs_v2.remove(&reg_id);
            } else {
                local.regs_v1.remove(&reg_id);
            }
        }
        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        if let Some(owner) = self.owner_for(domain, &key) {
            let _ = self
                .call_rpc(
                    &owner,
                    ClusterRpc::DirUnregister {
                        is_v2,
                        key,
                        holder_node: self.node_id.clone(),
                        reg_id,
                    },
                )
                .await;
        }
        if let Some(issuer) = meeting_issuer
            && let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &issuer)
        {
            let _ = self
                .call_leaf_rpc(
                    &owner_i,
                    LeafRpc::IssuerControlClosed {
                        issuer,
                        holder_node: self.node_id.clone(),
                        reg_id,
                    },
                )
                .await;
        }
    }

    pub(crate) async fn park_standby_v1(
        self: &Arc<Self>,
        key: [u8; 32],
        deadline_unix: Option<u64>,
        dispatch_tx: oneshot::Sender<ClusterStandbyActivation<IncomingV1Notification>>,
        ended: Arc<Notify>,
    ) -> Result<u64, String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let standby_id = self.alloc_id();
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            local.standby_v1.insert(
                standby_id,
                LocalStandbyV1 {
                    key,
                    standby_id,
                    reg_id: 0,
                    deadline_unix,
                    dispatch_tx: Some(dispatch_tx),
                    ended,
                },
            );
        }
        let Some(owner) = self.owner_for(HrwDomain::MailboxV1, &key) else {
            self.local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .standby_v1
                .remove(&standby_id);
            return Err("offline".to_owned());
        };
        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirStandbyPark {
                    is_v2: false,
                    key,
                    epoch: 0,
                    holder_node: self.node_id.clone(),
                    standby_id,
                    deadline_unix,
                    reconcile_reg_id: None,
                },
            )
            .await;
        match res {
            Ok(ClusterRpcResp::StandbyParked { reg_id }) => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(sb) = local.standby_v1.get_mut(&standby_id) {
                    sb.reg_id = reg_id;
                }
                Ok(standby_id)
            }
            Ok(_) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .standby_v1
                    .remove(&standby_id);
                Err("offline".to_owned())
            }
            Err(code) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .standby_v1
                    .remove(&standby_id);
                Err(code)
            }
        }
    }

    pub(crate) async fn park_standby_v2(
        self: &Arc<Self>,
        key: [u8; 32],
        epoch: u64,
        deadline_unix: Option<u64>,
        dispatch_tx: oneshot::Sender<ClusterStandbyActivation<IncomingV2Notification>>,
        ended: Arc<Notify>,
    ) -> Result<u64, String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let standby_id = self.alloc_id();
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            local.standby_v2.insert(
                standby_id,
                LocalStandbyV2 {
                    key,
                    epoch,
                    standby_id,
                    reg_id: 0,
                    deadline_unix,
                    dispatch_tx: Some(dispatch_tx),
                    ended,
                },
            );
        }
        let Some(owner) = self.owner_for(HrwDomain::MailboxV2, &key) else {
            self.local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .standby_v2
                .remove(&standby_id);
            return Err("offline".to_owned());
        };
        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirStandbyPark {
                    is_v2: true,
                    key,
                    epoch,
                    holder_node: self.node_id.clone(),
                    standby_id,
                    deadline_unix,
                    reconcile_reg_id: None,
                },
            )
            .await;
        match res {
            Ok(ClusterRpcResp::StandbyParked { reg_id }) => {
                let mut local = self
                    .local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(sb) = local.standby_v2.get_mut(&standby_id) {
                    sb.reg_id = reg_id;
                }
                Ok(standby_id)
            }
            Ok(_) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .standby_v2
                    .remove(&standby_id);
                Err("offline".to_owned())
            }
            Err(code) => {
                self.local
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .standby_v2
                    .remove(&standby_id);
                Err(code)
            }
        }
    }

    pub(crate) async fn remove_standby(
        self: &Arc<Self>,
        is_v2: bool,
        key: [u8; 32],
        standby_id: u64,
    ) {
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if is_v2 {
                local.standby_v2.remove(&standby_id);
            } else {
                local.standby_v1.remove(&standby_id);
            }
        }
        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        if let Some(owner) = self.owner_for(domain, &key) {
            let _ = self
                .call_rpc(
                    &owner,
                    ClusterRpc::DirStandbyRemove {
                        is_v2,
                        key,
                        holder_node: self.node_id.clone(),
                        standby_id,
                    },
                )
                .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dial(
        self: &Arc<Self>,
        is_v2: bool,
        target_key: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        conn_id_b64: String,
        target_key_b64: String,
        dial_nonce_b64: Option<String>,
        dial_token_b64: Option<String>,
        init_frame_b64: Option<String>,
    ) -> Result<(u64, ClusterDialResult, oneshot::Receiver<ClusterDialMatch>), String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let dial_id = self.alloc_id();
        let (match_tx, match_rx) = oneshot::channel();
        {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let map = if is_v2 {
                &mut local.pending_v2
            } else {
                &mut local.pending_v1
            };
            if map.contains_key(&conn_id) {
                return Err("invalid_request".to_owned());
            }
            map.insert(
                conn_id,
                LocalPendingDial {
                    dial_id,
                    target_key,
                    epoch,
                    reg_id: 0,
                    reg_holder_node: String::new(),
                    match_tx,
                },
            );
        }

        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        let Some(owner) = self.owner_for(domain, &target_key) else {
            self.withdraw_local_pending(is_v2, &conn_id, dial_id);
            return Err("offline".to_owned());
        };

        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirDial(Box::new(DirDialArgs {
                    is_v2,
                    target_key,
                    epoch,
                    conn_id,
                    dial_id,
                    dialer_node: self.node_id.clone(),
                    conn_id_b64,
                    target_key_b64,
                    dial_nonce_b64,
                    dial_token_b64,
                    init_frame_b64,
                })),
            )
            .await;

        match res {
            Ok(ClusterRpcResp::DialStandbyHit {
                peer_node,
                bridge_token,
                stream_id,
                fast_open,
            }) => {
                self.withdraw_local_pending(is_v2, &conn_id, dial_id);
                Ok((
                    dial_id,
                    ClusterDialResult::StandbyHit {
                        peer_node,
                        bridge_token,
                        stream_id,
                        fast_open,
                    },
                    match_rx,
                ))
            }
            Ok(ClusterRpcResp::DialPending {
                reg_id,
                reg_holder_node,
                fast_open,
            }) => {
                {
                    let mut local = self
                        .local
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let map = if is_v2 {
                        &mut local.pending_v2
                    } else {
                        &mut local.pending_v1
                    };
                    if let Some(p) = map.get_mut(&conn_id)
                        && p.dial_id == dial_id
                    {
                        p.reg_id = reg_id;
                        p.reg_holder_node = reg_holder_node;
                    }
                }
                Ok((dial_id, ClusterDialResult::Pending { fast_open }, match_rx))
            }
            Ok(_) => {
                self.withdraw_local_pending(is_v2, &conn_id, dial_id);
                Err("offline".to_owned())
            }
            Err(code) => {
                self.withdraw_local_pending(is_v2, &conn_id, dial_id);
                Err(code)
            }
        }
    }

    pub(crate) fn withdraw_local_pending(
        &self,
        is_v2: bool,
        conn_id: &[u8; 16],
        dial_id: u64,
    ) -> bool {
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = if is_v2 {
            &mut local.pending_v2
        } else {
            &mut local.pending_v1
        };
        if map.get(conn_id).is_some_and(|p| p.dial_id == dial_id) {
            map.remove(conn_id);
            true
        } else {
            false
        }
    }

    pub(crate) async fn withdraw_pending_remote(
        self: &Arc<Self>,
        is_v2: bool,
        target_key: [u8; 32],
        conn_id: [u8; 16],
        dial_id: u64,
    ) {
        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        if let Some(owner) = self.owner_for(domain, &target_key) {
            let _ = self
                .call_rpc(
                    &owner,
                    ClusterRpc::DirWithdrawDial {
                        is_v2,
                        target_key,
                        conn_id,
                        dial_id,
                    },
                )
                .await;
        }
    }

    pub(crate) async fn accept(
        self: &Arc<Self>,
        is_v2: bool,
        acceptor_key: [u8; 32],
        epoch: u64,
        conn_id: [u8; 16],
        accepting_issuer: Option<[u8; 32]>,
    ) -> Result<ClusterAcceptResult, String> {
        if !self.has_quorum() {
            return Err("offline".to_owned());
        }
        let bridge_token = random_bytes::<16>().map_err(|_| "offline".to_owned())?;
        let bridge_rx = self
            .register_pending_bridge(bridge_token, None)
            .map_err(str::to_owned)?;

        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        let Some(owner) = self.owner_for(domain, &acceptor_key) else {
            self.remove_pending_bridge(&bridge_token);
            return Err("offline".to_owned());
        };
        let res = self
            .call_rpc(
                &owner,
                ClusterRpc::DirAccept {
                    is_v2,
                    acceptor_key,
                    epoch,
                    conn_id,
                    acceptor_node: self.node_id.clone(),
                    accepting_issuer,
                    bridge_token,
                },
            )
            .await;

        match res {
            Ok(ClusterRpcResp::AcceptClaimed {
                dialer_node,
                stream_id,
                meeting_cap,
            }) => Ok(ClusterAcceptResult {
                dialer_node,
                stream_id,
                bridge_token,
                bridge_rx,
                meeting_cap,
            }),
            Ok(_) => {
                self.remove_pending_bridge(&bridge_token);
                Err("invalid_request".to_owned())
            }
            Err(code) => {
                self.remove_pending_bridge(&bridge_token);
                Err(code)
            }
        }
    }

    pub(crate) fn track_local_meeting_stream(
        &self,
        stream_id: u64,
        mailbox_key: [u8; 32],
        cap: &ClusterMeetingCap,
    ) {
        self.local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .meeting_streams
            .insert(
                stream_id,
                LocalMeetingStream {
                    issuer: cap.issuer,
                    reg_holder_node: cap.reg_holder_node.clone(),
                    reg_id: cap.reg_id,
                    mailbox_key,
                    deadline_unix: cap.deadline_unix,
                },
            );
    }

    pub(crate) async fn notify_stream_ended(
        self: &Arc<Self>,
        is_v2: bool,
        key: [u8; 32],
        stream_id: u64,
        meeting_cap: Option<&ClusterMeetingCap>,
    ) {
        self.local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .meeting_streams
            .remove(&stream_id);
        let domain = if is_v2 {
            HrwDomain::MailboxV2
        } else {
            HrwDomain::MailboxV1
        };
        if let Some(owner) = self.owner_for(domain, &key) {
            let _ = self
                .call_leaf_rpc(
                    &owner,
                    LeafRpc::DirStreamEnded {
                        is_v2,
                        key,
                        stream_id,
                    },
                )
                .await;
        }
        if let Some(cap) = meeting_cap
            && let Some(owner_i) = self.owner_for(HrwDomain::IssuerV1, &cap.issuer)
        {
            let _ = self
                .call_leaf_rpc(
                    &owner_i,
                    LeafRpc::IssuerStreamEnded {
                        issuer: cap.issuer,
                        holder_node: cap.reg_holder_node.clone(),
                        reg_id: cap.reg_id,
                    },
                )
                .await;
        }
    }

    /// Runs a bidirectional 1-hop binary splice between a local client WebSocket and a remote
    /// mTLS 1.3 peer stream (or local duplex), enforcing a 2-frame (`<= 131,042 B`) ACK credit
    /// window per direction, `bridge_write_timeout`, `idle_timeout`, and optional delegated
    /// meeting byte/time caps (`local_sent + remote_delivered <= 262,144 B`).
    pub(crate) async fn splice_ws_and_mesh(
        &self,
        ws: RelayWsStream,
        transport: SpliceTransport,
        binary_inject: Option<Vec<u8>>,
        relay_cfg: &RelayConfig,
        meeting_cap: Option<&ClusterMeetingCap>,
    ) {
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (mut mesh_rd, mesh_wr) = tokio::io::split(transport);
        let mesh_wr = Arc::new(AsyncMutex::new(mesh_wr));
        let start = Instant::now();
        let last_activity_ms = Arc::new(AtomicU64::new(0));
        let capped = meeting_cap.is_some();
        let forwarded_bytes = Arc::new(AtomicU64::new(0));
        let send_credits = Arc::new(Semaphore::new(SPLICE_CREDIT_WINDOW));
        let write_timeout = self.limits.bridge_write_timeout;
        let idle_timeout = self.limits.idle_timeout;

        let credits_send = Arc::clone(&send_credits);
        let activity_a = Arc::clone(&last_activity_ms);
        let bytes_a = Arc::clone(&forwarded_bytes);
        let mesh_wr_a = Arc::clone(&mesh_wr);
        let ws_to_mesh = async move {
            let mut mesh_write_err = false;
            if let Some(init_bytes) = binary_inject {
                if init_bytes.is_empty() || init_bytes.len() > MAX_RELAY_FRAME_LEN {
                    return;
                }
                if capped && exceeds_cap_bytes(&bytes_a, init_bytes.len()) {
                    return;
                }
                let Ok(Ok(permit)) = timeout(write_timeout, credits_send.acquire()).await else {
                    return;
                };
                permit.forget();
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                activity_a.store(elapsed, Ordering::Relaxed);
                let len = u32::try_from(init_bytes.len()).unwrap_or(0).to_be_bytes();
                let wrote = timeout(write_timeout, async {
                    let mut wr = mesh_wr_a.lock().await;
                    wr.write_all(&[SPLICE_TAG_FRAME]).await?;
                    wr.write_all(&len).await?;
                    wr.write_all(&init_bytes).await?;
                    wr.flush().await
                })
                .await;
                if !wrote.is_ok_and(|r| r.is_ok()) {
                    return;
                }
            }

            while let Some(item) = ws_rx.next().await {
                let Ok(msg) = item else {
                    break;
                };
                match msg {
                    Message::Binary(data) => {
                        if data.is_empty() || data.len() > MAX_RELAY_FRAME_LEN {
                            break;
                        }
                        if capped && exceeds_cap_bytes(&bytes_a, data.len()) {
                            break;
                        }
                        let Ok(Ok(permit)) = timeout(write_timeout, credits_send.acquire()).await
                        else {
                            break;
                        };
                        permit.forget();
                        let elapsed =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        activity_a.store(elapsed, Ordering::Relaxed);
                        let len = u32::try_from(data.len()).unwrap_or(0).to_be_bytes();
                        let wrote = timeout(write_timeout, async {
                            let mut wr = mesh_wr_a.lock().await;
                            wr.write_all(&[SPLICE_TAG_FRAME]).await?;
                            wr.write_all(&len).await?;
                            wr.write_all(data.as_ref()).await?;
                            wr.flush().await
                        })
                        .await;
                        if !wrote.is_ok_and(|r| r.is_ok()) {
                            mesh_write_err = true;
                            break;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Text(_) | Message::Close(_) | Message::Frame(_) => break,
                }
            }

            if !mesh_write_err {
                let _ = timeout(Duration::from_millis(200), async {
                    let mut wr = mesh_wr_a.lock().await;
                    let _ = wr.write_all(&[SPLICE_TAG_CLOSE]).await;
                    let _ = wr.flush().await;
                })
                .await;
            }
        };

        let credits_recv = Arc::clone(&send_credits);
        let activity_b = Arc::clone(&last_activity_ms);
        let bytes_b = Arc::clone(&forwarded_bytes);
        let mesh_wr_b = mesh_wr;
        let mesh_to_ws = async move {
            let mut tag = [0u8; 1];
            loop {
                if mesh_rd.read_exact(&mut tag).await.is_err() {
                    break;
                }
                match tag[0] {
                    SPLICE_TAG_FRAME => {
                        let mut len_buf = [0u8; 4];
                        if mesh_rd.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 || len > MAX_RELAY_FRAME_LEN {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if mesh_rd.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if capped && exceeds_cap_bytes(&bytes_b, payload.len()) {
                            break;
                        }
                        let elapsed =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        activity_b.store(elapsed, Ordering::Relaxed);
                        if !timeout(write_timeout, ws_tx.send(Message::Binary(payload.into())))
                            .await
                            .is_ok_and(|r| r.is_ok())
                        {
                            break;
                        }
                        let ack_bytes = [SPLICE_TAG_CREDIT_ACK, 0, 1];
                        let acked = timeout(write_timeout, async {
                            let mut wr = mesh_wr_b.lock().await;
                            wr.write_all(&ack_bytes).await?;
                            wr.flush().await
                        })
                        .await;
                        if !acked.is_ok_and(|r| r.is_ok()) {
                            break;
                        }
                    }
                    SPLICE_TAG_CREDIT_ACK => {
                        let mut cr_buf = [0u8; 2];
                        if mesh_rd.read_exact(&mut cr_buf).await.is_err() {
                            break;
                        }
                        let credits =
                            usize::from(u16::from_be_bytes(cr_buf)).min(SPLICE_CREDIT_WINDOW);
                        if credits > 0 {
                            let avail = credits_recv.available_permits();
                            let to_add = credits.min(SPLICE_CREDIT_WINDOW.saturating_sub(avail));
                            if to_add > 0 {
                                credits_recv.add_permits(to_add);
                            }
                        }
                    }
                    // SPLICE_TAG_CLOSE or unknown tag ends the splice cleanly.
                    _ => break,
                }
            }
        };

        let idle_ms = u64::try_from(idle_timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let idle_watchdog = async move {
            loop {
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                let elapsed_since = now_ms.saturating_sub(last_ms);
                if elapsed_since >= idle_ms {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(idle_ms - elapsed_since)).await;
            }
        };

        let stream_cut = async {
            let Some(cap) = meeting_cap else {
                return std::future::pending().await;
            };
            tokio::select! {
                () = unix_deadline(relay_cfg, Some(cap.deadline_unix)) => {}
                () = tokio::time::sleep(Duration::from_secs(MEETING_STREAM_MAX_SECS)) => {}
            }
        };

        tokio::select! {
            _ = ws_to_mesh => {}
            _ = mesh_to_ws => {}
            _ = idle_watchdog => {}
            () = stream_cut => {}
        }
    }
}

fn exceeds_cap_bytes(forwarded: &AtomicU64, len: usize) -> bool {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    let before = forwarded.fetch_add(len, Ordering::Relaxed);
    before.saturating_add(len) > MEETING_STREAM_MAX_BYTES
}

fn system_unix_ms() -> u64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(ms).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };

    use super::*;

    #[test]
    fn hrw_is_deterministic_injective_and_breaks_ties_lexicographically() {
        let members = vec![
            "node-3".to_owned(),
            "node-1".to_owned(),
            "node-2".to_owned(),
        ];
        let key = [0x42u8; 32];
        let o1 = hrw_owner(&members, HrwDomain::MailboxV1, &key).unwrap();
        let b1 = hrw_backup(&members, HrwDomain::MailboxV1, &key).unwrap();
        assert_ne!(o1, b1);

        // Permuting member order must not change Owner or Backup.
        let permuted = vec![
            "node-2".to_owned(),
            "node-3".to_owned(),
            "node-1".to_owned(),
        ];
        assert_eq!(hrw_owner(&permuted, HrwDomain::MailboxV1, &key), Some(o1));
        assert_eq!(hrw_backup(&permuted, HrwDomain::MailboxV1, &key), Some(b1));

        // Distinct domains produce distinct scores.
        assert_ne!(
            hrw_score("node-1", HrwDomain::MailboxV1, &key),
            hrw_score("node-1", HrwDomain::MailboxV2, &key)
        );
        assert_ne!(
            hrw_score("node-1", HrwDomain::ConnV1, &[0x11; 16]),
            hrw_score("node-1", HrwDomain::ConnV2, &[0x11; 16])
        );

        // Tie-breaker picks ascending UTF-8 byte order.
        assert_eq!(
            hrw_rank_cmp(&(100, "node-a"), &(100, "node-b")),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn der_peer_cert_identity_matches_dns_san_and_cn() {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Tendril Relay Mesh CA");
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let _ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut san_params = CertificateParams::new(vec!["node-1".to_owned()]).unwrap();
        san_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        san_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        san_params
            .distinguished_name
            .push(DnType::CommonName, "node-1");
        let san_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let san_cert = san_params.signed_by(&san_key, &issuer).unwrap();
        assert!(peer_cert_matches_node_id(san_cert.der().as_ref(), "node-1"));
        assert!(peer_cert_matches_node_id(san_cert.der().as_ref(), "NODE-1"));
        assert!(!peer_cert_matches_node_id(
            san_cert.der().as_ref(),
            "node-2"
        ));

        // Certificate with CN only (no DNS SANs) falls back to CN.
        let mut cn_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        cn_params
            .distinguished_name
            .push(DnType::CommonName, "node-cn-only");
        let cn_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cn_cert = cn_params.signed_by(&cn_key, &issuer).unwrap();
        assert!(peer_cert_matches_node_id(
            cn_cert.der().as_ref(),
            "node-cn-only"
        ));
        assert!(!peer_cert_matches_node_id(
            cn_cert.der().as_ref(),
            "node-other"
        ));

        // Certificate with non-matching IP SAN must NOT fall back to matching CN (RFC 6125 6.4.4).
        let mut ip_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        ip_params
            .distinguished_name
            .push(DnType::CommonName, "node-cn-blocked");
        let ip_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ip_cert = ip_params.signed_by(&ip_key, &issuer).unwrap();
        assert!(peer_cert_matches_node_id(
            ip_cert.der().as_ref(),
            "127.0.0.1"
        ));
        assert!(!peer_cert_matches_node_id(
            ip_cert.der().as_ref(),
            "node-cn-blocked"
        ));

        // Multi-byte ASN.1 tag numbers must be rejected.
        assert!(read_der_tlv(&[0x1f, 0x01, 0x00]).is_none());
    }

    #[test]
    fn control_envelope_leaf_rpc_roundtrips_json_without_tag_collision() {
        let env = ControlEnvelope::Request {
            req_id: 7,
            rpc: Box::new(ClusterRpc::Leaf(Box::new(LeafRpc::ConnIndexPut {
                is_v2: false,
                conn_id: [0x12; 16],
                dial_id: 99,
                dialer_node: "node-1".to_owned(),
            }))),
        };
        let encoded = serde_json::to_vec(&env).expect("serialize envelope");
        let decoded: ControlEnvelope = serde_json::from_slice(&encoded).expect("decode envelope");
        let ControlEnvelope::Request { req_id, rpc } = decoded else {
            panic!("expected Request");
        };
        assert_eq!(req_id, 7);
        let ClusterRpc::Leaf(leaf) = *rpc else {
            panic!("expected Leaf");
        };
        assert!(matches!(*leaf, LeafRpc::ConnIndexPut { dial_id: 99, .. }));
    }

    #[test]
    fn hrw_vectors_match_cloudflare_and_node_id_rejects_uppercase() {
        let members: Vec<String> = (0..8).map(|i| format!("shard-{i}")).collect();
        let key: [u8; 32] = std::array::from_fn(|i| (i as u8) + 1);
        let cid: [u8; 16] = std::array::from_fn(|i| 0xf0 - (i as u8));
        assert_eq!(
            hrw_owner(&members, HrwDomain::MailboxV1, &key),
            Some("shard-0")
        );
        assert_eq!(
            hrw_owner(&members, HrwDomain::MailboxV2, &key),
            Some("shard-2")
        );
        assert_eq!(
            hrw_owner(&members, HrwDomain::ConnV1, &cid),
            Some("shard-0")
        );
        assert_eq!(
            hrw_owner(&members, HrwDomain::ConnV2, &cid),
            Some("shard-0")
        );
        assert_eq!(
            hrw_owner(&members, HrwDomain::IssuerV1, &key),
            Some("shard-1")
        );

        assert!(validate_node_id("node-1").is_ok());
        assert!(validate_node_id("Node-1").is_err());
        assert!(validate_node_id("node 1").is_err());
    }
}
