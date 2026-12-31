//! Minimal, cancel-safe WebTransport-over-HTTP/3 shim built directly on `quinn` + `rustls`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use subtle::ConstantTimeEq;

pub(super) const WEBTRANSPORT_ALPN: &[u8] = b"h3";

pub(super) const UNI_CONTROL: u64 = 0x00;
pub(super) const UNI_PUSH: u64 = 0x01;
pub(super) const UNI_QPACK_ENCODER: u64 = 0x02;
pub(super) const UNI_QPACK_DECODER: u64 = 0x03;

pub(super) const FRAME_HEADERS: u64 = 0x01;
pub(super) const FRAME_SETTINGS: u64 = 0x04;

pub(super) const SET_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(super) const SET_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub(super) const SET_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub(super) const SET_H3_DATAGRAM: u64 = 0x33;
pub(super) const SET_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;
pub(super) const SET_WT_MAX_SESSIONS: u64 = 0xc671_706a;

pub(super) const WT_BIDI_SIGNAL: u64 = 0x41;

pub(super) const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
pub(super) const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
pub(super) const H3_FRAME_UNEXPECTED: u32 = 0x0105;
pub(super) const H3_FRAME_ERROR: u32 = 0x0106;
pub(super) const H3_EXCESSIVE_LOAD: u32 = 0x0107;
pub(super) const H3_ID_ERROR: u32 = 0x0108;
pub(super) const H3_SETTINGS_ERROR: u32 = 0x0109;
pub(super) const H3_MISSING_SETTINGS: u32 = 0x010a;
pub(super) const H3_MESSAGE_ERROR: u32 = 0x010e;
pub(super) const QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;

pub(super) const MAX_SETTINGS_PAYLOAD: usize = 4096;
pub(super) const MAX_HEADERS_PAYLOAD: usize = 16 * 1024;
const MAX_SKIP_FRAME_PAYLOAD: u64 = 4096;
const MAX_SKIP_FRAMES: usize = 8;
const MAX_IGNORED_UNI_STREAMS: usize = 16;
const MAX_HEADER_FIELDS: usize = 64;
const MAX_DECODED_HEADERS_BYTES: usize = 32 * 1024;
pub(super) const MAX_VARINT: u64 = (1u64 << 62) - 1;

#[cfg(test)]
pub(super) const FRAME_DATA: u64 = 0x00;

/// HTTP/3 and WebTransport framing errors.
#[derive(Debug, thiserror::Error)]
pub(super) enum H3Error {
    #[error("HTTP/3 error {0:#x}: {1}")]
    Protocol(u32, &'static str),
    #[error("webtransport session rejected (status {0})")]
    SessionRejected(String),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC stream read error: {0}")]
    Read(#[from] quinn::ReadError),
    #[error("QUIC stream write error: {0}")]
    Write(#[from] quinn::WriteError),
}

impl H3Error {
    const fn close_code(&self) -> Option<u32> {
        match self {
            Self::Protocol(code, _) => Some(*code),
            Self::SessionRejected(_) | Self::Connection(_) | Self::Read(_) | Self::Write(_) => None,
        }
    }

    fn from_read_exact(err: quinn::ReadExactError) -> Self {
        match err {
            quinn::ReadExactError::FinishedEarly(_) => {
                Self::Protocol(H3_FRAME_ERROR, "unexpected EOF while reading frame")
            }
            quinn::ReadExactError::ReadError(e) => Self::Read(e),
        }
    }
}

fn close_on_err(conn: &quinn::Connection, err: &H3Error) {
    if let Some(code) = err.close_code() {
        conn.close(quinn::VarInt::from_u32(code), b"");
    }
}

/// Holds the HTTP/3 control, QPACK, and `CONNECT` stream handles for one WebTransport session.
///
/// Keeping these handles alive prevents `quinn::RecvStream::drop` from sending `STOP_SENDING` on
/// peer critical streams (especially QPACK `0x02`/`0x03`, which causes browsers to abort the
/// connection) and prevents `quinn::SendStream::drop` from finishing the control or `CONNECT`
/// streams while the session is active.
#[derive(Default)]
pub(super) struct H3ControlState {
    _local_control: Option<quinn::SendStream>,
    _peer_control: Option<quinn::RecvStream>,
    peer_qpack_enc: Option<quinn::RecvStream>,
    peer_qpack_dec: Option<quinn::RecvStream>,
    _connect_send: Option<quinn::SendStream>,
    _connect_recv: Option<quinn::RecvStream>,
}

/// Owns a `quinn::Connection` and its HTTP/3 control handles, closing the QUIC connection on drop.
pub(super) struct WtConnGuard {
    conn: quinn::Connection,
    h3: H3ControlState,
}

impl WtConnGuard {
    pub(super) fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            h3: H3ControlState::default(),
        }
    }

    pub(super) fn conn(&self) -> &quinn::Connection {
        &self.conn
    }

    fn h3_mut(&mut self) -> &mut H3ControlState {
        &mut self.h3
    }
}

impl Drop for WtConnGuard {
    fn drop(&mut self) {
        if self.conn.close_reason().is_none() {
            self.conn.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

pub(super) const fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

/// Encodes a QUIC variable-length integer (RFC 9000 Section 16).
pub(super) fn encode_varint(buf: &mut Vec<u8>, value: u64) -> Result<(), H3Error> {
    if value < (1 << 6) {
        buf.push(value as u8);
    } else if value < (1 << 14) {
        let encoded = (value as u16) | 0x4000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    } else if value < (1 << 30) {
        let encoded = (value as u32) | 0x8000_0000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    } else if value <= MAX_VARINT {
        let encoded = value | 0xc000_0000_0000_0000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    } else {
        return Err(H3Error::Protocol(H3_FRAME_ERROR, "varint exceeds 2^62 - 1"));
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer from `buf`, advancing `buf` past it.
pub(super) fn decode_varint_slice(buf: &mut &[u8]) -> Result<u64, H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Protocol(H3_FRAME_ERROR, "truncated varint"));
    };
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(H3Error::Protocol(H3_FRAME_ERROR, "truncated varint"));
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    *buf = &buf[len..];
    Ok(val)
}

/// Reads one QUIC varint sequentially from `recv`.
///
/// Returns `Ok(None)` only on clean EOF at the very first byte.
pub(super) async fn read_varint(recv: &mut quinn::RecvStream) -> Result<Option<u64>, H3Error> {
    let mut first = [0u8; 1];
    match recv.read_exact(&mut first).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(quinn::ReadExactError::FinishedEarly(_)) => {
            return Err(H3Error::Protocol(H3_FRAME_ERROR, "truncated varint"));
        }
        Err(quinn::ReadExactError::ReadError(err)) => return Err(H3Error::Read(err)),
    }
    let len = 1usize << (first[0] >> 6);
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..len - 1])
            .await
            .map_err(H3Error::from_read_exact)?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(Some(val))
}

/// Reads an HTTP/3 `(frame_type, length)` header sequentially from `recv`.
pub(super) async fn read_frame_header(
    recv: &mut quinn::RecvStream,
) -> Result<Option<(u64, u64)>, H3Error> {
    let Some(frame_type) = read_varint(recv).await? else {
        return Ok(None);
    };
    let Some(len) = read_varint(recv).await? else {
        return Err(H3Error::Protocol(H3_FRAME_ERROR, "truncated frame length"));
    };
    Ok(Some((frame_type, len)))
}

/// Drains `len` bytes from `recv` into a fixed stack buffer without attacker-controlled allocation.
pub(super) async fn skip_bytes(
    recv: &mut quinn::RecvStream,
    mut remaining: u64,
    max_len: u64,
) -> Result<(), H3Error> {
    if remaining > max_len {
        return Err(H3Error::Protocol(
            H3_EXCESSIVE_LOAD,
            "skipped frame payload exceeds limit",
        ));
    }
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let step = (remaining as usize).min(scratch.len());
        recv.read_exact(&mut scratch[..step])
            .await
            .map_err(H3Error::from_read_exact)?;
        remaining -= step as u64;
    }
    Ok(())
}

/// Generates a 10-day self-signed ECDSA P-256 certificate compatible with browser
/// `WebTransportOptions.serverCertificateHashes`.
pub(super) fn generate_self_signed_cert(
    sans: Vec<String>,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]), String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| err.to_string())?;
    let mut params = rcgen::CertificateParams::new(sans).map_err(|err| err.to_string())?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "tendril webtransport");
    params.distinguished_name = dn;

    let now_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0);
    let not_before_secs = now_secs.saturating_sub(3600);
    let not_after_secs = not_before_secs.saturating_add(10 * 86_400);
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_secs)
        .map_err(|err| err.to_string())?;
    params.not_after =
        time::OffsetDateTime::from_unix_timestamp(not_after_secs).map_err(|err| err.to_string())?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| err.to_string())?;
    let cert_der = cert.der().clone();
    let digest = ring::digest::digest(&ring::digest::SHA256, cert_der.as_ref());
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(digest.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok((cert_der, key_der, sha256))
}

/// Builds a QUIC server configuration serving TLS 1.3 with ALPN `h3`.
pub(super) fn build_server_quic_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, String> {
    let provider = crate::providers::rustls_ring_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| err.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|err| err.to_string())?;
    tls.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|err| err.to_string())?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_crypto)))
}

/// Verifies a server leaf certificate against an exact SHA-256 digest in constant time.
#[derive(Debug)]
pub(super) struct PinnedCertHashVerifier {
    expected_sha256: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedCertHashVerifier {
    pub(super) fn new(expected_sha256: [u8; 32]) -> Self {
        Self {
            expected_sha256,
            algorithms: crate::providers::rustls_ring_provider().signature_verification_algorithms,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertHashVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if bool::from(digest.as_ref().ct_eq(&self.expected_sha256)) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Builds a QUIC client configuration for TLS 1.3 with ALPN `h3`.
pub(super) fn build_client_quic_config(
    certhash: Option<[u8; 32]>,
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ClientConfig, String> {
    let provider = crate::providers::rustls_ring_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| err.to_string())?;
    let mut tls = match certhash {
        Some(digest) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertHashVerifier::new(digest)))
            .with_no_client_auth(),
        None => {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
    };
    tls.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
    tls.enable_early_data = false;
    let quic_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|err| err.to_string())?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(transport);
    Ok(cfg)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum PeerRole {
    /// Local side is server validating a client's `SETTINGS`.
    Client,
    /// Local side is client validating a server's `SETTINGS`.
    Server,
}

/// Encodes our HTTP/3 control stream opener (`0x00`) plus `SETTINGS` frame.
///
/// Server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`; client omits it per RFC 9220 §3.
pub(super) fn encode_control_settings(include_connect_protocol: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32);
    let _ = encode_varint(&mut payload, SET_QPACK_MAX_TABLE_CAPACITY);
    let _ = encode_varint(&mut payload, 0);
    let _ = encode_varint(&mut payload, SET_QPACK_BLOCKED_STREAMS);
    let _ = encode_varint(&mut payload, 0);
    if include_connect_protocol {
        let _ = encode_varint(&mut payload, SET_ENABLE_CONNECT_PROTOCOL);
        let _ = encode_varint(&mut payload, 1);
    }
    let _ = encode_varint(&mut payload, SET_H3_DATAGRAM);
    let _ = encode_varint(&mut payload, 1);
    let _ = encode_varint(&mut payload, SET_ENABLE_WEBTRANSPORT);
    let _ = encode_varint(&mut payload, 1);
    let _ = encode_varint(&mut payload, SET_WT_MAX_SESSIONS);
    let _ = encode_varint(&mut payload, 1);

    let mut out = Vec::with_capacity(3 + payload.len());
    let _ = encode_varint(&mut out, UNI_CONTROL);
    let _ = encode_varint(&mut out, FRAME_SETTINGS);
    let _ = encode_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

/// Parses and validates an HTTP/3 `SETTINGS` payload for WebTransport support.
pub(super) fn parse_and_validate_settings(
    mut payload: &[u8],
    peer_role: PeerRole,
) -> Result<(), H3Error> {
    if payload.len() > MAX_SETTINGS_PAYLOAD {
        return Err(H3Error::Protocol(
            H3_EXCESSIVE_LOAD,
            "SETTINGS payload exceeds limit",
        ));
    }
    let mut seen = HashSet::new();
    let mut enable_connect: Option<u64> = None;
    let mut h3_datagram: Option<u64> = None;
    let mut enable_wt: Option<u64> = None;
    let mut wt_max_sessions: Option<u64> = None;

    while !payload.is_empty() {
        let id = decode_varint_slice(&mut payload)?;
        let val = decode_varint_slice(&mut payload)?;
        if matches!(id, 0x00 | 0x02 | 0x03 | 0x04 | 0x05) {
            return Err(H3Error::Protocol(
                H3_SETTINGS_ERROR,
                "reserved HTTP/2 setting identifier",
            ));
        }
        if !seen.insert(id) {
            return Err(H3Error::Protocol(
                H3_SETTINGS_ERROR,
                "duplicate HTTP/3 setting identifier",
            ));
        }
        match id {
            SET_ENABLE_CONNECT_PROTOCOL => {
                if val > 1 {
                    return Err(H3Error::Protocol(
                        H3_SETTINGS_ERROR,
                        "invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value",
                    ));
                }
                enable_connect = Some(val);
            }
            SET_H3_DATAGRAM => {
                if val > 1 {
                    return Err(H3Error::Protocol(
                        H3_SETTINGS_ERROR,
                        "invalid SETTINGS_H3_DATAGRAM value",
                    ));
                }
                h3_datagram = Some(val);
            }
            SET_ENABLE_WEBTRANSPORT => {
                if val > 1 {
                    return Err(H3Error::Protocol(
                        H3_SETTINGS_ERROR,
                        "invalid SETTINGS_ENABLE_WEBTRANSPORT value",
                    ));
                }
                enable_wt = Some(val);
            }
            SET_WT_MAX_SESSIONS => {
                wt_max_sessions = Some(val);
            }
            _ => {}
        }
    }

    if peer_role == PeerRole::Server && enable_connect != Some(1) {
        return Err(H3Error::Protocol(
            H3_SETTINGS_ERROR,
            "server did not enable Extended CONNECT",
        ));
    }
    if h3_datagram != Some(1) {
        return Err(H3Error::Protocol(
            H3_SETTINGS_ERROR,
            "peer did not enable HTTP/3 datagrams",
        ));
    }
    let wt_enabled = enable_wt == Some(1) || wt_max_sessions.is_some_and(|n| n >= 1);
    if peer_role == PeerRole::Server && !wt_enabled {
        return Err(H3Error::Protocol(
            H3_SETTINGS_ERROR,
            "server did not enable WebTransport",
        ));
    }
    Ok(())
}

async fn accept_peer_settings(
    conn: &quinn::Connection,
    h3: &mut H3ControlState,
    peer_role: PeerRole,
) -> Result<(), H3Error> {
    let mut ignored_uni = 0usize;
    loop {
        let mut uni = conn.accept_uni().await?;
        let Some(stream_type) = read_varint(&mut uni).await? else {
            return Err(H3Error::Protocol(
                H3_STREAM_CREATION_ERROR,
                "unidirectional stream closed before stream type",
            ));
        };
        match stream_type {
            UNI_CONTROL => {
                let Some((frame_type, frame_len)) = read_frame_header(&mut uni).await? else {
                    return Err(H3Error::Protocol(
                        H3_CLOSED_CRITICAL_STREAM,
                        "control stream closed before SETTINGS",
                    ));
                };
                if frame_type != FRAME_SETTINGS {
                    return Err(H3Error::Protocol(
                        H3_MISSING_SETTINGS,
                        "first frame on control stream is not SETTINGS",
                    ));
                }
                if frame_len > MAX_SETTINGS_PAYLOAD as u64 {
                    return Err(H3Error::Protocol(
                        H3_EXCESSIVE_LOAD,
                        "SETTINGS frame exceeds maximum size",
                    ));
                }
                let mut payload = vec![0u8; frame_len as usize];
                uni.read_exact(&mut payload)
                    .await
                    .map_err(H3Error::from_read_exact)?;
                parse_and_validate_settings(&payload, peer_role)?;
                h3._peer_control = Some(uni);
                return Ok(());
            }
            UNI_QPACK_ENCODER => {
                if h3.peer_qpack_enc.is_some() {
                    return Err(H3Error::Protocol(
                        H3_STREAM_CREATION_ERROR,
                        "duplicate QPACK encoder stream",
                    ));
                }
                h3.peer_qpack_enc = Some(uni);
            }
            UNI_QPACK_DECODER => {
                if h3.peer_qpack_dec.is_some() {
                    return Err(H3Error::Protocol(
                        H3_STREAM_CREATION_ERROR,
                        "duplicate QPACK decoder stream",
                    ));
                }
                h3.peer_qpack_dec = Some(uni);
            }
            UNI_PUSH => {
                let code = match peer_role {
                    PeerRole::Client => H3_STREAM_CREATION_ERROR,
                    PeerRole::Server => H3_ID_ERROR,
                };
                return Err(H3Error::Protocol(code, "unexpected HTTP/3 push stream"));
            }
            _ => {
                let _ = uni.stop(quinn::VarInt::from_u32(H3_STREAM_CREATION_ERROR));
                ignored_uni += 1;
                if ignored_uni > MAX_IGNORED_UNI_STREAMS {
                    return Err(H3Error::Protocol(
                        H3_EXCESSIVE_LOAD,
                        "too many unknown unidirectional streams before SETTINGS",
                    ));
                }
            }
        }
    }
}

async fn read_headers_frame(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, H3Error> {
    let mut skipped = 0usize;
    loop {
        let Some((frame_type, frame_len)) = read_frame_header(recv).await? else {
            return Err(H3Error::Protocol(
                H3_FRAME_UNEXPECTED,
                "CONNECT stream closed before HEADERS frame",
            ));
        };
        if is_grease_id(frame_type) {
            skipped += 1;
            if skipped > MAX_SKIP_FRAMES {
                return Err(H3Error::Protocol(
                    H3_EXCESSIVE_LOAD,
                    "too many reserved frames before HEADERS",
                ));
            }
            skip_bytes(recv, frame_len, MAX_SKIP_FRAME_PAYLOAD).await?;
            continue;
        }
        if frame_type != FRAME_HEADERS {
            return Err(H3Error::Protocol(
                H3_FRAME_UNEXPECTED,
                "expected HEADERS frame on CONNECT stream",
            ));
        }
        if frame_len > MAX_HEADERS_PAYLOAD as u64 {
            return Err(H3Error::Protocol(
                H3_EXCESSIVE_LOAD,
                "HEADERS frame exceeds maximum size",
            ));
        }
        let mut payload = vec![0u8; frame_len as usize];
        recv.read_exact(&mut payload)
            .await
            .map_err(H3Error::from_read_exact)?;
        return Ok(payload);
    }
}

fn wrap_headers_frame(qpack_block: &[u8]) -> Result<Vec<u8>, H3Error> {
    let mut out = Vec::with_capacity(10 + qpack_block.len());
    encode_varint(&mut out, FRAME_HEADERS)?;
    encode_varint(&mut out, qpack_block.len() as u64)?;
    out.extend_from_slice(qpack_block);
    Ok(out)
}

/// Validates a WebTransport `CONNECT` request header list and returns whether the peer sent
/// `sec-webtransport-http3-draft02`.
pub(super) fn validate_connect_request(headers: &[(String, String)]) -> Result<bool, H3Error> {
    let mut method: Option<&str> = None;
    let mut protocol: Option<&str> = None;
    let mut scheme: Option<&str> = None;
    let mut authority: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut has_draft02 = false;
    let mut seen_regular = false;

    for (name, value) in headers {
        if let Some(pseudo) = name.strip_prefix(':') {
            if seen_regular {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "pseudo-header after regular header",
                ));
            }
            let slot = match pseudo {
                "method" => &mut method,
                "protocol" => &mut protocol,
                "scheme" => &mut scheme,
                "authority" => &mut authority,
                "path" => &mut path,
                _ => {
                    return Err(H3Error::Protocol(
                        H3_MESSAGE_ERROR,
                        "unknown pseudo-header in CONNECT request",
                    ));
                }
            };
            if slot.replace(value.as_str()).is_some() {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "duplicate pseudo-header in CONNECT request",
                ));
            }
        } else {
            seen_regular = true;
            if name == "sec-webtransport-http3-draft02" {
                has_draft02 = true;
            }
        }
    }

    if method != Some("CONNECT") {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT request :method must be CONNECT",
        ));
    }
    if protocol != Some("webtransport") {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT request :protocol must be webtransport",
        ));
    }
    if scheme != Some("https") {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT request :scheme must be https",
        ));
    }
    if authority.is_none_or(str::is_empty) {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT request missing :authority",
        ));
    }
    if !path.is_some_and(|p| p.starts_with('/')) {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT request :path must start with '/'",
        ));
    }
    Ok(has_draft02)
}

/// Validates a WebTransport `CONNECT` response header list, requiring `:status == 200`.
pub(super) fn validate_connect_response(headers: &[(String, String)]) -> Result<(), H3Error> {
    let mut status: Option<&str> = None;
    let mut seen_regular = false;
    for (name, value) in headers {
        if name.starts_with(':') {
            if seen_regular {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "pseudo-header after regular header in CONNECT response",
                ));
            }
            if name != ":status" {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "unexpected pseudo-header in CONNECT response",
                ));
            }
            if status.replace(value.as_str()).is_some() {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "duplicate :status pseudo-header",
                ));
            }
        } else {
            seen_regular = true;
        }
    }
    match status {
        Some("200") => Ok(()),
        Some(other) => Err(H3Error::SessionRejected(other.to_owned())),
        None => Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "CONNECT response missing :status",
        )),
    }
}

/// Encodes a WebTransport `CONNECT` request as a complete HTTP/3 `HEADERS` frame.
pub(super) fn encode_connect_request_frame(
    authority: &str,
    path: &str,
) -> Result<Vec<u8>, H3Error> {
    let normalized_path = if path.is_empty() { "/" } else { path };
    let block = encode_qpack_headers(&[
        (":method", "CONNECT"),
        (":protocol", "webtransport"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", normalized_path),
    ]);
    wrap_headers_frame(&block)
}

/// Encodes a WebTransport `CONNECT` `200` response as a complete HTTP/3 `HEADERS` frame.
pub(super) fn encode_connect_response_frame(include_draft02: bool) -> Result<Vec<u8>, H3Error> {
    let block = if include_draft02 {
        encode_qpack_headers(&[
            (":status", "200"),
            ("sec-webtransport-http3-draft", "draft02"),
        ])
    } else {
        encode_qpack_headers(&[(":status", "200")])
    };
    wrap_headers_frame(&block)
}

/// Drives the server side of a single WebTransport-over-HTTP/3 session handshake and accepts the
/// first WebTransport bidirectional stream (`0x41` + `session_id`).
pub(super) async fn server_accept_session(
    guard: &mut WtConnGuard,
) -> Result<(quinn::SendStream, quinn::RecvStream), H3Error> {
    let conn = guard.conn().clone();
    let res = server_accept_session_inner(&conn, guard.h3_mut()).await;
    if let Err(ref err) = res {
        close_on_err(&conn, err);
    }
    res
}

async fn server_accept_session_inner(
    conn: &quinn::Connection,
    h3: &mut H3ControlState,
) -> Result<(quinn::SendStream, quinn::RecvStream), H3Error> {
    let mut local_control = conn.open_uni().await?;
    local_control
        .write_all(&encode_control_settings(true))
        .await?;
    h3._local_control = Some(local_control);

    accept_peer_settings(conn, h3, PeerRole::Client).await?;

    let (mut connect_send, mut connect_recv) = conn.accept_bi().await?;
    let req_payload = read_headers_frame(&mut connect_recv).await?;
    let req_headers = decode_qpack_headers(&req_payload)?;
    let has_draft02 = validate_connect_request(&req_headers)?;

    let session_id = u64::from(connect_send.id());
    let resp_frame = encode_connect_response_frame(has_draft02)?;
    connect_send.write_all(&resp_frame).await?;
    h3._connect_send = Some(connect_send);
    h3._connect_recv = Some(connect_recv);

    let (wt_send, mut wt_recv) = conn.accept_bi().await?;
    let Some(signal) = read_varint(&mut wt_recv).await? else {
        return Err(H3Error::Protocol(
            H3_FRAME_ERROR,
            "EOF before WebTransport stream signal",
        ));
    };
    if signal != WT_BIDI_SIGNAL {
        return Err(H3Error::Protocol(
            H3_STREAM_CREATION_ERROR,
            "unexpected bidirectional stream signal",
        ));
    }
    let Some(got_session_id) = read_varint(&mut wt_recv).await? else {
        return Err(H3Error::Protocol(
            H3_FRAME_ERROR,
            "EOF before WebTransport session ID",
        ));
    };
    if got_session_id != session_id {
        return Err(H3Error::Protocol(
            H3_ID_ERROR,
            "WebTransport session ID mismatch",
        ));
    }
    Ok((wt_send, wt_recv))
}

/// Drives the client side of a single WebTransport-over-HTTP/3 session handshake and opens the
/// WebTransport bidirectional stream (`0x41` + `session_id`).
pub(super) async fn client_open_session(
    guard: &mut WtConnGuard,
    authority: &str,
    path: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream), H3Error> {
    let conn = guard.conn().clone();
    let res = client_open_session_inner(&conn, guard.h3_mut(), authority, path).await;
    if let Err(ref err) = res {
        close_on_err(&conn, err);
    }
    res
}

async fn client_open_session_inner(
    conn: &quinn::Connection,
    h3: &mut H3ControlState,
    authority: &str,
    path: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream), H3Error> {
    let mut local_control = conn.open_uni().await?;
    local_control
        .write_all(&encode_control_settings(false))
        .await?;
    h3._local_control = Some(local_control);

    accept_peer_settings(conn, h3, PeerRole::Server).await?;

    let (mut connect_send, mut connect_recv) = conn.open_bi().await?;
    let session_id = u64::from(connect_send.id());
    let req_frame = encode_connect_request_frame(authority, path)?;
    connect_send.write_all(&req_frame).await?;

    let resp_payload = read_headers_frame(&mut connect_recv).await?;
    let resp_headers = decode_qpack_headers(&resp_payload)?;
    validate_connect_response(&resp_headers)?;
    h3._connect_send = Some(connect_send);
    h3._connect_recv = Some(connect_recv);

    let (mut wt_send, wt_recv) = conn.open_bi().await?;
    let mut header = Vec::with_capacity(10);
    encode_varint(&mut header, WT_BIDI_SIGNAL)?;
    encode_varint(&mut header, session_id)?;
    wt_send.write_all(&header).await?;
    Ok((wt_send, wt_recv))
}

// ---------------------------------------------------------------------------
// QPACK static-table encoder/decoder (RFC 9204) + RFC 7541 Appendix B Huffman
// ---------------------------------------------------------------------------

/// RFC 9204 Appendix A static table (99 entries).
const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn encode_prefixed_int(flags: u8, prefix_bits: u8, value: usize, out: &mut Vec<u8>) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let mask = if prefix_bits == 8 {
        0xffusize
    } else {
        (1usize << prefix_bits) - 1
    };
    let shifted_flags = if prefix_bits == 8 {
        0u8
    } else {
        flags << prefix_bits
    };
    if value < mask {
        out.push(shifted_flags | (value as u8));
        return;
    }
    out.push(shifted_flags | (mask as u8));
    let mut rem = value - mask;
    while rem >= 0x80 {
        out.push(((rem as u8) & 0x7f) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

fn decode_prefixed_int(buf: &mut &[u8], prefix_bits: u8) -> Result<(u8, usize), H3Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let Some(&first) = buf.first() else {
        return Err(H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "truncated QPACK integer",
        ));
    };
    *buf = &buf[1..];
    let mask = if prefix_bits == 8 {
        0xffu8
    } else {
        (1u8 << prefix_bits) - 1
    };
    let flags = if prefix_bits == 8 {
        0
    } else {
        first >> prefix_bits
    };
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok((flags, value));
    }
    let mut shift: u32 = 0;
    loop {
        let Some(&byte) = buf.first() else {
            return Err(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "truncated QPACK integer continuation",
            ));
        };
        *buf = &buf[1..];
        if shift >= 28 {
            return Err(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK integer overflow",
            ));
        }
        let add = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK integer overflow",
            ))?;
        value = value.checked_add(add).ok_or(H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "QPACK integer overflow",
        ))?;
        if byte & 0x80 == 0 {
            return Ok((flags, value));
        }
        shift += 7;
    }
}

fn decode_qpack_string(buf: &mut &[u8], prefix_bits: u8) -> Result<String, H3Error> {
    let (flags, len) = decode_prefixed_int(buf, prefix_bits)?;
    if len > buf.len() || len > MAX_HEADERS_PAYLOAD {
        return Err(H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "QPACK string exceeds frame payload",
        ));
    }
    let raw = &buf[..len];
    *buf = &buf[len..];
    let is_huffman = (flags & 1) != 0;
    let decoded = if is_huffman {
        huffman_decode(raw, MAX_DECODED_HEADERS_BYTES)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(decoded).map_err(|_| {
        H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "header field is not valid UTF-8",
        )
    })?;
    if s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(H3Error::Protocol(
            H3_MESSAGE_ERROR,
            "header field contains forbidden control character",
        ));
    }
    Ok(s)
}

/// Encodes a header list as a static-table-only QPACK field section (RFC 9204).
pub(super) fn encode_qpack_headers(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    // Required Insert Count = 0, S = 0, Delta Base = 0.
    out.push(0x00);
    out.push(0x00);
    for &(name, value) in headers {
        if let Some(idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(k, v)| k == name && v == value)
        {
            // Indexed Field Line (static): 1 1 Index(6+)
            encode_prefixed_int(0b11, 6, idx, &mut out);
        } else if let Some(idx) = QPACK_STATIC_TABLE.iter().position(|&(k, _)| k == name) {
            // Literal With Static Name Ref: 0 1 N=0 T=1 NameIndex(4+)
            encode_prefixed_int(0b0101, 4, idx, &mut out);
            encode_prefixed_int(0, 7, value.len(), &mut out);
            out.extend_from_slice(value.as_bytes());
        } else {
            // Literal With Literal Name: 0 0 1 N=0 H=0 NameLen(3+)
            encode_prefixed_int(0b00100, 3, name.len(), &mut out);
            out.extend_from_slice(name.as_bytes());
            encode_prefixed_int(0, 7, value.len(), &mut out);
            out.extend_from_slice(value.as_bytes());
        }
    }
    out
}

/// Decodes a static-table-only QPACK field section (RFC 9204).
pub(super) fn decode_qpack_headers(mut buf: &[u8]) -> Result<Vec<(String, String)>, H3Error> {
    if buf.len() > MAX_HEADERS_PAYLOAD {
        return Err(H3Error::Protocol(
            H3_EXCESSIVE_LOAD,
            "HEADERS payload exceeds limit",
        ));
    }
    let (_, ric) = decode_prefixed_int(&mut buf, 8)?;
    let (sign, delta_base) = decode_prefixed_int(&mut buf, 7)?;
    if ric != 0 || sign != 0 || delta_base != 0 {
        return Err(H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "QPACK dynamic table references are not supported",
        ));
    }

    let mut headers = Vec::new();
    let mut total_bytes = 0usize;
    while !buf.is_empty() {
        if headers.len() >= MAX_HEADER_FIELDS {
            return Err(H3Error::Protocol(
                H3_EXCESSIVE_LOAD,
                "too many HTTP/3 header fields",
            ));
        }
        let first = buf[0];
        let (name, value) = if first & 0x80 != 0 {
            // Indexed Field Line: 1 T Index(6+)
            if first & 0x40 == 0 {
                return Err(H3Error::Protocol(
                    QPACK_DECOMPRESSION_FAILED,
                    "dynamic QPACK indexed field is not supported",
                ));
            }
            let (_, idx) = decode_prefixed_int(&mut buf, 6)?;
            let &(k, v) = QPACK_STATIC_TABLE.get(idx).ok_or(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK static table index out of range",
            ))?;
            (k.to_owned(), v.to_owned())
        } else if first & 0xc0 == 0x40 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            if first & 0x10 == 0 {
                return Err(H3Error::Protocol(
                    QPACK_DECOMPRESSION_FAILED,
                    "dynamic QPACK name reference is not supported",
                ));
            }
            let (_, idx) = decode_prefixed_int(&mut buf, 4)?;
            let &(k, _) = QPACK_STATIC_TABLE.get(idx).ok_or(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK static table index out of range",
            ))?;
            let v = decode_qpack_string(&mut buf, 7)?;
            (k.to_owned(), v)
        } else if first & 0xe0 == 0x20 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+)
            let k = decode_qpack_string(&mut buf, 3)?;
            if k.is_empty() || k.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(H3Error::Protocol(
                    H3_MESSAGE_ERROR,
                    "invalid HTTP/3 header field name",
                ));
            }
            let v = decode_qpack_string(&mut buf, 7)?;
            (k, v)
        } else {
            // Post-base indexed (0001xxxx) or post-base literal (0000xxxx): dynamic table only.
            return Err(H3Error::Protocol(
                QPACK_DECOMPRESSION_FAILED,
                "dynamic QPACK post-base reference is not supported",
            ));
        };

        total_bytes = total_bytes
            .saturating_add(name.len())
            .saturating_add(value.len());
        if total_bytes > MAX_DECODED_HEADERS_BYTES {
            return Err(H3Error::Protocol(
                H3_EXCESSIVE_LOAD,
                "decoded HTTP/3 headers exceed size limit",
            ));
        }
        headers.push((name, value));
    }
    Ok(headers)
}

/// RFC 7541 Appendix B Huffman codes for octets `0..=255` (EOS = `0x3fff_ffff`, 30 bits).
const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

/// RFC 7541 Appendix B Huffman bit lengths for octets `0..=255`.
const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

const HUFF_EOS: i16 = -257;

// A complete binary trie with 256 byte leaves + 1 EOS leaf has 257 leaves and 256 internal nodes.
const HUFF_TRIE: [[i16; 2]; 256] = build_huffman_trie();

const fn build_huffman_trie() -> [[i16; 2]; 256] {
    let mut trie = [[HUFF_EOS; 2]; 256];
    let mut next_free: usize = 1;
    let mut sym: usize = 0;
    while sym < 256 {
        let code = HUFFMAN_CODES[sym];
        let len = HUFFMAN_LENGTHS[sym] as u32;
        assert!(matches!(len, 5..=30));
        let mut node: usize = 0;
        let mut bit_pos = len;
        while bit_pos > 1 {
            bit_pos -= 1;
            let bit = ((code >> bit_pos) & 1) as usize;
            let child = trie[node][bit];
            if child == HUFF_EOS {
                let new_idx = next_free;
                next_free += 1;
                trie[node][bit] = new_idx as i16;
                node = new_idx;
            } else {
                assert!(child >= 0);
                node = child as usize;
            }
        }
        let last_bit = (code & 1) as usize;
        assert!(trie[node][last_bit] == HUFF_EOS);
        trie[node][last_bit] = -((sym as i16) + 1);
        sym += 1;
    }
    assert!(next_free == 256);
    // Verify the single remaining HUFF_EOS slot is the 30-bit all-ones EOS code.
    let mut eos_slots = 0usize;
    let mut i = 0;
    while i < 256 {
        if trie[i][0] == HUFF_EOS {
            eos_slots += 1;
        }
        if trie[i][1] == HUFF_EOS {
            eos_slots += 1;
        }
        i += 1;
    }
    assert!(eos_slots == 1);
    let mut walk = 0usize;
    let mut depth = 0usize;
    while depth < 29 {
        let next = trie[walk][1];
        assert!(next >= 0);
        walk = next as usize;
        depth += 1;
    }
    assert!(trie[walk][1] == HUFF_EOS);
    trie
}

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte slice.
pub(super) fn huffman_decode(src: &[u8], max_out: usize) -> Result<Vec<u8>, H3Error> {
    let mut out = Vec::with_capacity(src.len().min(max_out));
    let mut node: usize = 0;
    let mut pending_bits: usize = 0;
    let mut all_ones = true;

    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            if bit == 0 {
                all_ones = false;
            }
            pending_bits += 1;
            let next = HUFF_TRIE[node][bit];
            if next == HUFF_EOS {
                return Err(H3Error::Protocol(
                    QPACK_DECOMPRESSION_FAILED,
                    "Huffman string contains EOS symbol",
                ));
            } else if next < 0 {
                if out.len() >= max_out {
                    return Err(H3Error::Protocol(
                        H3_EXCESSIVE_LOAD,
                        "Huffman-decoded string exceeds size limit",
                    ));
                }
                out.push((-next - 1) as u8);
                node = 0;
                pending_bits = 0;
                all_ones = true;
            } else {
                node = next as usize;
            }
        }
    }

    if pending_bits >= 8 || !all_ones {
        return Err(H3Error::Protocol(
            QPACK_DECOMPRESSION_FAILED,
            "invalid Huffman trailing padding",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rustls::client::danger::ServerCertVerifier;

    use super::*;

    fn huffman_encode(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u64 = 0;
        let mut bits: u32 = 0;
        for &b in input {
            let code = u64::from(HUFFMAN_CODES[usize::from(b)]);
            let len = u32::from(HUFFMAN_LENGTHS[usize::from(b)]);
            acc = (acc << len) | code;
            bits += len;
            while bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1u64 << bits).wrapping_sub(1);
            }
        }
        if bits > 0 {
            let pad = 8 - bits;
            let last = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
            out.push(last);
        }
        out
    }

    #[test]
    fn varint_round_trip_and_errors() {
        let cases: &[(u64, usize)] = &[
            (0, 1),
            (37, 1),
            (63, 1),
            (64, 2),
            (WT_BIDI_SIGNAL, 2),
            (15_293, 2),
            (16_383, 2),
            (16_384, 4),
            (SET_ENABLE_WEBTRANSPORT, 4),
            (494_878_333, 4),
            ((1 << 30) - 1, 4),
            (1 << 30, 8),
            (SET_WT_MAX_SESSIONS, 8),
            (151_288_809_941_952_652, 8),
            (MAX_VARINT, 8),
        ];
        for &(val, expected_len) in cases {
            let mut buf = Vec::new();
            encode_varint(&mut buf, val).expect("encode");
            assert_eq!(buf.len(), expected_len, "length for {val}");
            let mut slice = buf.as_slice();
            let decoded = decode_varint_slice(&mut slice).expect("decode");
            assert_eq!(decoded, val);
            assert!(slice.is_empty());
        }

        let mut overflow = Vec::new();
        assert!(encode_varint(&mut overflow, MAX_VARINT + 1).is_err());

        for truncated in [
            &[][..],
            &[0x40],
            &[0x80, 0x01, 0x02],
            &[0xc0, 1, 2, 3, 4, 5, 6],
        ] {
            let mut slice = truncated;
            assert!(decode_varint_slice(&mut slice).is_err());
        }
    }

    #[test]
    fn huffman_rfc7541_appendix_c_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (
                &[
                    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
                ],
                "www.example.com",
            ),
            (&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], "no-cache"),
            (
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
                "custom-key",
            ),
            (
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
                "custom-value",
            ),
            (&[0x64, 0x02], "302"),
            (&[0xae, 0xc3, 0x77, 0x1a, 0x4b], "private"),
            (
                &[
                    0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae,
                    0x82, 0xae, 0x43, 0xd3,
                ],
                "https://www.example.com",
            ),
        ];
        for &(encoded, expected) in vectors {
            let decoded = huffman_decode(encoded, 1024).expect("valid RFC 7541 vector");
            assert_eq!(decoded, expected.as_bytes());
            assert_eq!(huffman_encode(expected.as_bytes()), encoded);
        }

        // Round-trip every single byte value 0..=255.
        let all: Vec<u8> = (0u8..=255).collect();
        let encoded_all = huffman_encode(&all);
        assert_eq!(huffman_decode(&encoded_all, 1024).expect("all bytes"), all);

        // Reject EOS, overlong padding (>= 8 ones), and non-1s padding.
        assert!(huffman_decode(&[0xff], 1024).is_err());
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xff], 1024).is_err());
        assert!(huffman_decode(&[0x00], 1024).is_err());
    }

    #[test]
    fn qpack_connect_round_trip_and_chrome_huffman_headers() {
        let block = encode_qpack_headers(&[
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "127.0.0.1:4433"),
            (":path", "/"),
        ]);
        let decoded = decode_qpack_headers(&block).expect("decode");
        assert!(!validate_connect_request(&decoded).expect("valid CONNECT"));

        // Chrome-style CONNECT with Huffman-encoded literal `:protocol`, `:authority`, `origin`,
        // and `sec-webtransport-http3-draft02`.
        let mut chrome = vec![0x00, 0x00];
        // Indexed static :method = CONNECT (15), :scheme = https (23), :path = / (1)
        encode_prefixed_int(0b11, 6, 15, &mut chrome);
        encode_prefixed_int(0b11, 6, 23, &mut chrome);
        encode_prefixed_int(0b11, 6, 1, &mut chrome);
        // Literal with literal name (Huffman): `:protocol` = `webtransport`
        let proto_name = huffman_encode(b":protocol");
        let proto_val = huffman_encode(b"webtransport");
        encode_prefixed_int(0b00101, 3, proto_name.len(), &mut chrome);
        chrome.extend_from_slice(&proto_name);
        encode_prefixed_int(0b1, 7, proto_val.len(), &mut chrome);
        chrome.extend_from_slice(&proto_val);
        // Literal with static name ref `:authority` (0), Huffman value
        let auth_val = huffman_encode(b"127.0.0.1:4433");
        encode_prefixed_int(0b0101, 4, 0, &mut chrome);
        encode_prefixed_int(0b1, 7, auth_val.len(), &mut chrome);
        chrome.extend_from_slice(&auth_val);
        // Literal with static name ref `origin` (90), Huffman value
        let origin_val = huffman_encode(b"http://127.0.0.1:8080");
        encode_prefixed_int(0b0101, 4, 90, &mut chrome);
        encode_prefixed_int(0b1, 7, origin_val.len(), &mut chrome);
        chrome.extend_from_slice(&origin_val);
        // Literal `sec-webtransport-http3-draft02: 1`
        let d_name = huffman_encode(b"sec-webtransport-http3-draft02");
        let d_val = huffman_encode(b"1");
        encode_prefixed_int(0b00101, 3, d_name.len(), &mut chrome);
        chrome.extend_from_slice(&d_name);
        encode_prefixed_int(0b1, 7, d_val.len(), &mut chrome);
        chrome.extend_from_slice(&d_val);

        let chrome_decoded = decode_qpack_headers(&chrome).expect("decode chrome headers");
        assert!(validate_connect_request(&chrome_decoded).expect("valid chrome CONNECT"));

        // Response round-trip (with and without draft02).
        for include_draft02 in [false, true] {
            let frame = encode_connect_response_frame(include_draft02).expect("resp");
            let mut slice = frame.as_slice();
            assert_eq!(decode_varint_slice(&mut slice).unwrap(), FRAME_HEADERS);
            let len = decode_varint_slice(&mut slice).unwrap() as usize;
            let resp = decode_qpack_headers(&slice[..len]).expect("decode resp");
            validate_connect_response(&resp).expect("valid 200");
        }

        // Reject dynamic table RIC != 0 and Base != 0.
        assert!(decode_qpack_headers(&[0x01, 0x00]).is_err());
        assert!(decode_qpack_headers(&[0x00, 0x01]).is_err());
        assert!(decode_qpack_headers(&[0x00, 0x80]).is_err());

        // Reject :status pseudo-header appearing after a regular header.
        assert!(matches!(
            validate_connect_response(&[
                ("server".to_owned(), "x".to_owned()),
                (":status".to_owned(), "200".to_owned()),
            ]),
            Err(H3Error::Protocol(H3_MESSAGE_ERROR, _))
        ));
    }

    #[test]
    fn settings_validation_rules() {
        // Server settings validate for PeerRole::Server.
        let srv_wire = encode_control_settings(true);
        let mut s = srv_wire.as_slice();
        assert_eq!(decode_varint_slice(&mut s).unwrap(), UNI_CONTROL);
        assert_eq!(decode_varint_slice(&mut s).unwrap(), FRAME_SETTINGS);
        let len = decode_varint_slice(&mut s).unwrap() as usize;
        assert_eq!(s.len(), len);
        parse_and_validate_settings(s, PeerRole::Server).expect("server settings valid");

        // Client settings (without ENABLE_CONNECT_PROTOCOL) validate for PeerRole::Client.
        let cli_wire = encode_control_settings(false);
        let mut c = cli_wire.as_slice();
        assert_eq!(decode_varint_slice(&mut c).unwrap(), UNI_CONTROL);
        assert_eq!(decode_varint_slice(&mut c).unwrap(), FRAME_SETTINGS);
        let clen = decode_varint_slice(&mut c).unwrap() as usize;
        parse_and_validate_settings(&c[..clen], PeerRole::Client).expect("client settings valid");
        // Missing ENABLE_CONNECT_PROTOCOL fails for PeerRole::Server.
        assert!(parse_and_validate_settings(&c[..clen], PeerRole::Server).is_err());

        // Ignore unknown / GREASE settings and tolerate missing WT_MAX_SESSIONS.
        let mut grease_ok = Vec::new();
        for &(k, v) in &[
            (0x21u64, 42u64),
            (SET_H3_DATAGRAM, 1),
            (SET_ENABLE_WEBTRANSPORT, 1),
            (0x9999, 7),
        ] {
            encode_varint(&mut grease_ok, k).unwrap();
            encode_varint(&mut grease_ok, v).unwrap();
        }
        parse_and_validate_settings(&grease_ok, PeerRole::Client).expect("grease tolerated");

        // Accept WT_MAX_SESSIONS >= 1 without ENABLE_WEBTRANSPORT.
        let mut max_only = Vec::new();
        for &(k, v) in &[(SET_H3_DATAGRAM, 1), (SET_WT_MAX_SESSIONS, 4)] {
            encode_varint(&mut max_only, k).unwrap();
            encode_varint(&mut max_only, v).unwrap();
        }
        parse_and_validate_settings(&max_only, PeerRole::Client).expect("wt_max_sessions valid");

        // Accept datagram-only SETTINGS from a client.
        let mut datagram_only = Vec::new();
        encode_varint(&mut datagram_only, SET_H3_DATAGRAM).unwrap();
        encode_varint(&mut datagram_only, 1).unwrap();
        parse_and_validate_settings(&datagram_only, PeerRole::Client)
            .expect("client datagram-only settings valid");

        // Reject reserved HTTP/2 settings, duplicates, missing datagrams, and oversized payloads.
        for bad_id in [0x00u64, 0x02, 0x03, 0x04, 0x05] {
            let mut bad = grease_ok.clone();
            encode_varint(&mut bad, bad_id).unwrap();
            encode_varint(&mut bad, 0).unwrap();
            assert!(parse_and_validate_settings(&bad, PeerRole::Client).is_err());
        }
        let mut dup = grease_ok.clone();
        encode_varint(&mut dup, SET_H3_DATAGRAM).unwrap();
        encode_varint(&mut dup, 1).unwrap();
        assert!(parse_and_validate_settings(&dup, PeerRole::Client).is_err());

        let oversized = vec![0u8; MAX_SETTINGS_PAYLOAD + 1];
        assert!(parse_and_validate_settings(&oversized, PeerRole::Client).is_err());
    }

    #[test]
    fn self_signed_cert_and_pinned_hash_verifier() {
        let (cert, _key, sha256) =
            generate_self_signed_cert(vec!["localhost".into(), "127.0.0.1".into()])
                .expect("generate self-signed cert");
        let recomputed = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
        assert_eq!(recomputed.as_ref(), &sha256);
        // OID 1.2.840.10045.3.1.7 (prime256v1 / ECDSA P-256) appears in the DER SPKI.
        const P256_OID_DER: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        assert!(
            cert.as_ref()
                .windows(P256_OID_DER.len())
                .any(|w| w == P256_OID_DER),
            "expected ECDSA P-256 OID in self-signed certificate"
        );

        let verifier = PinnedCertHashVerifier::new(sha256);
        let server_name = ServerName::try_from("127.0.0.1").expect("server name");
        verifier
            .verify_server_cert(&cert, &[], &server_name, &[], UnixTime::now())
            .expect("matching digest accepted");

        // Verifier advertises TLS 1.3 signature schemes including ECDSA P-256.
        assert!(
            verifier
                .supported_verify_schemes()
                .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
        );

        let mut flipped = sha256;
        flipped[0] ^= 0x01;
        let wrong = PinnedCertHashVerifier::new(flipped);
        assert!(
            wrong
                .verify_server_cert(&cert, &[], &server_name, &[], UnixTime::now())
                .is_err()
        );
    }
}
