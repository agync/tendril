//! `stream/v1` on Wire v1 and v2 sessions (`spec/wire-v1.md` Section 5.5).

use sha2::{Digest, Sha256};

use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::RevocationList;
use tendril_core::group::GroupSeq;
use tendril_core::group_v2::{GroupSeqV2, QuorumGrant};
use tendril_core::identity::EndpointIdentity;
use tendril_core::noise::{NoiseHfsHandshake, NoiseHfsHandshakeBuilder, NoiseTransport};
use tendril_core::refusal::RefusalMode;
use tendril_core::roster::{PeerState, RefusalPolicy, Roster, V2PeerSecrets};
use tendril_core::session::{
    MAX_QUEUED_PONGS, PongQueue, SessionAction, SessionCloseCode, SessionMachine, SessionPeer,
    StreamClose,
};
use tendril_core::stream::{
    ByteStream, ByteStreamConfig, MAX_STREAM_CHUNK, MIN_STREAM_WINDOW, ReadOutcome, ResetCode,
    StreamError, StreamFrame, StreamIntake,
};
use tendril_core::v2::{
    PaddingPolicy, SealedSession, V2InnerFrame, V2SessionAction, V2SessionInitiator,
    V2SessionResponder, compute_rendezvous_mac, decode_v2_inner_frame, pad_msg3_payload,
    unseal_v2_hello_envelope,
};
use tendril_core::wire::{
    HostHello, InnerFrameType, Intent, PREAMBLE_FLAG_NONE, Preamble, SessionHello,
    UPGRADE_CAP_STREAM_V1, UPGRADE_CAP_WEBRTC_V1, decode_frame, decode_inner_frame, encode_frame,
    encode_inner_frame,
};

const NOW: u64 = 1_795_564_800;
const MS: u64 = 10_000;
const SECRET: [u8; 32] = [0x5A; 32];
const W: u32 = MIN_STREAM_WINDOW;
const NORMAL_CLOSE: StreamClose = StreamClose {
    code: 1_000,
    reason: "",
};
const MIX: &str = "stream/v1 excludes other upgrades and group fields";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    V1,
    V2,
}

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];

fn host() -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x11; 32]),
        SigningKeypair::from_seed([0x21; 32]),
    )
    .with_host_id("laptop-host")
}

fn client() -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x12; 32]),
        SigningKeypair::from_seed([0x22; 32]),
    )
}

fn client_roster() -> Roster {
    let host = host();
    let mut roster = Roster::new();
    roster
        .insert_pinned_host(
            host.host_id().to_string(),
            "Host".to_string(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    roster
}

fn host_roster() -> Roster {
    let client = client();
    let mut roster = Roster::new();
    roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            None,
            "Client".to_string(),
            "cli".to_string(),
            "abcd".to_string(),
        )
        .unwrap();
    roster
        .confirm_peer(&client.device_id(), Some("abcd"))
        .unwrap();
    roster
        .set_peer_v2_secrets(&client.device_id(), V2PeerSecrets::new(SECRET, [0x6B; 32]))
        .unwrap();
    roster
}

fn caps(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

/// What one call to a machine produced.
#[derive(Debug, Default)]
struct Out {
    wire: Vec<u8>,
    app: Vec<Vec<u8>>,
    close: Option<(u16, String)>,
    established: bool,
    /// Actions of any other kind.
    other: usize,
}

impl From<Vec<SessionAction>> for Out {
    fn from(actions: Vec<SessionAction>) -> Self {
        let mut out = Self::default();
        for a in actions {
            match a {
                SessionAction::WriteBytes(b) => out.wire.extend(b),
                SessionAction::AppData(b) => out.app.push(b),
                SessionAction::CloseTransport { code, reason } => out.close = Some((code, reason)),
                SessionAction::Established { .. } => out.established = true,
                _ => out.other += 1,
            }
        }
        out
    }
}

impl From<Vec<V2SessionAction>> for Out {
    fn from(actions: Vec<V2SessionAction>) -> Self {
        let mut out = Self::default();
        for a in actions {
            match a {
                V2SessionAction::WriteBytes(b) => out.wire.extend(b),
                V2SessionAction::AppData(b) => out.app.push(b),
                V2SessionAction::CloseTransport { code, reason } => {
                    out.close = Some((code, reason));
                }
                V2SessionAction::Established { .. } => out.established = true,
                _ => out.other += 1,
            }
        }
        out
    }
}

enum Machine {
    V1(Box<SessionMachine>),
    Init(Box<V2SessionInitiator>),
    Resp(Box<V2SessionResponder>),
}

macro_rules! each {
    ($self:expr, $m:ident => $body:expr) => {
        match $self {
            Machine::V1($m) => $body,
            Machine::Init($m) => $body,
            Machine::Resp($m) => $body,
        }
    };
}

impl Machine {
    fn host(wire: Wire, offer: &[&str]) -> Self {
        Self::host_with(wire, offer, RefusalMode::Enabled)
    }

    fn host_with(wire: Wire, offer: &[&str], mode: RefusalMode) -> Self {
        match wire {
            Wire::V1 => Self::V1(Box::new(
                SessionMachine::new_responder_with_refusal(&host(), None, mode)
                    .unwrap()
                    .with_upgrade_caps(caps(offer))
                    .unwrap(),
            )),
            Wire::V2 => Self::Resp(Box::new(
                V2SessionResponder::new_with_refusal(&host(), mode)
                    .unwrap()
                    .with_upgrade_caps(caps(offer))
                    .unwrap(),
            )),
        }
    }

    fn client(wire: Wire, ask: &[&str]) -> Self {
        let (client, host) = (client(), host());
        match wire {
            Wire::V1 => Self::V1(Box::new(
                SessionMachine::new_initiator(&client, host.host_id(), None, None, None)
                    .unwrap()
                    .with_upgrade_caps(caps(ask))
                    .unwrap(),
            )),
            Wire::V2 => Self::Init(Box::new(
                V2SessionInitiator::new(&client, host.host_id(), SECRET, None, None)
                    .unwrap()
                    .with_upgrade_caps(caps(ask))
                    .unwrap(),
            )),
        }
    }

    fn start(&mut self) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::V1(m) => m.start().map(|a| Out::from(a).wire),
            Self::Init(m) => m.start(NOW).map(|a| Out::from(a).wire),
            Self::Resp(_) => unreachable!("responders do not start"),
        }
    }

    fn feed(&mut self, bytes: &[u8], roster: &mut Roster) -> Result<Out, CoreError> {
        each!(self, m => m.feed_bytes(bytes, NOW, MS, roster).map(Out::from))
    }

    fn stream_mode(&self) -> bool {
        each!(self, m => m.stream_mode())
    }

    fn negotiated(&self) -> &[String] {
        each!(self, m => m.negotiated_upgrade_caps())
    }

    fn is_established(&self) -> bool {
        each!(self, m => m.is_established())
    }

    fn close(&mut self, code: u16) -> Out {
        match self {
            Self::V1(m) => m.send_close(code, "").unwrap().into(),
            Self::Init(m) => m.seal_close(code, "", MS).unwrap().into(),
            Self::Resp(m) => m.seal_close(code, "", MS).unwrap().into(),
        }
    }

    fn pending_close(&self) -> Option<StreamClose> {
        each!(self, m => m.pending_close())
    }

    fn seal_pending_close(&mut self) -> Result<Out, CoreError> {
        match self {
            Self::V1(m) => m.send_pending_close().map(Out::from),
            Self::Init(m) => m.seal_pending_close().map(Out::from),
            Self::Resp(m) => m.seal_pending_close().map(Out::from),
        }
    }

    fn ping(&mut self) -> Result<Out, CoreError> {
        match self {
            Self::V1(m) => m.send_ping(1, MS).map(Out::from),
            Self::Init(m) => m.seal_ping(1, MS).map(Out::from),
            Self::Resp(m) => m.seal_ping(1, MS).map(Out::from),
        }
    }

    fn rekey(&mut self) -> Result<Out, CoreError> {
        match self {
            Self::V1(m) => m.send_rekey(MS).map(Out::from),
            Self::Init(m) => m.seal_rekey(MS).map(Out::from),
            Self::Resp(m) => m.seal_rekey(MS).map(Out::from),
        }
    }

    fn try_close(&mut self) -> Result<Out, CoreError> {
        match self {
            Self::V1(m) => m.send_close(1_000, "").map(Out::from),
            Self::Init(m) => m.seal_close(1_000, "", MS).map(Out::from),
            Self::Resp(m) => m.seal_close(1_000, "", MS).map(Out::from),
        }
    }

    fn revocation(&mut self) -> Result<Out, CoreError> {
        let crl: RevocationList = serde_json::from_value(serde_json::json!({
            "v": 1, "issuer": host().host_id(), "seq": 1, "revoked_devices": [],
            "revoked_nonces": [], "ts": "2026-12-01T00:00:00Z", "sig": "AA",
        }))
        .unwrap();
        match self {
            Self::V1(m) => m.send_revocation(&crl, MS).map(Out::from),
            Self::Init(m) => m.seal_revocation(&crl, MS).map(Out::from),
            Self::Resp(m) => m.seal_revocation(&crl, MS).map(Out::from),
        }
    }

    fn send_data(&mut self, data: &[u8]) -> Result<Out, CoreError> {
        match self {
            Self::V1(m) => m.send_data(data, MS).map(Out::from),
            Self::Init(m) => m.seal_data(data, MS).map(Out::from),
            Self::Resp(m) => m.seal_data(data, MS).map(Out::from),
        }
    }

    /// Leaves an unused machine behind.
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::host(Wire::V1, &[]))
    }

    /// What a Wire v2 driver continues on.
    fn into_parts(self) -> Result<(SealedSession, StreamIntake), CoreError> {
        match self {
            Self::V1(_) => unreachable!("Wire v1 keeps its machine"),
            Self::Init(m) => m.into_sealed_parts(),
            Self::Resp(m) => m.into_sealed_parts(),
        }
    }

    /// The code an attach gives. A Wire v2 session that is over has no parts, so its machine
    /// tells why.
    fn attach_code(&mut self) -> &'static str {
        let mut s = ByteStream::new(ByteStreamConfig::default()).unwrap();
        let res = match self {
            Self::V1(m) => m.attach_stream(&mut s),
            Self::Init(m) if !m.is_established() => m.stream_error().map_or(Ok(()), Err),
            Self::Resp(m) if !m.is_established() => m.stream_error().map_or(Ok(()), Err),
            _ => {
                let (mut sealed, mut intake) = self.take().into_parts().unwrap();
                sealed.attach_stream(&mut intake, &mut s)
            }
        };
        match res {
            Ok(()) => "ok",
            Err(err) => err.code(),
        }
    }
}

/// A peer that seals any inner frame, whatever the rules say.
enum Raw {
    V1(NoiseTransport),
    V2(Box<SealedSession>),
}

impl Raw {
    fn seal(&mut self, kind: InnerFrameType, payload: &[u8]) -> Vec<u8> {
        let ct = match self {
            Self::V1(tx) => tx
                .write_message_vec(&encode_inner_frame(kind, payload).unwrap())
                .unwrap(),
            Self::V2(s) => s.seal(kind, payload, MS).unwrap().ciphertext,
        };
        encode_frame(&ct).unwrap()
    }

    fn open(&mut self, mut wire: &[u8]) -> Vec<(InnerFrameType, Vec<u8>)> {
        let mut frames = Vec::new();
        while !wire.is_empty() {
            let (body, used) = decode_frame(wire).unwrap();
            frames.push(match self {
                Self::V1(rx) => {
                    let pt = rx.read_message_vec(body).unwrap();
                    let (kind, payload) = decode_inner_frame(&pt).unwrap();
                    (kind, payload.to_vec())
                }
                Self::V2(s) => match s.unseal(body).unwrap() {
                    V2InnerFrame::Frame { kind, payload } => (kind, payload.to_vec()),
                    V2InnerFrame::DummyCover { .. } => panic!("cover"),
                },
            });
            wire = &wire[used..];
        }
        frames
    }
}

fn hello(upgrade: &[&str]) -> SessionHello {
    SessionHello {
        device_id: client().device_id(),
        grant: None,
        crl_seq: None,
        groups: None,
        route_seq: None,
        upgrade: caps(upgrade),
        group_v2: None,
        groups_v2: None,
        quorum_grant: None,
        share_claim: None,
    }
}

fn initiator(wire: Wire) -> NoiseHfsHandshake {
    let prologue = match wire {
        Wire::V1 => Preamble::v1(Intent::Session),
        Wire::V2 => Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE),
    };
    NoiseHfsHandshakeBuilder::new()
        .local_private_key(client().static_key().secret_bytes())
        .prologue(&prologue.encode())
        .build_initiator()
        .unwrap()
}

/// Runs a client handshake by hand and sends `hello` as it is.
fn raw_client(
    wire: Wire,
    host: &mut Machine,
    roster: &mut Roster,
    hello: &SessionHello,
) -> (Raw, Result<Out, CoreError>) {
    let mut hs = initiator(wire);
    let hello = serde_json::to_vec(hello).unwrap();
    match wire {
        Wire::V1 => {
            let mut m1 = Preamble::v1(Intent::Session).encode().to_vec();
            m1.extend(encode_frame(&hs.write_message_vec(&[]).unwrap()).unwrap());
            let m2 = host.feed(&m1, roster).unwrap().wire;
            let hh = hs.read_message_vec(decode_frame(&m2).unwrap().0).unwrap();
            serde_json::from_slice::<HostHello>(&hh).unwrap();
            let m3 = encode_frame(&hs.write_message_vec(&hello).unwrap()).unwrap();
            let raw = Raw::V1(hs.into_transport_mode().unwrap());
            (raw, host.feed(&m3, roster))
        }
        Wire::V2 => {
            let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
            let nonce = [0x77; 16];
            let msg1 = hs
                .write_msg1_with_payload(|e_pub, ek| {
                    let ek_hash: [u8; 32] = Sha256::digest(ek).into();
                    let mac =
                        compute_rendezvous_mac(&SECRET, &preamble, e_pub, &ek_hash, &nonce, NOW);
                    Ok([&nonce[..], &NOW.to_be_bytes(), &mac].concat())
                })
                .unwrap();
            let mut m1 = preamble.to_vec();
            m1.extend(encode_frame(&msg1).unwrap());
            let m2 = host.feed(&m1, roster).unwrap().wire;
            let (env, h_pre) = hs
                .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
                .unwrap();
            unseal_v2_hello_envelope(&SECRET, &nonce, &h_pre, &env).unwrap();
            let msg3 = hs
                .write_message_vec(&pad_msg3_payload(&hello).unwrap())
                .unwrap();
            let sealed = SealedSession::with_v2_policies(
                hs.into_transport_mode().unwrap(),
                PaddingPolicy::v2_default(),
                tendril_core::v2::RekeyThresholds::default(),
                None,
                MS,
            );
            let m3 = encode_frame(&msg3).unwrap();
            (Raw::V2(Box::new(sealed)), host.feed(&m3, roster))
        }
    }
}

struct Session {
    client: Machine,
    host: Machine,
    client_roster: Roster,
    host_roster: Roster,
}

fn establish(wire: Wire, ask: &[&str], offer: &[&str]) -> Session {
    establish_with(
        Machine::client(wire, ask),
        Machine::host(wire, offer),
        client_roster(),
    )
}

fn establish_with(mut client: Machine, mut host: Machine, mut client_roster: Roster) -> Session {
    let mut host_roster = host_roster();
    let m1 = client.start().unwrap();
    let m2 = host.feed(&m1, &mut host_roster).unwrap().wire;
    let m3 = client.feed(&m2, &mut client_roster).unwrap().wire;
    assert!(host.feed(&m3, &mut host_roster).unwrap().established);
    assert!(client.is_established() && host.is_established());
    Session {
        client,
        host,
        client_roster,
        host_roster,
    }
}

const STREAM: &[&str] = &[UPGRADE_CAP_STREAM_V1];
const BOTH: &[&str] = &[UPGRADE_CAP_WEBRTC_V1, UPGRADE_CAP_STREAM_V1];

fn enc(frame: StreamFrame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    frame.encode_into(&mut out);
    out
}

/// Seals an `OPEN`. A Wire v2 machine is used up, as in a driver.
fn send_open(m: &mut Machine, roster: &Roster) -> Vec<u8> {
    let open = enc(StreamFrame::Open { window: W });
    if let Machine::V1(m) = m {
        return Out::from(m.send_stream_frame(&open, NOW, MS, roster).unwrap()).wire;
    }
    let key = *client().static_key().public_bytes();
    let peer = match m {
        Machine::Init(_) => SessionPeer::Host("laptop-host"),
        _ => SessionPeer::Device(&key),
    };
    let (mut sealed, _) = m.take().into_parts().unwrap();
    let (_, out) = sealed
        .seal_stream_frame(&open, peer, roster, NOW, MS)
        .unwrap();
    encode_frame(&out.ciphertext).unwrap()
}

/// A host in stream mode and the raw client on its other end.
fn stream_host(wire: Wire) -> (Machine, Raw, Roster) {
    let mut roster = host_roster();
    let mut host = Machine::host(wire, STREAM);
    let (raw, out) = raw_client(wire, &mut host, &mut roster, &hello(STREAM));
    assert!(out.unwrap().established);
    assert!(host.stream_mode());
    (host, raw, roster)
}

/// Asserts that a feed sealed nothing and left a close with `code`, then seals it.
fn assert_pending(machine: &mut Machine, out: &Out, raw: &mut Raw, code: u16) -> String {
    assert!(out.wire.is_empty() && out.close.is_none(), "feed sealed");
    assert!(out.app.is_empty(), "stream input must never be AppData");
    assert_eq!(machine.pending_close().map(|c| c.code), Some(code));
    let sealed = machine.seal_pending_close().unwrap();
    assert!(!machine.is_established());
    assert_eq!(machine.pending_close(), None);
    assert!(machine.seal_pending_close().is_err(), "only one CLOSE");
    assert_close(&sealed, raw, code)
}

/// Asserts that `out` closes with `code` and that the peer reads exactly that `CLOSE`.
fn assert_close(out: &Out, raw: &mut Raw, code: u16) -> String {
    let (got, reason) = out.close.clone().expect("a close");
    assert_eq!(got, code);
    assert!(out.app.is_empty(), "stream input must never be AppData");
    let frames = raw.open(&out.wire);
    let [(InnerFrameType::Close, payload)] = frames.as_slice() else {
        panic!("expected one CLOSE, got {frames:?}");
    };
    assert_eq!(payload[..2], code.to_be_bytes());
    assert_eq!(&payload[2..], reason.as_bytes());
    reason
}

#[test]
fn stream_is_negotiated_only_when_both_sides_want_it() {
    for wire in WIRES {
        for (ask, offer, stream, paths) in [
            (STREAM, STREAM, true, &[][..]),
            // A host may offer both: it cannot know what the client wants.
            (STREAM, BOTH, true, &[]),
            (BOTH, BOTH, true, &[]),
            (
                &[UPGRADE_CAP_WEBRTC_V1],
                BOTH,
                false,
                &[UPGRADE_CAP_WEBRTC_V1],
            ),
            (&[], BOTH, false, &[]),
            (STREAM, &[], false, &[]),
            (STREAM, &[UPGRADE_CAP_WEBRTC_V1], false, &[]),
            (
                BOTH,
                &[UPGRADE_CAP_WEBRTC_V1],
                false,
                &[UPGRADE_CAP_WEBRTC_V1],
            ),
        ] {
            let mut s = establish(wire, ask, offer);
            for m in [&mut s.client, &mut s.host] {
                assert_eq!(m.stream_mode(), stream, "{wire:?} {ask:?} {offer:?}");
                assert_eq!(m.negotiated(), caps(paths));
                let want = if stream {
                    "ok"
                } else {
                    "stream_not_negotiated"
                };
                assert_eq!(m.attach_code(), want);
            }
        }
    }
}

#[test]
fn a_message_session_still_delivers_app_data() {
    for wire in WIRES {
        let mut s = establish(wire, &[], STREAM);
        let sent = s.client.send_data(b"hi").unwrap().wire;
        let got = s.host.feed(&sent, &mut s.host_roster).unwrap();
        assert_eq!(got.app, [b"hi".to_vec()]);
    }
}

#[test]
fn a_client_may_not_ask_for_a_stream_beside_groups() {
    let (client, host) = (client(), host());
    let mut v1 = SessionMachine::new_initiator(&client, host.host_id(), None, None, None)
        .unwrap()
        .with_upgrade_caps(caps(STREAM))
        .unwrap();
    v1.set_local_groups(vec![group()]).unwrap();
    assert_eq!(v1.start(), Err(CoreError::NotReady(MIX)));
    let mut v2 = V2SessionInitiator::new(&client, host.host_id(), SECRET, None, None)
        .unwrap()
        .with_upgrade_caps(caps(STREAM))
        .unwrap();
    v2.set_local_groups(vec![group()]).unwrap();
    assert_eq!(v2.start(NOW), Err(CoreError::NotReady(MIX)));
}

fn group() -> GroupSeq {
    serde_json::from_value(serde_json::json!({ "group_id": "grp_0011223344556677", "seq": 1 }))
        .unwrap()
}

fn group_v2() -> GroupSeqV2 {
    serde_json::from_value(
        serde_json::json!({ "group_id": "grp_0011223344556677", "root_epoch": 1, "seq": 1 }),
    )
    .unwrap()
}

/// Well formed, signed by nobody: the mix is refused before any grant is checked.
fn quorum_grant() -> QuorumGrant {
    serde_json::from_value(serde_json::json!({
        "v": 2, "group_id": "grp_0011223344556677", "genesis_hash": "AA", "root_epoch": 1,
        "subject": client().device_id(), "mode": "spoke", "subject_static_pub": "AA", "caps": [],
        "not_before": "2026-12-01T00:00:00Z", "not_after": "2026-12-02T00:00:00Z",
        "nonce": "AA", "sigs": [],
    }))
    .unwrap()
}

fn mixed_hellos() -> Vec<(&'static str, SessionHello)> {
    let base = || hello(STREAM);
    vec![
        ("webrtc/v1", hello(BOTH)),
        (
            "groups",
            SessionHello {
                groups: Some(vec![group()]),
                ..base()
            },
        ),
        (
            "group_v2",
            SessionHello {
                group_v2: Some(true),
                ..base()
            },
        ),
        (
            "groups_v2",
            SessionHello {
                group_v2: Some(true),
                groups_v2: Some(vec![group_v2()]),
                ..base()
            },
        ),
        (
            "quorum_grant",
            SessionHello {
                group_v2: Some(true),
                groups_v2: Some(vec![group_v2()]),
                quorum_grant: Some(quorum_grant()),
                ..base()
            },
        ),
    ]
}

#[test]
fn a_hello_that_mixes_a_stream_with_anything_closes_1002() {
    for wire in WIRES {
        for (name, hello) in mixed_hellos() {
            let mut host = Machine::host(wire, BOTH);
            let mut roster = host_roster();
            let (mut raw, out) = raw_client(wire, &mut host, &mut roster, &hello);
            let out = out.unwrap_or_else(|e| panic!("{wire:?} {name}: {e}"));
            assert!(!out.established, "{wire:?} {name}");
            assert_eq!(
                assert_close(&out, &mut raw, SessionCloseCode::PROTOCOL_ERROR),
                MIX
            );
            assert!(!host.is_established() && !host.stream_mode());
            assert!(host.feed(&[0], &mut roster).is_err());
        }
    }
}

#[test]
fn a_mixed_hello_tells_a_peer_without_access_nothing_new() {
    for wire in WIRES {
        for revoke in [true, false] {
            let run = |hello: &SessionHello| {
                let mut roster = host_roster();
                let mut host = Machine::host(wire, BOTH);
                let mut hs_roster = host_roster();
                // Lose access between msg2 and msg3, so both wires reach the hello check.
                if revoke {
                    roster
                        .revoke_peer_at(&client().device_id(), false, NOW)
                        .unwrap();
                } else {
                    roster = Roster::new();
                }
                let out = raw_client_switching(wire, &mut host, &mut hs_roster, &mut roster, hello);
                out.map(|o| (o.wire.len(), o.close))
                    .map_err(|e| e.to_string())
            };
            let plain = run(&hello(STREAM));
            assert!(plain.is_err(), "{wire:?} {revoke}");
            for (name, mixed) in mixed_hellos() {
                assert_eq!(run(&mixed), plain, "{wire:?} {revoke} {name}");
            }
        }
    }
}

/// Like [`raw_client`], with another roster once `msg2` was sent.
fn raw_client_switching(
    wire: Wire,
    host: &mut Machine,
    first: &mut Roster,
    then: &mut Roster,
    hello: &SessionHello,
) -> Result<Out, CoreError> {
    let mut hs = initiator(wire);
    let body = serde_json::to_vec(hello).unwrap();
    let preamble = match wire {
        Wire::V1 => Preamble::v1(Intent::Session).encode(),
        Wire::V2 => Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode(),
    };
    let nonce = [0x78; 16];
    let msg1 = match wire {
        Wire::V1 => hs.write_message_vec(&[]).unwrap(),
        Wire::V2 => hs
            .write_msg1_with_payload(|e_pub, ek| {
                let ek_hash: [u8; 32] = Sha256::digest(ek).into();
                let mac = compute_rendezvous_mac(&SECRET, &preamble, e_pub, &ek_hash, &nonce, NOW);
                Ok([&nonce[..], &NOW.to_be_bytes(), &mac].concat())
            })
            .unwrap(),
    };
    let mut m1 = preamble.to_vec();
    m1.extend(encode_frame(&msg1).unwrap());
    let m2 = host.feed(&m1, first).unwrap().wire;
    let m2 = decode_frame(&m2).unwrap().0;
    let msg3 = match wire {
        Wire::V1 => {
            hs.read_message_vec(m2).unwrap();
            hs.write_message_vec(&body).unwrap()
        }
        Wire::V2 => {
            hs.read_msg2_with_pre_payload_hash(m2).unwrap();
            hs.write_message_vec(&pad_msg3_payload(&body).unwrap())
                .unwrap()
        }
    };
    host.feed(&encode_frame(&msg3).unwrap(), then)
}

#[test]
fn data_before_attach_is_held_or_a_violation_but_never_app_data() {
    let open = enc(StreamFrame::Open { window: W });
    let reset = enc(StreamFrame::Reset(ResetCode::Busy));
    for wire in WIRES {
        // (payloads, close code of the last one, what attach reports)
        for (payloads, violation, attached) in [
            (vec![open.clone()], false, "ok"),
            (vec![reset.clone()], false, "stream_busy"),
            (vec![open.clone(), reset.clone()], false, "stream_busy"),
            (vec![vec![0x02, 7]], true, "stream_protocol"),
            (vec![open.clone(), vec![0x02, 7]], true, "stream_protocol"),
            (vec![open.clone(), open.clone()], true, "stream_protocol"),
            (vec![open.clone(), vec![0x04]], true, "stream_protocol"),
            (vec![vec![]], true, "stream_protocol"),
            (vec![b"{\"app\":1}".to_vec()], true, "stream_protocol"),
        ] {
            let (mut host, mut raw, mut roster) = stream_host(wire);
            let (last, first) = payloads.split_last().unwrap();
            for p in first {
                let out = host.feed(&raw.seal(InnerFrameType::Data, p), &mut roster);
                let out = out.unwrap();
                assert!(out.app.is_empty() && out.wire.is_empty() && out.close.is_none());
            }
            let sent = raw.seal(InnerFrameType::Data, last);
            let out = host.feed(&sent, &mut roster).unwrap();
            if violation {
                assert_pending(&mut host, &out, &mut raw, SessionCloseCode::PROTOCOL_ERROR);
            } else {
                assert!(out.app.is_empty() && out.wire.is_empty() && out.close.is_none());
                assert!(host.is_established());
            }
            assert_eq!(host.attach_code(), attached, "{wire:?} {payloads:02x?}");
        }
    }
}

#[test]
fn path_upgrade_on_a_stream_session_closes_1002() {
    let offer = br#"{"type":"offer","upgrade_id":1,"protocol":"webrtc/v1","sdp":"v=0"}"#;
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let sent = raw.seal(InnerFrameType::PathUpgrade, offer);
        let out = host.feed(&sent, &mut roster).unwrap();
        assert_pending(&mut host, &out, &mut raw, SessionCloseCode::PROTOCOL_ERROR);
        assert_eq!(host.attach_code(), "stream_protocol");
    }
    // A malformed one is an invalid inner frame: no CLOSE, as on every session.
    let (mut host, raw, mut roster) = stream_host(Wire::V1);
    let Raw::V1(mut tx) = raw else { unreachable!() };
    let sent = encode_frame(&tx.write_message_vec(b"\x0D{}").unwrap()).unwrap();
    assert!(host.feed(&sent, &mut roster).is_err());
    assert_eq!(host.pending_close(), None);
    assert!(!host.is_established());
    assert_eq!(host.attach_code(), "stream_protocol");
    let mut padded = b"\x09\x0D\x00\x02{}".to_vec();
    padded.resize(256, 0);
    assert!(decode_v2_inner_frame(&padded, false).is_err());

    // The dialing side of Wire v2 applies the same rule.
    let mut s = establish(Wire::V2, STREAM, STREAM);
    let mut raw = Raw::V2(Box::new(s.host.into_parts().unwrap().0));
    let sent = raw.seal(InnerFrameType::PathUpgrade, offer);
    let out = s.client.feed(&sent, &mut s.client_roster).unwrap();
    assert_pending(
        &mut s.client,
        &out,
        &mut raw,
        SessionCloseCode::PROTOCOL_ERROR,
    );
    assert_eq!(s.client.attach_code(), "stream_protocol");
}

/// Group frames keep the rules of a session that negotiated no group field.
#[test]
fn group_frames_never_reach_the_stream() {
    let vectors = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/groups.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vectors).unwrap()).unwrap();
    let manifest = serde_json::to_vec(&vectors["chain"][0]["manifest"]).unwrap();
    let rendezvous = vectors["rendezvous_frame"]["frame_hex"].as_str().unwrap();
    let rendezvous = hex::decode(rendezvous).unwrap();
    for wire in WIRES {
        for kind in [
            InnerFrameType::GroupManifest,
            InnerFrameType::GroupRendezvous,
            InnerFrameType::GroupBundle,
            InnerFrameType::GroupEdgeBootstrap,
        ] {
            let payload: &[u8] = match kind {
                InnerFrameType::GroupManifest => &manifest,
                InnerFrameType::GroupRendezvous => &rendezvous,
                _ => &[1, 2, 3],
            };
            let negotiates = matches!(
                kind,
                InnerFrameType::GroupBundle | InnerFrameType::GroupEdgeBootstrap
            );
            let (mut host, mut raw, mut roster) = stream_host(wire);
            let sent = raw.seal(kind, payload);
            let res = host.feed(&sent, &mut roster);
            if negotiates {
                assert!(res.is_err(), "{wire:?} {kind:?}");
                assert_eq!(host.pending_close(), None);
                assert!(!host.is_established());
            } else {
                let out = res.unwrap();
                assert!(out.app.is_empty() && out.other == 1, "{wire:?} {kind:?}");
                assert_eq!(host.attach_code(), "ok");
            }
        }
    }
    // The dialing side of Wire v2 drops the negotiated ones unread.
    for kind in [
        InnerFrameType::GroupBundle,
        InnerFrameType::GroupEdgeBootstrap,
    ] {
        let mut s = establish(Wire::V2, STREAM, STREAM);
        let mut raw = Raw::V2(Box::new(s.host.into_parts().unwrap().0));
        let sent = raw.seal(kind, &[1, 2, 3]);
        let out = s.client.feed(&sent, &mut s.client_roster).unwrap();
        assert_eq!(out.other, 0);
        assert_eq!(s.client.attach_code(), "ok", "{kind:?}");
    }
}

#[test]
fn send_data_is_refused_and_the_stream_survives() {
    for wire in WIRES {
        let mut s = establish(wire, STREAM, STREAM);
        for m in [&mut s.client, &mut s.host] {
            assert!(matches!(m.send_data(b"x"), Err(CoreError::NotReady(_))));
            assert!(m.is_established());
        }
        // Nothing was sealed, so the next frame still has the nonce the peer expects.
        let closed = s.client.close(SessionCloseCode::NORMAL);
        let got = s.host.feed(&closed.wire, &mut s.host_roster).unwrap();
        assert_eq!(got.close, Some((SessionCloseCode::NORMAL, String::new())));
    }
    let mut s = establish(Wire::V1, &[], &[]);
    let Machine::V1(ref mut client) = s.client else {
        unreachable!()
    };
    assert!(matches!(
        client.send_stream_frame(&[0x04], NOW, MS, &s.client_roster),
        Err(CoreError::NotReady(_))
    ));
}

#[test]
fn a_received_close_maps_by_role() {
    // (code, seen by the dialing side, seen by the accepting side)
    let rows = [
        (SessionCloseCode::NORMAL, "stream_reset", "stream_reset"),
        (
            SessionCloseCode::INTERNAL_ERROR,
            "stream_reset",
            "stream_reset",
        ),
        (
            SessionCloseCode::PROTOCOL_ERROR,
            "stream_protocol",
            "stream_protocol",
        ),
        (
            SessionCloseCode::POLICY_VIOLATION,
            "stream_denied",
            "stream_denied",
        ),
        (
            SessionCloseCode::PEER_REVOKED,
            "refused_revoked",
            "stream_reset",
        ),
        (
            SessionCloseCode::PEER_PENDING,
            "refused_pending",
            "stream_reset",
        ),
        (4_450, "refused", "stream_reset"),
    ];
    for wire in WIRES {
        for (code, dialing, accepting) in rows {
            let mut s = establish(wire, STREAM, STREAM);
            let sent = s.host.close(code).wire;
            s.client.feed(&sent, &mut s.client_roster).unwrap();
            assert_eq!(s.client.attach_code(), dialing, "{wire:?} {code}");
            assert_eq!(s.host.attach_code(), "stream_closed");

            let mut s = establish(wire, STREAM, STREAM);
            let sent = s.client.close(code).wire;
            s.host.feed(&sent, &mut s.host_roster).unwrap();
            assert_eq!(s.host.attach_code(), accepting, "{wire:?} {code}");
        }
    }
}

#[test]
fn a_reset_before_attach_outlives_the_close_after_it() {
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let mut sent = raw.seal(InnerFrameType::Data, &[0x05, 0, 2]);
        sent.extend(raw.seal(InnerFrameType::Close, &1_000u16.to_be_bytes()));
        let out = host.feed(&sent, &mut roster).unwrap();
        assert_eq!(out.close.unwrap().0, SessionCloseCode::NORMAL);
        assert_eq!(host.attach_code(), "stream_denied");
    }
}

/// How the host stops trusting the client, and the code it may send.
fn revocations() -> Vec<(&'static str, Roster, u16)> {
    let peer = client().device_id();
    let quiet_policy = RefusalPolicy {
        revoked_notice_ttl_secs: 0,
        ..RefusalPolicy::default()
    };
    let mut noticed = host_roster();
    noticed.revoke_peer_at(&peer, true, NOW).unwrap();
    let mut silent = host_roster();
    silent.revoke_peer_at(&peer, false, NOW).unwrap();
    let mut ttl_zero = host_roster();
    ttl_zero.set_refusal_policy(quiet_policy);
    ttl_zero.revoke_peer_at(&peer, true, NOW).unwrap();
    let mut expired = host_roster();
    let ttl = expired.refusal_policy().revoked_notice_ttl_secs;
    expired.revoke_peer_at(&peer, true, NOW - ttl - 1).unwrap();
    vec![
        ("noticed", noticed, SessionCloseCode::PEER_REVOKED),
        ("silent", silent, SessionCloseCode::NORMAL),
        ("ttl 0", ttl_zero, SessionCloseCode::NORMAL),
        ("expired notice", expired, SessionCloseCode::NORMAL),
        ("removed", Roster::new(), SessionCloseCode::NORMAL),
    ]
}

#[test]
fn a_host_sends_4001_only_with_a_live_notice() {
    let key = *client().static_key().public_bytes();
    for (name, mut roster, code) in revocations() {
        let peer = SessionPeer::Device(&key);
        assert!(peer.check_active(&roster).is_err(), "{name}");
        let of = |mode| peer.inactive_close_code(&roster, NOW, mode);
        assert_eq!(of(RefusalMode::Enabled), code, "{name}");
        // A group listener must not show that it knows the device.
        assert_eq!(of(RefusalMode::Off), SessionCloseCode::NORMAL, "{name}");
        for wire in WIRES {
            let (mut host, mut raw, _) = stream_host(wire);
            let sent = raw.seal(InnerFrameType::Data, &enc(StreamFrame::Open { window: W }));
            let out = host.feed(&sent, &mut roster).unwrap();
            let reason = assert_pending(&mut host, &out, &mut raw, code);
            assert_eq!(reason, "", "{name}: the reason must not say more");
            assert_eq!(host.attach_code(), "peer_revoked", "{wire:?} {name}");
        }
    }
    assert!(
        SessionPeer::Device(&key)
            .check_active(&host_roster())
            .is_ok()
    );
}

#[test]
fn a_client_that_revoked_its_host_sends_1008() {
    for notify in [true, false] {
        for wire in WIRES {
            let mut s = establish(wire, STREAM, STREAM);
            s.client_roster
                .revoke_peer_at(host().host_id(), notify, NOW)
                .unwrap();
            let peer = SessionPeer::Host("laptop-host");
            for mode in [RefusalMode::Enabled, RefusalMode::Off] {
                assert_eq!(peer.inactive_close_code(&s.client_roster, NOW, mode), 1_008);
            }
            let sent = send_open(&mut s.host, &s.host_roster);
            s.client.feed(&sent, &mut s.client_roster).unwrap();
            let out = s.client.seal_pending_close().unwrap();
            assert_eq!(out.close, Some((1_008, String::new())));
            assert_eq!(s.client.attach_code(), "peer_revoked");
        }
    }
}

/// Sealing finds the revoke first: nothing leaves but the one close, and the stream knows why.
#[test]
fn no_stream_frame_is_sealed_for_a_revoked_peer() {
    let open = enc(StreamFrame::Open { window: W });
    let key = *client().static_key().public_bytes();
    let peer = SessionPeer::Device(&key);
    let revoked = |res: Result<(), CoreError>| matches!(res, Err(CoreError::PeerRevoked(_)));
    for mode in [RefusalMode::Enabled, RefusalMode::Off] {
        let code = match mode {
            RefusalMode::Enabled => SessionCloseCode::PEER_REVOKED,
            RefusalMode::Off => SessionCloseCode::NORMAL,
        };
        for wire in WIRES {
            let mut roster = host_roster();
            let mut host = Machine::host_with(wire, STREAM, mode);
            let (mut raw, _) = raw_client(wire, &mut host, &mut roster, &hello(STREAM));
            let ping = raw.seal(InnerFrameType::Ping, &[0; 8]);
            let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();
            let (before, last) = if let Machine::V1(ref mut m) = host {
                m.attach_stream(&mut stream).unwrap();
                let before = m.send_stream_frame(&open, NOW, MS, &roster).unwrap();
                roster
                    .revoke_peer_at(&client().device_id(), true, NOW)
                    .unwrap();
                assert!(revoked(
                    m.send_stream_frame(&open, NOW, MS, &roster).map(|_| ())
                ));
                // A frame that arrives before the close is written does not hide the cause.
                assert_eq!(m.feed_bytes(&ping, NOW, MS, &mut roster), Ok(vec![]));
                m.drain_stream(&mut stream).unwrap();
                assert_eq!(m.pending_close().map(|c| c.code), Some(code));
                let last = m.send_pending_close().unwrap();
                (Out::from(before).wire, Out::from(last).wire)
            } else {
                let (mut s, mut intake) = host.into_parts().unwrap();
                s.attach_stream(&mut intake, &mut stream).unwrap();
                let (_, before) = s.seal_stream_frame(&open, peer, &roster, NOW, MS).unwrap();
                roster
                    .revoke_peer_at(&client().device_id(), true, NOW)
                    .unwrap();
                assert!(revoked(
                    s.seal_stream_frame(&open, peer, &roster, NOW, MS)
                        .map(|_| ())
                ));
                s.drain_stream(&mut intake, &mut stream).unwrap();
                assert_eq!(s.pending_close().map(|c| c.code), Some(code));
                let last = s.seal_pending_close().unwrap();
                (
                    encode_frame(&before.ciphertext).unwrap(),
                    encode_frame(&last).unwrap(),
                )
            };
            assert_eq!(stream.error(), Some(StreamError::PeerRevoked), "{wire:?}");
            assert!(!stream.wants_transmit());
            let frames = raw.open(&[before, last].concat());
            assert_eq!(frames.len(), 2, "{wire:?}: OPEN, then the close alone");
            assert_eq!(
                frames[1],
                (InnerFrameType::Close, code.to_be_bytes().to_vec())
            );
        }
    }
}

/// The host was accepted by a listener that never refuses, as a group listener.
#[test]
fn a_silent_listener_closes_a_revoked_stream_with_1000() {
    for wire in WIRES {
        let (_, mut roster, _) = revocations().remove(0);
        let mut host = Machine::host_with(wire, STREAM, RefusalMode::Off);
        let (mut raw, _) = raw_client(wire, &mut host, &mut host_roster(), &hello(STREAM));
        let sent = raw.seal(InnerFrameType::Data, &enc(StreamFrame::Open { window: W }));
        let out = host.feed(&sent, &mut roster).unwrap();
        assert_pending(&mut host, &out, &mut raw, SessionCloseCode::NORMAL);
        assert_eq!(host.attach_code(), "peer_revoked", "{wire:?}");
    }
}

/// A caller that ignores the error of `drain_stream` still ends the session.
#[test]
fn drain_requests_the_close_itself() {
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();
        let payloads = [
            enc(StreamFrame::Open { window: W }),
            enc(StreamFrame::Ack { seq: 9 }),
        ];
        let (res, close) = if let Machine::V1(ref mut m) = host {
            m.attach_stream(&mut stream).unwrap();
            assert!(stream.poll_transmit(&mut Vec::new()));
            for p in &payloads {
                let sent = raw.seal(InnerFrameType::Data, p);
                m.feed_bytes(&sent, NOW, MS, &mut roster).unwrap();
            }
            (m.drain_stream(&mut stream), m.pending_close())
        } else {
            let key = *client().static_key().public_bytes();
            let (mut s, mut intake) = host.into_parts().unwrap();
            s.attach_stream(&mut intake, &mut stream).unwrap();
            assert!(stream.poll_transmit(&mut Vec::new()));
            for p in payloads {
                s.receive_stream_data(&mut intake, p, SessionPeer::Device(&key), &roster, NOW);
            }
            (s.drain_stream(&mut intake, &mut stream), s.pending_close())
        };
        let violation = StreamError::Protocol("invalid ACK");
        assert_eq!(res, Err(violation), "{wire:?}");
        assert_eq!(close, Some(StreamClose::violation(violation)));
    }
}

/// Neither a misplaced drain nor a second attach is a violation by the peer.
#[test]
fn a_local_mistake_requests_no_close() {
    let fresh = || ByteStream::new(ByteStreamConfig::default()).unwrap();
    let (mut a, mut b) = (fresh(), fresh());
    let (host, _, _) = stream_host(Wire::V1);
    let Machine::V1(mut m) = host else {
        unreachable!()
    };
    assert_eq!(m.drain_stream(&mut a), Err(StreamError::NotNegotiated));
    let mut used = fresh();
    used.on_payload(&enc(StreamFrame::Open { window: W }))
        .unwrap();
    assert_eq!(m.attach_stream(&mut used), Err(StreamError::AlreadyOpen));
    assert_eq!(m.attach_stream(&mut a), Ok(()), "still free");
    assert_eq!(m.attach_stream(&mut b), Err(StreamError::AlreadyOpen));
    assert_eq!(m.pending_close(), None);

    let (host, _, _) = stream_host(Wire::V2);
    let (mut s, mut intake) = host.into_parts().unwrap();
    let mut a = fresh();
    assert_eq!(
        s.drain_stream(&mut intake, &mut a),
        Err(StreamError::NotNegotiated)
    );
    assert_eq!(s.attach_stream(&mut intake, &mut a), Ok(()));
    assert_eq!(
        s.attach_stream(&mut intake, &mut b),
        Err(StreamError::AlreadyOpen)
    );
    assert_eq!(s.pending_close(), None);
}

#[test]
fn a_v2_stream_session_never_becomes_a_message_session() {
    let key = *client().static_key().public_bytes();
    let peer = SessionPeer::Device(&key);
    let refused = |err: CoreError| matches!(err, CoreError::NotReady(_));
    let s = establish(Wire::V2, STREAM, STREAM);
    let (Machine::Init(client), Machine::Resp(host)) = (s.client, s.host) else {
        unreachable!()
    };
    assert!(client.into_sealed_session().is_err_and(refused));
    let (mut sealed, intake) = host.into_sealed_parts().unwrap();
    assert!(intake.is_stream() && sealed.stream_mode());
    let nonce = sealed.tx_nonce();
    assert!(
        sealed
            .seal(InnerFrameType::Data, b"app", MS)
            .is_err_and(refused)
    );
    assert!(
        sealed
            .seal_auto_rekey(InnerFrameType::Data, b"app", MS)
            .is_err_and(refused)
    );
    assert_eq!(sealed.tx_nonce(), nonce, "nothing was sealed");
    assert!(sealed.seal(InnerFrameType::Ping, &[0; 8], MS).is_ok());

    // A message session has an intake that says so, and takes no stream frame.
    let s = establish(Wire::V2, &[], STREAM);
    let (mut sealed, intake) = s.host.into_parts().unwrap();
    assert!(!intake.is_stream() && !sealed.stream_mode());
    let open = enc(StreamFrame::Open { window: W });
    assert!(
        sealed
            .seal_stream_frame(&open, peer, &s.host_roster, NOW, MS)
            .is_err_and(refused)
    );
    assert!(sealed.seal(InnerFrameType::Data, b"app", MS).is_ok());
}

#[test]
fn a_session_that_fails_tells_the_stream_why() {
    for wire in WIRES {
        let (mut host, _, _) = stream_host(wire);
        let tick = match host {
            Machine::V1(ref mut m) => m.tick(NOW, MS, &revocations()[0].1).map(|_| ()),
            Machine::Resp(ref mut m) => m.tick(NOW, MS, &revocations()[0].1).map(|_| ()),
            Machine::Init(_) => unreachable!(),
        };
        assert!(matches!(tick, Err(CoreError::PeerRevoked(_))));
        assert_eq!(host.attach_code(), "peer_revoked", "{wire:?}");

        let (mut host, _, mut roster) = stream_host(wire);
        let garbage = encode_frame(&[0xAA; 64]).unwrap();
        assert!(host.feed(&garbage, &mut roster).is_err());
        assert_eq!(host.attach_code(), "stream_reset", "{wire:?}");
    }
}

/// One end of a sealed session the way a driver runs it.
struct End {
    kind: Sealer,
    intake: StreamIntake,
    stream: ByteStream,
    roster: Roster,
    device: bool,
    rekeys: usize,
    /// Wire v2 only: `REKEY` before every n-th frame.
    rekey_every: u64,
}

enum Sealer {
    V1(Box<SessionMachine>),
    V2(Box<SealedSession>),
}

impl End {
    fn new(machine: Machine, roster: Roster, device: bool, cfg: ByteStreamConfig) -> Self {
        let mut stream = ByteStream::new(cfg).unwrap();
        let mut intake = StreamIntake::new(false);
        let kind = if let Machine::V1(mut m) = machine {
            m.attach_stream(&mut stream).unwrap();
            Sealer::V1(m)
        } else {
            let (mut sealed, from_machine) = machine.into_parts().unwrap();
            intake = from_machine;
            sealed.attach_stream(&mut intake, &mut stream).unwrap();
            Sealer::V2(Box::new(sealed))
        };
        Self {
            kind,
            intake,
            stream,
            roster,
            device,
            rekeys: 0,
            rekey_every: u64::MAX,
        }
    }

    fn peer<'a>(&self, client_key: &'a [u8; 32]) -> SessionPeer<'a> {
        if self.device {
            SessionPeer::Device(client_key)
        } else {
            SessionPeer::Host("laptop-host")
        }
    }

    /// Seals what the stream wants to send; returns the sealed bytes and the plain frame sizes.
    fn pump(&mut self) -> (Vec<u8>, Vec<usize>) {
        let key = *client().static_key().public_bytes();
        let peer = self.peer(&key);
        let (mut wire, mut sizes, mut frame) = (Vec::new(), Vec::new(), Vec::new());
        while self.stream.poll_transmit(&mut frame) {
            sizes.push(frame.len());
            match self.kind {
                Sealer::V1(ref mut m) => {
                    let actions = m.send_stream_frame(&frame, NOW, MS, &self.roster).unwrap();
                    self.rekeys += actions
                        .iter()
                        .filter(|a| matches!(a, SessionAction::Rekeyed { .. }))
                        .count();
                    wire.extend(Out::from(actions).wire);
                }
                Sealer::V2(ref mut s) => {
                    if s.frames_sent() >= self.rekey_every {
                        self.rekeys += 1;
                        wire.extend(encode_frame(&s.seal_rekey(MS).unwrap()).unwrap());
                    }
                    let (rekey, out) = s
                        .seal_stream_frame(&frame, peer, &self.roster, NOW, MS)
                        .unwrap();
                    assert!(rekey.is_none());
                    wire.extend(encode_frame(&out.ciphertext).unwrap());
                }
            }
        }
        (wire, sizes)
    }

    fn feed(&mut self, mut wire: &[u8]) {
        while !wire.is_empty() {
            let used = match self.kind {
                Sealer::V1(_) => wire.len().min(8_192),
                Sealer::V2(_) => decode_frame(wire).unwrap().1,
            };
            self.receive(&wire[..used]);
            self.drain().unwrap();
            wire = &wire[used..];
        }
    }

    /// Takes whole frames without draining them into the stream.
    fn receive(&mut self, mut wire: &[u8]) {
        if let Sealer::V1(ref mut m) = self.kind {
            for chunk in wire.chunks(8_192) {
                let actions = m.feed_bytes(chunk, NOW, MS, &mut self.roster).unwrap();
                let out = Out::from(actions);
                assert!(out.app.is_empty() && out.close.is_none());
                assert_eq!(m.pending_close(), None);
            }
            return;
        }
        let key = *client().static_key().public_bytes();
        let peer = self.peer(&key);
        while !wire.is_empty() {
            let (body, used) = decode_frame(wire).unwrap();
            let Sealer::V2(ref mut s) = self.kind else {
                unreachable!()
            };
            match s.unseal(body).unwrap() {
                V2InnerFrame::Frame {
                    kind: InnerFrameType::Data,
                    payload,
                } => s.receive_stream_data(
                    &mut self.intake,
                    payload.to_vec(),
                    peer,
                    &self.roster,
                    NOW,
                ),
                V2InnerFrame::Frame {
                    kind: InnerFrameType::Rekey,
                    ..
                } => {}
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(s.pending_close(), None);
            wire = &wire[used..];
        }
    }

    fn drain(&mut self) -> Result<(), StreamError> {
        match self.kind {
            Sealer::V1(ref mut m) => m.drain_stream(&mut self.stream),
            Sealer::V2(ref mut s) => s.drain_stream(&mut self.intake, &mut self.stream),
        }
    }
}

fn transfer(mut a: End, mut b: End, data: &[u8]) -> (End, End) {
    let (mut sent, mut got) = (0, Vec::new());
    let mut buf = vec![0; 50_000];
    for _ in 0..10_000 {
        if a.stream.is_done() && b.stream.is_done() {
            assert!(got == data, "the bytes must arrive unchanged");
            return (a, b);
        }
        if sent < data.len() {
            sent += a.stream.write(&data[sent..]).unwrap();
            if sent == data.len() {
                a.stream.shutdown_write();
            }
        }
        b.feed(&a.pump().0);
        while let ReadOutcome::Data(n) = b.stream.read(&mut buf).unwrap() {
            got.extend_from_slice(&buf[..n]);
        }
        b.stream.shutdown_write();
        a.feed(&b.pump().0);
    }
    panic!("stalled at {} of {}", got.len(), data.len());
}

#[test]
fn bulk_data_crosses_rekeys_on_both_wires() {
    let data: Vec<u8> = (0..1_500_000u32).map(|i| (i ^ (i >> 9)) as u8).collect();
    for wire in WIRES {
        let mut s = establish(wire, STREAM, STREAM);
        if let Machine::V1(ref mut m) = s.client {
            m.set_rekey_thresholds(7, u64::MAX);
        }
        let cfg = ByteStreamConfig::default();
        let mut a = End::new(s.client, s.client_roster, false, cfg);
        a.rekey_every = 7;
        let b = End::new(s.host, s.host_roster, true, cfg);
        let (a, _) = transfer(a, b, &data);
        assert!(a.rekeys >= 5, "{wire:?}: {} rekeys", a.rekeys);
    }
}

#[test]
fn every_v2_bucket_edge_carries_a_full_frame() {
    let default = PaddingPolicy::v2_default();
    for &bucket in default.buckets() {
        // inner type + length field + BYTES type
        let fits = (bucket - 5).min(MAX_STREAM_CHUNK);
        for n in [fits.saturating_sub(1).max(1), fits, fits + 1] {
            if n > MAX_STREAM_CHUNK {
                continue;
            }
            let s = establish(Wire::V2, STREAM, STREAM);
            let cfg = ByteStreamConfig::default();
            let mut a = End::new(s.client, s.client_roster, false, cfg);
            let mut b = End::new(s.host, s.host_roster, true, cfg);
            b.feed(&a.pump().0);
            a.feed(&b.pump().0);
            let data = vec![0x5C; n];
            assert_eq!(a.stream.write(&data), Ok(n));
            let (wire, sizes) = a.pump();
            assert_eq!(sizes, [n + 1], "one frame");
            let padded = default
                .buckets()
                .iter()
                .find(|b| **b >= n + 5)
                .expect("a bucket fits");
            assert_eq!(decode_frame(&wire).unwrap().0.len(), padded + 16, "{n}");
            b.feed(&wire);
            let mut buf = vec![0; n + 1];
            assert_eq!(b.stream.read(&mut buf), Ok(ReadOutcome::Data(n)));
        }
    }
    // The largest chunk fills the 32768 bucket to the last byte.
    assert!(default.buckets().contains(&(MAX_STREAM_CHUNK + 5)));
}

#[test]
fn a_small_bucket_policy_gets_a_chunk_that_fits() {
    let policy = || PaddingPolicy::with_buckets(vec![256, 1_024], true).unwrap();
    let (cli, hst) = (client(), host());
    let client = V2SessionInitiator::new(&cli, hst.host_id(), SECRET, None, None)
        .unwrap()
        .with_padding_policy(policy())
        .with_upgrade_caps(caps(STREAM))
        .unwrap();
    let host = V2SessionResponder::new(&hst)
        .unwrap()
        .with_padding_policy(policy())
        .with_upgrade_caps(caps(STREAM))
        .unwrap();
    let s = establish_with(
        Machine::Init(Box::new(client)),
        Machine::Resp(Box::new(host)),
        client_roster(),
    );
    let cfg = ByteStreamConfig::for_padding(&policy());
    assert_eq!(cfg.max_chunk, 1_024 - 5);
    let a = End::new(s.client, s.client_roster, false, cfg);
    let b = End::new(s.host, s.host_roster, true, cfg);
    transfer(a, b, &[0x3C; 50_000]);
}

#[test]
fn deferred_pongs_keep_order_and_a_bound() {
    let mut q = PongQueue::default();
    for c in 0..MAX_QUEUED_PONGS as u64 + 3 {
        q.push(c);
    }
    let kept: Vec<u64> = std::iter::from_fn(|| q.pop()).collect();
    assert_eq!(kept, (3..MAX_QUEUED_PONGS as u64 + 3).collect::<Vec<_>>());
    assert!(q.is_empty());

    for defer in [false, true] {
        let mut roster = host_roster();
        let mut host = Machine::host(Wire::V1, &[]);
        let (mut raw, out) = raw_client(Wire::V1, &mut host, &mut roster, &hello(&[]));
        assert!(out.unwrap().established);
        let Machine::V1(mut host) = host else {
            unreachable!()
        };
        if defer {
            host.defer_pongs();
        }
        let ping = raw.seal(InnerFrameType::Ping, &77u64.to_be_bytes());
        let out: Out = host.feed_bytes(&ping, NOW, MS, &mut roster).unwrap().into();
        assert_eq!(host.has_deferred_pong(), defer);
        assert_eq!(out.wire.is_empty(), defer);
        // Data sealed after the PING arrived but before the PONG still decrypts in order.
        let data = Out::from(host.send_data(b"x", MS).unwrap()).wire;
        let pong = Out::from(host.send_next_pong(MS).unwrap()).wire;
        assert_eq!(pong.is_empty(), !defer);
        let kinds: Vec<_> = raw
            .open(&[out.wire, data, pong].concat())
            .into_iter()
            .map(|(k, p)| (k, p.len()))
            .collect();
        let (ping, data) = ((InnerFrameType::Pong, 8), (InnerFrameType::Data, 1));
        assert_eq!(kinds, if defer { [data, ping] } else { [ping, data] });
        assert!(host.send_next_pong(MS).unwrap().is_empty());
    }
}

#[test]
fn receiving_a_violation_seals_nothing() {
    let sealed_in_feed: Vec<Wire> = WIRES
        .into_iter()
        .filter(|&wire| {
            let (mut host, mut raw, mut roster) = stream_host(wire);
            let before = host.ping().unwrap().wire;
            let bad = raw.seal(InnerFrameType::Data, &[0x02, 7]);
            let out = host.feed(&bad, &mut roster).unwrap();
            assert_eq!(raw.open(&before)[0].0, InnerFrameType::Ping);
            !out.wire.is_empty()
        })
        .collect();
    assert_eq!(sealed_in_feed, []);
}

#[test]
fn a_pending_close_is_the_only_frame_that_can_follow() {
    let closing =
        |res: Result<Out, CoreError>| res.err() == Some(CoreError::NotReady("session is closing"));
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        if let Machine::V1(ref mut m) = host {
            m.defer_pongs();
            let ping = raw.seal(InnerFrameType::Ping, &9u64.to_be_bytes());
            m.feed_bytes(&ping, NOW, MS, &mut roster).unwrap();
        }
        let before = host.ping().unwrap().wire;
        // A frame after the violation in the same read is not processed.
        let mut bad = raw.seal(InnerFrameType::Data, &[0x02, 7]);
        bad.extend(raw.seal(InnerFrameType::Close, &1_000u16.to_be_bytes()));
        let out = host.feed(&bad, &mut roster).unwrap();
        assert!(out.wire.is_empty() && out.close.is_none());
        let close = host.pending_close().unwrap();
        assert_eq!(close.code, SessionCloseCode::PROTOCOL_ERROR);

        let ping = raw.seal(InnerFrameType::Ping, &9u64.to_be_bytes());
        let out = host.feed(&ping, &mut roster).unwrap();
        assert!(out.wire.is_empty() && out.close.is_none());
        assert!(closing(host.ping()));
        assert!(closing(host.rekey()));
        assert!(closing(host.revocation()));
        assert!(closing(host.try_close()));
        assert!(host.send_data(b"x").is_err());
        if let Machine::V1(ref mut m) = host {
            let open = enc(StreamFrame::Open { window: W });
            assert!(closing(m.send_next_pong(MS).map(Out::from)));
            assert!(closing(
                m.send_stream_frame(&open, NOW, MS, &roster).map(Out::from)
            ));
        }
        // Neither a tick after a revoke nor a later request replaces the recorded close.
        roster
            .revoke_peer_at(&client().device_id(), true, NOW)
            .unwrap();
        let far = MS + 86_400_000;
        assert!(each!(&mut host, m => m.tick(NOW, far, &roster).unwrap().is_empty()));
        let other = StreamClose {
            code: 1_000,
            reason: "",
        };
        each!(&mut host, m => m.request_close(other));
        assert_eq!(host.pending_close(), Some(close));

        let last = host.seal_pending_close().unwrap();
        assert!(host.seal_pending_close().is_err());
        assert!(host.ping().is_err() && host.rekey().is_err() && host.try_close().is_err());
        let frames = raw.open(&[before, last.wire].concat());
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, InnerFrameType::Ping);
        assert_eq!(frames[1].0, InnerFrameType::Close);
        assert_eq!(frames[1].1[..2], close.code.to_be_bytes());
    }
}

#[test]
fn feeding_a_closing_session_does_nothing() {
    for wire in WIRES {
        for host_side in [true, false] {
            let mut s = establish(wire, STREAM, STREAM);
            let ping = if host_side {
                &mut s.client
            } else {
                &mut s.host
            }
            .ping()
            .unwrap()
            .wire;
            let (m, roster) = if host_side {
                (&mut s.host, &mut s.host_roster)
            } else {
                (&mut s.client, &mut s.client_roster)
            };
            each!(&mut *m, m => m.request_close(NORMAL_CLOSE));
            let out = m.feed(&ping, roster).unwrap();
            assert!(out.wire.is_empty() && out.close.is_none());
            assert_eq!(m.pending_close(), Some(NORMAL_CLOSE));
            assert_eq!(m.attach_code(), "ok", "{wire:?}: no false cause");
        }
    }
}

/// The length prefix is not authenticated, so a broken one says nothing about the peer.
#[test]
fn a_broken_outer_frame_is_a_cut_connection() {
    for wire in WIRES {
        for bytes in [vec![0xFF, 0xFF, 0], vec![0x7F; 300_000]] {
            for host_side in [true, false] {
                let mut s = establish(wire, STREAM, STREAM);
                let (m, roster) = if host_side {
                    (&mut s.host, &mut s.host_roster)
                } else {
                    (&mut s.client, &mut s.client_roster)
                };
                assert!(m.feed(&bytes, roster).is_err());
                assert!(!m.is_established());
                assert_eq!(m.attach_code(), "stream_reset", "{wire:?} {host_side}");
            }
        }
    }
}

#[test]
fn frames_after_a_reset_are_ignored_before_attach() {
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let after = [
            enc(StreamFrame::Reset(ResetCode::Busy)),
            enc(StreamFrame::Open { window: W }),
            vec![0x02, 7],
            enc(StreamFrame::Reset(ResetCode::CapabilityDenied)),
            vec![0x09],
            vec![],
        ];
        for payload in after {
            let sent = raw.seal(InnerFrameType::Data, &payload);
            let out = host.feed(&sent, &mut roster).unwrap();
            assert!(out.app.is_empty() && out.wire.is_empty() && out.close.is_none());
            assert_eq!(host.pending_close(), None, "{wire:?} {payload:02x?}");
        }
        assert_eq!(host.attach_code(), "stream_busy", "the first cause stays");
    }
}

/// Malformed frames, frames without credit and far more data than an undrained intake may hold.
fn frames_after_reset(raw: &mut Raw) -> Vec<u8> {
    let mut wire = Vec::new();
    for payload in [vec![0x09], vec![], vec![0x02, 7], vec![0x03; 9]] {
        wire.extend(raw.seal(InnerFrameType::Data, &payload));
    }
    for _ in 0..20 {
        wire.extend(raw.seal(InnerFrameType::Data, &vec![0x02; 32_000]));
    }
    wire
}

#[test]
fn frames_after_a_reset_are_ignored_before_the_next_drain() {
    for wire in WIRES {
        for peer_resets in [true, false] {
            let (host, mut raw, roster) = stream_host(wire);
            let mut host = End::new(host, roster, true, ByteStreamConfig::default());
            host.pump();
            let want = if peer_resets {
                let reset = enc(StreamFrame::Reset(ResetCode::Busy));
                host.receive(&raw.seal(InnerFrameType::Data, &reset));
                StreamError::Busy
            } else {
                host.stream.reset(ResetCode::Cancelled);
                assert_eq!(host.pump().1, [3]);
                StreamError::Closed
            };
            host.receive(&frames_after_reset(&mut raw));
            assert_eq!(host.drain(), Ok(()));
            assert_eq!(host.stream.error(), Some(want), "{wire:?} {peer_resets}");
        }
    }
}

/// A driver that refuses a stream sends `RESET` without attaching first.
#[test]
fn frames_after_an_own_reset_are_ignored_before_attach() {
    let key = *client().static_key().public_bytes();
    let peer = SessionPeer::Device(&key);
    let reset = enc(StreamFrame::Reset(ResetCode::Busy));
    let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();

    let (mut host, mut raw, mut roster) = stream_host(Wire::V1);
    let Machine::V1(ref mut m) = host else {
        unreachable!()
    };
    m.send_stream_frame(&reset, NOW, MS, &roster).unwrap();
    for chunk in frames_after_reset(&mut raw).chunks(8_192) {
        m.feed_bytes(chunk, NOW, MS, &mut roster).unwrap();
        assert_eq!(m.pending_close(), None);
    }
    assert_eq!(m.attach_stream(&mut stream), Err(StreamError::Busy));

    // The cause is the RESET, not the CLOSE after it.
    let (host, _, roster) = stream_host(Wire::V2);
    let (mut s, mut intake) = host.into_parts().unwrap();
    s.seal_stream_frame(&reset, peer, &roster, NOW, MS).unwrap();
    s.request_close(StreamClose {
        code: 1_000,
        reason: "",
    });
    s.seal_pending_close().unwrap();
    assert_eq!(
        s.attach_stream(&mut intake, &mut stream),
        Err(StreamError::Busy)
    );

    let (host, mut raw, roster) = stream_host(Wire::V2);
    let (mut s, mut intake) = host.into_parts().unwrap();
    s.seal_stream_frame(&reset, peer, &roster, NOW, MS).unwrap();
    let wire = frames_after_reset(&mut raw);
    let mut rest = &wire[..];
    while !rest.is_empty() {
        let (body, used) = decode_frame(rest).unwrap();
        let V2InnerFrame::Frame { payload, .. } = s.unseal(body).unwrap() else {
            unreachable!()
        };
        s.receive_stream_data(&mut intake, payload.to_vec(), peer, &roster, NOW);
        assert_eq!(s.pending_close(), None);
        rest = &rest[used..];
    }
    assert_eq!(
        s.attach_stream(&mut intake, &mut stream),
        Err(StreamError::Busy)
    );
}

#[test]
fn a_message_session_never_reports_a_stream_end() {
    for host_side in [true, false] {
        for bytes in [vec![0xFF, 0xFF, 0], encode_frame(&[7; 64]).unwrap()] {
            let mut s = establish(Wire::V2, &[], STREAM);
            let (m, roster) = if host_side {
                (&mut s.host, &mut s.host_roster)
            } else {
                (&mut s.client, &mut s.client_roster)
            };
            assert!(m.feed(&bytes, roster).is_err());
            let end = match *m {
                Machine::V1(_) => unreachable!(),
                Machine::Init(ref m) => m.stream_error(),
                Machine::Resp(ref m) => m.stream_error(),
            };
            assert_eq!(end, None, "{host_side}");
        }
    }
}

#[test]
fn a_pending_close_moves_with_the_v2_sealed_session() {
    let (mut host, mut raw, mut roster) = stream_host(Wire::V2);
    let bad = raw.seal(InnerFrameType::Data, &[0x02, 7]);
    host.feed(&bad, &mut roster).unwrap();
    let (mut sealed, _) = host.into_parts().unwrap();
    assert!(sealed.pending_close().is_some());
    assert!(sealed.seal(InnerFrameType::Pong, &[0; 8], MS).is_err());
    assert!(
        sealed
            .seal_auto_rekey(InnerFrameType::Data, &[0x04], MS)
            .is_err()
    );
    assert!(sealed.seal_rekey(MS).is_err());
    assert!(sealed.seal_dummy_cover(256, MS).is_err());
    let ct = sealed.seal_pending_close().unwrap();
    assert!(sealed.seal_pending_close().is_err());
    assert!(sealed.seal(InnerFrameType::Pong, &[0; 8], MS).is_err());
    let frames = raw.open(&encode_frame(&ct).unwrap());
    assert_eq!(frames[0].1[..2], 1_002u16.to_be_bytes());
}

#[test]
fn a_sealed_pending_close_ends_the_stream() {
    for wire in WIRES {
        for host_side in [true, false] {
            let mut s = establish(wire, STREAM, STREAM);
            let m = if host_side {
                &mut s.host
            } else {
                &mut s.client
            };
            each!(&mut *m, m => m.request_close(NORMAL_CLOSE));
            m.seal_pending_close().unwrap();
            assert_eq!(m.attach_code(), "stream_closed", "{wire:?} {host_side}");
        }
        // The cause that led to the close stays.
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let bad = raw.seal(InnerFrameType::Data, &[0x02, 7]);
        host.feed(&bad, &mut roster).unwrap();
        host.seal_pending_close().unwrap();
        assert_eq!(host.attach_code(), "stream_protocol", "{wire:?}");
    }
}

#[test]
fn a_v1_session_can_close_without_sealing() {
    let (mut host, _, mut roster) = stream_host(Wire::V1);
    let Machine::V1(ref mut m) = host else {
        unreachable!()
    };
    m.request_close(StreamClose {
        code: 1_002,
        reason: "",
    });
    m.mark_closed();
    assert!(m.is_closed());
    assert_eq!(m.pending_close(), None);
    assert!(m.send_pending_close().is_err());
    assert!(m.send_close(1_000, "").is_err());
    assert!(host.ping().is_err() && host.feed(&[0], &mut roster).is_err());
    assert_eq!(host.attach_code(), "stream_closed");
}

/// `roster` plus a stored `Revoked` entry that no API call can put beside an `Active` one.
fn with_stored_revoked(roster: &Roster, key: &str, label: &str, of: &EndpointIdentity) -> Roster {
    let mut stored = serde_json::to_value(roster).unwrap();
    let mut other = Roster::new();
    other
        .insert_pinned_host(
            label.into(),
            "Old".into(),
            *of.static_key().public_bytes(),
            Some(of.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    other.revoke_peer(label).unwrap();
    stored["entries"][key] = serde_json::to_value(&other).unwrap()["entries"][label].clone();
    serde_json::from_value(stored).unwrap()
}

fn tick(m: &mut Machine, roster: &Roster) -> Result<(), CoreError> {
    each!(m, m => m.tick(NOW, MS, roster).map(|_| ()))
}

fn authorize(m: &Machine, roster: &Roster) -> Result<(), CoreError> {
    each!(m, m => m.authorize("sessions.read", NOW, roster).0)
}

/// The client session goes on for messages and streams under `roster`.
fn assert_session_goes_on(mut open: impl FnMut(&[&str]) -> Session, name: &str) {
    let mut s = open(&[]);
    tick(&mut s.client, &s.client_roster).unwrap_or_else(|e| panic!("{name}: {e}"));
    let sent = s.host.send_data(b"hi").unwrap().wire;
    let got = s.client.feed(&sent, &mut s.client_roster).unwrap();
    assert_eq!(got.app, [b"hi".to_vec()], "{name}");

    let mut s = open(STREAM);
    let sent = send_open(&mut s.host, &s.host_roster);
    s.client.feed(&sent, &mut s.client_roster).unwrap();
    assert_eq!(s.client.pending_close(), None, "{name}");
    send_open(&mut s.client, &s.client_roster);
}

#[test]
fn a_host_that_shares_a_revoked_signing_key_is_not_active() {
    // The host signs with a key the client revoked under another label and static key.
    let sibling = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x31; 32]),
        SigningKeypair::from_seed([0x21; 32]),
    );
    for wire in WIRES {
        let roster = with_stored_revoked(&client_roster(), "old", "old", &sibling);
        let peer = SessionPeer::Host("laptop-host");
        assert!(
            matches!(peer.check_active(&roster), Err(CoreError::PeerRevoked(_))),
            "{wire:?}"
        );

        let mut s = establish(wire, &[], STREAM);
        assert!(
            matches!(
                authorize(&s.client, &roster),
                Err(CoreError::PeerRevoked(_))
            ),
            "{wire:?} authorize"
        );
        assert!(
            matches!(tick(&mut s.client, &roster), Err(CoreError::PeerRevoked(_))),
            "{wire:?} messages"
        );

        let mut s = establish(wire, STREAM, STREAM);
        let sent = send_open(&mut s.host, &s.host_roster);
        s.client.feed(&sent, &mut roster.clone()).unwrap();
        assert_eq!(s.client.pending_close().map(|c| c.code), Some(1_008));
        assert_eq!(s.client.attach_code(), "peer_revoked", "{wire:?}");
        if wire == Wire::V1 {
            let mut s = establish(wire, STREAM, STREAM);
            let Machine::V1(ref mut m) = s.client else {
                unreachable!()
            };
            let open = enc(StreamFrame::Open { window: W });
            assert!(matches!(
                m.send_stream_frame(&open, NOW, MS, &roster),
                Err(CoreError::PeerRevoked(_))
            ));
        }
    }
}

/// A host picks its own label, so a label says nothing about which key was revoked.
#[test]
fn a_revoked_entry_with_the_same_label_and_other_keys_changes_nothing() {
    let stranger = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x32; 32]),
        SigningKeypair::from_seed([0x42; 32]),
    );
    for wire in WIRES {
        assert_session_goes_on(
            |ask| {
                let mut s = establish(wire, ask, STREAM);
                s.client_roster =
                    with_stored_revoked(&s.client_roster, "old", "laptop-host", &stranger);
                s
            },
            "same label",
        );
    }
}

fn rotated_host() -> EndpointIdentity {
    let mut rotated = host();
    rotated
        .rotate(
            StaticKeypair::from_scalar([0x13; 32]),
            SigningKeypair::from_seed([0x23; 32]),
            NOW,
        )
        .unwrap();
    rotated
}

fn host_machine(identity: &EndpointIdentity, wire: Wire) -> Machine {
    match wire {
        Wire::V1 => Machine::V1(Box::new(
            SessionMachine::new_responder(identity, None)
                .unwrap()
                .with_upgrade_caps(caps(STREAM))
                .unwrap(),
        )),
        Wire::V2 => Machine::Resp(Box::new(
            V2SessionResponder::new(identity)
                .unwrap()
                .with_upgrade_caps(caps(STREAM))
                .unwrap(),
        )),
    }
}

#[test]
fn a_client_that_followed_a_host_rotation_keeps_its_sessions() {
    for wire in WIRES {
        for old_keys_revoked in [false, true] {
            let open = |ask: &[&str]| {
                let mut roster = client_roster();
                let old = host();
                roster
                    .insert_pinned_host(
                        "alias".into(),
                        "Alias".into(),
                        *old.static_key().public_bytes(),
                        Some(old.signing_key().public_key().clone()),
                        0,
                        vec![],
                    )
                    .unwrap();
                let mut s = establish_with(
                    Machine::client(wire, ask),
                    host_machine(&rotated_host(), wire),
                    roster,
                );
                let entry = s.client_roster.get("laptop-host").unwrap();
                assert_eq!(entry.rotation_seq, 1, "the pin moved in place");
                assert_eq!(entry.state, PeerState::Active);
                assert!(
                    s.client_roster
                        .entries()
                        .all(|(_, e)| e.state != PeerState::Revoked),
                    "a rotation leaves no revoked entry"
                );
                if old_keys_revoked {
                    // A stored entry with the keys the host gave up says nothing about the new.
                    s.client_roster = with_stored_revoked(&s.client_roster, "old", "old", &old);
                }
                s
            };
            assert_session_goes_on(open, &format!("{wire:?} {old_keys_revoked}"));

            // The alias got the new keys too, so revoking it ends the session.
            let mut s = open(&[]);
            s.client_roster.revoke_peer("alias").unwrap();
            let ended = tick(&mut s.client, &s.client_roster);
            assert!(matches!(ended, Err(CoreError::PeerRevoked(_))), "{wire:?}");
        }
    }
}

#[test]
fn a_revoked_host_can_only_be_paired_again_with_new_keys() {
    let (old, new) = (host(), rotated_host());
    let pin = |roster: &mut Roster, label: &str, of: &EndpointIdentity, scalar: u8| {
        roster
            .insert_pinned_host(
                label.into(),
                "Host".into(),
                *StaticKeypair::from_scalar([scalar; 32]).public_bytes(),
                Some(of.signing_key().public_key().clone()),
                of.rotation_seq(),
                vec![],
            )
            .map(|_| ())
    };
    let refused = |res: Result<(), CoreError>| matches!(res, Err(CoreError::PeerRevoked(_)));
    let mut roster = Roster::new();
    pin(&mut roster, "first", &old, 0x11).unwrap();
    roster.revoke_peer("first").unwrap();

    // Same signing key, other static key and label: every way to add a peer refuses it.
    let (key, signing) = (
        *StaticKeypair::from_scalar([0x33; 32]).public_bytes(),
        old.signing_key().public_key().clone(),
    );
    assert!(refused(pin(&mut roster, "again", &old, 0x33)));
    assert!(refused(
        roster
            .record_pending_host(
                "again".into(),
                "Host".into(),
                key,
                signing.clone(),
                0,
                "abcd".into(),
                vec![]
            )
            .map(|_| ())
    ));
    assert!(refused(
        roster
            .record_pending_pair(
                key,
                Some(signing.clone()),
                "Host".into(),
                "host".into(),
                "abcd".into()
            )
            .map(|_| ())
    ));
    assert!(refused(
        roster
            .record_enrolled_machine(key, signing, "Host".into(), "host".into())
            .map(|_| ())
    ));

    // With new keys the old entry stays revoked and does not touch the new session.
    for wire in WIRES {
        let open = |ask: &[&str]| {
            let mut roster = roster.clone();
            pin(&mut roster, "laptop-host", &new, 0x13).unwrap();
            assert_eq!(roster.get("first").unwrap().state, PeerState::Revoked);
            establish_with(Machine::client(wire, ask), host_machine(&new, wire), roster)
        };
        assert_session_goes_on(open, &format!("{wire:?} paired again"));
    }
}

/// A stream that needs a capability is ended by the check of that capability.
#[test]
fn a_stream_goes_on_when_only_the_grant_fails() {
    for wire in WIRES {
        for host_side in [true, false] {
            let mut s = establish(wire, STREAM, STREAM);
            let grant = s
                .host_roster
                .mint_grant(
                    &host(),
                    &client().device_id(),
                    vec!["sessions.read".into()],
                    NOW - 100,
                    NOW + 1,
                    [7; 16],
                )
                .unwrap();
            let frame = match s.host {
                Machine::V1(ref mut m) => {
                    Out::from(m.deliver_grant(&grant, NOW, MS, &s.host_roster).unwrap().0)
                }
                Machine::Resp(ref mut m) => {
                    Out::from(m.deliver_grant(&grant, NOW, MS, &s.host_roster).unwrap().0)
                }
                Machine::Init(_) => unreachable!(),
            };
            s.client.feed(&frame.wire, &mut s.client_roster).unwrap();
            let open = if host_side {
                send_open(&mut s.client, &s.client_roster)
            } else {
                send_open(&mut s.host, &s.host_roster)
            };
            let (m, roster) = if host_side {
                (&mut s.host, &mut s.host_roster)
            } else {
                (&mut s.client, &mut s.client_roster)
            };
            assert_eq!(authorize(m, roster), Ok(()), "{wire:?} {host_side}");
            each!(&mut *m, m => m.tick(NOW + 1, MS, roster).map(drop)).unwrap();
            assert_eq!(
                each!(&mut *m, m => m.take_rejected_grant()),
                Some("grant_denied")
            );
            m.feed(&open, roster).unwrap();
            assert_eq!(m.pending_close(), None, "{wire:?} {host_side}");
            assert_eq!(m.attach_code(), "ok", "{wire:?} {host_side}");
        }
    }
}

#[test]
fn a_grant_frame_that_does_not_parse_still_ends_the_session() {
    for wire in WIRES {
        let (mut host, mut raw, mut roster) = stream_host(wire);
        let bad = raw.seal(InnerFrameType::Grant, b"{}");
        let err = host.feed(&bad, &mut roster).unwrap_err();
        assert!(matches!(err, CoreError::Json(_)), "{wire:?}: {err}");
        assert!(!host.is_established(), "{wire:?}");
    }
}
