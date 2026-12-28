//! State machine of the `stream/v1` byte stream (`spec/wire-v1.md` Section 5.5).

use std::collections::VecDeque;

use tendril_core::error::{AdmissionRefusalCode, CoreError, RefusalReason};
use tendril_core::session::{SessionCloseCode, SessionRole};
use tendril_core::stream::{
    ByteStream, ByteStreamConfig, MAX_STREAM_CHUNK, MAX_STREAM_WINDOW, MIN_STREAM_WINDOW,
    ReadOutcome, ResetCode, STREAM_SEND_BUFFER, StreamError, StreamFrame, StreamIntake,
};
use tendril_core::v2::{PaddingPolicy, pad_inner_frame};
use tendril_core::wire::InnerFrameType;

const W: u32 = MIN_STREAM_WINDOW;

fn cfg(window: u32, max_send_window: u32) -> ByteStreamConfig {
    ByteStreamConfig {
        window,
        max_send_window,
        ..ByteStreamConfig::default()
    }
}

fn enc(frame: StreamFrame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    frame.encode_into(&mut out);
    out
}

fn bytes(n: usize) -> Vec<u8> {
    enc(StreamFrame::Bytes(&vec![0xAB; n]))
}

fn ack(seq: u64) -> Vec<u8> {
    enc(StreamFrame::Ack { seq })
}

fn open(window: u32) -> Vec<u8> {
    enc(StreamFrame::Open { window })
}

const FIN: [u8; 1] = [0x04];

fn next(s: &mut ByteStream) -> Option<Vec<u8>> {
    let mut out = vec![0xEE; 3];
    let wants = s.wants_transmit();
    let got = s.poll_transmit(&mut out);
    assert_eq!(wants, got, "wants_transmit must match poll_transmit");
    if !got {
        assert!(out.is_empty());
    }
    got.then_some(out)
}

/// A stream with both `OPEN` frames exchanged; the test plays the peer.
fn opened(window: u32, peer_window: u32) -> ByteStream {
    let mut s = ByteStream::new(cfg(window, MAX_STREAM_WINDOW)).unwrap();
    assert_eq!(next(&mut s), Some(open(window)));
    assert!(!s.is_open());
    s.on_payload(&open(peer_window)).unwrap();
    assert!(s.is_open());
    s
}

/// Moves every frame both sides have, in turn, until neither has one.
fn settle(a: &mut ByteStream, b: &mut ByteStream) {
    loop {
        let mut moved = false;
        while let Some(f) = next(a) {
            b.on_payload(&f).unwrap();
            moved = true;
        }
        while let Some(f) = next(b) {
            a.on_payload(&f).unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

fn pair() -> (ByteStream, ByteStream) {
    let (mut a, mut b) = (
        ByteStream::new(cfg(W, W)).unwrap(),
        ByteStream::new(cfg(W, W)).unwrap(),
    );
    settle(&mut a, &mut b);
    (a, b)
}

fn read_all(s: &mut ByteStream) -> (Vec<u8>, Result<ReadOutcome, StreamError>) {
    let mut out = Vec::new();
    let mut buf = [0u8; 1000];
    loop {
        match s.read(&mut buf) {
            Ok(ReadOutcome::Data(n)) => out.extend_from_slice(&buf[..n]),
            end => return (out, end),
        }
    }
}

fn protocol(res: Result<(), StreamError>) -> bool {
    matches!(res, Err(StreamError::Protocol(_)))
}

#[test]
fn config_bounds_are_checked() {
    for bad in [0, W - 1, MAX_STREAM_WINDOW + 1, u32::MAX] {
        for c in [cfg(bad, W), cfg(W, bad)] {
            assert!(matches!(
                ByteStream::new(c),
                Err(StreamError::InvalidConfig(_))
            ));
        }
    }
    for max_chunk in [0, MAX_STREAM_CHUNK + 1] {
        assert_eq!(
            ByteStream::new(ByteStreamConfig {
                max_chunk,
                ..ByteStreamConfig::default()
            })
            .err(),
            Some(StreamError::InvalidConfig("max_chunk"))
        );
    }
    assert!(ByteStream::new(cfg(W, MAX_STREAM_WINDOW)).is_ok());
}

#[test]
fn a_chunk_carries_at_most_the_v2_bucket_and_the_credit() {
    let mut s = opened(W, W);
    assert_eq!(s.write(&vec![1; 100_000]), Ok(100_000));
    let lens: Vec<usize> = std::iter::from_fn(|| next(&mut s))
        .map(|f| f.len())
        .collect();
    let rest = W as usize - 2 * MAX_STREAM_CHUNK;
    assert_eq!(lens, [MAX_STREAM_CHUNK + 1, MAX_STREAM_CHUNK + 1, rest + 1]);
    s.on_payload(&ack(5)).unwrap();
    assert_eq!(next(&mut s).map(|f| f.len()), Some(6));
    assert_eq!(next(&mut s), None);
}

#[test]
fn max_chunk_and_max_send_window_are_honoured() {
    let mut s = ByteStream::new(ByteStreamConfig {
        window: W,
        max_send_window: W,
        max_chunk: 1_019,
    })
    .unwrap();
    next(&mut s);
    s.on_payload(&open(MAX_STREAM_WINDOW)).unwrap();
    assert_eq!(s.write(&vec![1; 200_000]), Ok(200_000));
    let mut sent = 0;
    while let Some(f) = next(&mut s) {
        assert!(f.len() <= 1_020);
        sent += f.len() - 1;
    }
    assert_eq!(sent, W as usize);
}

#[test]
fn write_accepts_what_fits_and_reports_a_full_buffer() {
    let mut s = opened(W, W);
    assert_eq!(s.write(&[]), Ok(0));
    assert_eq!(
        s.write(&vec![1; STREAM_SEND_BUFFER + 9]),
        Ok(STREAM_SEND_BUFFER)
    );
    assert_eq!(s.write(b"x"), Ok(0));
    next(&mut s);
    assert_eq!(s.write(&vec![1; 99_999]), Ok(MAX_STREAM_CHUNK));
}

#[test]
fn ack_waits_for_a_quarter_window_or_an_empty_buffer_with_16_kib() {
    // The buffer empties with fewer than 16 KiB consumed: no ACK.
    let mut s = opened(4 * W, W);
    let mut buf = vec![0; 1 << 20];
    s.on_payload(&bytes(16_383)).unwrap();
    assert_eq!(s.read(&mut buf), Ok(ReadOutcome::Data(16_383)));
    assert_eq!(next(&mut s), None);
    s.on_payload(&bytes(1)).unwrap();
    assert_eq!(next(&mut s), None, "buffered bytes are not consumed");
    assert_eq!(s.read(&mut buf), Ok(ReadOutcome::Data(1)));
    assert_eq!(next(&mut s), Some(ack(16_384)));
    assert_eq!(next(&mut s), None);

    // With input still buffered only a quarter of the window counts.
    for _ in 0..4 {
        s.on_payload(&bytes(30_000)).unwrap();
    }
    assert_eq!(s.read(&mut buf[..65_535]), Ok(ReadOutcome::Data(65_535)));
    assert_eq!(next(&mut s), None);
    assert_eq!(s.read(&mut buf[..1]), Ok(ReadOutcome::Data(1)));
    assert_eq!(next(&mut s), Some(ack(16_384 + 65_536)));
}

#[test]
fn fin_takes_one_position_and_is_acked_without_an_eof_read() {
    let mut s = opened(W, W);
    s.on_payload(&bytes(5)).unwrap();
    s.on_payload(&FIN).unwrap();
    assert_eq!(next(&mut s), None, "FIN is not consumed before its data");
    let mut buf = [0; 5];
    assert_eq!(s.read(&mut buf), Ok(ReadOutcome::Data(5)));
    assert_eq!(next(&mut s), Some(ack(6)));
    assert_eq!(s.read(&mut buf), Ok(ReadOutcome::Eof));

    let mut s = opened(W, W);
    s.on_payload(&FIN).unwrap();
    assert_eq!(next(&mut s), Some(ack(1)));
    assert!(!s.is_done(), "our side is still open");
}

#[test]
fn ack_must_advance_and_stay_within_what_was_sent() {
    let sender = || {
        let mut s = opened(W, W);
        s.write(b"hello").unwrap();
        next(&mut s);
        s.shutdown_write();
        s
    };
    // FIN not sent yet: 5 is the highest position.
    assert!(protocol(sender().on_payload(&ack(6))));
    let with_fin = || {
        let mut s = sender();
        assert_eq!(next(&mut s), Some(FIN.to_vec()));
        s
    };
    let mut s = with_fin();
    s.on_payload(&ack(5)).unwrap();
    s.on_payload(&ack(6)).unwrap();
    assert!(protocol(s.on_payload(&ack(6))), "repeated");
    let mut s = with_fin();
    s.on_payload(&ack(6)).unwrap();
    for bad in [0, 7, u64::MAX] {
        assert!(protocol(with_fin().on_payload(&ack(bad))), "{bad}");
    }
    let mut s = with_fin();
    s.on_payload(&ack(4)).unwrap();
    assert!(protocol(s.on_payload(&ack(3))), "backwards");
}

#[test]
fn every_violation_fails_the_stream_and_silences_it() {
    let after_fin = |frame: Vec<u8>| vec![FIN.to_vec(), frame];
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("empty", vec![vec![]]),
        ("unknown type 0", vec![vec![0x00]]),
        ("unknown type 6", vec![vec![0x06, 1]]),
        ("unknown type 255", vec![vec![0xFF]]),
        ("second OPEN", vec![open(W)]),
        ("BYTES without data", vec![vec![0x02]]),
        ("BYTES over the frame limit", vec![bytes(65_502)]),
        ("short ACK", vec![vec![0x03; 8]]),
        ("long ACK", vec![vec![0x03; 10]]),
        ("ACK of nothing", vec![ack(1)]),
        ("ACK 0", vec![ack(0)]),
        ("FIN with a body", vec![vec![0x04, 0]]),
        ("second FIN", after_fin(FIN.to_vec())),
        ("BYTES after FIN", after_fin(bytes(1))),
        ("short RESET", vec![vec![0x05, 0]]),
        ("long RESET", vec![vec![0x05, 0, 1, 0]]),
        (
            "data beyond the window",
            vec![bytes(32_768), bytes(32_768), bytes(1)],
        ),
    ];
    for (name, frames) in cases {
        let mut s = opened(W, W);
        s.write(b"queued").unwrap();
        s.on_payload(&bytes(0x10)).unwrap_or_default();
        let mut s = if name == "data beyond the window" {
            opened(W, W)
        } else {
            s
        };
        let (last, first) = frames.split_last().unwrap();
        for f in first {
            s.on_payload(f).unwrap();
        }
        let res = s.on_payload(last);
        assert!(protocol(res), "{name}: {res:?}");
        assert_eq!(s.error(), res.err(), "{name}");
        assert_eq!(next(&mut s), None, "{name}: no frame after a violation");
        assert_eq!(s.read(&mut [0; 8]).err(), res.err(), "{name}");
        assert_eq!(s.write(b"x").err(), res.err(), "{name}");
        assert_eq!(s.on_payload(&bytes(1)), Ok(()), "{name}: no-op once failed");
        s.reset(ResetCode::Cancelled);
        assert_eq!(next(&mut s), None, "{name}: CLOSE 1002, not RESET");
    }
}

#[test]
fn open_window_bounds() {
    for bad in [0, W - 1, MAX_STREAM_WINDOW + 1, u32::MAX] {
        let mut s = ByteStream::new(cfg(W, W)).unwrap();
        next(&mut s);
        assert!(protocol(s.on_payload(&open(bad))), "{bad}");
    }
    for len in [1, 4, 6] {
        let mut s = ByteStream::new(cfg(W, W)).unwrap();
        assert!(protocol(s.on_payload(&vec![0x01; len])), "{len}");
    }
    for good in [W, MAX_STREAM_WINDOW] {
        opened(W, good);
    }
}

#[test]
fn only_open_or_reset_may_come_before_both_opens() {
    for frame in [bytes(1), ack(1), FIN.to_vec()] {
        // The peer never opened.
        let mut s = ByteStream::new(cfg(W, W)).unwrap();
        next(&mut s);
        assert!(protocol(s.on_payload(&frame)));
        // The peer opened, but our OPEN has not left: it holds no credit.
        let mut s = ByteStream::new(cfg(W, W)).unwrap();
        s.on_payload(&open(W)).unwrap();
        assert!(protocol(s.on_payload(&frame)));
    }
    let mut s = ByteStream::new(cfg(W, W)).unwrap();
    s.on_payload(&enc(StreamFrame::Reset(ResetCode::CapabilityDenied)))
        .unwrap();
    assert_eq!(s.error(), Some(StreamError::Denied));
    assert_eq!(
        next(&mut s),
        None,
        "no OPEN to a peer that reset the stream"
    );
}

#[test]
fn half_close_both_ways_ends_clean() {
    let (mut a, mut b) = pair();
    a.write(b"request").unwrap();
    a.shutdown_write();
    assert_eq!(a.write(b"more"), Err(StreamError::Closed));
    settle(&mut a, &mut b);
    assert_eq!(
        read_all(&mut b),
        (b"request".to_vec(), Ok(ReadOutcome::Eof))
    );
    b.write(b"response").unwrap();
    settle(&mut a, &mut b);
    assert_eq!(
        read_all(&mut a),
        (b"response".to_vec(), Ok(ReadOutcome::Pending))
    );
    assert!(!a.is_done() && !b.is_done());
    b.shutdown_write();
    settle(&mut a, &mut b);
    assert!(a.is_done() && b.is_done());
    assert_eq!(read_all(&mut a), (vec![], Ok(ReadOutcome::Eof)));

    // The connection may now end in any way: the result stays clean.
    a.disconnect(StreamError::Reset);
    b.fail(StreamError::Timeout);
    b.reset(ResetCode::Cancelled);
    for s in [&mut a, &mut b] {
        assert!(s.is_done());
        assert_eq!(s.error(), None);
        assert_eq!(s.read(&mut [0; 1]), Ok(ReadOutcome::Eof));
        assert_eq!(next(s), None);
    }
}

#[test]
fn done_waits_until_the_last_ack_was_handed_out() {
    let mut s = opened(W, W);
    s.shutdown_write();
    assert_eq!(next(&mut s), Some(FIN.to_vec()));
    s.on_payload(&ack(1)).unwrap();
    s.on_payload(&FIN).unwrap();
    assert!(!s.is_done());
    assert_eq!(next(&mut s), Some(ack(1)));
    assert!(s.is_done());
    // A late RESET is ignored, any other frame breaks the protocol, the end stays clean.
    s.on_payload(&enc(StreamFrame::Reset(ResetCode::Cancelled)))
        .unwrap();
    assert!(s.is_done());
    for frame in [bytes(1), ack(1), FIN.to_vec(), open(W)] {
        assert!(protocol(s.on_payload(&frame)));
        assert!(s.is_done());
    }
}

#[test]
fn crossing_fins_finish_both_sides() {
    let (mut a, mut b) = pair();
    a.shutdown_write();
    b.shutdown_write();
    let (fa, fb) = (next(&mut a).unwrap(), next(&mut b).unwrap());
    assert_eq!((&fa[..], &fb[..]), (&FIN[..], &FIN[..]));
    a.on_payload(&fb).unwrap();
    b.on_payload(&fa).unwrap();
    settle(&mut a, &mut b);
    assert!(a.is_done() && b.is_done());
}

#[test]
fn fin_waits_for_data_that_has_no_credit() {
    let (mut a, mut b) = pair();
    let data: Vec<u8> = (0..100 * 1024).map(|i| i as u8).collect();
    assert_eq!(a.write(&data), Ok(data.len()));
    a.shutdown_write();
    settle(&mut a, &mut b);
    assert_eq!(next(&mut a), None, "the window is full, so no FIN either");
    let mut got = Vec::new();
    loop {
        let (part, end) = read_all(&mut b);
        got.extend(part);
        if end == Ok(ReadOutcome::Eof) {
            break;
        }
        settle(&mut a, &mut b);
    }
    assert!(got == data);
}

#[test]
fn reset_overtakes_data_and_ends_both_directions() {
    let (mut a, mut b) = pair();
    b.write(b"unread").unwrap();
    settle(&mut a, &mut b);
    a.write(b"unsent").unwrap();
    a.reset(ResetCode::Cancelled);
    assert_eq!(a.read(&mut [0; 9]), Err(StreamError::Closed));
    assert_eq!(a.write(b"x"), Err(StreamError::Closed));
    // RESET crosses the peer's FIN.
    b.shutdown_write();
    let fin = next(&mut b).unwrap();
    let reset = next(&mut a).unwrap();
    assert_eq!(reset, [0x05, 0, 1]);
    assert_eq!(next(&mut a), None);
    a.on_payload(&fin).unwrap();
    assert_eq!(a.error(), Some(StreamError::Closed));
    b.on_payload(&reset).unwrap();
    assert_eq!(b.error(), Some(StreamError::Reset));
    b.reset(ResetCode::Cancelled);
    assert_eq!(next(&mut b), None, "a RESET is not answered");
}

#[test]
fn reset_codes_map_to_local_causes() {
    let cases = [
        (1, StreamError::Reset, Some(StreamError::Closed)),
        (2, StreamError::Denied, Some(StreamError::Denied)),
        (3, StreamError::Reset, Some(StreamError::Closed)),
        (4, StreamError::Busy, Some(StreamError::Busy)),
        (0, StreamError::Reset, None),
        (0xFFFF, StreamError::Reset, None),
    ];
    for (code, received, sent) in cases {
        let mut wire = vec![0x05];
        wire.extend_from_slice(&u16::to_be_bytes(code));
        let mut s = opened(W, W);
        s.on_payload(&bytes(3)).unwrap();
        s.on_payload(&wire).unwrap();
        assert_eq!(s.error(), Some(received), "{code}");
        assert_eq!(s.read(&mut [0; 9]), Err(received), "{code}");
        if let Some(sent) = sent {
            let mut s = ByteStream::new(cfg(W, W)).unwrap();
            s.reset(ResetCode::from_wire(code));
            assert_eq!(s.error(), Some(sent));
            assert_eq!(next(&mut s), Some(wire), "RESET may come before OPEN");
        }
    }
}

#[test]
fn a_timeout_keeps_its_cause_and_still_sends_reset() {
    let mut s = opened(W, W);
    s.fail(StreamError::Timeout);
    s.reset(ResetCode::Cancelled);
    s.reset(ResetCode::Internal);
    assert_eq!(s.error(), Some(StreamError::Timeout));
    assert_eq!(next(&mut s), Some(vec![0x05, 0, 1]));
    assert_eq!(next(&mut s), None);
}

#[test]
fn a_cut_connection_is_eof_only_after_fin() {
    for with_fin in [true, false] {
        let mut s = opened(W, W);
        s.on_payload(&bytes(10)).unwrap();
        if with_fin {
            s.on_payload(&FIN).unwrap();
        }
        assert!(s.has_buffered_input());
        s.disconnect(StreamError::Reset);
        assert_eq!(s.error(), Some(StreamError::Reset));
        assert_eq!(s.write(b"x"), Err(StreamError::Reset));
        assert_eq!(next(&mut s), None);
        assert_eq!(s.has_buffered_input(), with_fin);
        let (data, end) = read_all(&mut s);
        assert!(!s.has_buffered_input());
        if with_fin {
            assert_eq!((data.len(), end), (10, Ok(ReadOutcome::Eof)));
        } else {
            assert_eq!((data.len(), end), (0, Err(StreamError::Reset)));
        }
        assert!(
            !s.is_done(),
            "CLOSE before the final ACK is not a clean end"
        );
    }
}

#[test]
fn a_local_abort_or_revoke_drops_input_that_was_draining() {
    let draining = || {
        let mut s = opened(W, W);
        s.on_payload(&bytes(10)).unwrap();
        s.on_payload(&FIN).unwrap();
        s.disconnect(StreamError::Reset);
        s
    };
    let mut s = draining();
    s.reset(ResetCode::Cancelled);
    assert_eq!(s.read(&mut [0; 9]), Err(StreamError::Reset));
    assert_eq!(next(&mut s), None);
    let mut s = draining();
    s.discard_reads();
    assert!(!s.has_buffered_input());
    let mut s = draining();
    s.fail(StreamError::PeerRevoked);
    assert_eq!(s.read(&mut [0; 9]), Err(StreamError::Reset));
}

#[test]
fn revoke_drops_input_and_seals_nothing_more() {
    let mut s = opened(W, W);
    s.on_payload(&bytes(20_000)).unwrap();
    s.read(&mut [0; 9]).unwrap();
    s.write(b"queued").unwrap();
    s.fail(StreamError::PeerRevoked);
    s.reset(ResetCode::Cancelled);
    assert_eq!(next(&mut s), None);
    assert_eq!(s.read(&mut [0; 9]), Err(StreamError::PeerRevoked));
    assert_eq!(s.write(b"x"), Err(StreamError::PeerRevoked));

    // Revoked while a RESET waits: the RESET must not leave either.
    let mut s = opened(W, W);
    s.reset(ResetCode::Cancelled);
    s.fail(StreamError::PeerRevoked);
    assert_eq!(next(&mut s), None);
}

#[test]
fn discarded_input_is_still_acked_so_the_peer_can_finish() {
    let (mut a, mut b) = pair();
    let mut left = 1_000_000;
    b.write(&[1; 100]).unwrap();
    settle(&mut a, &mut b);
    a.discard_reads();
    a.shutdown_write();
    assert_eq!(a.read(&mut [0; 9]), Err(StreamError::Closed));
    while left > 0 {
        left -= b.write(&vec![1; left]).unwrap();
        settle(&mut a, &mut b);
    }
    b.shutdown_write();
    settle(&mut a, &mut b);
    assert!(a.is_done() && b.is_done());
}

#[test]
fn close_codes_map_by_role() {
    use SessionRole::{Initiator, Responder};
    let other = RefusalReason::Other(AdmissionRefusalCode::new(4_450).unwrap());
    for (code, dialing, accepting) in [
        (SessionCloseCode::NORMAL, None, None),
        (SessionCloseCode::INTERNAL_ERROR, None, None),
        (SessionCloseCode::GRANT_EXPIRED, None, None),
        (4_500, None, None),
        (
            SessionCloseCode::PEER_REVOKED,
            Some(StreamError::Refused(RefusalReason::Revoked)),
            None,
        ),
        (
            SessionCloseCode::PEER_PENDING,
            Some(StreamError::Refused(RefusalReason::Pending)),
            None,
        ),
        (4_450, Some(StreamError::Refused(other)), None),
        (
            SessionCloseCode::POLICY_VIOLATION,
            Some(StreamError::Denied),
            Some(StreamError::Denied),
        ),
    ] {
        let want = |e: Option<StreamError>| e.unwrap_or(StreamError::Reset);
        assert_eq!(StreamError::from_close(code, Initiator), want(dialing));
        assert_eq!(StreamError::from_close(code, Responder), want(accepting));
    }
    for role in [Initiator, Responder] {
        assert_eq!(
            StreamError::from_close(SessionCloseCode::PROTOCOL_ERROR, role).code(),
            "stream_protocol"
        );
    }
}

#[test]
fn error_codes_and_retry_advice() {
    use std::io::ErrorKind as K;
    for (err, code, kind, retry) in [
        (
            StreamError::Unsupported,
            "stream_unsupported",
            K::Unsupported,
            false,
        ),
        (
            StreamError::NotNegotiated,
            "stream_not_negotiated",
            K::InvalidInput,
            false,
        ),
        (
            StreamError::AlreadyOpen,
            "stream_already_open",
            K::AlreadyExists,
            false,
        ),
        (
            StreamError::StreamSession,
            "stream_session",
            K::InvalidInput,
            false,
        ),
        (
            StreamError::InvalidConfig("w"),
            "stream_invalid_config",
            K::InvalidInput,
            false,
        ),
        (
            StreamError::OpenTimeout,
            "stream_open_timeout",
            K::TimedOut,
            true,
        ),
        (
            StreamError::Denied,
            "stream_denied",
            K::PermissionDenied,
            false,
        ),
        (StreamError::Busy, "stream_busy", K::ConnectionRefused, true),
        (StreamError::Reset, "stream_reset", K::ConnectionReset, true),
        (StreamError::Timeout, "stream_timeout", K::TimedOut, true),
        (StreamError::Closed, "stream_closed", K::BrokenPipe, false),
        (
            StreamError::Protocol("p"),
            "stream_protocol",
            K::InvalidData,
            false,
        ),
        (
            StreamError::PeerRevoked,
            "peer_revoked",
            K::PermissionDenied,
            false,
        ),
        (
            StreamError::Refused(RefusalReason::Pending),
            "refused_pending",
            K::PermissionDenied,
            false,
        ),
    ] {
        assert_eq!(err.code(), code);
        assert_eq!(err.io_kind(), kind, "{code}");
        assert_eq!(err.is_retryable(), retry, "{code}");
    }
}

fn attach(intake: &mut StreamIntake) -> Result<ByteStream, StreamError> {
    let mut s = ByteStream::new(cfg(W, W)).unwrap();
    intake.attach(&mut s).map(|()| s)
}

#[test]
fn intake_holds_one_open_or_reset_until_attach() {
    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    assert_eq!(next(&mut s), Some(open(W)));
    assert!(s.is_open());
    assert_eq!(attach(&mut intake).err(), Some(StreamError::AlreadyOpen));

    // RESET wins over a held OPEN, and over the CLOSE that follows it.
    for first in [vec![], vec![open(W)]] {
        let mut intake = StreamIntake::new(true);
        for f in first {
            intake.on_data(f).unwrap();
        }
        intake.on_data(vec![0x05, 0, 4]).unwrap();
        intake.disconnect(StreamError::from_close(1_000, SessionRole::Initiator));
        for _ in 0..2 {
            assert_eq!(attach(&mut intake).err(), Some(StreamError::Busy));
        }
    }

    // The end of the session before attach is reported.
    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    intake.disconnect(StreamError::from_close(4_001, SessionRole::Initiator));
    assert_eq!(
        attach(&mut intake).err(),
        Some(StreamError::Refused(RefusalReason::Revoked))
    );
    for (err, want) in [
        (CoreError::GrantDenied("x".into()), "stream_denied"),
        (CoreError::PeerRevoked("x".into()), "peer_revoked"),
        (CoreError::Noise("x".into()), "stream_reset"),
        (CoreError::EmptyInnerFrame, "stream_protocol"),
    ] {
        let mut intake = StreamIntake::new(true);
        intake.session_failed(&err);
        assert_eq!(attach(&mut intake).unwrap_err().code(), want);
    }
}

#[test]
fn intake_rejects_anything_else_before_attach() {
    for frames in [
        vec![bytes(1)],
        vec![ack(1)],
        vec![FIN.to_vec()],
        vec![vec![]],
        vec![open(W - 1)],
        vec![open(W), open(W)],
        vec![open(W), bytes(1)],
        vec![open(W), ack(1)],
        vec![open(W), FIN.to_vec()],
    ] {
        let mut intake = StreamIntake::new(true);
        let (last, first) = frames.split_last().unwrap();
        for f in first {
            intake.on_data(f.clone()).unwrap();
        }
        assert!(protocol(intake.on_data(last.clone())), "{frames:02x?}");
        assert!(attach(&mut intake).is_err());
    }
}

/// `spec/wire-v1.md` Section 5.5.4: the same before attach, after it, and after a drain.
#[test]
fn intake_keeps_nothing_after_a_reset() {
    let reset = vec![0x05, 0, 4];
    let junk = || [open(W), bytes(1), ack(9), reset.clone(), vec![0x09], vec![]];
    let flood = |intake: &mut StreamIntake| {
        for _ in 0..3 {
            for f in junk() {
                assert_eq!(intake.on_data(f), Ok(()));
            }
        }
        // Far more than an intake may hold.
        for _ in 0..20 {
            assert_eq!(intake.on_data(bytes(60_000)), Ok(()));
        }
    };
    let mut intake = StreamIntake::new(true);
    intake.on_data(reset.clone()).unwrap();
    flood(&mut intake);
    assert_eq!(intake.error(), Some(StreamError::Busy));
    assert_eq!(attach(&mut intake).err(), Some(StreamError::Busy));

    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    next(&mut s);
    intake.on_data(reset.clone()).unwrap();
    // Neither the frames before the next drain nor those after it.
    for _ in 0..2 {
        flood(&mut intake);
        assert_eq!(intake.drain(&mut s), Ok(()));
        assert_eq!(s.error(), Some(StreamError::Busy));
    }
}

#[test]
fn intake_drops_what_follows_a_reset_after_the_end() {
    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    next(&mut s);
    s.shutdown_write();
    next(&mut s);
    for f in [ack(1), FIN.to_vec()] {
        intake.on_data(f).unwrap();
    }
    intake.drain(&mut s).unwrap();
    assert_eq!(next(&mut s), Some(ack(1)));
    assert!(s.is_done());
    intake.on_data(vec![0x05, 0, 1]).unwrap();
    for _ in 0..2 {
        intake.on_data(bytes(1)).unwrap();
        assert_eq!(intake.drain(&mut s), Ok(()));
        assert!(s.is_done() && s.error().is_none());
    }
}

#[test]
fn intake_keeps_nothing_for_a_stream_that_failed() {
    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    s.fail(StreamError::Denied);
    intake.drain(&mut s).unwrap();
    for _ in 0..20 {
        assert_eq!(intake.on_data(bytes(32_000)), Ok(()));
    }
}

#[test]
fn a_config_for_a_policy_always_fits_one_record() {
    let policy = |b: &[usize]| PaddingPolicy::with_buckets(b.to_vec(), true).unwrap();
    for (policy, want) in [
        (PaddingPolicy::disabled(), MAX_STREAM_CHUNK),
        (PaddingPolicy::v2_default(), MAX_STREAM_CHUNK),
        (policy(&[256, 32_768]), MAX_STREAM_CHUNK),
        (policy(&[256, 32_767]), MAX_STREAM_CHUNK - 1),
        (policy(&[256, 1_024]), 1_019),
        (policy(&[13]), 8),
    ] {
        let cfg = ByteStreamConfig::for_padding(&policy);
        assert_eq!(cfg.max_chunk, want);
        assert_eq!(cfg.window, ByteStreamConfig::default().window);
        ByteStream::new(cfg).unwrap();
        if policy.is_enabled() {
            for frame in [bytes(want), ack(1), open(W)] {
                pad_inner_frame(InnerFrameType::Data, &frame, &policy).unwrap();
            }
        }
    }
    // An ACK does not fit: no stream at all rather than one that stalls.
    for largest in [4, 5, 12] {
        let cfg = ByteStreamConfig::for_padding(&policy(&[largest]));
        assert_eq!(
            ByteStream::new(cfg).err(),
            Some(StreamError::InvalidConfig("max_chunk"))
        );
    }
}

#[test]
fn intake_of_a_message_session_has_no_stream() {
    let mut quiet = StreamIntake::new(false);
    quiet.disconnect(StreamError::Reset);
    quiet.fail(StreamError::PeerRevoked);
    assert_eq!(quiet.error(), None);
    let mut intake = StreamIntake::new(false);
    assert!(!intake.is_stream());
    assert_eq!(attach(&mut intake).err(), Some(StreamError::NotNegotiated));
    assert_eq!(intake.on_data(open(W)), Err(StreamError::NotNegotiated));
}

#[test]
fn intake_drain_applies_payloads_before_the_end() {
    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    next(&mut s);
    intake.on_data(bytes(4)).unwrap();
    intake.on_data(FIN.to_vec()).unwrap();
    intake.disconnect(StreamError::Reset);
    intake.drain(&mut s).unwrap();
    let (data, end) = read_all(&mut s);
    assert_eq!((data.len(), end), (4, Ok(ReadOutcome::Eof)));

    let mut intake = StreamIntake::new(true);
    intake.on_data(open(W)).unwrap();
    let mut s = attach(&mut intake).unwrap();
    next(&mut s);
    intake.on_data(bytes(4)).unwrap();
    intake.on_data(ack(9)).unwrap();
    intake.on_data(bytes(4)).unwrap();
    assert!(protocol(intake.drain(&mut s)));
    assert_eq!(s.error(), Some(StreamError::Protocol("invalid ACK")));
}

/// xorshift64*: deterministic, so a failing seed reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// One endpoint and what the test knows about it from the outside.
struct Side {
    s: ByteStream,
    window: usize,
    /// `min(peer window, own cap)`: the most this side may have unacknowledged.
    credit: usize,
    total: usize,
    written: usize,
    read: usize,
    data_out: usize,
    data_in: usize,
    acked: usize,
    eof: bool,
    /// Frames sent and not delivered yet.
    wire: VecDeque<Vec<u8>>,
}

fn pattern(i: usize) -> u8 {
    (i ^ (i >> 8) ^ (i >> 16)) as u8
}

impl Side {
    fn new(window: u32, cap: u32, peer_window: u32, total: usize) -> Self {
        Self {
            s: ByteStream::new(cfg(window, cap)).unwrap(),
            window: window as usize,
            credit: peer_window.min(cap) as usize,
            total,
            written: 0,
            read: 0,
            data_out: 0,
            data_in: 0,
            acked: 0,
            eof: false,
            wire: VecDeque::new(),
        }
    }

    fn write(&mut self, max: usize) -> bool {
        let n = max.min(self.total - self.written);
        let data: Vec<u8> = (self.written..self.written + n).map(pattern).collect();
        let took = self.s.write(&data).unwrap();
        self.written += took;
        if self.written == self.total {
            self.s.shutdown_write();
            // Only write once more would fail now, so the caller stops here.
        }
        took > 0
    }

    fn send(&mut self) -> bool {
        let Some(f) = next(&mut self.s) else {
            return false;
        };
        if f[0] == 0x02 {
            self.data_out += f.len() - 1;
            assert!(f.len() <= MAX_STREAM_CHUNK + 1);
        }
        assert!(self.data_out - self.acked <= self.credit, "over the window");
        self.wire.push_back(f);
        true
    }

    fn deliver_from(&mut self, peer: &mut Self) -> bool {
        let Some(f) = peer.wire.pop_front() else {
            return false;
        };
        match f[0] {
            0x02 => self.data_in += f.len() - 1,
            0x03 => {
                let seq = u64::from_be_bytes(f[1..].try_into().unwrap()) as usize;
                self.acked = seq.min(self.total);
            }
            _ => {}
        }
        self.s.on_payload(&f).unwrap();
        assert!(self.data_in - self.read <= self.window, "over the buffer");
        true
    }

    fn read(&mut self, max: usize) -> bool {
        let mut buf = vec![0; max];
        match self.s.read(&mut buf).unwrap() {
            ReadOutcome::Data(n) => {
                for (i, b) in buf[..n].iter().enumerate() {
                    assert_eq!(*b, pattern(self.read + i), "byte {}", self.read + i);
                }
                self.read += n;
                n > 0
            }
            ReadOutcome::Pending => false,
            ReadOutcome::Eof => {
                self.eof = true;
                false
            }
        }
    }

    fn can_write(&self) -> bool {
        self.written < self.total
    }
}

#[test]
fn random_schedules_lose_nothing_and_never_stall() {
    const WINDOWS: [u32; 5] = [W, W + 1, 100_003, 262_144, 1_048_576];
    // Every cap here is below a quarter of the largest window, except the last two.
    const CAPS: [u32; 5] = [W, W + 7, 131_072, 1_048_576, MAX_STREAM_WINDOW];
    const SIZES: [usize; 6] = [1, 17, 1_000, 16_384, 40_000, 300_000];
    for seed in 1..=60u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let (wa, wb) = (rng.pick(&WINDOWS), rng.pick(&WINDOWS));
        let (ca, cb) = (rng.pick(&CAPS), rng.pick(&CAPS));
        let (ta, tb) = (rng.below(1_500_000), rng.below(3) * rng.below(700_000));
        let mut sides = [Side::new(wa, ca, wb, ta), Side::new(wb, cb, wa, tb)];
        if tb == 0 {
            sides[1].s.shutdown_write();
        }
        if ta == 0 {
            sides[0].s.shutdown_write();
        }
        // Each side reads and writes in its own size class, or in mixed ones.
        let fixed: [Option<usize>; 4] =
            std::array::from_fn(|_| (rng.below(2) == 0).then(|| rng.pick(&SIZES)));
        for _ in 0..rng.below(6_000) {
            let i = rng.below(2);
            let [a, b] = &mut sides;
            let (me, peer) = if i == 0 { (a, b) } else { (b, a) };
            match rng.below(4) {
                0 if me.can_write() => {
                    let max = fixed[i].unwrap_or_else(|| rng.pick(&SIZES));
                    me.write(max);
                }
                1 => {
                    me.send();
                }
                2 => {
                    me.deliver_from(peer);
                }
                _ => {
                    let max = fixed[2 + i].unwrap_or_else(|| rng.pick(&SIZES));
                    me.read(max);
                }
            }
        }
        // From any state, a fair schedule finishes: one step of each kind per side and round.
        let mut idle = 0;
        while !(sides[0].s.is_done() && sides[1].s.is_done()) {
            let mut moved = false;
            for i in 0..2 {
                let [a, b] = &mut sides;
                let (me, peer) = if i == 0 { (a, b) } else { (b, a) };
                moved |= me.can_write() && me.write(fixed[i].unwrap_or(40_000).max(500));
                moved |= me.send();
                moved |= me.deliver_from(peer);
                moved |= me.read(fixed[2 + i].unwrap_or(40_000).max(500));
            }
            idle = if moved { 0 } else { idle + 1 };
            assert!(idle < 3, "seed {seed} stalled: {:?}", sides.map(|s| s.s));
        }
        let [mut a, mut b] = sides;
        a.read(1);
        b.read(1);
        assert!(a.eof && b.eof, "seed {seed}");
        assert_eq!((a.read, b.read), (tb, ta), "seed {seed}");
        assert_eq!((a.written, b.written), (ta, tb), "seed {seed}");
    }
}

#[test]
fn a_cap_far_below_the_window_does_not_stall_a_ping_pong_reader() {
    let mut a = Side::new(W, W, MAX_STREAM_WINDOW, 2_000_000);
    let mut b = Side::new(MAX_STREAM_WINDOW, W, W, 0);
    b.s.shutdown_write();
    let mut rounds = 0;
    while !(a.s.is_done() && b.s.is_done()) {
        while a.can_write() && a.write(100_000) {}
        while a.send() {}
        while b.deliver_from(&mut a) {}
        while b.read(3_000) {}
        while b.send() {}
        while a.deliver_from(&mut b) {}
        rounds += 1;
        assert!(rounds < 200, "stalled: {:?} {:?}", a.s, b.s);
    }
    assert_eq!(b.read, 2_000_000);
}

#[test]
fn hostile_payloads_never_panic() {
    let mut rng = Rng(0xDEAD_BEEF);
    for _ in 0..20_000 {
        let mut s = ByteStream::new(cfg(W, W)).unwrap();
        let mut intake = StreamIntake::new(true);
        if rng.below(4) > 0 {
            next(&mut s);
            s.on_payload(&open(W)).unwrap();
        }
        for _ in 0..rng.below(12) {
            let len = rng.pick(&[0, 1, 2, 3, 5, 9, 10, 300]);
            let mut p: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if let Some(tag) = p.first_mut() {
                *tag = rng.below(7) as u8;
            }
            let _ = s.on_payload(&p);
            let _ = intake.on_data(p);
            match rng.below(6) {
                0 => {
                    let _ = s.write(&[1; 50]);
                }
                1 => {
                    let _ = s.read(&mut [0; 40]);
                }
                2 => s.shutdown_write(),
                3 => s.discard_reads(),
                4 => s.reset(ResetCode::Cancelled),
                _ => {
                    next(&mut s);
                }
            }
        }
    }
}
