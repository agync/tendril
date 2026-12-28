//! Sans-I/O flow-controlled byte stream over `0x01 DATA` (`spec/wire-v1.md` Section 5.5).
//!
//! [`ByteStream`] is the state machine of one stream. [`StreamIntake`] is the receive side a
//! session owns: it holds what arrives before the application attaches, then hands payloads to
//! the stream. Neither has a clock, a roster, a lock or I/O. A length named by the peer never
//! drives an allocation: buffers grow only by bytes that arrived inside the granted window.

use std::collections::VecDeque;
use std::fmt;
use std::io;

use thiserror::Error;

use crate::error::{CoreError, RefusalReason};
use crate::session::{SessionCloseCode, SessionRole};
use crate::v2::PaddingPolicy;
use crate::wire::{MAX_APP_DATA_LEN, MAX_READ_BUFFER_LEN};

/// Smallest receive window a peer may announce in `OPEN`, and the smallest send cap.
pub const MIN_STREAM_WINDOW: u32 = 65_536;

/// Largest receive window a peer may announce in `OPEN`, and the largest send cap.
pub const MAX_STREAM_WINDOW: u32 = 16_777_216;

/// Default receive window (1 MiB).
pub const DEFAULT_STREAM_WINDOW: u32 = 1_048_576;

/// Most data bytes one `BYTES` frame carries: `4 + 1 + 32763` fills the Wire v2 32768 bucket.
pub const MAX_STREAM_CHUNK: usize = 32_763;

/// Bytes [`ByteStream::write`] accepts before the peer's credit lets them leave.
pub const STREAM_SEND_BUFFER: usize = 262_144;

/// Unacknowledged bytes that trigger an `ACK` once the receive buffer is empty.
const ACK_WHEN_EMPTY: u64 = 16_384;

/// Bytes a Wire v2 `0x09 PADDED` envelope puts before the payload.
const PADDED_HEADER: usize = 4;

/// Length of the longest stream frame that carries no data.
const ACK_FRAME_LEN: usize = 9;

const FRAME_OPEN: u8 = 0x01;
const FRAME_BYTES: u8 = 0x02;
const FRAME_ACK: u8 = 0x03;
const FRAME_FIN: u8 = 0x04;
const FRAME_RESET: u8 = 0x05;

/// Why a stream did not open or ended early. The first cause wins and stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StreamError {
    #[error("the peer did not offer a stream")]
    Unsupported,
    #[error("the session did not negotiate a stream")]
    NotNegotiated,
    #[error("the session already has a stream")]
    AlreadyOpen,
    #[error("application messages are not available on a stream session")]
    StreamSession,
    #[error("invalid stream option: {0}")]
    InvalidConfig(&'static str),
    #[error("the peer did not open the stream in time")]
    OpenTimeout,
    #[error("the stream is not permitted")]
    Denied,
    #[error("the peer is at its stream limit")]
    Busy,
    #[error("the stream ended early")]
    Reset,
    #[error("the stream timed out")]
    Timeout,
    #[error("the stream is closed")]
    Closed,
    #[error("stream protocol violation: {0}")]
    Protocol(&'static str),
    #[error("the peer is revoked on this device")]
    PeerRevoked,
    #[error("the host refused this device: {0}")]
    Refused(RefusalReason),
}

impl StreamError {
    /// The stable machine code of this error.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unsupported => "stream_unsupported",
            Self::NotNegotiated => "stream_not_negotiated",
            Self::AlreadyOpen => "stream_already_open",
            Self::StreamSession => "stream_session",
            Self::InvalidConfig(_) => "stream_invalid_config",
            Self::OpenTimeout => "stream_open_timeout",
            Self::Denied => "stream_denied",
            Self::Busy => "stream_busy",
            Self::Reset => "stream_reset",
            Self::Timeout => "stream_timeout",
            Self::Closed => "stream_closed",
            Self::Protocol(_) => "stream_protocol",
            Self::PeerRevoked => "peer_revoked",
            Self::Refused(reason) => reason.code(),
        }
    }

    /// The [`io::ErrorKind`] an `AsyncRead` or `AsyncWrite` reports for this error.
    #[must_use]
    pub const fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::Unsupported => io::ErrorKind::Unsupported,
            Self::NotNegotiated | Self::StreamSession | Self::InvalidConfig(_) => {
                io::ErrorKind::InvalidInput
            }
            Self::AlreadyOpen => io::ErrorKind::AlreadyExists,
            Self::OpenTimeout | Self::Timeout => io::ErrorKind::TimedOut,
            Self::Denied | Self::PeerRevoked | Self::Refused(_) => io::ErrorKind::PermissionDenied,
            Self::Busy => io::ErrorKind::ConnectionRefused,
            Self::Reset => io::ErrorKind::ConnectionReset,
            Self::Closed => io::ErrorKind::BrokenPipe,
            Self::Protocol(_) => io::ErrorKind::InvalidData,
        }
    }

    /// `true` when a new connection may succeed without a change by the user or the operator.
    ///
    /// [`Self::Busy`] needs a backoff. A pending refusal is not retryable: ask the user.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::OpenTimeout | Self::Busy | Self::Reset | Self::Timeout
        )
    }

    /// The cause a received `0x07 CLOSE` gives a stream that is not done, by the local `role`.
    ///
    /// Only an initiator reads a refusal code as a refusal (`spec/wire-v1.md` Section 5.4.1).
    #[must_use]
    pub const fn from_close(code: u16, role: SessionRole) -> Self {
        match code {
            SessionCloseCode::PROTOCOL_ERROR => Self::Protocol("the peer reported a violation"),
            SessionCloseCode::POLICY_VIOLATION => Self::Denied,
            _ => match (role, RefusalReason::from_close_code(code)) {
                (SessionRole::Initiator, Some(reason)) => Self::Refused(reason),
                _ => Self::Reset,
            },
        }
    }
}

/// Reason carried by a `RESET` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ResetCode {
    Cancelled = 1,
    CapabilityDenied = 2,
    Internal = 3,
    Busy = 4,
}

impl ResetCode {
    /// Maps a received code; an unknown code reads as [`Self::Internal`].
    #[must_use]
    pub const fn from_wire(code: u16) -> Self {
        match code {
            1 => Self::Cancelled,
            2 => Self::CapabilityDenied,
            4 => Self::Busy,
            _ => Self::Internal,
        }
    }

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The local cause when the peer sent this code.
    #[must_use]
    pub const fn received(self) -> StreamError {
        match self {
            Self::Cancelled | Self::Internal => StreamError::Reset,
            Self::CapabilityDenied => StreamError::Denied,
            Self::Busy => StreamError::Busy,
        }
    }

    const fn sent(self) -> StreamError {
        match self {
            Self::Cancelled | Self::Internal => StreamError::Closed,
            Self::CapabilityDenied => StreamError::Denied,
            Self::Busy => StreamError::Busy,
        }
    }
}

/// One frame inside a `0x01 DATA` payload of a stream session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFrame<'a> {
    Open { window: u32 },
    Bytes(&'a [u8]),
    Ack { seq: u64 },
    Fin,
    Reset(ResetCode),
}

impl<'a> StreamFrame<'a> {
    /// Decodes one payload. Every failure is a violation ([`StreamError::Protocol`]).
    pub fn decode(payload: &'a [u8]) -> Result<Self, StreamError> {
        let (&tag, body) = payload
            .split_first()
            .ok_or(StreamError::Protocol("empty stream frame"))?;
        match tag {
            FRAME_OPEN => {
                let window = u32::from_be_bytes(fixed(body, "OPEN length")?);
                if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&window) {
                    return Err(StreamError::Protocol("OPEN window out of range"));
                }
                Ok(Self::Open { window })
            }
            FRAME_BYTES if body.is_empty() || payload.len() > MAX_APP_DATA_LEN => {
                Err(StreamError::Protocol("BYTES length"))
            }
            FRAME_BYTES => Ok(Self::Bytes(body)),
            FRAME_ACK => Ok(Self::Ack {
                seq: u64::from_be_bytes(fixed(body, "ACK length")?),
            }),
            FRAME_FIN => fixed::<0>(body, "FIN length").map(|_| Self::Fin),
            FRAME_RESET => Ok(Self::Reset(ResetCode::from_wire(u16::from_be_bytes(
                fixed(body, "RESET length")?,
            )))),
            _ => Err(StreamError::Protocol("unknown stream frame type")),
        }
    }

    /// Appends the encoded frame to `out`.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        match self {
            Self::Open { window } => {
                out.push(FRAME_OPEN);
                out.extend_from_slice(&window.to_be_bytes());
            }
            Self::Bytes(data) => {
                out.push(FRAME_BYTES);
                out.extend_from_slice(data);
            }
            Self::Ack { seq } => {
                out.push(FRAME_ACK);
                out.extend_from_slice(&seq.to_be_bytes());
            }
            Self::Fin => out.push(FRAME_FIN),
            Self::Reset(code) => {
                out.push(FRAME_RESET);
                out.extend_from_slice(&code.code().to_be_bytes());
            }
        }
    }
}

fn fixed<const N: usize>(body: &[u8], what: &'static str) -> Result<[u8; N], StreamError> {
    body.try_into().map_err(|_| StreamError::Protocol(what))
}

/// Limits of a [`ByteStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteStreamConfig {
    /// Receive window announced in `OPEN`, [`MIN_STREAM_WINDOW`]`..=`[`MAX_STREAM_WINDOW`].
    pub window: u32,
    /// Cap on unacknowledged data whatever window the peer announces, same bounds.
    pub max_send_window: u32,
    /// Most data bytes per `BYTES` frame, `1..=`[`MAX_STREAM_CHUNK`]. A frame that no padding
    /// bucket fits cannot be sealed: [`Self::for_padding`] picks a value that always can.
    pub max_chunk: usize,
}

impl ByteStreamConfig {
    /// The defaults, with `max_chunk` limited to what one record under `policy` carries. Wire v1
    /// does not pad: use [`Self::default`].
    ///
    /// [`ByteStream::new`] refuses the result when the largest bucket cannot hold an `ACK`.
    #[must_use]
    pub fn for_padding(policy: &PaddingPolicy) -> Self {
        let mut cfg = Self::default();
        if policy.is_enabled() {
            let largest = policy.buckets().last().copied().unwrap_or(0);
            cfg.max_chunk = if largest < PADDED_HEADER + ACK_FRAME_LEN {
                0
            } else {
                MAX_STREAM_CHUNK.min(largest - PADDED_HEADER - 1)
            };
        }
        cfg
    }
}

impl Default for ByteStreamConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_STREAM_WINDOW,
            max_send_window: MAX_STREAM_WINDOW,
            max_chunk: MAX_STREAM_CHUNK,
        }
    }
}

/// Result of [`ByteStream::read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// Bytes copied into the buffer; 0 only when the buffer is empty.
    Data(usize),
    /// Nothing to read yet.
    Pending,
    /// The peer finished its side and every byte was read.
    Eof,
}

/// State machine of one full-duplex, half-closable byte stream.
///
/// The driver feeds received payloads to [`Self::on_payload`] and sends what
/// [`Self::poll_transmit`] yields, in order and exactly once. Creating the stream queues `OPEN`.
pub struct ByteStream {
    cfg: ByteStreamConfig,
    open_sent: bool,
    peer_window: Option<u32>,

    send_buf: VecDeque<u8>,
    data_sent: u64,
    send_shut: bool,
    fin_sent: bool,
    acked: u64,

    recv_buf: VecDeque<u8>,
    received: u64,
    fin_received: bool,
    ack_sent: u64,
    discard: bool,

    failed: Option<StreamError>,
    /// The connection ended after the peer's `FIN`: buffered input stays readable.
    drain: bool,
    /// No further frame may be sent.
    mute: bool,
    reset: Option<ResetCode>,
}

impl fmt::Debug for ByteStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteStream")
            .field("open", &self.is_open())
            .field("data_sent", &self.data_sent)
            .field("acked", &self.acked)
            .field("received", &self.received)
            .field("send_buffered", &self.send_buf.len())
            .field("recv_buffered", &self.recv_buf.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl ByteStream {
    /// Creates a stream whose first frame is `OPEN`.
    pub fn new(cfg: ByteStreamConfig) -> Result<Self, StreamError> {
        let bounds = MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW;
        if !bounds.contains(&cfg.window) {
            return Err(StreamError::InvalidConfig("window"));
        }
        if !bounds.contains(&cfg.max_send_window) {
            return Err(StreamError::InvalidConfig("max_send_window"));
        }
        if !(1..=MAX_STREAM_CHUNK).contains(&cfg.max_chunk) {
            return Err(StreamError::InvalidConfig("max_chunk"));
        }
        Ok(Self {
            cfg,
            open_sent: false,
            peer_window: None,
            send_buf: VecDeque::new(),
            data_sent: 0,
            send_shut: false,
            fin_sent: false,
            acked: 0,
            recv_buf: VecDeque::new(),
            received: 0,
            fin_received: false,
            ack_sent: 0,
            discard: false,
            failed: None,
            drain: false,
            mute: false,
            reset: None,
        })
    }

    /// Applies one received payload. An error is a violation: the caller closes the session with
    /// `1002`. A no-op once the stream has failed.
    ///
    /// After [`Self::is_done`] a `RESET` is ignored and any other frame is a violation that
    /// leaves the clean end in place.
    pub fn on_payload(&mut self, dec: &[u8]) -> Result<(), StreamError> {
        if self.failed.is_some() {
            return Ok(());
        }
        let res = StreamFrame::decode(dec).and_then(|frame| self.on_frame(frame));
        if let Err(err) = res {
            self.fail(err);
        }
        res
    }

    fn on_frame(&mut self, frame: StreamFrame<'_>) -> Result<(), StreamError> {
        match frame {
            StreamFrame::Open { .. } if self.peer_window.is_some() => {
                return Err(StreamError::Protocol("second OPEN"));
            }
            StreamFrame::Open { window } => self.peer_window = Some(window),
            StreamFrame::Reset(code) => {
                self.fail(code.received());
                self.mute = true;
            }
            _ if !self.is_open() => {
                return Err(StreamError::Protocol("stream frame before OPEN"));
            }
            StreamFrame::Bytes(_) if self.fin_received => {
                return Err(StreamError::Protocol("BYTES after FIN"));
            }
            StreamFrame::Bytes(data) => {
                let received = self.received + data.len() as u64;
                if received > self.ack_sent + u64::from(self.cfg.window) {
                    return Err(StreamError::Protocol("data beyond the window"));
                }
                self.received = received;
                if !self.discard {
                    append(&mut self.recv_buf, data, self.cfg.window as usize);
                }
            }
            StreamFrame::Ack { seq } => {
                if seq <= self.acked || seq > self.data_sent + u64::from(self.fin_sent) {
                    return Err(StreamError::Protocol("invalid ACK"));
                }
                self.acked = seq;
            }
            StreamFrame::Fin if self.fin_received => {
                return Err(StreamError::Protocol("second FIN"));
            }
            StreamFrame::Fin => self.fin_received = true,
        }
        Ok(())
    }

    /// Replaces `out` with the next frame to send and returns `true`, or returns `false`.
    ///
    /// Order: `RESET`, `OPEN`, `ACK`, `BYTES`, then `FIN` once no accepted byte is left. A frame
    /// returned here counts as sent, so it must be written or the transport abandoned.
    pub fn poll_transmit(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.mute {
            return false;
        }
        if let Some(code) = self.reset {
            self.mute = true;
            StreamFrame::Reset(code).encode_into(out);
            return true;
        }
        if self.failed.is_some() {
            return false;
        }
        if !self.open_sent {
            self.open_sent = true;
            StreamFrame::Open {
                window: self.cfg.window,
            }
            .encode_into(out);
            return true;
        }
        if self.ack_due() {
            self.ack_sent = self.consumed();
            StreamFrame::Ack { seq: self.ack_sent }.encode_into(out);
            return true;
        }
        let n = self.sendable();
        if n > 0 {
            out.reserve_exact(1 + n);
            out.push(FRAME_BYTES);
            take_front(&mut self.send_buf, n, |part| out.extend_from_slice(part));
            self.data_sent += n as u64;
            return true;
        }
        if self.fin_due() {
            self.fin_sent = true;
            StreamFrame::Fin.encode_into(out);
            return true;
        }
        false
    }

    /// `true` when [`Self::poll_transmit`] has a frame.
    #[must_use]
    pub fn wants_transmit(&self) -> bool {
        !self.mute
            && (self.reset.is_some()
                || (self.failed.is_none()
                    && (!self.open_sent
                        || self.ack_due()
                        || self.sendable() > 0
                        || self.fin_due())))
    }

    /// Accepts bytes to send, up to the free space of the send buffer; `0` for a non-empty
    /// `data` means the buffer is full.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, StreamError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        if self.send_shut {
            return Err(StreamError::Closed);
        }
        let n = data.len().min(STREAM_SEND_BUFFER - self.send_buf.len());
        append(&mut self.send_buf, &data[..n], STREAM_SEND_BUFFER);
        Ok(n)
    }

    /// Reads buffered bytes. [`ReadOutcome::Eof`] needs an authenticated `FIN`.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<ReadOutcome, StreamError> {
        if let Some(err) = self.failed
            && !self.drain
        {
            return Err(err);
        }
        if self.discard {
            return Err(StreamError::Closed);
        }
        if buf.is_empty() {
            return Ok(ReadOutcome::Data(0));
        }
        let n = buf.len().min(self.recv_buf.len());
        if n == 0 {
            return Ok(if self.fin_received {
                ReadOutcome::Eof
            } else {
                ReadOutcome::Pending
            });
        }
        let mut at = 0;
        take_front(&mut self.recv_buf, n, |part| {
            buf[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        });
        Ok(ReadOutcome::Data(n))
    }

    /// Whether [`Self::read`] would give at least one byte now.
    #[must_use]
    pub fn has_buffered_input(&self) -> bool {
        let readable = !self.discard && (self.failed.is_none() || self.drain);
        readable && !self.recv_buf.is_empty()
    }

    /// Ends the local side: accepted bytes still leave, then `FIN`.
    pub fn shutdown_write(&mut self) {
        self.send_shut = true;
    }

    /// Drops buffered and future input. It still counts as consumed, so the peer can finish.
    pub fn discard_reads(&mut self) {
        self.discard = true;
        self.recv_buf = VecDeque::new();
    }

    /// Ends both directions at once and queues `RESET`, which overtakes everything unsent.
    ///
    /// Without an earlier cause, local calls then fail with [`StreamError::Closed`], or with
    /// [`StreamError::Denied`] or [`StreamError::Busy`] for those codes. After [`Self::fail`]
    /// the first cause stays and only the `RESET` is added. Nothing is queued once the stream is
    /// done, or when the peer reset it, broke the protocol, is revoked or is gone.
    pub fn reset(&mut self, code: ResetCode) {
        self.fail(code.sent());
        if self.failed.is_some() {
            self.drain = false;
            self.recv_buf = VecDeque::new();
            self.reset.get_or_insert(code);
        }
    }

    /// Ends the stream with a local cause (revoke, denied, timeout) and drops all buffers.
    /// A no-op once the stream is done or has failed.
    ///
    /// After [`StreamError::PeerRevoked`] or a violation no frame leaves this stream again.
    pub fn fail(&mut self, err: StreamError) {
        if self.failed.is_none() && !self.is_done() {
            self.end(err, false);
        } else if err == StreamError::PeerRevoked && self.failed.is_some() {
            self.mute = true;
            self.drain = false;
            self.recv_buf = VecDeque::new();
        }
    }

    /// Ends the stream because the connection did: a received `CLOSE`, end of input or a
    /// transport error. Like [`Self::fail`], except that input the peer finished with `FIN`
    /// stays readable to its end. Nothing is sent afterwards.
    pub fn disconnect(&mut self, err: StreamError) {
        if self.failed.is_none() && !self.is_done() {
            self.end(err, self.fin_received);
        }
        self.mute = true;
    }

    fn end(&mut self, err: StreamError, drain: bool) {
        self.failed = Some(err);
        self.drain = drain;
        self.mute = matches!(
            err,
            StreamError::PeerRevoked | StreamError::Protocol(_) | StreamError::Refused(_)
        );
        self.send_buf = VecDeque::new();
        if !drain {
            self.recv_buf = VecDeque::new();
        }
    }

    /// `true` once both `OPEN` frames were exchanged.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open_sent && self.peer_window.is_some()
    }

    /// `true` after a clean end in both directions: the peer acknowledged our `FIN`, and
    /// [`Self::poll_transmit`] returned the `ACK` of its `FIN`.
    ///
    /// That `ACK` may not be sealed yet. Only the task that seals frames may close the session on
    /// this, after it wrote the frame: a close from another task can overtake the `ACK`, and the
    /// peer then reports a cut stream.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.failed.is_none()
            && self.fin_sent
            && self.acked > self.data_sent
            && self.ack_sent > self.received
    }

    /// The first cause of an early end, if any.
    #[must_use]
    pub const fn error(&self) -> Option<StreamError> {
        self.failed
    }

    /// Position consumed so far: data bytes, plus 1 once `FIN` is consumed.
    fn consumed(&self) -> u64 {
        let fin = self.fin_received && self.recv_buf.is_empty();
        self.received - self.recv_buf.len() as u64 + u64::from(fin)
    }

    fn ack_due(&self) -> bool {
        let consumed = self.consumed();
        let unacked = consumed - self.ack_sent;
        unacked >= u64::from(self.cfg.window / 4)
            || (self.recv_buf.is_empty() && unacked >= ACK_WHEN_EMPTY)
            || (consumed > self.received && unacked > 0)
    }

    /// Data bytes the next `BYTES` frame may carry.
    fn sendable(&self) -> usize {
        let Some(peer_window) = self.peer_window else {
            return 0;
        };
        let window = u64::from(peer_window.min(self.cfg.max_send_window));
        let in_flight = self.data_sent - self.acked.min(self.data_sent);
        let credit = usize::try_from(window.saturating_sub(in_flight)).unwrap_or(usize::MAX);
        credit.min(self.send_buf.len()).min(self.cfg.max_chunk)
    }

    fn fin_due(&self) -> bool {
        self.send_shut && !self.fin_sent && self.send_buf.is_empty() && self.peer_window.is_some()
    }
}

/// Appends `data`, doubling the capacity but never past `limit`.
fn append(buf: &mut VecDeque<u8>, data: &[u8], limit: usize) {
    let need = buf.len() + data.len();
    if need > buf.capacity() {
        let target = (buf.capacity() * 2).min(limit).max(need);
        buf.reserve_exact(target - buf.len());
    }
    buf.extend(data);
}

fn take_front(buf: &mut VecDeque<u8>, n: usize, mut sink: impl FnMut(&[u8])) {
    let (a, b) = buf.as_slices();
    let from_a = n.min(a.len());
    sink(&a[..from_a]);
    sink(&b[..n - from_a]);
    buf.drain(..n);
}

enum IntakeState {
    Message,
    Waiting { open: bool },
    Attached,
}

/// Receive side of the stream a session owns, on Wire v1 and v2.
///
/// Before the application attaches it holds one `OPEN`, one `RESET` or both; anything else is a
/// violation, because no credit was granted. Afterwards payloads queue until [`Self::drain`].
/// Nothing that follows a `RESET`, received or sent, or another recorded end is read or kept.
pub struct StreamIntake {
    state: IntakeState,
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    /// First cause of an early end, and whether it was the connection that ended.
    end: Option<(StreamError, bool)>,
    /// Later payloads are dropped: a `RESET` passed in either direction or the stream failed.
    over: bool,
}

impl fmt::Debug for StreamIntake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamIntake")
            .field("is_stream", &self.is_stream())
            .field("queued", &self.queued)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl StreamIntake {
    /// Creates the intake of a session that negotiated `stream/v1`, or of a message session.
    #[must_use]
    pub const fn new(stream_mode: bool) -> Self {
        Self {
            state: if stream_mode {
                IntakeState::Waiting { open: false }
            } else {
                IntakeState::Message
            },
            queue: VecDeque::new(),
            queued: 0,
            end: None,
            over: false,
        }
    }

    /// `true` when every `0x01 DATA` payload of the session is a stream frame.
    #[must_use]
    pub const fn is_stream(&self) -> bool {
        !matches!(self.state, IntakeState::Message)
    }

    /// Takes one `0x01 DATA` payload. An error is a violation: request
    /// [`StreamClose::violation`](crate::session::StreamClose::violation).
    pub fn on_data(&mut self, payload: Vec<u8>) -> Result<(), StreamError> {
        let res = self.accept(payload);
        if let Err(err) = res {
            self.fail(err);
        }
        res
    }

    fn accept(&mut self, payload: Vec<u8>) -> Result<(), StreamError> {
        match self.state {
            IntakeState::Message => return Err(StreamError::NotNegotiated),
            _ if self.end.is_some() || self.over => return Ok(()),
            IntakeState::Attached => {
                self.over = matches!(StreamFrame::decode(&payload), Ok(StreamFrame::Reset(_)));
            }
            IntakeState::Waiting { open } => match StreamFrame::decode(&payload)? {
                StreamFrame::Open { .. } if !open => {
                    self.state = IntakeState::Waiting { open: true };
                }
                StreamFrame::Open { .. } => return Err(StreamError::Protocol("second OPEN")),
                StreamFrame::Reset(code) => {
                    self.end = Some((code.received(), true));
                    return Ok(());
                }
                _ => return Err(StreamError::Protocol("stream frame before OPEN")),
            },
        }
        self.queued += payload.len().max(1);
        if self.queued > MAX_READ_BUFFER_LEN {
            return Err(StreamError::Protocol("stream input not drained"));
        }
        self.queue.push_back(payload);
        Ok(())
    }

    /// The recorded end of the stream, if any: why it is over before or without an attach.
    #[must_use]
    pub fn error(&self) -> Option<StreamError> {
        self.end.map(|(err, _)| err)
    }

    /// Records a local end (revoke, violation, local close). The first cause stays. A no-op on a
    /// message session.
    pub fn fail(&mut self, err: StreamError) {
        self.end_with(err, false);
    }

    /// Records the end of the connection: a received `CLOSE` ([`StreamError::from_close`]), end
    /// of input or a transport error ([`StreamError::Reset`]). The first cause stays. A no-op on
    /// a message session.
    pub fn disconnect(&mut self, err: StreamError) {
        self.end_with(err, true);
    }

    fn end_with(&mut self, err: StreamError, disconnected: bool) {
        if self.is_stream() {
            self.end.get_or_insert((err, disconnected));
        }
    }

    /// Records that this side sent `RESET`: what the peer sends from now on is dropped.
    pub(crate) fn reset_sent(&mut self, code: ResetCode) {
        if matches!(self.state, IntakeState::Waiting { .. }) {
            self.fail(code.sent());
        }
        self.over = true;
        self.queue.clear();
        self.queued = 0;
    }

    /// Records that the session closed itself with `err`, so the stream reports why.
    pub fn session_failed(&mut self, err: &CoreError) {
        match err {
            CoreError::PeerRevoked(_)
            | CoreError::PeerPending(_)
            | CoreError::PeerNotFound(_)
            | CoreError::IncompletePin(_) => self.fail(StreamError::PeerRevoked),
            CoreError::GrantDenied(_) | CoreError::DelegationDenied(_) => {
                self.fail(StreamError::Denied);
            }
            // A tampered or truncated record is a broken path, not a broken peer.
            CoreError::Noise(_)
            | CoreError::TruncatedFrame { .. }
            | CoreError::SessionClosed { .. } => self.disconnect(StreamError::Reset),
            _ => self.fail(StreamError::Protocol("invalid session frame")),
        }
    }

    /// Connects `stream` and gives it a held `OPEN`. Call it once every other check of the open
    /// has passed.
    ///
    /// Fails with [`StreamError::NotNegotiated`] on a message session, with
    /// [`StreamError::AlreadyOpen`] the second time or for a `stream` that already met a peer,
    /// and with the held `RESET` or the recorded end when the stream was over before it was
    /// opened. None of these is a new violation.
    pub fn attach(&mut self, stream: &mut ByteStream) -> Result<(), StreamError> {
        match self.state {
            IntakeState::Message => return Err(StreamError::NotNegotiated),
            IntakeState::Attached => return Err(StreamError::AlreadyOpen),
            IntakeState::Waiting { .. } if stream.peer_window.is_some() => {
                return Err(StreamError::AlreadyOpen);
            }
            IntakeState::Waiting { .. } => {}
        }
        if let Some((err, _)) = self.end {
            return Err(err);
        }
        self.state = IntakeState::Attached;
        self.drain(stream)
    }

    /// Moves queued payloads, then a recorded end, into the attached `stream`. Call it after
    /// every feed and at the end of input.
    ///
    /// [`StreamError::Protocol`] is a violation: `stream` has failed and the session must close
    /// with [`StreamClose::violation`](crate::session::StreamClose::violation).
    /// [`SessionMachine::drain_stream`](crate::session::SessionMachine::drain_stream) and
    /// [`SealedSession::drain_stream`](crate::v2::SealedSession::drain_stream) request that close.
    pub fn drain(&mut self, stream: &mut ByteStream) -> Result<(), StreamError> {
        if !matches!(self.state, IntakeState::Attached) {
            return Err(StreamError::NotNegotiated);
        }
        self.queued = 0;
        let mut res = Ok(());
        for payload in self.queue.drain(..) {
            if res.is_ok() {
                res = stream.on_payload(&payload);
            }
        }
        match self.end {
            Some((err, true)) => stream.disconnect(err),
            Some((err, false)) => stream.fail(err),
            None => {}
        }
        if let Err(err) = res {
            self.fail(err);
        }
        self.over |= stream.error().is_some();
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_pair(window: u32) -> (ByteStream, ByteStream) {
        let cfg = ByteStreamConfig {
            window,
            ..ByteStreamConfig::default()
        };
        let (mut a, mut b) = (ByteStream::new(cfg).unwrap(), ByteStream::new(cfg).unwrap());
        let mut frame = Vec::new();
        assert!(a.poll_transmit(&mut frame));
        b.on_payload(&frame).unwrap();
        assert!(b.poll_transmit(&mut frame));
        a.on_payload(&frame).unwrap();
        (a, b)
    }

    #[test]
    fn buffers_never_grow_past_their_limits() {
        let window = MIN_STREAM_WINDOW + 4_321;
        let (mut a, mut b) = open_pair(window);
        let mut frame = Vec::new();
        let chunk = [7u8; 777];
        loop {
            while a.write(&chunk).unwrap() > 0 {
                assert!(a.send_buf.capacity() <= STREAM_SEND_BUFFER);
            }
            if !a.poll_transmit(&mut frame) {
                break;
            }
            b.on_payload(&frame).unwrap();
            assert!(b.recv_buf.capacity() <= window as usize);
        }
        assert_eq!(b.recv_buf.len(), window as usize);
        assert_eq!(a.send_buf.len(), STREAM_SEND_BUFFER);
    }

    #[test]
    fn one_byte_frames_do_not_grow_the_buffer_past_the_window() {
        let (_, mut b) = open_pair(MIN_STREAM_WINDOW);
        for _ in 0..MIN_STREAM_WINDOW {
            b.on_payload(&[FRAME_BYTES, 1]).unwrap();
        }
        assert!(b.recv_buf.capacity() <= MIN_STREAM_WINDOW as usize);
        assert_eq!(
            b.on_payload(&[FRAME_BYTES, 1]),
            Err(StreamError::Protocol("data beyond the window"))
        );
        assert_eq!(b.recv_buf.capacity(), 0, "a failed stream keeps no input");
    }

    #[test]
    fn an_undrained_intake_is_bounded() {
        let mut intake = StreamIntake::new(true);
        intake.on_data(vec![FRAME_OPEN, 0, 1, 0, 0]).unwrap();
        let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();
        intake.attach(&mut stream).unwrap();
        let payload = vec![FRAME_BYTES; 32_764];
        let mut taken = 0;
        while intake.on_data(payload.clone()).is_ok() {
            taken += payload.len();
        }
        assert!(taken <= MAX_READ_BUFFER_LEN);
    }
}
