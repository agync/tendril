//! `AsyncRead + AsyncWrite` byte stream adapter over authorized group v2 `0x01 DATA` frames.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tendril_core::v2::MAX_PADDED_PAYLOAD_LEN;
use tendril_core::{MAX_APP_DATA_LEN, MAX_TRANSPORT_PLAINTEXT};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::timeout;

use super::CLOSE_GRACE;
use super::v2_pool::{InnerV2, LinkV2, SourceV2, StreamLook, WriteAuthorityV2};
use crate::error::RuntimeError;
use crate::hand_out::{Key, POOL_CLOSED, RETRY};

/// Default bounded inbound byte queue capacity for [`TendrilStream`].
pub const DEFAULT_STREAM_READ_QUEUE_BYTES: usize = 512 * 1024;

const STREAM_WRITE_QUEUE_FRAMES: usize = 4;

/// Minimum permit charge per queued inbound chunk to bound allocator metadata overhead.
pub(super) const STREAM_READ_CHUNK_OVERHEAD: usize = 64;

const DROP_STATE_RUNNING: u8 = 0;
const DROP_STATE_ABORT: u8 = 1;
const DROP_STATE_WRITER_EXITED: u8 = 2;
const DROP_STATE_CLEAN_SHUTDOWN: u8 = 3;
const DROP_STATE_FAILED: u8 = 4;

pub(super) fn stream_read_chunk_cost(payload_len: usize) -> usize {
    payload_len.max(STREAM_READ_CHUNK_OVERHEAD)
}

/// Configuration for [`TendrilStream`] attachments.
#[derive(Debug, Clone)]
pub struct TendrilStreamConfig {
    /// Maximum buffered inbound plaintext bytes before applying read backpressure.
    pub max_read_queue_bytes: usize,
    /// Optional capability override; `None` defaults to `group.send:<group_id>`.
    pub cap: Option<String>,
}

impl Default for TendrilStreamConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl TendrilStreamConfig {
    /// Creates a config with [`DEFAULT_STREAM_READ_QUEUE_BYTES`] and default capability.
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_read_queue_bytes: DEFAULT_STREAM_READ_QUEUE_BYTES,
            cap: None,
        }
    }

    /// Sets the bounded inbound byte queue size.
    #[must_use]
    pub fn with_max_read_queue_bytes(mut self, bytes: usize) -> Self {
        self.max_read_queue_bytes = bytes;
        self
    }

    /// Sets the outbound authorization capability checked on every write.
    #[must_use]
    pub fn with_cap(mut self, cap: impl Into<String>) -> Self {
        self.cap = Some(cap.into());
        self
    }
}

/// Inbound bytes with the source they came from, which is set when they arrive.
pub(super) struct StreamChunk {
    pub(super) bytes: Vec<u8>,
    pub(super) source: Arc<SourceV2>,
}

/// What a read does with the bytes that are next.
enum ReadVerdict {
    HandOut,
    /// The stored state cannot be read.
    Wait,
    End,
}

pub(super) struct StreamReadAttach {
    pub(super) id: u64,
    pub(super) tx: mpsc::UnboundedSender<StreamChunk>,
    pub(super) budget: Arc<Semaphore>,
    pub(super) local_aborted: Arc<AtomicBool>,
    pub(super) peer_closed_cleanly: Arc<AtomicBool>,
}

impl StreamReadAttach {
    pub(super) fn abort(&self) {
        self.local_aborted.store(true, Ordering::Release);
        self.budget.close();
    }

    pub(super) fn close_cleanly(&self) {
        if !self.local_aborted.load(Ordering::Acquire) {
            self.peer_closed_cleanly.store(true, Ordering::Release);
        }
    }
}

enum WriteCmd {
    Data { seq: u64, payload: Vec<u8> },
    Shutdown { seq: u64 },
}

type ReserveFut = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<WriteCmd>, mpsc::error::SendError<()>>> + Send,
    >,
>;
type FlushFut = Pin<Box<dyn Future<Output = Result<(), watch::error::RecvError>> + Send>>;

fn make_flush_fut(mut rx: watch::Receiver<u64>, target: u64) -> FlushFut {
    Box::pin(async move {
        while *rx.borrow_and_update() < target {
            rx.changed().await?;
        }
        Ok(())
    })
}

/// Authorized full-duplex byte stream multiplexed over a `GroupPoolV2` session's `0x01 DATA`.
///
/// Because Tendril shares one encrypted transport stream without per-frame `WINDOW_UPDATE`
/// credit, pausing reads at `max_read_queue_bytes` backpressures the link reader loop (and any
/// in-band remote control frames behind queued `0x01 DATA`) until the caller drains or the idle
/// timeout expires. Local revocation, manifest expiry, and `close()` still preempt immediately
/// via `link.cancelled()`.
///
/// The bytes read are always a prefix of the bytes written. If the stored manifest does not allow
/// the peer to send, its data waits up to about 11 s for a newer manifest that does, within
/// `max_read_queue_bytes`. After that, or at once if the peer has none, both sides get
/// `ConnectionReset`.
///
/// While the state directory cannot be read, bytes that already arrived stay in the stream and a
/// read waits. It goes on within about 1 s once the directory can be read.
///
/// Read what you need before you close or drop the pool, also from a stream that the peer has
/// finished. After that a read gives no more bytes: if some were left, it fails with
/// `ConnectionReset`. The number of lost bytes comes in an audit event at the next read, not at
/// the close, and it can be too low. A finished stream that was read to its last byte still ends
/// cleanly.
///
/// A root or mesh member sends a newer manifest ahead of the data, and a write or flush then takes
/// longer than the `write_timeout` of the pool. Each record of the manifest has that limit of its
/// own, at most 9 records with the default padding. The pace of group bundles, four in 11 s, can
/// add up to 11 s for every four bundles; one new manifest is one bundle.
///
/// `AsyncWrite::shutdown` performs full-duplex `0x07 CLOSE(1000)` teardown (not a TCP
/// write-half-close), closing the link once queued frames flush.
pub struct TendrilStream {
    inner: Weak<InnerV2>,
    link: Arc<LinkV2>,
    group_id: String,
    attach_id: u64,
    max_chunk_len: usize,
    max_read_queue_bytes: usize,
    rx: mpsc::UnboundedReceiver<StreamChunk>,
    cur: Option<(StreamChunk, usize)>,
    /// The last check by a read, which holds for all that waits from the same source.
    looked: Option<(Key, Arc<SourceV2>)>,
    retry: Option<Pin<Box<tokio::time::Sleep>>>,
    budget: Arc<Semaphore>,
    local_aborted: Arc<AtomicBool>,
    peer_closed_cleanly: Arc<AtomicBool>,
    auth: WriteAuthorityV2,
    write_tx: Option<mpsc::Sender<WriteCmd>>,
    reserve_fut: Option<ReserveFut>,
    completed_rx: watch::Receiver<u64>,
    flush_fut: Option<FlushFut>,
    flush_target: u64,
    submitted_seq: u64,
    shutdown_sent: bool,
    drop_close_state: Arc<AtomicU8>,
    write_err: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
}

pub(super) struct ReservedStreamRead {
    pub(super) attach: Arc<StreamReadAttach>,
    budget_cap: usize,
    rx: mpsc::UnboundedReceiver<StreamChunk>,
    budget: Arc<Semaphore>,
    local_aborted: Arc<AtomicBool>,
    peer_closed_cleanly: Arc<AtomicBool>,
}

impl TendrilStream {
    pub(super) fn reserve_read(attach_id: u64, cfg: &TendrilStreamConfig) -> ReservedStreamRead {
        let budget_cap = cfg
            .max_read_queue_bytes
            .clamp(
                MAX_APP_DATA_LEN.max(STREAM_READ_CHUNK_OVERHEAD),
                Semaphore::MAX_PERMITS,
            )
            .min(u32::MAX as usize);
        let budget = Arc::new(Semaphore::new(budget_cap));
        let (rx_tx, rx) = mpsc::unbounded_channel();
        let local_aborted = Arc::new(AtomicBool::new(false));
        let peer_closed_cleanly = Arc::new(AtomicBool::new(false));
        let attach = Arc::new(StreamReadAttach {
            id: attach_id,
            tx: rx_tx,
            budget: Arc::clone(&budget),
            local_aborted: Arc::clone(&local_aborted),
            peer_closed_cleanly: Arc::clone(&peer_closed_cleanly),
        });
        ReservedStreamRead {
            attach,
            budget_cap,
            rx,
            budget,
            local_aborted,
            peer_closed_cleanly,
        }
    }

    pub(super) fn finish_attached(
        inner: &Arc<InnerV2>,
        link: Arc<LinkV2>,
        group_id: String,
        reserved: ReservedStreamRead,
        auth: WriteAuthorityV2,
        write_timeout: Duration,
        max_chunk_len: usize,
    ) -> Self {
        let attach_id = reserved.attach.id;
        let (write_tx, write_rx) = mpsc::channel(STREAM_WRITE_QUEUE_FRAMES);
        let (completed_tx, completed_rx) = watch::channel(0u64);
        let write_err: Arc<Mutex<Option<(io::ErrorKind, String)>>> = Arc::new(Mutex::new(None));
        let drop_close_state = Arc::new(AtomicU8::new(DROP_STATE_RUNNING));
        let weak_inner = Arc::downgrade(inner);

        let writer_ctx = StreamWriterCtx {
            inner: Weak::clone(&weak_inner),
            link: Arc::clone(&link),
            auth: auth.clone(),
            completed_tx,
            write_err: Arc::clone(&write_err),
            drop_close_state: Arc::clone(&drop_close_state),
            write_timeout,
        };
        let writer_handle = tokio::spawn(run_stream_writer(writer_ctx, write_rx));
        inner.track(writer_handle.abort_handle());

        Self {
            inner: weak_inner,
            link,
            group_id,
            attach_id,
            max_chunk_len,
            max_read_queue_bytes: reserved.budget_cap,
            rx: reserved.rx,
            cur: None,
            looked: None,
            retry: None,
            budget: reserved.budget,
            local_aborted: reserved.local_aborted,
            peer_closed_cleanly: reserved.peer_closed_cleanly,
            auth,
            write_tx: Some(write_tx),
            reserve_fut: None,
            completed_rx,
            flush_fut: None,
            flush_target: 0,
            submitted_seq: 0,
            shutdown_sent: false,
            drop_close_state,
            write_err,
        }
    }

    /// Returns the authenticated peer device ID for this stream.
    #[must_use]
    pub fn peer_device_id(&self) -> &str {
        self.link.peer_device_id()
    }

    /// Returns the group ID bound to this stream.
    #[must_use]
    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    /// Returns the maximum payload bytes sent in one `0x01 DATA` frame.
    #[must_use]
    pub const fn max_chunk_len(&self) -> usize {
        self.max_chunk_len
    }

    /// Returns the effective bounded inbound byte queue capacity.
    #[must_use]
    pub const fn max_read_queue_bytes(&self) -> usize {
        self.max_read_queue_bytes
    }

    pub(super) fn link_id(&self) -> u64 {
        self.link.link_id()
    }

    pub(super) fn is_link_closed(&self) -> bool {
        self.link.is_closed()
    }

    fn stored_write_err(&self) -> Option<io::Error> {
        self.write_err
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(kind, msg)| io::Error::new(*kind, msg.clone()))
    }

    /// Whether the pool is closed or gone while bytes wait. It cannot check them any more, so they are
    /// dropped and the stream ends.
    fn lost_with_its_pool(&mut self) -> bool {
        let pool = self.inner.upgrade();
        if pool.as_ref().is_some_and(|pool| !pool.is_closed()) {
            return false;
        }
        let waiting = self.drop_waiting();
        if waiting == 0 {
            return false;
        }
        if let Some(pool) = pool {
            pool.audit_lost_bytes(&self.link, waiting, POOL_CLOSED);
        }
        true
    }

    /// Ends the stream if bytes wait in it. Returns how many there were, with those that the link
    /// holds back.
    fn drop_waiting(&mut self) -> usize {
        self.rx.close();
        let mut waiting = self.link.give_up_held();
        if let Some((chunk, offset)) = self.cur.take() {
            waiting += chunk.bytes.len() - offset;
        }
        while let Ok(chunk) = self.rx.try_recv() {
            waiting += chunk.bytes.len();
        }
        if waiting > 0 {
            self.local_aborted.store(true, Ordering::Release);
            self.budget.close();
        }
        waiting
    }

    /// Checks the source of `cur` before its bytes are handed out, if anything has changed since
    /// the last check. A refusal ends the stream and drops all that waits.
    fn may_hand_out(&mut self) -> ReadVerdict {
        let Some((chunk, _)) = self.cur.as_ref() else {
            return ReadVerdict::HandOut;
        };
        let Some(inner) = self.inner.upgrade() else {
            self.drop_waiting();
            return ReadVerdict::End;
        };
        inner.ensure_book_watcher();
        inner.look_for_other_writers();
        let key = inner.changes.key();
        let looked = self
            .looked
            .as_ref()
            .is_some_and(|(of, source)| *of == key && Arc::ptr_eq(source, &chunk.source));
        if looked {
            return ReadVerdict::HandOut;
        }
        let reason = match inner.look_at_stream(&chunk.source) {
            StreamLook::Allowed(key) => {
                self.looked = Some((key, Arc::clone(&chunk.source)));
                return ReadVerdict::HandOut;
            }
            StreamLook::Unreadable => return ReadVerdict::Wait,
            StreamLook::Refused(reason) => reason,
        };
        let waiting = self.drop_waiting();
        inner.audit_lost_bytes(&self.link, waiting, &reason);
        if !self.link.is_closed() {
            inner.remove_slot_and_close(&self.link);
        }
        ReadVerdict::End
    }

    fn poll_retry(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let retry = self
            .retry
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(RETRY)));
        ready!(retry.as_mut().poll(cx));
        self.retry = None;
        Poll::Ready(())
    }

    fn poll_reserve(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<mpsc::OwnedPermit<WriteCmd>, io::Error>> {
        if let Some(err) = self.stored_write_err() {
            return Poll::Ready(Err(err));
        }
        if self.reserve_fut.is_none() {
            let Some(tx) = self.write_tx.as_ref().cloned() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "group v2 stream writer closed",
                )));
            };
            self.reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
        }
        let fut = self.reserve_fut.as_mut().expect("initialized above");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                if let Some(err) = self.stored_write_err() {
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                let err = self.stored_write_err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "group v2 stream writer closed")
                });
                Poll::Ready(Err(err))
            }
        }
    }
}

pub(super) fn compute_max_chunk_len(
    wire: u8,
    padding: &tendril_core::v2::PaddingPolicy,
) -> Result<usize, RuntimeError> {
    let max_chunk_len = if wire == 2 && padding.is_enabled() {
        padding
            .buckets()
            .last()
            .copied()
            .unwrap_or(MAX_TRANSPORT_PLAINTEXT)
            .saturating_sub(4)
            .min(MAX_PADDED_PAYLOAD_LEN)
    } else {
        MAX_PADDED_PAYLOAD_LEN
    };
    if max_chunk_len == 0 {
        return Err(RuntimeError::FrameTooLarge { size: 1, max: 0 });
    }
    Ok(max_chunk_len)
}

fn store_err(cell: &Mutex<Option<(io::ErrorKind, String)>>, kind: io::ErrorKind, msg: String) {
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some((kind, msg));
    }
}

struct StreamWriterCtx {
    inner: Weak<InnerV2>,
    link: Arc<LinkV2>,
    auth: WriteAuthorityV2,
    completed_tx: watch::Sender<u64>,
    write_err: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    drop_close_state: Arc<AtomicU8>,
    write_timeout: Duration,
}

async fn run_stream_writer(ctx: StreamWriterCtx, mut write_rx: mpsc::Receiver<WriteCmd>) {
    let StreamWriterCtx {
        inner,
        link,
        auth,
        completed_tx,
        write_err,
        drop_close_state,
        write_timeout,
    } = ctx;
    while let Some(cmd) = write_rx.recv().await {
        if drop_close_state.load(Ordering::Acquire) == DROP_STATE_ABORT {
            break;
        }
        match cmd {
            WriteCmd::Data { seq, payload } => {
                let res = tokio::select! {
                    biased;
                    () = link.cancelled() => {
                        store_err(&write_err, io::ErrorKind::BrokenPipe, "group v2 link closed".to_owned());
                        break;
                    }
                    res = async {
                        if let Some(inner) = inner.upgrade() {
                            inner.tell_manifest(&link).await;
                        }
                        timeout(write_timeout, link.send_data_authorized(&payload, || auth.verify())).await
                    } => res,
                };
                match res {
                    Ok(Ok(())) => {
                        let _ = completed_tx.send(seq);
                    }
                    Ok(Err(err)) if auth.was_denied() => {
                        let kind = if matches!(err, RuntimeError::Closed) {
                            io::ErrorKind::BrokenPipe
                        } else {
                            io::ErrorKind::PermissionDenied
                        };
                        store_err(&write_err, kind, err.to_string());
                        break;
                    }
                    Ok(Err(RuntimeError::Closed)) => {
                        store_err(
                            &write_err,
                            io::ErrorKind::BrokenPipe,
                            "group v2 link closed".to_owned(),
                        );
                        break;
                    }
                    Ok(Err(err)) => {
                        store_err(&write_err, io::ErrorKind::Other, err.to_string());
                        drop_close_state.store(DROP_STATE_FAILED, Ordering::Release);
                        if let Some(inner) = inner.upgrade() {
                            inner.remove_slot_and_close(&link);
                        } else {
                            link.shutdown();
                        }
                        break;
                    }
                    Err(_) => {
                        store_err(
                            &write_err,
                            io::ErrorKind::TimedOut,
                            "group v2 stream write timed out".to_owned(),
                        );
                        drop_close_state.store(DROP_STATE_FAILED, Ordering::Release);
                        if let Some(inner) = inner.upgrade() {
                            inner.remove_slot_and_close(&link);
                        } else {
                            link.shutdown();
                        }
                        break;
                    }
                }
            }
            WriteCmd::Shutdown { seq } => {
                drop_close_state.store(DROP_STATE_CLEAN_SHUTDOWN, Ordering::Release);
                // Do not cancel on link.cancelled() so Drop after poll_shutdown still sends CLOSE(1000).
                // Read before the CLOSE only: the peer's answer to it can close the link.
                let was_closed = link.is_closed();
                let res = timeout(CLOSE_GRACE, link.send_close(1000, "stream shutdown")).await;
                if let Some(inner) = inner.upgrade() {
                    inner.remove_slot_and_shutdown(&link);
                } else {
                    link.shutdown();
                }
                match res {
                    Ok(Ok(())) if !was_closed => {
                        let _ = completed_tx.send(seq);
                    }
                    Ok(Ok(()) | Err(RuntimeError::Closed)) => {
                        store_err(
                            &write_err,
                            io::ErrorKind::BrokenPipe,
                            "group v2 link closed".to_owned(),
                        );
                    }
                    Ok(Err(err)) => {
                        store_err(&write_err, io::ErrorKind::Other, err.to_string());
                    }
                    Err(_) => {
                        store_err(
                            &write_err,
                            io::ErrorKind::TimedOut,
                            "group v2 stream shutdown timed out".to_owned(),
                        );
                    }
                }
                break;
            }
        }
    }
    if let Err(DROP_STATE_ABORT) = drop_close_state.compare_exchange(
        DROP_STATE_RUNNING,
        DROP_STATE_WRITER_EXITED,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        let _ = timeout(CLOSE_GRACE, link.send_close(1001, "stream dropped")).await;
    }
}

impl AsyncRead for TendrilStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.lost_with_its_pool() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "group v2 link closed",
                )));
            }
            if self.local_aborted.load(Ordering::Acquire) {
                let waiting = self.drop_waiting();
                if waiting > 0
                    && let Some(pool) = self.inner.upgrade()
                {
                    pool.audit_lost_bytes(&self.link, waiting, "the link was closed");
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "group v2 link closed",
                )));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match self.may_hand_out() {
                ReadVerdict::HandOut => {}
                ReadVerdict::Wait => {
                    ready!(self.poll_retry(cx));
                    continue;
                }
                ReadVerdict::End => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "group v2 stream peer may no longer send",
                    )));
                }
            }
            if let Some((StreamChunk { bytes: chunk, .. }, offset)) = self.cur.as_mut() {
                let avail = &chunk[*offset..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                *offset += n;
                let done = *offset >= chunk.len();
                let release = if done {
                    let overhead = STREAM_READ_CHUNK_OVERHEAD.saturating_sub(chunk.len());
                    self.cur = None;
                    n + overhead
                } else {
                    n
                };
                if release > 0 {
                    self.budget.add_permits(release);
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(chunk)) => {
                    if !chunk.bytes.is_empty() {
                        self.cur = Some((chunk, 0));
                    }
                }
                Poll::Ready(None) => {
                    if self.local_aborted.load(Ordering::Acquire) {
                        continue;
                    }
                    if !self.peer_closed_cleanly.load(Ordering::Acquire) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "group v2 link closed",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for TendrilStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(err) = self.stored_write_err() {
            return Poll::Ready(Err(err));
        }
        if self.shutdown_sent || self.link.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "group v2 link closed",
            )));
        }
        let permit = match self.poll_reserve(cx) {
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        if self.shutdown_sent || self.link.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "group v2 link closed",
            )));
        }
        if let Err(err) = self.auth.verify() {
            let kind = if matches!(err, RuntimeError::Closed) {
                io::ErrorKind::BrokenPipe
            } else {
                io::ErrorKind::PermissionDenied
            };
            return Poll::Ready(Err(io::Error::new(kind, err.to_string())));
        }
        let n = buf.len().min(self.max_chunk_len);
        self.submitted_seq += 1;
        let seq = self.submitted_seq;
        permit.send(WriteCmd::Data {
            seq,
            payload: buf[..n].to_vec(),
        });
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.stored_write_err() {
            return Poll::Ready(Err(err));
        }
        if *self.completed_rx.borrow() >= self.submitted_seq {
            self.flush_fut = None;
            return Poll::Ready(Ok(()));
        }
        if self.flush_fut.is_none() || self.flush_target != self.submitted_seq {
            self.flush_target = self.submitted_seq;
            self.flush_fut = Some(make_flush_fut(
                self.completed_rx.clone(),
                self.submitted_seq,
            ));
        }
        let fut = self.flush_fut.as_mut().expect("initialized above");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.flush_fut = None;
                if let Some(err) = self.stored_write_err() {
                    Poll::Ready(Err(err))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            Poll::Ready(Err(_)) => {
                self.flush_fut = None;
                if let Some(err) = self.stored_write_err() {
                    Poll::Ready(Err(err))
                } else if *self.completed_rx.borrow() >= self.submitted_seq {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "group v2 stream writer closed",
                    )))
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        if !self.shutdown_sent {
            let permit = match self.poll_reserve(cx) {
                Poll::Ready(Ok(p)) => p,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.submitted_seq += 1;
            let seq = self.submitted_seq;
            permit.send(WriteCmd::Shutdown { seq });
            self.shutdown_sent = true;
            self.write_tx = None;
        }
        self.as_mut().poll_flush(cx)
    }
}

impl Drop for TendrilStream {
    fn drop(&mut self) {
        self.reserve_fut = None;
        self.budget.close();
        if self.link.detach_stream_and_mark_closed_if(self.attach_id) {
            if let Some(inner) = self.inner.upgrade() {
                inner.remove_slot(&self.link);
            }
            self.link.shutdown();
            if !self.shutdown_sent {
                let prev = self
                    .drop_close_state
                    .swap(DROP_STATE_ABORT, Ordering::AcqRel);
                if prev == DROP_STATE_WRITER_EXITED
                    && let Ok(rt) = tokio::runtime::Handle::try_current()
                {
                    let link = Arc::clone(&self.link);
                    rt.spawn(async move {
                        let _ = timeout(CLOSE_GRACE, link.send_close(1001, "stream dropped")).await;
                    });
                }
            }
        }
        self.write_tx = None;
    }
}
