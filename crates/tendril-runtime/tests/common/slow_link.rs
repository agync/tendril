//! A loopback TCP proxy that reads one direction slowly, so the sender on that side waits on a
//! full send buffer the way it does on a slow network link.

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::policy::ProviderId;
use tendril_runtime::{PathReader, PathStream, PathWriter, RuntimeError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, sleep_until};

const RECV_BUFFER: u32 = 64 * 1024;

/// The side whose bytes the proxy drains at the given rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slow {
    FromClient,
    FromServer,
}

fn socket(slow_reader: bool) -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    if slow_reader {
        socket.set_recv_buffer_size(RECV_BUFFER).unwrap();
    }
    socket
}

/// Listens on loopback and forwards every connection to `upstream`, draining the `slow`
/// direction at `bytes_per_sec`.
pub fn slow_link(upstream: SocketAddr, slow: Slow, bytes_per_sec: u32) -> SocketAddr {
    let front = socket(slow == Slow::FromClient);
    front.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = front.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(forward(client, upstream, slow, bytes_per_sec));
        }
    });
    addr
}

async fn forward(client: TcpStream, upstream: SocketAddr, slow: Slow, bytes_per_sec: u32) {
    let back = socket(slow == Slow::FromServer);
    let Ok(server) = back.connect(upstream).await else {
        return;
    };
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    let from_client = (slow == Slow::FromClient).then_some(bytes_per_sec);
    let from_server = (slow == Slow::FromServer).then_some(bytes_per_sec);
    tokio::join!(
        pump(client_read, server_write, from_client),
        pump(server_read, client_write, from_server),
    );
}

async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    bytes_per_sec: Option<u32>,
) {
    let mut buf = vec![0u8; 4096];
    let mut due = Instant::now();
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
        if let Some(rate) = bytes_per_sec {
            due = due.max(Instant::now() - Duration::from_millis(50))
                + Duration::from_secs_f64(n as f64 / f64::from(rate));
            sleep_until(due).await;
        }
    }
    let _ = to.shutdown().await;
}

/// A TCP path to `addr` that asks for a send buffer of `bytes`, and which leaves every write
/// limit to the session.
pub async fn fixed_send_buffer(addr: SocketAddr, bytes: u32) -> Box<dyn PathStream> {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(bytes).unwrap();
    let (reader, writer) = socket.connect(addr).await.unwrap().into_split();
    Box::new(FixedBuffer(Reader(reader), Writer(writer)))
}

struct FixedBuffer(Reader, Writer);
struct Reader(OwnedReadHalf);
struct Writer(OwnedWriteHalf);

#[async_trait]
impl PathReader for Reader {
    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Ok(self.0.read(buf).await?)
    }
}

#[async_trait]
impl PathWriter for Writer {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        Ok(self.0.write_all(bytes).await?)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(self.0.shutdown().await?)
    }
}

#[async_trait]
impl PathStream for FixedBuffer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.1.0.peer_addr().ok().map(|addr| addr.ip())
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.1.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.0.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.1.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        (Box::new(self.0), Box::new(self.1))
    }
}
