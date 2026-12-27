//! An application that polls through the C ABI with a 1 ms limit loses no event and still
//! answers PINGs.

use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_ffi::{
    TENDRIL_OK, TENDRIL_WOULD_BLOCK, TendrilSession, tendril_endpoint_free, tendril_endpoint_new,
    tendril_last_error, tendril_session_close, tendril_session_connect, tendril_session_connect_v2,
    tendril_session_free, tendril_session_poll_event, tendril_string_free,
};
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, DirectListener, PathListener, RuntimeError,
    SessionDriver, SessionEvent, StateStore, V2ResponderState, V2SessionDriver,
};

const TICK: Duration = Duration::from_millis(1);

fn last_err() -> String {
    let mut buf = vec![0u8; 1024];
    unsafe {
        tendril_last_error(buf.as_mut_ptr().cast(), buf.len());
        CStr::from_ptr(buf.as_ptr().cast())
            .to_string_lossy()
            .into_owned()
    }
}

enum Host {
    V1(ConcurrentSession),
    V2(ConcurrentV2Session),
}

impl Host {
    async fn send(&self, data: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data(data).await,
            Self::V2(s) => s.send_data(data).await,
        }
    }

    async fn ping(&self, cookie: u64) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_ping(cookie).await,
            Self::V2(s) => s.send_ping(cookie).await,
        }
    }

    async fn next(&self, roster: &Mutex<Roster>) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(s) => s.next_event_locked_now(roster).await,
            Self::V2(s) => s.next_event_locked_now(roster).await,
        }
    }
}

/// Accepts the C client and sends it numbered data for `run`, with a PING each ms. Returns the
/// number of data frames and of PONGs, or why the session ended early.
async fn serve(
    mut listener: DirectListener,
    identity: EndpointIdentity,
    roster: Roster,
    wire: u8,
    run: Duration,
) -> Result<(u64, u64), String> {
    let state = V2ResponderState::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // A foreign loopback connection fails the handshake; wait for the client's.
    let (host, roster) = loop {
        let stream = listener.accept().await.unwrap();
        let mut roster = roster.clone();
        let host = if wire == 2 {
            V2SessionDriver::accept(stream, &identity, &mut roster, now, &state, None)
                .await
                .map(|d| Host::V2(d.into_concurrent()))
        } else {
            SessionDriver::accept(stream, &identity, &mut roster, now, None)
                .await
                .map(|d| Host::V1(d.into_concurrent()))
        };
        if let Ok(host) = host {
            break (Arc::new(host), Arc::new(Mutex::new(roster)));
        }
    };
    let pongs = tokio::spawn({
        let (host, roster) = (Arc::clone(&host), Arc::clone(&roster));
        async move {
            let mut pongs = 0;
            while let Ok(Some(event)) = host.next(&roster).await {
                pongs += u64::from(matches!(event, SessionEvent::PongReceived(_)));
            }
            pongs
        }
    });
    let end = Instant::now() + run;
    let mut sent = 0;
    while Instant::now() < end {
        let step = async {
            host.ping(sent).await?;
            host.send(&sent.to_be_bytes()).await
        };
        step.await.map_err(|err| format!("send {sent}: {err}"))?;
        sent += 1;
        tokio::time::sleep(TICK).await;
    }
    host.send(b"end of data")
        .await
        .map_err(|err| format!("last send: {err}"))?;
    let pongs = tokio::time::timeout(Duration::from_secs(20), pongs).await;
    Ok((sent, pongs.map_err(|_| "the client stays open")?.unwrap()))
}

/// Polls with a 1 ms limit until the end mark.
fn poll_all(session: *mut TendrilSession) -> Result<Vec<String>, String> {
    let end_mark = b64url_encode(b"end of data");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut got = Vec::new();
    while Instant::now() < deadline {
        let mut out = ptr::null_mut();
        match unsafe { tendril_session_poll_event(session, 1, &raw mut out) } {
            TENDRIL_OK => {
                let event: Value = unsafe {
                    let event = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap());
                    tendril_string_free(out);
                    event.unwrap()
                };
                match event["data_b64"].as_str() {
                    Some(data) if data == end_mark => return Ok(got),
                    Some(data) => got.push(data.to_owned()),
                    None => return Err(format!("{event} after {} data", got.len())),
                }
            }
            TENDRIL_WOULD_BLOCK => {}
            rc => return Err(format!("{rc} {} after {} data", last_err(), got.len())),
        }
    }
    Err(format!("no end after {} data", got.len()))
}

fn short_polls(wire: u8, run: Duration) -> Result<String, String> {
    let host_id = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x61; 32]),
        SigningKeypair::from_seed([0x62; 32]),
    )
    .with_host_id("host-short-polls");
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open_or_create(tmp.path()).unwrap();
    let client_id = store.load_or_generate_identity(None).unwrap();
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *client_id.static_key().public_bytes(),
            None,
            "Client".to_owned(),
            "cli".to_owned(),
            "1234".to_owned(),
        )
        .unwrap();
    host_roster
        .confirm_peer(&client_id.device_id(), Some("1234"))
        .unwrap();
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    store
        .update_roster(|roster| {
            roster.insert_pinned_host(
                host_id.host_id().to_owned(),
                "Host".to_owned(),
                *host_id.static_key().public_bytes(),
                Some(host_id.signing_key().public_key().clone()),
                host_id.rotation_seq(),
                vec![],
            )?;
            if wire == 2 {
                roster.upgrade_peer_to_v2(host_id.host_id(), secrets.clone())?;
            }
            Ok(())
        })
        .unwrap();
    if wire == 2 {
        host_roster
            .upgrade_peer_to_v2(&client_id.device_id(), secrets)
            .unwrap();
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt
        .block_on(DirectListener::bind("127.0.0.1:0".parse().unwrap(), None))
        .unwrap();
    let endpoint = CString::new(listener.local_endpoint()).unwrap();
    let target = CString::new(host_id.host_id()).unwrap();
    let host = rt.spawn(serve(listener, host_id, host_roster, wire, run));

    let dir = CString::new(tmp.path().to_str().unwrap()).unwrap();
    let client = unsafe { tendril_endpoint_new(dir.as_ptr(), ptr::null()) };
    assert!(!client.is_null(), "{}", last_err());
    let connect = if wire == 2 {
        tendril_session_connect_v2
    } else {
        tendril_session_connect
    };
    let session = unsafe {
        connect(
            client,
            endpoint.as_ptr(),
            ptr::null(),
            target.as_ptr(),
            ptr::null(),
        )
    };
    assert!(!session.is_null(), "{}", last_err());
    let got = poll_all(session);
    let reason = CString::new("done").unwrap();
    unsafe {
        tendril_session_close(session, 1000, reason.as_ptr());
        tendril_session_free(session);
        tendril_endpoint_free(client);
    }
    let served = rt.block_on(host).unwrap();
    let got = got?;
    let (sent, pongs) = served?;
    let want: Vec<String> = (0..sent).map(|n| b64url_encode(&n.to_be_bytes())).collect();
    if got != want {
        return Err(format!("{} of {sent} data arrived in order", got.len()));
    }
    if pongs == 0 {
        return Err("no PONG".to_owned());
    }
    Ok(format!("{sent} data, {pongs} PONGs"))
}

fn run_both_wires(run: Duration) {
    let runs = [1, 2].map(|wire| (wire, short_polls(wire, run)));
    for (wire, outcome) in &runs {
        println!("C ABI, 1 ms polls, {run:?} | V{wire} | {outcome:?}");
    }
    assert!(runs.iter().all(|(_, outcome)| outcome.is_ok()), "{runs:?}");
}

#[test]
fn short_polls_beside_pings_lose_nothing() {
    run_both_wires(Duration::from_secs(2));
}

#[test]
#[ignore = "manual: 10 s"]
fn five_seconds_of_short_polls() {
    run_both_wires(Duration::from_secs(5));
}
