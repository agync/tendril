//! Untrusted `/v2/relay` WebSocket path provider speaking `spec/relay-v2.md`.
//!
//! Enforces canonical challenge-host verification (`VerifiedRelayHost`), opens
//! separate control WebSocket connections per active epoch mailbox in
//! `derive_epoch_mailbox_window` so the relay cannot correlate consecutive epochs
//! across a shared socket, and validates + deduplicates `incoming` dial tokens
//! with `verify_and_record_v2_relay_dial` before opening an accept data socket.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::{b64url_decode_array, b64url_encode, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{PeerState, Roster, RosterEntry};
use tendril_core::v2::{
    DerivedMailbox, RELAY_V2_EPOCH_SECS, RelayDialReplayCache, RelayEpochWindow, VerifiedRelayHost,
    derive_epoch_mailbox, derive_epoch_mailbox_window, epoch_for_unix, epoch_within_skew,
    sign_v2_relay_accept, sign_v2_relay_dial, sign_v2_relay_register,
    verify_and_record_v2_relay_dial,
};
use tendril_relay::protocol::{MAX_RELAY_FRAME_LEN, RelayV2ClientMsg, RelayV2ServerMsg};
use tendril_relay::server::ClientWsStream;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant as TokioInstant, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::relay::{
    CHALLENGE_REFUSED, RelayClientAuth, RelayStream, build_relay_auth_proof, is_final_relay_error,
};
use super::{
    ActiveStandbyGuard, StandbyPoolHandle, StandbySlotOutcome, await_standby_ready_with_deadline,
    coalesced_ping_delay, connect_ws_resolved, decode_incoming_init_frame,
    encode_fast_open_init_frame, ensure_rustls_ring_provider, spawn_standby_pool_supervisor,
    ws_binary_config, ws_control_config,
};
use crate::error::{RelayOffline, RuntimeError};
use crate::power::PowerProfile;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, PathDialer, PathListener, PathStream};
use tendril_core::pairing::PinnedHost;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_CONCURRENT_ACCEPTS: usize = 16;
pub(super) const BACKOFF_INITIAL: Duration = Duration::from_millis(100);
pub(super) const BACKOFF_MAX: Duration = Duration::from_secs(5);
pub(super) const STABLE_UPTIME_RESET: Duration = Duration::from_secs(5);

fn warn_multi_epoch_ticket(auth: &RelayClientAuth) {
    if let RelayClientAuth::Ticket(ticket) = auth
        && ticket.spans_multiple_v2_epochs()
    {
        tracing::warn!(
            "v2 relay ticket spans multiple epochs, so the relay can link them; \
             prefer Tier 2 HMAC admission or per-epoch scoped tickets"
        );
    }
}

pub(super) fn jittered_backoff(backoff: Duration) -> Duration {
    let base_ms = u64::try_from(backoff.as_millis()).unwrap_or(5_000).max(1);
    let max_jitter = (base_ms / 4).max(1);
    let rand_u64 = u64::from(u32::from_le_bytes(random_bytes::<4>().unwrap_or([0; 4])));
    Duration::from_millis(base_ms.saturating_add(rand_u64 % max_jitter))
}

#[cfg(test)]
thread_local! {
    /// How far a test moves the wall clock on, as a sleep of the host does.
    static CLOCK_JUMP: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn current_unix_secs() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    #[cfg(test)]
    let now = now + CLOCK_JUMP.get();
    now
}

async fn recv_v2_control_msg(ws: &mut ClientWsStream) -> Result<RelayV2ServerMsg, RuntimeError> {
    while let Some(item) = timeout(CONTROL_TIMEOUT, ws.next())
        .await
        .map_err(|_| RuntimeError::Timeout("v2 relay control read timed out"))?
    {
        match item {
            Ok(Message::Text(text)) => {
                let msg = serde_json::from_str::<RelayV2ServerMsg>(&text).map_err(|err| {
                    RuntimeError::Protocol(format!("invalid v2 relay control json: {err}"))
                })?;
                return Ok(msg);
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Ok(Message::Close(_)) => return Err(RuntimeError::Closed),
            Ok(other) => {
                return Err(RuntimeError::Protocol(format!(
                    "unexpected v2 relay control frame: {other:?}"
                )));
            }
            Err(err) => return Err(RuntimeError::Protocol(err.to_string())),
        }
    }
    Err(RuntimeError::Closed)
}

async fn send_v2_control_msg(
    ws: &mut ClientWsStream,
    msg: &RelayV2ClientMsg,
    write_timeout: Duration,
) -> Result<(), RuntimeError> {
    let text = serde_json::to_string(msg).map_err(|err| {
        RuntimeError::Protocol(format!("serialize v2 relay control failed: {err}"))
    })?;
    match timeout(write_timeout, ws.send(Message::Text(text.into()))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RuntimeError::Protocol(err.to_string())),
        Err(_) => Err(RuntimeError::Timeout("v2 relay control write timed out")),
    }
}

pub(super) fn extract_expected_host(
    parsed_url: &url::Url,
    expected_host: Option<&str>,
) -> Result<String, RuntimeError> {
    if let Some(h) = expected_host.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(h.to_owned());
    }
    parsed_url
        .host_str()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| RuntimeError::Protocol("v2 relay URL is missing host".to_owned()))
}

async fn connect_and_verify_v2_challenge(
    relay_url: &str,
    expected_host: &str,
    ws_config: WebSocketConfig,
) -> Result<
    (
        ClientWsStream,
        VerifiedRelayHost,
        [u8; 32],
        u64,
        Option<Vec<String>>,
        bool,
        bool,
    ),
    RuntimeError,
> {
    ensure_rustls_ring_provider();
    let (mut ws, _) = timeout(
        CONTROL_TIMEOUT,
        connect_ws_resolved(relay_url, Some(ws_config), "v2 relay websocket connect"),
    )
    .await
    .map_err(|_| RuntimeError::Timeout("v2 relay websocket connect timed out"))??;

    let (nonce, host, epoch, max_frame, auth_required, fast_open, standby) =
        match recv_v2_control_msg(&mut ws).await? {
            RelayV2ServerMsg::Challenge {
                nonce,
                host,
                epoch,
                max_frame,
                auth_required,
                fast_open,
                standby,
            } => (
                nonce,
                host,
                epoch,
                max_frame,
                auth_required,
                fast_open,
                standby,
            ),
            // The code says whether trying again can help.
            RelayV2ServerMsg::Error { code } => {
                return Err(RuntimeError::Protocol(format!(
                    "expected v2 relay challenge frame{CHALLENGE_REFUSED}{code}"
                )));
            }
            _ => {
                return Err(RuntimeError::Protocol(
                    "expected v2 relay challenge frame".to_owned(),
                ));
            }
        };
    if max_frame < MAX_RELAY_FRAME_LEN {
        return Err(RuntimeError::Protocol(format!(
            "v2 relay max_frame {max_frame} below required {MAX_RELAY_FRAME_LEN}"
        )));
    }
    let verified_host = VerifiedRelayHost::from_challenge(expected_host, &host)?;
    let nonce_bytes = b64url_decode_array::<32>(&nonce)?;
    Ok((
        ws,
        verified_host,
        nonce_bytes,
        epoch,
        auth_required,
        fast_open == Some(true),
        standby == Some(true),
    ))
}

/// Configuration for [`RelayV2Listener`].
#[derive(Debug, Clone)]
pub struct RelayV2ListenerConfig {
    pub expected_host: Option<String>,
    pub write_timeout: Duration,
    pub allow_insecure_ws: bool,
    pub replay_cache: Option<Arc<Mutex<RelayDialReplayCache>>>,
    pub unix_secs: Option<u64>,
    pub auth: RelayClientAuth,
    pub power_profile: PowerProfile,
}

impl Default for RelayV2ListenerConfig {
    fn default() -> Self {
        Self {
            expected_host: None,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_insecure_ws: false,
            replay_cache: None,
            unix_secs: None,
            auth: RelayClientAuth::None,
            power_profile: PowerProfile::Standard,
        }
    }
}

pub(crate) fn desired_epoch_mailboxes(
    win: &RelayEpochWindow,
    now_unix: u64,
    overlap_margin_secs: Option<u64>,
) -> Vec<DerivedMailbox> {
    let Some(margin) = overlap_margin_secs else {
        return win.mailboxes().into_iter().cloned().collect();
    };
    let margin = margin.min(RELAY_V2_EPOCH_SECS / 2);
    let offset = now_unix % RELAY_V2_EPOCH_SECS;
    let remaining = RELAY_V2_EPOCH_SECS - offset;
    let mut out = Vec::with_capacity(3);
    if offset < margin
        && let Some(ref prev) = win.prev
    {
        out.push(prev.clone());
    }
    out.push(win.current.clone());
    if remaining <= margin
        && let Some(ref next) = win.next
    {
        out.push(next.clone());
    }
    out
}

pub(crate) fn next_epoch_transition_delay(
    now_unix: u64,
    overlap_margin_secs: Option<u64>,
) -> Duration {
    let offset = now_unix % RELAY_V2_EPOCH_SECS;
    let remaining = RELAY_V2_EPOCH_SECS - offset;
    let secs = match overlap_margin_secs {
        None => remaining,
        Some(m) => {
            let m = m.min(RELAY_V2_EPOCH_SECS / 2);
            if m == 0 {
                remaining
            } else if offset < m {
                m - offset
            } else if remaining > m {
                remaining - m
            } else {
                remaining
            }
        }
    };
    Duration::from_secs(secs.max(1))
}

/// Listener-wide state an epoch control task updates when the relay reports `replaced`.
#[derive(Clone)]
struct EpochTakeover {
    replaced: Arc<AtomicBool>,
    listener_stop: watch::Sender<bool>,
}

impl EpochTakeover {
    /// Records the takeover and stops the whole listener: every epoch control task, the standby
    /// pool, and with them `accept`, so it does not re-register and displace the other listener.
    fn trigger(&self) {
        self.replaced.store(true, Ordering::Release);
        tracing::warn!("v2 relay mailbox registration replaced by another listener");
        self.listener_stop.send_replace(true);
    }
}

struct EpochSocketHandle {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
    fatal: Arc<AtomicBool>,
    spawned_at: TokioInstant,
}

impl EpochSocketHandle {
    fn stop(self) {
        drop(self);
    }

    fn is_fatal(&self) -> bool {
        self.fatal.load(Ordering::Acquire)
    }
}

impl Drop for EpochSocketHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

struct BindCleanupGuard {
    shutdown_tx: watch::Sender<bool>,
    epoch_tasks: Arc<Mutex<HashMap<u64, EpochSocketHandle>>>,
    armed: bool,
}

impl Drop for BindCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.shutdown_tx.send(true);
            let mut guard = self
                .epoch_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clear();
        }
    }
}

/// Listener managing isolated per-epoch `/v2/relay` control WebSockets and accepting
/// authenticated, replay-checked relayed streams.
pub struct RelayV2Listener {
    accepted_rx: mpsc::Receiver<RelayStream>,
    relay_url: String,
    window: Arc<Mutex<RelayEpochWindow>>,
    replay_cache: Arc<Mutex<RelayDialReplayCache>>,
    active_control_sockets: Arc<AtomicUsize>,
    active_standby_sockets: Arc<AtomicUsize>,
    epoch_tasks: Arc<Mutex<HashMap<u64, EpochSocketHandle>>>,
    standby_pool: Arc<Mutex<Option<StandbyPoolHandle>>>,
    shutdown_tx: watch::Sender<bool>,
    manager_task: Option<JoinHandle<()>>,
    replaced: Arc<AtomicBool>,
    /// What the pre-auth limiter counts accepted streams under, whichever epoch they came by.
    limiter_key: Arc<str>,
}

/// A process-local name for one listener; nothing in it comes from the mailbox secret.
fn next_limiter_key() -> Arc<str> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("relay-listener:{}", NEXT.fetch_add(1, Ordering::Relaxed)).into()
}

impl RelayV2Listener {
    /// Connects to `relay_url`, derives the active epoch mailbox window from `mailbox_secret`,
    /// opens one independent control WebSocket per epoch mailbox, and starts accepting streams.
    pub async fn bind(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        mailbox_secret: [u8; 32],
        write_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_auth(
            relay_url,
            expected_host,
            mailbox_secret,
            write_timeout,
            RelayClientAuth::None,
        )
        .await
    }

    /// Connects to `relay_url` with admission credentials `auth`, derives the active epoch
    /// mailbox window from `mailbox_secret`, opens one independent control WebSocket per epoch
    /// mailbox, and starts accepting streams.
    pub async fn bind_with_auth(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        mailbox_secret: [u8; 32],
        write_timeout: Duration,
        auth: RelayClientAuth,
    ) -> Result<Self, RuntimeError> {
        let config = RelayV2ListenerConfig {
            expected_host,
            write_timeout,
            auth,
            ..RelayV2ListenerConfig::default()
        };
        Self::bind_with_config(relay_url, mailbox_secret, config).await
    }

    /// Connects to `relay_url` using explicit [`RelayV2ListenerConfig`].
    pub async fn bind_with_config(
        relay_url: impl Into<String>,
        mailbox_secret: [u8; 32],
        config: RelayV2ListenerConfig,
    ) -> Result<Self, RuntimeError> {
        let secret = Zeroizing::new(mailbox_secret);
        warn_multi_epoch_ticket(&config.auth);
        let auth = Arc::new(config.auth);
        let parsed = super::validate_ws_url(&relay_url.into(), config.allow_insecure_ws)?;
        let required_host = extract_expected_host(&parsed, config.expected_host.as_deref())?;
        let relay_url = parsed.as_str().to_owned();

        let now_unix = config.unix_secs.unwrap_or_else(current_unix_secs);
        let initial_window = derive_epoch_mailbox_window(&secret, now_unix);
        let center_epoch = initial_window.center_epoch;
        let power_profile = config.power_profile;
        let overlap_margin = power_profile.v2_epoch_overlap_margin_secs();
        let standby_pool_size = power_profile.standby_pool_size();
        let window = Arc::new(Mutex::new(initial_window.clone()));
        let replay_cache = config
            .replay_cache
            .unwrap_or_else(|| Arc::new(Mutex::new(RelayDialReplayCache::new())));
        let active_control_sockets = Arc::new(AtomicUsize::new(0));
        let active_standby_sockets = Arc::new(AtomicUsize::new(0));
        let (accepted_tx, accepted_rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS));
        let epoch_tasks = Arc::new(Mutex::new(HashMap::<u64, EpochSocketHandle>::new()));
        let standby_pool = Arc::new(Mutex::new(None));
        let replaced = Arc::new(AtomicBool::new(false));
        let task_exit_notify = Arc::new(Notify::new());
        let takeover = EpochTakeover {
            replaced: Arc::clone(&replaced),
            listener_stop: shutdown_tx.clone(),
        };
        let mut bind_guard = BindCleanupGuard {
            shutdown_tx: shutdown_tx.clone(),
            epoch_tasks: Arc::clone(&epoch_tasks),
            armed: true,
        };

        let mut ready_waiters = Vec::new();
        for mailbox in desired_epoch_mailboxes(&initial_window, now_unix, overlap_margin) {
            let epoch = mailbox.epoch;
            let (ready_tx, ready_rx) = oneshot::channel();
            let handle = spawn_epoch_control_task(
                relay_url.clone(),
                required_host.clone(),
                mailbox,
                Arc::clone(&window),
                Arc::clone(&replay_cache),
                Arc::clone(&accept_sem),
                accepted_tx.clone(),
                Arc::clone(&active_control_sockets),
                Arc::clone(&auth),
                config.write_timeout,
                power_profile,
                Some(ready_tx),
                takeover.clone(),
                Arc::clone(&task_exit_notify),
            );
            epoch_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(epoch, handle);
            ready_waiters.push((epoch, ready_rx));
        }

        let mut center_ok = false;
        let mut center_standby = false;
        let mut any_ok = false;
        let mut center_err: Option<RuntimeError> = None;
        let mut first_err: Option<RuntimeError> = None;
        let mut challenge_err: Option<RuntimeError> = None;
        for (epoch, rx) in ready_waiters {
            match rx.await {
                Ok(Ok(sb)) => {
                    any_ok = true;
                    if epoch == center_epoch {
                        center_ok = true;
                        center_standby = sb;
                    }
                }
                Ok(Err(err)) => {
                    if matches!(err, RuntimeError::Core(_)) && challenge_err.is_none() {
                        challenge_err = Some(err);
                    } else if epoch == center_epoch {
                        center_err = Some(err);
                    } else if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(RuntimeError::Closed);
                    }
                }
            }
        }

        if let Some(err) = challenge_err {
            return Err(err);
        }
        // The current epoch's failure says most about whether to try again.
        let failed = center_err.or(first_err);
        if !any_ok || (!center_ok && failed.is_some()) {
            return Err(failed.unwrap_or(RuntimeError::Closed));
        }

        if center_standby && !*shutdown_tx.borrow() && standby_pool_size > 0 {
            let (pool_handle, sb_ready_rxs) = spawn_v2_standby_pool(
                relay_url.clone(),
                required_host.clone(),
                initial_window.current.clone(),
                Arc::clone(&window),
                Arc::clone(&replay_cache),
                Arc::clone(&accept_sem),
                accepted_tx.clone(),
                Arc::clone(&active_standby_sockets),
                Arc::clone(&auth),
                config.write_timeout,
                standby_pool_size,
                power_profile,
                shutdown_tx.subscribe(),
            );
            *standby_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pool_handle);
            await_standby_ready_with_deadline(sb_ready_rxs, CONTROL_TIMEOUT).await;
        }

        let pinned_unix = config.unix_secs;
        let write_timeout = config.write_timeout;
        let window_c = Arc::clone(&window);
        let cache_c = Arc::clone(&replay_cache);
        let sockets_c = Arc::clone(&active_control_sockets);
        let standby_sockets_c = Arc::clone(&active_standby_sockets);
        let tasks_c = Arc::clone(&epoch_tasks);
        let standby_pool_c = Arc::clone(&standby_pool);
        let standby_shutdown_tx = shutdown_tx.clone();
        let url_c = relay_url.clone();
        let takeover_c = takeover.clone();
        let exit_notify_c = Arc::clone(&task_exit_notify);
        let mut shut_rx = shutdown_rx;
        let manager_task = tokio::spawn(async move {
            let mut active_center = center_epoch;
            let mut respawn_backoff: HashMap<u64, Duration> = HashMap::new();
            let mut respawn_due: HashMap<u64, TokioInstant> = HashMap::new();
            loop {
                let notified = exit_notify_c.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if *shut_rx.borrow() {
                    tasks_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear();
                    *standby_pool_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    break;
                }

                let now = pinned_unix.unwrap_or_else(current_unix_secs);
                let new_center = epoch_for_unix(now);
                let (desired, new_current_opt) = if new_center != active_center {
                    let new_win = derive_epoch_mailbox_window(&secret, now);
                    let new_current = new_win.current.clone();
                    let desired = desired_epoch_mailboxes(&new_win, now, overlap_margin);
                    {
                        let mut guard = window_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *guard = new_win;
                    }
                    active_center = new_center;
                    (desired, Some(new_current))
                } else {
                    let guard = window_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (desired_epoch_mailboxes(&guard, now, overlap_margin), None)
                };

                let keep_epochs: Vec<u64> = desired.iter().map(|m| m.epoch).collect();
                respawn_backoff.retain(|ep, _| keep_epochs.contains(ep));
                respawn_due.retain(|ep, _| keep_epochs.contains(ep));
                let mut removed = Vec::new();
                {
                    let mut guard = tasks_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let to_remove = epochs_to_drop(
                        guard.iter().map(|(ep, h)| (*ep, h.is_fatal())),
                        &keep_epochs,
                        new_current_opt.as_ref().map(|mailbox| mailbox.epoch),
                    );
                    for ep in to_remove {
                        if let Some(h) = guard.remove(&ep) {
                            removed.push(h);
                        }
                    }
                }
                for h in removed {
                    h.stop();
                }

                if let Some(new_current) = new_current_opt
                    && center_standby
                    && !*standby_shutdown_tx.borrow()
                    && standby_pool_size > 0
                {
                    let old_sb = standby_pool_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    drop(old_sb);
                    let (new_pool, _) = spawn_v2_standby_pool(
                        url_c.clone(),
                        required_host.clone(),
                        new_current,
                        Arc::clone(&window_c),
                        Arc::clone(&cache_c),
                        Arc::clone(&accept_sem),
                        accepted_tx.clone(),
                        Arc::clone(&standby_sockets_c),
                        Arc::clone(&auth),
                        write_timeout,
                        standby_pool_size,
                        power_profile,
                        standby_shutdown_tx.subscribe(),
                    );
                    *standby_pool_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(new_pool);
                }

                let now_inst = TokioInstant::now();
                let mut earliest_respawn: Option<TokioInstant> = None;
                for mb in desired {
                    let action = {
                        let guard = tasks_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        match guard.get(&mb.epoch) {
                            None => Some(None),
                            Some(h) if !h.task.is_finished() => {
                                if h.spawned_at.elapsed() >= STABLE_UPTIME_RESET {
                                    respawn_backoff.remove(&mb.epoch);
                                }
                                respawn_due.remove(&mb.epoch);
                                None
                            }
                            Some(h) if h.is_fatal() => {
                                respawn_backoff.remove(&mb.epoch);
                                respawn_due.remove(&mb.epoch);
                                None
                            }
                            Some(h) => {
                                if h.spawned_at.elapsed() >= STABLE_UPTIME_RESET {
                                    respawn_backoff.remove(&mb.epoch);
                                }
                                let due = match respawn_due.get(&mb.epoch).copied() {
                                    Some(d) => d,
                                    None => {
                                        let cur = respawn_backoff
                                            .get(&mb.epoch)
                                            .copied()
                                            .unwrap_or(BACKOFF_INITIAL);
                                        let d = now_inst + jittered_backoff(cur);
                                        respawn_due.insert(mb.epoch, d);
                                        d
                                    }
                                };
                                if now_inst >= due {
                                    respawn_due.remove(&mb.epoch);
                                    let cur = respawn_backoff
                                        .get(&mb.epoch)
                                        .copied()
                                        .unwrap_or(BACKOFF_INITIAL);
                                    respawn_backoff.insert(mb.epoch, (cur * 2).min(BACKOFF_MAX));
                                    Some(Some(()))
                                } else {
                                    earliest_respawn =
                                        Some(earliest_respawn.map_or(due, |prev| prev.min(due)));
                                    None
                                }
                            }
                        }
                    };
                    if action.is_some() {
                        let epoch = mb.epoch;
                        let handle = spawn_epoch_control_task(
                            url_c.clone(),
                            required_host.clone(),
                            mb,
                            Arc::clone(&window_c),
                            Arc::clone(&cache_c),
                            Arc::clone(&accept_sem),
                            accepted_tx.clone(),
                            Arc::clone(&sockets_c),
                            Arc::clone(&auth),
                            write_timeout,
                            power_profile,
                            None,
                            takeover_c.clone(),
                            Arc::clone(&exit_notify_c),
                        );
                        let old = tasks_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(epoch, handle);
                        drop(old);
                    }
                }

                let epoch_delay = if pinned_unix.is_some() {
                    None
                } else {
                    Some(next_epoch_transition_delay(
                        current_unix_secs(),
                        overlap_margin,
                    ))
                };
                let respawn_delay =
                    earliest_respawn.map(|d| d.saturating_duration_since(TokioInstant::now()));
                let wake_delay = match (epoch_delay, respawn_delay) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                };
                tokio::select! {
                    biased;
                    _ = shut_rx.changed() => {
                        tasks_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clear();
                        *standby_pool_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                        break;
                    }
                    () = &mut notified => {}
                    () = async {
                        match wake_delay {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending().await,
                        }
                    } => {}
                }
            }
        });

        bind_guard.armed = false;
        Ok(Self {
            accepted_rx,
            relay_url,
            window,
            replay_cache,
            active_control_sockets,
            active_standby_sockets,
            epoch_tasks,
            standby_pool,
            shutdown_tx,
            manager_task: Some(manager_task),
            replaced,
            limiter_key: next_limiter_key(),
        })
    }

    /// Returns the base64url current center epoch `mailbox_id`.
    #[must_use]
    pub fn current_mailbox_id_b64(&self) -> String {
        self.window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current
            .mailbox_id_b64url()
    }

    /// Returns a snapshot of the active sliding epoch mailbox window.
    #[must_use]
    pub fn epoch_window(&self) -> RelayEpochWindow {
        self.window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of currently active separate per-epoch control sockets.
    #[must_use]
    pub fn active_control_socket_count(&self) -> usize {
        self.active_control_sockets.load(Ordering::Acquire)
    }

    /// Returns the number of currently parked standby sockets for the center epoch.
    #[must_use]
    pub fn active_standby_socket_count(&self) -> usize {
        self.active_standby_sockets.load(Ordering::Acquire)
    }

    /// Reports whether the relay ended one of this listener's epoch registrations because another
    /// listener registered the same mailbox (error code `replaced`). Once
    /// [`PathListener::accept`] has returned [`RuntimeError::Closed`], a `true` result means the
    /// listener stopped on purpose instead of re-registering and displacing the other one.
    #[must_use]
    pub fn was_replaced(&self) -> bool {
        self.replaced.load(Ordering::Acquire)
    }

    /// Returns the shared [`RelayDialReplayCache`] guarding `incoming` dial notifications.
    #[must_use]
    pub fn replay_cache(&self) -> Arc<Mutex<RelayDialReplayCache>> {
        Arc::clone(&self.replay_cache)
    }
}

impl Drop for RelayV2Listener {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.manager_task.take() {
            task.abort();
        }
        *self
            .standby_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut guard = self
            .epoch_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }
}

#[async_trait]
impl PathListener for RelayV2Listener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let stream = self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)?;
        Ok(Box::new(stream.with_limiter_key(&self.limiter_key)))
    }

    fn local_endpoint(&self) -> String {
        format!("{}#{}", self.relay_url, self.current_mailbox_id_b64())
    }
}

struct ActiveSocketGuard(Arc<AtomicUsize>);

impl Drop for ActiveSocketGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The epochs whose task the manager drops: those outside the window and, when the hour turns,
/// a current one that gave up, so that it is tried once more.
fn epochs_to_drop(
    tasks: impl Iterator<Item = (u64, bool)>,
    keep: &[u64],
    turned_to: Option<u64>,
) -> Vec<u64> {
    tasks
        .filter(|&(epoch, gave_up)| !keep.contains(&epoch) || (gave_up && turned_to == Some(epoch)))
        .map(|(epoch, _)| epoch)
        .collect()
}

/// The error for a refused `register`. A relay answers `unauthorized` to an epoch outside its
/// clock window too, and that passes once the clocks agree, so it gets a code of its own.
fn register_refusal(code: &str, relay_epoch: u64, epoch: u64) -> RuntimeError {
    let code = if code == "unauthorized" && !epoch_within_skew(relay_epoch, epoch) {
        "epoch_skew: check the clock of this host, it is more than an hour from the relay clock"
    } else {
        code
    };
    RuntimeError::Protocol(format!("v2 relay register rejected: {code}"))
}

/// Says that an epoch stopped trying after `bind`, which would otherwise have reported it.
fn warn_given_up(err: &RuntimeError) {
    tracing::warn!(error = %err, "relay refused this mailbox; it is tried again when the hour turns");
}

#[allow(clippy::too_many_arguments)]
fn spawn_v2_standby_pool(
    relay_url: String,
    expected_host: String,
    mailbox: DerivedMailbox,
    window: Arc<Mutex<RelayEpochWindow>>,
    replay_cache: Arc<Mutex<RelayDialReplayCache>>,
    accept_sem: Arc<Semaphore>,
    accepted_tx: mpsc::Sender<RelayStream>,
    active_standby: Arc<AtomicUsize>,
    auth: Arc<RelayClientAuth>,
    write_timeout: Duration,
    pool_size: usize,
    power_profile: PowerProfile,
    shutdown_rx: watch::Receiver<bool>,
) -> (
    StandbyPoolHandle,
    Vec<oneshot::Receiver<Result<(), RuntimeError>>>,
) {
    spawn_standby_pool_supervisor(
        pool_size,
        shutdown_rx,
        move |ready_tx, consumed_tx, slot_shutdown| {
            let url_c = relay_url.clone();
            let host_c = expected_host.clone();
            let mb_c = mailbox.clone();
            let win_c = Arc::clone(&window);
            let cache_c = Arc::clone(&replay_cache);
            let sem_c = Arc::clone(&accept_sem);
            let tx_c = accepted_tx.clone();
            let active_c = Arc::clone(&active_standby);
            let auth_c = Arc::clone(&auth);
            Box::pin(run_v2_standby_slot(
                url_c,
                host_c,
                mb_c,
                win_c,
                cache_c,
                sem_c,
                tx_c,
                active_c,
                auth_c,
                write_timeout,
                power_profile,
                ready_tx,
                consumed_tx,
                slot_shutdown,
            ))
        },
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_v2_standby_slot(
    relay_url: String,
    expected_host: String,
    mailbox: DerivedMailbox,
    window: Arc<Mutex<RelayEpochWindow>>,
    replay_cache: Arc<Mutex<RelayDialReplayCache>>,
    accept_sem: Arc<Semaphore>,
    accepted_tx: mpsc::Sender<RelayStream>,
    active_standby: Arc<AtomicUsize>,
    auth: Arc<RelayClientAuth>,
    write_timeout: Duration,
    power_profile: PowerProfile,
    mut ready_tx: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    consumed_tx: oneshot::Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> StandbySlotOutcome {
    if *shutdown_rx.borrow() {
        return StandbySlotOutcome::Shutdown;
    }
    let (mut ws, verified_host, nonce, srv_epoch, auth_required, _fast_open, server_standby) =
        match connect_and_verify_v2_challenge(&relay_url, &expected_host, ws_control_config()).await
        {
            Ok(v) => v,
            Err(err) => {
                let is_core = matches!(err, RuntimeError::Core(_));
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(err));
                }
                return if is_core {
                    StandbySlotOutcome::Unsupported
                } else {
                    StandbySlotOutcome::Retry
                };
            }
        };
    if !server_standby {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }
        let _ = timeout(write_timeout, ws.close(None)).await;
        return StandbySlotOutcome::Unsupported;
    }

    let sig = match sign_v2_relay_register(&mailbox, verified_host.as_str(), &nonce) {
        Ok(s) => s,
        Err(err) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(err.into()));
            }
            return StandbySlotOutcome::Unsupported;
        }
    };
    let sb_auth = match build_relay_auth_proof(
        &auth,
        auth_required.as_deref(),
        "register",
        verified_host.as_str(),
        &nonce,
        &mailbox.mailbox_id,
    ) {
        Ok(p) => p,
        Err(err) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(err));
            }
            return StandbySlotOutcome::Unsupported;
        }
    };
    let mailbox_b64 = mailbox.mailbox_id_b64url();
    if let Err(err) = send_v2_control_msg(
        &mut ws,
        &RelayV2ClientMsg::Standby {
            mailbox_id: mailbox_b64.clone(),
            epoch: mailbox.epoch,
            sig: b64url_encode(&sig),
            auth: sb_auth,
        },
        write_timeout,
    )
    .await
    {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(err));
        }
        return StandbySlotOutcome::Retry;
    }

    match recv_v2_control_msg(&mut ws).await {
        Ok(RelayV2ServerMsg::StandbyReady { mailbox_id, epoch })
            if mailbox_id == mailbox_b64 && epoch == mailbox.epoch => {}
        Ok(RelayV2ServerMsg::Error { code }) => {
            // With the clocks agreeing, the relay refuses the credential and will again.
            let refused = code == "unauthorized" && epoch_within_skew(srv_epoch, mailbox.epoch);
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(RuntimeError::Protocol(format!(
                    "v2 relay standby rejected: {code}"
                ))));
            }
            return if refused {
                StandbySlotOutcome::Unsupported
            } else {
                StandbySlotOutcome::Retry
            };
        }
        Ok(other) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(RuntimeError::Protocol(format!(
                    "unexpected v2 relay standby response: {other:?}"
                ))));
            }
            return StandbySlotOutcome::Retry;
        }
        Err(err) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(err));
            }
            return StandbySlotOutcome::Retry;
        }
    }

    let active_guard = ActiveStandbyGuard::enter(&active_standby);
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Ok(()));
    }

    let idle_sleep = tokio::time::sleep(CONTROL_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    let ping_sleep = tokio::time::sleep(coalesced_ping_delay(power_profile));
    tokio::pin!(ping_sleep);

    loop {
        if *shutdown_rx.borrow() {
            let _ = timeout(write_timeout, ws.close(None)).await;
            return StandbySlotOutcome::Shutdown;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                let _ = timeout(write_timeout, ws.close(None)).await;
                return StandbySlotOutcome::Shutdown;
            }
            () = &mut idle_sleep => {
                let _ = timeout(write_timeout, ws.close(None)).await;
                return StandbySlotOutcome::Retry;
            }
            () = &mut ping_sleep => {
                ping_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                if !timeout(write_timeout, ws.send(Message::Ping(Vec::new().into())))
                    .await
                    .is_ok_and(|res| res.is_ok())
                {
                    let _ = timeout(write_timeout, ws.close(None)).await;
                    return StandbySlotOutcome::Retry;
                }
            }
            maybe_msg = ws.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(RelayV2ServerMsg::Incoming {
                            mailbox_id: inc_mailbox_b64,
                            epoch: inc_epoch,
                            conn_id,
                            dial_nonce,
                            dial_token,
                            init_frame,
                        }) = serde_json::from_str::<RelayV2ServerMsg>(&text)
                        else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        drop(active_guard);

                        let (
                            Ok(inc_mailbox_bytes),
                            Ok(conn_id_bytes),
                            Ok(dial_nonce_bytes),
                            Ok(dial_token_bytes),
                        ) = (
                            b64url_decode_array::<32>(&inc_mailbox_b64),
                            b64url_decode_array::<16>(&conn_id),
                            b64url_decode_array::<32>(&dial_nonce),
                            b64url_decode_array::<32>(&dial_token),
                        ) else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        if inc_mailbox_bytes != mailbox.mailbox_id || inc_epoch != mailbox.epoch {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        }

                        // Verify and record dial_token BEFORE acquiring accept_sem or emitting stream.
                        let verified = {
                            let mut cache = replay_cache
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let win = window
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            verify_and_record_v2_relay_dial(
                                &mut cache,
                                &win,
                                &verified_host,
                                inc_epoch,
                                &dial_nonce_bytes,
                                &conn_id_bytes,
                                &dial_token_bytes,
                            )
                            .is_ok()
                        };
                        if !verified {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        }

                        let Ok(init_bytes) = decode_incoming_init_frame(init_frame.as_deref()) else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        let Ok(permit) = Arc::clone(&accept_sem).try_acquire_owned() else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        let _ = consumed_tx.send(());
                        let stream = RelayStream::with_initial_bytes(ws, write_timeout, init_bytes);
                        let _ = timeout(CONTROL_TIMEOUT, accepted_tx.send(stream)).await;
                        drop(permit);
                        return StandbySlotOutcome::Consumed;
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + CONTROL_IDLE_TIMEOUT);
                        ping_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                    }
                    _ => return StandbySlotOutcome::Retry,
                }
            }
        }
    }
}

struct TaskExitGuard(Arc<Notify>);

impl Drop for TaskExitGuard {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_epoch_control_task(
    relay_url: String,
    expected_host: String,
    mailbox: DerivedMailbox,
    window: Arc<Mutex<RelayEpochWindow>>,
    replay_cache: Arc<Mutex<RelayDialReplayCache>>,
    accept_sem: Arc<Semaphore>,
    accepted_tx: mpsc::Sender<RelayStream>,
    active_sockets: Arc<AtomicUsize>,
    auth: Arc<RelayClientAuth>,
    write_timeout: Duration,
    power_profile: PowerProfile,
    ready_tx: Option<oneshot::Sender<Result<bool, RuntimeError>>>,
    takeover: EpochTakeover,
    exit_notify: Arc<Notify>,
) -> EpochSocketHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let fatal = Arc::new(AtomicBool::new(false));
    let fatal_c = Arc::clone(&fatal);
    let spawned_at = TokioInstant::now();
    let task = tokio::spawn(async move {
        // Also wakes the manager when this task ends.
        let manager = TaskExitGuard(exit_notify);
        let mut reconnecting = false;
        let mut ready_tx = ready_tx;
        let mut backoff = BACKOFF_INITIAL;
        let mut accept_tasks: JoinSet<()> = JoinSet::new();
        // Once the relay has taken this epoch, only a `Core` error ends the task.
        let mut registered = false;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            // The manager sleeps on a timer that stands still while the host is suspended. A
            // reconnect, as after a resume, has it read the wall clock again.
            if std::mem::replace(&mut reconnecting, true) {
                manager.0.notify_one();
            }
            let (
                mut control_ws,
                verified_host,
                nonce,
                srv_epoch,
                auth_required,
                server_fast_open,
                server_standby,
            ) = match connect_and_verify_v2_challenge(
                &relay_url,
                &expected_host,
                ws_control_config(),
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    // A refusal that will not change ends an epoch the relay never took. Other
                    // failures are tried again: `bind` may still succeed on the other epochs.
                    let give_up = matches!(err, RuntimeError::Core(_))
                        || (!registered && is_final_relay_error(&err));
                    if give_up {
                        fatal_c.store(true, Ordering::Release);
                    }
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(err));
                        break;
                    }
                    if give_up {
                        warn_given_up(&err);
                        break;
                    }
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(jittered_backoff(backoff)) => {}
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    continue;
                }
            };
            let sig = match sign_v2_relay_register(&mailbox, verified_host.as_str(), &nonce) {
                Ok(s) => s,
                Err(err) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(err.into()));
                    }
                    fatal_c.store(true, Ordering::Release);
                    break;
                }
            };
            let reg_auth = match build_relay_auth_proof(
                &auth,
                auth_required.as_deref(),
                "register",
                verified_host.as_str(),
                &nonce,
                &mailbox.mailbox_id,
            ) {
                Ok(proof) => proof,
                Err(err) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(err));
                    } else {
                        warn_given_up(&err);
                    }
                    fatal_c.store(true, Ordering::Release);
                    break;
                }
            };
            let mailbox_b64 = mailbox.mailbox_id_b64url();
            let register = RelayV2ClientMsg::Register {
                mailbox_id: mailbox_b64.clone(),
                epoch: mailbox.epoch,
                sig: b64url_encode(&sig),
                auth: reg_auth,
                fast_open: server_fast_open.then_some(true),
            };
            let answer = match send_v2_control_msg(&mut control_ws, &register, write_timeout).await
            {
                Ok(()) => recv_v2_control_msg(&mut control_ws).await,
                Err(err) => Err(err),
            };
            let failed = match answer {
                Ok(RelayV2ServerMsg::Registered { mailbox_id, epoch })
                    if mailbox_id == mailbox_b64 && epoch == mailbox.epoch =>
                {
                    None
                }
                Ok(RelayV2ServerMsg::Error { code }) => {
                    Some(register_refusal(&code, srv_epoch, mailbox.epoch))
                }
                Ok(other) => Some(RuntimeError::Protocol(format!(
                    "unexpected v2 relay register response: {other:?}"
                ))),
                Err(err) => Some(err),
            };
            if let Some(err) = failed {
                let give_up = !registered && is_final_relay_error(&err);
                if give_up {
                    fatal_c.store(true, Ordering::Release);
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(err));
                    break;
                }
                if give_up {
                    warn_given_up(&err);
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(jittered_backoff(backoff)) => {}
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
            registered = true;

            let connected_at = TokioInstant::now();
            active_sockets.fetch_add(1, Ordering::AcqRel);
            let _socket_guard = ActiveSocketGuard(Arc::clone(&active_sockets));
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(server_standby));
            }

            let idle_sleep = tokio::time::sleep(CONTROL_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);
            let ping_sleep = tokio::time::sleep(coalesced_ping_delay(power_profile));
            tokio::pin!(ping_sleep);
            let disconnected = loop {
                if *shutdown_rx.borrow() {
                    let _ = timeout(write_timeout, control_ws.close(None)).await;
                    break false;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        let _ = timeout(write_timeout, control_ws.close(None)).await;
                        break false;
                    }
                    () = &mut idle_sleep => {
                        let _ = timeout(write_timeout, control_ws.close(None)).await;
                        break true;
                    }
                    () = &mut ping_sleep => {
                        ping_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                        if !timeout(
                            write_timeout,
                            control_ws.send(Message::Ping(Vec::new().into())),
                        )
                        .await
                        .is_ok_and(|res| res.is_ok())
                        {
                            let _ = timeout(write_timeout, control_ws.close(None)).await;
                            break true;
                        }
                    }
                    Some(_) = accept_tasks.join_next(), if !accept_tasks.is_empty() => {}
                    maybe_msg = control_ws.next() => {
                        match maybe_msg {
                            Some(Ok(Message::Text(text))) => {
                                idle_sleep
                                    .as_mut()
                                    .reset(TokioInstant::now() + CONTROL_IDLE_TIMEOUT);
                                ping_sleep
                                    .as_mut()
                                    .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                                if matches!(
                                    serde_json::from_str::<RelayV2ServerMsg>(&text),
                                    Ok(RelayV2ServerMsg::Error { code }) if code == "replaced"
                                ) {
                                    takeover.trigger();
                                    let _ = timeout(write_timeout, control_ws.close(None)).await;
                                    break false;
                                }
                                if let Ok(RelayV2ServerMsg::Incoming {
                                    mailbox_id: inc_mailbox_b64,
                                    epoch: inc_epoch,
                                    conn_id,
                                    dial_nonce,
                                    dial_token,
                                    init_frame,
                                }) = serde_json::from_str::<RelayV2ServerMsg>(&text)
                                {
                                    let (
                                        Ok(inc_mailbox_bytes),
                                        Ok(conn_id_bytes),
                                        Ok(dial_nonce_bytes),
                                        Ok(dial_token_bytes),
                                    ) = (
                                        b64url_decode_array::<32>(&inc_mailbox_b64),
                                        b64url_decode_array::<16>(&conn_id),
                                        b64url_decode_array::<32>(&dial_nonce),
                                        b64url_decode_array::<32>(&dial_token),
                                    ) else {
                                        continue;
                                    };
                                    if inc_mailbox_bytes != mailbox.mailbox_id || inc_epoch != mailbox.epoch {
                                        continue;
                                    }

                                    let matched_mailbox = {
                                        let mut cache = replay_cache
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        let win = window
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        verify_and_record_v2_relay_dial(
                                            &mut cache,
                                            &win,
                                            &verified_host,
                                            inc_epoch,
                                            &dial_nonce_bytes,
                                            &conn_id_bytes,
                                            &dial_token_bytes,
                                        )
                                        .ok()
                                        .cloned()
                                    };
                                    let Some(matched_mailbox) = matched_mailbox else {
                                        continue;
                                    };
                                    let Ok(init_bytes) = decode_incoming_init_frame(init_frame.as_deref()) else {
                                        continue;
                                    };

                                    let Ok(permit) = Arc::clone(&accept_sem).try_acquire_owned() else {
                                        continue;
                                    };
                                    let url_c = relay_url.clone();
                                    let host_c = expected_host.clone();
                                    let tx_c = accepted_tx.clone();
                                    let auth_c = Arc::clone(&auth);
                                    accept_tasks.spawn(async move {
                                        let _permit = permit;
                                        if let Ok(stream) = accept_one_v2_stream(
                                            &url_c,
                                            &host_c,
                                            &matched_mailbox,
                                            &conn_id,
                                            &conn_id_bytes,
                                            init_bytes,
                                            &auth_c,
                                            write_timeout,
                                        )
                                        .await
                                        {
                                            let _ = timeout(CONTROL_TIMEOUT, tx_c.send(stream)).await;
                                        }
                                    });
                                }
                            }
                            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                                idle_sleep
                                    .as_mut()
                                    .reset(TokioInstant::now() + CONTROL_IDLE_TIMEOUT);
                            }
                            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break true,
                            Some(Ok(_)) => {}
                        }
                    }
                }
            };
            drop(_socket_guard);
            if !disconnected || *shutdown_rx.borrow() {
                break;
            }
            if connected_at.elapsed() >= STABLE_UPTIME_RESET {
                backoff = BACKOFF_INITIAL;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(jittered_backoff(backoff)) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
        accept_tasks.abort_all();
    });
    EpochSocketHandle {
        shutdown_tx,
        task,
        fatal,
        spawned_at,
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_one_v2_stream(
    relay_url: &str,
    expected_host: &str,
    mailbox: &DerivedMailbox,
    conn_id_b64: &str,
    conn_id_bytes: &[u8; 16],
    init_bytes: Vec<u8>,
    auth: &RelayClientAuth,
    write_timeout: Duration,
) -> Result<RelayStream, RuntimeError> {
    let (mut ws, verified_host, nonce, _srv_epoch, auth_required, _, _) =
        connect_and_verify_v2_challenge(relay_url, expected_host, ws_binary_config()).await?;
    let sig = sign_v2_relay_accept(mailbox, verified_host.as_str(), &nonce, conn_id_bytes)?;
    let acc_auth = build_relay_auth_proof(
        auth,
        auth_required.as_deref(),
        "accept",
        verified_host.as_str(),
        &nonce,
        &mailbox.mailbox_id,
    )?;
    send_v2_control_msg(
        &mut ws,
        &RelayV2ClientMsg::Accept {
            mailbox_id: mailbox.mailbox_id_b64url(),
            epoch: mailbox.epoch,
            conn_id: conn_id_b64.to_owned(),
            sig: b64url_encode(&sig),
            auth: acc_auth,
        },
        write_timeout,
    )
    .await?;

    match recv_v2_control_msg(&mut ws).await? {
        RelayV2ServerMsg::Ready { conn_id } if conn_id == conn_id_b64 => Ok(
            RelayStream::with_initial_bytes(ws, write_timeout, init_bytes),
        ),
        RelayV2ServerMsg::Error { code } => Err(RuntimeError::Protocol(format!(
            "v2 relay accept rejected: {code}"
        ))),
        other => Err(RuntimeError::Protocol(format!(
            "unexpected v2 relay accept response: {other:?}"
        ))),
    }
}

/// Dialer connecting through a Tendril `/v2/relay` endpoint using blinded epoch
/// `mailbox_id`s and authenticated HMAC-SHA256 `dial_token`s.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RelayV2Dialer {
    mailbox_secret: [u8; 32],
    #[zeroize(skip)]
    expected_host: Option<String>,
    #[zeroize(skip)]
    write_timeout: Duration,
    #[zeroize(skip)]
    allow_insecure_ws: bool,
    #[zeroize(skip)]
    unix_secs: Option<u64>,
    #[zeroize(skip)]
    auth: RelayClientAuth,
    /// Gated secret: fetched only after the relay connect (with its address check) and the
    /// challenge succeed; `mailbox_secret` is unused when set.
    #[zeroize(skip)]
    secret_source: Option<MailboxSecretSource>,
    /// No admission material may be presented: a relay demanding dial auth fails fast with
    /// `relay_auth_unconfigured`.
    #[zeroize(skip)]
    auth_withheld: bool,
}

/// Releases a peer's mailbox secret to one dial, or `None` when it is not authorized.
pub(crate) type MailboxSecretSource = Arc<dyn Fn() -> Option<Zeroizing<[u8; 32]>> + Send + Sync>;

impl std::fmt::Debug for RelayV2Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayV2Dialer")
            .field("expected_host", &self.expected_host)
            .field("allow_insecure_ws", &self.allow_insecure_ws)
            .field("mailbox_secret", &"<redacted>")
            .field("gated_secret", &self.secret_source.is_some())
            .field("auth", &self.auth)
            .field("auth_withheld", &self.auth_withheld)
            .finish()
    }
}

impl RelayV2Dialer {
    /// Constructs a [`RelayV2Dialer`] bound to the peer's 32-byte `mailbox_secret`.
    #[must_use]
    pub fn new(mailbox_secret: [u8; 32]) -> Self {
        Self {
            mailbox_secret,
            expected_host: None,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_insecure_ws: false,
            unix_secs: None,
            auth: RelayClientAuth::None,
            secret_source: None,
            auth_withheld: false,
        }
    }

    /// A dialer whose mailbox secret comes from `source`, consulted only after the relay
    /// connect and challenge succeed.
    #[must_use]
    pub(crate) fn gated(source: MailboxSecretSource) -> Self {
        let mut dialer = Self::new([0; 32]);
        dialer.secret_source = Some(source);
        dialer
    }

    /// Marks admission material as withheld: a relay demanding dial auth fails fast with
    /// `relay_auth_unconfigured` before the secret is fetched or a dial is sent.
    #[must_use]
    pub(crate) fn with_auth_withheld(mut self, withheld: bool) -> Self {
        self.auth_withheld = withheld;
        self
    }

    /// Explicitly permits cleartext `ws://` outside loopback hosts.
    #[must_use]
    pub fn with_allow_insecure_ws(mut self, allow: bool) -> Self {
        self.allow_insecure_ws = allow;
        self
    }

    /// Requires the server `Challenge.host` field to match `host` after canonicalization.
    #[must_use]
    pub fn with_expected_host(mut self, host: impl Into<String>) -> Self {
        self.expected_host = Some(host.into());
        self
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Pins the dialer clock to `unix_secs` for deterministic epoch testing.
    #[must_use]
    pub fn with_unix_secs(mut self, unix_secs: u64) -> Self {
        self.unix_secs = Some(unix_secs);
        self
    }

    /// Attaches stateless admission credentials for relays requiring dial auth.
    #[must_use]
    pub fn with_auth(mut self, auth: RelayClientAuth) -> Self {
        warn_multi_epoch_ticket(&auth);
        self.auth = auth;
        self
    }

    /// Connects through `relay_url` for the current epoch derived from clock.
    pub async fn connect(&self, relay_url: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.connect_with_init(relay_url, None)
            .await
            .map(|(stream, _)| stream)
    }

    /// Connects through `relay_url` for the current epoch, optionally sending `init_frame`
    /// inside `Dial` when the relay advertises `fast_open`. Returns `(stream, fast_open_sent)`.
    pub async fn connect_with_init(
        &self,
        relay_url: &str,
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        let epoch = epoch_for_unix(self.unix_secs.unwrap_or_else(current_unix_secs));
        self.connect_for_epoch_with_init(relay_url, epoch, init_frame)
            .await
    }

    /// Connects through `relay_url` targeting an explicit epoch `epoch`.
    pub async fn connect_for_epoch(
        &self,
        relay_url: &str,
        epoch: u64,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.connect_for_epoch_with_init(relay_url, epoch, None)
            .await
            .map(|(stream, _)| stream)
    }

    /// Connects through `relay_url` targeting an explicit epoch `epoch`, optionally sending
    /// `init_frame` inside `Dial` when the relay advertises `fast_open`.
    pub async fn connect_for_epoch_with_init(
        &self,
        relay_url: &str,
        epoch: u64,
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        let parsed = super::validate_ws_url(relay_url, self.allow_insecure_ws)?;
        let required_host = extract_expected_host(&parsed, self.expected_host.as_deref())?;
        let (mut ws, verified_host, nonce, _srv_epoch, auth_required, server_fast_open, _) =
            connect_and_verify_v2_challenge(parsed.as_str(), &required_host, ws_binary_config())
                .await?;
        if self.auth_withheld
            && auth_required
                .as_deref()
                .is_some_and(|reqs| reqs.iter().any(|r| r == "dial"))
        {
            return Err(RuntimeError::Protocol(format!(
                "relay_auth_unconfigured: v2 relay '{}' requires admission credentials and its \
                 origin is not in relay_auth_origins",
                verified_host.as_str()
            )));
        }
        let secret = match &self.secret_source {
            Some(source) => source().ok_or_else(|| {
                RuntimeError::Protocol("relay_v2_not_authorized: mailbox secret withheld".into())
            })?,
            None => Zeroizing::new(self.mailbox_secret),
        };

        let mailbox = derive_epoch_mailbox(&secret, epoch);
        let conn_id = random_bytes::<16>()?;
        let conn_id_b64 = b64url_encode(&conn_id);
        let dial_token = sign_v2_relay_dial(&mailbox, verified_host.as_str(), &nonce, &conn_id)?;
        let dial_auth = build_relay_auth_proof(
            &self.auth,
            auth_required.as_deref(),
            "dial",
            verified_host.as_str(),
            &nonce,
            &mailbox.mailbox_id,
        )?;
        let (init_b64, fast_open_sent) = encode_fast_open_init_frame(init_frame, server_fast_open)?;

        send_v2_control_msg(
            &mut ws,
            &RelayV2ClientMsg::Dial {
                target_mailbox_id: mailbox.mailbox_id_b64url(),
                epoch,
                conn_id: conn_id_b64.clone(),
                dial_token: b64url_encode(&dial_token),
                auth: dial_auth,
                init_frame: init_b64,
            },
            self.write_timeout,
        )
        .await?;

        match recv_v2_control_msg(&mut ws).await? {
            RelayV2ServerMsg::Ready { conn_id } if conn_id == conn_id_b64 => Ok((
                Box::new(
                    RelayStream::new(ws, self.write_timeout).with_fast_open_sent(fast_open_sent),
                ),
                fast_open_sent,
            )),
            RelayV2ServerMsg::Error { code } if code == "offline" => {
                Err(RuntimeError::RelayOffline(RelayOffline::V2Dial))
            }
            RelayV2ServerMsg::Error { code } => Err(RuntimeError::Protocol(format!(
                "v2 relay dial rejected: {code}"
            ))),
            other => Err(RuntimeError::Protocol(format!(
                "unexpected v2 relay dial response: {other:?}"
            ))),
        }
    }
}

#[async_trait]
impl PathDialer for RelayV2Dialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Relay
    }

    fn supports_fast_open(&self) -> bool {
        true
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.dial_with_init(endpoint, None)
            .await
            .map(|(stream, _)| stream)
    }

    async fn dial_with_init(
        &self,
        endpoint: &str,
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        let url = endpoint.split_once('#').map_or(endpoint, |(u, _)| u);
        self.connect_with_init(url, init_frame).await
    }
}

/// Returns `true` when `entry` is active and not revoked by any stored CRL, sibling entry, or
/// trust anchor.
#[must_use]
pub fn is_usable_v2_entry(roster: &Roster, entry: &RosterEntry) -> bool {
    entry.state == PeerState::Active
        && !roster.revokes_device(
            &entry.device_id,
            &entry.static_pub,
            entry
                .signing_pub
                .as_ref()
                .map(tendril_core::crypto::HybridSigningPublicKey::ed25519_bytes),
            None,
        )
}

/// Collects `(peer_id, mailbox_secret)` pairs for every active, non-CRL-revoked peer with v2 secrets.
#[must_use]
pub fn active_v2_mailbox_secrets(roster: &Roster) -> Vec<(String, Zeroizing<[u8; 32]>)> {
    let mut out = Vec::new();
    for (peer_id, entry) in roster.entries() {
        if is_usable_v2_entry(roster, entry)
            && let Some(ref secrets) = entry.v2_secrets
        {
            out.push((peer_id.clone(), Zeroizing::new(*secrets.mailbox_secret())));
        }
    }
    out
}

/// Maps active, non-CRL-revoked peer IDs to their Wire v2 mailbox secret.
#[must_use]
pub fn usable_v2_mailbox_map(roster: &Roster) -> HashMap<String, Zeroizing<[u8; 32]>> {
    active_v2_mailbox_secrets(roster).into_iter().collect()
}

/// Resolves the Wire v2 mailbox secret for `target_host_id`, failing closed on unknown, revoked,
/// CRL-revoked, pending, or v2-less roster entries.
pub fn lookup_v2_mailbox_secret_for_target(
    roster: &Roster,
    target_host_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let entry = roster
        .get(target_host_id)
        .ok_or_else(|| CoreError::PeerNotFound(target_host_id.to_owned()))?;
    if entry.state == PeerState::Revoked || roster.crl_revokes_entry(entry) {
        return Err(CoreError::PeerRevoked(target_host_id.to_owned()));
    }
    if entry.state != PeerState::Active {
        return Err(CoreError::PeerPending(target_host_id.to_owned()));
    }
    entry
        .v2_secrets
        .as_ref()
        .map(|s| Zeroizing::new(*s.mailbox_secret()))
        .ok_or(CoreError::ProtocolViolation(
            "target has no v2 mailbox_secret",
        ))
}

/// Resolves the Wire v2 mailbox secret for an endpoint/pin pair, enforcing `is_usable_v2_entry`.
pub fn lookup_v2_mailbox_secret_for_pair(
    roster: &Roster,
    pinned: Option<&PinnedHost>,
    endpoint: &str,
    now_unix: u64,
) -> Result<Zeroizing<[u8; 32]>, RuntimeError> {
    if let Some(pin) = pinned {
        if let Some(ref hid) = pin.host_id
            && let Some(entry) = roster.get(hid)
            && is_usable_v2_entry(roster, entry)
            && let Some(ref secrets) = entry.v2_secrets
        {
            return Ok(Zeroizing::new(*secrets.mailbox_secret()));
        }
        for (_, entry) in roster.entries() {
            if is_usable_v2_entry(roster, entry)
                && entry.static_pub == pin.static_pub
                && let Some(ref secrets) = entry.v2_secrets
            {
                return Ok(Zeroizing::new(*secrets.mailbox_secret()));
            }
        }
    }
    if let Some((_, frag)) = endpoint.split_once('#')
        && !frag.is_empty()
    {
        for (_, entry) in roster.entries() {
            if is_usable_v2_entry(roster, entry)
                && let Some(ref secrets) = entry.v2_secrets
            {
                let win = derive_epoch_mailbox_window(secrets.mailbox_secret(), now_unix);
                if win
                    .mailboxes()
                    .iter()
                    .any(|mb| mb.mailbox_id_b64url() == frag)
                {
                    return Ok(Zeroizing::new(*secrets.mailbox_secret()));
                }
            }
        }
    }
    Err(RuntimeError::Protocol(
        "no matching v2 mailbox_secret in roster for /v2/relay endpoint".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tendril_core::identity::EndpointIdentity;
    use tendril_core::relay_auth::RelayAuthRole;
    use tendril_core::v2::RELAY_V2_EPOCH_SECS;

    use super::*;

    #[tokio::test]
    async fn replaced_v2_listener_returns_closed_without_reregistering() {
        let relay = crate::providers::EmbeddedRelay::bind_local("127.0.0.1")
            .await
            .expect("relay");
        let secret = [0x6B; 32];
        let mut old = RelayV2Listener::bind(relay.ws_v2_url(), None, secret, DEFAULT_WRITE_TIMEOUT)
            .await
            .expect("bind old v2 listener");
        let mut new = RelayV2Listener::bind(relay.ws_v2_url(), None, secret, DEFAULT_WRITE_TIMEOUT)
            .await
            .expect("bind displacing v2 listener");

        let ended = timeout(Duration::from_secs(5), old.accept())
            .await
            .expect("replaced v2 listener kept waiting for streams");
        assert!(matches!(ended, Err(RuntimeError::Closed)));
        assert!(old.was_replaced());
        assert_eq!(old.active_control_socket_count(), 0);
        assert_eq!(old.active_standby_socket_count(), 0);

        let _stream = RelayV2Dialer::new(secret)
            .connect(&relay.ws_v2_url())
            .await
            .expect("dial displacing v2 listener");
        timeout(Duration::from_secs(5), new.accept())
            .await
            .expect("displacing v2 listener accepts in time")
            .expect("displacing v2 listener stream");
        assert!(!new.was_replaced());
        assert_eq!(new.active_control_socket_count(), 3);
        relay.shutdown().await.expect("stop relay");
    }

    #[test]
    fn control_ping_delay_is_jittered_within_bounds() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let d = crate::providers::relay::jittered_ping_delay();
            assert!(
                d >= Duration::from_millis(crate::providers::relay::CONTROL_PING_MIN_MS),
                "{d:?}"
            );
            assert!(
                d <= Duration::from_millis(crate::providers::relay::CONTROL_PING_MAX_MS),
                "{d:?}"
            );
            seen.insert(d);
        }
        assert!(seen.len() > 1, "ping delay must not be constant");
    }

    struct WarnCounter(Arc<AtomicUsize>);

    impl tracing::Subscriber for WarnCounter {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn multi_epoch_ticket_emits_linkability_warning() {
        let id = EndpointIdentity::generate().expect("identity");
        let now = 1_795_132_800 - (1_795_132_800 % RELAY_V2_EPOCH_SECS);
        let target = b64url_encode(
            id.signing_key()
                .ed25519_signing_key()
                .verifying_key()
                .as_bytes(),
        );
        let spanning = id
            .mint_relay_ticket(
                "relay.example",
                RelayAuthRole::Dial,
                &target,
                now,
                RELAY_V2_EPOCH_SECS * 2,
            )
            .expect("mint spanning");
        assert!(spanning.spans_multiple_v2_epochs());
        let single = id
            .mint_relay_ticket("relay.example", RelayAuthRole::Dial, &target, now, 60)
            .expect("mint single");
        assert!(!single.spans_multiple_v2_epochs());

        let warns = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::with_default(WarnCounter(Arc::clone(&warns)), || {
            warn_multi_epoch_ticket(&RelayClientAuth::Ticket(single));
            warn_multi_epoch_ticket(&RelayClientAuth::None);
            assert_eq!(warns.load(Ordering::SeqCst), 0);
            warn_multi_epoch_ticket(&RelayClientAuth::Ticket(spanning));
            assert_eq!(warns.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn low_power_epoch_window_collapses_mid_hour_and_keeps_skew_overlap() {
        let secret = [0x42; 32];
        let base_epoch = 500_000u64;
        let epoch_start = base_epoch * RELAY_V2_EPOCH_SECS;

        let mid_unix = epoch_start + 1_800;
        let win_mid = derive_epoch_mailbox_window(&secret, mid_unix);
        let mid_mailboxes = desired_epoch_mailboxes(&win_mid, mid_unix, Some(120));
        assert_eq!(mid_mailboxes.len(), 1);
        assert_eq!(mid_mailboxes[0].epoch, base_epoch);
        assert_eq!(
            next_epoch_transition_delay(mid_unix, Some(120)),
            Duration::from_secs(RELAY_V2_EPOCH_SECS - 120 - 1_800)
        );

        let after_unix = epoch_start + 60;
        let after_mailboxes = desired_epoch_mailboxes(&win_mid, after_unix, Some(120));
        assert_eq!(
            after_mailboxes.iter().map(|m| m.epoch).collect::<Vec<_>>(),
            vec![base_epoch - 1, base_epoch]
        );
        assert_eq!(
            next_epoch_transition_delay(after_unix, Some(120)),
            Duration::from_secs(60)
        );

        let before_unix = epoch_start + RELAY_V2_EPOCH_SECS - 60;
        let before_mailboxes = desired_epoch_mailboxes(&win_mid, before_unix, Some(120));
        assert_eq!(
            before_mailboxes.iter().map(|m| m.epoch).collect::<Vec<_>>(),
            vec![base_epoch, base_epoch + 1]
        );
        assert_eq!(
            next_epoch_transition_delay(before_unix, Some(120)),
            Duration::from_secs(60)
        );

        assert_eq!(desired_epoch_mailboxes(&win_mid, mid_unix, None).len(), 3);
    }

    #[tokio::test]
    async fn low_power_v2_listener_uses_one_mid_hour_socket_and_zero_standby() {
        use std::sync::atomic::AtomicU64;
        use tendril_relay::server::RelayConfig;

        use crate::EmbeddedRelay;

        let epoch_base = 500_000 * RELAY_V2_EPOCH_SECS;
        let epoch_mid = epoch_base + 1_800;
        let clock = Arc::new(AtomicU64::new(epoch_mid));
        let read_clock = Arc::clone(&clock);
        let relay = EmbeddedRelay::start(RelayConfig {
            host: "127.0.0.1".to_owned(),
            clock: Some(Arc::new(move || read_clock.load(Ordering::Acquire))),
            ..RelayConfig::default()
        })
        .await
        .expect("start relay");

        let listener = RelayV2Listener::bind_with_config(
            relay.ws_v2_url(),
            [0x33; 32],
            RelayV2ListenerConfig {
                expected_host: Some("127.0.0.1".to_owned()),
                unix_secs: Some(epoch_mid),
                power_profile: PowerProfile::LowPower,
                ..RelayV2ListenerConfig::default()
            },
        )
        .await
        .expect("bind low power v2 listener mid-hour");
        assert_eq!(listener.active_control_socket_count(), 1);
        assert_eq!(listener.active_standby_socket_count(), 0);
        drop(listener);

        let epoch_overlap = epoch_base + 60;
        clock.store(epoch_overlap, Ordering::Release);
        let boundary = RelayV2Listener::bind_with_config(
            relay.ws_v2_url(),
            [0x34; 32],
            RelayV2ListenerConfig {
                expected_host: Some("127.0.0.1".to_owned()),
                unix_secs: Some(epoch_overlap),
                power_profile: PowerProfile::LowPower,
                ..RelayV2ListenerConfig::default()
            },
        )
        .await
        .expect("bind low power v2 listener at overlap boundary");
        assert_eq!(boundary.active_control_socket_count(), 2);
        assert_eq!(boundary.active_standby_socket_count(), 0);
        drop(boundary);
        relay.shutdown().await.expect("stop relay");
    }

    #[tokio::test]
    async fn over_limit_answer_in_place_of_the_challenge_is_not_final() {
        use tendril_relay::IpCidr;
        use tendril_relay::server::RelayConfig;

        use super::super::relay::{RelayListener, is_final_relay_error};
        use crate::EmbeddedRelay;

        // Behind a trusted proxy the relay upgrades first and refuses in a frame.
        let relay = EmbeddedRelay::start(RelayConfig {
            host: "127.0.0.1".to_owned(),
            trusted_proxies: vec!["127.0.0.1/32".parse::<IpCidr>().expect("cidr")],
            max_active_per_ip: 0,
            ..RelayConfig::default()
        })
        .await
        .expect("relay");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x46; 32]);
        let v1 = RelayListener::bind(relay.ws_url(), None, key, DEFAULT_WRITE_TIMEOUT)
            .await
            .map(drop)
            .expect_err("v1 is refused");
        let v2 = RelayV2Listener::bind(relay.ws_v2_url(), None, [0x46; 32], DEFAULT_WRITE_TIMEOUT)
            .await
            .map(drop)
            .expect_err("v2 is refused");
        for err in [v1, v2] {
            assert!(err.to_string().contains("rate_limited"), "{err}");
            assert!(!is_final_relay_error(&err), "{err}");
        }
    }

    #[test]
    fn hour_turn_tries_a_given_up_current_epoch_again() {
        // (epoch, gave up)
        let tasks = [(10, true), (11, true), (12, true), (13, false)];
        // The hour turns from 10 to 11: 10 and 13 are outside the window, 11 is current.
        assert_eq!(
            epochs_to_drop(tasks.into_iter(), &[11, 12], Some(11)),
            [10, 11, 13]
        );
        assert!(epochs_to_drop(tasks.into_iter(), &[10, 11, 12, 13], None).is_empty());
    }

    #[tokio::test]
    async fn fatal_epoch_task_does_not_spin_respawn() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = tcp.local_addr().expect("local addr");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let count_srv = Arc::clone(&accept_count);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp.accept().await else {
                    break;
                };
                let n = count_srv.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let host = if n == 0 {
                        "127.0.0.1".to_owned()
                    } else {
                        // Post-bind challenge host mismatch yields RuntimeError::Core(_),
                        // which must mark the epoch task fatal instead of respawning at 10 Hz.
                        "wrong.example".to_owned()
                    };
                    let challenge = RelayV2ServerMsg::Challenge {
                        nonce: b64url_encode(&[7u8; 32]),
                        host,
                        epoch: 500_000,
                        max_frame: MAX_RELAY_FRAME_LEN,
                        auth_required: None,
                        fast_open: Some(false),
                        standby: Some(false),
                    };
                    let _ = ws
                        .send(Message::Text(
                            serde_json::to_string(&challenge).expect("json").into(),
                        ))
                        .await;
                    if n == 0
                        && let Some(Ok(Message::Text(reg_raw))) = ws.next().await
                        && let Ok(RelayV2ClientMsg::Register {
                            mailbox_id, epoch, ..
                        }) = serde_json::from_str::<RelayV2ClientMsg>(&reg_raw)
                    {
                        let reg = RelayV2ServerMsg::Registered { mailbox_id, epoch };
                        let _ = ws
                            .send(Message::Text(
                                serde_json::to_string(&reg).expect("json").into(),
                            ))
                            .await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = ws.close(None).await;
                    }
                });
            }
        });

        let epoch_mid = 500_000 * RELAY_V2_EPOCH_SECS + 1_800;
        let listener = RelayV2Listener::bind_with_config(
            format!("ws://{addr}/v2/relay"),
            [0x44; 32],
            RelayV2ListenerConfig {
                expected_host: Some("127.0.0.1".to_owned()),
                unix_secs: Some(epoch_mid),
                power_profile: PowerProfile::LowPower,
                allow_insecure_ws: true,
                ..RelayV2ListenerConfig::default()
            },
        )
        .await
        .expect("bind");

        tokio::time::sleep(Duration::from_millis(450)).await;
        assert_eq!(
            accept_count.load(Ordering::Acquire),
            2,
            "fatal post-bind core error must not trigger repeated 100ms respawns"
        );
        drop(listener);
        server.abort();
    }

    /// Each `register` or `standby` request a scripted relay got, as `(epoch, standby)`.
    type Asked = Arc<Mutex<Vec<(u64, bool)>>>;

    /// A relay whose challenge names `relay_epoch`. It refuses a request with the code
    /// `refusal(epoch, standby, times asked before)` returns, and accepts it on `None`.
    async fn scripted_relay(
        relay_epoch: u64,
        refusal: impl Fn(u64, bool, usize) -> Option<&'static str> + Send + Sync + 'static,
    ) -> (String, Asked) {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("ws://{}/v2/relay", tcp.local_addr().expect("local addr"));
        let asked = Asked::default();
        let log = Arc::clone(&asked);
        let refusal = Arc::new(refusal);
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let (log, refusal) = (Arc::clone(&log), Arc::clone(&refusal));
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let send = |msg: &RelayV2ServerMsg| {
                        Message::Text(serde_json::to_string(msg).expect("json").into())
                    };
                    let challenge = RelayV2ServerMsg::Challenge {
                        nonce: b64url_encode(&[7u8; 32]),
                        host: "127.0.0.1".to_owned(),
                        epoch: relay_epoch,
                        max_frame: MAX_RELAY_FRAME_LEN,
                        auth_required: None,
                        fast_open: Some(false),
                        standby: Some(true),
                    };
                    let _ = ws.send(send(&challenge)).await;
                    let Some(Ok(Message::Text(raw))) = ws.next().await else {
                        return;
                    };
                    let (mailbox_id, epoch, standby) = match serde_json::from_str(&raw) {
                        Ok(RelayV2ClientMsg::Register {
                            mailbox_id, epoch, ..
                        }) => (mailbox_id, epoch, false),
                        Ok(RelayV2ClientMsg::Standby {
                            mailbox_id, epoch, ..
                        }) => (mailbox_id, epoch, true),
                        _ => return,
                    };
                    let before = {
                        let mut log = log.lock().expect("asked");
                        let before = log.iter().filter(|ask| **ask == (epoch, standby)).count();
                        log.push((epoch, standby));
                        before
                    };
                    let reply = match refusal(epoch, standby, before) {
                        Some(code) => RelayV2ServerMsg::Error { code: code.into() },
                        None if standby => RelayV2ServerMsg::StandbyReady { mailbox_id, epoch },
                        None => RelayV2ServerMsg::Registered { mailbox_id, epoch },
                    };
                    let _ = ws.send(send(&reply)).await;
                    while let Some(Ok(_)) = ws.next().await {}
                });
            }
        });
        (url, asked)
    }

    fn times_asked(asked: &Asked, epoch: u64, standby: bool) -> usize {
        let log = asked.lock().expect("asked");
        log.iter().filter(|ask| **ask == (epoch, standby)).count()
    }

    async fn bind_pinned(
        url: String,
        unix_secs: u64,
        power_profile: PowerProfile,
    ) -> Result<RelayV2Listener, RuntimeError> {
        let config = RelayV2ListenerConfig {
            expected_host: Some("127.0.0.1".to_owned()),
            unix_secs: Some(unix_secs),
            power_profile,
            allow_insecure_ws: true,
            ..RelayV2ListenerConfig::default()
        };
        RelayV2Listener::bind_with_config(url, [0x45; 32], config).await
    }

    /// Just before the hour: `LowPower` registers the current epoch `500_000` and the next.
    const LATE_IN_THE_HOUR: u64 = 500_001 * RELAY_V2_EPOCH_SECS - 60;

    /// Forwards to the relay at `url`. Aborting the returned tasks cuts the open connections.
    async fn cuttable(url: &str) -> (String, Arc<Mutex<JoinSet<()>>>) {
        let to = url
            .trim_start_matches("ws://")
            .trim_end_matches("/v2/relay")
            .to_owned();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let link = format!("ws://{}/v2/relay", tcp.local_addr().expect("local addr"));
        let conns = Arc::new(Mutex::new(JoinSet::new()));
        let open = Arc::clone(&conns);
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = tcp.accept().await {
                let to = to.clone();
                open.lock().expect("conns").spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        (link, conns)
    }

    #[test]
    fn a_clock_refusal_survives_redaction() {
        let text = register_refusal("unauthorized", 500_000, 500_005).to_string();
        assert!(text.contains("epoch_skew"), "{text}");
        assert_eq!(crate::redact::redact_text(&text), text);
    }

    /// Puts the test clock back when a test ends, however it ends.
    struct ClockReset;

    impl Drop for ClockReset {
        fn drop(&mut self) {
            CLOCK_JUMP.set(0);
        }
    }

    #[tokio::test]
    async fn reconnect_after_the_host_slept_registers_the_current_epoch() {
        let _clock = ClockReset;
        for power_profile in [PowerProfile::LowPower, PowerProfile::Standard] {
            CLOCK_JUMP.set(0);
            let (url, asked) = scripted_relay(500_000, |_, _, _| None).await;
            let (url, conns) = cuttable(&url).await;
            let config = RelayV2ListenerConfig {
                expected_host: Some("127.0.0.1".to_owned()),
                power_profile,
                allow_insecure_ws: true,
                ..RelayV2ListenerConfig::default()
            };
            let listener = RelayV2Listener::bind_with_config(url, [0x45; 32], config)
                .await
                .expect("bind");

            // Let the manager go to sleep on its timer first. Then the wall clock moves on
            // and the timers do not.
            tokio::time::sleep(Duration::from_millis(100)).await;
            CLOCK_JUMP.set(5 * RELAY_V2_EPOCH_SECS);
            conns.lock().expect("conns").abort_all();

            timeout(Duration::from_secs(5), async {
                while times_asked(&asked, epoch_for_unix(current_unix_secs()), false) == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the current epoch is registered");
            drop(listener);
        }
    }

    #[tokio::test]
    async fn neighbour_epoch_refused_at_bind_is_registered_later() {
        let (url, _) = scripted_relay(500_000, |epoch, _, before| {
            (epoch == 500_001 && before == 0).then_some("rate_limited")
        })
        .await;
        let listener = bind_pinned(url, LATE_IN_THE_HOUR, PowerProfile::LowPower)
            .await
            .expect("bind");

        timeout(Duration::from_secs(5), async {
            while listener.active_control_socket_count() < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the next epoch is registered");
    }

    #[tokio::test]
    async fn neighbour_epoch_refused_for_good_is_not_asked_again() {
        let (url, asked) = scripted_relay(500_000, |epoch, _, _| {
            (epoch == 500_001).then_some("unauthorized")
        })
        .await;
        let listener = bind_pinned(url, LATE_IN_THE_HOUR, PowerProfile::LowPower)
            .await
            .expect("the current epoch still works");

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(times_asked(&asked, 500_001, false), 1);
        assert_eq!(listener.active_control_socket_count(), 1);
    }

    #[tokio::test]
    async fn refusal_for_good_on_a_later_try_ends_the_retries() {
        let warns = Arc::new(AtomicUsize::new(0));
        let _log = tracing::subscriber::set_default(WarnCounter(Arc::clone(&warns)));
        // With one subscriber alone, `tracing` asks whichever thread meets a log line first
        // whether it is wanted, and the threads of other tests say no.
        let _second = tracing::Dispatch::new(WarnCounter(Arc::default()));
        let (url, asked) = scripted_relay(500_000, |epoch, _, before| {
            (epoch == 500_001).then_some(if before == 0 {
                "rate_limited"
            } else {
                "unauthorized"
            })
        })
        .await;
        let listener = bind_pinned(url, LATE_IN_THE_HOUR, PowerProfile::LowPower)
            .await
            .expect("bind");

        timeout(Duration::from_secs(5), async {
            while times_asked(&asked, 500_001, false) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("asked again after the passing refusal");
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(times_asked(&asked, 500_001, false), 2);
        assert_eq!(
            warns.load(Ordering::SeqCst),
            1,
            "one warning when it gives up"
        );
        drop(listener);
    }

    #[tokio::test]
    async fn bind_reports_why_the_current_epoch_failed() {
        // Just after the hour: the previous epoch is asked for first.
        let (url, _) = scripted_relay(500_000, |epoch, _, _| {
            Some(if epoch == 500_000 {
                "rate_limited"
            } else {
                "unauthorized"
            })
        })
        .await;
        let early = 500_000 * RELAY_V2_EPOCH_SECS + 60;
        let err = bind_pinned(url, early, PowerProfile::LowPower)
            .await
            .map(drop)
            .expect_err("nothing registered");
        assert!(err.to_string().contains("rate_limited"), "{err}");
    }

    #[tokio::test]
    async fn refusal_is_final_only_while_the_clocks_agree() {
        use super::super::relay::is_final_relay_error;

        let mid = 500_000 * RELAY_V2_EPOCH_SECS + 1_800;
        for (relay_epoch, agree) in [(500_005, false), (500_000, true)] {
            let (url, _) = scripted_relay(relay_epoch, |_, _, _| Some("unauthorized")).await;
            let err = bind_pinned(url, mid, PowerProfile::LowPower)
                .await
                .map(drop)
                .expect_err("refused");
            assert_eq!(is_final_relay_error(&err), agree, "{err}");
            assert_eq!(err.to_string().contains("clock"), !agree, "{err}");
        }
    }

    #[tokio::test]
    async fn refused_standby_is_not_asked_again() {
        let (url, asked) =
            scripted_relay(500_000, |_, standby, _| standby.then_some("unauthorized")).await;
        let mid = 500_000 * RELAY_V2_EPOCH_SECS + 1_800;
        let listener = bind_pinned(url, mid, PowerProfile::Standard)
            .await
            .expect("bind");

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            times_asked(&asked, 500_000, true),
            PowerProfile::Standard.standby_pool_size()
        );
        drop(listener);
    }

    #[test]
    fn lookup_v2_mailbox_helpers_reject_pending_revoked_and_crl_revoked() {
        use tendril_core::grants::{RevocationListUnsigned, sign_crl};
        use tendril_core::roster::{Roster, V2PeerSecrets};

        let host_pending = EndpointIdentity::generate().expect("pending");
        let host_active = EndpointIdentity::generate().expect("active");
        let host_revoked = EndpointIdentity::generate().expect("revoked");
        let anchor = EndpointIdentity::generate().expect("anchor");
        let mut roster = Roster::new();

        roster
            .record_pending_pair(
                *host_pending.static_key().public_bytes(),
                Some(host_pending.signing_key().public_key().clone()),
                "pending".to_owned(),
                "p".to_owned(),
                "111111".to_owned(),
            )
            .unwrap();
        roster
            .set_peer_v2_secrets(
                &host_pending.device_id(),
                V2PeerSecrets::new([0x11; 32], [0x12; 32]),
            )
            .unwrap();

        roster
            .insert_pinned_host(
                host_active.device_id(),
                "active".to_owned(),
                *host_active.static_key().public_bytes(),
                Some(host_active.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        roster
            .set_peer_v2_secrets(
                &host_active.device_id(),
                V2PeerSecrets::new([0x21; 32], [0x22; 32]),
            )
            .unwrap();

        roster
            .insert_pinned_host(
                host_revoked.device_id(),
                "revoked".to_owned(),
                *host_revoked.static_key().public_bytes(),
                Some(host_revoked.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        roster
            .set_peer_v2_secrets(
                &host_revoked.device_id(),
                V2PeerSecrets::new([0x31; 32], [0x32; 32]),
            )
            .unwrap();
        roster.revoke_peer(&host_revoked.device_id()).unwrap();

        assert!(lookup_v2_mailbox_secret_for_target(&roster, &host_pending.device_id()).is_err());
        assert!(lookup_v2_mailbox_secret_for_target(&roster, &host_revoked.device_id()).is_err());
        assert_eq!(
            *lookup_v2_mailbox_secret_for_target(&roster, &host_active.device_id()).unwrap(),
            [0x22; 32]
        );
        let all = active_v2_mailbox_secrets(&roster);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, host_active.device_id());

        let mb_pending =
            derive_epoch_mailbox(&[0x12; 32], epoch_for_unix(3600)).mailbox_id_b64url();
        let mb_active = derive_epoch_mailbox(&[0x22; 32], epoch_for_unix(3600)).mailbox_id_b64url();
        assert!(
            lookup_v2_mailbox_secret_for_pair(
                &roster,
                None,
                &format!("wss://r.example/v2/relay#{mb_pending}"),
                3600
            )
            .is_err()
        );
        assert_eq!(
            *lookup_v2_mailbox_secret_for_pair(
                &roster,
                None,
                &format!("wss://r.example/v2/relay#{mb_active}"),
                3600
            )
            .unwrap(),
            [0x22; 32]
        );

        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: "anchor-1".to_owned(),
                seq: 1,
                revoked_devices: vec![host_active.device_id()],
                revoked_nonces: Vec::new(),
                ts: "2026-11-28T00:00:00Z".to_owned(),
            },
            anchor.signing_key(),
        )
        .unwrap();
        roster
            .ingest_crl(crl, "anchor-1", anchor.signing_key().public_key())
            .unwrap();
        let mut json = serde_json::to_value(&roster).unwrap();
        json["entries"][host_active.device_id()]["state"] = "active".into();
        let crl_only: Roster = serde_json::from_value(json).unwrap();
        assert!(lookup_v2_mailbox_secret_for_target(&crl_only, &host_active.device_id()).is_err());
        assert!(
            lookup_v2_mailbox_secret_for_pair(
                &crl_only,
                None,
                &format!("wss://r.example/v2/relay#{mb_active}"),
                3600
            )
            .is_err()
        );
        assert!(active_v2_mailbox_secrets(&crl_only).is_empty());
    }
}
