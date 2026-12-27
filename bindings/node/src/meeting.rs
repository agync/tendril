//! Meeting mailboxes (ADR 0006): host, client and the diagnostic mailbox-key helper.
//!
//! Every function here is a thin wrapper over `tendril_runtime::meeting` and
//! `tendril_core::meeting`. A failure rejects with a `[tendril-code:CODE] ` prefix that
//! `index.js` moves onto the error's `code` property.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use tendril_core::error::CoreError;
use tendril_core::meeting::{
    MeetingAdmission, MeetingCode, MeetingId, MeetingRelayHost, meeting_mailbox_pub_for_host,
    meeting_mailbox_pub_for_url,
};
use tendril_core::roster::PeerState;
use tendril_core::v2::V2PairOutcome;
use tendril_runtime::redact::{redact_error, redact_text};
use tendril_runtime::{
    DEFAULT_PRE_AUTH_TIMEOUT, MeetingEvent, MeetingHost, MeetingHostOptions, MeetingIssuer,
    MeetingPairOptions, RuntimeError, pair_meeting,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::{Endpoint, as_32, attempt_message, f64_to_timeout_ms, f64_to_u64, u64_to_f64};

const CODE_TAG: &str = "tendril-code";

/// Rejects with `code` and `message`. The `index.js` wrapper reads the `[tendril-code:CODE] `
/// prefix back into the `code` property, because an async N-API method can reject only with a
/// napi status code.
pub(super) fn coded(code: &str, message: impl AsRef<str>) -> Error {
    Error::new(
        Status::GenericFailure,
        format!("[{CODE_TAG}:{code}] {}", redact_text(message.as_ref())),
    )
}

pub(super) fn core_err(err: &CoreError) -> Error {
    coded(err.code(), err.to_string())
}

pub(super) fn runtime_err(err: &RuntimeError) -> Error {
    coded(err.code(), redact_error(err))
}

/// The cancellation switches of in-flight calls, keyed by the id `index.js` registered.
static CANCELS: LazyLock<StdMutex<HashMap<u64, watch::Sender<bool>>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

fn cancels() -> std::sync::MutexGuard<'static, HashMap<u64, watch::Sender<bool>>> {
    CANCELS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ids of cancel switches. The addon is loaded once per process, so one counter serves every
/// `worker_threads` worker and no two threads ever share an id.
static NEXT_CANCEL_ID: AtomicU64 = AtomicU64::new(1);

/// Registers the switch of one call and returns its id. `index.js` calls it before the call
/// starts, so an abort that lands before the native future first runs still cancels it.
#[napi(js_name = "registerCancel")]
pub fn register_cancel() -> Result<f64> {
    let id = NEXT_CANCEL_ID.fetch_add(1, Ordering::Relaxed);
    let exact = u64_to_f64(id)?;
    cancels().insert(id, watch::channel(false).0);
    Ok(exact)
}

/// Flips the switch of a call: its Rust future is dropped at the next poll.
#[napi(js_name = "cancelCall")]
pub fn cancel_call(id: f64) -> Result<()> {
    let id = f64_to_u64(id, "cancel id")?;
    if let Some(tx) = cancels().get(&id) {
        tx.send_replace(true);
    }
    Ok(())
}

/// Forgets the switch of a finished call.
#[napi(js_name = "releaseCancel")]
pub fn release_cancel(id: f64) -> Result<()> {
    let id = f64_to_u64(id, "cancel id")?;
    cancels().remove(&id);
    Ok(())
}

fn subscribe_cancel(id: Option<f64>) -> Result<Option<watch::Receiver<bool>>> {
    let Some(id) = id else {
        return Ok(None);
    };
    let id = f64_to_u64(id, "cancel id")?;
    Ok(cancels().get(&id).map(watch::Sender::subscribe))
}

async fn flipped(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(rx) => {
            if rx.wait_for(|v| *v).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// The relay a URL names, spelled canonically: the lowercase scheme, the host in the form the
/// meeting salt uses (`MeetingRelayHost`), the explicit or default port and the rest of the URL,
/// followed by the salt host. Two spellings of one relay give one identity, so they share a host.
/// A URL that does not parse keeps its raw text, and `open` reports the error.
fn relay_identity(relay_url: &str, expected_host: Option<&str>) -> String {
    let raw = || format!("{relay_url}|{}", expected_host.unwrap_or(""));
    let Some((scheme, rest)) = relay_url.split_once("://") else {
        return raw();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let port_split = authority.rfind(':').filter(|i| {
        !authority[*i..].contains(']') && authority[i + 1..].bytes().all(|b| b.is_ascii_digit())
    });
    let scheme = scheme.to_ascii_lowercase();
    let port = port_split.map_or_else(
        || if scheme == "wss" { "443" } else { "80" }.to_owned(),
        |i| authority[i + 1..].to_owned(),
    );
    let (Ok(url_host), Ok(salt_host)) = (
        MeetingRelayHost::from_relay_url(relay_url, None),
        MeetingRelayHost::from_relay_url(relay_url, expected_host),
    ) else {
        return raw();
    };
    format!(
        "{scheme}://{}:{port}{tail}|{}",
        url_host.as_str(),
        salt_host.as_str()
    )
}

/// One host per distinct option set, so every meeting of an endpoint on the same relay shares
/// one book and its quota mirrors.
struct HostKey {
    /// [`relay_identity`] of `relay_url` and `expected_host`: what makes two keys one host.
    relay: String,
    relay_url: String,
    expected_host: Option<String>,
    issuer_seed: Option<Zeroizing<[u8; 32]>>,
    require_admission: bool,
    ttl_secs: Option<u64>,
}

impl HostKey {
    fn matches(&self, other: &Self) -> bool {
        self.relay == other.relay
            && self.issuer_seed.as_deref() == other.issuer_seed.as_deref()
            && self.require_admission == other.require_admission
            && self.ttl_secs == other.ttl_secs
    }
}

/// The meeting hosts of one endpoint.
pub(crate) struct MeetingState {
    hosts: StdMutex<Vec<(HostKey, Arc<MeetingHost>)>>,
    by_id: StdMutex<HashMap<MeetingId, Arc<MeetingHost>>>,
    closed: watch::Sender<bool>,
}

impl MeetingState {
    pub(crate) fn new() -> Self {
        Self {
            hosts: StdMutex::new(Vec::new()),
            by_id: StdMutex::new(HashMap::new()),
            closed: watch::channel(false).0,
        }
    }

    /// Ends every in-flight call and releases every host and its registrations.
    pub(crate) fn close(&self) {
        self.closed.send_replace(true);
        let hosts = std::mem::take(&mut *self.hosts.lock().unwrap_or_else(PoisonError::into_inner));
        let by_id = std::mem::take(&mut *self.by_id.lock().unwrap_or_else(PoisonError::into_inner));
        drop(by_id);
        drop(hosts);
    }

    fn host_for(
        &self,
        key: HostKey,
        make: impl FnOnce(&HostKey) -> MeetingHost,
    ) -> Arc<MeetingHost> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, host)) = hosts.iter().find(|(k, _)| k.matches(&key)) {
            return Arc::clone(host);
        }
        let host = Arc::new(make(&key));
        hosts.push((key, Arc::clone(&host)));
        host
    }

    fn remember(&self, id: MeetingId, host: &Arc<MeetingHost>) {
        self.by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Arc::clone(host));
    }

    fn host_of(&self, id: &MeetingId) -> Option<Arc<MeetingHost>> {
        self.by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    fn forget(&self, id: &MeetingId) {
        self.by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}

fn parse_meeting_id(raw: &str) -> Result<MeetingId> {
    let invalid = || coded("meeting_not_found", "meeting id is not 32 hex digits");
    if raw.len() != 32 || !raw.is_ascii() {
        return Err(invalid());
    }
    let mut bytes = [0u8; 16];
    for (slot, pair) in bytes.iter_mut().zip(raw.as_bytes().chunks(2)) {
        let digits = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *slot = u8::from_str_radix(digits, 16).map_err(|_| invalid())?;
    }
    Ok(MeetingId(bytes))
}

#[napi(object)]
pub struct MeetingOpenOptions {
    pub expected_host: Option<String>,
    pub ttl_secs: Option<f64>,
    /// A dedicated 32-byte issuer seed; the endpoint identity signs when it is absent.
    pub issuer_seed: Option<Buffer>,
    pub require_relay_admission: Option<bool>,
}

#[napi(object)]
pub struct OpenedMeeting {
    pub meeting_id: String,
    pub code: String,
    pub issued_at: f64,
    pub expires_at: f64,
    pub epochs: Vec<f64>,
    /// `ticket` or `open`.
    pub admission: String,
}

#[napi(object)]
pub struct MeetingEventInfo {
    /// `paired`, `failed` or `expired`.
    pub event: String,
    pub peer_id: Option<String>,
    pub sas: Option<String>,
    pub reason: Option<String>,
}

#[napi(object)]
pub struct MeetingPairOptionsInput {
    pub expected_host: Option<String>,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub allow_insecure_ws: Option<bool>,
    pub timeout_ms: Option<f64>,
}

#[napi(object)]
pub struct PairMeetingResult {
    pub host_id: String,
    pub host_device_id: String,
    pub sas: String,
    /// `pending` for a new claim, `active` for a host already confirmed under the same keys.
    pub state: String,
}

impl Endpoint {
    /// Runs `fut` until it ends, the caller cancels it or the endpoint closes. Dropping `fut`
    /// is what releases its work: `MeetingHost::open` closes the meeting it started.
    async fn meeting_call<T>(
        &self,
        cancel_id: Option<f64>,
        fut: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut cancel = subscribe_cancel(cancel_id)?;
        let mut closed = Some(self.meetings.closed.subscribe());
        tokio::select! {
            res = fut => res,
            () = flipped(&mut cancel) => Err(coded("aborted", "the call was aborted")),
            () = flipped(&mut closed) => Err(coded("closed", "the endpoint is closed")),
        }
    }

    pub(crate) async fn open_meeting_impl(
        &self,
        relay_url: String,
        options: Option<MeetingOpenOptions>,
        cancel_id: Option<f64>,
    ) -> Result<OpenedMeeting> {
        let options = options.unwrap_or(MeetingOpenOptions {
            expected_host: None,
            ttl_secs: None,
            issuer_seed: None,
            require_relay_admission: None,
        });
        let issuer_seed = match options.issuer_seed {
            Some(seed) => Some(Zeroizing::new(as_32(&seed, "issuerSeed")?)),
            None => None,
        };
        let ttl_secs = match options.ttl_secs {
            Some(ttl) => Some(f64_to_u64(ttl, "ttlSecs")?),
            None => None,
        };
        let expected_host = options.expected_host.filter(|h| !h.is_empty());
        let key = HostKey {
            relay: relay_identity(&relay_url, expected_host.as_deref()),
            relay_url,
            expected_host,
            issuer_seed,
            require_admission: options.require_relay_admission.unwrap_or(false),
            ttl_secs,
        };
        let host = self.meetings.host_for(key, |key| {
            let mut opts = MeetingHostOptions::new(key.relay_url.clone());
            opts.expected_host.clone_from(&key.expected_host);
            if let Some(seed) = &key.issuer_seed {
                opts.issuer = MeetingIssuer::Seed(seed.clone());
            }
            opts.require_relay_admission = key.require_admission;
            if let Some(ttl) = key.ttl_secs {
                opts.config.code_ttl_secs = ttl;
            }
            MeetingHost::new(Arc::clone(&self.identity), self.access.clone(), opts)
        });
        let opened = self
            .meeting_call(cancel_id, async {
                let opened = host.open().await.map_err(|e| runtime_err(&e))?;
                self.meetings.remember(opened.id, &host);
                Ok(opened)
            })
            .await?;
        Ok(OpenedMeeting {
            meeting_id: opened.id.to_string(),
            code: opened.code.clone(),
            issued_at: u64_to_f64(opened.issued_at)?,
            expires_at: u64_to_f64(opened.expires_at)?,
            epochs: opened
                .epochs
                .iter()
                .map(|e| u64_to_f64(*e))
                .collect::<Result<Vec<_>>>()?,
            admission: match opened.admission {
                MeetingAdmission::Ticket => "ticket",
                MeetingAdmission::Open => "open",
            }
            .to_owned(),
        })
    }

    pub(crate) async fn wait_meeting_impl(
        &self,
        meeting_id: String,
        timeout_ms: Option<f64>,
        cancel_id: Option<f64>,
    ) -> Result<MeetingEventInfo> {
        let id = parse_meeting_id(&meeting_id)?;
        let wait = Duration::from_millis(f64_to_timeout_ms(timeout_ms, 5000)?);
        let host = self
            .meetings
            .host_of(&id)
            .ok_or_else(|| core_err(&CoreError::MeetingNotFound))?;
        let event = self
            .meeting_call(cancel_id, async {
                host.next_event(&id, wait)
                    .await
                    .map_err(|e| runtime_err(&e))
            })
            .await?;
        match event {
            MeetingEvent::Paired(outcome) => {
                // The pairing is recorded and the event is consumed: a failed refresh of the
                // shared roster must not lose it. The next roster call retries the sync.
                let _ = self.sync_roster_from_store().await;
                let V2PairOutcome::ResponderPending {
                    device_id,
                    pairing_sas,
                    ..
                } = *outcome
                else {
                    return Err(coded("protocol", "unexpected meeting pairing outcome"));
                };
                Ok(MeetingEventInfo {
                    event: "paired".to_owned(),
                    peer_id: Some(device_id),
                    sas: Some(pairing_sas),
                    reason: None,
                })
            }
            MeetingEvent::Failed(reason) => {
                self.meetings.forget(&id);
                Ok(MeetingEventInfo {
                    event: "failed".to_owned(),
                    peer_id: None,
                    sas: None,
                    reason: Some(reason.reason().to_owned()),
                })
            }
            MeetingEvent::Expired => {
                self.meetings.forget(&id);
                Ok(MeetingEventInfo {
                    event: "expired".to_owned(),
                    peer_id: None,
                    sas: None,
                    reason: None,
                })
            }
        }
    }

    pub(crate) async fn close_meeting_impl(&self, meeting_id: String) -> Result<()> {
        let id = parse_meeting_id(&meeting_id)?;
        if let Some(host) = self.meetings.host_of(&id) {
            host.close(&id).await.map_err(|e| runtime_err(&e))?;
        }
        self.meetings.forget(&id);
        Ok(())
    }

    pub(crate) async fn pair_meeting_impl(
        &self,
        relay_url: String,
        code: String,
        options: Option<MeetingPairOptionsInput>,
        cancel_id: Option<f64>,
    ) -> Result<PairMeetingResult> {
        let code = MeetingCode::parse_typed(&code).map_err(|e| core_err(&e))?;
        let options = options.unwrap_or(MeetingPairOptionsInput {
            expected_host: None,
            name: None,
            kind: None,
            allow_insecure_ws: None,
            timeout_ms: None,
        });
        let cfg = self.snapshot_transport_cfg();
        let mut opts = MeetingPairOptions::new(relay_url);
        opts.expected_host = options.expected_host.filter(|h| !h.is_empty());
        opts.device_name = options.name.unwrap_or_else(|| "node-device".to_owned());
        opts.device_kind = options.kind.unwrap_or_else(|| "node".to_owned());
        opts.allow_insecure_ws = options.allow_insecure_ws.unwrap_or(false);
        opts.handshake_timeout = match options.timeout_ms {
            Some(ms) => Duration::from_millis(f64_to_timeout_ms(Some(ms), 0)?),
            None => DEFAULT_PRE_AUTH_TIMEOUT,
        };
        opts.relay_auth = cfg.relay_auth.clone();
        opts.relay_auth_origins.clone_from(&cfg.relay_auth_origins);

        self.sync_roster_from_store().await?;
        let result = self
            .meeting_call(cancel_id, async {
                pair_meeting(&self.identity, self.access.clone(), code, opts)
                    .await
                    .map_err(|err| coded(err.error.code(), attempt_message(&err)))
            })
            .await?;
        let _ = self.sync_roster_from_store().await;
        if result.state == PeerState::Active {
            self.v2_sync_ctx().sync_listeners_async().await;
        }
        Ok(PairMeetingResult {
            host_id: result.host_id,
            host_device_id: result.host_device_id,
            sas: result.sas,
            state: match result.state {
                PeerState::Active => "active",
                _ => "pending",
            }
            .to_owned(),
        })
    }
}

/// The public mailbox key of `epoch` for a typed `code` and a bare relay host. Diagnostic and
/// vector helper: the public key only, never the meeting key, the seed or the secret key. It
/// runs one 19 MiB Argon2id on the blocking pool.
#[napi(js_name = "meetingMailboxPub")]
pub async fn meeting_mailbox_pub(code: String, relay_host: String, epoch: f64) -> Result<Buffer> {
    let epoch = f64_to_u64(epoch, "epoch")?;
    let key = tokio::task::spawn_blocking(move || {
        meeting_mailbox_pub_for_host(&code, &relay_host, epoch)
    })
    .await
    .map_err(|e| coded("protocol", e.to_string()))?
    .map_err(|e| core_err(&e))?;
    Ok(Buffer::from(key.to_vec()))
}

/// [`meeting_mailbox_pub`] for a `ws://` or `wss://` relay URL: the salt host is the URL's host.
#[napi(js_name = "meetingMailboxPubForUrl")]
pub async fn meeting_mailbox_pub_for_url_js(
    code: String,
    relay_url: String,
    epoch: f64,
) -> Result<Buffer> {
    let epoch = f64_to_u64(epoch, "epoch")?;
    let key =
        tokio::task::spawn_blocking(move || meeting_mailbox_pub_for_url(&code, &relay_url, epoch))
            .await
            .map_err(|e| coded("protocol", e.to_string()))?
            .map_err(|e| core_err(&e))?;
    Ok(Buffer::from(key.to_vec()))
}
