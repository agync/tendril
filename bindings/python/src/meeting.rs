//! Meeting mailboxes (ADR 0006): host, client and the diagnostic mailbox-key helper.
//!
//! Every function here is a thin wrapper over `tendril_runtime::meeting` and
//! `tendril_core::meeting`. Blocking calls release the GIL and poll for signals, so Ctrl-C drops
//! the Rust future and with it the work it started.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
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
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{Endpoint, as_32, attempt_message, sync_roster_async, sync_roster_blocking};

pyo3::create_exception!(
    tendril,
    MeetingError,
    PyRuntimeError,
    "A meeting call failed. `code` is the stable machine code: `pairing_code_invalid`, \
     `invalid_pairing_uri`, `meeting_not_found`, `meeting_relay_unsupported`, \
     `meeting_quota_exhausted`, `meeting_relay_full`, `meeting_relay_error`, \
     `meeting_admission_required`, `meeting_displaced`, `meeting_decoy_cap`, \
     `meeting_code_spent`, `timeout` (a `wait_meeting` that saw no event), `closed` (the endpoint \
     closed) or a transport code such as `rate_limited`."
);

/// How long one blocking slice runs before the interpreter is asked for pending signals.
pub(crate) const SIGNAL_POLL: Duration = Duration::from_millis(100);

fn coded(code: &str, message: impl AsRef<str>) -> PyErr {
    let err = MeetingError::new_err(redact_text(message.as_ref()));
    Python::attach(|py| {
        // A fresh exception instance has a dict, so the attribute cannot fail to set.
        let _ = err.value(py).setattr("code", code);
    });
    err
}

fn core_err(err: &CoreError) -> PyErr {
    coded(err.code(), err.to_string())
}

fn runtime_err(err: &RuntimeError) -> PyErr {
    coded(err.code(), redact_error(err))
}

/// Drives `fut` on `rt` with the GIL released, asking the interpreter for pending signals every
/// [`SIGNAL_POLL`]. A signal that raises (`KeyboardInterrupt`) drops `fut` inside the runtime
/// context, which is what releases the work it started.
pub(crate) fn block_interruptible<T: Send>(
    py: Python<'_>,
    rt: &Runtime,
    fut: impl Future<Output = PyResult<T>> + Send,
) -> PyResult<T> {
    let mut fut = Box::pin(fut);
    loop {
        match py.detach(|| rt.block_on(async { timeout(SIGNAL_POLL, fut.as_mut()).await })) {
            Ok(res) => return res,
            Err(_) => {
                if let Err(err) = py.check_signals() {
                    let _guard = rt.enter();
                    drop(fut);
                    return Err(err);
                }
            }
        }
    }
}

async fn closed_signal(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|v| *v).await.is_err() {
        std::future::pending::<()>().await;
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

fn parse_meeting_id(raw: &str) -> PyResult<MeetingId> {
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

/// The options of `open_meeting`.
pub(crate) struct OpenArgs {
    pub(crate) expected_host: Option<String>,
    pub(crate) ttl_secs: Option<u64>,
    pub(crate) issuer_seed: Option<Vec<u8>>,
    pub(crate) require_relay_admission: bool,
}

/// The options of `pair_meeting`.
pub(crate) struct PairArgs {
    pub(crate) expected_host: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) allow_insecure_ws: bool,
    pub(crate) timeout_ms: Option<u64>,
}

impl Endpoint {
    /// Runs `fut` until it ends, a signal interrupts it or the endpoint closes.
    fn meeting_call<T: Send>(
        &self,
        py: Python<'_>,
        fut: impl Future<Output = PyResult<T>> + Send,
    ) -> PyResult<T> {
        let mut closed = self.meetings.closed.subscribe();
        let guarded = async move {
            tokio::select! {
                res = fut => res,
                () = closed_signal(&mut closed) => Err(coded("closed", "the endpoint is closed")),
            }
        };
        block_interruptible(py, &self.rt, guarded)
    }

    pub(crate) fn open_meeting_impl<'py>(
        &self,
        py: Python<'py>,
        relay_url: String,
        args: OpenArgs,
    ) -> PyResult<Bound<'py, PyDict>> {
        let issuer_seed = match args.issuer_seed {
            Some(seed) => Some(Zeroizing::new(as_32(&seed, "issuer_seed")?)),
            None => None,
        };
        let expected_host = args.expected_host.filter(|h| !h.is_empty());
        let key = HostKey {
            relay: relay_identity(&relay_url, expected_host.as_deref()),
            relay_url,
            expected_host,
            issuer_seed,
            require_admission: args.require_relay_admission,
            ttl_secs: args.ttl_secs,
        };
        let identity = Arc::clone(&self.identity);
        let access = self.access.clone();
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
            MeetingHost::new(identity, access, opts)
        });
        let state = &self.meetings;
        let opened = self.meeting_call(py, async {
            let opened = host.open().await.map_err(|e| runtime_err(&e))?;
            state.remember(opened.id, &host);
            Ok(opened)
        })?;
        let out = PyDict::new(py);
        out.set_item("meeting_id", opened.id.to_string())?;
        out.set_item("code", opened.code.clone())?;
        out.set_item("issued_at", opened.issued_at)?;
        out.set_item("expires_at", opened.expires_at)?;
        out.set_item("epochs", PyList::new(py, opened.epochs.iter().copied())?)?;
        out.set_item(
            "admission",
            match opened.admission {
                MeetingAdmission::Ticket => "ticket",
                MeetingAdmission::Open => "open",
            },
        )?;
        Ok(out)
    }

    pub(crate) fn wait_meeting_impl<'py>(
        &self,
        py: Python<'py>,
        meeting_id: &str,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyDict>> {
        let id = parse_meeting_id(meeting_id)?;
        let host = self
            .meetings
            .host_of(&id)
            .ok_or_else(|| core_err(&CoreError::MeetingNotFound))?;
        let wait = Duration::from_millis(timeout_ms);
        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let p2p_v2_sync = Arc::clone(&self.p2p_v2_sync);
        let relay_v2_sync = Arc::clone(&self.relay_v2_sync);
        let event = self.meeting_call(py, async {
            host.next_event(&id, wait)
                .await
                .map_err(|e| runtime_err(&e))
        })?;
        let out = PyDict::new(py);
        match event {
            MeetingEvent::Paired(outcome) => {
                let V2PairOutcome::ResponderPending {
                    device_id,
                    pairing_sas,
                    ..
                } = *outcome
                else {
                    return Err(coded("protocol", "unexpected meeting pairing outcome"));
                };
                // The pairing is recorded and the event is consumed: a failed refresh of the
                // shared roster must not lose it. The next roster call retries the sync.
                let _ = py.detach(|| {
                    sync_roster_blocking(
                        store.as_ref(),
                        &store_lock,
                        &roster,
                        &identity,
                        &p2p_v2_sync,
                        &relay_v2_sync,
                    )
                });
                relay_v2_sync.notify();
                out.set_item("event", "paired")?;
                out.set_item("peer_id", device_id)?;
                out.set_item("sas", pairing_sas)?;
            }
            MeetingEvent::Failed(reason) => {
                self.meetings.forget(&id);
                out.set_item("event", "failed")?;
                out.set_item("reason", reason.reason())?;
            }
            MeetingEvent::Expired => {
                self.meetings.forget(&id);
                out.set_item("event", "expired")?;
            }
        }
        Ok(out)
    }

    pub(crate) fn close_meeting_impl(&self, py: Python<'_>, meeting_id: &str) -> PyResult<()> {
        let id = parse_meeting_id(meeting_id)?;
        if let Some(host) = self.meetings.host_of(&id) {
            self.meeting_call(py, async {
                host.close(&id).await.map_err(|e| runtime_err(&e))
            })?;
        }
        self.meetings.forget(&id);
        Ok(())
    }

    pub(crate) fn pair_meeting_impl<'py>(
        &self,
        py: Python<'py>,
        relay_url: String,
        code: &str,
        args: PairArgs,
    ) -> PyResult<Bound<'py, PyDict>> {
        let code = MeetingCode::parse_typed(code).map_err(|e| core_err(&e))?;
        let cfg = self.snapshot_transport_cfg();
        let mut opts = MeetingPairOptions::new(relay_url);
        opts.expected_host = args.expected_host.filter(|h| !h.is_empty());
        opts.device_name = args.name.unwrap_or_else(|| "py-device".to_owned());
        opts.device_kind = args.kind.unwrap_or_else(|| "python".to_owned());
        opts.allow_insecure_ws = args.allow_insecure_ws;
        opts.handshake_timeout = args
            .timeout_ms
            .map_or(DEFAULT_PRE_AUTH_TIMEOUT, Duration::from_millis);
        opts.relay_auth = cfg.relay_auth.clone();
        opts.relay_auth_origins.clone_from(&cfg.relay_auth_origins);

        let store = self.store.clone();
        let store_lock = Arc::clone(&self.store_lock);
        let roster = Arc::clone(&self.roster);
        let identity = Arc::clone(&self.identity);
        let access = self.access.clone();
        let sync_ctx = self.v2_sync_ctx();
        py.detach(|| {
            sync_roster_blocking(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )
        })?;
        let result = self.meeting_call(py, async {
            let result = pair_meeting(&identity, access, code, opts)
                .await
                .map_err(|err| coded(err.error.code(), attempt_message(&err)))?;
            // The pairing is recorded: a failed refresh of the shared roster must not hide it.
            let _ = sync_roster_async(
                store.as_ref(),
                &store_lock,
                &roster,
                &identity,
                &sync_ctx.sync,
                &sync_ctx.relay_sync,
            )
            .await;
            Ok(result)
        })?;
        if result.state == PeerState::Active {
            py.detach(|| sync_ctx.sync_listeners());
        }
        let out = PyDict::new(py);
        out.set_item("host_id", result.host_id)?;
        out.set_item("host_device_id", result.host_device_id)?;
        out.set_item("sas", result.sas)?;
        out.set_item(
            "state",
            match result.state {
                PeerState::Active => "active",
                _ => "pending",
            },
        )?;
        Ok(out)
    }
}

/// The public mailbox key of `epoch` for a typed `code` and a bare relay host. Diagnostic and
/// vector helper: the public key only, never the meeting key, the seed or the secret key.
/// Runs one 19 MiB Argon2id with the GIL released.
#[pyfunction]
pub(crate) fn meeting_mailbox_pub(
    py: Python<'_>,
    code: &str,
    relay_host: &str,
    epoch: u64,
) -> PyResult<Py<PyBytes>> {
    let (code, host) = (code.to_owned(), relay_host.to_owned());
    let key = py
        .detach(move || meeting_mailbox_pub_for_host(&code, &host, epoch))
        .map_err(|e| core_err(&e))?;
    Ok(PyBytes::new(py, &key).unbind())
}

/// [`meeting_mailbox_pub`] for a `ws://` or `wss://` relay URL: the salt host is the URL's host.
#[pyfunction]
#[pyo3(name = "meeting_mailbox_pub_for_url")]
pub(crate) fn meeting_mailbox_pub_for_url_py(
    py: Python<'_>,
    code: &str,
    relay_url: &str,
    epoch: u64,
) -> PyResult<Py<PyBytes>> {
    let (code, url) = (code.to_owned(), relay_url.to_owned());
    let key = py
        .detach(move || meeting_mailbox_pub_for_url(&code, &url, epoch))
        .map_err(|e| core_err(&e))?;
    Ok(PyBytes::new(py, &key).unbind())
}
