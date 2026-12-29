//! Atomic, permission-restricted local persistence for endpoint identities and rosters.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tendril_core::crypto::{
    ExternalMlDsaSigner, HybridSigningPublicKey, MLDSA65_PUBLIC_LEN, SigningKeypair, StaticKeypair,
    b64url_decode_array, b64url_encode,
};
use tendril_core::error::CoreError;
use tendril_core::group::GroupBook;
use tendril_core::group_v2::{GroupManifestV2Unsigned, ProposalValidation, QuorumSignature};
use tendril_core::identity::{EndpointIdentity, RotationRecord, is_valid_host_id};
use tendril_core::roster::Roster;
use tendril_core::state_seal::{StateKey, StateKind};
use tokio::sync::Notify;
use zeroize::{Zeroize, Zeroizing};

use crate::error::RuntimeError;
use crate::redact::redact_json_error;

mod sealed;

static STORE_CHANGE_SEQ: AtomicU64 = AtomicU64::new(0);
static STORE_CHANGE_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();

/// Process-wide notifier woken whenever any [`StateStore`] puts a new file in place. Readers see
/// it from then on, also when the write then fails because the directory cannot be synced.
#[must_use]
pub fn store_change_notifier() -> &'static Arc<Notify> {
    STORE_CHANGE_NOTIFY.get_or_init(|| Arc::new(Notify::new()))
}

/// Monotonic counter incremented whenever any [`StateStore`] puts a new file in place, as
/// [`store_change_notifier`] is woken.
#[must_use]
pub fn store_change_seq() -> u64 {
    STORE_CHANGE_SEQ.load(Ordering::Acquire)
}

fn record_store_change(changes: &AtomicU64) {
    changes.fetch_add(1, Ordering::AcqRel);
    STORE_CHANGE_SEQ.fetch_add(1, Ordering::AcqRel);
    store_change_notifier().notify_waiters();
}

/// The change count of `dir`, one for all stores that are open on it in this process. `dir` has
/// to exist, so that two paths to it are seen as one.
fn dir_changes(dir: &Path) -> Arc<AtomicU64> {
    static DIRS: Mutex<BTreeMap<PathBuf, Weak<AtomicU64>>> = Mutex::new(BTreeMap::new());
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut dirs = DIRS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(changes) = dirs.get(&key).and_then(Weak::upgrade) {
        return changes;
    }
    dirs.retain(|_, changes| changes.strong_count() > 0);
    let changes = Arc::new(AtomicU64::new(0));
    dirs.insert(key, Arc::downgrade(&changes));
    changes
}

#[cfg(not(unix))]
fn path_write_seqs() -> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, u64>> {
    static PATH_WRITE_SEQS: OnceLock<std::sync::Mutex<std::collections::HashMap<PathBuf, u64>>> =
        OnceLock::new();
    PATH_WRITE_SEQS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(not(unix))]
fn canonical_write_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(not(unix))]
fn bump_path_write_seq(path: &Path) {
    let key = canonical_write_key(path);
    let mut map = path_write_seqs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let seq = map.entry(key).or_insert(0);
    *seq = seq.saturating_add(1);
}

#[cfg(not(unix))]
fn current_path_write_seq(path: &Path) -> u64 {
    let key = canonical_write_key(path);
    let map = path_write_seqs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&key).copied().unwrap_or(0)
}

const IDENTITY_FILE: &str = "identity.json";
const IDENTITY_LOCK_FILE: &str = ".identity.lock";
const ROSTER_FILE: &str = "roster.json";
const ROSTER_LOCK_FILE: &str = ".roster.lock";
const GROUPS_FILE: &str = "groups.json";
const GROUPS_LOCK_FILE: &str = ".groups.lock";
const SEALED_ROSTER_FILE: &str = "rt-roster.sealed";
const SEALED_GROUPS_FILE: &str = "rt-groups.sealed";
const SEALED_REKEY_FILE: &str = "rt-rekey.sealed";
const EXTERNAL_MLDSA65_CUSTODY: &str = "external_mldsa65";

fn path_present(path: &Path) -> Result<bool, RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(RuntimeError::Io(err)),
    }
}

/// Snapshot metadata identifying the on-disk state of `roster.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(not(unix))]
    pub write_seq: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedIdentity {
    version: u32,
    host_id: String,
    static_secret_b64: String,
    signing_seed_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signing_seed_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signing_custody: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signing_pub_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rotation_chain: Vec<RotationRecord>,
    #[serde(default)]
    rotation_seq: u64,
}

impl Drop for PersistedIdentity {
    fn drop(&mut self) {
        self.static_secret_b64.zeroize();
        self.signing_seed_b64.zeroize();
        if let Some(ref mut s) = self.pq_signing_seed_b64 {
            s.zeroize();
        }
    }
}

/// Serializes `identity` as versioned JSON with zeroized secret buffers.
pub fn serialize_identity_json(
    identity: &EndpointIdentity,
) -> Result<Zeroizing<String>, RuntimeError> {
    if !is_valid_host_id(identity.host_id()) {
        return Err(CoreError::ProtocolViolation("invalid host_id").into());
    }
    let mut static_b64 = Zeroizing::new(b64url_encode(identity.static_key().secret_bytes()));
    let mut signing_b64 = Zeroizing::new(b64url_encode(identity.signing_key().seed_bytes()));
    let (version, pq_signing_seed_b64, pq_signing_custody, pq_signing_pub_b64) =
        match identity.signing_key().mldsa_seed_bytes_opt() {
            Some(mldsa_seed) => {
                let mut pq_b64 = Zeroizing::new(b64url_encode(mldsa_seed));
                (1, Some(std::mem::take(&mut *pq_b64)), None, None)
            }
            None => (
                2,
                None,
                Some(EXTERNAL_MLDSA65_CUSTODY.to_owned()),
                Some(b64url_encode(
                    identity.signing_key().public_key().mldsa65_bytes(),
                )),
            ),
        };
    let payload = PersistedIdentity {
        version,
        host_id: identity.host_id().to_owned(),
        static_secret_b64: std::mem::take(&mut *static_b64),
        signing_seed_b64: std::mem::take(&mut *signing_b64),
        pq_signing_seed_b64,
        pq_signing_custody,
        pq_signing_pub_b64,
        rotation_chain: identity.rotation_chain().to_vec(),
        rotation_seq: identity.rotation_seq(),
    };
    let mut buf = Zeroizing::new(Vec::new());
    serde_json::to_writer_pretty(&mut *buf, &payload)
        .map_err(|err| RuntimeError::Storage(format!("serialize identity failed: {err}")))?;
    let json = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|err| RuntimeError::Storage(format!("serialize identity utf8 failed: {err}")))?;
    Ok(Zeroizing::new(json))
}

/// Deserializes and validates a versioned [`EndpointIdentity`] JSON document.
pub fn deserialize_identity_json(raw: &str) -> Result<EndpointIdentity, RuntimeError> {
    deserialize_identity_json_with_signer(raw, None)
}

/// Deserializes and validates a versioned [`EndpointIdentity`] JSON document, attaching an
/// optional external ML-DSA-65 signer for `version == 2` identities.
pub fn deserialize_identity_json_with_signer(
    raw: &str,
    signer: Option<Arc<dyn ExternalMlDsaSigner>>,
) -> Result<EndpointIdentity, RuntimeError> {
    let disk: PersistedIdentity = serde_json::from_str(raw).map_err(|err| {
        RuntimeError::Storage(format!(
            "invalid identity json: {}",
            redact_json_error(&err)
        ))
    })?;
    let signing_key = match disk.version {
        1 => {
            if disk.pq_signing_custody.is_some() || disk.pq_signing_pub_b64.is_some() {
                return Err(RuntimeError::Storage(
                    "identity v1 must not include external ML-DSA-65 fields".to_owned(),
                ));
            }
            if signer.is_some() {
                return Err(RuntimeError::Storage(
                    "software identity v1 cannot attach an external ML-DSA-65 signer".to_owned(),
                ));
            }
            let pq_b64 = disk.pq_signing_seed_b64.as_deref().ok_or_else(|| {
                RuntimeError::Storage("identity v1 missing pq_signing_seed_b64".to_owned())
            })?;
            let pq_signing_seed = Zeroizing::new(b64url_decode_array::<32>(pq_b64)?);
            let signing_seed = Zeroizing::new(b64url_decode_array::<32>(&disk.signing_seed_b64)?);
            SigningKeypair::from_seeds(*signing_seed, *pq_signing_seed)
        }
        2 => {
            if disk.pq_signing_seed_b64.is_some() {
                return Err(RuntimeError::Storage(
                    "identity v2 must not contain pq_signing_seed_b64".to_owned(),
                ));
            }
            if disk.pq_signing_custody.as_deref() != Some(EXTERNAL_MLDSA65_CUSTODY) {
                return Err(RuntimeError::Storage(
                    "identity v2 requires pq_signing_custody \"external_mldsa65\"".to_owned(),
                ));
            }
            let pub_b64 = disk.pq_signing_pub_b64.as_deref().ok_or_else(|| {
                RuntimeError::Storage("identity v2 missing pq_signing_pub_b64".to_owned())
            })?;
            let expected_mldsa_pub = b64url_decode_array::<MLDSA65_PUBLIC_LEN>(pub_b64)?;
            let signer = signer.ok_or_else(|| {
                RuntimeError::Storage("identity requires external ML-DSA-65 signer".to_owned())
            })?;
            if !bool::from(signer.public_bytes().ct_eq(&expected_mldsa_pub)) {
                return Err(RuntimeError::Storage(
                    "external ML-DSA-65 signer public key mismatch".to_owned(),
                ));
            }
            let signing_seed = Zeroizing::new(b64url_decode_array::<32>(&disk.signing_seed_b64)?);
            SigningKeypair::from_ed25519_and_external(*signing_seed, signer)?
        }
        other => {
            return Err(RuntimeError::Storage(format!(
                "unsupported identity version {other}"
            )));
        }
    };
    let static_scalar = Zeroizing::new(b64url_decode_array::<32>(&disk.static_secret_b64)?);
    let static_key = StaticKeypair::from_scalar(*static_scalar);
    let identity = EndpointIdentity::from_persisted(
        disk.host_id.clone(),
        static_key,
        signing_key,
        disk.rotation_chain.clone(),
        disk.rotation_seq,
    )?;
    Ok(identity)
}

/// On-disk encoding of the roster and group book.
#[derive(Debug, Clone)]
enum Codec {
    /// `roster.json` and `groups.json` in clear text, identity in `identity.json`.
    Plain,
    /// `rt-roster.sealed` and `rt-groups.sealed` sealed under a key derived from an identity the
    /// caller keeps sealed itself.
    Sealed(Arc<StateKey>),
}

/// Persistent identity and roster store rooted at a caller-supplied directory.
///
/// Every roster and group transaction takes an advisory file lock and reloads the file inside it,
/// so clones, independent opens, and other processes on the same directory never lose updates.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
    codec: Codec,
    changes: Arc<AtomicU64>,
}

impl StateStore {
    /// Opens or creates `dir` with `0o700` permissions on Unix.
    pub fn open_or_create(dir: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let dir = dir.as_ref().to_path_buf();
        create_durable_dir(&dir)?;
        Ok(Self {
            changes: dir_changes(&dir),
            dir,
            codec: Codec::Plain,
        })
    }

    /// Opens or creates `dir` as a sealed store whose roster and group book live in
    /// `rt-roster.sealed` and `rt-groups.sealed`, sealed under a key derived from `identity`.
    ///
    /// Existing sealed files are opened eagerly so a corrupt, tampered, or foreign file fails
    /// here. The directory is synced first, so a caller-saved identity file and any earlier
    /// rename that was visible but unacknowledged are durable before this returns. The identity
    /// itself is never written; identity methods return an error.
    pub fn open_sealed(
        dir: impl AsRef<Path>,
        identity: &EndpointIdentity,
    ) -> Result<Self, RuntimeError> {
        let dir = dir.as_ref().to_path_buf();
        create_durable_dir(&dir)?;
        Self::init_sealed_store(dir, identity)
    }

    fn init_sealed_store(dir: PathBuf, identity: &EndpointIdentity) -> Result<Self, RuntimeError> {
        let store = Self {
            changes: dir_changes(&dir),
            dir,
            codec: Codec::Sealed(Arc::new(StateKey::derive(identity.static_key()))),
        };
        store.recover_sealed_rekey_if_present()?;
        store.load_roster()?;
        store.load_group_book()?;
        Ok(store)
    }

    /// Opens an existing sealed store without walking and `fsync`ing every ancestor directory on
    /// disk when sealed state files already exist (for short-lived extension wakes). Still
    /// validates `0o700` non-symlink directory ownership and falls back to [`Self::open_sealed`]
    /// when initializing a fresh directory.
    pub fn open_sealed_existing_fast(
        dir: impl AsRef<Path>,
        identity: &EndpointIdentity,
    ) -> Result<Self, RuntimeError> {
        let dir = dir.as_ref().to_path_buf();
        if Self::sealed_state_exists(&dir)? {
            crate::providers::create_private_dir_0700(&dir)?;
            return Self::init_sealed_store(dir, identity);
        }
        Self::open_sealed(dir, identity)
    }

    /// Reports whether `dir` already holds sealed runtime state.
    pub fn sealed_state_exists(dir: impl AsRef<Path>) -> Result<bool, RuntimeError> {
        let dir = dir.as_ref();
        for name in [SEALED_ROSTER_FILE, SEALED_GROUPS_FILE, SEALED_REKEY_FILE] {
            if path_present(&dir.join(name))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Reports whether this store seals its roster and group book.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        matches!(self.codec, Codec::Sealed(_))
    }

    /// Persists `roster` only when neither the roster nor the group book file exists yet, so a
    /// legacy seed never lands in a store that is already initialized. Holds the exclusive roster
    /// lock, then the shared groups lock (sharing the `.roster.lock` then `.groups.lock` order with
    /// sealed rekeying). Returns whether it wrote.
    pub fn seed_roster_if_absent(&self, roster: &Roster) -> Result<bool, RuntimeError> {
        self.seed_roster_if_absent_with(|| Ok(roster))
    }

    /// Like [`Self::seed_roster_if_absent`], but builds the seed only once both runtime files are
    /// known to be absent, so an unused seed is never parsed or checked.
    pub fn seed_roster_if_absent_with<R: std::borrow::Borrow<Roster>>(
        &self,
        seed: impl FnOnce() -> Result<R, RuntimeError>,
    ) -> Result<bool, RuntimeError> {
        let _roster_lock = self.lock_roster_file(true)?;
        let _groups_lock = self.lock_groups_file(false)?;
        for path in [self.roster_path(), self.groups_path()] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Ok(false),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(RuntimeError::Io(err)),
            }
        }
        self.save_roster_unlocked(seed()?.borrow())?;
        Ok(true)
    }

    /// Initializes the roster file with an empty [`Roster`] if absent, or validates the existing
    /// roster file without rewriting it, under one exclusive `.roster.lock`.
    /// Returns `true` if a new roster file was created, or `false` if an existing valid roster was
    /// preserved untouched.
    pub fn init_roster_if_absent(&self) -> Result<bool, RuntimeError> {
        let _lock = self.lock_roster_file(true)?;
        match fs::symlink_metadata(self.roster_path()) {
            Ok(_) => {
                let _ = self.load_roster_unlocked()?;
                Ok(false)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.save_roster_unlocked(&Roster::new())?;
                Ok(true)
            }
            Err(err) => Err(RuntimeError::Io(err)),
        }
    }

    fn refuse_identity_on_sealed(&self) -> Result<(), RuntimeError> {
        if self.is_sealed() {
            return Err(RuntimeError::Storage(
                "identity is binding-sealed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Rises whenever a store of this process, not only this one, puts a new file in place in
    /// [`Self::dir`]: [`store_change_seq`] for one directory.
    pub(crate) fn changes(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.changes)
    }

    /// Returns the root directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the path to `identity.json`.
    #[must_use]
    pub fn identity_path(&self) -> PathBuf {
        self.dir.join(IDENTITY_FILE)
    }

    /// Returns the path to the active roster file (`roster.json`, or `rt-roster.sealed` on a
    /// sealed store).
    #[must_use]
    pub fn roster_path(&self) -> PathBuf {
        match self.codec {
            Codec::Plain => self.dir.join(ROSTER_FILE),
            Codec::Sealed(_) => self.dir.join(SEALED_ROSTER_FILE),
        }
    }

    /// Returns the path to the advisory lock file guarding `roster.json`.
    #[must_use]
    pub fn roster_lock_path(&self) -> PathBuf {
        self.dir.join(ROSTER_LOCK_FILE)
    }

    /// Returns the path to the active group book file (`groups.json`, or `rt-groups.sealed` on a
    /// sealed store).
    #[must_use]
    pub fn groups_path(&self) -> PathBuf {
        match self.codec {
            Codec::Plain => self.dir.join(GROUPS_FILE),
            Codec::Sealed(_) => self.dir.join(SEALED_GROUPS_FILE),
        }
    }

    fn rekey_path(&self) -> PathBuf {
        self.dir.join(SEALED_REKEY_FILE)
    }

    /// Rotates a sealed store's identity key cleanly under exclusive `.roster.lock` + `.groups.lock`:
    /// writes `rt-rekey.sealed` encrypted under `new_identity`, invokes `persist_new_identity`
    /// while the journal is durable (removing the journal if persistence returns an error), and
    /// then re-seals existing `rt-roster.sealed` and `rt-groups.sealed` files before removing the
    /// journal.
    pub fn rekey_sealed_with<F>(
        &self,
        new_identity: &EndpointIdentity,
        persist_new_identity: F,
    ) -> Result<Self, RuntimeError>
    where
        F: FnOnce() -> Result<(), RuntimeError>,
    {
        if !matches!(self.codec, Codec::Sealed(_)) {
            return Err(RuntimeError::Storage(
                "rekey_sealed_with requires a sealed store".to_owned(),
            ));
        }

        let _roster_lock = self.lock_roster_file(true)?;
        let _groups_lock = self.lock_groups_file(true)?;

        let rekey_path = self.rekey_path();
        if path_present(&rekey_path)? {
            return Err(RuntimeError::Storage(
                "interrupted sealed rekey already pending; reopen store to recover".to_owned(),
            ));
        }

        let roster = if path_present(&self.roster_path())? {
            Some(self.load_roster_unlocked()?)
        } else {
            None
        };
        let groups = if path_present(&self.groups_path())? {
            Some(self.load_group_book_unlocked()?)
        } else {
            None
        };

        let new_key = Arc::new(StateKey::derive(new_identity.static_key()));
        let new_store = Self {
            changes: self.changes(),
            dir: self.dir.clone(),
            codec: Codec::Sealed(Arc::clone(&new_key)),
        };

        if roster.is_none() && groups.is_none() {
            persist_new_identity()?;
            return Ok(new_store);
        }

        let journal = sealed::RekeyJournal { roster, groups };
        let sealed_journal = Zeroizing::new(sealed::seal(&new_key, StateKind::Rekey, &journal)?);
        self.atomic_write_0600(&rekey_path, &sealed_journal)?;

        if let Err(err) = persist_new_identity() {
            let _ = fs::remove_file(&rekey_path);
            let _ = sync_dir(&self.dir);
            return Err(err);
        }

        new_store.apply_sealed_rekey_unlocked(&journal)?;
        Ok(new_store)
    }

    fn apply_sealed_rekey_unlocked(
        &self,
        journal: &sealed::RekeyJournal,
    ) -> Result<(), RuntimeError> {
        if let Some(roster) = &journal.roster {
            fault::inject(fault::Step::RekeyApplyRoster)?;
            self.save_roster_unlocked(roster)?;
        }
        if let Some(groups) = &journal.groups {
            fault::inject(fault::Step::RekeyApplyGroups)?;
            self.save_group_book_unlocked(groups)?;
        }
        fault::inject(fault::Step::RekeyRemoveJournal)?;
        let rekey_path = self.rekey_path();
        match fs::remove_file(&rekey_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(RuntimeError::Io(err)),
        }
        sync_dir(&self.dir)
            .map_err(|err| RuntimeError::Storage(format!("state commit not durable: {err}")))?;
        Ok(())
    }

    fn recover_sealed_rekey_if_present(&self) -> Result<(), RuntimeError> {
        let Codec::Sealed(ref key) = self.codec else {
            return Ok(());
        };
        let rekey_path = self.rekey_path();
        if !path_present(&rekey_path)? {
            return Ok(());
        }

        let _roster_lock = self.lock_roster_file(true)?;
        let _groups_lock = self.lock_groups_file(true)?;
        if !path_present(&rekey_path)? {
            return Ok(());
        }

        verify_private_file_0600(&rekey_path)?;
        match sealed::try_load_rekey(key, &rekey_path) {
            Ok(journal) => self.apply_sealed_rekey_unlocked(&journal),
            Err(sealed::SealedDecodeError::Fatal(err)) => Err(err),
            Err(sealed::SealedDecodeError::AuthFailed(auth_err)) => {
                // If persist_new_identity crashed before phase 2 rewrote any state file, opening
                // with the intact old identity validates all present files cleanly and removes the
                // orphaned journal. Otherwise fail closed without deleting the journal.
                let roster_exists = path_present(&self.roster_path())?;
                let groups_exists = path_present(&self.groups_path())?;
                if !roster_exists && !groups_exists {
                    return Err(auth_err);
                }
                if roster_exists && self.load_roster_unlocked().is_err() {
                    return Err(auth_err);
                }
                if groups_exists && self.load_group_book_unlocked().is_err() {
                    return Err(auth_err);
                }
                fs::remove_file(&rekey_path)?;
                sync_dir(&self.dir).map_err(|err| {
                    RuntimeError::Storage(format!("state commit not durable: {err}"))
                })?;
                Ok(())
            }
        }
    }

    /// Returns the path to the advisory lock file guarding `groups.json`.
    #[must_use]
    pub fn groups_lock_path(&self) -> PathBuf {
        self.dir.join(GROUPS_LOCK_FILE)
    }

    /// Loads [`EndpointIdentity`] from `identity.json`.
    pub fn load_identity(&self) -> Result<EndpointIdentity, RuntimeError> {
        self.load_identity_with_signer(None)
    }

    /// Loads [`EndpointIdentity`] from `identity.json`, attaching an optional external ML-DSA-65
    /// signer for `version == 2` identities.
    pub fn load_identity_with_signer(
        &self,
        signer: Option<Arc<dyn ExternalMlDsaSigner>>,
    ) -> Result<EndpointIdentity, RuntimeError> {
        self.refuse_identity_on_sealed()?;
        let path = self.identity_path();
        verify_private_file_0600(&path)?;
        let raw = Zeroizing::new(fs::read_to_string(&path)?);
        deserialize_identity_json_with_signer(&raw, signer)
    }

    /// Atomically persists [`EndpointIdentity`] with `0o600` file mode on Unix.
    pub fn save_identity(&self, identity: &EndpointIdentity) -> Result<(), RuntimeError> {
        self.refuse_identity_on_sealed()?;
        let json = serialize_identity_json(identity)?;
        self.atomic_write_0600(&self.identity_path(), json.as_bytes())
    }

    /// Loads the existing identity or generates, optionally assigns `host_id`, and saves one
    /// under an exclusive `.identity.lock` advisory lock.
    pub fn load_or_generate_identity(
        &self,
        host_id: Option<&str>,
    ) -> Result<EndpointIdentity, RuntimeError> {
        self.load_or_generate_identity_with_signer(host_id, None)
    }

    /// Loads the existing identity (attaching `signer` when `version == 2`), or generates and
    /// persists a new identity under an exclusive `.identity.lock` advisory lock.
    ///
    /// A non-empty `host_id` must pass `is_valid_host_id`, and when an identity already exists
    /// it must equal that identity's `host_id`; either failure is an error and nothing changes.
    /// An empty `host_id` is the same as `None`.
    ///
    /// When `identity.json` is absent:
    /// - `signer == None` generates a software `version == 1` identity.
    /// - `signer == Some(ext)` generates a `version == 2` identity with a fresh Ed25519 seed
    ///   bound to `ext`.
    pub fn load_or_generate_identity_with_signer(
        &self,
        host_id: Option<&str>,
        signer: Option<Arc<dyn ExternalMlDsaSigner>>,
    ) -> Result<EndpointIdentity, RuntimeError> {
        self.refuse_identity_on_sealed()?;
        let host_id = host_id.filter(|id| !id.is_empty());
        if let Some(id) = host_id
            && !is_valid_host_id(id)
        {
            return Err(CoreError::ProtocolViolation("invalid host_id").into());
        }
        let lock = open_lock_0600(&self.dir.join(IDENTITY_LOCK_FILE))?;
        flock(&lock, true)?;
        let path = self.identity_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let identity = self.load_identity_with_signer(signer)?;
                if host_id.is_some_and(|id| id != identity.host_id()) {
                    return Err(CoreError::ProtocolViolation(
                        "host_id differs from the stored identity",
                    )
                    .into());
                }
                return Ok(identity);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(RuntimeError::Io(err)),
        }
        let static_key = StaticKeypair::generate()?;
        let signing_key = match signer {
            Some(ext) => {
                let ed_seed = Zeroizing::new(tendril_core::crypto::random_bytes::<32>()?);
                SigningKeypair::from_ed25519_and_external(*ed_seed, ext)?
            }
            None => SigningKeypair::generate()?,
        };
        let mut identity = EndpointIdentity::from_keys(static_key, signing_key);
        if let Some(id) = host_id {
            identity = identity.try_with_host_id(id)?;
        }
        self.save_identity(&identity)?;
        Ok(identity)
    }

    /// Returns lightweight filesystem metadata identifying the current `roster.json` generation.
    pub fn roster_stamp(&self) -> Result<Option<RosterStamp>, RuntimeError> {
        let path = self.roster_path();
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(RosterStamp {
                len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ino: std::os::unix::fs::MetadataExt::ino(&meta),
                #[cfg(not(unix))]
                write_seq: current_path_write_seq(&path),
            })),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(RuntimeError::Io(err)),
        }
    }

    /// Loads [`Roster`] from `roster.json` under a shared advisory lock, or returns a fresh
    /// default-deny [`Roster`] if absent.
    pub fn load_roster(&self) -> Result<Roster, RuntimeError> {
        let (roster, _) = self.load_roster_with_stamp()?;
        Ok(roster)
    }

    /// Loads [`Roster`] and its matching [`RosterStamp`] atomically under a shared advisory lock.
    pub fn load_roster_with_stamp(&self) -> Result<(Roster, Option<RosterStamp>), RuntimeError> {
        let _lock = self.lock_roster_file(false)?;
        let roster = self.load_roster_unlocked()?;
        let stamp = self.roster_stamp()?;
        Ok((roster, stamp))
    }

    /// Atomically persists [`Roster`] under an exclusive advisory lock with `0o600` file mode on Unix.
    pub fn save_roster(&self, roster: &Roster) -> Result<(), RuntimeError> {
        let _lock = self.lock_roster_file(true)?;
        self.save_roster_unlocked(roster)
    }

    /// Executes `f` transactionally against the latest on-disk [`Roster`] under an exclusive
    /// advisory lock (`flock`), persisting updates atomically on `Ok` and returning the updated
    /// roster with its matching [`RosterStamp`].
    pub fn update_roster_with_state<T, F>(
        &self,
        f: F,
    ) -> Result<(T, Roster, Option<RosterStamp>), RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        let _lock = self.lock_roster_file(true)?;
        let mut roster = self.load_roster_unlocked()?;
        let out = f(&mut roster)?;
        self.save_roster_unlocked(&roster)?;
        let stamp = self.roster_stamp()?;
        Ok((out, roster, stamp))
    }

    /// Like [`Self::update_roster_with_state`], but writes only when `f` changed the roster
    /// (compared by serialized form): an unchanged roster creates no `roster.json` and leaves an
    /// existing one untouched, mtime included. Returns the result, the roster as it stands, and
    /// whether it was written.
    pub fn update_roster_if_changed<T, F>(&self, f: F) -> Result<(T, Roster, bool), RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        let _lock = self.lock_roster_file(true)?;
        let mut roster = self.load_roster_unlocked()?;
        let before = roster_fingerprint(&roster)?;
        let out = f(&mut roster)?;
        let changed = roster_fingerprint(&roster)? != before;
        if changed {
            self.save_roster_unlocked(&roster)?;
        }
        Ok((out, roster, changed))
    }

    /// Executes `f` transactionally against the latest on-disk [`Roster`] under an exclusive
    /// advisory lock (`flock`), persisting updates atomically on `Ok`.
    pub fn update_roster<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        let (out, _, _) = self.update_roster_with_state(f)?;
        Ok(out)
    }

    /// Like [`Self::update_roster`], but when `f` fails, the revocation state `f` added to the
    /// working roster (a peer or anchor it revoked, a CRL it ingested) is still persisted, and
    /// nothing else, before the error is returned. A detected fork or revocation cannot be lost
    /// to the transactional rollback.
    ///
    /// The local host's own CRL is dropped on this path; use
    /// [`Self::update_roster_persisting_revocations_with`] to keep it.
    pub fn update_roster_persisting_revocations<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        self.update_roster_persisting_revocations_with(None, f)
    }

    /// [`Self::update_roster_persisting_revocations`] with the local host id and signing key,
    /// the only key that verifies the host's own CRL (`Roster::absorb_held_revocations`).
    pub fn update_roster_persisting_revocations_with<T, F>(
        &self,
        local: Option<(&str, &HybridSigningPublicKey)>,
        f: F,
    ) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut Roster) -> Result<T, RuntimeError>,
    {
        let _lock = self.lock_roster_file(true)?;
        let original = self.load_roster_unlocked()?;
        let before = roster_fingerprint(&original)?;
        let mut working = original.clone();
        match f(&mut working) {
            Ok(out) => {
                // An unchanged roster (a refused session, say) is neither rewritten nor
                // re-stamped.
                if roster_fingerprint(&working)? != before {
                    self.save_roster_unlocked(&working)?;
                }
                Ok(out)
            }
            Err(err) => {
                let mut persisted = original;
                if persisted.absorb_held_revocations(&working, local) {
                    self.save_roster_unlocked(&persisted)?;
                }
                Err(err)
            }
        }
    }

    /// Returns lightweight filesystem metadata identifying the current `groups.json` generation.
    pub fn groups_stamp(&self) -> Result<Option<RosterStamp>, RuntimeError> {
        let path = self.groups_path();
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(RosterStamp {
                len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ino: std::os::unix::fs::MetadataExt::ino(&meta),
                #[cfg(not(unix))]
                write_seq: current_path_write_seq(&path),
            })),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(RuntimeError::Io(err)),
        }
    }

    /// Loads the [`GroupBook`] from `groups.json` under a shared advisory lock, or returns an empty
    /// book if absent. The file holds group rendezvous keys and carries the same `0o600`
    /// protection as the roster.
    pub fn load_group_book(&self) -> Result<GroupBook, RuntimeError> {
        let _lock = self.lock_groups_file(false)?;
        self.load_group_book_unlocked()
    }

    /// Atomically persists `book` under an exclusive advisory lock with `0o600` file mode on Unix.
    pub fn save_group_book(&self, book: &GroupBook) -> Result<(), RuntimeError> {
        let _lock = self.lock_groups_file(true)?;
        self.save_group_book_unlocked(book)
    }

    /// Executes `f` transactionally against the latest on-disk [`GroupBook`] under an exclusive
    /// advisory lock, persisting atomically only when `f` returns `Ok`.
    pub fn update_group_book<T, F>(&self, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce(&mut GroupBook) -> Result<T, RuntimeError>,
    {
        let _lock = self.lock_groups_file(true)?;
        let mut book = self.load_group_book_unlocked()?;
        let out = f(&mut book)?;
        self.save_group_book_unlocked(&book)?;
        Ok(out)
    }

    /// Read-only R12 proposal validation under a shared `.groups.lock`; never writes to disk.
    pub fn validate_manifest_proposal_v2(
        &self,
        manifest_body: &GroupManifestV2Unsigned,
        own_device_id: &str,
        pre_signed_new_shares: &[QuorumSignature],
        now_unix: u64,
    ) -> Result<ProposalValidation, RuntimeError> {
        let _lock = self.lock_groups_file(false)?;
        let book = self.load_group_book_unlocked()?;
        Ok(book.validate_manifest_proposal(
            manifest_body,
            own_device_id,
            pre_signed_new_shares,
            now_unix,
        )?)
    }

    /// Atomically persists updated R12 signing guards under exclusive `.groups.lock` + `fsync`
    /// before releasing the lock and invoking `PreparedShare::sign`.
    pub fn prepare_and_sign_manifest_v2(
        &self,
        manifest_body: &GroupManifestV2Unsigned,
        identity: &EndpointIdentity,
        pre_signed_new_shares: &[QuorumSignature],
        now_unix: u64,
    ) -> Result<QuorumSignature, RuntimeError> {
        let lock = self.lock_groups_file(true)?;
        let mut book = self.load_group_book_unlocked()?;
        let prepared = book.prepare_manifest_share(
            manifest_body,
            &identity.device_id(),
            pre_signed_new_shares,
            now_unix,
        )?;
        self.save_group_book_unlocked(&book)?;
        drop(lock);
        Ok(prepared.sign(identity.signing_key())?)
    }

    fn lock_groups_file(&self, exclusive: bool) -> Result<File, RuntimeError> {
        let file = open_lock_0600(&self.groups_lock_path())?;
        flock(&file, exclusive)?;
        Ok(file)
    }

    fn load_group_book_unlocked(&self) -> Result<GroupBook, RuntimeError> {
        let path = self.groups_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => verify_private_file_0600(&path)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(GroupBook::new());
            }
            Err(err) => return Err(RuntimeError::Io(err)),
        }
        match &self.codec {
            Codec::Plain => {
                let raw = Zeroizing::new(fs::read_to_string(&path)?);
                serde_json::from_str(&raw).map_err(|err| {
                    RuntimeError::Storage(format!(
                        "invalid groups json: {}",
                        redact_json_error(&err)
                    ))
                })
            }
            Codec::Sealed(key) => sealed::load(key, StateKind::Groups, &path),
        }
    }

    fn save_group_book_unlocked(&self, book: &GroupBook) -> Result<(), RuntimeError> {
        let bytes = match &self.codec {
            Codec::Plain => {
                let mut json = Zeroizing::new(Vec::new());
                serde_json::to_writer_pretty(&mut *json, book).map_err(|err| {
                    RuntimeError::Storage(format!("serialize groups failed: {err}"))
                })?;
                json
            }
            Codec::Sealed(key) => Zeroizing::new(sealed::seal(key, StateKind::Groups, book)?),
        };
        self.atomic_write_0600(&self.groups_path(), &bytes)
    }

    fn lock_roster_file(&self, exclusive: bool) -> Result<File, RuntimeError> {
        let file = open_lock_0600(&self.roster_lock_path())?;
        flock(&file, exclusive)?;
        Ok(file)
    }

    /// Runs `f` under the exclusive roster file lock, the first lock of the global order
    /// (`crate::announce` module docs); `f` reads and writes through the `*_unlocked` helpers.
    pub(crate) fn with_roster_lock<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let _lock = self.lock_roster_file(true)?;
        f(self)
    }

    pub(crate) fn load_roster_unlocked(&self) -> Result<Roster, RuntimeError> {
        let path = self.roster_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => verify_private_file_0600(&path)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Roster::new()),
            Err(err) => return Err(RuntimeError::Io(err)),
        }
        let mut roster: Roster = match &self.codec {
            Codec::Plain => {
                let raw = Zeroizing::new(fs::read_to_string(&path)?);
                serde_json::from_str(&raw).map_err(|err| {
                    RuntimeError::Storage(format!(
                        "invalid roster json: {}",
                        redact_json_error(&err)
                    ))
                })?
            }
            Codec::Sealed(key) => sealed::load(key, StateKind::Roster, &path)?,
        };
        roster.prune_expired_refusal_notices(crate::driver::current_unix_secs());
        Ok(roster)
    }

    pub(crate) fn save_roster_unlocked(&self, roster: &Roster) -> Result<(), RuntimeError> {
        // An expired refusal notice never reaches disk: its secret is dropped with it.
        let mut pruned = roster.clone();
        pruned.prune_expired_refusal_notices(crate::driver::current_unix_secs());
        let roster = &pruned;
        let bytes = match &self.codec {
            Codec::Plain => {
                let mut json = Zeroizing::new(Vec::new());
                serde_json::to_writer_pretty(&mut *json, roster).map_err(|err| {
                    RuntimeError::Storage(format!("serialize roster failed: {err}"))
                })?;
                json
            }
            Codec::Sealed(key) => Zeroizing::new(sealed::seal(key, StateKind::Roster, roster)?),
        };
        self.atomic_write_0600(&self.roster_path(), &bytes)
    }

    /// Writes `bytes` to a `0o600` temp file, syncs it, renames it over `target`, then syncs the
    /// directory. Success means the new bytes are durable; an error after the rename means they
    /// are visible but not acknowledged.
    fn atomic_write_0600(&self, target: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
        static NEXT_TMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT_TMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("state"),
            std::process::id(),
            seq,
        );
        let tmp_path = self.dir.join(tmp_name);
        let staged = (|| -> Result<(), RuntimeError> {
            let mut file = open_temp_0600(&tmp_path)?;
            file.write_all(bytes)?;
            fault::inject(fault::Step::WriteTemp)?;
            file.sync_all()?;
            drop(file);
            fault::inject(fault::Step::Rename)?;
            fs::rename(&tmp_path, target)?;
            #[cfg(not(unix))]
            bump_path_write_seq(target);
            Ok(())
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp_path);
            return staged;
        }
        record_store_change(&self.changes);
        sync_dir(&self.dir)
            .map_err(|err| RuntimeError::Storage(format!("state commit not durable: {err}")))
    }
}

/// Refuses a local `identity` whose `host_id` peers would refuse in `HostHello`.
///
/// Every responder entry point calls it before touching the stream, so a responder never
/// starts with an invalid local `host_id` (`spec/pairing-v1.md` Section 5).
pub(crate) fn ensure_valid_local_host_id(identity: &EndpointIdentity) -> Result<(), RuntimeError> {
    if is_valid_host_id(identity.host_id()) {
        Ok(())
    } else {
        Err(CoreError::ProtocolViolation("invalid local host_id").into())
    }
}

/// The serialized form of `roster`, compared to tell whether a transaction changed it.
fn roster_fingerprint(roster: &Roster) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    serde_json::to_vec(roster)
        .map(Zeroizing::new)
        .map_err(|err| RuntimeError::Storage(format!("serialize roster failed: {err}")))
}

/// Creates `dir` (`0o700`) if needed, then syncs `dir` and every ancestor of its canonical path
/// up to the filesystem root, on every open. Existence is not proof of durability: an earlier
/// open may have created the tree and died before syncing it. The walk stops without error at
/// the first ancestor the process may not open for reading (`EACCES`/`EPERM`, as in app
/// sandboxes); the platform guarantees the durability of directories above that point. Any other
/// error is a hard failure.
fn create_durable_dir(dir: &Path) -> Result<(), RuntimeError> {
    crate::providers::create_private_dir_0700(dir)?;
    let not_durable =
        |err: std::io::Error| RuntimeError::Storage(format!("state directory not durable: {err}"));
    sync_dir(dir).map_err(not_durable)?;
    let canonical = fs::canonicalize(dir).map_err(not_durable)?;
    for ancestor in canonical.ancestors().skip(1) {
        match sync_dir(ancestor) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => break,
            Err(err) => return Err(not_durable(err)),
        }
    }
    Ok(())
}

/// Syncs directory `dir`. Opening it for reading is the only step that may fail with
/// [`std::io::ErrorKind::PermissionDenied`]; `create_durable_dir` relies on that.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fault::inject(fault::Step::SyncDir)?;
    File::open(dir)?.sync_all()?;
    #[cfg(test)]
    fault::SYNCED_DIRS.with(|dirs| dirs.borrow_mut().push(dir.to_path_buf()));
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    fault::inject(fault::Step::SyncDir)
}

/// Per-thread storage fault injection for the commit steps of `atomic_write_0600`.
mod fault {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Step {
        WriteTemp,
        Rename,
        SyncDir,
        RekeyApplyRoster,
        RekeyApplyGroups,
        RekeyRemoveJournal,
    }

    #[cfg(test)]
    thread_local! {
        pub(super) static FAIL_AT: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
        pub(super) static DIR_SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        pub(super) static SYNCED_DIRS: std::cell::RefCell<Vec<std::path::PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    #[cfg(test)]
    pub(super) fn inject(step: Step) -> std::io::Result<()> {
        if step == Step::SyncDir {
            DIR_SYNCS.with(|n| n.set(n.get() + 1));
        }
        if FAIL_AT.with(std::cell::Cell::get) == Some(step) {
            return Err(std::io::Error::other(format!("injected fault at {step:?}")));
        }
        Ok(())
    }

    #[cfg(not(test))]
    #[inline]
    pub(super) const fn inject(_step: Step) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn verify_private_file_0600(path: &Path) -> Result<(), RuntimeError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RuntimeError::Storage(format!(
            "state file '{}' must be a regular file, not a symlink",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(RuntimeError::Storage(format!(
            "state file '{}' has insecure mode {mode:#o}; expected group/other zeroed",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_file_0600(_path: &Path) -> Result<(), RuntimeError> {
    Ok(())
}

/// Takes an advisory `flock` on `file`, released when the file is closed.
#[cfg(not(target_os = "android"))]
fn flock(file: &File, exclusive: bool) -> std::io::Result<()> {
    if exclusive {
        file.lock()
    } else {
        file.lock_shared()
    }
}

/// Takes an advisory `flock` on `file`, released when the file is closed. std `File::lock` is
/// unsupported on Android.
#[cfg(target_os = "android")]
fn flock(file: &File, exclusive: bool) -> std::io::Result<()> {
    use rustix::fs::FlockOperation;
    let op = if exclusive {
        FlockOperation::LockExclusive
    } else {
        FlockOperation::LockShared
    };
    rustix::fs::flock(file, op).map_err(std::io::Error::from)
}

fn open_lock_0600(path: &Path) -> Result<File, RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RuntimeError::Storage(format!(
                    "lock file '{}' must be a regular file, not a symlink",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(RuntimeError::Io(err)),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

#[cfg(unix)]
fn open_temp_0600(path: &Path) -> Result<File, RuntimeError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_temp_0600(path: &Path) -> Result<File, RuntimeError> {
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendril_core::crypto::{
        ED25519_SIG_LEN, HYBRID_MLDSA_CTX, MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN,
    };
    use tendril_core::error::CoreError;

    #[test]
    fn a_supplied_host_id_is_checked_against_an_existing_identity() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let first = store.load_or_generate_identity(Some("studio")).unwrap();
        let stored = std::fs::read(store.identity_path()).unwrap();
        // The same name, and no name, keep the identity.
        assert_eq!(
            store
                .load_or_generate_identity(Some("studio"))
                .unwrap()
                .host_id(),
            "studio"
        );
        assert_eq!(
            store.load_or_generate_identity(None).unwrap().device_id(),
            first.device_id()
        );
        // An invalid or different name is refused, not silently ignored.
        for bad in ["has#hash", "other-name"] {
            assert!(
                store.load_or_generate_identity(Some(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(std::fs::read(store.identity_path()).unwrap(), stored);
    }

    #[test]
    fn an_invalid_host_id_is_never_generated_or_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        for bad in ["has#hash", "ctl\u{7}char", &"x".repeat(257)] {
            assert!(
                store.load_or_generate_identity(Some(bad)).is_err(),
                "{bad:?}"
            );
            assert!(!store.identity_path().exists(), "{bad:?} left an identity");
        }
        let forged = EndpointIdentity::generate().unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&serialize_identity_json(&forged).unwrap()).unwrap();
        json["host_id"] = "has#hash".into();
        assert!(deserialize_identity_json(&json.to_string()).is_err());
    }

    struct StoreMockExternalSigner {
        inner: SigningKeypair,
        pub_bytes: [u8; MLDSA65_PUBLIC_LEN],
    }

    impl StoreMockExternalSigner {
        fn new(mldsa_seed: [u8; 32]) -> Self {
            let inner = SigningKeypair::from_seeds([0x05; 32], mldsa_seed);
            let pub_bytes = *inner.public_key().mldsa65_bytes();
            Self { inner, pub_bytes }
        }
    }

    impl ExternalMlDsaSigner for StoreMockExternalSigner {
        fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
            &self.pub_bytes
        }

        fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
            assert_eq!(context, HYBRID_MLDSA_CTX);
            let full = self.inner.sign(message)?;
            full[ED25519_SIG_LEN..]
                .try_into()
                .map_err(|_| CoreError::InvalidSignature)
        }
    }

    fn storage_err_contains(err: RuntimeError, needle: &str) {
        let msg = err.to_string();
        assert!(msg.contains(needle), "{msg:?} does not contain {needle:?}");
    }

    #[test]
    fn persisted_identity_v1_backward_compatibility_and_strict_checks() {
        let soft = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x11; 32]),
            SigningKeypair::from_seeds([0x22; 32], [0x33; 32]),
        )
        .with_host_id("v1-host");

        let json = serialize_identity_json(&soft).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["version"], 1);
        assert!(val.get("pq_signing_seed_b64").is_some());
        assert!(val.get("pq_signing_custody").is_none());
        assert!(val.get("pq_signing_pub_b64").is_none());

        let reloaded = deserialize_identity_json(&json).unwrap();
        assert_eq!(reloaded.host_id(), "v1-host");
        assert_eq!(
            reloaded.signing_key().public_key(),
            soft.signing_key().public_key()
        );
        assert_eq!(
            reloaded.signing_key().mldsa_seed_bytes_opt(),
            Some(&[0x33; 32])
        );

        // v1 must fail closed if an external signer is supplied.
        let signer = Arc::new(StoreMockExternalSigner::new([0x33; 32]));
        storage_err_contains(
            deserialize_identity_json_with_signer(&json, Some(signer)).unwrap_err(),
            "software identity v1",
        );

        // v1 rejects missing seed and mixed v2 fields.
        let mut missing_seed = val.clone();
        missing_seed
            .as_object_mut()
            .unwrap()
            .remove("pq_signing_seed_b64");
        assert!(deserialize_identity_json(&missing_seed.to_string()).is_err());

        let mut with_custody = val.clone();
        with_custody["pq_signing_custody"] = serde_json::json!("external_mldsa65");
        assert!(deserialize_identity_json(&with_custody.to_string()).is_err());

        let mut with_pub = val;
        with_pub["pq_signing_pub_b64"] = serde_json::json!(b64url_encode(
            soft.signing_key().public_key().mldsa65_bytes()
        ));
        assert!(deserialize_identity_json(&with_pub.to_string()).is_err());
    }

    #[test]
    fn persisted_identity_v2_external_mldsa_roundtrip_and_rejections() {
        let signer0 = Arc::new(StoreMockExternalSigner::new([0x44; 32]));
        let signer1 = Arc::new(StoreMockExternalSigner::new([0x55; 32]));
        let kp0 = SigningKeypair::from_ed25519_and_external([0x41; 32], signer0).unwrap();
        let kp1 = SigningKeypair::from_ed25519_and_external([0x51; 32], signer1).unwrap();

        let mut id = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x40; 32]), kp0)
            .with_host_id("v2-ext-host");
        id.rotate(StaticKeypair::from_scalar([0x50; 32]), kp1, 1_795_564_800)
            .unwrap();

        let json = serialize_identity_json(&id).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["version"], 2);
        assert!(val.get("pq_signing_seed_b64").is_none());
        assert_eq!(val["pq_signing_custody"], "external_mldsa65");
        assert_eq!(
            val["pq_signing_pub_b64"],
            b64url_encode(id.signing_key().public_key().mldsa65_bytes())
        );

        // Existing deserialize_identity_json fails closed on v2 without a signer.
        storage_err_contains(
            deserialize_identity_json(&json).unwrap_err(),
            "identity requires external ML-DSA-65 signer",
        );

        // Matching signer restores full identity including rotation history.
        let matching = Arc::new(StoreMockExternalSigner::new([0x55; 32]));
        let restored = deserialize_identity_json_with_signer(&json, Some(matching)).unwrap();
        assert_eq!(restored.host_id(), "v2-ext-host");
        assert_eq!(restored.rotation_seq(), 1);
        assert_eq!(restored.rotation_chain().len(), 1);
        assert!(restored.signing_key().is_external_mldsa());
        assert_eq!(
            restored.signing_key().public_key(),
            id.signing_key().public_key()
        );
        let sig = restored.signing_key().sign(b"hello-v2").unwrap();
        restored
            .signing_key()
            .public_key()
            .verify(b"hello-v2", &sig)
            .unwrap();

        // Mismatched external signer public key is rejected.
        let wrong_signer = Arc::new(StoreMockExternalSigner::new([0x99; 32]));
        storage_err_contains(
            deserialize_identity_json_with_signer(&json, Some(wrong_signer)).unwrap_err(),
            "mismatch",
        );

        // Mixed v1/v2 fields, bad custody, missing/short pubkey, and unknown version fail closed.
        let mut with_seed = val.clone();
        with_seed["pq_signing_seed_b64"] = serde_json::json!(b64url_encode(&[0x11; 32]));
        assert!(
            deserialize_identity_json_with_signer(
                &with_seed.to_string(),
                Some(Arc::new(StoreMockExternalSigner::new([0x55; 32]))),
            )
            .is_err()
        );

        let mut bad_custody = val.clone();
        bad_custody["pq_signing_custody"] = serde_json::json!("other_custody");
        assert!(
            deserialize_identity_json_with_signer(
                &bad_custody.to_string(),
                Some(Arc::new(StoreMockExternalSigner::new([0x55; 32]))),
            )
            .is_err()
        );

        let mut missing_pub = val.clone();
        missing_pub
            .as_object_mut()
            .unwrap()
            .remove("pq_signing_pub_b64");
        assert!(
            deserialize_identity_json_with_signer(
                &missing_pub.to_string(),
                Some(Arc::new(StoreMockExternalSigner::new([0x55; 32]))),
            )
            .is_err()
        );

        let mut short_pub = val.clone();
        short_pub["pq_signing_pub_b64"] = serde_json::json!(b64url_encode(&[0x22; 32]));
        assert!(
            deserialize_identity_json_with_signer(
                &short_pub.to_string(),
                Some(Arc::new(StoreMockExternalSigner::new([0x55; 32]))),
            )
            .is_err()
        );

        let mut bad_ver = val;
        bad_ver["version"] = serde_json::json!(3);
        storage_err_contains(
            deserialize_identity_json(&bad_ver.to_string()).unwrap_err(),
            "unsupported identity version 3",
        );
    }

    #[test]
    fn state_store_load_or_generate_identity_with_signer_roundtrips_v1_and_v2() {
        let ext_dir = tempfile::tempdir().unwrap();
        let ext_store = StateStore::open_or_create(ext_dir.path()).unwrap();
        let signer = Arc::new(StoreMockExternalSigner::new([0x66; 32]));

        // Absent on-disk identity + Some(signer) generates and persists version 2.
        let created_v2 = ext_store
            .load_or_generate_identity_with_signer(Some("sep-store-host"), Some(signer))
            .unwrap();
        assert_eq!(created_v2.host_id(), "sep-store-host");
        assert!(created_v2.signing_key().is_external_mldsa());

        // Reloading with matching signer returns the exact same persisted identity.
        assert!(
            ext_store
                .load_or_generate_identity_with_signer(
                    Some("other-host"),
                    Some(Arc::new(StoreMockExternalSigner::new([0x66; 32]))),
                )
                .is_err(),
            "a different host_id is refused, not ignored"
        );
        let reloaded_v2 = ext_store
            .load_or_generate_identity_with_signer(
                Some("sep-store-host"),
                Some(Arc::new(StoreMockExternalSigner::new([0x66; 32]))),
            )
            .unwrap();
        assert_eq!(reloaded_v2.host_id(), "sep-store-host");
        assert_eq!(reloaded_v2.device_id(), created_v2.device_id());
        assert_eq!(
            reloaded_v2.signing_key().public_key(),
            created_v2.signing_key().public_key()
        );

        // Reloading an existing v2 identity without a signer or with a mismatched signer fails closed.
        storage_err_contains(
            ext_store.load_or_generate_identity(None).unwrap_err(),
            "identity requires external ML-DSA-65 signer",
        );
        storage_err_contains(
            ext_store
                .load_or_generate_identity_with_signer(
                    None,
                    Some(Arc::new(StoreMockExternalSigner::new([0x77; 32]))),
                )
                .unwrap_err(),
            "mismatch",
        );

        // Absent on-disk identity + None generates v1 and rejects attaching an external signer later.
        let soft_dir = tempfile::tempdir().unwrap();
        let soft_store = StateStore::open_or_create(soft_dir.path()).unwrap();
        let created_v1 = soft_store
            .load_or_generate_identity(Some("soft-store-host"))
            .unwrap();
        assert!(!created_v1.signing_key().is_external_mldsa());
        let reloaded_v1 = soft_store
            .load_or_generate_identity_with_signer(None, None)
            .unwrap();
        assert_eq!(reloaded_v1.device_id(), created_v1.device_id());
        storage_err_contains(
            soft_store
                .load_or_generate_identity_with_signer(
                    None,
                    Some(Arc::new(StoreMockExternalSigner::new([0x66; 32]))),
                )
                .unwrap_err(),
            "software identity v1",
        );
    }

    #[test]
    fn a_write_that_is_visible_but_not_synced_counts_as_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        store.save_roster(&Roster::new()).unwrap();
        let stamp = store.roster_stamp().unwrap();
        let before = store_change_seq();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::SyncDir)));
        let saved = store.save_roster(&Roster::new());
        fault::FAIL_AT.with(|f| f.set(None));
        assert!(saved.is_err());
        assert_ne!(
            store.roster_stamp().unwrap(),
            stamp,
            "the new file is there"
        );
        assert!(store_change_seq() > before);
    }

    #[test]
    fn stores_of_one_directory_share_a_change_count() {
        let dir = tempfile::tempdir().unwrap();
        let other = StateStore::open_or_create(tempfile::tempdir().unwrap().path()).unwrap();
        let first = StateStore::open_or_create(dir.path()).unwrap();
        let second = StateStore::open_or_create(dir.path().join(".")).unwrap();
        let counts =
            || [&first, &second, &other].map(|store| store.changes().load(Ordering::Acquire));
        let before = counts();
        second.save_roster(&Roster::new()).unwrap();
        assert_eq!(counts(), [before[0] + 1, before[1] + 1, before[2]]);
        assert!(Arc::ptr_eq(&first.changes(), &first.clone().changes()));
    }

    #[tokio::test]
    async fn open_sealed_existing_fast_skips_ancestor_syncs_and_notifies_on_write() {
        let dir = tempfile::tempdir().unwrap();
        let id = EndpointIdentity::generate().unwrap();
        let store = StateStore::open_sealed(dir.path(), &id).unwrap();
        let seq0 = store_change_seq();
        let notified = store_change_notifier().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        store.save_roster(&Roster::new()).unwrap();
        assert!(store_change_seq() > seq0);
        tokio::time::timeout(std::time::Duration::from_secs(1), notified)
            .await
            .expect("store change notifier must wake on save");

        fault::DIR_SYNCS.with(|n| n.set(0));
        let fast = StateStore::open_sealed_existing_fast(dir.path(), &id).unwrap();
        assert_eq!(fast.dir(), store.dir());
        assert_eq!(fault::DIR_SYNCS.with(std::cell::Cell::get), 0);
    }

    #[test]
    fn equal_length_rapid_group_book_overwrites_advance_groups_stamp() {
        use tendril_core::group::{
            GroupBuildParams, GroupMember, V2GroupSecrets, create_group, group_id_from_root,
        };

        let dir = tempfile::tempdir().unwrap();
        let id = EndpointIdentity::generate().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let gid = group_id_from_root(id.signing_key().public_key());
        let (manifest, _) = create_group(
            id.signing_key(),
            "stamp-test",
            2,
            GroupMember::new(
                id.static_key().public_bytes(),
                "a",
                id.signing_key().public_key(),
                vec!["direct:127.0.0.1:4100".to_owned()],
                vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
            ),
            GroupBuildParams::new(1_795_564_800),
        )
        .unwrap();

        store
            .update_group_book(|book| {
                book.ingest_group_manifest(&manifest, 1_795_564_800, None)?;
                book.install_secrets(&gid, V2GroupSecrets::new([1; 32], 1))?;
                Ok(())
            })
            .unwrap();
        let stamp1 = store.groups_stamp().unwrap().expect("first stamp");

        // Writing an unrelated store must not disturb `stamp1`.
        let other_dir = tempfile::tempdir().unwrap();
        let other = StateStore::open_or_create(other_dir.path()).unwrap();
        other.save_roster(&Roster::new()).unwrap();
        assert_eq!(store.groups_stamp().unwrap().expect("stable stamp"), stamp1);

        // Immediately overwriting with an equal-length V2GroupSecrets must advance the stamp.
        store
            .update_group_book(|book| {
                book.install_secrets(&gid, V2GroupSecrets::new([2; 32], 1))?;
                Ok(())
            })
            .unwrap();
        let stamp2 = store.groups_stamp().unwrap().expect("second stamp");
        assert_eq!(stamp1.len, stamp2.len);
        assert_ne!(stamp1, stamp2);
    }

    #[test]
    fn init_roster_if_absent_creates_once_preserves_inode_and_validates_existing() {
        let peer_id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        );

        let check_store = |store: StateStore| {
            assert!(
                store.init_roster_if_absent().unwrap(),
                "first init_roster_if_absent must create roster file"
            );
            assert!(store.roster_path().exists());

            store
                .update_roster(|r| {
                    r.insert_pinned_host(
                        "revoked-keep".into(),
                        "Revoked".into(),
                        *peer_id.static_key().public_bytes(),
                        Some(peer_id.signing_key().public_key().clone()),
                        0,
                        vec![],
                    )?;
                    r.revoke_peer("revoked-keep")?;
                    Ok(())
                })
                .unwrap();

            let path = store.roster_path();
            #[cfg(unix)]
            let before_ino = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path).unwrap());
            let before_bytes = fs::read(&path).unwrap();

            assert!(
                !store.init_roster_if_absent().unwrap(),
                "repeat init_roster_if_absent must preserve existing roster"
            );
            #[cfg(unix)]
            assert_eq!(
                std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path).unwrap()),
                before_ino
            );
            assert_eq!(fs::read(&path).unwrap(), before_bytes);
            assert_eq!(
                store
                    .load_roster()
                    .unwrap()
                    .get("revoked-keep")
                    .unwrap()
                    .state,
                tendril_core::roster::PeerState::Revoked
            );

            fs::write(&path, b"corrupt-state").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(
                store.init_roster_if_absent().is_err(),
                "corrupt existing roster must fail closed without overwriting"
            );
            assert_eq!(fs::read(&path).unwrap(), b"corrupt-state");
        };

        let plain_dir = tempfile::tempdir().unwrap();
        check_store(StateStore::open_or_create(plain_dir.path()).unwrap());

        let sealed_dir = tempfile::tempdir().unwrap();
        let owner = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x53; 32]),
            SigningKeypair::from_seed([0x54; 32]),
        );
        check_store(StateStore::open_sealed(sealed_dir.path(), &owner).unwrap());
    }

    #[test]
    fn init_roster_if_absent_preserves_concurrent_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let store_a = StateStore::open_or_create(dir.path()).unwrap();
        let store_b = StateStore::open_or_create(dir.path()).unwrap();
        let peer_id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x55; 32]),
            SigningKeypair::from_seed([0x56; 32]),
        );

        store_a
            .update_roster(|r| {
                r.insert_pinned_host(
                    "peer-1".into(),
                    "Peer".into(),
                    *peer_id.static_key().public_bytes(),
                    Some(peer_id.signing_key().public_key().clone()),
                    0,
                    vec![],
                )?;
                Ok(())
            })
            .unwrap();

        let lock_held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let lock_held_b = Arc::clone(&lock_held);

        let revoker = std::thread::spawn(move || {
            store_a
                .update_roster(|r| {
                    lock_held.wait();
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    r.revoke_peer("peer-1")?;
                    Ok(())
                })
                .unwrap();
        });

        let initializer = std::thread::spawn(move || {
            lock_held_b.wait();
            store_b.init_roster_if_absent().unwrap()
        });

        revoker.join().unwrap();
        let created = initializer.join().unwrap();
        assert!(!created);

        let final_store = StateStore::open_or_create(dir.path()).unwrap();
        assert_eq!(
            final_store
                .load_roster()
                .unwrap()
                .get("peer-1")
                .unwrap()
                .state,
            tendril_core::roster::PeerState::Revoked
        );
    }

    struct CountingExternalMlDsaSigner {
        inner: SigningKeypair,
        pub_bytes: [u8; MLDSA65_PUBLIC_LEN],
        sign_called: std::sync::atomic::AtomicBool,
        fail_sign: std::sync::atomic::AtomicBool,
    }

    impl CountingExternalMlDsaSigner {
        fn new(mldsa_seed: [u8; 32]) -> Self {
            let inner = SigningKeypair::from_seeds([0x19; 32], mldsa_seed);
            let pub_bytes = *inner.public_key().mldsa65_bytes();
            Self {
                inner,
                pub_bytes,
                sign_called: std::sync::atomic::AtomicBool::new(false),
                fail_sign: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl ExternalMlDsaSigner for CountingExternalMlDsaSigner {
        fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
            &self.pub_bytes
        }

        fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
            assert_eq!(context, HYBRID_MLDSA_CTX);
            self.sign_called.store(true, Ordering::Release);
            if self.fail_sign.load(Ordering::Acquire) {
                return Err(CoreError::InvalidSignature);
            }
            let full = self.inner.sign(message)?;
            full[ED25519_SIG_LEN..]
                .try_into()
                .map_err(|_| CoreError::InvalidSignature)
        }
    }

    fn v2_genesis_unsigned(
        identity: &EndpointIdentity,
        name: &str,
        now_unix: u64,
    ) -> GroupManifestV2Unsigned {
        use std::collections::BTreeMap;
        use tendril_core::group_v2::{
            GenesisAnchor, GenesisRoot, GroupMemberMode, GroupMemberV2, GroupRootV2,
            SIG_SCHEME_HYBRID_V1, derive_edge_bootstrap, derive_genesis_hash,
            edge_bootstrap_hash_b64url, group_id_from_genesis_hash, rendezvous_key_hash_b64url,
        };

        let dev_id = identity.device_id();
        let signing_pub = identity.signing_key().public_key();
        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0x31; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: dev_id.clone(),
                signing_pub_hash: b64url_encode(&signing_pub.sha256_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let genesis_hash = derive_genesis_hash(&anchor).unwrap();
        let group_id = group_id_from_genesis_hash(&genesis_hash);
        let rv_key = [0x44u8; 32];
        let edge_key = derive_edge_bootstrap(&rv_key, &genesis_hash, &group_id).unwrap();
        let _ = now_unix;
        GroupManifestV2Unsigned {
            v: 2,
            group_id: group_id.clone(),
            genesis_hash: b64url_encode(&genesis_hash),
            name: name.to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: "2026-11-25T00:00:00Z".to_owned(),
            expires_at: "2026-12-25T00:00:00Z".to_owned(),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: dev_id.clone(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(dev_id, signing_pub.to_b64url())])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&group_id, &rv_key).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&group_id, &edge_key).unwrap()),
            members: vec![GroupMemberV2::new(
                identity.static_key().public_bytes(),
                "root",
                GroupMemberMode::Root,
                signing_pub,
                Vec::new(),
                vec![
                    format!("group.send:{group_id}"),
                    format!("group.recv:{group_id}"),
                ],
            )],
            revoked_members: Vec::new(),
        }
    }

    #[test]
    fn prepare_and_sign_never_calls_signer_when_persist_or_fsync_fails() {
        let now = 1_795_564_800u64;
        for sealed in [false, true] {
            for step in [
                fault::Step::WriteTemp,
                fault::Step::Rename,
                fault::Step::SyncDir,
            ] {
                let dir = tempfile::tempdir().unwrap();
                let signer = Arc::new(CountingExternalMlDsaSigner::new([0x77; 32]));
                let kp = SigningKeypair::from_ed25519_and_external(
                    [0x71; 32],
                    Arc::clone(&signer) as Arc<dyn ExternalMlDsaSigner>,
                )
                .unwrap();
                let identity =
                    EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x72; 32]), kp);
                let store = if sealed {
                    StateStore::open_sealed(dir.path(), &identity).unwrap()
                } else {
                    StateStore::open_or_create(dir.path()).unwrap()
                };
                let body = v2_genesis_unsigned(&identity, "barrier", now);

                // Read-only validate never writes disk.
                let pv = store
                    .validate_manifest_proposal_v2(&body, &identity.device_id(), &[], now)
                    .unwrap();
                assert_eq!(pv.required_pre_signed_new_weight, 0);
                assert!(
                    !store.groups_path().exists(),
                    "sealed={sealed} step={step:?}"
                );

                fault::FAIL_AT.with(|f| f.set(Some(step)));
                let err = store
                    .prepare_and_sign_manifest_v2(&body, &identity, &[], now)
                    .expect_err("injected persist failure must abort signing");
                fault::FAIL_AT.with(|f| f.set(None));

                assert!(
                    !signer.sign_called.load(Ordering::Acquire),
                    "signer called despite {step:?} failure (sealed={sealed})"
                );
                let msg = err.to_string();
                if step == fault::Step::SyncDir {
                    assert!(msg.contains("state commit not durable"), "{msg}");
                    assert!(store.groups_path().exists(), "renamed file remains visible");
                } else {
                    assert!(msg.contains("injected fault"), "{msg}");
                    assert!(!store.groups_path().exists(), "no guard file on {step:?}");
                }
            }
        }
    }

    #[test]
    fn prepare_and_sign_keeps_guard_durable_when_signer_fails_post_persist() {
        let now = 1_795_564_800u64;
        for sealed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let signer = Arc::new(CountingExternalMlDsaSigner::new([0x88; 32]));
            signer.fail_sign.store(true, Ordering::Release);
            let kp = SigningKeypair::from_ed25519_and_external(
                [0x81; 32],
                Arc::clone(&signer) as Arc<dyn ExternalMlDsaSigner>,
            )
            .unwrap();
            let identity = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x82; 32]), kp);
            let store = if sealed {
                StateStore::open_sealed(dir.path(), &identity).unwrap()
            } else {
                StateStore::open_or_create(dir.path()).unwrap()
            };
            let body = v2_genesis_unsigned(&identity, "post-persist", now);
            let err = store
                .prepare_and_sign_manifest_v2(&body, &identity, &[], now)
                .expect_err("external signer error must propagate");
            assert!(matches!(
                err,
                RuntimeError::Core(CoreError::InvalidSignature)
            ));
            assert!(signer.sign_called.load(Ordering::Acquire));
            assert!(store.groups_path().exists());

            // Conflicting proposal at the same seq must fail with GroupEquivocation.
            let mut conflicting = body.clone();
            conflicting.name = "forked".to_owned();
            let conflict_err = store
                .prepare_and_sign_manifest_v2(&conflicting, &identity, &[], now)
                .expect_err("conflicting seq must fail closed");
            assert!(
                matches!(
                    conflict_err,
                    RuntimeError::Core(CoreError::GroupEquivocation(_))
                ),
                "sealed={sealed}: {conflict_err:?}"
            );

            // Idempotent retry of the exact same (seq, hash) succeeds once signer recovers.
            signer.fail_sign.store(false, Ordering::Release);
            signer.sign_called.store(false, Ordering::Release);
            let share = store
                .prepare_and_sign_manifest_v2(&body, &identity, &[], now)
                .unwrap();
            assert!(signer.sign_called.load(Ordering::Acquire));
            assert_eq!(share.device_id, identity.device_id());
        }
    }

    #[test]
    fn prepare_and_sign_failure_leaves_disk_untouched_and_skips_signer() {
        let now = 1_795_564_800u64;
        for sealed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let signer = Arc::new(CountingExternalMlDsaSigner::new([0x99; 32]));
            let kp = SigningKeypair::from_ed25519_and_external(
                [0x91; 32],
                Arc::clone(&signer) as Arc<dyn ExternalMlDsaSigner>,
            )
            .unwrap();
            let identity = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x92; 32]), kp);
            let store = if sealed {
                StateStore::open_sealed(dir.path(), &identity).unwrap()
            } else {
                StateStore::open_or_create(dir.path()).unwrap()
            };
            let body = v2_genesis_unsigned(&identity, "orig", now);
            store
                .prepare_and_sign_manifest_v2(&body, &identity, &[], now)
                .unwrap();

            let before_stamp = store.groups_stamp().unwrap();
            let before_bytes = fs::read(store.groups_path()).unwrap();
            signer.sign_called.store(false, Ordering::Release);

            let mut conflicting = body.clone();
            conflicting.name = "forked".to_owned();
            let err = store
                .prepare_and_sign_manifest_v2(&conflicting, &identity, &[], now)
                .expect_err("prepare_manifest_share must reject conflicting seq");
            assert!(
                matches!(err, RuntimeError::Core(CoreError::GroupEquivocation(_))),
                "sealed={sealed}: {err:?}"
            );
            assert!(
                !signer.sign_called.load(Ordering::Acquire),
                "signer must not be called when prepare_manifest_share fails"
            );
            assert_eq!(store.groups_stamp().unwrap(), before_stamp);
            assert_eq!(fs::read(store.groups_path()).unwrap(), before_bytes);
        }
    }

    #[test]
    fn corrupt_plain_groups_json_redacts_error_output() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let secret_sentinel = "SUPER_SECRET_0X0B_KEY_MATERIAL_SHOULD_NOT_LEAK";
        let path = store.groups_path();
        fs::write(
            &path,
            format!(r#"{{"groups": {{}}, "groups_v2": {{"bad": "{secret_sentinel}"}}}}"#),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = store.load_group_book().expect_err("corrupt json must fail");
        let msg = err.to_string();
        assert!(
            msg.starts_with("storage error: invalid groups json:"),
            "{msg}"
        );
        assert!(!msg.contains(secret_sentinel), "error leaked secret: {msg}");
    }
}
