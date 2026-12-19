//! Codec helpers for sealed runtime state (`rt-roster.sealed`, `rt-groups.sealed`,
//! `rt-rekey.sealed`).

use std::fs;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tendril_core::error::CoreError;
use tendril_core::group::GroupBook;
use tendril_core::roster::Roster;
use tendril_core::state_seal::{StateKey, StateKind, open_state, seal_state};
use zeroize::Zeroizing;

use crate::error::RuntimeError;

#[derive(Serialize, Deserialize)]
pub(super) struct RekeyJournal {
    pub(super) roster: Option<Roster>,
    pub(super) groups: Option<GroupBook>,
}

pub(super) enum SealedDecodeError {
    AuthFailed(RuntimeError),
    Fatal(RuntimeError),
}

impl SealedDecodeError {
    fn into_runtime(self) -> RuntimeError {
        match self {
            Self::AuthFailed(err) | Self::Fatal(err) => err,
        }
    }
}

fn decode<T: DeserializeOwned>(
    key: &StateKey,
    kind: StateKind,
    path: &Path,
) -> Result<T, SealedDecodeError> {
    let raw = Zeroizing::new(fs::read(path).map_err(|err| SealedDecodeError::Fatal(err.into()))?);
    let plain = open_state(key, kind, &raw).map_err(|err| match err {
        CoreError::UnsupportedVersion(v) => SealedDecodeError::Fatal(RuntimeError::Storage(
            format!("unsupported sealed state version {v}"),
        )),
        _ => SealedDecodeError::AuthFailed(RuntimeError::Storage(format!(
            "sealed {} state cannot be opened (corrupt, tampered, wrong kind, or another identity)",
            kind.label()
        ))),
    })?;
    serde_json::from_slice(&plain).map_err(|err| {
        SealedDecodeError::Fatal(RuntimeError::Storage(format!(
            "invalid sealed {} state: {}",
            kind.label(),
            crate::redact::redact_json_error(&err)
        )))
    })
}

/// Reads, opens, and parses the sealed `kind` file at `path`. The caller has already checked the
/// file is a private regular file.
pub(super) fn load<T: DeserializeOwned>(
    key: &StateKey,
    kind: StateKind,
    path: &Path,
) -> Result<T, RuntimeError> {
    decode(key, kind, path).map_err(SealedDecodeError::into_runtime)
}

/// Reads, opens, and parses a sealed rekey journal, distinguishing key/AEAD rejection from
/// version/JSON/I/O failures. The caller has already verified private `0o600` regular-file state.
pub(super) fn try_load_rekey(
    key: &StateKey,
    path: &Path,
) -> Result<RekeyJournal, SealedDecodeError> {
    decode(key, StateKind::Rekey, path)
}

/// Serializes `value` as compact JSON and seals it as a `kind` file.
pub(super) fn seal<T: Serialize>(
    key: &StateKey,
    kind: StateKind,
    value: &T,
) -> Result<Vec<u8>, RuntimeError> {
    let json = Zeroizing::new(serde_json::to_vec(value).map_err(|err| {
        RuntimeError::Storage(format!("serialize {} state failed: {err}", kind.label()))
    })?);
    Ok(seal_state(key, kind, &json)?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use tendril_core::crypto::{SigningKeypair, StaticKeypair};
    use tendril_core::grants::{RevocationListUnsigned, sign_crl};
    use tendril_core::group::{
        GroupBook, GroupBuildParams, GroupManifest, GroupMember, GroupSigner, V2GroupSecrets,
        add_member, create_group, group_id_from_root, is_active_member, remove_member,
    };
    use tendril_core::identity::EndpointIdentity;
    use tendril_core::roster::{Roster, V2PeerSecrets};

    use super::*;
    use crate::driver::current_unix_secs;
    use crate::store::{StateStore, fault};

    fn ident(n: u8) -> EndpointIdentity {
        EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x40 + n; 32]),
            SigningKeypair::from_seed([0x60 + n; 32]),
        )
    }

    fn member(id: &EndpointIdentity, gid: &str) -> GroupMember {
        GroupMember::new(
            id.static_key().public_bytes(),
            "m",
            id.signing_key().public_key(),
            vec!["direct:127.0.0.1:1".to_owned()],
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    struct Group {
        root: EndpointIdentity,
        gid: String,
        manifest: GroupManifest,
        secrets: V2GroupSecrets,
    }

    impl Group {
        fn new(root: EndpointIdentity, members: &[&EndpointIdentity]) -> Self {
            let gid = group_id_from_root(root.signing_key().public_key());
            let params = GroupBuildParams::new(current_unix_secs());
            let (mut manifest, mut secrets) =
                create_group(root.signing_key(), "sealed", 1, member(&root, &gid), params).unwrap();
            for m in members {
                (manifest, secrets) = add_member(
                    &manifest,
                    &GroupSigner::root(root.signing_key()),
                    member(m, &gid),
                    &secrets,
                    params,
                )
                .unwrap();
            }
            Self {
                root,
                gid,
                manifest,
                secrets,
            }
        }

        fn remove(&mut self, m: &EndpointIdentity) -> GroupManifest {
            let params = GroupBuildParams::new(current_unix_secs());
            (self.manifest, self.secrets) = remove_member(
                &self.manifest,
                &GroupSigner::root(self.root.signing_key()),
                &m.device_id(),
                &self.secrets,
                params,
            )
            .unwrap();
            self.manifest.clone()
        }
    }

    fn ingest(store: &StateStore, manifest: &GroupManifest) {
        store
            .update_group_book(|book| {
                book.ingest_group_manifest(manifest, current_unix_secs(), None)?;
                Ok(())
            })
            .unwrap();
    }

    fn is_member(store: &StateStore, gid: &str, id: &EndpointIdentity) -> bool {
        let book = store.load_group_book().unwrap();
        is_active_member(book.manifest(gid).unwrap(), &id.device_id())
    }

    fn pin(roster: &mut Roster, id: &EndpointIdentity) -> Result<(), RuntimeError> {
        roster.insert_pinned_host(
            id.device_id(),
            "p".to_owned(),
            *id.static_key().public_bytes(),
            Some(id.signing_key().public_key().clone()),
            0,
            vec![],
        )?;
        Ok(())
    }

    fn pin_static(roster: &mut Roster, scalar: [u8; 32]) -> Result<(), RuntimeError> {
        let key = StaticKeypair::from_scalar(scalar);
        roster.insert_pinned_host(
            key.device_id(),
            "p".to_owned(),
            *key.public_bytes(),
            None,
            0,
            vec![],
        )?;
        Ok(())
    }

    fn state_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        (tmp, dir)
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn storage_err<T: std::fmt::Debug>(res: Result<T, RuntimeError>, needle: &str) {
        let err = res.expect_err("expected an error").to_string();
        assert!(err.contains(needle), "{err:?} does not contain {needle:?}");
    }

    #[test]
    fn sealed_store_roundtrip_and_layout() {
        let (_tmp, dir) = state_dir();
        let me = ident(1);
        let peer = ident(4);
        let sibling = ident(3);
        let pairwise = V2PeerSecrets::new([0x71; 32], [0x72; 32]);
        let group = Group::new(ident(2), &[&me, &sibling]);
        let store = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(store.is_sealed());

        store
            .update_group_book(|book| {
                let by = BTreeSet::from(["peer-handle".to_owned()]);
                book.ingest_first_contact_manifest(
                    &group.manifest,
                    current_unix_secs(),
                    None,
                    &by,
                )?;
                book.install_secrets(&group.gid, group.secrets.clone())?;
                book.set_pairwise_secrets(&group.gid, &sibling.device_id(), pairwise.clone())?;
                Ok(())
            })
            .unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();

        let before = serde_json::to_value(store.load_group_book().unwrap()).unwrap();
        assert!(before.to_string().contains("pinned_by"));

        let reopened = StateStore::open_sealed(&dir, &me).unwrap();
        let reopened_book = reopened.load_group_book().unwrap();
        assert!(
            reopened_book.pairwise_secrets(&group.gid, &sibling.device_id()) == Some(&pairwise)
        );
        let after = serde_json::to_value(reopened_book).unwrap();
        assert_eq!(before, after);
        assert!(
            reopened
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );

        assert_eq!(
            listing(&dir),
            [
                ".groups.lock",
                ".roster.lock",
                "rt-groups.sealed",
                "rt-roster.sealed"
            ]
        );
        #[cfg(unix)]
        for name in ["rt-groups.sealed", "rt-roster.sealed"] {
            let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
        let raw = fs::read(dir.join("rt-groups.sealed")).unwrap();
        assert!(
            !raw.windows(group.gid.len())
                .any(|w| w == group.gid.as_bytes())
        );

        storage_err(store.load_identity(), "binding-sealed");
        storage_err(store.save_identity(&me), "binding-sealed");
        storage_err(store.load_or_generate_identity(None), "binding-sealed");
        assert!(!dir.join("identity.json").exists());

        storage_err(StateStore::open_sealed(&dir, &ident(9)), "cannot be opened");

        let groups = dir.join("rt-groups.sealed");
        #[cfg(unix)]
        {
            fs::set_permissions(&groups, fs::Permissions::from_mode(0o644)).unwrap();
            storage_err(StateStore::open_sealed(&dir, &me), "insecure mode");
            fs::set_permissions(&groups, fs::Permissions::from_mode(0o600)).unwrap();

            let roster = dir.join("rt-roster.sealed");
            let moved = dir.join("moved");
            fs::rename(&roster, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &roster).unwrap();
            storage_err(StateStore::open_sealed(&dir, &me), "symlink");
            fs::remove_file(&roster).unwrap();
            fs::rename(&moved, &roster).unwrap();
        }

        let key = StateKey::derive(me.static_key());
        fs::write(
            &groups,
            seal_state(&key, StateKind::Groups, b"not json").unwrap(),
        )
        .unwrap();
        storage_err(
            StateStore::open_sealed(&dir, &me),
            "invalid sealed groups state",
        );
        fs::write(
            &groups,
            seal(&key, StateKind::Groups, &GroupBook::new()).unwrap(),
        )
        .unwrap();
        StateStore::open_sealed(&dir, &me).unwrap();
    }

    #[test]
    fn sealed_store_independent_opens_do_not_lose_updates() {
        let (_tmp, dir) = state_dir();
        let me = ident(1);
        let removed = ident(3);
        let issuer = ident(5);
        let floor_peer = ident(6);
        let mut group = Group::new(ident(2), &[&me, &removed]);

        let seed = StateStore::open_sealed(&dir, &me).unwrap();
        ingest(&seed, &group.manifest);
        seed.update_roster(|r| {
            pin(r, &issuer)?;
            pin(r, &floor_peer)
        })
        .unwrap();

        let h1 = StateStore::open_sealed(&dir, &me).unwrap();
        let h2 = StateStore::open_sealed(&dir, &me).unwrap();

        ingest(&h1, &group.remove(&removed));
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: issuer.device_id(),
                seq: 1,
                revoked_devices: vec![ident(7).device_id()],
                revoked_nonces: vec![],
                ts: "2026-11-23T00:00:00Z".to_owned(),
            },
            issuer.signing_key(),
        )
        .unwrap();
        h1.update_roster(|r| {
            r.ingest_crl(crl, &issuer.device_id(), issuer.signing_key().public_key())?;
            Ok(())
        })
        .unwrap();

        // h2's group write does not carry the removal, so only a reload inside the lock keeps it.
        let secrets = group.secrets.clone();
        h2.update_group_book(|book| {
            book.install_secrets(&group.gid, secrets)?;
            Ok(())
        })
        .unwrap();
        h2.update_roster(|r| {
            r.set_peer_min_wire_version(&floor_peer.device_id(), 2)?;
            Ok(())
        })
        .unwrap();

        let check = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(!is_member(&check, &group.gid, &removed));
        assert!(
            check
                .load_group_book()
                .unwrap()
                .secrets(&group.gid)
                .is_some()
        );
        let roster = check.load_roster().unwrap();
        assert!(roster.crl(&issuer.device_id()).is_some(), "CRL lost");
        assert_eq!(
            roster
                .get(&floor_peer.device_id())
                .unwrap()
                .min_wire_version,
            2
        );

        let workers: Vec<_> = (0u8..2)
            .map(|t| {
                let dir = dir.clone();
                let me = ident(1);
                std::thread::spawn(move || {
                    let handle = StateStore::open_sealed(&dir, &me).unwrap();
                    for i in 0u8..20 {
                        handle
                            .update_roster(|r| pin_static(r, [0x80 + t * 20 + i; 32]))
                            .unwrap();
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let roster = StateStore::open_sealed(&dir, &me)
            .unwrap()
            .load_roster()
            .unwrap();
        for n in 0u8..40 {
            let id = StaticKeypair::from_scalar([0x80 + n; 32]).device_id();
            assert!(roster.get(&id).is_some(), "insert {n} lost");
        }
    }

    fn reset_faults() {
        fault::FAIL_AT.with(|f| f.set(None));
        fault::DIR_SYNCS.with(|n| n.set(0));
        fault::SYNCED_DIRS.with(std::cell::RefCell::take);
    }

    #[cfg(unix)]
    fn synced_dirs() -> Vec<PathBuf> {
        fault::SYNCED_DIRS.with(std::cell::RefCell::take)
    }

    /// `dir` and its canonical ancestors up to the first one this process cannot open.
    #[cfg(unix)]
    fn openable_chain(dir: &Path) -> Vec<PathBuf> {
        fs::canonicalize(dir)
            .unwrap()
            .ancestors()
            .take_while(|p| fs::File::open(p).is_ok())
            .map(Path::to_path_buf)
            .collect()
    }

    fn temp_files(dir: &Path) -> Vec<String> {
        listing(dir)
            .into_iter()
            .filter(|n| n.contains(".tmp."))
            .collect()
    }

    #[test]
    fn atomic_write_failure_semantics() {
        let (_tmp, dir) = state_dir();
        let store = StateStore::open_sealed(&dir, &ident(1)).unwrap();
        reset_faults();
        store.update_roster(|r| pin_static(r, [0x91; 32])).unwrap();
        let target = dir.join("rt-roster.sealed");
        let committed = fs::read(&target).unwrap();

        for (n, step) in [
            (0x92u8, fault::Step::WriteTemp),
            (0x93, fault::Step::Rename),
        ] {
            fault::FAIL_AT.with(|f| f.set(Some(step)));
            storage_err(
                store.update_roster(|r| pin_static(r, [n; 32])),
                "injected fault",
            );
            reset_faults();
            assert_eq!(fs::read(&target).unwrap(), committed, "{step:?}");
            assert!(temp_files(&dir).is_empty(), "{step:?}");
        }

        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::SyncDir)));
        storage_err(
            store.update_roster(|r| pin_static(r, [0x94; 32])),
            "state commit not durable",
        );
        reset_faults();
        assert!(temp_files(&dir).is_empty());
        assert_ne!(
            fs::read(&target).unwrap(),
            committed,
            "renamed bytes stay visible"
        );

        store.update_roster(|r| pin_static(r, [0x95; 32])).unwrap();
        assert_eq!(fault::DIR_SYNCS.with(std::cell::Cell::get), 1);

        let plain_dir = dir.with_file_name("plain");
        let plain = StateStore::open_or_create(&plain_dir).unwrap();
        reset_faults();
        plain.update_roster(|r| pin_static(r, [0x96; 32])).unwrap();
        assert_eq!(fault::DIR_SYNCS.with(std::cell::Cell::get), 1);
        reset_faults();
    }

    #[test]
    fn sealed_seed_needs_both_runtime_files_absent() {
        let (_tmp, dir) = state_dir();
        let me = ident(1);
        let mut seed = Roster::new();
        pin_static(&mut seed, [0xa1; 32]).unwrap();

        let writer = StateStore::open_sealed(&dir, &me).unwrap();
        ingest(&writer, &Group::new(ident(2), &[&me]).manifest);
        assert!(!dir.join("rt-roster.sealed").exists());

        let opener = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(!opener.seed_roster_if_absent(&seed).unwrap());
        assert!(!dir.join("rt-roster.sealed").exists());
        assert_eq!(opener.load_roster().unwrap().entries().count(), 0);

        let (_tmp2, fresh) = state_dir();
        let store = StateStore::open_sealed(&fresh, &me).unwrap();
        assert!(store.seed_roster_if_absent(&seed).unwrap());
        assert!(!store.seed_roster_if_absent(&Roster::new()).unwrap());
        assert_eq!(store.load_roster().unwrap().entries().count(), 1);
    }

    #[test]
    fn sealed_migration_retry_after_unacknowledged_seed() {
        let (_tmp, dir) = state_dir();
        let me = ident(1);
        let mut seed = Roster::new();
        pin_static(&mut seed, [0xa2; 32]).unwrap();

        let store = StateStore::open_sealed(&dir, &me).unwrap();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::SyncDir)));
        storage_err(
            store.seed_roster_if_absent(&seed),
            "state commit not durable",
        );
        reset_faults();
        assert!(
            dir.join("rt-roster.sealed").exists(),
            "visible, not acknowledged"
        );

        let retry = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(
            fault::DIR_SYNCS.with(std::cell::Cell::get) >= 1,
            "reopen syncs the directory before the caller deletes the legacy copy"
        );
        assert!(!retry.seed_roster_if_absent(&Roster::new()).unwrap());
        assert_eq!(retry.load_roster().unwrap().entries().count(), 1);
        reset_faults();
    }

    #[cfg(unix)]
    #[test]
    fn reopen_syncs_every_ancestor_after_interrupted_first_open() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let b = root.join("a").join("b");
        let nested = b.join("state");
        // An earlier open created the tree and died before any sync.
        fs::create_dir_all(&nested).unwrap();
        let expected = openable_chain(&nested);
        for (kind, sealed) in [("sealed", true), ("plain", false)] {
            reset_faults();
            if sealed {
                StateStore::open_sealed(&nested, &ident(1)).unwrap();
            } else {
                StateStore::open_or_create(&nested).unwrap();
            }
            let synced = synced_dirs();
            assert_eq!(synced, expected, "{kind}");
            for dir in [&nested, &b, &root.join("a"), &root] {
                assert!(synced.contains(dir), "{kind}: {} not synced", dir.display());
            }
        }

        reset_faults();
        let fresh = root.join("c").join("state");
        StateStore::open_sealed(&fresh, &ident(1)).unwrap();
        assert_eq!(synced_dirs(), openable_chain(&fresh));

        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::SyncDir)));
        storage_err(
            StateStore::open_sealed(root.join("other"), &ident(1)),
            "state directory not durable",
        );
        reset_faults();
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_stops_at_unreadable_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let locked = fs::canonicalize(tmp.path()).unwrap().join("locked");
        let app = locked.join("app");
        let nested = app.join("state");
        fs::create_dir_all(&nested).unwrap();
        // Searchable but not readable, like the parent of an app sandbox.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o311)).unwrap();
        let readable = fs::File::open(&locked).is_ok();
        reset_faults();
        let opened = StateStore::open_sealed(&nested, &ident(1));
        let synced = synced_dirs();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        opened.unwrap();
        if readable {
            return; // privileged process: permission bits do not apply
        }
        assert_eq!(synced, vec![nested, app]);
    }

    #[test]
    fn sealed_store_whole_file_replay_is_accepted() {
        let (_tmp, dir) = state_dir();
        let me = ident(1);
        let removed = ident(3);
        let mut group = Group::new(ident(2), &[&me, &removed]);
        let store = StateStore::open_sealed(&dir, &me).unwrap();
        ingest(&store, &group.manifest);
        let path = dir.join("rt-groups.sealed");
        let old = fs::read(&path).unwrap();

        let newer = group.remove(&removed);
        ingest(&store, &newer);
        assert!(!is_member(&store, &group.gid, &removed));

        fs::write(&path, &old).unwrap();
        let replayed = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(
            is_member(&replayed, &group.gid, &removed),
            "whole-file replay is accepted by policy (Local state replay)"
        );
        ingest(&replayed, &newer);
        assert!(!is_member(&replayed, &group.gid, &removed));
    }

    #[test]
    fn sealed_store_supports_external_mldsa_identity() {
        use std::sync::Arc;
        use tendril_core::crypto::{
            ED25519_SIG_LEN, ExternalMlDsaSigner, HYBRID_MLDSA_CTX, MLDSA65_PUBLIC_LEN,
            MLDSA65_SIG_LEN,
        };
        use tendril_core::error::CoreError;

        struct SealedMockExternalSigner {
            inner: SigningKeypair,
            pub_bytes: [u8; MLDSA65_PUBLIC_LEN],
        }

        impl SealedMockExternalSigner {
            fn new(seed: [u8; 32]) -> Self {
                let inner = SigningKeypair::from_seeds([0x07; 32], seed);
                let pub_bytes = *inner.public_key().mldsa65_bytes();
                Self { inner, pub_bytes }
            }
        }

        impl ExternalMlDsaSigner for SealedMockExternalSigner {
            fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
                &self.pub_bytes
            }

            fn sign(
                &self,
                message: &[u8],
                context: &[u8],
            ) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
                assert_eq!(context, HYBRID_MLDSA_CTX);
                let full = self.inner.sign(message)?;
                full[ED25519_SIG_LEN..]
                    .try_into()
                    .map_err(|_| CoreError::InvalidSignature)
            }
        }

        let (_tmp, dir) = state_dir();
        let ext_kp = SigningKeypair::from_ed25519_and_external(
            [0x61; 32],
            Arc::new(SealedMockExternalSigner::new([0x62; 32])),
        )
        .unwrap();
        let me = EndpointIdentity::from_keys(StaticKeypair::from_scalar([0x41; 32]), ext_kp);
        let peer = ident(4);
        let store = StateStore::open_sealed(&dir, &me).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();

        let reopened = StateStore::open_sealed(&dir, &me).unwrap();
        assert!(
            reopened
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        storage_err(reopened.load_identity(), "binding-sealed");
        storage_err(reopened.save_identity(&me), "binding-sealed");
    }

    #[cfg(unix)]
    fn set_private_0600(path: &Path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(not(unix))]
    fn set_private_0600(_path: &Path) {}

    #[test]
    fn rekey_sealed_happy_path_rotates_roster_and_groups() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        let mut persisted = false;
        let rotated = store
            .rekey_sealed_with(&new_id, || {
                persisted = true;
                Ok(())
            })
            .unwrap();
        assert!(persisted);
        assert!(!dir.join("rt-rekey.sealed").exists());
        assert!(
            rotated
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&rotated, &group.gid, &sibling));

        let reopened_new = StateStore::open_sealed(&dir, &new_id).unwrap();
        assert!(
            reopened_new
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&reopened_new, &group.gid, &sibling));

        storage_err(StateStore::open_sealed(&dir, &old_id), "cannot be opened");
    }

    #[test]
    fn rekey_sealed_rejects_plain_store() {
        let (_tmp, dir) = state_dir();
        let plain = StateStore::open_or_create(&dir).unwrap();
        let mut called = false;
        storage_err(
            plain.rekey_sealed_with(&ident(2), || {
                called = true;
                Ok(())
            }),
            "requires a sealed store",
        );
        assert!(!called);
    }

    #[test]
    fn rekey_sealed_persist_failure_rolls_back_and_preserves_old_key() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        let mut journal_seen = false;
        storage_err(
            store.rekey_sealed_with(&new_id, || {
                journal_seen = dir.join("rt-rekey.sealed").exists();
                Err(RuntimeError::Storage("keystore write failed".into()))
            }),
            "keystore write failed",
        );
        assert!(
            journal_seen,
            "journal must be durable before identity commit"
        );
        assert!(
            !dir.join("rt-rekey.sealed").exists(),
            "persist failure must roll back temporary journal"
        );

        let reopened = StateStore::open_sealed(&dir, &old_id).unwrap();
        assert!(
            reopened
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&reopened, &group.gid, &sibling));
    }

    #[test]
    fn rekey_sealed_aborted_pre_commit_journal_recovered_by_old_key() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        let mut aborted_journal = Vec::new();
        let _ = store.rekey_sealed_with(&new_id, || {
            aborted_journal = fs::read(dir.join("rt-rekey.sealed")).unwrap();
            Err(RuntimeError::Storage("simulated crash".into()))
        });
        assert!(!aborted_journal.is_empty());
        fs::write(dir.join("rt-rekey.sealed"), &aborted_journal).unwrap();
        set_private_0600(&dir.join("rt-rekey.sealed"));

        let recovered = StateStore::open_sealed(&dir, &old_id).unwrap();
        assert!(
            !dir.join("rt-rekey.sealed").exists(),
            "old key must clean up aborted pre-commit rekey journal"
        );
        assert!(
            recovered
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&recovered, &group.gid, &sibling));
    }

    #[test]
    fn rekey_sealed_crash_before_roster_rewrite_recovers_on_new_key() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        reset_faults();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::RekeyApplyRoster)));
        let mut committed = false;
        storage_err(
            store.rekey_sealed_with(&new_id, || {
                committed = true;
                Ok(())
            }),
            "injected fault",
        );
        reset_faults();
        assert!(committed);
        assert!(dir.join("rt-rekey.sealed").exists());

        let recovered = StateStore::open_sealed(&dir, &new_id).unwrap();
        assert!(!dir.join("rt-rekey.sealed").exists());
        assert!(
            recovered
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&recovered, &group.gid, &sibling));
        storage_err(StateStore::open_sealed(&dir, &old_id), "cannot be opened");
    }

    #[test]
    fn rekey_sealed_crash_between_roster_and_groups_recovers_on_new_key() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let wrong_id = ident(9);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        reset_faults();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::RekeyApplyGroups)));
        storage_err(
            store.rekey_sealed_with(&new_id, || Ok(())),
            "injected fault",
        );
        reset_faults();
        assert!(dir.join("rt-rekey.sealed").exists());
        assert!(StateStore::sealed_state_exists(&dir).unwrap());

        // Split-key window: rt-roster.sealed is already under new_id while rt-groups.sealed is still
        // under old_id. Opening with old_id or an unrelated key must fail closed and retain journal.
        assert!(StateStore::open_sealed(&dir, &old_id).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());
        assert!(StateStore::open_sealed(&dir, &wrong_id).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());

        // Opening with new_id via fast path replays the journal and converges both files.
        let recovered = StateStore::open_sealed_existing_fast(&dir, &new_id).unwrap();
        assert!(!dir.join("rt-rekey.sealed").exists());
        assert!(
            recovered
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&recovered, &group.gid, &sibling));
        storage_err(StateStore::open_sealed(&dir, &old_id), "cannot be opened");
    }

    #[test]
    fn rekey_sealed_crash_before_journal_removal_recovers_idempotently() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);
        let sibling = ident(3);
        let group = Group::new(ident(5), &[&old_id, &sibling]);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        ingest(&store, &group.manifest);

        reset_faults();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::RekeyRemoveJournal)));
        storage_err(
            store.rekey_sealed_with(&new_id, || Ok(())),
            "injected fault",
        );
        reset_faults();
        assert!(dir.join("rt-rekey.sealed").exists());

        let recovered = StateStore::open_sealed(&dir, &new_id).unwrap();
        assert!(!dir.join("rt-rekey.sealed").exists());
        assert!(
            recovered
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        assert!(is_member(&recovered, &group.gid, &sibling));
    }

    #[test]
    fn rekey_sealed_tampered_journal_and_wrong_key_fail_closed() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let wrong_id = ident(9);
        let peer = ident(4);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();

        let mut journal_bytes = Vec::new();
        let _ = store.rekey_sealed_with(&new_id, || {
            journal_bytes = fs::read(dir.join("rt-rekey.sealed")).unwrap();
            Err(RuntimeError::Storage("stop".into()))
        });
        fs::write(dir.join("rt-rekey.sealed"), &journal_bytes).unwrap();
        set_private_0600(&dir.join("rt-rekey.sealed"));

        // An unrelated key must never delete a journal protecting old state.
        assert!(StateStore::open_sealed(&dir, &wrong_id).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());

        // Tampered journal when files are not opened by old key must fail closed and stay on disk.
        let mut tampered = journal_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        fs::write(dir.join("rt-rekey.sealed"), &tampered).unwrap();
        set_private_0600(&dir.join("rt-rekey.sealed"));
        assert!(StateStore::open_sealed(&dir, &new_id).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());

        // sealed_state_exists treats standalone rt-rekey.sealed as existing sealed state, and
        // opening with old_id when neither roster nor groups exists fails closed.
        let (_tmp2, jdir) = state_dir();
        StateStore::open_sealed(&jdir, &old_id).unwrap();
        fs::write(jdir.join("rt-rekey.sealed"), &journal_bytes).unwrap();
        set_private_0600(&jdir.join("rt-rekey.sealed"));
        assert!(StateStore::sealed_state_exists(&jdir).unwrap());
        assert!(StateStore::open_sealed(&jdir, &old_id).is_err());
        assert!(jdir.join("rt-rekey.sealed").exists());
        let recovered = StateStore::open_sealed(&jdir, &new_id).unwrap();
        assert!(!jdir.join("rt-rekey.sealed").exists());
        assert!(
            recovered
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
    }

    #[test]
    fn rekey_sealed_roster_only_and_empty_store() {
        let (_tmp, dir) = state_dir();
        let old_id = ident(1);
        let new_id = ident(2);
        let peer = ident(4);

        let store = StateStore::open_sealed(&dir, &old_id).unwrap();
        store.update_roster(|r| pin(r, &peer)).unwrap();
        assert!(dir.join("rt-roster.sealed").exists());
        assert!(!dir.join("rt-groups.sealed").exists());

        let rotated = store.rekey_sealed_with(&new_id, || Ok(())).unwrap();
        assert!(dir.join("rt-roster.sealed").exists());
        assert!(!dir.join("rt-groups.sealed").exists());
        assert!(!dir.join("rt-rekey.sealed").exists());
        assert!(
            rotated
                .load_roster()
                .unwrap()
                .get(&peer.device_id())
                .is_some()
        );
        storage_err(StateStore::open_sealed(&dir, &old_id), "cannot be opened");

        // Empty sealed store persists new identity without creating files.
        let (_tmp2, empty_dir) = state_dir();
        let empty = StateStore::open_sealed(&empty_dir, &old_id).unwrap();
        let mut persisted = false;
        let _rotated_empty = empty
            .rekey_sealed_with(&new_id, || {
                persisted = true;
                Ok(())
            })
            .unwrap();
        assert!(persisted);
        assert!(!StateStore::sealed_state_exists(&empty_dir).unwrap());
    }

    fn v2_member(
        id: &EndpointIdentity,
        mode: tendril_core::group_v2::GroupMemberMode,
        gid: &str,
    ) -> tendril_core::group_v2::GroupMemberV2 {
        tendril_core::group_v2::GroupMemberV2::new(
            id.static_key().public_bytes(),
            "m",
            mode,
            id.signing_key().public_key(),
            Vec::new(),
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn v2_unsigned_with_group(
        root: &EndpointIdentity,
        salt: [u8; 16],
        rv_key: [u8; 32],
        seq: u64,
        members_for_gid: impl FnOnce(&str) -> Vec<tendril_core::group_v2::GroupMemberV2>,
    ) -> (
        [u8; 32],
        [u8; 32],
        tendril_core::group_v2::GroupManifestV2Unsigned,
    ) {
        use std::collections::BTreeMap;
        use tendril_core::crypto::b64url_encode;
        use tendril_core::group_v2::{
            GenesisAnchor, GenesisRoot, GroupManifestV2Unsigned, GroupRootV2, SIG_SCHEME_HYBRID_V1,
            derive_edge_bootstrap, derive_genesis_hash, edge_bootstrap_hash_b64url,
            group_id_from_genesis_hash, rendezvous_key_hash_b64url,
        };

        let root_id = root.device_id();
        let root_pub = root.signing_key().public_key();
        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&salt),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root_id.clone(),
                signing_pub_hash: b64url_encode(&root_pub.sha256_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let genesis_hash = derive_genesis_hash(&anchor).unwrap();
        let group_id = group_id_from_genesis_hash(&genesis_hash);
        let edge_key = *derive_edge_bootstrap(&rv_key, &genesis_hash, &group_id).unwrap();
        let unsigned = GroupManifestV2Unsigned {
            v: 2,
            group_id: group_id.clone(),
            genesis_hash: b64url_encode(&genesis_hash),
            name: "sealed-v2".to_owned(),
            seq,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: "2026-11-25T00:00:00Z".to_owned(),
            expires_at: "2026-12-25T00:00:00Z".to_owned(),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: root_id.clone(),
                votes: 1,
            }],
            genesis: (seq == 1).then_some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: (seq == 1)
                .then(|| BTreeMap::from([(root_id, root_pub.to_b64url())])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&group_id, &rv_key).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&group_id, &edge_key).unwrap()),
            members: members_for_gid(&group_id),
            revoked_members: Vec::new(),
        };
        (genesis_hash, edge_key, unsigned)
    }

    #[test]
    fn sealed_store_v2_custody_hides_secrets_and_survives_rekey_crashes() {
        use tendril_core::crypto::b64url_encode;
        use tendril_core::group_v2::{
            EpochBatch, GroupMemberMode, QuorumGrantUnsigned, QuorumRevocationListUnsigned,
            V2EdgeSecrets, assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest,
            group_id_from_genesis_hash, sign_manifest_share_deterministic,
            sign_quorum_crl_deterministic, sign_quorum_grant_deterministic,
        };

        let now = 1_795_564_800u64;
        let (_tmp, dir) = state_dir();
        let me = ident(11);
        let new_id = ident(12);
        let wrong_id = ident(19);
        let remote_root = ident(13);
        let sibling = ident(14);
        let revoked_peer = ident(15);

        let rv_key_hub = [0xA1u8; 32];
        let rv_key_edge = [0xB2u8; 32];
        let rv_key_promoted = [0xC3u8; 32];
        let pairwise = V2PeerSecrets::new([0xD4u8; 32], [0xD5u8; 32]);

        // Group 1 (hub): me is Root, holds 0x0B, inline pairwise, active CRL, and R12 signing guard.
        let (hub_gh, _hub_edge, hub_u1) =
            v2_unsigned_with_group(&me, [0x11; 16], rv_key_hub, 1, |gid| {
                vec![
                    v2_member(&me, GroupMemberMode::Root, gid),
                    v2_member(&sibling, GroupMemberMode::Spoke, gid),
                ]
            });
        let hub_gid = group_id_from_genesis_hash(&hub_gh);
        let hub_share =
            sign_manifest_share_deterministic(&hub_u1, &me.device_id(), me.signing_key()).unwrap();
        let hub_m1 = assemble_quorum_manifest(hub_u1.clone(), vec![hub_share]).unwrap();
        let hub_crl_unsigned = QuorumRevocationListUnsigned {
            v: 2,
            group_id: hub_gid.clone(),
            genesis_hash: b64url_encode(&hub_gh),
            root_epoch: 1,
            seq: 1,
            revoked_devices: vec![revoked_peer.device_id()],
            revoked_nonces: vec![b64url_encode(&[0x55; 16])],
            ts: "2026-11-25T00:00:00Z".to_owned(),
        };
        let hub_crl_sig =
            sign_quorum_crl_deterministic(&hub_crl_unsigned, &me.device_id(), me.signing_key())
                .unwrap();
        let hub_crl = assemble_quorum_crl(hub_crl_unsigned, vec![hub_crl_sig]).unwrap();

        // Group 2 (edge): me holds QuorumGrant + 0x0F (not outbound-only).
        let (edge_gh, edge_key_e, edge_u1) =
            v2_unsigned_with_group(&remote_root, [0x22; 16], rv_key_edge, 1, |gid| {
                vec![v2_member(&remote_root, GroupMemberMode::Root, gid)]
            });
        let edge_gid = group_id_from_genesis_hash(&edge_gh);
        let edge_m1 = assemble_quorum_manifest(
            edge_u1.clone(),
            vec![
                sign_manifest_share_deterministic(
                    &edge_u1,
                    &remote_root.device_id(),
                    remote_root.signing_key(),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let grant_u = QuorumGrantUnsigned {
            v: 2,
            group_id: edge_gid.clone(),
            genesis_hash: b64url_encode(&edge_gh),
            root_epoch: 1,
            subject: me.device_id(),
            mode: GroupMemberMode::Spoke,
            subject_static_pub: b64url_encode(me.static_key().public_bytes()),
            caps: vec![format!("group.recv:{edge_gid}")],
            not_before: "2026-11-25T00:00:00Z".to_owned(),
            not_after: "2026-12-20T00:00:00Z".to_owned(),
            nonce: b64url_encode(&[0x66; 16]),
        };
        let grant = assemble_quorum_grant(
            grant_u.clone(),
            vec![
                sign_quorum_grant_deterministic(
                    &grant_u,
                    &remote_root.device_id(),
                    remote_root.signing_key(),
                )
                .unwrap(),
            ],
        )
        .unwrap();

        // Group 3 (promoted): me starts as Spoke with 0x0F, then promotes to Mesh (same rv_seq).
        let (prom_gh, prom_edge_key, prom_u1) =
            v2_unsigned_with_group(&remote_root, [0x33; 16], rv_key_promoted, 1, |gid| {
                vec![
                    v2_member(&remote_root, GroupMemberMode::Root, gid),
                    v2_member(&me, GroupMemberMode::Spoke, gid),
                ]
            });
        let prom_gid = group_id_from_genesis_hash(&prom_gh);
        let prom_m1 = assemble_quorum_manifest(
            prom_u1.clone(),
            vec![
                sign_manifest_share_deterministic(
                    &prom_u1,
                    &remote_root.device_id(),
                    remote_root.signing_key(),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let mut prom_u2 = prom_u1.clone();
        prom_u2.seq = 2;
        prom_u2.genesis = None;
        prom_u2.root_signing_pubs = None;
        prom_u2
            .members
            .iter_mut()
            .find(|m| m.device_id == me.device_id())
            .unwrap()
            .mode = GroupMemberMode::Mesh;
        let prom_m2 = assemble_quorum_manifest(
            prom_u2.clone(),
            vec![
                sign_manifest_share_deterministic(
                    &prom_u2,
                    &remote_root.device_id(),
                    remote_root.signing_key(),
                )
                .unwrap(),
            ],
        )
        .unwrap();

        // Separate reserved pin (not yet onboarded) to confirm pinned_genesis_hashes persists.
        let (reserved_gh, _reserved_edge, _reserved_u) =
            v2_unsigned_with_group(&remote_root, [0x44; 16], [0xE4; 32], 1, |_| Vec::new());
        let reserved_gid = group_id_from_genesis_hash(&reserved_gh);

        let mut hub_u2 = hub_u1.clone();
        hub_u2.seq = 2;
        hub_u2.genesis = None;
        hub_u2.root_signing_pubs = None;
        hub_u2.name = "sealed-v2-seq2".to_owned();

        let store = StateStore::open_sealed(&dir, &me).unwrap();
        store.update_roster(|r| pin(r, &sibling)).unwrap();
        store
            .prepare_and_sign_manifest_v2(&hub_u1, &me, &[], now)
            .unwrap();
        store
            .update_group_book(|book| {
                // Hub group
                book.register_pinned_genesis_hash(hub_gh, None)?;
                book.ingest_group_manifest_v2(
                    &hub_m1,
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    now,
                    None,
                    None,
                )?;
                book.install_secrets_v2(
                    &hub_gid,
                    &me.device_id(),
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    V2GroupSecrets::new(rv_key_hub, 1),
                    now,
                )?;
                book.set_pairwise_secrets_v2(&hub_gid, &sibling.device_id(), pairwise.clone())?;
                book.ingest_quorum_crl(&hub_crl, &me.device_id(), now)?;

                // Edge group with QuorumGrant + 0x0F
                book.register_pinned_genesis_hash(edge_gh, None)?;
                let batch = EpochBatch {
                    v: 2,
                    group_id: edge_gid.clone(),
                    epoch_manifests: Vec::new(),
                    checkpoint_signing_pubs: None,
                    tip: Some(edge_m1.clone()),
                    quorum_grant: Some(grant.clone()),
                };
                book.ingest_epoch_batch(
                    1,
                    &batch,
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    now,
                    None,
                    None,
                    None,
                )?;
                book.install_edge_secrets_v2(
                    &edge_gid,
                    &remote_root.device_id(),
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    V2EdgeSecrets::new(edge_key_e, 1),
                    now,
                )?;

                // Promoted group with 0x0F marked outbound-only
                book.register_pinned_genesis_hash(prom_gh, None)?;
                book.ingest_group_manifest_v2(
                    &prom_m1,
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    now,
                    None,
                    None,
                )?;
                book.install_edge_secrets_v2(
                    &prom_gid,
                    &remote_root.device_id(),
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    V2EdgeSecrets::new(prom_edge_key, 1),
                    now,
                )?;
                let out = book.ingest_group_manifest_v2(
                    &prom_m2,
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    now,
                    None,
                    None,
                )?;
                assert!(out.promoted_to_hub);

                // Standalone pinned genesis reservation
                book.register_pinned_genesis_hash(reserved_gh, None)?;
                Ok(())
            })
            .unwrap();
        // Record an uncommitted seq=2 guard so R12 equivocation is checked directly after reload.
        store
            .prepare_and_sign_manifest_v2(&hub_u2, &me, &[], now)
            .unwrap();

        // Sealed file on disk hides plaintext group ids, genesis hashes, 0x0B, and 0x0F bytes.
        let raw = fs::read(dir.join("rt-groups.sealed")).unwrap();
        let forbidden: Vec<Vec<u8>> = vec![
            hub_gid.as_bytes().to_vec(),
            edge_gid.as_bytes().to_vec(),
            prom_gid.as_bytes().to_vec(),
            reserved_gid.as_bytes().to_vec(),
            hub_gh.to_vec(),
            b64url_encode(&hub_gh).into_bytes(),
            rv_key_hub.to_vec(),
            b64url_encode(&rv_key_hub).into_bytes(),
            edge_key_e.to_vec(),
            b64url_encode(&edge_key_e).into_bytes(),
            prom_edge_key.to_vec(),
            b64url_encode(&prom_edge_key).into_bytes(),
        ];
        for needle in forbidden {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle.as_slice()),
                "ciphertext leaked plaintext bytes of length {}",
                needle.len()
            );
        }

        // Wrong identity fails closed.
        storage_err(StateStore::open_sealed(&dir, &wrong_id), "cannot be opened");

        let verify_book = |s: &StateStore| {
            let book = s.load_group_book().unwrap();
            assert_eq!(
                book.secrets_v2(&hub_gid),
                Some(&V2GroupSecrets::new(rv_key_hub, 1))
            );
            assert_eq!(
                book.pairwise_secrets_v2(&hub_gid, &sibling.device_id()),
                Some(&pairwise)
            );
            assert_eq!(book.active_crl_v2(&hub_gid), Some(&hub_crl));

            assert_eq!(
                book.edge_secrets_v2(&edge_gid),
                Some(&V2EdgeSecrets::new(edge_key_e, 1))
            );
            assert!(!book.edge_secrets_outbound_only(&edge_gid));
            assert_eq!(book.local_grant_v2(&edge_gid), Some(&grant));
            let vg = book
                .verified_local_grant_v2(&edge_gid)
                .expect("verified_local_grant must be recomputed on reload");
            assert!(vg.verified_signers().contains(&remote_root.device_id()));

            assert_eq!(
                book.edge_secrets_v2(&prom_gid),
                Some(&V2EdgeSecrets::new(prom_edge_key, 1))
            );
            assert!(book.edge_secrets_outbound_only(&prom_gid));

            // Confirm pinned_genesis_hashes survived reload by checking serialization and
            // rejecting a colliding genesis_hash for reserved_gid.
            let json = serde_json::to_value(&book).unwrap();
            assert!(
                json["pinned_genesis_hashes"].get(&reserved_gid).is_some(),
                "reserved pin missing"
            );
            let mut book_clone = book.clone();
            let mut colliding_u = hub_u1.clone();
            colliding_u.group_id = reserved_gid.clone();
            let colliding_m = assemble_quorum_manifest(
                colliding_u.clone(),
                vec![
                    sign_manifest_share_deterministic(
                        &colliding_u,
                        &me.device_id(),
                        me.signing_key(),
                    )
                    .unwrap(),
                ],
            )
            .unwrap();
            assert!(matches!(
                book_clone.ingest_group_manifest_v2(
                    &colliding_m,
                    &me.device_id(),
                    me.static_key().public_bytes(),
                    now,
                    None,
                    None,
                ),
                Err(CoreError::GroupUnauthorized(ref msg)) if msg.contains("pinned_genesis_hashes")
            ));

            // Confirm R12 signing_guards_v2 survived reload by rejecting conflicting seq 2.
            let mut conflicting = hub_u2.clone();
            conflicting.name = "equivocate".to_owned();
            assert!(matches!(
                s.validate_manifest_proposal_v2(&conflicting, &me.device_id(), &[], now),
                Err(RuntimeError::Core(CoreError::GroupEquivocation(_)))
            ));
        };

        verify_book(&StateStore::open_sealed(&dir, &me).unwrap());

        // Mid-rekey crash at RekeyApplyGroups recovers cleanly under new_id.
        reset_faults();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::RekeyApplyGroups)));
        storage_err(
            store.rekey_sealed_with(&new_id, || Ok(())),
            "injected fault",
        );
        reset_faults();
        assert!(dir.join("rt-rekey.sealed").exists());
        assert!(StateStore::open_sealed(&dir, &me).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());
        assert!(StateStore::open_sealed(&dir, &wrong_id).is_err());
        assert!(dir.join("rt-rekey.sealed").exists());
        let recovered = StateStore::open_sealed(&dir, &new_id).unwrap();
        assert!(!dir.join("rt-rekey.sealed").exists());
        verify_book(&recovered);

        // Second rekey crashing at RekeyRemoveJournal recovers idempotently under final_id.
        let final_id = ident(16);
        reset_faults();
        fault::FAIL_AT.with(|f| f.set(Some(fault::Step::RekeyRemoveJournal)));
        storage_err(
            recovered.rekey_sealed_with(&final_id, || Ok(())),
            "injected fault",
        );
        reset_faults();
        assert!(dir.join("rt-rekey.sealed").exists());
        let final_store = StateStore::open_sealed(&dir, &final_id).unwrap();
        assert!(!dir.join("rt-rekey.sealed").exists());
        verify_book(&final_store);
        storage_err(StateStore::open_sealed(&dir, &new_id), "cannot be opened");
    }
}
