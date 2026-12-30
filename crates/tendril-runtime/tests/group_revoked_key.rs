//! What a device that this host revoked can still do in a group whose manifest lists it again.
//!
//! `us` paired with a device (static key `K1`, signing key `S1`) and revoked it. Every test runs
//! real sessions over loopback, for v1 and v2 groups on Wire v1 and Wire v2. Each refusal has a
//! control on the same setup that gets in.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{
    HybridSigningPublicKey, SigningKeypair, StaticKeypair, b64url_decode_array, b64url_encode,
};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, GrantUnsigned, sign_grant};
use tendril_core::group::{
    GroupBuildParams, GroupManifest, GroupManifestUnsigned, GroupMember, GroupSeq, GroupSigner,
    V2GroupSecrets, add_member, create_group, derive_pair_bootstrap, group_id_from_root,
    sign_group_manifest,
};
use tendril_core::group_v2::{
    GenesisAnchor, GenesisRoot, GroupBundleKind, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRootV2, GroupSeqV2, QuorumGrant, QuorumGrantUnsigned,
    SIG_SCHEME_HYBRID_V1, assemble_quorum_grant, assemble_quorum_manifest, derive_edge_bootstrap,
    derive_genesis_hash, edge_bootstrap_hash_b64url, group_id_from_genesis_hash,
    rendezvous_key_hash_b64url, sign_manifest_share, sign_quorum_grant,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::PaddingPolicy;
use tendril_runtime::{
    DirectDialer, DirectListener, GroupEvent, GroupHub, GroupPool, GroupPoolConfig, GroupPoolV2,
    GroupV2Event, GroupV2Renewal, InboundSession, PathDialer, PathListener, PathStream,
    PrefixedPathStream, RuntimeError, SessionDriver, StateStore, V1GroupV2Init, V2GroupV2Init,
    V2ResponderState, V2SessionDriver, format_rfc3339_utc, group_add_member,
    group_v2_ingest_manifest, group_v2_install_secrets, group_v2_prepare_and_sign_manifest,
    group_v2_register_pinned_genesis, group_v2_renew, peek_exact,
};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const CAP: &str = "fs.read:/private";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ver {
    V1,
    V2,
}

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
    listener: Option<DirectListener>,
    addr: SocketAddr,
}

impl Node {
    async fn new(static_seed: u8, signing_seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let identity = Arc::new(EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([static_seed; 32]),
            SigningKeypair::from_seed([signing_seed; 32]),
        ));
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr = listener.local_addr();
        Self {
            _dir: dir,
            store,
            identity,
            listener: Some(listener),
            addr,
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn static_pub(&self) -> [u8; 32] {
        *self.identity.static_key().public_bytes()
    }

    fn signing(&self) -> &SigningKeypair {
        self.identity.signing_key()
    }

    fn signing_pub(&self) -> HybridSigningPublicKey {
        self.signing().public_key().clone()
    }

    fn entry(&self) -> Entry {
        Entry {
            static_pub: self.static_pub(),
            signing_pub: self.signing_pub(),
            relay_pub: None,
            hint: format!("direct:{}", self.addr),
            send: true,
        }
    }
}

/// A member entry that both group versions can carry.
#[derive(Clone)]
struct Entry {
    static_pub: [u8; 32],
    signing_pub: HybridSigningPublicKey,
    /// Replaces the `relay_pub` that belongs to `signing_pub`.
    relay_pub: Option<String>,
    hint: String,
    send: bool,
}

impl Entry {
    fn caps(&self, gid: &str) -> Vec<String> {
        let mut caps = vec![format!("group.recv:{gid}")];
        if self.send {
            caps.push(format!("group.send:{gid}"));
        }
        caps
    }

    fn v1(&self, gid: &str) -> GroupMember {
        let mut m = GroupMember::new(
            &self.static_pub,
            "m",
            &self.signing_pub,
            vec![self.hint.clone()],
            self.caps(gid),
        );
        if let Some(relay_pub) = &self.relay_pub {
            m.relay_pub.clone_from(relay_pub);
        }
        m
    }

    fn v2(&self, gid: &str, mode: GroupMemberMode) -> GroupMemberV2 {
        let mut m = GroupMemberV2::new(
            &self.static_pub,
            "m",
            mode,
            &self.signing_pub,
            vec![self.hint.clone()],
            self.caps(gid),
        );
        if let Some(relay_pub) = &self.relay_pub {
            m.relay_pub.clone_from(relay_pub);
        }
        m
    }
}

fn foreign_relay_pub() -> String {
    b64url_encode(SigningKeypair::from_seed([0x7E; 32]).ed25519_public_bytes())
}

/// How the manifest lists the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listed {
    /// Case 1: `K1`, `S1`.
    OldStatic,
    /// Case 2: `K2`, `S1` and the `relay_pub` of `S1`.
    NewStatic,
    /// Case 3: `K2`, `S1` hash and another `relay_pub`.
    NewStaticForeignRelay,
    /// Case 8: `K3`, `S3`.
    NewKeys,
}

impl Listed {
    async fn device(self) -> (Node, Entry) {
        let (static_seed, signing_seed) = match self {
            Self::OldStatic => (0x31, 0x41),
            Self::NewStatic | Self::NewStaticForeignRelay => (0x32, 0x41),
            Self::NewKeys => (0x33, 0x43),
        };
        let node = Node::new(static_seed, signing_seed).await;
        let mut entry = node.entry();
        if self == Self::NewStaticForeignRelay {
            entry.relay_pub = Some(foreign_relay_pub());
        }
        (node, entry)
    }
}

#[derive(Clone)]
enum Body {
    V1(GroupManifestUnsigned),
    V2(GroupManifestV2Unsigned),
}

#[derive(Clone)]
enum Manifest {
    V1(GroupManifest),
    V2(GroupManifestV2),
}

impl Manifest {
    fn seq(&self) -> u64 {
        match self {
            Self::V1(m) => m.seq,
            Self::V2(m) => m.seq,
        }
    }
}

/// A group of `root`, `buddy` and `us`. In a v2 group `root` and `buddy` are roots and both must
/// sign. `us` is an ordinary member in both.
struct World {
    ver: Ver,
    wire: u8,
    gid: String,
    key: [u8; 32],
    body: Body,
    root: Node,
    buddy: Node,
    us: Node,
    /// The device as `us` paired it: `K1`, `S1`.
    old: Node,
}

const PAIR_SECRET: [u8; 32] = [0x5A; 32];

impl World {
    async fn new(ver: Ver, wire: u8) -> Self {
        let root = Node::new(0x21, 0x22).await;
        let buddy = Node::new(0x23, 0x24).await;
        let us = Node::new(0x25, 0x26).await;
        let old = Node::new(0x31, 0x41).await;
        let (gid, key, body) = match ver {
            Ver::V1 => {
                let gid = group_id_from_root(&root.signing_pub());
                let params = GroupBuildParams::new(now());
                let (mut m, mut s) =
                    create_group(root.signing(), "g", wire, root.entry().v1(&gid), params).unwrap();
                let signer = GroupSigner::root(root.signing());
                for node in [&buddy, &us] {
                    (m, s) = add_member(&m, &signer, node.entry().v1(&gid), &s, params).unwrap();
                }
                (gid, *s.group_rendezvous_key(), Body::V1(m.unsigned()))
            }
            Ver::V2 => {
                let key = [0x6B; 32];
                let (gid, body) = genesis_body(&[&root, &buddy], &us, wire, &key);
                (gid, key, Body::V2(body))
            }
        };
        let world = Self {
            ver,
            wire,
            gid,
            key,
            body,
            root,
            buddy,
            us,
            old,
        };
        pair(&world.us, &world.old, wire);
        world
    }

    fn revoke(&self) {
        self.us
            .store
            .update_roster(|r| Ok(r.revoke_peer(&self.old.id())?))
            .unwrap();
    }

    fn list(&self, body: &Body, entry: &Entry) -> Body {
        let mut body = body.clone();
        match &mut body {
            Body::V1(b) => b.members.push(entry.v1(&self.gid)),
            Body::V2(b) => {
                b.members.push(entry.v2(&self.gid, GroupMemberMode::Mesh));
                b.members.sort_by(|x, y| x.device_id.cmp(&y.device_id));
            }
        }
        body
    }

    fn next(&self, body: &Body) -> Body {
        let mut body = body.clone();
        match &mut body {
            Body::V1(b) => b.seq += 1,
            Body::V2(b) => {
                b.seq += 1;
                b.genesis = None;
                b.root_signing_pubs = None;
            }
        }
        body
    }

    /// The next manifest without `id`, under a new rendezvous key.
    fn remove(&self, body: &Body, id: &str, key: &[u8; 32]) -> Body {
        let mut body = self.next(body);
        match &mut body {
            Body::V1(b) => {
                b.members.retain(|m| m.device_id != id);
                b.revoked_members.push(id.to_owned());
            }
            Body::V2(b) => {
                b.members.retain(|m| m.device_id != id);
                b.revoked_members.push(id.to_owned());
                if b.min_wire_version == 2 {
                    b.rv_seq += 1;
                    (b.rendezvous_key_hash, b.edge_bootstrap_hash) =
                        key_hashes(&b.group_id, &b.genesis_hash, key);
                }
            }
        }
        body
    }

    /// Signs as the group's signers do: the root (v1), both roots (v2).
    fn sign(&self, body: &Body) -> Manifest {
        self.sign_as(
            body,
            &[
                (&self.root, self.root.signing()),
                (&self.buddy, self.buddy.signing()),
            ],
        )
    }

    /// Signs with the given keys in the name of the given signers. A v1 manifest takes the first.
    fn sign_as(&self, body: &Body, signers: &[(&Node, &SigningKeypair)]) -> Manifest {
        match body {
            Body::V1(b) => Manifest::V1(sign_group_manifest(b.clone(), signers[0].1).unwrap()),
            Body::V2(b) => {
                let shares = signers
                    .iter()
                    .map(|(n, key)| sign_manifest_share(b, &n.id(), key).unwrap())
                    .collect();
                Manifest::V2(assemble_quorum_manifest(b.clone(), shares).unwrap())
            }
        }
    }

    fn ingest(&self, node: &Node, m: &Manifest) -> Result<(), RuntimeError> {
        match m {
            Manifest::V1(m) => node
                .store
                .update_group_book(|b| Ok(b.ingest_group_manifest(m, now(), None).map(|_| ())?)),
            Manifest::V2(m) => {
                let book = node.store.load_group_book().unwrap();
                if book.manifest_v2(&m.group_id).is_none() {
                    let genesis = b64url_decode_array::<32>(&m.genesis_hash).unwrap();
                    group_v2_register_pinned_genesis(&node.store, genesis, None).unwrap();
                }
                let (id, key) = (node.id(), node.static_pub());
                group_v2_ingest_manifest(&node.store, m, &id, &key, now(), None, None).map(|_| ())
            }
        }
    }

    fn install(&self, node: &Node, m: &Manifest, key: [u8; 32]) {
        self.ingest(node, m).unwrap();
        let secrets = V2GroupSecrets::new(key, m.seq());
        match m {
            Manifest::V1(_) => node
                .store
                .update_group_book(|b| Ok(b.install_secrets(&self.gid, secrets.clone())?))
                .unwrap(),
            Manifest::V2(m) if m.min_wire_version == 2 => group_v2_install_secrets(
                &node.store,
                &self.gid,
                &self.root.id(),
                &node.id(),
                &node.static_pub(),
                secrets,
                now(),
            )
            .unwrap(),
            Manifest::V2(_) => {}
        }
    }

    fn seq_of(&self, node: &Node) -> u64 {
        let book = node.store.load_group_book().unwrap();
        match self.ver {
            Ver::V1 => book.manifest(&self.gid).unwrap().seq,
            Ver::V2 => book.manifest_v2(&self.gid).unwrap().seq,
        }
    }

    fn lists(&self, node: &Node, id: &str) -> bool {
        let book = node.store.load_group_book().unwrap();
        match self.ver {
            Ver::V1 => book
                .manifest(&self.gid)
                .is_some_and(|m| m.members.iter().any(|m| m.device_id == id)),
            Ver::V2 => book
                .manifest_v2(&self.gid)
                .is_some_and(|m| m.members.iter().any(|m| m.device_id == id)),
        }
    }

    fn open(&self, node: &Node) -> Pool {
        let (store, identity) = (node.store.clone(), Arc::clone(&node.identity));
        match self.ver {
            Ver::V1 => {
                Pool::V1(GroupPool::open(store, identity, &self.gid, config(), None).unwrap())
            }
            Ver::V2 => {
                Pool::V2(GroupPoolV2::open(store, identity, &self.gid, config(), None).unwrap())
            }
        }
    }

    fn hub(&self, node: &Node) -> (Arc<GroupHub>, Pool) {
        let hub = GroupHub::new(
            node.store.clone(),
            Arc::clone(&node.identity),
            config(),
            None,
        );
        let pool = match self.ver {
            Ver::V1 => Pool::V1(hub.sync().unwrap().pop().unwrap()),
            Ver::V2 => Pool::V2(hub.sync_v2().unwrap().pop().unwrap()),
        };
        (Arc::new(hub), pool)
    }

    /// The first-contact secret of `peer` with `us` under `key` at `seq`.
    fn bootstrap(&self, key: &[u8; 32], seq: u64, peer: &Node) -> [u8; 32] {
        *derive_pair_bootstrap(key, seq, &self.us.id(), &peer.id())
    }

    /// `from` opens a session with `us` without a pool, as changed software would.
    async fn raw(
        &self,
        from: &Node,
        addr: SocketAddr,
        secret: [u8; 32],
        hello: Hello,
    ) -> Result<Raw, RuntimeError> {
        let stream = DirectDialer::new().dial(&addr.to_string()).await?;
        let (us, id, t) = (self.us.id(), &from.identity, now());
        let mut roster = Roster::new();
        roster.insert_pinned_host(
            us.clone(),
            "us".into(),
            self.us.static_pub(),
            Some(self.us.signing_pub()),
            0,
            vec![],
        )?;
        let pad = PaddingPolicy::v2_default();
        if self.wire == 2 {
            roster.upgrade_peer_to_v2(&us, V2PeerSecrets::new(secret, [0; 32]))?;
        }
        let seq = match hello {
            Hello::Ordinary(grant) => {
                return if self.wire == 1 {
                    SessionDriver::connect(stream, id, &us, grant, &mut roster, t)
                        .await
                        .map(Raw::V1)
                } else {
                    V2SessionDriver::connect_with_secret(
                        stream,
                        id,
                        &us,
                        secret,
                        grant,
                        pad,
                        &mut roster,
                        t,
                    )
                    .await
                    .map(Raw::V2)
                };
            }
            Hello::Group(seq) => (seq, None),
            Hello::GroupWithGrant(seq, grant) => (seq, Some(*grant)),
        };
        let roster = Mutex::new(roster);
        let gid = self.gid.clone();
        let v2_seq = GroupSeqV2 {
            group_id: gid.clone(),
            seq: seq.0,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        };
        let v1_seq = vec![GroupSeq {
            group_id: gid,
            seq: seq.0,
        }];
        match (self.ver, self.wire) {
            (Ver::V1, 1) => {
                SessionDriver::connect_group_member(stream, id, &us, &roster, v1_seq, t)
                    .await
                    .map(Raw::V1)
            }
            (Ver::V1, _) => V2SessionDriver::connect_group_member(
                stream, id, &us, secret, pad, &roster, v1_seq, t,
            )
            .await
            .map(Raw::V2),
            (Ver::V2, 1) => {
                let init = V1GroupV2Init::group(v2_seq, seq.1);
                SessionDriver::connect_with_group_v2(stream, id, &us, &roster, init, t)
                    .await
                    .map(Raw::V1)
            }
            (Ver::V2, _) => {
                let init = V2GroupV2Init::group(v2_seq, seq.1);
                V2SessionDriver::connect_with_group_v2(
                    stream, id, &us, secret, pad, &roster, init, t,
                )
                .await
                .map(Raw::V2)
            }
        }
    }
}

enum Hello {
    Ordinary(Option<Grant>),
    Group(u64),
    GroupWithGrant(u64, Box<QuorumGrant>),
}

enum Raw {
    V1(SessionDriver),
    V2(V2SessionDriver),
}

impl Raw {
    async fn data(&mut self, payload: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data(payload).await,
            Self::V2(s) => s.send_data(payload).await,
        }
    }

    async fn grant(&mut self, grant: &Grant) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_grant(grant).await,
            Self::V2(s) => s.send_grant(grant).await,
        }
    }

    /// Sends as a v2 root would, so that the sending side does not refuse the bundle itself.
    fn bind(&mut self, w: &World) {
        if w.ver == Ver::V1 {
            return;
        }
        let gid = Some(w.gid.clone());
        let (root, mesh) = (Some(GroupMemberMode::Root), Some(GroupMemberMode::Mesh));
        match self {
            Self::V1(s) => s.set_group_session_binding(gid, root, mesh),
            Self::V2(s) => s.set_group_session_binding(gid, root, mesh),
        }
    }

    async fn manifest(&mut self, m: &Manifest) -> Result<(), RuntimeError> {
        match (self, m) {
            (Self::V1(s), Manifest::V1(m)) => s.send_group_manifest(m).await,
            (Self::V2(s), Manifest::V1(m)) => s.send_group_manifest(m).await,
            (Self::V1(s), Manifest::V2(m)) => {
                let bytes = m.to_wire_bytes()?;
                s.send_group_bundle_authorized(GroupBundleKind::ManifestV2, &bytes, || Ok(()))
                    .await
            }
            (Self::V2(s), Manifest::V2(m)) => {
                let bytes = m.to_wire_bytes()?;
                s.send_group_bundle_authorized(GroupBundleKind::ManifestV2, &bytes, || Ok(()))
                    .await
            }
        }
    }
}

fn key_hashes(gid: &str, genesis: &str, key: &[u8; 32]) -> (Option<String>, Option<String>) {
    let genesis = b64url_decode_array::<32>(genesis).unwrap();
    let edge = derive_edge_bootstrap(key, &genesis, gid).unwrap();
    (
        Some(rendezvous_key_hash_b64url(gid, key).unwrap()),
        Some(edge_bootstrap_hash_b64url(gid, &edge).unwrap()),
    )
}

fn genesis_body(
    roots: &[&Node],
    us: &Node,
    wire: u8,
    key: &[u8; 32],
) -> (String, GroupManifestV2Unsigned) {
    let mut roots = roots.to_vec();
    roots.sort_by_key(|n| n.id());
    let threshold = u16::try_from(roots.len()).unwrap();
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x0C; 16]),
        threshold,
        initial_roots: roots
            .iter()
            .map(|n| GenesisRoot {
                device_id: n.id(),
                signing_pub_hash: b64url_encode(&n.signing().signing_pub_hash()),
                votes: 1,
            })
            .collect(),
        recovery_commitment: None,
    };
    let genesis = derive_genesis_hash(&anchor).unwrap();
    let gid = group_id_from_genesis_hash(&genesis);
    let genesis_hash = b64url_encode(&genesis);
    let mut members: Vec<GroupMemberV2> = roots
        .iter()
        .map(|n| n.entry().v2(&gid, GroupMemberMode::Root))
        .collect();
    members.push(us.entry().v2(&gid, GroupMemberMode::Mesh));
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let (rendezvous_key_hash, edge_bootstrap_hash) = if wire == 2 {
        key_hashes(&gid, &genesis_hash, key)
    } else {
        (None, None)
    };
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash,
        name: "g".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: u64::from(wire == 2),
        min_wire_version: wire,
        ts: format_rfc3339_utc(now()),
        expires_at: format_rfc3339_utc(now() + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold,
        roots: roots
            .iter()
            .map(|n| GroupRootV2 {
                device_id: n.id(),
                votes: 1,
            })
            .collect(),
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from_iter(
            roots
                .iter()
                .map(|n| (n.id(), n.signing_pub().to_b64url()))
                .collect::<Vec<_>>(),
        )),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash,
        edge_bootstrap_hash,
        members,
        revoked_members: Vec::new(),
    };
    (gid, body)
}

/// Pairs `device` with `host` as an owner does: `host` confirms it, `device` pins `host`.
fn pair(host: &Node, device: &Node, wire: u8) {
    let secrets = || V2PeerSecrets::new(PAIR_SECRET, [0x5B; 32]);
    host.store
        .update_roster(|r| {
            r.record_pending_pair(
                device.static_pub(),
                Some(device.signing_pub()),
                "device".into(),
                "device".into(),
                "1111".into(),
            )?;
            r.confirm_peer(&device.id(), Some("1111"))?;
            if wire == 2 {
                r.upgrade_peer_to_v2(&device.id(), secrets())?;
            }
            Ok(())
        })
        .unwrap();
    pin(device, host, wire);
}

fn pin(device: &Node, host: &Node, wire: u8) {
    device
        .store
        .update_roster(|r| {
            r.insert_pinned_host(
                host.id(),
                "host".into(),
                host.static_pub(),
                Some(host.signing_pub()),
                0,
                vec![],
            )?;
            if wire == 2 {
                r.upgrade_peer_to_v2(&host.id(), V2PeerSecrets::new(PAIR_SECRET, [0x5B; 32]))?;
            }
            Ok(())
        })
        .unwrap();
}

fn config() -> GroupPoolConfig {
    GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())])
}

#[derive(Clone)]
enum Pool {
    V1(GroupPool),
    V2(GroupPoolV2),
}

impl Pool {
    /// Sends to `to` (v1 pools only broadcast). Says why when `to` got nothing.
    async fn send(&self, to: &str, payload: &[u8]) -> Result<(), String> {
        match self {
            Self::V1(p) => {
                let r = p
                    .broadcast(None, payload)
                    .await
                    .map_err(|e| e.to_string())?;
                if r.delivered.iter().any(|d| d == to) {
                    Ok(())
                } else if let Some((_, why)) = r.failed.iter().find(|(d, _)| d == to) {
                    Err(why.clone())
                } else if r.offline.iter().any(|d| d == to) {
                    Err("offline".to_owned())
                } else {
                    Err("not a target".to_owned())
                }
            }
            Self::V2(p) => p
                .send_to(to, None, payload)
                .await
                .map_err(|e| e.to_string()),
        }
    }

    fn connected(&self, id: &str) -> bool {
        match self {
            Self::V1(p) => p.connected_peers(),
            Self::V2(p) => p.connected_peers(),
        }
        .iter()
        .any(|p| p == id)
    }

    fn authorize(&self, id: &str, cap: &str) -> Result<(), RuntimeError> {
        match self {
            Self::V1(p) => p.authorize_peer(id, cap),
            Self::V2(p) => p.authorize_peer(id, cap),
        }
    }

    async fn accept(&self, stream: Box<dyn PathStream>) -> Result<String, RuntimeError> {
        match self {
            Self::V1(p) => p.accept(stream).await,
            Self::V2(p) => p.accept(stream).await,
        }
    }

    /// Whether application data `payload` from `from` arrives within `wait`.
    async fn got(&self, from: &str, payload: &[u8], wait: Duration) -> bool {
        let end = Instant::now() + wait;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let data = match self {
                Self::V1(p) => match p.poll_event(left).await {
                    None => return false,
                    Some(GroupEvent::AppData {
                        sender_device_id,
                        payload,
                    }) => Some((sender_device_id, payload)),
                    Some(_) => None,
                },
                Self::V2(p) => match p.poll_event(left).await {
                    None => return false,
                    Some(GroupV2Event::AppData {
                        sender_device_id,
                        payload,
                    }) => Some((sender_device_id, payload)),
                    Some(_) => None,
                },
            };
            if data.is_some_and(|(s, p)| s == from && p == payload) {
                return true;
            }
        }
    }

    /// Why this pool refused a manifest that `from` pushed.
    async fn manifest_refusal(&self, from: &str, wait: Duration) -> String {
        let end = Instant::now() + wait;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let event = match self {
                Self::V1(p) => p.poll_event(left).await.map(|e| match e {
                    GroupEvent::Audit(a) => Some(a),
                    _ => None,
                }),
                Self::V2(p) => p.poll_event(left).await.map(|e| match e {
                    GroupV2Event::Audit(a) => Some(a),
                    _ => None,
                }),
            };
            match event.expect("the pool reports the refused manifest") {
                Some(a) if a.subject == from && a.cap.starts_with("group.manifest") => {
                    return a.reason;
                }
                _ => {}
            }
        }
    }

    fn close(&self) {
        match self {
            Self::V1(p) => p.close(),
            Self::V2(p) => p.close(),
        }
    }
}

/// What answers on a listener.
#[derive(Clone)]
enum Door {
    Pool(Pool),
    Hub(Arc<GroupHub>),
    /// An ordinary host without groups. It reports whether the session's grant allows [`CAP`].
    Ordinary(Arc<EndpointIdentity>, StateStore, u8),
}

type Verdict = Result<String, RuntimeError>;

/// Serves `listener` through `door` and reports each session. Foreign connections, which do not
/// start with the protocol's magic, are dropped and not reported.
fn serve(mut listener: DirectListener, door: Door) -> UnboundedReceiver<Verdict> {
    let (tx, rx) = unbounded_channel();
    let state = Arc::new(V2ResponderState::new());
    tokio::spawn(async move {
        while let Ok(mut stream) = listener.accept().await {
            let (tx, door, state) = (tx.clone(), door.clone(), Arc::clone(&state));
            tokio::spawn(async move {
                let peek = peek_exact(stream.as_mut(), 3);
                let Ok(Ok(prefix)) = tokio::time::timeout(Duration::from_secs(5), peek).await
                else {
                    return;
                };
                if !prefix.starts_with(b"TND") {
                    return;
                }
                let stream: Box<dyn PathStream> = Box::new(PrefixedPathStream::new(stream, prefix));
                let verdict = answer(&door, stream, &state).await;
                let _ = tx.send(verdict);
            });
        }
    });
    rx
}

async fn answer(door: &Door, stream: Box<dyn PathStream>, state: &V2ResponderState) -> Verdict {
    match door {
        Door::Pool(pool) => pool.accept(stream).await.map(|id| format!("group:{id}")),
        Door::Hub(hub) => match hub.accept(stream, state, None, None).await? {
            InboundSession::Group { peer_device_id, .. } => Ok(format!("group:{peer_device_id}")),
            InboundSession::OrdinaryV1 {
                session, roster, ..
            } => Ok(format!(
                "ordinary:{} cap:{}",
                session.peer_device_id().unwrap_or_default(),
                session.authorize(CAP, now(), &roster).0.is_ok()
            )),
            InboundSession::OrdinaryV2 { session } => {
                Ok(format!("ordinary:{}", session.peer_device_id()))
            }
        },
        Door::Ordinary(identity, store, wire) => {
            let mut roster = store.load_roster()?;
            if *wire == 1 {
                let s = SessionDriver::accept(stream, identity, &mut roster, now(), None).await?;
                Ok(format!(
                    "ordinary:{} cap:{}",
                    s.peer_device_id().unwrap_or_default(),
                    s.authorize(CAP, now(), &roster).0.is_ok()
                ))
            } else {
                let s = V2SessionDriver::accept(stream, identity, &mut roster, now(), state, None)
                    .await?;
                Ok(format!(
                    "ordinary:{} cap:{}",
                    s.peer_device_id(),
                    s.authorize(CAP, now(), &roster).0.is_ok()
                ))
            }
        }
    }
}

/// The next verdict. Panics when the session never reached the listener.
async fn verdict(rx: &mut UnboundedReceiver<Verdict>, what: &str) -> Verdict {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}: no session reached the listener"))
        .unwrap()
}

/// Verdicts that are in already, after `wait`.
async fn drain(rx: &mut UnboundedReceiver<Verdict>, wait: Duration) -> Vec<Verdict> {
    tokio::time::sleep(wait).await;
    let mut out = Vec::new();
    while let Ok(v) = rx.try_recv() {
        out.push(v);
    }
    out
}

fn show(verdicts: &[Verdict]) -> String {
    let list: Vec<String> = verdicts
        .iter()
        .map(|v| match v {
            Ok(id) => format!("IN {}", id.split(':').next().unwrap_or_default()),
            Err(e) => format!("refused [{e:?}]"),
        })
        .collect();
    list.join(" + ")
}

/// Whether the device got a link and its data (or ours) came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    In,
    Refused,
}

/// `listed` device dials `us`, over a pool of its own. Then `buddy` does, which must work.
async fn device_dials(w: &mut World, listed: Listed, hub: bool) -> (Out, String) {
    let (dev, entry) = listed.device().await;
    pin(&dev, &w.us, w.wire);
    let m = w.sign(&w.list(&w.body, &entry));
    let key = w.key;
    for node in [&w.us, &w.buddy, &dev] {
        w.install(node, &m, key);
    }
    let out = dial_us(w, &dev, hub).await;
    assert!(w.lists(&w.us, &dev.id()), "the manifest lists the device");
    out
}

/// `dev` dials `us` with what is in its book, then `buddy` does as the control.
async fn dial_us(w: &mut World, dev: &Node, hub: bool) -> (Out, String) {
    let (keep, pool_us, door) = if hub {
        let (hub, pool) = w.hub(&w.us);
        (Some(Arc::clone(&hub)), pool, Door::Hub(hub))
    } else {
        let pool = w.open(&w.us);
        (None, pool.clone(), Door::Pool(pool))
    };
    let listener = DirectListener::bind(w.us.addr, None).await;
    let listener = w.us.listener.take().or_else(|| listener.ok()).unwrap();
    let mut rx = serve(listener, door);

    let (pool_dev, pool_buddy) = (w.open(dev), w.open(&w.buddy));
    let _ = pool_dev.send(&w.us.id(), b"from device").await;
    let first = verdict(&mut rx, "device").await;
    let mut seen = vec![first];
    seen.extend(drain(&mut rx, Duration::from_millis(150)).await);
    let got = pool_us
        .got(&dev.id(), b"from device", Duration::from_millis(400))
        .await;
    let linked = pool_us.connected(&dev.id());
    let out = match (got, linked, seen.iter().any(Result::is_ok)) {
        (true, true, true) => Out::In,
        (false, false, false) => Out::Refused,
        other => panic!("half open: {other:?} {}", show(&seen)),
    };

    let right = pool_us.authorize(&dev.id(), &format!("group.recv:{}", w.gid));

    pool_buddy.send(&w.us.id(), b"from buddy").await.unwrap();
    assert!(
        pool_us
            .got(&w.buddy.id(), b"from buddy", Duration::from_secs(5))
            .await,
        "control: another member gets in"
    );
    for pool in [&pool_us, &pool_dev, &pool_buddy] {
        pool.close();
    }
    if let Some(hub) = keep {
        hub.close();
    }
    (out, format!("{}, authorize {right:?}", show(&seen)))
}

/// `us` dials the `listed` device, which serves a pool. The control is `buddy`.
async fn we_dial(w: &mut World, listed: Listed) -> (Out, String) {
    let (mut dev, entry) = listed.device().await;
    pin(&dev, &w.us, w.wire);
    let m = w.sign(&w.list(&w.body, &entry));
    let key = w.key;
    for node in [&w.us, &w.buddy, &dev] {
        w.install(node, &m, key);
    }
    let (pool_us, pool_dev, pool_buddy) = (w.open(&w.us), w.open(&dev), w.open(&w.buddy));
    let mut rx = serve(dev.listener.take().unwrap(), Door::Pool(pool_dev.clone()));
    let _buddy = serve(
        w.buddy.listener.take().unwrap(),
        Door::Pool(pool_buddy.clone()),
    );
    let sent = pool_us.send(&dev.id(), b"private").await;
    let got = pool_dev
        .got(&w.us.id(), b"private", Duration::from_millis(400))
        .await;
    let seen = drain(&mut rx, Duration::from_millis(50)).await;
    let recv = format!("group.recv:{}", w.gid);
    let right = pool_us.authorize(&dev.id(), &recv);
    let out = match (&sent, got, seen.len(), &right) {
        (Ok(()), true, 1.., Ok(())) => Out::In,
        (Err(_), false, 0, Err(RuntimeError::Core(CoreError::GroupMemberRevoked(_)))) => {
            Out::Refused
        }
        other => panic!("half open: {other:?}"),
    };
    pool_us.send(&w.buddy.id(), b"to buddy").await.unwrap();
    assert!(
        pool_buddy
            .got(&w.us.id(), b"to buddy", Duration::from_secs(5))
            .await,
        "control: we reach another member"
    );
    for pool in [&pool_us, &pool_dev, &pool_buddy] {
        pool.close();
    }
    (
        out,
        format!(
            "send {sent:?}, authorize {right:?}, reached it {}",
            seen.len()
        ),
    )
}

/// Runs one row for a single `(ver, wire)` setup across both dial directions and listeners.
async fn row_one(ver: Ver, wire: u8, listed: Listed, revoked: bool) -> Vec<(String, Out)> {
    let mut rows = Vec::new();
    for way in ["it dials our pool", "it dials our hub", "we dial"] {
        let mut w = World::new(ver, wire).await;
        if revoked {
            w.revoke();
        }
        let (out, why) = match way {
            "we dial" => we_dial(&mut w, listed).await,
            _ => device_dials(&mut w, listed, way.ends_with("hub")).await,
        };
        let name = format!("{ver:?} wire {wire} {listed:?} revoked:{revoked} {way}");
        if out == Out::Refused {
            // Wire v2 answers a device it does not know with silence.
            let refusal = match (way, wire, listed) {
                ("we dial", ..) => "GroupMemberRevoked",
                (_, 1, Listed::OldStatic) => "refused [Core(PeerRevoked",
                (_, 1, _) => "refused [Core(PeerNotFound",
                _ => "refused [Closed]",
            };
            assert!(why.contains(refusal), "{name}: {why}");
            assert!(why.contains("GroupMemberRevoked"), "{name}: {why}");
        }
        rows.push((name, out));
    }
    rows
}

fn all(rows: &[(String, Out)], want: Out) {
    let bad: Vec<&(String, Out)> = rows.iter().filter(|(_, out)| *out != want).collect();
    assert!(bad.is_empty(), "expected {want:?}: {bad:#?}");
}

async fn check_refused_with_control(ver: Ver, wire: u8, listed: Listed) {
    let refused = row_one(ver, wire, listed, true).await;
    all(&row_one(ver, wire, listed, false).await, Out::In);
    all(&refused, Out::Refused);
}

#[tokio::test]
async fn case_1_old_static_v1_wire1() {
    check_refused_with_control(Ver::V1, 1, Listed::OldStatic).await;
}

#[tokio::test]
async fn case_1_old_static_v1_wire2() {
    check_refused_with_control(Ver::V1, 2, Listed::OldStatic).await;
}

#[tokio::test]
async fn case_1_old_static_v2_wire1() {
    check_refused_with_control(Ver::V2, 1, Listed::OldStatic).await;
}

#[tokio::test]
async fn case_1_old_static_v2_wire2() {
    check_refused_with_control(Ver::V2, 2, Listed::OldStatic).await;
}

#[tokio::test]
async fn case_2_old_signing_new_static_v1_wire1() {
    check_refused_with_control(Ver::V1, 1, Listed::NewStatic).await;
}

#[tokio::test]
async fn case_2_old_signing_new_static_v1_wire2() {
    check_refused_with_control(Ver::V1, 2, Listed::NewStatic).await;
}

#[tokio::test]
async fn case_2_old_signing_new_static_v2_wire1() {
    check_refused_with_control(Ver::V2, 1, Listed::NewStatic).await;
}

#[tokio::test]
async fn case_2_old_signing_new_static_v2_wire2() {
    check_refused_with_control(Ver::V2, 2, Listed::NewStatic).await;
}

#[tokio::test]
async fn case_3_foreign_relay_pub_refused_v1_wire1() {
    check_refused_with_control(Ver::V1, 1, Listed::NewStaticForeignRelay).await;
}

#[tokio::test]
async fn case_3_foreign_relay_pub_refused_v1_wire2() {
    check_refused_with_control(Ver::V1, 2, Listed::NewStaticForeignRelay).await;
}

#[tokio::test]
async fn case_3_foreign_relay_pub_refused_v2_wire1() {
    check_refused_with_control(Ver::V2, 1, Listed::NewStaticForeignRelay).await;
}

#[tokio::test]
async fn case_3_foreign_relay_pub_refused_v2_wire2() {
    check_refused_with_control(Ver::V2, 2, Listed::NewStaticForeignRelay).await;
}

#[tokio::test]
async fn case_8_new_keys_get_in_v1_wire1() {
    all(&row_one(Ver::V1, 1, Listed::NewKeys, true).await, Out::In);
}

#[tokio::test]
async fn case_8_new_keys_get_in_v1_wire2() {
    all(&row_one(Ver::V1, 2, Listed::NewKeys, true).await, Out::In);
}

#[tokio::test]
async fn case_8_new_keys_get_in_v2_wire1() {
    all(&row_one(Ver::V2, 1, Listed::NewKeys, true).await, Out::In);
}

#[tokio::test]
async fn case_8_new_keys_get_in_v2_wire2() {
    all(&row_one(Ver::V2, 2, Listed::NewKeys, true).await, Out::In);
}

/// Every way to make the case 3 manifest without the signers.
fn forgeries(w: &World, dev: &Node, entry: &Entry) -> Vec<(&'static str, Manifest)> {
    let body = w.next(&w.list(&w.body, entry));
    let mut honest = entry.clone();
    honest.relay_pub = None;
    let mut altered = w.sign(&w.next(&w.list(&w.body, &honest)));
    match &mut altered {
        Manifest::V1(m) => {
            let m = m.members.iter_mut().find(|m| m.device_id == dev.id());
            m.unwrap().relay_pub = foreign_relay_pub();
        }
        Manifest::V2(m) => {
            let m = m.members.iter_mut().find(|m| m.device_id == dev.id());
            m.unwrap().relay_pub = foreign_relay_pub();
        }
    }
    let (root, buddy) = (&w.root, &w.buddy);
    let mut out = vec![
        (
            "signed with the device's key in the name of the signers",
            w.sign_as(&body, &[(root, dev.signing()), (buddy, dev.signing())]),
        ),
        ("altered after signing", altered),
    ];
    if w.ver == Ver::V2 {
        out.push((
            "one of two roots",
            w.sign_as(&body, &[(root, root.signing())]),
        ));
        out.push((
            "one root and one wrong key",
            w.sign_as(&body, &[(root, root.signing()), (buddy, dev.signing())]),
        ));
        out.push((
            "one root and the device itself",
            w.sign_as(&body, &[(root, root.signing()), (dev, dev.signing())]),
        ));
        let mut twice = w.sign_as(&body, &[(root, root.signing())]);
        if let Manifest::V2(m) = &mut twice {
            m.sigs.push(m.sigs[0].clone());
        }
        out.push(("one root, twice", twice));
    }
    out
}

/// A manifest that its signers did not sign is not taken: not from a file, and not from a member
/// that pushes it over its own group link. The device then stays out.
async fn case_4_for(ver: Ver, wire: u8) {
    let mut w = World::new(ver, wire).await;
    w.revoke();
    let (dev, entry) = Listed::NewStaticForeignRelay.device().await;
    pin(&dev, &w.us, wire);
    let base = w.sign(&w.body);
    for node in [&w.us, &w.buddy] {
        w.install(node, &base, w.key);
    }
    let seq = base.seq();
    w.install(&dev, &w.sign(&w.list(&w.body, &entry)), w.key);

    for (how, forged) in forgeries(&w, &dev, &entry) {
        let err = w.ingest(&w.us, &forged).unwrap_err();
        assert!(
            matches!(
                err,
                RuntimeError::Core(
                    CoreError::InvalidSignature
                        | CoreError::GroupQuorumInsufficient { .. }
                        | CoreError::InvalidGroupManifest(_)
                        | CoreError::GroupUnauthorized(_)
                )
            ),
            "{how}: {err:?}"
        );
        assert_eq!(w.seq_of(&w.us), seq);
    }

    // Over the link of a real member, one link for each since bundles are rate limited.
    let pool_us = w.open(&w.us);
    let mut rx = serve(w.us.listener.take().unwrap(), Door::Pool(pool_us.clone()));
    let secret = w.bootstrap(&w.key, seq, &w.buddy);
    let addr = w.us.addr;
    let wait = Duration::from_secs(5);
    for (how, forged) in forgeries(&w, &dev, &entry) {
        let direct = w.ingest(&w.us, &forged).unwrap_err().to_string();
        let mut link = w
            .raw(&w.buddy, addr, secret, Hello::Group(seq))
            .await
            .unwrap();
        link.bind(&w);
        link.data(b"hello").await.unwrap();
        assert!(verdict(&mut rx, "buddy").await.is_ok());
        assert!(pool_us.got(&w.buddy.id(), b"hello", wait).await);
        link.manifest(&forged).await.unwrap();
        let why = pool_us.manifest_refusal(&w.buddy.id(), wait).await;
        assert!(why.contains(&direct), "{how}: {why} is not {direct}");
        assert_eq!(w.seq_of(&w.us), seq, "{how}");
        assert!(!w.lists(&w.us, &dev.id()), "{how}");
        drop(link);
        let end = Instant::now() + wait;
        while pool_us.connected(&w.buddy.id()) {
            assert!(Instant::now() < end, "the link of the member ends");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    let pool_dev = w.open(&dev);
    let _ = pool_dev.send(&w.us.id(), b"from device").await;
    let v = verdict(&mut rx, "device").await;
    assert!(v.is_err());
    assert!(!pool_us.connected(&dev.id()));
    pool_dev.close();
    let more = drain(&mut rx, Duration::from_millis(500)).await;
    assert!(more.iter().all(Result::is_err));

    // Control: the same member pushes the same manifest with valid signatures.
    let valid = w.sign(&w.next(&w.list(&w.body, &entry)));
    let mut link = w
        .raw(&w.buddy, addr, secret, Hello::Group(seq))
        .await
        .unwrap();
    link.bind(&w);
    link.data(b"control").await.unwrap();
    assert!(verdict(&mut rx, "buddy").await.is_ok());
    assert!(pool_us.got(&w.buddy.id(), b"control", wait).await);
    link.manifest(&valid).await.unwrap();
    let end = Instant::now() + wait;
    while w.seq_of(&w.us) == seq {
        if Instant::now() >= end {
            let why = pool_us.manifest_refusal(&w.buddy.id(), wait).await;
            panic!("control: a signed manifest is taken: {why}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(w.lists(&w.us, &dev.id()));
    pool_us.close();
}

#[tokio::test]
async fn case_4_invalid_signatures_refused_v1_wire1() {
    case_4_for(Ver::V1, 1).await;
}

#[tokio::test]
async fn case_4_invalid_signatures_refused_v1_wire2() {
    case_4_for(Ver::V1, 2).await;
}

#[tokio::test]
async fn case_4_invalid_signatures_refused_v2_wire1() {
    case_4_for(Ver::V2, 1).await;
}

#[tokio::test]
async fn case_4_invalid_signatures_refused_v2_wire2() {
    case_4_for(Ver::V2, 2).await;
}

/// Without a manifest here that lists the device, nothing opens: it was never listed, or the
/// root removed it and `us` knows.
async fn case_5_for(ver: Ver, wire: u8) {
    // Never listed. The device holds a signed manifest and the key, `us` never saw the former.
    for hub in [false, true] {
        let mut w = World::new(ver, wire).await;
        w.revoke();
        let (mut dev, entry) = Listed::NewStaticForeignRelay.device().await;
        pin(&dev, &w.us, wire);
        let base = w.sign(&w.body);
        for node in [&w.us, &w.buddy] {
            w.install(node, &base, w.key);
        }
        w.install(&dev, &w.sign(&w.list(&w.body, &entry)), w.key);
        let (out, _) = dial_us(&mut w, &dev, hub).await;
        assert_eq!(out, Out::Refused);

        let pool_us = w.open(&w.us);
        let pool_dev = w.open(&dev);
        let mut rx = serve(dev.listener.take().unwrap(), Door::Pool(pool_dev.clone()));
        let sent = pool_us.send(&dev.id(), b"x").await;
        let reached = drain(&mut rx, Duration::from_millis(100)).await.len();
        assert!(sent.is_err() && reached == 0);
        pool_us.close();
        pool_dev.close();
    }

    // Listed with fresh keys so it gets in, then removed by the root.
    let mut w = World::new(ver, wire).await;
    w.revoke();
    let (dev, entry) = Listed::NewKeys.device().await;
    pin(&dev, &w.us, wire);
    let listed = w.list(&w.body, &entry);
    let m = w.sign(&listed);
    for node in [&w.us, &w.buddy, &dev] {
        w.install(node, &m, w.key);
    }
    let pool_us = w.open(&w.us);
    let mut rx = serve(w.us.listener.take().unwrap(), Door::Pool(pool_us.clone()));
    let pool_dev = w.open(&dev);
    pool_dev.send(&w.us.id(), b"in").await.unwrap();
    assert!(verdict(&mut rx, "device").await.is_ok());
    assert!(pool_us.connected(&dev.id()), "control: listed, it is in");
    let _ = drain(&mut rx, Duration::from_millis(100)).await;

    let new_key = [0x77; 32];
    let gone = w.sign(&w.remove(&listed, &dev.id(), &new_key));
    w.install(&w.us, &gone, new_key);
    let end = Instant::now() + Duration::from_secs(5);
    while pool_us.connected(&dev.id()) {
        assert!(Instant::now() < end, "the open link ends");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = pool_dev.send(&w.us.id(), b"again").await;
    let v = verdict(&mut rx, "device again").await;
    assert!(v.is_err());
    let _ = drain(&mut rx, Duration::from_millis(300)).await;
    // Even if it learned the new group key.
    let secret = w.bootstrap(&new_key, gone.seq(), &dev);
    let raw = w
        .raw(&dev, w.us.addr, secret, Hello::Group(gone.seq()))
        .await;
    if let Ok(mut raw) = raw {
        let _ = raw.data(b"with the new key").await;
    }
    let v = verdict(&mut rx, "device with the new key").await;
    assert!(v.is_err());
    assert!(!pool_us.connected(&dev.id()));
    let sent = pool_us.send(&dev.id(), b"x").await;
    assert!(sent.is_err());
    pool_us.close();
    pool_dev.close();
}

#[tokio::test]
async fn case_5_unlisted_or_removed_refused_v1_wire1() {
    case_5_for(Ver::V1, 1).await;
}

#[tokio::test]
async fn case_5_unlisted_or_removed_refused_v1_wire2() {
    case_5_for(Ver::V1, 2).await;
}

#[tokio::test]
async fn case_5_unlisted_or_removed_refused_v2_wire1() {
    case_5_for(Ver::V2, 1).await;
}

#[tokio::test]
async fn case_5_unlisted_or_removed_refused_v2_wire2() {
    case_5_for(Ver::V2, 2).await;
}

/// The grants `us` gave the device before the revoke, and one the device made from it for `K2`
/// with its old signing key.
fn grants(w: &World, new: &Node) -> (Grant, Grant) {
    let mut roster = w.us.store.load_roster().unwrap();
    let t = now();
    let caps = vec![
        CAP.to_owned(),
        "pair.mint".to_owned(),
        format!("group.send:{}", w.gid),
    ];
    let given = roster
        .mint_grant(&w.us.identity, &w.old.id(), caps, t - 5, t + 3600, [7; 16])
        .unwrap();
    let passed_on = sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: w.old.id(),
            subject: new.id(),
            caps: vec![CAP.to_owned(), format!("group.send:{}", w.gid)],
            not_before: given.not_before.clone(),
            not_after: given.not_after.clone(),
            nonce: b64url_encode(&[8; 16]),
            delegated_from: vec![given.clone()],
            uses: None,
            machine: None,
        },
        w.old.signing(),
    )
    .unwrap();
    (given, passed_on)
}

/// Case 3 is refused on the group hub, and ordinary sessions are refused in both directions, with
/// and without grants, on a listener with groups and on one without.
async fn cases_6_and_7_for(ver: Ver, wire: u8) {
    let mut w = World::new(ver, wire).await;
    let (mut dev, entry) = Listed::NewStaticForeignRelay.device().await;
    let friend = Node::new(0x51, 0x52).await;
    let (given, passed_on) = grants(&w, &dev);

    // Before the revoke both grants work on the kind of listener used below.
    let plain = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let plain_addr = plain.local_addr();
    let mut plain_rx = serve(
        plain,
        Door::Ordinary(Arc::clone(&w.us.identity), w.us.store.clone(), wire),
    );
    let hello = Hello::Ordinary(Some(given.clone()));
    let s = w.raw(&w.old, plain_addr, PAIR_SECRET, hello).await;
    let v = verdict(&mut plain_rx, "old device").await.unwrap();
    assert_eq!(v, format!("ordinary:{} cap:true", w.old.id()));
    drop(s);
    {
        let open = World::new(ver, wire).await;
        friend_of(&open, &dev, wire);
        let l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr = l.local_addr();
        let door = Door::Ordinary(Arc::clone(&open.us.identity), open.us.store.clone(), wire);
        let mut rx = serve(l, door);
        for (what, grant, allowed) in [("passed on", &passed_on, true), ("given", &given, false)] {
            let hello = Hello::Ordinary(Some(grant.clone()));
            let s = open.raw(&dev, addr, FRIEND_SECRET, hello).await;
            let v = verdict(&mut rx, what).await;
            if allowed {
                assert_eq!(v.unwrap(), format!("ordinary:{} cap:true", dev.id()));
            } else {
                assert!(!v.is_ok_and(|v| v.ends_with("cap:true")));
            }
            drop(s);
        }
    }

    w.revoke();
    pin(&dev, &w.us, wire);
    friend_of(&w, &friend, wire);
    let m = w.sign(&w.list(&w.body, &entry));
    for node in [&w.us, &w.buddy, &dev] {
        w.install(node, &m, w.key);
    }
    let (hub, pool_us) = w.hub(&w.us);
    let mut hub_rx = serve(w.us.listener.take().unwrap(), Door::Hub(Arc::clone(&hub)));
    let pool_dev = w.open(&dev);
    let _ = pool_dev.send(&w.us.id(), b"in").await;
    assert!(verdict(&mut hub_rx, "group").await.is_err());
    pool_dev.close();
    let more = drain(&mut hub_rx, Duration::from_millis(200)).await;
    assert!(more.iter().all(Result::is_err));
    assert!(!pool_us.connected(&dev.id()), "case 3 is refused");

    // It dials us. On Wire v2 it tries its old pairing secret and the group secret.
    let secrets: Vec<(&str, [u8; 32])> = if wire == 2 {
        vec![
            ("old pairing secret", PAIR_SECRET),
            ("group secret", w.bootstrap(&w.key, m.seq(), &dev)),
        ]
    } else {
        vec![("-", [0; 32])]
    };
    let us_addr = w.us.addr;
    for (door, addr) in [("hub", us_addr), ("host", plain_addr)] {
        let rx = if door == "hub" {
            &mut hub_rx
        } else {
            &mut plain_rx
        };
        for (secret_name, secret) in &secrets {
            for (what, grant) in [
                ("no grant", None),
                ("given grant", Some(given.clone())),
                ("passed on grant", Some(passed_on.clone())),
            ] {
                for (who, node) in [("K2", &dev), ("K1", &w.old)] {
                    let hello = Hello::Ordinary(grant.clone());
                    let s = w.raw(node, addr, *secret, hello).await;
                    let v = verdict(rx, what).await;
                    assert!(v.is_err(), "{who} {door} {secret_name} {what}");
                    drop(s);
                }
            }
        }
        let s = w
            .raw(&friend, addr, FRIEND_SECRET, Hello::Ordinary(None))
            .await;
        let v = verdict(rx, "friend").await.unwrap();
        assert!(v.starts_with(&format!("ordinary:{}", friend.id())), "{v}");
        drop(s);
    }
    assert!(!pool_us.connected(&dev.id()));

    // We dial it.
    let door = |n: &Node| Door::Ordinary(Arc::clone(&n.identity), n.store.clone(), wire);
    let mut dev_rx = serve(dev.listener.take().unwrap(), door(&dev));
    for target in [w.old.id(), dev.id()] {
        let mut roster = w.us.store.load_roster().unwrap();
        let r = dial_ordinary(&w.us, &target, dev.addr, wire, &mut roster).await;
        let reached = drain(&mut dev_rx, Duration::from_millis(200)).await;
        assert!(r.is_err() && !reached.iter().any(Result::is_ok));
    }
    let mut friend = friend;
    let mut friend_rx = serve(friend.listener.take().unwrap(), door(&friend));
    let mut roster = w.us.store.load_roster().unwrap();
    dial_ordinary(&w.us, &friend.id(), friend.addr, wire, &mut roster)
        .await
        .unwrap();
    assert!(verdict(&mut friend_rx, "friend").await.is_ok());

    let roster = w.us.store.load_roster().unwrap();
    assert!(roster.get(&dev.id()).is_none());
    let mut minting = roster.clone();
    let t = now();
    let mint = minting.mint_grant(
        &w.us.identity,
        &dev.id(),
        vec![CAP.to_owned()],
        t,
        t + 60,
        [9; 16],
    );
    assert!(mint.is_err(), "no grant can be made for it");
    pool_us.close();
    hub.close();
}

#[tokio::test]
async fn cases_6_and_7_no_ordinary_session_or_grant_v1_wire1() {
    cases_6_and_7_for(Ver::V1, 1).await;
}

#[tokio::test]
async fn cases_6_and_7_no_ordinary_session_or_grant_v1_wire2() {
    cases_6_and_7_for(Ver::V1, 2).await;
}

#[tokio::test]
async fn cases_6_and_7_no_ordinary_session_or_grant_v2_wire1() {
    cases_6_and_7_for(Ver::V2, 1).await;
}

#[tokio::test]
async fn cases_6_and_7_no_ordinary_session_or_grant_v2_wire2() {
    cases_6_and_7_for(Ver::V2, 2).await;
}

const FRIEND_SECRET: [u8; 32] = [0x3C; 32];

fn friend_of(w: &World, friend: &Node, wire: u8) {
    pair(&w.us, friend, 1);
    if wire == 2 {
        for (node, peer) in [(&w.us, friend.id()), (friend, w.us.id())] {
            node.store
                .update_roster(|r| {
                    r.upgrade_peer_to_v2(&peer, V2PeerSecrets::new(FRIEND_SECRET, [0x3D; 32]))?;
                    Ok(())
                })
                .unwrap();
        }
    }
}

async fn dial_ordinary(
    from: &Node,
    target: &str,
    addr: SocketAddr,
    wire: u8,
    roster: &mut Roster,
) -> Result<Raw, RuntimeError> {
    let stream = DirectDialer::new().dial(&addr.to_string()).await?;
    if wire == 1 {
        SessionDriver::connect(stream, &from.identity, target, None, roster, now())
            .await
            .map(Raw::V1)
    } else {
        V2SessionDriver::connect(stream, &from.identity, target, None, roster, now())
            .await
            .map(Raw::V2)
    }
}

/// Case 3 is refused before opening a group link. With fresh keys (case 8), grants issued before
/// the revoke or signed by `S1` sent over the open link allow neither `CAP` nor `group.send`.
async fn case_7_grants_over_group_link_for(ver: Ver, wire: u8) {
    // Case 3 cannot open a group link at all.
    let mut w = World::new(ver, wire).await;
    let (dev, entry) = Listed::NewStaticForeignRelay.device().await;
    w.revoke();
    let m = w.sign(&w.list(&w.body, &entry));
    w.install(&w.us, &m, w.key);
    let pool_us = w.open(&w.us);
    let mut rx = serve(w.us.listener.take().unwrap(), Door::Pool(pool_us.clone()));
    let secret = w.bootstrap(&w.key, m.seq(), &dev);
    if let Ok(mut link) = w.raw(&dev, w.us.addr, secret, Hello::Group(m.seq())).await {
        let _ = link.data(b"first").await;
    }
    let v = verdict(&mut rx, "case 3").await;
    assert!(v.is_err());
    assert!(!pool_us.connected(&dev.id()));
    pool_us.close();

    // Case 8 opens a link; old grants sent over it still grant nothing.
    for send in [false, true] {
        let mut w = World::new(ver, wire).await;
        let (dev, mut entry) = Listed::NewKeys.device().await;
        entry.send = send;
        let (given, passed_on) = grants(&w, &dev);
        w.revoke();
        let m = w.sign(&w.list(&w.body, &entry));
        w.install(&w.us, &m, w.key);
        let pool_us = w.open(&w.us);
        let mut rx = serve(w.us.listener.take().unwrap(), Door::Pool(pool_us.clone()));
        let secret = w.bootstrap(&w.key, m.seq(), &dev);
        let mut link = w
            .raw(&dev, w.us.addr, secret, Hello::Group(m.seq()))
            .await
            .unwrap();
        link.data(b"first").await.unwrap();
        assert!(verdict(&mut rx, "device").await.is_ok());
        for grant in [&given, &passed_on] {
            let _ = link.grant(grant).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = link.data(b"after").await;
        let got = pool_us
            .got(&dev.id(), b"after", Duration::from_millis(600))
            .await;
        let send_cap = format!("group.send:{}", w.gid);
        let may_send = pool_us.authorize(&dev.id(), &send_cap);
        let private = pool_us.authorize(&dev.id(), CAP);
        assert!(private.is_err());
        assert_eq!(may_send.is_ok(), send);
        assert!(!got || send, "the grant let data through");
        pool_us.close();
    }
}

#[tokio::test]
async fn case_7_grants_over_group_link_v1_wire1() {
    case_7_grants_over_group_link_for(Ver::V1, 1).await;
}

#[tokio::test]
async fn case_7_grants_over_group_link_v1_wire2() {
    case_7_grants_over_group_link_for(Ver::V1, 2).await;
}

#[tokio::test]
async fn case_7_grants_over_group_link_v2_wire1() {
    case_7_grants_over_group_link_for(Ver::V2, 1).await;
}

#[tokio::test]
async fn case_7_grants_over_group_link_v2_wire2() {
    case_7_grants_over_group_link_for(Ver::V2, 2).await;
}

fn quorum_grant(w: &World, m: &Manifest, subject: &Node, nonce: u8) -> QuorumGrant {
    let Manifest::V2(m) = m else {
        panic!("v2 only");
    };
    let t = now();
    let body = QuorumGrantUnsigned {
        v: 2,
        group_id: m.group_id.clone(),
        genesis_hash: m.genesis_hash.clone(),
        root_epoch: m.root_epoch,
        subject: subject.id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&subject.static_pub()),
        caps: vec![
            format!("group.recv:{}", m.group_id),
            format!("group.send:{}", m.group_id),
        ],
        not_before: format_rfc3339_utc(t - 5),
        not_after: format_rfc3339_utc(t + 3600),
        nonce: b64url_encode(&[nonce; 16]),
    };
    let shares = [&w.root, &w.buddy]
        .iter()
        .map(|n| sign_quorum_grant(&body, &n.id(), n.signing()).unwrap())
        .collect();
    assemble_quorum_grant(body, shares).unwrap()
}

/// A group grant (`QuorumGrant`) the device got before the revoke does not help it.
async fn case_7_old_quorum_grant_for(wire: u8) {
    for (what, revoked, listed, new_key, want) in [
        (
            "K1, control before the revoke",
            false,
            false,
            false,
            Some(true),
        ),
        ("K1", true, false, false, Some(false)),
        ("K2 not listed", true, false, true, Some(false)),
        ("K2 listed as in case 3", true, true, true, Some(false)),
    ] {
        let mut w = World::new(Ver::V2, wire).await;
        let (dev, entry) = Listed::NewStaticForeignRelay.device().await;
        let base = w.sign(&w.body);
        let grant = quorum_grant(&w, &base, &w.old, 1);
        if revoked {
            w.revoke();
        }
        let m = if listed {
            w.sign(&w.list(&w.body, &entry))
        } else {
            base
        };
        w.install(&w.us, &m, w.key);
        let from = if new_key { &dev } else { &w.old };
        let hello = Hello::GroupWithGrant(m.seq(), Box::new(grant));
        let secret = if listed {
            w.bootstrap(&w.key, m.seq(), &dev)
        } else {
            edge_secret(&w)
        };
        let pool_us = w.open(&w.us);
        let Pool::V2(p) = &pool_us else {
            unreachable!()
        };
        p.set_mesh_routes_edges(true).unwrap();
        let mut rx = serve(w.us.listener.take().unwrap(), Door::Pool(pool_us.clone()));
        let mut link = w.raw(from, w.us.addr, secret, hello).await;
        if let Ok(link) = &mut link {
            let _ = link.data(b"x").await;
        }
        let v = verdict(&mut rx, what).await;
        assert_eq!(Some(v.is_ok()), want, "{what}");
        pool_us.close();
    }
}

#[tokio::test]
async fn case_7_old_quorum_grant_v2_wire1() {
    case_7_old_quorum_grant_for(1).await;
}

#[tokio::test]
async fn case_7_old_quorum_grant_v2_wire2() {
    case_7_old_quorum_grant_for(2).await;
}

fn edge_secret(w: &World) -> [u8; 32] {
    let Body::V2(b) = &w.body else {
        panic!("v2 only");
    };
    let genesis = b64url_decode_array::<32>(&b.genesis_hash).unwrap();
    *derive_edge_bootstrap(&w.key, &genesis, &w.gid).unwrap()
}

/// What an honest v2 root signs with the ordinary calls, and what the v1 call does instead.
#[tokio::test]
async fn case_9_what_an_honest_root_signs() {
    let t = now();
    let w = World::new(Ver::V2, 2).await;
    let base = w.sign(&w.body);
    for node in [&w.root, &w.buddy, &w.us] {
        w.install(node, &base, w.key);
    }
    pair(&w.root, &w.old, 1);
    w.root
        .store
        .update_roster(|r| Ok(r.revoke_peer(&w.old.id())?))
        .unwrap();
    for listed in [
        Listed::OldStatic,
        Listed::NewStatic,
        Listed::NewStaticForeignRelay,
    ] {
        let (dev, entry) = listed.device().await;
        let listed_body = w.list(&w.body, &entry);
        let Body::V2(body) = w.next(&listed_body) else {
            unreachable!()
        };
        let fresh = World::new(Ver::V2, 2).await;
        for node in [&fresh.root, &fresh.buddy] {
            w.install(node, &base, w.key);
        }
        pair(&fresh.root, &w.old, 1);
        fresh
            .root
            .store
            .update_roster(|r| Ok(r.revoke_peer(&w.old.id())?))
            .unwrap();
        let sign = |n: &Node, b: &GroupManifestV2Unsigned| {
            group_v2_prepare_and_sign_manifest(&n.store, b, &n.identity, &[], t)
        };
        let err = sign(&fresh.root, &body).unwrap_err();
        assert!(
            matches!(
                err,
                RuntimeError::Core(CoreError::GroupMemberRevoked(ref msg))
                    if msg.contains(&dev.id())
            ),
            "{listed:?}: {err:?}"
        );
        // The other root did not revoke it and can still sign.
        sign(&fresh.buddy, &body).unwrap();
        // Removing the revoked device and re-signing at the same seq still works.
        let Body::V2(without) = w.remove(&listed_body, &dev.id(), &[0x79; 32]) else {
            unreachable!()
        };
        sign(&fresh.root, &without).unwrap();
    }

    // v1: the root adds a device it paired with, and derives both values from the paired key.
    let w = World::new(Ver::V1, 2).await;
    let base = w.sign(&w.body);
    for node in [&w.root, &w.us] {
        w.install(node, &base, w.key);
    }
    let (dev, _) = Listed::NewStatic.device().await;
    pair(&w.root, &dev, 1);
    let m = group_add_member(
        &w.root.store,
        &w.root.identity,
        &w.gid,
        &dev.id(),
        vec![],
        vec![],
    )
    .unwrap();
    let member = m.members.iter().find(|m| m.device_id == dev.id()).unwrap();
    assert_eq!(
        member.relay_pub,
        b64url_encode(dev.signing().ed25519_public_bytes())
    );
}

fn foreign_signing_pub_hash() -> String {
    b64url_encode(&SigningKeypair::from_seed([0x7E; 32]).signing_pub_hash())
}

#[tokio::test]
async fn v2_root_refuses_proposal_with_conflicting_roster_keys() {
    let t = now();
    let w = World::new(Ver::V2, 2).await;
    let base = w.sign(&w.body);
    w.install(&w.root, &base, w.key);
    pair(&w.root, &w.old, 1);

    let (new_static, _) = Listed::NewStatic.device().await;
    let cases = [
        {
            let mut e = new_static.entry();
            e.relay_pub = Some(foreign_relay_pub());
            ("new static, foreign relay_pub, known hash", e, None)
        },
        {
            let e = new_static.entry();
            (
                "new static, known relay_pub, foreign hash",
                e,
                Some(foreign_signing_pub_hash()),
            )
        },
        {
            let mut e = w.old.entry();
            e.relay_pub = Some(foreign_relay_pub());
            (
                "known static, foreign relay_pub, foreign hash",
                e,
                Some(foreign_signing_pub_hash()),
            )
        },
        {
            let mut e = w.old.entry();
            e.relay_pub = Some(foreign_relay_pub());
            ("known static, foreign relay_pub, known hash", e, None)
        },
    ];
    for (label, entry, hash_override) in cases {
        let Body::V2(mut body) = w.next(&w.list(&w.body, &entry)) else {
            unreachable!()
        };
        let target_id = tendril_core::crypto::device_id(&entry.static_pub);
        if let Some(hash) = hash_override {
            body.members
                .iter_mut()
                .find(|m| m.device_id == target_id)
                .unwrap()
                .signing_pub_hash = hash;
        }
        let err =
            group_v2_prepare_and_sign_manifest(&w.root.store, &body, &w.root.identity, &[], t)
                .unwrap_err();
        assert!(
            matches!(
                err,
                RuntimeError::Core(CoreError::InvalidGroupManifest(ref msg))
                    if msg.contains(&target_id)
            ),
            "{label}: {err:?}"
        );
    }

    // No signing guard was recorded on refusal, so signing the valid entry at the same seq works.
    let Body::V2(valid) = w.next(&w.list(&w.body, &w.old.entry())) else {
        unreachable!()
    };
    group_v2_prepare_and_sign_manifest(&w.root.store, &valid, &w.root.identity, &[], t).unwrap();
}

#[tokio::test]
async fn v2_root_refuses_proposal_conflicting_with_trust_anchor() {
    let t = now();
    let w = World::new(Ver::V2, 2).await;
    let base = w.sign(&w.body);
    w.install(&w.root, &base, w.key);
    w.root
        .store
        .update_roster(|r| {
            r.add_trust_anchor("ops".into(), w.old.signing_pub())?;
            Ok(())
        })
        .unwrap();

    let (new_static, entry) = Listed::NewStaticForeignRelay.device().await;
    let Body::V2(body) = w.next(&w.list(&w.body, &entry)) else {
        unreachable!()
    };
    let err = group_v2_prepare_and_sign_manifest(&w.root.store, &body, &w.root.identity, &[], t)
        .unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::InvalidGroupManifest(ref msg))
            if msg.contains(&new_static.id())
    ));
}

#[tokio::test]
async fn v2_root_allows_unknown_member_and_ignores_pending_claim() {
    let t = now();
    let w = World::new(Ver::V2, 2).await;
    let base = w.sign(&w.body);
    w.install(&w.root, &base, w.key);

    // An unknown device with a mismatched relay_pub cannot be checked against the roster.
    let (unknown, mut entry) = Listed::NewKeys.device().await;
    entry.relay_pub = Some(foreign_relay_pub());
    let Body::V2(unknown_body) = w.next(&w.list(&w.body, &entry)) else {
        unreachable!()
    };
    group_v2_prepare_and_sign_manifest(&w.root.store, &unknown_body, &w.root.identity, &[], t)
        .unwrap();

    // An unconfirmed Pending entry sharing a member's Ed25519 prefix must not block signing.
    let attacker = Node::new(0x61, 0x62).await;
    let mut bogus = *unknown.signing_pub().as_bytes();
    bogus[32..].copy_from_slice(
        SigningKeypair::from_seed([0x7D; 32])
            .public_key()
            .mldsa65_bytes(),
    );
    let bogus = HybridSigningPublicKey::from_bytes(&bogus).unwrap();
    let w2 = World::new(Ver::V2, 2).await;
    w2.install(&w2.root, &base, w2.key);
    w2.root
        .store
        .update_roster(|r| {
            r.record_pending_pair(
                attacker.static_pub(),
                Some(bogus),
                "claim".into(),
                "device".into(),
                "2222".into(),
            )?;
            Ok(())
        })
        .unwrap();
    let Body::V2(victim_body) = w2.next(&w2.list(&w2.body, &unknown.entry())) else {
        unreachable!()
    };
    group_v2_prepare_and_sign_manifest(&w2.root.store, &victim_body, &w2.root.identity, &[], t)
        .unwrap();
}

#[tokio::test]
async fn v2_renew_refuses_stored_manifest_with_conflicting_keys() {
    let t = now();
    let w = World::new(Ver::V2, 2).await;
    let (dev, entry) = Listed::NewStaticForeignRelay.device().await;
    let bad = w.sign(&w.list(&w.body, &entry));
    pair(&w.root, &w.old, 1);
    w.install(&w.root, &bad, w.key);

    let err = group_v2_renew(&w.root.store, &w.root.identity, &w.gid, 3600, false, t).unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::InvalidGroupManifest(ref msg))
            if msg.contains(&dev.id())
    ));
}

#[tokio::test]
async fn v2_root_renew_refuses_locally_revoked_member_and_keeps_unrevoked_working() {
    let t = now();
    let mut w = World::new(Ver::V2, 2).await;
    let listed = w.list(&w.body, &w.old.entry());
    let base = w.sign(&listed);
    for node in [&w.root, &w.buddy, &w.us] {
        w.install(node, &base, w.key);
    }
    pair(&w.root, &w.old, 1);
    w.root
        .store
        .update_roster(|r| Ok(r.revoke_peer(&w.old.id())?))
        .unwrap();

    let err = group_v2_renew(&w.root.store, &w.root.identity, &w.gid, 3600, false, t).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Core(CoreError::GroupMemberRevoked(ref msg))
                if msg.contains(&w.old.id())
                    && msg.contains("remove")
                    && msg.contains("revoked_members")
        ),
        "{err:?}"
    );
    assert!(
        w.root
            .store
            .load_group_book()
            .unwrap()
            .unstored_signed_seq_v2(&w.gid)
            .is_none()
    );

    // The stored manifest still works for unrevoked members while blocking the revoked one.
    let pool_root = w.open(&w.root);
    let pool_buddy = w.open(&w.buddy);
    let mut rx = serve(
        w.root.listener.take().unwrap(),
        Door::Pool(pool_root.clone()),
    );
    pool_buddy.send(&w.root.id(), b"still works").await.unwrap();
    assert!(verdict(&mut rx, "buddy").await.is_ok());
    assert!(
        pool_root
            .got(&w.buddy.id(), b"still works", Duration::from_secs(5))
            .await
    );
    assert!(matches!(
        pool_root.authorize(&w.old.id(), &format!("group.recv:{}", w.gid)),
        Err(RuntimeError::Core(CoreError::GroupMemberRevoked(_)))
    ));
    pool_root.close();
    pool_buddy.close();

    // Removing the revoked member and re-signing without it succeeds, and renew works again.
    let new_key = [0x7A; 32];
    let Body::V2(without) = w.remove(&listed, &w.old.id(), &new_key) else {
        unreachable!()
    };
    let s1 = group_v2_prepare_and_sign_manifest(&w.root.store, &without, &w.root.identity, &[], t)
        .unwrap();
    let s2 =
        group_v2_prepare_and_sign_manifest(&w.buddy.store, &without, &w.buddy.identity, &[], t)
            .unwrap();
    let updated = Manifest::V2(assemble_quorum_manifest(without, vec![s1, s2]).unwrap());
    w.install(&w.root, &updated, new_key);
    assert!(matches!(
        group_v2_renew(&w.root.store, &w.root.identity, &w.gid, 3600, false, t),
        Ok(GroupV2Renewal::Proposal(_))
    ));
}
