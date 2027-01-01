# Tendril Conformance Specification v1

Status: **Normative (v1)**

A core library, language binding, or independent protocol implementation conforms to Tendril v1 only when it passes all three conformance layers below.

---

## 1. Conformance Layers

| Layer | Purpose | Verification Artifact |
|---|---|---|
| **1. Canonical Vectors** | Byte-for-byte agreement on hashes, KDF, signatures, canonical JSON, and Noise transcripts | `spec/vectors/*.json` |
| **2. Live Transcript Interop** | Cross-language handshakes, pairing, grants, rekey, rotation, and revocation against a reference peer | `tendril-conformance-peer` (Phase 2-3) |
| **3. Adversarial Fault Injection** | Clean fail-closed termination with zero panics under malformed or malicious inputs | Adversarial test suite (Phase 1+) |

---

## 2. Canonical Vector Files (`spec/vectors/`)

Every vector file is generated deterministically from real cryptographic primitives (`cargo run -p tendril-core --example gen_vectors`; `groups.json` uses `--example gen_group_vectors`, `groups_v2.json` uses `--example gen_group_v2_vectors`, `meeting.json` uses `--example gen_meeting_vectors`) and verified independently by both Rust (`crates/tendril-core/tests/vectors.rs`) and Go (the suite in `spec/vectors/verify_go/*_test.go`).

| File | Contents & Negative Cases |
|---|---|
| `fingerprints.json` | Static pubkeys -> `device_id`, `host_fingerprint`, `device_fingerprint`; post-`msg2` `h` -> `pairing_sas` |
| `pairing_mac.json` | 3-group remote (`TND-XXXX-XXXX-XXXX`) and 2-group LAN (`TND-XXXX-XXXX`) codes, normalized forms, `argon2id` keys, and `code_mac` values; `key_proof`: signing key claim bytes (`"tendril-pair-key-v1\0"`), deterministic hybrid `enroll_proof`, and the keyed human `PairClaim` (a proof over another `h` MUST fail) |
| `rotation.json` | Sequential dual-signed hybrid `RotationRecord` links (`seq = 1`, `seq = 2`), exact 4031-byte `"tendril-rot-v1\0"` (`sig`) and 4040-byte `"tendril-rotation-new-v1\0"` (`new_sig`) raw signed payloads, plus a conflicting `seq = 2` fork vector that MUST trigger revocation |
| `grants.json` | Unsorted input grant -> exact RFC 8785 JCS canonical bytes + hybrid Ed25519 / ML-DSA-65 signature; valid delegated child grant; invalid widened-scope child grant that MUST fail; signed `RevocationList` |
| `handshake.json` | Deterministic `intent = pair` and `intent = session` `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` transcripts (`preamble`, `msg1` [1216 B], `msg2` carrying `HostHello.signing_pub` and channel-bound `HostHello.key_proof` under `"tendril-host-key-proof-v1\0"`, post-`msg2` `h`, `pairing_sas`, `code_mac`, `msg3`, final hash, encrypted `DATA`, encrypted `REKEY`, and post-rekey encrypted `DATA`); `session_refusal_v1` (Section 4.1) |
| `groups.json` | `group_id` derivation, six-manifest chain (root-signed and co-admin-signed with `admin_grant`) with exact JCS signed bytes and hybrid signatures, rejections (scope escape, cross-group capability, rollback, revoked re-add, co-admin removing the root, wire downgrade, 33 members, oversize, `group_id` mismatch, expiry, tampering), forged co-admin with a swapped key, bare admin grant, `seq = 2^53`, sequence jump, removal without revocation, co-admin rewriting the root entry, `%` and `\` in capability resources, and explicit `null` optionals, `pair_bootstrap` and `group_mailbox` HKDF outputs, the 60-byte `0x0B` frame, and `SessionHello.groups` |
| `groups_v2.json` | Multi-root quorum groups v2 canonical vectors with globally unique `GV2-*` IDs (`spec/groups-v2.md` Section 10): `GV2-GEN-*` (`GenesisAnchor` RFC 8785 JCS, `genesis_hash`, `group_id`, `salt` isolation), `GV2-MAN-*` (`1-of-1`, `2-of-3`, weighted `votes = 2`, and `min_wire_version: 1` manifests with hybrid Ed25519 + ML-DSA-65 signatures), `GV2-EPOCH-*` (`1-of-1 -> 2-of-3 -> 3-of-5`, root eviction and replacement, expired intermediate `EpochBatch` staging, `tip` skipping `> 65_536` `seq`, checkpoint onboarding with `checkpoint_signing_pubs`, and R12 `ProposalValidation` overlap math), `GV2-REC-*` (`RecoveryAnchor` commitment and `GroupRecoveryV2` domain-separated execution), `GV2-GRANT-*`, `GV2-CRL-*`, and `GV2-SYNC-*` (`QuorumGrant`, `QuorumRevocationList`, and `GroupSyncSummary`), `GV2-KDF-*` (`edge_bootstrap`, `group_edge_mailbox`, `rendezvous_key_hash`, `edge_bootstrap_hash`, and raw 60-byte `0x0F` frame), and 50 `GV2-NEG-*` negative rejections (including expiry, over-validity, `roots = 10` and `sigs = 19` count bounds, tampered manifest/recovery/grant/CRL signatures, `GroupWireDowngrade`, `GroupVersionDowngrade`, current-epoch `1-of-3` grant sub-quorum, `GroupMemberRevoked`, and CRL `GroupSeqRollback`/`GroupManifestFork`), plus dynamic test-time oversize byte and count checks (`> max_manifest_len`, `> max_quorum_grant_len`, `> max_quorum_crl_len`, `members = 257`, `revoked = 1025`, and `batch = 17`), verified independently in Rust and Go. Deferred Section 10 categories not encoded in `groups_v2.json` (tracked in follow-up slices and unit/integration tests): wire/runtime `SessionHello` validation and negotiation, `0x0E`/`0x0F` framing/chunking/reassembly/pacing, `authorize_group_v2`, stateful R12 `prepare_manifest_share` and `GroupEquivocation`, the Section 6.5 cascading revocation/promotion/demotion sweep, and duplicate JSON map key rejection (enforced in Rust via `deserialize_unique_string_map`, not enforced by Go's stdlib `encoding/json` decoder in `spec/vectors/verify_go`) |
| `wire_v2.json` | Wire v2 preambles, blinded `/v2/relay` epoch tokens, relay admission, pseudonymous reconnect (`8192`-byte `msg2` envelope with `HostHello.key_proof`), and PAKE pairing (`8192`-byte `msg2` payload with `HostHello.key_proof`); `v2_refusal` (`8192`-byte sealed refusal envelope, Section 4.1) |
| `m2m_enrollment.json` | Signed single-use `pair.enroll` token, `HostHello.key_proof` under `"tendril-host-key-proof-v1\0"`, hybrid Ed25519 + ML-DSA-65 channel-binding `enroll_proof` (3373 B), post-`msg2` M2M `PairClaim`, verified `"active"` `PairResponse`, and negative replay / wrong-purpose rejection cases |
| `meeting.json` | Meeting mailbox derivation (`spec/pairing-v1.md` Section 8): `meeting_salt`, Argon2id `meeting_key`, HKDF `mailbox_seed` and Ed25519 `mailbox_pub` for ten cases (base, next epoch, another host, URL input, epoch 0, IPv4, IPv6 and uncompressed IPv6 hosts, an internationalized host as a URL and as its A-label); host registration spans with per-epoch ticket windows and `close_at`, including the top of the `u64` range; client dial plans, including `u64::MAX`; typed-code `rejections` (`pairing_code_invalid`); `host_rejections` (`invalid_pairing_uri`); and a signed `register` meeting ticket (`meeting_ticket`: `jcs`, `signed_bytes_hex`, `sig_hex`). A `ttl` of 0 or above 900 s, or an expiry that overflows the epoch range, MUST be refused |
| `stream.json` | Byte stream `stream/v1` (`spec/wire-v1.md` Section 5.5): frame encodings, payloads every decoder MUST reject, padded lengths at each bucket edge, `SessionHello` cases with the answer of the responder (`stream`, `messages` or `close_1002`), and endpoint transcripts that cover credit, acknowledgement, `FIN`, `RESET` and one case per order or credit violation |

Canonical hybrid PQ verification in `spec/vectors/verify_go` uses Go stdlib `crypto/mlkem` (`crypto/mlkem/mlkemtest`), `github.com/cloudflare/circl/sign/mldsa/mldsa65`, and an independent Go `Noise_XXhfs` implementation sharing zero code with `tendril-core`.

---

## 3. Running Vector Verification

```bash
make vectors/check    # runs Rust vector tests and independent Go vector tests
make check            # full repository gate including vectors/check
```

Any change to wire formats, cryptographic parameters, canonicalization, or domain separators MUST regenerate `spec/vectors/*.json` and pass both the Rust and Go suites in the same commit.

---

## 4. Authenticated Refusal

Authenticated refusal is specified in `spec/wire-v1.md` Sections 3.3 and 5.4, `spec/wire-v2.md` Sections 3.1.3 to 3.1.5 and 5.1, and `spec/pairing-v1.md` Section 5.1.

### 4.1 Vectors

| File | Block | Contents |
|---|---|---|
| `wire_v2.json` | `v2_refusal` | Inputs `reconnect_secret`, `rendezvous_nonce`, `h_pre` and `bucket`; for codes `4001` and `4004`, `refusal_seal_key_hex` and `sealed_refusal_hex`. Negatives that MUST fail: an open under `hello_seal_key` and a hello open under `refusal_seal_key`, `version != 0x01`, non-zero padding, and code `4002` |
| `handshake.json` | `session_refusal_v1` | A deterministic Wire v1 session transcript with a revoked initiator, and the 21-byte encrypted `0x07 CLOSE 4001` frame the responder writes |

The Go verifier (`spec/vectors/verify_go`) derives `refusal_seal_key` independently, opens `sealed_refusal`, checks the padding, and decrypts the Wire v1 `CLOSE` frame.

### 4.2 Required Behaviour

An implementation that sends or receives refusals MUST pass each case below. `REF-nn` identifiers are stable.

| ID | Wire | Case | Expected |
|---|---|---|---|
| `REF-01` | v1 | Revoked, v1-floored initiator with a live notice | Responder writes one 21-byte frame, `CLOSE 4001` with empty text, and emits no `Established`. Initiator reports `Established`, then a close with code `4001` |
| `REF-02` | v1 | Pending initiator, pending notices on | As `REF-01` with code `4004` |
| `REF-03` | v1 | Stranger (no roster entry) | No bytes after `msg2`; the responder's behaviour is unchanged from before refusals |
| `REF-04` | v1 | `active` entry revoked by a stored CRL; then revoked with `notify: false`, an expired notice, and a rate-limited second attempt | `CLOSE 4001` for the first; no bytes after `msg2` for the others |
| `REF-05` | v2 | Revoked initiator with a live notice | Initiator fails with `PeerRefused(Revoked)` at `msg2` and writes no `msg3`. The `msg2` remote static is not the host's static key |
| `REF-06` | v2 | Genuine, decoy and refusal `msg2`, with and without a rotation chain | Identical `msg2` length in each configuration |
| `REF-07` | v2 | Pending initiator holding `v2_secrets` | `PeerRefused(Pending)` at `msg2` |
| `REF-08` | v2 | Refusal-class `msg1` with a stale `ts`, a nonce already in either replay cache, or a full `RefusalReplayCache` | Decoy `msg2`; the refusal limiter is not charged |
| `REF-09` | v2 | Initiator that implements only the `hello_seal_key` open receives a refusal | `HostKeyUnverified` |
| `REF-10` | v2 | Opened refusal with a bad version, `len != 3`, non-zero padding, code `4002`, a length outside `V2_HANDSHAKE_BUCKETS`, or a low-order remote static | `ProtocolViolation`; no `msg3` |
| `REF-11` | v2 | Entry revoked between `msg1` and `msg3`, default padding and padding disabled | Initiator sees a close with code `4001` after `Established`. With padding disabled the frame is a bare `0x07`, not `UnknownInnerFrameType` |
| `REF-15` | v1 | Refused initiator on a TCP stream sends `DATA` right after it reports `Established` | It still receives the close with code `4001`, not a connection reset |
| `REF-16` | both | Two refusal-class attempts by one peer within `10 s` | The first is refused, the second is silent; at most one refusal audit record |
| `REF-19` | v1 | v2-floored `pending` and `revoked` entries connect over `0x01` | `VersionDowngrade`; 0 bytes after `msg2` |
| `REF-20` | v2 | A revoked peer sends `MAX_RENDEZVOUS_REPLAY_ENTRIES + 100` fresh `msg1` | An `active` peer still connects |
| `REF-21` | both | A revoked or pending ordinary peer probes a group listener, then the endpoint's ordinary dispatcher | Decoy or silent drop at the group listener; refusal at the dispatcher |
| `REF-22` | v2 | A revoked entry's refusal secret equals an `active` sibling's secret, in either roster order; a CRL-revoked entry with rendezvous alternates | `Silent` in both orders (identity collision, `spec/wire-v2.md` Section 3.1.3.1); the alternates never yield `Genuine` |
| `REF-23` | v1 | 16 refused peers, then a 17th `active` handshake on an untrusted provider | The `active` handshake is admitted |
| `REF-24` | both | Close codes `4002`, `4003` and `1000` received by an initiator; `4450` received by an initiator; `4001` received by a responder | No refusal for the first three; `Other(4450)`; the responder keeps the raw code |

IDs `REF-12` to `REF-14`, `REF-17` and `REF-18` are reserved for implementation tests (roster storage, secret accessors, runtime candidate racing, C ABI and bindings) that do not define wire behaviour.

---

## 5. Grant Delivery

Grant delivery is specified in `spec/wire-v1.md` Section 5.6 and `spec/grants-v1.md` Section 6. It adds no frame, field or vector. An implementation that delivers or keeps grants MUST pass each case below on Wire v1 and v2. The reference runtime runs them over real connections, with the client's grant read back from disk, in `crates/tendril-runtime/tests/grant_delivery.rs`.

| ID | Case | Expected |
|---|---|---|
| `GRD-01` | A host delivers a grant on an open session | The host authorizes it at once; the client reports the new grant and authorizes it |
| `GRD-02` | The client keeps that grant and connects again without one of its own | The host authorizes it with no new delivery |
| `GRD-03` | The held grant has expired, or the host has rotated its signing key | The session opens with no grant; a new delivery restores access |
| `GRD-04` | A client receives a grant for another subject, from another issuer, or outside its time | Ignored; the previous grant stays and the session carries data |
| `GRD-05` | A host delivers to a peer that is revoked, listed on a `RevocationList`, pending or removed | Refused; no frame is sent |
| `GRD-06` | A grant is replaced by a narrower one, then the earlier one is presented | It still verifies until it expires or its nonce is revoked |
| `GRD-07` | A client presents a grant that fails its check on the host, for example one revoked there only | The session opens and the grant authorizes nothing; the host reports the rejected grant once; a new delivery works |
| `GRD-08` | The active grant expires while the session is open | Both ends drop it and authorize nothing from it; the session carries data |

---

## 6. Forgetting a Host (`forget_host`)

Initiator-side `forget_host` is specified in `spec/pairing-v1.md` Section 5.3. It adds no wire frame or vector. An implementation that exposes `forget_host` MUST satisfy each case below.

| ID | Case | Expected |
|---|---|---|
| `FGT-01` | Forget an `active` initiator host pin holding v2 secrets, routes, route metadata, held grants, and relay hints | Entry is removed; stored CRLs, trust anchors, and other entries stay intact; re-pinning `host_id` with fresh keys succeeds |
| `FGT-02` | Forget a `host_id` that exists only as unconfirmed pending host claim(s) | Claims naming `host_id` are dropped; unknown ids and synthetic `#revoked-*` keys fail `PeerNotFound` |
| `FGT-03` | Forget a host revoked by a verified `RotationForkDetected` (including after rollback-preserving fold) | Refused with `RotationForkDetected { seq }` when `force = false` (entry unchanged); removed when `force = true` |
| `FGT-04` | Forget an inbound peer (including one claiming `kind = "host"`), a two-way same-key entry, a host entry with minted grants, or a manifest-pinned sibling | Refused with `ProtocolViolation` even when `force = true`; entry stays intact |
| `FGT-05` | Two-way pair stored under distinct keys (`dev_*` inbound peer and `host-*` host pin), then forget `host-*` | `host-*` is removed; `dev_*` (including any `revoked` state) stays intact |
| `FGT-06` | Legacy entry without provenance metadata: `active` with `kind = "host"` vs `revoked` without fork sequence or carrying minted grant or refusal notice | Active host pin succeeds; revoked, granted, or noticed legacy entries fail closed |
| `FGT-07` | Store-backed `forget_host(host_id, true)` on a forked or revoked host while peer B is concurrently revoked in memory | `host_id` does not reappear on subsequent `load`, `commit_held_revocations`, or `update`; peer B's revocation is preserved |

---

## 7. Pending `/v2/relay` Supervision and `await_host_confirmation`

Pending `/v2/relay` mailbox supervision and `await_host_confirmation` are specified in `spec/pairing-v1.md` Section 5.1. They add no wire frame or vector. An implementation that exposes them MUST satisfy each case below.

| ID | Case | Expected |
|---|---|---|
| `PND-01` | Start dynamic `/v2/relay` supervisor with `0` peers and valid URL; with invalid URL | Valid URL succeeds and binds mailboxes as peers appear; invalid URL fails immediately |
| `PND-02` | Pair v2 client while `refusal_policy.pending = true`, then dial over `/v2/relay` | Host auto-binds mailbox for the `pending` peer; relay-only client receives `refused_pending` (`4004`) |
| `PND-03` | `pending` entry with `refusal_policy.pending = false`, missing `paired_at`, or `now_unix >= paired_at + 900` | Excluded from dynamic `/v2/relay` supervision; expired listener stops without any roster write |
| `PND-04` | `10` eligible `pending` peers on one relay URL | Exactly the `8` newest (`paired_at` desc, `device_id` asc) are served; older ones are stopped |
| `PND-05` | Promote a supervised `pending` peer to `active` (`pair.confirm`), then revoke it | Promotion keeps the existing mailbox listener running without rebinding; revocation stops it immediately and never serves revoked or CRL-revoked peers |
| `PND-06` | `await_host_confirmation` receives `refused_pending` (or uncommitted wakeable miss), then host runs `pair.confirm` | Retries with jittered `[0.75 * base, base]` delays (`2, 5, 10, 30 s` cap) and returns the established Wire v2 session |
| `PND-07` | `await_host_confirmation` receives `refused_revoked`, `refused` (`4450`), a candidate-level non-pending refusal, a committed error, a security/local error, cancellation, or hits `deadline` | Stops immediately without retrying past the fatal error, cancellation, or deadline |
