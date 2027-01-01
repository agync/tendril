# Tendril Wire Specification v2

Status: **Normative (v2)**

Conventions: `b64url` means unpadded URL-safe base64 (RFC 4648 Section 5, no `=`). `hex` means lowercase hexadecimal unless stated otherwise. All integers on the wire are big-endian (`be`). The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `MAY` are interpreted per RFC 2119.

This specification defines the Tendril v2 Privacy Profile (`WIRE_VERSION_V2 = 0x02`). Wire v1 (`0x01`, `spec/wire-v1.md`) remains frozen and intact for backward compatibility with unupgraded peers.

---

## 1. Cipher Suite, Versioning, and Anti-Downgrade

- Noise pattern (fixed): `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` (`fips203` ML-KEM-768 + X25519 + ChaCha20-Poly1305 + SHA-256).
- Identity signing suite (fixed): Hybrid `Ed25519 (32 B pub / 64 B sig) || ML-DSA-65 (1952 B pub / 3309 B sig)` = `1984`-byte public keys (`SHA-256` pin `32` bytes) and `3373`-byte signatures with ML-DSA-65 context `"tendril-hybrid-v1"`.
- Wire version: `0x02`.
- Outer transport security (TLS, WireGuard, peer-to-peer stream encryption, WSS) is treated as untrusted byte plumbing. Only the inner Noise session authenticates peers and carries authorization.

### 1.1 Anti-Downgrade Invariant (`min_wire_version`)

- Every persisted peer or pinned host record carries `min_wire_version: u8` (validated to `{1, 2}` on deserialization, defaulting to `1` for legacy v1 records).
- Immediately upon recording a peer over `0x02` (`Pending` or `Active`), or when an operator sets `min_wire_version = 2`, the endpoint MUST persist `min_wire_version >= 2` for that peer.
- Decreasing `min_wire_version` below an existing persisted floor MUST be rejected unless the peer entry is explicitly revoked and re-paired out of band.
- If a peer or pinned host has `min_wire_version >= 2`, both initiators and responders MUST fail closed (`VersionDowngrade`) before disclosing `SessionHello`, `PairClaim`, or application data, and before burning any pairing code or enrollment nonce, whenever a connection attempts to negotiate `0x01`.
- Before emitting any v1 preamble or `msg1` to a rostered host, the core initiator MUST check the persisted floor (`session::check_peer_allows_wire_v1`, enforced by `SessionMachine::new_initiator_with_roster`) and fail closed with `VersionDowngrade` when `min_wire_version >= 2`, so no `TND\x01\x01\x00` bytes reveal a downgrade attempt.
- Before initiating v1 pairing against a host, initiator embedders/drivers MUST pass the persisted peer floor (via `Roster::pairing_floor` or `V2PinnedHost`) into `PairingInitiator::new_with_min_wire_version` / `PairingInitiator::new_m2m_with_min_wire_version` so v1 pairing aborts immediately if `min_wire_version >= 2`.
- When initiating an unpinned v1 pairing session, drivers MUST also pass `.with_roster_floors(&roster)` on `PairingInitiator` so that if `HostHello` (`msg2`) matches any persisted peer with `min_wire_version >= 2` (by `static_pub` or `host_id`), the initiator aborts with `VersionDowngrade` before computing `code_mac` or sending `PairClaim` (`msg3`).

---

## 2. Cleartext Preamble and Outer Framing

### 2.1 Preamble (6 bytes, client to server)

Every v2 connection opens with exactly 6 raw bytes sent by the initiator before the first framed message:

```text
offset  bytes  field    value
0       3      magic    ASCII "TND" (0x54 0x4E 0x44)
3       1      version  0x02
4       1      intent   0x01 = session
                        0x02 = pair
5       1      flags    0x00 = standard v2
                        0x01 = FLAG_PAKE_PAIR (allowed ONLY when intent == 0x02)
```

- Responders MUST close the connection immediately (and charge pre-auth rate limits) if `magic != "TND"`, `version` is unsupported, `intent` is not `0x01` or `0x02`, `intent == 0x01 && flags != 0x00`, or `intent == 0x02 && flags` is not `0x00` or `0x01`.
- For standard v2 (`flags == 0x00`), the exact 6 preamble bytes are fed verbatim as the Noise **prologue** on both sides before processing `msg1`.
- For PAKE pairing (`intent == 0x02`, `flags == 0x01`), the Noise prologue is the 38-byte concatenation `preamble (6 B) || pake_context_tag (32 B)` defined in Section 3.2.
- Mutating any preamble byte causes AEAD decryption failure in `msg2` and `msg3`.

### 2.2 Length-Prefixed Framing (both directions, post-preamble)

All bytes after the 6-byte preamble use the same length-prefixed framing as v1:

```text
frame = uint16_be len || body (len bytes)
```

- `len` MUST satisfy `0 <= len <= 65519` (`0xFFEF`).
- Receivers MUST inspect `len` and reject `len > 65519` before allocating a frame buffer.
- Transport readers MUST support resumable partial-frame reads across I/O deadlines.

---

## 3. Noise XXhfs Handshake Modes in v2

### 3.1 Pseudonymous Paired Reconnect (`intent = 0x01`, `flags = 0x00`)

In v1 `Noise_XXhfs`, `msg2` is encrypted only under ephemeral `ee + ekem1`, allowing active scanners to read `HostHello` (`host_id`, `signing_pub`, `rotation`) and the responder's static X25519 key. In v2 paired reconnect, the initiator proves knowledge of a shared 32-byte `reconnect_secret` in `msg1`, and the responder hides both its real static key (on failed probes) and `HostHello` inside a constant-bucket encrypted envelope.

#### 3.1.1 Secret Export and Storage

Upon completing any v2 `Noise_XXhfs` handshake (pairing or session), both sides hold the post-`se` chaining key `ck` (32 B) and final handshake hash `h` (32 B) prior to `Split()`:

```text
exporter_secret  = HKDF-SHA256(ikm = ck, salt = h, info = "tendril-v2-session-export")
reconnect_secret = HKDF-SHA256(ikm = exporter_secret, salt = "tendril-reconnect-v2", info = host_static_pub)
mailbox_secret   = HKDF-SHA256(ikm = exporter_secret, salt = "tendril-mailbox-v2",   info = host_static_pub)
```

- Pairing-derived `mailbox_secret` and `reconnect_secret` MUST be zeroized on drop and MUST NOT appear in debug or audit logs. Deployments that keep long-term identity in a hardware or OS keystore (such as iOS Keychain, Android Keystore, or `StateStore::open_sealed`) MUST persist them in the encrypted-at-rest sealed roster (`rt-roster.sealed`). Headless Unix CLI deployments rely on OS user filesystem custody (`0o700` state directory and `0o600` `identity.json` / `roster.json`), backed by disk encryption or OS keystore integration when hardened storage at rest is required.
- Pairing-derived `reconnect_secret` and `mailbox_secret` are retained across reconnects (preventing `msg3`-drop or concurrent-session secret desynchronization); session-exported secrets are informational/explicit-only and MUST NOT overwrite persisted pairing-derived secrets on normal reconnects.
- On reconnect, reaching `Established` (`msg3` verified against an `Active` peer) raises `min_wire_version = 2` for that peer on both initiator and responder rosters; responders MUST NOT mutate persisted peer state speculatively when emitting `msg2`. When an ordinary persisted `Roster` entry admits a `groups-v2` session (`SessionHello.groups_v2 = [G]`, `spec/groups-v2.md` Section 8.1), ordinary `(reconnect_secret, mailbox_secret)` remain untouched (session exports go exclusively to the group-scoped slot) and `Roster.min_wire_version = 2` is raised strictly post-commit (never on uncommitted or refused sessions).
- **Refusal tombstone:** revoking a peer drops its `v2_secrets`, except that a revocation which records a refusal notice (`spec/pairing-v1.md` Section 5.1) keeps that peer's `reconnect_secret` as the notice's refusal secret until the notice expires, and zeroizes `mailbox_secret` at once. The refusal secret is used only to verify `msg1` and seal a refusal (Sections 3.1.3 and 3.1.5). It never authenticates a session, never serves a `/v2/relay` mailbox, is never exported, and follows the storage and logging rules above. A revocation without a notice, and every expired notice, keeps nothing.
- Revocation checks on reconnect (handshake, `REKEY`, and authorization) MUST match every ingested CRL `revoked_devices` entry that applies to the peer (`spec/pairing-v1.md` Section 5.2) against both the stored roster `device_id` and the canonical `device_id` derived from the peer `static_pub`, so a host-keyed roster entry cannot outlive a CRL that names its derived identifier.

#### 3.1.2 `msg1` Timestamped Rendezvous Proof (56 bytes)

The initiator generates a fresh 16-byte CSPRNG `rendezvous_nonce`, records its current Unix timestamp `ts_unix` (`8 B` big-endian `uint64`), computes the SHA-256 digest of its ML-KEM-768 encapsulation key `ekem_i_hash = SHA-256(e1)`, and places the 56-byte proof into `msg1` payload:

```text
rendezvous_mac = HMAC-SHA256(
    key = reconnect_secret,
    msg = "tendril-v2-rendezvous\0" (22 B)
       || preamble (6 B)
       || e_i_pub (32 B)
       || ekem_i_hash (32 B)
       || rendezvous_nonce (16 B)
       || ts_be8 (8 B)
)

msg1_payload = rendezvous_nonce (16 B) || ts_be8 (8 B) || rendezvous_mac (32 B)
```

Total `msg1` body size is `1216 + 56 = 1272` bytes.

#### 3.1.3 Responder Rendezvous Verification and Indistinguishable Decoy `msg2`

Upon receiving `msg1`, the responder:

1. Checks `|ts_unix - now_unix| <= 300` seconds and checks `RendezvousReplayCache` for `rendezvous_nonce` and spare live capacity. Multi-connection listeners MUST share a single `RendezvousReplayCache` instance across concurrent inbound connections; at capacity (`MAX_RENDEZVOUS_REPLAY_ENTRIES = 4096`), the cache MUST evict only expired entries (`now_unix > ts_unix + 300`) and fail closed (route to decoy) rather than evicting live entries. The `Refusal` class uses its own cache and order (Section 3.1.3.2).
2. Classifies every roster entry and evaluates `rendezvous_mac` across all candidates in constant time without early exit, even if `payload.len() != 56` (Section 3.1.3.1). Entries without a candidate secret run a dummy HMAC.
3. Computes the target handshake bucket `bucket` from `V2_HANDSHAKE_BUCKETS = [4096, 8192, 16384, 32768, 63488]` matching `max(2 + len(host_hello_json) + 16, V2_MSG2_ENVELOPE_LEN)` (where `V2_MSG2_ENVELOPE_LEN = 8192`) for the responder's actual `HostHello` including `key_proof` (`4498` base64url chars) and any active `rotation` chain (unrotated `HostHello` is ~7.2..7.6 KB and fills `8192`; 1 rotation fills `32768`; 2 to 3 rotations fill `63488`). Because every valid `key_proof` has fixed encoded length `4498` bytes, the responder determines `bucket` identically for genuine, decoy, and refusal `msg2` without signing on decoy or refusal paths. The same `bucket` is used for genuine, decoy and refusal `msg2`.

##### 3.1.3.1 Entry Classification

Before or inside the constant-time loop, the responder assigns each entry a class **unconditionally**: whether a stored CRL revokes the entry is evaluated for every entry, never only after its MAC matched. The candidate secrets are the keys the loop puts into the real HMAC for that entry.

| Entry | Candidate secrets | Class on a verified match |
|---|---|---|
| `Active`, no stored CRL revokes it | `v2_secrets.reconnect_secret` | `Genuine` |
| `Active`, no stored CRL revokes it | each in-memory rendezvous alternate | `Genuine` |
| `Active`, revoked by a stored CRL | `v2_secrets.reconnect_secret` | `Refusal(4001)` when revoked notices are enabled (`spec/pairing-v1.md` Section 5.1), else `Silent` |
| `Active`, revoked by a stored CRL | each rendezvous alternate | `Silent` |
| `Pending` holding `v2_secrets` | `v2_secrets.reconnect_secret` | `Refusal(4004)` when pending notices are enabled, else `Silent` |
| `Revoked` holding a live refusal secret (Section 3.1.1) | the refusal secret | `Refusal(4001)` |
| any other entry | none (dummy HMAC) | n/a |

- A manifest-pinned entry (a group sibling pin) and a group rendezvous secret held as a rendezvous alternate never yield a `Refusal` class: where the table gives `Refusal(_)`, they give `Silent`.
- On a listener that is not refusal-enabled (`spec/wire-v1.md` Section 5.4.3), every `Refusal(_)` class becomes `Silent`.
- **Identity collision:** when the verified candidates include a revoked entry (a `Revoked` entry's refusal secret, or a CRL-revoked `Active` entry's `v2_secrets`) and any entry that is not revoked, the same secret authenticates two identities and the result is `Silent`.
- Otherwise, when several candidates verify, the result is the highest class in the strict order `Silent > Refusal(4001) > Genuine > Refusal(4004)`.
- The order of entries in the roster never decides the result. Rendezvous alternates of a CRL-revoked entry are never `Genuine`.
- `Silent` and no match route to the decoy. `Genuine` routes to the genuine path. `Refusal(code)` routes to the refusal path below.
- **Share-link `msg1` candidates (`spec/share-v1.md` Section 4.1):** Stored entries in `roster.shares` (`ShareTable`) are scanned in the same constant-time pass without early exit using each entry's cached `RendezvousMacMidstate` (derived from `share_rendezvous_key`), gating `mac_ok && entry.is_live_at(now_unix)`. Share entries never produce `Refusal`: expired, withdrawn, or unknown shares route silently to the decoy `msg2` path.

##### 3.1.3.2 Replay Caches and Refusal Limiter

The `Refusal` class never inserts into the shared `RendezvousReplayCache`, so `Active` peers keep its full capacity. Refusals use a separate `RefusalReplayCache` of `256` entries with the same `300 s` freshness and eviction rules, shared across the listener's concurrent connections like the main cache. The steps run in order: check, then limiter, then insert.

| Step | `Genuine` | `Refusal(code)` |
|---|---|---|
| a. check | `ts` fresh, `RendezvousReplayCache` can accept the nonce (step 1), and the nonce is not in `RefusalReplayCache` (read-only), so a `msg1` refused while the peer was pending cannot be replayed once after promotion | `ts` fresh, the nonce is in neither `RendezvousReplayCache` nor `RefusalReplayCache`, and `RefusalReplayCache` has spare live capacity. Read-only, so a replay never charges the limiter |
| b. limit | n/a | the refusal limiter allows the peer (`spec/wire-v1.md` Section 5.4.2) |
| c. insert | record `(rendezvous_nonce, ts_unix)` in `RendezvousReplayCache` | record `(rendezvous_nonce, ts_unix)` in `RefusalReplayCache` |
| failure at any step | decoy | decoy |

The decision is made before `msg2` is built.

##### 3.1.3.3 Response Paths

- **When verified, fresh (`<= 300s` skew), and un-replayed (with cache capacity), class `Genuine`:**
  1. Record `(rendezvous_nonce, ts_unix)` in `RendezvousReplayCache`.
  2. Build `Noise_XXhfs` with the responder's real static X25519 private key and process `msg1`.
  3. Right before encrypting `msg2` payload (where `h_pre` is the Noise handshake hash immediately prior to `msg2` payload encryption), sign `HostHello.key_proof` over `"tendril-host-key-proof-v1\0" || h_pre || responder_static_pub` (`spec/wire-v1.md` Section 3.1.1), construct `HostHello` (`proto_version = 2`), pad `uint16_be(len) || host_hello_json || 0x00...` to `bucket - 16`, derive `hello_seal_key = HKDF-SHA256(ikm = reconnect_secret, salt = rendezvous_nonce, info = "tendril-v2-hello-seal")`, and encrypt with `ChaCha20Poly1305(key = hello_seal_key, nonce = 0x00^12, aad = h_pre)`.
- **When verified, class `Refusal(code)`, and steps a to c of Section 3.1.3.2 pass:**
  1. Generate a fresh ephemeral X25519 decoy keypair (`decoy_static`) exactly as on the decoy path. The responder's real static key is never used for a refusal, so a refused peer never learns a rotated host key.
  2. Build `Noise_XXhfs` with `decoy_static`, process `msg1`, and emit `sealed_refusal` (Section 3.1.5) as the `msg2` payload, `bucket` bytes long.
  3. Continue exactly as on the decoy path: keep the half-open slot, wait for `msg3` or the handshake timeout, and reject any `msg3` unconditionally (`HostKeyUnverified`). The responder MUST NOT close early, because an early close would let a passive observer tell a refusal from a decoy on high-latency paths.
- **When missing, malformed, stale (`> 300s` clock skew), replayed, invalid (unauthenticated probe), class `Silent`, or a `Refusal` that failed a step of Section 3.1.3.2:**
  1. Unconditionally generate a fresh ephemeral X25519 decoy keypair (`decoy_static`) so the active probe learns neither `static_pub` nor `device_id`. (When an authentic peer has `> 300s` clock skew, the responder routes to decoy and the initiator surfaces `HostKeyUnverified` upon decrypting or failing to unseal `HostHello`.)
  2. Build `Noise_XXhfs` with `decoy_static`, process `msg1`, and emit `bucket` bytes of fresh CSPRNG data as the `msg2` payload (exact same wire byte length as a genuine `msg2`, even when the host has rotated).
  3. Upon receiving `msg3`, reject the connection unconditionally (`HostKeyUnverified`).

Genuine, refusal and decoy `msg2` have identical length. To anyone without the pair's `reconnect_secret`, a refusal is indistinguishable from a decoy.

#### 3.1.4 Initiator Verification at `msg2` and Padded `msg3`

Before transmitting `msg3`, the initiator:

1. Decrypts `msg2` with `Noise_XXhfs`, recording `h_pre` immediately prior to payload decryption.
2. Derives `hello_seal_key` from `reconnect_secret` and `rendezvous_nonce`, decrypts `sealed_envelope` (`nonce = 0x00^12`, `aad = h_pre`), verifies trailing zero padding in constant time, and parses `HostHello`. When that AEAD open fails, the initiator derives `refusal_seal_key` (Section 3.1.5) and tries to open the same envelope with it:
   - On success, it requires all of: the envelope length is one of `V2_HANDSHAKE_BUCKETS`; the responder static `remote_static` is a valid, non-low-order X25519 public key; the padding is all zero (checked in constant time); and the body has `len == 3`, `version == 0x01`, and a refusal code from `spec/wire-v1.md` Section 5.4.1. It then aborts with `PeerRefused(reason)` **without writing `msg3`**. An opened refusal that fails any of these checks is `ProtocolViolation`, also without writing `msg3`.
   - When both opens fail, the initiator aborts with `HostKeyUnverified` without writing `msg3`.
   An initiator built before Section 3.1.5 fails the `hello_seal_key` open on a refusal and reports `HostKeyUnverified`, as on a decoy.
3. Verifies `proto_version == 2`, `host_id == target_host_id`, `signing_pub`, non-low-order `remote_static`, and `HostHello.key_proof` strictly under `signing_pub` over `"tendril-host-key-proof-v1\0" || h_pre || remote_static` (`spec/wire-v1.md` Section 3.1.1), BEFORE verifying any `rotation` chain or advancing the stored `Roster` pin. If any check fails, the initiator aborts immediately without writing `msg3`.
   When the connect carries a recovery URI or an operator relay key, the initiator also runs the session route checks (`spec/pairing-v1.md` Section 6.5) here, after the rotation chain verifies and before applying the rotation. The relay key check compares the operator `URL#key` (and any URI `rp`) with the Ed25519 component of the authenticated `HostHello.signing_pub`, even when no URI is supplied. A failure aborts without writing `msg3`.
4. Encodes `SessionHello` (which may carry `route_seq`, `spec/wire-v1.md` Section 5.2.2) into a padded `msg3` payload (`uint16_be(len) || session_hello_json || 0x00...`) rounded up to the smallest bucket in `[512, 1024, 2048, 4096, 8192, 16384, 32768, 63488]`.

On `msg3`, the responder MUST verify that `peer_static` matches the exact `RosterEntry` whose `reconnect_secret` authenticated `msg1`, enforce `PeerState::Active`, CRLs, and `SessionHello.device_id == device_id(peer_static)`. It then verifies any presented `Grant`; one that fails counts as no grant and the session opens without it (`spec/grants-v1.md` Section 5.1).

An entry can change state between `msg1` and `msg3`. The responder refuses at `msg3` only when all of these hold: the entry is revoked with a live refusal notice, or `pending` with pending notices enabled (`spec/pairing-v1.md` Section 5.1); the entry is not manifest-pinned; `msg1` was not authenticated by a rendezvous alternate; the listener is refusal-enabled; and the refusal limiter allows. A revocation between `msg1` and `msg3` without a live notice (with `notify: false`, by a CRL ingested without notices, after `clear_refusal_notice`, or by fork detection) is silent. When the conditions hold, the responder seals one `0x07 CLOSE` with the refusal code under the session's padding policy (Section 5.1) and runs the refusal close sequence (`spec/wire-v1.md` Section 5.4.4). Otherwise it drops the connection as before. The initiator has already reported `Established`, so this refusal arrives after establishment, as on Wire v1.

**Share-link sessions (`SessionHello.share_claim`):** When a connection is established from a `tendril://share` link (`spec/share-v1.md` Section 4), `msg2` leaves `HostHello.upgrade` unchanged while the share initiator verifies `HostHello.key_proof`, any `RotationRecord` chain, and the chain-anchored `rs` route signature before writing `msg3`. `SessionHello` carries `share_claim` (mutually exclusive with `grant`, `crl_seq`, `groups`, `route_seq`, `group_v2`, `groups_v2`, and `quorum_grant`, with `upgrade` at most `["stream/v1"]`). Wire v2 responders MUST enforce `hello.share_claim.is_some() == matched_share_sid.is_some()` (`ProtocolViolation`), and Wire v1 responders MUST reject `hello.share_claim.is_some()` (`ProtocolViolation`). Share-admitted sessions never write guest entries into `Roster.entries` and never call `persist_v2_session_secrets_post_establish`.

#### 3.1.5 Sealed Refusal Envelope

A responder refuses a known `Pending` or `Revoked` peer at `msg2` (Section 3.1.3.3) by sealing a refusal under the pair secret in place of the sealed `HostHello`:

```text
refusal_seal_key = HKDF-SHA256(ikm = reconnect_secret, salt = rendezvous_nonce, info = "tendril-v2-refusal-seal")
refusal_body     = version (1 B) = 0x01 || code (2 B uint16_be)
refusal_pt       = uint16_be(3) || refusal_body || 0x00^(bucket - 16 - 5)
sealed_refusal   = ChaCha20Poly1305(key = refusal_seal_key, nonce = 0x00^12, aad = h_pre, pt = refusal_pt)
```

- `reconnect_secret` is the candidate secret that verified `msg1`: the `Pending` entry's `v2_secrets.reconnect_secret`, the CRL-revoked `Active` entry's `v2_secrets.reconnect_secret`, or the `Revoked` entry's refusal secret (Section 3.1.1).
- `code` is a refusal code of `spec/wire-v1.md` Section 5.4.1: `4001` for `Refusal(4001)`, `4004` for `Refusal(4004)`.
- `bucket` is the responder's genuine `HostHello` bucket (Section 3.1.3 step 3), so `sealed_refusal` is exactly `bucket` bytes and the three `msg2` kinds have identical length.
- `h_pre` is the Noise handshake hash immediately before `msg2` payload encryption, as for `hello_seal_key`. The Noise handshake for a refusal uses `decoy_static`, never the real static key.
- An on-path attacker cannot forge or replay a refusal: the key needs the pair secret and is salted with the initiator's fresh `rendezvous_nonce`, and the AEAD binds the transcript through `h_pre`.
- Dynamic `/v2/relay` mailbox supervision for `pending` peers (0-peer startup, `refusal_policy.pending` gate, `8`-mailbox cap, `15`-minute age limit, `pending` to `active` continuity, and immediate stop on revocation) is specified in `spec/pairing-v1.md` Section 5.1.

---

### 3.2 Hybrid PAKE + ML-KEM-768 Pairing (`intent = 0x02`, `flags = 0x01`)

Classic v1 pairing sends `HostHello` in `msg2` before `code_mac` is verified in `msg3`. In v2 PAKE pairing mode, the normalized human pairing code is bound into `msg1` MAC, the Noise prologue, and `HostHello` sealing, hiding `HostHello` and the responder's static key from unauthenticated probers.

#### 3.2.1 Argon2id + HKDF Key Schedule

The initiator generates a fresh 16-byte CSPRNG `channel_salt` and normalizes the pairing code per `spec/pairing-v1.md` Section 3.2 (ASCII uppercase, strip `-`):

```text
master_pake = argon2id(
    password = UTF-8(code_normalized),
    salt     = channel_salt (16 B),
    t        = 2,
    m        = 19456,    // 19 MiB in KiB (enforced minimum in production builds)
    p        = 1,
    keyLen   = 32,
    version  = 0x13      // Argon2 v1.3
)

pake_prologue_key = HKDF-SHA256(ikm = master_pake, salt = channel_salt, info = "tendril-v2-pake-prologue")
pake_init_key     = HKDF-SHA256(ikm = master_pake, salt = channel_salt, info = "tendril-v2-pake-init-key")
pake_hello_key    = HKDF-SHA256(ikm = master_pake, salt = channel_salt, info = "tendril-v2-pake-hello")
pake_confirm_key  = HKDF-SHA256(ikm = master_pake, salt = channel_salt, info = "tendril-v2-pake-confirm")
pake_context_tag  = HKDF-SHA256(ikm = pake_prologue_key, salt = channel_salt, info = "tendril-v2-pake-context")
```

**Offline Dictionary Resistance Note:** Because a legitimate `msg1` carries `init_mac` and a legitimate `msg2` carries `resp_confirm_mac`, a passive observer of a legitimate `msg1+msg2` exchange can test pairing code guesses offline at the cost of one `Argon2id(19 MiB, t=2, p=1)` evaluation per guess. For `Remote3Group` (`31^12 ~= 2^59.4` codes), offline brute force is infeasible; for shorter `Lan2Group` (`31^8 ~= 2^39.6` codes), deployments MUST restrict `Lan2Group` codes strictly to trusted local networks and SHOULD use `Remote3Group` on untrusted networks. Runtime embedders MUST bound concurrent Argon2id derivations to prevent memory/CPU DoS.

#### 3.2.2 Handshake Binding

1. **Prologue:** Validated handshakes initialize `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` with the 38-byte prologue `preamble (6 B) || pake_context_tag (32 B)`.
2. **`msg1` (Initiator -> Responder, 48-byte payload):** Carries `channel_salt (16 B) || init_mac (32 B)` (`msg1` total = `1216 + 48 = 1264` bytes), where:
   - `init_mac = HMAC-SHA256(pake_init_key, "tendril-v2-pake-msg1\0" || preamble (6 B) || e_i_pub (32 B) || SHA-256(e1) (32 B) || channel_salt (16 B))`.
3. **`msg2` (Responder -> Initiator):** Responder extracts `channel_salt` and `init_mac`, checks its bounded `(channel_salt, init_mac)` replay cache, and computes target bucket `bucket` from `V2_HANDSHAKE_BUCKETS = [4096, 8192, 16384, 32768, 63488]` for `max(2 + len(host_hello_json) + 16 + 32, V2_MSG2_ENVELOPE_LEN)` (`V2_MSG2_ENVELOPE_LEN = 8192`, sized for `HostHello` with `key_proof` and any active `rotation` chain):
   - Responder evaluates `init_mac` in constant time across all live codes usable on the responder's path without early return (a `Lan2Group` code is never a candidate on a `Remote` path unless the operator explicitly allows it, so it can neither match nor be probed there), and pads `Argon2id` work on `msg1` up to at least `V2_PAKE_FIXED_ARGON2_PASSES` (`4`) passes using fresh 32-byte CSPRNG dummy secrets and `channel_salt` so response timing does not leak the number of open pairing codes (`0`, `1`, `2`, `3`).
   - **If no live code matched `init_mac`, or `(channel_salt, init_mac)` was already replayed, or the replay cache is full:** Responder builds `Noise_XXhfs` with a fresh ephemeral decoy X25519 static keypair and fresh 32-byte CSPRNG `decoy_tag` prologue, emits `bucket` bytes of CSPRNG decoy `msg2` payload (same `V2_HANDSHAKE_BUCKETS` length as a real PAKE `HostHello` `msg2` including `key_proof` and the `32`-byte `resp_confirm_mac` overhead), does NOT charge any live pairing code, and rejects `msg3` (`PairingAuthFailed`).
   - **If a live code matched `init_mac` and `(channel_salt, init_mac)` is recorded in the bounded replay cache:** Responder builds `Noise_XXhfs` with its real static key and `preamble || pake_context_tag` prologue, reads `msg1`, and right before encrypting `msg2` payload reads `h_pre`:
     - Signs `HostHello.key_proof` over `"tendril-host-key-proof-v1\0" || h_pre || responder_static_pub` (`spec/wire-v1.md` Section 3.1.1) and encodes `host_hello_json` (`proto_version == 2`).
     - `sealed_host_hello = ChaCha20Poly1305(key = pake_hello_key, nonce = 0x00^12, aad = h_pre, pt = host_hello_json)`.
     - `resp_confirm_mac = HMAC-SHA256(pake_confirm_key, "tendril-v2-pake-resp\0" || h_pre || sealed_host_hello)` (`32` B).
     - `msg2` payload = `uint16_be(len(sealed_host_hello)) || sealed_host_hello || resp_confirm_mac (32 B) || 0x00...` padded to `bucket`.
   Initiator verifies Noise AEAD, constant-time zero padding, and `resp_confirm_mac`, unseals `HostHello`, verifies `proto_version == 2`, validates `host_id` and `signing_pub`, verifies `HostHello.key_proof` strictly under `signing_pub` over `"tendril-host-key-proof-v1\0" || h_pre || remote_static` BEFORE verifying any `PinnedHost`, and computes `pairing_sas(post_msg2_hash)`. On any failure, initiator aborts before emitting `msg3` (`PairingAuthFailed` on AEAD/MAC/padding failure; `Json`/`ProtocolViolation`/`InvalidSignature` on malformed or invalid `HostHello.key_proof`; `HostKeyUnverified` on pin mismatch). An initiator pairing from a multi-route URI, or from an explicit operator `/v1/relay` endpoint with `#key` and no URI, then runs the relay key check (`rp` or operator `URL#key`), and for a URI the `rs` check, of `spec/pairing-v1.md` Sections 6.4 and 6.5 and computes `init_confirm_mac` only when it commits (Section 3.2.3). An initiator pairing over a meeting mailbox (`spec/pairing-v1.md` Section 8) has no URI and no relay key, runs neither the relay key nor the `rs` check, and records the host as an unconfirmed claim with `sas_required`.
4. **`msg3` (Initiator -> Responder):** Initiator encodes `PairClaim` JSON (`code_mac` omitted; `signing_pub` and `enroll_proof` set per `pairing-v1.md` Section 4.1 with `h = post_msg2_hash`) and computes:
   - `init_confirm_mac = HMAC-SHA256(pake_confirm_key, "tendril-v2-pake-init\0" || post_msg2_hash || claim_json)` (`32` B).
   - `msg3` payload = `init_confirm_mac (32 B) || uint16_be(len(claim_json)) || claim_json || 0x00...` padded to the smallest `V2_HANDSHAKE_BUCKETS` size that fits `32 + 2 + len(claim_json)`, so `msg3` length does not reveal the `PairClaim` size.
   Responder verifies Noise AEAD, a bucket-sized payload, constant-time zero padding, and `init_confirm_mac` over `claim_json` in constant time, rejecting invalid `msg3` (`PairingAuthFailed`) without charging or burning live pairing codes (replaying a captured `msg1` hits the `(channel_salt, init_mac)` replay cache and is routed to the decoy path).
   **Size note:** a keyless claim pads to the `4096` bucket and a keyed claim (about 7.2 KB) to `8192`.
5. **Completion:** Responder rejects a claim carrying exactly one of `signing_pub` and `enroll_proof` (`protocol_error`), burns the matched pairing code, verifies the signing key claim when present (`pairing-v1.md` Section 4.1; failures keep the code burned and the roster unchanged), records the peer per the `pairing-v1.md` Section 4.1 recording rules (a new entry, or an `active` entry the claim adds a key to, becomes `Pending`; any other accepted claim keeps the entry's state) with `min_wire_version = 2` and exported `(reconnect_secret, mailbox_secret)` persisted immediately, and sends the encrypted `PairResponse` over transport mode before closing. Every `PairResponse` (`Success` and `Error`) is encoded as `uint16_be(len(json)) || json || 0x00...` padded to the smallest `V2_HANDSHAKE_BUCKETS` size (`[4096, 8192, 16384, 32768, 63488]`, minimum `4096`), so success (which embeds the hybrid `host_signing_pub`) and failure responses have identical wire length; the initiator rejects a response whose length is not a bucket or whose padding is non-zero. The responder holds at most `MAX_LIVE_PAIRING_CODES = 4` concurrently live pairing codes (`CoreError::ProtocolViolation` when `>= 4` unexpired codes exist), preserving the constant-time 4-pass Argon2id padding envelope.

#### 3.2.3 Multi-Rung Initiators

A pairing URI can list several endpoint hints (`spec/pairing-v1.md` Section 6). Every rung that receives `msg1` receives `channel_salt` and `init_mac`, from which a code guess can be tested offline at one `Argon2id` evaluation per guess (the note in Section 3.2.1). A v2 PAKE initiator therefore:

1. MUST try rungs **one at a time**, in provider order, never in parallel, so the oracle reaches only rungs reached after earlier ones failed. Each rung uses a fresh `channel_salt` and a fresh ephemeral key. The default per-rung budget is `2,000 ms` for `Local`, `Direct` and `Overlay` rungs and `4,000 ms` for `P2p`, `Relay` and `Broker` rungs, covering transport, `msg1` and `msg2`. The budget excludes the initiator's `Argon2id` time, which is added on top.
2. MUST advance to the next rung on any failure before commit (dial, timeout, decoy `msg2`, pin mismatch, `rp` mismatch), except an `Invalid` route statement (`spec/pairing-v1.md` Section 6.5), which ends the attempt.
3. MUST NOT write `msg3` before `msg2` verifies and the `rp` and `rs` checks pass. It writes `msg3` on at most one rung, built from that rung's `h_post`. After that write begins, every outcome ends the attempt and no other rung is dialed (`spec/pairing-v1.md` Section 6.6).
4. MUST classify the effective code first and write `msg1` only on a path its kind allows: a malformed code fails with zero dials, and a `Lan2Group` code is sent only on `Lan`-class paths (`spec/pairing-v1.md` Section 6.3).
5. MUST NOT dial `/v2/relay` hints during pairing. `/v1/relay` hints are dialed with `rp`, and PAKE pairing runs over the identity mailbox or a meeting mailbox (`spec/pairing-v1.md` Section 8). A meeting dial carries no `init_frame`, and at most one meeting stream per attempt receives `msg1`.
6. Applies the embedder's bound on concurrent `Argon2id` derivations (Section 3.2.1) across rungs and attempts alike: a cancelled attempt keeps its slot until its derivation finishes.

---

## 4. Signed Key Rotation (`RotationRecord`)

`RotationRecord` format, exact 4031-byte outgoing signing input (`"tendril-rot-v1\0"` for `sig`), exact 4040-byte incoming proof-of-possession signing input (`"tendril-rotation-new-v1\0"` for `new_sig`), single-frame 3-record wire bound, and fork-detection rules are identical to `spec/wire-v1.md` Section 4.

---

## 5. Bucketed Inner Transport Envelope and Cover Traffic

Inside Noise transport mode, each outer AEAD frame decrypts to a plaintext payload of `1..=65503` bytes (`MAX_TRANSPORT_PLAINTEXT = 65503`).

An endpoint that sends from more than one task MUST write frames in the order in which it sealed them.

### 5.1 Inner Frame Types

| `frame_type` | Name | Availability | Payload Layout | Semantics |
|---|---|---|---|---|
| `0x01`..`0x07` | v1 types | v1 and optional v2 rx | See `spec/wire-v1.md` Section 5 | Legacy unpadded frames; the v2 legacy receive path accepts only this range, so a bare `0x0A..=0x0F` on v2 is `UnknownInnerFrameType` under every padding policy, including a disabled one |
| `0x08` | `PADDING` | v2 only | `0..(MAX_TRANSPORT_PLAINTEXT - 1)` zero bytes (`0x00`) | Pure cover traffic; silently discarded after AEAD decrypt and nonce advance |
| `0x09` | `PADDED` | v2 only | `inner_type (1 B) || real_len (2 B uint16_be) || real_payload || zero_padding` | Length-hidden envelope enclosing one inner frame of type `0x01..=0x03`, `0x05..=0x07`, `0x0A..=0x0F`, or `0x04` via `seal_rekey()` |
| `0x0A` | `GROUP_MANIFEST` | v1 and v2 | Compact JSON `GroupManifest`, `<= 32768 B` | Group manifest push or gossip (`spec/groups-v1.md`); sealed inside `0x09 PADDED` on v2 sessions |
| `0x0B` | `GROUP_RENDEZVOUS` | v1 and v2 | Exactly `60 B` (`group_id || seq || key`) | Group rendezvous key delivery (`spec/groups-v1.md` Section 7); sealed inside `0x09 PADDED` on v2 sessions |
| `0x0C` | `ROUTE_SET` | v1 and v2 | `route_set_body \|\| sig`, `3455..=5003 B` (`spec/wire-v1.md` Section 5.2) | Host-signed route announcement, responder to initiator only; sealed inside `0x09 PADDED` on v2 sessions. A v2 session with padding disabled neither sends nor receives it |
| `0x0D` | `PATH_UPGRADE` | v1 and v2 | Compact UTF-8 JSON `PathUpgradeMsg`, `<= 16384 B` (`spec/wire-v1.md` Section 5.3) | In-band direct path upgrade signaling; sealed inside `0x09 PADDED` on v2 sessions. A v2 session with padding disabled omits both `HostHello.upgrade` and `SessionHello.upgrade` and neither sends nor accepts `0x0D` |
| `0x0E` | `GROUP_BUNDLE` | v1 and v2 | `bundle_id (4 B) \|\| kind (1 B) \|\| total_len (4 B) \|\| chunk_idx (2 B) \|\| total_chunks (2 B) \|\| chunk_bytes`, `<= MAX_APP_DATA_LEN` (`spec/groups-v2.md` Section 7.2) | Chunked groups-v2 artifact transfer (`GroupManifestV2`, `EpochBatch`, `QuorumRevocationList`, `QuorumGrant`, `GroupSyncSummary`); sealed inside `0x09 PADDED` on v2 sessions. A v2 session with padding disabled omits `SessionHello` groups-v2 opt-in and neither sends nor receives `0x0E` |
| `0x0F` | `GROUP_EDGE_BOOTSTRAP` | v1 and v2 | Exactly `60 B` (`group_id \|\| rv_seq \|\| edge_bootstrap`) (`spec/groups-v2.md` Section 7.2) | Groups-v2 edge bootstrap secret delivery, zeroized in memory and redacted in `Debug`; sealed inside `0x09 PADDED` on v2 sessions. A v2 session with padding disabled neither sends nor receives `0x0F` |

`0x07 CLOSE` reason codes, including refusal codes, follow the registry of `spec/wire-v1.md` Section 5.4.1. A responder that refuses at `msg3` time (Section 3.1.4) seals the refusal `0x07 CLOSE` through the session's own padding policy: inside `0x09 PADDED` at the smallest configured bucket when padding is enabled, or as a bare `0x07` when padding is disabled, because a session with padding disabled rejects `0x09`.

`0x02 GRANT` follows the direction and receive rules of `spec/wire-v1.md` Section 5.6, sealed inside `0x09 PADDED` like any other frame.

Receivers MUST reject `0x08` and `0x09` on v1 (`0x01`) sessions (`UnknownInnerFrameType`). Direct application `seal()` calls MUST reject `0x04 REKEY`, `0x08 PADDING`, and `0x09 PADDED` (callers use `seal_rekey()` and `seal_dummy_cover()`). Bare unpadded `0x0A..=0x0F` frames on v2 are rejected (`UnknownInnerFrameType`).

**Share-link transport restrictions (`spec/share-v1.md` Section 5.1):** On any session admitted via `SessionHello.share_claim`, both responder and initiator enforce a bilateral frame gate rejecting `0x02 GRANT`, `0x03 REVOCATION`, and `0x0A..=0x0F` both inbound and outbound (`ProtocolViolation`), and `deliver_grant` fails closed (`ProtocolViolation`). Only `0x01 DATA` (or negotiated `stream/v1`), `0x04 REKEY`, `0x05 PING`, `0x06 PONG`, `0x07 CLOSE`, `0x08 PADDING`, and `0x09 PADDED` enclosing those allowed inner frames are permitted.

### 5.2 Standard Padding Buckets and Validation

Standard bucket sizes for total inner plaintext length (before adding the 16-byte ChaCha20-Poly1305 AEAD tag):

```text
[256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65503]
```

- When sealing an inner frame of type `kind in 0x01..=0x07` or `0x0A..=0x0F` with `real_payload`:
  - `real_payload.len()` MUST satisfy `real_payload.len() <= 65499` (`MAX_TRANSPORT_PLAINTEXT - 4`). Oversized or invalid payloads MUST fail closed BEFORE advancing the TX cipher state, calling `seal_rekey()`, or incrementing TX nonces.
  - Select the smallest bucket `B >= 4 + real_payload.len()`.
  - Emit `0x09 || (kind as u8) || uint16_be(real_payload.len()) || real_payload || 0x00^(B - 4 - real_payload.len())`.
- When receiving `0x09` `PADDED`:
  - Require `plaintext.len() >= 4`.
  - Require `inner_type` is in `0x01..=0x07` or `0x0A..=0x0F` (nested `0x08` or `0x09` MUST be rejected).
  - Require `real_len <= plaintext.len() - 4`.
  - Verify every trailing padding byte in `plaintext[4 + real_len..]` equals `0x00` in constant time (`subtle::ConstantTimeEq`); reject any non-zero padding byte (`InvalidInnerFramePayload`).
  - Validate per-type inner payload rules (e.g., `REKEY` empty, `PING`/`PONG` 8 bytes, `CLOSE >= 2` bytes, `GROUP_MANIFEST <= 32768` bytes, `GROUP_RENDEZVOUS` exactly 60 bytes, `ROUTE_SET` per the receive-check order of `spec/wire-v1.md` Section 5.2.3, `PATH_UPGRADE` `<= 16384` bytes per `spec/wire-v1.md` Section 5.3, and `GROUP_BUNDLE` / `GROUP_EDGE_BOOTSTRAP` generic `<= MAX_APP_DATA_LEN` ceiling before negotiation gating per `spec/groups-v2.md` Sections 7.2 and 7.3).
- When receiving `0x08` `PADDING` (dummy cover frame):
  - Verify every byte in `plaintext[1..]` equals `0x00` in constant time; reject any non-zero byte.
  - Advance the Noise RX nonce as normal for AEAD decryption and discard the frame without emitting application data.

### 5.3 Byte Stream (`stream/v1`)

`spec/wire-v1.md` Section 5.5 applies unchanged. Each stream frame is a `0x01 DATA` payload sealed inside `0x09 PADDED`, so an `ACK` or a one-byte write costs the smallest bucket that fits. A `BYTES` frame carries at most `32763` data bytes: `4 + 1 + 32763` fills the `32768` bucket. A custom padding policy with a smaller largest bucket `B` limits it to `B - 5`; a `B` below `13` cannot carry an `ACK`, so no stream is possible. A session with padding disabled negotiates no upgrade capability and therefore no stream.

---

## 6. Jittered Keepalive and Rekey Scheduling

To prevent periodic traffic-analysis fingerprints on idle or long-lived flows, v2 sessions replace fixed intervals with CSPRNG-jittered schedules (`ScheduleJitterPolicy`):

- **Keepalive `PING` delay:** Given base `ping_interval_ms` and `ping_jitter_bps` (default `2500` = `+-25%`, `<= 10000`), sample each interval uniformly via unbiased CSPRNG in `[ping_interval_ms - delta, ping_interval_ms + delta]` (clamped to `>= 1` ms).
- **Per-epoch `REKEY` thresholds:** At session start and after each `0x04 REKEY`, sample fresh `RekeyThresholds` uniformly via unbiased CSPRNG inside `[75%..=100%]` of `(rekey_max_frames, rekey_max_age_secs * 1000)` (defaults: `rekey_max_frames = 1_048_576`, `rekey_max_age_secs = 900`, `rekey_min_pct_bps = 7500`; hard safety ceilings: `max_frames <= 2^32` and `max_age_ms <= 7 days`).
- Implementations MUST pre-validate outgoing frames and sample the next epoch's `RekeyThresholds` BEFORE mutating TX cipher keys when triggering `0x04 REKEY`, and MUST re-verify peer status, CRLs, and active grants immediately after incoming `0x04 REKEY` or `0x03 REVOCATION`. A peer that fails closes the session; a grant that fails is dropped and the session continues (`spec/grants-v1.md` Section 5.1).

---

## 7. Ephemeral P2P Identities (`iroh://v2`)

Persistent `iroh://` endpoint IDs (`node_id`) allow public QUIC relays and `Pkarr` DNS directories to correlate a device's sessions across time and networks. Wire v2 replaces static P2P identities for paired and group sessions with pairwise hourly-rotating `iroh://v2` endpoints derived from `mailbox_secret` and disables public discovery lookups.

### 7.1 Sentinel Route Form

- Advertised and stored `iroh://v2` hints take the form `iroh://v2` or `iroh://v2?relay=<url>` (or prefixed with `p2p:`).
- `?addr=` query parameters MUST NOT appear on `iroh://v2` hints. Parsers, validators, and dialers MUST reject any `iroh://v2` hint containing `?addr=`.
- `iroh://v2` is never persisted under `RouteSource::Committed` (`committable` excludes it). Setting `RouteSource::Operator` with `iroh://v2` requires existing `V2PeerSecrets`.

### 7.2 Hourly Epoch Derivation and Overlap

For UNIX timestamp `unix_secs` and pairwise 32-byte `mailbox_secret`:

```text
epoch       = floor(unix_secs / 3600)
offset      = unix_secs mod 3600
epoch_seed  = HKDF-SHA256(ikm = mailbox_secret, salt = uint64_be(epoch), info = "tendril-p2p-v2-ed25519")
endpoint_id = Ed25519_PublicKey(epoch_seed)
```

- Listeners bind the current epoch `E` continuously and bind one adjacent overlap epoch during the `+-300 s` boundary band (`E - 1` when `offset < 300` and `E > 0`; `E + 1` when `offset >= 3300`). Outside that band only `E` is bound.
- When an epoch leaves the `+-300 s` boundary band during normal hourly rotation, the listener stops accepting new connections on the expired epoch and drains it so already-established sessions remain open until closed. Peer revocation, group removal, mailbox secret rotation, and explicit shutdown close both active and draining epoch endpoints immediately.
- Dialers MUST try `E` first, then retry the adjacent overlap epoch if within `+-300 s` of the hour edge and the primary dial fails.
- Dialers MUST bind a fresh ephemeral client `EndpointId` per dial, never reuse client `EndpointId`s across dials, and close the ephemeral endpoint when the stream closes or fails.

### 7.3 Relay Probing, `Pkarr`, and Port Mapping Defaults

- `Pkarr` and DNS address lookup MUST be disabled on all `iroh://v2` listeners and dialers and on ephemeral Day-1 `serve_p2p` listeners.
- `iroh://v2` dialers try authorized `?relay=` URL(s) from the hint that appear in the configured `relay_map` first, then fall back across remaining `relay_map` URLs on miss.
- **Port mapping defaults:** Dialers and mobile listeners (`ios`, `android`) MUST default UPnP/PCP/NAT-PMP `port_mapping` to `false`. Desktop and server listeners keep `port_mapping = true` by default. Explicit `p2p_port_mapping = true` configuration overrides the split default for both listeners and dialers. On desktop and server listeners with `port_mapping = true`, each bound epoch endpoint requests its own mapping, so `2N` boundary overlap listeners refresh or replace UPnP/NAT-PMP/PCP mappings hourly; configure `p2p_port_mapping = false` or `PowerProfile::LowPower` to opt out.

### 7.4 Day-2 Wire v1 Route Suppression

When connecting to an active peer under Wire v2 (`DialWire::V2`), after egress and peer authorization checks pass:

- Stored (`RouteSource::Signed` or `RouteSource::Committed`) v1 `iroh://<id>` candidates are suppressed with `superseded_by_v2_route` whenever at least one authorized `iroh://v2` candidate is present.
- Stored (`RouteSource::Signed` or `RouteSource::Committed`) v1 `/v1/relay` candidates on the exact same canonical origin `(scheme, canonical_host, effective_port)` as a surviving authorized `/v2/relay` candidate are suppressed with `superseded_by_v2_route`. Cross-origin `/v1/relay` candidates are preserved.
- This suppression is fail-closed by design so a failed v2 route does not silently fall back to static v1 identifiers. Stored `RouteSource::Operator` routes, explicit `operator` single-endpoint overrides, and fresh `uri` recovery hints are never suppressed by this rule.

### 7.5 Residual Metadata and Availability Limits

- **Source-IP linkability across epochs:** Rotating `EndpointId`s prevents long-term key correlation at relays, but a relay or passive network observer can still correlate consecutive hourly epochs or reconnection attempts originating from the same stable source IP address unless the device changes network or uses an external network-layer anonymity or VPN transport.
- **Group insider availability disruption:** As with `/v2/relay` mailboxes (`spec/groups-v1.md` Section 8.2), any group member holding the current-`seq` rendezvous key can derive and bind another member's `group_mailbox(member_device_id)` hourly `EndpointId` on a relay, displacing that member's registration and disrupting reachability. This affects availability only: `Noise_XXhfs` authentication and manifest static-key pins prevent impersonation.
