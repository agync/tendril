# Tendril Share Links Specification v1

Status: **Normative (v1)**

Conventions follow `spec/wire-v1.md`, `spec/wire-v2.md`, `spec/pairing-v1.md`, and `spec/grants-v1.md`. `b64url` means unpadded URL-safe base64 (RFC 4648 Section 5, no `=`). `hex_lower` means lowercase hexadecimal. All integers on the wire are big-endian (`be`). The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `MAY` follow RFC 2119.

This specification defines revocable public and scoped share links (`tendril://share`, v1) over Wire v2 (`0x02`, `Intent::Session`). Share links establish end-to-end `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` sessions scoped to host-chosen capabilities without inserting guests into `Roster.entries` and without permanently revoking guest device identities when a share is withdrawn, kicked, or expired.

---

## 1. Limits and Constants

| Constant | Value | Rule |
|---|---|---|
| `MAX_ACTIVE_SHARES` | `64` | Maximum active shares stored in `ShareTable` per endpoint (`CoreError::ShareLimitReached` when full) |
| `MAX_SHARE_URI_LEN` | `1024` | Maximum byte length of an extracted `tendril://share?...` URI |
| `MAX_SHARE_WRAPPER_LEN` | `2048` | Maximum byte length of raw wrapper input (`#...`, `http://...#...`, `https://...#...`) before fragment extraction |
| `SHARE_QR_SOFT_TARGET` | `711` | QR Version 21 ECC-M byte-mode soft target reported via `uri_len` and `qr_version_m` (never triggers hint dropping) |
| `MAX_SHARE_URI_ENDPOINTS` | `6` | Maximum endpoint hints in `ep` |
| `MAX_SHARE_ENDPOINT_HINT_LEN` | `256` | Maximum decoded UTF-8 byte length per endpoint hint |
| `MAX_SHARE_HOST_NAME_LEN` | `64` | Maximum decoded UTF-8 byte length of `host` (`1..=64`, no ASCII control chars) |
| `MAX_SHARE_HOST_ID_LEN` | `256` | Maximum decoded UTF-8 byte length of `id` (`1..=256`, no ASCII control chars, no `#`) |
| `MAX_SHARE_CLAIM_NAME_LEN` | `64` | Maximum UTF-8 byte length of `ShareClaim.name` (`1..=64`, no ASCII control chars) |
| `MAX_CLAIM_DEVICES` | `16` | Maximum `max_devices` value for `Claim` audience (`1..=16`) |
| `DEFAULT_SHARE_MAX_CONCURRENT` | `8` | Default per-share concurrent session cap (`1..=32`) |
| `MAX_SHARE_CONCURRENT` | `32` | Maximum per-share concurrent session cap (`max_concurrent`) |
| `MAX_GUEST_SESSIONS` | `32` | Endpoint-wide concurrent share session cap across all transports |
| `MAX_DEDICATED_P2P_SHARES` | `8` | Maximum active shares assigned `ShareP2pMode::Dedicated` before new P2P shares use `ShareP2pMode::GuestShared` |
| `SHARE_EXPIRY_CLOCK_SKEW_SECS` | `60` | Initiator pre-dial `exp` grace window (`now_unix > exp.saturating_add(60)` fails `ShareExpired`) |
| `SHARE_EXPIRY_SWEEP_SECS` | `5` | Periodic supervisor sweep interval for stopping listeners of expired shares and notifying `PeerCheck` |
| `MAX_ROUTE_SEQ` | `2^53 - 1` | Upper bound for `rq` and `exp` (`1..=2^53-1`) |
| `MAX_DELIVERED_GRANT_LEN` | `32768` | Maximum compact JSON byte length of `ShareClaim.anchor_grant` |
| `V2_MSG2_ENVELOPE_LEN` | `8192` | Minimum Wire v2 `msg2` sealed `HostHello` / decoy envelope (`V2_HANDSHAKE_BUCKETS = [4096, 8192, 16384, 32768, 63488]`) |

---

## 2. Identifiers, Secrets, HKDF Subkeys, and Domain Separation

### 2.1 Identifiers and Secret Custody

- **Share ID (`sid`):** Generated from 8 CSPRNG bytes (`sid_bytes: [u8; 8]`):
  ```text
  sid = "shr_" || hex_lower(sid_bytes)
  ```
  `sid` is always exactly 20 ASCII characters matching `^shr_[0-9a-f]{16}$`. `parse_share_id(sid)` strictly validates this pattern and returns `[u8; 8]` (`CoreError::InvalidShareUri` otherwise).
- **Bearer Share Secret (`sk`):** 32 CSPRNG bytes (`43` unpadded `b64url` characters), held in `Zeroizing<[u8; 32]>`. Implementations MUST redact `sk` in `Debug` output and MUST NEVER return `sk` from `list_shares` or `parse_share_uri_json`.
- **Host-Private Transport Seed (`transport_seed`):** 32 CSPRNG bytes generated independently per share on the host (`Zeroizing<[u8; 32]>`). `transport_seed` MUST NEVER be placed in `ShareUri`, MUST NEVER be derived from `sk`, and MUST NEVER be returned by `list_shares` or any client-visible API. Keeping `transport_seed` host-private prevents link holders from deriving the share's relay mailbox private key or P2P endpoint key and squatting or displacing the host's listeners.

### 2.2 Pure HKDF-SHA256 Subkey Derivations

All four subkeys use RFC 5869 `HKDF-SHA256` with 32-byte output and `salt = sid_bytes` (8 bytes):

```text
share_rendezvous_key = HKDF-SHA256(ikm = sk,             salt = sid_bytes, info = "tendril-share-rv-v1")
share_claim_key      = HKDF-SHA256(ikm = sk,             salt = sid_bytes, info = "tendril-share-claim-v1")
share_relay_seed     = HKDF-SHA256(ikm = transport_seed, salt = sid_bytes, info = "tendril-share-relay-v1-ed25519")
share_p2p_seed       = HKDF-SHA256(ikm = transport_seed, salt = sid_bytes, info = "tendril-share-p2p-v1-ed25519")
```

- `derive_share_rendezvous_key(sk, sid_bytes) -> Zeroizing<[u8; 32]>` derives the 32-byte secret used for Wire v2 `msg1` rendezvous MAC verification and `msg2` `hello_seal_key` derivation.
- `derive_share_claim_key(sk, sid_bytes) -> Zeroizing<[u8; 32]>` derives the 32-byte HMAC key used for `ShareClaim.proof`.
- `derive_share_relay_keypair(transport_seed, sid_bytes)` expands `share_relay_seed` as an RFC 8032 Ed25519 secret seed; its 32-byte verifying key is the share's `/v1/relay` mailbox public key `rp`.
- `derive_share_p2p_seed(transport_seed, sid_bytes) -> Zeroizing<[u8; 32]>` derives the 32-byte Ed25519 seed for `ShareP2pMode::Dedicated` `iroh://` listeners.

### 2.3 Signing and MAC Domains

Three distinct NUL-terminated domain prefixes isolate share link proofs from every other Tendril signing and MAC domain (`spec/pairing-v1.md` Section 6.5):

| Constant | ASCII Bytes | Length | Primitive and Input |
|---|---|---|---|
| `SHARE_ROUTES_DOMAIN` | `"tendril-share-routes-v1\0"` | 24 B | Ed25519 `rs` signature over `SHARE_ROUTES_DOMAIN \|\| uri_bytes_before_rs` |
| `SHARE_CLAIM_MAC_DOMAIN` | `"tendril-share-claim-mac-v1\0"` | 27 B | `HMAC-SHA256(key = share_claim_key, msg = SHARE_CLAIM_MAC_DOMAIN \|\| h_post_msg2 (32 B) \|\| peer_static_pub (32 B) \|\| UTF-8(sid) (20 B))` (`111` B input) |
| `SHARE_KEY_PROOF_DOMAIN` | `"tendril-share-key-v1\0"` | 21 B | Hybrid `Ed25519 \|\| ML-DSA-65` (ML-DSA-65 context `"tendril-hybrid-v1"`, `3373` B sig) over `SHARE_KEY_PROOF_DOMAIN \|\| h_post_msg2 (32 B) \|\| peer_static_pub (32 B) \|\| UTF-8(sid) (20 B)` (`105` B input) |

No existing or share-link domain prefix is a prefix of another. Binding `h_post_msg2`, `peer_static_pub`, and `UTF-8(sid)` into both `ShareClaim.proof` and `ShareClaim.key_proof` prevents cross-session replay, static-key substitution, and cross-share capability splicing.

---

## 3. Canonical `tendril://share` URI Format

### 3.1 Grammar and Strict Parameter Order

```text
tendril://share?v=1&host=<url_encoded_name>&sid=<shr_16hex>&sk=<43char_b64url>&k=<43char_b64url_host_static>&sh=<43char_b64url_host_signing_hash>[&id=<url_encoded_host_id>][&seq=<u64>][&aud=<claim|device|anchor>][&sub=<43char_b64url_32B>][&rp=<43char_b64url_share_mb_pub>][&ep=<csv>][&exp=<u64>]&rq=<u64>&rs=<86char_b64url_ed25519_sig>
```

- **`rq` and `rs` are MANDATORY.** Every `tendril://share` URI MUST end with `&rq=<u64>&rs=<86char_b64url_ed25519_sig>`. Unsigned share URIs MUST fail closed with `CoreError::InvalidShareUri`.
- **Strict canonical parameter order.** Query parameters before `rs` MUST appear strictly in order of the array:
  ```text
  ["v", "host", "sid", "sk", "k", "sh", "id", "seq", "aud", "sub", "rp", "ep", "exp", "rq"]
  ```
  Parsers MUST enforce `idx > prev_idx` on every parameter (which simultaneously rejects out-of-order and duplicate keys), MUST reject unknown parameter names, and MUST require `rq` as the parameter immediately preceding `rs` and `rs` as the final parameter with zero trailing bytes.
- **Canonical percent-encoding.** Builders percent-encode `host`, `id`, and each element of `ep` using uppercase `%XX` for every non-unreserved byte (leaving RFC 3986 unreserved bytes literal). Parsers MUST be handed the exact scanned or extracted URI string without reordering or re-encoding because `rs` covers `uri_bytes_before_rs` verbatim.

### 3.2 Field Validation Rules

| Parameter | Presence | Validation Rule |
|---|---|---|
| `v` | Required | Exact ASCII `"1"` |
| `host` | Required | Decoded UTF-8 length `1..=64` bytes; no ASCII control characters (`0x00..=0x1F`, `0x7F`) |
| `sid` | Required | Exact match `^shr_[0-9a-f]{16}$` (`parse_share_id`) |
| `sk` | Required | `43` strict unpadded `b64url` characters decoding to 32 bytes |
| `k` | Required | `43` strict unpadded `b64url` characters decoding to a valid full-order 32-byte X25519 static public key |
| `sh` | Required | `43` strict unpadded `b64url` characters decoding to the 32-byte `SHA-256` hash of the host's 1984-byte hybrid signing public key |
| `id` | Optional | Decoded UTF-8 length `1..=256` bytes; no ASCII control characters and no `#` |
| `seq` | Optional | Non-empty ASCII decimal `uint64` representing the host's `rotation_seq` corresponding to `(k, sh)` |
| `aud` | Conditional | `Any`: omitted on encode (`aud=any` also accepted on parse when covered by `rs`); `Claim`: `aud=claim`; `Device`: `aud=device`; `Anchor`: `aud=anchor` |
| `sub` | Conditional | Forbidden for `Any` and `Claim`. Required for `Device` (`43` `b64url` chars decoding to a valid full-order 32-byte X25519 `static_pub`) and `Anchor` (`43` `b64url` chars decoding to 32-byte `SHA-256` of a 1984-byte hybrid signing public key) |
| `rp` | Conditional | `43` strict unpadded `b64url` characters decoding to a valid non-weak 32-byte Ed25519 verifying key (`derive_share_relay_keypair` public half). REQUIRED if and only if `ep` contains at least one `/v1/relay` hint; FORBIDDEN otherwise |
| `ep` | Optional | Comma-separated list of `1..=6` percent-encoded hints; each decoded hint `1..=256` UTF-8 bytes, no control chars, no `#`, passing pairing endpoint syntax and blocked-address rules (`spec/pairing-v1.md` Sections 6.2 and 6.8). `/v2/relay`, `iroh://v2` (including `p2p:iroh://v2`), `local:`, and `unix://` hints MUST be rejected (`InvalidShareUri`) |
| `exp` | Optional | Decimal `uint64` in `1..=2^53-1` (no sign, no leading zero); placed after `ep` and before `rq`/`rs` |
| `rq` | Required | Decimal `uint64` in `1..=2^53-1` (no sign, no leading zero); immediately before `rs` |
| `rs` | Required | Final parameter; `86` strict unpadded `b64url` characters decoding to a 64-byte Ed25519 signature over `SHARE_ROUTES_DOMAIN \|\| uri_bytes_before_rs` |

### 3.3 Fragment Wrapper Extraction and Secret-Leak Rejection

Share links MAY be wrapped inside an HTTPS/HTTP landing URL fragment (`https://example.com/open#tendril://share?...`, `http://...#...`) or a bare fragment (`#tendril://share?...`) so browsers never transmit `sk` in HTTP requests or server logs. Parsers MUST enforce:

1. Reject any raw input exceeding `MAX_SHARE_WRAPPER_LEN` (`2,048` bytes) with `InvalidShareUri` before scanning or splitting.
2. If the raw input begins with `#`, `http://`, or `https://` (ASCII case-insensitive):
   - Split on the first `#` byte; if no `#` is present, reject with `InvalidShareUri`.
   - Inspect the prefix before `#` in BOTH raw ASCII-lowercased form AND single-pass percent-decoded ASCII-lowercased form. If `"tendril://share"` or `"sk="` appears in either form before `#`, reject with `InvalidShareUri`.
   - Take the substring strictly after the first `#` as the extracted URI.
3. Require the extracted `tendril://share?...` URI to be `<= MAX_SHARE_URI_LEN` (`1,024` bytes) before splitting query parameters.

### 3.4 Builder Size-Trimming and Pre-Dial Expiry Guard

- **Size-trim loop:** When encoding a signed `ShareUri`, if the signed URI exceeds `1,024` bytes, the builder trims the lowest-ranked endpoint hint and re-signs `rs` until the URI fits `<= 1,024` bytes. Once zero `/v1/relay` hints remain, the builder also drops `rp` and re-signs `rs`. If the caller or host supplied at least `1` hint and `0` hints survive trimming, issuance MUST fail closed with `CoreError::InvalidShareUri`. The `711`-byte QR Version 21 ECC-M budget is reported via `uri_len` and `qr_version_m` and never drops hints.
- **Pre-dial expiry guard:** Before dialing any candidate, `ShareUri::check_not_expired_for_dial(now_unix)` checks `exp`. When `exp.is_some_and(|e| now_unix > e.saturating_add(60))`, the initiator MUST fail locally with `CoreError::ShareExpired` and perform zero dials. The host remains authoritative for exact `not_after` enforcement.

---

## 4. Wire v2 Handshake and `ShareClaim`

Share links operate exclusively on Wire v2 (`0x02`, `intent = 0x01`, `flags = 0x00`, `spec/wire-v2.md` Section 3.1). Wire v1 responders MUST reject any `SessionHello` with `share_claim.is_some()` (`CoreError::ProtocolViolation`).

### 4.1 `msg1` Proof and Constant-Time Scanning

- The initiator computes `share_rendezvous_key = derive_share_rendezvous_key(uri.sk, sid_bytes)` and constructs the standard 56-byte Wire v2 `msg1` rendezvous proof (`spec/wire-v2.md` Section 3.1.2) using `share_rendezvous_key` as the HMAC key, a fresh 16-byte `rendezvous_nonce`, and current `ts_unix`.
- On the responder, each `ShareEntry` caches a precomputed `RendezvousMacMidstate` for `share_rendezvous_key` (rebuilt on deserialize). During `classify_msg1`, the responder MUST evaluate `verify_input` across ALL stored entries in `roster.shares` without early exit, gating each entry with `let ok = mac_ok && entry.is_live_at(now_unix);` (running a constant-time MAC check even for expired shares until swept).
- Share candidates share the endpoint's bounded `RendezvousReplayCache` (`MAX_RENDEZVOUS_REPLAY_ENTRIES = 4096`, `+-300 s` skew) and NEVER yield `Msg1Class::Refusal`. Expired, withdrawn, or unknown shares route silently to the indistinguishable decoy `msg2` path.

### 4.2 `msg2`, `HostHello`, and Chain-Anchored `rs` Verification

- When `msg1` matches a live share entry, the responder uses `V2SessionResponder`'s standard bucketed `msg2` path (`V2_MSG2_ENVELOPE_LEN = 8192`, `V2_HANDSHAKE_BUCKETS = [4096, 8192, 16384, 32768, 63488]`), signing `HostHello.key_proof` (`3,373` bytes over `"tendril-host-key-proof-v1\0" || h_pre || responder_static_pub`), leaving `HostHello.upgrade` identical to paired `msg2`, and sealing `HostHello` under `hello_seal_key = HKDF-SHA256(ikm = share_rendezvous_key, salt = rendezvous_nonce, info = "tendril-v2-hello-seal")`.
- Before writing any `msg3` byte, the share initiator MUST execute these checks in strict order:
  1. Decrypt `msg2` (capturing `h_pre`), unseal `HostHello` under `hello_seal_key` with constant-time zero-padding verification, require `proto_version == 2`, validate `host_id` (and equality with `uri.id` when `uri.id` is present), and validate non-low-order `remote_static` and 1984-byte `HostHello.signing_pub`.
  2. Strictly verify `HostHello.key_proof` under `HostHello.signing_pub` (`spec/wire-v1.md` Section 3.1.1).
  3. Verify host identity against `(uri.k, uri.sh, uri.seq.unwrap_or(0))`: either unrotated (`remote_static == uri.k && SHA-256(HostHello.signing_pub) == uri.sh`) OR a valid contiguous dual-signed `RotationRecord` chain (`sig` + `new_sig`, at most 3 records, `spec/wire-v1.md` Section 4) linking `(uri.k, uri.sh, uri.seq.unwrap_or(0))` to `(remote_static, HostHello.signing_pub)`.
  4. **Chain-anchored `rs` verification:** Extract the Ed25519 issuance key:
     ```text
     issuance_ed25519 = if unrotated {
         HostHello.signing_pub.ed25519
     } else {
         verified_chain[0].prev_signing_pub.ed25519
     }
     ```
     Because step 3 proved `SHA-256(issuance_signing_pub) == uri.sh`, `issuance_ed25519` is cryptographically anchored across host rotations. Strictly verify `uri.rs` under `issuance_ed25519` over `SHARE_ROUTES_DOMAIN || uri_bytes_before_rs`. Failure aborts before `msg3` with `InvalidShareUri`.
     (Note: `uri.rp` is the share's `transport_seed`-derived relay mailbox key, not `HostHello.signing_pub.ed25519`; `rs` authenticates `rp` and `ep` together.)
  5. Intersect `HostHello.upgrade` against local upgrade capabilities restricted to at most `["stream/v1"]` (never negotiating `"webrtc/v1"` or any other upgrade capability on a share session).

### 4.3 `SessionHello.share_claim` and `ShareClaim` JSON Schema

`SessionHello` adds one optional field (`#[serde(default, skip_serializing_if = "Option::is_none")]`):

```jsonc
SessionHello = {
  "device_id": string,
  "grant"?: Grant,
  "crl_seq"?: uint64,
  "groups"?: [{ "group_id": string, "seq": uint64 }],
  "route_seq"?: uint64,
  "upgrade"?: [string],
  "group_v2"?: boolean,
  "groups_v2"?: [GroupSeqV2],
  "quorum_grant"?: QuorumGrant,
  "share_claim"?: ShareClaim
}

ShareClaim = {                          // deny_unknown_fields
  "sid": string,                        // "^shr_[0-9a-f]{16}$"
  "proof": string,                      // b64url 32-byte HMAC-SHA256 under share_claim_key
  "name"?: string,                      // 1..=64 UTF-8 bytes, no ASCII control chars; omitted when absent
  "signing_pub"?: string,               // b64url 1984-byte hybrid Ed25519 || ML-DSA-65 pubkey (Claim or Anchor)
  "key_proof"?: string,                 // b64url 3373-byte hybrid signature under SHARE_KEY_PROOF_DOMAIN (Claim only)
  "anchor_grant"?: Grant                // direct signed Grant (Anchor only)
}
```

**Structural and mutual-exclusion rules:**
- When `SessionHello.share_claim` is present:
  - `grant`, `crl_seq`, `groups`, `route_seq`, `group_v2`, `groups_v2`, and `quorum_grant` MUST all be absent (`None`).
  - `upgrade` MUST be absent or equal to `["stream/v1"]`.
  - `claim.sid` MUST match `^shr_[0-9a-f]{16}$`.
  - `claim.name`, when present, MUST be `1..=64` UTF-8 bytes with no ASCII control characters.
- Wire v2 responders MUST enforce `hello.share_claim.is_some() == matched_share_sid.is_some()` (`CoreError::ProtocolViolation`).
- `msg3` is padded using standard `V2_MSG3_BUCKETS = [512, 1024, 2048, 4096, 8192, 16384, 32768, 63488]` (even a maximal `Anchor` claim carrying a `32 KiB` grant fits inside the `63,488`-byte bucket and `65,519`-byte outer frame limit).

### 4.4 Responder `msg3` Verification Order

When `msg1` matched a live share `matched_sid`, the responder verifies `msg3` in this exact order:

1. **Share liveness, `sid`, and `proof`:** Confirm `matched_sid` is still present and live at `now_unix`, verify `claim.sid == matched_sid`, and verify `claim.proof` in constant time under `share_claim_key` over `SHARE_CLAIM_MAC_DOMAIN || h_post_msg2 (32 B) || peer_static_pub (32 B) || UTF-8(sid) (20 B)`.
2. **Exact per-audience field presence:**
   - `Any` and `Device`: `signing_pub`, `key_proof`, and `anchor_grant` MUST all be `None` (`ProtocolViolation`).
   - `Claim`: `anchor_grant` MUST be `None`. If either `signing_pub` or `key_proof` is `Some`, BOTH MUST be `Some` and `key_proof` MUST verify strictly under `signing_pub` over `SHARE_KEY_PROOF_DOMAIN || h_post_msg2 || peer_static_pub || UTF-8(sid)` (`ProtocolViolation` / `InvalidSignature`).
   - `Anchor`: `signing_pub` and `anchor_grant` MUST both be `Some`, and `key_proof` MUST be `None` (`ProtocolViolation`).
3. **Permanent local revocation precedence:** Check permanent revocations in `Roster` BEFORE audience admission. Fail closed with `CoreError::PeerRevoked` (silent drop, zero refusal frame) if:
   - `matches!(roster.resolve_static(&peer_static), StaticResolution::Revoked(_))`, OR
   - `roster.revokes_device(&device_id(&peer_static), &peer_static, claim_signing.as_ref().map(|k| k.ed25519_bytes()), claim_signing.as_ref().map(|k| &k.sha256_hash()))`.
4. **Audience evaluation:**
   - **`Any`:** Admit.
   - **`Device { static_pub }`:** Compare `peer_static == static_pub` in constant time; fail with `CoreError::HostKeyUnverified` on mismatch.
   - **`Claim { max_devices }` (`1..=16`):**
     a. **Kicked check FIRST:** If any kicked record `d` in `entry.claimed_devices` matches `d.static_pub == peer_static`, `d.device_id == device_id(&peer_static)`, or `claim_signing` sharing identity with `d.signing_pub` (`signing_keys_share_identity`), fail with `CoreError::ShareDeviceKicked`.
     b. **Existing non-kicked match:** If a non-kicked record `d` matches `d.static_pub == peer_static`, require that `claim_signing` (when `Some`) equals `d.signing_pub` (`CoreError::ProtocolViolation` on mismatch) and admit.
     c. **New slot claim:** Otherwise, if `entry.claimed_devices.len() < usize::from(max_devices)` (kicked entries remain in `claimed_devices` and stay counted toward `max_devices`), require `claim_signing` is `Some` (already verified via `key_proof` in step 2) and shares no identity (`signing_keys_share_identity`) with any existing entry in `entry.claimed_devices`. Record a new `ClaimedShareDevice` on `roster.shares` and surface `pending_claimed_device` so the runtime atomically persists it under `store.update_roster` BEFORE returning `Established`. If `entry.claimed_devices.len() >= usize::from(max_devices)`, fail with `CoreError::ShareClaimLimitReached`.
   - **`Anchor { signing_pub_hash }`:**
     a. Decode `anchor_pub = claim.signing_pub` (1984 B) and verify constant-time `SHA-256(anchor_pub) == signing_pub_hash` (`CoreError::HostKeyUnverified` on mismatch).
     b. Direct grant checks: require `grant.delegated_from.is_empty()`, `grant.uses.is_none()`, `grant.machine.is_none()`, `check_delivered_size(&grant)` (`<= 32,768` B), and valid `anchor_id = &grant.issuer` (`anchor_id != "*"`, `1..=256` UTF-8 bytes, no ASCII control chars).
     c. Revoked anchor check: fail with `CoreError::PeerRevoked` if any `Revoked` `TrustAnchor` or `RosterEntry` shares identity with `anchor_pub` (`signing_keys_share_identity`), OR if `roster.crl_revokes_widely(anchor_id)`.
     d. **Foreign-CRL-safe CRL selection:** Select the highest-`seq` `RevocationList` in `roster.crls.values()` for which `verify_crl_signature(list, &anchor_pub).is_ok()`. A CRL signed by a different key under the same `issuer` string MUST NOT be selected.
     e. Verify the grant via `verify_grant_with_chain(&grant, &device_id(&peer_static), anchor_id, now_unix, matching_crl, |id| (id == anchor_id).then(|| anchor_pub.clone()))`, and require `grant.caps` to cover `"share.redeem"` or `format!("share.redeem:{sid}")`.

---

## 5. Bilateral Frame Gate, Capabilities, and Session Authorization

### 5.1 Bilateral Transport Frame Isolation

On any session admitted via `SessionHello.share_claim`, BOTH the responder AND the initiator MUST enforce the same transport frame gate:

- **Allowed inner frames (wrapped in `0x09 PADDED` on Wire v2, plus `0x08 PADDING`):** `0x01 DATA` (or negotiated `stream/v1`), `0x04 REKEY`, `0x05 PING`, `0x06 PONG`, `0x07 CLOSE`.
- **Forbidden inner frames (both inbound and outbound):** `0x02 GRANT`, `0x03 REVOCATION`, `0x0A GROUP_MANIFEST`, `0x0B GROUP_RENDEZVOUS`, `0x0C ROUTE_SET`, `0x0D PATH_UPGRADE`, `0x0E GROUP_BUNDLE`, `0x0F GROUP_EDGE_BOOTSTRAP`. Sending or receiving any forbidden frame MUST fail closed with `CoreError::ProtocolViolation`.
- Calling `deliver_grant` on a share session MUST fail closed with `CoreError::ProtocolViolation`.
- Share sessions automatically inherit `SessionRoute { provider, path_class, upgraded: false }` (`spec/wire-v1.md` Section 5.3).

### 5.2 Disallowed Capabilities and Authorization

- `ShareTable::create_share` MUST reject an empty `caps` list and any capability matching:
  - `session.open` (bare or with resource)
  - `pair.*` (namespace `"pair"`)
  - `roster.*` (namespace `"roster"`)
  - `group.*` (namespace `"group"`)
  - `share.redeem` or `share.redeem:<resource>`
  Violations fail with `CoreError::ShareCapabilityDisallowed`.
- Active share sessions authorize requests through `ShareSessionAuth` on `V2SessionResponder` / `V2TransportCore`: `authorize` and `authorize_path` evaluate `ShareEntry.caps` directly and emit an `AuditEvent` on every decision.
- `check_peer` / `check_admitted` verify that the share still exists in `roster.shares`, satisfies `not_before <= now_unix < not_after`, is not kicked (for `Claim`), and is not permanently revoked by `Roster` or CRLs. When admission fails on an open share session, `inactive_close_code` MUST return `1008` (`policy_violation`), NEVER `4001` or `4004`.

---

## 6. `ShareTable`, `Roster` Tracking, `PeerCheck`, and Runtime Supervision

### 6.1 `Roster` Integration and Revision Tracking

- `Roster` embeds `#[serde(default, skip_serializing_if = "shares_tracked_is_empty")] shares: Tracked<ShareTable>`.
- `StoredRoster` embeds `#[serde(default)] shares: ShareTable`.
- `Roster::revision()` MUST return at least `self.shares.revision()` (`.max(self.shares.revision())`).
- `Roster::admits_as(&other)` MUST include `self.shares.admits_as(&other.shares)`, comparing admission-relevant share fields: `sid`, `not_before`, `not_after`, `audience`, `caps`, and `claimed_devices` (`[static_pub, signing_pub, kicked]`).
- `Roster::adopt_revision(&previous)` MUST invoke `self.shares.adopt_revision(&previous.shares)` so withdrawal or kick revisions are never rewound across roster merges.

### 6.2 `PeerCheck` Expiry and Post-Establish Persistence

- `PeerCheck` stores `expires_at: Option<u64>`, set to `min(share.not_after, anchor_grant.not_after)` (for `Anchor`, when either or both are `Some`) or `share.not_after` (for other audiences).
- Across `check`, `look_at_waiting`, and `check_send`, whenever `expires_at.is_some_and(|exp| now_unix >= exp)`, `PeerCheck` MUST bypass its cached revision/counter fast path and re-evaluate admission so natural share or anchor-grant expiry immediately drops queued unread `AppData` and cuts open message and `ByteStream` sessions with `0x07 CLOSE 1008`.
- `V2SessionDriver::accept` and `GroupHub::admit_ordinary`:
  - MUST skip `persist_v2_session_secrets_post_establish` whenever `matched_share_sid.is_some() || matched_via_group_v2()`.
  - MUST acquire owned `ShareGuestQuota` permits (`max_guest_sessions = 32` endpoint-wide AND `entry.max_concurrent` per `sid`) across ALL transports and hold them on the established `V2SessionDriver` until drop.
  - MUST atomically persist `pending_claimed_device` under `store.update_roster` BEFORE returning the established `V2SessionDriver`.
  - In `GroupHub::admit_ordinary`, share-admitted sessions MUST clear `webrtc_upgrade_handle`, attach `self.store`, and return `InboundSession::OrdinaryV2` without `ordinary_entry` and without calling `set_peer_min_wire_version`.

### 6.3 `ShareHostSupervisor`, `ShareP2pMode`, and `/v1/relay`

- **`ShareP2pMode` (`None` | `Dedicated` | `GuestShared`):** Assigned immutably on `ShareEntry` at creation time:
  - `Dedicated` when P2P is active on the endpoint and the current count of active `Dedicated` shares is `< 8` (uses `derive_share_p2p_seed(transport_seed, sid_bytes)`).
  - `GuestShared` when P2P is active and `>= 8` active `Dedicated` shares exist (uses `ShareTable.guest_p2p_seed: Option<Zeroizing<[u8; 32]>>`, generated on demand, persisted on `ShareTable`, and cleared and zeroized when active `GuestShared` share count drops to `0`).
  - `None` when P2P is inactive.
- **`/v1/relay` supervision:** `ShareHostSupervisor` binds a per-share `RelayListener` using `derive_share_relay_keypair(transport_seed, sid_bytes)` and the endpoint's configured `RelayClientAuth` (open relay, or `register-only` HMAC / wildcard ticket). Host-delegated Section 2.5.1 meeting tickets (`spec/relay-v1.md`) MUST NOT be used for shares. If relay admission fails with `"unauthorized"`, the host omits `/v1/relay` hints and `rp` from the issued `ShareUri` and reports `"relay_share_unauthorized"` in `dropped`.
- **Periodic expiry sweep:** `ShareHostSupervisor` runs a `5 s` sweep that stops relay/P2P listeners for expired shares and calls `note_admission_change()`.

---

## 7. Error Codes and Frozen C ABI Contract

### 7.1 `CoreError` and `TendrilResult` Mapping

| `CoreError` Variant | Stable Machine Code | `TendrilResult` | Numeric Value |
|---|---|---|---|
| `InvalidShareUri` | `"invalid_share_uri"` | `TENDRIL_ERR_INVALID_ARG` | `-1` |
| `ShareCapabilityDisallowed` | `"share_capability_disallowed"` | `TENDRIL_ERR_INVALID_ARG` | `-1` |
| `ShareNotFound` | `"share_not_found"` | `TENDRIL_ERR_NOT_FOUND` | `-2` |
| `ShareLimitReached` | `"share_limit_reached"` | `TENDRIL_ERR_PROTOCOL` | `-6` |
| `ShareExpired` | `"share_expired"` | `TENDRIL_ERR_REFUSED` | `-8` |
| `ShareClaimLimitReached` | `"share_claim_limit_reached"` | `TENDRIL_ERR_REFUSED` | `-8` |
| `ShareDeviceKicked` | `"share_device_kicked"` | `TENDRIL_ERR_REFUSED` | `-8` |

### 7.2 Frozen C ABI (`crates/tendril-ffi/include/tendril.h`)

Six exported C functions expose share links to all thin bindings without duplicating protocol logic:

```c
int32_t tendril_parse_share_uri_json(const char *uri, char **out_json);
int32_t tendril_endpoint_issue_share_uri(TendrilEndpoint *ep, const char *options_json, char **out_json);
int32_t tendril_endpoint_list_shares_json(TendrilEndpoint *ep, char **out_json);
int32_t tendril_endpoint_withdraw_share(TendrilEndpoint *ep, const char *share_id);
int32_t tendril_endpoint_kick_share_device(TendrilEndpoint *ep, const char *share_id, const char *device_id);
TendrilSession *tendril_session_connect_share(TendrilEndpoint *ep, const char *share_uri, const char *options_json_opt);
```

**JSON contracts:**

1. `tendril_parse_share_uri_json(uri, out_json)` returns:
   `{"v", "host", "sid", "k", "sh", "id", "seq", "aud", "sub", "rp", "ep", "exp", "rq", "rs"}`
   (`sk` MUST be omitted).
2. `tendril_endpoint_issue_share_uri(ep, options_json, out_json)`:
   - Options: `{"caps": [string], "label"?: string, "ttl_secs"?: u64|null, "audience"?: "any"|"claim"|"device"|"anchor", "max_devices"?: u8, "subject_b64"?: string, "max_concurrent"?: u16, "host_name"?: string, "advertise_local"?: bool}`
   - Output: `{"share_id", "uri", "uri_len", "qr_version_m", "route_seq", "expires_at", "audience", "caps", "dropped"}`
3. `tendril_endpoint_list_shares_json(ep, out_json)` returns a JSON array of:
   `{"share_id", "label", "audience", "subject_b64", "caps", "created_at", "expires_at", "max_devices", "max_concurrent", "p2p_mode", "claimed_devices": [{"device_id", "name", "claimed_at", "kicked"}]}`
   (`sk` and `transport_seed` MUST be omitted).
4. `tendril_endpoint_withdraw_share(ep, share_id)` withdraws `share_id`, bumps `Roster` revision, stops its listeners, and cuts active sessions (`1008`).
5. `tendril_endpoint_kick_share_device(ep, share_id, device_id)` marks `device_id` kicked on a `Claim` share, bumps `Roster` revision, and cuts active sessions for that device (`1008`).
6. `tendril_session_connect_share(ep, share_uri, options_json_opt)`:
   - Options: `{"endpoint"?: string, "name"?: string, "stream"?: bool, "anchor_signing_pub_b64"?: string, "anchor_grant_json"?: string, "idle_timeout_ms"?: u64, "ephemeral_identity"?: bool}`
   - Default `ephemeral_identity`: `true` for `any`, `false` for `claim`, `device`, and `anchor`.

---

## 8. Conformance Vector Schema (`spec/vectors/share.json`)

Canonical test vectors in `spec/vectors/share.json` (generated deterministically by `cargo run -p tendril-core --example gen_share_vectors` and verified independently by Rust and `spec/vectors/verify_go/share_test.go`) contain seven top-level blocks with exact field names:

1. `constants`: `share_rv_info`, `share_claim_info`, `share_relay_info`, `share_p2p_info`, `share_routes_domain_hex`, `share_claim_mac_domain_hex`, `share_key_proof_domain_hex`, `max_share_uri_len`, `max_share_wrapper_len`, `max_active_shares`.
2. `sid_cases` (array): `name`, `sid`, `sid_bytes_hex`, `valid`, `expected_error`.
3. `subkeys` (array): `name`, `sid`, `sid_bytes_hex`, `sk_hex`, `transport_seed_hex`, `rendezvous_key_hex`, `claim_key_hex`, `relay_seed_hex`, `relay_pub_hex`, `p2p_seed_hex`.
4. `uris` (array): `name`, `input`, `extracted_uri`, `canonical_uri`, `uri_bytes_before_rs`, `host`, `sid`, `sk_hex`, `k_hex`, `sh_hex`, `id`, `seq`, `aud`, `sub_hex`, `rp_hex`, `ep`, `exp`, `rq`, `ed25519_seed_hex`, `ed25519_pub_hex`, `rs_input_hex`, `rs_hex` (covering `any`, `aud=any` parse, `claim`, `device`, `anchor`, `rp` + `/v1/relay`, `exp`, and `#` / `https://...#` fragment wrappers).
5. `uri_rejections` (array): `name`, `input`, `expected_error` (`"invalid_share_uri"` across unsigned URIs, out-of-order/duplicate/unknown params, `> 1,024` B URIs, `> 2,048` B wrappers, raw and percent-encoded `sk=` / `tendril://share` before `#`, `/v2/relay`, `iroh://v2`, `local:`, `unix://`, `rp` mismatch or weak/non-curve `rp`, bad `aud`/`sub` combinations, and low-order X25519 `k` or `sub`).
6. `rotated_rs_checks` (array): `name`, `uri`, `issuance_signing_seed_hex`, `issuance_signing_mldsa_seed_hex`, `issuance_signing_pub_hex`, `rotated_signing_seed_hex`, `rotated_signing_mldsa_seed_hex`, `rotated_signing_pub_hex`, `rotated_static_pub_hex`, `rotation_record` (`seq`, `prev_signing_pub`, `new_signing_pub`, `new_static_pub`, `ts`, `sig`, `new_sig`), `expect_valid` (verifying chain-anchored `rs` under `verified_chain[0].prev_signing_pub.ed25519` and confirming rejection under the rotated key).
7. `share_claims` (array): `name`, `sid`, `sid_bytes_hex`, `sk_hex`, `h_post_msg2_hex`, `peer_static_pub_hex`, `claim_key_hex`, `proof_input_hex`, `proof_hex`, `proof_b64url`, `peer_signing_seed_hex`, `peer_signing_mldsa_seed_hex`, `peer_signing_pub_hex`, `key_proof_input_hex`, `key_proof_hex`, `key_proof_b64url`, `claim_json`.
