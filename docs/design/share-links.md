---
type: Design
title: Revocable share links
description: Isolated ShareTable, dual-secret HKDF separation, mandatory-signed tendril://share URIs, four audience modes, transport isolation, bilateral frame gating, and instant teardown over Wire v2.
status: stable
tags: [design, share, wire, privacy, capabilities]
---

# Revocable share links

Revocable share links (`tendril://share`, v1) let a host grant bounded capabilities over Wire v2 (`0x02`, `Intent::Session`) to temporary or scoped recipients without inserting them into `Roster.entries` and without permanently revoking guest device keys on withdrawal, kick, or expiry. See [ADR 0008](../adr/0008-share-links.md) for the decision record and `spec/share-v1.md` for normative byte rules.

```mermaid
flowchart TB
  HOST["Host ShareTable (sid, sk, host-private transport_seed, caps, audience, exp)"]
  URI["Signed tendril://share URI (mandatory rq + rs, optional # wrapper)"]
  NET["Untrusted Transports (/v1/relay with rp, Dedicated or GuestShared iroh://, direct, wt://)"]
  M1["Wire v2 msg1: constant-time scan over RendezvousMacMidstate (no Refusal)"]
  M2["Wire v2 msg2: HostHello.key_proof + RotationRecord chain + chain-anchored rs"]
  M3["Wire v2 msg3: SessionHello.share_claim (HMAC proof + Any / Claim / Device / Anchor)"]
  RUN["Bilateral Frame Gate + ShareSessionAuth + ShareGuestQuota + PeerCheck expiry"]

  HOST --> URI --> NET --> M1 --> M2 --> M3 --> RUN
```

## Isolated `ShareTable` and Roster integration

Host share state lives in `ShareTable`, kept separate from durable paired devices in `Roster.entries` (`MAX_ACTIVE_SHARES = 64`):

- `Roster` embeds `shares: Tracked<ShareTable>` (`skip_serializing_if` empty, so share-free rosters stay backward-compatible). `StoredRoster` embeds `shares: ShareTable` on disk.
- `Roster::revision()` includes `.max(self.shares.revision())`, `Roster::admits_as` compares share admission fields (`sid`, `not_before`, `not_after`, `audience`, `caps`, and `claimed_devices` `[static_pub, signing_pub, kicked]`), and `Roster::adopt_revision` calls `self.shares.adopt_revision(&previous.shares)` so withdrawals and kicks never rewind across merges.
- Share sessions never insert guests into `Roster.entries`, never call `persist_v2_session_secrets_post_establish`, and in `GroupHub::admit_ordinary` clear `webrtc_upgrade_handle`, attach the store, and return `InboundSession::OrdinaryV2` without `ordinary_entry` or `set_peer_min_wire_version`.
- Withdrawing a share or kicking a `Claim` device updates `ShareTable` only. The guest's device identity stays eligible for other shares and normal pairing.

## Dual-secret KDF separation

Every share generates an 8-byte identifier `sid` (`"shr_" || hex_lower(sid_bytes)`, 20 ASCII chars validated by `parse_share_id`), a 32-byte bearer secret `sk` (`Zeroizing<[u8; 32]>`), and an independent 32-byte host-private `transport_seed` (`Zeroizing<[u8; 32]>`).

| Subkey | IKM | Salt | HKDF-SHA256 Info | Purpose and Exposure |
|---|---|---|---|---|
| `share_rendezvous_key` | `sk` | `sid_bytes` | `tendril-share-rv-v1` | Wire v2 `msg1` rendezvous MAC and `msg2` `hello_seal_key` |
| `share_claim_key` | `sk` | `sid_bytes` | `tendril-share-claim-v1` | `ShareClaim.proof` HMAC key |
| `share_relay_seed` (`rp`) | `transport_seed` | `sid_bytes` | `tendril-share-relay-v1-ed25519` | Host `/v1/relay` mailbox Ed25519 keypair; only public `rp` enters the URI |
| `share_p2p_seed` | `transport_seed` | `sid_bytes` | `tendril-share-p2p-v1-ed25519` | `Dedicated` `iroh://` listener seed; never leaves host |

`sk` is redacted in `Debug` output and omitted from `parse_share_uri_json` and `list_shares`. `transport_seed` never enters `ShareUri` and is never derived from `sk`, preventing link holders from deriving the host's relay mailbox private key or P2P endpoint key to squat or displace listeners.

Three NUL-terminated signing and MAC domains isolate share proofs from all other Tendril domains:

| Constant | Prefix Bytes | Primitive and Covered Input |
|---|---|---|
| `SHARE_ROUTES_DOMAIN` | `"tendril-share-routes-v1\0"` (24 B) | Ed25519 `rs` over prefix plus `uri_bytes_before_rs` |
| `SHARE_CLAIM_MAC_DOMAIN` | `"tendril-share-claim-mac-v1\0"` (27 B) | `HMAC-SHA256(share_claim_key, prefix \|\| h_post_msg2 \|\| peer_static_pub \|\| UTF-8(sid))` |
| `SHARE_KEY_PROOF_DOMAIN` | `"tendril-share-key-v1\0"` (21 B) | Hybrid `Ed25519 \|\| ML-DSA-65` (`ctx = "tendril-hybrid-v1"`, 3373 B) over prefix plus `h_post_msg2 \|\| peer_static_pub \|\| UTF-8(sid)` |

## Canonical `tendril://share` URI and fragment wrappers

```text
tendril://share?v=1&host=<url_encoded_name>&sid=<shr_16hex>&sk=<43char_b64url>&k=<43char_b64url_host_static>&sh=<43char_b64url_host_signing_hash>[&id=<url_encoded_host_id>][&seq=<u64>][&aud=<claim|device|anchor>][&sub=<43char_b64url_32B>][&rp=<43char_b64url_share_mb_pub>][&ep=<csv>][&exp=<u64>]&rq=<u64>&rs=<86char_b64url_ed25519_sig>
```

- **Mandatory signature and strict order:** `rq` (`1..=2^53-1`) and `rs` (86 `b64url` chars, final param) are mandatory on every share URI. Parameters before `rs` must appear strictly in order `["v", "host", "sid", "sk", "k", "sh", "id", "seq", "aud", "sub", "rp", "ep", "exp", "rq"]` with no duplicates and no unknown keys. Unsigned URIs fail closed (`invalid_share_uri`).
- **Size budgets and trimming:** Up to `6` endpoint hints (`<= 256` decoded bytes each). `/v2/relay`, `iroh://v2`, `local:`, and `unix://` are rejected. `rp` is required if and only if `ep` contains a `/v1/relay` hint. Extracted URIs must fit `1,024` bytes (`711` bytes is the QR Version 21 ECC-M soft target reported via `uri_len` and `qr_version_m`). The builder trims lowest-ranked hints to fit `1,024` bytes, drops `rp` once zero `/v1/relay` hints remain, re-signs `rs`, and fails closed if caller-supplied hints all trim away.
- **Fragment wrappers and leak rejection:** Raw input up to `2,048` bytes starting with `#`, `http://`, or `https://` (case-insensitive) is split on the first `#`. Both the raw lowercased prefix and single-pass percent-decoded lowercased prefix before `#` are checked; if `"tendril://share"` or `"sk="` appears before `#`, parsing fails closed (`invalid_share_uri`). The extracted URI must still fit `1,024` bytes.
- **Bounds:** `host` is `1..=64` UTF-8 bytes without control chars; `id` is `1..=256` UTF-8 bytes without control chars or `#`; `ShareClaim.name` is `1..=64` UTF-8 bytes without control chars.
- **Pre-dial expiry and chain-anchored `rs`:** `ShareUri::check_not_expired_for_dial(now_unix)` fails locally with `share_expired` when `now_unix > exp.saturating_add(60)`. At `msg2`, after verifying `HostHello.key_proof` and either direct `(uri.k, uri.sh)` equality or a valid dual-signed `RotationRecord` chain (at most 3 records) from `(uri.k, uri.sh, uri.seq.unwrap_or(0))`, the initiator extracts `issuance_ed25519` (`HostHello.signing_pub.ed25519` if unrotated, else `verified_chain[0].prev_signing_pub.ed25519`) and strictly verifies `rs` before sending `msg3`.

## Wire v2 handshake and four audience modes

Share links operate only on Wire v2 (`0x02`, `Intent::Session`). Wire v1 responders reject any `SessionHello` with `share_claim` set (`protocol_violation`). See [Wire v2 privacy profile and PAKE](wire-v2-privacy.md) for envelope padding and decoy mechanics.

- **Constant-time `msg1` scan:** Each `ShareEntry` caches a `RendezvousMacMidstate` (rebuilt on deserialize). `classify_msg1` evaluates `verify_input` across all stored entries without early exit, gating `mac_ok && entry.is_live_at(now_unix)`. Expired, withdrawn, and unknown shares fall through silently to the bucketed decoy `msg2` path (`V2_MSG2_ENVELOPE_LEN = 8192`, buckets `[4096, 8192, 16384, 32768, 63488]`) and never emit `Msg1Class::Refusal`.
- **`SessionHello` mutual exclusion:** When `share_claim` is present, `grant`, `crl_seq`, `groups`, `route_seq`, `group_v2`, `groups_v2`, and `quorum_grant` must all be absent, and `upgrade` may contain at most `["stream/v1"]`. Wire v2 responders enforce `hello.share_claim.is_some() == matched_share_sid.is_some()`. `msg3` uses the standard `[512..=63488]` buckets.

| Audience | URI `aud` / `sub` | `ShareClaim` fields | Admission and revocation behavior |
|---|---|---|---|
| `Any` | `aud` omitted (`aud=any` accepted on parse), no `sub` | `sid`, `proof`, optional `name` | Bearer access; clients default to ephemeral identity |
| `Claim` | `aud=claim`, no `sub` | `sid`, `proof`, optional `name`, `signing_pub` + `key_proof` on new slot | Binds `1..=16` devices atomically before returning `Established`; kicked devices fail `share_device_kicked` and stay counted toward `max_devices` |
| `Device` | `aud=device`, `sub` = 32-B X25519 `static_pub` | `sid`, `proof`, optional `name` | Constant-time `peer_static == sub` (`host_key_unverified` on mismatch) |
| `Anchor` | `aud=anchor`, `sub` = 32-B `SHA-256(anchor_signing_pub)` | `sid`, `proof`, optional `name`, `signing_pub`, direct `anchor_grant` | Direct grant (`<= 32,768` B, no delegation, `uses == None`, `machine == None`), revoked-anchor checks, foreign-CRL-safe selection via `verify_crl_signature`, requires `share.redeem` or `share.redeem:<sid>` |

Responder `msg3` verification runs in fixed order:

1. Check share liveness, `claim.sid == matched_sid`, and constant-time `claim.proof`.
2. Enforce exact per-audience presence of `signing_pub`, `key_proof`, and `anchor_grant` (verifying `SHARE_KEY_PROOF_DOMAIN` on `Claim` when supplied).
3. Check permanent local revocations first (`Roster::resolve_static == Revoked` or `Roster::revokes_device`), failing silently with `peer_revoked`.
4. Evaluate audience rules (`Claim` checks kicked records across `static_pub`, `device_id`, and `signing_keys_share_identity` before matching active slots or allocating a new slot persisted atomically under `store.update_roster`).

See [Capability grants and revocation](grants.md) for `verify_grant_with_chain` and CRL semantics.

## Transport isolation, quotas, and frame gating

- **`/v1/relay` supervision:** `ShareHostSupervisor` binds a per-share `RelayListener` using `derive_share_relay_keypair` and the endpoint's configured `RelayClientAuth` (open relay, or `register-only` HMAC or wildcard ticket). Section 2.5.1 meeting tickets (`spec/relay-v1.md`) are never used for shares. On `"unauthorized"`, `/v1/relay` and `rp` are omitted from the issued URI with `dropped` reason `"relay_share_unauthorized"`.
- **`iroh` `ShareP2pMode`:** Assigned immutably at creation time so signed `EndpointId`s remain stable: `Dedicated` (up to `8` active shares, using `derive_share_p2p_seed`), `GuestShared` (overflow when P2P is active, using `ShareTable.guest_p2p_seed` persisted on disk and cleared/zeroized when active `GuestShared` count reaches `0`), or `None` when P2P is inactive.
- **`ShareGuestQuota`:** Enforces `32` concurrent share sessions endpoint-wide and `max_concurrent` (`1..=32`, default `8`) per share across all transports via owned permits held on `V2SessionDriver` until drop.
- **Bilateral frame gate:** `HostHello.upgrade` matches paired `msg2` so `msg2` reveals no share state; share initiators intersect `upgrade` to at most `["stream/v1"]` (never `webrtc/v1`). Both sides reject sending or receiving `0x02 GRANT`, `0x03 REVOCATION`, and `0x0A..=0x0F` (`protocol_violation`). `deliver_grant` fails closed (`protocol_violation`).
- **Capability ceiling and `ShareSessionAuth`:** `ShareTable::create_share` rejects empty `caps` and `session.open`, `pair.*`, `roster.*`, `group.*`, and `share.redeem*` (`share_capability_disallowed`). Live authorization checks `ShareEntry.caps` and emits `AuditEvent`.
- **`PeerCheck.expires_at` and expiry sweep:** `PeerCheck` tracks `expires_at = min(share.not_after, anchor_grant.not_after)` and bypasses its cached revision/counter fast path whenever `now >= exp` across `check`, `look_at_waiting`, and `check_send`. Withdrawn, kicked, or expired share sessions drop unread `AppData` and close open message and `ByteStream` sessions with `0x07 CLOSE 1008` (`policy_violation`). `ShareHostSupervisor` also runs a `5 s` sweep that stops listeners for expired shares and calls `note_admission_change()`.

## Security tradeoffs vs paired links

| Property | Paired links ([wire-and-pairing.md](wire-and-pairing.md)) | Revocable share links |
|---|---|---|
| Host state | Durable `Roster.entries` row | Isolated `Roster.shares` entry (`<= 64`) |
| Client state | Persistent host pin, routes, held grants | Zero roster writes; `Any` uses ephemeral identity |
| Revocation effect | Permanent static-key block (`4001` or silent drop) | Share withdrawal or kick closes with `1008`; key stays reusable |
| Control frames | `0x02`, `0x03`, `0x0A..=0x0F` allowed per feature | Denied bilaterally; `DATA` / `stream/v1` only |
| Route signature | `rs` optional for pre-1.0 interop | `rq` and `rs` mandatory; chain-anchored across rotation |
| Upgrade surface | `stream/v1` and `webrtc/v1` | `stream/v1` only |
| Transport key isolation | Host identity / per-peer blinded v2 keys | Host-private `transport_seed` (`Dedicated` `<= 8`, then `GuestShared`) |
| Residual exposure | Relay observes timing and endpoints | Bearer `Any` links admit any holder until withdrawal or TTL; `GuestShared` shares one guest `EndpointId` above 8 P2P shares |

For hands-on usage see [Revocable share links guide](../usage/share-links.md) and for C ABI and binding signatures see [FFI ABI and cross-language bindings](../reference/ffi-and-bindings.md#revocable-share-links).
