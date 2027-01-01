---
type: Decision
title: "0008 Revocable public and scoped share links"
description: Revocable, Roster-independent tendril://share links over Wire v2 with four audience modes, host-private transport seeds, mandatory Ed25519 route signatures, and instant session termination on withdrawal or kick.
status: stable
tags: [adr, share, wire, privacy, security, capabilities]
---

# 0008 Revocable public and scoped share links

> **Status: Accepted.** Normative specification in `spec/share-v1.md`. Wire v1 (`spec/wire-v1.md`), Wire v2 (`spec/wire-v2.md`), pairing (`spec/pairing-v1.md`), and groups (`spec/groups-v1.md`, `spec/groups-v2.md`) remain backward-compatible.

## Context

Tendril's existing admission models (`tendril://pair` human pairing, M2M enrollment, and peer groups) all assume durable device relationships recorded in `Roster.entries` or a `GroupManifest`. That model is deliberately strict: `pair.confirm` requires interactive SAS comparison, revoking a device permanently blocks its static key (`spec/pairing-v1.md` Section 5.2), and every paired peer retains bidirectional protocol surface (`0x02 GRANT`, `0x03 REVOCATION`, `0x0C ROUTE_SET`, `0x0D PATH_UPGRADE`, and group frames).

Sharing a specific capability or stream with a temporary recipient (via a link, QR code, or external web wrapper) hits four structural gaps under pairing:

1. **Roster pollution and permanent revocation.** Admitting a one-off visitor or time-bounded collaborator by pairing inserts a durable entry into `Roster.entries`. Ending access later by revoking that entry permanently burns the visitor's static key on the host, even when the host only meant to expire or withdraw a single share.
2. **Transport squatting by link holders.** A share link must be reachable over untrusted relays (`/v1/relay`) and P2P (`iroh://`) without requiring prior pairing secrets. If the host derived its share relay mailbox key or P2P endpoint key from the bearer secret inside the URI, anyone holding the link could register the mailbox or endpoint and displace the host.
3. **Route spoofing and rotation breakage.** Unlike `tendril://pair` where `rs` remained optional for pre-1.0 interop, an unsigned share link allows a forwarder to swap relay hints without breaking the host pin (`k`, `sh`). At the same time, rotating a host's identity key (`RotationRecord`) must neither silently break existing share links nor accept unauthenticated routes.
4. **Control-plane surface and live teardown.** Guest share sessions must never receive or send roster, grant, CRL, route-announcement, path-upgrade, or group frames, and withdrawing a share, kicking a claimed device, or hitting a share's TTL must immediately sever live message and `ByteStream` sessions and drop queued unread `AppData`.

## Decision

Define revocable share links (`tendril://share`, v1) in `spec/share-v1.md` over Wire v2 (`0x02`, `Intent::Session`), keeping guest admission strictly separate from `Roster.entries` while reusing Tendril's audited `Noise_XXhfs` handshake, `HostHello.key_proof`, dual-signed `RotationRecord` chains, and `PeerCheck` teardown machinery.

```mermaid
flowchart TB
  HOST["Host ShareTable (sid, sk, host-private transport_seed, audience, caps, exp)"]
  URI["Mandatory-signed tendril://share URI (rq + Ed25519 rs, optional # wrapper)"]
  MSG1["Wire v2 msg1: HMAC under share_rendezvous_key (constant-time scan, no Refusal)"]
  MSG2["Wire v2 msg2: HostHello.key_proof + RotationRecord chain + chain-anchored rs"]
  MSG3["Wire v2 msg3: SessionHello.share_claim (HMAC proof + Any / Claim / Device / Anchor)"]
  GATE["Bilateral Frame Gate (DATA / stream/v1 only) + ShareGuestQuota + PeerCheck expiry"]

  HOST --> URI --> MSG1 --> MSG2 --> MSG3 --> GATE
```

### 1. Wire v2 only and Roster-independent guest state

- Share links run exclusively on Wire v2 (`0x02`, `Intent::Session = 0x01`, `flags = 0x00`). Wire v1 responders reject any `SessionHello` carrying `share_claim` with `ProtocolViolation`.
- Hosts store active shares in `Roster.shares: Tracked<ShareTable>` (`StoredRoster.shares` on disk, omitted when empty for backward-compatible serialization of share-free rosters). Guest devices are NEVER inserted into `Roster.entries` and never call `persist_v2_session_secrets_post_establish`.
- Clients store zero persistent roster state for share links. For `Any` links, clients default to a fresh ephemeral X25519 identity (`ephemeral_identity = true`); for `Claim`, `Device`, and `Anchor` links, clients default to their persistent identity (`ephemeral_identity = false`).

### 2. Dual-secret split (`sk` vs host-private `transport_seed`)

- Each share generates an 8-byte identifier `sid` (`shr_<16 lowercase hex>`), a 32-byte URI bearer secret `sk` (`Zeroizing<[u8; 32]>`), and an independent 32-byte host-private `transport_seed` (`Zeroizing<[u8; 32]>`).
- `sk` travels in the URI (redacted from `Debug`, `list_shares`, and `parse_share_uri_json`) and derives only handshake keys via `HKDF-SHA256` salted by `sid_bytes`: `share_rendezvous_key` (`"tendril-share-rv-v1"`) for Wire v2 `msg1`/`msg2` sealing and `share_claim_key` (`"tendril-share-claim-v1"`) for `ShareClaim.proof`.
- `transport_seed` NEVER enters `ShareUri` and is NEVER derived from `sk`. It derives the share's `/v1/relay` Ed25519 keypair (`"tendril-share-relay-v1-ed25519"`, publishing only public `rp`) and dedicated `iroh` P2P seed (`"tendril-share-p2p-v1-ed25519"`). Link holders therefore cannot register or displace the host's relay mailbox or P2P endpoint.

### 3. Mandatory-signed `tendril://share` URI, fragment wrappers, and chain-anchored `rs`

- Every `tendril://share` URI MUST carry `rq` (`1..=2^53-1`) and an 86-character `b64url` Ed25519 `rs` signature over `"tendril-share-routes-v1\0" || uri_bytes_before_rs`, with parameters in strict canonical order (`v`, `host`, `sid`, `sk`, `k`, `sh`, `id`, `seq`, `aud`, `sub`, `rp`, `ep`, `exp`, `rq`, then `rs`). Unsigned URIs fail closed (`InvalidShareUri`).
- Builders target a `711`-byte QR Version 21 ECC-M soft budget and enforce a `1,024`-byte hard cap by trimming lowest-ranked hints (dropping `rp` once zero `/v1/relay` hints remain, re-signing `rs`, and failing closed if caller-supplied hints all trim away).
- Parsers accept fragment wrappers (`#tendril://share?...`, `http://...#...`, `https://...#...`) up to `2,048` raw bytes, rejecting any wrapper whose raw lowercased or single-pass percent-decoded lowercased prefix before `#` contains `"tendril://share"` or `"sk="` so bearer secrets never leak to HTTP servers or proxies.
- Initiators fail closed before dialing when `now_unix > exp + 60` (`ShareExpired`). At `msg2`, after verifying `HostHello.key_proof` and either direct `(uri.k, uri.sh)` equality or a valid dual-signed `RotationRecord` chain from `(uri.k, uri.sh, uri.seq.unwrap_or(0))`, the initiator verifies `rs` under the chain-anchored issuance key (`HostHello.signing_pub.ed25519` when unrotated, else `verified_chain[0].prev_signing_pub.ed25519`).

### 4. Four audience modes and non-destructive revocation

| Audience | URI `aud` / `sub` | `ShareClaim` auth fields | Admission and revocation semantics |
|---|---|---|---|
| `Any` | `aud` omitted (`aud=any` accepted on parse), no `sub` | `sid`, `proof`, optional `name` | Bearer link; any holder admitted until share withdrawal or TTL expiry |
| `Claim` | `aud=claim`, no `sub` | `sid`, `proof`, optional `name`, hybrid `signing_pub` + `key_proof` on new slot | First `1..=16` distinct devices bind slots atomically in `ShareTable`; kicking a device blocks its `static_pub`, `device_id`, and signing identity (`ShareDeviceKicked`) while keeping its slot counted against `max_devices` |
| `Device` | `aud=device`, `sub` = 32-B X25519 `static_pub` | `sid`, `proof`, optional `name` | Constant-time `peer_static == sub` check (`HostKeyUnverified` on mismatch) |
| `Anchor` | `aud=anchor`, `sub` = 32-B `SHA-256(anchor_signing_pub)` | `sid`, `proof`, optional `name`, `signing_pub`, direct `anchor_grant` | Direct grant (`<= 32,768` B, no delegation, `uses == None`, `machine == None`) verified against `anchor_pub`, foreign-CRL-safe CRL selection, and `share.redeem` or `share.redeem:<sid>` capability |

- Permanent local revocations (`Roster.resolve_static == Revoked` or `Roster.revokes_device`) ALWAYS take precedence and silently drop with `PeerRevoked`.
- Withdrawing a share or kicking a `Claim` device never writes a permanent revocation into `Roster.entries`, so the device can still use other shares or pair normally.
- In `classify_msg1`, stored `ShareEntry` items use cached `RendezvousMacMidstate` and evaluate every entry without early return (gating `mac_ok && entry.is_live_at(now_unix)`), never emitting `Msg1Class::Refusal`.

### 5. Bilateral frame gate, capability ceiling, and live teardown

- Both responder and initiator reject `0x02 GRANT`, `0x03 REVOCATION`, and `0x0A..=0x0F` both inbound and outbound on share sessions (`ProtocolViolation`), and `deliver_grant` fails closed (`ProtocolViolation`). `HostHello.upgrade` stays identical to paired `msg2` so `msg2` leaks no share state; share initiators intersect `SessionHello.upgrade` to at most `["stream/v1"]`.
- `ShareTable::create_share` rejects empty capability sets and any administrative capability (`session.open`, `pair.*`, `roster.*`, `group.*`, `share.redeem*`) with `ShareCapabilityDisallowed`.
- `Roster::revision()` includes `self.shares.revision()`, and `Roster::admits_as` / `adopt_revision` track share admission state (`sid`, validity window, audience, caps, and claimed devices). `PeerCheck` tracks `expires_at = min(share.not_after, anchor_grant.not_after)` and bypasses its fast-path cache once expired across `check`, `look_at_waiting`, and `check_send`, dropping unread `AppData` and closing active sessions and `ByteStream`s with `0x07 CLOSE 1008` (`policy_violation`).

### 6. Transport isolation and bounded guest concurrency

- **`ShareP2pMode`:** Assigned immutably at share creation (`Dedicated` when P2P is active and active `Dedicated` shares `< 8`, `GuestShared` when P2P is active and `>= 8`, else `None`). `GuestShared` uses a persisted `ShareTable.guest_p2p_seed` that is cleared and zeroized once zero `GuestShared` shares remain, keeping signed `ShareUri` `EndpointId`s stable across restarts and sibling withdrawals.
- **`/v1/relay`:** `ShareHostSupervisor` binds per-share `RelayListener`s using `derive_share_relay_keypair` on open relays or `register-only` relays with HMAC or wildcard ticket auth. Section 2.5.1 delegated meeting tickets (`spec/relay-v1.md`) are NOT used because their `60 s` / `256 KiB` single-stream limits break normal share sessions. If a relay returns `"unauthorized"`, `/v1/relay` and `rp` are omitted from `ShareUri` (`dropped` reason `"relay_share_unauthorized"`).
- **Concurrency and expiry sweep:** `MAX_ACTIVE_SHARES = 64`. `ShareGuestQuota` enforces `max_guest_sessions = 32` endpoint-wide and `max_concurrent` (default `8`, `1..=32`) per share across all transports via owned permits held until session drop. A `5 s` supervisor sweep stops listeners for expired shares and notifies `PeerCheck`.

## Alternatives Considered and Rejected

| Alternative | Reason rejected |
|---|---|
| **Reuse `tendril://pair` with auto-confirm** | Writes every guest into `Roster.entries`, turns withdrawal into permanent static-key revocation, and exposes `0x02`/`0x03`/`0x0C`/`0x0D` protocol frames. |
| **Derive relay and P2P keys from URI `sk`** | Allows any bearer of the link to register the relay mailbox or P2P endpoint and hijack or displace incoming connections. |
| **Keep `rs` optional on `tendril://share`** | Lets an attacker strip `rs` and swap relay hints on a forwarded share link without failing the host pin check. |
| **Use Section 2.5.1 delegated meeting tickets on `/v1/relay`** | Meeting tickets hard-cap streams at `60 s`, `256 KiB`, one stream per registration, and forbid standby sockets, breaking multi-client and streaming share links. |
| **Reassign `Dedicated` <-> `GuestShared` P2P modes dynamically** | Changing a share's `iroh` seed after issuance invalidates the already-signed `ep` hints in distributed `ShareUri`s. |

## Consequences and Explicit Limits

- **Bearer link secrecy for `Any`.** Anyone who obtains an `Any` `tendril://share` URI (including `sk`) can connect with the share's capabilities until the host withdraws the share or its TTL expires. Deployments needing device binding or enterprise issuance should use `Claim`, `Device`, or `Anchor`.
- **Kicked `Claim` slots remain counted.** To prevent slot-cycling abuse and keep device bounds monotonic, kicked `ClaimedShareDevice` records remain in `claimed_devices` and count toward `max_devices` (`1..=16`). Raising capacity or issuing fresh slots requires creating a new share.
- **Constant-time scan budget.** Evaluating all stored shares in `classify_msg1` is bounded by `MAX_ACTIVE_SHARES = 64` using precomputed `RendezvousMacMidstate` structures; expired shares remain scanned via expiry gating until pruned/swept so timing reveals neither share count nor expiry boundaries.
- **Residual transport metadata.** Per-share `/v1/relay` mailboxes (`rp`) and `Dedicated` `iroh://` endpoints isolate shares from each other and from the host's identity key, while `GuestShared` shares share one guest `EndpointId` above 8 concurrent P2P shares. Relay and network observers still see client and host IP addresses and connection timing.
- **`Roster` serialization compatibility.** `Roster.shares` is omitted when empty (`skip_serializing_if`), keeping share-free rosters backward-compatible; once any share is stored, the roster uses the `shares` field alongside `StoredRoster`.
- **Secret redaction boundary.** `sk` is never returned by `tendril_parse_share_uri_json` or `tendril_endpoint_list_shares_json`, and `transport_seed` never leaves the host process or sealed storage.
