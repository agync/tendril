# Tendril Stateless WSS Relay Specification v1

Status: **Normative (v1)**

Conventions follow `spec/wire-v1.md`. The relay is an untrusted byte forwarder: it never inspects, decrypts, or logs Tendril plaintext, capability grants, or Noise session payloads.

---

## 1. Endpoint and Transport

- WebSocket endpoint: `wss://<host>/v1/relay` (`ws://<host>/v1/relay` permitted on loopback `127.0.0.1` / `::1` test fixtures).
- Relays MAY answer unauthenticated plain HTTP `GET /healthz` and `HEAD /healthz` liveness probes (carrying no `Upgrade` or `Sec-WebSocket-Key` header) with `200 OK` (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`, body `ok` on `GET`).
- While draining, relays MAY answer plain HTTP `GET /healthz` and `HEAD /healthz` probes with `503 Service Unavailable` (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`, body `draining` on `GET`), remove themselves from ownership routing, and reject new WebSocket upgrade requests on `/v1/relay` before completing the upgrade (for example with HTTP `503 Service Unavailable`).
- WebSocket upgrade requests targeting `/healthz` and requests to any other HTTP path MUST be rejected before completing the WebSocket upgrade.
- Every forwarded data unit inside binary bridge mode is one WebSocket **binary** frame carrying verbatim Tendril wire bytes (`2 B uint16_be len || body`, total `<= 65521` bytes).
- Relays MUST NOT log application payloads, client device names, pairing codes, or unhashed peer messages.

---

## 2. Challenge-Response Control Protocol

Relay mailbox registration and dial acceptance intentionally use the 32-byte Ed25519 prefix (`relay_pub`) of an endpoint's hybrid signing keypair rather than the full 1984-byte hybrid key. Relays are untrusted byte forwarders with no access to plaintext, grants, or Noise session keys; keeping mailbox challenge-response compact avoids inflating control frames while end-to-end `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` and hybrid `Ed25519 + ML-DSA-65` protect session confidentiality and endpoint identity. Handshake frames (`1216 B` `msg1` and `~4 KiB` `msg2` including `HostHello.signing_pub`) fit within the existing `max_frame = 65521` ceiling.

Upon opening `/v1/relay`, the server sends one JSON text frame (`challenge`) binding the connection to the relay's canonical `host` identity and a fresh 32-byte random `nonce`:

```jsonc
// Server -> Client (initial frame on every /v1/relay connection)
{
  "op": "challenge",
  "nonce": string,        // b64url 32-byte CSPRNG challenge nonce
  "host": string,         // canonical relay host name bound into signatures
  "max_frame": 65521,     // maximum allowed binary frame byte length
  "auth_required"?: string[], // optional: ["register"] or ["register", "dial"]; omitted when open
  "fast_open"?: bool,     // optional: true when relay supports Dial.init_frame (0-RTT)
  "standby"?: bool        // optional: true when relay supports standby acceptor sockets
}
```

### 2.1 Mailbox Registration (Listener Control Socket)

A listening peer registers its 32-byte Ed25519 signing public key as a mailbox address by sending one JSON text frame (`register`):

```jsonc
// Listener -> Server
{
  "op": "register",
  "pub": string,          // b64url 32-byte Ed25519 signing public key
  "sig": string,          // b64url 64-byte strict Ed25519 signature
  "auth"?: RelayAuthProof, // optional stateless admission proof (required when challenge advertises "register")
  "fast_open"?: bool      // optional: true when listener handles Incoming.init_frame
}
```

Signature input (`53 + len(host_utf8)` bytes):

```text
domain_prefix (21 B) = ASCII "tendril-relay-reg-v1\0"
host_utf8     (var)  = UTF-8(challenge.host)
nonce         (32 B) = raw 32-byte decoded challenge.nonce
```

On valid signature verification, the relay binds `pub` to that control WebSocket and replies:

```jsonc
{ "op": "registered", "pub": string }
```

During graceful drain, a relay MAY close a parked control socket with WebSocket status `1012` (`Service Restart`) so listeners reconnect to another healthy node or shard. Listeners MUST treat `1012` as a restart rather than `"replaced"`; pending dials on the closing registration fail immediately with `"offline"` (Section 2.2).

### 2.1.1 Standby Acceptor Sockets (`standby`)

When `challenge.standby == true`, a registered listener MAY park up to `max_standby_per_mailbox = 4` pre-authenticated standby WebSocket connections so incoming dials bridge without a post-dial `accept` round-trip. On each standby connection, the listener verifies `challenge`, signs the identical Section 2.1 `register` input under `pub`, attaches `auth` covering `"register"` when admission requires it, and sends:

```jsonc
// Standby Acceptor -> Server
{
  "op": "standby",
  "pub": string,          // b64url 32-byte Ed25519 mailbox public key (MUST match an active registration)
  "sig": string,          // b64url 64-byte strict Ed25519 signature over Section 2.1 input
  "auth"?: RelayAuthProof // optional stateless admission proof (required when admission covers "register")
}
```

If `pub` is not actively registered, the relay fails closed (`"offline"` or `"unauthorized"`). If `max_standby_per_mailbox` sockets are already parked for `pub`, the relay returns `{ "op": "error", "code": "rate_limited" }` and closes the extra socket. Otherwise it parks the standby socket and replies:

```jsonc
{ "op": "standby_ready" }
```

Parked standby sockets are bound to the primary mailbox registration and close when the primary control socket unregisters or disconnects. During graceful drain, a relay MAY close parked standby sockets with WebSocket status `1012` (`Service Restart`) so listeners reconnect and replenish standby capacity elsewhere.

### 2.2 Dial Request, 0-RTT `init_frame`, and Pending Notification

A dialing peer initiates a stream toward a target mailbox key:

```jsonc
// Dialer -> Server
{
  "op": "dial",
  "target_pub": string,   // b64url 32-byte Ed25519 mailbox key
  "conn_id": string,      // b64url 16-byte unique stream identifier
  "auth"?: RelayAuthProof, // optional stateless admission proof (required when challenge advertises "dial")
  "init_frame"?: string   // optional: b64url 1..=65521 raw initial Tendril bytes (only when challenge.fast_open == true)
}
```

When admission covers `dial`, the relay MUST verify `dial.auth` before decoding `init_frame` or looking up `target_pub` so unauthenticated callers cannot probe mailbox presence. If `init_frame` is present, invalid base64url or empty decoded bytes MUST fail with `"bad_request"`, and decoded length exceeding `max_frame` (`65521` bytes) MUST fail with `"frame_too_large"`. Relay control frames permit up to `131072` bytes (`128 KiB`) of JSON text so a base64url-encoded `65521`-byte `init_frame` fits while binary forwarding remains capped at `65521` bytes.

If `target_pub` has an active control connection and `active_count` / `pending_count` are below cap:

1. **Standby hit:** If a live standby socket is parked for `target_pub` (skipping any dead standby socket found at dequeue), the relay pops it atomically, sends `{ "op": "incoming", "conn_id": string }` (adding `"init_frame"` when the listener registered `"fast_open": true`) on that standby socket, sends `{ "op": "ready", "conn_id": string }` to the dialer, and enters binary bridge mode immediately on both sockets without an `accept` round-trip. If the dialer supplied `init_frame` but the listener did not register `"fast_open": true`, the relay injects the decoded bytes as the first WebSocket binary frame toward the acceptor immediately after stream transition.
2. **Classic fallback:** When no live standby socket is parked, the relay holds the dial pending, pushes `incoming` on the primary control WebSocket (carrying `"init_frame"` only when the listener registered `"fast_open": true`), and waits for `accept`. If that registration ends before the dial is accepted, the relay MUST fail the dial with `"offline"` at once rather than hold it until `accept_timeout`. A registration ends when its control connection closes, when a later `register` for the same `pub` replaces it (Section 2.4), or when its admission ticket expires (Section 2.5):

```jsonc
// Server -> Listener (control socket or consumed standby socket)
{
  "op": "incoming",
  "conn_id": string,
  "init_frame"?: string   // present when dialer sent init_frame and listener registered fast_open=true
}
```

A valid `accept` (Section 2.3) claims the pending dial atomically, and the claim and the dial's own withdrawal are mutually exclusive. If the control connection ends or `accept_timeout` passes after an `accept` claimed the dial, the claim wins: the relay MUST NOT fail the dial with `"offline"` or `"timeout"` and answers both sockets with `ready`, failing the dial with `"offline"` only if the relay cannot deliver `ready` to the acceptor socket. If the dial is withdrawn first, it fails with `"offline"` or `"timeout"` and a later `accept` for its `conn_id` fails with `"invalid_request"`.

### 2.3 Anti-Hijack Stream Accept (Listener Data Socket)

To claim a pending `conn_id` delivered via classic `incoming`, the listener opens a fresh `/v1/relay` WebSocket connection, receives a new `challenge` (`nonce_accept`), and sends:

```jsonc
// Listener data socket -> Server
{
  "op": "accept",
  "pub": string,          // b64url 32-byte Ed25519 mailbox key (MUST match dial.target_pub)
  "conn_id": string,      // b64url 16-byte pending stream identifier
  "sig": string,          // b64url 64-byte strict Ed25519 signature
  "auth"?: RelayAuthProof // optional stateless admission proof (required when admission covers "register")
}
```

Signature input (`72 + len(host_utf8)` bytes):

```text
domain_prefix (24 B) = ASCII "tendril-relay-accept-v1\0"
host_utf8     (var)  = UTF-8(challenge.host)
nonce_accept  (32 B) = raw 32-byte decoded challenge.nonce of the accept socket
conn_id       (16 B) = raw 16-byte decoded conn_id
```

On valid signature and `accept.pub == pending.target_pub`, the relay sends `ready` to BOTH the dialer socket and the acceptor socket, then enters raw binary forwarding mode (if the dialer supplied `init_frame` while the listener did not register `"fast_open": true`, the relay injects the decoded `init_frame` bytes as the first WebSocket binary frame sent to the acceptor after `ready`):

```jsonc
{ "op": "ready", "conn_id": string }
```

Requiring strict Ed25519 proof on `register`, `standby`, and `accept` bound to the connection's `nonce` and `host` prevents mailbox hijacking, cross-relay signature replay, and third-party theft of pending incoming dials.

### 2.4 Error Frames

Before entering binary forwarding mode, control errors return one JSON text frame and close the WebSocket:

```jsonc
{ "op": "error", "code": string }
```

Standard error `code` values: `"unauthorized"`, `"offline"`, `"rate_limited"`, `"capacity_exceeded"`, `"invalid_request"`, `"bad_request"`, `"frame_too_large"`, `"timeout"`, `"replaced"`.

Mailbox registration is last writer wins. When a valid `register` arrives for a `pub` that is already registered, the relay binds `pub` to the new control socket and ends the earlier registration: it fails that registration's pending dials with `"offline"` (Section 2.2), closes its parked standby sockets, and sends `{ "op": "error", "code": "replaced" }` on its control socket before closing it. If the earlier registration has already expired (Section 2.5), the relay ends it the same way but closes its control socket without `"replaced"`. A listener that receives `"replaced"` SHOULD stop accepting on that registration and SHOULD NOT re-register automatically, since doing so would displace the newer listener in turn.

### 2.5 Stateless Admission Tiers 1-3 and Option 1A Scoping

Relays MAY enforce admission control without maintaining user accounts or per-session databases across three composable tiers:

1. **Tier 1 (Static Mailbox Allowlist):** The relay holds an explicit set of permitted 32-byte Ed25519 mailbox keys (`pub`) for `register` (and `accept`). Tier 1 allowlisted keys (`--allow-mailbox` / `--allow-mailboxes-file`) are an **alternative** to Tier 2/3 proofs (`allowlist OR proof`, not additive): allowlisted identities are admitted on `register` and `accept` without requiring an additional HMAC or `RelayTicket` proof.
2. **Tier 2 (Shared HMAC Secret):** Clients present `auth` with `"kind": "hmac"` proven under a shared secret (`1..=4096` bytes, `MAX_RELAY_AUTH_SECRET_BYTES = 4096`):
   ```jsonc
   { "kind": "hmac", "mac": string } // b64url 32-byte HMAC-SHA256
   ```
   HMAC-SHA256 input (`87 + len(op) + len(canonical_host)` bytes):
   ```text
   domain_prefix (22 B) = ASCII "tendril-relay-auth-v1\0"
   op            (var)  = ASCII "register" | "dial" | "accept"
   separator     ( 1 B) = 0x00
   host_utf8     (var)  = UTF-8(canonical(challenge.host))
   nonce         (32 B) = raw 32-byte decoded challenge.nonce
   pub_or_target (32 B) = raw 32-byte pub (register/accept) or target_pub (dial)
   ```
   Relays MUST verify `mac` in constant time (`subtle::ConstantTimeEq`).
3. **Tier 3 (Stateless Ed25519 Signed `RelayTicket`):** Clients present `auth` with `"kind": "ticket"` carrying a JCS-canonical Ed25519 capability ticket signed by a key in the relay's `trusted_issuers` list:
   ```jsonc
   {
     "kind": "ticket",
     "ticket": {
       "v": 1,
       "issuer_pub": string,  // b64url 32-byte Ed25519 issuer key
       "relay_host": string,  // canonical relay host
       "role": "register" | "dial" | "any",
       "target_pub": string,  // "*" or b64url 32-byte Ed25519 key
       "not_before": uint64,  // Unix seconds
       "not_after": uint64,   // Unix seconds
       "sig": string          // b64url 64-byte strict Ed25519 signature
     }
   }
   ```
   Signed byte input:
   ```text
   "tendril-relay-ticket-v1\0" (24 B) || RFC8785_JCS(ticket without "sig")
   ```
   Ticket verification MUST enforce all of:
   - `v == 1`, `not_before < not_after`, and `not_after - not_before <= 86400` (`1..=86400 s` TTL).
   - Clock check with `+-30 s` skew tolerance: `now_unix + 30 >= not_before` and `now_unix <= not_after + 30`.
   - `canonical(ticket.relay_host) == canonical(relay_expected_host)` via `canonical_relay_host` (lowercase ASCII, trailing dot stripped, no `:port`, path, userinfo, or control chars).
   - Role matching: `register` and `accept` require `role in {"register", "any"}`; `dial` requires `role in {"dial", "any"}`.
   - Target binding: `ticket.target_pub == "*"` OR decoded 32-byte key equals `pub` (`register`/`accept`) or `target_pub` (`dial`) in constant time (a `dial` ticket with a concrete key authorizes ONLY that target key).
   - Issuer trust: `trusted_issuers` MUST be non-empty and contain decoded `issuer_pub` (constant-time match), verified with strict Ed25519 (`verify_strict`).
   - Unknown JSON fields inside `auth` or `ticket` MUST be rejected (`deny_unknown_fields`).

   A client sends a `RelayTicket` only when the challenge `host` equals the ticket's `relay_host` in canonical form. Otherwise it sends none, and the relay decides.

   Ticket lifetime binds the state it admits. A registration admitted by a ticket (rather than by the Tier 1 allowlist or a Tier 2 HMAC) ends once the relay clock passes `not_after + 30`, the last second at which the ticket still verifies: the relay closes its control socket, which fails its pending dials with `"offline"` (Section 2.2). A parked standby socket admitted by a ticket closes at the same point for its own ticket, and every standby socket also closes when its registration ends. The deadline holds even before the relay has torn that state down: from that second on, a `dial` MUST NOT be delivered to the expired registration (it fails with `"offline"`), a `standby` for it fails with `"offline"`, an expired standby socket MUST NOT be handed a dial, and an `accept` for a pending dial of the expired registration fails with `"invalid_request"` while the dial fails with `"offline"`. Expired registrations do not count toward `max_mailboxes`. A stream already bridged before that point is not cut: it runs until either side closes it or `idle_timeout` passes. A delegated meeting stream is the exception (Section 2.5.1). Each `accept` is checked against its own proof when it arrives, so expiry also stops new accepts that present the expired ticket.

**Option 1A Admission Scoping (`auth_scope`):**

- `auth_scope = "all"` (default whenever a shared HMAC secret or trusted ticket issuers are configured, with or without a Tier 1 allowlist): requires valid admission proof on `register`, `accept`, AND `dial`. `challenge.auth_required` MUST be `["register", "dial"]`.
- `auth_scope = "register-only"` (default when ONLY a Tier 1 mailbox allowlist is configured, or explicitly configured for Tier 2/3 when open dialing is desired): requires admission on `register` (and `accept` when Tier 2/3 is active); `dial` does not require `auth`. `challenge.auth_required` MUST be `["register"]`.
- A relay configured with `auth_scope = "all"` and only a Tier 1 allowlist MUST refuse to start, since no proof could then admit a `dial`.
- When no admission controls are configured (open relay), `auth_required` is omitted from `challenge`.
- **Zero Mailbox Presence Leak on `dial`:** Whenever `auth_scope` covers `dial` (`"all"`), the relay MUST validate `dial.auth` right after frame decode, BEFORE mailbox lookup (`target_pub` in the active mailbox table) or epoch skew checks. Any missing or invalid proof MUST fail closed immediately with `{ "op": "error", "code": "unauthorized" }` so unauthenticated callers cannot probe whether a mailbox is currently online (`"offline"` vs `"unauthorized"`).

### 2.5.1 Delegated Meeting Tickets

A relay MAY let an allowlisted host admit a short-lived registration for a key that is not on the allowlist. This is off by default and adds no frame, ticket field, or error code.

**Configuration.** The feature needs a non-empty Tier 1 allowlist.

| Setting | Default | Rule |
|---|---|---|
| Delegated meeting tickets | off | Requires a non-empty allowlist |
| `max_meeting_ttl` | `1200 s` | `1140..=86400`. A valid meeting ticket spans up to `900 + 2 * 120 = 1140 s`, so a lower cap would refuse legitimate hosts |
| `meeting_issuer_live_quota` | `12` | `>= 1` |
| `meeting_issuer_window_admits` | `16` | `>= 1`, per rolling `900 s`, for both admissions and claimed streams |
| `MEETING_STREAM_MAX_SECS` | `60 s` | Constant, counted from the claim of the stream |
| `MEETING_STREAM_MAX_BYTES` | `262144` | Constant |

A relay MUST refuse to start when delegated meeting tickets are on and: the allowlist is empty; a key is both allowlisted and a trusted issuer; `max_meeting_ttl`, the quota or the window is out of range; a meeting setting is given while the feature is off; or the relay host fails `canonical_relay_host`.

**Ticket verification.** A `register` or `accept` that no other admission path admits is checked as a delegated meeting ticket. It passes only when all hold:

1. Every Section 2.5 ticket check except issuer trust: `v == 1`, `not_before < not_after`, `not_after - not_before <= 86400`, the `+-30 s` clock skew, and canonical host equality.
2. `role == "register"`. `any` and `dial` are refused.
3. `issuer_pub` is a valid Ed25519 key that is in the allowlist and not in `trusted_issuers` (constant-time match).
4. `target_pub` is not `"*"`, is a valid Ed25519 key, is neither `issuer_pub` nor an allowlisted key, and equals the `pub` of the request (constant-time match).
5. `not_after - not_before <= max_meeting_ttl`.
6. The `verify_strict` signature of `issuer_pub` over the Section 2.5 signed bytes.

The relay binds the verified issuer to the registration. The delegated path is tried last, after the allowlist, Tier 2 and Tier 3, and only for `register` and `accept`, never `standby` or `dial`. A registration it admits ends at `not_after + 31`, the first second after the last second the ticket verifies. The relay stores it with `fast_open = false` whatever the `register` frame says.

**Per-issuer state.** The relay keeps, per issuer, the live count `live(I)` and the admissions of the last `900 s`, and per mailbox key an issuer binding that lasts until the registration deadline, whether or not a control socket is still open:

```text
binding[K] = (issuer, deadline)   // set on every delegated admission of K; dropped at the deadline
live(I)    = #{ delegated registrations r of issuer I :
               now < r.deadline && (r.control_open || r.stream_running) }
window(I)  = #{ admission times t of I : now - t < 900 }
streams(I) = #{ stream claim times t of I : now - t < 960 }   // 900 + MEETING_STREAM_MAX_SECS
```

An expired binding and an expired registration are dropped when `register` or `dial` looks them up, not only when the mailbox table is full. State kept in memory is lost with the process; a relay whose runtime can evict state, such as a Durable Object, MUST keep `live(I)`, `window(I)`, `streams(I)`, the bindings, the spent-stream flag, the byte count and the stream deadline in storage that survives eviction. In multi-node or multi-shard deployments, `live(I)`, `window(I)`, and `streams(I)` MUST be serialized per issuer `I` (with 1-backup replication at `Backup(I)` on native meshes or durable shard storage on Durable Objects), and `binding[K]` MUST be serialized per mailbox key `K` (with 1-backup replication at `Backup(K)` on native meshes), so concurrent operations across ingress nodes cannot exceed quotas or bypass issuer binding.

**Operation rules.** The first failing step answers.

| Op | Rule | Error |
|---|---|---|
| `register` | The key has a live binding and the request is not a delegated ticket of the bound issuer; or a delegated request meets a live non-delegated registration of the key | `"unauthorized"` |
| | `live(I)`, not counting a same-issuer registration of the key that this request replaces and that has no running stream, is at the quota; or `window(I)` is at `meeting_issuer_window_admits` | `"rate_limited"` |
| | The mailbox table is full | `"capacity_exceeded"` |
| | A same-issuer replacement of a live registration sends `"replaced"` to the old control socket (Section 2.4) | |
| `standby` | The key's registration is delegated, whatever proof is presented | `"unauthorized"` |
| `dial` | The key's registration is delegated and its stream is spent | `"offline"` |
| | The key's registration is delegated and the dial carries `init_frame` | `"bad_request"` |
| `accept` | For a delegated registration the proof MUST be a delegated ticket of the same issuer, and the stream MUST be unspent. A delegated ticket on a non-delegated registration is refused | `"unauthorized"` |
| | `streams(I)` is at `meeting_issuer_window_admits`. A claim stays in `streams(I)` for `900 + 60 s`, because its stream can still send for `60 s` after the claim; the bytes sent in any `900 s` span are then bounded by `meeting_issuer_window_admits` streams of `256 KiB`. This is checked after the issuer and spent-stream checks and before `max_active_per_mailbox`, so keys held open past the admission window cannot stream in a burst | `"rate_limited"` |
| | On claim, the registration's stream is spent, `now` joins `streams(I)`, and every other pending dial of it fails at once | `"offline"` |

**Bridged meeting stream.** After `ready`, the relay cuts the stream by closing both sockets, with no error frame, at the earliest of the points below. The native relay drops both sockets; the Workers relay closes both with WebSocket close code `1000`, on every path (alarm, wake and hydrate):

- `60 s` after the `accept` claimed the stream;
- the registration deadline (`not_after + 31`);
- a binary frame that would make the payload bytes forwarded in both directions exceed `262144`. That frame is not forwarded.

`idle_timeout` still applies. Every other registration keeps the Section 2.5 rule that bridged streams finish.

A relay without this feature answers a delegated `register` with `"unauthorized"`, since the ticket fails the trusted-issuer path.

---

## 3. Binary Bridge and Abuse Bounds

Once `ready` has been sent:

- Only WebSocket binary frames (`opcode = 0x2`) and WebSocket close/control frames are valid; any text frame closes both sides.
- Any binary frame exceeding `65521` bytes (`2 B` outer frame length + `65519 B` max Noise body) MUST be rejected before forwarding and close both sockets.
- Relay implementations MUST enforce bounded abuse limits:

| Limit | Default v1 Value | Enforcement |
|---|---|---|
| `max_frame` | `65521` bytes | Close both halves immediately on oversize frame |
| `max_tracked_ips` | `4096` entries | LRU-bounded per-IP/prefix (`/64` IPv6) token bucket table with eviction-overflow throttling |
| `max_total_connections` | `4096` active sockets | Reject above cap immediately at accept |
| `max_mailboxes` | `1024` registered keys | Return `"capacity_exceeded"` on new registrations above cap |
| `max_standby_per_mailbox` | `4` standby sockets | Return `"rate_limited"` above cap |
| `max_pending_per_mailbox` | `8` concurrent pending dials | Return `"rate_limited"` above cap |
| `max_active_per_ip` | `64` active connections | Reject above cap before holding state |
| `max_active_per_mailbox` | `64` active bridged streams | Reject above cap |
| `accept_timeout` | `15 s` | Fail pending dial with `"timeout"` if unaccepted |
| `idle_timeout` | `300 s` | Close idle streams without activity. MUST be greater than `bridge_write_timeout`; a relay refuses to start otherwise |
| `write_timeout` | `1 s` | Terminate a socket that does not drain a control message (`challenge`, `ready`, `error`, an injected initial frame) |
| `bridge_write_timeout` | `30 s` (`1..=120`) | Terminate a bridged socket that does not drain one forwarded frame. Both halves close; the relay buffers nothing beyond that frame (cross-node splices bound in-flight buffering to at most 2 frames, `<= 131,042 B`, per direction) |
| `max_meeting_ttl` | `1200 s` (`1140..=86400`) | Refuse a longer delegated meeting ticket with `"unauthorized"` (Section 2.5.1) |
| `meeting_issuer_live_quota` | `12` | Return `"rate_limited"` above cap (Section 2.5.1) |
| `meeting_issuer_window_admits` | `16` per `900 s` | Return `"rate_limited"` above cap, on both `register` admissions and claimed streams (Section 2.5.1) |
| `meeting_stream_max_secs` | `60 s` | Close both halves of a delegated meeting stream (Section 2.5.1) |
| `meeting_stream_max_bytes` | `262144` bytes | Close both halves instead of forwarding the exceeding frame (Section 2.5.1) |

A relay whose platform cannot time a write MAY instead bound the bytes queued for slow readers in total, and close both halves of a stream to stay within that bound.

A relay with register admission MAY stop counting a socket toward `max_active_per_ip` once its `register` or `standby` is admitted. The socket still counts toward `max_total_connections`. A relay without register admission MUST keep counting it.

A relay behind a proxy MAY key `max_tracked_ips` and `max_active_per_ip` by a client address the proxy sets in a request header, and then applies both once the request headers are read. It MAY refuse an over-limit request with HTTP `429` before the upgrade. A relay MUST read such a header only when it is configured for, or detects, a platform whose proxy overwrites it. The operator MUST turn it off where clients can connect without that proxy. A request without exactly one address in the header has no per-address limit; `max_total_connections` still applies.

### 3.1 Multi-Node and Multi-Shard Invariants

When a relay operates across multiple nodes or shards (architecture in `docs/adr/0009-relay-ha-and-sharding.md`), all externally observable protocol invariants MUST match a single node:

- **No URL query routing hints:** Ownership routing uses post-upgrade control frame keys (`pub`, `target_pub`, `conn_id`) with zero URL query parameters.
- **Edge-first `dial.auth` verification:** Whenever `auth_scope` covers `dial` (`"all"`), the ingress node or shard MUST verify `dial.auth` locally before decoding `init_frame` or performing any cross-node or cross-shard directory lookup, returning `"unauthorized"` with zero mailbox presence leak.
- **`"replaced"` takeover:** Last-writer-wins replacement across nodes or shards MUST fail the prior registration's pending dials with `"offline"`, close its parked standby sockets, and send `{ "op": "error", "code": "replaced" }` on its control socket before closing it (omitting `"replaced"` if the earlier registration already expired).
- **Atomic standby dequeue:** At most one dial MAY claim any parked standby socket, and `max_standby_per_mailbox = 4` applies cluster-wide.
- **Unowned or mismatched `accept`:** An `accept` arriving at any ingress node whose `pub` does not match the pending dial's `target_pub`, or whose signature or proof fails, MUST return `{ "op": "error", "code": "unauthorized" }` without claiming, canceling, or disturbing the pending dial. Withdrawn or expired `conn_id` entries are eagerly deleted (with `15 s` ceiling) and fail with `"invalid_request"`.
- **Delegated meeting issuer quotas:** `live(I)`, `window(I)`, `streams(I)`, and `binding[K]` remain serialized per issuer `I` and per mailbox key `K` (Section 2.5.1), replicating `binding[K]` to `Backup(K)` and quotas to `Backup(I)` on native meshes.
- **Cluster-wide vs per-node limits:** `max_standby_per_mailbox`, `max_pending_per_mailbox`, `max_active_per_mailbox`, `meeting_issuer_live_quota`, and `meeting_issuer_window_admits` apply cluster-wide; `max_total_connections`, `max_mailboxes`, `max_tracked_ips`, and `max_active_per_ip` apply per node or per shard.
- **Direct splice buffer bound:** Cross-node splices bound in-flight buffering to at most 2 frames (`<= 131,042 B`) per direction under an ACK credit window while preserving `bridge_write_timeout`.
- **Majority quorum and wall-clock skew fencing:** Configured membership size `N` requires a strict majority quorum (`>= floor(N / 2) + 1` mutually reachable peers) within `<= 5 s` wall-clock skew of the quorum median (`N = 1` trivially satisfied; partition-tolerant HA requires `N >= 3`). Any node outside a skew-coherent majority quorum MUST fence itself immediately (`503` `draining` on `/healthz`, new upgrades refused, local pending dials failed with `"offline"`, parked control and standby sockets closed with `1012`). `accept_timeout` (`15 s`) and `idle_timeout` (`300 s`) use local monotonic timers rather than cross-node wall-clock timestamps.
- **Soft-state reconciliation:** On membership changes within the quorum, surviving socket-holding nodes reconcile active `register`, `standby`, and bridged meeting stream bindings without dropping live sockets, surviving `OldOwner`/`Backup` nodes merge unexpired `binding[K]` and `(live(I), window(I), streams(I))` sets to new owners and backups, dead-node cleanup drops orphaned `live(I)` holds, and pending dials targeting a dead node fail immediately with `"offline"`.
