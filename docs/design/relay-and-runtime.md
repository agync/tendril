---
type: Design
title: Stateless relay v1 and async runtime providers
description: Design for the stateless WSS ciphertext relay (spec/relay-v1.md), pluggable path providers (local, direct, relay), 6-point provider contract, rate limiting, and atomic persistence.
status: stable
tags: [design, relay, runtime, providers]
---

# Stateless relay v1 and async runtime providers

Tendril keeps the cryptographic trust boundary inside [the Sans-I/O core](sans-io-core.md) while `tendril-relay` and `tendril-runtime` provide stateless ciphertext forwarding and concrete OS transports without modifying security invariants.

## Stateless WebSocket relay (`tendril-relay`)

`tendril-relay` implements the normative control and bridge rules in `spec/relay-v1.md` (`/v1/relay`) and `spec/relay-v2.md` (`/v2/relay`) on top of native `rustls` TLS (`wss://<host>/v1/relay` and `wss://<host>/v2/relay`, with `ws://` permitted on loopback fixtures):

1. **Challenge, standby acceptors, and 0-RTT fast-open:** Every `/v1/relay` and `/v2/relay` connection starts with a JSON `challenge` containing a fresh 32-byte CSPRNG `nonce`, the relay's bound `host`, `max_frame = 65521`, and optional capability flags `"fast_open"` and `"standby"` (plus `epoch` on `/v2/relay`). On `/v1/relay`, listeners prove mailbox ownership using the 32-byte Ed25519 `relay_pub` prefix with strict Ed25519 signatures bound to `"tendril-relay-reg-v1\0" || host || nonce` on `register`/`standby` and `"tendril-relay-accept-v1\0" || host || nonce || conn_id` on `accept`. On `/v2/relay`, listeners use hourly epoch `mailbox_id` keys and sign the `epoch`-bound `"tendril-relay-reg-v2\0"` / `"tendril-relay-accept-v2\0"` inputs defined in `spec/relay-v2.md`. Registered listeners can park up to `MAX_STANDBY_PER_MAILBOX = 4` pre-authenticated standby WebSockets (`RelayListener` and the center epoch of `RelayV2Listener` maintain a replenished pool of `STANDBY_POOL_SIZE = 2`, counted against `max_active_per_ip` on a relay without register admission; with admission, admitted `register` and `standby` sockets stop counting) so incoming dials bridge in a single step, falling back cleanly to classic `incoming` + `accept` when empty (holding any decoded `init_frame` on the pending dial until bridged or timed out). When `challenge.fast_open` is `true`, dialers pack the initial Tendril bytes (`preamble || msg1`, `1..=65521` bytes decoded) into `Dial.init_frame` and deliver them inside `Incoming.init_frame` (or as an injected binary frame for listeners without `Register.fast_open`), reducing relayed handshake setup by two sequential relay RTTs. Control sockets allow `128 KiB` JSON frames to transport max-size base64url `init_frame` payloads while binary bridge frames stay capped at `65521` bytes. Unowned `accept` attempts fail with `"unauthorized"` without removing the legitimate pending dial. A pending dial whose listener control connection ends before an `accept` fails with `"offline"` at once instead of waiting out the accept timeout; an `accept` that already claimed the dial wins over that teardown and over the timeout, so both sockets get `ready`. Plain HTTP `GET /healthz` and `HEAD /healthz` liveness probes without WebSocket upgrade headers return `200 OK` without touching mailbox tables, while WebSocket upgrade requests to `/healthz` fail with `404 Not Found`.
2. **Managed relay admission (Tiers 1-3 and Option 1A `--auth-scope`):** Both `/v1/relay` and `/v2/relay` support three composable stateless admission tiers (`allowlist OR proof`, not additive):
   - **Tier 1 (Allowlist):** `--allow-mailbox` / `--allow-mailboxes-file` admits matching mailbox keys on `register` and `accept` without an additional HMAC/ticket proof; an empty or comment-only file (0 valid keys) fails closed at startup. Because `/v2/relay` mailbox keys are hourly-rotating `mailbox_id`s (`spec/relay-v2.md`), Tier 1 is practical primarily for `/v1/relay`.
   - **Tier 2 (Shared HMAC):** `--auth-secret-file` or `TENDRIL_RELAY_AUTH_SECRET` verifies HMAC-SHA256 proofs over `tendril-relay-auth-v1\0`. `tendril-relay` enforces `0600` regular non-symlink file permissions on `--auth-secret-file` and `--tls-key` (in containers/Kubernetes, mount projected secrets as `0600` regular non-symlink files without symlink indirection or group/world read bits); `tendril-relay` reads `TENDRIL_RELAY_AUTH_SECRET` once at startup rather than stripping process env.
   - **Tier 3 (`RelayTicket`):** `--issuer-pub` verifies JCS-canonical Ed25519 `RelayTicket` proofs (`tendril-relay-ticket-v1\0`, `role: register | dial | any`, `1..=86400s` TTL, `+-30s` clock skew). A `RelayTicket` is a **bearer credential** if exposed in untrusted channels or logs unless scoped to `target_pub` and a short TTL.
   - **Option 1A (`--auth-scope <all|register-only>`):** Defaults to `all` whenever a shared secret or ticket issuer is configured so both `register` and `dial` require admission (closing `/v1/relay` and `/v2/relay` dial freeloading); under `all`, dial admission validates `auth` right after decode before mailbox lookup or epoch skew checks. With Tier 1 alone the default is `register-only`, which leaves `dial` open because Tier 1 is peer-mailbox allowlisting, and `--auth-scope all` with Tier 1 alone fails closed at startup. Passing `--auth-scope` with no allowlist, secret, or issuer also fails closed.
   - **Registration lifetime:** A registration or standby socket admitted by a `RelayTicket` ends once the relay clock passes `not_after + 30 s`; streams bridged before then run until they close. A later `register` for the same key replaces the earlier one, which fails its pending dials with `offline` and receives the `replaced` error code. `RelayListener::accept` and `RelayV2Listener::accept` then return `Closed` without re-registering, and `was_replaced` on either reports the takeover. `RelayListener` also pings its control socket and ends after `90 s` without traffic, so a relay that goes silent does not leave `accept` waiting forever.
3. **Opaque binary forwarding:** Once `ready` is emitted to both sides, the relay forwards WebSocket binary frames verbatim. Non-binary frames after `ready` or frames exceeding `65521` bytes terminate both halves immediately without forwarding.
4. **Bounded resource limits:** An LRU-bounded per-IP/prefix (`/64` IPv6) token bucket (`max_tracked_ips = 4096`, with an eviction-overflow throttle) gates incoming connections. For configured `--trusted-proxy` CIDRs, trusted-proxy peers take a pre-upgrade semaphore permit (`(max_total_connections / 4).max(1)`) and run handshake upgrade under a `min(5s, accept_timeout)` timeout, extracting the client IP right-to-left using the explicitly selected `--trusted-proxy-header` (`xff` default or `forwarded`, preventing `Forwarded` from bypassing `X-Forwarded-For`); per-IP `ip_guard` limits apply to the extracted client IP after upgrade. Active caps enforce `max_total_connections = 4096`, `max_mailboxes = 1024`, `max_standby_per_mailbox = 4`, `max_pending_per_mailbox = 8`, `max_active_per_ip = 64`, `max_active_per_mailbox = 64`, `15 s` accept timeout, `300 s` idle stream timeout, and eager flush with a `1 s` write timeout for control messages and a `30 s` one (`--write-timeout-secs`, `1..=120`) for bridged frames.

## Runtime providers and 6-point contract (`tendril-runtime`)

All path implementations expose the `PathStream`, `PathListener`, and `PathDialer` traits with zero cryptographic or policy logic inside transports:

| Provider | Transport | Security and Bounds |
|---|---|---|
| `local` | Unix domain sockets (Unix), named pipes (Windows) | `0o600` socket file permissions or an owner-only pipe DACL with a same-user server check, `1 s` default write timeout, `65521 B` outer frame ceiling |
| `direct` | TCP (`TCP_NODELAY`) | Optional IP allow-list filter, `1 s` default write timeout, `65521 B` outer frame ceiling |
| `relay` | WebSocket (`/v1/relay`) | `rustls` `ring` TLS provider for `wss://`, verifies `challenge.host` and `max_frame`, signed `register` and `accept`, `1 s` default write timeout |

Every built-in provider passes the 6-point contract suite in `crates/tendril-runtime/tests/provider_contract.rs`:

- `1 B` and `65519 B` (`MAX_FRAME_LEN`) frames round-trip intact.
- `64` sequential frames preserve strict FIFO order.
- Peer close is observed within `<= 2 s`.
- Slow-reader backpressure at the provider default (`1 s`) terminates blocked writers cleanly without unbounded buffering.
- Oversized `65520 B` outer frame bodies and `65522 B` raw chunks fail closed.
- Intercepted wire bytes of a real `Noise_XXhfs` session confirm zero plaintext canary leakage.

## Write limits

Each limit applies to one write, so it must cover the slowest link a frame may wait for.

| Writes | Limit | Setting |
|---|---|---|
| Handshake, pairing, pre-auth | `1 s` provider default | fixed |
| Established session | `30 s` (`1..=120`) | `ConnectOpts::with_write_timeout`, `set_write_timeout` on a session, CLI `--write-timeout-ms` |
| Sequential session drivers built without `ConnectOpts` | `1 s` | `set_write_timeout` on the driver |
| First route set, written while a session is accepted | `1 s` | fixed |
| Group pool links | the pool's `write_timeout` | group config |
| Relay bridged frames | `30 s` (`1..=120`) | `RelayConfig::bridge_write_timeout`, `--write-timeout-secs` |
| Relay control messages | `1 s` | `RelayConfig::write_timeout` |

`into_concurrent()` applies the session limit through `PathWriter::set_write_timeout`, which a custom provider implements to honour it. A configuration surface validates its own value with `provider::session_write_timeout_from_ms`.

The limit is per write, not counted from the last byte the path accepted: `PathWriter` reports no partial progress, and one timed write is one sealed record (or one bridged frame) of at most `65521 B`, so a write fails only when the path cannot free send buffer for it within the whole limit (Linux wakes a blocked writer once about a third of the buffer has drained).

That sets a floor on the link rate. At the default `30 s` a transfer needs about `0.7 Mbit/s`: in measurements on Linux, a `250 kbit/s` link was cut after `30.0 s` while data was still flowing, and at `500 kbit/s` the longest write took `15.6 s`. A slower link needs a higher limit.

A write that fails, times out, or is dropped part way leaves a broken frame on the stream and a spent nonce, so the write side ends: later sends fail with `closed` and no further record is sealed. `next_event` still returns what the peer had sent: it reads for `1 s` after the loss, then reports the peer's own `CLOSE`, or else `Closed` with code `1011` and reason `write failed`, and then the end. An application that polls later than that loses nothing that has arrived: a split session then takes what the path already holds, at most `512 KiB` more, and waits `50 ms` at most for the next bytes. This holds on every built-in path, as closing the writer keeps the received bytes. The report is the same when a `CLOSE` of ours was waiting for the writer: its caller gets `Closed`, and the lost write ends the session. Nothing is sealed after `shutdown()` either, except the `CLOSE` a group pool sends for a link it drops. `shutdown()` also ends a blocked write at once; `send_close` aborts one after `1 s` and waits at most `1 s` more for it to end. A send to a peer that stopped reading without closing can therefore block for the whole session limit.

A split session (`into_concurrent()`) reads while its writes wait. Every frame is sealed under the writer lock and written before that lock is released, so frames leave in nonce order. `next_event` only reads, and hands every other step to a short task, so a caller can drop a poll at any time:

| Task | Does | What a poll sees |
|---|---|---|
| PONG | Answers one queued `PING` cookie per writer lock. The newest 8 cookies are kept | nothing |
| Offer | Answers a WebRTC offer | the offer, before the answer is sent |
| Disk | Stores a revocation list, then route sets | the event of a list only after the list is stored. When a v2 session's own store fails, the error, and the session ends |
| Close | Sends at most one `CLOSE` and closes the transport, in about `4 s` at most: up to `2 s` for the writer, `1 s` for the `CLOSE` and `1 s` for the transport. The first close picks the code, unless the session records a close of its own (such as `1002`) before the `CLOSE` is sealed | the end, after a `CLOSE` of ours is on the wire or given up |

A close that has started ends the transport on every path: when the `CLOSE` is refused, times out or panics, and when a write is lost before it. There are two exceptions:

- A `CLOSE` that cannot be sealed, such as one with an oversized reason, leaves a healthy session open, and `send_close` returns the error.
- A blocked send whose future nobody polls or drops keeps the writer. After about `2 s` the session counts as closed and `send_close` and `tick` return, but the transport stays open until that future is polled or dropped. Nothing is sealed in the meantime.

A session that has not been split writes its answers inside the poll, so a dropped poll can end it. It also reads nothing while its own write waits, which `spec/wire-v1.md` Section 5 asks of an endpoint. To poll with a limit or to meet that rule, split it.

A tick checks the peer and the grant first. An expired or revoked grant is dropped and the session goes on. A revoked peer ends the session even while a write is blocked, and the blocked write is aborted after `1 s`, also when the caller drops the tick first. A tick of a split session waits for no write: a due rekey goes out in a task with the session limit, a busy writer leaves it to the next frame, and each later tick checks the peer and the grant again and aborts the rekey when the peer fails. A write that a tick started reports its failure through `next_event`.

The route announcer writes to each due session on its own, one write per session at a time, and sends only the newest set after a slow one, so a stalled peer delays no other. It checks that the peer is still `Active` under the session's writer lock, right before it seals. Its events arrive in the order the writes end, not the order the sessions registered.

## Byte stream sessions

A session that negotiated `stream/v1` (`spec/wire-v1.md` Section 5.5) carries one byte stream and no application messages. `is_stream()` tells the two kinds apart, and `send_data` on a stream session fails with `stream_session` before anything is sealed. Both sides then call `open_stream` on the split session and get a `SessionStream`, an `AsyncRead + AsyncWrite`. [Quick starts](../usage/quick-start.md#a-byte-stream) has an example.

| Side | How it asks | Without agreement |
|---|---|---|
| Host | `V2ResponderState::set_accept_streams(true)`, for both wires. Off by default | a message session |
| Client | `ConnectOpts::with_stream(true)`, or `stream/v1` in the `connect*_with_upgrade_caps` calls | `CLOSE` 1000, and the connect fails with `stream_unsupported` at once, on every route of a policy connect |

It works the same on every path, P2P included; only `webrtc/v1` is left out there. On Wire v1 the switch counts for `SessionDriver::accept_locked_with_state` and for `GroupHub::accept`, on Wire v2 for every accept. A `stream/v1` in a host's list of upgrade capabilities is ignored, as such a session would escape the limits below. A listener that never refuses a peer (a group pool, a group listener, a group mailbox) never offers a stream.

**Limits.** An endpoint holds at most 64 accepted stream sessions, and 8 of one peer (`V2ResponderState::set_stream_limits`). The slot is taken when the handshake completes, both limits at once, so a refused attempt takes nothing from another peer. One over a limit gets `RESET` 4 and `CLOSE` 1000 and reads as `stream_busy`; the accept fails with `capacity_exceeded`. The slot is free again when the session ends, even while the application keeps its handle, provided that it still polls the session, closes it or has a write fail. Streams that this side dials do not count.

**Revocation.** The peer is looked up in the in-memory roster before each stream frame is sealed, before anything received is handled, on each tick, and, in a split session, whenever `RosterAccess` of the same process replaces that roster. The grant is not checked. After a revoke is visible no stream frame is sealed, and one `CLOSE` ends the session:

| Who revoked | Code | The peer reads |
|---|---|---|
| The host, and its refusal notice is live | 4001 | `refused_revoked` |
| The host, silently or with a notice time of 0 | 1000 | `stream_reset` |
| The client, its host | 1008 | `stream_denied` |

An open stream also looks the peer up once a second, so a change that edits the roster mutex without `RosterAccess` ends it within that second. Once a second it also compares the stamp of the store's `roster.json` and loads the roster again when another process has changed it (once for all streams that share a `RosterAccess` or its clones), so such a revoke ends the stream within about 2 s. The disk work runs beside the checks: a slow disk delays no other check, and a store that cannot be read is logged once and tried again. Before `open_stream`, a change made elsewhere is seen only when this process loads it. Bytes that the operating system already took cannot be recalled. One case has no `CLOSE`: a received `REVOCATION` whose own list revokes the peer or this device ends the session at once. The peer then reads `stream_reset` and learns the reason from its next handshake, as after a cut connection.

**The open stream.** One stream for each session, in both directions, over the session's own path.

| Call | What it does |
|---|---|
| `open_stream(roster, cfg)` | Checks `cfg` and the capability, then waits for the peer to open its side, 10 s by default. Fails on a session that is lost or closing, with `stream_already_open` while the session has a stream and with `stream_closed` after it. A value out of its bounds is refused with `stream_invalid_config`, not adjusted |
| write | Returns when the bytes are in a local buffer of 256 KiB. They leave as far as the peer has read what came before |
| `shutdown` | Ends the write side after every accepted byte. Reading goes on |
| read | Returns 0 only when the peer ended its side. A cut connection is an error. Bytes of a peer that ended its side first stay readable after the session is over, unless the peer is revoked, the capability is lost or `abort` is called before they are read |
| `close(linger)` | Ends the write side, drops unread input and waits. `Ok` only when the peer has read or discarded everything and ended its side too. It is no proof of delivery: a peer that closes early drops what it has not read, and both sides get `Ok`. After `linger` it fails with `stream_timeout`, also when only the last frames are not written yet |
| `ended` | Waits for the end and changes nothing: `Ok` when both sides have finished, else the first cause, also for a revoke while nobody reads or writes |
| `abort`, or a drop without `shutdown` | Ends both directions at once: `RESET` 1, then `CLOSE` 1000. A write in progress gets 100 ms, then the path is cut |
| drop after `shutdown` | Finishes in the background, for 10 s at most, then it is aborted. The tokio runtime that opened the stream has to live that long |
| `shutdown` of the session | Ends an open stream as `abort` does, also one that finishes in the background, and every waiting `next_event`. An `open_stream` that still runs fails with `stream_closed`, and the peer is told. Nothing else is sent after it: a waiting grant fails, and `send_close` waits for this end. A stream that both sides finished still sends its last frames and its `CLOSE`. A session whose stream was never opened tells the peer nothing before it is dropped: use `send_close` |

- **Sharing.** Reads and writes also work on `&SessionStream`, so one task can call `abort`, `close` or `set_required_cap` while another waits in a read. Any number of tasks can wait in `ended`. One reader and one writer at a time: of two calls that wait in the same direction only the later one is woken.
- **Windows.** The peer sends at most `window` bytes (1 MiB by default) ahead of what the application has read, so a slow link never holds more than that in front of a write. That is why the write limits above do not cut a stream that a message session of the same speed would lose.
- **Events.** `next_event` goes on beside the stream and returns everything but data: grants, a `GrantRejected` when a check drops the grant, revocation lists, and one `Closed` at the end. It returns none when the connection was cut. A call that already waits keeps waiting across the open. The last 64 events are kept for an application that does not ask.
- **Capability.** With `required_cap` the grant must allow it when the open starts, when it returns and on a check every second; otherwise both sides read `stream_denied`. That check also drops a grant that no longer verifies, as a tick does. `set_required_cap` names it later, for a host that first reads from the stream what the peer wants. `Ok` means that the stream is live and the grant allows exactly that capability. After an error nothing the peer sent can be read any more. Without a capability the grant plays no part.
- **Keepalive.** The side that accepted the session sends a `PING` every 60 s, and a peer that sends nothing for that interval plus 10 s ends the stream with `stream_timeout`. So a peer that lost its network gives its slot back. The side that dialed sends none by default, to save its battery; it answers the `PING`s. `keepalive(interval)` sets the interval on either side, `without_keepalive()` turns it off. A peer whose process is stopped or asleep for longer than the interval plus 10 s counts as gone for the other side, so an accepting host that wants to outlast that sets a longer interval. A process that was stopped itself does not count that time: it sends a `PING` when it goes on, and a path that is really dead ends the stream one interval plus 10 s later.

## Meeting host and client (`tendril_runtime::meeting`)

A meeting pairs a client that holds only a typed `Remote3Group` code and a relay origin (`spec/pairing-v1.md` Section 8, ADR 0006). The runtime drives the sans-I/O `MeetingBook` of [the core](sans-io-core.md) and never touches `InboundRouter`, the group supervisor or the hint planner.

| Piece | Rule |
|---|---|
| `MeetingHost::open` | Validates the relay URL, then runs `MeetingBook::open` on the blocking pool (up to three Argon2id derivations, about `0.5 s`, under the book lock: other book calls wait for it without blocking a runtime thread), registers every epoch of the span concurrently, and returns the code only after the relay admitted every registration. Dropping the `open` future releases the meeting it started. Any refusal fails the open with a stable code (`meeting_relay_unsupported`, `meeting_quota_exhausted`, `meeting_relay_full`, `meeting_relay_error`, `meeting_admission_required`) and leaves nothing registered. `OpenedMeeting.admission` is `Ticket` only when every registration presented a ticket. |
| Registration sockets | One `RelayListener` per `(meeting, epoch, attempt)`, built with `without_standby()`, `with_fast_open(false)` and `with_require_register_auth(require_relay_admission)`. `register` and `accept` carry the epoch's delegated ticket. `RelayListener::register_authenticated()` reports whether `auth` was attached, which is how a registration counts as `Ticket` or `Open`. |
| After every stream | The book closes the registration and asks for the next attempt before `close_at(E)`. A `rate_limited` answer to a re-registration is retried after `0.5`, `1`, `2` and `4 s` while the host's window mirror has room, because the relay still counts the old registration until its bridge tears down. A dropped control socket reconnects with a jittered backoff (`250 ms` doubling to `5 s`), and every network failure (a reset, a failed upgrade such as a proxy `503`, a timeout) is retried until `close_at`. Only a relay that is wrong, not away (a host mismatch, a bad challenge, control frame or `register` reply) fails the meeting with `meeting_relay_error`. `replaced` is reported only for the current socket of an epoch. |
| Responder | `drive_v2_meeting_responder` reads six bytes under the pre-auth timeout and accepts only `54 4E 44 02 02 01`; anything else closes the stream with no byte written and counts one decoy. The Argon2id passes run on the blocking pool under the meeting permit (a `MeetingBudget`: one permit and a `1 s` wait, shared by every `MeetingHost` that is given the same handle (`MeetingHost::new` defaults to `MeetingBudget::shared_for(identity)`, one per identity, and `with_budget` picks another), and separate from every `V2ResponderState` of the identity mailbox, LAN and group listeners), with no book lock held. A permit that is not free in time closes the stream and costs no decoy (`PermitTimedOut`). The stream outcome is reported to the book exactly once, and `Paired` whenever the stream recorded the peer. |
| Events | `next_event` returns `Paired`, `Failed(reason)` or `Expired`. A pairing leaves the meeting held until its code expires, so `Expired` follows `Paired`. A terminal event removes the meeting from the host: its unread events stay readable in order (the host keeps those of the last 64 ended meetings and evicts the oldest beyond that), and then the id reports `meeting_not_found`. A stream beyond the per-meeting cap is closed and reported to the book once as `ClosedEarly`. |
| `pair_meeting` | Validates the relay URL before any Argon2id work: `validate_ws_url`, not `/v2/relay`, no fragment, path `/v1/relay`. Cleartext `ws://` outside loopback needs `allow_insecure_ws`. The URL then passes `check_hint` as operator input and the dial runs under that address policy. It derives the mailbox of the current epoch, dials with no `init_frame`, and derives and dials the neighbouring epoch only after a relay `offline`. The attempt is bound to the first stream that answers `ready`: no second dial follows a later failure. Two `offline` answers end with `meeting_not_found`. The PAKE initiator runs on that stream, and the host is recorded as an unconfirmed claim that needs the SAS (`Roster::apply_meeting_pair_outcome`), or stays `Active` when the same keys were already confirmed. No route is persisted. |

The host registers on `ws://` only on loopback. `MeetingHostOptions.listener` keeps the write timeout and power profile but cannot turn standby or `fast_open` back on.

## Pre-auth limits, state store, and policy dialing

- **`PreAuthRateLimiter` and `InboundRouter`:** Guards `InboundRouter`, `SessionDriver::accept`, and `drive_pair_responder` with partitioned trusted vs. untrusted (`Relay`/`Broker`) half-open quotas, IPv6 `/64` + unattributed buckets, per-key concurrent half-open limits, LRU eviction-overflow throttling, and RAII `HalfOpenGuard` tracking, using a `0 Hz` event-driven expiry model that evicts stale entries on arrival or queue demand without periodic wake timers. `InboundRouter` separates `0x01` and `0x02` inbound handshakes into isolated queues and rate limiters, while `set_pair_enabled(false)` disables and clears both v1 and v2 pair queues.
- **`StateStore` and `RosterStamp` caching:** Opens state directories with `0o700` permissions (rejecting symlinks) and syncs the directory and every ancestor up to the first one it may not open on every open, validates `0o600` regular-file permissions before loading keys/rosters, serializes `load_or_generate_identity` with `.identity.lock` and roster transactions with `.roster.lock`, `init_roster_if_absent` initializes an absent roster or validates an existing one under `.roster.lock` without rewriting it, and writes `identity.json` (`Zeroizing` wrappers), `roster.json`, and `groups.json` via `0o600` temp-file `sync_all`, atomic rename, and a directory `fsync` before reporting success. `store_change_notifier` exposes reactive `Notify` wakes on writes while `RosterStamp` skips unchanged reloads on hot paths, and `open_sealed_existing_fast` avoids redundant ancestor metadata scans on short-lived `.extension` runs. Each roster or group transaction holds its `flock` and reloads the file inside it, so concurrent handles and processes never lose updates. A sealed store (`StateStore::open_sealed`, used by `tendril_endpoint_new_sealed`) keeps the same transactions but writes `rt-roster.sealed` and `rt-groups.sealed`, sealed with XChaCha20-Poly1305 under a key derived from the identity, provides crash-safe two-phase rekeying via `rekey_sealed_with` (`rt-rekey.sealed`, replayed or cleaned up automatically by `open_sealed` and `open_sealed_existing_fast`), and refuses identity reads and writes because the binding keeps the identity sealed itself (see [Sealed local state](groups.md#sealed-local-state)).
- **Event-driven announcing and session idle teardown:** `RouteAnnouncer::set_external_monitor(active)` pauses the redundant `60 s` periodic poll timer when OS monitors (`NWPathMonitor` or Android `ConnectivityManager`) drive `refreshRoutes(snapshot)`. Connected `SessionDriver` and `V2SessionDriver` instances accept an opt-in application-data `idle_timeout` (`idle_timeout_ms`, rejecting `0`), resetting the inactivity deadline only on application `DATA` frames while ignoring protocol keepalives, cover traffic, and route updates.
- **`dial_with_policy_verified`, `race_candidates`, & `SessionDriver::connect_with_policy`:** Drive `PathPlanner` over Tokio `JoinHandle`s (`local < direct < overlay < p2p < relay < broker`) using deadline-driven candidate racing rather than fixed interval polling, gating candidate activation on Noise `HostHello` verification rather than raw TCP connect so decoy paths cannot blackhole healthy fallback paths.
