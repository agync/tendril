---
type: Reference
title: FFI ABI and cross-language bindings
description: Callback-free C ABI surface, group mesh calls, thin Go/Python/Node bindings, and Gate #7 binary size and FFI latency baselines.
status: stable
tags: [reference, ffi, bindings]
---

# FFI ABI and cross-language bindings

Tendril keeps one Rust core (`tendril-core` + `tendril-runtime`) across every target language. Host-language bindings delegate wire framing, Noise handshakes, pairing codes, roster persistence, rotation verification, and default-deny capability checks directly to Rust rather than duplicating protocol logic.

## Core architecture

```
Host app (Go / Python / Node.js)
  -> Thin language wrapper (mutex / GIL release / N-API Promise)
    -> C ABI (`tendril-ffi`) or direct Rust bridge (PyO3 / napi-rs)
      -> `tendril-runtime` (`InboundRouter`, `StateStore`, `SessionDriver`) + `tendril-core`
```

- **Shared inbound routing (`InboundRouter`):** Peeks each incoming stream's cleartext preamble under the pre-auth rate limiter and dispatches `0x01` and `0x02` `Intent::Pair` and `Intent::Session` streams onto protocol-isolated bounded queues (`InboundQueue`s for v1/v2 pairing and sessions) with isolated half-open budgets, rate limiters, and automatic expiration (`DEFAULT_PRE_AUTH_TIMEOUT`), so unconsumed pairing floods never block or starve `accept_session` (and vice versa), while `set_pair_enabled(false)` disables and clears both v1 and v2 pair queues and `close()` wakes waiting callers immediately.
- **Accept calls serve peers side by side (`AcceptPump`):** The session and pairing accept calls start a handshake for each queued stream and return the first that finishes, so a peer that connects and then stalls delays nobody else. Streams are taken only while a call waits and no finished result does. A handshake still running when its call returns goes on, and a later call gets its result, or its error if it fails while that call waits. An accepted session waits up to 10 s for an accept call and is then dropped. A finished pairing waits until a call takes it. `close()` ends the calls and the handshakes at once, except that a pairing claim that is being stored is finished first, which can be after `close()` has returned. A claim whose code is still being hashed ends without an answer and pairs nobody. In the C ABI, sessions of an endpoint with groups take the same way: the group pumps start their handshakes, at most 16 wait for an accept call, and an accept call keeps to its `timeout_ms`.
- **Durable roster persistence:** Host key rotations and rotation-fork revocations during `connect`, as well as CRL updates (including session-terminating `0x03 REVOCATION` frames), are persisted to `StateStore` across `tendril-ffi`, Python, and Node. These native `Endpoint` bindings assume single-process ownership of a `state_dir` (persisting atomic snapshots under `.roster.lock`), whereas multi-process CLI workflows (`tendril serve` paired with CLI subcommands) coordinate via transactional `StateStore::update_roster` updates and live `RosterStamp` reloads. `tendril-ffi` also exposes `tendril_endpoint_new_from_state` and `tendril_{endpoint_export_identity,endpoint_export_roster,session_export_roster}_json` for hosts that keep identity and roster in their own storage. The Kotlin and Swift bindings use `tendril_endpoint_new_sealed` instead: they keep only the identity sealed by the Keystore or Keychain (`identity.sealed`), and the runtime persists roster and group state in the same `state_dir` (see [Sealed local state](../design/groups.md#sealed-local-state)).
- **Full-duplex session concurrency:** `tendril-runtime` splits streams into `PathReader` and `PathWriter` (`PathStream::into_split`) behind `ConcurrentSession` (`reader -> writer -> machine -> roster -> pending_events` lock ordering, `shutdown()` wakeup, and fresh `current_unix_secs` reads inside `next_event_now`), so parked `poll_event` / `PollEvent` calls do not block `send_data`, `rekey`, `authorize`, or `close` / shutdown across FFI, Go, Python, and Node.
- **Go (`bindings/go`):** Links `libtendril_ffi` through cgo against `crates/tendril-ffi/include/tendril.h`, rejecting embedded NUL bytes in string parameters.
- **Python (`bindings/python`):** Builds a PyO3 `abi3-py39` extension module (`tendril._tendril`) with `unsafe_code = "forbid"`, releasing the GIL via `py.detach` around Argon2 derivation (`compute_code_mac`) and every `Endpoint`/`Session` (`Arc<ConcurrentSession>`) lock, disk I/O, or blocking runtime operation (`info_json` is a lock-free metadata serialization).
- **Node.js (`bindings/node`):** Builds a `napi-rs` 3 native addon on N-API v8 (`index.node`) with `unsafe_code = "deny"` (the `#[napi]` macros emit `allow(unsafe_code)` registration code, so `forbid` cannot be used), validating safe non-negative integers (`0..=Number.MAX_SAFE_INTEGER`) at the JS/N-API boundary and offloading Argon2 (`computeCodeMac`) and async `Endpoint`/`ConcurrentSession` operations onto Tokio so the JS event loop stays responsive.

## C ABI surface (`crates/tendril-ffi`)

`crates/tendril-ffi/include/tendril.h` is manually maintained in lockstep with `crates/tendril-ffi/src/lib.rs`, exports key-length constants (`TENDRIL_KEY_LEN = 32`, `TENDRIL_SIGNING_PUB_LEN = 1984`, `TENDRIL_SIGNING_HASH_LEN = 32`, `TENDRIL_MLDSA65_PUB_LEN = 1952`, `TENDRIL_MLDSA65_SIG_LEN = 3309`), and defines `TendrilMlDsa65Signer` alongside a polled C ABI (callback-free except optional external ML-DSA-65 custody callbacks) backed by a multi-threaded Tokio runtime:

| Symbol Group | Representative Functions | Ownership & Error Contract |
|---|---|---|
| Status & cleanup | `tendril_last_error`, `tendril_last_error_code`, `tendril_string_free` | Negative `TendrilResult` populates UTF-8 char-boundary truncated thread-local error buffer and a stable machine code (`tendril_last_error_code`, `""` when the failure is untyped; see [Authenticated refusal](#authenticated-refusal)); heap strings returned via `char **` are zeroized and released with `tendril_string_free` |
| Vector & core helpers | `tendril_device_id`, `tendril_fingerprint_host`, `tendril_fingerprint_device`, `tendril_pairing_sas`, `tendril_compute_code_mac`, `tendril_verify_rotation_chain_json`, `tendril_verify_grant_json`, `tendril_verify_wake_tag` | Pure delegation to `tendril-core` and `tendril-runtime` with early out-pointer validation and `catch_unwind` panic boundaries; `tendril_verify_wake_tag` checks an epoch-blinded wake tag over the `+-1` hour window |
| Endpoint lifecycle | `tendril_endpoint_new`, `tendril_endpoint_new_from_state`, `tendril_endpoint_new_sealed`, `tendril_endpoint_new_sealed_with_options`, `tendril_endpoint_close`, `tendril_endpoint_free`, `tendril_endpoint_info_json`, `tendril_endpoint_export_identity_json`, `tendril_endpoint_export_roster_json`, `tendril_endpoint_configure_transports_json`, `tendril_endpoint_mint_relay_ticket`, `tendril_endpoint_serve_direct`, `tendril_endpoint_serve_relay`, `tendril_endpoint_serve_relay_v2`, `tendril_endpoint_serve_p2p`, `tendril_endpoint_serve_p2p_v2`, `tendril_endpoint_set_external_path_monitor`, `tendril_endpoint_issue_code`, `tendril_endpoint_pair_initiate`, `tendril_endpoint_pair_v2_initiate`, `tendril_endpoint_pair_accept`, `tendril_endpoint_pair_v2_accept`, `tendril_endpoint_confirm_peer`, `tendril_endpoint_peers`, `tendril_endpoint_mint_grant`, `tendril_endpoint_revoke_peer`, `tendril_endpoint_revoke_peer_with_options`, `tendril_endpoint_revoke_peer_listing`, `tendril_endpoint_set_refusal_policy_json`, `tendril_endpoint_clear_refusal_notice`, `tendril_endpoint_pending_hosts`, `tendril_endpoint_remove_pending_host`, `tendril_endpoint_revoke_pending_host`, `tendril_endpoint_forget_host`, `tendril_endpoint_add_trust_anchor`, `tendril_endpoint_revoke_trust_anchor`, `tendril_endpoint_mint_enrollment_token`, `tendril_endpoint_enroll_initiate` | Opaque `TendrilEndpoint *`; NULL or empty `state_dir` selects ephemeral in-memory operation unless `tendril_endpoint_new_from_state` supplies in-memory identity/roster JSON; `tendril_endpoint_new_sealed` takes a required `state_dir` plus caller-sealed identity JSON and lets the runtime persist roster and group state in `rt-roster.sealed` and `rt-groups.sealed`, sealed under an identity-derived key (without an identity one is generated and nothing is written, so the caller saves it and reopens with it; `roster_json_opt` needs the identity and is parsed and written only for a directory with no runtime state; existing state without an identity, another identity, or a tampered file returns NULL, see [Sealed local state](../design/groups.md#sealed-local-state)); `tendril_endpoint_new_sealed_with_options` extends sealed creation with optional JSON `options_json_opt` (`runtime_profile`: `"default"` or compact `"extension"`, whose two blocking threads host name lookups share with the hash of a Wire v1 pairing from a URI, so lookups that hang on both can end that pairing with a timeout, `client_only` failing closed with `TENDRIL_ERR_INVALID_ARG` on listener/hosting/listen-group operations, and `power_profile`: `"standard"` or `"low_power"`) plus optional `TendrilMlDsa65Signer` external ML-DSA-65 custody with immediate entry RAII `drop_ctx` ownership guaranteed on both error returns and final free; `tendril_endpoint_configure_transports_json` configures managed relay admission, P2P relay pools/tokens, `power_profile`, and persistent `WakeProvider` instances via `TransportConfigInput` (`#[serde(deny_unknown_fields)]`, `ZeroizeOnDrop`) accepting keys: `relay_auth_secret`, `relay_ticket`, `p2p_relay_mode`, `p2p_relay_urls`, `p2p_pkarr`, `p2p_advertise_direct_addrs`, `p2p_allow_private_addrs`, `p2p_ephemeral`, `p2p_port_mapping`, `p2p_bind_addrs`, `p2p_relay_auth_token`, `p2p_api_secret`, `power_profile`, `wake_url`, `wake_adapter` (`webhook`, `unified_push`, `apns`, `apns_h2`, `fcm`), `wake_secret_b64`, `wake_auth_token`, `wake_pre_wake`, `wake_retry_delay_ms`, `wake_retry_max_delay_ms`, `wake_max_attempts`, `wake_timeout_ms`, `wake_coalesce_secs`, `wake_apns_mode` (`background`, `mutable_alert`), `wake_apns_topic`, `wake_apns_loc_key`, `wake_apns_team_id`, `wake_apns_key_id`, `wake_apns_p8_pem`, `wake_apns_client_cert_pem`, `wake_apns_client_key_pem`, `advertised_endpoints`, `relay_auth_origins`, `advertise`, `route_policy`, and `sign_routes` (see [Pairing URIs and routes](#pairing-uris-and-routes)); `tendril_endpoint_set_external_path_monitor` toggles external OS path monitor control to pause redundant periodic announcer timers; `tendril_endpoint_mint_relay_ticket` signs Tier 3 `RelayTicket` JSON; `tendril_endpoint_serve_relay_v2` binds a `/v2/relay` listener (explicit `peer_id_opt` serves active non-CRL-revoked peers only; `NULL` starts the dynamic roster supervisor for eligible `Active` and `Pending` peers and succeeds with zero peers after validating `relay_url` and `expected_host`, returning the canonical base URL without fragment when zero peers bind immediately); `tendril_endpoint_close` wakes parked accepts before `tendril_endpoint_free`, and `tendril_endpoint_free` closes the inbound router, stops hosting and the route announcer, and shuts down the group hub; manual `tendril_endpoint_pair_initiate` / `tendril_endpoint_pair_v2_initiate` (PAKE `0x02`) record hosts in `pending` state requiring `tendril_endpoint_confirm_peer` before `connect`; `tendril_endpoint_pair_v2_accept` accepts inbound `0x02` PAKE pairing; `tendril_endpoint_add_trust_anchor` and `tendril_endpoint_mint_enrollment_token` enable opt-in M2M enrollment acceptance with atomic nonce burning prior to response transmission; `tendril_endpoint_serve_p2p` binds a deterministic HKDF-derived `iroh` listener (`"default"` for n0 public relays, alias `"n0"`, `"disabled"`/`"local"`, or relay URL) when compiled with `p2p-iroh`; `tendril_endpoint_serve_p2p_v2` binds per-peer hourly epoch-blinded `iroh://v2` listeners synced with the roster |
| Meetings | `tendril_endpoint_meeting_open`, `tendril_endpoint_meeting_wait`, `tendril_endpoint_meeting_close`, `tendril_endpoint_pair_meeting`, `tendril_meeting_mailbox_pub`, `tendril_meeting_mailbox_pub_for_url` | JSON in and out like the pairing calls; see [Meeting mailboxes](#meeting-mailboxes). The mailbox helpers write only a 32-byte public key into the caller's buffer |
| Share links | `tendril_parse_share_uri_json`, `tendril_endpoint_issue_share_uri`, `tendril_endpoint_list_shares_json`, `tendril_endpoint_withdraw_share`, `tendril_endpoint_kick_share_device`, `tendril_session_connect_share` | Revocable `tendril://share` links over Wire v2 (`sk` and `transport_seed` never returned); see [Revocable share links](#revocable-share-links) |
| Session lifecycle & polling | `tendril_session_connect`, `tendril_session_connect_v2`, `tendril_session_connect_with_options`, `tendril_session_await_host_confirmation`, `tendril_session_accept`, `tendril_session_accept_v2`, `tendril_session_shutdown`, `tendril_session_free`, `tendril_session_export_roster_json`, `tendril_session_peer_id`, `tendril_session_send_data`, `tendril_session_poll_event`, `tendril_session_grant`, `tendril_session_authorize`, `tendril_session_authorize_path`, `tendril_session_path`, `tendril_session_route_json`, `tendril_session_rekey`, `tendril_session_close` | Opaque `TendrilSession *` remains valid after `tendril_endpoint_free` and supports concurrent send/authorize/poll/peer_id/shutdown; `tendril_session_connect_v2` and `tendril_session_accept_v2` drive Wire `0x02` pseudonymous sessions with padded/jittered transport; `tendril_session_peer_id` writes the Noise-authenticated roster peer identifier (`dev_<hex16>` on responder, `target_host_id` on initiator) without blocking parked `tendril_session_poll_event` calls while `tendril_session_authorize` remains required for capability checks; `tendril_session_send_data` checks `len <= MAX_APP_DATA_LEN` before reading caller buffers; `tendril_session_poll_event` validates `out_event_json` before polling and returns `TENDRIL_OK` (`0`), `TENDRIL_WOULD_BLOCK` (`1`), or `TENDRIL_EOF` (`2`). `tendril_session_shutdown` drops messages the app has not read without a notice. `tendril_session_close` still hands out messages that have already arrived on later polls; messages still in the transport are dropped without a notice |
| Byte streams | `tendril_session_is_stream`, `tendril_session_open_stream`, `tendril_stream_read`, `tendril_stream_write`, `tendril_stream_shutdown_write`, `tendril_stream_close`, `tendril_stream_abort`, `tendril_stream_cancel`, `tendril_stream_free` | Opaque `TendrilStream *`, valid after its session and endpoint were freed. Every call but `tendril_stream_free` is safe on any thread at any time; buffers stay the caller's. See [Byte streams](#byte-streams) |

### Pending host claims

An unpinned pairing leaves the learned host as an unconfirmed claim until `pair.confirm` (`spec/pairing-v1.md` Section 5). Every surface lists and discards claims the same way, and a claim is revoked only by the `device_id` derived from its static key in the handshake, never by the `host_id` it names.

| Surface | List | Remove (drops claims naming `host_id`, revokes nothing) | Revoke (by `device_id`) |
|---|---|---|---|
| CLI | `tendril pending list` | `tendril pending remove <host_id>` | `tendril pending revoke <device_id>` |
| C ABI | `tendril_endpoint_pending_hosts(ep, out_json)` | `tendril_endpoint_remove_pending_host(ep, host_id)` | `tendril_endpoint_revoke_pending_host(ep, device_id)` |
| Web | `pendingHosts()` | `removePendingHost(hostId)` | `revokePendingHost(deviceId)` |

The list is a JSON array, oldest first, of `{"host_id", "device_id", "name", "static_pub", "signing_pub_hash", "rotation_seq", "min_wire_version", "pairing_sas"}`. Remove drops only claims, never a roster entry (an inbound `Pending`, `Active` or `Revoked` entry under the same id is untouched). Remove and revoke return `TENDRIL_ERR_NOT_FOUND` when nothing matches. Python and Node name them `pending_hosts`, `remove_pending_host`, `revoke_pending_host` (`pendingHosts`, `removePendingHost`, `revokePendingHost`).

### Peers, session path and path checks

| Call | Contract |
|---|---|
| `tendril_endpoint_peers(ep, out_json)` | JSON array ordered by `peer_id`, the key to pass to connect, confirm and revoke. Each row is `{"peer_id", "device_id", "name", "kind", "direction", "state", "fingerprint", "min_wire_version", "has_routes", "unlinked_key_hint", "shared_signing_key_peers"}`. `direction` is `host` when `kind == "host"` and `device` otherwise (reflects stored `kind`, not an authenticated host-pin check: an inbound peer can supply `kind: "host"`). `state` is `pending`, `active` or `revoked`, and an entry that a stored CRL or a revoked sibling key blocks reads `revoked`. `shared_signing_key_peers` lists other non-manifest-pinned `peer_id`s (sorted, in any state) pinning the same signing key with a different static key, and `unlinked_key_hint` is `true` when that list is non-empty: a hint, not proof that they are one device (revoking one still revokes the other). `name` and `kind` are chosen by the peer: treat them as untrusted display text. No key, SAS, secret, route or grant is listed. Unconfirmed host claims are listed by `tendril_endpoint_pending_hosts`, and group members pinned only from a manifest are not listed. |
| `tendril_session_path(sess, out_path)` | `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`; more values may be added. It names the path provider, not the network: `p2p` may still pass through a relay. |
| `tendril_session_route_json(sess, out_json)` | Privacy-preserving JSON descriptor `{"provider", "path_class": "lan"|"remote", "upgraded"}` (`spec/wire-v1.md` Section 5.3, `spec/pairing-v1.md` Sections 6.3 and 6.8 rule 2). Never exposes any remote IP address, port, hostname, endpoint URL, hint, or ICE candidate. On in-place upgrade cutover, `tendril_session_poll_event` emits `{"event": "route_changed", "route": {"provider", "path_class", "upgraded"}}`. |
| `tendril_session_authorize_path(sess, action, path, out_allowed)` | Default-deny check of `action` (`fs.read`, with no `:`) on `path` (`/photos/a.jpg`) against the grant of the session, with `out_allowed = 1` when it covers the path. A grant `fs.read:/photos/*` covers what is below `/photos`, and `fs.read:/photos/a.jpg` that path alone. |

**Path text.** A path must be absolute and hold no segment of only dots and spaces (`.`, `..`, `..%20`), no `//`, trailing slash, `*`, `?`, `#`, backslash or control character: write `?` as `%3F` and `#` as `%23`. Names with spaces or accents are refused unless percent-encoded, in the grant and in the check alike:

| Grant | Path checked | Allowed |
|---|---|---|
| `fs.read:/photos/*` | `/photos/Summer%202026.jpg` | yes |
| `fs.read:/photos/*` | `/photos/Summer 2026.jpg` | no |
| `fs.read:/photos/%C3%A9t%C3%A9.jpg` | `/photos/%C3%A9t%C3%A9.jpg` | yes |
| `fs.read:/photos/*` | `/photos/%2e%2e/secret` | no |

`spec/grants-v1.md` and the comment on `tendril_session_authorize_path` in `tendril.h` give the whole rule for `%` escapes. Make the grant and the check with the same encoder: a character such as `(` may be written raw or as `%28`, and the two do not match. Grants issued before 0.6 may need to be minted again ([upgrading](upgrading-0.6.md#percent-escapes-in-path-capabilities)).

**Decoding.** The library compares the encoded text and never decodes it. An app that opens a file decodes the path exactly once, after the check, and uses the decoded name only as the sequence of path components that was checked. Decode the checked text itself and never parse it as a URL, which cuts at `?` and `#`: use `url.PathUnescape` (Go), `urllib.parse.unquote(p, errors="strict")` (Python), `decodeURIComponent` (Node and web), `URLDecoder.decode(p.replace("+", "%2B"), "UTF-8")` (Kotlin and Java) or `removingPercentEncoding` (Swift). Do not Unicode-normalize or case-fold the decoded names before opening them. Check paths with `tendril_session_authorize_path`: `tendril_session_authorize` compares capability text and does no path check.

#### Per-language peer and path surface

| Binding | Peers | Path | Route JSON / Descriptor | Path check | Pairing error |
|---|---|---|---|---|---|
| Go | `(*Endpoint) Peers() ([]Peer, error)` | `(*Session) Path() (string, error)` | `(*Session) RouteJSON() (string, error)`, `(*Session) Route() (SessionRoute, error)` | `(*Session) AuthorizePath(action, path string) (bool, error)` | `*PairingError{Code, Message string}` |
| Python | `Endpoint.peers() -> str` (JSON) | `Session.path` property -> `str` | `Session.route_json() -> str` | `Session.authorize_path(action, path) -> bool` | `PairingError(RuntimeError)` with `.code` |
| Node | `peers(): Promise<string>` | `readonly path: string` | `routeJson(): string` | `authorizePath(action: string, path: string): boolean` | `Error` with `.code` |
| Kotlin | `fun peers(): String` (JSON) | `fun path(): String` | `fun routeJson(): String`, `fun route(): TendrilSessionRoute` | `fun authorizePath(action: String, path: String): Boolean` | `TendrilPairingException : IllegalStateException`, `getCode()` |
| Swift | `func peers() throws -> String` (JSON) | `func path() throws -> String` | `func routeJson() throws -> String`, `func route() throws -> TendrilSessionRoute` | `func authorizePath(_ action: String, path: String) throws -> Bool` | `TendrilError.pairing(code: String, message: String)` |
| Web | `peers(): Peer[]` | `readonly path: ProviderName` | `readonly routeInfo: SessionRoute \| null`, `routeJson(): string` | `authorizePath(action: string, path: string): boolean` | `Error` with `.code` |

The session write limit is the transport configuration key `session_write_timeout_ms` (1000 to 120000, default 30000; refused outside). It limits one write on a session opened after the call. It does not apply to group pools, which keep their own 1 s write limit on purpose. C, Python and Node pass it in the transport configuration JSON; Go has `RouteConfig.SessionWriteTimeoutMs`, and Kotlin and Swift have `configureRoutes(sessionWriteTimeoutMs)`. A value of 0 means unchanged in Go's `RouteConfig` and is refused in Kotlin and Swift. Web has its own transport and no such key.

Node `authorize(requestedCap: string)` returns a plain `boolean`. In every binding `authorize` compares capability text only: use the path check for paths.

**One path encoder for every language.** The check compares text, so encode the grant and the check the same way, also when they run in different languages: JavaScript's `encodeURIComponent` on each path segment, the segments joined with `/`. It leaves `A-Z a-z 0-9 - _ . ! ~ ' ( )` raw and writes every other byte of the UTF-8 name as `%XX` in uppercase. A name with `*` has no accepted form in a path, raw or escaped. Nothing normalizes Unicode, so an NFC and an NFD name differ. For example, `a&b (1)+é` becomes `a%26b%20(1)%2B%C3%A9`.

| Language | Encode one segment `s` |
|---|---|
| JavaScript (Node, web) | `encodeURIComponent(s)` |
| Python | `urllib.parse.quote(s, safe="!'()")` |
| Go | `url.QueryEscape(s)`, then `+` to `%20`, `%21` to `!`, `%27` to `'`, `%28` to `(`, `%29` to `)` |
| Kotlin and Java | `URLEncoder.encode(s, "UTF-8")`, then the Go replacements and `%7E` to `~` |
| Swift | `addingPercentEncoding` with exactly the raw characters above as the allowed set, not `.urlPathAllowed` |

### Granting on an open session

`tendril_session_grant(sess, caps_json, ttl_secs, out_grant_json)` mints a grant for the peer of an accepted session, saves it, makes it the grant of the session and sends it. A host grants in its accept loop, and needs no other channel to hand the grant over:

```c
TendrilSession *sess = tendril_session_accept(ep, 30000);
char *peer = NULL;
if (sess && tendril_session_peer_id(sess, &peer) == TENDRIL_OK) {
    /* Your policy: for example "[\"notes.sync\"]", or NULL when this peer gets nothing. */
    const char *caps = caps_for_peer(peer);
    uint8_t allowed = 0;
    if (caps && tendril_session_authorize(sess, "notes.sync", &allowed) == TENDRIL_OK && !allowed) {
        char *grant = NULL;
        if (tendril_session_grant(sess, caps, 86400, &grant) == TENDRIL_OK) {
            tendril_string_free(grant); /* authorize allows notes.sync from here on */
        }
    }
    tendril_string_free(peer);
}
```

Choose the capabilities by the peer id. Fixed ones for every admitted peer give each paired device the same access. To take a capability away, change that policy first and then revoke the nonce of the grant: in the other order the loop grants it again on the next connect.

| Side | What happens |
|---|---|
| Host | `tendril_session_authorize` allows the capabilities as soon as the call returns |
| Client | Gets a `grant_updated` event, keeps the grant in its roster and presents it on every later connect that names no grant, over any route |
| Client whose held grant has expired, has less than 60 s left or was signed by a key the host has rotated | Connects without a grant, and the loop above grants again |

- **It is for the host only.** On a dialed session the call returns `TENDRIL_ERR_INVALID_ARG` and mints nothing. A client's `authorize` tells what the client may do on the host: never use it to decide what the host may do.
- **Replacing is not revoking.** A new grant replaces the grant of the session as a whole, but a client can present the earlier one again until it expires, its nonce is revoked or the peer is revoked. A check on the session is no protection against a modified client that presents an older, wider grant. Use short lifetimes.
- **A grant that expires ends its capabilities, not the session.** `authorize` denies from that moment and data still flows, so check before you act on what a peer sends. Grant again on the open session to restore access.
- **A grant that fails its check counts as no grant.** This covers a grant that has expired, is not valid yet, is revoked or has a bad signature. The peer keeps the session and gets no capability from that grant. A failed grant that a client sends on an open session leaves the earlier one in place. Revoking the peer still ends the session.
- **`{"event": "grant_rejected", "reason": "..."}`** reports a grant that a host refused or that either side dropped, once. `reason` is a stable code such as `grant_denied` or `invalid_signature`. The C ABI and the Go, Kotlin, Swift, Node and Python bindings have no periodic check: they notice a dropped grant at the next REKEY or revocation list, not at its expiry. Only an open stream with a `required_cap` checks the grant every second, and then ends with `stream_denied`. Call `authorize` before each use, and renew before `not_after`. A Rust host that calls `tick` and a web page that calls `TendrilWebSession.tick()` also notice it there. A client reports a delivered grant that does not verify only in its log.
- **The call can block** for the session write limit (30 s by default). Another thread may close or shut down the session meanwhile, which ends the wait.
- **After a failed write** the session ends. Until it has, `authorize` answers by the grant it had before, and then it denies everything. The new grant can be saved on the host without having reached the client. Grant again on the next session.
- **A revoke of the peer in the same process** makes `authorize` deny at once and ends the session: a waiting poll returns `peer_revoked`, and so does the next send, on an accepted and on a dialed session. Node and Python raise their general error for a message session, with the text `peer is revoked` and no code of its own.
- **A revoke by another process** on the same state directory stops the next `tendril_session_grant`, but an open session does not see it until this process loads its roster again, which a restart or a roster change of its own does.

| Failure | Return code | `tendril_last_error_code` |
|---|---|---|
| Dialed session, bad JSON, null argument | `TENDRIL_ERR_INVALID_ARG` | empty |
| Bad capability, lifetime of 0 | `TENDRIL_ERR_INVALID_ARG` | `invalid_capability`, `invalid_timestamp` |
| More than 32 KiB of grant JSON | `TENDRIL_ERR_INVALID_ARG` | `frame_too_large` |
| Peer not on the roster, or known only as a host under a custom host id: pair it as a device | `TENDRIL_ERR_NOT_FOUND` | `peer_not_found` |
| Peer not confirmed, or revoked | `TENDRIL_ERR_PROTOCOL` | `peer_pending`, `peer_revoked` |
| The session has ended or is closing. The grant may be saved | `TENDRIL_ERR_PROTOCOL` | `closed` or `session_closed` |
| The write failed: the grant is saved, not delivered, and the session ends | `TENDRIL_ERR_PROTOCOL` | `timeout` or `io` |
| The grant could not be saved, so it was not sent | `TENDRIL_ERR_INTERNAL` | `storage` |

**How a client keeps a grant.** The first grant of a session is stored before its event is returned. Later ones are stored at most once a second, the newest wins, and the end of the session stores the one that waits, so closing a client session can take up to 2 s longer when the disk or another process holds it up. The write then finishes on its own. When storing fails, the session keeps the grant, a warning is logged and the next connect presents what was stored before. An endpoint without a state directory keeps the grant in memory. A process that exits without closing the session, or frees the endpoint and then the session without a close, can lose a grant that arrived within a second of another. Two sessions to one host can store in either order: the last one stored wins. A grant of more than 32 KiB, which only another implementation sends, works for its session and is not kept.

**What is presented, and what stays.** The client checks a kept grant before each connect and leaves it out when it has expired, has less than 60 s left, was signed by another key or is on a revocation list this device holds. Only a new delivery replaces a kept grant, and revoking the host clears it. A failed check or a lost connection deletes nothing. A grant that the application passes itself is presented without these checks.

**When a 0.5 host ends the session over the kept grant.** Such a host drops a session whose grant fails its check, for example because the nonce was revoked on the host only or the clocks differ. It sends no reason. The connect succeeds, and the session then ends before any event: `tendril_session_poll_event` returns `TENDRIL_EOF`, or `TENDRIL_ERR_PROTOCOL` with the code `io`. A network failure looks the same, so try again first. If it goes on, connect with `"skip_held_grant": true` in `tendril_session_connect_with_options` (`ConnectOpts::with_skip_held_grant` in Rust). That connect names no grant and leaves the kept one stored, and the next `tendril_session_grant` of the host replaces it. A `grant` given beside the option is presented.

#### Per-language grant surface

| Binding | Grant (host) | Leave the kept grant out (client) | Failure with a code |
|---|---|---|---|
| Go | `(*Session) Grant(caps []string, ttlSecs uint64) (string, error)` | `ConnectOptions.SkipHeldGrant` | `*GrantError{Code, Message string}` |
| Python | `Session.grant(caps: list[str], ttl_secs: int = 3600) -> str` | `skip_held_grant=True` | `RuntimeError` with `.code` |
| Node | `grant(caps: string[], ttlSecs?: number \| null): Promise<string>` | `"skipHeldGrant": true` in the options of `connectWithOptions` | `Error` with `.code` |
| Kotlin | `fun grant(capsJson: String, ttlSecs: Long = 3600): String` | `connectWithOptions(..., skipHeldGrant = true)` | `TendrilGrantException : IllegalStateException`, `getCode()` |
| Swift | `func grant(capsJson: String, ttlSecs: UInt64 = 3600) throws -> String` | `connectWithOptions(..., skipHeldGrant: true)` | `TendrilError.grant(code: String, message: String)` |
| Web | none: a browser never hosts | `skipHeldGrant: true` | none |

Each grant call is `tendril_session_grant` with the rules above. A dialed session and bad input fail as other session calls do, with no code. In Go and Kotlin a grant on a closed session handle has the code `closed`, and in Swift it throws `TendrilError.closed`. In Go `Close`, in Kotlin `close` and in Swift `free` end a call that is blocked. Kotlin refuses a negative `ttlSecs` before the native call.

Use the session call to grant to a connected peer. `mint_grant` (`MintGrant`, `mintGrant`) signs and stores a grant without sending it: use it for a grant that you hand over by other means, such as to a client that reads it from a file.

Rust hosts call `grant` or `deliver_grant` on `ConcurrentSession` and `ConcurrentV2Session`. An application that opens the session of a WebRTC upgrade itself passes `Roster::held_grant` as `initial_grant` and calls `set_route_ingest` on the new session, or later grants are not kept.

### Byte streams

A session can carry one full-duplex, flow-controlled byte stream in place of messages, for example to forward a TCP connection. Both sides ask for it, then both open it. How such sessions behave on the wire and in the runtime: [Byte stream sessions](../design/relay-and-runtime.md#byte-stream-sessions).

| Side | Asks with | Without agreement |
|---|---|---|
| Host | `"accept_streams": true` in `tendril_endpoint_configure_transports_json`, off by default | A message session |
| Client | `"stream": true` in `tendril_session_connect_with_options`, on Wire v1 and v2 | The connect returns `NULL` with `stream_unsupported` |

A host with `accept_streams` cannot serve 0.1.0 clients. Without the option nothing changes for a host. `max_streams` (1 to 4096, default 64) and `max_streams_per_peer` (1 to `max_streams`, default 8, or `max_streams` if that is lower) limit the accepted stream sessions that are open at once. A client over a limit reads `stream_busy`, and the accept returns `NULL` with an empty `tendril_last_error_code`: go on with the next accept. New values leave open streams alone. A configure call replaces the whole configuration, so repeat these keys in each one.

```c
/* Sends a request and reads the whole answer. Returns 0 when both sides finished. */
int ask(TendrilSession *sess, const uint8_t *req, size_t len) {
    TendrilStream *s = NULL;
    uint8_t buf[16384];
    size_t n;
    int32_t rc = tendril_session_open_stream(sess, NULL, 10000, &s);
    if (rc != TENDRIL_OK) return rc; /* tendril_last_error_code tells why */
    rc = tendril_stream_write(s, req, len, UINT64_MAX, &n);
    if (rc == TENDRIL_OK) rc = tendril_stream_shutdown_write(s);
    while (rc == TENDRIL_OK) {
        rc = tendril_stream_read(s, buf, sizeof buf, UINT64_MAX, &n);
        if (rc == TENDRIL_OK) use_answer(buf, n);
    }
    if (rc == TENDRIL_EOF) rc = tendril_stream_close(s, 10000);
    tendril_stream_free(s); /* aborts a stream that failed on the way */
    return rc;
}
```

| Call | Blocks | Returns |
|---|---|---|
| `tendril_session_is_stream(sess)` | no | `1`, `0`, or an error below 0 |
| `tendril_session_open_stream(sess, options_json, timeout_ms, out)` | until the peer has opened too, 1000 to 60000 ms | `OK`, or an error with `*out` `NULL` |
| `tendril_stream_read(s, buf, cap, timeout_ms, out_n)` | `timeout_ms` | `OK` with 1 to `cap` bytes, `WOULD_BLOCK` with 0, `EOF` when the peer has ended its side |
| `tendril_stream_write(s, data, len, timeout_ms, out_n)` | `timeout_ms` | `OK` when all bytes were accepted, `WOULD_BLOCK` when only `*out_n` were |
| `tendril_stream_shutdown_write(s)` | no | `OK`. The peer reads `EOF` after every accepted byte |
| `tendril_stream_close(s, linger_ms)` | `linger_ms`, 120000 at most | `OK` when the peer has read or discarded everything and has ended its side. Else the stream is aborted: `stream_timeout` |
| `tendril_stream_abort(s)` | no | `OK` |
| `tendril_stream_cancel(s, which)` | no | `OK`, or `INVALID_ARG` for another `which` |
| `tendril_stream_free(s)` | no | nothing |

A `timeout_ms` of 0 polls and `UINT64_MAX` waits for ever.

- **Accepted is not delivered.** A write returns when its bytes are in a local buffer of 256 KiB. `*out_n` counts them after an error too. An `OK` of `tendril_stream_close` does not prove that the peer read them: a peer that closes drops what it has not read. Only an answer from its application proves that.
- **Threads.** One read and one write run side by side. A second read waits for the first, and a second write for the first, within its own `timeout_ms`. Cancel, close and abort work from any thread at any time.
- **Cancel** ends one call with `WOULD_BLOCK`: the one that is running, else the next one. A call that waits for its turn is a next one. The stream goes on and no byte is lost. A call that ends for another reason at that moment leaves the cancel to the next call, so a loop that must stop always sees it. A binding with deadlines checks its deadline after each `WOULD_BLOCK` and goes on when it has not passed. Several cancels with no call to end count as one.
- **Close and abort** end running reads and writes with `stream_closed`. After a close the accepted bytes still leave. A second close waits for the first and returns the same result, whatever its own `linger_ms`; to cut a close short, abort.
- **Free** needs that no call is running or will start: abort or close, wait for the calls to return, then free. Without `tendril_stream_shutdown_write` before it the stream is aborted. After one it finishes in the background for 10 s at most, but only while another handle of the endpoint (the endpoint, a session, a stream) stays unfreed. The usual order of destructors (stream, session, endpoint) therefore cuts what has not left yet, and the peer reads `stream_reset`, not `EOF`. To be sure of the last bytes, call `tendril_stream_close` first.
- **Lifetime.** The stream keeps its session, the runtime and the identity alive, so also an external ML-DSA-65 signer: `drop_ctx` comes after the last session, stream and group is freed. `tendril_session_free` alone does not end an open stream.
- **Ending the session.** `tendril_session_close` ends the stream with its close code, and a poll returns the `closed` event, then `TENDRIL_EOF`. `tendril_session_shutdown` ends the stream like an abort, also one that finishes in the background after its free, and an open that runs; polls then return `TENDRIL_EOF` without a `closed` event. The peer is sure of a clean end only when `tendril_stream_close` returned `TENDRIL_OK` before (a stream that both sides had finished keeps it too): `EOF` from a read is not enough. When this side never called `tendril_session_open_stream`, a shutdown tells the peer nothing: it waits for its open timeout or for the free of the session, so use `tendril_session_close` there.
- **The session beside the stream.** `tendril_session_send_data` fails with `stream_session`. `tendril_session_grant` works. `tendril_session_poll_event` returns grants, `grant_rejected`, revocation lists and one `closed` event, and nobody has to call it. A received revocation list counts at once, but it may only be saved when its event is polled.
- **Revoking the peer** on this endpoint ends the stream at once, and a revoke by another process on the same state directory within about 2 s. Unread bytes are dropped.

| Option of the open | Values | Default |
|---|---|---|
| `window` | 65536 to 16777216 bytes that the peer sends ahead of what was read here | 1048576 |
| `max_send_window` | 65536 to 16777216, the same for this side's writes | 16777216 |
| `required_cap` | A capability that the grant of the session must allow, checked at the open and every second | none |
| `keepalive_ms` | 1000 to 3600000, or 0 for off. A peer that is silent for this time plus 10 s ends the stream | 60000 on an accepted stream, off on a dialed one |

A value out of its bounds, also of the open `timeout_ms`, fails with `stream_invalid_config`. Bad JSON and an unknown key fail with an empty code.

| Return code | `tendril_last_error_code` | Try a new connection? |
|---|---|---|
| `TENDRIL_ERR_INVALID_ARG` | `stream_invalid_config`, `stream_not_negotiated`, `stream_already_open`, `stream_session` | no |
| `TENDRIL_ERR_CLOSED` | `stream_open_timeout`, `stream_reset`, `stream_timeout` | yes |
| `TENDRIL_ERR_CLOSED` | `stream_busy` | yes, after a wait |
| `TENDRIL_ERR_CLOSED` | `stream_closed` (this side ended it), `peer_revoked` | no |
| `TENDRIL_ERR_REFUSED` | `stream_denied`: `required_cap` is missing, here or at the peer | no |
| `TENDRIL_ERR_REFUSED` | `refused_revoked`, `refused_pending`, `refused` | no |
| `TENDRIL_ERR_PROTOCOL` | `stream_protocol` | no |
| None: the connect returns `NULL` | `stream_unsupported` | no |

The first cause stays: every later call reports it.

#### Per-language stream surface

The host turns streams on once, the client asks on its connect, and both open:

| Binding | Host accepts | Client asks | Open |
|---|---|---|---|
| Go | `RouteConfig.AcceptStreams`, `MaxStreams`, `MaxStreamsPerPeer` of `ConfigureRoutes` | `ConnectOptions.Stream` | `(*Session) OpenStream(ctx, *StreamOptions) (*Stream, error)`, `IsStream()` |
| Kotlin | `configureStreams(acceptStreams, maxStreams, maxStreamsPerPeer)` | `connectWithOptions(..., stream = true)` | `openStream(window, maxSendWindow, requiredCap, keepaliveMs, openTimeoutMs): TendrilByteStream`, `isStream` |
| Swift | `configureStreams(acceptStreams:maxStreams:maxStreamsPerPeer:)` | `connectWithOptions(..., stream: true)` | `openStream(options:timeoutMs:) -> TendrilByteStream`, `isStream()` |

| | Go | Kotlin | Swift |
|---|---|---|---|
| Stream type | `*Stream`: a `net.Conn` with `CloseWrite` and `Abort` | `TendrilByteStream : Closeable` with `inputStream`, `outputStream` | `TendrilByteStream` with `read(maxLength:timeoutMs:)`, `write(_:timeoutMs:)` |
| End of the peer's side | `io.EOF` | `read` returns -1 | `TendrilError.eof` |
| Time limit | `SetDeadline`, `SetReadDeadline`, `SetWriteDeadline`, also while a call is blocked | `soTimeout`, `writeTimeout` (milliseconds, from the next call) | `timeoutMs` of each call |
| Error of a time limit | `os.ErrDeadlineExceeded`, a `net.Error` with `Timeout()` | `SocketTimeoutException` | `TendrilError.wouldBlock` |
| Accepted count of a write | the `n` of `Write` | `bytesTransferred` | `TendrilStreamWriteError.bytesAccepted` |
| Half close | `CloseWrite()` | `shutdownOutput()` | `shutdownWrite()` |
| Close | `Close()`, waits `StreamOptions.Linger` (10 s); returns at once with `BackgroundClose` | `close()` (10 s) or `close(lingerMs)` | `close(lingerMs:)` (10 s) |
| Abort | `Abort()` | `abort()` | `abort()` |
| Coded failure | `*StreamError{Code, Message}`; `stream_closed` matches `net.ErrClosed` | `TendrilStreamException : IOException`, `code` | `TendrilError.stream(code:message:)` |
| Coded failure of a session call (`stream_unsupported`, `stream_session`) | `*StreamError` | `TendrilStreamStateException : IllegalStateException`, `code` | `TendrilError.stream` |

- **A time limit leaves the stream as it was:** no byte is lost, repeated or reordered, in any of the three.
- **Close what you open.** `Close` or `Abort`. Go and Swift free a dropped stream, which may lose bytes the peer has not read; Kotlin never frees it.
- **A close ends cleanly:** the peer reads a normal end. After a failure of your own that left the data incomplete, abort, or the peer takes the part for the whole. A deferred `Close` (Go), `use {}` and try-with-resources (Kotlin, Java) and a `close` in a `defer` (Swift) close: abort first on the failure path.
- **A close that returns proves less than it seems:** the peer has read or discarded everything. Only an answer of its application proves that it read it.
- **Session first.** Close the stream before its session: `Session.Close` (Go), `TendrilSession.close` (Kotlin) and `free` (Swift) end an open stream as an abort does, and also end a blocked open. A Go or Swift stream keeps its session alive.
- **Go.** `ctx` ends `OpenStream`, and the session with it. `LocalAddr` is `tendril` and `RemoteAddr` the peer id, both of the network `tendril`. `net/http` runs over a stream with a listener that returns it once and a `DialContext` that returns it. Open such a stream with `StreamOptions.BackgroundClose`: `net/http` closes a connection while it holds a lock, and a close that waits for the peer would stall a cancelled request or `Server.Close`. `Close` then says nothing about delivery, and a program that exits, or closes the session, too early may lose the last bytes. With this option the stream closes the session when its wait is over, also after `Abort`: do not close it yourself. Without it, close the session after the stream. `RequiredCap` is a `*string`: nil asks for no capability.
- **Kotlin.** A refusal of a stream call is a `TendrilStreamException` with a `refused_*` code, not a `TendrilRefusedException`. There is no `Socket` subclass, and `Thread.interrupt` does not end a blocked read: use `close` or `abort`.
- **Swift.** `readAsync`, `writeAsync` and `closeAsync` each run on a thread of their own, off the cooperative pool and the dispatch queues. A waiting call costs that thread, so a pool of idle streams should wait in as few reads as possible. Task cancellation ends a waiting read with `CancellationError`, and a write with a `TendrilStreamWriteError` whose `underlying` is one; bytes already read are returned, so none is lost.

### Pairing calls and failure codes

`tendril_endpoint_pair_accept` and `tendril_endpoint_pair_v2_accept` wait up to `timeout_ms` for a pairing that succeeds. A wrong code, bad frame, hang-up, handshake timeout or rate limit is logged and the call keeps waiting. Once a claim is accepted the call returns it, even if the reply to the peer cannot be sent. Use one long accept call: with several at once, any of them may take the result. Claims are answered side by side. One still under way when the call returns goes on, and the next call returns it once it has finished. The call also ends:

- with `TENDRIL_WOULD_BLOCK` and an empty code when the time is used up
- with `TENDRIL_ERR_INTERNAL` and `storage` when state cannot be stored; after this error the pairing may exist, so read the peers list. A code whose accepted claim could not be stored is spent: issue a new one
- with `TENDRIL_ERR_CLOSED` when the endpoint is closed. Closing drops the pairings under way, but a claim that is being checked is still decided, possibly after the close has returned. If it is accepted, the pairing is stored but not returned: it is in the peers list, pending like any other until you confirm it, and its code is spent
- over Wire v1 only, with `pairing_code_burned` once failed guesses left no live code and M2M enrollment is off (a wrong Wire v2 guess burns nothing). When the last code burned between two calls, the next call says so, once

The guess budget, rate limits and handshake timeout are unchanged.

A pairing that the code check, the protocol or the roster refuses sets a stable code. Other failures, such as a bad argument or a timeout, may leave it empty.

| Situation | `tendril_last_error_code` |
|---|---|
| Malformed typed code, refused before any dial (`TENDRIL_ERR_INVALID_ARG`) | `pairing_code_invalid` |
| Pairing URI advisory `exp` past `60 s` grace, refused before any dial | `pairing_code_expired` |
| Wrong, expired, used or burned code, not told apart | `pairing_auth_failed` |
| Accept side, Wire v1: failed guesses left no live code | `pairing_code_burned` |
| Too many attempts | `rate_limited` |
| Wire v1: a short LAN code used on a remote path (Wire v2 says `pairing_auth_failed`) | `pairing_path_disallowed` |
| This device is revoked | `peer_revoked` |
| Enrollment token | `enrollment_token_expired`, `enrollment_token_replayed`, `enrollment_anchor_untrusted` |
| `confirm_peer`: SAS differs, or is missing but needed | `pairing_sas_mismatch`, `pairing_sas_required` |
| `confirm_peer`: unknown peer | `peer_not_found` |
| The host gave a reason this build does not know | `pairing_rejected` |

A typed code may be in any case, with or without hyphens. Confirming an `active` peer again succeeds without a SAS or with the pairing SAS, and fails with any other one.

The bindings raise their pairing error, listed [per language](#per-language-peer-and-path-surface), from the pair, enroll and confirm calls that fail with a code. A refusal stays the refusal error, a failure with no code stays the generic one, and the meeting calls keep their meeting error.

### Pairing URIs and routes

The FFI marshals the runtime's multi-route pairing, Day-2 connect and route announcement code (`spec/pairing-v1.md`); it adds no pairing, roster or egress logic. Every call works on state-directory, sealed and store-less endpoints, and every `out_json` string is freed with `tendril_string_free`.

| Function | Contract |
|---|---|
| `tendril_endpoint_issue_pairing_uri(ep, options_json_opt, out_json)` | Options `{"kind": "auto"\|"lan"\|"remote", "host_name", "sign_routes", "include_exp"}` (`kind` in any case; `include_exp` defaults to `false` until 1.0). Hints come only from the announced route set; add hints through `advertised_endpoints`. Returns `{"uri", "code_kind", "dropped", "uri_len", "qr_version_m", "route_seq", "expires_at"}`. `tendril_endpoint_issue_code` is unchanged. |
| `tendril_endpoint_pair_uri`, `tendril_endpoint_pair_v2_uri` `(ep, pairing_uri, name_opt, device_kind_opt, options_json_opt, out_json)` | Options `{"route_policy", "save_route", "endpoint", "code"}`. Wire v1 races the URI hints and commits once; Wire v2 tries rungs one at a time. When pairing with the URI's own code and `exp` is present, initiators refuse to dial once `now_unix > exp + 60` (`pairing_code_expired`, `committed: false`); the host TTL stays authoritative. An `endpoint` option is dialed alone and stored as an `operator` route. A `code` option replaces the URI code; an empty one fails `-1` (`pairing code invalid`) before any dial. Returns `{"device_id", "host_id", "sas", "status", "host_confirmed", "provider", "endpoint", "committed", "route_check", "routes_persisted", "routes_reason", "skipped"}`. A failure message names the skipped hints, each failed candidate and whether the code may be spent. |
| `tendril_session_connect`, `tendril_session_connect_v2` | A `NULL` or `""` `endpoint` dials the peer's stored routes; a non-empty one is an explicit operator endpoint, normalized and dialed alone. Both send `route_seq`, ingest route sets under the endpoint's route policy, record LKG affinity on winning stored connects (cleared on stored connect failure or route edits), and filter stored direct hints against the latest `NetworkSnapshot` reachability. A Wire v2 connect (`tendril_session_connect_v2`, or `tendril_session_connect_with_options` with `"wire": 2`, either explicit endpoint or stored routes) on an endpoint with a configured `WakeProvider` runs the wake: the hint goes out before the first attempt with `wake_pre_wake`, otherwise after a failed one, and retries with exponential backoff from `wake_retry_delay_ms` up to `wake_retry_max_delay_ms` (`4000 ms` default ceiling) up to `wake_max_attempts` times, so a woken session also negotiates and ingests routes and honours a recovery URI. Only an uncommitted miss a wake can fix (I/O, timeout, closed, or a relay reporting the host's mailbox `offline`, on every candidate) sends the wake hint or is retried; a committed attempt, a key, pin or grant failure, a relay admission refusal and a protocol failure such as no dialable stored routes are final. |
| `tendril_session_connect_with_options(ep, target_host_id, options_json)` | Options `{"wire": 1\|2, "grant", "skip_held_grant", "endpoint", "relay_host", "recovery_uri", "replace_routes", "route_policy", "idle_timeout_ms", "stream"}`. `stream` (a boolean, default `false`) asks for a [byte stream](#byte-streams) in place of messages. `idle_timeout_ms` (`>= 1`; `0` is rejected with `TENDRIL_ERR_INVALID_ARG`) enables opt-in session closure when no application `DATA` frames move for that interval. Without `grant` the connect presents the grant it [keeps from the host](#granting-on-an-open-session), if any; `skip_held_grant` (a boolean, default `false`) leaves that grant out and stored. `relay_host` is the expected relay host of an explicit `endpoint` (the Iroh relay mode for `iroh://`), as in `tendril_session_connect`. A `recovery_uri` (with or without `endpoint`) has its keys checked before session `msg3`; a signed one adds its hints and replaces the `signed` routes when its `rq` is newer, or with `replace_routes`. Its code is never sent. |
| `tendril_endpoint_set_peer_routes(ep, peer_id, routes_json)` | Replaces the `operator` routes with a JSON array of endpoint strings (at most six); one bad entry rejects the list and nothing is written. Clears stored LKG affinity for `peer_id`. Returns `0`, `TENDRIL_ERR_INVALID_ARG` for a bad list or `TENDRIL_ERR_NOT_FOUND` for an unknown peer or `TENDRIL_ERR_PROTOCOL` for a pending or revoked one. |
| `tendril_endpoint_peer_routes(ep, peer_id, out_json)` | `{"routes": [{"hint", "source"}], "route_meta": {"seq", "issued_at", "origin"} \| null, "last_route_set": {"outcome", "seq"} \| null}`. |
| `tendril_endpoint_clear_peer_routes(ep, peer_id, source_opt)` | `NULL` or `"operator"`, `"signed"`, `"committed"`, or `"all"`. `route_meta` is kept and stored LKG affinity for `peer_id` is cleared. |
| `tendril_endpoint_apply_route_uri(ep, pairing_uri, options_json_opt, out_json)` | Offline application of a fresh signed URI to the paired host whose `k` and `sh` it carries. Options `{"replace_routes", "route_policy"}`. Returns `{"peer_id", "applied", "reason", "route_seq"}`. |
| `tendril_endpoint_refresh_routes(ep, snapshot_json_opt, out_json)` | Host re-scan. `snapshot_json_opt` is `NULL` or the complete network snapshot `{"networks": [{"id", "iface", "if_index", "transports", "addrs"}]}`; a snapshot is retained (feeding `LocalReachability` on stored connects) and `NULL` re-enumerates natively (Android reuses the retained snapshot). `out_json` may be `NULL`, otherwise `{"route_seq", "changed"}`. |
| `tendril_endpoint_set_external_path_monitor(ep, active)` | Tells the endpoint's `RouteAnnouncer` whether an external OS path monitor owns interface updates (`active != 0`), pausing redundant periodic polling while active. |

**Configuration.** `tendril_endpoint_configure_transports_json` also accepts `advertised_endpoints` (array of hints), `relay_auth_origins` (array of `scheme://host[:port]`, each validated; relay admission material goes only to these origins or to the explicit endpoint of a call), `advertise` (`"auto"`, the default, or `"explicit"`), `route_policy` (`"all_signed"`, the default, `"committed_only"` or `"none"`) and `sign_routes` (default `true`). The crate feature `auto-advertise` (on by default) enables native interface enumeration for `advertise: auto`.

**Hosting.** Each endpoint owns a route announcer. The first `serve_*` call, pairing URI issuance or `tendril_endpoint_refresh_routes` makes the endpoint a host: from then on a served listener or a transport configuration change republishes the announced set, and a 60 s timer re-enumerates and sends scheduled route sets. `tendril_endpoint_close` ends hosting for good: afterwards `tendril_endpoint_issue_pairing_uri` and `tendril_endpoint_refresh_routes` return `TENDRIL_ERR_CLOSED` ("endpoint is closed"), a `serve_*` call still returns `0` but starts no timer and publishes nothing, and a closed endpoint is never reopened. `tendril_session_accept` and `tendril_session_accept_v2` register each session before returning it, so a newer signed set is its first host-initiated frame; when registration fails the accept returns `NULL` with the last error set and closes the session (close code `1011`). Route sets never reach `tendril_session_poll_event`. Locks follow the runtime order (async store lock, roster file lock, pairing manager, in-memory roster): issuance publishes before it takes the pairing manager, so issuing pairing URIs while `tendril_endpoint_pair_accept` or `tendril_endpoint_pair_v2_accept` claims a code never deadlocks, and no FFI call holds the pairing manager or the in-memory roster across announcer or roster store I/O.

**Legacy pairing.** `tendril_endpoint_pair_initiate` and `tendril_endpoint_pair_v2_initiate` store no route, not even the endpoint they dialed. After such a pairing, `tendril_session_connect(ep, NULL, ...)` has nothing to dial until the app sets a route with `tendril_endpoint_set_peer_routes`, connects with an explicit endpoint, or pairs from a pairing URI.

**Revocation state.** Route writes (route set ingest, the route setter and clear calls, offline application), every other FFI roster write and every roster reload keep the revocation state that a live session accepted but has not yet persisted: the in-memory CRLs, revoked peers, revoked claim keys and revoked trust anchors are folded into the roster before it is written or replaced, so none of it is dropped. The host's own CRL is kept too, and a CRL whose issuer was revoked meanwhile still verifies against the key the roster holds for it. Before a store-backed driver reads the roster (a pairing or session accept, a group accept, an enrol) and after any event that can revoke, the endpoint commits that state to the store under the store lock; a commit with nothing new writes nothing. The Python and Node bindings and the CLI follow the same rule.

**Error text.** `tendril_last_error` never echoes raw caller input. Every message passes the shared runtime redactor (`tendril_runtime::redact`): a URL-shaped value keeps only `scheme://host[:port]` (no user info, path, query or fragment), a hint in a failure list is redacted on its own, a pairing code in any case and a token with `@` or a query become `<redacted>`, and a quote starts a value that is redacted to the end of its line. A JSON error (options, transport configuration, string lists such as `routes_json`, a network snapshot) reports only its category, line and column; an invalid code kind or relay ticket role is never echoed; an invalid `relay_auth_origins` entry is named by its index. The same rules apply on every surface; see [Diagnostics and redaction](#diagnostics-and-redaction).

### Per-language route surface

| Operation | C | Go (`Endpoint`) | Python (`Endpoint`) | Node (`Endpoint`) | Swift (`TendrilEndpoint`) | Kotlin (`TendrilEndpoint`) | Web (`TendrilWebClient`) |
|---|---|---|---|---|---|---|---|
| Issue a URI | `tendril_endpoint_issue_pairing_uri` | `IssuePairingURI(*IssuePairingURIOptions)` returns `IssuedPairingURI` | `issue_pairing_uri(options_json=None)` returns JSON | `issuePairingUri(optionsJson?)` returns `Promise<string>` | `issuePairingUri(kind:hostName:signRoutes:includeExp:)` | `issuePairingUri(kind, hostName, signRoutes, includeExp)` | not a host: no listener |
| Pair from a URI | `tendril_endpoint_pair_uri`, `tendril_endpoint_pair_v2_uri` | `PairURI`, `PairV2URI` return `PairURIResult` | `pair_uri`, `pair_v2_uri` | `pairUri`, `pairV2Uri` | `pairUri`, `pairV2Uri` | `pairUri`, `pairV2Uri` | `pair({pairingUri, routePolicy, saveRoute})`, `pairV2` |
| Connect, endpoint optional | `tendril_session_connect`, `tendril_session_connect_v2` (`NULL` or `""`) | `Connect`, `ConnectV2` (empty `endpoint`) | `connect`, `connect_v2` (`endpoint=None`) | `connect`, `connectV2` (`null`) | `connect`, `connectV2` (`endpoint: nil`) | `connect`, `connectV2` (`endpoint = null`) | `connect`, `connectV2` without `endpoint` and `relayUrl` |
| Connect with options | `tendril_session_connect_with_options` | `ConnectWithOptions(target, *ConnectOptions)` (`IdleTimeoutMs`) | `connect_with_options(target, options_json)` | `connectWithOptions(target, optionsJson)` (`idleTimeoutMs`) | `connectWithOptions(targetHostId:wire:grantJson:endpoint:recoveryUri:replaceRoutes:routePolicy:relayHost:idleTimeoutMs:)` | `connectWithOptions(..., idleTimeoutMs)` | `lowPower`, `maxInFlight`, `idleTimeoutMs`, `recoveryUri`, `replaceRoutes`, `routePolicy` on `connect` |
| Set operator routes | `tendril_endpoint_set_peer_routes` | `SetPeerRoutes(peerID, []string)` | `set_peer_routes(peer_id, routes_json)` | `setPeerRoutes(peerId, routesJson)` | `setPeerRoutes(peerId:routes:)` | `setPeerRoutes(peerId, routes)` | `setPeerRoutes(peerId, string[])` |
| View routes | `tendril_endpoint_peer_routes` | `PeerRoutes(peerID)` returns `PeerRoutes` | `peer_routes(peer_id)` | `peerRoutes(peerId)` | `peerRoutes(peerId:)` | `peerRoutes(peerId)` | `peerRoutes(peerId)`, `getPeer(id).routes` |
| Clear routes | `tendril_endpoint_clear_peer_routes` | `ClearPeerRoutes(peerID, source)` | `clear_peer_routes(peer_id, source=None)` | `clearPeerRoutes(peerId, source?)` | `clearPeerRoutes(peerId:source:)` | `clearPeerRoutes(peerId, RouteSource?)` | `clearPeerRoutes(peerId, source?)` |
| Apply a URI offline | `tendril_endpoint_apply_route_uri` | `ApplyRouteURI(uri, *ApplyRouteURIOptions)` | `apply_route_uri(uri, options_json=None)` | `applyRouteUri(uri, optionsJson?)` | `applyRouteUri(_:replaceRoutes:routePolicy:)` | `applyRouteUri(uri, replaceRoutes, routePolicy)` | `applyRouteUri(uri, {routePolicy, replaceRoutes})` |
| Host re-scan & monitor | `tendril_endpoint_refresh_routes`, `tendril_endpoint_set_external_path_monitor` | `RefreshRoutes(*NetworkSnapshot)`, `SetExternalPathMonitor(bool)` | `refresh_routes(snapshot_json=None)`, `set_external_path_monitor(bool)` | `refreshRoutes(snapshotJson?)`, `setExternalPathMonitor(bool)` | `refreshRoutes(snapshotJson:)`, `startPathMonitoring()`, `stopPathMonitoring()`, `setExternalPathMonitor(_:)` | `refreshRoutes(snapshotJson)`, `setExternalPathMonitor(Boolean)`, `TendrilForegroundService` | not a host |
| Route & power config | `tendril_endpoint_configure_transports_json` keys | `ConfigureRoutes(RouteConfig)` (`PowerProfile`) | `configure_transports_json` keys | `configureTransportsJson` keys | `configureRoutes(...)`, `configureP2p(...)`, `configurePower(powerProfile:wakeRetryMaxDelayMs:)` | `configureRoutes(...)`, `configureP2p(...)`, `configurePower(powerProfile, wakeRetryMaxDelayMs)` | `relayAuthOrigins`, `routePolicy`, `saveRoute`, `lowPower` |

Notes on the table:

- **Results.** C, Swift and Kotlin return the C ABI's JSON strings as-is; Python and Node return them as-is for most calls (Node as a `Promise`); Go decodes them into typed structs. Every pairing result carries `routes_reason` (null, or `unsigned_uri`, `route_key_rotated` or `stale_route_seq` when no routes were written), and Python and Node add `wire_version` on v2.
- **Route policy spelling.** `all_signed`, `committed_only`, `none` in JSON and Go; `allSigned`, `committedOnly`, `none` in the browser; `RoutePolicy.ALL_SIGNED` and the other enum values in Kotlin.
- **Blocking and async.** Node methods that do network or long store work return Promises; the inventory marks the synchronous exceptions. Python releases the GIL during them. Kotlin and Swift calls block the calling thread, so run them off the main thread.
- **Hosts.** A browser has no listener, so it does not issue URIs, advertise, or refresh routes. It applies announcements from hosts it has paired with.
- **Route configuration merges.** `tendril_endpoint_configure_transports_json` replaces the whole transport configuration on each call. Go `ConfigureRoutes`, Swift `configureRoutes` (and `configureP2p`) and Kotlin `configureRoutes` therefore keep the last full configuration the binding sent (including the whole-configuration call of each binding) and merge only the route keys you pass into it, so relay credentials, P2P and wake settings are never reset. The cache updates only after the native call succeeds, a failed merge leaves it unchanged, and Go, Swift and Kotlin clear it when the endpoint closes because their runtimes cannot zeroize the secrets it holds. A key you leave unset (`nil`, `null`, zero) keeps its value. In Go, `RouteConfig.AdvertisedEndpoints` and `RelayAuthOrigins` are `*[]string`: `nil` keeps the current list and a pointer to an empty slice clears it.
- **Rust.** The Rust runtime exposes the same operations through `PairPolicyOptions`, `SessionDriver::connect_with_policy_and_store`, `ConnectOpts`, `apply_signed_route_uri` and `RouteAnnouncer`.

### Diagnostics and redaction

No surface echoes raw URLs, hints, relay URLs, pairing URIs, pairing codes or caller input in an error, a log line or an exception. One set of helpers does it, in `tendril-core` (`redact`) and re-exported as `tendril_runtime::redact`; the CLI, the C ABI and the Python and Node bindings call it, and the browser relies on the same core errors.

| Helper | Output |
|---|---|
| `redact_url`, `redact_url_str` | `scheme://host[:port]` only. Anything unparseable, a URL with a backslash, a host outside plain DNS, IPv4 and IPv6 characters, or an `@` in the path, query or fragment becomes `<redacted>`. |
| `redact_hint` | One endpoint hint. A URL hint keeps `scheme://host[:port]`. A hint without `://` keeps `provider:host:port` only for the providers `direct`, `local`, `overlay`, `relay`, `broker` and `p2p` with a plain host and port, `provider:<redacted>` when the rest is not, and `<redacted>` for any other prefix. |
| `redact_host` | A bare host or IP literal under the same host rules. |
| `redact_text` | Free-text scrubber for messages built elsewhere. A URL ends only at whitespace or a closing quote and keeps a known scheme and its authority; text glued in front of it is redacted. A token with `@`, a backslash, a `%` escape, an IPv6 zone id or a query is redacted. A quote starts a value that is redacted to the end of its line. |
| `redact_json_error` | `invalid JSON (<category>) at line L column C`, never the offending input. |
| `redact_error` | `redact_text` of a runtime error's display text. |

Pairing codes never pass any helper: `TND-` in any case, or two or more four-character groups in a hyphen-joined run, with or without a prefix. Redaction runs on the pieces (each hint, origin or URL) before they are formatted into a message, and once more over the final text, which leaves already redacted text unchanged.

Core errors never contain the input in the first place. A pairing URI that does not parse reports only the failure (`unknown query parameter`, `duplicate query parameter`, `invalid hint`), never the parameter name or value. Egress and relay errors print `redact_host` or `redact_hint` output, and WebSocket connect, URL and scheme errors from the relay and broker dialers pass through `redact_text`.

| Surface | Where it applies |
|---|---|
| CLI | Error text, the `attempt_failed` line (`skipped`, `failures`), `dropped_endpoints`, and invalid `--relay-auth-origin` values. See [Diagnostics and redaction](../usage/cli-demo.md#diagnostics-and-redaction). |
| C ABI, Go, Swift, Kotlin | `tendril_last_error`. A JSON error reports its category, line and column. |
| Python | Every `RuntimeError` and `ValueError` message. A JSON option error is `invalid <option>: invalid JSON (<category>) at line L column C`. |
| Node | Every thrown `Error` message (status `GenericFailure` or `InvalidArg`), with the same JSON error form. |
| Browser | Core errors that reach JavaScript never echo input. Hints in a connect error list go through `redactHint` (`scheme://host[:port]` or `<redacted>`). A `skipped` entry on a result keeps the hint, for display by the app that already holds the URI. |

A failed pairing or connect from Python and Node reads `<error>; committed: the pairing code may be spent; skipped: <hint> (<reason>), ...; candidates: <hint> [<provider>]: <error>; ...`, each hint redacted on its own.

### Lock order for SDK embedders

Code that drives `tendril-runtime` directly (a Rust host, or a binding of your own) takes four locks, always in this order and never the reverse:

1. the endpoint's async store lock, if the surface has one;
2. the roster file lock (`.roster.lock`, an advisory `flock` taken by `StateStore` transactions);
3. the pairing manager mutex;
4. an in-memory roster mutex (`RosterAccess`'s roster, or a responder's).

A pairing claim holds the roster file lock while it burns a code under the pairing manager (locks 2, then 3). It hashes the code while it holds none of these locks. `RouteAnnouncer::issue_pairing_uri` publishes first, which loads and updates the store under the roster file lock, so it must not run with the manager already held, or it deadlocks against a claim that holds the file lock and waits for the manager. It therefore takes `&Mutex<PairingManager>`, publishes, and locks the manager only for the in-memory issuance. Rules for embedders:

- Do not hold the pairing manager, or an in-memory roster mutex, across any `RouteAnnouncer` or `RosterAccess` call.
- Take the in-memory roster mutex only after the roster file lock, for short in-memory work, never while waiting for the file lock and never across an `.await`. `RosterAccess::update` runs your callback on the committed roster with the mutex released, then publishes the result under it.
- A client session stores a delivered grant in a task of its own that holds no session lock while it takes the file lock and then the in-memory roster.
- A client session's route ingest slot sits before the file lock: its blocking task holds the slot while it takes the file lock and then the in-memory roster. A session never takes the slot while it holds its own machine or roster mutex.

Issuing pairing URIs while a store-backed host claims a code (`tendril_endpoint_pair_accept`, `pair_v2_accept`, and their Python and Node equivalents) is covered by a concurrency test in the runtime. Every surface (CLI, C ABI, Python, Node) uses the same API.

### Meeting mailboxes

A host can issue a typed `TND-XXXX-XXXX-XXXX` code and a client can pair with only that code and a relay URL (`spec/pairing-v1.md` Section 8, [ADR 0006](../adr/0006-meeting-mailboxes.md)). The C ABI exposes the host and client calls and one public-key helper. No binding exposes the mailbox secret key, the meeting key or an issuer seed that the caller did not supply.

| Call | Contract |
|---|---|
| `tendril_endpoint_meeting_open(ep, relay_url, options_json, out_json)` | Issues a code and registers every epoch it spans, then returns only after the relay admitted all of them. Blocks for up to 30 s. `options_json` is `NULL` or `{"expected_host": str, "ttl_secs": 1..=900, "issuer_seed_b64": str (32 bytes, URL-safe base64), "require_relay_admission": bool}` and rejects unknown keys. Returns `{"meeting_id": "<32 hex>", "code", "issued_at", "expires_at", "epochs": [u64], "admission": "ticket" or "open"}`. The host quota mirrors stay at the Rust defaults (12 live, 16 per 900 s); the relay's `rate_limited` is authoritative. `client_only` endpoints are refused. |
| `tendril_endpoint_meeting_wait(ep, meeting_id, timeout_ms, out_json)` | Returns `{"event": "paired", "peer_id", "sas"}`, `{"event": "failed", "reason"}` or `{"event": "expired"}`. `reason` is `relay_unsupported`, `quota_exhausted`, `relay_full`, `relay_error`, `admission_required`, `displaced`, `decoy_cap` or `code_spent`. A timeout returns `TENDRIL_WOULD_BLOCK` and leaves the last-error code empty, as `tendril_endpoint_pair_v2_accept` does. A paired meeting stays held until it expires, so `expired` follows `paired`. `failed` and `expired` end the meeting: the next call reports `meeting_not_found`. |
| `tendril_endpoint_meeting_close(ep, meeting_id)` | Releases the registrations and burns an unused code. An unknown or ended meeting is a no-op. |
| `tendril_endpoint_pair_meeting(ep, relay_url, code, options_json, out_json)` | The client. `options_json` is `NULL` or `{"expected_host", "name", "kind"}`. Returns `{"host_id", "host_device_id", "sas", "state": "pending" or "active"}`: the recorded entry state, `active` for a host already confirmed under the same keys. Relay admission comes from the endpoint transport configuration (`relay_auth_secret`, `relay_ticket`, `relay_auth_origins`). Blocks. |
| `tendril_meeting_mailbox_pub(code, relay_host, epoch, out_pub_32)` and `tendril_meeting_mailbox_pub_for_url(code, relay_url, epoch, out_pub_32)` | Diagnostic and vector helpers that write the 32-byte mailbox public key only. `relay_host` is a bare host, the URL variant takes the host as the core reads it. Each runs one 19 MiB Argon2id pass (about 50 to 150 ms) on the calling thread. |

A paired peer is recorded `pending` with `sas_required`: `tendril_endpoint_confirm_peer` fails without the matching SAS on both sides, and `confirm_peer_without_sas` is not reachable through any binding. Argument failures return `TENDRIL_ERR_INVALID_ARG`: a NULL pointer, malformed options, a `ttl_secs` outside 1 to 900, a bad issuer seed, a `meeting_id` that is not 32 hex digits, and a malformed code. Only a malformed code sets a stable code (`pairing_code_invalid`). Every other failure returns `TENDRIL_ERR_PROTOCOL` with a stable code from the table below.

| Code | When |
|---|---|
| `pairing_code_invalid` | The code is not a typed `Remote3Group` code from the issuance alphabet. Checked before any key derivation. |
| `invalid_pairing_uri` | The relay URL or host is unusable: not `ws://` or `wss://`, a `/v2/relay` path, a fragment, userinfo, a port in a bare host, or cleartext `ws://` off loopback. Checked before any Argon2id run. |
| `meeting_relay_unsupported` | The relay does not accept delegated meeting tickets, or does not allowlist the issuer. No code was revealed. |
| `meeting_quota_exhausted`, `meeting_relay_full`, `meeting_relay_error` | The relay's per-issuer quota (or the host's mirror, or 32 open meetings on one endpoint), the relay's mailbox table, or the relay or its transport failed. |
| `meeting_admission_required` | `require_relay_admission` was set and the relay admits `register` without a ticket. Nothing was sent. |
| `meeting_not_found` | The relay holds no such meeting, or the meeting id is unknown or ended. |

Each endpoint holds one `MeetingHost` per open meeting, all deriving under one shared Argon2id permit, and at most 32 meetings at once, counting opens still in flight. A meeting leaves the table when its `failed` or `expired` event is read or when it is closed. A later open, wait or close call also drops a meeting 10 s after its code expired, unless a wait is in flight on it or it holds an unread `paired` event: the reaper moves such events into the meeting's own stash first, so `tendril_endpoint_meeting_wait` still returns them. The unread `failed` and `expired` events of a meeting that nobody waits on may be dropped with it. Closing a meeting, or closing or freeing the endpoint, releases it and wakes any `tendril_endpoint_meeting_wait` parked on it, which returns `meeting_not_found` at once instead of sleeping out its timeout.

| Binding | Host | Client | Vector helper | Error |
|---|---|---|---|---|
| Go | `OpenMeeting(relayURL, *MeetingOptions)`, `WaitMeeting(id, timeout)` (`ErrWouldBlock` on timeout), `CloseMeeting(id)` | `PairMeeting(relayURL, code, *PairMeetingOptions)` | `MeetingMailboxPub`, `MeetingMailboxPubForURL` return `[32]byte` | `*MeetingError{Code, Message}` through `errors.As` |
| Swift | `openMeeting(relayUrl:options:)` returns `TendrilMeeting`, `waitMeeting(_:timeoutMs:)` returns `TendrilMeetingEvent`, `closeMeeting(_:)` | `pairMeeting(relayUrl:code:options:)` returns `TendrilMeetingPairResult` | `TendrilCrypto.meetingMailboxPub(code:relayHost:epoch:)` and `(code:relayUrl:epoch:)` return `Data` | `TendrilError.meeting(code:)`; `.wouldBlock` on timeout |
| Kotlin | `TendrilEndpoint.openMeeting(relayUrl, optionsJson)`, `waitMeeting(id, timeoutMs)`, `closeMeeting(id)` return JSON strings | `pairMeeting(relayUrl, code, optionsJson)` | `TendrilNative.meetingMailboxPub` and `meetingMailboxPubForUrl` return `ByteArray` | `dev.tendril.TendrilMeetingException` (`getCode()`); a timeout returns `{"status":"would_block"}` |

The Go, Swift and Kotlin calls block while they run Argon2id or wait for the relay, so call them off the main thread. Go reads the message and the code inside the `LockOSThread` scope of the failing call. Go wipes its C copies of the typed code and the options JSON, and Swift wipes only the intermediate `Data` that holds the options JSON; neither can wipe its own strings, so the typed code and the issuer seed outlive the call in memory. Each binding replays the `derivations`, `rejections` and `host_rejections` blocks of `spec/vectors/meeting.json` through the two helpers (`dial_plans` and `registration_spans` carry `u64` values above `2^53` and stay in Rust and Go core tests). Go and the Kotlin host-JVM test (`make bindings/jni`) also run a full open, pair, wait and confirm round trip against a spawned `tendril-relay`; the Rust round trip is `crates/tendril-ffi/tests/ffi_meeting.rs`. Swift needs a macOS runner; its tests in `bindings/swift/Tests/TendrilTests/MeetingTests.swift` follow the same shape.

### Typed failures

Wake retries, ranking and surface messages key on typed errors, never on message text.

| Error | Meaning |
|---|---|
| `RuntimeError::RelayOffline(kind)` | A relay answered `offline`: the dialed host holds no registration there. Kinds: `V1Dial`, `V2Dial`, and `PinnedKey` (every relay candidate of a Day-2 connect was offline for the pinned key, with no recovery URI; the text suggests another route or a fresh pairing URI). `is_relay_offline()` tests for it. |
| `RuntimeError::Egress { reason, detail }` | A hint or WebSocket lookup the egress policy refused (`blocked_address`, `unresolved`, `invalid`, ...). `skip_reason()` returns the reason. |
| `RuntimeError::Timeout("argon2id permit wait timed out")` | A Wire v2 initiator waited for a process-wide Argon2id permit longer than its budget. Nothing was sent and the attempt is uncommitted. See [Wire v2 privacy](../design/wire-v2-privacy.md). |
| `RuntimeError::refusal()` | The authenticated refusal of a host, as a `RefusalReason` (`Revoked`, `Pending` or `Other`). `RuntimeError::code()` reports `refused_revoked`, `refused_pending` or `refused`. A refusal is never transient: it is neither a precommit failure nor a wakeable miss. |
| `AttemptError::is_transient_precommit()` | Uncommitted, and the error and every candidate failure is `Io`, `Timeout` or `Closed`. |
| `AttemptError::is_wakeable_miss()` | `is_transient_precommit()`, or uncommitted with every failure `Io`, `Timeout`, `Closed` or `RelayOffline`. The only predicate that sends a wake hint or retries on the CLI, C ABI, Python and Node (the `tendril-conformance-peer` test tool still pre-dials and retries on any dial error); see [Wake around a connect](../design/wake-providers.md#wake-around-a-connect). |

A Day-2 connect that established a session and then failed the final authorization check (or its roster transaction) reports `committed: true` on both wires. The browser ranks candidate errors by their stable `code`; see [Web and mobile bindings](web-and-mobile.md).

### Authenticated refusal

A host that knows a peer and refuses it says so over an authenticated channel instead of going silent (`spec/pairing-v1.md` Section 5). The C ABI reports it as `TENDRIL_ERR_REFUSED` (`-8`) with a stable code, so an app can tell "this host blocked me" from a timeout.

| Surface | Contract |
|---|---|
| `tendril_last_error_code(buf, cap)` | The stable machine code of the last error on this thread: `refused_revoked`, `refused_pending`, `refused`, or another runtime code such as `host_key_unverified`; `""` for an untyped failure. Same contract as `tendril_last_error`: no allocation, NUL-terminated, returns the bytes needed, never changes the stored error, and is not wrapped in the entry-point guard that clears the error. Read it, and `tendril_last_error`, on the thread that made the failing call and before the next FFI call on that thread. Any other entry point clears both. |
| `TENDRIL_ERR_REFUSED` | Returned by `tendril_session_send_data`, `tendril_session_rekey` and `tendril_session_close` on a session the host ended with a refusal, with the code set. A refused Wire v2 connect returns `NULL` from `tendril_session_connect_v2` or `tendril_session_connect_with_options`, with the code set to `refused_*`. A Wire v1 connect returns before the refusal arrives: `tendril_session_poll_event` then delivers a `closed` event with `refusal` set, followed by `TENDRIL_EOF`, and `tendril_session_send_data`, `tendril_session_rekey` or `tendril_session_close` returns `TENDRIL_ERR_REFUSED`. |
| `closed` event | `{"event": "closed", "code", "reason", "refusal"}`. `refusal` is `"revoked"` (`4001`, `TENDRIL_CLOSE_PEER_REVOKED`), `"pending"` (`4004`, `TENDRIL_CLOSE_PEER_PENDING`), `"other"` (`4400` to `4499`) or `null`. Responder sessions and non-refusal closes always report `null`. |
| `tendril_endpoint_revoke_peer(ep, peer_id)` | Revokes the peer and records a refusal notice under the endpoint policy. A revoke ends the open sessions of the peer, streams and message sessions alike: a waiting poll and the next send fail with `peer_revoked`, and the peer gets a `closed` event with `4001` while the notice is live, else `1000`. On a session that nobody polls or sends on, the close goes out at the next call. A session over an `iroh://v2` listener is cut at once, with the listener of that peer. |
| `tendril_endpoint_revoke_peer_with_options(ep, peer_id, options_json)` | `options_json` is `NULL` or `{"notify": bool}`. `NULL` and an absent `notify` follow the policy; `{"notify": false}` revokes silently and clears an earlier notice. `TENDRIL_ERR_NOT_FOUND` for an unknown peer. |
| `tendril_endpoint_revoke_peer_listing(ep, peer_id, options_json, out_json)` | Revokes as `..._with_options` does and returns what else that revoked. A revoke reaches every entry and trust anchor with the same signing key or static key. `out_json` is an array, empty when there is none, of `{"id", "name", "kind", "reason"}`: `kind` is `peer` or `trust_anchor`, `reason` is `same_static_key` (another entry of the same device) or `same_signing_key`. `name` is peer-chosen text. In the bindings: Go `RevokePeerListing`, Kotlin and Swift `revokePeerListing` (JSON), and the return value of Python `revoke_peer` and Node `revokePeer`. The Web binding has no call that revokes a paired peer. |
| `tendril_endpoint_set_refusal_policy_json(ep, policy_json)` | `{"pending": bool, "revoked_notice_ttl_secs": u64}`; an absent field takes its default (`true`, 30 days) and `0` records no notice. Persisted with the roster, so it survives a reopen. Notices already recorded keep their expiry. |
| `tendril_endpoint_clear_refusal_notice(ep, peer_id)` | Drops the notice of `peer_id`, which stays `Revoked`. `TENDRIL_ERR_NOT_FOUND` for an unknown peer. |
| `tendril_endpoint_forget_host(ep, host_id, options_json)` | Drops an initiator-side host pin, its secrets, routes, held grants, pending claims, and cached per-peer route status. `options_json` is `NULL`, `""`, or `{"force": bool}` (default `false`). Host-side entries are refused even when `force` is `true`; a host revoked for a verified rotation fork fails with `rotation_fork_detected` unless `force` is `true`. Returns `TENDRIL_ERR_NOT_FOUND` for an unknown host id. |
| `tendril_session_await_host_confirmation(ep, target_host_id, timeout_ms, options_json)` | Waits up to `timeout_ms` for host confirmation (`refused_pending`) on Wire v2 using jittered `[0.75 * base, base]` backoff (`2, 5, 10, 30 s` cap). `options_json` defaults `wire` to `2`; `wire != 2` or `timeout_ms == 0` returns `NULL` and sets `tendril_last_error`. Retries `refused_pending`, uncommitted wakeable misses, and uncommitted `host_key_unverified` within the `11 s` decoy window (`REFUSAL_LIMIT_WINDOW_SECS + 1`, anchored at loop start or the last authenticated `4004`, never extended by `host_key_unverified`). Exits immediately on `tendril_endpoint_close`, any non-pending refusal, security/local errors, `host_key_unverified` outside `11 s`, or deadline. |
| `tendril_endpoint_serve_relay_v2(ep, relay_url, expected_host, peer_id_opt, out_endpoint)` | When `peer_id_opt` is non-null, binds an explicit `/v2/relay` mailbox restricted to `Active`, non-CRL-revoked peers. When `NULL`, registers the dynamic roster supervisor for all `Active` peers plus up to 8 newest eligible `Pending` peers (15-minute TTL, `paired_at` required; legacy `paired_at = None`, `Revoked`, and CRL-revoked entries fail closed). Validates `relay_url` and `expected_host` synchronously even with 0 peers, returning the canonical base URL (no fragment) when 0 peers bind immediately or `url#mailbox` when >=1 binds immediately, and advertising the canonical base URL. |

Each binding turns the refusal into its own error type:

| Binding | At connect (Wire v2) | After connect (Wire v1) | Await confirmation helper |
|---|---|---|---|
| Go | `*RefusedError{Reason, CloseCode, Code}` through `errors.As` | `closed` event `Refusal`; the next call returns the same error | `AwaitHostConfirmation` |
| Python | `connect_v2` raises `tendril.RefusedError` with `reason`, `close_code`, `code` | `closed` event `refusal`; the next `send_data`, `rekey` or `close` raises it | `await_host_confirmation` |
| Node | `connectV2` rejects with an `Error` with `code` `refused_*` and `closeCode` | `closed` event `refusal`; the next `sendData`, `rekey` or `close` rejects with it | `awaitHostConfirmation` |
| Web | `TendrilAttemptError` with `code` `refused_*`, ranked between `peer_revoked` and `version_downgrade` | `closed` event `refusal` | `awaitHostConfirmation` (uses WASM `host_confirm_delay_ms`) |
| Kotlin | `TendrilRefusedException` (`Reason.REVOKED`, `PENDING`, `OTHER`) | `closedEventRefusal` / `TendrilRefusedException` | `awaitHostConfirmation` (`sessionAwaitHostConfirmation`) |
| Swift | `TendrilError.refused(TendrilRefusal)` | `TendrilRefusal(closedEventJson:)` | `awaitHostConfirmation` |

Hosts serve blinded `/v2/relay` mailboxes for eligible `Pending` peers (up to 8 newest with unexpired 15-minute `paired_at`) while `refusal_policy().pending` is `true`, so relay-only clients receive authenticated `4004` (`refused_pending`) before `pair.confirm`. A `/v2/relay` mailbox is never served for a revoked peer.

App guidance: `refused_revoked` means the host blocks this device's key permanently; re-pairing needs a new device identity, so offer to forget the host. `refused_pending` means the host has not confirmed this device yet; use `await_host_confirmation` (CLI `tendril dial --wire-v2 --await-confirmation-secs <N>`) or retry with jittered backoff. The Kotlin and Swift `TendrilConnection` keeps its default stop-on-pending behavior: call `retry()` once the host has confirmed. A host sends at most one notice per peer per `10 s` window and answers retries inside that window with decoy `msg2` (`host_key_unverified`); `await_host_confirmation` retries uncommitted `host_key_unverified` only inside an `11 s` decoy window anchored at loop start or the last authenticated `4004`, failing closed outside that window. The `tendril` CLI reports the same stable code as `error_code` in its `attempt_failed` line.

Swift: `TendrilError.refused(TendrilRefusal)` (`.revoked`, `.pending`, `.other(UInt16)`) comes from `connectV2`, `connectWithOptions` (wire 2), `sendData`, `rekey` and `close`; `TendrilRefusal(closedEventJson:)` reads a `closed` event. `revokePeer(peerId:notify:)`, `setRefusalPolicy(pending:revokedNoticeTtlSecs:)`, `clearRefusalNotice(_:)` and `forgetHost(_:force:)` wrap the endpoint calls. The new `TendrilError` case is a source break for an exhaustive `switch` before 1.0. See [Web and mobile bindings](web-and-mobile.md#apple-swift-packageswift-and-bindingsswift).

### Revocable share links

Six exported C functions expose revocable `tendril://share` links (`spec/share-v1.md`, [ADR 0008](../adr/0008-share-links.md), [design](../design/share-links.md)) across every thin binding without duplicating URI, KDF, audience, or frame-gate logic:

```c
int32_t tendril_parse_share_uri_json(const char *uri, char **out_json);
int32_t tendril_endpoint_issue_share_uri(TendrilEndpoint *ep, const char *options_json, char **out_json);
int32_t tendril_endpoint_list_shares_json(TendrilEndpoint *ep, char **out_json);
int32_t tendril_endpoint_withdraw_share(TendrilEndpoint *ep, const char *share_id);
int32_t tendril_endpoint_kick_share_device(TendrilEndpoint *ep, const char *share_id, const char *device_id);
TendrilSession *tendril_session_connect_share(TendrilEndpoint *ep, const char *share_uri, const char *options_json_opt);
```

| Function | Input Options JSON | Output Contract & Secret Guarantee |
|---|---|---|
| `tendril_parse_share_uri_json(uri, out_json)` | Raw `tendril://share?...` or `#` / `http(s)://...#...` wrapper (`<= 2,048` B raw, `<= 1,024` B extracted) | `{"v", "host", "sid", "k", "sh", "id", "seq", "aud", "sub", "rp", "ep", "exp", "rq", "rs"}`; **omits `sk`** |
| `tendril_endpoint_issue_share_uri(ep, options_json, out_json)` | `{"caps": [string], "label"?: string, "ttl_secs"?: u64\|null, "audience"?: "any"\|"claim"\|"device"\|"anchor", "max_devices"?: u8, "subject_b64"?: string, "max_concurrent"?: u16, "host_name"?: string, "advertise_local"?: bool}` | `{"share_id", "uri", "uri_len", "qr_version_m", "route_seq", "expires_at", "audience", "caps", "dropped"}`; frees `out_json` with `tendril_string_free` |
| `tendril_endpoint_list_shares_json(ep, out_json)` | none | JSON array of `{"share_id", "label", "audience", "subject_b64", "caps", "created_at", "expires_at", "max_devices", "max_concurrent", "p2p_mode", "claimed_devices": [{"device_id", "name", "claimed_at", "kicked"}]}`; **omits `sk` and `transport_seed`** |
| `tendril_endpoint_withdraw_share(ep, share_id)` | none | Withdraws `share_id`, bumps `Roster` revision, stops listeners, and closes live sessions with `1008` without revoking paired devices |
| `tendril_endpoint_kick_share_device(ep, share_id, device_id)` | none | Marks `device_id` kicked on a `Claim` share (slot stays counted), bumps `Roster` revision, and closes that device's live sessions with `1008` |
| `tendril_session_connect_share(ep, share_uri, options_json_opt)` | `NULL` or `{"endpoint"?: string, "name"?: string, "stream"?: bool, "anchor_signing_pub_b64"?: string, "anchor_grant_json"?: string, "idle_timeout_ms"?: u64, "ephemeral_identity"?: bool}` | Returns opaque `TendrilSession *` (or `NULL` with `tendril_last_error_code`); `ephemeral_identity` defaults to `true` for `any` and `false` for `claim`, `device`, and `anchor` |

**Error mapping (`CoreError` to `TendrilResult`):**

| `CoreError` Variant | `tendril_last_error_code` | `TendrilResult` | Value |
|---|---|---|---|
| `InvalidShareUri` | `"invalid_share_uri"` | `TENDRIL_ERR_INVALID_ARG` | `-1` |
| `ShareCapabilityDisallowed` | `"share_capability_disallowed"` | `TENDRIL_ERR_INVALID_ARG` | `-1` |
| `ShareNotFound` | `"share_not_found"` | `TENDRIL_ERR_NOT_FOUND` | `-2` |
| `ShareLimitReached` | `"share_limit_reached"` | `TENDRIL_ERR_PROTOCOL` | `-6` |
| `ShareExpired` | `"share_expired"` | `TENDRIL_ERR_REFUSED` | `-8` |
| `ShareClaimLimitReached` | `"share_claim_limit_reached"` | `TENDRIL_ERR_REFUSED` | `-8` |
| `ShareDeviceKicked` | `"share_device_kicked"` | `TENDRIL_ERR_REFUSED` | `-8` |

**Idiomatic wrapper names across bindings:**

| Operation | Go | Python | Node | Swift | Kotlin |
|---|---|---|---|---|---|
| Parse URI (no `sk`) | `ParseShareURI` | `parse_share_uri` | `parseShareUri` | `parseShareUri` | `parseShareUri` (`TendrilNative.parseShareUriJson`) |
| Issue share URI | `IssueShareURI` | `issue_share_uri` | `issueShareUri` | `issueShareUri` | `issueShareUri` |
| List active shares | `ListShares` | `list_shares` | `listShares` | `listShares` | `listShares` |
| Withdraw share | `WithdrawShare` | `withdraw_share` | `withdrawShare` | `withdrawShare` | `withdrawShare` |
| Kick claimed device | `KickShareDevice` | `kick_share_device` | `kickShareDevice` | `kickShareDevice` | `kickShareDevice` |
| Connect to share | `ConnectShare` | `connect_share` | `connectShare` | `connectShare` | `connectShare` |

### `TendrilResult` status codes

- `TENDRIL_OK` (`0`): operation succeeded.
- `TENDRIL_WOULD_BLOCK` (`1`): timed poll completed with no queued event ready, or a stream read or write ended by its time limit or a cancel.
- `TENDRIL_EOF` (`2`): peer stream ended cleanly.
- Negative codes (`TENDRIL_ERR_INVALID_ARG` `-1`, `TENDRIL_ERR_NOT_FOUND` `-2`, `TENDRIL_ERR_CLOSED` `-5`, `TENDRIL_ERR_PROTOCOL` `-6`, `TENDRIL_ERR_INTERNAL` `-7`, `TENDRIL_ERR_REFUSED` `-8`): error details are readable via `tendril_last_error` and, for a typed failure, its stable code via `tendril_last_error_code`.

### Byte streams in Python and Node

Both bindings open the byte stream of a session that negotiated `stream/v1` ([Byte stream sessions](../design/relay-and-runtime.md#byte-stream-sessions)). They call the runtime, so the rules of the stream are those of `SessionStream`.

| Step | Python | Node |
|---|---|---|
| Host accepts streams | `"accept_streams": true` in `configure_transports_json`, with `max_streams` (64) and `max_streams_per_peer` (8) | the same keys in `configureTransportsJson`, also in camelCase |
| Client asks | `stream=True` on `connect`, `connect_v2` and `connect_with_options`, or `"stream": true` in its options | `"stream": true` in the options of `connectWithOptions` |
| Kind of session | `Session.is_stream` | `session.isStream` |
| Open, on both sides | `Session.open_stream(*, window, max_send_window, required_cap, keepalive, timeout) -> tendril.Stream` | `session.openStream({window, maxSendWindow, requiredCap, keepaliveMs, timeoutMs}): Promise<TendrilStream>` |
| Stream | `io.RawIOBase`: `readinto`, `write`, `shutdown_write`, `settimeout`, `peer_id` | `Duplex` with `allowHalfOpen`: `end()`, `peerId` |
| Close cleanly | `close(linger=10.0)` | `closeStream(lingerMs)`, or `end()` and read to `end` |
| Abort | `abort()` | `destroy()` |
| Errors | an `OSError` subclass with `.code` on stream calls, `RuntimeError` with `.code` on session calls | `Error` with `.code` |

- **Options.** `keepalive` is in seconds in Python and in milliseconds (`keepaliveMs`) in Node. Absent is the default (60 s on an accepted stream, none on a dialed one) and 0 turns it off. A window or keepalive that is negative, NaN, not whole (keepalive in seconds may be a fraction) or out of its bounds is refused with `stream_invalid_config`.
- **Messages.** `send_data` and `sendData` on a stream session fail with `stream_session`.
- **Timeouts and cancel.** A Python read or write releases the GIL, and Ctrl-C ends it. `settimeout` and Ctrl-C lose no byte: `write` returns what it took, and `read`, `readinto` and `readline` give every byte on a later call. The one exception is that of every Python socket: a signal between the native return and the next bytecode loses the count of that call. A buffered wrapper such as `io.BufferedReader` drops what it had gathered when a read of it raises, as over a socket.
- **Partial writes.** Python `write` can take fewer bytes than given, as any raw file. Node's `write` callback runs when the whole chunk is in the send buffer.
- **Close.** Success means that the peer has read or discarded everything and has ended its side too. It does not prove that the peer read the bytes. The linger is at most 120 s; a `close` or `closeStream` with another value fails with `stream_invalid_config` and leaves the stream open. A Python `with` block that raises aborts the stream instead. A Python `Stream` that is dropped without `close` is aborted, or after `shutdown_write` finishes in the background for up to 10 s, which needs a living `Endpoint` or `Session`: use `with` or `close()` to be sure. Dropping an `io.BufferedReader` or `io.TextIOWrapper` over a stream calls `close()` and can wait for the linger. A Node stream whose two sides have ended emits `close` when the peer has read or discarded everything, 120 s at most; then it is aborted with `stream_timeout`. A second `destroy()` ends that wait at once.
- **Backpressure.** The Node `Duplex` asks the runtime for bytes only when its reader does, so it holds at most one chunk of 64 KiB beyond that.
- **Revoke.** After a revoke no byte can be read while the stream is open: reads fail with `peer_revoked`, also for bytes that wait in the Node `Duplex`. Bytes that the application has already read are its own, and so are the bytes a Python buffered wrapper read ahead. At most 64 KiB already in the `Duplex` of a Node stream that had finished cleanly stays readable (more only after a `read(size)` with a larger `size`, which makes Node buffer that much).

## Group mesh C ABI

Small peer mesh groups ([design](../design/groups.md), `spec/groups-v1.md`) reach host languages as thin calls over `tendril-runtime` (`GroupPool`, `GroupHub`, and the admin facade). Bindings never build manifests, evaluate authorization, or see the rendezvous key or pairwise secrets. Admin calls return public manifest JSON only, and every group API needs an endpoint with a state directory (`"groups require a state directory endpoint"`, `TENDRIL_ERR_INVALID_ARG`).

| Function | Purpose |
|---|---|
| `tendril_group_create(ep, name, min_wire_version, endpoints_json, out_manifest_json)` | Root creates a group and persists manifest and secrets |
| `tendril_group_add_member(ep, group_id, peer_id, caps_json, endpoints_json, out_manifest_json)` | Add a roster peer with a known signing key (M2M-enrolled, or code-paired; peers code-paired before the signing key claim must re-pair and confirm first). Every roster entry whose stored or static-derived device id is `peer_id` counts: any revoked entry refuses the add, otherwise one `Active` entry with a signing key is used; `caps_json` and `endpoints_json` are null or a JSON array of strings |
| `tendril_group_remove_member(ep, group_id, peer_id, out_manifest_json)` | Revoke the member and rotate the rendezvous key |
| `tendril_group_ingest_manifest(ep, manifest_json, sender_peer_id, out_group_id)` | Ingest a manifest from an authenticated peer; `sender_peer_id` must be the peer that delivered it, and first-contact pinning (F11) applies |
| `tendril_group_open(ep, group_id, listen_addr, out_group)` | Open a `TendrilGroup *`; `listen_addr` may be NULL, otherwise a direct listener is bound and served |
| `tendril_group_local_endpoint(group, out_endpoint)` | Endpoint bound by `listen_addr`, or `*out_endpoint == NULL` when none |
| `tendril_group_sync(group, out_report_json)` | Admin push of manifest and rendezvous key to members; needed for Wire v2 groups. For a member with a live pool link, `delivered` means the frames were written; over an ordinary session it means the member answered a ping sent after the frames |
| `tendril_group_broadcast(group, required_cap, data_ptr, data_len, out_report_json)` | Fan out to members; NULL `required_cap` means `group.send:<group_id>`; report is `{delivered, offline, failed}` with `failed` as `[device_id, error]` pairs. `delivered` means written to the connection, not received by the app. If a message matters, let the receiver answer it |
| `tendril_group_poll_event(group, timeout_ms, out_event_json)` | `TENDRIL_OK` with an event, `TENDRIL_WOULD_BLOCK` on timeout, `TENDRIL_EOF` once the pool is closed; a parked poll returns `TENDRIL_EOF` promptly when the handle closes |
| `tendril_group_authorize_peer(group, peer_id, cap)` | `TENDRIL_OK` when the peer holds `cap`; any refusal sets the last error |
| `tendril_group_close(group)`, `tendril_group_free(group)` | Idempotent close, then free |

**Ownership.** Free every `char **` out string with `tendril_string_free`. `tendril_group_close` is idempotent, releases the handle's `listen_addr` listener so the port is reusable, and later calls on the handle (including `tendril_group_poll_event`) return `TENDRIL_ERR_CLOSED`; `tendril_endpoint_close` shuts down the group hub; `tendril_group_free` is safe after close and must not race with other calls on the handle. The FFI adds a p2p dialer (feature `p2p-iroh`) only when a p2p relay mode is configured explicitly or `TENDRIL_P2P_LOCAL=1` is set. The first `tendril_group_open` on an endpoint routes its inbound session streams through the group hub, so configure transports before it. Ordinary sessions still arrive through `tendril_session_accept` and `tendril_session_accept_v2`. A call already parked in either accept function when the first group opens switches to the group channels at once, and the hub registers every stored group before it handles a stream. Once groups run, `tendril_session_accept` and `tendril_session_accept_v2` apply `timeout_ms` to the whole wait for a group-routed session, including waiting behind another concurrent accept; a call that was parked on the router when the first group opened and dequeues a stream at that moment completes that stream's handshake under the pre-auth timeouts, outside `timeout_ms`.

**Python and Node.** `group_open` and `groupOpen` build a standalone `GroupPool` per call and run no hub, so inbound sibling sessions are accepted only on that group's own `listen_addr`; pass one on every member that must be dialed. With `relay_listen=True` (Python) or `relayListen: true` (Node) the pool also registers its relay mailboxes on the relay hints of its own manifest entry and accepts siblings there; pass it on the one process that serves the identity, since a relay keeps only the latest registration. The pool never registers on the relay host of a URL served with `serve_relay` (`serveRelay`) on the same endpoint (matched by host, not by exact URL or port), so the endpoint keeps that mailbox and siblings reach the group through its other endpoints. Each open reads that list once, so let every `serve_relay` call return before `group_open`: a pool opened earlier competes with a later `serve_relay` on a relay host named in the member's own entry. Relay dials and registrations use the endpoint's relay auth (`relay_auth_secret` or `relay_ticket` through `configure_transports_json` or `configureTransportsJson`). Admin onboarding also works through ordinary sessions the host accepts and polls. A p2p dialer for `iroh://` member endpoints is added only when a p2p relay mode is configured explicitly or `TENDRIL_P2P_LOCAL=1` is set, as in the FFI; other `p2p_*` settings alone never add one. `Endpoint.close` closes every group still open on the endpoint, and later calls on those groups fail with `group is closed`.

**Waiting messages, v1 and v2.** Poll what you need before you close. In Python and Node, `close` on the group or its endpoint drops the messages that still wait without telling how many, and later calls fail. In the C ABI, Go, Swift and Kotlin the pool belongs to the endpoint: messages wait on for the next handle of the group after its handle is closed, and `tendril_endpoint_close` drops them. A group handle that is still open then gives the other events, one `audit` event with the number of dropped messages among them, and after that `TENDRIL_EOF`. For a group `TendrilStream`, the number of lost bytes comes in an `audit` event at the next read, not at the close, and it can be too low. If a group goes quiet, check that the state directory is readable: while it is not, messages wait, and the runtime logs one warning, which the bindings do not show.

**Relay limits.** A `/v2/relay` manifest endpoint is dialed on the target's group mailbox while the current key is held; any other relay endpoint is dialed with the target's manifest `relay_pub`. The FFI group hub passes the endpoint's relay auth and registers each group's mailbox on the `/v2/relay` hints of the local member's own entry (and the identity's mailbox on its other relay hints), as `tendril serve` does, from the first `tendril_group_open`; configure transports (relay auth) first, and let every successful `tendril_endpoint_serve_relay` call return before the first `tendril_group_open`, since the hub reads the URLs served that way once, when it starts (calls that overlap the first open are not covered, and an open that starts the hub but returns no group handle still starts it), and leaves the relay hosts of those URLs (matched by host, not by exact URL or port) to the app. Hub discovery of stored groups runs only when the hub starts and on each `tendril_group_open`, and nothing retries it: a group stored later opens on the next `tendril_group_open`, and a group whose pool failed to open (for example because its root CRL could not be resolved) stays unreachable, even after the roster is repaired, until another `tendril_group_open` on that endpoint. Only a pool that did open reconciles its relay registrations: after its own process writes the group book or roster, and on a 5 s poll. An admin push to a member that holds no current key reaches it over a `/v2/relay` endpoint only through its ordinary pair mailbox listener: `tendril_endpoint_serve_relay_v2`, `serve_relay_v2`, `serveRelayV2`, or `tendril serve --relay`, with the host accepting and polling the session. See [Small peer mesh groups](../design/groups.md#known-limitations).

**Error mapping.** `GroupNotFound` and unknown peers return `TENDRIL_ERR_NOT_FOUND`, a closed pool or handle returns `TENDRIL_ERR_CLOSED`, I/O and storage failures return `TENDRIL_ERR_INTERNAL`, malformed arguments (including a store-less endpoint) return `TENDRIL_ERR_INVALID_ARG`, and every other core refusal (for example `GroupUnauthorized`, `GroupSeqRollback`, `GroupManifestFork`) returns `TENDRIL_ERR_PROTOCOL`. The core error name and message are preserved in `tendril_last_error`.

**Group event JSON** (`tendril_group_poll_event`):

| `event` | Fields |
|---|---|
| `app_data` | `sender_device_id`, `payload_b64` (base64url) |
| `manifest_updated` | `seq` |
| `member_joined`, `member_revoked` | `device_id` |
| `audit` | `audit` (denied or dropped inbound action) |

**Session event JSON** (`tendril_session_poll_event`). Group frames received on an ordinary session are ingested by the runtime (`handle_session_group_frame`) on state-directory and sealed endpoints, so first-contact pinning, admin authority, and the removed-device refusal apply unchanged. The binding only reports a redacted outcome:

| `event` | Fields |
|---|---|
| `group_manifest_ingested`, `group_manifest_rejected` | `group_id`, `seq`, `error` (rejections only) |
| `group_rendezvous_ingested`, `group_rendezvous_rejected` | `group_id`, `seq`, `error` (rejections only); the key is never included |
| `group_manifest_unverified` | Store-less endpoints only: `group_id`, `seq`, `manifest_json` (input to `group_ingest_manifest`) |
| `group_rendezvous_unverified` | Store-less endpoints only: `group_id`, `seq` |

### Per-language group surface

| Operation | Go (`Endpoint`, `Group`) | Python (`Endpoint`, `Group`) | Node (`Endpoint`, `Group`) | Kotlin (`TendrilEndpoint`, `TendrilGroup`) | Swift (`TendrilEndpoint`, `TendrilGroup`) |
|---|---|---|---|---|---|
| Create | `GroupCreate` | `group_create` | `groupCreate` | `groupCreate` | `groupCreate` |
| Add member | `GroupAddMember` | `group_add_member` | `groupAddMember` | `groupAddMember` | `groupAddMember` |
| Remove member | `GroupRemoveMember` | `group_remove_member` | `groupRemoveMember` | `groupRemoveMember` | `groupRemoveMember` |
| Ingest manifest | `GroupIngestManifest` | `group_ingest_manifest` | `groupIngestManifest` | `groupIngestManifest` | `groupIngestManifest` |
| Open (optional `listen_addr`; Python and Node also `relay_listen`) | `OpenGroup` | `group_open(group_id, listen_addr=None, relay_listen=False)` | `groupOpen(groupId, listenAddr?, relayListen?)` | `openGroup` | `openGroup` |
| Local endpoint | `LocalEndpoint()` | `local_endpoint` | `localEndpoint` | `localEndpoint()` | `localEndpoint()` |
| Sync | `Sync()` | `sync()` | `sync()` | `sync()` | `sync()` |
| Broadcast | `Broadcast(data, requiredCap)` | `broadcast(data, required_cap=None)` | `broadcast(data, requiredCap?)` | `broadcast(data, requiredCap)` | `broadcast(data, requiredCap:)` |
| Poll event | `PollEvent(ms)`: `(nil, nil)` on timeout, `io.EOF` when closed | `poll_event(timeout_ms=5000)`: `None` on timeout | `pollEvent(timeoutMs?)`: `null` on timeout | `pollEvent(ms)`: `null` on timeout, throws when closed | `pollEvent(timeoutMs:)`: `nil` on timeout, throws `.eof` when closed |
| Authorize peer | `AuthorizePeer` returns an error on refusal | `authorize_peer` returns `True` or raises | `authorizePeer` returns `true` or throws | `authorizePeer` throws on refusal | `authorizePeer` throws on refusal |
| Close | `Close()` (idempotent, finalizer-safe) | `close()` and context manager; `Endpoint.close()` also closes open groups | `close()`; `Endpoint.close()` also closes open groups | `close()` (`Closeable`) | `close()` |

Create, add, and remove return manifest JSON strings and ingest returns the group id in every binding. Python, Node, Kotlin, and Swift return report and event JSON strings as-is, while Go decodes broadcast and sync reports into `BroadcastReport` and polled events into `GroupEvent` (with `Payload()` to decode `payload_b64`). Errors keep the core name and message in each binding's native type: a Go `error` carrying the FFI code, Python `RuntimeError`, a Node generic-failure `Error`, Kotlin `IllegalStateException` (`TendrilRefusedException` for an authenticated refusal) or `IllegalArgumentException`, and Swift `TendrilError`.

Kotlin `TendrilEndpoint.create(stateDir)` and Swift `TendrilEndpoint(stateDir:)` on Apple platforms create sealed endpoints (`tendril_endpoint_new_sealed`) and host groups like any state-directory endpoint; only endpoints without a state directory fail with the invalid-argument error above. Kotlin JNI tests and Gradle unit/lint checks run on Linux CI (`ubuntu-24.04`); SwiftPM tests run on macOS CI (`macos-15`). The browser has a separate member-only surface; see [Web and mobile bindings](web-and-mobile.md).

### Multi-root quorum groups v2 (`TendrilGroupV2`)

`crates/tendril-ffi/include/tendril.h` exports 29 `tendril_group_v2_*` functions for multi-root quorum groups (`spec/groups-v2.md`, [ADR 0007](../adr/0007-groups-v2-quorum.md)). All signing, quorum checks, R12 equivocation guards, R11 secret rules, and mode policies stay inside `tendril-core` and `tendril-runtime`; raw rendezvous keys, edge bootstrap secrets, pairwise secrets, and private keys never cross the C ABI.

| Group | C ABI Exports (`tendril_group_v2_*`) |
|---|---|
| Pure derivation & assembly | `derive_genesis_json`, `assemble_manifest`, `assemble_grant`, `assemble_crl` |
| Endpoint admin & signing | `init_single`, `remove_member`, `validate_proposal`, `prepare_and_sign_manifest`, `sign_grant`, `sign_crl`, `register_pinned_genesis` |
| Ingest & store management | `ingest_manifest`, `ingest_epoch_batch`, `ingest_crl`, `ingest_local_grant`, `forget`, `list_json` |
| Pool handle (`TendrilGroupV2 *`) | `open`, `local_endpoint`, `set_mesh_routes_edges`, `verified_member_pins_json`, `sync`, `send_to`, `broadcast`, `push_quorum_grant`, `poll_event`, `authorize_peer`, `close`, `free` |

- **Send and broadcast reports:** In a `tendril_group_v2_broadcast` report, `delivered` means written to the connection, not received by the app. If a message matters, let the receiver answer it. Success of `tendril_group_v2_send_to` has the same meaning. A `sync` report lists a peer as `delivered` when its push completed; it awaits no answer from the peer's app.
- **Typed error codes:** Core errors populate `tendril_last_error_code` with the stable Section 9 error codes from `spec/groups-v2.md` (`GroupNotFound` and `PeerNotFound` map to `TENDRIL_ERR_NOT_FOUND`; `tendril_group_v2_remove_member` also maps `InvalidGroupManifest` and `InvalidTimestamp` to `TENDRIL_ERR_INVALID_ARG` with their stable codes; other core errors return `TENDRIL_ERR_PROTOCOL`). Closed-handle checks (`TendrilGroupV2::live()`) return `TENDRIL_ERR_CLOSED` with `tendril_last_error_code == ""` (`set_last_error`), whereas `RuntimeError::Closed` and an unavailable pool in `tendril_group_v2_open` return `TENDRIL_ERR_CLOSED` with code `"closed"`. Swift surfaces these as `TendrilError.groupV2(code:message:)` and Kotlin throws `dev.tendril.TendrilGroupV2Exception(code, message)`, keeping the Section 9 error code intact.
- **Shared initialization, member removal, and CLI ceremony:** `tendril-runtime` provides `group_v2_init_single` as the shared atomic helper for `1-of-1` group creation (persisting the R12 signing guard before signing and installing manifest and rendezvous secrets in one `StateStore::update_group_book` transaction) and `group_v2_remove_member` for permanently removing a non-root member, both reused by CLI and bindings. `tendril_group_v2_remove_member` (and `GroupV2RemoveMember` in Go, `group_v2_remove_member` in Python, and `groupV2RemoveMember` in Node, Kotlin, and Swift) returns `{"status":"signed","manifest":...}` when the local root meets quorum (atomically rotating and storing `0x0B` secrets on `min_wire_version == 2` without exposing raw secrets across FFI) or `{"status":"proposal","proposal":...}` on multi-root `min_wire_version == 1` groups; multi-root `min_wire_version == 2` groups fail closed with `group_unauthorized` because rotated `0x0B` secrets cannot be coordinated offline across co-signing roots. Multi-root genesis and break-glass recovery ceremonies in `tendril group v2` expose `derive-genesis`, `derive-recovery`, `sign-recovery`, `--recovery-share-file` (on `assemble-manifest`), and `--offline` (on `sign-grant` and `sign-crl` to skip local `GroupBook` checks for air-gapped signers).
- **Sender context:** `tendril_group_v2_ingest_local_grant` takes `sender_kind`: `0` (`GroupBound`, `sender_is_routed_mesh = false`), `1` (`GroupBound`, `sender_is_routed_mesh = true`), or `2` (`UnboundPaired`).
- **Thin bindings:** Go (`bindings/go/group_v2.go`, `GroupV2`, `GroupV2Error`), Python (`bindings/python/src/group_v2.rs`, `GroupV2`, `GroupV2Error`), Node.js (`bindings/node/src/group_v2.rs`, `GroupV2`), Swift (`bindings/swift/Sources/Tendril/GroupV2.swift`, `TendrilGroupV2`, `TendrilGroupV2SenderKind`), and Kotlin (`TendrilNative.groupV2*`, `TendrilGroupV2` over `bindings/kotlin/jni/tendril_jni.c`) wrap the same surface. Browser WASM (`crates/tendril-wasm`, `bindings/web`) stays observer-only and omits admin and signing calls including member removal. Kotlin JNI tests and Gradle unit/lint checks run on Linux CI (`ubuntu-24.04`, JDK 21 + Gradle) and require local `javac`/`java` for `make bindings/jni`; SwiftPM tests run on macOS CI (`macos-15`).

## Language bindings summary

### Go (`bindings/go`)

- Exposes size constants (`SigningPubLen = 1984`, `SigningHashLen = 32`, `MlDsa65PubLen = 1952`, `MlDsa65SigLen = 3309`), typed wrappers (`Endpoint`, `Session`, `EndpointInfo` including `SigningPubHash` and `RelayPub`, `PairInitiateResult`, `PairAcceptResult`, `EnrollInitiateResult` (with `RoutesPersisted`, `RouteWarnings` and `RoutesReason`), `SessionEvent` including `Audit`, `ErrWouldBlock`, `RefusedError`, `GrantError`), `ServeDirect`, `ServeRelay`, `ServeP2p`, `ServeP2pV2` (wraps `tendril_endpoint_serve_p2p_v2`, succeeding with zero peers and syncing per-peer listeners dynamically across confirm/revoke), M2M methods (`AddTrustAnchor` taking `1984` bytes, `RevokeTrustAnchor`, `MintEnrollmentToken`, `EnrollInitiate` accepting `1984`-byte keys or `32`-byte SHA-256 hash pins), and pure helper functions (`DeviceID`, `FingerprintHost`, `FingerprintDevice`, `PairingSAS`, `ComputeCodeMAC`, `VerifyRotationChainJSON`, `VerifyGrantJSON`, `VerifyWakeTag`).
- External Go module consumers (`go get github.com/agync/tendril/bindings/go`) download the matching `tendril-ffi-<version>-<platform>.tar.gz` release archive (Go module zips strip files outside `bindings/go/`) and unpack it into `<dir>`, then compile with `CGO_CFLAGS="-I<dir>"` and `CGO_LDFLAGS="-L<dir> -Wl,-rpath,<dir>"`. On macOS, `crates/tendril-ffi/build.rs` does not set an `@rpath` install name on `libtendril_ffi.dylib`, so run `install_name_tool -id @rpath/libtendril_ffi.dylib <dir>/libtendril_ffi.dylib` once before linking or run with `DYLD_LIBRARY_PATH=<dir>`. The `windows-x86_64` archive holds `tendril_ffi.dll`, its import library `tendril_ffi.dll.lib`, and `tendril.h`; link with the import library and keep the DLL beside the executable.
- Refusals: `ConnectV2`, `ConnectWithOptions` with `Wire: 2`, `SendData`, `Rekey` and `CloseSession` return a `*RefusedError{Reason, CloseCode, Code, Message}` that `errors.As` matches when the host ended the session with an authenticated refusal (`Reason` is `RefusalRevoked`, `RefusalPending` or `RefusalOther`). `CloseCode` is `CloseCodePeerRevoked` or `CloseCodePeerPending`; on a `closed` event it can also be `4400` to `4499`, and it is `0` for `RefusalOther` read from `tendril_last_error_code`. `PollEvent` never returns the error: a `closed` `SessionEvent`, including one after a refused Wire v1 connect, carries `Refusal`, `Refused()` turns it into the same error, and the next poll returns `io.EOF`. `RevokePeerWithOptions(peerID, *RevokeOptions{Notify})`, `SetRefusalPolicy(RefusalPolicy)`, `ClearRefusalNotice(peerID)`, `ForgetHost(hostID)` and `ForgetHostWithOptions(hostID, *ForgetHostOptions{Force})` wrap the endpoint calls; `RevokePeer` follows the endpoint policy.
- Routes: `IssuePairingURI`, `PairURI`, `PairV2URI`, `ConnectWithOptions`, `SetPeerRoutes`, `PeerRoutes`, `ClearPeerRoutes`, `ApplyRouteURI`, `RefreshRoutes` (taking a `NetworkSnapshot`) and `ConfigureRoutes(RouteConfig)`, with typed option and result structs (`IssuedPairingURI`, `PairURIResult`, `PeerRoutes`, `ApplyRouteURIResult`, `RefreshRoutesResult`). `Connect` and `ConnectV2` dial the stored routes when `endpoint` is empty. See [Per-language route surface](#per-language-route-surface).
- Guards `Endpoint` with `sync.RWMutex` (so `Close()` signals `tendril_endpoint_close` while releasing in-flight calls before taking exclusive `Lock()` to free), guards `Session` with `sync.RWMutex` + `tendril_session_shutdown` (allowing concurrent full-duplex `SendData`/`Rekey`/`PollEvent`/`PeerID`/`Close`), validates strings against embedded NUL bytes, pairs pointer and byte-slice reads with `runtime.KeepAlive`, and pins OS threads via `runtime.LockOSThread()` / `runtime.UnlockOSThread()` around cgo calls and the `tendril_last_error()` and `tendril_last_error_code()` reads under `go test -race`. The binding reads both error values inside the same `LockOSThread` scope as the failing call, because the error state is thread-local and every other FFI call on the thread clears it.

- Byte streams: `Session.OpenStream`, see [Per-language stream surface](#per-language-stream-surface).
- Meetings: `OpenMeeting`, `WaitMeeting`, `CloseMeeting`, `PairMeeting`, `MeetingMailboxPub` and `MeetingMailboxPubForURL`, with `MeetingOptions`, `OpenedMeeting`, `MeetingEvent`, `PairMeetingOptions`, `PairMeetingResult` and `*MeetingError`. See [Meeting mailboxes](#meeting-mailboxes).

### Python (`bindings/python`)

- Exposes `Endpoint` (with `info_json` returning `signing_pub`, `signing_pub_hash`, and `relay_pub`; `serve_direct`, `serve_relay` using the 32-byte Ed25519 relay prefix, `serve_relay_v2`, `serve_p2p`, `serve_p2p_v2`, `pair_initiate`, `peers`, `connect` delegating dialing internally to `tendril-runtime::dial_endpoint` for `iroh://`, `overlay://`, `broker+ws(s)://`, `ws(s)://`, local, and direct targets, plus M2M methods `add_trust_anchor` taking `1984` bytes, `revoke_trust_anchor`, `mint_enrollment_token`, and `enroll_initiate` accepting `1984`-byte keys or `32`-byte hash pins), `Session` (including `peer_id`, `path`, `route_json`, `authorize` and `authorize_path`), `device_id`, `fingerprint_host`, `fingerprint_device`, `pairing_sas`, `compute_code_mac`, `verify_rotation_chain_json`, `verify_grant_json`, `verify_route_set`, and `verify_wake_tag` from `tendril`.
- Routes: `issue_pairing_uri`, `pair_uri`, `pair_v2_uri`, `connect_with_options`, `set_peer_routes`, `peer_routes`, `clear_peer_routes`, `apply_route_uri` and `refresh_routes`, taking and returning JSON strings like the C ABI. `connect` and `connect_v2` accept `endpoint=None` to dial the stored routes, delegating to the runtime's store-aware connect. `configure_transports_json` accepts `relay_auth_origins`, `advertise`, `advertised_endpoints`, `route_policy`, `sign_routes`, and all persistent `wake_*` / `apns_h2` keys (`wake_coalesce_secs`, `wake_apns_*`). Hosts run a route announcer owned by the endpoint.
- Refusals: a Wire v2 `connect_v2` (or `connect_with_options` with `wire` `2`) that the host refuses raises `tendril.RefusedError` (a `RuntimeError`), and so do `Session.send_data`, `rekey` and `close` on a session the host ended with a refusal. It carries `reason` (`"revoked"`, `"pending"` or `"other"`), `close_code` (`4001`, `4004`, or `4400` to `4499`) and `code` (`refused_revoked`, `refused_pending` or `refused`). A Wire v1 `connect` (or `connect_with_options` with `wire` `1`) returns before the refusal arrives and never raises it: `Session.poll_event` then returns a `closed` event whose `refusal` field is set, and the next `send_data`, `rekey` or `close` raises. `poll_event` itself never raises for a closed session. `revoke_peer(peer_id, notify=None)` records a notice per the endpoint policy (`notify=False` revokes silently), `set_refusal_policy(pending=None, revoked_notice_ttl_secs=None)` sets and persists the policy, `clear_refusal_notice(peer_id)` drops a notice and keeps the peer revoked, and `forget_host(host_id, force=False)` drops an initiator-side host pin (raising `PairingError` with code `rotation_fork_detected` on a forked host unless `force=True`, and refusing host-side entries even with `force=True`).
- `compute_code_mac` and all blocking, mutex-acquiring, or disk-persisting `Endpoint` and `Session` methods release the GIL via `py.detach`, verified by a multi-threaded heartbeat test during concurrent `compute_code_mac` Argon2 execution, M2M replay/revocation tests, and concurrent handshake threads.

### Node.js (`bindings/node`)

- Exposes `Endpoint` (`infoJson` returning `signing_pub`, `signing_pub_hash`, and `relay_pub`), `Session` (non-constructible directly via `private constructor()` in `bindings/node/index.d.ts`, exposing synchronous `peerId`, `path`, `routeJson`, `authorize` and `authorizePath` (the last two return a plain `boolean`) plus async `Promise` methods `sendData`, `pollEvent`, `rekey`, `close`), synchronous hash/verifier helpers (`deviceId`, `fingerprintHost`, `fingerprintDevice`, `pairingSas`, `verifyRotationChainJson`, `verifyGrantJson`, `verifyRouteSet`, `verifyWakeTag`), synchronous M2M management methods (`addTrustAnchor` taking `1984` bytes, `revokeTrustAnchor`, `mintEnrollmentToken`), and async `Promise` methods (`computeCodeMac`, `serveDirect`, `serveRelay`, `serveRelayV2`, `serveP2p`, `serveP2pV2`, `pairInitiate`, `pairAccept`, `enrollInitiate` accepting `1984`-byte keys or `32`-byte hash pins, `connect`, `acceptSession`, `peers`).
- Routes: async `issuePairingUri`, `pairUri`, `pairV2Uri`, `connectWithOptions`, `setPeerRoutes`, `peerRoutes`, `clearPeerRoutes`, `applyRouteUri` and `refreshRoutes` (declared in `bindings/node/index.d.ts`), with the same JSON options as the C ABI. `connect` and `connectV2` take a `null` endpoint to dial the stored routes, and `configureTransportsJson` accepts the route keys and persistent `wake_*` / `apns_h2` / `wake_apns_*` keys (in both snake_case and camelCase) listed under [Pairing URIs and routes](#pairing-uris-and-routes).
- Refusals: a Wire v2 `connectV2` (or `connectWithOptions` with `wire: 2`) that the host refuses rejects with an `Error` whose `code` is `refused_revoked`, `refused_pending` or `refused` and whose `closeCode` is `4001`, `4004` or `4400` to `4499`; `Session.sendData`, `rekey` and `close` reject the same way on a session the host ended with a refusal. `isRefusedError(err)` tests for it. A Wire v1 `connect` (or `connectWithOptions` with `wire: 1`) resolves before the refusal arrives and never rejects with it: `pollEvent` then returns a `closed` event whose `refusal` field is set, and the next `sendData`, `rekey` or `close` rejects. The native layer can reject only with a status code, so it prefixes the message with a private tag and `index.js` moves the code and close code onto the error and strips the tag; requiring `index.node` directly skips that step, so the tag stays in the message and `isRefusedError` is not defined. `revokePeer(peerId, notify?)`, `setRefusalPolicy(pending?, revokedNoticeTtlSecs?)`, `clearRefusalNotice(peerId)` and `forgetHost(hostId, force?)` mirror the Python methods.
- Verified by a `setInterval` timer responsiveness test running alongside concurrent `computeCodeMac` Argon2 promises, local P2P (`serveP2p("disabled")`) loopback tests, and M2M enrollment/replay/revocation conformance tests.

### Kotlin (`bindings/kotlin`)

- Byte streams: `TendrilSession.openStream` returns `dev.tendril.TendrilByteStream`, a Java class in `src/main/java` like the exception classes. See [Per-language stream surface](#per-language-stream-surface).
- Meetings: `TendrilEndpoint.openMeeting`, `waitMeeting`, `closeMeeting` and `pairMeeting` return the JSON of the C ABI, and `TendrilNative.meetingMailboxPub` and `meetingMailboxPubForUrl` return the 32-byte public key. A failure that carries a stable meeting code throws `dev.tendril.TendrilMeetingException`, a Java subclass of `IllegalStateException` in `src/main/java`, built by the JNI layer by name and kept by `consumer-rules.pro`; `getCode()` is the code. See [Meeting mailboxes](#meeting-mailboxes).
- Other stable codes: a failed call that has a code and no exception type of its own, such as a connect that fails with `peer_not_found`, `io` or `version_downgrade`, throws `dev.tendril.TendrilCodedException`, a subclass of `IllegalStateException` with `getCode()`. So does a call on a closed endpoint (`endpoint_closed`). A failure without a code is a plain `IllegalStateException`.
- Refusals: the JNI layer reads `tendril_last_error` and `tendril_last_error_code` back to back on the failing thread, and when the code is exactly `refused_revoked`, `refused_pending` or `refused` it throws `dev.tendril.TendrilRefusedException`, a subclass of `IllegalStateException`, so existing catches keep working. Every `TendrilNative` call that can fail this way throws it, which covers `connectV2`, `connectWithOptions` with `wire` 2 and, on a session the host ended, `sendData`, `rekey` and `closeSession`. `getReason()` is `Reason.REVOKED`, `Reason.PENDING` or `Reason.OTHER`, `getCloseCode()` is `4001` for `REVOKED` and `4004` for `PENDING`, and for `OTHER` it is the close code of a `closed` event (`4400` to `4499`) or `0` when a failing call reports only the reason, and `getCode()` is `refused_revoked`, `refused_pending` or `refused`. The message of an exception thrown from a failing call reads `tendril ffi error (-8): ...`, including a refused connect.
- A Wire v1 connect returns before the refusal arrives. `TendrilSession.pollEvent` delivers a `closed` event whose `refusal` is `"revoked"`, `"pending"` or `"other"`, `closedEventRefusal(eventJson)` turns it into the same exception (or `null`) with the message `refused by peer (<reason>)`, followed by `: <detail>` when the event carries a `reason` text, and the next poll reports end of stream.
- `TendrilEndpoint.revokePeer(peerId)` follows the endpoint policy. `revokePeerWithOptions(peerId, notify)` takes `null` (policy), `true` or `false` (silent), `setRefusalPolicy(pending, revokedNoticeTtlSecs)` sets and persists the policy, `clearRefusalNotice(peerId)` drops a notice, and `forgetHost(hostId, force = false)` drops an initiator-side host pin (refusing host-side entries even when forced and forked hosts unless forced). The `TendrilNative` methods are `endpointRevokePeerWithOptions`, `endpointSetRefusalPolicyJson`, `endpointClearRefusalNotice` and `endpointForgetHost`.
- App guidance: catch `TendrilRefusedException`. `Reason.REVOKED` means the host blocks this device key permanently, so re-pairing needs a new device identity and the app should offer to forget the host. `Reason.PENDING` means the host has not confirmed this device yet, so retry with backoff. The library ships `consumer-rules.pro` so R8 keeps the exception class, because native code builds it by name and R8 must not rename it.
- Verified on the host JVM by `verifyRefusal` in `bindings/kotlin/test/TendrilJniConformanceTest.java` (a real Wire v2 refused connect, a Wire v1 refusal through the `closed` event and the throwing calls, and the three endpoint calls) and on a physical Android device by `refusedWireV2ConnectThrowsTypedException`, `refusedWireV1ConnectSurfacesAsClosedEventAndThrowingCalls` and `refusalEndpointCallsControlTheNotice` in `TendrilAndroidSmokeTest`.

### Python and Node method inventory

Both bindings call the runtime directly, return the C ABI's JSON strings (pairing results add `routes_reason`, and `wire_version` on v2), and share one set of transport keys. Python names are snake_case and Node names are camelCase. Python methods that block release the GIL. Node methods that do network or long store work return a `Promise`; the synchronous Node methods are the ones marked `sync`, including several that persist state.

| Area | Python (`Endpoint`) | Node (`Endpoint`) |
|---|---|---|
| Lifecycle | `Endpoint(state_dir=None, host_id=None)`, `info_json`, `close` | `new Endpoint(stateDir?, hostId?)`, `infoJson` (sync), `close` (sync) |
| Transport configuration | `configure_transports_json`, `mint_relay_ticket` | `configureTransportsJson` (sync), `mintRelayTicket` (sync) |
| Serve | `serve_direct`, `serve_relay`, `serve_relay_v2`, `serve_p2p`, `serve_p2p_v2` | `serveDirect`, `serveRelay`, `serveRelayV2`, `serveP2p`, `serveP2pV2` |
| Codes and pairing | `issue_code`, `pair_initiate`, `pair_accept`, `pair_v2_initiate`, `pair_v2_accept` | `issueCode` (sync), `pairInitiate`, `pairAccept`, `pairV2Initiate`, `pairV2Accept` |
| Meetings | `open_meeting`, `wait_meeting`, `close_meeting`, `pair_meeting`, `meeting_mailbox_pub`, `meeting_mailbox_pub_for_url` | `openMeeting`, `waitMeeting`, `closeMeeting`, `pairMeeting`, `meetingMailboxPub`, `meetingMailboxPubForUrl` (`Promise`) |
| Peers and grants | `confirm_peer`, `mint_grant`, `revoke_peer(peer_id, notify=None)`, `pending_hosts`, `remove_pending_host`, `revoke_pending_host`, `forget_host(host_id, force=False)`, `peers` | `confirmPeer`, `mintGrant`, `revokePeer(peerId, notify?)`, `removePendingHost`, `revokePendingHost`, `forgetHost(hostId, force?)` (sync), `pendingHosts`, `peers` (`Promise`) |
| Refusal policy | `set_refusal_policy(pending=None, revoked_notice_ttl_secs=None)`, `clear_refusal_notice` | `setRefusalPolicy(pending?, revokedNoticeTtlSecs?)`, `clearRefusalNotice` (both sync) |
| M2M | `add_trust_anchor`, `revoke_trust_anchor`, `mint_enrollment_token`, `enroll_initiate` | `addTrustAnchor`, `revokeTrustAnchor`, `mintEnrollmentToken` (sync), `enrollInitiate` |
| Pairing URIs and routes | `issue_pairing_uri`, `pair_uri`, `pair_v2_uri`, `set_peer_routes`, `peer_routes`, `clear_peer_routes`, `apply_route_uri`, `refresh_routes`, `set_external_path_monitor` | `issuePairingUri`, `pairUri`, `pairV2Uri`, `setPeerRoutes`, `peerRoutes`, `clearPeerRoutes`, `applyRouteUri`, `refreshRoutes`, `setExternalPathMonitor` (`sync`) |
| Connect and accept | `connect`, `connect_v2`, `connect_with_options`, `await_host_confirmation`, `accept_session`, `accept_v2` | `connect`, `connectV2`, `connectWithOptions`, `awaitHostConfirmation`, `acceptSession`, `acceptV2` |
| Groups | `group_create`, `group_add_member`, `group_remove_member`, `group_ingest_manifest`, `group_open` | `groupCreate`, `groupAddMember`, `groupRemoveMember`, `groupIngestManifest`, `groupOpen` |
| `Session` | `peer_id`, `path`, `is_stream` (properties), `send_data`, `poll_event`, `authorize`, `authorize_path`, `rekey`, `close`, `open_stream` | `peerId`, `path`, `isStream` (sync getters), `authorize`, `authorizePath` (sync), `sendData`, `pollEvent`, `rekey`, `close`, `openStream` (`Promise`) |
| `Stream` | `peer_id`, `readinto`, `write`, `shutdown_write`, `settimeout`, `close`, `abort` and the file methods of `io.RawIOBase` | `TendrilStream`: a `Duplex` with `peerId` and `closeStream` |
| `Group` | `group_id`, `local_endpoint`, `broadcast`, `sync`, `poll_event`, `authorize_peer`, `close`, context manager | `groupId`, `localEndpoint`, `authorizePeer` (sync), `broadcast`, `sync`, `pollEvent`, `close` |
| Module functions | `device_id`, `fingerprint_host`, `fingerprint_device`, `pairing_sas`, `compute_code_mac`, `verify_rotation_chain_json`, `verify_grant_json`, `verify_route_set`, `verify_wake_tag` | `deviceId`, `fingerprintHost`, `fingerprintDevice`, `pairingSas`, `verifyRotationChainJson`, `verifyGrantJson`, `verifyRouteSet`, `verifyWakeTag` (sync), `computeCodeMac` (`Promise`) |

- **Transport keys.** `configure_transports_json` accepts `relay_auth_secret`, `relay_ticket`, `p2p_relay_mode`, `p2p_relay_urls`, `p2p_pkarr`, `p2p_advertise_direct_addrs`, `p2p_allow_private_addrs`, `p2p_ephemeral` (boolean, default `false`; when `true`, `serve_p2p` uses an ephemeral keypair and turns `Pkarr` off unless `p2p_pkarr` overrides), `p2p_port_mapping` (boolean; defaults to `power_profile` + platform default on listeners, which is `true` on standard desktop/server and `false` on `low_power` or `ios`/`android`, and always `false` on dialers; `false` stops the endpoint from probing the router for a UPnP, NAT-PMP or PCP mapping), `p2p_bind_addrs` (at most one IPv4 and one IPv6 socket address such as `"0.0.0.0:0"` and `"[::]:0"`, default every interface; an invalid entry is an error naming `p2p_bind_addrs`), `p2p_relay_auth_token`, `p2p_api_secret`, `power_profile` (`"standard"` or `"low_power"`), `wake_url`, `wake_adapter` (`webhook`, `unified_push`, `apns`, `apns_h2`, `fcm`), `wake_secret_b64`, `wake_auth_token`, `wake_pre_wake`, `wake_retry_delay_ms`, `wake_retry_max_delay_ms`, `wake_max_attempts`, `wake_timeout_ms`, `wake_coalesce_secs`, `wake_apns_mode`, `wake_apns_topic`, `wake_apns_loc_key`, `wake_apns_team_id`, `wake_apns_key_id`, `wake_apns_p8_pem`, `wake_apns_client_cert_pem`, `wake_apns_client_key_pem`, `relay_auth_origins`, `advertise`, `advertised_endpoints`, `route_policy`, `sign_routes`, `session_write_timeout_ms`, `accept_streams`, `max_streams` and `max_streams_per_peer`. Node accepts every key in snake_case and in camelCase (`relayAuthSecret`, `p2pPkarr`, `p2pPortMapping`, `p2pEphemeral`, `p2pBindAddrs`, `powerProfile`, `wakePreWake`, `wakeRetryMaxDelayMs`, `wakeCoalesceSecs`, `wakeApnsMode`, `wakeApnsTopic`, `wakeApnsLocKey`, `wakeApnsTeamId`, `wakeApnsKeyId`, `wakeApnsP8Pem`, `wakeApnsClientCertPem`, `wakeApnsClientKeyPem`, `relayAuthOrigins`, `advertisedEndpoints`, `routePolicy`, `signRoutes`, and so on). An unknown key is an error in both. `p2p_relay_mode` accepts `n0` as an alias of `default`. The sockets these keys control are listed under [Sockets a P2P endpoint opens](../design/providers-and-relay-ladder.md#sockets-a-p2p-endpoint-opens). Swift sets `power_profile` / `wake_retry_max_delay_ms` with `configurePower(powerProfile:wakeRetryMaxDelayMs:)` and Kotlin with `configurePower(powerProfile, wakeRetryMaxDelayMs)`, while `configureP2p` configures `p2p_port_mapping`, `p2p_bind_addrs`, and `p2p_ephemeral` (`configureP2p(portMapping:bindAddrs:ephemeral:)` in Swift and `configureP2p(portMapping, bindAddrs, ephemeral)` in Kotlin); both merge them into the last configuration like `configureRoutes`. On dynamic roster sync, `tendril_endpoint_serve_p2p_v2` (and Python/Node `serve_p2p_v2`/`serveP2pV2`) succeeds with zero peers via `probe_p2p_v2_endpoint` and spawns or stops per-peer listeners on peer confirmation and revocation.
- **Enrolment routes.** `tendril_endpoint_enroll_initiate`, `enroll_initiate` and `enrollInitiate` enrol through the routes driver under the endpoint's `route_policy` (default `all_signed`) with the endpoint they dialed as the operator endpoint, so a restart connects from the stored routes alone. The result JSON adds `routes_persisted` (`[]` under `none`), `route_warnings` and `routes_reason`. The Go `EnrollInitiateResult` decodes the same three fields. An endpoint without a state directory has no store for routes: it requests and stores none whatever its policy, pins the host in memory, and reports `routes_reason: "no_state_dir"`. The CLI is `tendril enroll --route-policy <all-signed|committed-only|none>`; its result carries `routes_reason: null`, as every CLI endpoint has a state directory. The default `all_signed` asks the host for its route set, and a host that predates route sets rejects that claim as a protocol error before it spends the token: enrol with `route_policy` `"committed_only"` (still saves the endpoint dialed) or `"none"` in the transport configuration (`--route-policy committed-only` or `none` on the CLI) until the host is upgraded.
- **Wake.** A configured wake target applies to Wire v2 connects (both explicit endpoints and stored routes), in `pre_wake` or after-a-wakeable-miss order with exponential backoff capped at `wake_retry_max_delay_ms`, as in [Wake around a connect](../design/wake-providers.md#wake-around-a-connect). Both bindings use the same retry predicate as the CLI and the C ABI.
- **Empty code.** A `code` option of `""` in the options of `pair_uri` and `pair_v2_uri` (`pairUri`, `pairV2Uri`) is rejected before any dial as `pairing code invalid`; it never falls back to the URI's own code.
- **Route set verification.** `verify_route_set(payload: bytes, signing_pub: bytes) -> str` (`verifyRouteSet(payload: Buffer, signingPub: Buffer): string`) strictly decodes a `0x0C ROUTE_SET` payload with `RouteSet::decode` and checks its hybrid signature against the 1984-byte `signing_pub` with `RouteSet::verify`. It returns JSON `{"seq", "issued_at", "routes"}` only when both succeed. Failures raise `ValueError` (throw `Error`) with the message `signing key invalid`, `route set decode failed` or `route set signature invalid`. There is deliberately no unverified decode, and binding the key and sequence to a pinned peer stays with the roster. Typings live in `bindings/python/tendril/__init__.pyi` and `bindings/node/index.d.ts`; the conformance vectors in `spec/vectors/routes.json` drive it from `bindings/python/tests/test_routes_vectors.py` and `bindings/node/test/routes_vectors.test.mjs`.
- **Errors.** Python raises `RuntimeError` for runtime failures and `ValueError` for bad arguments; Node throws `Error` with status `GenericFailure` or `InvalidArg`. Failures with a stable machine code carry it as `code`, which in Node takes the place of the status. Messages are redacted (see [Diagnostics and redaction](#diagnostics-and-redaction)).

  | Failure | Python | Node |
  |---|---|---|
  | Authenticated refusal (see [Authenticated refusal](#authenticated-refusal)) | `tendril.RefusedError`, `code` `refused_*` | `Error`, `code` `refused_*` |
  | Pairing and confirm | `tendril.PairingError` | `Error` with `code` |
  | Meeting | `tendril.MeetingError` | `Error` with `code` |
  | `grant` on an accepted session | `RuntimeError` with `code` | `Error` with `code` |
  | Byte streams: a read, write or close of a stream | the `OSError` subclass of its kind, with `code` | `Error` with `code` |
  | Byte streams: a connect, a session call or `open_stream` that fails for a stream reason, and an accept over the stream limit (`capacity_exceeded`) | `RuntimeError` with `code` | `Error` with `code` |

- **Typings.** Node's `bindings/node/index.d.ts` declares every method above, the `RefusedError`, `PairingError` and `MeetingError` interfaces and `isRefusedError`. Python exposes `Endpoint`, `Group`, `Session`, `Stream`, `RefusedError`, `PairingError`, `MeetingError` and the module functions from `tendril`.

Full M2M enrollment parity (`addTrustAnchor`, `revokeTrustAnchor`, `mintEnrollmentToken`, and `enroll` / `enrollInitiate`) also extends across browser WebAssembly, Android Kotlin JNI, and Apple Swift; see [Web and mobile bindings](web-and-mobile.md).

## Gate #7 baselines (Linux `x86_64` release)

Measured against stripped release builds (`lto = "thin"`, `codegen-units = 1`, `strip = true`):

| Binding / Crate | Stripped Release Size | Per-Call FFI Overhead (`device_id`) | Measurement Method |
|---|---|---|---|
| `tendril-ffi` (`--no-default-features`, hybrid PQ) | 4,834,416 bytes (4.61 MiB) | Core-only Wave 2 PQ baseline | `stat -c%s` on `libtendril_ffi.so` built with `--no-default-features` |
| `tendril-ffi` (default `p2p-iroh`, hybrid PQ) | 15,196,176 bytes (14.49 MiB) | Included via Go cgo baseline | `stat -c%s` on `target/release/libtendril_ffi.so` |
| Go (`bindings/go`) | Links `libtendril_ffi.so` | 363.1 ns/op (`2,924,054` iterations in 1s) | Phase 3 `go test -run=^$ -bench=BenchmarkFFIOverhead -benchtime=1s` (`runtime.LockOSThread`) |
| Python (`bindings/python`, `lib_tendril.so`, `p2p-iroh`) | 16,270,208 bytes (15.52 MiB, Phase 3 pre-PQ) | 255.2 ns/op (`100,000` calls in `0.0255s`) | Phase 3 `stat -c%s` on release `.so`; Phase 3 `timeit` calling `tendril.device_id(k)` |
| Node.js (`bindings/node`, `libtendril_node.so`, `p2p-iroh`) | 16,441,984 bytes (15.68 MiB, Phase 3 pre-PQ) | 475.6 ns/op (`100,000` calls in `47.56ms`) | Phase 3 `stat -c%s` on release `.node`; Phase 3 `performance.now()` calling `deviceId(k)` |

For mobile (`aarch64-linux-android`, `x86_64-linux-android`, Swift) and browser WASM bundle budgets and Argon2id timings, see [Web and mobile bindings](web-and-mobile.md).

## Verification

Each binding verifies the helper-level `spec/vectors/` files (`fingerprints.json`, `pairing_mac.json`, `rotation.json`, and `grants.json`) offline (while `spec/vectors/handshake.json` and `spec/vectors/m2m_enrollment.json` are verified in Rust and Go via `make vectors/check`) and runs bidirectional client/host live interop against `tendril-conformance-peer` (covering pairing, SAS confirmation, M2M enrollment/replay/anchor-revocation, capability minting, encrypted data exchange, authorization, revocation, plus `rekey` in Python/Node bidirectional runs and Go concurrency tests):

The Python, Node, Web and Swift suites also replay `spec/vectors/routes.json`: the `route_set` vectors through `verify_route_set` / `verifyRouteSet` (Web through the WASM roster; Swift skips this section because the C ABI has no route set verifier), and the `pairing_route_statement` and `pairing_route_check` vectors through the offline route URI apply. For the check cases they assert the `route_check` outcome only; relay pin, commit error, operator key and rotation fields belong to the pairing handshake, which the Rust and Go suites replay. Each suite lists the sections and fields it skips, so a new one fails until someone decides.

```bash
make bindings/go      # build tendril-ffi and run Go cgo tests with -race
make bindings/python  # build _tendril.so and run Python unittest suite
make bindings/node    # build index.node and run node --test suite
make bindings/check   # run Go, Python, Node, Web WASM, and Kotlin JNI suites
make check            # run full workspace lint, Rust tests, vectors, and bindings
```
