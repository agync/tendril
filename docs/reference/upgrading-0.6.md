---
type: Reference
title: Upgrading to 0.6
description: Breaking changes between 0.5 and 0.6 and what callers need to change.
status: stable
tags: [reference, upgrade, breaking-changes, release]
---

# Upgrading to 0.6

Each item below changes behaviour or a default that a 0.5 caller may depend on.

## Android

- **Android: an app that set no backup attributes now backs up its Tendril state, with no build error. Act before you ship.** State restored from a backup cannot be opened, because the Android Keystore key does not come with it, and `TendrilEndpoint.create` then throws on every launch. That happens on a new or reset phone, and also after uninstall and reinstall on the same phone. The library manifest used to set `android:allowBackup="false"`, `android:fullBackupContent` and `android:dataExtractionRules` on `<application>`, which broke the manifest merge of an app that set any of them. The app now owns its backup policy.

  **Changing only the `stateDir` path creates a new device**, with a new identity and none of its pairings or groups, and leaves the old state behind, now backed up. Do one of these:

  - Move the existing directory before the first `create`, while no endpoint is open:

    ```kotlin
    val old = File(context.filesDir, "tendril") // where your 0.5 build kept it
    val stateDir = File(context.noBackupFilesDir, "tendril")
    if (old.exists() && !stateDir.exists()) {
      Files.move(old.toPath(), stateDir.toPath(), StandardCopyOption.ATOMIC_MOVE)
    }
    val endpoint = TendrilEndpoint.create(stateDir.path)
    ```

  - Or leave the directory where it is and exclude it with backup rules, as described in [Keep state out of backups](web-and-mobile.md#keep-state-out-of-backups).

  To turn backup off for the whole app, set that policy in the app manifest.
- **The Android backup rule resources exclude less.** `@xml/tendril_backup_rules` and `@xml/tendril_data_extraction_rules` excluded all files, shared preferences and databases. They now exclude `filesDir/tendril` only. An app that references them and keeps state elsewhere must write its own rules.
- **The Android library no longer declares `TendrilForegroundService`.** An app that binds or starts it adds the service and the `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE` and `FOREGROUND_SERVICE_DATA_SYNC` permissions to its own manifest ([snippet](web-and-mobile.md#foreground-service-opt-in)). Without the declaration a bind returns `false` and a start finds no service. An app that used one of those permissions for its own code must declare it too.

## Percent escapes in path capabilities

A `%` in a path is now checked strictly, in grants and in checks alike. The rule is in `spec/grants-v1.md`.

- A grant already issued with lowercase escapes (`%c3%a9`), `%2F`, `%2A` or a bare `%` in a path stops matching after the upgrade and must be minted again. Its other capabilities and the session keep working.
- `mint_grant` refuses such a capability and names the escape.
- A raw `?` or `#` in a path is refused too: a grant that holds one must be minted again with `%3F` or `%23`.
- A segment of only dots and spaces (`...`, `..%20`, `%20`) is refused in a path, so a grant for such a name no longer covers it, and `mint_grant` refuses it. A group request with one, or with a raw `?` or `#`, is now denied.
- What URL path encoders usually write still passes (`%20`, `%C3%A9`, `%25`). Make the grant and the check with the same encoder.

## Grant delivery

A host can now [grant on an open session](ffi-and-bindings.md#granting-on-an-open-session) with `tendril_session_grant` in C, or `grant` on a Rust session, and the client keeps the grant. The rules are in `spec/grants-v1.md`.

- **A connect that names no grant can present one.** `ConnectOpts.grant = None`, a `NULL` grant in the C ABI and `tendril dial` without `--grant` now present the grant kept from that host, if it is still usable. Nothing changes until a host delivers one. Low-level connects with an `initial_grant` present only what they are given.
- **A 0.5 host can drop a session over the kept grant,** for example when it revoked the nonce. The connect then succeeds and the session ends before any event. Connect with [`skip_held_grant`](ffi-and-bindings.md#granting-on-an-open-session) to leave the grant out. `ConnectOpts` has this as a new public field.
- **A client stores the grants it receives.** A client that connects through `connect_with_policy_and_store` or the C ABI writes a delivered grant to its roster.
- **A 0.5 client gets no lasting grant.** It uses a delivered grant for the session and keeps nothing, so the host grants again on each session.
- **A grant that fails its check no longer costs the peer its session.** A grant that has expired, is not valid yet, is revoked or has a bad signature now counts as no grant. A connect that presents one succeeds, and an open session goes on without it. In 0.5 the host refused such a connect and either side closed such a session.
  - `authorize` denies as for a peer without a grant. **An application that relied on the session closing at the expiry must check `authorize` before it acts,** or close the session itself.
  - A peer that is revoked, pending or not on the roster is refused and closed as before, with the same codes.
  - Some checks of the host ran only when the session had a grant, and now always run. A client does not connect to a host whose signing or static key it has revoked under another name, or that a revocation list names, and leaves it when that happens on an open session. A host whose own list names itself accepts a connect and ends it at the first check.
  - A host clock that jumps past the expiry and back can cost a session its grant: once a check has dropped it, it stays gone for that session. A new grant or a reconnect restores it.
  - New event: `SessionEvent::GrantRejected { reason }` in Rust, `grant_rejected` with a `reason` in the bindings. It is reported once per grant that a host refuses or that either side drops. A client only logs a delivered grant that does not verify, and raises no event. **Breaking** for an exhaustive Rust `match` on `SessionEvent`, `SessionAction` or `V2SessionAction`: add an arm.
- **A client no longer ends the session on a delivered grant that does not verify.** It keeps the grant it had. A 0.5 client still ends the session, for example when its clock is more than 30 s behind the host's.
- **Replacing a grant does not revoke the earlier one.** To narrow what a peer may do before the earlier grant expires, revoke its nonce. A grant sent with `send_grant` still does not change what the sending host authorizes: use `grant` or `deliver_grant`.
- **A peer known only as a host under a custom host id takes no grant.** `grant`, `deliver_grant` and `tendril_session_grant` refuse it with `peer_not_found` and mint nothing. Pair it as a device first. A host id that is the device id, the default, keeps working.
- **A delivered grant has at most 32 KiB of JSON.** A larger one is refused with `frame_too_large`.
- `Roster::mint_grant` keeps the 8 newest copies of a peer's grants that have not expired by the new `not_before`, and drops the others. A dropped grant stays valid at the peer. Keep your own record if you need the history of what you issued.

## Pairing accept calls

`tendril_endpoint_pair_accept` and `tendril_endpoint_pair_v2_accept` (Go: `PairAccept`, `PairV2Accept`) no longer return on a rejected attempt. The call logs it, keeps waiting and takes a later good one.

- **Make one long accept call. An application that starts one call per expected attempt must change:** with several at once, any of them may take the result.
- A rejected attempt is no longer the call's error. The call returns `TENDRIL_WOULD_BLOCK` when its time is used up, or, over Wire v1, `pairing_code_burned` once wrong guesses have left no live code (with M2M enrollment off).
- A storage failure ends the call with `TENDRIL_ERR_INTERNAL`.

## Accept calls answer peers side by side

The session and pairing accept calls of the C ABI, Python and Node run the handshakes of waiting peers together. No signature changes.

| Case | 0.5 | 0.6 |
|---|---|---|
| A peer connects and then stalls | Every other peer waits, up to 10 s for each one that stalls | The others get in at once |
| A session handshake fails | The accept call that took the stream fails | The same, or the next call fails if that one has already returned |
| The app takes more than 10 s to accept again | A peer that connects meanwhile times out in its handshake | A peer may connect and then lose the session after 10 s |
| `close` while a handshake runs | The call waits for the handshake, up to 10 s | The call ends at once. A pairing whose claim was being checked can still be stored, and is then pending in the peers list |
| C endpoint with groups, nobody accepts | 16 sessions wait without limit | Up to 16 wait, 10 s each |

## Pairing and peer errors

| Change | What to do |
|---|---|
| A malformed typed code fails with `TENDRIL_ERR_INVALID_ARG` (`pairing_code_invalid`) and nothing is dialed | Treat it as bad input, not as a refused pairing |
| A pairing that the code check, the protocol or the roster refuses now fills `tendril_last_error_code` | Match on the code, not on the message. Other failures may leave it empty |
| Two new `CoreError` variants, `PairingSasRequired` and `PairingSasMismatch`, replace the `ProtocolViolation` of a refused confirmation | Add them to an exhaustive `match` |
| Confirming an already `active` peer without a SAS succeeds | Do not rely on that call failing |
| Minting a grant and changing routes refuse a peer revoked as a sibling, a trust anchor or by a revocation list, with `peer_revoked` | Expect the refusal; pair the device again if it should work |
| A connect to a peer whose static key is revoked under another entry fails with `peer_revoked` before anything is sent, on Wire v1 and v2 | Expect the refusal; pair the device again if it should work |
| Over Wire v1 with M2M enrollment off, the next pairing accept call of the C ABI, Go, Python or Node fails with `pairing_code_burned`, once, when wrong guesses burned the last code while no call was waiting | Issue a new code, then accept again |
| `CoreError::pair_error_code()`, the reason a refused client is told, is `unauthorized` for an expired or burned code | Do not tell these apart from a wrong code |
| A peer paired in both directions, one of them under a custom host id, is reported to the host by its device id (`dev_...`), in session events and as the grant subject | Mint grants and keep allowlists under the device id. A grant minted for the host id no longer authorizes that peer |
| A dialed Wire v2 session ends when the host shares its signing identity with a revoked entry of the client's roster, as a Wire v1 session does | Expect `peer_revoked`; pair the host again if it should work |
| Pairing refuses a host whose `host_id` is the device id of this device, with `protocol_violation`. A roster that already has such an entry no longer stops the v1 groups this device is the root of | Give that host another `host_id` or a new identity |

## Revocation lists and revoked devices

| Change | What to do |
|---|---|
| A revocation list that a paired host sends covers that host, this device on that host, and grants rooted there. It no longer revokes your other peers | Run `tendril revoke` on each device that must refuse a peer. Peers that are already revoked stay revoked |
| Such a list acts only for the host that sent it, also when that host is paired under several entries. A peer that shares a signing key with one of them stays paired | To refuse such a peer too, run `tendril revoke` for it |
| A host that changed only its signing key cannot be paired under a new label. The pairing fails with `protocol_violation` | Connect to that host instead, or let it connect: 0.6 then follows its new key. Do not revoke it, because a revoke blocks its static key for good |
| The links and data of a device revoked here end in every group on this device, v1 and v2. A manifest it signed as a [group v1 co-admin](../design/groups.md#co-admins-in-a-group-v1) still counts when another member brings it | `tendril revoke` lists those groups in `groups`. Leave one with the new `tendril group forget`. The revoke does not bind group roots: to keep the device out, a root removes it. Group data is checked when your app takes it: what still waits from the device is dropped, and one `audit` event gives the number. Poll what you need before you close a group |
| A peer whose signing key is that of a revoked trust anchor is refused with `peer_revoked`, on connect and on accept. The peer is not told why | Expect the refusal; pair the device again with a new identity if it should work |
| The list of a paired host with the same id as a trust anchor is ignored. Tokens of an anchor added after that host's list was stored are refused | Use another id for the anchor |
| When a peer paired in both directions rotates its keys, the next connect to it moves both of its roster entries to the new keys. Revoking either one then blocks the device, and its old key is refused | Nothing for a rotation that 0.6 follows |
| A roster in which 0.5 followed such a rotation still has one entry with the old key. In most cases nothing proves that both entries are one device, so 0.6 keeps them apart. Pairing again does not join them. A connect to the peer logs a warning once: the CLI prints it, a Rust application gets it through `tracing` (not from `V2SessionDriver::connect_with_store`, which logs nothing), and the other bindings do not show it | [Find every entry](../usage/cli-demo.md#find-every-entry-of-a-device) of the device. To block it, revoke every entry. To keep it, connect to it once first: the entry you connect to then has the current key. Revoke only an entry that shares neither `static_pub` nor `signing_pub` with that one, because a revoke is permanent |
| As in 0.5, two entries can share a signing key and belong to different peers. Revoking one then refuses the other too | To keep a device, [rotate its keys first](../usage/cli-demo.md#find-every-entry-of-a-device), then revoke the other peer. If that peer is revoked already, the device must rotate and pair again; a device that you dial as a host needs a new identity |
| An entry without a `signing_pub`, from a device that paired with an old version, does not move with a rotation | Revoke every entry of that device |
| A grant for the device id of such a peer goes on working after the rotation, as it always did for a peer with one entry. In 0.5 it stopped, because the peer then had another name. A device with more than one `dev_...` entry goes by only one of them, so a grant for another one can stop | If a grant stopped, mint it again for the id the peer connects with. To withdraw one, revoke the grant (`tendril revoke-token <nonce>`, `Roster::revoke_nonce`) or the device (`tendril revoke <peer_id>`, `Roster::revoke_peer`) |
| Once this device knows the rotation, an open session that the peer made with its old key ends | Let the peer connect again with its new key |
| A rotation is refused with `peer_revoked` when any key between the known one and the new one is revoked here, not only the last | Expect the refusal: the device was revoked here under that key. It cannot be dialed under its old host id any more. To use it again, revoke its host entry and pair it under another host id. `tendril init` sets the host id only for a new identity, so with the CLI that takes a new state directory on the device |
| After such a rotation the peer keeps the device id it was paired with (`dev_...`) as its name on accept. 0.5 used its host id | Keep allowlists and grants under that device id |
| 0.5 does not know the scope of a stored list, and drops it when it saves the roster | Do not go back to 0.5 with the same state directory |

## Groups

| Change | What to do |
|---|---|
| New commands: `tendril group renew`, `tendril group v2 renew` and `tendril group v2 pending-proposal` | [Renew a group](../design/groups.md#renewal) before it expires |
| `GroupPoolV2::open`, `GroupHub::sync_v2` and `tendril serve` succeed for an expired v2 group and fetch its renewal from a member. `accept` still refuses until then | Read `expires_at` instead of relying on the error |
| A member whose v2 group has expired drops group data until it has the renewal. A device it asks for the renewal can still report data sent to it as delivered | Do not read `delivered` as proof for such a member. Renew before the expiry, or send the data again after the renewal |
| A v2 pool drops incoming frames while the roster or group file cannot be read | Watch the log for the read error |
| A signature over a group counter that jumps too far ahead is refused | Nothing for groups changed with these tools |
| `SigningGuardV2` has a new public field, `pending_body` | Add it to a struct literal that names every field |
| 0.5 cannot load group state while a root change is unfinished | Finish the change before you go back |

## Relays and network

| Change | What to do |
|---|---|
| A v1 `RelayListener` registers again after a lost connection. `accept` returns `Closed` only after a final refusal or a takeover | To supervise it yourself, use `RelayListenerConfig::without_reconnect`. A struct literal needs the new field `reconnect` |
| `tendril serve` keeps running when a relay is away, and names the route in `pending_endpoints` of the `listening` line. That line can come up to 10 s later. `serve --meeting` still exits | Do not take a running process as proof that every relay is reached |
| A relay ticket is sent only to the relay it names | Nothing if each relay has its own ticket, which 0.5 needed too |
| P2P attempts no longer count in `active_half_open()` | Do not read P2P load from it |
| On Fly, Render and Railway a relay applies its per-client limits to the address in the platform's header. An over-limit request gets HTTP `429`. A request without exactly one IP address in that header has no per-client limit | For raw TCP there, set `TENDRIL_RELAY_CLIENT_IP_HEADER=none`. `RelayConfig` has the new public field `client_ip_header` |
| With admission on (a secret, an issuer or an allowlist), `tendril-relay` no longer counts an admitted `register` or `standby` socket toward the cap of 64 per client address | If you relied on that cap to limit one address, check `--max-mailboxes`, which limits all addresses together. `--max-conns-per-ip` or `TENDRIL_RELAY_MAX_CONNS_PER_IP` now sets the cap for the sockets that still count |
| The Cloudflare relay refuses blank admission settings and closes a stream whose reader falls too far behind | Remove a blank setting, or give it a value |
| A host name with both permitted and blocked addresses connects to the permitted ones | Nothing |
| The text of `HostKeyUnverified` names the clocks as a possible cause | Match on `host_key_unverified`, not on the text |
| `--pairing-out` works with `serve --meeting` | Nothing |
| Web `pair` and `pairV2` check `pinnedHost` against the pairing URI. 0.5 ignored it in `pair`, and in `pairV2` when a URI was given | Expect `invalid_pairing_uri` when they differ, and a `TypeError` for a value that is not a pin object or its JSON string. `pair` also needs both keys in it |

## P2P and WebTransport connections

| Change | What to do |
|---|---|
| A P2P connection carries one stream and no datagrams | Nothing for the SDKs: a 0.5 listener took only one stream too. Dial again for a second stream |
| A `wt://` listener grants 2 bidirectional and 5 unidirectional streams, those of HTTP/3 included | Use one stream for each session, as the SDKs do |
| Until a session driver accepts the client, a listener takes at most 64 KiB from it. More waits for the accept | Accept promptly. A `PathStream` that wraps another must forward `peer_authenticated` |
| A `wt://` listener keeps at most 256 connections whose peer is not authenticated, 48 of them from one address (IPv6: one /64), and refuses more | Try again after a refusal: `WtDialer` and the web client do not. Sessions of paired devices do not count. Do not open the listener to a public network yet, see [WebTransport on public networks](../usage/cli-demo.md#webtransport-on-public-networks) |
| An app that reads a `P2pListener` or `WtListener` stream without a session driver stays at 64 KiB, and a `WtListener` goes on counting it | It works, but is slow on long paths. Call `peer_authenticated` once you know the peer |

## Write limits

- **Session writes wait up to 30 s, not 1 s.** The limit covers one write on an established session, so slow links no longer drop large transfers. A closed connection still fails at once, but a send to a peer that stopped reading can now block for 30 s. Set `1..=120 s` with `ConnectOpts::with_write_timeout`, `set_write_timeout` on a session or session driver, or `--write-timeout-ms` on `tendril serve` and `tendril dial`. The C ABI and the Go, Kotlin and Swift bindings take `session_write_timeout_ms` in the transport configuration and refuse a value outside the range. Kotlin callers of `configureRoutes` compiled against the old AAR must be recompiled. Out-of-range library values are clamped. Handshake and pairing writes keep 1 s, group pools keep their own `write_timeout`, and a sequential session driver built without `ConnectOpts` keeps 1 s until `set_write_timeout` or `into_concurrent`. At 30 s a link needs about 0.7 Mbit/s; a slower one needs a higher limit.
- **A failed write ends the session.** A write that fails, times out, or is cancelled part way (such as a dropped send future) ends the write side on Wire v1 and v2: later sends return `RuntimeError::Closed`. `next_event` still returns what the peer had sent, reading for 1 s after the loss, then `Closed` with the peer's own code, or else `1011` and reason `write failed`, then `None`. A later poll of a session from `into_concurrent` still gets what has arrived, up to 512 KiB. Open a new session to continue.
- **`shutdown()` ends a blocked write,** and is now remembered when no read or write is waiting: later sends, `send_close` included, return `RuntimeError::Closed` and the next `next_event` returns `None`. `send_close` also aborts a write that is still blocked after 1 s, waits at most 1 s more for it to end, and returns an error.
- **Calls and events can wait longer or move.** Route announcer events arrive in the order the writes end. The route set written while a session is accepted keeps the 1 s limit and fails the accept when it expires.
- **Relay bridges wait up to 30 s.** `RelayConfig::bridge_write_timeout` and `tendril-relay --write-timeout-secs` set it (`1..=120 s`). A stalled receiver now holds its bridge for 30 s instead of 1 s. Relay control messages keep `RelayConfig::write_timeout` (1 s).
- **Short relay idle timeouts are refused.** `RelayConfig::idle_timeout` (`--idle-secs`) must be greater than the bridge limit, or `bind` returns `InvalidConfig`. A relay with an idle timeout of `30 s` or less must raise it or lower `--write-timeout-secs`.
- **Source changes.** `ConnectOpts` and `RelayConfig` have a new public field, so a struct literal that names every field must add it. `RelayConfig` literals can end with `..Default::default()`; build `ConnectOpts` with `ConnectOpts::new`, which has every default, then set fields. A custom `PathStream` or `PathWriter` keeps its own limit unless it implements the new `set_write_timeout`. A stream that wraps a P2P stream must also forward `peer_authenticated`, or it stays at the small connection window and is slow on long paths.

## Reading and writing at the same time

- **A blocked write holds up no read and no tick.** On a session from `into_concurrent`, `next_event` returns what the peer sent while a send still waits, and `tick` starts a due rekey without waiting for it. A rekey that cannot be written is no longer the error of `tick`: `next_event` reports `Closed` with code `1011`.
- **Polls with a short time limit are safe.** Dropping a `next_event` call of a session from `into_concurrent` no longer loses an event, a `PONG` or a revocation list, and no longer ends the session. The C, Go, Python and Node bindings poll this way.
- **Dropping a session ends its blocked write.** The link is released at once, or after a `send_close` that is already running. A dropped `send_close` call still sends its `CLOSE`.
- **Two events moved.** A WebRTC offer event arrives before the answer is sent, and a `PONG` can leave after data that is sent right after its `PING` was read. A `PONG` still owed may be dropped when the application closes the session right after an event.
- **`send_close` and `tick` return within about 4 s.** They no longer wait for a blocked send whose future is not polled: beside one they return after about 2 s. The link stays open until that future is polled or dropped.

## Revoking a peer with an open session

**A revoke now ends the open message sessions of the peer.** They used to carry messages until the next key renewal, which is up to about 15 minutes, or until the application closed them.

- **What the revoking side sees.** One `next_event` (`tendril_session_poll_event`) returns `peer_revoked`, and later ones report the end of the session. When a `tick` finds the revoke, that call returns `peer_revoked` and the next poll reports the end. A send fails with `peer_revoked`. Node and Python raise their general error for a message session, with the text `peer is revoked` and no code of its own. Data that had arrived but was not read is dropped.
- **What the peer sees.** One `closed` event: `4001` from a host whose refusal notice is live, else `1000`, and `1008` from a client that revoked its host. The text is empty. A `tick` that finds a revoked peer now sends this `CLOSE` too, where it used to cut the link without one.
- **`tendril serve` closes with the same codes,** no longer with `1000` and the text `peer revoked`. Its own output still says `peer revoked`.
- **A revoke by another process** on the same state directory, such as `tendril revoke`, is noticed by `tendril serve` within about a quarter of a second, by `tendril pipe` and byte streams within about 2 s, and by another application when it loads its roster again.
- **Removing a peer, or setting it back to pending, ends its sessions as well.** An old entry without a signing key that pairs again is pending until it is confirmed, so its open session ends then.
- **Grants do not matter here.** An expired, revoked or replaced grant never ends a session.

For Rust callers:

- **Poll with a roster that holds the peer.** A session polled with an empty or unrelated roster, or one read before the peer paired, now ends at the first poll, not at the first key renewal; call `access.reload()` first. A session that a group secret admitted may be polled with a roster that does not know the peer.
- **Call `follow_roster(&access)`** on a split session that only sends, so that its sends notice a revoke. `set_route_ingest` includes it, and the last call wins.
- **Change the roster through `RosterAccess`.** A change through your own mutex counts at the next received frame or `tick`.

## Group links

- **A group link that this device dialed stays up when the other side renews its key.** It used to end at the first renewal that arrived, after about 15 minutes in use, and was dialed again. Nothing to do.
- A group stream that is cut off is now reported as an error; in 0.5 it could look like a normal end. A 0.5 device that closes the link can still look like a normal end to a 0.6 reader, so upgrade both sides.
- **Read what you need before you close a group.** `close` on a group pool drops the messages you have not polled, and one `audit` event gives their number. A `TendrilStream` whose pool is closed or dropped fails with `ConnectionReset` if you have not read all of it, also if the peer had finished it.
- When a member of a group connects again, messages that this device had already read from the old connection still come out, before those of the new one, or an `audit` event says how many were dropped, as far as that is known.

## Byte stream sessions

For Rust callers of `tendril-runtime`. Nothing changes on the wire until a host turns streams on.

- `RuntimeError` has a new variant, `Stream`, so a `match` without a wildcard arm needs one more. Its `code()` is a `stream_*` code, `peer_revoked`, or the `refused_*` code of the host.
- `ConnectOpts` has a new public field, `stream`. Code that writes out every field must set it; `ConnectOpts::new` sets it to `false`.
- **A host that calls `V2ResponderState::set_accept_streams(true)` cannot serve 0.1.0 clients any more**: they reject its greeting. It is off by default.

New calls, nothing to change for them: `open_stream` on `ConcurrentSession` and `ConcurrentV2Session` returns a `SessionStream` (`AsyncRead + AsyncWrite`, also on a shared reference) with the options of `SessionStreamConfig`. [Quick starts](../usage/quick-start.md#a-byte-stream) shows both sides.

How such sessions behave: [Byte stream sessions](../design/relay-and-runtime.md#byte-stream-sessions).

## Byte streams in the C ABI

New calls: `tendril_session_open_stream` and the `tendril_stream_*` functions ([Byte streams](ffi-and-bindings.md#byte-streams)). An application that uses none of them has nothing to change.

- **A host that sets `"accept_streams": true` cannot serve 0.1.0 clients any more.** It is off by default. Each call of `tendril_endpoint_configure_transports_json` replaces the whole configuration, so repeat the key in every call.
- **An open stream keeps an external ML-DSA-65 signer,** as an open session does. `drop_ctx` comes after the last stream is freed too.
- `TENDRIL_ERR_REFUSED` can now also mean `stream_denied`, but only from a stream call. Tell the two apart by `tendril_last_error_code`.

## Byte streams in Go, Kotlin and Swift

New: `OpenStream` (Go) and `openStream` (Kotlin, Swift) on a session, and the options to accept and to ask for streams ([per language](ffi-and-bindings.md#per-language-stream-surface)). Nothing changes on the wire until a host turns streams on.

| Change | What to do |
|---|---|
| Swift `TendrilError` gains `stream(code:message:)` | **Breaking:** add the case to an exhaustive `switch` |
| Kotlin `connectWithOptions` has a new last parameter, `stream` | **Breaking** for code compiled against the old AAR: compile it again. Source that names its arguments needs no change |
| A host that accepts streams cannot serve 0.1.0 clients | Turn it on only when every client is newer |

## Byte streams in Python and Node

Nothing changes until a host sets `accept_streams` in the transport configuration and a client asks for a stream.

- New: the `stream` connect option, `is_stream` / `isStream`, `open_stream` / `openStream`, and the types `tendril.Stream` and `TendrilStream`. See [Byte streams in Python and Node](ffi-and-bindings.md#byte-streams-in-python-and-node).
- A host with `accept_streams` cannot serve 0.1.0 clients any more, as in Rust.
- Without a state directory, `revoke_peer` and the other roster changes now reach an open stream at once, not at its next 1 s check.

## `serve --expose` and `tendril pipe`

New: `tendril serve --expose NAME=ADDR` offers a loopback TCP service, and `tendril pipe` reaches it,
for `ssh` for example. See [Run ssh through Tendril](../usage/cli-demo.md#run-ssh-through-tendril).

Without `--expose`, `serve` behaves as before. With it, **0.1.0 clients are not served any more**,
because the host offers byte streams.

## Keep-connected helper in Kotlin and Swift

New: `TendrilConnection` keeps a session to one host, with an optional `TendrilNetworkMonitor` for
network changes. Nothing changes for callers that do not use it, and nothing changes on the wire.

| Note | What to do |
|---|---|
| A suspended app still has no connection | Call `pause()` when the app goes away and `resume()` when it is back |
| `TendrilNetworkMonitor` on Android reads the default network | Declare `android.permission.ACCESS_NETWORK_STATE` |
| Kotlin: a failed call with a stable code now throws `TendrilCodedException` | Nothing: it is an `IllegalStateException`, as before |

## Typed pairing errors in Go, Swift and Kotlin

The pair, enroll and confirm calls now raise a typed error when the failure has a stable code. A failure without a code is raised as before. The new session grant call has its own typed error, and Swift `TendrilError` gains `grant(code:message:)` for it: **breaking** for an exhaustive `switch`.

| Binding | Change | What to do |
|---|---|---|
| Go | These calls return `*PairingError`, and its text starts with `tendril: pairing (<code>)` instead of `tendril ffi error` | Match with `errors.As` and `Code`, not the text |
| Swift | `TendrilError` gains `pairing(code:message:)` | **Breaking:** add the case to an exhaustive `switch`. A `catch` of `.ffi` around these calls no longer matches a coded failure |
| Kotlin | These calls throw `TendrilPairingException`, a subclass of `IllegalStateException` | Existing catches keep working. Use `code` to tell failures apart |

## Grants on an open session in Go, Swift and Kotlin

`Session.Grant`, `TendrilSession.grant` (Kotlin and Swift) deliver a grant on an accepted session, and the client keeps it ([per language](ffi-and-bindings.md#per-language-grant-surface)).

| Change | What to do |
|---|---|
| A `connect`, `connectV2` or `connectWithOptions` with no grant presents the one kept from the host (Go: an empty `grantJSON`) | Nothing, unless a 0.5 host drops every session: then set `SkipHeldGrant` or `skipHeldGrant` on a connect with options |
| An open session keeps an external ML-DSA-65 signer, because a host signs grants on it | `drop_ctx` (Swift: the release of your provider) comes after the last session is freed, no longer with the endpoint alone. Free the sessions too |
| Kotlin `connectWithOptions` has a new last parameter, `skipHeldGrant` | **Breaking** for code compiled against the old AAR: compile it again. Source that names its arguments needs no change |

## Python, Node and web bindings

**Node `Session.authorize()` is synchronous and returns a boolean.** It returned a Promise before. A Promise is always truthy, so code that forgot `await` allowed everything. `await session.authorize(cap)` still works; `.then()` on the result no longer does.

| Change | What to do |
|---|---|
| Python `pair_accept` and `pair_v2_accept`, and Node `pairAccept` and `pairV2Accept`, no longer end on a rejected attempt | Make one long accept call. With several at once, any of them may take the result. Over Wire v1 the call ends with `pairing_code_burned` once wrong guesses have left no live code (with M2M enrollment off) |
| A failed pairing or confirm raises `tendril.PairingError`, a `RuntimeError` (Python), or carries `err.code` (Node, web) | Match on the code, not on the message. Node `err.code` was `GenericFailure` for these calls, `pairUri` included |
| A code of the wrong shape fails with `pairing_code_invalid` before anything is dialed | Treat it as bad input, not as a refused pairing |
| A refused web `pairMeeting` carries the reason's code, such as `peer_revoked`, not `pairing_rejected` | Match on that code |
| The web client records the check string of a Wire v1 pairing whose host key a pairing URI pinned | `confirmPeer` with that SAS now succeeds; before, it failed with `pairing_sas_mismatch` |
| `session.authorize` matches a capability as text and checks no path | Use `authorize_path` (Python) or `authorizePath` (Node, web) for paths, and write each segment as `encodeURIComponent` does (Python: `quote(segment, safe="!'()")`). A `*` has no accepted form in a path |
| Python `Session.grant` and Node `Session.grant` are new: they [deliver a grant on an accepted session](ffi-and-bindings.md#granting-on-an-open-session), and the client keeps it | Replace a hand-over of the grant by the host loop. `mint_grant` and `mintGrant` stay for grants handed over by other means |
| A Python, Node or web connect that names no grant presents the one kept from the host | Nothing, unless a 0.5 host ends every session over it: then set `skip_held_grant` (Python), or `skipHeldGrant` (Node `connectWithOptions`, web `connect` and `connectV2`) |
| The web client persists the roster when a grant arrives | Nothing. A persist callback runs for it too, and a failed write is logged without locking the client |
| A web connect to a host whose key the roster revokes under another entry fails with `peer_revoked` before anything is sent | Nothing: native connects do the same |
| Python and Node sessions wait up to 30 s for one write (see Write limits above) | Set `session_write_timeout_ms` in `configure_transports_json`, from 1000 to 120000. The call replaces the whole configuration: pass every key you use, and without this key the limit is 30 s again. The web transports set no write limit |
