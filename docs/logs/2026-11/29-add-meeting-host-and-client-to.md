---
type: Log Entry
title: "Add meeting host and client to the runtime and CLI"
description: "Add meeting host and client to the runtime and CLI"
tags: [log, update]
kind: Update
status: stable
---

Add meeting host and client to the runtime and CLI

- `tendril_runtime::MeetingHost` drives a `MeetingBook` against a `/v1/relay` relay. `open` registers every epoch of the span concurrently, each on its own `RelayListener` built with `without_standby()`, `with_fast_open(false)` and `with_require_register_auth`, and returns the code only after the relay admitted every registration. The admission is `Ticket` only when every registration carried a ticket. `next_event` reports `Paired`, `Failed` or `Expired`, and `close` releases a meeting at once.
- Registrations are renewed after every stream. A `rate_limited` re-registration is retried after `0.5`, `1`, `2` and `4 s` while the host's window mirror has room, a dropped control socket reconnects with a jittered backoff, and `replaced` is reported only for the current socket of an epoch.
- `drive_v2_meeting_responder` accepts only the meeting preamble and closes anything else with no byte written. The Argon2id passes run on the blocking pool with no book lock held, under one permit (`MeetingBudget`) shared by the meeting hosts of an endpoint and separate from the identity mailbox budget. A permit that is not free in time ends the stream as `PermitTimedOut`, which costs no decoy. Each stream is reported to the book once, as `Paired` whenever it recorded the peer.
- `pair_meeting` checks the relay URL before any Argon2id work (`validate_ws_url`, not `/v2/relay`, no fragment, path `/v1/relay`, cleartext `ws://` off loopback only with `allow_insecure_ws`), derives the current epoch and, only after a relay `offline`, the neighbouring one, dials with no `init_frame`, and binds the attempt to the first stream that answers. Two `offline` answers give `meeting_not_found`. The host is recorded as an unconfirmed claim that needs the SAS, and no route is persisted.
- `RelayListenerConfig` gains `without_standby()`, `with_fast_open(bool)` and `with_require_register_auth(bool)`, and `RelayListener::register_authenticated()`. A relay that needs no admission for `register` is refused before any frame is sent with `meeting_admission_required`.
- `tendril serve --meeting` (with `--meeting-ttl`, `--meeting-issuer-seed-file`, `--meeting-require-admission`) prints a `meeting_open` line with the code, and `tendril pair --meeting-relay <url>` pairs with only the code. `confirm --allow-no-sas` fails for a meeting entry.

See [Stateless relay v1 and async runtime providers](../../design/relay-and-runtime.md).
