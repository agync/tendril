---
type: Log Entry
title: "Add meeting bindings for Node, Python and the browser"
description: "Add meeting bindings for Node, Python and the browser"
tags: [log, update]
kind: Update
status: stable
---

Add meeting bindings for Node, Python and the browser

- Node: `Endpoint.openMeeting`, `waitMeeting`, `closeMeeting` and `pairMeeting` (Promises) and the diagnostic `meetingMailboxPub` and `meetingMailboxPubForUrl`. Every failure carries a stable `code`. `openMeeting`, `waitMeeting` and `pairMeeting` take an `AbortSignal`: `index.js` registers a switch before the call and flips it on abort, and the native call races it with `select!`, so the Rust future is dropped and the `MeetingHost::open` guard releases the meeting. Closing the endpoint ends in-flight calls with code `closed`.
- Python: `Endpoint.open_meeting`, `wait_meeting`, `close_meeting` and `pair_meeting` (dicts), `meeting_mailbox_pub`, `meeting_mailbox_pub_for_url` and `tendril.MeetingError` (a `RuntimeError` with `.code`). Every call releases the GIL and polls for signals every 100 ms, so Ctrl-C drops the future inside the runtime context and the open meeting is released. The Argon2id helpers run with the GIL released.
- Web: `TendrilWebClient.pairMeeting` over the new `WasmMeetingPairInitiator`, `dialMeetingStream` (no `init_frame`, a relay `offline` surfaces as `relayCode`), and `meetingMailboxPub` helpers that use a Web Worker when the page has one. The browser has no host side. Deviation: the PAKE Argon2id passes of `WasmMeetingPairInitiator` run on the calling thread, like `pairV2`, because the initiator needs the page's identity and roster; only the mailbox derivation uses the Worker, and it falls back to the calling thread when a Worker cannot be built (CSP), errors, or fails without a core code, and is terminated on abort or deadline. `validate_meeting_relay_url(url, allow_insecure_ws)` mirrors the runtime URL guard, including control characters, metadata hostnames, blocked IP literals and cleartext off loopback. Timeouts have code `timeout` and an early stream close `transport_closed`. New wasm exports are `validate_meeting_relay_url`, `meeting_dial_plan_json` and the two mailbox helpers.
- A meeting pairing records an unconfirmed claim that needs the SAS in every binding, and persists no route. No binding exposes the meeting key, the mailbox secret key or the issuer seed, and `meeting_key_for_vectors` is not bound. Each binding replays the `derivations`, `rejections` and `host_rejections` vectors through its helpers (host and URL kinds) and pairs end to end against a loopback relay with delegated meeting tickets.
- Node allocates cancel ids natively (one counter per process), so aborts in separate `worker_threads` workers never collide. A failed roster refresh after a pairing no longer loses the `paired` event or the pair result. Node and Python key their meeting hosts on the canonical relay (`MeetingRelayHost` host, scheme, port and path, plus the salt host), so two spellings of one relay share one host and its quota.

See [Web and mobile bindings](../../reference/web-and-mobile.md).
