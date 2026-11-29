---
type: Log Entry
title: "Add delegated meeting tickets to the native and Workers relays"
description: "Add delegated meeting tickets to the native and Workers relays"
tags: [log, update]
kind: Update
status: stable
---

Add delegated meeting tickets to the native and Workers relays

- `spec/relay-v1.md` Section 2.5.1 specifies opt-in delegated meeting tickets: an allowlisted issuer admits a short-lived registration for one derived, non-allowlisted key. Both relays bind the issuer to the key until the registration deadline, refuse `standby`, accept an `accept` only from the same issuer, and allow one stream of at most `60 s` and `256 KiB` per registration. A per-issuer live quota (`12`) and a rolling window (`16` admissions and `16` claimed streams per `900 s`, each claim held `60 s` longer for its stream's lifetime) bound the load, so registrations held open past the window cannot stream in a burst. Section 3 lists the new limits.
- `tendril_core::relay_auth::verify_delegated_meeting_ticket` is the single verifier. The native relay calls it directly and the Workers relay calls it through the `verify_delegated_meeting_ticket_json` WASM export.
- The relay refuses to start with `--max-meeting-ttl` below `1140 s`, the longest valid meeting ticket, instead of warning: a lower cap would reject every full-length meeting.
- The Workers relay keeps the admission window and issuer bindings in Durable Object SQLite and the issuer, registration id, deadline and byte count in socket attachments, so eviction cannot reset a quota, extend a stream or lift a binding. A wake that finds a stream past its deadline closes it before counting it.
- `docs/usage/relay-hosting.md` lists the new flags and the one stream that does not outlive its ticket.

See [Relay hosting](../../usage/relay-hosting.md).
