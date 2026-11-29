---
type: Log Entry
title: "Add meeting mailbox derivation, epoch rules and test vectors"
description: "Add meeting mailbox derivation, epoch rules and test vectors"
tags: [log, update]
kind: Update
status: stable
---

Add meeting mailbox derivation, epoch rules and test vectors

- `spec/pairing-v1.md` Section 8 specifies the per-epoch mailbox derivation (SHA-256 salt, Argon2id, HKDF, Ed25519), the host registration span and ticket windows, the client dial order and the listener rules. Sections 5, 6.4, 6.6, 6.7 and 6.10 and `spec/wire-v2.md` Sections 3.2.2 and 3.2.3 carry the matching amendments.
- `tendril_core::meeting` implements the derivation, the typed code and relay host types, the epoch arithmetic (including epoch 0) and `mint_meeting_ticket`.
- Tickets carry `not_before = issued - 120 s` and `not_after` 120 s past the epoch end or expiry (never earlier than `issued + 120 s`). With the relay's 30 s ticket skew, every ticket is admitted for relay clocks within 120 s of the host's at host times in `issued ..= max(issued, min(expiry, epoch_end))`. The `close_at` grace after the epoch end is not covered.
- `spec/vectors/meeting.json` pins all of it, including an internationalized host and the top of the `u64` range. The Go suite in `spec/vectors/verify_go/meeting_test.go` recomputes every value without the Rust core.

See [Wire protocol and pairing](../../design/wire-and-pairing.md) and [Conformance vectors](../../reference/conformance-vectors.md).
