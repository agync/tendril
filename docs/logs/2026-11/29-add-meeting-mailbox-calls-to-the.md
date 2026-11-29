---
type: Log Entry
title: "Add meeting mailbox calls to the C ABI, Go, Swift and Kotlin"
description: "Add meeting mailbox calls to the C ABI, Go, Swift and Kotlin"
tags: [log, update]
kind: Update
status: stable
---

Add meeting mailbox calls to the C ABI, Go, Swift and Kotlin

- The C ABI gains `tendril_endpoint_meeting_open`, `tendril_endpoint_meeting_wait`, `tendril_endpoint_meeting_close` and `tendril_endpoint_pair_meeting`, plus the public-key helpers `tendril_meeting_mailbox_pub` (bare host) and `tendril_meeting_mailbox_pub_for_url`. The change is additive and `tendril.h` is in sync. Each open meeting is one `MeetingHost` on the endpoint, all under the shared meeting Argon2id permit, and ended meetings leave the table at the terminal event.
- Failures return `TENDRIL_ERR_PROTOCOL` (a malformed code or option is `TENDRIL_ERR_INVALID_ARG`) with a stable `tendril_last_error_code` such as `meeting_relay_unsupported`, `meeting_not_found`, `pairing_code_invalid` or `invalid_pairing_uri`. A wait that times out returns `TENDRIL_WOULD_BLOCK`. A paired peer needs its SAS to confirm. No binding exposes the mailbox secret key or the meeting key.
- Go adds `OpenMeeting`, `WaitMeeting`, `CloseMeeting`, `PairMeeting`, `MeetingMailboxPub`, `MeetingMailboxPubForURL` and `*MeetingError`. Swift adds `openMeeting`, `waitMeeting`, `closeMeeting`, `pairMeeting`, `TendrilCrypto.meetingMailboxPub` and `TendrilError.meeting(code:)`. Kotlin adds the same four endpoint calls, `TendrilNative.meetingMailboxPub` and `TendrilMeetingException`, which `consumer-rules.pro` keeps.
- Every binding replays the `derivations`, `rejections` and `host_rejections` blocks of `spec/vectors/meeting.json`. The Rust FFI, Go and Kotlin host-JVM suites also run an open, pair, wait and confirm round trip on a real relay with delegated meeting tickets. The Swift tests are written to the same shape and run on a macOS runner.

See [FFI ABI and cross-language bindings](../../reference/ffi-and-bindings.md#meeting-mailboxes).
