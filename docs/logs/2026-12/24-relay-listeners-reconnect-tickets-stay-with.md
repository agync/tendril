---
type: Log Entry
title: "Relay listeners reconnect, tickets stay with their relay, half-open slots by path"
description: "Relay listeners reconnect, tickets stay with their relay, half-open slots by path"
tags: [log, update]
kind: Update
status: stable
---

Relay listeners and `tendril serve` recover a lost or unreachable relay, a relay ticket is sent only to the relay it names, and half-open slots are kept by path.

Rust callers that built a new `RelayListener` when `accept` returned `Closed` now get that only on a final refusal or a takeover. Those that supervise their own listeners can keep the old behaviour with `RelayListenerConfig::without_reconnect`.
