---
type: Log Entry
title: "A revoke names what else it revoked"
description: "A revoke names what else it revoked"
tags: [log, update]
kind: Update
status: stable
---

`tendril revoke` names the other peers and trust anchors that the revoke reached through a shared signing or static key, in `also_revoked` and on stderr. What a revoke reaches is unchanged. The C ABI gains `tendril_endpoint_revoke_peer_listing`, Go, Kotlin and Swift gain a listing method, and Python `revoke_peer` and Node `revokePeer` now return the list. See [the CLI guide](../../usage/cli-demo.md#find-every-entry-of-a-device).
