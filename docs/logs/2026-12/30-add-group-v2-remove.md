---
type: Log Entry
title: "Add group v2 member removal across runtime, CLI, FFI, and native bindings"
description: "Add group_v2_remove_member in tendril-runtime, tendril group v2 remove in the CLI, tendril_group_v2_remove_member in the C ABI, and thin wrappers in Go, Python, Node, Kotlin, and Swift."
tags: [log, update]
kind: Update
status: stable
---

Added `tendril_runtime::group_v2_remove_member` and `GroupV2Removal` to remove and permanently revoke a non-root member from a v2 quorum group. When the local root meets the group's signing threshold, the runtime atomically commits the R12 signing guard, signs and stores the next manifest (`seq + 1`), and for `min_wire_version == 2` rotates `0x0B` rendezvous and edge-bootstrap secrets (`rv_seq + 1`, with secrets bound to `manifest.seq`) in a single group-book transaction.

On multi-root `min_wire_version == 1` groups where the local root cannot meet quorum alone, `group_v2_remove_member` returns an unsigned `GroupManifestV2Unsigned` proposal ready for co-signing via `prepare-sign` and `assemble-manifest`. Multi-root `min_wire_version == 2` groups fail closed with `group_unauthorized` because rotated `0x0B` secrets cannot be coordinated offline across co-signing roots.

Surfaced the operation in `tendril group v2 remove <group-id> --peer <device-id>` (supporting `--ttl-secs`, `--out`, and `--supersede-signed`, plus the low `revoked_members` capacity warning), in the C ABI as `tendril_group_v2_remove_member` returning `{"status":"signed","manifest":...}` or `{"status":"proposal","proposal":...}`, and across the Go, Python, Node, Kotlin, and Swift bindings. Browser WASM remains observer-only. See [CLI demo](../../usage/cli-demo.md), [Groups design](../../design/groups.md), [FFI and bindings](../../reference/ffi-and-bindings.md#multi-root-quorum-groups-v2-tendrilgroupv2), and [Web and mobile bindings](../../reference/web-and-mobile.md#groups-v2-browser-observer).
