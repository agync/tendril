---
type: Log Entry
title: "Add tendril peers command and split-roster hint across core, FFI, WASM, and bindings"
description: "Add the read-only tendril peers CLI command and expose additive direction, unlinked_key_hint, and shared_signing_key_peers fields in Roster::peers_json() across core, FFI, WASM, and all bindings."
tags: [log, update]
kind: Update
status: stable
---

Added the read-only `tendril peers` CLI command (`--revoked` / `--all`, `--json`) to inspect local roster entries without reading `roster.json` directly, stripping control characters from peer-chosen text and withholding secrets, grants, SAS, and routes.

`Roster::peers_json()` (surfaced through `tendril_endpoint_peers`, `WasmRoster::peers_json`, and the Go, Python, Node, Web, Kotlin, and Swift bindings) now adds `direction` (`"host"` when stored `kind == "host"`, `"device"` otherwise; reflects stored `kind`, not an authenticated host-pin check), `unlinked_key_hint`, and `shared_signing_key_peers` (other non-manifest-pinned peer IDs sharing the same signing key under a different static key). The flag is documented and presented as a hint, not proof that two entries belong to one device; revoking either entry still revokes the other. In Go, adding `SharedSigningKeyPeers []string` to `tendril.Peer` makes `Peer` non-comparable with `==` or `!=` (compare fields or use `reflect.DeepEqual`). See [Find every entry of a device](../../usage/cli-demo.md#find-every-entry-of-a-device) and [Peers, session path and path checks](../../reference/ffi-and-bindings.md#peers-session-path-and-path-checks).
