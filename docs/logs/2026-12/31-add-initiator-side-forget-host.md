---
type: Log Entry
title: "Add initiator-side forget_host across spec, core, runtime, CLI, C ABI, WASM, and bindings."
description: "Add initiator-side forget_host across spec, core, runtime, CLI, C ABI, WASM, and bindings."
tags: [log, update]
kind: Update
status: stable
---

Add initiator-side `forget_host` across `spec/pairing-v1.md`, `spec/conformance.md`, core, runtime, CLI, C ABI, WASM, and all six language bindings. Host-side peer entries stay protected even with `force`, and hosts revoked after a verified rotation fork require `force`.
