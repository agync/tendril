---
type: Log Entry
title: "Add optional opt-in exp parameter to pairing URIs"
description: "Add optional opt-in exp parameter to pairing URIs with pre-dial expiry check across core, runtime, CLI, FFI, WASM, and bindings."
tags: [log, feature]
kind: Update
status: stable
---

Added optional advisory `exp=<unix secs>` before `rq` in `tendril://pair` URIs (covered by `rs` byte-for-byte, omitted by default until 1.0 behind `include_exp` / `--include-exp`), with a `60 s` grace-window pre-dial check (`pairing_code_expired`) across core, runtime, CLI, FFI, WASM, Go, Python, Node, Web, Kotlin, and Swift.
