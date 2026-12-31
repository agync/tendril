---
type: Log Entry
title: "Expose privacy-preserving session route kind and route_changed event"
description: "Add SessionRoute, tendril_session_route_json, route_changed, WASM session_route_json, and SDK bindings without exposing remote addresses."
tags: [log, update]
kind: Update
status: stable
---

Expose privacy-preserving session route kind (`{"provider", "path_class", "upgraded"}`) and the `route_changed` event on upgrade cutover across spec, core, runtime, C ABI, WASM, Go, Python, Node, Web, Kotlin/JNI, and Swift without exposing remote addresses.
