---
type: Log Entry
title: "Add Windows release artifacts"
description: "Add Windows release artifacts"
tags: [log, update]
kind: Update
status: stable
---

Add Windows release artifacts

Build `x86_64-pc-windows-msvc` release artifacts on `windows-2022`: `tendril.exe` and `tendril-relay.exe`, `tendril_ffi.dll` with its import library and header, the Node N-API addon, and an ABI3 Python wheel. The builds run with no secrets and join the existing checksum, Sigstore attestation, and publish steps; the Python wheel is picked up by the PyPI glob and the tarballs are attached to the GitHub release. Windows arm64 and Authenticode signing are not included.

Updated [CI, releases, and registry publishing](../../contribution/release.md) and [FFI and bindings](../../reference/ffi-and-bindings.md).
