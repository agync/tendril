---
type: Log Entry
title: "Run the overlay helper over local IPC on Windows"
description: "Run the overlay helper over local IPC on Windows"
tags: [log, update]
kind: Update
status: stable
---

Run the overlay helper over local IPC on Windows

Move local IPC into a shared `providers/ipc` transport (a `0o600` Unix socket or an owner-only named pipe) used by both the `local` provider and the overlay helper. The helper listener, dialer, and control framing now run on Windows, and `select_overlay_mode` no longer hides helper mode there. The helper binary must speak the same pipe transport on Windows.

On Windows, `Auto` with a configured helper now resolves to `Helper` instead of `Host`. A Windows helper listener holds its pipe name until every instance closes, so a name can be rebound only after its sessions end.

Updated [Providers and the relay ladder](../../design/providers-and-relay-ladder.md).
