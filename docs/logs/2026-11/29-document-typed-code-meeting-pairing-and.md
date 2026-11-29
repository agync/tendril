---
type: Log Entry
title: "Document typed-code meeting pairing and relay hosting"
description: "Document typed-code meeting pairing and relay hosting"
tags: [log, update]
kind: Update
status: stable
---

Document typed-code meeting pairing and relay hosting

- The relay hosting guide gains a typed-code meeting section: the delegated meeting ticket flags and Workers variables, the `1140 s` floor of `--max-meeting-ttl`, the `register-only` auth scope needed on mixed Tier 1 and Tier 3 relays, the per-issuer quota, window and stream limits, the open-relay stopgap with its caveats, and linkability.
- The seamless pairing guide gains a typed-code section with the `tendril serve --meeting` and `tendril pair --meeting-relay` flow.
- ADR 0006 status notes the implementation, and the Cloudflare README lists the meeting variables.

See [Private relay hosting and deployment](../../usage/relay-hosting.md).
