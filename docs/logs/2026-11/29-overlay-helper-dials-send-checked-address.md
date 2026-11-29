---
type: Log Entry
title: "Overlay helper dials send checked address literals"
description: "The overlay helper dialer now resolves targets through the egress policy and passes the helper only checked address literals."
tags: [log, update]
kind: Update
status: stable
---

Overlay helper dials send checked address literals

- `OverlayHelperDialer` resolves the target once through the egress address policy and sends the helper only checked socket address literals, never a host name. A name the policy resolver cannot see fails as unresolved before the helper is contacted, and a list holding a blocked entry is refused whole.
- Address attempts run in order under one shared deadline (default 10 s, floored at 5 s and clamped to 300 s through `with_connect_timeout`). The first `ok:true` reply wins, and the stream now reports the dialed peer IP.
- Tailnet names such as `machine.tailXXXX.ts.net` now go to the host's system DNS, unless an embedder resolver is scoped.
