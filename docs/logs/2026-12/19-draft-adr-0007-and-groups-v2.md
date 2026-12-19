---
type: Log Entry
title: "Draft ADR 0007 and groups-v2 quorum specification"
description: "Draft ADR 0007 and spec/groups-v2.md for weighted multi-root quorum groups and topological member modes."
tags: [log, creation]
kind: Creation
status: stable
---

Draft ADR 0007 and groups-v2 quorum specification

- Added [ADR 0007 Multi-root quorum groups and member modes (groups v2)](../../adr/0007-groups-v2-quorum.md) and linked it from [Decisions](../../adr/index.md).
- Drafted `spec/groups-v2.md` and linked it from `spec/README.md`, specifying genesis-anchored `group_id` derivation, weighted strict-majority `k-of-n` root epochs, TUF-style `EpochBatch` catch-up, break-glass `RecoveryAnchor` transitions, new-roots-first durable pre-sign equivocation guards, topological member modes (`root`, `mesh`, `spoke`, `observer`, `operator`), surviving-quorum `QuorumGrant` continuity and `QuorumRevocationList`, `0x0E GROUP_BUNDLE` chunked framing, `0x0F GROUP_EDGE_BOOTSTRAP` edge secret delivery (withheld from `Roster`-paired `operator`s), `iroh://v2` group/edge `P2pV2Listener` rules, `SessionHello.upgrade`, and silent group-endpoint refusal rules.
