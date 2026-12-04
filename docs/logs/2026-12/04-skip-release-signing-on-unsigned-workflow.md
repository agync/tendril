---
type: Log Entry
title: "Skip release signing on unsigned workflow_dispatch dry runs"
description: "Skip release signing on unsigned workflow_dispatch dry runs"
tags: [log, update]
kind: Update
status: stable
---

Skip release signing on unsigned workflow_dispatch dry runs

Gate `sign-and-attest` in `.github/workflows/release.yml` on `needs.plan.outputs.tag != ''` so unsigned `workflow_dispatch` dry runs skip the `release-signing` environment (restricted to `v*` tags) instead of failing deployment protection before step 1.

Updated [CI, releases, and registry publishing](../../contribution/release.md).
