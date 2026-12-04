---
type: Log Entry
title: "Verify release PR XCFramework checksum in CI"
description: "Verify release PR XCFramework checksum in CI"
tags: [log, update]
kind: Update
status: stable
---

Verify release PR XCFramework checksum in CI

Update `bindings-apple` in `.github/workflows/ci.yml` so `release-please--*` PRs verify `Package.swift`'s `tendrilXCFrameworkChecksum` against the freshly built `TendrilFFI.xcframework` zip SHA-256 on the PR merge tree and pass the resolved version and zip path to the reproducibility rebuild step. This catches stale checksums before merge when dependency bumps land on `main` while a release PR is open.

Updated [CI, releases, and registry publishing](../../contribution/release.md).
