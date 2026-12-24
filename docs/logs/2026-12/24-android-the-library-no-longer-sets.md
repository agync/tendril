---
type: Log Entry
title: "Android library manifest, x86_64 slice and publication metadata"
description: "Android no longer overrides app manifests; adds x86_64 and publication metadata."
tags: [log, update]
kind: Update
status: stable
---

The Android library no longer sets app backup attributes or declares its foreground service. Both are breaking; see [Upgrading to 0.6](../../reference/upgrading-0.6.md). The service stops itself on the `dataSync` timeout, the AAR adds an `x86_64` slice, and the Maven publication carries sources, javadoc and full POM metadata.
