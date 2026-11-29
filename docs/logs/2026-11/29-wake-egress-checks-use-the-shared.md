---
type: Log Entry
title: "wake: egress checks use the shared address policy"
description: "Wake webhooks and APNs resolve once with a timeout and check every answer against the egress classifier."
tags: [log, update]
kind: Update
status: stable
---

wake: egress checks use the shared address policy

- HTTP wake URLs reject every `Blocked` IP literal, not only link-local and metadata addresses.
- Wake connects resolve once through the egress resolver with a 5 s timeout and check every answer. An `https://` webhook refuses `Blocked` answers, an `http://` webhook accepts only host-local answers, and `apns_h2` refuses answers that are not `Public` unless `allow_custom_host` is set.
- Refusals are `RuntimeError::Egress` and never fail the connect that sent the hint.
