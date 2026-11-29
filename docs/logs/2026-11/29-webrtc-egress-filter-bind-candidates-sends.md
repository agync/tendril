---
type: Log Entry
title: "WebRTC egress filter: bind, candidates, sends"
description: "WebRTC egress filter: bind, candidates, sends"
tags: [log, update]
kind: Update
status: stable
---

The WebRTC upgrade now refuses to bind a Blocked local address and never advertises one as a host candidate. Remote ICE candidates that are non-UDP, not an IP literal or Blocked are dropped, outgoing datagrams to Blocked destinations are skipped, and datagrams from Blocked sources are discarded before ICE processing.

The passive ICE-lite side never refuses an offer whose candidates were all dropped, since it answers checks from the initiator's source. The active side fails fast when an answer has candidates and none survive.
