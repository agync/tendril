---
type: Log Entry
title: "Replace wtransport with minimal quinn WebTransport shim"
description: "Replace wtransport 0.7.2 in tendril-runtime with a cancel-safe HTTP/3 WebTransport shim built directly on quinn 0.11 and rustls 0.23."
tags: [log, update]
kind: Update
status: stable
---

Replaced `wtransport 0.7.2` in `tendril-runtime` with a Tendril-owned WebTransport-over-HTTP/3 shim (`crates/tendril-runtime/src/providers/webtransport/h3.rs`) built directly on `quinn 0.11`, `rustls 0.23`, `rcgen 0.14`, and `ring 0.17`.

The shim drives HTTP/3 control stream `SETTINGS`, static-table QPACK + RFC 7541 Appendix B Huffman `CONNECT` negotiation, and WebTransport bidirectional stream setup (`0x41` + stream ID) sequentially inside a single task with no detached driver tasks holding `quinn::Connection`. Wrapping the QUIC connection in `WtConnGuard` immediately after the QUIC handshake guarantees that `handshake_timeout` closes stalled or half-open connections on the wire even before `CONNECT` and frees their `Place` immediately.

Sequential `read_varint` / `read_exact` framing eliminates split-frame corruption on `SETTINGS` and `HEADERS`, removing the previous HTTP/3 261/263/266 dial retry workaround while keeping all listener admission limits (`256` unauthenticated connections, `48` per address or IPv6 `/64`, `64` concurrent handshakes, QUIC `Retry` at half capacity, `64 KiB` pre-auth receive window, `MAX_BIDI_STREAMS = 2`, `MAX_UNI_STREAMS = 5`) and DNS pinning intact. See [Six-rung path providers and relay ladder](../../design/providers-and-relay-ladder.md) and [WebTransport on public networks](../../usage/cli-demo.md#webtransport-on-public-networks).
