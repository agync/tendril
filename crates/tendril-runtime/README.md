# tendril-runtime

Async Tokio runtime of [Tendril](https://tendril.agync.dev): listeners and dialers for direct TCP,
relay, broker, overlay and peer-to-peer paths, pairing and session drivers, and state on disk.

```bash
cargo add tendril-core serde_json
cargo add tendril-runtime --features auto-advertise
cargo add tokio --features io-std,macros,rt-multi-thread,time
```

The [Rust quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#rust) is a host and a client that pair by QR
code or typed code, compare a check string, hand over a grant and exchange a message.

| Feature | Adds |
|---|---|
| `auto-advertise` | A host finds its own LAN and VPN addresses for pairing URIs |
| `p2p-iroh` | Peer-to-peer paths over iroh |
| `webtransport`, `webrtc` | Those transports |

One message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

License: Apache-2.0
