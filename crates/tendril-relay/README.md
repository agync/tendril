# tendril-relay

A stateless WebSocket relay for [Tendril](https://tendril.agync.dev). It forwards ciphertext
between two devices that cannot reach each other and cannot read or forge it.

```bash
cargo install tendril-relay
tendril-relay --listen 127.0.0.1:8443 --host localhost
```

Outside loopback, serve `wss://` with `--tls-cert` and `--tls-key` or behind a TLS reverse proxy.
Deployment options and admission control are in
[private relay hosting](https://github.com/agync/tendril/blob/main/docs/usage/relay-hosting.md).

License: Apache-2.0
