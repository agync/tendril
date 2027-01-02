# Tendril Relay on Railway

Deploy `tendril-relay` as a single-replica container service on Railway using `ghcr.io/agync/tendril-relay:latest`.

## Setup

1. Create a new Railway service from Docker image `ghcr.io/agync/tendril-relay:latest`.
2. Add environment variable `TENDRIL_RELAY_AUTH_SECRET` (or `${{secret(32)}}` in a reusable Railway template).
3. Enable public HTTP networking on the service and set healthcheck path to `/healthz` with `1` replica (`railway.json`).

`tendril-relay` reads Railway's injected `PORT` and `RAILWAY_PUBLIC_DOMAIN` automatically, exposing `wss://<domain>/v1/relay` and `wss://<domain>/v2/relay`. Keep replicas at `1` in standalone mode because mailbox state is stored in process memory.

For high availability, either run independent single-replica services and pass repeatable `--relay` flags to `tendril serve`, or run `N >= 3` replicas over Railway private networking in native mTLS HA cluster mode (`--cluster-*` and `--drain-grace-secs`; see [the relay hosting guide](../../docs/usage/relay-hosting.md#native-mtls-ha-cluster-mode)). Keep `--cluster-listen` on the private network only.

The relay reads each client's address from `X-Real-IP`, which Railway's HTTP proxy sets. A Railway TCP proxy sets no header, so if you expose the relay through one, set `TENDRIL_RELAY_CLIENT_IP_HEADER=none`. See [the relay hosting guide](../../docs/usage/relay-hosting.md#client-address-behind-a-platform-proxy).
