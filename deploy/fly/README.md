# Tendril Relay on Fly.io

Run a single-machine `tendril-relay` instance from the prebuilt OCI image `ghcr.io/agync/tendril-relay:latest`.

## Why `--ha=false` matters

In default standalone mode, `tendril-relay` holds registered mailboxes in process memory. Keep one machine (`--ha=false` during launch, or `fly scale count 1`) so incoming dials land on the same instance as the registered listener.

For high availability, either:

- Run separate single-machine relays in multiple regions or apps and pass repeatable `--relay` flags to `tendril serve` (multi-origin Geo-HA, zero mesh setup).
- Run `N >= 3` replicas connected over Fly private networking (`.internal`) in native mTLS HA cluster mode using `--cluster-*` and `--drain-grace-secs` (see [the relay hosting guide](../../docs/usage/relay-hosting.md#native-mtls-ha-cluster-mode)). Keep `--cluster-listen` on the private network only.

## Deploy

```bash
fly launch --copy-config --ha=false --no-deploy
fly secrets set TENDRIL_RELAY_AUTH_SECRET="$(openssl rand -hex 32)"
fly deploy --ha=false
```

`tendril-relay` automatically reads `FLY_APP_NAME` to set `--host <app>.fly.dev` and checks `/healthz` on port `8443`. Your relay endpoints are:

- `wss://<app>.fly.dev/v1/relay`
- `wss://<app>.fly.dev/v2/relay`

Pin `ghcr.io/agync/tendril-relay:vX.Y.Z` in `fly.toml` before running unattended production upgrades.

## Per-client limits

The relay reads each client's address from `Fly-Client-IP`, which the `http_service` proxy in `fly.toml` sets. If you replace it with a raw TCP service, set `TENDRIL_RELAY_CLIENT_IP_HEADER=none`. See [the relay hosting guide](../../docs/usage/relay-hosting.md#client-address-behind-a-platform-proxy).

## Cost note

`min_machines_running = 1` keeps long-lived WebSocket control connections open continuously on one `shared-cpu-1x` (`256 MB`, ~USD 2/mo) machine rather than disconnecting idle listeners. Under the Fly.io Free plan, personal organizations receive a $1 one-time credit for 7 days without a card, or $5/mo of usage allowance once a card is added (which covers one single-machine relay, though exceeding $5 in a month automatically moves the organization to Pay As You Go and bills the entire month from the first cent). See [the relay hosting guide](../../docs/usage/relay-hosting.md) for zero-card serverless options.
