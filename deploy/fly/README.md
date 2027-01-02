# Tendril Relay on Fly.io

Run `tendril-relay` from the prebuilt OCI image `ghcr.io/agync/tendril-relay:latest` in either single-machine mode (`fly.toml`) or native mTLS HA cluster mode (`fly.ha.toml`, `N >= 3` machines over Fly 6PN private networking).

## Choose a mode

| File | Machines | When to use |
|---|---|---|
| `fly.toml` | `1` (`--ha=false`) | Lowest cost (`min_machines_running = 1`). All mailboxes stay in one machine's memory. |
| `fly.ha.toml` | `>= 3` (rolling) | Single-origin HA with partition-tolerant majority quorum (`floor(N / 2) + 1`) and graceful `SIGTERM` drain. |

For multi-origin Geo-HA with no mesh setup, deploy separate single-machine apps (`fly.toml`) in different regions and pass repeatable `--relay` flags to `tendril serve`.

## Single-machine deploy (`fly.toml`)

In default standalone mode, `tendril-relay` holds registered mailboxes in process memory. Keep one machine (`--ha=false` during launch, or `fly scale count 1`) so incoming dials land on the same instance as the registered listener.

```bash
fly launch --config deploy/fly/fly.toml --ha=false --no-deploy
fly secrets set TENDRIL_RELAY_AUTH_SECRET="$(openssl rand -hex 32)"
fly deploy --config deploy/fly/fly.toml --ha=false
```

`tendril-relay` automatically reads `FLY_APP_NAME` to set `--host <app>.fly.dev` and checks `/healthz` on port `8443`. Your relay endpoints are:

- `wss://<app>.fly.dev/v1/relay`
- `wss://<app>.fly.dev/v2/relay`

## Native mTLS HA cluster deploy (`fly.ha.toml`)

`fly.ha.toml` configures `kill_signal = "SIGTERM"`, `kill_timeout = "20s"`, `strategy = "rolling"`, `min_machines_running = 3`, and binds `--cluster-listen` on Fly's private IPv6 6PN interface (`[::]:9443`). Because `tendril-relay` expects literal `ip:port` addresses in `--cluster-advertise` and `--cluster-peer` (not hostnames) and requires a unique lowercase `--cluster-node-id` matching each machine's certificate DNS SAN, provision `N >= 3` machines with per-machine identities:

1. Generate the cluster CA and leaf certificates with lowercase node IDs:

```bash
./deploy/systemd/gen-cluster-pki.sh ./cluster-pki node-1 node-2 node-3
```

2. Create the app and set shared app-level secrets (replace the CA PEM path if stored elsewhere):

```bash
fly apps create <app>
fly secrets set --app <app> --stage \
  TENDRIL_RELAY_AUTH_SECRET="$(openssl rand -hex 32)" \
  TENDRIL_CLUSTER_CA_CERT_PEM="$(cat ./cluster-pki/ca.crt)"
```

3. Stage the `[[files]]` app secrets (`TENDRIL_CLUSTER_NODE_CERT_PEM`, `TENDRIL_CLUSTER_NODE_KEY_PEM`) before the first `fly deploy`, or replace them per machine with `--file-secret`. Use `fly machines clone` or `fly deploy --config deploy/fly/fly.ha.toml` with `min_machines_running = 3` to create 3 machines, inspect each machine's 6PN IPv6 address (`fly machine list --app <app>`), and configure each machine's unique `TENDRIL_RELAY_CLUSTER_NODE_ID`, `TENDRIL_RELAY_CLUSTER_ADVERTISE` (`[<6pn-ip>]:9443`), shared `TENDRIL_RELAY_CLUSTER_PEERS` (`node-1=[<ip1>]:9443,node-2=[<ip2>]:9443,node-3=[<ip3>]:9443`), and its own leaf certificate/key files (`--file-secret=/run/fly-secrets/node.crt=...`, `--file-secret=/run/fly-secrets/node.key=...`). Note that re-running `fly deploy` resets per-machine `fly machine update` overrides back to `fly.ha.toml`.

4. `fly.ha.toml` uses `[experimental]` `entrypoint` + `cmd` to run `install -m 0600 /run/fly-secrets/node.key /tmp/cluster-node.key` so `tendril-relay`'s regular non-symlink `0600` key check passes as UID `65532` even across in-place container restarts.

5. Check `GET /healthz` on each machine: it returns `200 OK` only while holding majority quorum and flips to `503` (`draining`) immediately on `SIGTERM` or quorum loss.

Pin `ghcr.io/agync/tendril-relay:vX.Y.Z` in `fly.toml` and `fly.ha.toml` before running unattended production upgrades.

## Per-client limits

The relay reads each client's address from `Fly-Client-IP`, which the `http_service` proxy sets. If you replace it with a raw TCP service, set `TENDRIL_RELAY_CLIENT_IP_HEADER=none`. See [the relay hosting guide](../../docs/usage/relay-hosting.md#client-address-behind-a-platform-proxy).

## Cost note

`min_machines_running = 1` keeps long-lived WebSocket control connections open continuously on one `shared-cpu-1x` (`256 MB`, ~USD 2/mo) machine. Under the Fly.io Free plan, personal organizations receive a $1 one-time credit for 7 days without a card, or $5/mo of usage allowance once a card is added (exceeding $5 in a month moves the organization to Pay As You Go and bills the entire month from the first cent). A 3-machine HA cluster (`fly.ha.toml`) runs three `shared-cpu-1x` (`256 MB`) machines (~USD 6/mo) and exceeds the $5/mo free allowance. See [the relay hosting guide](../../docs/usage/relay-hosting.md) for zero-card serverless options.
