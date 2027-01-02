# Tendril Relay with systemd

Run `tendril-relay` directly on Linux hosts without containers, either as a standalone single node or as an `N >= 3` mTLS 1.3 HA cluster mesh ([ADR 0009](../../docs/adr/0009-relay-ha-and-sharding.md)).

## Files

| File | Purpose |
|---|---|
| `tendril-relay.service` | Hardened standalone unit (`LoadCredential=` for `auth-secret`, `SIGTERM` drain). |
| `relay.env.example` | Environment template for `/etc/tendril-relay/relay.env`. |
| `tendril-relay-ha.service` | Hardened mTLS HA mesh unit (`LoadCredential=` for `auth-secret` and cluster PKI). |
| `relay-ha.env.example` | Environment template for `/etc/tendril-relay/relay-ha.env`. |
| `gen-cluster-pki.sh` | Generates an ECDSA P-256 CA and per-node leaf certificates with DNS SANs matching lowercase node IDs. |

## Prerequisites

1. Install the `tendril-relay` binary at `/usr/local/bin/tendril-relay` (`0755`).
2. Create an unprivileged service account:

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin tendril-relay
install -d -m 0750 -o root -g tendril-relay /etc/tendril-relay
```

3. Generate a shared Tier 2 secret:

```bash
umask 077
printf '%s' "$(openssl rand -hex 32)" > /etc/tendril-relay/auth.secret
```

## Standalone single node

```bash
install -m 0640 -o root -g tendril-relay deploy/systemd/relay.env.example /etc/tendril-relay/relay.env
install -m 0644 deploy/systemd/tendril-relay.service /etc/systemd/system/tendril-relay.service
# Edit /etc/tendril-relay/relay.env to set TENDRIL_RELAY_HOST and TENDRIL_RELAY_LISTEN.
systemctl daemon-reload
systemctl enable --now tendril-relay
```

Terminate HTTPS in front of `127.0.0.1:8443` with Caddy, nginx, or HAProxy, and pass `--trusted-proxy 127.0.0.1/32` in `ExecStart=` so rate limits use the client IP instead of loopback.

## mTLS HA cluster (`N >= 3`)

Never expose `--cluster-listen` (`9443`) to the public internet. Bind it to a private LAN, VPC, or WireGuard address and enable NTP (`chrony` or `systemd-timesyncd`) so clocks stay well within the `5 s` quorum skew bound.

1. On an offline admin machine, generate the cluster CA and one leaf certificate per node (node IDs must be lowercase ASCII):

```bash
./deploy/systemd/gen-cluster-pki.sh ./cluster-pki node-1 node-2 node-3
```

2. On each host (`node-1`, `node-2`, `node-3`), install `/etc/tendril-relay/pki/{ca.crt,node.crt,node.key}` (copy `<node-id>.crt` to `node.crt` and `<node-id>.key` to `node.key` with mode `0600`), then keep `ca.key` offline:

```bash
install -d -m 0750 -o root -g tendril-relay /etc/tendril-relay/pki
install -m 0644 ./cluster-pki/ca.crt /etc/tendril-relay/pki/ca.crt
install -m 0644 ./cluster-pki/node-1.crt /etc/tendril-relay/pki/node.crt
install -m 0600 ./cluster-pki/node-1.key /etc/tendril-relay/pki/node.key
```

3. Install the environment template and unit file:

```bash
install -m 0640 -o root -g tendril-relay deploy/systemd/relay-ha.env.example /etc/tendril-relay/relay-ha.env
install -m 0644 deploy/systemd/tendril-relay-ha.service /etc/systemd/system/tendril-relay-ha.service
# Edit TENDRIL_RELAY_HOST, NODE_ID, CLUSTER_LISTEN, CLUSTER_ADVERTISE, and CLUSTER_PEERS.
systemctl daemon-reload
systemctl enable --now tendril-relay-ha
```

4. Point your load balancer health check at `GET /healthz`. Nodes return `200 OK` only while holding majority quorum, and flip to `503` (`draining`) immediately on `SIGTERM` or quorum loss.

## Rolling restart

Restart one node at a time (`systemctl restart tendril-relay-ha`), waiting for `GET /healthz` to return `200` before advancing to the next node. `KillSignal=SIGTERM` and `TimeoutStopSec=20s` give `--drain-grace-secs 10` time to stop accepting new upgrades, drop HRW ownership, and close parked sockets with WebSocket code `1012`.

## Multi-origin Geo-HA alternative

If you run independent nodes in separate regions with no private network, deploy `tendril-relay.service` on each host under its own hostname and pass repeatable `--relay` flags to `tendril serve`.
