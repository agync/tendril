---
type: Guide
title: Private relay hosting and deployment
description: Single-entry guide for developers and app end users to deploy a private Tendril ciphertext relay on Cloudflare Workers, PaaS containers, Oracle Cloud Always Free, or home tunnels.
status: stable
tags: [usage, relay, deployment, hosting, cloudflare]
---

# Private relay hosting and deployment

A Tendril relay forwards Noise ciphertexts over WebSockets on `/v1/relay` and `/v2/relay` when two devices cannot reach each other over LAN, a Tailscale overlay, or peer-to-peer UDP. Because every session is end-to-end encrypted inside `tendril-core` (`Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256`), the relay operator cannot read messages or forge capability grants.

Hosting your own relay keeps traffic off shared infrastructure, isolates rate limits for your devices, and gives Day-2 reconnects a stable fallback address. Pick one of the three tracks below depending on whether you want one-click serverless hosting (no container maintenance), a managed single container / Always Free VM, or a local binary behind a tunnel.

```mermaid
flowchart TD
  D["Client device (phone, browser, CLI)"] --> R["Policy ladder (local, direct, overlay, p2p)"]
  R -->|Direct link works| S["End-to-end Noise session directly"]
  R -->|NAT or firewall blocks direct link| H{"Choose private relay track"}
  H -->|"Track 1: Serverless click-to-deploy"| C["Cloudflare Workers + Hibernatable DO"]
  H -->|"Track 2: Managed container or Free VM"| P["Oracle Always Free / Railway / Fly.io / Render"]
  H -->|"Track 3: Home host without port forwards"| T["Tailscale Funnel / Cloudflare Tunnel to localhost"]
  C --> W["tendril-core WASM (/v1/relay, /v2/relay, GET /healthz)"]
  P --> W2["tendril-relay binary (/v1/relay, /v2/relay, GET /healthz)"]
  T --> W2
```

## Pick a hosting track

Tendril tries `local`, `direct`, `overlay`, and `p2p` (`iroh`) links before falling back to `relay`, so relay bandwidth stays low unless devices sit behind strict firewalls or connect from web browsers.

| Option | Audience | Cost and Allowance | Persistent Listeners | Config Location |
|---|---|---|---|---|
| **Cloudflare Workers + DO** | Developers and app end users | Free tier (`100k` req/day, `20:1` WS frame billing ratio) | Yes via WebSocket Hibernation | [Cloudflare Worker template](https://github.com/agync/tendril/tree/main/deploy/cloudflare) |
| **Tailscale Funnel + Host** | App end users | Free with Tailscale account (bandwidth limits apply) | While host device stays awake | See [Track 3: Tailscale Funnel or Cloudflare Tunnel](#track-3-tailscale-funnel-or-cloudflare-tunnel) |
| **Oracle Cloud Always Free** | Developers and self-hosters | Always Free E2.1.Micro (card required for signup verification) | Yes | [Oracle Cloud stack](https://github.com/agync/tendril/tree/main/deploy/oracle) |
| **Render Blueprint (`free`)** | Testing and wake-assisted peers | Free web service, sleeps after 15 min idle | Sleeps on `free` (paid `starter` stays up) | [Render Blueprint](https://github.com/agync/tendril/tree/main/deploy/render) |
| **Railway Docker image** | Developers and small teams | Usage trial then Hobby credit tier, bills active CPU and RAM | Yes while credit covers runtime | [Railway config](https://github.com/agync/tendril/tree/main/deploy/railway) |
| **Fly.io (`--ha=false` or `fly.ha.toml`)** | Developers wanting regional placement or 6PN HA | Free plan: $5/mo credit with card (covers 1 machine; 3-machine HA is ~USD 6/mo) | Yes with `min_machines_running = 1` or `3` | [Fly.io config](https://github.com/agync/tendril/tree/main/deploy/fly) |
| **Linux systemd (standalone or HA)** | Self-hosters and operators on bare metal or VMs | Own host cost only | Yes | [systemd templates](https://github.com/agync/tendril/tree/main/deploy/systemd) |

> [!IMPORTANT]
> **Standalone vs HA modes.** In standalone mode (`numReplicas: 1`, `numInstances: 1`, or `fly launch --ha=false`), `tendril-relay` holds registered mailboxes in process memory and load-balancing across unclustered replicas causes dials to fail `"offline"`. For single-origin HA, either enable the native mTLS HA cluster mesh (`--cluster-*`, `--drain-grace-secs`, `N >= 3` for partition-tolerant quorum) or scale Cloudflare Durable Objects with `TENDRIL_RELAY_SHARDS` (`2..=256`; default `1` keeps the Free-plan `"global"` singleton). For multi-origin Geo-HA across independent relays with no mesh, pass repeatable `--relay` flags to `tendril serve`.

## Track 1: Cloudflare Workers and Durable Objects

`deploy/cloudflare/` packages a thin Cloudflare Worker router and a singleton SQLite-backed Durable Object (`TendrilRelay`) powered by `tendril-core` compiled to WebAssembly. App end users with a GitHub and free Cloudflare account can deploy a private personal relay directly from their browser without running containers or managing Linux hosts, and app developers can embed the same button in onboarding docs or deploy the worker into their own organization account.

<p><a href="https://deploy.workers.cloudflare.com/?url=https://github.com/agync/tendril/tree/main/deploy/cloudflare"><img src="assets/deploy-to-cloudflare.svg" alt="Deploy to Cloudflare" width="184" height="39"></a></p>

1. Click **Deploy to Cloudflare** (no credit card is required on Cloudflare Workers Free for a forked repo deployment), sign in, authorize GitHub fork creation, and let Workers Builds compile `tendril-wasm` into the Worker bundle via `scripts/build.sh` (`main` branch by default, configurable via `TENDRIL_SOURCE_REF`).
2. Open the deployed Worker's **Settings -> Variables and Secrets** and add `TENDRIL_RELAY_AUTH_SECRET` (generate a `32`-byte secret via `openssl rand -hex 32`) so unauthenticated callers on your `*.workers.dev` URL cannot probe mailboxes or bridge traffic through your relay. Their requests still count against your account's request quota, which the secret does not protect.
3. For scripted or developer deployments from a local checkout:

```bash
cd deploy/cloudflare
npm ci
npx wrangler secret put TENDRIL_RELAY_AUTH_SECRET
npx wrangler deploy
```

### Cloudflare Free-plan envelope and design rules

`deploy/cloudflare/wrangler.jsonc` declares `new_sqlite_classes: ["TendrilRelay"]`, which satisfies Cloudflare Free's requirement that Durable Objects use SQLite storage. Quiet registered `/v1/relay`, `/v2/relay`, and `standby` control sockets hibernate with zero wall-clock duration billing until a frame arrives, and Durable Object alarms never close quiet listeners at the `300 s` stream-idle ceiling. Incoming WebSocket frames count against the Free `100,000` requests/day cap at a `20:1` ratio, and Tendril only uses the relay when `local`, `direct`, `overlay`, and `p2p` links cannot connect.

Set `TENDRIL_RELAY_SHARDS` to scale beyond one Durable Object:

| Value | Behavior |
|---|---|
| Unset or `1` (default) | Routes straight to the `"global"` singleton Durable Object with zero extra internal RPCs (Free-plan zero overhead). |
| `2..=256` | Distributes upgrades across `shard-0`..`shard-<N-1>` with SHA-256 HRW over five NUL-terminated domains (`mailbox-v1`, `mailbox-v2`, `conn-v1`, `conn-v2`, `issuer-v1`) and no URL hints, persists remote `register`, `standby`, `pending`, and delegated meeting state in SQLite across hibernation, and forwards cross-shard control and binary frames over internal Durable Object HTTP `POST` RPCs. |

Invalid, blank, `0`, or `> 256` values fail closed with HTTP `500`. External requests to `/internal/*` return `404`, and client-supplied `x-tendril-*` headers are stripped at the Worker edge.

Set `TENDRIL_RELAY_AUTH_SECRET` for Tier 2 HMAC, `TENDRIL_RELAY_ISSUER_PUBS` for Tier 3 signed `RelayTicket` issuers (comma-separated base64url Ed25519 keys), `TENDRIL_RELAY_ALLOW_MAILBOXES` for Tier 1 allowlisted keys, and `TENDRIL_RELAY_AUTH_SCOPE` (`"all"` or `"register-only"`; the default is `"register-only"` when only `TENDRIL_RELAY_ALLOW_MAILBOXES` is set and `"all"` otherwise, and `"all"` with only an allowlist fails closed). On `dial`, `TendrilRelay` verifies admission inside `tendril-core` WASM before decoding `init_frame`, checking epoch skew, or looking up mailboxes so unauthenticated callers cannot probe peer presence.

Leave a setting unset to turn it off. If `TENDRIL_RELAY_AUTH_SECRET`, `TENDRIL_RELAY_ISSUER_PUBS`, or `TENDRIL_RELAY_ALLOW_MAILBOXES` is set but empty, or holds only commas and spaces, the Worker answers every relay upgrade with `500` instead of running open, and logs which setting it was (`npx wrangler tail`).

Workers cannot slow a sender down to the speed of its reader, so `TendrilRelay` bounds what it queues across all streams. Above `48 MiB` queued for open streams it closes the one whose reader is furthest behind. Above `64 MiB`, counting what closed streams still hold, it closes any stream that keeps adding. Both ends close with code `1001` (`slow reader`), and an open reader no more than `256 KiB` behind is never closed and is not part of these bounds. Unlike `tendril-relay`, which holds the sender back, this can close a reader that is still reading, for example during a large transfer from a fast host to a phone on a slow link. Without `WebSocket.bufferedAmount` the Worker cannot see these queues and bounds nothing. `deploy/cloudflare/README.md` says how long a queue keeps counting.

Socket attachments stay under `1 KiB` across hibernations. Classic non-`fast_open` `init_frame` payloads up to `65,521` bytes live transiently in Durable Object SQLite (`pending_init_frames`) until claimed, withdrawn, or timed out. When serving behind a custom domain whose internal request hostname differs from what clients expect in `challenge.host`, set `TENDRIL_RELAY_HOST` in Wrangler variables.

## Track 2: PaaS container deployment

The official OCI image (`ghcr.io/agync/tendril-relay:latest`, built from the root `Containerfile`) reads standard PaaS environment variables with no shell wrapper or start-command override.

1. `Containerfile` sets `ENV PORT=8443`, so standalone Docker or Podman runs bind `0.0.0.0:8443` and platforms injecting `PORT` override the port on `0.0.0.0:$PORT`.
2. When `--host` is absent, startup checks `TENDRIL_RELAY_HOST`, `RAILWAY_PUBLIC_DOMAIN`, `RENDER_EXTERNAL_HOSTNAME`, `KOYEB_PUBLIC_DOMAIN`, and `<FLY_APP_NAME>.fly.dev` in that order before defaulting to `localhost`.
3. Every resolved host is canonicalized and checked with `canonical_relay_host` at startup, rejecting schemes, ports, paths, and whitespace.
4. Plain HTTP `GET /healthz` and `HEAD /healthz` probes (with no `Upgrade` or `Sec-WebSocket-Key` header) return `200 OK` (`ok`), while WebSocket upgrades to `/healthz` return `404 Not Found`.

### Configuration precedence

The `--listen` flag takes precedence over `TENDRIL_RELAY_LISTEN` (`ip:port`), which takes precedence over `PORT` (`0.0.0.0:<PORT>`), falling back to `127.0.0.1:8443`. Empty `PORT` values are ignored so shell wrappers with unset variables still start cleanly, while explicit `TENDRIL_RELAY_LISTEN` or invalid port numbers fail closed at startup.

### Render Blueprint

`deploy/render/render.yaml` declares a single-instance web service (`numInstances: 1`) running `ghcr.io/agync/tendril-relay:latest` with a generated `TENDRIL_RELAY_AUTH_SECRET` and `/healthz` checks.

Render Free spins down after 15 minutes with no inbound traffic and drops open `/v1/relay` and `/v2/relay` control sockets. Pair Render Free with LAN/P2P routes or out-of-band [Opaque wake providers](../design/wake-providers.md), or switch `plan: free` to `plan: starter` for always-on listeners.

### Fly.io single-machine and HA setup

Use `deploy/fly/fly.toml` with `--ha=false` so Fly creates one machine instead of two regional replicas:

```bash
fly launch --config deploy/fly/fly.toml --ha=false --no-deploy
fly secrets set TENDRIL_RELAY_AUTH_SECRET="$(openssl rand -hex 32)"
fly deploy --config deploy/fly/fly.toml --ha=false
```

`tendril-relay` detects `FLY_APP_NAME` automatically and binds challenge nonces to `<app>.fly.dev`. One `shared-cpu-1x` (`256 MB`) machine (~USD 2/mo) fits within Fly.io's Free plan ($5/mo allowance once a card is added, or a $1 one-time 7-day credit without a card; exceeding $5 in a month moves the organization to Pay As You Go and bills the entire month from the first cent). Pin a release tag (`ghcr.io/agync/tendril-relay:vX.Y.Z`) matching a release that includes PaaS env support instead of `:latest` for production deployments.

For single-origin HA over Fly 6PN private networking, use `deploy/fly/fly.ha.toml` (`min_machines_running = 3`, `strategy = "rolling"`, `kill_signal = "SIGTERM"`, `kill_timeout = "20s"`). It binds `--cluster-listen` to `[::]:9443` and runs `install -m 0600 /run/fly-secrets/node.key /tmp/cluster-node.key` so `tendril-relay`'s regular non-symlink `0600` key check passes as UID `65532` across restarts. Because three `shared-cpu-1x` machines run ~USD 6/mo, the HA layout exceeds the $5/mo free allowance. See `deploy/fly/README.md` for per-machine node IDs, concrete `[fdaa:...]:9443` peer addresses, and PKI secret setup.

### Linux systemd (standalone and mTLS HA)

`deploy/systemd/` ships hardened systemd unit files (`LoadCredential=` for secrets and cluster PKI, `KillSignal=SIGTERM`, `TimeoutStopSec=20s`, `ProtectSystem=strict`, `CapabilityBoundingSet=`, `MemoryDenyWriteExecute=yes`) plus `gen-cluster-pki.sh` to mint an ECDSA P-256 CA and per-node leaf certificates with lowercase DNS SANs:

- **Standalone:** `tendril-relay.service` + `relay.env.example` (place behind Caddy, nginx, or HAProxy on `443` with `--trusted-proxy 127.0.0.1/32`).
- **mTLS HA cluster (`N >= 3`):** `tendril-relay-ha.service` + `relay-ha.env.example` (bind `TENDRIL_RELAY_CLUSTER_LISTEN` to a private LAN, VPC, or WireGuard IP only and keep clocks within `5 s` via `chrony` or `systemd-timesyncd`).

See `deploy/systemd/README.md` for install and rolling-restart steps.

### Railway container service

Point a Railway service at `ghcr.io/agync/tendril-relay:latest`, set `TENDRIL_RELAY_AUTH_SECRET`, enable a public HTTP domain, and keep `numReplicas: 1` and `healthcheckPath: "/healthz"` per `deploy/railway/railway.json`. `tendril-relay` detects `PORT` and `RAILWAY_PUBLIC_DOMAIN` automatically.

## Oracle Cloud Always Free stack

`deploy/oracle/` ships an OpenTofu/Terraform stack (`VM.Standard.E2.1.Micro` by default, with an option for `VM.Standard.A1.Flex` ARM64) for OCI Resource Manager Stacks or `tofu apply`:

- Creates a VCN, subnet, and ingress security rules for ports `80` and `443`.
- Runs an unprivileged Podman container (`65532:65532`, `--read-only`, `--cap-drop=ALL`) with `ghcr.io/agync/tendril-relay:latest` on `127.0.0.1:8443` and `--trusted-proxy 127.0.0.1/32`.
- Writes `TENDRIL_RELAY_AUTH_SECRET` (`48` generated characters when omitted) to `/etc/tendril-relay/auth.secret` with `0600` permissions.
- Terminates HTTPS in Caddy for your domain, or `<public_ip>.sslip.io` when `relay_domain` is blank.

## Track 3: Tailscale Funnel or Cloudflare Tunnel

If you keep a home server, desktop, or NAS online, expose a loopback relay over HTTPS without router port forwards:

```bash
# Option 1: Standalone tendril-relay behind Tailscale Funnel
tendril-relay \
  --listen 127.0.0.1:8443 \
  --host "<node>.<tailnet>.ts.net" \
  --trusted-proxy 127.0.0.1/32 \
  --auth-secret-file ./relay-auth.secret

tailscale funnel --bg 8443

# Option 2: Built-in EmbeddedRelay bundled with `tendril serve`
# (`--embedded-relay` binds a random `127.0.0.1:<port>` printed in the `listening` JSON line
# without `--trusted-proxy` or admission auth; point `tailscale funnel --bg <port>` at that port)
tendril --state-dir ./host-state serve \
  --embedded-relay \
  --relay-host "<node>.<tailnet>.ts.net" \
  --advertise-endpoint "wss://<node>.<tailnet>.ts.net/v1/relay" \
  --issue-code auto
```

For Cloudflare Tunnel (`cloudflared`), route your subdomain to `http://127.0.0.1:8443` and start `tendril-relay` with `--host <your-subdomain.example> --trusted-proxy 127.0.0.1/32`. See [Stateless relay v1 and async runtime providers](../design/relay-and-runtime.md) for trusted-proxy header rules.

## Sockets per client address

`tendril-relay` caps the sockets one client address holds at once, at `64` by default. IPv6 addresses share a cap per `/64`. A host that serves many peers over Wire v2 parks five sockets per peer.

With admission on (a secret, an issuer or an allowlist), `register` and `standby` sockets stop counting once admitted, so this cap does not limit how many peers a host serves. `--max-mailboxes` and the connection rate per address (`60` at once, then `20` per second) still apply. On an open relay every socket counts. All sockets count toward `--max-connections`.

Change the cap with `--max-conns-per-ip <n>` or `TENDRIL_RELAY_MAX_CONNS_PER_IP`. On Cloudflare Workers the same cap is `TENDRIL_RELAY_MAX_CONNS_PER_IP`, and every socket counts.

### Client address behind a platform proxy

Fly.io, Render and Railway connect to the relay from their own proxy, so `tendril-relay` reads each client's address from the header that proxy sets:

| Platform | Detected by | Header |
|---|---|---|
| Fly.io | `FLY_APP_NAME` | `Fly-Client-IP` |
| Render | `RENDER_EXTERNAL_HOSTNAME` | `CF-Connecting-IP` |
| Railway | `RAILWAY_PUBLIC_DOMAIN` | `X-Real-IP` |

The per-address limits then apply once the request headers are read, and an over-limit request gets HTTP `429`. A request with no such header, more than one, or a value that is not an IP address has no per-address limit; `--max-connections` still applies. Elsewhere no header is read.

Name a header yourself with `--client-ip-header <name>` or `TENDRIL_RELAY_CLIENT_IP_HEADER`. This is safe only when every client reaches the relay through a proxy that sets that header and overwrites any value the client sent. A client that can reach the relay directly could claim any address. Other services on the same private network as the relay can reach it without the proxy, so they can set the header too. The value `none` turns the header off: use it if a detected platform forwards raw TCP to the relay instead of HTTP.

With `--trusted-proxy` set, no platform header is picked. `--trusted-proxy` cannot be combined with `--client-ip-header`, except with the value `none`.

## Relay admission control

Always configure at least one admission rule on a public HTTPS endpoint so unauthenticated callers cannot fill mailbox tables or burn egress quota.

| Deployment Model | Recommended Mechanism | Configuration |
|---|---|---|
| Personal relay (end users) | Tier 2 shared HMAC secret | Generate a `32`-byte random secret (`openssl rand -hex 32`) into `TENDRIL_RELAY_AUTH_SECRET` or a `0600` secret file. |
| Shared or multi-tenant app relay | Tier 3 signed `RelayTicket` | Set `--issuer-pub <b64url_pub>` on the relay and mint short-lived tickets (`1..=86400 s`) with `tendril relay-ticket`. |
| Closed hardware fleet | Tier 1 mailbox allowlist | Pass `--allow-mailbox <b64url_pub>` or `--allow-mailboxes-file <path>` for fixed `/v1/relay` keys. |
| Typed-code meeting pairing | Tier 1 allowlist plus delegated meeting tickets | Add `--delegated-meeting-tickets` to an allowlist relay (Workers: `TENDRIL_RELAY_DELEGATED_MEETING_TICKETS=true`). |

Typed-code pairing needs extra relay settings, described in [Typed-code meeting pairing](#typed-code-meeting-pairing).

With a shared secret or ticket issuer configured, the default `--auth-scope all` requires admission on `register`, `accept`, and `dial`. On `dial`, the relay checks `auth` before mailbox lookup so callers without valid credentials cannot probe whether a peer is online. With only a Tier 1 allowlist the default is `register-only`, and the relay refuses to start if `all` is set explicitly. Allowlist keys must be valid Ed25519 public keys; the relay refuses to start otherwise.

A registration admitted by a `RelayTicket` lasts until the ticket's `not_after` plus the `30 s` clock skew. At that point the relay closes the listener's control and standby sockets, so listeners need a fresh ticket to register again; streams already bridged keep running until they close. The one exception is a delegated meeting ticket: its single stream ends at `60 s`, `256 KiB`, or the registration deadline, whichever comes first.

## Typed-code meeting pairing

A meeting lets a client that holds only a typed code (`TND-XXXX-XXXX-XXXX`) and the relay URL pair with a host, with no QR code and no address. Both sides derive a short-lived mailbox key from the code and the relay host, the host registers it, and the client dials it. Prefer a QR when the client can scan one: a QR pins the host key, which a typed code cannot, and a code holder can displace a registered meeting (see [open relays](#open-relay-stopgap)). A new host lands as an unconfirmed entry on both sides. Compare the SAS on both devices, then on the host run `tendril confirm <client_device_id> --sas <sas>` with the id from the `paired` event, and on the client run `tendril confirm <paired_host_id> --sas <sas>`. Both sides refuse `--allow-no-sas`. An already confirmed host re-paired under the same keys stays active, and nothing needs confirming.

### Relay settings

Delegated meeting tickets let a host sign a short ticket for the derived key with an allowlisted issuer key. The relay admits the registration, caps its lifetime, and cuts the stream.

| Native flag | Workers env | Default | Rule |
|---|---|---|---|
| `--delegated-meeting-tickets` | `TENDRIL_RELAY_DELEGATED_MEETING_TICKETS` (`true` or `1`) | off | Needs a non-empty Tier 1 allowlist |
| `--max-meeting-ttl <secs>` | `TENDRIL_RELAY_MAX_MEETING_TTL` | `1200` | `1140..=86400` |
| `--meeting-issuer-live-quota <n>` | `TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA` | `12` | at least `1` |
| `--meeting-issuer-window-admits <n>` | `TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS` | `16` | at least `1` |

The three tuning settings are refused unless the feature is on. The relay also refuses to start when the allowlist is empty, when a key is both allowlisted and a `--issuer-pub`, or when the relay host does not canonicalize (set `--host` or `TENDRIL_RELAY_HOST`).

`--max-meeting-ttl` has a floor of `1140 s`. A meeting code lives up to `900 s`, and its ticket starts `120 s` before issue and ends at most `120 s` after the code expires, so the longest valid ticket spans `900 + 2 * 120 = 1140 s`. A lower cap would reject a default `tendril serve --meeting` ticket.

The issuer key must be on the allowlist. With the default issuer (the host identity key), use the `relay_pub` that `tendril init` prints. With a dedicated seed file, the operator derives the Ed25519 public key from the 32-byte seed and encodes it as base64url without padding; the repository ships no helper for that. Once the feature is on, every allowlisted key can sign meeting tickets.

Native example with a dedicated issuer key that never registers a mailbox itself:

```bash
tendril-relay \
  --listen 127.0.0.1:8443 \
  --host relay.example.org \
  --trusted-proxy 127.0.0.1/32 \
  --allow-mailbox "<issuer_pub_b64url>" \
  --delegated-meeting-tickets
```

Workers equivalent in `wrangler.jsonc` variables or secrets:

```text
TENDRIL_RELAY_ALLOW_MAILBOXES=<issuer_pub_b64url>
TENDRIL_RELAY_DELEGATED_MEETING_TICKETS=true
```

The host signs with its identity key by default. To sign with the dedicated key, put its raw 32-byte seed in a `0600` file and pass `--meeting-issuer-seed-file`:

```bash
tendril --state-dir ./host-state serve \
  --relay "wss://relay.example.org/v1/relay" \
  --meeting \
  --meeting-issuer-seed-file ./meeting-issuer.seed \
  --meeting-require-admission
```

Behind a custom domain, pass `--relay-host <canonical>` to both `serve` and `pair` so the mailbox salt and the ticket host match the relay's canonical host.

`--meeting-ttl <secs>` (default and maximum `900`) sets the code lifetime. `--meeting-require-admission` makes the host refuse a relay that admits `register` without a ticket, instead of falling back to an open registration. `serve` prints a `meeting_open` line with the code, and a `meeting_failed` line with a `reason` (`relay_unsupported`, `quota_exhausted`, `relay_full`, `relay_error`, `admission_required`, `displaced`, `decoy_cap`, `code_spent`) or a `meeting_expired` line when the code runs out.

The client needs no credential:

```bash
tendril --state-dir ./cli-state pair \
  --meeting-relay "wss://relay.example.org/v1/relay" \
  --code-stdin
```

The meeting relay URL must use the `/v1/relay` path. The CLI accepts cleartext `ws://` only on loopback. The client embedding API takes `allow_insecure_ws` for other hosts; the host side stays loopback-only for `ws://`.

### Mixed tiers: allowlist plus secret or issuer

With a Tier 1 allowlist and a Tier 2 secret or Tier 3 issuer on the same relay, the default `--auth-scope` is `all`, so `dial` needs a credential. A typed-code client holds none. Set `--auth-scope register-only` (Workers: `TENDRIL_RELAY_AUTH_SCOPE=register-only`) explicitly. This applies to the whole relay: anyone can then dial any registered key they know, identity mailboxes included, and learn whether it is online. Registration stays gated. The alternative is to give clients a dial credential, which the CLI passes as `relay_auth` to the meeting client. With dials open, all `/v1/relay` callers also share one pre-auth limit at the host, so a busy or broken caller can delay your other `/v1/relay` peers.

### What the relay bounds

| Limit | Value | Bounds |
|---|---|---|
| Ticket TTL | at most `--max-meeting-ttl` | The ticket's lifetime; the registration can live up to about `30 s` longer |
| Live registrations and streams per issuer | `12` (`--meeting-issuer-live-quota`) | Mailbox table use by one issuer key |
| Admissions per issuer per `900 s` | `16` (`--meeting-issuer-window-admits`) | Registration churn by one issuer key |
| Claimed streams per issuer per `900 s` | Own count, capped by the same `--meeting-issuer-window-admits` (default `16`; Workers `TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS`) | Total relayed bytes: `16` streams of `256 KiB` is `4 MiB` per window |
| Streams per registration | `1` | A claimed registration serves no second dial |
| Stream length | `60 s` or `256 KiB`, whichever comes first, and never past the registration deadline | One stream's bandwidth and time |

A stream that reaches either limit is closed on both sockets with no error frame. Admissions roll over `900 s`. A claimed stream stays counted for `960 s`, which keeps the `4 MiB` bound in any sliding `900 s` window. The native relay keeps these counts in memory, so a restart clears them along with every registration.

A quota or window refusal reaches the host as `rate_limited`. The host retries a `rate_limited` re-registration after `0.5`, `1`, `2` and `4 s` while its own mirror of the window has room, and otherwise reports `quota_exhausted`.

| `meeting_failed` reason | Likely cause |
|---|---|
| `relay_unsupported` | The relay has no delegated meeting tickets, or does not allowlist the issuer key |
| `quota_exhausted` | The relay answered `rate_limited` and the host's window mirror has no room |
| `relay_full` | The relay's mailbox table is full |
| `admission_required` | `--meeting-require-admission` is set and the relay admits `register` without a ticket |
| `displaced` | Another registration took the derived mailbox before the meeting paired |

### Open relay stopgap

A relay with no admission configured (no allowlist, secret or trusted issuer) admits any key whose registration is signed. A host can then register a derived key with no ticket, and `tendril serve --meeting` reports `admission: "open"` in its `meeting_open` line. This works without relay changes but has caveats:

- The relay does not end the registration at code expiry. The host closes it, and a dropped control socket or the idle timeout also ends it.
- A code holder can displace the host. Registering the same derived key replaces the live registration, and a meeting that is not yet paired fails as `displaced`. A displacer can answer the client and pose as the host, so the SAS is the only check: never confirm on a mismatch. On any relay, a code holder can also burn the code by dialing first; a new code recovers.
- Nothing bounds streams per issuer, so one noisy key can use the relay's capacity.

Use `--meeting-require-admission` to refuse this mode.

### Stopgap: host key as `--issuer-pub`

A relay that trusts the host key through `--issuer-pub` already works for meetings. A meeting ticket is a valid relay ticket, so the relay admits it as a Tier 3 ticket and the host reports `admission: ticket`. `--meeting-require-admission` does not refuse this. The caveats: the host key has unbounded issuer authority, only the general `86400 s` ticket cap applies (no meeting-scale TTL cap), streams are not cut, and no issuer quota applies. Clients need `register-only` to dial, as above.

Migration: remove the `--issuer-pub` before enabling delegated meeting tickets. The relay refuses a key that is both allowlisted and a trusted issuer.

### Linkability

The relay sees which issuer key signs each meeting ticket, so it links every meeting signed by one issuer key to each other, and to the host when the issuer is its identity key. When the host does not otherwise use that relay under its identity key, allowlist a separate issuer key that never registers a mailbox itself and pass its seed with `--meeting-issuer-seed-file`.

## Slow links

A relay forwards one frame at a time and cuts a bridge when a socket does not take a frame within `--write-timeout-secs` (default `30`, range `1..=120`). Raise it for very slow receivers; lower it to free stalled bridges sooner. It does not change the `1 s` limit on the relay's own control messages. An `--embedded-relay` uses the default. The Workers relay has no such flag. `--idle-secs` (default `300`) must be greater than `--write-timeout-secs`, or the relay refuses to start.

```bash
tendril-relay --host relay.example.org --write-timeout-secs 60
```

Hosts and clients have their own limit for one write on an established session, `30 s` by default. Set it with `--write-timeout-ms` (`1000..=120000`) on `tendril serve` and `tendril dial`.

## Native mTLS HA cluster mode

To run multiple `tendril-relay` replicas behind one origin with zero external database, configure the mTLS 1.3 owner-sharded rendezvous mesh ([ADR 0009](../adr/0009-relay-ha-and-sharding.md)):

| Flag | Env fallback | Purpose |
|---|---|---|
| `--cluster-node-id <id>` | `TENDRIL_RELAY_CLUSTER_NODE_ID` | Unique canonical lowercase ASCII node ID (bound to certificate DNS SAN or CN). |
| `--cluster-listen <ip:port>` | `TENDRIL_RELAY_CLUSTER_LISTEN` | Private bind address for inter-node mTLS RPC and 1-hop data splices. |
| `--cluster-advertise <ip:port>` | `TENDRIL_RELAY_CLUSTER_ADVERTISE` | Reachable private address other cluster peers dial for this node. |
| `--cluster-peer <id=ip:port>` | `TENDRIL_RELAY_CLUSTER_PEERS` | Repeatable peer entry (an exact self `node_id` entry is ignored for StatefulSet convenience). |
| `--cluster-ca-cert <path>` | `TENDRIL_RELAY_CLUSTER_CA_CERT` | CA certificate verifying mesh peers. |
| `--cluster-cert <path>` | `TENDRIL_RELAY_CLUSTER_CERT` | Node certificate with DNS SAN or CN matching `--cluster-node-id`. |
| `--cluster-key <path>` | `TENDRIL_RELAY_CLUSTER_KEY` | Node private key (`0600` regular non-symlink file). |
| `--drain-grace-secs <0..=300>` | (default `10`) | Graceful drain window on `SIGTERM`/`SIGINT` (`503` on `/healthz`, `1012` close frames). |

Passing any `--cluster-*` flag without the complete mTLS, node ID, and listen configuration fails closed at startup.

- **Use `N >= 3` nodes for partition tolerance.** Majority quorum is the unique winning mutually reachable clique of size `>= floor(N / 2) + 1` (breaking ties deterministically by lexicographically smallest member IDs) within `<= 5 s` wall-clock skew of the clique median. In a 2-node deployment, quorum is `2`, so losing either peer fences both nodes (`503` on `/healthz`, new upgrades rejected, parked sockets closed with `1012`).
- **Keep cluster links on a private network.** Never expose `--cluster-listen` to the public internet. Mesh links enforce mTLS 1.3 and direct 1-hop data splicing with a 2-frame (`<= 131,042 B`) ACK credit window.
- **Rolling restarts drain cleanly.** Send `SIGTERM` to remove a node from HRW ownership, flip `GET /healthz` to `503` (`draining`), reject new upgrades with `503`, and close parked control and standby sockets in jittered waves with WebSocket status `1012` (`Service Restart`).

## Multi-origin Geo-HA (`tendril serve --relay`)

For independent relays across regions with no shared cluster mesh, pass `--relay` multiple times to `tendril serve`:

```bash
tendril --state-dir ./host-state serve \
  --relay "wss://relay-eu.example.org/v1/relay" \
  --relay "wss://relay-us.example.org/v1/relay" \
  --relay-auth-secret-file ./relay-auth.secret \
  --wire-v2 --relay-v2 \
  --issue-code remote
```

- `tendril serve` deduplicates identical URLs preserving order and accepts up to `6` distinct `--relay` URLs (`MAX_ROUTE_SET_ROUTES`).
- Each `/v1/relay` URL gets its own `RelayListener` (listed in `relay_endpoints`; `relay_endpoint` holds the first), and each `/v2/relay` URL gets its own isolated listener pool (listed in `relay_v2_endpoints`).
- All served `/v1/relay` URLs are passed to the group hub so group pools do not register competing identity mailboxes. `ShareHostSupervisor` stays bound to the first `/v1/relay` URL.
- Multiple `--relay` origins cannot be combined with `--relay-host`, and `--meeting` requires exactly one `/v1/relay` URL.
- Pairing URIs and `0x0C ROUTE_SET` frames cap relay hints at `MAX_ANNOUNCED_HINTS_PER_PROVIDER = 2` (so the first two `/v1/relay` URLs are advertised when both v1 and v2 URLs are active), while `serve` keeps listening on every configured URL.

## Host and client setup

Once your relay serves `wss://<relay_host>/v1/relay` and `wss://<relay_host>/v2/relay`, start the host listener and pair the client:

```bash
# 1. Start host with private relay and authentication secret
tendril --state-dir ./host-state serve \
  --relay "wss://<relay_host>/v1/relay" \
  --relay-auth-secret-file ./relay-auth.secret \
  --wire-v2 --relay-v2 \
  --issue-code auto

# 2. Pair a client and allow credential delivery to that origin
tendril --state-dir ./cli-state pair \
  --pairing-uri "tendril://pair?..." \
  --relay-auth-origin "wss://<relay_host>" \
  --relay-auth-secret-file ./relay-auth.secret

# 3. Confirm SAS, mint grant on host, then dial by target name
tendril --state-dir ./host-state confirm <client_device_id> --sas "<sas>"
tendril --state-dir ./host-state mint <client_device_id> --cap notes.read
tendril --state-dir ./cli-state dial \
  --target my-host \
  --relay-auth-origin "wss://<relay_host>" \
  --relay-auth-secret-file ./relay-auth.secret \
  --grant '<grant_json>' --message "hello"
```

Pass `--relay-auth-origin "wss://<relay_host>"` (or `relay_auth_origins` / `relayAuthOrigins` in language bindings) whenever the relay endpoint comes from a scanned QR code or signed route set rather than an explicit `--endpoint`. In an app offering private-relay onboarding to end users, accept any `wss://<relay_host>/v1/relay` URL pasted by the user (along with their generated secret and matching `relayAuthOrigins`), validate the origin with `relay_auth_origin_allowed`, and add `/v2/relay` on the same origin once peers pair and activate Wire v2. For wire rules and rate limits, see [Stateless relay v1 and async runtime providers](../design/relay-and-runtime.md) and [Reference CLI, relay deployment, and conformance peer](cli-demo.md).
