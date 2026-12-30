---
type: Guide
title: Reference CLI, relay deployment, and conformance peer
description: End-to-end guide for driving Tendril identity, pairing, grants, relayed sessions, standalone tendril-relay, and the JSON stdio conformance peer.
status: stable
tags: [usage, cli, relay, conformance]
---

# Reference CLI, relay deployment, and conformance peer

`tendril-cli` ships two binaries built on [the stateless relay and async runtime](../design/relay-and-runtime.md): `tendril` for interactive host and client administration, and `tendril-conformance-peer` for cross-language protocol test harnesses.

## Running a standalone relay

Launch `tendril-relay` locally, from the root `Containerfile`, or via a PaaS blueprint in `deploy/` (see [Private relay hosting and deployment](relay-hosting.md)):

```bash
cargo run -p tendril-relay -- --listen 127.0.0.1:8443 --host localhost
```

`tendril-relay` resolves its bind socket from `--listen`, then `TENDRIL_RELAY_LISTEN`, then `0.0.0.0:$PORT`, defaulting to `127.0.0.1:8443` (with `Containerfile` setting `ENV PORT=8443`). It resolves `--host` from CLI `--host`, then `TENDRIL_RELAY_HOST`, then platform hostname variables (`RAILWAY_PUBLIC_DOMAIN`, `RENDER_EXTERNAL_HOSTNAME`, `KOYEB_PUBLIC_DOMAIN`, and `<FLY_APP_NAME>.fly.dev`), defaulting to `localhost`. Plain HTTP `GET /healthz` and `HEAD /healthz` probes (without `Upgrade` or `Sec-WebSocket-Key`) return `200 OK`, while WebSocket upgrades to `/healthz` are rejected.

In production deployments, terminate TLS directly on `tendril-relay` (`--tls-cert` and `--tls-key`, where `--tls-key` enforces `0600` regular non-symlink file permissions, serving `wss://<host>/v1/relay` and `wss://<host>/v2/relay`) or behind a trusted reverse proxy configured with `--trusted-proxy <CIDR>`. Right-to-left header extraction runs only when the TCP peer matches `--trusted-proxy`, using `--trusted-proxy-header <xff|forwarded>` (default `xff`, explicitly selected rather than allowing `Forwarded` to bypass `X-Forwarded-For`). Trusted-proxy peers take a pre-upgrade semaphore permit (`(max_total_connections / 4).max(1)`) and run handshake upgrade under a `min(5s, accept_timeout)` timeout; per-IP `ip_guard` limits apply to the extracted client IP after upgrade. Reverse proxies should strip or overwrite untrusted client forwarding headers. Rate limits normalize IPv4-mapped addresses and group IPv6 addresses by `/64` prefix alongside global `--max-connections` and `--max-mailboxes` caps.

### Managed relay admission (Tiers 1-3 and `--auth-scope`)

Both `/v1/relay` and `/v2/relay` support stateless admission control (`allowlist OR proof`, not additive):

- **Tier 1 (Allowlist):** `--allow-mailbox <b64url_pub>` or `--allow-mailboxes-file <path>` admits listed mailbox keys on `register` and `accept` without an additional HMAC or ticket proof. An empty or comment-only file (`0` valid keys) fails closed at startup.
- **Tier 2 (Shared HMAC):** `--auth-secret-file <path>` (enforces `0600` regular non-symlink file permissions) or `TENDRIL_RELAY_AUTH_SECRET` verifies `tendril-relay-auth-v1\0` HMAC-SHA256 proofs. `tendril-relay` reads `TENDRIL_RELAY_AUTH_SECRET` once at startup rather than stripping the process environment.
- **Tier 3 (`RelayTicket`):** `--issuer-pub <b64url_pub>` verifies JCS-canonical Ed25519 `RelayTicket` proofs (`tendril-relay-ticket-v1\0`, `role: register | dial | any`, `1..=86400s` TTL, `+-30s` skew). Treat a `RelayTicket` as a **bearer credential** when shared over untrusted channels or logs unless scoped to `target_pub` and a short TTL.
- **`--auth-scope <all|register-only>`:** Defaults to `all` whenever a shared secret or ticket issuer is configured (requiring admission on both `register` and `dial`, checking `auth` right after decode before mailbox lookup or epoch skew checks). With Tier 1 alone the default is `register-only`, which leaves `dial` open because Tier 1 is peer-mailbox allowlisting, and `--auth-scope all` with Tier 1 alone fails closed at startup. Passing `--auth-scope` with no allowlist, secret, or issuer also fails closed.

> [!NOTE]
> For container and Kubernetes deployments, mount projected secrets as `0600` regular non-symlink files (for example, by copying or mounting without symlink indirection or group/world read bits): `tendril-relay` enforces `0600` regular non-symlink checks on `--auth-secret-file` and `--tls-key` (and regular non-symlink checks on `--allow-mailboxes-file`), while `tendril` CLI enforces `0600` regular non-symlink checks on `--code-file`, `--token-file`, `--grant @path`, `--relay-auth-secret-file`, `--relay-ticket-file`, `--p2p-relay-token-file`, `--p2p-api-secret-file`, `--wake-secret-file`, and `--wake-auth-header-file`.

```bash
# Mint a Tier 3 RelayTicket using tendril relay-ticket
tendril --state-dir ./issuer-state relay-ticket \
  --relay-host relay.example --role dial --target-pub "<b64url_pub>" --ttl-secs 300
```

## Endpoint lifecycle with `tendril`

Each CLI endpoint isolates its plain `0o700` state directory containing `0o600` `identity.json`, `roster.json`, and `groups.json` files protected by OS user filesystem custody (and host full-disk encryption where configured). Do not put the state directory of a group root back from an older copy, see [One root, one state directory](#one-root-one-state-directory). Mobile and embedded SDK bindings that use `StateStore::open_sealed` (`tendril_endpoint_new_sealed`) keep the identity in the OS Keychain or Keystore and seal runtime state on disk instead:

```bash
# 1. Initialize host and client identities
tendril --state-dir ./host-state init --host-id my-host
tendril --state-dir ./cli-state init

# 2. Start host listener (direct TCP, optional relay/embedded-relay/p2p/overlay/broker, and a pairing code and signed URI)
tendril --state-dir ./host-state serve --listen 127.0.0.1:0 --issue-code lan

# Optional multi-rung host serving (zero-setup P2P, managed relays, Wire v2, or wake hints):
# tendril --state-dir ./host-state serve --p2p --embedded-relay --wire-v2 --issue-code remote
# tendril --state-dir ./host-state serve --p2p-relay https://relay.example/ --p2p-relay-token-file ./p2p.tok --p2p-pkarr --ephemeral-p2p
# tendril --state-dir ./host-state serve --relay wss://relay.example --wire-v2 --relay-v2 --relay-auth-secret-file ./relay.sec
# tendril --state-dir ./host-state serve --p2p-local --overlay 127.0.0.1:0 --overlay-allow-non-tailnet --broker 127.0.0.1:0 --issue-code remote
# (Pass --p2p-local or TENDRIL_P2P_LOCAL=1 on serve/pair/dial for offline local P2P;
#  --overlay rejects non-Tailscale CGNAT/ULA peer IPs by default unless --overlay-allow-non-tailnet is passed;
#  --p2p-relay is repeatable (1..=8 URLs, or default/disabled) and disables n0 Pkarr/DNS by default unless --p2p-pkarr is passed;
#  pass --p2p-relay-token-file (or TENDRIL_P2P_RELAY_TOKEN) for static iroh-relay bearer tokens, or
#  --p2p-api-secret-file (or TENDRIL_P2P_API_SECRET) when built with p2p-iroh-services for RCAN tokens;
#  pass --relay-auth-secret-file (or TENDRIL_RELAY_AUTH_SECRET) or --relay-ticket-file on serve/pair/dial for managed Tendril relays;
#  pass --wire-v2 on serve/pair/dial for Wire 0x02 PAKE/pseudonymous sessions;
#  --relay-v2 requires --wire-v2 AND --relay or --embedded-relay (--relay-host alone errors);
#  pass --wake-url (requires --wire-v2 and --endpoint), --wake-adapter <webhook|apns|fcm|unified-push> (default webhook),
#  --wake-secret-file (or TENDRIL_WAKE_SECRET), --wake-auth-header-file, and --wake-pre-wake on dial for opaque wake hints;
#  CLI secret files and --relay-ticket-file enforce regular non-symlink files <= 16 KiB with Unix 0600 permissions (mode & 0o077 == 0);
#  pass --no-pkarr on default relay mode to opt out of Pkarr/DNS, or --include-direct-addrs for non-metadata ?addr= hints;
#  pass --p2p-no-port-mapping to keep a P2P endpoint from probing the router (UPnP, NAT-PMP, PCP), and --p2p-bind <addr>
#  (repeatable: one IPv4 and one IPv6) to bind the QUIC UDP sockets to given addresses instead of every interface;
#  --p2p-relay also accepts n0 as an alias of default. See "Sockets a P2P endpoint opens" in docs/design/providers-and-relay-ladder.md.)

# 3. Pair client using printed endpoint and code (prefer --code-stdin, --code-file, or TENDRIL_PAIR_CODE
#    over --code in multi-user environments), then confirm SAS on both host and client
tendril --state-dir ./cli-state pair --endpoint 127.0.0.1:PORT --code-stdin <<< "TND-XXXX-XXXX"

# 4. Confirm peer on host and host pin on client (default deny; --sas is required unless passing --allow-no-sas), then mint scoped grant
tendril --state-dir ./host-state confirm <client_device_id> --sas "<sas>"
tendril --state-dir ./cli-state confirm my-host --sas "<sas>"
# Out-of-band fingerprint-only override:
# tendril --state-dir ./host-state confirm <client_device_id> --allow-no-sas
tendril --state-dir ./host-state mint <client_device_id> --cap fs.read

# 5. Connect, send data, verify liveness via encrypted PING/PONG, then revoke
tendril --state-dir ./cli-state dial --target my-host --endpoint 127.0.0.1:PORT \
  --grant '<grant_json>' --message "hello-tendril"
tendril --state-dir ./host-state revoke <client_device_id>
```

## Run ssh through Tendril

`tendril pipe` connects stdin and stdout to a TCP service that a paired host offers, so `ssh` can
use it as its `ProxyCommand`. Only a device whose grant holds `pipe.open:ssh` reaches the service.
Pair and confirm the two endpoints first, as in
[Endpoint lifecycle with `tendril`](#endpoint-lifecycle-with-tendril). For a job with no person at
it, see [From a CI job](#from-a-ci-job).

**Host side**

```bash
# Offer the local sshd under the name "ssh" (repeat --expose for more services)
tendril --state-dir /path/to/host-state serve --listen 0.0.0.0:7000 --expose ssh=127.0.0.1:22

# Allow one device to open it, for a day; send the printed JSON to that device
tendril --state-dir /path/to/host-state mint <client_device_id> --cap pipe.open:ssh --ttl-secs 86400
```

**Client side**

```bash
# Keep the JSON in a file that only you can read
(umask 077 && cat > /path/to/ssh.grant)

ssh -o ProxyCommand='tendril --state-dir /path/to/cli-state pipe --target my-host \
  --endpoint HOST:7000 --grant @/path/to/ssh.grant ssh' user@my-host
```

- `--grant` is not needed once the client keeps a grant from this host; `pipe` then presents it by
  itself.
- Without `--endpoint`, `pipe` races the stored routes, as `dial` does. It takes the same
  `--wire-v2`, relay and P2P options.
- `--window-kib` (64 to 16384) and `--write-timeout-ms` tune a slow or a long link.
- `ssh` still authenticates the user and the server as usual. Tendril decides who may reach the port.

**What `pipe.open:ssh` gives away**

- The **whole TCP port**. Tendril does not look at the bytes, so whatever the service allows on that
  port is allowed.
- The service sees the connection come from a **loopback address**, `127.0.0.1` or `::1`. Rules
  that trust localhost, common in databases and admin pages, apply to every device that holds the
  grant.
- **Wildcards cover more names**: `pipe.open:*` opens every exposed service, and `pipe.open:ssh*`
  also opens `ssh-admin`.
- To take it back, `tendril revoke-token <nonce>` withdraws **one grant** (the `nonce` is in its
  JSON) and `tendril revoke <device_id>` withdraws the **device**.
  A device can have more than one entry: [find and revoke them all](#find-every-entry-of-a-device).
  `revoke-token` does not end a group v2 grant; a revocation list does
  (`group v2 revoke-grant` in a 1-of-1 group, or `group v2 sign-crl`,
  `assemble-crl`, `ingest-crl`).

**The service name** is `[a-z0-9][a-z0-9-]{0,31}`. **The address** is a loopback IP address and a
port: a host name, `0.0.0.0`, `[::]`, port 0 and a name given twice are refused at startup. Without
`--expose`, `serve` offers no streams.

**Exit codes of `pipe`**

| Code | Meaning |
|---|---|
| 0 | Both directions ended |
| 1 | The connection was lost or reset, or the host has no free stream (8 for one device) |
| 2 | Wrong usage |
| 3 | Denied: no grant for the name, an unknown name, a revoked or an expired grant |
| 4 | The grant is good, but the host cannot reach the service |
| 5 | The host offers no streams: it runs without `--expose`, or is older than 0.6 |

A `--grant` that has expired is refused with 3 before anything is dialed. One whose nonce was
revoked is only found out by the host, which counts it as no grant: `pipe` then exits 3 too.

**While a pipe runs**

- A revoke or an expired grant ends it within about 2 s and closes the TCP connection.
- Each direction ends on its own. `pipe` ends when both have.
- On `SIGHUP`, which `ssh` sends as it exits, `pipe` goes on for at most 3 s. A stdin that ends in
  that time gives the normal end. Otherwise the stream is reset and `pipe` exits 1 (Unix).
  `nohup` does not keep a closing terminal from `pipe`; start it with `setsid` for that.
- A local side that breaks (the service, stdin or stdout) resets the stream. The other side never
  takes that for a clean end.
- When a pipe is cut, the service too gets a TCP reset, so that a cut upload does not look
  complete. That holds when `serve` is stopped or killed. A power loss of the host sends nothing:
  a service that runs elsewhere, behind the local port, sees a silent connection until its own
  keepalive or timeout.
- A service that has ended its side has 10 s to take the last bytes once the stream is over. Then
  the connection is reset.
- `pipe` sends a `PING` every 30 s, so a dead path ends it. The host sends one every 15 minutes: an
  `ssh` stopped with Ctrl-Z or a short sleep survives, and a client that vanished frees its place
  among the 8 of its device after that time. `serve --expose-keepalive-secs` (1 to 3600) changes
  it.
- A `tendril-relay` also ends a connection that carries nothing for its `--idle-secs` (default
  300 s): over a relay a stopped `pipe` lives at most about that long, whatever
  `--expose-keepalive-secs` is.
- stdout carries only the bytes of the service. Logs and errors go to stderr; `RUST_LOG` sets their
  level. On Windows, stdout is closed only when `pipe` exits.

**What exit code 0 does not prove.** As with any TCP proxy, the host knows that the kernel took the
bytes, not that the service read them. A service that closes without reading the last bytes is
reported as an error when its reset is there in time. A later reset stays unseen, and when the last
bytes and the end of input arrive together, `pipe` can already have exited 0 while the host logs
the error.

On the wire the client sends `0x01`, the length of the name and the name. The host answers `0x00`
(connected), `0x01` (denied) or `0x02` (service unreachable), and the bytes of the connection
follow. A denied request and an unknown name get the same answer, and open no connection.

## From a CI job

A job with no person at it cannot compare a code, so it
[enrolls with a token](#headless-m2m-enrollment-and-log-redaction). Enrollment alone opens nothing:
`pipe` also needs a grant, which only the host mints, for a device that is already enrolled.

| Pattern | With no person | Use it |
|---|---|---|
| **Enroll once**, keep the state directory and the grant as CI secrets | Yes | For a pipeline that deploys to a host |
| **Enroll in each job** with a single-use token | **No** | Not for `pipe` yet: the token only enrolls, and the grant can be minted only on the host once the job's new device exists |

**Host side.** Both ends need `tendril` 0.6 or later (`cargo install --locked tendril-cli`).
`--allow-enroll` is needed only while you run the setup script.

```bash
tendril --state-dir /path/to/host-state serve --listen 0.0.0.0:7000 \
  --allow-enroll --expose ssh=127.0.0.1:22
```

**Set up once, on the host**, as the user that runs `serve`
(`HOST_STATE=/path/to/host-state sh tendril-ci-setup.sh`):

```sh
# tendril-ci-setup.sh
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
field() { sed 's/.*"'"$1"'":"\([^"]*\)".*/\1/' "$2"; }

# The host's public keys, which the new device pins.
tendril --state-dir "$HOST_STATE" init >"$work/host.json"
host=$(field host_id "$work/host.json")

# A device for the job, enrolled with a token that works once.
tendril --state-dir "$HOST_STATE" enroll-token --target-host "$host" --ttl-secs 900 \
  --out "$work/token.json" >/dev/null
tendril --state-dir "$work/state" enroll --endpoint "${ENROLL_ENDPOINT:-127.0.0.1:7000}" \
  --host-id "$host" \
  --host-static-pub "$(field static_pub "$work/host.json")" \
  --host-signing-pub "$(field signing_pub_hash "$work/host.json")" \
  --token-file "$work/token.json" --route-policy none >"$work/enrolled.json"
device=$(field device_id "$work/enrolled.json")

# The right to open the service "ssh", for 30 days.
tendril --state-dir "$HOST_STATE" mint "$device" --cap pipe.open:ssh --ttl-secs 2592000 \
  >grant.json
tar -C "$work/state" -czf - . | base64 | tr -d '\n' >state.b64
echo "device: $device"
```

Store the two files as CI secrets, note the device id, and delete the files. With the GitHub CLI:

```bash
gh secret set TENDRIL_STATE < state.b64
gh secret set TENDRIL_GRANT < grant.json
rm state.b64 grant.json
```

| Name | Kind | Value |
|---|---|---|
| `TENDRIL_STATE` | secret | `state.b64` |
| `TENDRIL_GRANT` | secret | `grant.json` |
| `DEPLOY_SSH_KEY` | secret | the private `ssh` key of the deploy user |
| `DEPLOY_KNOWN_HOSTS` | variable | one line: the host id, then the host's `ssh` key, as in `my-host ssh-ed25519 AAAA...` |
| `TENDRIL_HOST_ID`, `TENDRIL_ENDPOINT`, `DEPLOY_USER` | variable | the host id, `HOST:7000` as the job reaches it, the user on the host |

**The job**, for any CI system with a POSIX shell. Secrets come in through the environment and go
to files that only the job can read, never into a command line (`printf` is part of the shell):

```sh
# tendril-ci-job.sh
set -eu
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$dir/state"
printf '%s' "$TENDRIL_STATE" | base64 -d | tar -xzf - -C "$dir/state"
printf '%s\n' "$TENDRIL_GRANT" >"$dir/grant.json"
printf '%s\n' "$DEPLOY_SSH_KEY" >"$dir/key"
printf '%s\n' "$DEPLOY_KNOWN_HOSTS" >"$dir/known_hosts"
cat >"$dir/ssh_config" <<END
Host target
  User $DEPLOY_USER
  IdentityFile $dir/key
  IdentitiesOnly yes
  HostKeyAlias $TENDRIL_HOST_ID
  UserKnownHostsFile $dir/known_hosts
  StrictHostKeyChecking yes
  ProxyCommand tendril --state-dir $dir/state pipe --target $TENDRIL_HOST_ID --endpoint $TENDRIL_ENDPOINT --grant @$dir/grant.json ssh
END
# deploy
rsync -az -e "ssh -F $dir/ssh_config" ./site/ target:/srv/site/
ssh -F "$dir/ssh_config" target 'echo deployed'
```

In GitHub Actions:

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@v4
      - run: cargo install --locked tendril-cli
      - run: sh tendril-ci-job.sh
        env:
          TENDRIL_STATE: ${{ secrets.TENDRIL_STATE }}
          TENDRIL_GRANT: ${{ secrets.TENDRIL_GRANT }}
          DEPLOY_SSH_KEY: ${{ secrets.DEPLOY_SSH_KEY }}
          DEPLOY_KNOWN_HOSTS: ${{ vars.DEPLOY_KNOWN_HOSTS }}
          TENDRIL_HOST_ID: ${{ vars.TENDRIL_HOST_ID }}
          TENDRIL_ENDPOINT: ${{ vars.TENDRIL_ENDPOINT }}
          DEPLOY_USER: ${{ vars.DEPLOY_USER }}
```

**What the secrets give away.** Whoever holds `TENDRIL_STATE` and `TENDRIL_GRANT` can open the
host's `ssh` port from any machine that reaches the endpoint, until the grant ends or is revoked.
With `DEPLOY_SSH_KEY` too, they log in as the deploy user. Every step of the job can read them, a
third party's action or build script included, so give them only to jobs on protected branches.
The state alone opens nothing, and the grant works only for that device.

**How long things live**

| Thing | Lives |
|---|---|
| Enrollment token | one use, within `--ttl-secs` (default 900, at most 86400) |
| The job's device | until you revoke it |
| The grant | `mint --ttl-secs` (default 3600); at its end running pipes are cut and new ones exit 3 |
| The files in the job | the job: the `trap` removes them, also when the job is cancelled, but not when it is killed (`SIGKILL`) |

Before the grant ends, mint a new one with the same `mint` command and replace `TENDRIL_GRANT`.
Jobs that run at the same time share one device, which has 8 pipes at most.

**Take the access back**, on the host:

```bash
tendril --state-dir /path/to/host-state revoke <device_id>   # the device: its pipes exit 3
tendril --state-dir /path/to/host-state revoke-token <nonce> # one device grant (not a group grant), from grant.json: pipes exit 3
```

Those are the exit codes of `pipe`. `ssh` and `rsync` report them as a failure of their own (255),
with the message of `pipe` on stderr.

## A relay that is away

A `/v1/relay` or `/v2/relay` route that loses its relay registers again by itself. If the relay is unreachable or full when `serve` starts, the other routes are served at once, a warning goes to stderr, and the `listening` line names the waiting routes in `pending_endpoints`. `serve` still exits on a bad relay URL, another relay host or a refused credential. `--meeting` still needs the relay at start.

## Pairing from a typed meeting code

A meeting needs no URI and no endpoint: the host registers short-lived mailboxes on a relay that accepts delegated meeting tickets (`tendril-relay --delegated-meeting-tickets`, with the host's key in `--allow-mailbox`), and the client dials them with only the typed code and the relay URL.

```bash
# Host: print a code after every epoch is registered
tendril --state-dir ./host-state serve --relay wss://relay.example/v1/relay --meeting
# {"event":"meeting_open","meeting_id":"...","meeting_code":"TND-XXXX-XXXX-XXXX","expires_at":...,"admission":"ticket"}

# Client: --meeting-relay replaces --endpoint and --pairing-uri
tendril --state-dir ./cli-state pair --meeting-relay wss://relay.example/v1/relay --code-stdin <<< "TND-XXXX-XXXX-XXXX"
```

`serve --meeting` needs `--relay` and prints one `meeting_open` line. Under `--redact-logs` that line hides the code, so add `--pairing-out <PATH>`: the file then holds `meeting_code`, `meeting_id` and `expires_at`. A pairing then prints the usual `paired` event with `"via": "meeting"`. `--meeting-ttl <secs>` (default `900`, at most `900`) sets the code lifetime, `--meeting-issuer-seed-file <path>` signs the tickets with a dedicated 32-byte seed (mode `0600`) instead of the identity key, and `--meeting-require-admission` refuses a relay that admits `register` without a ticket. `admission` is `open` on such a relay, where the lifetime is enforced by the host alone. `pair --relay-host` names the relay host that salts the mailbox.

A meeting pairing always needs the SAS: `confirm --allow-no-sas`, or `confirm` without `--sas`, fails on both sides until the matching SAS is given. The client persists no route to the relay; set an `operator` route yourself if you want Day-2 contact through it.

## Pairing URIs and stored routes

`serve --issue-code` prints a host-signed `tendril://pair?...` URI in its `listening` line (redacted under `--redact-logs`; pass `--pairing-out <PATH>` with `--issue-code` to write the unredacted JSON payload to a `0o600` file before `listening` is printed). The CLI advertises explicitly: concrete `--listen` binds, the `--relay`, `--relay-v2`, `--p2p`, `--overlay` and `--broker` listener endpoints and each `--advertise-endpoint`, never an interface scan.

```bash
# Host: advertise two routes and issue a signed URI whose code kind follows its routes
tendril --state-dir ./host-state serve --listen 192.168.1.20:7000 \
  --advertise-endpoint overlay://100.64.0.7:7000 --issue-code auto
# listening line adds: pairing_uri, advertised_endpoints, dropped_endpoints, uri_len, qr_version_m, route_seq

# Client: pair from the URI, race its hints, and store every signed route
tendril --state-dir ./cli-state pair --pairing-uri "tendril://pair?..."

# Day 2: dial the stored routes, no --endpoint
tendril --state-dir ./cli-state dial --target my-host --grant '<grant_json>' --message "hello-tendril"
```

| Flag | Command | Effect |
|---|---|---|
| `--issue-code auto` | `serve` | Picks the long code whenever any non-LAN route is advertised or none survives, else the short one. `lan` and `remote` force a kind; `lan` with remote listeners issues a LAN-only URI and reports the dropped hints. |
| `--pairing-out <PATH>` | `serve` (with `--issue-code` or `--meeting`) | Atomically writes `0o600` JSON, so `--redact-logs` on stdout does not block delivery (refuses symlinks). With `--issue-code` it holds `pairing_code`, `pairing_uri` and identity/route metadata before `listening` is printed. With `--meeting` it is written again before `meeting_open`, adding `meeting_code`, `meeting_id` and `expires_at` (identity only besides these without `--issue-code`). |
| `--advertise-endpoint <HINT>` | `serve` (repeatable) | Adds a route to the announced set and to URIs. |
| `--no-route-signature` | `serve` | Issues URIs without `rq` and `rs`. For interop tests with old clients only. |
| `--route-policy all-signed\|committed-only\|none` | `pair`, `dial`, `enroll`, `route apply` | Which routes to keep. Default `all-signed`. On `enroll`, `all-signed` also asks the host for its route set and stores the endpoint dialed as the `committed` route; `committed-only` stores that endpoint alone; `none` requests and stores nothing. |
| `--save-route` | `pair` | Keeps the route that carried an unsigned pairing. Conflicts with `--route-policy none`. |
| `--relay-auth-origin <scheme://host:port>` | `pair`, `dial` (repeatable) | Origins that may receive relay admission material. An explicit `--endpoint` is always allowed. |
| `--pairing-uri <URI>` | `dial` | Uses a fresh URI of this peer as a recovery URI. Its keys are checked before the session commits and its code is never sent. |
| `--replace-routes` | `dial`, `route apply` | Approves replacing the stored signed routes when the URI is not newer. |

The `pair` result adds `provider`, `endpoint`, `committed`, `route_check` (`verified`, `unsigned` or `route_key_rotated`), `routes_persisted`, `routes_reason` and `skipped`. `--endpoint` still dials only that endpoint and stores it as an `operator` route.

`/v2/relay` is never used for pairing: `pair --relay-v2` and a `/v2/relay` `--endpoint` are rejected. Pair over another route, then connect with `dial --relay-v2`. The same rule applies to `iroh://v2`: pair over Day-1 routes (`--p2p` or `--ephemeral-p2p` for an ephemeral `EndpointId` with `Pkarr` off), then serve `iroh://v2?relay=<home>` with `serve --p2p-v2` and dial with `dial --wire-v2`. Listeners on desktop/server probe the router for a port mapping by default, while all dialers and mobile listeners default it to off; pass `--p2p-port-mapping` or `--p2p-no-port-mapping` to override.

### WebTransport certificate

`serve --webtransport` makes a new self-signed certificate each time the listener starts. It lasts about 10 days and is not renewed.

| Event | Effect |
|---|---|
| The host runs for about 10 days | `wt://` stops connecting. Restart the host before then to keep it working. |
| The host restarts | The certificate and its `certhash` change, so stored `wt://` routes stop matching. |
| A native client after that | Uses its other routes. |
| A browser that has only `wt://` | Needs a fresh QR. |

### WebTransport on public networks

Do not open `serve --webtransport` to a public network yet. Use it on a LAN or an overlay network, and a relay or P2P route elsewhere. The library below it (`wtransport` 0.7.2) can keep a connection open past our handshake timeout when the listener has not accepted its session by then. It ends when the client goes away. This stays so until `wtransport` has a release that fixes it and Tendril uses that release.

| What | Limit |
|---|---|
| Connections whose peer is not authenticated | 256 for the listener, 48 of them for one address (IPv6: one /64) |
| Handshakes at one time | 64 |
| Sender of forged source addresses | Once half of one of these limits is taken, a client has to prove its address first (QUIC `Retry`, one more round trip). Forged packets cannot take the other half. If a NAT gives the client another port during that round trip, the dial fails and the application has to dial again. A client with a link-local IPv6 source address cannot pass this, so it cannot get in while the listener is at least half full |
| Memory for these | About 200 KiB each at most, so about 50 MiB |
| Sessions of paired devices | Not counted. They go on when the listener is full |
| Other listeners (TCP, P2P, relay) | Not affected. They have their own limits |
| **Not limited:** how long a stranger can keep the places | A stranger with 2 real addresses can hold every handshake, and one with 6 every place, and so keep every new WebTransport client out until it stops or the listener is restarted. One IPv6 network larger than a /64 has that many addresses |

When the listener is full, the host logs one warning. Restart the host, or connect over another transport.

Behind a proxy or a container NAT that hides the client addresses, all clients share the 48. Neither `WtDialer` nor the web client tries again after a refusal, so the app has to.

### Route commands

`tendril route` inspects and edits a paired peer's routes. `route list`, `route set` and `route clear` each print one JSON line with `routes` (`hint` and `source`), `route_meta` (`seq`, `issued_at`, `origin`) and `last_route_set`, the outcome of the last announcement a `dial` received (kept in `route-status.json` in the state directory). `route apply` prints `target`, `applied`, `reason`, `routes` and `route_meta`, without `last_route_set`.

```bash
tendril --state-dir ./cli-state route list --target my-host
tendril --state-dir ./cli-state route set --target my-host --endpoint 192.168.1.20:7000 --endpoint wss://relay.example/v1/relay
tendril --state-dir ./cli-state route set --target my-host --clear
tendril --state-dir ./cli-state route clear --target my-host --source signed   # operator (default), signed, committed, all
tendril --state-dir ./cli-state route apply --pairing-uri "tendril://pair?..." [--replace-routes]
```

`route set` replaces the `operator` routes only (at most six, one bad hint rejects the list). `route apply` finds the active peer whose keys the URI names, requires a valid host signature, and applies it offline under the rules in [Seamless pairing defaults](seamless-pairing.md#recovery-by-a-fresh-qr).

### Waking a peer on dial

`dial --wire-v2 --endpoint <E> --wake-url <U>` sends an opaque wake hint to a sleeping peer and connects to it. The wake wraps the same policy connect as any other `dial`: the session sends `route_seq`, ingests `0x0C` route sets, honours `--route-policy`, and takes `--pairing-uri` (with `--replace-routes`) as a recovery URI. `--endpoint` is the operator route of that connect.

```bash
# Connect first; a wakeable miss sends the hint and retries. A fresh URI is the recovery URI.
tendril --state-dir ./cli-state dial --target my-phone --wire-v2 \
  --endpoint wss://relay.example/v2/relay --relay-v2 \
  --wake-url https://push.example/wake --wake-secret-file ./wake.sec \
  --pairing-uri "tendril://pair?..." --grant '<grant_json>'

# Send the hint first, then connect (up to 10 attempts, 100 ms apart)
tendril --state-dir ./cli-state dial --target my-phone --wire-v2 --endpoint 192.168.1.30:7000 \
  --wake-url https://push.example/wake --wake-secret-file ./wake.sec --wake-pre-wake
```

| Run | Behaviour |
|---|---|
| Without `--wake-pre-wake` | The connect runs once. Only a wakeable miss (an uncommitted transport failure, or a relay reporting the peer's mailbox `offline`) sends the hint and retries. A wrong key, a refused grant, a relay admission refusal, no dialable routes or a connect that already committed ends the dial at once and sends no hint. |
| With `--wake-pre-wake` | The hint goes first, then the connect runs with the same retries. |
| Result | The `connected` line adds `wake_outcome` (`Delivered`, `Coalesced`, `Noop` or `Skipped`; `null` when no hint was sent). A failure prints the redacted `attempt_failed` line described below. |

`--wake-url` needs `--wire-v2` and `--endpoint`. See [Opaque wake providers](../design/wake-providers.md#wake-around-a-connect) for the retry rules.

### Diagnostics and redaction

Pairing codes, pairing URIs and relay URLs can carry credentials, tokens or a spendable code, so the CLI never prints raw input in an error or a diagnostic. Every message passes the shared helpers in `tendril_runtime::redact` (the same code as the C ABI and the Python, Node and browser bindings).

| Output | What it prints |
|---|---|
| Error text on stderr | The error with every URL reduced to `scheme://host[:port]`, so no user info, path, query or fragment. A pairing code in any case and a token holding `@`, a backslash, a `%` escape or a query become `<redacted>`. A quote starts a value that is redacted to the end of its line. |
| A pairing URI that does not parse | `invalid pairing URI: ...` naming the failure only. Unknown or duplicate parameter names are never echoed. |
| `attempt_failed` line (failed `pair` or `dial`) | `error`, `error_code`, `committed`, `skipped` and `failures`, each hint shown as `scheme://host[:port]`, `provider:host:port` or `<redacted>`. |
| `dropped_endpoints` on the `listening` line | Each dropped hint in the same redacted form, since an operator hint may hold credentials. |
| `--redact-logs` | Also redacts `pairing_code`, `pairing_uri`, decrypted payload text and `token_nonce` in the JSON events (use `--pairing-out <PATH>` with `--issue-code` or `--meeting` to deliver pairing material out-of-band in a `0o600` file). |
| `--relay-auth-origin` errors | An invalid origin is printed as its `scheme://host[:port]` or `<redacted>`. |

A hint without `://` keeps its prefix only for the providers `direct`, `local`, `overlay`, `relay`, `broker` and `p2p` (`p2p:<redacted>` when the rest is not a plain host and port); any other prefix, such as `user:secret`, is redacted whole. A URL with `@` in its path, query or fragment is redacted whole too. A host name outside plain DNS, IPv4 and IPv6 characters is redacted whole. So is a URL with a backslash: a URL parser reads the backslash as the end of the authority, so user info before it would otherwise show up as the host. Redacting already redacted text changes nothing, so a message built from redacted parts stays as it is.

### Upgrading

`tendril pair --pairing-uri` used to save every hint in the URI to the roster (`relay_hints`) on both wires, without dialing them later. Hosts now sign their pairing URIs, and `pair` saves every route of a URI whose signature verifies as host-signed routes, which `dial` uses without `--endpoint` and which the host keeps current. A URI without a valid host signature saves no route by default: `--save-route` saves only the route that carried the pairing, and `--endpoint` saves that endpoint. Hints saved by earlier versions stay in `relay_hints` as display data and are not migrated into dialable routes: re-pair with a fresh URI, apply one with `tendril route apply`, or pass `--endpoint`.

## Headless M2M enrollment and log redaction

Autonomous devices enroll without SAS interaction using `serve --allow-enroll`, single-use enrollment tokens (`--token-file`, `--token-stdin`, or `TENDRIL_ENROLL_TOKEN`, avoiding shell history / argv exposure), and optional external trust anchors. Unknown, expired, and already-burned interactive pairing codes normalize computation with a uniform Argon2id dummy verification pass and return `"unauthorized"` on the wire so responders do not oracle-distinguish code validity. Pass `--redact-logs` to `tendril serve` in shared environments so `pairing_code`, decrypted application payload `utf8`, and `token_nonce` are emitted as `"<redacted>"` instead of plaintext on stdout JSON logs:

```bash
# Register an external trust anchor (optional; omit for self-issued host tokens)
tendril --state-dir ./host-state anchor add ci-admin --signing-pub "<b64url_1984b_hybrid_pub>"
tendril --state-dir ./host-state anchor list

# Serve with opt-in M2M enrollment and redacted stdout event logs
tendril --state-dir ./host-state serve --listen 127.0.0.1:0 --allow-enroll --redact-logs

# Mint a single-use token (0o600 --out file) and enroll with mandatory host key pinning
# (--host-signing-pub accepts either the 1984 B b64url key or 32 B signing_pub_hash)
tendril --state-dir ./host-state enroll-token --target-host my-host --ttl-secs 900 --out ./token.json
tendril --state-dir ./runner-state enroll \
  --endpoint 127.0.0.1:PORT \
  --host-id my-host \
  --host-static-pub "<b64url_host_static>" \
  --host-signing-pub "<b64url_host_signing_or_hash>" \
  --token-file ./token.json
# (enroll also stores the host's signed routes and the endpoint dialed as Day-2 routes;
#  pass --route-policy committed-only to keep only the endpoint, or --route-policy none to store no route.
#  The default all-signed asks the host for its route set, so a host built before route sets rejects the claim
#  as a protocol error (the token is not spent): enroll with --route-policy committed-only or none until the host
#  is upgraded. Upgrade note: after upgrading the host, re-run enroll with a fresh token and the default policy
#  to learn its signed routes.)

# Mint application grants after enrollment (still default deny), revoke unused nonces (not group grants), or rotate keys
tendril --state-dir ./host-state mint <runner_device_id> --cap fs.read
tendril --state-dir ./host-state revoke-token "<token_nonce>"
tendril --state-dir ./host-state anchor revoke ci-admin
tendril --state-dir ./host-state rotate
```

Once revoked, subsequent `dial` attempts fail closed on the host listener during session establishment, and active `tendril serve` sessions reload `roster.json` updates (under `.roster.lock` advisory locking) to terminate revoked peers within about a quarter of a second. `tendril pipe` and byte streams notice within about 2 s, and another application when it loads its roster again. `tendril rotate` re-signs any persisted self-issued CRL automatically under the new key so revoked tokens stay blocked across key rotation.

## Refusal controls

By default `revoke` records a refusal notice, so the revoked peer learns it is refused (`4001`) the next time it connects, instead of seeing a silent failure. A `Pending` peer is told `4004`. The host policy decides both (`spec/pairing-v1.md` Section 5.1).

```bash
# Revoke without telling the peer: no refusal notice is recorded
tendril --state-dir ./host-state revoke --no-notify <client_device_id>

# Print the stored policy: {"pending":true,"revoked_notice_ttl_secs":2592000}
tendril --state-dir ./host-state refusal-policy

# Stop refusing pending peers and shorten new revocation notices to one day; each flag is optional
tendril --state-dir ./host-state refusal-policy --pending false --revoked-ttl-secs 86400

# Drop a recorded notice early; the peer stays revoked
tendril --state-dir ./host-state clear-refusal-notice <client_device_id>
```

| Command | Effect |
|---|---|
| `peers [--all\|--revoked] [--json]` | Read-only listing of the local roster (`peer_id`, `state`, `direction`, `device_id`, `fingerprint`, sanitized `name`). Active and pending entries appear by default; `--all` or `--revoked` includes revoked entries, and `--json` prints one `{"peers": [...]}` line including `unlinked_key_hint` and `shared_signing_key_peers`. Never exposes secrets, grants, SAS or routes. |
| `revoke <peer_id> [--no-notify]` | Revokes the peer. Prints `{"revoked": "<peer_id>", "notice": true|false, "groups": [...], "also_revoked": [...]}`, where `notice` is `true` when a notice was recorded, `also_revoked` names [what else was revoked](#find-every-entry-of-a-device) and `groups` lists the groups that still contain the device (see [below](#revoked-devices-in-groups)). `--no-notify` and a policy TTL of `0` record none. |
| `refusal-policy [--pending <bool>] [--revoked-ttl-secs <u64>]` | Without flags, prints the stored policy. With flags, replaces only the given fields, persists the policy and prints it. Notices already recorded keep their expiry. |
| `clear-refusal-notice <peer_id>` | Drops the peer's notice and prints `{"cleared": <peer_id>}`. The peer stays `Revoked`. |

`tendril serve` prints one `{"event":"session_refused","peer_device_id":...,"code":4001}` line on stdout for each refusal it sends (`code` is `4001` or `4004`). A peer is refused at most once per rate-limit window, so a flood of attempts from one peer yields one line.

### Find every entry of a device

A device has two entries when you paired it in both directions under a host id of its own, or when it rotated its keys and then paired again. After an upgrade from 0.5 one of them can still have the old key. List the roster with `tendril peers` (`--all` or `--revoked` includes revoked entries; `--json` emits `{"peers": [...]}`). The `PEER_ID` column is the `<peer_id>` that `revoke` takes:

```bash
tendril --state-dir ./host-state peers --all
tendril --state-dir ./host-state revoke <peer_id>   # to block the device: once for each entry
```

A revoke is permanent. **To keep the device** and drop only an old key, first connect to the device once (`tendril dial`). The entry you connected to then has the current key (`device_id` and `fingerprint` identify the static key). Revoke only an entry that shares neither static key nor signing key with it: revoking any other one blocks the device.

**Before you revoke a peer that shares a signing key with another entry:** two entries can share a signing key and still belong to different peers. Revoking one then blocks the other as well. A revoke reaches every entry and trust anchor with the same signing key or static key. It names each of them in `also_revoked` (`id`, `name`, `kind` of `peer` or `trust_anchor`, `reason` of `same_static_key` or `same_signing_key`) and in one line on stderr. To see this before you revoke, run `tendril peers` (or `tendril peers --all --json`): when another entry shares the same signing key under a different static key, `tendril peers` prints a hint line naming those peer IDs (and JSON sets `unlinked_key_hint: true` and `shared_signing_key_peers`). That flag is a hint, not proof that the entries are one device. To keep the other device, give it new keys first:

1. On that device, run `tendril rotate` and restart `tendril serve`.
2. Dial it once from this host (`tendril dial --target <peer_id>`). If it only connects to this host, pair it again.
3. Run `tendril peers --all` again. Revoke the other peer (`tendril revoke <peer_id>`) only when the device's entry no longer shares a static or signing key with it.

After the rotation, hosts that the device dials must pair it again, and grants must be minted again for its new `dev_...` id. The bindings have no rotate call, so a device that uses them needs a new identity.

If the other peer is revoked already, the device is refused too. It comes back only if it rotates **and** pairs again; a device that you dial as a host needs a new identity. The device sees no reason when it connects, and `revoked` when it pairs.

| Column / field | What it tells you |
|---|---|
| `peer_id` | The roster key to pass to `confirm`, `dial --target`, or `revoke` |
| `device_id`, `fingerprint` | Derived from the entry's static key; entries with the same `device_id` and `fingerprint` belong to the same static key, and revoking one blocks all of them |
| `direction` | `host` when the entry's stored `kind` is `host` (as for pinned hosts), `device` otherwise; this reflects stored `kind`, not an authenticated host-pin check (an inbound peer can supply `kind: "host"`) |
| `name`, `kind` | The name and kind the device gave when it paired (untrusted display text; `tendril peers` strips control characters). After a rotation and a new pairing the two entries share no key, so these are the only hint |
| `state` | `active` entries still work and `pending` entries await `confirm`. To block the device, go on until every entry of it is `revoked` |
| `unlinked_key_hint`, `shared_signing_key_peers` | Present in `--json` (and printed as a hint line in table output when true): other entries sharing the same signing key under a different static key. Hint only, not proof that they are one device; revoking one blocks the others |

`tendril peers` is read-only and never prints secrets, grants, SAS or routes. Use `tendril revoke-token <nonce>` to withdraw a single grant without revoking the peer.

## Peer groups

`tendril group` manages a small signed mesh rooted at the local identity. The CLI only builds and persists manifests and drives `GroupPool`; verification and authorization stay in `tendril-core`. Members must already be in the roster as `Active` peers with a known signing key, learned by code pairing or M2M enrollment; peers code-paired before the signing key claim existed fail closed until they re-pair and the operator confirms the new SAS. Group commands require `host_id` to equal `device_id`, and a root identity roots exactly one group because the id derives from its signing key. Endpoint hints may be bare `host:port` (treated as `direct:`) or any other provider hint.

```bash
tendril --state-dir ./a-state group create --name team --endpoint 127.0.0.1:7000
tendril --state-dir ./a-state group add <group_id> --peer <b_device_id> --endpoint 127.0.0.1:7001
tendril --state-dir ./a-state group sync <group_id> --timeout 10
tendril --state-dir ./b-state group broadcast <group_id> --message "hello"
tendril --state-dir ./a-state group remove <group_id> --peer <b_device_id>
tendril --state-dir ./a-state group renew <group_id>
tendril --state-dir ./a-state group list
tendril --state-dir ./a-state group show <group_id>
tendril --state-dir ./b-state group forget <group_id>
```

- `add` defaults member caps to `group.send:<group_id>` and `group.recv:<group_id>`; repeat `--cap` to override.
- `remove` revokes the member and rotates the rendezvous key. Run `sync` afterwards so reachable members ingest the new manifest and drop the revoked peer.
- A removed device keeps one of the 256 places for removed devices for good ([The list of removed devices](#the-list-of-removed-devices)). `remove` and `show` print `revoked_places_left` and say so on stderr from 32 down (a quorum group has 1024, and `group v2 show`, `remove`, `ingest-manifest` and `ingest-epoch-batch` warn on stderr from 64 down); at 0, start a new v2 group.
- `forget` deletes the local state of a group and prints `{"group_id": ..., "forgotten": true}`. The root cannot forget its group. For a quorum group use `group v2 forget`.
- A group expires 30 days after its last change; `list` and `show` print `expires_at`. Before then, run `renew` on the root and then `sync`. It keeps the members and the key and sets a new expiry (`--ttl-secs`, at most 90 days). An already expired group can be renewed the same way; a member whose copy has expired takes the renewal from that `sync` only while it runs `tendril serve`. `renew` also names on stderr any member this host revoked that is still listed, see [Revoked devices in groups](#revoked-devices-in-groups).
- `sync` pushes the manifest (and the rendezvous key from the root) and prints `{group_id, seq, delivered, offline, failed}`; `broadcast` prints the `BroadcastReport`. In `broadcast`, `delivered` means the member's session answered a ping sent behind the message, proving the session read both frames, not that the group accepted or delivered the message to the app; a member that does not answer is listed in `failed` and may or may not have the message, and `--timeout` bounds dialing and, separately, the wait for that answer. In `group v2 send` output, `delivered` means written to the connection, not received by the app; if a message matters, let the receiver answer it. For `sync`, a member with a live pool link counts as delivered once the frames are written; over an ordinary session `delivered` means the member answered a ping sent after the frames. `list` and `show` never print the rendezvous key.
- `sync` and `broadcast` dial siblings over direct, local, relay (`--relay-auth-secret-file` or `--relay-ticket-file`), overlay, and broker endpoints, and over p2p (`iroh://`) when `--p2p`, `--p2p-local`, `--p2p-relay`, `--p2p-pkarr`, `--p2p-relay-token-file` or `--p2p-api-secret-file` is given (`--p2p-bind` and `--p2p-no-port-mapping` only tune p2p and never enable it, but an invalid `--p2p-bind` is an error on every group dial command); `serve` adds p2p to its group dialers under the same rule as it enables its own p2p listener. A `/v2/relay` sibling endpoint is dialed on the sibling's group mailbox while the current group key is held, and other relay endpoints with the sibling's manifest `relay_pub`. `serve` registers the local member's own relay mailboxes on the relay endpoints of its manifest entry, except the `/v1/relay` URL it already serves with `--relay`; `sync` and `broadcast` never register, so they cannot displace `serve`.
- `tendril serve` ingests pushed `0x0A` and `0x0B` frames from confirmed peers. An unknown group is pinned only when the sender is the manifest signer, an `Active` paired peer whose pinned signing key signed the manifest, and the manifest lists the local device; one peer can pin at most 4 stored groups this way, including groups the local device was later removed from. Once stored groups include the local device, every inbound session passes the pre-auth limiter and is routed after the handshake: a session advertising one local group goes to that group's pool, any other session must come from an `Active` paired peer. Group siblings never enter the roster, so they cannot open ordinary sessions or receive grants without pairing. It prints `group_session_established`, `group_data`, `group_manifest_updated`, `group_member_joined`, `group_member_revoked`, and `group_audit` JSON events.

### One root, one state directory

Do not put the state directory of a group root back from an older copy, and do not run a copy of it on a second machine.

- **A restored root has forgotten what it changed after the copy was made.** A device you removed since then is a member again on the root. Revokes, pairings and ended tokens since then are forgotten too. Members that know of a removal keep the device out, but they refuse the changes the restored root makes. The others follow the root and let the device in.
- **Two copies of a root sign different manifests with the same `seq`.** A member keeps the one it saw first and refuses the other.

If it happened in a group v1:

1. Stop `tendril serve` on the root. If there is a second copy of the root, stop it too and never start it again.
2. Follow [Put a group in order](#put-a-group-in-order).
3. On the root, run `tendril revoke-token <nonce>` again for each token you ended since the copy. Nothing on the root names them any more. A device that holds a later revocation list of this root keeps it and refuses the new one until that names everything the old one did and has a higher `seq`. Each `revoke-token` raises it by one.

### Put a group in order

For a group v1 whose devices do not agree on the members. At the end, every device you checked has the members you want and no others. Run each command with the `--state-dir` of the device it runs on.

**1. Stop `tendril serve` on the root.** Start it again only where a step says so.

**2. Write down the devices you want in the group.** Go to each one, the root too, and run:

```bash
tendril init | jq -r .device_id
tendril group show <group_id> | jq .manifest.seq
```

- The first line is the id. Write it down. This is **your list**.
- The second line is the `seq`. Write down the highest one of all devices.
- `GroupNotFound`: check that you used the right state directory, because `init` makes a new identity in an empty one. The error is fine for a device that is not in the group now.
- A device you want but cannot reach now belongs on the list too, or step 3 takes it out for good. Find its id by its `name` in `group show` on another device.
- Take no other id from `group show`. A device you removed can still be there.

**3. Take the other devices out on the root.** Look at the members, then at the paired devices:

```bash
tendril group show <group_id> | jq -r '.manifest.members[] | [.device_id, .name] | @tsv'
tendril peers --all
```

**Both commands below are for good.** The device can come back only with a new identity. If you do not know a device, find out whose it is first.

**An id in the second output that is not on your list can still be a device you want.** A device that changed its keys keeps its earlier id there, and a host with a name of its own stands there under that name. `revoke` would block its present keys too. Compare the keys first: [Find every entry of a device](#find-every-entry-of-a-device).

- A member that is not on your list: `tendril group remove <group_id> --peer <device_id>`
- An `active` paired device that must not reach the root any more: `tendril revoke <device_id>`

**4. Pair what is missing.** Is each device on your list `active` in the second output? If not, pair it with the root again: run `tendril serve` with `--issue-code` on the root, `tendril pair` on the device, and `tendril confirm` on both, as in [Endpoint lifecycle](#endpoint-lifecycle-with-tendril). Then stop `tendril serve` on the root.

**5. Make the members on the root equal to your list.** Run the first command of step 3 again.

- A device is missing: `tendril group add <group_id> --peer <device_id> --endpoint <endpoint>`. `group show` on a device that still lists it prints its `endpoints` and `caps`.
- `add` fails with `GroupMemberRevoked`: this identity cannot come back. Run `tendril init` on that device with a new, empty state directory, put the new id on your list, and go back to step 4.
- A device is there that is not on your list: remove it as in step 3.

Go on only when the members are exactly your list.

**6. Put the root ahead of every device.** Set `target` to the highest `seq` from step 2 plus 20, or plus more if the root can lack more than 20 changes. On the root, run:

```bash
target=<number>
while [ "$(tendril group show <group_id> | jq .manifest.seq)" -lt "$target" ]; do
  tendril group renew <group_id> > /dev/null || break
done
```

**7. Send it.** Run `tendril serve` on the devices, not on the root. On the root, run `tendril group sync <group_id>`.

**8. Check every device on your list.** Run this on the root and on each device:

```bash
tendril group show <group_id> | jq -r '.manifest.seq, .rendezvous_seq, .manifest.members[].device_id'
```

Every device must print the same as the root, and the ids must be your list. Do not go by `delivered` in the output of `sync`: a device that refused can be listed there.

- A device prints something else: run `tendril group forget <group_id>` on it, then `tendril group sync <group_id>` on the root, and check it again.
- Still not the same: pair it with the root again as in step 4, then `forget`, `sync` and check once more.

**9. Start `tendril serve` on the root.**

**What these steps cannot do:**

- They do not know whom you want. Only your list does. A removal that no device had received is recorded nowhere.
- They do not make a new group key. A root that was put back from an older copy has the key of that time, and a device you removed since then can still have it. It is no member and cannot read messages, but see [what the key alone allows](#revoked-devices-in-groups). The next `group remove` makes a new key.
- They do not bring back the root's list of removed devices. After `forget` and `sync`, the devices follow the root's list. Do not add a device again that you removed after the copy was made.
- A device you could not reach keeps its old members, and goes on exchanging data with them. Do steps 7 and 8 for it as soon as it is back.

### The list of removed devices

A group keeps the id of every device that was ever removed, for good. A device that comes back with new keys and is removed again takes a second place. The list holds at most **256** ids in a group v1 and **1024** in a quorum group (`spec/groups-v2.md`), and a new root epoch does not empty it.

When the list is full, no device can be removed any more. In a group v1 `renew` and `add` still work then, but a device added at that point stays. `group show` prints the places left as `revoked_places_left`, for both kinds of group, and warns on stderr when few remain:

```bash
tendril --state-dir ./a-state group show <group_id> | jq .revoked_places_left
```

Make a new group well before the limit and add the devices there. The root of a v1 group cannot make a second v1 group, because the group id comes from its key, but the same identity can make a quorum group with `tendril group v2 init-single`.

**A quorum group has limits of its own.** In a single-root group, `tendril group v2 remove <group_id> --peer <device_id>` permanently removes a non-root member and, when `min_wire_version` is 2, rotates `rv_seq` and the group's rendezvous secrets in one step; run `group v2 sync <group_id>` afterwards. On a multi-root group with `min_wire_version` 1, `group v2 remove` prints an unsigned proposal for `prepare-sign` and `assemble-manifest`. On a multi-root group with `min_wire_version` 2, `group v2 remove` refuses because `rv_seq` rotation and sealed `0x0B` secret distribution must be coordinated across roots (cut the device off immediately with `sign-crl`, `assemble-crl`, `ingest-crl`, and `group v2 sync`, or coordinate a manifest with `prepare-sign`, `assemble-manifest`, `ingest-manifest`, and rotated `0x0B` distribution). Removing a root requires a root-epoch transition (`prepare-sign`, `assemble-manifest`, `ingest-manifest`). Adding a device has no one-step command: the roots sign a manifest that lists it (`prepare-sign`, `assemble-manifest`, `ingest-manifest`).

### Revoked devices in groups

`tendril revoke <peer_id>` ends the links and data of the device in every group on this host, also in a running `serve`. It does not undo what the device signed as an admin: a manifest of a revoked group v1 co-admin still counts when another member brings it, see [Co-admins in a group v1](../design/groups.md#co-admins-in-a-group-v1). Open links to it close at once, or within one poll (at most 5 seconds) when another process holds them. A low-power pool that does not listen has no poll: there an idle link ends at its next event or call, and no data passes before that. Group messages are checked when they come out: those that still wait from the device are dropped, and a `group_audit` line, or `group_v2_audit` for a v2 group, gives the number. The other members keep talking to it until a root removes it. A revoke on this host covers the keys the device has now and does not bind the roots of a group: a root that lists the device again under new keys lets it back into the group. To keep it out, a root removes it from the group. Each entry in `groups` names who can and how:

A revoke does not change the group key, so a device that holds it keeps it. The key alone does not let the device read messages or pass for another member. Over `/v2/relay` or `iroh://v2`, though, it can see whether members can be reached, and it can take a member's place there so that others do not reach that member. A new key ends this. `group remove` makes one in a v1 group, and `group v2 remove` makes one in a single-root v2 group (rotating `rv_seq` and storing new `0x0B` secrets atomically). In a multi-root `min_wire_version` 2 group, rotating the key requires coordinating a manifest with a higher `rv_seq` (`prepare-sign`, `assemble-manifest`, `ingest-manifest`) and distributing the rotated `0x0B` secrets.

| `action` | Meaning | `next_step` |
|---|---|---|
| `remove` | This host can remove the device. | `group remove` and `group sync`, or a new signed manifest for a quorum group |
| `ask_root` | One of `roots` must remove it. | The command or signature those roots need |
| `leave` | The group has no working root without the device. | `group forget` or `group v2 forget` |

Every entry also has `group_id`, `name`, `version` (`1` or `2`) and `member` (the `device_id` in the manifest). An active root can use `group v2 forget` only when this host revoked the peer that pushed the group, or so many roots that the others no longer reach the threshold. `groups` is `null` when the group state cannot be read; the peer is revoked all the same.

### Multi-root groups

`tendril group v2` groups expire too, and `list` and `show` print `expires_at`. Renew before that date from a root, or remove a non-root member:

```bash
tendril --state-dir ./a-state group v2 renew <group_id> --out renew.json
tendril --state-dir ./a-state group v2 remove <group_id> --peer <device_id> --out removed.json
```

For `remove`: a root that holds a quorum on its own signs and stores the new manifest in one step (rotating `rv_seq`, `rendezvous_key_hash`, `edge_bootstrap_hash`, and stored `0x0B` secrets atomically when `min_wire_version` is 2), and `removed.json` is the signed manifest. On a multi-root group with `min_wire_version` 1, `remove` prints and writes an unsigned proposal (`--out`) for `prepare-sign`, `assemble-manifest`, and `ingest-manifest`. On a multi-root group with `min_wire_version` 2, `remove` fails closed because rotating `rv_seq` and distributing sealed `0x0B` secrets requires coordination across roots. Removing a root requires a root-epoch transition and is refused by `remove`. Local roster checks run after removing `--peer`, so removing a member already revoked with `tendril revoke` succeeds. Like `renew`, `remove` accepts `--ttl-secs` (default 30 days, at most 90), `--out`, and `--supersede-signed`, and warns on stderr once 64 or fewer revoked-member places remain. Run `group v2 sync <group_id>` afterwards so online members ingest the removal (and rotated secrets on wire v2).

For `renew`: a root that holds a quorum on its own signs and stores the renewal, and `renew.json` is the signed manifest. Otherwise `renew.json` is a proposal: create it on one root only and have the others sign that same file. Each signing root runs `group v2 prepare-sign --proposal-file renew.json --out <share>`, one of them runs `group v2 assemble-manifest` with the shares and `--out signed.json`, and it is loaded with `group v2 ingest-manifest --file signed.json`. Sign it before the new expiry date passes. `--ttl-secs` sets the lifetime (default 30 days, at most 90).

Then run `group v2 sync <group_id>` so that online members receive it. A member that was offline past the old expiry date fetches it by itself, from any root or mesh member it can dial (after a root change, from a root only), when `serve` or a `group v2` command such as `sync` opens the group on it. Until then it sends no group data and drops what it is sent, even where the sender prints it as delivered. If it can dial none of them, send the signed manifest with `group v2 push-admin --peer <device_id> --manifest-file signed.json`, or load the file on that device. If the group has a revocation list, send it along (`--crl-file`, or `group v2 ingest-crl`); `group v2 show` prints it as `active_crl`.

`renew` keeps every member. It names on stderr any that the revocation list cuts off; the list keeps applying where it is held, and removing them for good takes a manifest that lists them in `revoked_members`. Other devices do not accept a list from an earlier root epoch, so after a root change sign a new one for the current epoch with the same entries (`sign-crl`, `assemble-crl`, `ingest-crl`). `group v2 renew` refuses to sign a manifest that still lists a member this host revoked with `tendril revoke` (v1 `group renew` still names it); remove it in a new manifest first, see [Revoked devices in groups](#revoked-devices-in-groups).

If this root has signed a change that is not stored yet, `renew` refuses because it would overtake that change. Finish the change. Pass `--supersede-signed` only when you know the change was not finished elsewhere.

If the proposal file of an epoch change is lost, `group v2 pending-proposal <group_id>` prints it again on a root that signed it. See [Unfinished root changes](../design/groups.md#unfinished-root-changes).

`push-admin` prints `"delivered":true` when it has sent the files, not when the receiver has accepted them. The receiver sends no answer, so a refused list, manifest, batch or grant looks the same to the sender, who also gets a line on stderr that says so. `group v2 show <group_id>` on the receiving device shows what it stored. With `--send-secrets` it looks at the roster and the group again on the open link, right before the key: if the device has been revoked or removed, or the key replaced, it sends no key, says why and exits with an error that names what it had sent.

`tendril revoke-token` is for grants between two devices and does not end a group v2 grant: see [End an earlier group grant](#end-an-earlier-group-grant).

### End an earlier group grant

A newer grant does not end the earlier one: a device can come back with it until its `not_after`. To end it sooner, the roots sign a revocation list that names its `nonce`.

`tendril revoke-token` is for grants between two devices and does not end a group v2 grant. It always says so on stderr. It exits 1 and changes nothing when its state directory shows that the nonce belongs to a group grant it cannot end: the grant held on this device, a nonce already in a group's list, or a group v1 admin grant of another root. A root keeps no record of the group v2 grants it signed, so on a root it lists such a nonce and exits 0, and the grant stays valid. A nonce that is also that of a grant this host minted for one device is listed, with a warning that the group grant stays.

To shut the device out completely, put its device id in `revoked_devices` of the same list: this ends all its grants. `tendril revoke <peer_id>` blocks it in the groups on this host only, the other members still accept it.

1. Find the `nonce` in the signed grant file. Keep that file or note the nonce when you sign: a root stores no copy, and `group v2 show` on the device shows only its latest grant.
2. Run `group v2 show <group_id>` on a root and write `list.json`:

   ```json
   {"v":2,"group_id":"<group_id>","genesis_hash":"<genesis_hash>","root_epoch":<manifest.root_epoch>,"seq":1,"revoked_devices":[],"revoked_nonces":["<nonce>"],"ts":"<now>"}
   ```

   `ts` is the present time in UTC, such as `2026-12-29T12:00:00Z`. A device refuses the list if `ts` is more than 30 seconds ahead of its own clock; an earlier time does no harm.

   The same output shows the list in force as `active_crl`, with its `seq`, `revoked_devices` and `revoked_nonces`. If it is not null, the new list takes its place: use a higher `seq` and repeat all its entries, else they stop counting. List each entry once, sorted in byte order (`LC_ALL=C sort`). `sign-crl` and `assemble-crl` do not check this, `ingest-crl` does.

   **Look at `active_crl` on every root first, not on one only.** A root can lack a list that another one has, above all after a root change. Take over the entries of all of them, and use a `seq` above the highest one. No command warns about an entry you leave out: a device that only the earlier list shut out is let in again.
3. In a 1-of-1 group, run one command to build, sign, and store the next revocation list:

   ```bash
   tendril --state-dir ./a-state group v2 revoke-grant <group_id> <nonce>
   ```

   Otherwise, sign the list and store it on one root:

   ```bash
   tendril --state-dir ./a-state group v2 sign-crl --proposal-file list.json --out share-a.json
   tendril --state-dir ./a-state group v2 assemble-crl --proposal-file list.json --share-file share-a.json --out signed.json
   tendril --state-dir ./a-state group v2 ingest-crl --file signed.json
   ```

   If the group needs several roots, copy `list.json` to each. Each one runs `sign-crl` with its own state directory and output file, and `assemble-crl` gets one `--share-file` per share.
4. On the root that stored it run `tendril --state-dir ./a-state group v2 sync <group_id>`. It brings the list to the roots and mesh members that run `serve`. Run it again for those it names as `offline` once they are back: until a member has the list, it accepts the earlier grant.

   To send it to one paired device that runs `serve`: `group v2 push-admin --peer <device_id> --crl-file signed.json --endpoint <endpoint>`. Leave out `--endpoint` only if a route to that device is stored.
5. Check `active_crl` with `group v2 show <group_id>` on each root and mesh member. `delivered` in the output says that the list was sent, not that it was stored.

After a root change, sign a new list with the same entries. The earlier one still counts on a device that has it, but it is not passed on any more, so a new root or a device that was offline does not get it.

## JSON stdio conformance peer (`tendril-conformance-peer`)

Cross-language SDK bindings spawn `tendril-conformance-peer` and exchange single-line JSON commands over `stdin`/`stdout` (`stdout` is flushed after every response):

| Command | Purpose |
|---|---|
| `init` | Initialize in-memory or `state_dir`-backed identity and roster |
| `serve_direct`, `serve_relay` | Bind direct TCP or relay WSS listener onto background accept queue |
| `issue_code` | Issue single-use LAN or remote pairing code |
| `add_trust_anchor`, `revoke_trust_anchor` | Manage M2M hybrid signing trust anchors and responder policy |
| `mint_enrollment_token` | Mint single-use M2M enrollment token JSON (enables self-M2M when targeting self) |
| `pair` | Run initiator (`endpoint` + `code`) or responder pairing/M2M exchange |
| `confirm`, `mint`, `revoke` | Transition peer state and mint default-deny signed grants |
| `connect`, `send`, `recv`, `rekey`, `close` | Drive Noise XXhfs session, data exchange, key ratchet, and close |
| `authorize` | Evaluate capability check and return structured `AuditEvent` |
| `shutdown` | Close active listeners/session cleanly and exit |
