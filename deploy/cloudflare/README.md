# Tendril Relay for Cloudflare Workers

Stateless Tendril `/v1/relay` and `/v2/relay` WebSocket relay running inside a Cloudflare Worker backed by a single SQLite-backed Durable Object (`TendrilRelay`) with the WebSocket Hibernation API and `tendril-core` cryptographic verification compiled to WebAssembly.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/agync/tendril/tree/main/deploy/cloudflare)

## What it does

- Serves `/v1/relay` and `/v2/relay` WebSocket upgrades plus plain HTTP `GET` and `HEAD` `/healthz` probes.
- Runs all Ed25519 challenge-response proofs, Option 1A HMAC and JCS capability ticket verification, host canonicalization, `/v2/relay` epoch skew checks, and `init_frame` validation inside `tendril-core` WASM.
- Builds automatically in standalone **Deploy to Cloudflare** forks (`scripts/build.sh` compiles `tendril-wasm` from `agync/tendril` when invoked outside a workspace checkout, or reuses prebuilt `@tendril-sdk/web` WASM once published).
- Supports `fast_open` (`init_frame`) and `standby` pools (`MAX_STANDBY_PER_MAILBOX = 4`) via WebSocket hibernation so idle registered listeners do not consume wall-clock duration charges.
- Stores only oversized classic-fallback `init_frame` blobs transiently in SQLite (`new_sqlite_classes`) while keeping socket attachments compact.

## Deploy with Wrangler

```bash
cd deploy/cloudflare
npm ci
npx wrangler secret put TENDRIL_RELAY_AUTH_SECRET # optional Tier 2 shared secret
npx wrangler deploy
```

Set `TENDRIL_RELAY_HOST` only if requests reach the Worker through a custom domain whose internal `request.url` hostname differs from the canonical hostname clients verify. Leave `TENDRIL_RELAY_AUTH_SECRET`, `TENDRIL_RELAY_ISSUER_PUBS`, and `TENDRIL_RELAY_ALLOW_MAILBOXES` unset for an open personal relay, or configure Tiers 1 to 3 per [the private relay hosting guide](../../docs/usage/relay-hosting.md). A value that is set but empty, or holds only commas and spaces, is refused: every relay upgrade gets `500` and the Worker logs which setting it was.

## Slow readers

`tendril-relay` holds a sender back when its reader is slow. Workers cannot do that, so this relay bounds what it queues across all mailboxes, which share one `128 MB` isolate, and closes streams with code `1001` (`slow reader`):

- above `48 MiB` queued for open streams, the one whose reader is furthest behind;
- above `64 MiB` counting what closed streams still hold, any stream that adds to a queue.

An open reader no more than `256 KiB` behind is never closed, and what it has queued is not part of these bounds. A closed stream's queue counts, and its socket keeps its per-address connection slot, until the peer has read it, or for `300 s` after a clean close (`30 s` after a dropped or failed connection). This needs `WebSocket.bufferedAmount`, which the locked `workerd` has. Without it nothing is bounded.

## Typed-code meeting tickets

To admit typed-code meeting pairing, add the issuer key to `TENDRIL_RELAY_ALLOW_MAILBOXES` and `TENDRIL_RELAY_DELEGATED_MEETING_TICKETS` to `true` or `1`. Optional tuning: `TENDRIL_RELAY_MAX_MEETING_TTL` (`1140..=86400`, default `1200`), `TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA` (default `12`) and `TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS` (default `16`). The Worker answers every upgrade with `500` when a tuning variable is set without the feature, when a meeting value is out of range or unparseable, when the feature is on with an empty allowlist, or when a key is both allowlisted and in `TENDRIL_RELAY_ISSUER_PUBS`. With Tier 2 or Tier 3 also configured, set `TENDRIL_RELAY_AUTH_SCOPE=register-only` so typed-code clients can dial. Each meeting stream ends at `60 s` or `256 KiB`, and an issuer gets by default `16` streams per `900 s`. See [the hosting guide](../../docs/usage/relay-hosting.md#typed-code-meeting-pairing).

## Cloudflare Workers Free plan limits

- Uses `new_sqlite_classes` so SQLite-backed Durable Objects work on Cloudflare Free plans.
- Free plans allow 100,000 Worker and Durable Object requests per day, where incoming WebSocket messages count at a 20:1 request ratio while idle hibernated listener sockets consume no request or duration quota.
- With the default `TENDRIL_RELAY_SHARDS=1`, all endpoints share one global Durable Object instance (`"global"`) with zero extra internal RPCs. Maximum binary frame size is 65,521 bytes.

## Multi-shard Durable Objects

Set `TENDRIL_RELAY_SHARDS` to an integer in `1..=256` (default `1`):

- **`1` (default):** Routes every WebSocket upgrade straight to the singleton `"global"` Durable Object with no shard headers and no internal RPCs.
- **`2..=256`:** Picks a random ingress shard (`shard-0` through `shard-(N-1)`) after stripping caller-supplied `x-tendril-*` headers, with zero client URL query hints. After edge-side cryptographic verification, shards coordinate `Owner(K)`, `Owner(conn_id)`, and `Owner(I)` using ADR 0009 SHA-256 HRW rendezvous hashing over the five NUL-terminated domain separators (`mailbox-v1`, `mailbox-v2`, `conn-v1`, `conn-v2`, `issuer-v1`) with ascending UTF-8 tie-breaking, persist directory and delegated meeting quota state in SQLite so hibernation and eviction never lose state, and forward cross-shard control and binary frames over internal Durable Object HTTP `POST` RPCs (`http://do.internal/internal/...`) while keeping `ctx.acceptWebSocket` hibernation intact. External requests to `/internal/...` return `404`, and blank or out-of-range values fail closed with `500`.

Cluster-wide limits (`max_standby_per_mailbox`, `max_pending_per_mailbox`, `max_active_per_mailbox`, and delegated meeting quotas) apply across all shards; `max_total_connections`, `max_mailboxes`, and `max_active_per_ip` apply per shard.
