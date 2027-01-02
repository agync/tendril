---
type: Decision
title: "0009 Relay high availability mesh, multi-shard Durable Objects, and O(1) node design"
description: Post-upgrade HRW owner-sharded rendezvous mesh over mTLS 1.3 with majority quorum fencing, edge-first admission, 1-hop ACK-credited data splicing, graceful drain, multi-shard Cloudflare Durable Objects, and constant-O(1) single-node design.
status: stable
tags: [adr, relay, ha, sharding, privacy, security, performance]
---

# 0009 Relay high availability mesh, multi-shard Durable Objects, and O(1) node design

> **Status: Accepted.** Normative protocol additions live in `spec/relay-v1.md` and `spec/relay-v2.md`. Client wire frames, URL schemes, and admission proofs remain backward-compatible with zero client changes.

## Context

Tendril's relay implementations started as a single native `tendril-relay` process and a single `"global"` Cloudflare Durable Object (`TendrilRelay`). Both satisfy the untrusted byte-forwarder model, but scaling beyond one node or restarting without dropping listeners exposes four structural gaps:

1. **Single-node blast radius and abrupt restarts.** Restarting a standalone relay drops every parked control and standby socket at once, with no drain signal to load balancers and no distinction between a planned restart and a `"replaced"` takeover (which instructs listeners not to auto-reconnect).
2. **Metadata leakage from URL-based routing hints.** Adding a shard query parameter such as `?s=` to relay WebSocket URLs looks like a simple way to steer clients to an owning shard, but it breaks both privacy and client admission invariants: reverse proxies log request URIs (leaking `/v1/relay` `relay_pub` prefixes), and `/v2/relay` clients withhold `mailbox_secret` inside `RelayV2Gate` until after connecting and verifying the relay `challenge`.
3. **Cross-node and multi-shard protocol invariants.** Splitting mailbox state across nodes or Durable Object shards introduces races around last-writer-wins `"replaced"` takeovers, standby dequeues, classic `accept` hijacking, delegated meeting issuer quotas (`live(I)`, `window(I)`, `streams(I)`), split-brain partitions, wall-clock drift across ticket and epoch deadlines, and mailbox presence probes under `auth_scope = "all"`.
4. **Single-node scaling bottlenecks.** Under high connection and expiry churn, global mutexes, dynamic IP maps, `O(M)` periodic table sweeps, oversized per-socket WebSocket buffers, and unbounded concurrent signature checks produce tail-latency spikes and avoidable memory pressure.

## Decision

Scale native relays as a **post-upgrade owner-sharded rendezvous mesh** over mandatory mTLS 1.3 with majority quorum fencing, scale Cloudflare Workers deployments with **configurable multi-shard Durable Objects** (`TENDRIL_RELAY_SHARDS`), keep single-node data paths **constant-`O(1)`**, and leave client wire protocols and URLs completely unchanged.

```mermaid
flowchart TB
  CLIENT["Client (/v1/relay or /v2/relay, no URL hint)"]
  INGRESS["Ingress Node or Shard (edge-first dial.auth / sig check)"]
  OWNER_K["Owner(K) + Backup(K): control dir, standby slots, binding[K]"]
  OWNER_CID["Owner(conn_id): pending dial index (eager delete, 15 s ceiling)"]
  OWNER_I["Owner(I) + Backup(I): delegated meeting quotas"]
  PEER["Peer Holding Node N_D (live dialer / standby socket)"]

  CLIENT -->|"WSS upgrade + control frame"| INGRESS
  INGRESS -.->|"HRW control RPC / accept lookup Owner(K_a)"| OWNER_K
  INGRESS -.->|"on miss at Owner(K_a): 1-hop hijack check"| OWNER_CID
  INGRESS -.->|"issuer quota commit"| OWNER_I
  INGRESS <-->|"Direct 1-hop splice (2-frame / 131,042 B ACK window)"| PEER
```

### 1. Post-upgrade Owner-Sharded Rendezvous Mesh (no URL hints)

- **Zero client changes.** Clients continue dialing `wss://<host>/v1/relay` and `wss://<host>/v2/relay` with zero wire-format changes and zero URL query parameters.
- **Why `?s=` URL query hints are rejected.**
  - Reverse proxies, CDNs, and ingress logs routinely record full HTTP request URIs. A `?s=` hint derived from a `/v1/relay` `relay_pub` prefix exposes mailbox identity correlation to intermediaries before the WebSocket upgrade even completes.
  - On `/v2/relay`, `RelayV2Gate` deliberately withholds `mailbox_secret` until after the WebSocket connects, the relay sends `challenge`, and `canonical(challenge.host)` matches the dialed URL host. Computing a shard query parameter before the HTTP upgrade would violate that secret-release boundary or force a weaker external identifier into logged URIs.
- **Injective HRW owner placement.** After WebSocket upgrade and control frame decode, any node deterministically computes the owning node for a routing key using Highest Random Weight (HRW) rendezvous hashing over the live, non-draining, quorum-coherent mesh member list:

```text
score(node_id, domain, key) =
    uint128_be(SHA-256("tendril-relay-hrw-v1\0" || domain || node_id || "\0" || key)[0..16])
```

  - `domain` is one of five fixed NUL-terminated ASCII tags isolating v1 and v2 namespaces: `"mailbox-v1\0"`, `"mailbox-v2\0"`, `"conn-v1\0"`, `"conn-v2\0"`, and `"issuer-v1\0"`.
  - `node_id` is non-empty canonical UTF-8 containing no `0x00` byte. Exact `u128` score ties break by ascending lexicographic UTF-8 byte order of `node_id`.
  - `key` is raw decoded binary bytes (`32 B` for `pub`, `mailbox_id`, or `issuer_pub`; `16 B` for `conn_id`).
  - Together, the fixed NUL-terminated `domain`, NUL-free `node_id`, and fixed-length raw `key` make the hash preimage injective across fields and protocol versions. The highest score selects `Owner(key)` and the second-highest selects `Backup(key)` where replication applies.
- **Cross-epoch unlinkability on `/v2/relay`.** Routing hashes only the per-epoch `mailbox_id` (and `conn_id` for classic `accept`), never a persistent device key or URL hint. Consecutive epochs `mailbox_id(E)` and `mailbox_id(E + 1)` therefore route independently across the mesh and shards.

### 2. Mandatory mTLS 1.3, clock-skew coherence, and majority quorum fencing

- Every inter-node control RPC and data-splice stream runs over **mTLS 1.3**; plaintext or unauthenticated mesh links are refused.
- Each peer certificate MUST bind its identity to `node_id` via a DNS SAN or CN matching `node_id`.
- Deployments configure cluster membership size `N` and require a **strict majority quorum** of `>= floor(N / 2) + 1` mutually reachable peers whose wall clocks all stay within **`<= 5 s` of the quorum median**.
  - Standalone `N = 1` satisfies quorum trivially.
  - Partition-tolerant HA requires `N >= 3`. In a 2-node (`N = 2`) deployment, majority quorum equals `2`, so losing either peer or drifting apart by more than `5 s` fences both nodes rather than permitting split-brain.
- **Self-fencing.** Any node outside a skew-coherent majority quorum fences itself immediately: `GET /healthz` and `HEAD /healthz` return `503 Service Unavailable` (`draining`), new WebSocket upgrades are refused before upgrade, local pending dials fail with `"offline"`, and parked control and standby sockets close with WebSocket status `1012` (`Service Restart`).
- Cross-node wall-clock coherence (`<= 5 s`) protects wall-clock deadlines: ticket expiry (`not_after + 30`), delegated meeting expiry (`not_after + 31`), and `/v2/relay` epoch windows (`|epoch - server_epoch| <= 1`). By contrast, `accept_timeout` (`15 s`) and `idle_timeout` (`300 s`) run on local monotonic timers on the holding node.

### 3. Edge-first admission verification

- Whenever `auth_scope` covers `dial` (`"all"`), the **ingress node or shard** verifies `dial.auth` locally right after JSON control frame decode and BEFORE decoding `init_frame`, checking `/v2/relay` epoch skew, or issuing any directory lookup or remote RPC.
- Missing or invalid `dial.auth` immediately returns `{ "op": "error", "code": "unauthorized" }` at the edge with zero inter-node traffic and zero mailbox presence leak (`"offline"` vs `"unauthorized"`).
- `register`, `standby`, and `accept` likewise verify Ed25519 control signatures and Tier 1/2/3/delegated admission proofs at the ingress node before touching `Owner(K)`, `Owner(conn_id)`, or `Owner(I)`.

### 4. Cross-node and multi-shard protocol invariants

| Invariant | Authoritative owner | Cluster/shard behavior |
|---|---|---|
| `"replaced"` last-writer-wins takeover | `Owner(K)` | Monotonic registration generation serializes competing `register` ops. Replacing a live binding held on another node instructs that node to fail pending dials with `"offline"`, close parked standby sockets, and send `{ "op": "error", "code": "replaced" }` before closing the displaced control socket. Expired bindings close without `"replaced"`. |
| Atomic standby dequeue | `Owner(K)` | Standby sockets stay parked on their ingress node and are indexed at `Owner(K)` (`max_standby_per_mailbox = 4` cluster-wide). A dial pops one live standby slot atomically (skipping dead slots encountered on delivery); no two dials ever claim the same standby socket. |
| Classic `accept` lookup, eager `conn_id` deletion, and hijack defense | `Owner(K)` + `Owner(conn_id)` | Pending dials are indexed at `Owner(K)` and in a secondary `Owner(conn_id)` index whose entries are **eagerly deleted** on claim, dialer withdrawal, or registration teardown (with `15 s` TTL as a hard ceiling so withdrawn dials return `"invalid_request"`, not `"unauthorized"`). Normal `accept` does a 1-hop lookup at `Owner(K_a)`; on miss, a 1-hop `Owner(conn_id)` check distinguishes a live cross-owner hijack (`"unauthorized"`, without disturbing the pending dial) from an absent or withdrawn `conn_id` (`"invalid_request"`). Claim then commits atomically against dialer holding node `N_D` (and `Owner(I)` for delegated meetings). |
| Delegated meeting `register`, `binding[K]`, and issuer quotas | `Owner(K) + Backup(K)` and `Owner(I) + Backup(I)` | `binding[K] = (issuer, deadline)` replicates across `Owner(K)` and `Backup(K)`. Per-issuer `live(I)`, `window(I)` (`900 s`), and `streams(I)` (`960 s`) serialize at `Owner(I)` with 1-backup replication at `Backup(I)`. Delegated `register` serializes at `Owner(K)` first (validating `binding[K]` and identifying any streamless same-issuer `reg_id` being replaced), commits quota admission at `Owner(I) -> Backup(I)`, and only then updates `Owner(K) -> Backup(K)` and displaces the prior registration. Stream limits (`60 s`, `262,144 B` bidirectional, `fast_open = false`, standby denied, spent-stream enforcement) hold identically across nodes. |

**Cluster-wide vs per-node/per-shard limits:**

| Scope | Limits |
|---|---|
| **Cluster-wide** (enforced at `Owner(K)` or `Owner(I)`) | `max_standby_per_mailbox`, `max_pending_per_mailbox`, `max_active_per_mailbox`, `meeting_issuer_live_quota`, `meeting_issuer_window_admits` |
| **Per-node / per-shard** (enforced locally at ingress) | `max_total_connections`, `max_mailboxes`, `max_tracked_ips`, `max_active_per_ip` |

### 5. Soft-state directory self-healing and quota reconciliation

- Control (`register`), standby (`standby`), and active bridged meeting stream references are soft state anchored to the node holding the live WebSocket socket. Socketless `binding[K]` and issuer quota sets (`live(I)`, `window(I)`, `streams(I)`) are replicated to `Backup(K)` and `Backup(I)`.
- On membership change (node join, drain, fence, or failure), within the surviving skew-coherent majority quorum:
  - Surviving socket-holding nodes recompute `NewOwner(K)` for locally parked `register`, `standby`, and active bridged meeting stream bindings and reconcile them idempotently without dropping live sockets.
  - Surviving `OldOwner`/`Backup` nodes push and merge unexpired `binding[K]` and `(live(I), window(I), streams(I))` sets as idempotent `(reg_id/claim_id, timestamp)` set unions to `NewOwner`/`NewBackup`.
  - Dead-node cleanup drops orphaned `live(I)` holds anchored to the dead node so live quota slots recover without leaking.
- Reconciliations carry registration generation metadata so stale updates never resurrect or overwrite a newer `"replaced"` registration.
- When a node dies or leaves unexpectedly, pending classic dials targeting that node fail immediately with `{ "op": "error", "code": "offline" }` rather than waiting for the local monotonic `accept_timeout` (`15 s`).

### 6. Direct 1-hop mTLS data splice

- Once a dial binds to an acceptor (standby hit or classic `accept`), the two socket-holding nodes establish a **direct 1-hop mTLS 1.3 data splice** without transiting `Owner(K)` or `Owner(conn_id)`.
- Each direction enforces a **2-frame (`<= 131,042 B`, i.e. `2 * 65,521 B`) ACK credit window**: a sender transmits at most 2 binary frames ahead of peer write-drain ACKs.
- Bounded credits preserve `bridge_write_timeout` (`30 s` default, `1..=120 s`, strictly below `idle_timeout = 300 s`) slow-reader backpressure and close both halves on stall without unbounded per-stream buffering or cross-session TCP head-of-line blocking.

### 7. Graceful node drain

- Entering drain mode removes the node from HRW ownership, immediately switches plain HTTP `GET /healthz` and `HEAD /healthz` responses (no `Upgrade` or `Sec-WebSocket-Key` header) from `200 OK` (`ok`) to **`503 Service Unavailable`** (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`, body `draining` on `GET`), and allows the node to reject new WebSocket upgrade requests on `/v1/relay` and `/v2/relay` before completing the upgrade (for example with HTTP `503 Service Unavailable`).
- Parked control sockets and parked standby sockets close with WebSocket status **`1012` (`Service Restart`)** in jittered batches so `RelayListener` and `RelayV2Listener` reconnect and migrate smoothly to healthy nodes without thundering-herd spikes.
- `1012` is distinct from `"replaced"`: listeners treat `1012` as a transient restart and reconnect normally with jittered backoff, whereas `"replaced"` halts automatic re-registration.
- Pending dials attached to a draining registration fail promptly with `"offline"`. Active bridged streams finish normally within `idle_timeout` or the operator's drain grace period.

### 8. Multi-shard Cloudflare Durable Objects

- The Cloudflare Workers deployment (`deploy/cloudflare`) supports **`TENDRIL_RELAY_SHARDS`** in `1..=256`, defaulting to `1` (`"global"`) so existing single-object deployments remain unchanged.
- Each shard preserves `ctx.acceptWebSocket(server)` WebSocket Hibernation and SQLite-backed durable state so state survives eviction and hibernation.
- **Hibernation-safe SQLite directory state.** Because `ctx.acceptWebSocket(server)` pins each client WebSocket to its ingress shard `S_ingress`, owning shards (`Owner(K)`, `Owner(conn_id)`, `Owner(I)`) MUST persist remote `register` directory entries, remote `standby` slot references, `Owner(conn_id)` pending-dial entries (eagerly removed on claim, withdrawal, or teardown, with a `15 s` alarm ceiling), and explicit per-registration `live(I)` holds in SQLite. Disconnect and close handlers on `S_ingress` send cleanup `POST` RPCs, backed by expiry alarms in case a shard fails mid-request.
- **Cross-shard RPC control and binary bridge.** Cross-shard ownership routing, standby claims, classic `accept` lookup, `"replaced"` takeover signaling, delegated meeting quota serialization, **bridged binary frames when `S_D != S_A`, stream teardown, and slow-reader backlog/cut feedback** MUST all use internal Durable Object HTTP `POST` RPCs (never unhibernatable outbound DO-to-DO WebSockets). Each bridged WebSocket stores its peer-shard bridge identifiers in `serializeAttachment`, and delegated meeting streams enforce `local_sent + remote_delivered <= 262,144 B` on each side so bidirectional limits hold without exceeding `262,144 B`.

### 9. Constant-`O(1)` single-node design

- **64-way cache-padded sharded tables:** Partition mailbox, standby, pending-dial, and index state across 64 cache-line-padded shards to avoid global mutex contention across CPU cores.
- **Flat arena IP limiter:** Store per-IP/prefix (`/64` IPv6) token-bucket state in a bounded flat arena implementing `max_tracked_ips` and LRU eviction without unbounded allocations.
- **Exact deadline sleep / bucketed expiry:** Track ticket deadlines, delegated meeting deadlines, local monotonic `accept_timeout` (`15 s`), and local monotonic `idle_timeout` (`300 s`) with exact-deadline sleep or bucketed expiry wheels instead of `O(M)` full-table scans.
- **Right-sized WebSocket buffers:** Size socket read/write buffers to protocol bounds (`65,521 B` binary max frame, `131,072 B` JSON control frame max) so idle control and standby sockets do not waste memory on oversized defaults.
- **Bounded crypto admission semaphore:** Cap concurrent Ed25519, HMAC, and ticket verification tasks behind a semaphore so bursts of unauthenticated connections cannot starve bridged data forwarding.

## Alternatives Considered and Rejected

| Alternative | Reason rejected |
|---|---|
| **URL query hint (`?s=`) for shard routing** | Reverse proxy URI logs leak `/v1/relay` `relay_pub` prefixes, and `/v2/relay` `RelayV2Gate` withholds `mailbox_secret` until after `challenge` verification. |
| **External coordination store (Redis, etcd, SQL)** | Adds an operational dependency, extra consensus latency, and a centralized metadata plane outside the relay trust boundary. |
| **Outbound DO-to-DO WebSockets for cross-shard bridging** | Outbound WebSockets cannot hibernate in Cloudflare Durable Objects, breaking `ctx.acceptWebSocket` cost and eviction guarantees. |
| **Transit data plane through `Owner(K)`** | Doubles inter-node traffic and latency and couples active bridged streams to directory node failures. |
| **Unbounded splice buffering or uncredited shared TCP pipe** | Lets slow readers exhaust relay memory or cause head-of-line blocking across healthy streams sharing an inter-node link. |
| **Send `"replaced"` or drop sockets abruptly on drain** | `"replaced"` tells listeners not to reconnect; simultaneous abrupt drops cause reconnect storms. |
| **Allow minority or 2-node partitioned peers to keep serving** | Permits split-brain registrations, duplicate standby consumption, and quota doubling under partitions or unilateral clock skew. |
| **Global lock tables and `O(M)` expiry sweepers** | Creates lock contention and periodic latency spikes proportional to total mailbox count. |
| **Mandatory multi-shard DOs with no singleton default** | Adds cross-shard RPC overhead and migration friction for small deployments that fit inside one `"global"` Durable Object. |

## Consequences and Explicit Limits

- **Zero client compatibility break.** Existing `/v1/relay`, `/v2/relay`, `RelayListener`, `RelayV2Listener`, and `tendril://share` clients work unmodified with single-node, mesh, and multi-shard deployments.
- **Quorum and clock requirements for HA.** Partition-tolerant HA requires `N >= 3` configured members and `>= floor(N / 2) + 1` mutually reachable peers within `<= 5 s` of the quorum median (stricter than the `+-30 s` client ticket skew tolerance). A 2-node deployment has quorum `2`, so any partition or skew beyond `5 s` fences both nodes until coherence returns.
- **Bounded replication window for socketless state.** `Owner(K)` replicates `binding[K]` to `Backup(K)`, and `Owner(I)` replicates quota sets to `Backup(I)` on native meshes. Simultaneous loss of both owner and backup can lose in-flight `window(I)`, `streams(I)`, or `binding[K]` state for up to `960 s`; deployments requiring durability across host loss can rely on SQLite-backed Durable Objects.
- **Throughput vs backpressure trade-off.** The 2-frame (`<= 131,042 B`) ACK credit window caps per-stream in-flight memory and preserves `bridge_write_timeout`, but high-RTT cross-region links may limit single-stream throughput to `131,042 B / RTT`.
- **Single-node defaults stay zero-overhead.** Standalone native relays (`N = 1`) and `TENDRIL_RELAY_SHARDS = 1` (`"global"`) incur zero inter-node RPC or mTLS mesh configuration.
- **Unchanged untrusted-relay threat model.** Mesh nodes and shards remain untrusted byte forwarders: they still observe client IP addresses, timing, and per-epoch `mailbox_id` or `/v1/relay` `relay_pub` keys, and a compromised node can drop or delay traffic passing through it, but cannot inspect Noise payloads or forge endpoint or issuer signatures.
