---
type: Design
title: Small peer mesh groups
description: Signed membership manifest, first-contact pin, revocation with rendezvous rotation, lazy pairwise mesh runtime, bounds, and known limits for groups of up to 32 devices.
status: stable
tags: [design, groups, mesh, security]
---

# Small peer mesh groups

A group links up to **32 devices** that each enrolled once with a group root. Every sibling link is an independent pairwise `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` session, so there is no shared group key and no group-wide ratchet. The group adds three things on top of pairwise links: a signed membership manifest, a rendezvous key for first contact between siblings, and gossip of newer manifests. Relays stay stateless and learn nothing about groups.

Normative rules live in `spec/groups-v1.md`. This page explains the design and links to it; it never replaces it.

## Model

| Concept | What it is |
|---|---|
| `group_id` | `"grp_" + hex_lower(SHA-256(root_signing_pub)[0..8])`, 20 ASCII characters. The founding root key is immutable, so a root identity roots exactly one group. |
| Manifest | Compact JSON `GroupManifest` signed with the hybrid `Ed25519 + ML-DSA-65` key over `"tendril-group-v1\0" \|\| JCS(manifest)`. Carries `seq`, `min_wire_version`, `ts`/`expires_at`, members, and permanent `revoked_members`. |
| Root and co-admin | The founding root can always sign. Up to 8 co-admins sign through an `admin_grant` capability bound to their own signing key (`group.admin:<group_id>/<sha256 of signer key>`), so a lifted public grant cannot be reused with another key. A co-admin is trusted like the root, see [Co-admins in a group v1](#co-admins-in-a-group-v1). |
| Member | `device_id`, pinned `static_pub`, `signing_pub_hash`, `relay_pub`, endpoint hints, and up to 16 capabilities. |
| Capabilities | Every `member.caps` resource must be `group_id` or start with `group_id/`. `group.send:<group_id>` and `group.recv:<group_id>` gate application data. `group.admin` never appears in `member.caps`. |
| Rendezvous key | A 32-byte key delivered in frame `0x0B`. It derives the first-contact `pair_bootstrap` between two siblings and rotates on every removal. |

Siblings are group scoped. They never enter the endpoint's persisted trust roster, so a sibling cannot open an ordinary session or receive a grant without explicit pairing (see [Capability grants](grants.md)).

## Join, broadcast, revoke

```mermaid
sequenceDiagram
  participant R as Root (admin)
  participant A as Member A
  participant B as Member B
  Note over R,A: Join. A is already an Active paired peer of R
  R->>A: ordinary session: 0x0A manifest + 0x0B key, then ping
  A-->>R: pong (delivered only after both frames were read)
  Note over A: First-contact pin (F11): sender is the manifest signer, Active, key matches, local device is a member
  A->>B: sibling dial under pair_bootstrap (v2) or stored pairwise secret
  Note over A,B: Session admitted: pairwise secrets persisted per group and per sibling
  Note over A,B: Broadcast
  A->>B: 0x01 DATA (sender holds group.send, recipient holds group.recv)
  Note over R,B: Revoke
  R->>R: seq+1, member moved to revoked_members, fresh rendezvous key
  R->>A: sync: 0x0A + 0x0B (new key)
  A--xB: revoked link closed, pairwise secrets dropped
```

## Trust model

| Rule | Behavior | Spec |
|---|---|---|
| First-contact pin (F11) | The first ingest of an unknown group pins `root_signing_pub`. A runtime pins a manifest pushed over an ordinary session only when the authenticated sender is the manifest's `signer_device_id`, is an `Active` ordinarily paired peer, its pinned signing key equals the manifest signing key, and the local device is an active member, with at most 4 stored groups per pinning peer. When reverse pairing left several roster entries for the sender, any revoked entry refuses the pin and otherwise one `Active` entry with that key suffices; `group_add_member` selects its entry the same way. Gossip never creates a group. | R1 |
| Sequence rules | `seq > local_seq` and `seq - local_seq <= 1024`. Same `seq` with different bytes is a fork; lower is a rollback. Every later manifest carries the pinned root key and the byte-identical root entry when co-admin signed. | R1, R3 |
| Revocation | Removal implies permanent revocation, and `revoked_members` only grows (at most 256). A re-added revoked member is refused. | R4 |
| End of a link | A member has one link, and a newer one replaces it. Messages that this pool has already read from the old connection come out before the first message of the new one, after the same check as every message. What the check refuses, or a full queue has no room for, is dropped, and one `audit` event gives the number. It says "at least" or "an unknown number of" if a part of what was read cannot be opened any more, for example because a frame before it was damaged. Manifests, keys and grants that come out this late are not applied, as the new link brings the current ones. What the pool had not read yet is lost without a notice: `delivered` means written to the connection, not received by the app. If a message matters, let the receiver answer it. |
| Local revocation | A device revoked in this host's roster is blocked in every v1 and v2 group on this host, even while the manifest still lists it: never dialed, admitted, or sent to, and its open links close at once, or within one book watcher poll when `tendril revoke` runs in another process. A low-power pool that does not listen has no poll: an idle link there ends at the next event or call, and no data passes before that. Data is checked again when the application takes it: what still waits from the device is dropped, as after a removal or a lost `group.send`, and one `audit` event gives the number. For a device with a grant the newest one that this pool verified since then decides, also after its link has ended. A write by another process counts within one book watcher poll, or at once in a pool that has no poll. When a changed state file cannot be read, what waits stays in the queue or the stream, the runtime logs one warning, and the data comes out in order once the directory can be read and still allows it. New data is refused meanwhile, with an `audit` event, and ends a stream. A manifest or grant that only ran out drops nothing that was accepted in time. Read what you need before you close a pool: a closed pool hands out no message, and one `audit` event gives the number of those it dropped. A stream whose pool is closed or gone gives no more bytes: if some were left, the read fails with `ConnectionReset`, also if the peer had finished the stream, and a closed pool gives an `audit` event with their number. It matches by `device_id`, static key, or signing key. A revocation list received from another host does not count. The rule judges who sends, not who signed: a v1 manifest that a revoked co-admin signed still counts when another member brings it. Other members keep talking to the device until a root removes it, so `tendril revoke` prints the groups that still list it and the next step for each. | `spec/groups-v1.md` Section 8.1 |
| Leaving | A member can forget a group. The founding root of a v1 group cannot. An active root of a v2 group can only when the host revoked the peer that pushed the group, or so many roots that the others no longer reach the threshold. Signing guards always stay. Joining asks for no consent: a paired peer can push a group that lists this device, and revoking the peer and forgetting the group undoes that. | `spec/groups-v2.md` Section 6.5 |
| Rendezvous rotation | A fresh key is generated on creation and on every removal. A `0x0B` is accepted only from the root or a live co-admin, only for the stored `seq`, and after a revocation only with a rotated key. Adding a member and renewing keep the key and re-bind it to the new `seq`, unless the root holds no key for the manifest it stores (only an admin sends keys, so a manifest from a plain member comes without one): then the root makes a fresh one, and `sync` delivers it. | R8 |
| CRL | The founding root's revocation list is read for every admin and sibling decision. Every stored revocation list signed by the founding root key applies (any label, union across lists); a later list from the root replaces the earlier one under its label. Once a member applies the root's verified key rotation, its groups fail closed and their links close, whether or not a re-signed list has arrived. An unconfirmed (`Pending`) host pin that merely carries the root `device_id` as its label counts as no entry: it never closes a group and never keeps a rotated local root's groups open. A CRL entry closes the matching links and refuses new ones. | Section 5.2, Section 8 |
| Wire floors per group | `min_wire_version` never decreases across `seq`. On a group with floor 2 both ends refuse Wire v1 sibling sessions, and a v2 session with padding disabled cannot carry group frames. Any session that is not a sibling session must meet the ordinary peer's persisted floor. | R7 |
| Expiry | `ts < expires_at <= ts + 90 days`; ingest allows `ts` at most 30 s ahead. An expired stored manifest stays stored and authorization against it fails closed. | R6 |

Authority is never cached. Admission is re-checked after pairwise persistence, a change to the stored manifest or the root CRL closes every link whose peer is no longer an active, CRL-clean member, and each `0x01`, `0x0A`, and `0x0B` write re-checks recipient authority under the session writer immediately before sealing.

### Co-admins in a group v1

Trust a co-admin like the root: the members take what it signs. **If a group needs several admins, use a [group v2](#multi-root-quorum-groups-groups-v2)**; single-root v2 groups remove a member and rotate the group key in one step with `tendril group v2 remove`, while multi-root `min_wire_version == 2` removals coordinate `rv_seq` rotation and `0x0B` secret distribution across roots ([The list of removed devices](../usage/cli-demo.md#the-list-of-removed-devices)). Only the core Rust API makes a v1 co-admin; no command and no binding does.

The right of a co-admin cannot be taken back everywhere at once. This stays open:

| You did | What still counts |
|---|---|
| Removed the co-admin from the group | A member that already holds a manifest of the co-admin with the same or a higher `seq` refuses the removal. It follows once the root has a higher `seq`. If the co-admin had added or removed devices, it can refuse every later manifest of the root |
| Revoked the device on the root | Its links and data end there. A manifest it signed still counts, with the members listed in it, when another member brings it |
| Ended the admin grant by its nonce | The root takes no more manifests with that grant. A member still does until it has the revocation list of the root |

**To end a co-admin**, keep this order. It is for good: to stay as a plain member, the device needs a new identity.

1. **Stop `tendril serve` on the root**, and do not sync with it yet. The root would take what the co-admin signed. A device that the co-admin removed could then never come back with its identity.
2. **Revoke the co-admin everywhere.** Run `tendril revoke <device_id>` with its id on every device you want to keep, the root too. `PeerNotFound` is fine: that device is not paired with it.
3. **Follow [Put a group in order](../usage/cli-demo.md#put-a-group-in-order).** The co-admin is not on your list. Look closely at devices you do not know: the co-admin can have added them.

A device you could not reach still takes what the co-admin signs. Do step 2, then steps 7 and 8 of the linked list, as soon as it is back.

## Wire shape

| Item | Detail |
|---|---|
| Frame `0x0A` `GROUP_MANIFEST` | Compact manifest JSON, at most 32768 bytes |
| Frame `0x0B` `GROUP_RENDEZVOUS` | `group_id (20 B) \|\| seq (8 B) \|\| key (32 B)`, exactly 60 bytes |
| `SessionHello.groups` | Optional gossip list of `{group_id, seq}`, at most 16, sent by the initiator only and limited to the group of the session it is dialing |
| Wire v2 bootstrap | A first sibling link is admitted under `pair_bootstrap` (HKDF over the rendezvous key, `seq`, and both device ids). Both ends overwrite their stored pairwise secret with the exported ones, so later dials use the pairwise secret and rotate only on revocation. The initiator persists the exported secrets of the session it kept before its first frame; the responder persists them only when it authenticates that first frame (any frame but CLOSE), so a discarded path is never persisted |

See [Wire protocol and pairing](wire-and-pairing.md) and [Wire v2 privacy profile](wire-v2-privacy.md) for the surrounding frame and handshake rules.

## Runtime shape

`tendril-core` is Sans-I/O: it never performs I/O and never ingests a frame on its own. `tendril-runtime` wires frames to the group book.

| Component | Role |
|---|---|
| `GroupPool` | One per local group. Dials siblings lazily from the stored manifest, reuses healthy sessions, and builds only in-memory, group-scoped rosters. |
| Bounded fan-out | `broadcast` dials missing siblings concurrently, at most 8 at once (`MAX_CONCURRENT_GROUP_DIALS`), each within a 5 s dial budget. A failing peer lands in `offline` or `failed` and never blocks the rest. A revocation cancels queued and in-flight writes to the revoked peer. |
| `GroupHub` | Inbound dispatcher on `tendril serve` and on the first `tendril_group_open` of an FFI endpoint. Python and Node `group_open` build a standalone pool with no hub, so they accept sibling sessions only on the pool's own `listen_addr` and, with `relay_listen`, on its relay mailboxes. After the handshake it installs a session in a pool only when the initiator advertises exactly one local group and the peer is an active pinned member; every other session must be an `Active` paired peer. |
| Book watcher | Each pool re-reads the group book and the roster (with the root CRL) as soon as its own process writes them, and polls every 5 s for writes by another process, so a stored manifest or revocation applies promptly (membership events and the revocation sweep). A low-power pool that does not listen has no poll. The watcher runs on the Tokio runtime of the pool call that started it. When that runtime ends, the next call or stream read on another one starts it there, and the pool looks at the files before it hands out data. While the state cannot be read, a v2 pool drops incoming group frames with an audit event and keeps its links, except that a link with an open stream ends at the next data frame. |
| Admin sync | `sync` pushes `0x0A` and `0x0B` over a live sibling link, else over an ordinary paired session to the member (acknowledged by ping and pong), else by a sibling dial. |
| Ordinary sessions | A member is onboardable when its pool runs a listener (`listen_addr`), or when its host accepts and polls ordinary sessions: the runtime ingests group frames from them through `handle_session_group_frame`. A listener serves at most 4 admin control sessions (`MAX_ADMIN_SESSIONS`), each closing after 10 s without a control frame (`ADMIN_SESSION_IDLE_TIMEOUT`). A Python or Node member without `listen_addr` is still onboardable through an ordinary session it accepts and polls. The member answers the admin ping only while its host polls the session, so the host must keep polling until the session closes; the admin waits at most 10 s (or the dial or write budget when larger) for that answer. |
| Dialers | Pools dial siblings through direct, local, relay (with the endpoint's relay auth), overlay, and broker dialers. A `/v2/relay` hint is dialed with a per-sibling `RelayV2Dialer` on the target's group mailbox (`group_mailbox` at the current `seq`, so only while the current key is held, and only in a group whose `min_wire_version` is 2, the same rule that gates registration) with the endpoint's relay auth; any other relay hint is dialed through the relay dialer with the target's manifest-pinned `relay_pub` appended as `#<relay_pub>`. Only serving pools register mailboxes (`relay_listen`): `tendril serve` and Python and Node `group_open(..., relay_listen=True)` register the group mailbox on each `/v2/relay` host of their own entry and the identity's relay mailbox on each other relay host, deduplicated per relay host; `tendril serve` leaves the `/v1/relay` URL it serves itself (`--relay`) to its own listener, and re-syncs its pools at startup, on a 250 ms tick, and after each ingested `0x0A` or `0x0B`, so a relay-only member registers without an inbound stream. A refresh that fails closed (such as an unresolvable root CRL) releases every registration until it succeeds. The FFI group hub is a serving runtime too: it passes the endpoint's relay auth and registers each group's relay mailboxes (`relay_listen`) as soon as its pools open, through the pool book watcher, so no inbound stream is needed; it leaves the relay hosts of the `/v1/relay` URLs the app serves with `tendril_endpoint_serve_relay` to the app's own listener, read once when the hub starts (every successful call must return before the first `tendril_group_open`; the match is by canonical host, not exact URL or port). Hub discovery and pool refresh differ: the hub opens a pool for each stored group only when it starts and on each `tendril_group_open`, and an open pool re-syncs its own mailboxes when its book watcher runs: after its own process writes, and on the 5 s poll. A group whose pool failed to open (such as an unresolvable root CRL) is not retried by any watcher and stays unreachable until another `tendril_group_open` on that endpoint. `tendril serve`, the `group sync` and `group broadcast` commands add a p2p dialer for `iroh://` endpoints only when p2p is configured: any `--p2p*` flag on the CLI. Python and Node `group_open` and the FFI group hub add a `P2pDialer` only when a p2p relay mode is configured explicitly (`p2p_relay_mode` or `p2p_relay_urls` through `configure_transports_json` or `configureTransportsJson`) or `TENDRIL_P2P_LOCAL=1` is set; Pkarr, private-address, advertise, and relay-auth settings alone never add one or select public relays. |
| Endpoint close | `GroupPool::close` returns only after every in-flight state store access of the pool finished, and the pool touches the state directory no more afterwards. In Python and Node, `Endpoint.close` also closes every group opened from it. In the FFI, `tendril_endpoint_close` shuts down the group hub. |
| Removed devices | A device removed from a group drops its rendezvous and pairwise secrets, keeps only the manifest for `seq` and fork checks, and refuses `0x0B`. |
| Sealed local state | Kotlin and Swift endpoints with a state directory use `tendril_endpoint_new_sealed`: the binding keeps the identity sealed by the Keystore or Keychain, and the runtime persists the roster and group book itself in `rt-roster.sealed` and `rt-groups.sealed`, sealed under a key derived from that identity. Every store path (admin, hub, pools, session group frames, CRL and v2 floor persistence) runs unchanged. See [Sealed local state](#sealed-local-state). |

### Sealed local state

`StateStore` has a plain codec (`roster.json`, `groups.json`) and a sealed codec. Both use the same transaction model: each transaction takes the `flock` on `.roster.lock` or `.groups.lock`, reloads the file inside the lock, and writes atomically. Nothing is cached across transactions, so clones, independent opens, and other processes never lose updates.

| Field | Value |
|---|---|
| Key | `K = HKDF-SHA256(ikm = X25519 static secret, salt = empty, info = "tendril-local-state-v1")`, derived once at open and held in zeroizing memory |
| Kind | `0x01` roster (`rt-roster.sealed`), `0x02` groups (`rt-groups.sealed`), `0x03` rekey journal (`rt-rekey.sealed`); supplied by the caller, never read from the file |
| File | `0x01 (version) \|\| nonce (24 B, CSPRNG) \|\| XChaCha20-Poly1305(K, nonce, AAD, plaintext)` |
| AAD | `"tendril-local-state-v1\0" \|\| 0x01 \|\| kind` (25 bytes) |
| Plaintext | The compact serde JSON of `Roster` or `GroupBook`, so every load-time invariant applies and per-record fields such as `pinned_by` ride along |
| Errors | `unsupported sealed state version N`; `sealed <kind> state cannot be opened (corrupt, tampered, wrong kind, or another identity)`; `invalid sealed <kind> state: ...`; `sealed runtime state exists but no identity was supplied`. Endpoint creation returns NULL with the last error set |

| `rt-*` files | Identity | Open result |
|---|---|---|
| Absent | Given | Empty book. A non-empty `roster_json_opt` (the legacy binding `roster.sealed`) seeds `rt-roster.sealed` durably before the call returns. The seed is parsed, checked, and written under the exclusive roster lock and then the shared groups lock (sharing the `.roster.lock` then `.groups.lock` order with sealed rekeying), so it never lands next to an existing `rt-groups.sealed` |
| Absent | NULL | A generated identity and nothing written. A non-empty `roster_json_opt` is refused (`a roster seed requires the saved identity`), so no runtime state ever exists under an identity the caller has not saved |
| Present | Given | Both files are opened eagerly and fail closed; `roster_json_opt` is ignored without being parsed, so a malformed seed fails only when it would be used |
| Present | NULL | Refused, so a lost `identity.sealed` never silently becomes a new identity |

Identity bootstrap is one transaction per directory. Kotlin and Swift hold an exclusive lock on `.identity.lock` in the state directory (a per-directory JVM monitor plus a `FileChannel` lock on Android, an `flock` per call on Apple platforms) across: load `identity.sealed`; if absent, open without an identity, export the generated one, and save it; read the legacy `roster.sealed` only when it exists and neither `rt-*` file does; open with the saved identity and that seed; delete `roster.sealed` without reading it. A concurrent first open waits and then loads the winner's identity. A leftover `roster.sealed` after an interrupted cleanup is deleted unread, even if it no longer decrypts.

Every open of a store (plain or sealed) creates the directory if needed, syncs it, and then syncs each ancestor of its canonical path up to the filesystem root. Existence is not taken as durability: an earlier open may have created the tree and stopped before syncing it, so a retry or a concurrent open syncs the whole chain again. The walk stops, without an error, at the first ancestor the process may not open for reading (`EACCES` or `EPERM`, as above an Android or iOS app sandbox). The tree is therefore durable up to the highest ancestor the process can open; directories above that point are platform sandbox roots, which the platform keeps durable. Any other failure, and any failure on the state directory itself, fails the open with `state directory not durable: ...`. The sync at open also makes the binding's `identity.sealed` and any earlier visible but unacknowledged rename durable before the handle returns, so the bindings delete `roster.sealed` only after the migrated roster is durable.

Every state write (plain and sealed) creates a `0o600` temp file, writes and syncs it, renames it over the target, then syncs the directory. A failure before the rename leaves the target untouched; a failure of the directory sync returns `state commit not durable: ...` with the new bytes visible but unacknowledged. Success is returned only after the directory sync.

Identity rotation is not exposed over the FFI. Inside the runtime, `StateStore::rekey_sealed_with` implements crash-safe two-phase sealed state rekeying under exclusive `.roster.lock` and `.groups.lock`: it seals the current roster and group book under the new key into `rt-rekey.sealed` (`0x03`) before invoking the caller's identity-persistence callback (rolling back `rt-rekey.sealed` if persistence returns an error), then re-seals `rt-roster.sealed` and `rt-groups.sealed` under the new key and removes `rt-rekey.sealed`. On reopen, `open_sealed` and `open_sealed_existing_fast` replay an authenticated `rt-rekey.sealed` to converge both state files, remove an abandoned pre-commit journal only when all existing files validate cleanly under the old key, and fail closed otherwise. Deleting `rt-groups.sealed` is a trust reset (all group pins and pairwise secrets are lost; groups re-pin only through a fresh first-contact push); deleting `rt-roster.sealed` drops all pairings. Both are recovery of last resort.

Command-line use is covered in [CLI demo](../usage/cli-demo.md) and host-language surfaces in [FFI ABI and bindings](../reference/ffi-and-bindings.md).

## Bounds

| Constant | Value | Meaning |
|---|---|---|
| `MAX_GROUP_MEMBERS` | 32 | Active entries in `members` |
| `MAX_GROUP_CO_ADMINS` | 8 | Enforced by the builder API only |
| `MAX_LOCAL_GROUPS` | 16 | Groups an endpoint is an active member or root of; a further group is refused, never pinned. Removed groups do not count |
| `MAX_STORED_GROUPS` | 64 | Stored records of any role, including groups the endpoint was removed from |
| `MAX_GROUPS_PER_SIGNER` | 4 | First-contact records attributed to one paired peer (aliases and rotation included), any role, including groups the endpoint was removed from; forgetting a group (`group_forget` in `tendril-runtime`) frees one |
| `MAX_GROUP_MANIFEST_LEN` | 32 KiB (32768 B) | Signed compact manifest; a realistic 32-member manifest is about 20 KiB |
| `MAX_GROUP_SEQ_JUMP` | 1024 | Largest `seq - local_seq` accepted for a known group |
| `MAX_MANIFEST_VALIDITY` | 90 days | Maximum `expires_at - ts` (the builder default is 30 days) |
| `MAX_REVOKED_MEMBERS` | 256 | Entries in `revoked_members`. None is ever dropped, so a full list ends removals: see [The list of removed devices](../usage/cli-demo.md#the-list-of-removed-devices) |
| `MAX_GOSSIP_GROUPS` | 16 | Entries in `SessionHello.groups` |
| `MAX_ADMIN_SESSIONS` | 4 | Concurrent ordinary admin control sessions per pool |
| `ADMIN_SESSION_IDLE_TIMEOUT` | 10 s | Idle limit of such a session |
| `BOOTSTRAP_COMMIT_TIMEOUT` | 10 s | Wait for the initiator's first frame on a bootstrap-admitted session |
| `MAX_PENDING_BOOTSTRAP_COMMITS` | 32 | Uncommitted bootstrap sessions per pool |
| `MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER` | 2 | Uncommitted bootstrap sessions per pool from one peer; a further one from that peer is refused, so one member cannot starve the others |

## Known limitations

| Limit | Detail |
|---|---|
| Non-atomic commit | The initiator persists the exported secrets before the responder commits them. If the kept path fails in between, or the responder refuses the session at the commit (pending caps, rotation), the ends differ until the next dial's single `pair_bootstrap` retry, which needs the current-`seq` key on both ends. |
| Per-peer pin quota | A peer that reached the cap, rotated its keys and then paired again, without a connect to it in between, has a new roster entry and starts a new quota. |
| `v2` P2P group listener | When `min_wire_version >= 2`, `GroupPool` binds one `P2pV2Listener` merging explicit `?relay=` URLs across the local member's `iroh://v2` entries (deduplicated and capped at `MAX_P2P_CUSTOM_RELAYS = 8`, or the default relay mode for bare hints) under `group_mailbox(local_id)` at the current `seq` alongside `relay_listen`, rotates when `seq` advances, drains expired epochs gracefully, and closes active and draining endpoints immediately on removal, expiry, or CRL failure. Any holder of the current key can bind another member's group epoch `EndpointId` on a relay to disrupt reachability (availability only; `Noise_XXhfs` and manifest pins prevent impersonation). Outbound sibling dials derive per-epoch targets under `group_mailbox(member.device_id)` and suppress v1 `iroh://<id>` hints in the sibling's manifest entry when `iroh://v2` is present. |
| v1 relay identity mailbox | The `/v1/relay` mailbox is the identity's, not the group's: within one process only the first pool that claims a relay host registers it there, and sessions arriving on it reach only that pool's group. A host that also serves the identity's ordinary relay mailbox on the same relay (for example an app calling `serve_relay`) displaces or is displaced by the pool's registration; `tendril serve` avoids this for its own `--relay`, Python and Node pools for every URL passed to `serve_relay` on the same endpoint before that `group_open`, and the FFI hub for every URL passed to `tendril_endpoint_serve_relay` before the first group call. The hub reads that list once, when it starts, so every `tendril_endpoint_serve_relay` call must have returned successfully before the first `tendril_group_open`; a later or overlapping call on a relay host named in the member's own entry competes with the pool's registration. |
| Relay mailbox owner | A relay keeps only the latest registration of a mailbox, so one serving process per identity and group may set `relay_listen`; two such processes displace each other. Any holder of the current key can derive and register another member's group mailbox, making that member unreachable on that relay (discovery only, never impersonation). |
| Relay onboarding | A member without the current key registers no group mailbox, and `sync` reaches it over a `/v2/relay` hint only through its ordinary pair mailbox, with no sibling fallback: `tendril serve --relay <ws(s)://host/v2/relay>`, `tendril_endpoint_serve_relay_v2` (then accept and poll), or Python and Node `serve_relay_v2` / `serveRelayV2` (then accept and poll). Without it the member is reported `offline`. |
| Rotated host-labeled root | A root whose roster label differs from its `device_id` and that rotates keys stops supplying a root CRL to its groups. Only roots built on the core API directly can carry such a label; runtime roots use their `device_id` and fail closed on rotation. A member that is paired with such a root in both directions also has an entry under its `device_id`, so its group fails closed as well once it connects to the rotated root. Forget the group there and join a new one: connecting or pairing again does not bring it back. |
| Colliding host label | On a member, a non-`Pending` entry (`Active` or `Revoked`) whose label equals a group root's `device_id` and whose keys have rotated closes that root's groups (fail closed), because a roster entry does not record where its key lineage started. A `Pending` pin there counts as no entry. A member that paired with the root under its `device_id` is not affected by another host with that name: the entry of the root holds the label. If it knows the root only under another host id, or not at all, the group closes. The root itself ignores every peer entry under its own `device_id`, and pairing refuses a host with that name. It closes its own groups only when the list under its own label does not verify under its key. |
| Python and Node inbound | Without a hub, a Python or Node endpoint receives sibling sessions only on a `group_open` `listen_addr`, and, with `relay_listen`, on that pool's relay mailboxes; there is no shared listener across its groups. |
| Browser | The browser is a member-side endpoint: it can ingest manifests, authorize peers, and broadcast over app-supplied sessions, but it cannot create or administer groups, run `sync`, or listen. Its v1 groups, incoming group frames, v2 observer member pins, and v2 observer `authorize` calls follow the local roster; queued `app_data` from a sender the current roster revokes is dropped with one `audit` event per sender; `groupMembers()` and `groupV2Info()` still list a locally revoked member with `revoked_here: true`, while `tendril group v2 pins` reads only the manifest and the group's revocation list and prints members this host revoked. |
| Local state replay | Sealed files (`rt-groups.sealed`, `rt-roster.sealed`) reject corruption, tampering, and files of another identity or kind through the AEAD. Plain files (`groups.json`, `roster.json`) carry no authentication: they rely on `0o600` permissions, and a schema-valid edit by anyone who can write them is accepted. Both share the transaction model, so both reject torn writes, lost commits, and in-file `seq` rollback. Neither detects a whole-file replay: anyone able to write the state directory can restore an older authentic sealed file or an older plain file. That re-enables a removed member or an older CRL and v2 floor locally until a newer manifest or CRL arrives. Swift excludes the state directory from backups, and Android cannot open state that comes back from a backup. The CLI and the plain stores have no such guard: a root that is put back to an older copy lists removed devices again, see [One root, one state directory](../usage/cli-demo.md#one-root-one-state-directory). Keeping groups closed until a fresh manifest is fetched is a separate follow-up. |
| CI coverage | Kotlin JNI tests and Gradle unit/lint checks run on Linux CI (`ubuntu-24.04`); SwiftPM tests run on macOS CI (`macos-15`). |
| Backward compatibility | Peers built before groups reject the unknown `SessionHello.groups` field (R9), acceptable before 1.0. |

## Multi-root quorum groups (groups v2)

For weighted multi-root quorum governance (`v: 2`), epoch-chained root rotation, break-glass recovery, topological member modes (`root`, `mesh`, `spoke`, `observer`, `operator`), quorum-signed edge credentials (`QuorumGrant` and `QuorumRevocationList`), and chunked `0x0E`/`0x0F` framing, see [ADR 0007](../adr/0007-groups-v2-quorum.md) and `spec/groups-v2.md`. Groups v1 (`v: 1`) remains frozen and compatible.

A newer grant replaces the earlier one only on its link. To end the earlier one before its `not_after`, the roots sign a revocation list that names its `nonce`, and every root and every mesh member that routes edges must store it: one without the list still accepts the earlier grant. In a 1-of-1 group, `tendril group v2 revoke-grant <group_id> <nonce>` builds, signs, and stores that next list in one step; multi-root groups require quorum signing (`sign-crl`, `assemble-crl`, `ingest-crl`). `tendril revoke-token` does not end a group grant. Steps: [End an earlier group grant](../usage/cli-demo.md#end-an-earlier-group-grant).

To permanently remove a non-root member, `tendril group v2 remove <group_id> --peer <device_id>` (backed by `group_v2_remove_member` in `tendril-runtime`) moves the member into `revoked_members` at the next `seq`. When the local root holds a quorum on its own, it signs and commits atomically, rotating `rv_seq`, `rendezvous_key_hash`, `edge_bootstrap_hash`, and stored `0x0B` secrets when `min_wire_version == 2`. On multi-root `min_wire_version == 1` groups it returns an unsigned proposal for `prepare-sign` and `assemble-manifest`; on multi-root `min_wire_version == 2` groups it fails closed (`GroupUnauthorized`) because `rv_seq` rotation and sealed `0x0B` secret distribution must be coordinated across roots. Removing a root requires a dual-quorum root-epoch transition (`spec/groups-v2.md` R5/R9).

### Streams and a changed right to send

A group stream (`TendrilStream` in `tendril-runtime`) delivers a prefix of what was written or all of it, never data with a gap. The receiver checks every chunk against the manifest it has stored itself. After a change of `group.send`, that manifest can be older than the one of the sender.

| Case | What happens |
|---|---|
| The right was just given and the sender is a root or mesh member | It sends its newer manifest ahead of the data, so the first stream works. The two rows on a former edge and the one on a broken link are the exceptions. |
| The link breaks while the sender sends that manifest | On links it dials, the sender does not send it ahead to that receiver again until there is a newer one or the pool starts again, as the receiver may have closed the link over it. A stream that stays open for a round trip still works if the receiver is a root or mesh member, which then asks for the manifest, or if the sender is a root, which sends it to a spoke, observer or operator on each link it dials. A stream that is written and finished at once can read a reset each time, until the receiver has the manifest. `sync()` or a longer stream brings it. |
| Data arrives before the manifest that allows it | The receiver holds it, within the read queue of the stream and for at most about 11 s (10 s, checked once a second), then delivers it in order. If it does not fit or the manifest does not come, both sides read a reset. |
| The sender is a spoke, an observer or an operator and is ahead of the receiver | It may not send a manifest. The data waits as above for one from elsewhere, or for the new grant of an operator. |
| One manifest made the sender a root or mesh member from an edge and gave it the right, and the receiver does not have that manifest | The receiver would refuse a manifest from an edge, so the sender does not send it. The data waits as above for one from elsewhere, and without it every stream reads a reset after about 11 s, or at once if it was finished. |
| The sender was an edge that could send, became a root or mesh member and restarted, and the receiver does not have that manifest | Streams work by the older manifest of the receiver. If the sender kept no edge bootstrap secret, it cannot tell that it was an edge, and one stream per receiver and manifest version can read a reset after each start of the pool. |
| The right was taken away | The stream ends as a reset on both sides at the first refused chunk. A chunk is judged when it is received or released from the wait, so data already in the read queue is still delivered. |
| A message outside a stream is refused | It is dropped with an audit event and the link stays. |

The manifest goes out outside the `write_timeout` of the write that waits for it. Each of its records has that limit of its own: at most 9 records for the largest manifest with the default padding, so 9 s with the default limit of 1 s. The pace of group bundles, four in 11 s, can add up to 11 s for every four bundles. An ordinary change is one bundle and does not wait for the pace.

A successful `shutdown` says that the data was sent, not that the peer accepted it. A receiver on 0.6.0 or older still drops a refused chunk and goes on, so upgrade the receiving side to get the reset.

### Renewal

Every manifest expires, 30 days after signing by default and 90 days at most, and an expired group authorizes nothing. Expiry bounds how long a device that missed a removal keeps trusting the removed one. Renewing signs the same members again with a higher `seq` and a new expiry: `tendril group renew` for v1, `tendril group v2 renew` for v2 (same epoch and roots), or `group_renew` and `group_v2_renew` in `tendril-runtime`. Renew well before `expires_at`, for example at half of the lifetime. A v2 renewal leaves the revocation list in place. It does not overtake a change the root has signed but not stored unless asked to. The [CLI reference](../usage/cli-demo.md#peer-groups) shows the steps.

A v2 member that was off when the manifest expired comes back by itself. Its pool opens as usual and asks the roots and mesh members it can dial for the newer manifest, in the background and before each send, `sync` or stream.

| While its manifest is expired | |
|---|---|
| Takes in | A newer manifest, epoch batches and revocation lists. A quorum signed each of them, and each is verified on arrival. A device that holds the group through a grant takes a list only after the manifest is stored. |
| Refuses, both ways | Data, streams, group secrets, grants, member pins, capability checks and inbound group sessions. |
| Gets no answer | A member that was removed, is on the revocation list, or is revoked on the device it asks. |

- A device it asks cannot tell that its manifest is expired. Data which that device sends before the renewal is stored can be reported there as delivered, and the member drops it.
- Once the renewal is stored, the same pool works fully, and a rotated group key follows from a root.
- The member has to reach one root or mesh member that has the renewal. After a root change only a root can help, because mesh members do not keep the epoch opening the member needs. On Wire v2 it needs to have paired with that device or had a group session with it before; a spoke or observer can also use the edge key until it rotates. A group mailbox on `/v2/relay` moves with each manifest, so over a relay the pairing is what helps.
- When the first try brings nothing, the pool emits one `Audit` event that names the expiry date, so that an app that only receives learns of it.
- Failed rounds are retried after a few seconds, then at growing intervals up to a few minutes, or an hour or more in the low power profile.
- If every device has lapsed, there is no renewal to fetch: a root has to renew first.

A v1 member with an expired manifest does not ask by itself. Its own `sync` brings the renewal only from a member it is not paired with (on Wire v2, one it had a group session with before), because `sync` to a paired member only sends. From a paired root it gets the renewal when the root runs `sync` while the member runs `tendril serve`; otherwise load the signed manifest with `group_ingest_manifest`.

### Unfinished root changes

A root signs one body per `seq`. After it signs an epoch change (a change to the roots, the threshold or the recovery commitment) it signs no other body until a quorum commits a manifest.

| While the change is open | The root that signed it |
|---|---|
| Blocked | Signing any other body for the new epoch, and any manifest for the current epoch: no renewal, no member change. |
| Still works | Existing sessions and the current manifest until it expires, revocation lists and grants, signing the same body again. |

To finish it, collect the remaining signatures for the same body and assemble it before the body's `expires_at`. If the proposal file is lost, print it again on the root that signed it:

```bash
tendril --state-dir ./root-state group v2 pending-proposal <group_id> --out proposal.json
```

Nothing releases the lock early. If the body expires first, the other ways out are a current-epoch manifest signed by enough roots that are not locked, or a `RecoveryAnchor`. A group with two or three roots has at most one root to spare, so give it a `RecoveryAnchor` when you create it: derive the commitment with `tendril group v2 derive-recovery`, put it in the `GenesisAnchor` `recovery_commitment`, and keep the recovery keys offline.
