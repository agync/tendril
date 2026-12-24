---
type: Decision
title: "0007 Multi-root quorum groups and member modes (groups v2)"
description: Weighted multi-root quorum authority, epoch-chained root rotation, topological member modes, quorum-attested edge credentials, and chunked bundle framing for Tendril groups v2.
status: stable
tags: [adr, groups, quorum, mesh, security, wire]
---

# 0007 Multi-root quorum groups and member modes (groups v2)

> **Status: Accepted.** Normative specification in `spec/groups-v2.md`. Wire v1 (`spec/wire-v1.md`), Wire v2 (`spec/wire-v2.md`), and `spec/groups-v1.md` remain frozen and compatible.

## Context

`spec/groups-v1.md` defines small peer mesh groups of up to 32 devices anchored to a single immutable `root_signing_pub`. That model fits personal small-device meshes, but creates five structural barriers for high-availability device groups and controller-backed compute clusters:

1. **Single-root fragility and rotation lock-in.** `group_id` derives directly from one `root_signing_pub`, and ruling R3 makes that root permanent. Rotating or retiring a compromised or decommissioned root key closes the group permanently across all members.
2. **Unilateral authority (`1-of-1`).** Co-admins act via delegated `admin_grant`s issued by the single founding root and may sign manifests independently. Neither root decisions nor `0x0B` rendezvous rotations require multi-party agreement, and a single-root CRL is a single point of failure.
3. **Flat connectivity model.** Every group member participates in the same lazy full-mesh dial/listen model up to `MAX_GROUP_MEMBERS = 32` and `32 KiB` per manifest. Large fleets, hub-and-spoke edge workers, and read-only observers cannot opt out of sibling dials or scale cleanly past 32 devices.
4. **Post-quantum multi-signature size.** A hybrid `Ed25519 || ML-DSA-65` signature is `3,373` bytes (`~4.5 KiB` base64url) and a public key is `1,984` bytes (`~2.6 KiB` base64url). Multi-signature manifests quickly exceed v1's `32,768`-byte single-frame `0x0A` cap and `65,499`-byte Wire v2 `0x09 PADDED` payload ceiling.
5. **Avoiding shared private CA keys.** Multi-controller clusters implemented outside Tendril often replicate a single fleet CA private key across controllers and gateways so any leader can sign X.509 certificates. Compromising one disk compromises the entire CA and requires disruptive fleet-wide CA rotation ceremonies.

At the same time, [ADR 0001](0001-one-core-hostile-paths.md) and [ADR 0002](0002-v1-protocol-profile-and-sans-io-core.md) require `tendril-core` to remain a lean, Sans-I/O trust boundary with zero consensus engine, zero classical cryptographic downgrade ([ADR 0004](0004-hybrid-post-quantum-v1.md)), and higher-layer sync ownership kept above Tendril ([Layering CRDT, sync, and group engines](../usage/layering-sync-engines.md)).

## Decision

Define **`groups-v2`** as an additive, opt-in group profile (`v: 2`) in `spec/groups-v2.md` combining seven orthogonal primitives while keeping consensus, application RPCs, and bulk data planes above Tendril.

```mermaid
flowchart TB
  GEN["GenesisAnchor (salt, threshold, initial_roots, optional recovery) -> 20 B group_id"]
  EC["EpochBatch Chain (root_epoch + 1, dual-quorum old AND new)"]
  MAN["GroupManifestV2 (same root_epoch, >= threshold root weight, rv_seq + hashes)"]
  EQ["Durable Pre-Sign Equivocation Guard (last_signed_seq + pending_epoch_opening)"]
  RV["0x0B Rendezvous (root/mesh) + 0x0F Edge Bootstrap (spoke/observer/operator)"]
  MODES["Topological Member Modes: root | mesh | spoke | observer | operator"]
  QG["QuorumGrant (v2, surviving-quorum) + QuorumRevocationList (v2, epoch-matched)"]
  WIRE["0x0E GROUP_BUNDLE chunked transport (<= 512 KiB)"]

  GEN --> EC --> MAN
  EQ --> MAN
  MAN --> RV
  MAN --> MODES
  MAN --> QG
  MAN --> WIRE
```

### 1. Genesis-anchored `group_id` and TUF-style `root_epoch` chain

- **`GenesisAnchor` and `group_id`:** `group_id` keeps the exact 20-byte ASCII shape (`"grp_" || hex_lower(genesis_hash[0..8])`) for compatibility with `0x0B`, relay mailboxes, and `<group_id>/...` capabilities, while pinning the full 32-byte `genesis_hash` internally in `GroupBook` and in every `QuorumGrant` and `QuorumRevocationList`. Including a 16-byte random `salt`, initial threshold, and sorted root key hashes allows one controller identity set to anchor multiple independent groups and decouples group identity from any individual root key.
- **Strict `+1` epoch transitions (borrowing TUF `root.json`):** Changes to the root set, weights, threshold, or recovery commitment increment `root_epoch` by exactly `1` and link via `prev_epoch_hash` to the manifest that opened the prior epoch. Transitions require **dual-quorum approval** (`weight >= old_threshold` from `old_roots` **and** `weight >= new_threshold` from `new_roots`; an unchanged root signs once and counts toward both).
- **Onboarding and offline catch-up without expiry deadlock:** First-contact onboarding past `seq == 1` always walks an `EpochBatch` from `seq == 1` (`GenesisAnchor`) or an explicit out-of-band epoch checkpoint pin up to the live tip, preventing unilateral `1-of-n` TOFU hijacks and keeping `root_signing_pubs` omitted on routine same-epoch manifests. Intermediate epoch-opening links skip wall-clock `expires_at` checks inside staged `EpochBatch` catch-up (enforcing cryptographic linkage and monotonic `seq`/`ts`), and `GroupBook` commits atomically only once a verified unexpired `tip` arrives.
- **Optional break-glass recovery (borrowing Tailscale `tka`):** `GenesisAnchor` may commit to an offline `RecoveryAnchor` (`recovery_commitment`) that can reset `roots` via `root_epoch + 1` if quorum is permanently lost, co-signed by the new live roots.

### 2. Weighted strict-majority quorum (`2 * threshold > total_votes`)

- Each root entry carries an explicit integer `votes` weight (`1 <= votes <= 100`, defaulting to `1`). All roots together satisfy `1 <= u32(threshold) <= sum(all_votes)` and `2 * u32(threshold) > sum(all_votes)`.
- Strict majority prevents honest network partitions from signing conflicting manifests at the same `seq` and naturally supports `1-of-1` single-node bootstrap (`2 * 1 > 1`) growing smoothly into `2-of-3` or `3-of-5` HA without re-pairing members, as well as asymmetric cold-backup weights.
- Each root holds only its own signing key; there is no shared CA private key anywhere in the fleet. Evicting a compromised root requires one quorum-signed `root_epoch + 1` manifest.

### 3. Concatenated hybrid PQ multi-signatures with extensible `sig_scheme`

- `groups-v2` keeps Tendril's audited `Ed25519 || ML-DSA-65` primitive (`3,373` bytes per signature), appending one `{device_id, sig}` entry per signing root. Roots are pinned in `GroupBook` per epoch so routine same-epoch manifests omit `1,984`-byte `root_signing_pubs` and carry `sigs` only.
- Verifiers check structural bounds, quorum weights, and **all** Ed25519 halves first (pinned prior roots ahead of new roots) before running any ML-DSA-65 lattice verification.
- The manifest carries `sig_scheme` (`"hybrid-ed25519-mldsa65-v1"`) so future NIST-standardized threshold ML-DSA schemes (see the NIST IR 8214C call for threshold schemes) can be added as an explicit v2/v3 variant without redesigning the epoch state machine.

### 4. Sans-I/O co-signing and durable pre-sign equivocation guard

- `tendril-core` runs no Raft, Paxos, or BFT protocol. Instead it exposes deterministic Sans-I/O primitives: `build_unsigned_v2`, read-only `GroupBook::validate_manifest_proposal` (returning `ProposalValidation` with `clamped`, `overlap_new_weight_needed`, and `critical_overlap_roots`), `GroupBook::prepare_manifest_share` (taking `pre_signed_new_shares`), `PreparedShare::sign`, `verify_manifest_share`, and `assemble_quorum_manifest`. Applications serialize proposals through Raft, CRDTs, or operator workflow, collect `k` shares, and distribute the assembled manifest.
- Borrowing CometBFT's `priv_validator_state`, `GroupBook` tracks both `(last_signed_seq, last_signed_hash)` and `pending_epoch_opening: Option<(root_epoch, seq, hash)>`, which `tendril-runtime`'s `StateStore` persists and `fsync`s **before** `PreparedShare::sign` runs, blocking same-`seq`, cross-`seq`, and cross-epoch double-signing across crashes or proposer failovers until the epoch opens or a quorum-verified same-epoch update proves the pending epoch never reached quorum. To prevent a stalled epoch-opening proposal from deadlocking `old_roots`, non-recovery `root_epoch + 1` transitions sign strictly new roots first (`new_roots \ old_roots`, which never lock `pending_epoch_opening` and require an out-of-band `pinned_genesis_hash` reservation when `local_manifest == None && root_epoch > 1`), and `old_roots` verify `pre_signed_new_shares` meeting the overlap-safe minimum weight BEFORE mutating or locking either guard.

### 5. Quorum-committed rendezvous (`0x0B` / `0x0F`) and immutable `device_id` keys

- When `min_wire_version == 2`, `GroupManifestV2` carries monotonic `rv_seq >= 1` plus `rendezvous_key_hash` and `edge_bootstrap_hash`. Both hashes omit `seq` so non-revoking member updates keep `rv_seq` unchanged and existing `0x0B`/`0x0F` keys rebind cleanly, while any member/root removal or `root`/`mesh` -> `spoke`/`observer` demotion MUST increment `rv_seq` and rotate both secrets. Roots MAY also voluntarily increment `rv_seq` without growing `revoked_members` (recommended after high-risk `QuorumGrant` CRL revocations or on a periodic rotation schedule).
- `0x0B GROUP_RENDEZVOUS` (`group_rendezvous_key`) is restricted strictly to inline `root` and `mesh` members. Un-membered and edge peers (`spoke`, `observer`, un-rostered `operator`) receive `0x0F GROUP_EDGE_BOOTSTRAP` (`edge_bootstrap`, derived with `salt = genesis_hash` and bound to `rv_seq` rather than `seq`), preventing compromised edge devices from deriving `root`/`mesh` `group_mailbox` or `pair_bootstrap` secrets and surviving routine `seq` bumps. Active `root`s withhold `0x0F` from `operator`s holding an `Active` ordinary `Roster` entry with that `root` (which dial via ordinary `Roster.reconnect_secret` / `Roster.mailbox_secret` and per-group cached `V2PeerSecrets`).
- Within a group, a `device_id` permanently binds to one `(static_pub, signing_pub_hash, relay_pub)` tuple; key rotation assigns a fresh `device_id` and permanently revokes the old `device_id`.

### 6. Topological member modes and quorum-attested edge credentials

Domain roles (such as gateway, worker, or storage node) belong in `member.caps`, never in core. `tendril-core` enforces five connectivity modes (`operator` is `QuorumGrant`-only):

| Mode | In `roots` | Dial / accept peer scope | Carrier | Primary use case |
|---|---|---|---|---|
| `root` | Yes | All active `root`, `mesh`, `spoke`, `observer`, `operator` peers | Inline `members[]` | Quorum controllers, personal anchor devices |
| `mesh` | No | Active `root` and `mesh` peers (+ routed `spoke` / `observer` / `operator` inbound) | Inline `members[]` | Peers needing direct lateral links |
| `spoke` | No | Active `root` peers (+ explicit `mesh` hubs); inbound `root` dials only for inline `spoke`s (`QuorumGrant` `spoke`s dial outbound only) | Inline or `QuorumGrant` | Edge workers, IoT devices, large fleets |
| `observer` | No | Pull from active `root` / `mesh` hubs; no inbound listener | Inline or `QuorumGrant` | Browsers (WASM), dashboards, read-only clients |
| `operator` | No | Ephemeral client dial outbound to `root` / `mesh`; no inbound listener | `QuorumGrant` only | Short-lived admin CLI / API operator clients |

To scale beyond inline manifest size and avoid polluting monotonic `revoked_members` with ephemeral clients, `groups-v2` adds:

- **`QuorumGrant` (`v: 2`):** Quorum-signed credential binding `genesis_hash`, `subject`, mandatory `subject_static_pub`, mode (`spoke`, `observer`, `operator`), and group-scoped capabilities (`<= 30 days`), strictly mutually exclusive with inline `members[]`. Signers listed in `active_crl.revoked_devices` are excluded on both current-epoch and prior-epoch checks. Prior-epoch grants (`1 <= grant.root_epoch < local_manifest.root_epoch`) remain valid across one or more routine root rotations until `grant.not_after` whenever surviving active CRL-clean cryptographically verified signers (`verified_signers`) in `local_manifest.roots` still meet `local_manifest.threshold`, cutting off immediately on quorum-breaking rotations. Replacing a still live-valid stored or session grant enforces monotonic `(root_epoch, not_before)` (`GroupSeqRollback` on stale replay) while expired or CRL-revoked grants are replaced unconditionally.
- **`QuorumRevocationList` (`v: 2`):** Quorum-signed monotonic revocation list bound to `genesis_hash` and strictly matching `local_manifest.root_epoch` on ingest (no stale-epoch CRL grace). Once verified, `active_crl` persists locally across `root_epoch` transitions until replaced by a newer `local_epoch` CRL without being gossiped to newer-epoch peers, and controllers SHOULD immediately co-sign a `(root_epoch + 1, seq = 1)` carry-forward CRL on epoch transition when `active_crl` is non-empty so newly onboarded hubs enforce prior revocations. Single-root `RevocationList` (`v: 1`) never applies to v2 groups.
- **Endpoint-bounded Wire v2 edge cache:** Responders cap `QuorumGrant`-authenticated edge `V2PeerSecrets` at `MAX_EDGE_PEERS_TOTAL = 1024` across the endpoint (LRU/expiry eviction) to bound constant-time `msg1` HMAC work.

### 7. Dedicated `0x0E GROUP_BUNDLE` transport and high-throughput seam

- `0x0A GROUP_MANIFEST` remains strictly v1 (`v == 1`). All v2 manifests, `EpochBatch` catch-up payloads, `QuorumRevocationList`s, mid-session `QuorumGrant` refreshes, and `GroupSyncSummary` notices travel exclusively via `0x0E GROUP_BUNDLE` (wrapped inside `0x09 PADDED` on Wire v2) up to `512 KiB` across `65,486`-byte chunks, strictly ordered, mode-gated, and bounded to one in-flight bundle per session.
- `SessionHello` adds optional `group_v2`, `groups_v2`, and `quorum_grant` fields (omitted on ordinary non-group sessions so frozen v1 peers using `deny_unknown_fields` remain unaffected), while leaving `SessionHello.groups` (`v1`) and `HostHello` untouched.
- For Rust embedders running HTTP/2, gRPC (`tonic`), or Raft RPCs over Tendril links, `tendril-runtime` layers `TendrilStream` (`AsyncRead + AsyncWrite`) over `0x01 DATA` frames and exposes `GroupPoolV2::verified_member_pins()` plus its `watch::Receiver` pin-change notification channel (`subscribe_member_pins()`) so out-of-band bulk/fabric data planes stay synchronized with Tendril's quorum pins.
- Operator, tooling, and cross-language surfaces expose the same core without duplicating protocol logic: `tendril group v2` CLI subcommands and `tendril-conformance-peer` hooks, 28 `tendril_group_v2_*` C ABI exports (`TendrilGroupV2`), thin Go/Python/Node/Swift/Kotlin bindings, and strictly `observer`-only browser WASM (`TendrilWebGroupV2Observer` over `WasmGroupBook`, with `groupV2OptIn` default-off on ordinary sessions).

## Alternatives Considered and Rejected

| Alternative | Reason rejected |
|---|---|
| **Extend `groups-v1` with multiple `admin_grant`s** | Still leaves a single immutable founding root (`R3`), unilateral `1-of-1` manifest updates, and a single-root CRL single point of failure. |
| **Shared fleet X.509 CA replicated across controllers** | Compromising any single controller/gateway disk exposes the CA private key and allows forging arbitrary node/operator certificates until a complex multi-phase CA rotation runs. |
| **FROST (`Ed25519`) or interactive threshold `ML-DSA-65`** | Pure Ed25519 violates mandatory post-quantum v1/v2 guarantees ([ADR 0004](0004-hybrid-post-quantum-v1.md)); interactive DKG breaks cold offline roots; NIST threshold ML-DSA standardization (NIST IR 8214C call) has not yet produced a finalized standard or audited production crates. |
| **Embed Raft or HotStuff inside `tendril-core`** | Violates Sans-I/O core boundaries ([ADR 0002](0002-v1-protocol-profile-and-sans-io-core.md)) and duplicates consensus engines already run by host applications. |
| **MLS / decentralized CGKA (`BeeKEM`) in core** | Tendril intentionally uses independent pairwise `Noise_XXhfs` links rather than a shared group content key; application-level CRDT/group encryption belongs above Tendril. |

## Consequences, Performance Budget, and Explicit Limits

### Byte size and verification CPU budget

Measured from `1,984`-byte hybrid public keys (`2,646` B b64url) and `3,373`-byte signatures (`4,498` B b64url), assuming ~470 bytes per `GroupMemberV2` entry (two hints, four caps):

| Quorum (`k-of-n`) | `sigs` size | Same-epoch + 32 members | Same-epoch + 128 members | Full epoch swap (`2k` sigs + `n` pubkeys, 32 members) | Single `0x0E` chunk (`<= 65,486 B`) | `0x0E` bundle (`<= 512 KiB`) |
|---|---|---|---|---|---|---|
| `1-of-1` | `4.5 KiB` | `~20 KiB` | `~65 KiB` | `~27 KiB` | Yes (<=32m) | Yes |
| `2-of-3` | `9.0 KiB` | `~25 KiB` | `~70 KiB` | `~42 KiB` | Yes (<=32m) | Yes |
| `3-of-5` | `13.5 KiB` | `~29 KiB` | `~74 KiB` | `~57 KiB` | Yes (<=32m) | Yes |
| `4-of-7` | `18.0 KiB` | `~34 KiB` | `~79 KiB` | `~71 KiB` | Same-epoch <=32m | Yes |
| `5-of-9` | `22.5 KiB` | `~38 KiB` | `~83 KiB` | `~86 KiB` | Same-epoch <=32m | Yes |

- **Control-plane verification cost:** Signature verification runs only on manifest/CRL ingest and session-start/`0x0E` `QuorumGrant` checks, never on per-frame `authorize_group_v2` calls. Checking quorum weights first and verifying all Ed25519 halves before any ML-DSA-65 check rejects forged manifests in microseconds; `MAX_GROUP_V2_ROOTS = 9` bounds worst-case epoch transitions to 18 hybrid signature checks.

### Explicit limits and operational tradeoffs

- **Permanent quorum loss or unavailable mandatory overlap roots freeze the group.** Losing more than `total_votes - threshold` root weight prevents new manifests and lets live manifests expire (`<= 90 days`), failing closed unless `GenesisAnchor` configured a `RecoveryAnchor`. Likewise, when `required_pre_signed_new_weight` clamps (for example on a pure shrink), if an overlap root required for `new_threshold` is unavailable either **before** the ceremony starts or **mid-ceremony** after other `old_roots` already `fsync`'d `pending_epoch_opening` for an uncompleted `root_epoch + 1` transition, `validate_manifest_proposal` reports `clamped`, `overlap_new_weight_needed`, and `critical_overlap_roots` so operators verify reachability before any `old_root` locks, and `RecoveryAnchor` is the break-glass escape. Invoking `RecoveryAnchor` while a stalled non-recovery `root_epoch + 1` transition can still complete (both old and new quorums reachable) produces two distinct valid `root_epoch + 1` branches (`GroupManifestFork` across nodes that ingested different branches), so `RecoveryAnchor` is strictly break-glass when quorum is genuinely unreachable.
- **An unfinished epoch change locks the old roots that signed it.** Until a quorum commits, such a root signs no other body for the new epoch and none for the current one, so it cannot renew or change the group. The lock never expires and has no abort: releasing it would let one root sign two versions of an epoch. The root keeps the signed body (`tendril group v2 pending-proposal` prints it) so that a lost file can be finished. Groups with two or three roots SHOULD commit a `RecoveryAnchor` when they are created, because they have at most one root to spare.
- **Root epoch history retention and `MAX_CATCHUP_EPOCHS = 128`.** `root` nodes retain epoch-opening manifests from `root_epoch == 1` so peers can walk the `EpochBatch` chain from genesis in bounded `<= 512 KiB` batches up to `MAX_CATCHUP_EPOCHS = 128`. Groups past 128 root epochs require an out-of-band epoch checkpoint pin for new onboarding; a known node more than 128 epochs behind recovers via `forget` (keeping durable R12 signing guards) followed by out-of-band checkpoint re-pin and `EpochBatch` onboarding.
- **`groups.json` compatibility.** Pure-v1 stores remain downgrade-compatible (`skip_serializing_if` omits empty `groups_v2`, `pinned_genesis_hashes`, and `signing_guards_v2` maps). Once any v2 group, genesis pin, or R12 signing guard is persisted, the file is one-way against older v1 binaries (`deny_unknown_fields`). While an epoch change is open the guard also holds the pending body, so an older version cannot load `groups.json` at all (v1 groups included); it loads again once that change commits.
- **No consensus in core.** If an external coordinator violates its sequencing and signs conflicting `seq` proposals despite the durable pre-sign guard (e.g. intentional disk rollback), `GroupManifestFork` freezes honest nodes until resolved at a higher `seq` (or epoch recovery).
- **Eventual revocation, lapsed `0x0F` custody, and Wire v2 discovery DoS.** Like `groups-v1`, a revoked peer can communicate with siblings that have not yet ingested the newer manifest or `QuorumRevocationList`, and any holder of the current `0x0B` key (`root`/`mesh` only) can temporarily displace another `root`/`mesh` member's `/v2/relay` discovery registration (availability only, never impersonation). Active `root` and routed `mesh` hubs register `group_edge_mailbox` (`0x0F`) on a separate independent `/v2/relay` control WebSocket (and bind a separate independent `iroh://v2` `P2pV2Listener` when `iroh://v2` hints are configured, per `spec/groups-v1.md` Section 8.2 and `spec/wire-v2.md` Section 7) alongside `group_mailbox` (`0x0B`, per `spec/relay-v2.md` Section 4.1) so relays cannot correlate sibling and edge mailboxes. Because `QuorumRevocationList` ingest and grant expiry do not rotate `rv_seq` automatically, a CRL-revoked or expired un-rostered `QuorumGrant` holder that received `0x0F` retains `edge_bootstrap` until roots rotate `rv_seq` (via member revocation/demotion or voluntary `rv_seq` rotation without growing `revoked_members`): during that window it can pass Wire v2 `msg1` HMAC checks to elicit hub `msg2`/`HostHello` (identity/liveness probing; `msg3` still fails closed on expiry or `active_crl`, never permitting session establishment or impersonation) and temporarily displace `group_edge_mailbox` on `/v2/relay` (availability DoS only; `root`/`mesh` `group_mailbox` is unaffected). `operator`s holding an `Active` ordinary `Roster` entry with a given `root` do not receive `0x0F` from that `root`.
- **Quorum-breaking rotations invalidate prior `QuorumGrant`s (and strand offline un-rostered edges).** Routine root rotations that preserve at least `local_manifest.threshold` among a grant's cryptographically verified signers keep prior-epoch grants valid until `grant.not_after` (`<= 30 days`). A quorum-breaking rotation that evicts, demotes, or rebalances enough signers to drop surviving weight below `local_manifest.threshold` invalidates those grants immediately (requiring re-issuance, and out-of-band re-onboarding for offline un-rostered edges because they never listen). Note that a minority-signed grant draft from an older epoch becomes verifiable if its signers later hold quorum on their own; this is bounded to a `<= 30 day` validity window (`not_after - not_before`, with no `issued_at` check against post-dating) and remains CRL-revocable, and roots only sign grants they intend to authorize.
- **Bulk/tensor data planes and external API HTTPS stay out of core.** High-throughput multi-GB blob copies, NIC-pinned tensor tunnels, and public X.509 HTTPS listeners remain application-layer transports, synchronized with `GroupBook::verified_member_pins_v2` / `GroupPoolV2::verified_member_pins()` and `subscribe_member_pins()`.
- **Browser WASM stays `observer`-only.** Browser endpoints cannot listen, send, sign, or administer groups; `TendrilWebGroupV2Observer` verifies manifests, `EpochBatch` chains, `QuorumRevocationList`s, and `observer` `QuorumGrant`s over app-supplied WebSocket sessions (`groupV2OptIn` defaults to `false` on ordinary sessions).
