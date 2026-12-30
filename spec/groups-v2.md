# Tendril Multi-Root Quorum Groups Specification v2

Status: **Normative (v2)**

Conventions follow `spec/wire-v1.md`, `spec/wire-v2.md`, `spec/grants-v1.md`, and `spec/groups-v1.md`. All integers on the wire are big-endian (`be`). `b64url` means unpadded URL-safe base64 (RFC 4648 Section 5). `hex_lower` means lowercase hexadecimal. Key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `MAY` follow RFC 2119.

A v2 group extends Tendril groups with weighted multi-root quorum governance, epoch-chained root rotation, topological member modes (`root`, `mesh`, `spoke`, `observer`, `operator`), quorum-signed edge credentials (`QuorumGrant` and `QuorumRevocationList`), and chunked bundle transport (`0x0E GROUP_BUNDLE`) plus edge secret delivery (`0x0F GROUP_EDGE_BOOTSTRAP`). Every link remains an independent pairwise `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` session; relays stay stateless and learn nothing about groups.

`tendril-core` is Sans-I/O and consensus-agnostic. It never runs Raft, Paxos, or BFT consensus, never performs network or disk I/O, and never auto-ingests received frames. Embedders orchestrate proposal ordering, share collection, and durable store locking above `tendril-core` and pass frames explicitly to `GroupBook`.

---

## 1. Limits, Bounds, and Performance Contract

| Constant | Value | Rule |
|---|---|---|
| `MAX_GROUP_V2_ROOTS` | `9` | Active entries in `roots` and `recovery_roots` |
| `MAX_ROOT_WEIGHT` | `100` | Maximum `votes` weight per root (`>= 1`) |
| `MAX_SIGS_PER_MANIFEST` | `18` | Maximum entries in `sigs` (up to 9 old + 9 disjoint new roots on non-recovery transition; up to 9 on same-epoch or recovery) |
| `MAX_GROUP_V2_MEMBERS` | `256` | Active inline entries in `members` (`root` and `mesh` MUST be inline; `spoke` and `observer` MAY use `QuorumGrant` instead; `operator` is `QuorumGrant`-only) |
| `MAX_GROUP_V2_REVOKED` | `1024` | Entries in `revoked_members` |
| `MAX_MEMBER_ENDPOINTS` | `8` | Endpoint hints per member, each `<= 256` characters |
| `MAX_MEMBER_CAPS` | `16` | Capability strings per member or `QuorumGrant` |
| `MAX_GROUP_V2_MANIFEST_LEN` | `262_144` | Maximum compact UTF-8 JSON length of `GroupManifestV2` (`256 KiB`) |
| `MAX_QUORUM_GRANT_LEN` | `49_152` | Maximum compact UTF-8 JSON length of `QuorumGrant` (`48 KiB`) |
| `MAX_QUORUM_CRL_LEN` | `262_144` | Maximum compact UTF-8 JSON length of `QuorumRevocationList` (`256 KiB`) |
| `MAX_GROUP_SYNC_SUMMARY_LEN` | `256` | Maximum compact UTF-8 JSON length of `GroupSyncSummary` (`0x0E kind = 0x05`) |
| `MAX_GROUP_V2_BUNDLE_LEN` | `524_288` | Maximum reassembled `0x0E GROUP_BUNDLE` payload length (`512 KiB`) |
| `MAX_BUNDLE_CHUNK_PAYLOAD` | `65_486` | Maximum chunk bytes inside one `0x0E` frame (`65503 - 4 (0x09) - 13 (0x0E header)`) |
| `MAX_BUNDLE_CHUNKS` | `32` | Maximum chunks in one `0x0E` bundle |
| `MIN_NON_FINAL_CHUNK_LEN` | `1024` | Minimum `chunk_bytes` length when `chunk_idx + 1 < total_chunks` |
| `MAX_INFLIGHT_BUNDLES_PER_SESSION` | `1` | Concurrent incomplete `0x0E` bundles buffered per session |
| `BUNDLE_REASSEMBLY_TIMEOUT` | `10 s` | Maximum elapsed wall time between first and final chunk of one `0x0E` bundle |
| `MAX_BUNDLE_COMPLETIONS_PER_10S` | `4` | Maximum completed `0x0E` bundles accepted per session in any 10 s window |
| `MAX_EPOCH_BATCH_LEN` | `16` | Maximum epoch-opening manifests in one `EpochBatch` (`0x02`) bundle |
| `MAX_PENDING_CATCHUPS` | `8` | Maximum concurrent incomplete staged `EpochBatch` catch-ups endpoint-wide (`<= 1` per peer session) |
| `MAX_CATCHUP_EPOCHS` | `128` | Maximum epochs a single staged `EpochBatch` catch-up may span before failing closed (`CATCHUP_TIMEOUT = 60 s` per-page stall timeout refreshed upon each verified intermediate page) |
| `MAX_GROUP_V2_SEQ` | `2^53 - 1` | Largest `seq`, `root_epoch`, or `rv_seq` in a manifest, `0x0B`/`0x0F` frame, CRL, or `SessionHello.groups_v2` entry |
| `MAX_GROUP_V2_SEQ_JUMP` | `65_536` | Largest `seq - local_seq` accepted for direct same-epoch ingest (exempted for `EpochBatch.tip` and across `EpochBatch` transitions) |
| `MAX_MANIFEST_VALIDITY` | `90 days` | Maximum `expires_at - ts` on any `GroupManifestV2` |
| `MAX_QUORUM_GRANT_VALIDITY` | `30 days` | Maximum `not_after - not_before` on any `QuorumGrant` |
| `MAX_QUORUM_CRL_DEVICES` | `2048` | Entries in `QuorumRevocationList.revoked_devices` |
| `MAX_QUORUM_CRL_NONCES` | `4096` | Entries in `QuorumRevocationList.revoked_nonces` |
| `MAX_EDGE_PEERS_TOTAL` | `1024` | Endpoint-wide LRU/expiry bound on cached `QuorumGrant`-authenticated `spoke`/`observer`/`operator` `V2PeerSecrets` across all local v2 groups |
| `MAX_LOCAL_GROUPS` | `16` | Shared ceiling across v1 and v2 active local groups per endpoint (including `QuorumGrant`-backed edge memberships) |
| `MAX_STORED_GROUPS` | `64` | Shared ceiling across v1 and v2 stored group records |
| `MAX_GROUPS_PER_SIGNER` | `4` | Shared first-contact pin quota per paired sender (`groups-v1.md` Section 1) |

`MAX_GROUP_V2_MANIFEST_LEN` is authoritative: maximally padded `GroupMemberV2` entries (eight 256-character endpoint hints and 16 capabilities each) together with `18` hybrid signatures exceed `256 KiB` before `256` members, whereas realistic member entries (~470 bytes each) fit `256` members plus `5-of-9` signatures comfortably inside `256 KiB`. Similarly, `EpochBatch` length is bounded by `MAX_GROUP_V2_BUNDLE_LEN` (`512 KiB`), so senders paginate smaller batches when manifests are large.

### 1.1 Performance and CPU/Bandwidth Rules

1. **Weight checks and two-pass Ed25519-before-ML-DSA-65 verification:** For `GroupManifestV2`, `QuorumGrant`, `QuorumRevocationList`, and `GroupRecoveryV2`, verifiers MUST validate structure, bounds, timestamps, hash bindings, and eligible signer weight totals **before** verifying any signature (`GroupQuorumInsufficient`). Only once weight thresholds hold MUST the verifier run **Pass 1** (verify all 64-byte Ed25519 signature halves, checking already-pinned prior roots before newly introduced roots) and then **Pass 2** (verify all ML-DSA-65 halves), failing closed immediately on the first mismatch (`InvalidSignature`).
2. **Pin `root_signing_pubs` across same-epoch manifests:** `root_signing_pubs` (`~2.6 KiB` per root) MUST be omitted on non-genesis same-epoch manifests and for unchanged roots on transitions, keeping routine manifests minimal.
3. **Zero-crypto hot path:** `authorize_group_v2`, `verified_member_pins`, and per-frame `0x01`/`0x0B`/`0x0E`/`0x0F` writer checks operate purely on the verified in-memory `GroupBook` manifest, cached `QuorumRevocationList` state, and session-established `QuorumGrant` state; they MUST NOT re-verify hybrid signatures per packet.
4. **Rendezvous reuse across additions:** Adding or updating non-demoted members without any removal may keep `rv_seq`, `rendezvous_key_hash`, and `edge_bootstrap_hash` unchanged, so existing `root`/`mesh` peers automatically rebind held `0x0B` secrets to `new.seq` and edge peers keep using held `0x0F` secrets (`rv_seq`) with zero round-trips.
5. **Bounded `msg1` constant-time scan:** Capping edge `V2PeerSecrets` globally at `MAX_EDGE_PEERS_TOTAL = 1024` bounds Wire v2 constant-time `msg1` HMAC work across large edge fleets. Implementations SHOULD precompute SHA-256 `ipad`/`opad` midstates for **all** `msg1` candidate secrets (inline member `V2PeerSecrets`, `pair_bootstrap`, `edge_bootstrap`, `MAX_EDGE_PEERS_TOTAL` edge cache entries, and `Active` v1-CRL-clean ordinary persisted `Roster` `reconnect_secret`s with `min_wire_version <= 2`), halving compression blocks across the constant-time scan, and MAY isolate dedicated per-group listeners.

---

## 2. Identifiers, Genesis, and Recovery Commitments

### 2.1 `GenesisAnchor` and `group_id`

Every v2 group is permanently anchored by an immutable `GenesisAnchor`:

```jsonc
GenesisAnchor = {
  "v": 2,
  "salt": string,                     // b64url 16 random bytes (CSPRNG)
  "threshold": uint16,                // 1 <= u32(threshold) <= sum_u32(votes) && 2 * u32(threshold) > sum_u32(votes)
  "initial_roots": [
    {
      "device_id": string,            // "dev_" || hex_lower(SHA-256(static_pub)[0..8])
      "signing_pub_hash": string,     // b64url 32 bytes SHA-256(1984-byte hybrid signing key)
      "votes": uint16                 // 1..=MAX_ROOT_WEIGHT
    }
  ],                                  // strictly sorted ascending by device_id, unique signing_pub_hash; 1..=9 entries
  "recovery_commitment"?: string      // b64url 32 bytes; omitted when break-glass recovery disabled
}
```

Derivation:

```text
genesis_hash = SHA-256("tendril-group-v2-genesis\0" (25 B) || UTF-8(RFC8785_JCS(GenesisAnchor)))
group_id     = "grp_" || hex_lower(genesis_hash[0..8])
```

- `group_id` is exactly 20 ASCII characters (`grp_` + 16 lowercase hex characters), wire-compatible with `0x0B`/`0x0F` frames, relay mailboxes, and `<group_id>/...` capability prefixes.
- `GroupBook` MUST store and enforce the full 32-byte `genesis_hash` (in `b64url` as `manifest.genesis_hash`) as the immutable cryptographic root of trust; 64-bit `group_id` alone MUST NOT be treated as collision-resistant against targeted genesis preimages.
- One key set can anchor multiple distinct groups by using fresh 16-byte `salt` values.

### 2.2 Optional Break-Glass `RecoveryAnchor`

If enabled, `recovery_commitment` commits to an independent offline `RecoveryAnchor` (typically cold hardware or geographically separated keys distinct from hot controllers):

```jsonc
RecoveryAnchor = {
  "v": 2,
  "salt": string,                     // b64url 16 random bytes
  "threshold": uint16,                // 1 <= u32(threshold) <= sum_u32(votes) && 2 * u32(threshold) > sum_u32(votes)
  "recovery_roots": [
    {
      "device_id": string,            // valid "dev_" || 16 hex_lower identifier
      "signing_pub_hash": string,     // b64url 32 bytes SHA-256(1984-byte hybrid signing key)
      "votes": uint16                 // 1..=MAX_ROOT_WEIGHT
    }
  ]                                   // strictly sorted ascending by device_id, unique signing_pub_hash; 1..=9 entries
}
```

```text
recovery_commitment = b64url(SHA-256("tendril-group-v2-recovery\0" (26 B) || UTF-8(RFC8785_JCS(RecoveryAnchor))))
```

---

## 3. `GroupManifestV2` Schema and Canonical Signing

```jsonc
GroupManifestV2 = {
  "v": 2,
  "group_id": string,                         // 20-char grp_...
  "genesis_hash": string,                     // b64url 32 bytes
  "name": string,                             // 1..=64 printable UTF-8 chars, no control chars
  "seq": uint64,                              // 1..=2^53-1
  "root_epoch": uint64,                       // 1..=2^53-1; starts at 1
  "rv_seq": uint64,                           // 0 when min_wire_version == 1; >= 1 when min_wire_version == 2
  "min_wire_version": 1 | 2,                  // never decreases across seq
  "ts": string,                               // RFC 3339 UTC, whole seconds, "Z"
  "expires_at": string,                       // RFC 3339 UTC, whole seconds, "Z"
  "sig_scheme": "hybrid-ed25519-mldsa65-v1",  // extensible signature suite tag
  "threshold": uint16,                        // 1 <= u32(threshold) <= sum_u32(votes) && 2 * u32(threshold) > sum_u32(votes)
  "roots": [                                  // sorted ascending by device_id, unique; 1..=9 entries
    {
      "device_id": string,
      "votes": uint16                         // 1..=MAX_ROOT_WEIGHT
    }
  ],
  "genesis"?: GenesisAnchor,                  // present iff seq == 1 and root_epoch == 1
  "prev_epoch_hash"?: string,                 // b64url 32 bytes; present iff this manifest opens root_epoch > 1
  "root_signing_pubs"?: {                     // map device_id -> b64url 1984-byte key; omitted when empty
    "<device_id>": string
  },
  "recovery_commitment"?: string,             // b64url 32 bytes
  "recovery"?: GroupRecoveryV2,               // present iff this manifest is a break-glass recovery transition
  "rendezvous_key_hash"?: string,             // b64url 32 bytes; REQUIRED iff min_wire_version == 2, omitted if 1
  "edge_bootstrap_hash"?: string,             // b64url 32 bytes; REQUIRED iff min_wire_version == 2, omitted if 1
  "members": [GroupMemberV2],                 // 1..=256 active inline members
  "revoked_members": [string],                // sorted ascending, unique dev_... ids, permanent, <= 1024
  "sigs": [                                   // strictly sorted ascending by device_id, unique; 1..=18 entries
    {
      "device_id": string,
      "sig": string                           // b64url 3373 bytes Ed25519 || ML-DSA-65
    }
  ]
}

GroupMemberV2 = {
  "device_id": string,                        // "dev_" || hex_lower(SHA-256(static_pub)[0..8])
  "name": string,                             // 1..=64 printable UTF-8 chars, no control chars
  "mode": "root" | "mesh" | "spoke" | "observer",
  "static_pub": string,                       // b64url 32 bytes, valid full-order X25519 key
  "signing_pub_hash": string,                 // b64url 32 bytes SHA-256(1984-byte signing key)
  "relay_pub": string,                        // b64url 32 bytes Ed25519 prefix of signing key
  "endpoints": [string],                      // <= 8 hints, each <= 256 chars
  "caps": [string]                            // <= 16 group-scoped capabilities (R10)
}

GroupRecoveryV2 = {
  "anchor": RecoveryAnchor,                   // MUST hash to the PRIOR epoch's recovery_commitment
  "signing_pubs": {                           // exact keys matching recovery.sigs[*].device_id
    "<device_id>": string
  },
  "sigs": [                                   // strictly sorted ascending by device_id, unique; 1..=9 entries
    {
      "device_id": string,
      "sig": string                           // b64url 3373 bytes over recovery signing input
    }
  ]
}
```

- Unknown fields MUST be rejected (`deny_unknown_fields`) at every object level across `GroupManifestV2`, `GenesisAnchor`, `RecoveryAnchor`, `GroupRecoveryV2`, `EpochBatch`, `QuorumGrant`, `QuorumRevocationList`, and `GroupSyncSummary`.
- Optional fields MUST be omitted when unset (`root_signing_pubs` omitted when empty); explicit JSON `null` for any optional field MUST be rejected at parse time (`InvalidGroupManifest`).
- Endpoint hints follow `is_valid_pairing_endpoint_hint` (`local:` and `unix://` rejected) with `<= 256` bytes per hint.
- Every `device_id` in `roots` MUST appear in `members` with `"mode": "root"`. No member outside `roots` may carry `"mode": "root"`. `"mode": "operator"` is forbidden inside `GroupManifestV2.members` and exists exclusively in `QuorumGrant`.

### 3.1 Canonical Signing Inputs and Epoch Hash

Let `manifest_body` be `GroupManifestV2` with top-level `"sigs"` removed AND, if `"recovery"` is present, with `"sigs"` inside `"recovery"` removed.

```text
manifest_signed_bytes = "tendril-group-v2\0" (17 B) || UTF-8(RFC8785_JCS(manifest_body))
epoch_hash            = SHA-256(manifest_signed_bytes)   // 32 B; referenced by next epoch's prev_epoch_hash
recovery_signed_bytes = "tendril-group-v2-recovery-exec\0" (31 B) || manifest_signed_bytes
```

- Every `{device_id, sig}` in top-level `sigs` signs `manifest_signed_bytes` with its hybrid `Ed25519 || ML-DSA-65` key (ML-DSA-65 context `"tendril-hybrid-v1"`).
- Every `{device_id, sig}` in `recovery.sigs` signs `recovery_signed_bytes`, giving strict domain separation between live-root signatures and break-glass recovery signatures.

### 3.2 Rendezvous Commitments (`rendezvous_key_hash` and `edge_bootstrap_hash`)

```text
rendezvous_key_hash = b64url(SHA-256("tendril-group-v2-rv-id\0" (23 B) || group_id (20 B ASCII) || group_rendezvous_key (32 B)))
edge_bootstrap_hash = b64url(SHA-256("tendril-group-v2-edge-id\0" (25 B) || group_id (20 B ASCII) || edge_bootstrap (32 B)))
```

Both hashes omit `seq` so non-revoking, non-demoting updates keep `rv_seq` unchanged (`new.rv_seq == prev.rv_seq`, identical commitments), while any revocation or privilege demotion increments `rv_seq` and rotates both secrets (`new.rendezvous_key_hash != prev.rendezvous_key_hash` and `new.edge_bootstrap_hash != prev.edge_bootstrap_hash`). Roots MAY also voluntarily increment `rv_seq` and rotate both secrets on any manifest update without growing `revoked_members` (for example after a high-risk `QuorumGrant` CRL revocation or on a periodic rotation cadence).

---

## 4. Normative Rulings

| Id | Ruling |
|---|---|
| R1 | **Version lock and sequence monotonicity.** First ingest of a `group_id` pins `v = 2` and `genesis_hash`. Any `v = 1` manifest for a `v = 2` group (or vice versa) MUST be rejected (`GroupVersionDowngrade`). `seq` is in `1..=2^53-1` and strictly increases on every new manifest (`seq > local_seq`). For direct same-epoch updates (`root_epoch == local_epoch` outside `EpochBatch`), `seq - local_seq <= MAX_GROUP_V2_SEQ_JUMP` (`65_536`); `EpochBatch.tip` and `EpochBatch` transitions are exempt from `MAX_GROUP_V2_SEQ_JUMP`. `seq == local_seq` with identical `manifest_signed_bytes` AND identical `sigs` (and identical `recovery.sigs` when `recovery` is present), while tip is unexpired, is a crypto-free no-op; identical `manifest_signed_bytes` with differing `sigs` (or `recovery.sigs`) verifies signatures before no-op; `seq == local_seq` with different `manifest_signed_bytes` is `GroupManifestFork`; `seq < local_seq` is `GroupSeqRollback`. |
| R2 | **Weighted strict-majority quorum.** Every manifest, `GenesisAnchor`, and `RecoveryAnchor` MUST satisfy `1 <= votes <= MAX_ROOT_WEIGHT`, `1 <= len(roots) <= MAX_GROUP_V2_ROOTS`, `1 <= u32(threshold) <= sum_u32(roots[*].votes)`, and `2 * u32(threshold) > sum_u32(roots[*].votes)`. |
| R3 | **Immutable `device_id` keys.** Within a group, a `device_id` permanently pins one `(static_pub, signing_pub_hash, relay_pub)` tuple. A later manifest MUST NOT change `static_pub`, `signing_pub_hash`, or `relay_pub` for an existing `device_id` (`InvalidGroupManifest`). Rotating any root or member key MUST enroll a fresh `device_id = dev_<H(new_static_pub)[..8]>` and move the retired `device_id` into `revoked_members`. |
| R4 | **Same-epoch updates.** `root_epoch` starts at `1` (with `seq == 1`). When `root_epoch == local_epoch` (`seq > 1`), `threshold`, `roots`, `recovery_commitment`, and root keys MUST remain identical to `local_manifest`; `genesis`, `prev_epoch_hash`, `root_signing_pubs`, and `recovery` MUST be omitted; and `sigs` (`<= 9` entries) MUST carry valid signatures from active `local_roots` whose summed `votes >= threshold`. |
| R5 | **Dual-quorum epoch transitions (`root_epoch == local_epoch + 1`).** Whenever `roots`, `threshold`, or `recovery_commitment` changes (or a recovery executes), `root_epoch` MUST equal `local_epoch + 1` (`GroupEpochMismatch`), `prev_epoch_hash` MUST equal `SHA-256(prior_epoch_opening_signed_bytes)` (`GroupEpochChainInvalid`), `genesis` MUST be omitted, and `root_signing_pubs` MUST contain the 1984-byte key (matching the member's `signing_pub_hash` and `relay_pub`) for **every** root in `new_roots \ old_roots` and MUST omit already-pinned `old_roots` (being omitted entirely when `new_roots ⊆ old_roots`). Absent `recovery`, `sigs` (`<= 18` entries) MUST satisfy `sum(votes in old_roots) >= old_threshold` AND `sum(votes in new_roots) >= new_threshold` (`GroupQuorumInsufficient`). A root in both `old_roots` and `new_roots` signs once and counts its old weight toward `old_threshold` and its new weight toward `new_threshold`. |
| R6 | **Staged readiness and strict `+1` epoch pagination.** Applications SHOULD verify readiness of candidate roots before `root_epoch + 1`. Endpoints offline across multiple rotations catch up strictly via `EpochBatch` (`root_epoch = E+1, E+2, ...`, no skipped epochs). Non-tip `epoch_manifests` in `EpochBatch` bypass wall-clock `expires_at` checks (enforcing `ts >= prev.ts`, `seq > prev.seq`, and `ts < expires_at <= ts + 90d`) and advance a bounded staging cursor only; `GroupBook` commits atomically ONLY when a verified `tip` passes live `now < tip.expires_at` and `ts <= now + 30s`. `root` nodes MUST retain epoch-opening manifests from `root_epoch == 1`. |
| R7 | **Break-glass recovery transitions.** Uses `recovery` at `root_epoch == local_epoch + 1`, verified against the prior epoch's `recovery_commitment` plus new-root quorum; see `R7` details below. |
| R8 | **Exact signer eligibility.** Every entry in `sigs` MUST belong to an eligible signer (`local_roots` for same-epoch; `old_roots ∪ new_roots` for non-recovery transitions; `new_roots` only for `seq == 1` or recovery transitions) and MUST verify strictly. Any invalid or extraneous signature fails the manifest (`InvalidSignature` / `GroupUnauthorized`). |
| R9 | **Removal implies permanent revocation.** `revoked_members` (`<= 1024`, sorted ascending, unique) MUST be a monotonic superset of the prior manifest's `revoked_members`. No revoked `device_id` may appear in `members` or `roots`. Any `device_id` (root or non-root) removed from `members` MUST appear in `revoked_members` (`InvalidGroupManifest`). |
| R10 | **Group-scoped capabilities.** Every `member.caps` and `QuorumGrant.caps` entry MUST parse as `namespace.verb:resource` where `resource == group_id` or starts with `group_id + "/"` with no empty, `.`, `..` segment and no `%` or `\`. `group.admin` MUST NOT appear in `member.caps` or `QuorumGrant.caps` (`InvalidGroupCapabilityScope`). |
| R11 | **Rendezvous rotation, demotion cutoff, and privilege separation.** Governs `rv_seq`, commitment hashes, `0x0B` (inline `root`/`mesh` only), and `0x0F` (edge bootstrap, withheld from `Roster`-paired `operator`s); see `R11` details below. |
| R12 | **Durable pre-sign equivocation guard and new-roots-first precondition.** Tracks `last_signed_seq` and `pending_epoch_opening` with `fsync` before signing and overlap-safe `pre_signed_new_shares`; see `R12` details below. |
| R13 | **Mode constraints.** Only `roots` may have `mode == "root"`. `QuorumGrant` modes are restricted to `"spoke"`, `"observer"`, and `"operator"`. Mode connectivity follows Section 6.1 (`GroupModeDenied`). |
| R14 | **First-contact onboarding and anti-DoS.** Unknown v2 groups never pin from `SessionHello.groups_v2` and enforce pinned genesis, paired-sender quotas, and unpinned-squat eviction; see `R14` details below. |
| R15 | **Anti-downgrade wire floor and `min_wire_version == 1` rules.** `min_wire_version` (`1 | 2`) never decreases (`wire >= local_manifest.min_wire_version`); un-rostered `QuorumGrant` admission requires `min_wire_version == 2`; see `R15` details below. |

### 4.1 Detailed Normative Rules (`R7`, `R11`, `R12`, `R14`, `R15`)

#### `R7` Break-glass recovery transitions

1. A manifest carrying `recovery` MUST set `root_epoch == local_epoch + 1`.
2. Verify `recovery.anchor` against the prior epoch's `local_recovery_commitment` (failing `GroupRecoveryInvalid` if unset).
3. Verify `recovery.signing_pubs` keys match `recovery.anchor.recovery_roots` hashes and verify `recovery.sigs` meets `recovery.anchor.threshold`.
4. Verify top-level `sigs` (`<= 9` entries from `new_roots` only) meets `new.threshold`.
5. Revoke and remove every `old_root` absent from `new_roots` (`old_roots \ new_roots ⊆ manifest.revoked_members`).
6. MUST NOT retain the spent `local_recovery_commitment` (`new.recovery_commitment != local_recovery_commitment` when set).
7. Invoking `RecoveryAnchor` while a stalled non-recovery `E + 1` transition can still complete (both old and new quorums reachable) can produce two distinct valid `E + 1` branches (`GroupManifestFork` across nodes that ingested different branches). `RecoveryAnchor` MUST be used strictly as break-glass when live quorum is genuinely lost or an `E + 1` transition cannot complete.

#### `R11` Rendezvous rotation, demotion cutoff, and privilege separation

1. **Field presence:** When `min_wire_version == 1`, `rv_seq == 0` and both `rendezvous_key_hash` and `edge_bootstrap_hash` MUST be omitted. When `min_wire_version == 2`, `rv_seq >= 1` and both hashes are REQUIRED. Upgrading `1 -> 2` sets `rv_seq >= 1`.
2. **Monotonicity and rotation triggers (`min_wire_version == 2`):**
   - `new.rv_seq < prev.rv_seq` is ALWAYS rejected (`GroupRendezvousMismatch`).
   - `new.rv_seq > prev.rv_seq` is REQUIRED whenever `revoked_members` grew **or** any `prev` member with `mode in {"root", "mesh"}` appears in `new.members` with `mode in {"spoke", "observer"}`.
   - Roots MAY also voluntarily increment `rv_seq` (`new.rv_seq > prev.rv_seq`) without growing `revoked_members` or demoting any member (recommended after high-risk `QuorumGrant` CRL revocations or on a periodic rotation schedule).
   - Whenever `new.rv_seq > prev.rv_seq` (with prior `rv_seq >= 1`), BOTH `rendezvous_key_hash` and `edge_bootstrap_hash` MUST differ from `prev` (`GroupRendezvousMismatch`).
   - Whenever `new.rv_seq == prev.rv_seq`, `revoked_members` and both hashes MUST equal `prev`, and no `root`/`mesh` member may be demoted to `spoke`/`observer`.
3. **`0x0B` delivery and acceptance:** `0x0B` is delivered ONLY to inline `root`/`mesh` members. Both `0x0B` ingest and `install_secrets` require:
   - `now_unix < manifest.expires_at` (`GroupUnauthorized`);
   - neither the sender `root` nor `local_device_id` is in `active_crl.revoked_devices` (`GroupMemberRevoked`);
   - `local_device_id` is an active inline `root` or `mesh` member in `manifest.members`, and the sender is an active `root`;
   - `frame.seq == manifest.seq`;
   - `rendezvous_key_hash(group_id, frame.key) == manifest.rendezvous_key_hash`;
   - `edge_bootstrap_hash(group_id, derive_edge_bootstrap(frame.key, genesis_hash)) == manifest.edge_bootstrap_hash`.
   - Non-revoking updates with `rv_seq` unchanged auto-rebind held `V2GroupSecrets` to `new.seq`. On demotion from `root`/`mesh` to `spoke`/`observer`, the local node immediately runs Section 6.5's cascading teardown.
4. **`0x0F` delivery and withholding:** `0x0F` is delivered ONLY to `spoke`/`observer`/`operator` peers. Active `root`s MUST NOT deliver `0x0F` to an `operator` peer holding an `Active` ordinary `Roster` entry with that `root` (`Roster`-paired `operator`s dial via ordinary `Roster.reconnect_secret` / `Roster.mailbox_secret` and per-group cached `V2PeerSecrets`, avoiding shared `edge_bootstrap` custody), and SHOULD omit `0x0F` for short-lived `operator` grants whenever endpoint hints or `Roster` pairing suffice.
5. **`0x0F` acceptance:** Both `0x0F` ingest and `install_edge_secrets` require:
   - `now_unix < manifest.expires_at` (`GroupUnauthorized`);
   - neither the sender `root` nor `local_device_id` is in `active_crl.revoked_devices` (`GroupMemberRevoked`);
   - `local_device_id` is an active inline `spoke` or `observer` member in `manifest.members` OR the verified subject of an active `QuorumGrant` for `group_id`;
   - the sender is an active `root`;
   - `frame.rv_seq == manifest.rv_seq` and `edge_bootstrap_hash(group_id, frame.key) == manifest.edge_bootstrap_hash`.

#### `R12` Durable pre-sign equivocation guard and new-roots-first precondition

1. **Tracked guard state:** Per `group_id` (keyed by `genesis_hash`), `GroupBook` tracks `last_signed_seq: Option<(u64, [u8; 32])>` and `pending_epoch_opening: Option<(u64, u64, [u8; 32])>` (`(pending_epoch, pending_seq, hash)`). Whenever it records `pending_epoch_opening` it also keeps the unsigned body (at most `MAX_GROUP_V2_MANIFEST_LEN` as a manifest) as local state, so a lost proposal file can be recovered and the same body finished.
2. **Read-only dry-run:** `GroupBook::validate_manifest_proposal(&self, manifest_body, &own_device_id, pre_signed_new_shares, now_unix) -> Result<ProposalValidation, CoreError>` validates without mutating `GroupBook` and returns `{ required_pre_signed_new_weight: u32, clamped: bool, overlap_new_weight_needed: u32, critical_overlap_roots: Vec<DeviceId> }`:
   - On a non-recovery `root_epoch == local_epoch + 1` transition, let `min_overlap_new_weight` be the minimum `sum_u32(new_votes(S ∩ new_roots))` across all subsets `S ⊆ old_roots` with `sum_u32(old_votes(S)) >= u32(old_threshold)` (`old_roots.len() <= 9`, at most `512` subsets), let `strictly_new_total = sum_u32(new_votes(new_roots \ old_roots))`, and let `required_pre_signed_new_weight = min(strictly_new_total, u32(new_threshold).saturating_sub(min_overlap_new_weight))`.
   - `clamped` is `true` iff `strictly_new_total < u32(new_threshold).saturating_sub(min_overlap_new_weight)`.
   - `overlap_new_weight_needed = u32(new_threshold).saturating_sub(sum_u32(new_votes(pre_signed_new_shares)))` (`0` for same-epoch, `seq == 1`, or recovery).
   - `critical_overlap_roots` lists every `r ∈ old_roots ∩ new_roots` without which `sum_u32(new_votes(pre_signed_new_shares)) + sum_u32(new_votes((old_roots ∩ new_roots) \ {r})) < u32(new_threshold)`.
3. **Existing-root precondition (`own_device_id ∈ old_roots`, non-recovery `root_epoch == local_epoch + 1`):** Before mutating `last_signed_seq` or `pending_epoch_opening`, `prepare_manifest_share` MUST:
   - require `pre_signed_new_shares` sorted ascending by `device_id` and unique (`InvalidGroupManifest` otherwise) and belonging strictly to `new_roots \ old_roots` (`GroupUnauthorized` otherwise);
   - require `sum_u32(new_votes(pre_signed_new_shares)) >= required_pre_signed_new_weight` (`GroupQuorumInsufficient` before crypto);
   - run two-pass Ed25519-then-ML-DSA-65 verification on every share in `pre_signed_new_shares` against `manifest_body.root_signing_pubs` (`InvalidSignature`).
4. **Empty `pre_signed_new_shares` cases:** For same-epoch, `seq == 1`, recovery transitions, or strictly new roots (`own_device_id ∈ new_roots \ old_roots`), require `pre_signed_new_shares` empty (`InvalidGroupManifest` otherwise).
5. **Strictly new roots sign first (`own_device_id ∈ new_roots \ old_roots`):** When `local_manifest == None && manifest.root_epoch > 1`, `validate_manifest_proposal` and `prepare_manifest_share`:
   - run Section 5.1 Steps 1-5 and require `genesis` omitted, `prev_epoch_hash` present, `recovery` absent, `own_device_id` in `manifest.roots`, and `root_signing_pubs[own_device_id]` matching `member.signing_pub_hash` and `relay_pub`;
   - require an out-of-band `pinned_genesis_hash` reservation in `GroupBook` matching `manifest.genesis_hash` (rejecting unpinned or mismatched proposals with `GroupUnauthorized` before mutating `last_signed_seq`, preventing a hostile or buggy proposer from poisoning `last_signed_seq` to near `2^53`);
   - require `pre_signed_new_shares` empty and enforce `last_signed_seq` (no conflicting hash at `<= last_signed_seq`);
   - do NOT set `pending_epoch_opening` (strictly new roots hold zero `old_roots` authority; epoch-`E+1` uniqueness is guaranteed by strict-majority `old_roots` quorum intersection), so an abandoned pre-sign never locks a strictly new root when retrying at a higher `seq`.
6. **Equivocation refusal and mutation:** Before returning `PreparedShare`, `prepare_manifest_share` refuses `seq < last_signed_seq`, a distinct hash at `seq == last_signed_seq`, and (except when `manifest.recovery` is present, which resets `root_epoch == local_epoch + 1` via domain-separated `recovery_signed_bytes` at `seq > last_signed_seq`) `manifest.root_epoch < pending_epoch` or `manifest.root_epoch == pending_epoch` with a distinct hash at any `seq` (`GroupEquivocation`).
   - Only once all structural, `pre_signed_new_shares`, and `R12` checks pass does `prepare_manifest_share` record `last_signed_seq` and (iff `own_device_id ∈ old_roots`, `manifest.root_epoch > local_epoch`, and `manifest.recovery` is absent) record `pending_epoch_opening`.
7. **Clearing and durability:** `pending_epoch_opening` clears only when `GroupBook` commits a quorum-verified manifest with `root_epoch >= pending_epoch` OR a quorum-verified `local_epoch` manifest with `seq >= pending_seq`; the stored body clears with it. There is no other release. `tendril-runtime` MUST atomically persist and `fsync` `GroupBook` under `.groups.lock` **before** calling `PreparedShare::sign`. Single-host software storage does not protect against filesystem backup rollback or state-directory deletion.
8. **Signing counter bound:** `seq` and `rv_seq` only grow and stop at `2^53-1`, so a value signed near that limit cannot be corrected later. `validate_manifest_proposal` and `prepare_manifest_share` MUST refuse (`InvalidGroupManifest`) a proposal whose `seq` or `rv_seq` is more than `MAX_GROUP_V2_SEQ_JUMP` above its starting point, for same-epoch, epoch-transition, and recovery proposals alike. For `rv_seq` the starting point is the stored manifest; for `seq` it is the higher of the stored manifest `seq` and `last_signed_seq`, because nothing at or below `last_signed_seq` can be signed again. A genesis proposal has a stored value of `0`. A signer of recovery shares that holds the stored manifest applies the same bound. A later-epoch proposal for a group that is not stored has nothing to compare with. A signer whose manifest is behind catches up first. This bound applies to signing only: verification and ingest of a quorum-signed manifest are unchanged.

#### `R14` First-contact onboarding and anti-DoS

Unknown v2 groups NEVER pin from `SessionHello.groups_v2`. Unknown v2 groups pin ONLY when `MAX_LOCAL_GROUPS` and `MAX_STORED_GROUPS` hold AND one of the following succeeds:

1. **Creation / `seq == 1`:** A valid `seq == 1, root_epoch == 1` `GroupManifestV2` (`0x0E kind = 0x01`, when `local_device_id` is in `members`) or `EpochBatch` (`0x0E kind = 0x02`, carrying `tip` and optional `quorum_grant` when onboarding an un-membered edge) matching either:
   - an out-of-band `pinned_genesis_hash`, or
   - a CRL-clean `Active` ordinary paired sender (`groups-v1.md` R1 multi-entry roster rules and `MAX_GROUPS_PER_SIGNER`) whose `Roster` signing key matches its pinned root key in `members`.
2. **`seq > 1` onboarding:** An `EpochBatch` (`0x0E kind = 0x02`) starting at `root_epoch == 1` (verifying `GenesisAnchor`) or at an out-of-band `(pinned_genesis_hash, checkpoint_root_epoch, checkpoint_epoch_opening_hash)` pin (with `checkpoint_signing_pubs` when carried-over roots exist), walking contiguous `+1` dual-quorum transitions up to live `tip` where either `local_device_id` is active in `tip.members` or `batch.quorum_grant` verifies against `tip` (and for unpinned paired pushes, the authenticated paired sender is a CRL-clean `Active` ordinary peer in `tip.roots` whose `Roster` signing key matches and `MAX_GROUPS_PER_SIGNER` holds).
3. **Pinned squat eviction:** Registering an out-of-band `pinned_genesis_hash` reservation immediately evicts any stored unpinned v1 or v2 group record at `"grp_" + hex_lower(pinned_genesis_hash[0..8])` whose `genesis_hash != Some(pinned_genesis_hash)` (pruning any `pending_epoch_catchup` entries for the evicted squat and executing Section 6.5's cascading teardown, while rejecting with `GroupVersionDowngrade` if an already-pinned distinct `genesis_hash` occupies that `group_id`). Any direct pinned ingest in Section 5.1 or Section 5.2 treats a colliding unpinned stored entry as unknown/to-be-superseded (counting net `+0` against `MAX_STORED_GROUPS` and against `MAX_LOCAL_GROUPS` when replacing an active squat).

#### `R15` Anti-downgrade wire floor and `min_wire_version == 1` rules

1. `min_wire_version` (`1 | 2`) never decreases across `seq` (`GroupWireDowngrade`). Unlike v1 groups (`spec/groups-v1.md` Section 8 `floor_wire == wire`), v2 groups accept wire versions `wire >= local_manifest.min_wire_version`.
2. When `min_wire_version == 2`: Wire v1 sibling and edge sessions are refused (`GroupWireDowngrade`), and full `0x0B`/`0x0F` and un-rostered `QuorumGrant` admission apply.
3. When `min_wire_version == 1` (`rv_seq == 0`, no `0x0B`/`0x0F`): inline members MAY connect over Wire v1 (via manifest member pins) or Wire v2 (via cached per-group `V2PeerSecrets` or `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret` with `min_wire_version <= 2`). Un-membered `QuorumGrant` peers MUST hold an `Active`, v1-CRL-clean ordinary `Roster` entry matching `grant.subject_static_pub` with `e.min_wire_version <= wire`. Un-rostered `QuorumGrant` admission requires `min_wire_version == 2` (rejecting un-rostered `QuorumGrant` on `min_wire_version == 1` with `GroupWireDowngrade` on Wire v1 or `GroupUnauthorized`).

---

## 5. Verification and Co-Signing Algorithms

### 5.1 Single-Manifest Verification (`verify_group_manifest_v2`)

Given `manifest`, `now_unix`, `allow_intermediate_expiry: bool`, `ignore_seq_jump: bool` (`true` only for `EpochBatch.tip` and `EpochBatch` transitions), and optional `prior_context` (`local_manifest`, `pinned_root_pubs`, `local_epoch_opening_hash`, `local_recovery_commitment`, `expected_genesis_hash`):

1. **Size & parse fields:** Serialized compact JSON length `<= MAX_GROUP_V2_MANIFEST_LEN` (`GroupManifestTooLarge`). Validate `v == 2`, `group_id`, `32`-byte `genesis_hash`, `1 <= seq <= MAX_GROUP_V2_SEQ`, `1 <= root_epoch <= MAX_GROUP_V2_SEQ`, `rv_seq <= MAX_GROUP_V2_SEQ`, `min_wire_version in {1, 2}`, valid `name`, `sig_scheme == "hybrid-ed25519-mldsa65-v1"` (`InvalidGroupManifest`).
2. **Time & expiry:** Validate `ts < expires_at <= ts + 90 days`. Unless `allow_intermediate_expiry` is `true`, require `now_unix < expires_at` and `ts <= now_unix + 30 s` (`InvalidGroupManifest`).
3. **Weighted quorum invariant (R2):** Validate `roots` (`1..=9`, strictly sorted ascending by `device_id`, unique, `1 <= votes <= MAX_ROOT_WEIGHT`), `sum_u32 = sum(u32::from(r.votes))`, `1 <= u32::from(threshold) <= sum_u32`, and `2 * u32::from(threshold) > sum_u32`.
4. **Members & mode consistency (R9, R10, R13):** Validate `members` (`1..=256`): valid X25519 `static_pub`, `device_id == device_id(static_pub)`, 32-byte `signing_pub_hash`, valid Ed25519 `relay_pub`, `mode in {"root", "mesh", "spoke", "observer"}`, endpoint hints, R10 caps (no `group.admin`), no duplicate `device_id` or `signing_pub_hash`. Verify every `r` in `roots` appears in `members` with `mode == "root"`, and no `m` outside `roots` has `mode == "root"`. Validate `revoked_members` (`<= 1024`, sorted ascending, unique `dev_` ids, disjoint from `members`).
5. **Rendezvous field syntax (R11):** If `min_wire_version == 1`: require `rv_seq == 0` and both `rendezvous_key_hash` and `edge_bootstrap_hash` omitted. If `min_wire_version == 2`: require `rv_seq >= 1` and both `rendezvous_key_hash` and `edge_bootstrap_hash` present and valid 32-byte `b64url`.
6. **Genesis / transition structure (R1, R3, R4, R5, R7, R14, R15):**
   - If `prior_context` is `None` (including when `expected_genesis_hash` matches a `pinned_genesis_hash` reservation and any stored entry at `group_id` is an unpinned colliding v1 or v2 squat with `stored.genesis_hash != Some(pinned_genesis_hash)`): MUST have `seq == 1 && root_epoch == 1` (`GroupEpochMismatch` otherwise; `seq > 1` onboarding requires `EpochBatch` per Section 5.2). Require `genesis` present, `prev_epoch_hash` and `recovery` omitted, `genesis_hash == SHA-256("tendril-group-v2-genesis\0" || JCS(genesis))`, `group_id == "grp_" || hex_lower(genesis_hash[0..8])`, `genesis_hash == expected_genesis_hash` (if pinned), `genesis.threshold == manifest.threshold`, `genesis.recovery_commitment == manifest.recovery_commitment`, `genesis.initial_roots` exact match to `roots` + member `signing_pub_hash`s, and `root_signing_pubs` keys exact match to `roots` with each key matching `member.signing_pub_hash` and `member.relay_pub`.
   - If `prior_context` is `Some`: enforce `manifest.genesis_hash == local_manifest.genesis_hash`, R1 (`seq`, `GroupSeqRollback`, `GroupManifestFork`, and `seq - local_seq <= MAX_GROUP_V2_SEQ_JUMP` unless `ignore_seq_jump`), R3 (immutable keys across overlapping `device_id`s), R9 (`revoked_members` superset and removals revoked), R11 (`rv_seq`, demotion rotation, and commitment checks), R15 (`min_wire_version >= local_manifest.min_wire_version`, `GroupWireDowngrade`), and `genesis` omitted.
     - Same-epoch (`root_epoch == local_epoch`): enforce R4 (`GroupEpochMismatch` / `InvalidGroupManifest`).
     - Transition (`root_epoch == local_epoch + 1`): enforce `prev_epoch_hash == local_epoch_opening_hash` (`GroupEpochChainInvalid`), enforce R5 `root_signing_pubs` exact equality with `new_roots \ old_roots` (omitted when empty) and match each new key to `member.signing_pub_hash` & `member.relay_pub`. If `recovery` is present: enforce R7 (`recovery.anchor` valid per Section 2.2 and hashing to `local_recovery_commitment`, `recovery.signing_pubs` keys exact match to `recovery.sigs[*].device_id` and hashes in `recovery.anchor.recovery_roots`, `old_roots \ new_roots ⊆ revoked_members`, new `recovery_commitment != local_recovery_commitment`). Without `recovery`, `recovery_commitment` MAY stay unchanged, rotate to a new commitment, or be cleared by the dual-quorum transition.
     - Any other `root_epoch`: reject with `GroupEpochMismatch`.
7. **Eligible signers & weight tallies BEFORE crypto (Section 1.1 rule 1, R8):**
   - Validate `sigs` (`1..=MAX_SIGS_PER_MANIFEST`, strictly sorted ascending by `device_id`, unique). Every `s.device_id` MUST belong to the eligible set (`local_roots` for same-epoch; `old_roots ∪ new_roots` for non-recovery transitions; `new_roots` only for `seq == 1` or recovery transitions, rejecting extras with `GroupUnauthorized`).
   - Tally weights using `u32` arithmetic (`GroupQuorumInsufficient` if short):
     - Same-epoch / `seq == 1`: `sum(weights in roots) >= threshold`.
     - Non-recovery transition: `sum(weights in old_roots) >= old_threshold` AND `sum(weights in new_roots) >= new_threshold`.
     - Recovery transition: validate `recovery.sigs` (`1..=9`, sorted ascending, unique), resolve each against `recovery.anchor.recovery_roots`, check `sum(recovery_weights) >= recovery.anchor.threshold`, AND `sum(new_weights) >= new_threshold` (`GroupRecoveryInvalid` / `GroupQuorumInsufficient`).
8. **Canonical signing bytes & two-pass verification:** Compute `manifest_signed_bytes` (and `recovery_signed_bytes` if `recovery` present).
   - **Pass 1 (Ed25519 only):** Verify the 64-byte Ed25519 half of every entry in `sigs` (prior-epoch pinned keys first, then new keys) and `recovery.sigs`. Reject on first failure (`InvalidSignature`).
   - **Pass 2 (ML-DSA-65):** Verify the 3309-byte ML-DSA-65 half (`ctx = "tendril-hybrid-v1"`) of every entry in `sigs` and `recovery.sigs`. Reject on first failure (`InvalidSignature`).
9. **Direct manifest commit (`GroupBook::ingest_group_manifest_v2`):**
   - Treat any stored unpinned colliding squat at `manifest.group_id` (`stored.genesis_hash != Some(pinned_genesis_hash)`) as unknown/to-be-superseded (counting net `+0` against `MAX_STORED_GROUPS` and active `MAX_LOCAL_GROUPS`).
   - When unknown, enforce `R14` onboarding rules (`seq == 1, root_epoch == 1`, active `local_device_id` in `manifest.members` with constant-time `m_self.static_pub == local_static_pub`, paired-sender key/quota checks when unpinned, and `MAX_LOCAL_GROUPS`/`MAX_STORED_GROUPS` headroom).
   - On commit (initial onboarding or known-group update), evict any colliding unpinned squat and persist `manifest`, `pinned_root_pubs`, and `local_recovery_commitment`.
   - If `local_device_id` enters `manifest.members` as `m_self` with `m_self.static_pub != local_static_pub` (64-bit `device_id` collision), treat `local_device_id` as absent/un-membered and fail closed per Section 6.5. When `m_self.static_pub == local_static_pub` and a stored local `QuorumGrant` existed, execute Section 6.5's promoted-peer in-place upgrade before the `session_grant_opt` sweep.
   - Prune/invalidate ALL `pending_epoch_catchup` entries across all sessions for `manifest.genesis_hash` (and for any evicted squat's `genesis_hash`), clear `R12` `pending_epoch_opening` per `R12`, and execute Section 6.5's cascading sweep (for both the committed group and any evicted squat).
   - Whenever `manifest.root_epoch == local_epoch + 1` or on `seq == 1` initial ingest, perform the identical epoch-advance state updates as Section 5.2 Step 6 (`local_epoch_opening_hash = SHA-256(manifest_signed_bytes)` and `root` epoch-opening history retention).
   - In chain verification (`verify_epoch_transition_chain`), malformed `ts` on either the prior or current manifest, `root_epoch` overflow or non-`+1` step, and `cur_ts < prev_ts` map to `GroupEpochChainInvalid`.

### 5.2 `EpochBatch` Catch-Up and Onboarding (`GroupBook::ingest_epoch_batch`)

`EpochBatch` supports both genesis/checkpoint onboarding (`seq > 1`) and paginated catch-up for nodes offline across multiple epochs:

```jsonc
EpochBatch = {
  "v": 2,
  "group_id": string,
  "epoch_manifests": [GroupManifestV2],   // 0..=MAX_EPOCH_BATCH_LEN; each opens root_epoch = base + i + 1
  "checkpoint_signing_pubs"?: {           // ONLY for out-of-band checkpoint onboarding (root_epoch > 1)
    "<device_id>": string
  },
  "tip"?: GroupManifestV2,                // present on final batch; live unexpired manifest
  "quorum_grant"?: QuorumGrant            // optional; ONLY with tip for un-membered edge onboarding or known-group edge catch-up
}
```

1. **Pre-crypto bounds and R14 anti-DoS gate:** Require `epoch_manifests.len() <= MAX_EPOCH_BATCH_LEN`, and at least one of `epoch_manifests` non-empty or `tip` present. If `quorum_grant` is present, `tip` MUST also be present. Throughout Section 5.2, a `group_id` held as an unpinned colliding v1/v2 squat (`stored.genesis_hash != Some(pinned_genesis_hash)`) when an out-of-band `pinned_genesis_hash` reservation matches `batch.group_id` is treated as **NOT already known** (unknown/to-be-superseded, counting net `+0` against `MAX_STORED_GROUPS` and active `MAX_LOCAL_GROUPS`). Before verifying any signatures or allocating a `pending_epoch_catchup` slot:
   - If the session is bound to a specific group (`groups_v2 = [G]`), require `batch.group_id == G` (`GroupUnauthorized`).
   - If `batch.group_id` is NOT already known in `GroupBook` (or is an unpinned colliding squat under a matching `pinned_genesis_hash`): verify `MAX_LOCAL_GROUPS` and `MAX_STORED_GROUPS` headroom (net `+0` when replacing a colliding unpinned squat) AND require **either** an out-of-band `pinned_genesis_hash` reservation **or** a CRL-clean `Active` ordinary paired sender whose `MAX_GROUPS_PER_SIGNER` quota has spare capacity (`GroupUnauthorized` otherwise).
2. **Determine staging base (`EpochCatchupState`):**
   - Key `pending_epoch_catchup` by `(peer_session_id, genesis_hash)` (`<= 1` incomplete catch-up per peer session, automatically dropped on session close; endpoint-wide cap `MAX_PENDING_CATCHUPS = 8` where known-group or pre-pinned catch-ups may evict stale unpinned slots, expiring after `CATCHUP_TIMEOUT = 60 s` of inactivity since the last cryptographically verified intermediate `EpochBatch` page).
   - If `pending_epoch_catchup` holds a matching non-expired staged state for `(peer_session_id, genesis_hash)`: continue from `staging` provided `staging.epochs_walked + epoch_manifests.len() <= MAX_CATCHUP_EPOCHS`. Require `checkpoint_signing_pubs` omitted.
   - A known node more than `MAX_CATCHUP_EPOCHS` (`128`) epochs behind cannot catch up via `EpochBatch` (`GroupEpochChainInvalid`); it MUST recover via `forget` (removing the stored group record while retaining durable `R12` signing guards), register an out-of-band checkpoint pin `(pinned_genesis_hash, checkpoint_root_epoch, checkpoint_epoch_opening_hash)`, and re-onboard via `EpochBatch`.
   - Else if group is known in `GroupBook` (excluding a colliding unpinned squat superseded by a `pinned_genesis_hash`): seed `staging` from `(local_manifest, pinned_root_pubs, local_epoch_opening_hash, local_recovery_commitment)` without mutating `local_manifest`. Require `checkpoint_signing_pubs` omitted.
   - Else if onboarding from an out-of-band checkpoint pin `(pinned_genesis_hash, checkpoint_root_epoch, checkpoint_epoch_opening_hash)` with `checkpoint_root_epoch > 1`:
     - Let `M_cp` be `epoch_manifests[0]` (or `tip` when `epoch_manifests` is empty). Require `M_cp.genesis_hash == pinned_genesis_hash`, `M_cp.root_epoch == checkpoint_root_epoch`, `M_cp.group_id == batch.group_id == "grp_" + hex_lower(pinned_genesis_hash[0..8])`, and `SHA-256(M_cp_signed_bytes) == checkpoint_epoch_opening_hash`.
     - Run Section 5.1 Steps 1-5 on `M_cp` (`allow_intermediate_expiry = true` whenever `M_cp` is `epoch_manifests[0]`, including a 1-manifest initial seeding page `[M_cp]` with `tip` omitted, and `allow_intermediate_expiry = false` ONLY when `epoch_manifests` is empty and `M_cp` is `tip`). Require `M_cp.genesis` omitted and valid 32-byte `b64url` `M_cp.prev_epoch_hash` present (`InvalidGroupManifest`).
     - Require `domain(M_cp.root_signing_pubs) ⊆ M_cp.roots` (`InvalidGroupManifest` on extraneous keys) and `checkpoint_signing_pubs` keys equal `M_cp.roots \ domain(M_cp.root_signing_pubs)` (omitted iff that set is empty).
     - Verify every key in `checkpoint_signing_pubs` and `M_cp.root_signing_pubs` matches `M_cp.members[*].signing_pub_hash` and `relay_pub`.
     - Validate `M_cp.sigs` structure (`1..=MAX_SIGS_PER_MANIFEST`, strictly sorted ascending unique `dev_` IDs, valid 3373-byte `b64url`). If `M_cp.recovery` is present, require `M_cp.sigs.len() <= 9` and every `s.device_id` in `M_cp.roots` (`GroupUnauthorized` on extras); otherwise allow at most `MAX_GROUP_V2_ROOTS` (`9`) entries outside `M_cp.roots`.
     - Verify `sum_u32(votes of M_cp.sigs entries in M_cp.roots) >= u32(M_cp.threshold)` (`GroupQuorumInsufficient`) and run two-pass Ed25519-then-ML-DSA-65 verification on all `M_cp.sigs` entries in `M_cp.roots` against `M_cp.root_signing_pubs ∪ checkpoint_signing_pubs` (`InvalidSignature`).
     - If `M_cp.recovery` is present, also validate `recovery.anchor` (Section 2.2), `recovery.signing_pubs` against `recovery.sigs[*].device_id` and `recovery.anchor.recovery_roots`, `recovery.sigs` (`1..=9`, sorted ascending unique 3373-byte `b64url`), `sum_u32(recovery_weights) >= u32(recovery.anchor.threshold)`, and run two-pass verification over `recovery_signed_bytes` (`GroupRecoveryInvalid` / `GroupQuorumInsufficient` / `InvalidSignature`), skipping only the unknown prior-epoch `local_recovery_commitment` check.
     - Seed `staging` from `M_cp`, mark `M_cp` unconditionally as checkpoint-seeded (`old_threshold` from `checkpoint_root_epoch - 1` is never verified on `M_cp`), and process remaining `epoch_manifests[1..]`.
   - Else (unknown group without >1 checkpoint): require `checkpoint_signing_pubs` omitted and start `staging` from `None` (so `epoch_manifests[0]`, or `tip` when `epoch_manifests` is empty, MUST start at `seq == 1, root_epoch == 1` with `GenesisAnchor` matching `pinned_genesis_hash` if supplied).
3. **Walk `epoch_manifests`:** When `staging` starts at `None` (`seq == 1` genesis onboarding with non-empty `epoch_manifests`), verify `epoch_manifests[0]` as `seq == 1, root_epoch == 1` (`GenesisAnchor`, `allow_intermediate_expiry = true`) to seed `staging`, and then step sequentially through remaining `epoch_manifests`, calling `verify_group_manifest_v2` with `allow_intermediate_expiry = true`, `ignore_seq_jump = true`, strictly `+1` `root_epoch`, `ts >= prev.ts`, `seq > prev.seq`, and `prev_epoch_hash` continuity (malformed `ts`, non-`+1` / overflowing `root_epoch`, or `cur_ts < prev_ts` map to `GroupEpochChainInvalid` in `verify_epoch_transition_chain`), advancing `staging` in memory. Live `GroupBook` records MUST NOT be overwritten before a live `tip` passes.
4. **Intermediate page:** If `tip` is absent, allow an initial unknown-group seeding page (`staging` was `None` before this page) carrying a single verified `M_1` or `M_cp` (`epoch_manifests.len() >= 1`, enabling near-`256 KiB` manifests to stage within the `512 KiB` `EpochBatch` ceiling), whereas continuing an already-staged catch-up or catching up a known group (`staging` was `Some(_)`) requires `>= 1` verified `+1` epoch transition advancing `staging.root_epoch`. Save `staging` in `pending_epoch_catchup`, refresh the entry's `CATCHUP_TIMEOUT = 60 s` per-page stall deadline to `now_unix + 60`, and return `CatchupPending`.
5. **Final `tip` check:** When `tip` is present, verify `tip` with `allow_intermediate_expiry = false` and `ignore_seq_jump = true`:
   - If `tip` was the already-verified checkpoint `M_cp` (`epoch_manifests` empty, `staging` seeded directly from `M_cp`), live expiry/skew already passed in Step 2.
   - Else if `staging` exists and `tip == staging.manifest` byte-for-byte (final page carrying the tip staged in an earlier page): verify Step 2 (`now_unix < tip.expires_at` and `tip.ts <= now_unix + 30 s`) directly without re-running R4.
   - Else: verify `tip` against `staging` via `verify_group_manifest_v2` (`tip.root_epoch == staging.root_epoch + 1`, OR `tip.root_epoch == staging.root_epoch && tip.seq > staging.seq`).
   - **Live concurrent-commit monotonicity check (prior to Step 6 commit):** If `GroupBook` currently holds a live `local_manifest` matching `tip.genesis_hash`, unconditionally verify `tip` against live `local_manifest`:
     - Reject `tip.root_epoch < local_manifest.root_epoch` (`GroupEpochMismatch`) or `tip.seq < local_manifest.seq` (`GroupSeqRollback`).
     - If `tip.seq == local_manifest.seq`: require `tip.root_epoch == local_manifest.root_epoch` (`GroupEpochMismatch` otherwise); byte-identical `manifest_signed_bytes` is a manifest no-op (dropping `pending_epoch_catchup[(peer_session_id, genesis_hash)]` and continuing only if `batch.quorum_grant` is present to run Known-group `batch.quorum_grant` sender/monotonic checks below, multi-session `Some(G)` grant synchronization, and Section 6.5 sweep), whereas differing signed bytes reject with `GroupManifestFork`.
     - If `tip.root_epoch >= local_manifest.root_epoch && tip.seq > local_manifest.seq`: enforce R3 immutable keys across overlapping `device_id`s (`InvalidGroupManifest`), R9 `tip.revoked_members` superset of `local_manifest.revoked_members` AND `local_manifest.members \ tip.members ⊆ tip.revoked_members` (`InvalidGroupManifest`), R11 `rv_seq` monotonicity/rotation/commitment consistency relative to `local_manifest` (`GroupRendezvousMismatch`), and R15 `tip.min_wire_version >= local_manifest.min_wire_version` (`GroupWireDowngrade`).
   - **Known-group vs first-contact onboarding checks:**
     - **Unknown group (or unpinned colliding squat under a matching `pinned_genesis_hash`, per `R14`):**
       - Require either `local_device_id` active in `tip.members` with constant-time `m_self.static_pub == local_static_pub` (rejecting `batch.quorum_grant` with `GroupModeDenied` if present) OR `batch.quorum_grant` present and verified against `(tip, empty active_crl)` per Section 6.2 (`subject == local_device_id`, `subject_static_pub == local_static_pub`).
       - When unpinned, require the authenticated ordinary paired sender to be a CRL-clean `Active` peer in `tip.roots` whose `Roster` signing key matches its pinned root key in `tip` and whose `MAX_GROUPS_PER_SIGNER` quota has headroom (`GroupUnauthorized` otherwise), evicting the colliding squat on commit per `R14`.
     - **Known group (matching `genesis_hash`, catch-up):**
       - Accept a verified `tip` even if `local_device_id` was removed or revoked (so Step 6 records the removal and executes Section 6.5 teardown) and without requiring an ordinary `Roster` entry for the sender when `batch.quorum_grant` is omitted (sibling `root`/`mesh` catch-up is permitted).
       - If `batch.quorum_grant` is present: reject with `GroupModeDenied` if `local_device_id` appears in `tip.members`; require the sender to be a CRL-clean active `root` or routed `mesh` hub in `tip.members` (on `Some(G)`) OR a CRL-clean `Active` ordinary paired peer in `tip.roots` whose `Roster` signing key matches its pinned root key in `tip` (on `None`, rejecting non-roots `GroupUnauthorized` and revoked senders `GroupMemberRevoked`).
       - Verify `batch.quorum_grant` against `(tip, active_crl)` per Section 6.2 (`subject == local_device_id`, `subject_static_pub == local_static_pub`) and enforce Section 6.4's monotonic `(root_epoch, not_before)` replacement rule against `GroupBook`'s stored local grant `cur` (byte-identical canonical signing input against live-valid `cur` is an idempotent grant no-op that still synchronizes surviving `Some(G)` sessions below; differing `<=` rejects with `GroupSeqRollback`; if `cur` is `None` or no longer live-valid, accept unconditionally).
6. **Atomic commit:**
   - **Persist manifest and epoch state:** Evict any colliding unpinned squat at `tip.group_id` (running Section 6.5 teardown for it), persist `tip`, `pinned_root_pubs`, `local_recovery_commitment`, and (on `root` nodes) retained epoch-opening manifests from `root_epoch == 1` (marking every checkpoint-seeded `M_cp` unconditionally so it is NEVER served in `EpochBatch` to peers at `peer_epoch < checkpoint_root_epoch`).
   - **Clear staging and guards:** Prune/invalidate ALL `pending_epoch_catchup` entries across all sessions for `tip.genesis_hash` (and for any evicted squat's `genesis_hash`), and clear `R12` `pending_epoch_opening` (`tip.root_epoch >= pending_epoch` or `tip.root_epoch == local_epoch && tip.seq >= pending_seq`).
   - **Epoch-opening hash:** On initial onboarding OR whenever `tip.root_epoch` advances above prior `local_manifest.root_epoch`, update `local_epoch_opening_hash` (from `tip` when `tip` opened `tip.root_epoch`, or from `staging`'s opening manifest for `tip.root_epoch`); on a same-epoch `EpochBatch` jump (`epoch_manifests` empty and `tip.root_epoch == local_manifest.root_epoch`), keep `local_epoch_opening_hash` unchanged.
   - **Inline member check and promotion:** If `local_device_id` appears in `tip.members` as `m_self`: check constant-time `m_self.static_pub == local_static_pub` (on mismatch via 64-bit `device_id` collision, treat `local_device_id` as absent/un-membered and fail closed per Section 6.5). When matched with a previously stored local `QuorumGrant`, execute Section 6.5's promoted-peer in-place upgrade BEFORE running the `session_grant_opt` sweep (clearing stored local `QuorumGrant`, closing disallowed `Some(G)` sessions `GroupModeDenied`, and clearing `session_grant_opt = None` plus updating `set_group_session_binding` on surviving `Some(G)` sessions).
   - **Grant sync and cascading sweep:** Whenever edge `E` persists a newer/replacement `batch.quorum_grant` (or accepts a byte-identical live-valid `batch.quorum_grant` matching `GroupBook`'s stored `cur`):
     - leave any unbound `None` sessions unbound and open;
     - atomically update `session_grant_opt = Some(batch.quorum_grant)` on **all** local group-bound `Some(G)` sessions on `E` BEFORE running Section 6.5's sweep;
     - run Section 6.5's cascading sweep (updating `set_group_session_binding(Some(G), Some(batch.quorum_grant.mode), Some(peer_mode))` on all surviving `Some(G)` sessions);
     - queue an outbound `edge -> hub` `0x0E kind = 0x04` (`batch.quorum_grant`, paced `<= 1 / 10 s`) on every surviving `Some(G)` session whose active grant changed other than a bound session that just delivered `EpochBatch`.
   - When `batch.quorum_grant` is absent, run Section 6.5's sweep directly against the newly committed state.

### 5.3 Sans-I/O Co-Signing Workflow (`PreparedShare`)

1. **Proposer** builds canonical unsigned `manifest_body` via `build_unsigned_v2(...)`.
2. **Optional read-only dry-run:** Any root MAY call `GroupBook::validate_manifest_proposal(&self, manifest_body, &own_device_id, pre_signed_new_shares, now_unix) -> Result<ProposalValidation, CoreError>` to verify structural, transition, `pre_signed_new_shares`, and R12 preconditions without mutating `GroupBook`. When `clamped == true`, operators SHOULD confirm live reachability of all `critical_overlap_roots` and at least `overlap_new_weight_needed` weight in `old_roots ∩ new_roots` BEFORE calling `prepare_manifest_share` on any `old_root`.
   - If a critical overlap root is lost, break-glass `RecoveryAnchor` (`R7` item 7) is the escape hatch.
3. **Signing order (new-roots-first for non-recovery `root_epoch == local_epoch + 1`):**
   - First, **strictly new roots** (`own_device_id ∈ new_roots \ old_roots`, including brand-new nodes not yet holding `local_manifest`) call `prepare_manifest_share` with `pre_signed_new_shares = &[]`. They enforce `last_signed_seq` without setting `pending_epoch_opening` (R12).
   - Second, **surviving overlapping roots** (`old_roots ∩ new_roots`) and (if needed) **retired roots** (`old_roots \ new_roots`) call `prepare_manifest_share` with `pre_signed_new_shares` carrying at least `required_pre_signed_new_weight` from `new_roots \ old_roots` (R12).
   - Same-epoch, `seq == 1`, and recovery transitions pass `pre_signed_new_shares = &[]` and have no ordering requirement.
4. **Each signing root** calls `GroupBook::prepare_manifest_share(&mut self, manifest_body, &own_device_id, pre_signed_new_shares, now_unix) -> Result<PreparedShare, CoreError>`:
   - Verifies structural, quorum, and transition rules against `GroupBook` (except top-level `sigs`), using `R12`'s `local_manifest == None && manifest.root_epoch > 1` pre-onboarding branch for brand-new strictly new roots.
   - Validates `pre_signed_new_shares` (R12) and checks R12 equivocation guards (`last_signed_seq` and `pending_epoch_opening` against `SHA-256(manifest_signed_bytes)`) **before** mutating state (`GroupEquivocation`, `GroupQuorumInsufficient`, `GroupUnauthorized`, or `InvalidSignature` on violation).
   - Only after all checks succeed, updates `last_signed_seq` (and `pending_epoch_opening` iff `own_device_id ∈ old_roots`, `manifest.root_epoch > local_epoch`, and `manifest.recovery` is absent) in `self`, and returns `PreparedShare` (containing `manifest_signed_bytes` and `own_device_id`).
5. **Runtime persistence barrier and local roster checks:** Before calling `prepare_manifest_share` (and therefore without recording any `R12` signing guard on refusal), `tendril-runtime` (`group_v2_prepare_and_sign_manifest` and `group_v2_renew`) loads the root's local `Roster` and checks every entry in `members`:
   - If the root's local roster revokes the member (`spec/groups-v1.md` Section 8.1, including `signing_pub_hash` and undecodable keys), signing fails closed with `GroupMemberRevoked` naming the member's `device_id`. Removing the member (moving it to `revoked_members`) and re-signing without it still works. `group_v2_renew` explains that the device must be removed via a new manifest (rotating the group key when `min_wire_version == 2`) before renewing. An already-stored manifest that lists a locally revoked device keeps working for unrevoked members while blocking the revoked one.
   - It checks each member's `(static_pub, relay_pub, signing_pub_hash)` against every `Active` or `Revoked` roster entry carrying a `signing_pub` and every trust anchor:
     - If an entry matches `member.static_pub`, both `signing_pub_hash` and `relay_pub` MUST match that entry's signing key.
     - If any known signing key matches either `signing_pub_hash` or `relay_pub`, it MUST match both.
     - Conflicts fail closed with `InvalidGroupManifest`. Unconfirmed `Pending` entries are ignored so an unconfirmed claim cannot block signing.
   - **Unknown devices:** Because a proposal body carries only `signing_pub_hash` and `relay_pub` (not the full 1984-byte hybrid signing key), a member that matches none of those roster records by `static_pub` or by either signing-key field cannot be cross-checked and is permitted.
   - Once checks pass, `tendril-runtime` persists and `fsync`s the mutated `GroupBook` inside `.groups.lock` **before** calling `prepared_share.sign(&own_signing_key) -> QuorumSignature`.
6. **Proposer** validates collected shares via `verify_manifest_share` and calls `assemble_quorum_manifest` (or `assemble_recovery_manifest` for break-glass recovery; `assemble_quorum_grant` and `assemble_quorum_crl` follow the same contract). All `assemble_quorum_*` and `assemble_recovery_manifest` functions are stateless combiners (sorting shares ascending by `device_id`, rejecting duplicates, and checking count bounds and wire sizes); they do NOT verify anchors, quorum weights, or signatures. Callers MUST verify assembled manifests via `verify_group_manifest_v2` or `ingest_group_manifest_v2` (and assembled grants/CRLs via their respective verifiers).

---

## 6. Member Modes, `QuorumGrant`, `QuorumRevocationList`, and Authorization

### 6.1 Topological Member Modes

`can_group_peers_connect(local_mode, remote_mode)` enforces connectivity in `tendril-core` and `tendril-runtime` (`GroupPool` / `GroupHub`):

| Local mode \ Remote mode | `root` | `mesh` | `spoke` | `observer` | `operator` |
|---|---|---|---|---|---|
| **`root`** | Bidirectional | Bidirectional | Accept inbound; dial inline `spoke` if hints/mailbox (never `QuorumGrant` `spoke`) | Accept inbound pull; no sibling dial | Accept inbound control/pull; no sibling dial |
| **`mesh`** | Bidirectional | Bidirectional | Accept inbound if routed; no dial | Accept inbound pull; no dial | Accept inbound pull/request if routed; no dial |
| **`spoke`** | Bidirectional (inline `spoke`) or dial outbound only (`QuorumGrant` `spoke`) | Dial outbound only if explicitly routed; no lateral mesh | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) |
| **`observer`** | Dial outbound pull only; no inbound listener | Dial outbound pull only if allowed; no inbound listener | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) |
| **`operator`** | Dial outbound client only; no inbound listener | Dial outbound client only if allowed; no inbound listener | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) | **Denied** (`GroupModeDenied`) |

- **Hub and routed-`mesh` listeners/mailboxes (`min_wire_version == 2`):** Applies when `relay_listen` is explicitly set, `now_unix < local_manifest.expires_at`, the local node is CRL-clean with `0x0B` installed, and `/v2/relay` (or `iroh://v2[?relay=...]`, `spec/groups-v1.md` Section 8.2 and `spec/wire-v2.md` Section 7) member endpoint hints are configured (`spec/groups-v1.md` Section 8):
  - Active `root`s and explicitly routed `mesh` hubs register `group_mailbox` (`0x0B` at `manifest.seq`, using `hub_device_id`) on `/v2/relay` (and bind their sibling `P2pV2Listener` with `mailbox_secret = group_mailbox(hub_device_id)` at `manifest.seq` when `iroh://v2` hints are configured).
  - They **MUST** also register `group_edge_mailbox(hub_device_id)` (`derive_edge_bootstrap(0x0B, genesis_hash)` at `manifest.rv_seq`, using `hub_device_id`) on a **separate independent `/v2/relay` control WebSocket** (`spec/relay-v2.md` Section 4.1) and bind a separate independent `P2pV2Listener` with `mailbox_secret = group_edge_mailbox(hub_device_id)` at `manifest.rv_seq` when `iroh://v2` hints are configured, so edge and `0x0F`-bridged peers reach hubs without mailbox correlation.
  - **Unrouted `mesh`** hubs MUST register/bind `group_mailbox` only (never `group_edge_mailbox`) and MUST reject edge dialers per the table above.
- **`/v1/relay` hint planning (`allow_v1`) and `PowerProfile::LowPower` expiry wakeups:**
  - In `relay_mailbox_plan_v2`, `/v1/relay` member hints are planned when `min_wire_version == 1` **or** when `min_wire_version == 2` and the local node holds ready `hub_secret` or `edge_secret` (excluding hosts already served via `served_v1_relays` and deduplicated per host), because the inner Noise session still runs Wire v2 over `/v1/relay` transport.
  - Under `PowerProfile::LowPower`, non-listening pools disable periodic book-watcher polling and instead arm an exact wall-clock expiry wakeup (`next_expiry_delay_v2`) at the earliest of `manifest.expires_at`, `verified_local_grant.not_after_unix`, and active slot `session_grant.not_after_unix`, sleeping until `min_ts + 50 ms` (backing off `50 ms` / `1 s` only if already expired with active state and refresh failed).
- `observer`, `operator`, and **all un-membered `QuorumGrant` peers (including `QuorumGrant` `spoke`s)** MUST NOT bind inbound group listeners, register relay mailboxes, or bind `P2pV2Listener` endpoints; they dial outbound only to active `root`s and explicitly routed `mesh` hubs (via endpoint hints, `group_edge_mailbox(hub_device_id)` on `/v2/relay` or `iroh://v2`, or `Roster.mailbox_secret` fallback per Section 8.1).
- **Inline `spoke`s** (in `local_manifest.members`) MAY bind inbound group listeners (accepting only active `root`s and rejecting `mesh`, `spoke`, `observer`, and `operator` inbound with `GroupModeDenied`) and register `group_edge_mailbox` on `/v2/relay` (or bind a `P2pV2Listener` with `mailbox_secret = group_edge_mailbox(spoke_device_id)` at `manifest.rv_seq` when `iroh://v2` hints are configured) only when `min_wire_version == 2`, `relay_listen` is explicitly set, `now_unix < local_manifest.expires_at`, the local node is CRL-clean with `/v2/relay` or `iroh://v2` member hints configured, and valid `0x0F` is held (never `0x0B`), while dialing only active `root`s and explicitly routed `mesh` hubs (via endpoint hints, `group_edge_mailbox(hub_device_id)`, or `Roster.mailbox_secret` fallback per Section 8.1).
- Application-specific roles MUST be carried in `member.caps` or `QuorumGrant.caps` (for example `cluster.role:<group_id>/gateway`), checked via `authorize_group_v2`.

### 6.2 `QuorumGrant` (`v: 2`)

Used to authorize un-membered `spoke`s, `observer`s, and ephemeral paired `operator`s without growing `GroupManifestV2.members` or `revoked_members`:

```jsonc
QuorumGrant = {
  "v": 2,
  "group_id": string,
  "genesis_hash": string,                     // b64url 32 B; MUST equal target_manifest.genesis_hash
  "root_epoch": uint64,
  "subject": string,                          // "dev_" || hex_lower(SHA-256(subject_static_pub)[0..8])
  "mode": "spoke" | "observer" | "operator",  // "root" and "mesh" FORBIDDEN
  "subject_static_pub": string,               // MANDATORY b64url 32 B valid full-order X25519 key
  "caps": [string],                           // <= 16 group-scoped R10 caps (no group.admin)
  "not_before": string,                       // RFC 3339 UTC whole seconds
  "not_after": string,                        // not_before < not_after <= not_before + 30 days
  "nonce": string,                            // b64url 16 bytes unique identifier
  "sigs": [{ "device_id": string, "sig": string }]  // sorted ascending by device_id, unique; 1..=9 entries
}
```

- Canonical signing input: `"tendril-grant-v2\0" (17 B) || UTF-8(RFC8785_JCS(QuorumGrant without "sigs"))`.
- **Verification against `target_manifest` (`local_manifest` or `EpochBatch.tip`) and `active_crl` (parameterized by verifier role):**
  1. Check serialized length `<= MAX_QUORUM_GRANT_LEN` (`48 KiB`, `GroupBundleTooLarge`), `v == 2`, `group_id` and `genesis_hash == target_manifest.genesis_hash`, `1 <= root_epoch <= MAX_GROUP_V2_SEQ`, `mode in {"spoke", "observer", "operator"}`, `subject_static_pub` valid X25519 with `device_id(subject_static_pub) == subject`, R10 capability scope (`no group.admin`, `InvalidGroupCapabilityScope`), valid 16-byte `b64url` `nonce`, `not_before < not_after <= not_before + 30 days`, `not_before - 30 s <= now_unix < not_after`, AND `now_unix < target_manifest.expires_at` (`GroupUnauthorized`).
  2. Reject with `GroupModeDenied` if `subject` appears in `target_manifest.members` (inline members MUST NOT present `QuorumGrant`s when `(peer_epoch, peer_seq) >= (local_epoch, local_seq)` or on any mid-session `0x0E kind = 0x04`; at `msg3` and Section 8.1 bootstrap commit responder re-verification only, a lagging promoted member with `(peer_epoch, peer_seq) < (local_epoch, local_seq)` has its pre-promotion `SessionHello.quorum_grant` superseded per Section 7.1), with `GroupMemberRevoked` if `subject` appears in `target_manifest.revoked_members` or `active_crl.revoked_devices`, and with `GroupUnauthorized` if `nonce` appears in `active_crl.revoked_nonces`.
  3. **Role-parameterized subject binding:**
     - **Hub verifying a peer** (`SessionHello.quorum_grant` or edge->hub `0x0E kind = 0x04`): require `subject == authenticated_remote_device_id` and `subject_static_pub == authenticated_remote_static_pub`.
     - **Edge verifying its own grant** (`EpochBatch.quorum_grant` or `hub -> edge` `0x0E kind = 0x04`): require `subject == local_device_id` and `subject_static_pub == local_static_pub`. Except during first-contact onboarding of an unknown group via an out-of-band `pinned_genesis_hash` (Section 5.2 Step 5), ALSO require the authenticated sender is NOT listed in `active_crl.revoked_devices` (`GroupMemberRevoked`) AND is either an active `root` or routed `mesh` hub in `target_manifest.members` (on a group-bound session `Some(G)`) or a CRL-clean `Active` ordinary paired `root` matching `target_manifest.roots` and its `Roster` signing key (on an unbound session `None`).
  4. Resolve eligible signers (`sigs` sorted ascending by `device_id`, unique, `1..=9`, each `sig` valid 3373-byte `b64url`), tally weights, and run **two-pass Ed25519-then-ML-DSA-65** verification (`InvalidSignature`):
     - If `grant.root_epoch == target_manifest.root_epoch`: FIRST enforce exact signer eligibility (`R8`) requiring every `s.device_id` in `grant.sigs` to belong to `target_manifest.roots` (rejecting any non-root outsider with `GroupUnauthorized`). THEN exclude any signer listed in `active_crl.revoked_devices`, require surviving signers to satisfy `sum_u32(current_weights) >= u32(target_manifest.threshold)` (`GroupQuorumInsufficient`), run two-pass verification on all surviving signers (`InvalidSignature`), and record the cryptographically verified signer set `verified_signers`.
     - If `1 <= grant.root_epoch < target_manifest.root_epoch`:
       - Ignore entries whose `device_id` is NOT in `target_manifest.roots` (retired, evicted, or demoted ex-roots) or IS in `active_crl.revoked_devices`.
       - Require surviving active CRL-clean signers in `target_manifest.roots` to satisfy `sum_u32(current_weights) >= u32(target_manifest.threshold)` (`GroupQuorumInsufficient`).
       - Run two-pass verification on ALL surviving signers in `target_manifest.roots \ active_crl.revoked_devices` (`InvalidSignature`), and record ONLY those cryptographically verified signers as `verified_signers` (so an unverified signature from an ex-root can never later count if a demoted ex-root is re-promoted to `root`).
       - Prior-epoch grants remain valid across one or more routine root rotations until `grant.not_after` (`<= 30 days`) so long as surviving verified signers continue to meet `target_manifest.threshold`.
       - `verified_signers` is in-memory-only and is recomputed on disk reload by `recompute_verified_grant_on_reload`, which returns `None` when a persisted grant fails structural validation, has `root_epoch > local_manifest.root_epoch`, carries an extraneous non-root signer on a current-epoch grant, is missing a pinned root key, or fails Ed25519/ML-DSA-65 verification (so forged ex-root signatures fail closed if an ex-root is later re-promoted). Expired or quorum-lost grants still reload safely so `GroupBook` remains readable, and `reverify_quorum_grant_live` enforces expiry, CRL exclusion, and `threshold` on surviving `verified_signers` at use time (`GroupUnauthorized`, `GroupMemberRevoked`, or `GroupQuorumInsufficient`).
     - Otherwise (`grant.root_epoch > target_manifest.root_epoch`): fail closed (`GroupUnauthorized`).

### 6.3 `QuorumRevocationList` (`v: 2`)

```jsonc
QuorumRevocationList = {
  "v": 2,
  "group_id": string,
  "genesis_hash": string,                     // b64url 32 B; MUST equal local_manifest.genesis_hash
  "root_epoch": uint64,                       // MUST equal local_manifest.root_epoch on ingest
  "seq": uint64,                              // 1..=2^53-1; (root_epoch, seq) strictly monotonic
  "revoked_devices": [string],                // <= 2048 sorted ascending unique dev_... ids
  "revoked_nonces": [string],                 // <= 4096 sorted ascending unique b64url 16-byte grant nonces
  "ts": string,                               // RFC 3339 UTC whole seconds; ts <= now_unix + 30 s
  "sigs": [{ "device_id": string, "sig": string }]  // sorted ascending by device_id, unique; 1..=9 entries
}
```

- Canonical signing input: `"tendril-crl-v2\0" (15 B) || UTF-8(RFC8785_JCS(QuorumRevocationList without "sigs"))`.
- Single-root v1 `RevocationList` (`spec/grants-v1.md`) MUST NOT apply to v2 groups.
- **Ingest rules:** Check serialized length `<= MAX_QUORUM_CRL_LEN` (`256 KiB`, `GroupBundleTooLarge`), `v == 2`, `group_id` and `genesis_hash == local_manifest.genesis_hash`, `1 <= seq <= MAX_GROUP_V2_SEQ`, sorted unique `revoked_devices` (`<= 2048`) and valid 16-byte `b64url` `revoked_nonces` (`<= 4096`), `crl.ts <= now_unix + 30 s`, and `crl.root_epoch == local_manifest.root_epoch` (`GroupEpochMismatch`).
  - If `(crl.root_epoch, crl.seq) == (active_crl.root_epoch, active_crl.seq)`: byte-identical canonical signing bytes AND identical `sigs` is a crypto-free no-op (differing `sigs` still verify before no-op); differing signed bytes reject with `GroupManifestFork`.
  - If `(crl.root_epoch, crl.seq) < (active_crl.root_epoch, active_crl.seq)`: reject with `GroupSeqRollback`.
  - Run weights-first + two-pass verification against `local_manifest.roots` (`weight >= local_manifest.threshold`, rejecting any non-root signer per R8). CRL co-signers are checked against `local_manifest.roots` (not filtered by `active_crl.revoked_devices`), avoiding deadlock if an erroneous CRL lists roots; `QuorumGrant` verification (Section 6.2) continues to exclude CRL-revoked roots.
- **Persistent enforcement and epoch carry-forward (fail-closed):**
  - Within or across epochs, `active_crl` persists locally indefinitely until replaced by a newly verified `QuorumRevocationList` matching `local_manifest.root_epoch` with strictly higher `(root_epoch, seq)`.
  - Epoch transitions NEVER drop or expire an existing `active_crl`, and stale-epoch carried-over CRLs (`active_crl.root_epoch < local_manifest.root_epoch`) MUST NOT be gossiped to peers (Section 7.1).
  - Whenever a group transitions to `root_epoch + 1` while `active_crl` is non-empty, controllers SHOULD immediately co-sign and distribute a `(root_epoch + 1, seq = 1)` `QuorumRevocationList` carrying forward active revocations (retained `revoked_devices` and unexpired `revoked_nonces`) so newly onboarded `root`/`mesh` hubs at `root_epoch + 1` receive and enforce them via gossip.
  - Ingesting a `QuorumRevocationList` never rotates `rv_seq` automatically; to revoke `edge_bootstrap` (`0x0F`) custody after revoking a high-risk un-rostered `QuorumGrant` peer (or on a periodic hygiene schedule), roots SHOULD issue a voluntary manifest update incrementing `rv_seq` per `R11`.
- **Cascading state sweep:** Ingesting a `QuorumRevocationList`, new manifest, or `QuorumGrant` update (or evicting a colliding squat) immediately executes Section 6.5.

### 6.4 `authorize_group_v2`, Re-Verification, and Mid-Session Grant Refresh

- `GroupBook::authorize_group_v2(group_id, local_device_id, local_static_pub, target_device_id, session_grant_opt, requested_cap, now_unix)`:
  1. **Fail closed & up-front live `QuorumGrant` validation:**
     - Fail closed if the group is unknown (`GroupNotFound`), `local_manifest` is expired (`now_unix >= local_manifest.expires_at`, `GroupUnauthorized`), OR either `local_device_id` or `target_device_id` appears in `local_manifest.revoked_members` or `active_crl.revoked_devices` (`GroupMemberRevoked`).
     - Whenever `session_grant_opt` is `Some(g)`, run the full zero-crypto live `QuorumGrant` validity check once up front: reject if `g.subject` appears in `local_manifest.members` (`GroupModeDenied`), if `g.subject` appears in `local_manifest.revoked_members` or `active_crl.revoked_devices` (`GroupMemberRevoked`), if `g.group_id != group_id`, `g.genesis_hash != local_manifest.genesis_hash`, `g.nonce` appears in `active_crl.revoked_nonces`, `!(g.not_before - 30 s <= now_unix < g.not_after)`, or `g.root_epoch > local_manifest.root_epoch` (`GroupUnauthorized`), OR zero-crypto `O(9)` surviving verified signer weights `sum_u32(current_weights of (g.verified_signers ∩ local_manifest.roots \ active_crl.revoked_devices)) < u32(local_manifest.threshold)` (`GroupQuorumInsufficient`).
  2. Parse `requested_cap` and verify R10 group scope (`group_id` or `group_id + "/..."`, `InvalidGroupCapabilityScope`). Refuse it with the same error when it holds `?` or `#` or a segment of only dots and spaces, as in `spec/groups-v1.md` Section 6. R10 is unchanged (of these it refuses `.` and `..` only), so that peers agree on which manifests and grants are valid.
  3. Resolve `local_mode` (and local caps) for `local_device_id`: if `local_device_id` is in `local_manifest.members` as `m_self`, require constant-time `m_self.static_pub == local_static_pub` (`GroupUnauthorized` on 64-bit `device_id` collision) and use its inline `m_self.mode` and `m_self.caps`; else if `GroupBook` holds a stored local `QuorumGrant` for `group_id`, re-verify it live at `now_unix` (`subject == local_device_id` and `subject_static_pub == local_static_pub` plus Step 1's exact zero-crypto live checks against `(local_manifest, active_crl)`) and use its `mode` and `caps`; otherwise fail closed (`GroupUnauthorized` / `GroupQuorumInsufficient`).
  4. **Self-capability check vs peer connectivity check:**
     - **If `target_device_id == local_device_id` (self-capability check, e.g. verifying local `group.send:<group_id>` before sealing outbound `0x01 DATA`):** Skip `can_group_peers_connect(local_mode, local_mode)`. Allow `requested_cap == "group.admin:" + group_id` iff `local_device_id` is in `local_manifest.roots` (`group.admin:<group_id>/<suffix>` is always denied). Otherwise, if `local_device_id` is in `local_manifest.members`, verify `member.caps` covers `requested_cap` (`session_grant_opt` already passed Step 1); else verify Step 3's live-verified stored local `QuorumGrant.caps` covers `requested_cap`, AND if `session_grant_opt` is `Some(g)`, require `g.subject == local_device_id` and `g.caps` covers `requested_cap` (`GroupUnauthorized` otherwise).
     - **If `target_device_id != local_device_id` (peer check):** Resolve `peer_mode`: if `target_device_id` is in `local_manifest.members`, require `g.subject == local_device_id` whenever `session_grant_opt` is `Some(g)` (`GroupUnauthorized` otherwise) and use `member.mode`; else require `session_grant_opt` is `Some(g)` with `g.subject == target_device_id` (`GroupUnauthorized` otherwise) and use `g.mode`. Enforce `can_group_peers_connect(local_mode, peer_mode)` (`GroupModeDenied`; `SessionMachine` and `GroupPool` also enforce session direction and `mesh` routing policy). Allow `requested_cap == "group.admin:" + group_id` iff `target_device_id` is in `local_manifest.roots` (`group.admin:<group_id>/<suffix>` is always denied); otherwise check `member.caps` or `g.caps` via `Capability::covers` (`GroupUnauthorized` otherwise).
- **Per-frame and `REKEY` re-checks:** `authorize_group_v2` re-runs immediately before sealing every `0x01`/`0x0B`/`0x0E`/`0x0F` write under the session writer lock and on every `0x04 REKEY`.
- **Mid-session `QuorumGrant` refresh (`0x0E kind = 0x04`) and hub/edge grant synchronization:** An established group-bound `spoke`/`observer`/`operator` -> `root`/`mesh` session, OR an unbound ordinary `1:1` `group_v2: true` admin push session (`session.group_id() == None`), MAY carry a fresh `QuorumGrant` via `0x0E kind = 0x04` (and `hub -> edge` via `EpochBatch.quorum_grant`).
  - **Hub sender rule (`hub -> edge` `0x0E kind = 0x04` or `EpochBatch.quorum_grant` on bound `Some(G)`):** Before/upon transmitting `new_grant` (`subject == E`), verify `new_grant` against `local_manifest` (or `EpochBatch.tip`) per Section 6.2 and enforce monotonic `(root_epoch, not_before)` against `cur_session_grant` (refusing stale rollback with `GroupSeqRollback`; byte-identical match is an idempotent no-op). After emitting `new_grant`, if `(local_mode, new_grant.mode)` or `mesh` routing policy is disallowed, close the session (`GroupModeDenied`) and purge disallowed `V2PeerSecrets`; otherwise atomically update `session_grant_opt = Some(new_grant)` and call `session.set_group_session_binding(Some(G), Some(local_mode), Some(new_grant.mode))` without dropping streams.
  - **Receiver verification (`0x0E kind = 0x04`):** Excess `kind = 0x04` refreshes above `1` per `10 s` per session are dropped pre-verification. Run role-parameterized Section 6.2 verification against `local_manifest` (plus Section 7.3 Step 3 unbound active-`root`/CRL checks when `session.group_id() == None`, enforcing `now_unix < local_manifest.expires_at` and sender/subject CRL checks) and reject mismatches (`GroupUnauthorized` / `GroupMemberRevoked` / `GroupModeDenied`). Post-verification handling splits by receiver role:
    - **Edge subject receiving `hub -> edge` `0x04` (bound or unbound):** Evaluate `GroupBook`'s stored local `QuorumGrant` `cur` at `now_unix` against `(local_manifest, active_crl)` per Steps 1/3:
      - If `cur` is `Some` and live-valid and canonical signing bytes differ with `(new_grant.root_epoch, new_grant.not_before) <= (cur.root_epoch, cur.not_before)`, reject with `GroupSeqRollback` without modifying `GroupBook` or running Section 6.5 (`not_before` MAY be bumped up to `now_unix + 30` per Section 6.2 Step 1 for sub-second cooperative replacement).
      - Otherwise (whether `cur` is `None`, no longer live-valid, strictly newer `(root_epoch, not_before)`, OR byte-identical to live-valid `cur`): persist `new_grant` if different, keep any unbound `None` session unbound and open (MUST NOT close it or call `set_group_session_binding`), atomically update `session_grant_opt = Some(new_grant)` on all surviving bound `Some(G)` sessions on `E`, run Section 6.5's sweep for `new_grant.group_id` (closing disallowed sessions such as `edge -> mesh` when `new_grant.mode` violates `mesh` routing policy with `GroupModeDenied` and purging disallowed `V2PeerSecrets`, and updating `set_group_session_binding` on surviving `Some(G)` sessions), and queue an outbound `edge -> hub` `0x0E kind = 0x04` (`new_grant`, paced `<= 1 / 10 s`) on every surviving `Some(G)` session whose active grant changed other than a bound session that just delivered `new_grant`.
    - **Hub receiving `edge -> hub` `0x04` (permitted ONLY when `session.group_id() == Some(G)`):** Evaluate `cur_session_grant` at `now_unix` against `(local_manifest, active_crl)`. Byte-identical match against live-valid `cur_session_grant` is an idempotent no-op; differing bytes with `(new_grant.root_epoch, new_grant.not_before) <= (cur_session_grant.root_epoch, cur_session_grant.not_before)` reject with `GroupSeqRollback`. Otherwise enforce Section 6.1 `(local_mode, new_grant.mode)` and `mesh` routing policy (closing `GroupModeDenied` and purging disallowed `V2PeerSecrets` if disallowed), or atomically update `session_grant_opt = Some(new_grant)` and call `session.set_group_session_binding(Some(G), Some(local_mode), Some(new_grant.mode))` without dropping streams.
  - **Earlier grants:** A newer grant replaces the earlier one only on its session. At admission each grant is judged by itself (Step 1), so an earlier one that is still live-valid is accepted. To end it before its `not_after`, the roots sign a `QuorumRevocationList` (Section 6.3) with its `nonce` in `revoked_nonces`. The list binds only endpoints that have stored it, so it SHOULD reach every `root` and every `mesh` member that routes edges.
- **`GroupBook::verified_member_pins_v2(group_id, now_unix)` / `GroupPoolV2::verified_member_pins()`:** Returns active verified **inline** `(device_id, mode, static_pub, signing_pub_hash, caps)` entries only (never `QuorumGrant`-only edges), excluding `revoked_members` and `active_crl.revoked_devices` (empty / error if expired). The pool also leaves out members the local roster revokes. `GroupPoolV2::subscribe_member_pins()` exposes a `watch::Receiver` notification whenever manifest state, `active_crl`, or expiry changes so out-of-band data-plane channels tear down stale peers immediately.

### 6.5 Cascading State Sweep

Ingesting a `QuorumRevocationList`, new manifest, or `QuorumGrant` update, toggling `mesh_routes_edges`, crossing manifest/grant expiry, executing local `forget`, or evicting a colliding squat executes the state transitions summarized below:

| Event | Listeners (`Direct` / `/v2/relay` / `P2pV2Listener`) | Mailboxes (`group_mailbox` / `group_edge_mailbox`) | Secrets (`0x0B` / `0x0F` / inline `V2PeerSecrets` / edge-LRU) | Live sessions |
|---|---|---|---|---|
| Manifest `seq`-only advance (no `rv_seq` bump) | Abort and re-bind `v2:hub` `/v2/relay` and `seq`-keyed sibling `P2pV2Listener` with the `new.seq`-derived secret; keep `Direct` and `rv_seq`-keyed `v2:edge` `/v2/relay` and edge `P2pV2Listener` bound | Abort and re-register `group_mailbox` (`new.seq`); keep `group_edge_mailbox` (`rv_seq` unchanged) | Auto-rebind held `0x0B` to `new.seq`; keep `0x0F`, inline `V2PeerSecrets`, and edge-LRU entries | Keep valid sessions; update `set_group_session_binding` on mode changes |
| `rv_seq` rotation (voluntary or forced) | Immediately tear down active and hourly-draining `P2pV2Listener` endpoints; keep `Direct` if still authorized | Re-register `group_mailbox` and `group_edge_mailbox` only once new-`rv_seq` `0x0B`/`0x0F` installs | Drop held `0x0B` and `0x0F` secrets (and standalone `0x0F` slot on hubs); retain still-active pairwise/edge-LRU `V2PeerSecrets` | Keep sessions for unrevoked, authorized peers; close revoked or newly disallowed sessions |
| Inline member removal/revocation | Local: tear down all group listeners and active/draining `P2pV2Listener` endpoints. Remote: keep hub listeners | Local: unregister all group/edge mailboxes. Remote: re-sync after forced `rv_seq` bump | Local: purge `0x0B`, `0x0F`, and all `V2PeerSecrets`. Remote: drop removed peer's `V2PeerSecrets`/edge-LRU + rotate `0x0B`/`0x0F` | Close affected peer sessions (all sessions if local); cancel queued writes |
| `QuorumRevocationList` revocation (peer or local self-revocation) | Local: tear down all group listeners and active/draining `P2pV2Listener` endpoints. Remote: keep hub listeners | Local: unregister all group/edge mailboxes. Remote: unchanged (`rv_seq` does not auto-rotate) | Local: purge `0x0B`, `0x0F`, and all `V2PeerSecrets`. Remote: drop revoked peer's inline `V2PeerSecrets` and edge-LRU entries | Close revoked peer sessions (all sessions if local); cancel queued writes |
| Demotion (`root`/`mesh` -> `spoke`/`observer`) | Into `observer`: stop inbound `Direct` and all `P2pV2Listener` endpoints. Into `spoke`: tear down sibling `P2pV2Listener`; bind edge `P2pV2Listener` only when inline `spoke` holds new-`rv_seq` `0x0F` | Unregister `group_mailbox`; into `observer`: unregister `group_edge_mailbox`; into inline `spoke`: register `group_edge_mailbox` only with valid new-`rv_seq` `0x0F` | Drop held `0x0B` and stop forwarding `0x0B`; keep `0x0F` only for inline `spoke` at new `rv_seq` (else purge) | Close sessions violating Section 6.1 (`GroupModeDenied`, e.g. inbound to `observer` or `spoke <-> spoke`); update binding on survivors |
| Promotion (`QuorumGrant` -> inline or `{spoke,observer,operator}` -> `{mesh,root}`) | `{spoke,observer,operator} -> {mesh,root}` with `rv_seq` unchanged: tear down prior inline-`spoke` `P2pV2Listener`; defer hub `P2pV2Listener` until `0x0B` installs | Unregister prior inline-`spoke` `group_edge_mailbox`; defer hub `group_mailbox` + separate-WS `group_edge_mailbox` until `0x0B` installs | Clear stored local `QuorumGrant`; migrate `(G, m.device_id)` edge-LRU to inline slot (purge on static-key mismatch); retain current-`rv_seq` `0x0F` outbound-only until `0x0B` installs, then zeroize standalone `0x0F` | Upgrade surviving `Some(G)` in place (`session_grant_opt = None`, update binding); withhold unsolicited `0x0E {0x01..0x03}`/`0x0B`/`0x0F` until peer evidences `>= M_prom`; close disallowed links (`GroupModeDenied`) |
| `mesh_routes_edges` toggle | Enable (with `0x0B` + hints): bind edge `P2pV2Listener`. Disable (`unrouted mesh`): tear down active/draining edge `P2pV2Listener` immediately | Enable: register separate-WS `group_edge_mailbox`. Disable: unregister `group_edge_mailbox` immediately | Keep `0x0B` and inline `V2PeerSecrets`; on disable, purge disallowed edge `V2PeerSecrets` / edge-LRU entries | On disable, close disallowed edge links (`GroupModeDenied`) |
| Manifest expiry | Immediately tear down all group/edge relay mailboxes and active/draining `P2pV2Listener` endpoints | Unregister `group_mailbox` and `group_edge_mailbox` | Keep manifest stored for `seq`/fork checks; authorization fails closed (`GroupUnauthorized`) | Close/reject active sessions and fail closed on per-frame `authorize_group_v2`; only the outbound catch-up links of Section 6.6 may be opened |
| Local `QuorumGrant` expiry/quorum-loss | Stop any group listeners/endpoints (none allowed for `QuorumGrant` peers) | None registered (fail closed if any existed) | Clear `local_grant`/`verified_local_grant`, purge `0x0F` edge secrets and cached `V2PeerSecrets` | Close all group-bound sessions (`GroupUnauthorized` / `GroupQuorumInsufficient`) |
| Local `forget` | Pool stops/closes its listeners and active/draining `P2pV2Listener` endpoints on next refresh/close | Unregister `group_mailbox` and `group_edge_mailbox` | Remove `groups_v2[group_id]` and prune `pending_epoch_catchups`; retain durable `R12` signing guards (`last_signed_seq`, `pending_epoch_opening`) | Disconnect and close all group-bound sessions |

Execution order for the cascading sweep:

1. **Hub-side inline promotion upgrade and unconditional edge-LRU sweep (before `session_grant_opt` closure):**
   - For every live group-bound `Some(G)` session holding `session_grant_opt == Some(g)` (`g.subject == peer_device_id`) where `peer_device_id` is now an active, CRL-clean inline member `m` in `local_manifest.members`: verify constant-time `authenticated_peer_static == m.static_pub` (closing with `GroupUnauthorized` and dropping `V2PeerSecrets` on 64-bit `device_id` collision) and verify `(new_local_mode, m.mode)`, session direction, and `mesh` routing policy against Section 6.1 (closing with `GroupModeDenied` and dropping `V2PeerSecrets` if disallowed). Otherwise upgrade in place: set `session_grant_opt = None`, migrate cached `(G, peer_device_id)` `V2PeerSecrets` from the `MAX_EDGE_PEERS_TOTAL` edge LRU cache into `(G, peer_device_id)`'s inline per-member slot, and call `session.set_group_session_binding(Some(G), Some(new_local_mode), Some(m.mode))` without closing the session.
   - **Unconditional edge-LRU sweep (even with zero live sessions open):** For every active, CRL-clean inline member `m` in `local_manifest.members`, inspect any `(G, m.device_id)` entry in the edge LRU cache. If constant-time `cached_peer_static != m.static_pub` or `(new_local_mode, m.mode)` / `mesh` routing policy disallows connectivity, purge it; otherwise move its `V2PeerSecrets` into `(G, m.device_id)`'s inline slot if empty (discarding the edge-LRU duplicate if already populated).
2. **Promoted-peer in-place upgrade and transitional `0x0F -> 0x0B` bridge (before `session_grant_opt` closure):**
   - When `local_device_id` enters `local_manifest.members` as inline `m_self`: check constant-time `m_self.static_pub == local_static_pub` (on 64-bit `device_id` collision, treat `local_device_id` as absent/un-membered and fail closed in Step 4).
   - When matched, clear any stored local `QuorumGrant` in `GroupBook`, close any live `Some(G)` session violating Section 6.1 (`GroupModeDenied`, purging disallowed `V2PeerSecrets`), and on surviving `Some(G)` links atomically clear `session_grant_opt = None` and call `session.set_group_session_binding(Some(G), Some(m_self.mode), Some(new_peer_mode))`.
   - Whenever `local_device_id` upgrades from `{Spoke, Observer}` (inline or `QuorumGrant`) or `QuorumGrant Operator` into `Mesh` or `Root` (`M_prom`), withhold unsolicited `0x0E kind in {0x01, 0x02, 0x03}`, `0x0B`, and `0x0F` pushes on every surviving pre-promotion `Some(G)` session until that peer evidences `(root_epoch, seq) >= (M_prom.root_epoch, M_prom.seq)` (via handshake/gossip or an ingested `0x0E` bundle from that peer).
   - Across promotions into `mesh` or `root` with `rv_seq` unchanged: immediately unregister any prior inline-`spoke` `group_edge_mailbox` on `/v2/relay` (and tear down active and hourly-draining `P2pV2Listener` endpoints); defer registering hub `group_mailbox`, separate-WebSocket `group_edge_mailbox(local_device_id)`, hub `P2pV2Listener` endpoints, and inbound `edge_bootstrap` admission until `0x0B` for `local_manifest.seq` installs; retain valid current-`rv_seq` `0x0F` strictly outbound-only (for outbound `msg1` and `/v2/relay` `group_edge_mailbox(root_device_id)` bootstrap fallback to active `root`s) until `0x0B` installs.
   - Once `0x0B` installs (or `rv_seq` rotates), purge and zeroize the standalone `0x0F` edge-secret slot; hubs thereafter derive `edge_bootstrap = derive_edge_bootstrap(group_rendezvous_key, genesis_hash)` from `0x0B` and register mailboxes/listeners per Section 6.1.
3. **Peer closure and secret eviction:** Close live group-bound sessions, cancel queued writes, and drop cached `V2PeerSecrets` (including edge-LRU entries) for:
   - any peer in `revoked_members` or `active_crl.revoked_devices`;
   - any peer the local roster revokes (`spec/groups-v1.md` Section 8.1, local revocation), inline or `QuorumGrant` (a grant names no signing key, so its subject matches by `device_id` or static key only); the same check applies to dial, admission, `msg1` candidates, member pins, and every write;
   - any remaining `QuorumGrant` session (`session_grant_opt == Some(g)`) whose `g` is no longer live-valid at `now_unix` (expired `not_after`, `nonce` in `active_crl.revoked_nonces`, `g.root_epoch > local_manifest.root_epoch`, surviving `g.verified_signers ∩ local_manifest.roots \ active_crl.revoked_devices` below `local_manifest.threshold`, or inline subject without active clean match from Step 1);
   - any peer whose updated `(local_mode, peer_mode)`, connection direction, or `mesh` routing policy violates Section 6.1.
4. **Local self-removal, CRL revocation, and manifest expiry:**
   - If `local_device_id` is in `active_crl.revoked_devices`, matches `local_manifest.members` only with mismatched `static_pub`, or is absent from `local_manifest.members` without a valid unrevoked `QuorumGrant`: close all sessions for the group and purge cached `V2PeerSecrets`, `0x0B` secrets, `0x0F` edge secrets, group listeners, group/edge relay mailboxes, and active/draining `P2pV2Listener` endpoints.
   - When `now_unix >= local_manifest.expires_at`, immediately tear down group/edge relay mailboxes and active/draining `P2pV2Listener` endpoints (`spec/groups-v1.md` Section 8.2).
5. **Local demotion and `mesh` routing disablement:**
   - On any local transition into `observer` (inline `spoke -> observer` or `root`/`mesh -> observer`), immediately stop inbound group listeners and all group/edge relay mailboxes (and drop held `0x0B`, stop forwarding `0x0B`, and unregister `group_mailbox` when coming from `root`/`mesh`).
   - On local demotion from `root`/`mesh` to `spoke`, immediately drop held `0x0B`, stop forwarding `0x0B`, and unregister `group_mailbox` (using `group_edge_mailbox` only when `min_wire_version == 2`, inline `spoke`, `relay_listen` set, matching `/v2/relay` or `iroh://v2` hints configured, and valid new-`rv_seq` `0x0F` held).
   - When `mesh_routes_edges` becomes `false` (`unrouted mesh`), immediately unregister `group_edge_mailbox`, tear down active/draining edge `P2pV2Listener` endpoints, close disallowed edge links (`GroupModeDenied`), and purge disallowed edge secrets.
6. **`rv_seq` rotation, `seq`-only advance, and binding refresh:**
   - Whenever `rv_seq` rotated, drop held `0x0B`/`0x0F` secrets and immediately tear down active and hourly-draining `P2pV2Listener` endpoints.
   - On a non-revoking `manifest.seq` advance (`rv_seq` unchanged), rotate/tear down only the `seq`-keyed sibling `group_mailbox` `P2pV2Listener` while leaving the `rv_seq`-keyed `group_edge_mailbox` `P2pV2Listener` bound.
   - Update `session.set_group_session_binding(Some(group_id), Some(new_local_mode), Some(new_peer_mode))` on every surviving group-bound session whose local or peer mode changed. On demotion or routing disablement above, tear down corresponding active and hourly-draining `P2pV2Listener` endpoints immediately as well (`spec/groups-v1.md` Section 8.2).

**Leaving a group.** Local `forget` refuses an active `root`, which keeps its signing duty. It is allowed when the local roster revokes the peer that pushed the group on first contact, or when the roots the local roster does not revoke hold fewer votes than `threshold`. `R12` signing guards always stay.

### 6.6 Catch-Up With an Expired Manifest

An endpoint is **lapsed** when `now_unix >= local_manifest.expires_at` and it would hold the group if the manifest were still live: an inline member that is not revoked and whose static key matches, or the subject of a stored `QuorumGrant` that is still before its own `not_after`. A lapsed endpoint MAY fetch the manifest that replaces the expired one. Everything else about expiry stays as it is.

- **Dial only.** It MAY dial a `root` or `mesh` member of its stored manifest that is not in `revoked_members`, not in `active_crl.revoked_devices`, not revoked by the local roster, and allowed by Section 6.1. It MUST NOT admit an inbound group session, so a sender that dials it sees it as offline. A direct listener MAY be open, and refuses every group session until a live manifest is stored. Relay mailboxes stay unregistered (Section 6.5 Step 4).
- **Unchanged handshake.** `SessionHello`, dial secrets, and key checks are those of Sections 7.1 and 8.1. The responder sees an older `(root_epoch, seq)`, as it does from any member that is behind, and applies the same admission: the peer is active in the responder's current manifest or holds a valid grant, is not revoked there, and is not revoked by the responder's roster. A peer that fails gets no session and no `0x0E`, `0x0B`, or `0x0F` frame.
- **Data sent to a lapsed endpoint is lost.** Nothing in the handshake tells the responder that the endpoint is lapsed. A `root` or `mesh` member that sends application data on the catch-up link before the endpoint has stored a live manifest can report it as delivered, and the endpoint drops it. An application that needs a receipt has to send one of its own.
- **Who can help.** A `mesh` member serves a newer manifest of the same `root_epoch` and the `QuorumRevocationList`. After a root change the endpoint also needs the epoch openings, which only a `root` retains, so only a `root` can bring it back.
- **Frames on the link.** Until a live manifest is stored:

| Frame | Lapsed endpoint receives | Lapsed endpoint sends |
|---|---|---|
| `0x0E` `GroupManifestV2`, `EpochBatch` | Verify and ingest as usual | Never |
| `0x0E` `QuorumRevocationList` | Verify and ingest; the subject of a grant drops it until the manifest is stored | Never |
| `0x0E` `QuorumGrant`, `GroupSyncSummary` | Drop | Never |
| `0x0B`, `0x0F` | Drop | Never |
| `0x01 DATA`, streams | Drop | Never |

- **Back to normal.** When a live manifest is stored, the endpoint checks the link's peer against that manifest (Section 6.5 Steps 1 to 5) and closes the link or keeps it as an ordinary group session. `0x0B` and `0x0F` that follow on it are then handled as in Section 6.5.
- **Retries.** A lapsed endpoint SHOULD ask by itself and MUST back off between failed rounds. It has at most one dial or catch-up link per peer in flight, and a peer that sends nothing new MUST NOT delay the others. After the first failed round of a lapse the runtime reports the expiry once as an audit event. Two lapsed endpoints refuse each other. When every endpoint is lapsed, only a new manifest from the `root`s helps.

---

## 7. Wire Framing and Handshake Negotiation

### 7.1 `SessionHello` Extensions

To preserve `#[serde(deny_unknown_fields)]` compatibility with frozen v1 peers (`spec/wire-v1.md` Section 5):

```jsonc
SessionHello = {
  "device_id": string,
  "grant"?: Grant,
  "crl_seq"?: uint64,
  "groups"?: [{ "group_id": string, "seq": uint64 }],                         // v1 groups only
  "route_seq"?: uint64,
  "upgrade"?: [string],                                                        // negotiated upgrade capabilities (spec/wire-v1.md Section 5.3); omitted when empty
  "group_v2"?: bool,                                                         // true only; omitted when false
  "groups_v2"?: [{                                                           // exact len == 1 when present; omitted otherwise
    "group_id": string,
    "seq": uint64,
    "root_epoch": uint64,
    "crl_epoch"?: uint64,                                                    // present iff crl_seq is present
    "crl_seq"?: uint64                                                       // omitted when no CRL held
  }],
  "quorum_grant"?: QuorumGrant                                               // omitted when unset
}
```

- `HostHello` (`msg2`) is unchanged by `groups-v2` (retaining `spec/wire-v1.md` Section 5.3 `upgrade`). `GroupSeqV1` (`groups`) is unchanged (`{group_id, seq}`).
- **Strict parse & responder session-admission rules:**
  - MUST reject explicit JSON `null` for `group_v2`, `groups_v2`, `crl_epoch`, `crl_seq`, or `quorum_grant`, explicit `"group_v2": false`, or `"groups_v2"` with `len != 1` (including `[]` or `>= 2` entries) at parse time.
  - In the `groups_v2` entry: MUST require well-formed `group_id`, `1 <= seq <= MAX_GROUP_V2_SEQ`, `1 <= root_epoch <= MAX_GROUP_V2_SEQ`, and `crl_epoch` and `crl_seq` either both present (`1..=MAX_GROUP_V2_SEQ`) or both omitted.
  - Reject `SessionHello.quorum_grant` at parse/admission unless `group_v2 == Some(true)`, `groups_v2` has `len == 1` with `groups_v2[0].group_id == quorum_grant.group_id`, and v1 `grant` and `groups` are omitted.
  - Unlike v1 groups (`spec/groups-v1.md` `floor_wire == wire`), v2 groups accept `wire >= local_manifest.min_wire_version` (`GroupHub::accept` and `GroupPool` route Wire v1 or Wire v2 sessions when `min_wire_version == 1`, and reject Wire v1 with `GroupWireDowngrade` when `min_wire_version == 2`).
  - When `min_wire_version == 1`, `QuorumGrant` peers MUST hold an `Active` v1-CRL-clean ordinary `Roster` entry matching `grant.subject_static_pub` with `min_wire_version <= wire` at **every** session admission (including cached per-group `V2PeerSecrets` reconnects, so revoking that ordinary `Roster` entry fails closed). Un-rostered `QuorumGrant` admission requires `min_wire_version == 2` (preserving Wire v1 `SessionMachine` `lookup_active_by_static` checks and rejecting un-rostered `QuorumGrant` with `GroupWireDowngrade` on Wire v1 or `GroupUnauthorized`).
  - At responder admission on **every** v2 group sibling/edge session across both Wire v1 (`min_wire_version == 1` via manifest member pins or `Active` `Roster`) and Wire v2 (dialing over `pair_bootstrap`, `edge_bootstrap`, per-group `V2PeerSecrets`, or `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret` with `min_wire_version <= 2`), require `group_v2 == Some(true)`, `groups_v2` has `len == 1` matching `G`, and v1 `grant` and `groups` omitted (`GroupUnauthorized` otherwise).
  - When `msg1` matched an `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret`, `GroupHub::accept` (and standalone `GroupPool` listeners) MUST route `groups_v2 = [G]` sessions into group `G` as bound `Some(G)` (rejecting `GroupNotFound`/`GroupUnauthorized` if unknown/expired) while keeping omitted-`groups_v2` sessions unbound (`None`), commit newly derived `V2PeerSecrets` ONLY to group `G`'s per-group store without mutating ordinary `Roster` `(reconnect_secret, mailbox_secret)`, and raise `Roster.min_wire_version` to `2` per `spec/wire-v2.md` Section 3.1.1 strictly **after** Section 8.1 bootstrap commit succeeds.
  - **Pre-promotion `msg3` and commit catch-up admission:**
    - Applies when an authenticated initiator at `msg3` (or at Section 8.1 bootstrap commit re-verification if `M_prom` arrived between `msg3` and commit) is an active, CRL-clean inline member `m` in `local_manifest.members` (`m.mode in {"root", "mesh", "spoke", "observer"}`, constant-time `peer_static == m.static_pub`, `SessionHello.device_id == m.device_id`) and `SessionHello.quorum_grant` is `Some(g)`.
    - If `(groups_v2[0].root_epoch, groups_v2[0].seq) < (local_manifest.root_epoch, local_manifest.seq)` AND `g` is syntactically well-formed (`len <= MAX_QUORUM_GRANT_LEN`, `v == 2`, `g.group_id == G`, `g.genesis_hash == local_manifest.genesis_hash`, `g.subject == m.device_id`, `g.subject_static_pub == m.static_pub`), treat `g` as superseded by `m`'s inline promotion: skip Section 6.2 Step 2 inline rejection and `g` signature checks, enforce Section 6.1 `(local_mode, m.mode)`, direction, and `mesh` routing policy, admit/commit as inline `m` with `session_grant_opt = None` and `peer_mode = m.mode`, migrate any matched `(G, m.device_id)` edge-LRU `V2PeerSecrets` into `m`'s inline slot on `Established` (or commit directly into `m`'s inline slot purging any stale edge-LRU duplicate on bootstrap/`Roster` commit without modifying ordinary `Roster` secrets), and deliver `M_prom` (`0x0E`) + `0x0B`/`0x0F` post-`Established` once bootstrap commit completes.
    - Reject with `GroupModeDenied` whenever `(peer_epoch, peer_seq) >= (local_epoch, local_seq)` or on any mid-session `0x0E kind = 0x04`.
- **Privacy & opt-in rules:**
  - Ordinary non-group 1:1 sessions MUST omit `group_v2`, `groups_v2`, and `quorum_grant` (preserving frozen v1 interop), except when explicitly initiating a `groups-v2` administrative push (`group_v2: true` with `groups_v2` and `quorum_grant` omitted). That opt-in `group_v2: true` flag is caller-selected only; because `HostHello` is unchanged, a pre-`groups-v2` v1 peer rejects the opt-in `SessionHello` via `deny_unknown_fields` and fails closed without affecting ordinary non-group sessions.
  - Group sibling/edge dials MUST set `group_v2: true`, omit v1 `grant` and `groups`, and advertise **only the single group being dialed** in `groups_v2` (`len == 1`), never disclosing unrelated groups, plus `quorum_grant` when authenticating as an un-membered `spoke`/`observer`/`operator`.
- **Bidirectional gossip & sync selection (`0x0E`):**
  - Responders MUST NOT emit `0x0E` or `0x0F` unless `SessionHello` carried `group_v2 == true` or `groups_v2`. When a Wire v2 `Some(G)` session was admitted via `pair_bootstrap`, `edge_bootstrap`, or an ordinary `Roster` `reconnect_secret`, responders MUST hold all post-`Established` `0x0E` / `0x0B` / `0x0F` pushes until the initiator's Section 8.1 bootstrap commit frame arrives and commit re-verification completes.
  - Outbound `0x0E` writers (both responder and initiator) MUST serialize one bundle at a time (`MAX_INFLIGHT_BUNDLES_PER_SESSION = 1`, completing `chunk_idx == total_chunks - 1` before beginning the next `bundle_id`) and pace outbound bundle completions against `BUNDLE_TX_RATE_WINDOW_MS = 11_000 ms` (`>= 11 s`, a conservative 1 s margin over the receiver's `10 s` rolling `MAX_BUNDLE_COMPLETIONS_PER_10S = 4` window; local pacing refusal returns `CoreError::NotReady`) so multi-page `EpochBatch` + CRL transfers never trigger `ProtocolViolation`. When a hub sends `0x0E kind = 0x04` or `EpochBatch.quorum_grant` over a group-bound `Some(G)` session, it MUST also apply Section 6.4's hub-sender `session_grant_opt` synchronization rule.
  - When responder holds newer manifest state:
    - If `local_epoch > peer_epoch`: responder queues paginated `EpochBatch` (`kind = 0x02`) from `peer_epoch + 1`, except when a `mesh` or checkpoint-onboarded responder lacks verified intermediate epoch-opening manifests starting at `peer_epoch + 1` (**unconditionally** excluding every checkpoint-seeded `M_cp` for any `peer_epoch < checkpoint_root_epoch`), in which case it omits the `EpochBatch` (and CRL) push rather than failing the session.
    - If `local_epoch == peer_epoch && local_seq > peer_seq`: responder queues `GroupManifestV2` (`kind = 0x01`) if `local_seq - peer_seq <= MAX_GROUP_V2_SEQ_JUMP`, or `EpochBatch { epoch_manifests: [], tip: local_manifest }` (`kind = 0x02`) if `local_seq - peer_seq > MAX_GROUP_V2_SEQ_JUMP`.
  - Responder queues `QuorumRevocationList` (`kind = 0x03`) iff ALL THREE hold: `local_crl.root_epoch == local_manifest.root_epoch`, AND (`local_manifest.root_epoch == peer_epoch` OR (`local_manifest.root_epoch > peer_epoch` AND responder actually queued the `EpochBatch` advancing the peer to `local_manifest.root_epoch`)), AND `(local_crl.root_epoch, local_crl.seq) > (peer_crl_epoch.unwrap_or(0), peer_crl_seq.unwrap_or(0))`. Carried-over prior-epoch `active_crl` (`local_crl.root_epoch < local_manifest.root_epoch`) is NEVER gossiped to peers.
  - On an authenticated `root` or `mesh` session, responder queues one `0x0E kind = 0x05` (`GroupSyncSummary`, `<= 256 B` JSON `{ "v": 2, "group_id", "root_epoch", "seq", "crl_epoch"?, "crl_seq"? }`, enforcing `deny_unknown_fields`, no JSON `null`, well-formed `group_id`, `1 <= root_epoch, seq <= MAX_GROUP_V2_SEQ`, and `crl_epoch`/`crl_seq` either both in `1..=MAX_GROUP_V2_SEQ` or both omitted) iff:
    - `(peer_epoch, peer_seq) > (local_epoch, local_seq)`, OR
    - `peer_crl_epoch == Some(max(local_epoch, peer_epoch))` AND `(peer_crl_epoch.unwrap(), peer_crl_seq.unwrap()) > (local_crl_epoch.unwrap_or(0), local_crl_seq.unwrap_or(0))`.
  - On receiving `GroupSyncSummary`, the initiator pushes the matching `EpochBatch` (omitting if a `mesh` or checkpoint-onboarded node lacks verified intermediate history starting at `resp_epoch + 1`, unconditionally never serving any checkpoint-seeded `M_cp` for `resp_epoch < checkpoint_root_epoch`) or `GroupManifestV2` delta.
  - The initiator pushes `local_crl` (`kind = 0x03`) ONLY when `local_crl.root_epoch == local_manifest.root_epoch`, AND (`local_manifest.root_epoch == resp_epoch` OR (`local_manifest.root_epoch > resp_epoch` AND initiator queued `EpochBatch` advancing responder to `local_manifest.root_epoch`)), AND `(local_crl.root_epoch, local_crl.seq) > (resp_crl_epoch.unwrap_or(0), resp_crl_seq.unwrap_or(0))`.
  - **Manifest ahead of stream data:** Before each `0x01 DATA` of a byte stream (Section 8.2), a `root` or `mesh` sender whose stored manifest is newer than what it sent on this session and than what the peer is known to hold or has named (`SessionHello`, `GroupSyncSummary`, or a bundle) SHOULD send it first, so that the peer judges the data by it:
    - If it knows what the peer holds (`SessionHello`, a verified manifest from the peer, or what it sent itself), it sends the delta selected above, without the CRL. It counts the manifest as sent only after every bundle of it went out.
    - An initiator that does not know it sends its current `GroupManifestV2` (`kind = 0x01`) unasked, at most once per peer and version in one process. It MUST NOT do so while the promotion hold of Section 6.5 applies, after its own promotion from an edge mode in this process, or while it keeps a `0x0F` outbound-only (same section), because a peer that still lists it as an edge closes the session (Section 7.3).
    - A receiver that already holds the identical manifest ignores it.
  - Only active `root`s deliver `0x0B` (to `root`/`mesh`) or `0x0F` (to `spoke`/`observer`/un-rostered `operator`, withholding `0x0F` from `Roster`-paired `operator`s per `R11`).

### 7.2 New Frames `0x0E GROUP_BUNDLE` and `0x0F GROUP_EDGE_BOOTSTRAP`

- **`0x0A GROUP_MANIFEST` stays v1-only (`v == 1`).** All v2 manifests and artifacts travel via `0x0E GROUP_BUNDLE`.
- **Wire v2 padding requirement:** Both `0x0E` and `0x0F` MUST travel exclusively inside `0x09 PADDED` on Wire v2 (`is_padded_only_frame` in `crates/tendril-core/src/v2.rs`); bare `0x0E` or `0x0F` on Wire v2 is rejected (`UnknownInnerFrameType`). A Wire v2 session with padding disabled cannot send or receive `0x0E` or `0x0F`.
- **`0x0B GROUP_RENDEZVOUS` (group-bound check):** Retains `spec/groups-v1.md` wire layout (`20 B group_id || 8 B seq_be || 32 B key`), and on group-bound sessions (`groups_v2 = [G]`) rejects `frame.group_id != G` (`GroupUnauthorized`), alongside `R11` sender/local-member and `edge_bootstrap_hash` checks.
- **`0x0F GROUP_EDGE_BOOTSTRAP`:** Exact 60-byte payload `20 B ASCII group_id || 8 B uint64_be rv_seq || 32 B edge_bootstrap`, stored in zeroizing memory and redacted in `Debug` output (`validate_inner_payload` checks only the generic `<= MAX_APP_DATA_LEN` ceiling, matching `0x0C` and `0x0E`, whereas `0x0D PATH_UPGRADE` validates eagerly via `MAX_PATH_UPGRADE_LEN` and `PathUpgradeMsg::decode`, while `decode_group_edge_bootstrap_frame` enforces `len == 60`, `is_valid_group_id`, and `1 <= rv_seq <= MAX_GROUP_V2_SEQ` after Section 7.3 Step 2 negotiation gating). Unsolicited `0x0F` when `!session.supports_group_v2()` follows Section 7.3 Step 2 (initiator discards before parse; responder closes). On group-bound sessions (`groups_v2 = [G]`), reject `frame.group_id != G` (`GroupUnauthorized`).
- **`0x0E GROUP_BUNDLE` binary chunk layout** (`validate_inner_payload` checks generic `<= MAX_APP_DATA_LEN` ceiling only, leaving negotiation drop to Section 7.3 step 2):

```text
offset  bytes  field         value
0       4      bundle_id     uint32_be (>= 1; non-zero sender stream tag)
4       1      kind          0x01 = GroupManifestV2 (JSON)
                             0x02 = EpochBatch (JSON)
                             0x03 = QuorumRevocationList (JSON)
                             0x04 = QuorumGrant (JSON, mid-session grant refresh)
                             0x05 = GroupSyncSummary (JSON <= 256 B)
5       4      total_len     uint32_be (1..=524_288)
9       2      chunk_idx     uint16_be (0..total_chunks - 1)
11      2      total_chunks  uint16_be (1..=32)
13      N      chunk_bytes   1..=MAX_BUNDLE_CHUNK_PAYLOAD (65_486 B)
```

For Wire v2 sessions with a custom `PaddingPolicy`, compute `max_chunk = min(MAX_BUNDLE_CHUNK_PAYLOAD, max_bucket - 17)`. Senders MUST refuse locally without sending (and without mutating cipher state) if `max_bucket < 18`, if `total_len > max_chunk` while `max_chunk < MIN_NON_FINAL_CHUNK_LEN` (`1024`), or if `ceil(total_len / max_chunk) > MAX_BUNDLE_CHUNKS` (`32`). All `0x0E` senders MUST serialize `<= 1` in-flight bundle at a time and pace completions to stay strictly within `MAX_BUNDLE_COMPLETIONS_PER_10S` (`4` per rolling `10 s`).

### 7.3 `0x0E` Receive-Check Order and Anti-DoS Bounds

To enforce mode and group-binding gates in `tendril-core` without holding `GroupBook`, `SessionMachine` exposes `set_group_session_binding(group_id: Option<String>, local_mode: Option<GroupMemberMode>, peer_mode: Option<GroupMemberMode>)` and `set_group_v2_supported(bool)`. After AEAD decryption and (Wire v2) `0x09` unpadding, receivers execute in order:

1. **Tag & Padding.** Confirm `0x0E` arrived on Wire v1 or inside `0x09 PADDED` on Wire v2.
2. **Negotiation.** If `!session.supports_group_v2()`:
   - A responder MUST NEVER send `0x0E`. An initiator that omitted `group_v2` and `groups_v2` MUST silently discard unexpected `0x0E` here before inspecting payload bytes.
   - A responder receiving unsolicited `0x0E` closes (`InvalidInnerFramePayload`) without inspecting payload bytes.
3. **Header, Mode & Rate Bounds.** Close immediately (`InvalidInnerFramePayload`, `GroupBundleTooLarge`, `GroupModeDenied`, or `ProtocolViolation`) if:
   - `payload.len() < 14` or `payload.len() > 13 + MAX_BUNDLE_CHUNK_PAYLOAD`;
   - `bundle_id == 0`, `kind` not in `{0x01..=0x05}`, `total_len == 0` or `total_len > MAX_GROUP_V2_BUNDLE_LEN`, or (`kind == 0x05 && total_len > MAX_GROUP_SYNC_SUMMARY_LEN`);
   - `total_chunks == 0` or `total_chunks > MAX_BUNDLE_CHUNKS` or `chunk_idx >= total_chunks`;
   - `total_len > total_chunks * MAX_BUNDLE_CHUNK_PAYLOAD`;
   - `chunk_idx + 1 < total_chunks` and `chunk_bytes.len() < MIN_NON_FINAL_CHUNK_LEN` (`1024` B);
   - **On group-bound sessions (`group_id == Some(G)`):** reject (`GroupModeDenied` or `ProtocolViolation`) if `kind in {0x01, 0x02, 0x03}` and `peer_mode` is not `Some(Root | Mesh)`; if `kind == 0x04` and it is not the case that one of `(local_mode, peer_mode)` is `Some(Root | Mesh)` and the other is `Some(Spoke | Observer | Operator)` (blocking `root <-> root`, `root <-> mesh`, `mesh <-> mesh`, and edge-to-edge); OR if `kind == 0x05` and either `local_mode` or `peer_mode` is not `Some(Root | Mesh)`, the local role is not initiator (responder -> initiator only), or `> 1` `kind == 0x05` arrived on this session.
   - **On unbound ordinary `group_v2: true` sessions (`group_id == None`):**
     - Always reject `kind == 0x05` (`GroupModeDenied`).
     - Allow `kind in {0x01..=0x04}` to reach `GroupBook`, which MUST reject `kind == 0x04` (and `kind == 0x02` carrying `EpochBatch.quorum_grant` for an already-known group) unless the authenticated ordinary peer is an active `root` of the target group (`tip.roots` or `local_manifest.roots`, with `now_unix < target_manifest.expires_at`) whose `Roster` signing key matches its pinned root key, neither sender `root` nor `local_device_id` is in `active_crl.revoked_devices`, `local_device_id` is NOT in `target_manifest.members`, and `grant` passes Section 6.2 (`subject == local_device_id`, `subject_static_pub == local_static_pub`; `GroupUnauthorized` / `GroupMemberRevoked` / `GroupModeDenied` / `GroupSeqRollback` otherwise).
4. **Sequential Reassembly & Memory Cap.** Enforce `MAX_INFLIGHT_BUNDLES_PER_SESSION = 1` and `MAX_BUNDLE_COMPLETIONS_PER_10S = 4` (closing with `ProtocolViolation` if exceeded):
   - `chunk_idx == 0` starts a new reassembly buffer (closing if an incomplete bundle is already in flight or if `chunk_bytes.len() > total_len`; growing incrementally from `min(total_len, 65_536)` without pre-allocating `512 KiB`).
   - `chunk_idx > 0` MUST find an active in-flight bundle matching `(bundle_id, kind, total_len, total_chunks)` and `chunk_idx == expected_next_idx` (closing otherwise), appending while verifying `buf.len() + chunk_bytes.len() <= total_len`.
   - On `chunk_idx + 1 == total_chunks`, require `buf.len() == total_len`; otherwise close immediately. For `kind == 0x04`, drop excess deliveries above `1` per `10 s` pre-parse.
   - If `BUNDLE_REASSEMBLY_TIMEOUT` (`10 s`) elapses with an incomplete bundle, drop the buffer and close (`GroupBundleTimeout`).
5. **Group-Bound & Typed Surface.** Decode the JSON payload, reject (`GroupUnauthorized`) if the session is bound to `groups_v2 = [G]` and `artifact.group_id != G`, and surface the unverified artifact (`ManifestV2`, `EpochBatch`, `QuorumCrl`, `QuorumGrant`, or `GroupSyncSummary`) to `GroupBook` / runtime.

---

## 8. Sibling Bootstrap, Edge Admission, and Runtime Seam

### 8.1 Key Derivations and Inherited Session Rules

Keep `pair_bootstrap` and `group_mailbox` identical to `spec/groups-v1.md` Section 8 (derived from `0x0B` `group_rendezvous_key` with `salt = uint64_be(seq)` for `root` and `mesh` members). Add two edge-scoped derivations from `0x0B` / `0x0F`:

```text
edge_bootstrap     = HKDF-SHA256(ikm = group_rendezvous_key, salt = genesis_hash (32 B),
                                 info = "tendril-group-v2-edge-bootstrap\0" (32 B) || group_id (20 B ASCII))
group_edge_mailbox = HKDF-SHA256(ikm = edge_bootstrap, salt = rv_seq_be8 (8 B),
                                 info = "tendril-group-v2-edge-mailbox\0" (30 B) || member_device_id)
```

- **Ordered Wire v2 dial fallback and `/v2/relay` ordinary `Roster` discovery:** Every Wire v2 group initiator follows deterministic ordered secret and mailbox fallback:
  1. Cached per-group `V2PeerSecrets` (over endpoint hints, or `group_mailbox`/`group_edge_mailbox` when current `0x0B`/`0x0F` is held).
  2. Current held group bootstrap secret (`pair_bootstrap` on `group_mailbox` for `root`/`mesh`; `edge_bootstrap` on `group_edge_mailbox(target_device_id)` for edge peers, `root -> inline spoke`, or promoted `mesh`/`root -> root`).
  3. `Active`, v1-CRL-clean ordinary persisted `Roster` `reconnect_secret` (`min_wire_version <= 2`, dialing `Roster.mailbox_secret` per `spec/groups-v1.md` Section 8 and `spec/wire-v2.md` Section 3.1.1 over `/v2/relay`, or ordinary `iroh://v2` `P2pV2Listener` fallback, reaching listeners serving their ordinary mailbox through `GroupHub` and not standalone `GroupPool`).
  - When `local_manifest.min_wire_version == 1`, v2 groups accept `wire >= 1` (Wire v1 inline or `Roster`-backed `QuorumGrant` via `SessionMachine`, plus Wire v2 `Roster` fallback and per-group `V2PeerSecrets`), whereas un-rostered `QuorumGrant` admission requires `min_wire_version == 2` (`R15`).
  - Per Section 6.1, `relay_mailbox_plan_v2` keeps `/v1/relay` member hints planned at `min_wire_version == 2` whenever `hub_secret` or `edge_secret` is ready (excluding `served_v1_relays` hosts and deduplicated per host), and `PowerProfile::LowPower` pools arm exact wall-clock expiry wakeups via `next_expiry_delay_v2`.
- **Inline `root` <-> `root` / `mesh`:**
  - Follows ordered fallback `(1)` cached per-group `V2PeerSecrets` -> `(2)` `pair_bootstrap` (over `group_mailbox`) -> `(3)` `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret` (`min_wire_version <= 2`, dialing `Roster.mailbox_secret` over `/v2/relay` or `iroh://v2` via `GroupHub`, routing `groups_v2 = [G]` matches into `Some(G)`).
  - Active `root`s and explicitly routed `mesh` hubs with `0x0B` installed and `relay_listen` set **MUST** register `group_edge_mailbox(hub_device_id)` (`rv_seq`) on a **separate independent `/v2/relay` control WebSocket** (`spec/relay-v2.md` Section 4.1) whenever registering `group_mailbox` on `/v2/relay`, and **MUST** bind a separate independent `P2pV2Listener` for `group_edge_mailbox(hub_device_id)` alongside their sibling `group_mailbox` `P2pV2Listener` whenever `iroh://v2[?relay=...]` hints are configured (`spec/groups-v1.md` Section 8.2, `spec/wire-v2.md` Section 7). `unrouted mesh` hubs register/bind `group_mailbox` only.
- **Inline `spoke` `/v2/relay` mailbox and `iroh://v2` listener (when `relay_listen` is set and matching hints configured):**
  - Uses `group_edge_mailbox(spoke_device_id)` (`rv_seq`, never `0x0B`) on `/v2/relay` and/or `P2pV2Listener` (`spec/groups-v1.md` Section 8.2).
  - Outbound `root -> inline spoke` dials follow `(1)` cached pairwise `V2PeerSecrets` -> `(2)` `edge_bootstrap` on `group_edge_mailbox(spoke_device_id)` (never `0x0B` / `pair_bootstrap`) -> `(3)` `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret` (`min_wire_version <= 2`, dialing `Roster.mailbox_secret` via `GroupHub`).
  - Inline `spoke` inbound listeners scan `edge_bootstrap`, inline `root` `V2PeerSecrets`, and `Active` v1-CRL-clean ordinary `Roster` entries (`min_wire_version <= 2`), accepting only active CRL-clean `root`s (`GroupModeDenied` otherwise).
- **Inline `spoke` / `observer` dialing a `root` (or routed `mesh`) on Wire v2:** Dials via endpoint hints, `group_edge_mailbox(hub_device_id)` (with `edge_bootstrap` or cached `V2PeerSecrets`), or `/v2/relay` `Roster.mailbox_secret` fallback via `GroupHub` using ordered fallback `(1)` cached pairwise `V2PeerSecrets` -> `(2)` `edge_bootstrap` -> `(3)` `Active` v1-CRL-clean ordinary `Roster` `reconnect_secret` (`min_wire_version <= 2`), omits `SessionHello.quorum_grant` (`groups_v2 = [G]`), and authenticates `msg3` directly via `local_manifest.members`.
- **`QuorumGrant` edge peer (`spoke` / `observer` / `operator`) dialing outbound only to a `root` (or routed `mesh`) on Wire v2:** (Un-membered `QuorumGrant` peers never bind inbound group listeners or register `/v2/relay` mailboxes.)
  1. **Initiator fallback:** Follows `(1)` cached pairwise `V2PeerSecrets` -> `(2)` current `edge_bootstrap` (if held) via endpoint hints or `group_edge_mailbox(hub_device_id)` -> `(3)` `Active` v1-CRL-clean ordinary paired `Roster` `reconnect_secret` (`min_wire_version <= 2`) via endpoint hints or `Roster.mailbox_secret` (`GroupHub`). A member newly promoted to `mesh`/`root` (`rv_seq` unchanged) lacking `0x0B` similarly dials active `root`s using `edge_bootstrap` (`group_edge_mailbox(root_device_id)`) or ordinary `Roster` fallback (`SessionHello.quorum_grant == None`, strictly outbound-only per Section 6.5) until `0x0B` installs.
  2. **Responder `msg1` scan:** `GroupHub` and standalone `GroupPool` listeners check `edge_bootstrap` (on active `root` and routed `mesh` hubs holding `0x0B`, plus `inline spoke` for active `root`s; unrouted `mesh` responders and promoted `mesh`/`root` nodes awaiting `0x0B` never scan `edge_bootstrap` inbound) in constant time alongside member/edge `V2PeerSecrets` (`MAX_EDGE_PEERS_TOTAL = 1024` LRU cache) and `Active`, v1-CRL-clean ordinary persisted `Roster` `reconnect_secret`s (`e.min_wire_version <= 2`, routing `groups_v2 = [G]` matches into bound `Some(G)`).
     - Across all responder modes permitted by Section 6.1, `msg1` MAY bind at `msg3` and commit time to any active, CRL-clean inline member `m` (`root`/`mesh`/`spoke`/`observer`, constant-time `peer_static == m.static_pub`, Section 6.1 permitted) both when `SessionHello.quorum_grant` is `None` (at any `(peer_epoch, peer_seq)`) and when `SessionHello.quorum_grant` is `Some(g)` with `(groups_v2[0].root_epoch, groups_v2[0].seq) < (local_manifest.root_epoch, local_manifest.seq)` (pre-promotion catch-up, including if `M_prom` landed between `msg3` and commit).
     - Responders MUST reject with `GroupModeDenied` whenever an inline member sends `SessionHello.quorum_grant == Some(g)` at `(peer_epoch, peer_seq) >= (local_epoch, local_seq)` or mid-session `0x0E kind = 0x04`.
  3. **`msg3` and commit persistence:** Un-membered peers present `SessionHello.quorum_grant` (lagging promoted inline member `m` with `(peer_epoch, peer_seq) < (local_epoch, local_seq)` has `quorum_grant` superseded per Section 7.1; inline or promoted `mesh`/`root` peers requesting `0x0B` omit it). Responder verifies identity, checks `SessionHello.device_id == target.subject` and `peer_static == target_static_pub`, enforces Section 6.1 and `R15`, and after commit inserts `V2PeerSecrets` ONLY into the `MAX_EDGE_PEERS_TOTAL` edge LRU cache (or `m`'s inline slot when inline, purging any stale `(G, m.device_id)` edge-LRU duplicate). Ordinary `Roster` `(reconnect_secret, mailbox_secret)` remain untouched, and `Roster.min_wire_version = 2` (`spec/wire-v2.md` Section 3.1.1) is raised strictly post-commit when `Roster` fallback admitted the session.
- **Inherited sibling/edge security rules (`spec/groups-v1.md` Section 8.1):**
  - `HostHello.rotation` NEVER advances sibling or edge pins (keys rotate only via signed `GroupManifestV2` / `QuorumGrant`).
  - **No authenticated refusal on group endpoints (`spec/wire-v1.md` Section 5.4.3, `spec/wire-v2.md` Sections 3.1.3-3.1.5):** Group listeners, `GroupPool`s, `group_mailbox` / `group_edge_mailbox` endpoints, and group secrets (`pair_bootstrap`, `edge_bootstrap`, per-group `V2PeerSecrets`, and edge-LRU entries) MUST stay silent and NEVER emit authenticated refusal (`0x07 CLOSE` or Wire v2 `msg2` `sealed_refusal`, codes `4001`/`4004`). Post-`msg3` admission failure (`AcceptedV2::close`) drops the transport silently without sending `CLOSE(1000, "group v2 session refused")`. On a mixed `GroupHub` dispatcher, refusal tombstones apply solely to ordinary `Roster` `reconnect_secret` candidates at `msg2` (where `SessionHello.groups_v2` is not yet known) and to unbound ordinary `Roster` sessions at `msg3`, never to group secrets or `groups_v2`-bound `msg3` admissions.
  - Concurrent mutual sibling dials keep the link initiated by the lexicographically lower `device_id`, persisting `V2PeerSecrets` only on that surviving link.
  - **Bootstrap commit protocol:** Bootstrap-admitted (and ordinary `Roster` `reconnect_secret`-admitted `Some(G)`) sessions enforce `BOOTSTRAP_COMMIT_TIMEOUT = 10 s`, at most `2` uncommitted sessions per peer and `32` per group, and commit on the first authenticated non-`CLOSE` transport frame.
    - Immediately after `Established` on every kept Wire v2 `Some(G)` session admitted via `pair_bootstrap`, `edge_bootstrap`, or ordinary `Roster` `reconnect_secret`, the initiator persists `V2PeerSecrets` ONLY to the group-scoped per-member or edge-LRU slot (never overwriting ordinary `Roster` `(reconnect_secret, mailbox_secret)` per `spec/wire-v2.md` Section 3.1.1; raising `Roster.min_wire_version = 2` only on kept/established sessions strictly post-commit, never on discarded/refused sessions) and MUST emit an authenticated non-`CLOSE` commit frame (`0x08 PADDING` smallest-bucket cover frame, or `0x05 PING` inside `0x09 PADDED`, neither requiring `group.send` or `0x0E` authority).
    - Responders queue initial `0x0E` / `0x0B` / `0x0F` pushes strictly **after** bootstrap commit completes.
  - **Commit-time re-verification:** Before persisting `V2PeerSecrets` to the group-scoped slot or publishing the session, responders MUST re-verify `now_unix < local_manifest.expires_at`, Section 6.1 mode/direction/routing policy, `R15`, `local_manifest`, `active_crl`, current `pair_bootstrap`/`edge_bootstrap` (`rv_seq`) OR `Active` v1-CRL-clean ordinary `Roster` membership (`min_wire_version <= 2`), pre-promotion `Some(g)` superseding (`(peer_epoch, peer_seq) < (local_epoch, local_seq)`, including when `M_prom` landed between `msg3` and commit), and `QuorumGrant`. Only now, post-commit, does `Roster` fallback raise `Roster.min_wire_version = 2` (`spec/wire-v2.md` Section 3.1.1), while purging any stale edge-LRU duplicate on inline commit and leaving ordinary `Roster` `(reconnect_secret, mailbox_secret)` immutable.

### 8.2 Embedder Byte-Stream, High-Throughput Seams, and Surface Scope

- **`TendrilStream` (`AsyncRead + AsyncWrite`, `tendril-runtime`):**
  - Multiplexes an authorized full-duplex byte stream over a `GroupPoolV2` session's `0x01 DATA` frames (`<= 65,499` bytes per inner write), invoking `authorize_group_v2` before sending.
  - **EOF vs reset semantics and drop:** Receiving peer `0x07 CLOSE(1000)` produces clean EOF (`Ok(())` / `0` bytes read) after the last byte. Abrupt EOF, non-`1000` close codes, local revocation, manifest expiry, or local abort return `io::ErrorKind::ConnectionReset`. Dropping a `TendrilStream` before clean `shutdown()` tears down the link and sends non-`1000` `CLOSE(1001, "stream dropped")`, so peers observe `ConnectionReset` with zero leaked `AppData`. A link that a pool ends for any other reason (pool close or disconnect, revocation, manifest or grant expiry, replacement by another link) sends `CLOSE(1001, "group v2 closed")`. After a failed or timed-out write the transport ends without a `CLOSE`, which peers observe as `ConnectionReset` too. On a pool link only a finished stream sends `1000`, after all its data.
  - **Refused stream data:** The receiver judges every chunk with `authorize_group_v2` against its own stored state when it receives the chunk, and a held chunk again when it releases it. It MUST NOT deliver a chunk that this refuses, nor any chunk after one it did not deliver. A chunk that was allowed then MUST be checked again when the application reads it: if the peer was revoked or removed or lost `group.send` since, the stream ends and nothing more is read. A manifest or grant that only expired since is no reason to end it there. The same holds for application messages that wait for a poll, which are dropped. For a peer with a `QuorumGrant`, the newest grant by `(root_epoch, not_before)` decides, of the one the data was accepted under and all that the same group pool (one open instance of the group) verified for the peer since, on any of its links and also if that link has ended; of two just as new, the one without `group.send`. Data accepted from a listed member falls when the member is removed, also if the peer has a grant then. What another process stored counts here within one poll of the stored state, and an endpoint that does not poll MUST check the stored state before each hand-out. While it cannot read the stored state, an endpoint MUST hold the data back and keep it. When the application closes or drops the pool, the data that still waits is dropped, and a poll or read that starts after the revocation is stored or the pool is closed MUST NOT hand out any afterwards. One that runs at that moment can still return what it had already taken. A stream with unread bytes then ends with `ConnectionReset`, also if the peer had finished it. A refused chunk ends the link with `CLOSE(1001)`, so both sides observe `ConnectionReset`, unless the peer may know more, in which case the receiver holds that chunk and all later ones:
    - The peer may know more if it named a manifest version newer than the stored one (`SessionHello`, `GroupSyncSummary`, or a bundle), or if no chunk of the stream was delivered yet and either the peer is a dialed `root` or `mesh` member that has named no version, or it was admitted with a `QuorumGrant`.
    - Held chunks are judged again after each bundle on the link, on each change of the stored state, and once a second. Once allowed they are delivered in order, unless the link is closed or replaced by then.
    - The hold lasts at most `BUNDLE_REASSEMBLY_TIMEOUT` (`10 s`, up to about `11 s` with the check once a second) and ends early when the peer can no longer know more. Held bytes count against `max_read_queue_bytes`, and holding never pauses the link reader. If they do not fit, all held data is dropped, nothing more is delivered, and the link ends once the manifest is stored or the time is up.
    - `CLOSE(1000)` behind chunks that are still refused, or that were dropped, reads as `ConnectionReset`. Once a held chunk is dropped, no later chunk is judged again, even if it would be allowed.
    - Application data outside a stream is dropped with an `Audit` event when refused, and the link stays.
  - **Full-duplex shutdown:** `AsyncWrite::shutdown` performs full-duplex `0x07 CLOSE(1000)` teardown (not a TCP write-half-close), closing the link once queued frames flush.
  - **Inbound stream gating and attachment timing:** `open_stream` attaches directly to a healthy link or queues a pending attachment completed on link install (no wire stream-open frame is sent). `GroupPoolV2::inbound_streams` attaches strictly for responder-accepted links (`!is_local_initiator`) on new link install before starting the link reader task; outbound `open_stream` and `send_to` links never appear on `inbound_streams`.
  - **Bounded read queue and HoL backpressure:** Inbound buffers default to `DEFAULT_STREAM_READ_QUEUE_BYTES = 512 KiB`, charging `max(len, 64)` bytes per queued chunk (`STREAM_READ_CHUNK_OVERHEAD = 64`) to bound allocator metadata overhead. If the `inbound_streams` channel itself is full when a new inbound session attaches, the stream is dropped and an `Audit` event (`cap = "group.stream"`, `"inbound stream queue full"`) is emitted. Because Tendril shares one encrypted transport stream without per-frame `WINDOW_UPDATE` credit, pausing reads at `max_read_queue_bytes` applies head-of-line backpressure to the link reader loop (and any in-band remote control frames behind queued `0x01 DATA`) until the caller drains or the idle timeout expires; local revocation, manifest expiry, and `close()` still preempt immediately via `link.cancelled()`.
- **`GroupPoolV2::verified_member_pins()` & watch channel:** Returns active verified **inline** `(device_id, mode, static_pub, signing_pub_hash, caps)` entries only (never `QuorumGrant`-only edges), excluding `revoked_members`, `active_crl.revoked_devices`, and members the local roster revokes (erroring when expired or when the local device lacks active membership). `subscribe_member_pins()` delivers `watch::Receiver` updates on manifest, `active_crl`, local roster, or expiry changes so external TLS 1.3 (RPK) or Noise channels tear down immediately.
- **CLI `tendril group v2 push-admin` confirmation semantics:** `push-admin` delivers `0x0E` bundles (and optional `0x0B`/`0x0F` secrets, honoring `R11` withholding for `Roster`-paired `operator`s) followed by an authenticated `PING`/`PONG` round-trip. Output `"delivered": true` confirms encrypted transport delivery only, not whether the remote host ingested or accepted the pushed bundles.
- **Browser WASM `observer`-only scope:** Browser endpoints (`WasmGroupBook` in `crates/tendril-wasm/src/group/v2.rs`, `TendrilWebGroupV2Observer` in `bindings/web/src/group.js`) are strictly `observer`-only: no listener, outbound send/broadcast, manifest signing, or admin APIs exist, and installing `0x0B` secrets on a v2 group fails closed (`GroupModeDenied`). Ordinary `TendrilWebClient` sessions default `groupV2OptIn` to `false` so `SessionHello.group_v2` stays omitted unless explicitly opted in.

---

## 9. Error Names and Triggers

Extends `spec/groups-v1.md` Section 10:

| Error | Normative Trigger |
|---|---|
| `InvalidGroupManifest` | Malformed JSON, explicit `null`, unknown fields, bad IDs/keys/timestamps, `threshold`/`votes` bounds (`R2`), immutable `device_id` violation (`R3`), invalid same-epoch field presence (`R4`), removal without revocation (`R9`) |
| `InvalidGroupCapabilityScope` | Capability fails R10 scope check or contains `group.admin` |
| `GroupSeqRollback` | `seq < local_seq`, lower `(root_epoch, seq)` CRL, or stale `QuorumGrant` replacement with `(root_epoch, not_before) <=` a live-valid stored/session grant (`R1`, Sections 5.2, 6.3, 6.4) |
| `GroupManifestFork` | Same `seq` or CRL `(root_epoch, seq)` with differing signed bytes (`R1`, Section 6.3) |
| `GroupMemberRevoked` | Active member or `QuorumGrant` subject listed in `revoked_members` or `active_crl` (`R9`, Sections 6.2-6.4), or listed in a v2 proposal or renewal signed by a root whose local roster revokes it (Section 5.3) |
| `GroupNotFound` | Unknown `group_id` on lookup or `authorize_group_v2` |
| `GroupUnauthorized` | Failed `QuorumGrant`, expired manifest/grant, future `grant.root_epoch > local_epoch`, extraneous signer (`R8`), failed R14 sender/quota/pin check, cross-group frame on bound session, missing `group.admin` |
| `GroupManifestTooLarge` | Manifest exceeds `262_144` bytes |
| `GroupWireDowngrade` | `min_wire_version < local.min_wire_version` or v1 session on v2-floor group (`R15`) |
| `GroupVersionDowngrade` | `v = 1` manifest for pinned `v = 2` group, `v = 2` for `v = 1`, or colliding unpinned `group_id` squat (`R1`, `R14`) |
| `GroupQuorumInsufficient` | Eligible valid signature weights below `threshold`, `old_threshold`, or `new_threshold` (Section 5.1 step 7, Sections 6.2-6.3) |
| `GroupEpochMismatch` | `root_epoch` not `local_epoch` or `local_epoch + 1`, non-genesis `seq > 1` without `EpochBatch`, or `QuorumRevocationList.root_epoch != local_epoch` (`R4`, `R5`, Section 6.3) |
| `GroupEpochChainInvalid` | `prev_epoch_hash` mismatch, broken `EpochBatch` continuity, invalid checkpoint hash, or exceeded `MAX_CATCHUP_EPOCHS` (`R5`, `R6`, Section 5.2) |
| `GroupEquivocation` | `prepare_manifest_share` detects conflicting hash at `<= last_signed_seq` or conflicting epoch/hash against `pending_epoch_opening` (`R12`) |
| `GroupModeDenied` | Mode matrix violation (e.g. `spoke <-> spoke`, `observer`/`operator` listener, edge sending `0x0E kind = 0x01..0x03/0x05`, `root` mode in `QuorumGrant`, inline member presenting `QuorumGrant`) (`R13`, Section 6.1, Section 7.3) |
| `GroupRendezvousMismatch` | `rv_seq` rollback, missing rotation on revocation or `root`/`mesh -> spoke`/`observer` demotion, or `0x0B`/`0x0F` mismatch against commitments (`R11`) |
| `GroupRecoveryInvalid` | Invalid `RecoveryAnchor`, unset `local_recovery_commitment`, `recovery.signing_pubs` mismatch, reused `recovery_commitment`, or evicted old root not revoked (`R7`) |
| `GroupBundleTooLarge` | `QuorumGrant > 48 KiB`, `QuorumRevocationList > 256 KiB`, `GroupSyncSummary > 256 B`, `0x0E` `total_len > 512 KiB`, or `total_chunks > 32` |
| `GroupBundleTimeout` | Incomplete `0x0E` bundle exceeds `BUNDLE_REASSEMBLY_TIMEOUT` (`10 s`) |

---

## 10. Conformance Vectors (`spec/vectors/groups_v2.json`)

Rust (`tendril-core`) and the independent Go verifier (`spec/vectors/verify_go`) verify all **82** canonical `GV2-*` vectors in `spec/vectors/groups_v2.json` byte-for-byte (regenerated via `cargo run -p tendril-core --example gen_group_v2_vectors`).

### `GV2-GEN-*` (GenesisAnchor and `group_id` derivation, 3 vectors)

| Vector ID | Case | Coverage |
|---|---|---|
| `GV2-GEN-001` | `one_of_one_no_recovery` | `1-of-1` `GenesisAnchor`, `recovery_commitment` omitted, `group_id = grp_295eb492bdc5600b` |
| `GV2-GEN-002` | `one_of_one_salt_isolation` | Same `1-of-1` root with distinct `salt`, `group_id = grp_fc324f295383b1b1` |
| `GV2-GEN-003` | `two_of_three_with_recovery` | `2-of-3` `GenesisAnchor` with `recovery_commitment`, `group_id = grp_433de1f48ccba99f` |

### `GV2-MAN-*` (`GroupManifestV2` canonical signing, 4 vectors)

| Vector ID | Case | Coverage |
|---|---|---|
| `GV2-MAN-001` | `one_of_one_v2` | `seq = 1`, `root_epoch = 1`, `rv_seq = 1`, `min_wire_version = 2`, `1-of-1`, 1 signer |
| `GV2-MAN-002` | `two_of_three_v2_with_modes` | `seq = 1`, `root_epoch = 1`, `rv_seq = 1`, `min_wire_version = 2`, `2-of-3` with `root`/`mesh`/`spoke`/`observer`, 2 signers |
| `GV2-MAN-003` | `weighted_votes_2_single_signer` | `seq = 1`, `root_epoch = 1`, `rv_seq = 1`, `min_wire_version = 2`, `threshold = 2`, weights `(2, 1)`, 1 signer |
| `GV2-MAN-004` | `one_of_one_wire_v1_floor` | `seq = 1`, `root_epoch = 1`, `rv_seq = 0`, `min_wire_version = 1`, `1-of-1`, 1 signer |

### `GV2-EPOCH-*` (`EpochBatch` chains and overlap preconditions, 13 vectors)

| Vector ID | Case | Coverage |
|---|---|---|
| `GV2-EPOCH-001` | `1of1_to_2of3_to_3of5` | Progressive 3-epoch dual-quorum transition chain (`GV2-EPOCH-001a`..`001c`) |
| `GV2-EPOCH-001a` | `e1_1of1` | Epoch 1, `seq = 1`, `threshold = 1`, 1 root, 1 signer |
| `GV2-EPOCH-001b` | `e2_2of3` | Epoch 2, `seq = 2`, `threshold = 2`, 3 roots, 2 signers |
| `GV2-EPOCH-001c` | `e3_3of5` | Epoch 3, `seq = 3`, `threshold = 3`, 5 roots, 3 signers |
| `GV2-EPOCH-002` | `evict_r3_add_r4_rotate_rv_seq` | Epoch 3 transition evicting a root, adding a replacement, and rotating `rv_seq` |
| `GV2-EPOCH-002a` | `e3_evict_r3_add_r4` | Epoch 3 manifest (`seq = 3`, `rv_seq = 2`) revoking `dev_53161632b556f596` |
| `GV2-EPOCH-003` | `expired_intermediate_staged_live_tip_committed` | Intermediate page with expired epochs 1 and 2 staged, then live epoch 3 (`seq = 3`) tip committed |
| `GV2-EPOCH-004` | `tip_skips_gt_65536_seq` | Same-epoch `EpochBatch` with empty `epoch_manifests` skipping to `tip` at `seq = 70000` |
| `GV2-EPOCH-005` | `checkpoint_epoch3_with_checkpoint_signing_pubs_to_tip_e4` | Checkpoint onboarding at `root_epoch = 3` using `checkpoint_signing_pubs` to live `tip` at `root_epoch = 4`, `seq = 4` |
| `GV2-EPOCH-006` | `overlapping_no_presign` | `2-of-3` -> `3-of-5` with empty `pre_signed_new_ids`: `required = 2`, `clamped = false`, `overlap_needed = 3`, 2 critical roots |
| `GV2-EPOCH-007` | `disjoint_rotation` | Disjoint `2-of-3` -> `2-of-3` with empty `pre_signed_new_ids`: `required = 2`, `clamped = false`, `overlap_needed = 2`, 0 critical roots |
| `GV2-EPOCH-008` | `clamped_weighted_with_presign` | Weighted `2-of-3` -> `3-of-4` weight (`3` roots: `1/1/2`) with 1 pre-signed new root: `required = 1`, `clamped = true`, `overlap_needed = 2`, 1 critical root |
| `GV2-EPOCH-009` | `pure_shrink_clamped` | Pure shrink `2-of-3` -> `2-of-2`: `required = 0`, `clamped = true`, `overlap_needed = 2`, 2 critical roots |

### `GV2-REC-*`, `GV2-GRANT-*`, `GV2-CRL-*`, `GV2-SYNC-*`, and `GV2-KDF-*` (12 vectors)

| Vector ID | Case / Kind | Coverage |
|---|---|---|
| `GV2-REC-001` | `recovery.anchor` | `RecoveryAnchor` JCS bytes and `recovery_commitment` (`threshold = 2`, 3 recovery roots) |
| `GV2-REC-002` | `recovery.transition` | Break-glass `GroupRecoveryV2` transition (`root_epoch = 2`, `seq = 2`, `rv_seq = 2`), revoking `dev_eef2cf036f29aabb`, with rotated `new_recovery_anchor` and separated `recovery_signed_bytes` |
| `GV2-GRANT-001` | `current_epoch_operator` | Current-epoch `operator` `QuorumGrant` (`root_epoch = 1`, 2 signers) verified against `man_2` |
| `GV2-GRANT-002` | `prior_epoch_surviving_quorum` | Prior-epoch `spoke` `QuorumGrant` (`root_epoch = 1`, 2 signers) surviving against `wb_e2` |
| `GV2-GRANT-003` | `weighted_e1_valid_before_cutoff` | Weighted epoch-1 `observer` `QuorumGrant` (1 signer, weight 2) valid against `man_3` |
| `GV2-CRL-001` | `valid_crl_v2` | `QuorumRevocationList` (`root_epoch = 1`, `seq = 1`, 1 revoked device, 1 revoked nonce, 2 signers) |
| `GV2-SYNC-001` | `sync_summary` | `GroupSyncSummary` canonical JSON with optional `crl_epoch`/`crl_seq` omitted (`bare_json`) and present (`with_crl_json`) |
| `GV2-KDF-001` | `edge_bootstrap` | HKDF-SHA256 `edge_bootstrap` derivation (`salt = genesis_hash`, `info = "tendril-group-v2-edge-bootstrap\0" \|\| group_id`) |
| `GV2-KDF-002` | `group_edge_mailbox` | HKDF-SHA256 `group_edge_mailbox` derivation (`salt = rv_seq_be8`, `info = "tendril-group-v2-edge-mailbox\0" \|\| member_device_id`) |
| `GV2-KDF-003` | `rendezvous_key_hash` | SHA-256 `rendezvous_key_hash` commitment (`"tendril-group-v2-rv-id\0" \|\| group_id \|\| key`) |
| `GV2-KDF-004` | `edge_bootstrap_hash` | SHA-256 `edge_bootstrap_hash` commitment (`"tendril-group-v2-edge-id\0" \|\| group_id \|\| edge_bootstrap`) |
| `GV2-KDF-005` | `frame_0f` | Exact 60-byte `0x0F GROUP_EDGE_BOOTSTRAP` frame encoding (`group_id \|\| rv_seq \|\| edge_bootstrap`) |

### `GV2-NEG-*` (Negative rejection vectors, 50 vectors)

| Vector ID | Kind | Case | Expected Error |
|---|---|---|---|
| `GV2-NEG-001` | `manifest` | `explicit_null_prev_epoch_hash` | `InvalidGroupManifest` |
| `GV2-NEG-002` | `genesis_anchor` | `explicit_null_genesis_recovery_commitment` | `InvalidGroupManifest` |
| `GV2-NEG-003` | `genesis_anchor` | `duplicate_signing_pub_hash_genesis` | `InvalidGroupManifest` |
| `GV2-NEG-004` | `recovery_anchor` | `duplicate_signing_pub_hash_recovery` | `InvalidGroupManifest` |
| `GV2-NEG-005` | `manifest` | `threshold_exceeds_sum_votes` | `InvalidGroupManifest` |
| `GV2-NEG-006` | `manifest` | `non_strict_majority_threshold` | `InvalidGroupManifest` |
| `GV2-NEG-007` | `manifest` | `minority_weight_signature` | `GroupQuorumInsufficient` |
| `GV2-NEG-008` | `manifest` | `duplicate_manifest_signer` | `InvalidGroupManifest` |
| `GV2-NEG-009` | `manifest` | `extraneous_non_root_manifest_signer` | `GroupUnauthorized` |
| `GV2-NEG-010` | `grant` | `extraneous_non_root_grant_signer` | `GroupUnauthorized` |
| `GV2-NEG-011` | `grant` | `grant_root_epoch_ahead_of_local` | `GroupUnauthorized` |
| `GV2-NEG-012` | `grant` | `prior_epoch_grant_quorum_cutoff` | `GroupQuorumInsufficient` |
| `GV2-NEG-013` | `grant` | `quorum_grant_root_mode_denied` | `GroupModeDenied` |
| `GV2-NEG-014` | `grant` | `quorum_grant_mesh_mode_denied` | `GroupModeDenied` |
| `GV2-NEG-015` | `manifest` | `skipped_root_epoch` | `GroupEpochMismatch` |
| `GV2-NEG-016` | `manifest` | `broken_prev_epoch_hash` | `GroupEpochChainInvalid` |
| `GV2-NEG-017` | `manifest` | `recovery_signing_pubs_hash_mismatch` | `GroupRecoveryInvalid` |
| `GV2-NEG-018` | `manifest` | `reused_recovery_commitment` | `GroupRecoveryInvalid` |
| `GV2-NEG-019` | `grant` | `grant_genesis_hash_mismatch` | `GroupUnauthorized` |
| `GV2-NEG-020` | `crl` | `crl_genesis_hash_mismatch` | `GroupUnauthorized` |
| `GV2-NEG-021` | `manifest` | `rv_seq_rollback` | `GroupRendezvousMismatch` |
| `GV2-NEG-022` | `manifest` | `unrotated_root_to_spoke_demotion` | `GroupRendezvousMismatch` |
| `GV2-NEG-023` | `manifest` | `unrotated_mesh_to_spoke_demotion` | `GroupRendezvousMismatch` |
| `GV2-NEG-024` | `manifest` | `wire_v1_to_v2_missing_rv_seq_and_hashes` | `InvalidGroupManifest` |
| `GV2-NEG-025` | `manifest` | `unchanged_rv_seq_changed_hashes` | `GroupRendezvousMismatch` |
| `GV2-NEG-026` | `manifest` | `immutable_device_id_key_swap` | `InvalidGroupManifest` |
| `GV2-NEG-027` | `manifest` | `group_admin_in_member_caps` | `InvalidGroupCapabilityScope` |
| `GV2-NEG-028` | `grant` | `group_admin_in_quorum_grant_caps` | `InvalidGroupCapabilityScope` |
| `GV2-NEG-029` | `manifest` | `same_seq_different_bytes_fork` | `GroupManifestFork` |
| `GV2-NEG-030` | `manifest` | `seq_rollback` | `GroupSeqRollback` |
| `GV2-NEG-031` | `crl` | `crl_epoch_mismatch` | `GroupEpochMismatch` |
| `GV2-NEG-032` | `sync_summary` | `sync_summary_unpaired_crl_epoch` | `InvalidGroupManifest` |
| `GV2-NEG-033` | `sync_summary` | `sync_summary_oversize` | `GroupBundleTooLarge` |
| `GV2-NEG-034` | `manifest` | `manifest_sig_ed25519_bit_flip` | `InvalidSignature` |
| `GV2-NEG-035` | `manifest` | `manifest_sig_mldsa65_bit_flip` | `InvalidSignature` |
| `GV2-NEG-036` | `manifest` | `recovery_sig_bit_flip` | `InvalidSignature` |
| `GV2-NEG-037` | `manifest` | `wire_version_downgrade_2_to_1` | `GroupWireDowngrade` |
| `GV2-NEG-038` | `grant` | `quorum_grant_revoked_subject` | `GroupMemberRevoked` |
| `GV2-NEG-039` | `crl` | `crl_seq_rollback` | `GroupSeqRollback` |
| `GV2-NEG-040` | `crl` | `crl_same_seq_fork` | `GroupManifestFork` |
| `GV2-NEG-041` | `manifest` | `expired_manifest_tip` | `InvalidGroupManifest` |
| `GV2-NEG-042` | `grant` | `expired_quorum_grant` | `GroupUnauthorized` |
| `GV2-NEG-043` | `manifest` | `manifest_validity_exceeds_max` | `InvalidGroupManifest` |
| `GV2-NEG-044` | `grant` | `grant_validity_exceeds_max` | `InvalidGroupManifest` |
| `GV2-NEG-045` | `manifest` | `manifest_roots_exceed_max` (`roots = 10`) | `InvalidGroupManifest` |
| `GV2-NEG-046` | `manifest` | `manifest_sigs_exceed_max` (`sigs = 19`) | `InvalidGroupManifest` |
| `GV2-NEG-047` | `grant` | `grant_sig_bit_flip` | `InvalidSignature` |
| `GV2-NEG-048` | `crl` | `crl_sig_bit_flip` | `InvalidSignature` |
| `GV2-NEG-049` | `manifest` | `v1_manifest_with_prior_v2_context` | `GroupVersionDowngrade` |
| `GV2-NEG-050` | `grant` | `grant_current_epoch_subquorum_1_of_3` | `GroupQuorumInsufficient` |

### Additional Runtime and Integration Conformance Coverage

Beyond the 82 static `GV2-*` JSON vectors, dynamic parametric checks in `crates/tendril-core/tests/vectors.rs` and `spec/vectors/verify_go/groups_v2_test.go` verify oversize byte and count bounds: `manifest` (`MAX_GROUP_V2_MANIFEST_LEN + 1`), `grant` (`MAX_QUORUM_GRANT_LEN + 1`), `crl` (`MAX_QUORUM_CRL_LEN + 1`), `members = 257`, `revoked = 1025`, and `batch = 17`. Crate, CLI, FFI, and binding test suites additionally exercise:

- **Co-signing, equivocation, and `EpochBatch`:** `manifest.recovery` exemption from `pending_epoch_opening` at `seq > last_signed_seq`; non-locking strictly-new-root retry at higher `seq`; unpinned `local_manifest == None && root_epoch > 1` rejection without mutating `last_signed_seq`; 1-manifest initial seeding pages `[M_1]` / `[M_cp]` with `tip` omitted; `tip == M_E` transition without duplication; paced multi-bundle `0x0E` catch-up with `CATCHUP_TIMEOUT` refresh; unconditional non-serving of checkpoint-seeded `M_cp` to peers at `peer_epoch < checkpoint_root_epoch`; colliding unpinned squat eviction on `pinned_genesis_hash` registration and pinned ingest; concurrent stale `EpochBatch` completion rejection.
- **Grants, CRLs, and authorization:** `verified_signers` pinning across demote-then-re-promote rotations and reload (`recompute_verified_grant_on_reload`); demoted/revoked-signer exclusion; voluntary `rv_seq` rotation; `0x0F` withholding from `Roster`-paired `operator`s; `active_crl` persistence without stale-epoch gossip; local `active_crl` self-revocation sweep; `0x0E kind = 0x04` hub->edge (bound, unbound, mode-change closing disallowed `edge -> mesh`) and edge->hub refresh with multi-session sync; `authorize_group_v2` across all four self/peer combinations (`R->R`, `R->E`, `E->E`, `E->R`); 64-bit `device_id` static-key mismatch rejection.
- **Transport, relay, and promotion:** Dual `/v2/relay` registration on `root` and `routed mesh` hubs (separate independent WebSockets, `unrouted mesh` registering `group_mailbox` only); ordered Wire v2 dial fallback (`V2PeerSecrets` -> `pair_bootstrap`/`edge_bootstrap` -> `Active` ordinary `Roster` with `Roster.min_wire_version = 2` raised strictly post-commit and ordinary secrets untouched); Wire v2 initiator `0x08 PADDING` / `0x05 PING` commit frame; `min_wire_version == 1` `wire >= 1` acceptance and un-rostered `QuorumGrant` rejection.
- **Promotion edge cases, framing, and streams:** Live and offline `QuorumGrant -> inline` promotion across all inline modes with edge-LRU migration/purge, transitional `0x0F -> 0x0B` outbound-only bridge, unsolicited push withholding until peer evidences `>= M_prom`, and pre-promotion `SessionHello.quorum_grant` superseding; `SessionHello` parse rejections, `0x0E` (`chunk_bytes.len() > total_len` on `chunk_idx == 0`) and `0x0F` framing bounds, and cross-group frame rejections; `TendrilStream` EOF/reset/`Drop` `CLOSE(1001)`/shutdown/`inbound_streams` gating and `PowerProfile::LowPower` wall-clock expiry wakeups.
