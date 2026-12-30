---
type: Reference
title: Upgrading to 0.8
description: Breaking wire and rotation proof-of-possession changes between 0.7 and 0.8 and how to migrate peers and callers.
status: stable
tags: [reference, upgrade, breaking-changes, release]
---

# Upgrading to 0.8

Release `0.8` closes unproven signing-key acceptance on both Wire v1 and Wire v2 by requiring cryptographic proof of possession for every signing public key presented by a host at handshake time (`HostHello.key_proof`) and for every incoming signing key introduced by a key rotation (`RotationRecord.new_sig`). These changes break wire compatibility with `0.7.x` peers.

## Summary of breaking changes

| Area | 0.7 | 0.8 |
|---|---|---|
| `HostHello.key_proof` | Absent | Mandatory `b64url` 3373-byte hybrid signature (`4498` chars) under `"tendril-host-key-proof-v1\0" \|\| h_pre \|\| responder_static_pub` on Wire v1 and Wire v2 (`pair` and `session`, including v2 PAKE `msg2`) |
| `RotationRecord.new_sig` | Absent | Mandatory `b64url` 3373-byte hybrid signature (`4498` chars) by `new_signing_pub` under `"tendril-rotation-new-v1\0" \|\| seq_be8 \|\| prev_signing_pub \|\| new_signing_pub \|\| new_static_pub \|\| ts_be8` (`4040` B) |
| `V2_MSG2_ENVELOPE_LEN` | `4096` bytes | `8192` bytes (fixed minimum v2 `msg2` envelope for real `HostHello`, decoy `msg2`, and sealed refusal `msg2`) |
| `V2_HANDSHAKE_BUCKETS` | `[4096, 16384, 32768, 63488]` | `[4096, 8192, 16384, 32768, 63488]` (keyed v2 PAKE `msg3` claims ~7.2 KB now pad to `8192` instead of `16384`) |
| Max `HostHello.rotation` links in one `msg2` frame | 5 (Wire v2) / 6 (Wire v1) | **3** on both Wire v1 (`MAX_FRAME_LEN = 65519`) and Wire v2 (`63488` bucket) |
| `sign_rotation` / `sign_rotation_deterministic` (Rust) | `new_signing_pub: &HybridSigningPublicKey` | `new_signing: &SigningKeypair` |

## Wire compatibility and rollout

- **Upgrade both ends together.** A `0.8` initiator rejects any `0.7` responder's `HostHello` (missing `key_proof`) at `msg2` before sending `msg3`. A `0.7` initiator rejects any `0.8` responder's `HostHello` as an unknown field (`deny_unknown_fields`).
- **Existing unrotated pairings keep working after both sides upgrade.** Stored `roster.json` entries and `identity.json` files with an empty `rotation_chain` reload cleanly on `0.8`.
- **Persisted identities with pre-0.8 rotation chains.** Any `identity.json` whose `rotation_chain` contains pre-`0.8` `RotationRecord` entries lacks `new_sig` and fails `EndpointIdentity::from_persisted` on load. Re-pair peers onto a fresh identity prior to moving to `0.8`. `EndpointIdentity::rotate` does not prune old links, so single-frame `HostHello.rotation` chains cap at **3** rotations on both Wire v1 and Wire v2.

## Mandatory `HostHello.key_proof`

Every responder signs a 90-byte channel-bound proof right before encrypting `msg2` payload (`spec/wire-v1.md` Section 3.1.1, `spec/wire-v2.md` Sections 3.1 and 3.2):

```text
host_key_proof_bytes (90 B) = "tendril-host-key-proof-v1\0" (26 B)
                           || h_pre (32 B)
                           || responder_static_pub (32 B)
```

- Initiators verify both Ed25519 and ML-DSA-65 halves against `HostHello.signing_pub`, `h_pre`, and the Noise-authenticated responder static key right after decrypting (and, on Wire v2, unsealing) `HostHello`, before pin verification, rotation application, SAS display, or pending-host recording.
- The domain prefix `"tendril-host-key-proof-v1\0"` is disjoint from `"tendril-pair-key-v1\0"` and `"tendril-enroll-v1\0"`, so client key proofs cannot be reflected into `HostHello.key_proof` or vice versa.
- Missing `key_proof` fails JSON parsing (`CoreError::Json`); non-base64url `key_proof` fails with `CoreError::ProtocolViolation`; wrong key, wrong transcript, wrong static key, wrong domain, or corrupted signature halves fail with `CoreError::InvalidSignature`.

## Wire v2 `msg2` envelope sizing and handshake buckets

Adding the `4498`-character base64url `key_proof` raises an unrotated `HostHello` JSON payload from ~2.8 KB to ~7.2..7.6 KB.

| `HostHello` rotations | Approximate JSON size | Wire v2 `msg2` bucket | Wire v1 `msg2` outer body (`+1200 B` Noise) |
|---|---|---|---|
| `0` (unrotated) | `7,228..7,615 B` | `8,192 B` (`V2_MSG2_ENVELOPE_LEN`) | `8,428..8,815 B` |
| `1` | `~21,694..22,081 B` | `32,768 B` | `~22,894..23,281 B` |
| `2` | `~36,148..36,535 B` | `63,488 B` | `~37,348..37,735 B` |
| `3` (single-frame max) | `~50,602..51,046 B` | `63,488 B` | `~51,802..52,246 B` |
| `4` | `>= 65,037 B` | Exceeds `63,488 B` (`FrameTooLarge`) | Exceeds `65,519 B` (`FrameTooLarge`) |

- `V2_HANDSHAKE_BUCKETS` is now `[4096, 8192, 16384, 32768, 63488]`. `4096` stays in the table for `PairResponse` and keyless PAKE `msg3` claims; `seal_v2_hello_envelope` and `pake_msg2_bucket_for_hello_len` floor at `V2_MSG2_ENVELOPE_LEN = 8192`.
- Genuine `HostHello`, decoy `msg2`, and sealed refusal `msg2` compute their target bucket from the exact serialized length of the responder's `HostHello` with a fixed-length `4498`-byte `key_proof`, keeping all three `msg2` kinds indistinguishable on the wire.
- **Rotation bound:** each `RotationRecord` with both `sig` and `new_sig` serializes to ~`14,453` bytes of JSON. A single `msg2` frame therefore carries at most **3** `RotationRecord` links on both Wire v1 and Wire v2. Offline `verify_rotation_chain` remains unbounded, while sending a 4-link chain in `HostHello` fails closed with `CoreError::FrameTooLarge`.

## Rust API and language binding notes

- **Rust `tendril-core`:**
  - `HostHello` adds required `pub key_proof: String`.
  - `RotationRecord` adds required `pub new_sig: String`.
  - `sign_rotation` and `sign_rotation_deterministic` take `new_signing: &SigningKeypair` instead of `new_signing_pub: &HybridSigningPublicKey`.
  - `EndpointIdentity::rotate` already accepts `new_signing: SigningKeypair`, so its signature is unchanged.
  - New helpers exported from `tendril_core::identity` and re-exported at the crate root: `HOST_KEY_PROOF_DOMAIN`, `HOST_KEY_PROOF_SIGNED_LEN`, `ROTATION_NEW_DOMAIN`, `host_key_proof_bytes`, `sign_host_key_proof`, `sign_host_key_proof_deterministic`, `verify_host_key_proof`, and `rotation_new_signed_bytes`.
- **C ABI, Go, Python, Node, Swift, Kotlin, and Web WASM bindings:**
  - No binding function signature changes (`verify_rotation_chain_json` parses `RotationRecord` JSON and identity rotation already owns the incoming keypair).
  - Any caller passing serialized `RotationRecord` arrays to `verify_rotation_chain_json` must supply `0.8` records containing `new_sig`.
