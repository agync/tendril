---
type: Reference
title: Conformance vectors
description: Canonical JSON test vectors and cross-language verification targets under spec/vectors/.
status: stable
tags: [reference, conformance, vectors]
---

# Conformance vectors

Every language binding and independent implementation must match all canonical vectors byte-for-byte.

## Vector files

| File | Verified Primitives | Negative Cases |
|---|---|---|
| `spec/vectors/fingerprints.json` | `device_id`, `host_fingerprint`, `device_fingerprint`, `pairing_sas` | Invalid key length rejection |
| `spec/vectors/pairing_mac.json` | 3-group and 2-group normalization, `argon2id`, `code_mac`, human signing key proof (`key_proof`) | Wrong-code constant-time rejection; key proof over another `h` |
| `spec/vectors/rotation.json` | `seq = 1` and `seq = 2` 4031-byte `sig` and 4040-byte `new_sig` binary hybrid signatures (`Ed25519 + ML-DSA-65`) and chain bridge | Duplicate `seq` fork detection, unanchored fork rejection, and cross-domain `sig`/`new_sig` replay rejection |
| `spec/vectors/grants.json` | RFC 8785 JCS canonicalization, hybrid signature, valid delegation, signed CRL | Widened child scope and forged non-root issuer rejection |
| `spec/vectors/handshake.json` | Full deterministic `pair` and `session` `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` transcripts with `HostHello.key_proof`, `DATA`, and `REKEY` | Unverified `msg2` host key, invalid/missing `HostHello.key_proof`, or pin mismatch abort before `msg3` |
| `spec/vectors/m2m_enrollment.json` | Signed single-use `pair.enroll` token, 3373-byte hybrid `enroll_proof`, M2M `PairClaim` and `PairResponse`, route request claim and host-signed `route_set` reply | Single-use replay rejection, session-grant purpose-separation rejection, and an enrollment reply `route_set` signed by another key (`bad_signature`) |
| `spec/vectors/wire_v2.json` | Wire `0x02` preamble binding, PAKE `Argon2id` + HKDF derivation, `HostHello.key_proof` with `8192`-byte `msg2`/refusal envelope buckets (`[4096, 8192, 16384, 32768, 63488]`), pseudonymous rendezvous MAC, `/v2/relay` epoch `mailbox_id`/`dial_token`, `0x09 PADDED` buckets | Stale/replayed rendezvous rejection, downgrade floor rejection, and invalid padding rejection |
| `spec/vectors/routes.json` | `0x0C ROUTE_SET` body and signed bytes, deterministic 3373-byte hybrid signatures, `SessionHello.route_seq`, and the pairing URI route statement `rs` (`pairing_route_statement`) | Structurally invalid route sets (`decode_rejections`: trailing byte, truncation, bad version, count over 6, empty hint, sequence bounds, duplicate, fragment and IPC hints) rejected by every decoder |
| `spec/vectors/meeting.json` | Meeting mailbox derivation: `meeting_salt`, `Argon2id` `meeting_key`, HKDF `mailbox_seed`, Ed25519 `mailbox_pub`; host registration spans, ticket windows and `close_at` (including the top of the `u64` range); client dial plans; signed `register` meeting ticket | Typed codes that are not `Remote3Group` or use `0`, `1`, `I`, `L` or `O` (`pairing_code_invalid`), relay hosts and URLs that are not a plain A-label host or a `ws`/`wss` URL without userinfo (`invalid_pairing_uri`), and a code `ttl` of `0` or above 900 s or an expiry that overflows the epoch range |
| `spec/vectors/stream.json` | Byte stream frames, padded lengths, `SessionHello` negotiation results and endpoint transcripts (credit, `ACK`, `FIN`, `RESET`) | Malformed frames in `decode_rejections`. One transcript per order or credit violation: `ACK` above the sent position or repeated, data beyond the window or after `FIN`, and frames before either `OPEN`. `stream/v1` mixed with another upgrade or a group field. Each closes with `1002`; frames after a `RESET` are ignored |
| `spec/vectors/groups_v2.json` | `82` `GV2-*` vectors verified in Rust and Go: `GenesisAnchor` and `group_id` salt isolation, `GroupManifestV2` (`1-of-1`, `2-of-3`, weighted, Wire v1 floor), dual-quorum `EpochBatch` chains (including `seq` jump, expired intermediate catch-up, checkpoint onboarding, and overlap preconditions), break-glass `RecoveryAnchor`/`GroupRecoveryV2`, `QuorumGrant`, `QuorumRevocationList`, `GroupSyncSummary`, and `edge_bootstrap`/`group_edge_mailbox`/`0x0F` derivations | `50` `GV2-NEG-*` rejections covering explicit `null`, duplicate hashes, threshold/quorum bounds, extraneous signers, prior-epoch quorum cutoff, denied grant modes, skipped epochs, broken `prev_epoch_hash`, recovery mismatches, genesis mismatch, `rv_seq` rollback/unrotated demotion, immutable key swap, `group.admin`, forks, rollbacks, `sync_summary` bounds, bit-flipped hybrid signatures (manifest, recovery, grant, CRL), wire downgrade, version downgrade (`v: 1` with prior `v: 2` context), revoked grant subjects, manifest/grant expiry and over-validity (`> 90 d` / `> 30 d`), `roots = 10`, `sigs = 19`, and current-epoch `1-of-3` grant sub-quorum, plus dynamic test-time oversize byte and count checks (`manifest`, `grant`, `crl`, `members = 257`, `revoked = 1025`, `batch = 17`) |
| `spec/vectors/share.json` | Seven blocks (`constants`, `sid_cases`, `subkeys`, `uris`, `uri_rejections`, `rotated_rs_checks`, `share_claims`) covering HKDF subkeys (`sk` vs `transport_seed`), domain prefixes, canonical `tendril://share` URIs across `any`/`claim`/`device`/`anchor` with fragment wrappers, chain-anchored `rs` across dual-signed `RotationRecord`, and `ShareClaim` HMAC `proof` + hybrid `key_proof` (verified in Rust and `spec/vectors/verify_go/share_test.go`) | Invalid `sid` patterns, unsigned URIs, out-of-order/duplicate/unknown params, `> 1,024` B URIs, `> 2,048` B wrappers, raw and percent-encoded `sk=` / `tendril://share` before `#`, `/v2/relay`/`iroh://v2`/`local:`/`unix://`, `rp` mismatches or weak keys, invalid `aud`/`sub` combinations, low-order X25519 keys, and `rs` rejected under rotated host key |

## Verification commands

```bash
cargo run -p tendril-core --example gen_vectors   # regenerate spec/vectors/*.json
cargo run -p tendril-core --example gen_meeting_vectors   # regenerate spec/vectors/meeting.json
cargo run -p tendril-core --example gen_group_v2_vectors  # regenerate spec/vectors/groups_v2.json
cargo run -p tendril-core --example gen_share_vectors     # regenerate spec/vectors/share.json
make vectors/check                                # run Rust and Go verifiers
make check                                        # run full workspace quality gate
```

Both `crates/tendril-core/tests/vectors.rs` (Rust) and `spec/vectors/verify_go/*_test.go` (Go) execute during `make vectors/check`.

The `dial_plans` and `registration_spans` blocks of `meeting.json` contain `u64` values above 2^53. Bindings replay only `derivations`, `rejections` and `host_rejections`. A JavaScript replay of the other blocks needs `BigInt`.
