# Conformance Vectors

Canonical byte-for-byte test vectors for identity fingerprints, pairing MACs,
signed key rotations, RFC 8785 JCS capability grants, revocation lists, signed
pairing route statements and route sets, meeting mailbox derivation, and Noise_XXhfs (hybrid X25519 +
ML-KEM-768) handshake transcripts.

## Files

- `fingerprints.json`: `device_id`, `host_fingerprint`, `device_fingerprint`, and `pairing_sas`
- `pairing_mac.json`: 3-group and 2-group normalized codes, `argon2id` keys, `code_mac`, and the human signing key claim (`key_proof`)
- `rotation.json`: hybrid-signed `RotationRecord` links (`seq = 1`, `seq = 2`, 4031-byte `sig` and 4040-byte `new_sig` signed payloads), cross-domain replay rejection, and fork rejection vector
- `grants.json`: JCS canonical grant signing (hybrid Ed25519 + ML-DSA-65), valid delegation, invalid widened delegation, and `RevocationList`
- `handshake.json`: full deterministic `pair` and `session` `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` transcripts including `HostHello.key_proof` and `0x04 REKEY`, and `session_refusal_v1`: a session with a revoked initiator, driven through the real responder, ending in the 21-byte encrypted `0x07 CLOSE 4001` (`close_inner_hex`, `close_frame_hex`). Its ephemeral seeds are the expanded `x25519`, ML-KEM keygen (`d || z`) and encapsulation (`m`) seeds, and `responder_signing_seed_hex` / `responder_signing_mldsa_seed_hex` rebuild the `HostHello` key
- `m2m_enrollment.json`: signed M2M `pair.enroll` token, 3373-byte hybrid `enroll_proof`, `PairClaim`, replay rejection, and enrollment reply `route_set` (host-signed and other-signer) vectors
- `wire_v2.json`: Wire v2 preambles, blinded `/v2/relay` hourly epoch tokens, blinded `iroh://v2` hourly Ed25519 epoch identities and boundary overlap windows (`blinded_p2p`), Tier 2 HMAC & Tier 3 Ed25519 JCS `RelayTicket` admission, pseudonymous v2 reconnect (`0x09 PADDED` / `0x08 PADDING`), hybrid `Argon2id` PAKE + `ML-KEM-768` pairing vectors with `HostHello.key_proof` (`V2_MSG2_ENVELOPE_LEN = 8192`, buckets `[4096, 8192, 16384, 32768, 63488]`), and `v2_refusal`: the sealed refusal envelope (`spec/wire-v2.md` Section 3.1.5) for codes `4001` and `4004` padded to `8192` bytes from fixed `reconnect_secret`, `rendezvous_nonce`, `h_pre` and `bucket`, with `refusal_seal_key_hex`, each `refusal_pt_hex` and `sealed_refusal_hex`, and `negatives` an initiator rejects (`open_with` names the key; `expected_error` is `host_key_unverified` for a cross-key open and `protocol_violation` for a bad version, non-zero padding or code `4002`)
- `groups.json`: deterministic `group_id`, hybrid-signed `GroupManifest` chain (root-signed and co-admin-signed with `admin_grant`), rejection cases, `pair_bootstrap` / `group_mailbox` HKDF outputs, the `0x0B` frame, and `SessionHello.groups`
- `routes.json`: the `0x0C ROUTE_SET` codec (`spec/wire-v1.md` Section 5.2) under the top-level key `route_set`, plus `session_hello_route_seq`. `route_set` holds the fixed host key material (`static_scalar_hex`, `static_pub_hex`, `signing_seed_hex`, `signing_mldsa_seed_hex`, `signing_pub_hex`, `sh_hex`) and `domain_hex` (`"tendril-route-set-v1\0"`); `sign_deterministic`, a list of deterministically signed sets (including `iroh_v2` carrying `iroh://v2?relay=https://relay.example.com`), each with `name`, `seq`, `issued_at`, `routes`, `body_hex`, `signed_bytes_hex` (the domain plus the body) and `sig_hex` (the 3,373-byte hybrid signature), where the wire payload is reconstructed as `body_hex` followed by `sig_hex`; and `decode_rejections`, a list of structurally invalid payloads (`name`, `body_hex`, `zero_filler_len`, including `iroh_v2_addr`) that decoders must reject. `session_hello_route_seq` gives the `SessionHello` JSON (`json`) carrying `route_seq` (`route_seq`). The pairing URI route statement (`spec/pairing-v1.md` Section 6.5: the exact `rs_input` bytes and the Ed25519 `rs` signature for a fixed URI) is carried under the top-level key `pairing_route_statement` (`uri`, `uri_bytes_before_rs`, `hints`, `route_seq`, `domain_hex`, `rs_input_hex`, `ed25519_pub_hex`, `rs_hex`). The pre-`msg3` checks of a URI-bound initiator (`spec/pairing-v1.md` Section 6.5 steps 1-3) are under `pairing_route_check`. `uri_identity` holds the seeds of the key the rotated cases' URIs were issued for and `rotated_at`, the time it rotated into the fixed `route_set` key. Each case in `cases` (`verified`, `unsigned`, `route_key_rotated`, `route_key_rotated_stale_rs`, `invalid_rs`, `rp_mismatch`, `rp_mismatch_and_invalid_rs`, `operator_key_mismatch`, `unchained_key`) gives the `uri`; the `responder` (`uri_key`, `rotated_from_uri_key` with a one-record rotation chain, or `unrelated_key` with no chain); the key it presents (`presented_static_pub_hex`, `presented_ed25519_pub_hex`, `presented_signing_pub_sha256_hex`, `presented_rotation_seq`), always the fixed `route_set` key; an optional operator `URL#key` (`operator_relay_key_hex`); the expected `pin_ok`, `relay_pub_ok` and `route_check` (both `null` when the pin fails); the refusal (`commit_error`: `host_key_unverified`, `invalid_pairing_uri` or `null` when `msg3` is written); and the wires it holds on (`wires`). Rust replays every case through a real Wire v1 and v2 PAKE handshake, deferred and not. Go recomputes `relay_pub_ok`, `route_check` and `commit_error` from the bytes and checks the pin only for `uri_key`; it does not verify rotation chains and takes `pin_ok` for the other responders from the Rust replay.
- `meeting.json`: meeting mailbox derivation (`spec/pairing-v1.md` Section 8). All times are Unix seconds.
  - `constants`: the epoch and skew seconds, `salt_domain_hex`, `ed25519_info`, the 6-byte `preamble_hex` and the fixed Argon2id parameters.
  - `derivations`: ten cases (`base`, `next_epoch`, `other_host`, `url_input`, `epoch_zero`, `ipv4_host`, `ipv6_host`, `ipv6_uncompressed`, `idn_url_input`, `idn_a_label`). Each has `code`, `code_normalized`, `relay_host_input_kind` (`host` or `url`), `relay_host_input`, `relay_host_canonical`, `epoch`, `salt_hex`, `meeting_key_hex`, `mailbox_seed_hex` and `mailbox_pub_hex`. `url_input` canonicalizes to the base host and derives the base mailbox. `ipv6_uncompressed` (`[2001:DB8:0:0::1]`) derives the same mailbox as `ipv6_host`. `idn_url_input` has a U-label host in a URL, read in its A-label form, and derives the same mailbox as the bare A-label `idn_a_label`.
  - `registration_spans`: for an issue time and `ttl_secs`, the `epochs` a host registers with each `not_before`, `not_after` and `close_at`, or an `expected_error` (`protocol_violation`) for a `ttl` of `0` or above `900` and for an expiry that overflows the epoch range. Cases at the top of the `u64` range check saturation.
  - `dial_plans`: the `first` and `second` (`null` at epoch 0) epochs a client dials at `now_unix`, including `u64::MAX`.
  - `rejections`: typed codes that MUST fail with `pairing_code_invalid`.
  - `host_rejections`: relay hosts (`input_kind` `host`) and relay URLs (`url`) that MUST fail with `invalid_pairing_uri`, among them a U-label and an unbracketed IPv6 literal in a bare host.
  - `meeting_ticket`: a fixed issuer seed and a `register` `RelayTicket` for the base mailbox, with its `jcs`, `signed_bytes_hex` and `sig_hex`. Its `not_before` is `issued_at - 120`.
  - The Go verifier derives every value from the code, host and epoch with its own SHA-256, Argon2id, HKDF, Ed25519 and punycode, and signs the ticket itself.
- `stream.json`: the `stream/v1` byte stream (`spec/wire-v1.md` Section 5.5). A payload is `hex` followed by `len` (or `pattern_len`) pattern bytes, where the byte at position `p` is `p % 251` and `pattern_from` gives the first position modulo 251.
  - `constants`: the capability name, window bounds, `max_chunk` and the Wire v2 buckets.
  - `frames`: each frame type with its `value` and `payload_hex`; `decode_rejections`: payloads that MUST be rejected.
  - `v2_padding`: the padded inner length for `data_len` data bytes at each bucket edge.
  - `hellos`: a host offer, a `SessionHello`, and the `result` a real Wire v1 responder gave: `stream`, `messages` or `close_1002`.
  - `transcripts`: one endpoint with its `window` and `max_send_window`, driven step by step. `write`, `shutdown` and `read` are application calls (`read` has a `result` of `data`, `pending`, `eof`, or `error` after a `RESET`), `send` is the frame the endpoint must send next, `idle` means it has none, `recv` is a received payload (`result` `ok` or `protocol`, which closes with `1002`), and `done` tells whether both directions ended.
  - The Go verifier runs its own endpoint that tracks positions only.
- `share.json`: revocable share link vectors (`spec/share-v1.md`):
  - `constants`: HKDF info labels (`share_rv_info`, `share_claim_info`, `share_relay_info`, `share_p2p_info`), domain prefixes (`share_routes_domain_hex`, `share_claim_mac_domain_hex`, `share_key_proof_domain_hex`), and bounds (`max_share_uri_len`, `max_share_wrapper_len`, `max_active_shares`).
  - `sid_cases`: positive and negative `parse_share_id` (`^shr_[0-9a-f]{16}$`) cases.
  - `subkeys`: deterministic `share_rendezvous_key`, `share_claim_key`, `share_relay_seed` / `relay_pub`, and `share_p2p_seed` outputs confirming `sk` cannot derive `transport_seed` subkeys.
  - `uris` and `uri_rejections`: canonical `tendril://share` encoding, fragment wrapper extraction and pre-`#` secret-leak rejection, strict parameter ordering, `aud`/`sub` rules, `rp` + `/v1/relay` pairing, and Ed25519 `rs` verification.
  - `rotated_rs_checks`: chain-anchored `rs` verification across a dual-signed `RotationRecord` (`sig` + `new_sig`) using `verified_chain[0].prev_signing_pub.ed25519`.
  - `share_claims`: deterministic `ShareClaim.proof` (`HMAC-SHA256`), hybrid `ShareClaim.key_proof` (`Ed25519 || ML-DSA-65`), and strict `ShareClaim` JSON payloads.
- `verify_go/`: independent Go test suite reproducing every vector byte-for-byte (`crypto/mlkem` + `circl/mldsa65`)

## Commands

```bash
cargo run -p tendril-core --example gen_vectors   # regenerate canonical vectors
cargo run -p tendril-core --example gen_group_vectors   # regenerate groups.json
cargo run -p tendril-core --example gen_route_vectors   # regenerate routes.json
cargo run -p tendril-core --example gen_meeting_vectors   # regenerate meeting.json
cargo run -p tendril-core --example gen_share_vectors     # regenerate share.json
make vectors/check                                # verify Rust and Go suites
```
