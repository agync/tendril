# Tendril Capability Grants Specification v1

Status: **Normative (v1)**

Conventions follow `spec/wire-v1.md`. All grants default to deny: confirming a peer's identity permits establishing an authenticated session, and permits no application action unless covered by a valid, unrevoked grant.

---

## 1. Capability Grammar

A capability string has one of two forms:

```text
namespace.verb
namespace.verb:resource
```

- `namespace` MUST match `^[a-z][a-z0-9_]{0,31}$`.
- `verb` MUST match `^[a-z][a-z0-9_]{0,31}$`.
- `resource` (when `:resource` is present) MUST be non-empty printable ASCII (`0x21..=0x7E`, no whitespace or control characters) and MAY contain at most one `'*'` character, which MUST appear as the final byte of `resource` (prefix wildcard).
- Mid-string wildcards, negation prefixes, and regular expressions are forbidden.

### 1.1 Reserved Core Capabilities

| Capability | Meaning |
|---|---|
| `session.open` | Open an authenticated session (always required; empty `caps` denies all app actions) |
| `pair.confirm` | Confirm a `pending` peer on the roster |
| `pair.enroll` | Enroll a machine peer autonomously (`pair.enroll` or host-scoped `pair.enroll:<host_id>`) |
| `pair.mint` | Issue or delegate a narrower capability grant |
| `roster.read` | Inspect known peers and grant status |
| `roster.revoke` | Revoke a peer or grant nonce |
| `group.admin:<group_id>/<hex_lower(SHA-256(signer_signing_pub))>` | Co-sign group manifests and deliver `0x0B` rendezvous keys, bound to one signing key; issued only as a root-signed grant, never inside a manifest (`spec/groups-v1.md`) |
| `group.send:<group_id>` | Send application data to the peers of one group |
| `group.recv:<group_id>` | Receive application data from the peers of one group |
| `pipe.open:<name>` | Open a byte stream to the service `<name>` that a host exposes (`spec/wire-v1.md` Section 5.5). `<name>` MUST match `^[a-z0-9][a-z0-9-]{0,31}$`. Pairing alone permits no service |

### 1.1.1 Group-Scoped Capabilities

Capabilities carried in a `GroupManifest` member entry MUST have a `resource` equal to the `group_id` or beginning with `group_id + "/"` (`spec/groups-v1.md` rulings R5). A group root can therefore never grant `fs.*`, `shell.*`, or another group's resources through a manifest.

### 1.2 Capability Coverage Rules

Capability `granted` covers `requested` if and only if:

1. `granted.namespace == requested.namespace` and `granted.verb == requested.verb`.
2. Resource matching:
   - If `granted.resource` is `None`: `requested.resource` MUST be `None`.
   - If `granted.resource` is `Some(g)` without trailing `'*'`: `requested.resource` MUST be `Some(r)` with `r == g` (exact match).
   - If `granted.resource` is `Some(prefix + "*")`: `requested.resource` MUST be `Some(r)`:
     - When `requested` is a concrete action (no trailing `'*'`), `r` MUST start with `prefix`.
     - When `requested` is itself a delegated wildcard `req_prefix + "*"`, `req_prefix` MUST start with `prefix`.
- Resource matching operates on opaque ASCII strings; path-scoped applications MUST canonicalize paths (resolving `.`, `..`, and duplicate separators) before authorization checks. `tendril-core` exposes `canonicalize_capability_path`, `Capability::covers_path`, `authorize_path_capability`, and `SessionMachine::authorize_path` to enforce leading `/`, reject control characters/backslashes/empty or dot segments/`//`/trailing slashes, and match prefix wildcards at `/` segment boundaries (`/public*` and `/public/*` never cover `/public_secrets/key.pem`).
- **Percent escapes in paths.** A path that holds `%` is valid only if every `%` starts an escape of two uppercase hex digits that names a byte which may be escaped. Refused: an unreserved byte (`A-Z a-z 0-9 - . _ ~`), so a dot segment cannot hide; `/`, `\`, `*` and control bytes (`0x00` to `0x1F`, `0x7F`). `%25` (a literal percent sign) and the bytes of non-ASCII characters are allowed. A file name that contains `*` or a backslash has no accepted form, raw or escaped. Paths are compared as encoded text and never decoded, so a printable reserved character such as `( ) ! ' & +` does not match its own escape: the grant and the check MUST use the same encoder. Java and Kotlin `URLEncoder` writes a space as `+`, which is taken as a literal plus sign.
  - A refused path is never covered. A grant that holds one stays valid for its other capabilities, and only that capability covers nothing. Minting a grant refuses it. The minting error and the reason of a denied grant check name the escape.
  - A grant issued earlier with lowercase escapes (`%c3%a9`), `%2F`, `%2A` or a bare `%` in a path stops matching and must be minted again.
  - A raw `?` or `#` is refused by the same rule, in checks, grants and prefixes: a URL parser ends a path there, so `/photos/..?x` would be read as `/photos/..`. The escapes `%3F` and `%23` are allowed.
  - As a precaution, a segment of only dots and spaces once decoded (`...`, `..%20`, `%20`) is refused too, so a grant or prefix that holds one covers nothing: Windows drops trailing dots and spaces from a name, and such a segment may then open the directory or its parent. Minting a grant refuses such a whole segment, and the minting error says so. A wildcard segment such as the one in `/photos/.*` is not one: it mints, and covers no path. A name that ends in a dot or a space stays allowed.
  - An application that decodes a path MUST decode it exactly once, after the check, and use the decoded name only as the sequence of path components that was checked. It MUST decode the checked text itself with a percent decoder and MUST NOT parse it as a URL. It MUST NOT Unicode-normalize or case-fold the decoded components before opening them: under NFKC a fullwidth slash (`%EF%BC%8F`) becomes `/`.
  - The rule is part of path matching (`canonicalize_capability_path`). Exact-string capability coverage (the rules above) does not interpret resources.

---

## 2. Grant Wire Format and Canonical Signing

```jsonc
Grant = {
  "v": 1,
  "issuer": string,                 // issuer device_id
  "subject": string,                // subject device_id
  "caps": [string],                 // sorted or listed capability strings
  "not_before": string,             // RFC 3339 UTC instant at whole-second precision (YYYY-MM-DDTHH:MM:SSZ, no fractional seconds or numeric offsets)
  "not_after": string,              // RFC 3339 UTC instant at whole-second precision (YYYY-MM-DDTHH:MM:SSZ, no fractional seconds or numeric offsets)
  "nonce": string,                  // b64url 16-byte unique grant identifier
  "delegated_from"?: [Grant],       // optional 1-element array containing the immediate parent Grant (nested recursively)
  "uses"?: uint64,                  // optional max uses (reserved for single-use enrollment tokens)
  "machine"?: bool,                 // optional machine enrollment marker
  "sig": string                     // b64url 3373-byte hybrid Ed25519 || ML-DSA-65 signature by issuer signing key
}
```

### 2.1 Signature Input

To sign or verify a `Grant`, serialize the object **without** the `"sig"` field using RFC 8785 JSON Canonicalization Scheme (JCS), and prepend the 17-byte domain separator:

```text
signed_bytes = "tendril-grant-v1\0" (17 B) || UTF-8(RFC8785_JCS(grant_without_sig))
```

Canonical encoding and strict JSON decoding rules:

- Optional fields (`delegated_from` when empty, `uses` and `machine` when unset) MUST be omitted from Grant JSON (not encoded as `[]` or `null`).
- `uses` MUST NOT be `0` on any grant (`uses == 0` fails closed everywhere).
- Regular session authorization and session grant verification MUST reject any grant (leaf or ancestor) that specifies `uses` or `machine`, preventing single-use enrollment tokens or non-canonical `machine` flags from bypassing session grant checks.
- Enrollment tokens (`pairing-v1.md` Section 7) MUST set `machine: true` and `uses: 1` on the leaf grant; any ancestor links in `delegated_from` MUST omit `uses` and `machine`.
- Verifiers MUST reject unknown JSON fields (`deny_unknown_fields`) on `Grant` and `RevocationList`.
- Verification MUST check both strict Ed25519 verification and ML-DSA-65 verification (`ctx = "tendril-hybrid-v1"`) against the issuer's pinned 1984-byte hybrid signing public key.

---

## 3. Delegation Subset Rules

A peer holding `parent` may mint a delegated `child` grant (attaching `[parent]` in `child.delegated_from`, nesting recursively up to a root grant issued by the authoritative verifier) only if ALL of the following hold:

1. `parent.caps` covers `pair.mint`.
2. `child.issuer == parent.subject`.
3. Every capability in `child.caps` is covered by at least one capability in `parent.caps` using Section 1.2 coverage rules.
4. Time window narrowing: `child.not_before >= parent.not_before` and `child.not_after <= parent.not_after`.
5. Maximum delegation depth (default `4`) is not exceeded, and no cycle of nonces or subjects exists.
6. Neither `parent` nor any ancestor grant nonce or issuer device appears on the active `RevocationList`.

---

## 4. Revocation List (`RevocationList`)

```jsonc
RevocationList = {
  "v": 1,
  "issuer": string,                 // issuer device_id
  "seq": uint64,                    // strictly monotonic sequence counter
  "revoked_devices": [string],      // revoked device_ids
  "revoked_nonces": [string],       // revoked grant nonces (b64url)
  "ts": string,                     // RFC 3339 UTC instant at whole-second precision (YYYY-MM-DDTHH:MM:SSZ, no fractional seconds or numeric offsets)
  "sig": string                     // b64url 3373-byte hybrid Ed25519 || ML-DSA-65 signature
}
```

Signature input:

```text
signed_bytes = "tendril-crl-v1\0" (15 B) || UTF-8(RFC8785_JCS(crl_without_sig))
```

Verifiers MUST reject any `RevocationList` with a `seq` lower than the highest verified `seq` already persisted for that issuer.

What a list revokes depends on how it reached the verifier (`spec/pairing-v1.md` Section 5.2):

| Source | Revokes on the verifier |
|---|---|
| Signed by the verifier itself, or fed in by its application | Every listed device and trust anchor, whoever issued the list |
| Received from its issuer over a session (`0x03 REVOCATION`) | The issuer itself, the verifier's own access at that issuer, and grants whose chain is rooted at that issuer. No other paired peer and no trust anchor of the verifier |

---

## 5. Fail-Closed Evaluation Order

Every grant check (at session connect, on `0x04 REKEY`, and on `authorize(requested_cap)`) executes the following checks in order and denies on the first failure (performing cheap structural, time, CRL, and root checks before hybrid Ed25519 + ML-DSA-65 signature verification):

1. Validate `grant.v == 1`, non-empty `nonce`, `grant.uses != Some(0)`, purpose separation (session evaluation forbids `uses` and `machine` across leaf and ancestors; enrollment evaluation requires `machine == true`, `uses == 1`, and 16-byte `b64url` `nonce` on the leaf while forbidding `uses` and `machine` on ancestors), delegation depth `<= 4`, no nonce or subject cycles, and syntactically valid `caps`. When a `RevocationList` is supplied, also fail closed if `crl.v != 1`, `crl.issuer != root_issuer`, `crl.ts` is invalid UTC, or hybrid Ed25519 + ML-DSA-65 verification of `crl.sig` under `root_issuer`'s pinned 1984-byte signing key fails.
2. Verify `grant.subject` matches the authenticated session peer `device_id` (or `child.issuer` during recursion). Wildcard `subject: "*"` is forbidden on session grants and delegated ancestors; it is allowed ONLY on a direct leaf enrollment token when responder policy permits unbound enrollment subjects.
3. Check time bounds with a maximum `30 s` clock-skew allowance: `grant.not_before.saturating_sub(30s) <= now < grant.not_after` and `grant.not_before < grant.not_after`.
4. Check `RevocationList` for `grant.subject`, `grant.issuer`, and `grant.nonce`.
5. If `delegated_from` is omitted (root grant), verify `grant.issuer` equals the authoritative root verifier; otherwise require `delegated_from.len() == 1`.
6. Look up `grant.issuer` in the roster (confirming `active` status) and strictly verify `grant.sig`.
7. If `delegated_from` is present, verify delegation subset rules (Section 3) against the immediate parent and recursively evaluate that parent link starting from step 1.
8. Match `requested_cap` against `grant.caps` (denying by default if unmatched) and emit a structured `AuditEvent { ts, subject, cap, grant_nonce, allow, reason }`.

### 5.1 A Failed Grant Counts as No Grant

A session grant that fails steps 1 to 7, for any reason, never adds access and never removes access the peer has without it. The session goes on:

| Moment | Effect of the failure |
|---|---|
| A responder checks `SessionHello.grant` | The session opens with no active grant |
| A side receives `0x02 GRANT` | The frame is ignored. The grant that was active before stays |
| A side checks its active grant again: periodically, on `0x04 REKEY` and on `0x03 REVOCATION` | The session has no active grant from then on |
| `authorize(requested_cap)` | Denied, also before the next periodic check |

- The peer itself is checked first, and that check does not depend on a grant: a peer that is missing, `pending` or revoked, or that the local list or roster revokes by id or key, is refused or closed with or without a grant (`spec/wire-v1.md` Section 3.3).
- A payload that is not a `Grant` in JSON still fails the hello or closes the session.
- An implementation MUST NOT expose a grant that failed a check of the first three rows as the session's active grant. A denial by `authorize` alone does not remove the grant: the next check of the third row does.
- An implementation SHOULD report each failure of the first three rows to the application with a reason code and without the content of the grant. The exception is an initiator that ignores a `0x02 GRANT`: it raises no event and SHOULD log the first one of the session.
- Nothing is sent to the peer. Close code `4002` stays reserved.

A responder built before this section fails the handshake or closes the session instead.

---

## 6. Delivery and Storage

A host delivers a grant to a connected client as `0x02 GRANT` (`spec/wire-v1.md` Section 5.6). The client may keep it and present it in `SessionHello.grant` on later connections. A delivered grant is an ordinary grant of Section 2.

On a client, a grant answers what the client may do on the host that signed it. A client MUST NOT use it to decide what the host may do: a hostile host can sign itself a yes.

### 6.1 Before a Host Delivers

The host checks its current roster and refuses, sending nothing, unless all of these hold:

1. The session peer is still admitted: its entry is `active`, and it is not revoked by its own state, by a stored `RevocationList`, or by a revoked entry or trust anchor that shares its id or keys.
2. The host knows the peer by the `device_id` of its static key. A client accepts only a grant for its own `device_id`, so a peer known only as a host under a custom host id must pair as a device first.
3. The grant passes Section 5 for that peer.
4. The compact JSON of the grant, with its chain, has at most `32768` bytes.

A host that mints for the delivery makes checks 1, 2 and 4 before it stores the new grant.

The grant the session had before is not checked, so a lapsed grant can be renewed. Only a responder delivers.

### 6.2 Held Grants

A grant is **held** when its subject is this endpoint's `device_id` and the root issuer of its chain is the host it came from. A client keeps at most one held grant per host. A new one replaces it, and a set of capabilities is always granted whole.

One roster entry can be both a client and a host of this endpoint. The two kinds of grant are told apart by the grant itself: a grant minted for the peer names the peer as its subject. When the host's id equals this endpoint's `device_id`, both can read alike, and a grant is then held only when the signature of the root link of its chain verifies under the host key pinned on that entry. Storing or replacing a held grant MUST NOT change the grants minted for the peer, and minting MUST NOT change a held grant. A host MAY drop minted copies of a peer when it mints another, and SHOULD bound how many it keeps: a client that keeps no grant is granted one on every connection. The reference roster keeps the 8 newest that have not expired. Dropping a copy does not revoke the grant.

A client uses a received grant of more than `32768` bytes for the session, but does not hold it.

A client presents a held grant only when all of these hold. It checks them when it picks the grant, and again after the host's rotation chain is applied, before `msg3`:

| Check | On failure |
|---|---|
| The host is admitted on the client's roster | Not presented |
| The subject is this device and the root issuer is this host | Not presented |
| Signature under the pinned key, chain, time and stored `RevocationList` (Section 5) | Not presented |
| At least `60 s` left before `not_after` | Not presented |
| At most `32768` bytes of compact JSON | Not presented |

When the second check fails, `SessionHello` carries no grant and the client has no active grant for the session. So a client connects with no grant rather than with a bad one. A grant that the application passes itself wins over a held one and is not filtered by these checks.

A failed check does not delete the held grant. Neither does a lost connection: it is not authenticated, so it says nothing about the grant.

A held grant that passes these checks can still fail on the host, for example when the host revoked its nonce and the client has not received that list, or when the clocks differ. The session then opens without a grant (Section 5.1), and the host can deliver a new one. A host built before Section 5.1 ends the session instead, and the client cannot tell this from a network failure. An implementation that presents held grants MUST let the application connect without the held grant. That connect leaves it stored, and the next delivery replaces it.

### 6.3 Lifecycle

| Event | Effect on the held grant |
|---|---|
| New delivery | Replaced |
| Expiry | Never presented; the next delivery overwrites it |
| The client revokes the host, or the host entry is revoked | Cleared |
| A `RevocationList` lists its nonce | Not presented |
| Host key rotation, or a new pairing with another signing key | Not presented; the host grants again |

**Replacing a grant does not revoke the earlier one.** A grant of fewer capabilities replaces the active grant of the session, but a peer can present the earlier, wider grant again until it expires. To narrow what a peer may do before then, revoke the earlier nonce (Section 4), or mint short lifetimes. A byte stream that requires a capability (`spec/wire-v1.md` Section 5.5) is no protection against a modified client that presents an older, wider grant.
