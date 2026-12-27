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
