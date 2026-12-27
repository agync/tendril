//! Capability grammar, RFC 8785 JCS grant signing, subset delegation, and CRL checks.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::crypto::{
    HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_decode_array, b64url_encode,
};
use crate::error::CoreError;
use crate::identity::parse_rfc3339_utc;

/// 17-byte domain prefix prepended to JCS canonical grant bytes before signing.
pub const GRANT_DOMAIN: &[u8] = b"tendril-grant-v1\0";

/// 15-byte domain prefix prepended to JCS canonical CRL bytes before signing.
pub const CRL_DOMAIN: &[u8] = b"tendril-crl-v1\0";

/// Default maximum delegation chain depth.
pub const MAX_DELEGATION_DEPTH: usize = 4;

/// Maximum tolerated clock skew before `not_before` in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;

/// Largest compact JSON of a grant that a host delivers and a client keeps
/// (`spec/grants-v1.md` Section 6). It leaves room for the rest of the `SessionHello` that
/// presents the grant.
pub const MAX_DELIVERED_GRANT_LEN: usize = 32 * 1024;

/// Fails with [`CoreError::FrameTooLarge`] when `grant` is larger than
/// [`MAX_DELIVERED_GRANT_LEN`].
pub fn check_delivered_size(grant: &Grant) -> Result<(), CoreError> {
    let len = serde_json::to_vec(grant)
        .map_err(|err| CoreError::Json(err.to_string()))?
        .len();
    if len > MAX_DELIVERED_GRANT_LEN {
        return Err(CoreError::FrameTooLarge {
            len,
            max: MAX_DELIVERED_GRANT_LEN,
        });
    }
    Ok(())
}

/// Parsed capability string `namespace.verb[:resource]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub namespace: String,
    pub verb: String,
    pub resource: Option<String>,
}

impl Capability {
    /// Strictly parses `namespace.verb` or `namespace.verb:resource`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let (action, resource) = match raw.split_once(':') {
            Some((a, r)) => (a, Some(r)),
            None => (raw, None),
        };
        let (namespace, verb) = action
            .split_once('.')
            .ok_or_else(|| CoreError::InvalidCapability(raw.to_string()))?;

        if !is_valid_ident(namespace) || !is_valid_ident(verb) {
            return Err(CoreError::InvalidCapability(raw.to_string()));
        }

        if let Some(res) = resource {
            if res.is_empty() || !res.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
                return Err(CoreError::InvalidCapability(raw.to_string()));
            }
            if let Some(star_pos) = res.find('*')
                && star_pos != res.len() - 1
            {
                return Err(CoreError::InvalidCapability(raw.to_string()));
            }
        }

        Ok(Self {
            namespace: namespace.to_string(),
            verb: verb.to_string(),
            resource: resource.map(ToString::to_string),
        })
    }

    /// Reports whether `self` (as a granted capability) covers `requested`.
    #[must_use]
    pub fn covers(&self, requested: &Self) -> bool {
        if self.namespace != requested.namespace || self.verb != requested.verb {
            return false;
        }
        match (&self.resource, &requested.resource) {
            (None, None) => true,
            (Some(granted_res), Some(req_res)) => match granted_res.strip_suffix('*') {
                None => !req_res.ends_with('*') && granted_res == req_res,
                Some(granted_prefix) => {
                    let req_target = req_res.strip_suffix('*').unwrap_or(req_res);
                    req_target.starts_with(granted_prefix)
                }
            },
            _ => false,
        }
    }

    /// Reports whether `self` covers `requested` under canonical path and segment-boundary rules.
    ///
    /// Both resources must be valid paths passing [`canonicalize_capability_path`] (with an
    /// optional trailing `*` on prefixes), preventing traversal (`..`, `//`) and partial-segment
    /// confusion (`/public*` never matches `/public_secrets/key.pem`).
    #[must_use]
    pub fn covers_path(&self, requested: &Self) -> bool {
        if self.namespace != requested.namespace || self.verb != requested.verb {
            return false;
        }
        let (Some(granted_res), Some(req_res)) = (&self.resource, &requested.resource) else {
            return false;
        };
        if granted_res == "*" || granted_res == "/*" {
            return if let Some(req_prefix) = req_res.strip_suffix('*') {
                parse_path_prefix(req_prefix).is_ok()
            } else {
                canonicalize_capability_path(req_res).is_ok()
            };
        }

        match granted_res.strip_suffix('*') {
            None => {
                let (Ok(canon_g), Ok(canon_r)) = (
                    canonicalize_capability_path(granted_res),
                    canonicalize_capability_path(req_res),
                ) else {
                    return false;
                };
                canon_g == canon_r
            }
            Some(granted_prefix) => {
                let Ok((canon_dir, requires_child_slash)) = parse_path_prefix(granted_prefix)
                else {
                    return false;
                };
                match req_res.strip_suffix('*') {
                    None => {
                        let Ok(canon_r) = canonicalize_capability_path(req_res) else {
                            return false;
                        };
                        path_matches_segment_prefix(&canon_dir, requires_child_slash, &canon_r)
                    }
                    Some(req_prefix) => {
                        let Ok((req_dir, req_requires_child)) = parse_path_prefix(req_prefix)
                        else {
                            return false;
                        };
                        if req_dir == canon_dir {
                            return !requires_child_slash || req_requires_child;
                        }
                        path_is_strict_child_of(&canon_dir, &req_dir)
                    }
                }
            }
        }
    }
}

/// Canonicalizes a path capability resource, rejecting empty strings, relative paths, control
/// characters, wildcards, backslashes, duplicate slashes, dot segments, and trailing slashes
/// (except root `"/"`).
///
/// A `%` must start an escape of two uppercase hex digits that names neither an unreserved
/// character (`A-Z a-z 0-9 - . _ ~`) nor `/`, `\`, `*` or a control byte, so no dot segment or
/// separator appears when the path is decoded once. A raw `?` or `#` is refused, as a URL parser
/// ends a path there; `%3F` and `%23` are allowed. A segment of only dots and spaces once decoded
/// (`...`, `..%20`) is refused as a precaution. The whole rule is in `spec/grants-v1.md`.
pub fn canonicalize_capability_path(raw: &str) -> Result<String, CoreError> {
    if !raw.starts_with('/')
        || raw.is_empty()
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        || raw.contains('\\')
        || raw.contains('*')
        || raw.contains("//")
    {
        return Err(CoreError::InvalidCapability(format!("unsafe path '{raw}'")));
    }
    check_escapes(raw)?;
    if raw == "/" {
        return Ok("/".to_string());
    }
    if raw.ends_with('/') {
        return Err(CoreError::InvalidCapability(format!(
            "trailing slash disallowed in path '{raw}'"
        )));
    }
    for seg in raw[1..].split('/') {
        // `%20` is the only allowed escape that decodes to a dot or a space.
        if is_dot_segment(&seg.replace("%20", " ")) {
            return Err(CoreError::InvalidCapability(format!(
                "invalid path segment in '{raw}'"
            )));
        }
    }
    Ok(raw.to_string())
}

/// `true` for an empty segment and one of only dots and spaces. Windows drops trailing dots and
/// spaces from a name, so beyond `.` and `..` such a segment may open the directory or its
/// parent. A precaution, not tried on Windows.
pub(crate) fn is_dot_segment(segment: &str) -> bool {
    segment.bytes().all(|b| matches!(b, b'.' | b' '))
}

/// The escape rule of [`canonicalize_capability_path`], raw `?` and `#` included. The error
/// names at most two characters of the path, as printable ASCII: the path may come from a peer's
/// grant. It holds no quote or `%`, which log redaction would mask.
fn check_escapes(path: &str) -> Result<(), CoreError> {
    // A URL parser would cut `..?x` to a dot segment.
    for (raw, code) in [('?', "3F"), ('#', "23")] {
        if path.contains(raw) {
            return Err(CoreError::InvalidCapability(format!(
                "raw {raw} is not allowed in a path, write percent escape {code}"
            )));
        }
    }
    for rest in path.split('%').skip(1) {
        let digits: Vec<char> = rest.chars().take(2).collect();
        let byte = match digits[..] {
            [hi, lo] => hi
                .to_digit(16)
                .zip(lo.to_digit(16))
                .and_then(|(hi, lo)| u8::try_from(hi * 16 + lo).ok()),
            _ => None,
        };
        let why = match byte {
            None => "is not two hex digits",
            Some(_) if digits.iter().any(char::is_ascii_lowercase) => "must use uppercase hex",
            Some(b) if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => {
                "must be written as the character itself"
            }
            Some(b) if b.is_ascii_control() || b"/\\*".contains(&b) => "is not allowed in a path",
            Some(_) => continue,
        };
        let named: String = digits.iter().flat_map(|c| c.escape_default()).collect();
        return Err(CoreError::InvalidCapability(format!(
            "percent escape {named} {why}"
        )));
    }
    Ok(())
}

/// Applies the escape rule to a capability whose resource is a path.
pub(crate) fn check_path_escapes(cap: &Capability) -> Result<(), CoreError> {
    match &cap.resource {
        Some(resource) if resource.starts_with('/') => check_escapes(resource),
        _ => Ok(()),
    }
}

/// What minting refuses in a path resource: a refused escape, and a whole segment of only dots
/// and spaces. A segment that ends in `*` is not one.
pub(crate) fn check_minted_path(cap: &Capability) -> Result<(), CoreError> {
    check_path_escapes(cap)?;
    let path = cap.resource.as_deref().filter(|r| r.starts_with('/'));
    let dots = path.is_some_and(|path| {
        path.split('/')
            .any(|seg| !seg.is_empty() && is_dot_segment(&seg.replace("%20", " ")))
    });
    if dots {
        return Err(CoreError::InvalidCapability(
            "a path segment of only dots and spaces is not allowed".to_owned(),
        ));
    }
    Ok(())
}

fn parse_path_prefix(prefix: &str) -> Result<(String, bool), CoreError> {
    if prefix.contains("//") {
        return Err(CoreError::InvalidCapability(format!(
            "unsafe path prefix '{prefix}'"
        )));
    }
    if prefix == "/" {
        return Ok(("/".to_string(), false));
    }
    if let Some(dir) = prefix.strip_suffix('/') {
        Ok((canonicalize_capability_path(dir)?, true))
    } else {
        Ok((canonicalize_capability_path(prefix)?, false))
    }
}

fn path_is_strict_child_of(base: &str, candidate: &str) -> bool {
    if base == "/" {
        return candidate != "/" && candidate.starts_with('/');
    }
    candidate
        .strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn path_matches_segment_prefix(base: &str, requires_child_slash: bool, target: &str) -> bool {
    if target == base {
        return !requires_child_slash;
    }
    path_is_strict_child_of(base, target)
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.resource {
            Some(r) => write!(f, "{}.{}:{}", self.namespace, self.verb, r),
            None => write!(f, "{}.{}", self.namespace, self.verb),
        }
    }
}

fn is_valid_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn deserialize_non_empty_delegated_from<'de, D>(deserializer: D) -> Result<Vec<Grant>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<Grant>::deserialize(deserializer)?;
    if items.is_empty() {
        return Err(serde::de::Error::custom(
            "empty delegated_from array must be omitted from canonical grant JSON",
        ));
    }
    Ok(items)
}

fn deserialize_some_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<u64>::deserialize(deserializer)?
        .ok_or_else(|| {
            serde::de::Error::custom("null uses field must be omitted from canonical grant JSON")
        })
        .map(Some)
}

fn deserialize_some_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<bool>::deserialize(deserializer)?
        .ok_or_else(|| {
            serde::de::Error::custom("null machine field must be omitted from canonical grant JSON")
        })
        .map(Some)
}

/// Unsigned capability grant body used for canonical JSON serialization and signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantUnsigned {
    pub v: u8,
    pub issuer: String,
    pub subject: String,
    pub caps: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub nonce: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_non_empty_delegated_from"
    )]
    pub delegated_from: Vec<Grant>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_u64"
    )]
    pub uses: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_bool"
    )]
    pub machine: Option<bool>,
}

/// Signed capability grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub v: u8,
    pub issuer: String,
    pub subject: String,
    pub caps: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub nonce: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_non_empty_delegated_from"
    )]
    pub delegated_from: Vec<Grant>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_u64"
    )]
    pub uses: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_bool"
    )]
    pub machine: Option<bool>,
    pub sig: String,
}

impl Grant {
    /// Extracts the unsigned portion of this grant.
    #[must_use]
    pub fn unsigned(&self) -> GrantUnsigned {
        GrantUnsigned {
            v: self.v,
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            caps: self.caps.clone(),
            not_before: self.not_before.clone(),
            not_after: self.not_after.clone(),
            nonce: self.nonce.clone(),
            delegated_from: self.delegated_from.clone(),
            uses: self.uses,
            machine: self.machine,
        }
    }
}

/// Unsigned revocation list body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationListUnsigned {
    pub v: u8,
    pub issuer: String,
    pub seq: u64,
    pub revoked_devices: Vec<String>,
    pub revoked_nonces: Vec<String>,
    pub ts: String,
}

/// Signed revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    pub v: u8,
    pub issuer: String,
    pub seq: u64,
    pub revoked_devices: Vec<String>,
    pub revoked_nonces: Vec<String>,
    pub ts: String,
    pub sig: String,
}

impl RevocationList {
    /// Extracts the unsigned portion of this revocation list.
    #[must_use]
    pub fn unsigned(&self) -> RevocationListUnsigned {
        RevocationListUnsigned {
            v: self.v,
            issuer: self.issuer.clone(),
            seq: self.seq,
            revoked_devices: self.revoked_devices.clone(),
            revoked_nonces: self.revoked_nonces.clone(),
            ts: self.ts.clone(),
        }
    }
}

/// Serializes any `Serialize` value to RFC 8785 JCS canonical JSON.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    serde_json_canonicalizer::to_string(value)
        .map_err(|err| CoreError::CanonicalJson(err.to_string()))
}

/// Builds `"tendril-grant-v1\0" || RFC8785_JCS(unsigned)`.
pub fn grant_signed_bytes(unsigned: &GrantUnsigned) -> Result<Vec<u8>, CoreError> {
    let jcs = canonical_json(unsigned)?;
    let mut out = Vec::with_capacity(GRANT_DOMAIN.len() + jcs.len());
    out.extend_from_slice(GRANT_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Signs a capability grant using `signing_key`.
pub fn sign_grant(
    unsigned: GrantUnsigned,
    signing_key: &SigningKeypair,
) -> Result<Grant, CoreError> {
    sign_grant_impl(unsigned, signing_key, false)
}

/// Deterministically signs a capability grant for reproducible test vectors.
pub fn sign_grant_deterministic(
    unsigned: GrantUnsigned,
    signing_key: &SigningKeypair,
) -> Result<Grant, CoreError> {
    sign_grant_impl(unsigned, signing_key, true)
}

fn sign_grant_impl(
    unsigned: GrantUnsigned,
    signing_key: &SigningKeypair,
    deterministic: bool,
) -> Result<Grant, CoreError> {
    let msg = grant_signed_bytes(&unsigned)?;
    let sig = if deterministic {
        signing_key.sign_deterministic(&msg)?
    } else {
        signing_key.sign(&msg)?
    };
    Ok(Grant {
        v: unsigned.v,
        issuer: unsigned.issuer,
        subject: unsigned.subject,
        caps: unsigned.caps,
        not_before: unsigned.not_before,
        not_after: unsigned.not_after,
        nonce: unsigned.nonce,
        delegated_from: unsigned.delegated_from,
        uses: unsigned.uses,
        machine: unsigned.machine,
        sig: b64url_encode(&sig),
    })
}

/// Strictly verifies a hybrid grant signature against `issuer_signing_pub`.
pub fn verify_grant_signature(
    grant: &Grant,
    issuer_signing_pub: &HybridSigningPublicKey,
) -> Result<(), CoreError> {
    let sig_bytes = b64url_decode(&grant.sig)?;
    let msg = grant_signed_bytes(&grant.unsigned())?;
    issuer_signing_pub.verify(&msg, &sig_bytes)
}

/// Checks that `child` is a valid subset delegation of `parent` (syntax, `pair.mint`, time, caps).
pub fn verify_delegation_subset(child: &Grant, parent: &Grant) -> Result<(), CoreError> {
    if child.v != 1 || parent.v != 1 {
        return Err(CoreError::DelegationDenied(
            "unsupported grant version".to_string(),
        ));
    }
    if child.issuer != parent.subject {
        return Err(CoreError::DelegationDenied(
            "child issuer must equal parent subject".to_string(),
        ));
    }

    let parent_caps = parse_caps(&parent.caps)?;
    let child_caps = parse_caps(&child.caps)?;
    let mint_cap = Capability::parse("pair.mint")?;

    if !parent_caps.iter().any(|c| c.covers(&mint_cap)) {
        return Err(CoreError::DelegationDenied(
            "parent grant lacks pair.mint".to_string(),
        ));
    }

    let child_nb = parse_rfc3339_utc(&child.not_before)?;
    let child_na = parse_rfc3339_utc(&child.not_after)?;
    let parent_nb = parse_rfc3339_utc(&parent.not_before)?;
    let parent_na = parse_rfc3339_utc(&parent.not_after)?;

    if child_nb < parent_nb || child_na > parent_na || child_nb >= child_na {
        return Err(CoreError::DelegationDenied(
            "child validity window exceeds parent window".to_string(),
        ));
    }

    for req in &child_caps {
        if !parent_caps.iter().any(|p| p.covers(req)) {
            return Err(CoreError::DelegationDenied(format!(
                "capability {req} is not covered by parent"
            )));
        }
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum GrantCheckMode {
    Session,
    Enrollment { allow_wildcard_subject: bool },
}

/// Validates a full delegation chain recursively (structural bounds, subject, time, CRL,
/// root authority, signatures, subset rules).
///
/// Rejects `uses == Some(0)` and rejects any grant (leaf or ancestor) specifying `uses` or
/// `machine` so single-use enrollment tokens cannot be used as session grants.
///
/// When `crl` is `Some(list)`, this verifies `list.v == 1`, `list.issuer == expected_root_issuer`,
/// valid whole-second UTC `list.ts`, and `verify_crl_signature(list, root_pub)` using the key
/// returned by `lookup_issuer_key(expected_root_issuer)`. Stateful callers persisting CRL history
/// MUST also enforce monotonic `list.seq` via `Roster::ingest_crl`.
pub fn verify_grant_with_chain<F>(
    grant: &Grant,
    expected_subject: &str,
    expected_root_issuer: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    lookup_issuer_key: F,
) -> Result<(), CoreError>
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    verify_chain_with_mode(
        grant,
        expected_subject,
        expected_root_issuer,
        now_unix,
        crl,
        GrantCheckMode::Session,
        lookup_issuer_key,
    )
}

/// Validates a delegated or root M2M enrollment grant chain (`machine == true`, `uses == 1` on leaf).
///
/// Leaves with `subject == "*"` are accepted only when `allow_wildcard_subject` is `true`.
/// Any ancestor delegation links MUST omit `uses` and `machine`.
pub fn verify_enrollment_grant_chain<F>(
    grant: &Grant,
    expected_subject: &str,
    allow_wildcard_subject: bool,
    expected_root_issuer: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    lookup_issuer_key: F,
) -> Result<(), CoreError>
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    verify_chain_with_mode(
        grant,
        expected_subject,
        expected_root_issuer,
        now_unix,
        crl,
        GrantCheckMode::Enrollment {
            allow_wildcard_subject,
        },
        lookup_issuer_key,
    )
}

fn verify_chain_with_mode<F>(
    grant: &Grant,
    expected_subject: &str,
    expected_root_issuer: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    mode: GrantCheckMode,
    mut lookup_issuer_key: F,
) -> Result<(), CoreError>
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    if let Some(list) = crl {
        if list.v != 1 {
            return Err(CoreError::CrlUnsupportedVersion(list.v));
        }
        if list.issuer != expected_root_issuer {
            return Err(CoreError::CrlIssuerMismatch {
                expected: expected_root_issuer.to_string(),
                got: list.issuer.clone(),
            });
        }
        let root_pub = lookup_issuer_key(expected_root_issuer).ok_or_else(|| {
            CoreError::GrantDenied("unknown or inactive root issuer for CRL".to_string())
        })?;
        verify_crl_signature(list, &root_pub)?;
    }

    let mut seen_nonces = HashSet::new();
    let mut seen_subjects = HashSet::new();
    verify_grant_node(
        grant,
        Some(expected_subject),
        expected_root_issuer,
        now_unix,
        crl,
        0,
        mode,
        &mut seen_nonces,
        &mut seen_subjects,
        &mut lookup_issuer_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_grant_node<F>(
    grant: &Grant,
    expected_subject: Option<&str>,
    expected_root_issuer: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    depth: usize,
    mode: GrantCheckMode,
    seen_nonces: &mut HashSet<String>,
    seen_subjects: &mut HashSet<String>,
    lookup_issuer_key: &mut F,
) -> Result<(), CoreError>
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    if depth > MAX_DELEGATION_DEPTH {
        return Err(CoreError::DelegationDenied(
            "delegation depth exceeded".to_string(),
        ));
    }
    if grant.v != 1 || grant.nonce.is_empty() {
        return Err(CoreError::GrantDenied(
            "invalid grant version or nonce".to_string(),
        ));
    }
    if grant.uses == Some(0) {
        return Err(CoreError::GrantDenied(
            "grant uses must be >= 1".to_string(),
        ));
    }
    match (mode, depth) {
        (GrantCheckMode::Session, _) | (GrantCheckMode::Enrollment { .. }, 1..) => {
            if grant.uses.is_some() || grant.machine.is_some() {
                return Err(CoreError::GrantDenied(
                    "enrollment-only fields forbidden on session or ancestor grants".to_string(),
                ));
            }
        }
        (GrantCheckMode::Enrollment { .. }, 0) => {
            if grant.machine != Some(true) {
                return Err(CoreError::GrantDenied(
                    "enrollment grant requires machine=true".to_string(),
                ));
            }
            if grant.uses != Some(1) {
                return Err(CoreError::GrantDenied(
                    "enrollment grant requires uses=1".to_string(),
                ));
            }
            b64url_decode_array::<16>(&grant.nonce).map_err(|_| {
                CoreError::GrantDenied("enrollment grant nonce must be 16-byte b64url".to_string())
            })?;
        }
    }
    if !seen_nonces.insert(grant.nonce.clone()) {
        return Err(CoreError::DelegationDenied(
            "delegation nonce cycle".to_string(),
        ));
    }
    if !seen_subjects.insert(grant.subject.clone()) {
        return Err(CoreError::DelegationDenied(
            "delegation subject cycle".to_string(),
        ));
    }
    parse_caps(&grant.caps)?;

    if grant.subject == "*" {
        match (mode, depth) {
            (
                GrantCheckMode::Enrollment {
                    allow_wildcard_subject: true,
                },
                0,
            ) => {}
            _ => {
                return Err(CoreError::GrantDenied(
                    "wildcard grant subject disallowed".to_string(),
                ));
            }
        }
    } else if let Some(subj) = expected_subject
        && grant.subject != subj
    {
        return Err(CoreError::GrantDenied("grant subject mismatch".to_string()));
    }

    let nb = parse_rfc3339_utc(&grant.not_before)?;
    let na = parse_rfc3339_utc(&grant.not_after)?;
    if now_unix < nb.saturating_sub(MAX_CLOCK_SKEW_SECS) || now_unix >= na || nb >= na {
        return Err(CoreError::GrantDenied(
            "grant outside validity window".to_string(),
        ));
    }

    if let Some(list) = crl {
        if list
            .revoked_devices
            .iter()
            .any(|d| d == &grant.subject || d == &grant.issuer)
        {
            return Err(CoreError::GrantDenied("device is revoked".to_string()));
        }
        if list.revoked_nonces.iter().any(|n| n == &grant.nonce) {
            return Err(CoreError::GrantDenied("grant nonce is revoked".to_string()));
        }
    }

    if grant.delegated_from.is_empty() {
        if grant.issuer != expected_root_issuer {
            return Err(CoreError::GrantDenied(
                "root grant issuer is not authoritative".to_string(),
            ));
        }
    } else if grant.delegated_from.len() != 1 {
        return Err(CoreError::DelegationDenied(
            "delegated_from chain must contain immediate parent at each link".to_string(),
        ));
    }

    let issuer_key = lookup_issuer_key(&grant.issuer)
        .ok_or_else(|| CoreError::GrantDenied("unknown or inactive issuer".to_string()))?;
    verify_grant_signature(grant, &issuer_key)?;

    if let Some(parent) = grant.delegated_from.first() {
        verify_delegation_subset(grant, parent)?;
        verify_grant_node(
            parent,
            Some(&grant.issuer),
            expected_root_issuer,
            now_unix,
            crl,
            depth + 1,
            mode,
            seen_nonces,
            seen_subjects,
            lookup_issuer_key,
        )?;
    }

    Ok(())
}

/// Structured authorization audit record emitted on every grant evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: u64,
    pub subject: String,
    pub cap: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_nonce: Option<String>,
    pub allow: bool,
    pub reason: String,
}

/// Evaluates `grant` for `requested_cap` (fail-closed) and always emits a structured [`AuditEvent`].
pub fn authorize_grant<F>(
    grant: Option<&Grant>,
    expected_subject: &str,
    expected_root_issuer: &str,
    requested_cap: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    lookup_issuer_key: F,
) -> (Result<(), CoreError>, AuditEvent)
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    authorize_grant_inner(
        grant,
        expected_subject,
        expected_root_issuer,
        requested_cap,
        false,
        now_unix,
        crl,
        lookup_issuer_key,
    )
}

/// Evaluates `grant` for a path-scoped action after strictly canonicalizing `raw_path` via
/// [`canonicalize_capability_path`], enforcing segment boundaries via [`Capability::covers_path`].
#[allow(clippy::too_many_arguments)]
pub fn authorize_path_capability<F>(
    grant: Option<&Grant>,
    expected_subject: &str,
    expected_root_issuer: &str,
    action: &str,
    raw_path: &str,
    now_unix: u64,
    crl: Option<&RevocationList>,
    lookup_issuer_key: F,
) -> (Result<(), CoreError>, AuditEvent)
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    let raw_display = format!("{action}:{raw_path}");
    if action.contains(':') {
        let err = CoreError::InvalidCapability(raw_display.clone());
        return (
            Err(err.clone()),
            AuditEvent {
                ts: now_unix,
                subject: expected_subject.to_string(),
                cap: raw_display,
                grant_nonce: grant.map(|g| g.nonce.clone()),
                allow: false,
                reason: err.to_string(),
            },
        );
    }
    let canon = match canonicalize_capability_path(raw_path) {
        Ok(p) => p,
        Err(err) => {
            return (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: expected_subject.to_string(),
                    cap: raw_display,
                    grant_nonce: grant.map(|g| g.nonce.clone()),
                    allow: false,
                    reason: err.to_string(),
                },
            );
        }
    };
    let req_cap = format!("{action}:{canon}");
    authorize_grant_inner(
        grant,
        expected_subject,
        expected_root_issuer,
        &req_cap,
        true,
        now_unix,
        crl,
        lookup_issuer_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn authorize_grant_inner<F>(
    grant: Option<&Grant>,
    expected_subject: &str,
    expected_root_issuer: &str,
    requested_cap: &str,
    path_mode: bool,
    now_unix: u64,
    crl: Option<&RevocationList>,
    lookup_issuer_key: F,
) -> (Result<(), CoreError>, AuditEvent)
where
    F: FnMut(&str) -> Option<HybridSigningPublicKey>,
{
    let deny = |err: CoreError, nonce: Option<String>| -> (Result<(), CoreError>, AuditEvent) {
        let audit = AuditEvent {
            ts: now_unix,
            subject: expected_subject.to_string(),
            cap: requested_cap.to_string(),
            grant_nonce: nonce,
            allow: false,
            reason: err.to_string(),
        };
        (Err(err), audit)
    };

    let Some(g) = grant else {
        return deny(
            CoreError::GrantDenied("missing capability grant".to_string()),
            None,
        );
    };
    let nonce = Some(g.nonce.clone());

    if let Err(err) = verify_grant_with_chain(
        g,
        expected_subject,
        expected_root_issuer,
        now_unix,
        crl,
        lookup_issuer_key,
    ) {
        return deny(err, nonce);
    }

    let req = match Capability::parse(requested_cap) {
        Ok(cap) => cap,
        Err(err) => return deny(err, nonce),
    };

    let allowed_res = if path_mode {
        grant_allows_path(g, &req)
    } else {
        grant_allows(g, &req)
    };
    match allowed_res {
        Ok(true) => (
            Ok(()),
            AuditEvent {
                ts: now_unix,
                subject: expected_subject.to_string(),
                cap: requested_cap.to_string(),
                grant_nonce: nonce,
                allow: true,
                reason: "allowed".to_string(),
            },
        ),
        Ok(false) => {
            let mut why = format!("capability {requested_cap} not granted");
            if path_mode && let Some(err) = held_escape_error(g, &req) {
                why = format!("{why}; {err}");
            }
            deny(CoreError::GrantDenied(why), nonce)
        }
        Err(err) => deny(err, nonce),
    }
}

/// Checks if a grant covers `requested` (without re-verifying signatures; run after [`verify_grant_with_chain`]).
pub fn grant_allows(grant: &Grant, requested: &Capability) -> Result<bool, CoreError> {
    let caps = parse_caps(&grant.caps)?;
    Ok(caps.iter().any(|c| c.covers(requested)))
}

/// Checks if a grant and every ancestor in its delegation chain cover a path-scoped
/// `requested` capability using canonical segment boundaries (without re-verifying signatures;
/// run after [`verify_grant_with_chain`]).
pub fn grant_allows_path(grant: &Grant, requested: &Capability) -> Result<bool, CoreError> {
    grant_allows_path_depth(grant, requested, 0)
}

fn grant_allows_path_depth(
    grant: &Grant,
    requested: &Capability,
    depth: usize,
) -> Result<bool, CoreError> {
    if depth > MAX_DELEGATION_DEPTH {
        return Err(CoreError::GrantDenied(
            "delegation depth exceeded".to_string(),
        ));
    }
    let caps = parse_caps(&grant.caps)?;
    if !caps.iter().any(|c| c.covers_path(requested)) {
        return Ok(false);
    }
    for parent in &grant.delegated_from {
        if !grant_allows_path_depth(parent, requested, depth + 1)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The escape error of a capability for the requested action in `grant` or its chain: such a
/// capability covers nothing, and a denial says so.
fn held_escape_error(grant: &Grant, requested: &Capability) -> Option<CoreError> {
    grant
        .caps
        .iter()
        .filter_map(|c| Capability::parse(c).ok())
        .filter(|c| c.namespace == requested.namespace && c.verb == requested.verb)
        .find_map(|c| check_path_escapes(&c).err())
        .or_else(|| {
            grant
                .delegated_from
                .iter()
                .find_map(|parent| held_escape_error(parent, requested))
        })
}

pub(crate) fn parse_caps(raw: &[String]) -> Result<Vec<Capability>, CoreError> {
    raw.iter().map(|s| Capability::parse(s)).collect()
}

/// Builds `"tendril-crl-v1\0" || RFC8785_JCS(unsigned)`.
pub fn crl_signed_bytes(unsigned: &RevocationListUnsigned) -> Result<Vec<u8>, CoreError> {
    let jcs = canonical_json(unsigned)?;
    let mut out = Vec::with_capacity(CRL_DOMAIN.len() + jcs.len());
    out.extend_from_slice(CRL_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Signs a [`RevocationListUnsigned`] using `signing_key`.
pub fn sign_crl(
    unsigned: RevocationListUnsigned,
    signing_key: &SigningKeypair,
) -> Result<RevocationList, CoreError> {
    sign_crl_impl(unsigned, signing_key, false)
}

/// Deterministically signs a [`RevocationListUnsigned`] for reproducible test vectors.
pub fn sign_crl_deterministic(
    unsigned: RevocationListUnsigned,
    signing_key: &SigningKeypair,
) -> Result<RevocationList, CoreError> {
    sign_crl_impl(unsigned, signing_key, true)
}

fn sign_crl_impl(
    unsigned: RevocationListUnsigned,
    signing_key: &SigningKeypair,
    deterministic: bool,
) -> Result<RevocationList, CoreError> {
    let msg = crl_signed_bytes(&unsigned)?;
    let sig = if deterministic {
        signing_key.sign_deterministic(&msg)?
    } else {
        signing_key.sign(&msg)?
    };
    Ok(RevocationList {
        v: unsigned.v,
        issuer: unsigned.issuer,
        seq: unsigned.seq,
        revoked_devices: unsigned.revoked_devices,
        revoked_nonces: unsigned.revoked_nonces,
        ts: unsigned.ts,
        sig: b64url_encode(&sig),
    })
}

/// Strictly verifies a hybrid [`RevocationList`] signature and whole-second UTC timestamp against
/// `issuer_signing_pub`.
pub fn verify_crl_signature(
    crl: &RevocationList,
    issuer_signing_pub: &HybridSigningPublicKey,
) -> Result<(), CoreError> {
    parse_rfc3339_utc(&crl.ts)?;
    let sig_bytes = b64url_decode(&crl.sig)?;
    let msg = crl_signed_bytes(&crl.unsigned())?;
    issuer_signing_pub.verify(&msg, &sig_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_signer(seed: u8) -> (SigningKeypair, HybridSigningPublicKey) {
        let sk = SigningKeypair::from_seed([seed; 32]);
        let pk = sk.public_key().clone();
        (sk, pk)
    }

    fn mk_grant(
        sk: &SigningKeypair,
        issuer: &str,
        subject: &str,
        caps: Vec<&str>,
        nonce: &str,
        delegated_from: Vec<Grant>,
    ) -> Grant {
        sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: issuer.to_string(),
                subject: subject.to_string(),
                caps: caps.into_iter().map(str::to_string).collect(),
                not_before: "2026-11-20T00:00:00Z".to_string(),
                not_after: "2026-12-20T00:00:00Z".to_string(),
                nonce: nonce.to_string(),
                delegated_from,
                uses: None,
                machine: None,
            },
            sk,
        )
        .unwrap()
    }

    #[test]
    fn rejects_delegation_subject_cycle_with_distinct_nonces() {
        let (sk_root, pk_root) = mk_signer(0x01);
        let (sk_a, pk_a) = mk_signer(0x02);
        let (sk_b, pk_b) = mk_signer(0x03);

        let g_root = mk_grant(
            &sk_root,
            "dev_root",
            "dev_a",
            vec!["pair.mint", "fs.read:*"],
            "nc_1",
            vec![],
        );
        let g_ab = mk_grant(
            &sk_a,
            "dev_a",
            "dev_b",
            vec!["pair.mint", "fs.read:*"],
            "nc_2",
            vec![g_root],
        );
        let g_ba = mk_grant(
            &sk_b,
            "dev_b",
            "dev_a",
            vec!["fs.read:/a"],
            "nc_3",
            vec![g_ab],
        );

        let lookup = |issuer: &str| match issuer {
            "dev_root" => Some(pk_root.clone()),
            "dev_a" => Some(pk_a.clone()),
            "dev_b" => Some(pk_b.clone()),
            _ => None,
        };

        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();
        let res = verify_grant_with_chain(&g_ba, "dev_a", "dev_root", now, None, lookup);
        assert!(matches!(res, Err(CoreError::DelegationDenied(_))));
    }

    #[test]
    fn validates_clock_skew_and_validity_window_boundaries() {
        let (sk_root, pk_root) = mk_signer(0x10);
        let root_g = mk_grant(
            &sk_root,
            "dev_root",
            "dev_leaf",
            vec!["session.open"],
            "skew_n1",
            vec![],
        );
        let nb = parse_rfc3339_utc(&root_g.not_before).unwrap();
        let na = parse_rfc3339_utc(&root_g.not_after).unwrap();
        let lookup = |issuer: &str| (issuer == "dev_root").then(|| pk_root.clone());

        assert!(
            verify_grant_with_chain(
                &root_g,
                "dev_leaf",
                "dev_root",
                nb - MAX_CLOCK_SKEW_SECS,
                None,
                lookup
            )
            .is_ok()
        );
        assert!(matches!(
            verify_grant_with_chain(
                &root_g,
                "dev_leaf",
                "dev_root",
                nb - MAX_CLOCK_SKEW_SECS - 1,
                None,
                lookup
            ),
            Err(CoreError::GrantDenied(_))
        ));
        assert!(
            verify_grant_with_chain(&root_g, "dev_leaf", "dev_root", na - 1, None, lookup).is_ok()
        );
        assert!(matches!(
            verify_grant_with_chain(&root_g, "dev_leaf", "dev_root", na, None, lookup),
            Err(CoreError::GrantDenied(_))
        ));
    }

    #[test]
    fn enforces_crl_revocations_across_subject_issuer_and_ancestor_nonces() {
        let (sk_root, pk_root) = mk_signer(0x20);
        let (sk_del, pk_del) = mk_signer(0x21);
        let g_root = mk_grant(
            &sk_root,
            "dev_root",
            "dev_del",
            vec!["pair.mint", "fs.read:*"],
            "anc_n1",
            vec![],
        );
        let g_leaf = mk_grant(
            &sk_del,
            "dev_del",
            "dev_leaf",
            vec!["fs.read:/a"],
            "leaf_n1",
            vec![g_root],
        );
        let lookup = |issuer: &str| match issuer {
            "dev_root" => Some(pk_root.clone()),
            "dev_del" => Some(pk_del.clone()),
            _ => None,
        };
        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();

        let mk_crl = |devs: Vec<&str>, nonces: Vec<&str>| {
            sign_crl(
                RevocationListUnsigned {
                    v: 1,
                    issuer: "dev_root".to_string(),
                    seq: 1,
                    revoked_devices: devs.into_iter().map(str::to_string).collect(),
                    revoked_nonces: nonces.into_iter().map(str::to_string).collect(),
                    ts: "2026-11-22T00:00:00Z".to_string(),
                },
                &sk_root,
            )
            .unwrap()
        };

        let crl_subj = mk_crl(vec!["dev_leaf"], vec![]);
        assert!(matches!(
            verify_grant_with_chain(
                &g_leaf,
                "dev_leaf",
                "dev_root",
                now,
                Some(&crl_subj),
                lookup
            ),
            Err(CoreError::GrantDenied(_))
        ));
        let crl_issuer = mk_crl(vec!["dev_del"], vec![]);
        assert!(matches!(
            verify_grant_with_chain(
                &g_leaf,
                "dev_leaf",
                "dev_root",
                now,
                Some(&crl_issuer),
                lookup
            ),
            Err(CoreError::GrantDenied(_))
        ));
        let crl_nonce = mk_crl(vec![], vec!["anc_n1"]);
        assert!(matches!(
            verify_grant_with_chain(
                &g_leaf,
                "dev_leaf",
                "dev_root",
                now,
                Some(&crl_nonce),
                lookup
            ),
            Err(CoreError::GrantDenied(_))
        ));
    }

    #[test]
    fn rejects_delegation_depth_cycles_arity_mint_window_and_syntax() {
        let signers: Vec<(SigningKeypair, HybridSigningPublicKey, String)> = (0u8..=6)
            .map(|i| {
                let (sk, pk) = mk_signer(0x30 + i);
                (sk, pk, format!("dev_{i}"))
            })
            .collect();
        let lookup = |issuer: &str| -> Option<HybridSigningPublicKey> {
            signers
                .iter()
                .find(|(_, _, id)| id == issuer)
                .map(|(_, pk, _)| pk.clone())
        };
        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();

        // Build chain of 5 delegations (depth 0..=5 -> exceeds MAX_DELEGATION_DEPTH = 4).
        let g0 = mk_grant(
            &signers[0].0,
            "dev_0",
            "dev_1",
            vec!["pair.mint", "fs.read:*"],
            "dn0",
            vec![],
        );
        let g1 = mk_grant(
            &signers[1].0,
            "dev_1",
            "dev_2",
            vec!["pair.mint", "fs.read:*"],
            "dn1",
            vec![g0.clone()],
        );
        let g2 = mk_grant(
            &signers[2].0,
            "dev_2",
            "dev_3",
            vec!["pair.mint", "fs.read:*"],
            "dn2",
            vec![g1],
        );
        let g3 = mk_grant(
            &signers[3].0,
            "dev_3",
            "dev_4",
            vec!["pair.mint", "fs.read:*"],
            "dn3",
            vec![g2],
        );
        let g4 = mk_grant(
            &signers[4].0,
            "dev_4",
            "dev_5",
            vec!["pair.mint", "fs.read:/a"],
            "dn4",
            vec![g3],
        );
        // Depth 4 is allowed.
        assert!(verify_grant_with_chain(&g4, "dev_5", "dev_0", now, None, lookup).is_ok());
        // Depth 5 exceeds MAX_DELEGATION_DEPTH = 4.
        let g5 = mk_grant(
            &signers[5].0,
            "dev_5",
            "dev_6",
            vec!["fs.read:/a"],
            "dn5",
            vec![g4],
        );
        assert!(matches!(
            verify_grant_with_chain(&g5, "dev_6", "dev_0", now, None, lookup),
            Err(CoreError::DelegationDenied(_))
        ));

        // Nonce cycle between parent and child.
        let dup_nonce = mk_grant(
            &signers[1].0,
            "dev_1",
            "dev_2",
            vec!["fs.read:/a"],
            "dn0",
            vec![g0.clone()],
        );
        assert!(matches!(
            verify_grant_with_chain(&dup_nonce, "dev_2", "dev_0", now, None, lookup),
            Err(CoreError::DelegationDenied(_))
        ));

        // Multiple entries in delegated_from must be rejected.
        let multi = mk_grant(
            &signers[1].0,
            "dev_1",
            "dev_2",
            vec!["fs.read:/a"],
            "dn_m",
            vec![g0.clone(), g0],
        );
        assert!(matches!(
            verify_grant_with_chain(&multi, "dev_2", "dev_0", now, None, lookup),
            Err(CoreError::DelegationDenied(_))
        ));

        // Parent lacking pair.mint and child widening time window must both be rejected.
        let no_mint = mk_grant(
            &signers[0].0,
            "dev_0",
            "dev_1",
            vec!["fs.read:*"],
            "nm_0",
            vec![],
        );
        let child_of_nomint = mk_grant(
            &signers[1].0,
            "dev_1",
            "dev_2",
            vec!["fs.read:/a"],
            "nm_1",
            vec![no_mint],
        );
        assert!(matches!(
            verify_grant_with_chain(&child_of_nomint, "dev_2", "dev_0", now, None, lookup),
            Err(CoreError::DelegationDenied(_))
        ));

        let with_mint = mk_grant(
            &signers[0].0,
            "dev_0",
            "dev_1",
            vec!["pair.mint", "fs.read:*"],
            "wm_0",
            vec![],
        );
        let wider_time = sign_grant(
            GrantUnsigned {
                v: 1,
                issuer: "dev_1".to_string(),
                subject: "dev_2".to_string(),
                caps: vec!["fs.read:/a".to_string()],
                not_before: "2026-11-19T00:00:00Z".to_string(),
                not_after: "2026-12-20T00:00:00Z".to_string(),
                nonce: "wt_1".to_string(),
                delegated_from: vec![with_mint],
                uses: None,
                machine: None,
            },
            &signers[1].0,
        )
        .unwrap();
        assert!(matches!(
            verify_grant_with_chain(&wider_time, "dev_2", "dev_0", now, None, lookup),
            Err(CoreError::DelegationDenied(_))
        ));

        // Capability syntax edge cases.
        for bad_cap in ["fs", "Fs.read", "fs.read:", "fs.read:a b", "fs.read:/*.txt"] {
            assert!(
                matches!(
                    Capability::parse(bad_cap),
                    Err(CoreError::InvalidCapability(_))
                ),
                "expected InvalidCapability for {bad_cap}"
            );
        }

        // CRL signature verification rejects non-whole-second timestamps.
        let (sk_crl, pk_crl) = mk_signer(0x55);
        let bad_crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: "dev_root".to_string(),
                seq: 1,
                revoked_devices: vec![],
                revoked_nonces: vec![],
                ts: "2026-11-22T00:00:00.500Z".to_string(),
            },
            &sk_crl,
        )
        .unwrap();
        assert!(matches!(
            verify_crl_signature(&bad_crl, &pk_crl),
            Err(CoreError::InvalidTimestamp(_))
        ));

        let (sk_auth, pk_auth) = mk_signer(0x66);
        let auth_g = mk_grant(
            &sk_auth,
            "dev_root",
            "dev_leaf",
            vec!["fs.read:/docs/*"],
            "au_1",
            vec![],
        );
        let lookup_auth = |id: &str| (id == "dev_root").then(|| pk_auth.clone());
        let (none_res, none_audit) = authorize_grant(
            None,
            "dev_leaf",
            "dev_root",
            "fs.read:/docs/a.md",
            now,
            None,
            lookup_auth,
        );
        assert!(matches!(none_res, Err(CoreError::GrantDenied(_))));
        assert!(!none_audit.allow);
        assert!(none_audit.grant_nonce.is_none());

        let (ok_res, ok_audit) = authorize_grant(
            Some(&auth_g),
            "dev_leaf",
            "dev_root",
            "fs.read:/docs/a.md",
            now,
            None,
            lookup_auth,
        );
        assert!(ok_res.is_ok());
        assert!(ok_audit.allow);
        assert_eq!(ok_audit.grant_nonce.as_deref(), Some("au_1"));

        let (deny_res, deny_audit) = authorize_grant(
            Some(&auth_g),
            "dev_leaf",
            "dev_root",
            "fs.write:/docs/a.md",
            now,
            None,
            lookup_auth,
        );
        assert!(matches!(deny_res, Err(CoreError::GrantDenied(_))));
        assert!(!deny_audit.allow);
        assert_eq!(deny_audit.grant_nonce.as_deref(), Some("au_1"));
    }

    #[test]
    fn sec24_canonical_path_and_segment_boundary_matching() {
        for bad in [
            "",
            "photos/a.jpg",
            "/photos/../etc/passwd",
            "/photos/./a",
            "/photos//a",
            "/photos/",
            "/photos\\secret",
            "/photos/*",
            "/a\0b",
            "/a\nb",
        ] {
            assert!(
                canonicalize_capability_path(bad).is_err(),
                "expected invalid path for {bad:?}"
            );
        }
        assert_eq!(canonicalize_capability_path("/").unwrap(), "/");
        assert_eq!(
            canonicalize_capability_path("/photos/a.jpg").unwrap(),
            "/photos/a.jpg"
        );

        let public_prefix = Capability::parse("fs.read:/public*").unwrap();
        let photos_dir = Capability::parse("fs.read:/photos/*").unwrap();
        let root_wild = Capability::parse("fs.read:/*").unwrap();
        let exact_dir = Capability::parse("fs.read:/photos").unwrap();

        assert!(public_prefix.covers_path(&Capability::parse("fs.read:/public").unwrap()));
        assert!(public_prefix.covers_path(&Capability::parse("fs.read:/public/a.txt").unwrap()));
        assert!(public_prefix.covers_path(&Capability::parse("fs.read:/public/sub/*").unwrap()));
        assert!(
            !public_prefix
                .covers_path(&Capability::parse("fs.read:/public_secrets/key.pem").unwrap())
        );

        assert!(photos_dir.covers_path(&Capability::parse("fs.read:/photos/a.jpg").unwrap()));
        assert!(photos_dir.covers_path(&Capability::parse("fs.read:/photos/sub/b.jpg").unwrap()));
        assert!(photos_dir.covers_path(&Capability::parse("fs.read:/photos/sub/*").unwrap()));
        assert!(!photos_dir.covers_path(&Capability::parse("fs.read:/photos").unwrap()));
        assert!(!photos_dir.covers_path(&Capability::parse("fs.read:/photos*").unwrap()));
        assert!(!photos_dir.covers_path(&Capability::parse("fs.read:/photos_other/x").unwrap()));

        assert!(root_wild.covers_path(&Capability::parse("fs.read:/anything/here").unwrap()));
        assert!(exact_dir.covers_path(&Capability::parse("fs.read:/photos").unwrap()));
        assert!(!exact_dir.covers_path(&Capability::parse("fs.read:/photos/a.jpg").unwrap()));

        let star_wild = Capability::parse("fs.read:*").unwrap();
        assert!(star_wild.covers_path(&Capability::parse("fs.read:/public/a.txt").unwrap()));
        assert!(
            !star_wild.covers_path(&Capability::parse("fs.read:/public/../etc/passwd").unwrap())
        );

        let dbl_slash = Capability::parse("fs.read://*").unwrap();
        assert!(!dbl_slash.covers_path(&Capability::parse("fs.read:/etc/passwd").unwrap()));
    }

    #[test]
    fn rejects_half_tampered_hybrid_grant_and_crl_signatures() {
        let (sk, pk) = mk_signer(0x71);
        let grant = mk_grant(
            &sk,
            "dev_root",
            "dev_leaf",
            vec!["fs.read:/a"],
            "ht_1",
            vec![],
        );
        verify_grant_signature(&grant, &pk).unwrap();

        let mut g_ed = grant.clone();
        let mut sig_raw = b64url_decode(&g_ed.sig).unwrap();
        sig_raw[0] ^= 0x01;
        g_ed.sig = b64url_encode(&sig_raw);
        assert_eq!(
            verify_grant_signature(&g_ed, &pk),
            Err(CoreError::InvalidSignature)
        );

        let mut g_pq = grant.clone();
        sig_raw[0] ^= 0x01;
        sig_raw[crate::crypto::ED25519_SIG_LEN + 12] ^= 0x01;
        g_pq.sig = b64url_encode(&sig_raw);
        assert_eq!(
            verify_grant_signature(&g_pq, &pk),
            Err(CoreError::InvalidSignature)
        );

        let crl = sign_crl_deterministic(
            RevocationListUnsigned {
                v: 1,
                issuer: "dev_root".to_string(),
                seq: 1,
                revoked_devices: vec!["dev_x".to_string()],
                revoked_nonces: vec![],
                ts: "2026-11-22T00:00:00Z".to_string(),
            },
            &sk,
        )
        .unwrap();
        verify_crl_signature(&crl, &pk).unwrap();

        let mut crl_ed = crl.clone();
        let mut crl_sig = b64url_decode(&crl_ed.sig).unwrap();
        crl_sig[0] ^= 0x01;
        crl_ed.sig = b64url_encode(&crl_sig);
        assert_eq!(
            verify_crl_signature(&crl_ed, &pk),
            Err(CoreError::InvalidSignature)
        );

        let mut crl_pq = crl;
        crl_sig[0] ^= 0x01;
        crl_sig[crate::crypto::ED25519_SIG_LEN + 20] ^= 0x01;
        crl_pq.sig = b64url_encode(&crl_sig);
        assert_eq!(
            verify_crl_signature(&crl_pq, &pk),
            Err(CoreError::InvalidSignature)
        );
    }

    /// Spellings that would hide a dot segment, a separator, a wildcard or a control byte, give
    /// a name a second spelling, or are no escape at all.
    const REFUSED_PATHS: [&str; 15] = [
        "/photos/%2e%2e/x",
        "/photos/.%2E/x",
        "/photos/..%2fx",
        "/photos/%2F",
        "/photos/%5C",
        "/photos/%2A",
        "/photos/%00",
        "/photos/%7F",
        "/photos/%41",
        "/photos/%c3%a9",
        "/photos/%",
        "/photos/%2",
        "/photos/%GG",
        "/photos/%%41",
        "/photos/a%2Eb",
    ];

    #[test]
    fn a_refused_escape_is_never_a_path_or_covered() {
        let photos = Capability::parse("fs.read:/photos/*").unwrap();
        let all = Capability::parse("fs.read:*").unwrap();
        for path in REFUSED_PATHS {
            assert!(canonicalize_capability_path(path).is_err(), "{path}");
            let cap = Capability::parse(&format!("fs.read:{path}")).unwrap();
            assert!(!photos.covers_path(&cap), "{path}");
            assert!(!all.covers_path(&cap), "{path}");
            assert!(!cap.covers_path(&cap), "{path}");
        }
    }

    #[test]
    fn the_usual_percent_encoding_of_a_name_is_allowed() {
        let photos = Capability::parse("fs.read:/photos/*").unwrap();
        for path in [
            "/photos/Summer%202026.jpg",
            "/photos/%C3%A9t%C3%A9.jpg",
            "/photos/100%25/x",
            "/photos/%252e%252e/x",
        ] {
            assert_eq!(canonicalize_capability_path(path), Ok(path.to_owned()));
            let cap = Capability::parse(&format!("fs.read:{path}")).unwrap();
            assert!(cap.covers_path(&cap), "{path}");
            assert!(photos.covers_path(&cap), "{path}");
        }
    }

    #[test]
    fn a_raw_url_delimiter_is_never_a_path_or_covered() {
        let photos = Capability::parse("fs.read:/photos/*").unwrap();
        let all = Capability::parse("fs.read:*").unwrap();
        let below = Capability::parse("fs.read:/photos/a").unwrap();
        for (path, code) in [
            ("/photos/..?x", "3F"),
            ("/photos/..#x", "23"),
            ("/photos/a?b", "3F"),
            ("/photos/a#b", "23"),
        ] {
            let err = canonicalize_capability_path(path).unwrap_err().to_string();
            let want = format!("write percent escape {code}");
            assert!(err.ends_with(&want), "{path}: {err}");
            assert_eq!(crate::redact::redact_text(&err), err);

            let cap = Capability::parse(&format!("fs.read:{path}")).unwrap();
            assert!(!photos.covers_path(&cap), "{path}");
            assert!(!all.covers_path(&cap), "{path}");
            assert!(!cap.covers_path(&cap), "{path}");
            // As a granted prefix.
            for held in [format!("fs.read:{path}/*"), format!("fs.read:{path}*")] {
                let held = Capability::parse(&held).unwrap();
                assert!(!held.covers_path(&cap), "{path}");
                assert!(!held.covers_path(&below), "{path}");
            }
        }
        for path in ["/photos/a%3Fb", "/photos/..%23x"] {
            assert_eq!(canonicalize_capability_path(path), Ok(path.to_owned()));
            let cap = Capability::parse(&format!("fs.read:{path}")).unwrap();
            assert!(cap.covers_path(&cap), "{path}");
            assert!(photos.covers_path(&cap), "{path}");
        }
    }

    #[test]
    fn a_segment_of_only_dots_and_spaces_is_never_a_path() {
        let photos = Capability::parse("fs.read:/photos/*").unwrap();
        // Built by hand: `Capability::parse` takes no raw space.
        let cap = |path: &str| Capability {
            resource: Some(path.to_owned()),
            ..photos.clone()
        };
        for path in [
            "/photos/..%20/x",
            "/photos/..%20%20",
            "/photos/%20",
            "/photos/.%20.",
            "/photos/...",
            "/photos/. ./x",
            "/photos/ /x",
        ] {
            assert!(canonicalize_capability_path(path).is_err(), "{path}");
            assert!(!photos.covers_path(&cap(path)), "{path}");
            assert!(!cap(&format!("{path}/*")).covers_path(&cap(path)), "{path}");
        }
        // A prefix that ends such a segment in `*` covers nothing either.
        for held in ["/photos/.*", "/photos/..*"] {
            assert!(!cap(held).covers_path(&cap("/photos/.hidden")), "{held}");
        }
        // A name may still end in a dot or a space, or start with one.
        for path in [
            "/photos/a%20",
            "/photos/a.",
            "/photos/%20a",
            "/photos/.hidden",
            "/photos/..a",
        ] {
            assert_eq!(canonicalize_capability_path(path), Ok(path.to_owned()));
            assert!(photos.covers_path(&cap(path)), "{path}");
        }
    }

    #[test]
    fn a_grant_holding_a_raw_delimiter_loses_that_capability_alone() {
        let (sk, pk) = mk_signer(0x01);
        let grant = mk_grant(
            &sk,
            "dev_root",
            "dev_a",
            vec!["fs.read:/photos/a#b/*", "fs.read:/docs/*"],
            "nc_1",
            vec![],
        );
        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();
        let lookup = |_: &str| Some(pk.clone());
        verify_grant_with_chain(&grant, "dev_a", "dev_root", now, None, lookup).unwrap();
        let check = |path: &str| {
            authorize_path_capability(
                Some(&grant),
                "dev_a",
                "dev_root",
                "fs.read",
                path,
                now,
                None,
                lookup,
            )
        };
        assert_eq!(check("/docs/a").0, Ok(()));
        let (res, audit) = check("/photos/a%23b/x");
        assert!(res.is_err());
        assert!(
            audit.reason.ends_with("write percent escape 23"),
            "{}",
            audit.reason
        );
    }

    #[test]
    fn a_grant_holding_a_refused_path_loses_that_capability_alone() {
        let (sk, pk) = mk_signer(0x01);
        let grant = mk_grant(
            &sk,
            "dev_root",
            "dev_a",
            vec!["fs.read:/photos/%c3%a9/*", "fs.read:/docs/*"],
            "nc_1",
            vec![],
        );
        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();
        let lookup = |_: &str| Some(pk.clone());
        verify_grant_with_chain(&grant, "dev_a", "dev_root", now, None, lookup).unwrap();
        let check = |path: &str| {
            authorize_path_capability(
                Some(&grant),
                "dev_a",
                "dev_root",
                "fs.read",
                path,
                now,
                None,
                lookup,
            )
        };
        assert_eq!(check("/docs/a").0, Ok(()));
        let (res, audit) = check("/photos/%C3%A9/x");
        assert!(res.is_err());
        assert!(
            audit
                .reason
                .contains("percent escape c3 must use uppercase hex"),
            "{}",
            audit.reason
        );
    }

    #[test]
    fn an_escape_error_names_the_escape_and_stays_bounded() {
        for (path, want) in [
            ("/a/%c3", "percent escape c3 must use uppercase hex"),
            ("/a/%2F", "percent escape 2F is not allowed in a path"),
            (
                "/a/%41",
                "percent escape 41 must be written as the character itself",
            ),
            ("/a/%G", "percent escape G is not two hex digits"),
        ] {
            let err = canonicalize_capability_path(path).unwrap_err().to_string();
            assert!(err.ends_with(want), "{path}: {err}");
            assert_eq!(crate::redact::redact_text(&err), err);
        }
        let long = format!("/a/%{}", "\u{e9}".repeat(10_000));
        let err = canonicalize_capability_path(&long).unwrap_err().to_string();
        assert!(err.len() < 100 && err.is_ascii(), "{err}");
    }
}
