---
type: Guide
title: Revocable share links
description: Create, share, dial, and withdraw temporary or scoped tendril://share links across CLI and browser clients without pairing or permanent device revocation.
status: stable
tags: [usage, share, capabilities, qr, web]
---

# Revocable share links

A share link (`tendril://share`) grants a specific set of capabilities over an encrypted Wire v2 session without running interactive pairing. Recipients are never added to `Roster.entries`, and withdrawing a link or kicking a device cuts live sessions (`CLOSE 1008`) without permanently blocking the recipient's key.

For protocol details see [Revocable share links design](../design/share-links.md), [ADR 0008](../adr/0008-share-links.md), and `spec/share-v1.md`. For pairing durable devices instead, see [Seamless pairing defaults](seamless-pairing.md).

## Temporary vs permanent-until-withdrawn links

| Lifetime setting | Behavior | Best for |
|---|---|---|
| `ttl_secs: <N>` (e.g. `3600`, `86400`) | Sets `not_after` on the host and advisory `exp` in the URI; clients fail pre-dial after `exp + 60 s`, host drops listeners within `5 s` of expiry and closes active sessions with `1008` | One-off demos, contractor windows, short-lived viewer links |
| `ttl_secs: null` (omitted) | No expiry timestamp; stays live until you explicitly withdraw the share | Ongoing read-only feeds or kiosk/team links you rotate manually |

A host may keep at most `64` active shares at once.

## Choosing an audience mode

| Audience | URI `aud` / `sub` | Client identity default | When to use |
|---|---|---|---|
| `any` | omitted (`aud=any` accepted on parse) | Ephemeral (fresh key per connect) | Public or semi-public bearer link where anyone holding the URL gets `caps` |
| `claim` | `aud=claim` | Persistent client identity | Small team or invite link bound to the first `1..=16` distinct devices (`max_devices`) |
| `device` | `aud=device`, `sub=<static_pub>` | Persistent client identity | Link usable by exactly one known X25519 device key without full pairing |
| `anchor` | `aud=anchor`, `sub=<SHA-256(anchor_pub)>` | Persistent client identity | Organization-issued link where clients present a direct grant signed by a trusted anchor with `share.redeem` or `share.redeem:<sid>` |

Notes on `claim`:

- Kicking a device blocks its `static_pub`, `device_id`, and signing identity on that share (`share_device_kicked`) without permanently revoking the device on the host.
- Kicked entries stay counted toward `max_devices` (`1..=16`) to prevent slot cycling. Issue a new share if you need fresh slots.

## Sharing safely with `#` fragment wrappers

The bearer secret `sk` travels inside the `tendril://share` URI. When sharing through a web link or QR code landing page, put the Tendril URI after `#`:

```text
https://example.com/open#tendril://share?v=1&...&rq=1&rs=...
#tendril://share?v=1&...&rq=1&rs=...
```

Browsers do not send the `#` fragment to the HTTP server, keeping `sk` out of server access logs and proxy traces. Parsers enforce strict limits:

- Raw wrapper input: at most `2,048` bytes.
- Extracted `tendril://share?...` URI: at most `1,024` bytes (`711` bytes is the QR Version 21 ECC-M soft target).
- Leak guard: if `"tendril://share"` or `"sk="` appears before `#` (raw lowercased or single-pass percent-decoded lowercased), parsing fails closed with `invalid_share_uri`.
- Always pass the exact scanned or extracted URI string without reordering or re-encoding parameters, because `rs` signs the bytes verbatim.

## CLI workflows

Create, inspect, withdraw, kick, and dial shares with `tendril`:

```bash
# Create a 1-hour public bearer share for read-only notes
tendril --state-dir ./host-state share create \
  --cap notes.read --ttl 3600 --audience any --label "demo-read"

# Create a permanent-until-withdrawn claim link capped at 3 devices
tendril --state-dir ./host-state share create \
  --cap notes.read --permanent --audience claim --max-devices 3 --max-concurrent 4 --label "team"

# Create a device-pinned or anchor-gated share
tendril --state-dir ./host-state share create \
  --cap files.read:/shared/* --audience device --subject <b64url_static_pub>
tendril --state-dir ./host-state share create \
  --cap files.read:/shared/* --audience anchor --subject <b64url_anchor_signing_hash>

# List active shares (sk and transport_seed are never printed)
tendril --state-dir ./host-state share list

# Withdraw a share (cuts live sessions with CLOSE 1008; leaves paired devices intact)
tendril --state-dir ./host-state share withdraw shr_0123456789abcdef

# Kick one device from a claim share (does not revoke the device globally)
tendril --state-dir ./host-state share kick shr_0123456789abcdef dev_fedcba9876543210

# Dial a share link for messages or byte streams
tendril --state-dir ./client-state dial --share-uri "https://example.com/open#tendril://share?..."
tendril --state-dir ./client-state pipe notes --share-uri "tendril://share?..."
```

On `/v1/relay`, shares work with open relays or `register-only` HMAC / wildcard ticket auth. Section 2.5.1 meeting tickets are not used. If the configured relay rejects share registration with `"unauthorized"`, issuance omits `/v1/relay` hints and `rp` and reports `"relay_share_unauthorized"` in `dropped`.

## Browser usage

`@tendril-sdk/web` exposes `parseShareUri` (which omits `sk`) and `TendrilWebClient.connectShare`:

```js
import { TendrilWebClient, parseShareUri } from "@tendril-sdk/web";

const raw = window.location.hash; // "#tendril://share?..."
const info = parseShareUri(raw);
console.log(info.host, info.sid, info.aud, info.exp); // info.sk is never present

const client = await TendrilWebClient.create({ /* identity + vault */ });

// For `any` links, connectShare generates a fresh ephemeral identity by default
// and never writes to the client roster.
const session = await client.connectShare(raw, {
  name: "guest-browser",
  stream: false,
  relayAuthOrigins: ["https://relay.example"],
});

await session.sendData(new TextEncoder().encode("hello"));
const event = await session.pollEvent(5000);
await session.close();
```

For `anchor` links, pass `anchorSigningPubB64` and `anchorGrantJson`. For `claim`, `device`, and `anchor` links, `connectShare` automatically uses the client's persistent identity. Share sessions support `stream/v1` (`stream: true`) and never negotiate `webrtc/v1` upgrades.

## Withdrawing and kicking without revoking paired devices

| Action | Effect on share session | Effect on `Roster.entries` |
|---|---|---|
| `withdraw` share | Drops listeners and closes live message/`ByteStream` sessions with `1008` | None; paired devices keep working |
| `kick` claimed device | Blocks that device on this share (`share_device_kicked`) and closes its live sessions with `1008` | None; device can still pair or use other shares |
| TTL expiry | Stops listeners within `5 s` and closes live sessions with `1008` via `PeerCheck.expires_at` | None |
| `revoke` peer | Always takes precedence; silently drops with `peer_revoked` | Permanently blocks the device key across pairing and all shares |

## Capability allowlist and denylist rules

Share authorization is default-deny. The host rejects empty capability lists and every administrative or redemption capability at creation time with `share_capability_disallowed`:

| Allowed examples | Rejected on `share create` |
|---|---|
| `notes.read`, `files.read:/shared/*`, `chat.send`, app-defined scopes | Empty `caps` list (`[]`) |
| `stream/v1` negotiated separately via `stream: true` | `session.open` (bare or with resource) |
| App path checks via `authorize_path(action, path)` | `pair.*`, `roster.*`, `group.*` |
| Host-side policy enforced per `ShareSessionAuth` | `share.redeem` and `share.redeem:*` |

`share.redeem` (or `share.redeem:<sid>`) belongs inside the `Anchor` client's `anchor_grant`, never in the share's own `caps`.

For C ABI functions, error codes, and wrapper names in Go, Python, Node, Swift, and Kotlin, see [FFI ABI and cross-language bindings](../reference/ffi-and-bindings.md#revocable-share-links) and [Web and mobile bindings](../reference/web-and-mobile.md#revocable-share-links).
