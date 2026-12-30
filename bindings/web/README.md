# @tendril-sdk/web

Browser WebAssembly client SDK over `tendril-wasm` for direct browser WebTransport (`wt://`), Tendril relays (`/v1/relay`, `/v2/relay`), reverse-proxied WebSocket brokers (`broker+ws(s)://`), and opt-in `iroh://` peer-to-peer relays (`pkg-p2p`) with Happy Eyeballs multi-route dialing, an IndexedDB WebCrypto vault (`openTendrilVault`), and Web Worker Argon2id offload.

## Installation

```bash
npm install @tendril-sdk/web
```

## Quick start

A browser is always the client. It reaches the host through a relay, so start the host with one:
see the [browser quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#browser). Compare the check string
that both sides print before you confirm. The host grants on the open session and the client keeps
the grant ([Grants](#grants)).

<!-- include: examples/web/client.js -->
```js
// Client half for the browser. A browser is always the client and needs a relay: run it
// against the Node sample host, which serves one when TENDRIL_RELAY is set.
import { TendrilWebClient } from "@tendril-sdk/web";

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = await session.pollEvent(300_000);
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") {
      const text = atob(event.data_b64.replaceAll("-", "+").replaceAll("_", "/"));
      return new TextDecoder().decode(Uint8Array.from(text, (c) => c.charCodeAt(0)));
    }
  }
}

/** Pairs from the host's URI, then talks. `confirm` asks the user and resolves a boolean. */
export async function quickstart(pairingUri, confirm, log) {
  // In memory. `openTendrilVault` keeps the identity and roster across reloads.
  const client = await TendrilWebClient.create({ hostId: "browser" });
  const paired = await client.pair({ pairingUri });
  log(`SAS: ${paired.sas}`);
  if (!(await confirm("Host confirmed, and both check strings match?"))) return;
  const targetHostId = paired.host_id;

  // grant hand-over: begin
  // Name no grant: the host grants on the session, and the client keeps the grant.
  const session = await client.connect({ targetHostId });
  // grant hand-over: end
  await session.sendData("hello from the client");
  log(`received: ${await nextData(session)}`);
  await session.close();
}
```

## Keeping the identity

The quick start makes a new identity on every load. `openTendrilVault` keeps the identity and the
roster across reloads:

```js
import { TendrilWebClient, openTendrilVault } from "@tendril-sdk/web";

const vault = openTendrilVault();
const existingIdentity = await vault.readBytes("identity");
const client = await TendrilWebClient.create({
  hostId: "browser-client",
  identityBytes: existingIdentity,
  rosterBytes: await vault.readBytes("roster"),
  onPersistRosterBytes: (bytes) => vault.writeBytes("roster", bytes),
});

if (!existingIdentity) {
  const exportedId = client.exportIdentityBytes();
  try {
    await vault.writeBytes("identity", exportedId);
  } finally {
    exportedId.fill(0);
  }
}
```

To preload the opt-in iroh module, call `initTendrilP2p()`. Otherwise `iroh://` URIs load it on
demand.

## Meetings

`pairMeeting` pairs with the host of a typed meeting code (`TND-XXXX-XXXX-XXXX`) over a relay that accepts delegated meeting tickets. A browser cannot host a meeting.

```js
const paired = await client.pairMeeting({
  relayUrl: "wss://relay.example.com/v1/relay",
  code: typedCode,
  signal,
});
// { host_id, host_device_id, sas, state }: compare `sas` with the host, then confirmPeer(host_id, sas)
```

The relay URL and code are checked before any Argon2id or dial. The PAKE Argon2id passes run on the calling thread, like `pairV2`; only the mailbox derivation uses a Web Worker, and it falls back to the calling thread if the Worker cannot be created (for example under a CSP) or fails without a core error code, and the Worker is terminated when the `signal` aborts or the deadline passes. Timeouts have code `timeout` and an early stream close `transport_closed`. The result is an unconfirmed claim whose `confirmPeer` needs the SAS, and no route is saved. Options match `pairV2`: `expectedHost`, `name`, `kind`, `relayAuthTicket`, `relayAuthSecret`, `relayAuthOrigins`, `allowInsecureWs`, `timeoutMs` and `signal`. A failure is a `TendrilAttemptError` with a stable `code` (`pairing_code_invalid`, `invalid_pairing_uri`, `meeting_not_found`, ...). `meetingMailboxPub(code, relayHost, epoch)` and `meetingMailboxPubForUrl(code, relayUrl, epoch)` are diagnostic helpers that return the mailbox public key and nothing secret, in a Web Worker when the page has one.

## Grants

A browser is always the client, so it never grants. The host grants on the open session, and the client keeps the grant in its roster and presents it on every later connect that passes no `grantJson`, over any route and after a WebRTC upgrade. The session reports `{ event: "grant_updated", grant }`.

- A kept grant survives a reload only when the roster does: pass `onPersistRosterBytes`, as in [Keeping the identity](#keeping-the-identity). A failed write is logged and the session goes on.
- `session.authorize` says what this client may ask of the host. It is no decision for the host.
- A new grant replaces the kept one but revokes nothing, so hosts should use short lifetimes.
- When a grant expires or is revoked, the session stays open and `authorize` returns `false`. The next `tick()`, rekey or revocation list reports `{ event: "grant_rejected", reason }` once.
- `connect({ targetHostId, skipHeldGrant: true })` leaves the kept grant out and keeps it stored. Set it when a 0.5 host ends every session over that grant: the connect resolves and the session then ends before any event.
- `grantJson` is for a grant handed over by other means, such as a QR code.

All rules: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Peers, paths and pairing codes

```js
client.peers(); // [{ peer_id, direction: "host", state: "active", ... }], ordered by peer_id
session.path; // "direct", "p2p", "relay" or "broker"
session.authorizePath("fs.read", "/photos/Summer%202026.jpg");
```

Each row from `peers()` includes `direction` (`"host"` or `"device"`), `unlinked_key_hint`, and `shared_signing_key_peers`. When `unlinked_key_hint` is `true`, another entry in the roster pins the same signing key under a different static key: that is a hint, not proof that they are one device, and revoking either entry still revokes the other.

`authorize` matches a capability as opaque text: check paths with `authorizePath`. A space, an accent or a `%` in a path must be percent-encoded with uppercase hex digits, in the grant and in the check alike ([the rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)). Write each segment with `encodeURIComponent` and join them with `/`: every Tendril binding names this one form (Python: `quote(segment, safe="!'()")`). A `*` has no accepted form in a path, raw or escaped, so the check refuses the `*` that `encodeURIComponent` leaves raw. To open a file, call `decodeURIComponent(path)` on the checked text, once, after the check. Never parse the path as a URL.

A failed pairing or `confirmPeer` carries a stable `code`, such as `pairing_code_invalid` (refused before anything is dialed), `pairing_auth_failed` or `pairing_sas_mismatch`. The browser client only pairs, so it has no accept call.

The web client sets no write limit: a send waits until the browser transport takes it or fails.

## Refusals

A host that knows this device and refuses it says so. A refused Wire v2 `connectV2` rejects with a `TendrilAttemptError` whose `code` is `refused_revoked` (the host blocks this device key for good, so re-pairing needs a new device identity), `refused_pending` (the host has not confirmed this device yet, so retry with backoff) or `refused`. A Wire v1 `connect` resolves before the refusal arrives and never rejects with it: `session.pollEvent()` then returns a `closed` event whose `refusal` is `"revoked"`, `"pending"` or `"other"`. A host sends at most one notice per peer in a short window, so a rapid retry can fail with another code.

A local revoke (`revokeTrustAnchor`, `revokePendingHost`, a learned revocation list or a rotation fork) ends that peer's open sessions at once with code `peer_revoked`: a waiting or later poll and a later send reject with `peer_revoked`, queued events are dropped, and other sessions stay open. A second client loaded from the same stored roster keeps its own in-memory roster and open sessions until it is recreated from the updated storage.

## Links

- Documentation: https://tendril.agync.dev
- Repository: https://github.com/agync/tendril
- License: Apache-2.0
