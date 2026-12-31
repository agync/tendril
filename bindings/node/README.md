# @tendril-sdk/node

Node.js N-API v8 native addon over `tendril-core` and `tendril-runtime` for private, end-to-end encrypted device-to-device links.

## Installation

Prebuilt addons exist for Linux x64 and arm64 (glibc 2.34 or later), macOS arm64 and Windows x64, for Node.js 18 or later. musl distributions such as Alpine and Intel Macs are not supported.

Install from npm:

```bash
npm install @tendril-sdk/node
```

npm picks the addon package for your platform through `optionalDependencies`, so do not install with `--omit=optional`.

Each [GitHub release](https://github.com/agync/tendril/releases) also attaches one tarball per platform and its Cosign bundle. Set `VERSION` to the release you want and `PLATFORM` to `linux-x86_64`, `linux-arm64`, `darwin-arm64` or `windows-x86_64`, then download `tendril-node-${VERSION}-${PLATFORM}.tar.gz` and `tendril-node-${VERSION}-${PLATFORM}.tar.gz.sigstore.json`, verify and install:

```bash
VERSION=X.Y.Z
PLATFORM=linux-x86_64
TARBALL="tendril-node-${VERSION}-${PLATFORM}.tar.gz"

cosign verify-blob \
  --bundle "${TARBALL}.sigstore.json" \
  --certificate-identity "https://github.com/agync/tendril/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "${TARBALL}"
npm install "./${TARBALL}"
```

To build from a source checkout instead, run `make bindings/node`.

## Quick start

Two programs, one for each device. `node host.mjs` prints a pairing URI, an address and a code.
Run `node client.mjs 'tendril://pair?...'` on the other device, or
`node client.mjs <address> <code>`. Both print a check string: compare them before you answer.

The host grants on the open session and the client keeps the grant ([Grants](#grants)). The state directory holds the private key: do not commit or share it. One
message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

`host.mjs`:

<!-- include: examples/node/host.mjs -->
```js
// Host half: show a pairing URI, confirm the client, grant, then talk.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const host = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./host-state", "laptop");
const address = await host.serveDirect(process.env.TENDRIL_LISTEN ?? "0.0.0.0:7000");
// A browser cannot dial TCP: it reaches this host through a relay.
if (process.env.TENDRIL_RELAY) await host.serveRelay(process.env.TENDRIL_RELAY);
// Show the URI as a QR code. The client scans or pastes it.
console.log("URI:", JSON.parse(await host.issuePairingUri()).uri);
// Or the client types the code and this host's address.
console.log("ADDRESS:", address);
console.log("CODE:", host.issueCode("lan"));

const request = JSON.parse(await host.pairAccept(WAIT_MS));
console.log("SAS:", request.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Does the client show the same check string? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
host.confirmPeer(request.device_id, request.sas);
console.log("CONFIRMED");

// grant hand-over: begin
// Grant on the open session: the client keeps the grant and presents it on later connects.
// Your policy chooses the capabilities by the peer id. Here: the device just paired.
const policy = new Map([[request.device_id, ["notes.sync"]]]);
const session = await host.acceptSession(WAIT_MS);
const caps = policy.get(session.peerId);
if (caps && !session.authorize("notes.sync")) await session.grant(caps, 3600);
// grant hand-over: end

if (!session.authorize("notes.sync")) throw new Error("this device may not sync notes");
console.log("authorize(notes.sync): true");
console.log("received:", (await nextData(session)).toString());
await session.sendData(Buffer.from("hello from the host"));
await nextData(session);
process.exit(0);
```

`client.mjs`:

<!-- include: examples/node/client.mjs -->
```js
// Client half: `client.mjs URI`, or `client.mjs ADDRESS CODE` for a typed code.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./client-state", "phone");
const args = process.argv.slice(2);

// A URI pins the host and stores its routes, so no address is needed. After a
// typed code, the address comes from the host and both sides confirm.
const address = args.length === 1 ? null : args[0];
const paired = JSON.parse(
  address ? await client.pairInitiate(address, args[1]) : await client.pairUri(args[0]),
);
console.log("SAS:", paired.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Host confirmed, and both check strings match? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
const hostId = paired.host_id;
if (address) client.confirmPeer(hostId, paired.sas); // host_id, not device_id

// grant hand-over: begin
// Name no grant: the host grants on the session, and the client keeps the grant.
const session = await client.connect(address, hostId);
// grant hand-over: end
await session.sendData(Buffer.from("hello from the client"));
console.log("received:", (await nextData(session)).toString());
await session.close();
process.exit(0);
```

More languages, and what each step does: [quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

## Grants

A host grants on an accepted session. The client keeps the grant and presents it on later connects by itself, so nothing is copied by hand. The host loop, with the capabilities chosen by the peer id:

```js
const capsByPeer = new Map([["<device id>", ["notes.sync"]]]); // your policy

const session = await host.acceptSession();
const caps = capsByPeer.get(session.peerId);
if (caps && !session.authorize("notes.sync")) await session.grant(caps, 86400);
```

- Only the host's `authorize` is a gate. A client's answers from a grant the other side signed: it is no decision for the host.
- A new grant replaces the grant of the session but revokes nothing. Use short lifetimes. To take access away, change the policy, then revoke the peer.
- When a grant expires or is revoked, the session stays open and `authorize` denies. The event `grant_rejected`, with a `reason`, reports it once. Grant again to restore access.
- That event comes with the next REKEY or revocation list, not at the expiry: call `authorize` before each use, and renew before `not_after`.
- `grant` rejects with an `err.code` (`peer_revoked`, `invalid_capability`, ...). After `closed`, `timeout` or `io` the grant may be saved and not delivered: grant again on the next session. `peer_not_found` also means a peer known only as a host under a custom host id: pair it as a device.
- `skipHeldGrant: true` in the options of `connectWithOptions` leaves the kept grant out and keeps it stored. Set it when a 0.5 host ends every session over that grant.
- `mintGrant` is for a grant handed over by other means, such as a file, a QR code or a client that is not connected. The client passes it as `grantJson`.

All rules: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Peers, paths and pairing codes

```js
JSON.parse(await host.peers()); // [{ peer_id, direction: "device", state: "active", ... }]
session.path; // "direct", "p2p", "relay", ...
session.authorizePath("fs.read", "/photos/Summer%202026.jpg");
```

Each row from `peers()` includes `direction` (`"host"` or `"device"`), `unlinked_key_hint`, and `shared_signing_key_peers`. When `unlinked_key_hint` is `true`, another entry in the roster pins the same signing key under a different static key: that is a hint, not proof that they are one device, and revoking either entry still revokes the other.

`Session.authorize` and `authorizePath` return a plain boolean. `authorize` matches a capability as opaque text: check paths with `authorizePath`. A space, an accent or a `%` in a path must be percent-encoded with uppercase hex digits, in the grant and in the check alike ([the rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)). Write each segment with `encodeURIComponent` and join them with `/`: every Tendril binding names this one form (Python: `quote(segment, safe="!'()")`). A `*` has no accepted form in a path, raw or escaped, so the check refuses the `*` that `encodeURIComponent` leaves raw. To open a file, call `decodeURIComponent(path)` on the checked text, once, after the check. Never parse the path as a URL.

`pairAccept` and `pairV2Accept` are one long call: a wrong code or a hang-up does not end them. A failed pairing or confirm carries a stable `err.code`, and a code of the wrong shape is refused before anything is dialed. After a `storage` error from an accept call, read `peers()`: the pairing may exist.

```js
try {
  await client.pairInitiate(addr, typedCode);
} catch (err) {
  console.error(err.code); // "pairing_code_invalid", "pairing_auth_failed", ...
}
```

## Write limit

One write on a session waits up to 30 s for the path to take it, then the session's write side ends and later sends reject. Set another limit, from 1000 to 120000 ms, with `configureTransportsJson(JSON.stringify({ sessionWriteTimeoutMs: 60000 }))`. It applies to sessions connected or accepted after the call, and a value outside the range throws. The call replaces the whole transport configuration: pass every key you use in it (relay credentials, `routePolicy`, `signRoutes`, ...), and without this key the limit is 30 s again.

## Byte streams

A session carries messages, or one byte stream with flow control in place of them. The host turns streams on, the client asks for one at connect, and both sides open it as a `stream.Duplex`:

```js
// Host
host.configureTransportsJson('{"accept_streams": true}');
const session = await host.acceptSession();
if (session.isStream) {
  const stream = await session.openStream();
  stream.on("error", (err) => console.error(err.code));
  stream.pipe(stream); // echo until the client ends its side
}

// Client
const dialed = await client.connectWithOptions("laptop", JSON.stringify({ endpoint: address, stream: true }));
const stream = await dialed.openStream();
stream.on("error", (err) => console.error(err.code));
stream.on("data", (chunk) => process.stdout.write(chunk));
stream.end("hello");
```

`write` returns `false` when the peer does not read, so `pipe` and `pipeline` hold little memory. `end()` ends one direction, `destroy()` aborts both. After both sides ended, `close` waits until the peer has read or discarded everything, 120 s at most; then the stream is aborted with `stream_timeout`, and a second `destroy()` ends the wait at once. `await stream.closeStream()` ends your side, drops unread input and waits for the same, 10 s at most (`closeStream(ms)`, up to 120000). Success does not prove that the peer read the bytes. A broken stream emits `error` with a `code` (`stream_reset`, `peer_revoked`, ...), so listen for it. After a revoke no byte can be read while the stream is open; at most 64 KiB already in the Duplex of a stream that had finished cleanly stays readable. All options and codes: [byte streams in Python and Node](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#byte-streams-in-python-and-node).

## Refusals

A host that knows this device and refuses it says so, instead of timing out. A refused `connectV2` rejects with an `Error` whose `code` is `refused_revoked`, `refused_pending` or `refused` and whose `closeCode` is the wire close code:

```js
try {
  const session = await client.connectV2(addr, "laptop", grant);
} catch (err) {
  if (tendril.isRefusedError(err) && err.code === "refused_revoked") {
    // the host blocks this device key for good: re-pairing needs a new device identity
  } else if (tendril.isRefusedError(err) && err.code === "refused_pending") {
    // the host has not confirmed this device yet: retry with backoff
  }
}
```

A Wire v1 `connect` resolves before the refusal arrives. Its `pollEvent` then reports a `closed` event with `refusal: "revoked"`, and the next `sendData`, `rekey` or `close` rejects with the same error. A host sends at most one notice per peer in a short window, so a rapid retry can fail with a plain `Error`.

On the host, `revokePeer(peerId)` records a notice per the refusal policy and `revokePeer(peerId, false)` revokes silently. A revoke also reaches every entry and trust anchor with the same signing key or static key, and `revokePeer` returns them as an array of `{ id, name, kind, reason }`. `setRefusalPolicy(pending, revokedNoticeTtlSecs)` sets the policy (a TTL of `0` records no notice) and `clearRefusalNotice(peerId)` drops a notice while the peer stays revoked. On the initiator, `forgetHost(hostId, force?)` drops a local host pin, its secrets, routes, held grants, and pending claims; host-side entries are always refused, and a host revoked for a rotation fork throws an error with `code === "rotation_fork_detected"` unless `force` is `true`.

## Meetings

A meeting pairs two devices from a short typed code (`TND-XXXX-XXXX-XXXX`) over a relay that accepts delegated meeting tickets, with no QR code or URI. The host shows the code, the other device types it, and both compare the SAS before `confirmPeer`.

```js
const opened = await host.openMeeting("wss://relay.example.com/v1/relay", { ttlSecs: 300 });
console.log(opened.code); // show it; the host never reveals it before every epoch registered

// On the other device:
const paired = await client.pairMeeting("wss://relay.example.com/v1/relay", typedCode);

const event = await host.waitMeeting(opened.meetingId, 60000); // { event: "paired", peerId, sas }
host.confirmPeer(event.peerId, event.sas); // a meeting claim needs the SAS: no bypass
```

`openMeeting` options are `expectedHost`, `ttlSecs` (1 to 900), `issuerSeed` (a 32-byte `Buffer` when the relay allowlists a dedicated issuer key instead of the endpoint identity) and `requireRelayAdmission`. `pairMeeting` options are `expectedHost`, `name`, `kind`, `allowInsecureWs` and `timeoutMs`; relay admission follows `configureTransportsJson`. A `waitMeeting` that sees no event rejects with `code` `timeout`.

`openMeeting`, `waitMeeting` and `pairMeeting` take a `signal` (`AbortSignal`). Aborting drops the Rust future, so an aborted `openMeeting` releases the meeting it had started. Every failure carries a stable `code` (`pairing_code_invalid`, `invalid_pairing_uri`, `meeting_not_found`, `meeting_relay_unsupported`, `meeting_quota_exhausted`, ...). `meetingMailboxPub(code, relayHost, epoch)` and `meetingMailboxPubForUrl(code, relayUrl, epoch)` are diagnostic helpers that return the mailbox public key and nothing secret.

## P2P sockets

A P2P endpoint probes the local router for a port mapping and binds its QUIC UDP sockets on every interface. Turn the probe off or pin the bind addresses in the transport configuration:

```js
host.configureTransportsJson('{"p2p_port_mapping": false, "p2p_bind_addrs": ["0.0.0.0:0"]}');
```

The sockets a P2P endpoint opens, and which option controls each, are listed in [Sockets a P2P endpoint opens](https://github.com/agync/tendril/blob/main/docs/design/providers-and-relay-ladder.md#sockets-a-p2p-endpoint-opens).

## Groups v2

`await endpoint.groupV2RemoveMember(groupId, peerId, ttlSecs?, supersedeSigned?)` removes and permanently revokes a non-root member from a v2 quorum group. When the local root meets quorum it signs and stores the next manifest (atomically rotating `0x0B` secrets when `min_wire_version == 2`) and resolves to `{"status":"signed","manifest":...}`. On multi-root `min_wire_version == 1` groups it resolves to `{"status":"proposal","proposal":...}` for `groupV2PrepareAndSignManifest` and `groupV2AssembleManifest`. Multi-root `min_wire_version == 2` groups reject with `err.code === "group_unauthorized"`.

## Links

- Documentation: https://tendril.agync.dev
- Repository: https://github.com/agync/tendril
- License: Apache-2.0
