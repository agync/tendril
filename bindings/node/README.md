# @tendril-sdk/node

Node.js N-API v8 native addon over `tendril-core` and `tendril-runtime` for private, end-to-end encrypted device-to-device links.

## Installation

Prebuilt addons exist for Linux x64 and arm64 (glibc 2.34 or later), macOS arm64 and Windows x64, for Node.js 18 or later. musl distributions such as Alpine and Intel Macs are not supported.

For releases that are published to npm:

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

## Example

```js
import tendril from "@tendril-sdk/node";

const host = new tendril.Endpoint("./laptop-state", "laptop");
const addr = await host.serveDirect("127.0.0.1:0");
const code = host.issueCode("lan");

const req = JSON.parse(await host.pairAccept(5000));
host.confirmPeer(req.device_id, req.sas); // after comparing the check string
const grant = host.mintGrant(req.device_id, ["notes.sync"], 3600);

const session = await host.acceptSession(5000);
await session.authorize("notes.sync"); // true
```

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

On the host, `revokePeer(peerId)` records a notice per the refusal policy and `revokePeer(peerId, false)` revokes silently. `setRefusalPolicy(pending, revokedNoticeTtlSecs)` sets the policy (a TTL of `0` records no notice) and `clearRefusalNotice(peerId)` drops a notice while the peer stays revoked.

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

## Links

- Documentation: https://tendril.agync.dev
- Repository: https://github.com/agync/tendril
- License: Apache-2.0
