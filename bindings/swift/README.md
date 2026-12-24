# Tendril for Swift

Swift package over the `tendril-ffi` C ABI for iOS 16 and macOS 13 or later.

## Install

<!-- x-release-please-start-version -->
```swift
.package(url: "https://github.com/agync/tendril", from: "0.5.0")
```
<!-- x-release-please-end -->

The package at the repository root fetches `TendrilFFI.xcframework` from the release. The package in
this directory links a locally built library, for work on the SDK itself:

```bash
cargo build -p tendril-ffi --lib
cd bindings/swift && swift test -Xlinker -L../../target/debug
```

## Quick start

The [Swift quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#swift) has a host and a client that pair by
QR code or typed code. In short:

| Step | Host | Client |
|---|---|---|
| Pair | `serveDirect`, `issuePairingUri`, `pairAccept` | `pairUri(uri)` |
| Compare the check string, then confirm | `confirmPeer(peerId: deviceId, sas:)` | nothing after a URI |
| Grant | `mintGrant`, send it over a first session | receive it, close |
| Talk | `acceptSession`, `authorize` | `connect(targetHostId:grantJson:)`, `sendData` |

A minted grant stays on the host until your application delivers it. After a typed code
(`pairInitiate`), the client also calls `confirmPeer` with the host id and connects with the host's
address. One message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

License: Apache-2.0
