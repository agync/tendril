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
| Grant and talk | `acceptSession`, `authorize`, `grant` | `connect(targetHostId:)`, `sendData` |

| Also | Call | Note |
|---|---|---|
| List peers | `peers()` | JSON ordered by `peer_id`. `name` and `kind` are peer-chosen text |
| Show the path | `session.path()` | `direct`, `p2p`, `relay` and so on |
| Check a capability | `authorize(_:)` | The text is matched as it is, with no path rules |
| Check a path | `authorizePath(_:path:)` | Percent-encode spaces and non-ASCII with uppercase hex ([rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)) |
| Handle a failed pairing | `TendrilError.pairing(code:message:)` | For example `pairing_auth_failed`, `pairing_sas_mismatch` |
| Handle a failed grant | `TendrilError.grant(code:message:)` | `peer_revoked` is not `closed` |

## Granting

A host grants in its accept loop: check, and grant if the check fails. Choose the capabilities by
the peer id.

```swift
if let caps = policy[try session.peerId()], try !session.authorize("notes.sync") {
  _ = try session.grant(capsJson: caps, ttlSecs: 3600)
}
```

- The client keeps the grant by itself and presents it on every later connect that names none.
- Only the host's `authorize` decides. On a client it says what the client may ask for: never use
  it to decide what the host may do.
- Replacing is not revoking: a client can present an earlier grant until it expires, its nonce is
  revoked or the peer is revoked. Use short lifetimes. A session ends when its grant expires.
- `connectWithOptions(targetHostId:skipHeldGrant: true)` connects without the kept grant and leaves
  it stored. Set it when a host ends every session right after the connect.
- `grant` can block for the write limit (30 s); `free()` from another thread ends it.
- `TendrilSession.grant` delivers on an accepted session. `TendrilEndpoint.mintGrant` only signs:
  use it for a grant you hand over by other means.

The full contract: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Byte streams

A session can carry one byte stream in place of messages. The host calls
`configureStreams(acceptStreams: true)`, the client connects with `stream: true`, and both call
`openStream()`, which returns a `TendrilByteStream`.

- End every stream with `close` or `abort`, and before its session.
- `close` ends it cleanly. After a failure that left your data incomplete, call `abort`: else the
  peer takes the part for the whole.
- `read` and `write` block. In Swift concurrency use `readAsync`, `writeAsync` and `closeAsync`:
  each waiting call holds one thread of its own, so a pool of idle streams should wait in as few
  reads as possible.
- A failed write is a `TendrilStreamWriteError`, also after a cancelled task: its `underlying` is
  the `CancellationError`.
- A time limit or a cancelled task leaves the stream as it was: no byte is lost.

The calls: [byte streams per language](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#per-language-stream-surface). An example:
[quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

## Pairing and paths

`pairAccept` waits past a bad attempt, so make one long call: with several at once, any of them may
take the result. After its error `storage` the pairing may exist: read `peers()`.

Encode the grant and the check the same way in every language: JavaScript's `encodeURIComponent`
on each path segment, joined with `/`.

```swift
let unreserved = CharacterSet(
  charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~'()")
let encoded = path.unicodeScalars
  .split(separator: "/", omittingEmptySubsequences: false)
  .map { String($0).addingPercentEncoding(withAllowedCharacters: unreserved)! }
  .joined(separator: "/")
```

A name with `*` has no accepted form. Decode the checked text itself, exactly once, after the
check, with `removingPercentEncoding`, and never parse it as a URL.

`configureRoutes(sessionWriteTimeoutMs:)` limits one write on later sessions, 1000 to 120000 ms
(default 30000).

After a typed code
(`pairInitiate`), the client also calls `confirmPeer` with the host id and connects with the host's
address. One message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

License: Apache-2.0
