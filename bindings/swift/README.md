# Tendril for Swift

Swift package over the `tendril-ffi` C ABI for iOS 16 and macOS 13 or later.

## Install

<!-- x-release-please-start-version -->
```swift
.package(url: "https://github.com/agync/tendril", from: "0.10.0")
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
| List peers | `peers()` | JSON ordered by `peer_id` with `direction` (`host`/`device`), `unlinked_key_hint` and `shared_signing_key_peers` (a hint, not proof of one device; revoking one blocks the other). `name` and `kind` are peer-chosen text |
| Show the path | `session.path()` | `direct`, `p2p`, `relay` and so on |
| Check a capability | `authorize(_:)` | The text is matched as it is, with no path rules |
| Check a path | `authorizePath(_:path:)` | Percent-encode spaces and non-ASCII with uppercase hex ([rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)) |
| Handle a failed pairing | `TendrilError.pairing(code:message:)` | For example `pairing_auth_failed`, `pairing_sas_mismatch` |
| Handle a failed grant | `TendrilError.grant(code:message:)` | `peer_revoked` is not `closed` |
| Remove a group v2 member | `groupV2RemoveMember(groupId:peerId:ttlSecs:supersedeSigned:)` | Returns `{"status":"signed","manifest":...}` (single-root) or `{"status":"proposal","proposal":...}` (multi-root `min_wire_version == 1`); multi-root `min_wire_version == 2` throws `TendrilError.groupV2(code: "group_unauthorized", ...)` |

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
  revoked or the peer is revoked. Use short lifetimes.
- When a grant expires or is revoked, the session stays open and `authorize` denies. The event
  `grant_rejected` reports it once. Grant again to restore access.
- That event comes with the next REKEY or revocation list, not at the expiry: call `authorize` before
  each use, and renew before `not_after`.
- `connectWithOptions(targetHostId:skipHeldGrant: true)` connects without the kept grant and leaves
  it stored. Set it when a 0.5 host ends every session right after the connect.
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

## Stay connected

`TendrilConnection` keeps a session to one host. It connects when you ask for the session, after a
loss you report, when the network changes and when the app resumes. Every session is a new one:
nothing is resumed or sent again.

```swift
@MainActor
final class HostLink: ObservableObject {
  @Published private(set) var state = TendrilConnectionState.idle
  let connection: TendrilConnection
  private let network: TendrilNetworkMonitor

  init(endpoint: TendrilEndpoint, hostId: String) throws {
    connection = try TendrilConnection(endpoint: endpoint, targetHostId: hostId)
    network = TendrilNetworkMonitor(connection: connection)
    // One queue that reads the session of each .connected: pollEvent blocks.
    let reader = DispatchQueue(label: "host.reader")
    Task { [weak self, states = connection.states()] in
      for await state in states {
        guard let self else { return }
        self.state = state
        if state == .connected {
          reader.async { [connection = self.connection] in read(connection) }
        }
      }
    }
  }

  func changed(to phase: ScenePhase) {
    switch phase {
    case .active:
      network.start()
      connection.resume()
    case .background:
      connection.pause(closeSession: true)
      network.stop()
    default:
      break
    }
  }
}

private func read(_ connection: TendrilConnection) {
  // It can be gone again already. liveSession never connects.
  guard let session = connection.liveSession else { return }
  do {
    while true {
      do {
        let event = try session.pollEvent(timeoutMs: 30_000)
        if let refusal = TendrilRefusal(closedEventJson: event) {
          throw TendrilError.refused(refusal)
        }
        handle(event)
      } catch TendrilError.wouldBlock {
        continue
      }
    }
  } catch {
    connection.lost(session, error: error)  // TendrilError.eof for a session that just ended
  }
}
```

The connection does not read its session, so read it yourself, each time the state turns
`.connected`, and report what you see with `lost`. `session()` is for an action of the user: it cuts
a wait for a retry short, so do not loop on it.

| State | Show |
|---|---|
| `.connecting`, `.waiting` | Trying. `.waiting(nil, "no_network")` waits for a network |
| `.gaveUp("refused_pending", .pending)` | The host has not approved this device: ask the user to approve it on the host, then call `retry()` |
| `.gaveUp("refused_revoked", .revoked)` | The host blocks this device for good: offer to forget the host |
| `.gaveUp(code, nil)` | This device made a mistake, or the host has a final answer: `invalid_pairing_uri` (bad endpoint), `invalid_argument` (a grant or an option that the library refuses), `peer_not_found`, `incomplete_pin`, `version_downgrade`, `stream_denied`, ... Call `retry()` once the cause is fixed |

- The session belongs to the connection: do not free it. Close the connection before the endpoint.
- Call `close()` when you are done. An `onState` closure is held until then, so capture its owner
  weakly: `onState: { [weak self] state in self?.show(state) }`.
- Options that no connect could use make `TendrilConnection` throw `invalidArgument`.
- A host that was paired over Wire v2 needs `wire: 2`: without it the connection gives up with
  `version_downgrade`.
- Two attempts never start less than a second apart, whatever you call.
- `retry()` on a paused connection makes one attempt. If that fails for a reason that a retry can
  fix, the state is `.idle` and shows no code: call `resume()` to keep trying.
- A dead path shows only when a call on the session fails or times out.
- A suspended app has no connection, and the helper promises no background work: call `pause()`
  when the app goes away and `resume()` when it is back. A `resume()` without a `pause()` before it
  changes nothing.
- iOS does not tell `TendrilNetworkMonitor` which Wi-Fi network an interface is on. A move between
  two Wi-Fi networks is not seen as another network: report the failed call with `lost`.
- A connect cannot be cancelled. `connection.close()` returns at once, `endpoint.close()` waits for a
  running connect.
- Whatever someone on the network path can cause is retried, so one bad answer does not stop the
  connection.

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
