# Tendril for Android

Kotlin and JNI bindings over the `tendril-ffi` C ABI. Android 8 (API 26) or later, `arm64-v8a`, and `x86_64` from 0.6.

## Install

The library is published to GitHub Packages, which needs a token with `read:packages` even for
public packages.

<!-- x-release-please-start-version -->
```kotlin
repositories {
  maven("https://maven.pkg.github.com/agync/tendril") {
    credentials {
      username = System.getenv("GITHUB_ACTOR")
      password = System.getenv("GITHUB_TOKEN")
    }
  }
}
dependencies {
  implementation("dev.agync:tendril-android:0.5.0")
}
```
<!-- x-release-please-end -->

## Your app's manifest

From 0.6 the library adds only the `INTERNET` permission to your app. Backup rules and the
foreground service are your app's choice. Coming from 0.5, read
[Upgrading to 0.6](https://github.com/agync/tendril/blob/main/docs/reference/upgrading-0.6.md)
before you ship: an app with no backup settings of its own starts backing up its Tendril state.

## Quick start

[`examples/android`](https://github.com/agync/tendril/blob/main/examples/android) is a small app that pairs with a desktop host by QR code
and shows its message. It builds the library from the checkout with `make examples/android`. The
SDK calls are in one file that a desktop JVM also runs, shown in the
[Kotlin quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#kotlin).

| Step | Call | Note |
|---|---|---|
| Open | `TendrilEndpoint.create(stateDir, hostId)` | Keep `stateDir` under `noBackupFilesDir`: the Keystore key that seals it is never backed up |
| Pair | `pairUri(uri)` | Or `pairInitiate(address, code = code, deviceName = ...)` |
| Confirm | `confirmPeer(hostId, sas)` | After a typed code only, and after the host confirmed |
| Talk | `connect(targetHostId = hostId)`, `sendData`, `pollEvent` | Name no grant: the host grants on the session and the client keeps it |

| Also | Call | Note |
|---|---|---|
| List peers | `peers()` | JSON ordered by `peer_id`. `name` and `kind` are peer-chosen text |
| Show the path | `session.path()` | `direct`, `p2p`, `relay` and so on |
| Check a capability | `authorize(cap)` | The text is matched as it is, with no path rules |
| Check a path | `authorizePath(action, path)` | Percent-encode spaces and non-ASCII with uppercase hex ([rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)) |
| Handle a failed pairing | `TendrilPairingException.code` | For example `pairing_auth_failed`, `pairing_sas_mismatch` |
| Handle a failed grant | `TendrilGrantException.code` | `peer_revoked` is not `closed` |

## Granting

A host grants in its accept loop: check, and grant if the check fails. Choose the capabilities by
the peer id.

```kotlin
val caps = policy[session.peerId()] // a JSON array, or null: this peer gets nothing
if (caps != null && !session.authorize("notes.sync")) session.grant(caps, ttlSecs = 3600)
```

- The client keeps the grant by itself and presents it on every later connect that names none.
- Only the host's `authorize` decides. On a client it says what the client may ask for: never use
  it to decide what the host may do.
- Replacing is not revoking: a client can present an earlier grant until it expires, its nonce is
  revoked or the peer is revoked. Use short lifetimes. A session ends when its grant expires.
- `connectWithOptions(hostId, skipHeldGrant = true)` connects without the kept grant and leaves it
  stored. Set it when a host ends every session right after the connect.
- `grant` can block for the write limit (30 s), so call it off the main thread; `close` from
  another thread ends it.
- `TendrilSession.grant` delivers on an accepted session. `TendrilEndpoint.mintGrant` only signs:
  use it for a grant you hand over by other means.

The full contract: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Byte streams

A session can carry one byte stream in place of messages. The host calls
`configureStreams(acceptStreams = true)`, the client connects with `stream = true`, and both call
`openStream()`, which returns a `TendrilByteStream` with an `inputStream` and an `outputStream`.

- End every stream with `close` or `abort`, and before its session: nothing else frees it.
- `close` ends it cleanly, also from `use {}` or try-with-resources. After a failure that left your
  data incomplete, call `abort`: else the peer takes the part for the whole.
- The calls block: keep them off the main thread.
- A time limit (`soTimeout`, `writeTimeout`) leaves the stream as it was: no byte is lost.

The calls: [byte streams per language](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#per-language-stream-surface). An example:
[quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

## Pairing and paths

`pairAccept` waits past a bad attempt, so make one long call: with several at once, any of them may
take the result. After its error `storage` the pairing may exist: read `peers()`.

Encode the grant and the check the same way in every language: JavaScript's `encodeURIComponent`
on each path segment, joined with `/`.

```kotlin
val encoded = path.split("/").joinToString("/") { segment ->
  URLEncoder.encode(segment, "UTF-8")
    .replace("+", "%20").replace("%21", "!").replace("%27", "'")
    .replace("%28", "(").replace("%29", ")").replace("%7E", "~")
}
```

A name with `*` has no accepted form. Decode the checked text itself, exactly once, after the
check, with `URLDecoder.decode(encoded.replace("+", "%2B"), "UTF-8")`, and never parse it as a URL.

`configureRoutes(sessionWriteTimeoutMs = ...)` limits one write on later sessions, 1000 to 120000 ms
(default 30000).

Calls block, so run them off the main thread. One message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

License: Apache-2.0
