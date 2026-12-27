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
| Get the grant | `connect(targetHostId = hostId)`, `pollEvent` | The host sends it as data |
| Talk | `connect(targetHostId = hostId, grantJson = grant)`, `sendData`, `pollEvent` | |

| Also | Call | Note |
|---|---|---|
| List peers | `peers()` | JSON ordered by `peer_id`. `name` and `kind` are peer-chosen text |
| Show the path | `session.path()` | `direct`, `p2p`, `relay` and so on |
| Check a capability | `authorize(cap)` | The text is matched as it is, with no path rules |
| Check a path | `authorizePath(action, path)` | Percent-encode spaces and non-ASCII with uppercase hex ([rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)) |
| Handle a failed pairing | `TendrilPairingException.code` | For example `pairing_auth_failed`, `pairing_sas_mismatch` |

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
