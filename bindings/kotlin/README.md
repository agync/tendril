# Tendril for Android

Kotlin and JNI bindings over the `tendril-ffi` C ABI. Android 8 (API 26) or later, `arm64-v8a`.

## Install

The library is published to GitHub Packages, which needs a token with `read:packages` even for
public packages.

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

## Quick start

[`examples/android`](https://github.com/agync/tendril/blob/main/examples/android) is a small app that pairs with a desktop host by QR code
and shows its message. It builds the library from the checkout with `make examples/android`. The
SDK calls are in one file that a desktop JVM also runs, shown in the
[Kotlin quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#kotlin).

| Step | Call | Note |
|---|---|---|
| Open | `TendrilEndpoint.create(stateDir, hostId)` | The identity is sealed with Android Keystore |
| Pair | `pairUri(uri)` | Or `pairInitiate(address, code = code, deviceName = ...)` |
| Confirm | `confirmPeer(hostId, sas)` | After a typed code only, and after the host confirmed |
| Get the grant | `connect(targetHostId = hostId)`, `pollEvent` | The host sends it as data |
| Talk | `connect(targetHostId = hostId, grantJson = grant)`, `sendData`, `pollEvent` | |

Calls block, so run them off the main thread. One message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

License: Apache-2.0
