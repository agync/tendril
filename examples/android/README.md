# Android quick start

The client half of the [quick starts](../../docs/usage/quick-start.md#kotlin) as an app: it takes
the host's `tendril://pair` URI from a QR scan or a paste, shows the check string, and shows the
host's message.

```bash
make examples/android        # needs a JDK, the Android SDK and NDK, and Gradle
adb install examples/android/build/outputs/apk/debug/*.apk
python3 examples/python/host.py
```

- The host draws the URI as a QR code when `qrencode` is installed.
- It runs on arm64 phones and x86_64 emulators. The device needs a network that reaches the host.
- To scan, use a camera app that opens `tendril://` links.
- The SDK calls are in `../kotlin/src/shared/Quickstart.kt`.
