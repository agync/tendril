# tendril-core

Identity, pairing, sealed Noise sessions, capability grants and path policy of
[Tendril](https://tendril.agync.dev), a library for private, end-to-end encrypted links between
your own devices. The crate does no I/O: it is the trust boundary that every other Tendril package
calls.

```bash
cargo add tendril-core
```

To connect two devices, use it with [`tendril-runtime`](https://crates.io/crates/tendril-runtime) and
follow the [Rust quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#rust), which has both halves. Normative
protocol rules are in [`spec/`](https://github.com/agync/tendril/tree/main/spec).

License: Apache-2.0
