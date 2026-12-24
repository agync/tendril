# tendril-cli

The `tendril` command: a reference host and client for [Tendril](https://tendril.agync.dev), a
library for private, end-to-end encrypted links between your own devices.

```bash
cargo install tendril-cli
```

The [CLI guide](https://github.com/agync/tendril/blob/main/docs/usage/cli-demo.md) walks through pairing, confirming the check string,
minting a grant, connecting and revoking. A minted grant has to reach the client, which presents it
with `dial --grant`. The package also builds `tendril-conformance-peer`, a test harness for the
language bindings.

License: Apache-2.0
