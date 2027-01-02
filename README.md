# Tendril

A private, end-to-end encrypted link SDK for desktop, mobile, web, and servers with no trusted third party in the middle.

## Overview

Tendril extracts the pairing ceremony, sealed session protocol, capability grant evaluation, and hostile-path policy into a single Rust core exposed through thin language bindings. Every network path (local, direct LAN/WAN, overlay, P2P, relay, or proxy broker) is treated as untrusted byte transport underneath one Noise session.

| Layer | Responsibility | Key Properties |
|---|---|---|
| Host App | Keystore storage, roster persistence, pairing UI | Supplies platform storage and renders code/fingerprint checks |
| Thin Bindings | Rust, Go, Python, TypeScript (Node and Web WASM), Swift, Kotlin | Translates types and errors only; zero duplicated protocol logic |
| Tendril Core | Identity, pairing proof, Noise XXhfs hybrid PQ session, capability grants, path policy | Sole trust boundary; default-deny grants; conformance-tested |
| Path Providers | Local, Direct, Overlay, P2P, Relay, Broker | Untrusted byte pipes; cannot decrypt, forge, or widen grants |

## Install

<!-- x-release-please-start-version -->
| Language | Install | Needs | Guide |
|---|---|---|---|
| Python | `pip install tendril-sdk` | Python 3.9+ | [bindings/python](bindings/python/README.md) |
| Node.js | `npm install @tendril-sdk/node` | Node 18+ | [bindings/node](bindings/node/README.md) |
| Browser | `npm install @tendril-sdk/web` | A relay to reach the host | [bindings/web](bindings/web/README.md) |
| Go | `go get github.com/agync/tendril/bindings/go@v0.10.0` | Go 1.24+, cgo, the `tendril-ffi` archive | [bindings/go](bindings/go/README.md) |
| Rust | `cargo add tendril-core tendril-runtime` | Rust 1.91+ | [quick start](docs/usage/quick-start.md#rust) |
| Swift | `.package(url: "https://github.com/agync/tendril", from: "0.10.0")` | iOS 16+, macOS 13+ | [bindings/swift](bindings/swift/README.md) |
| Android | `implementation("dev.agync:tendril-android:0.10.0")`, from GitHub Packages | API 26+, arm64, and x86_64 from 0.6 | [bindings/kotlin](bindings/kotlin/README.md) |
| Command line | `cargo install tendril-cli` | Rust 1.91+ | [CLI guide](docs/usage/cli-demo.md) |
<!-- x-release-please-end -->

## Quick start

A paired session between two machines, or two terminals, in Python:

```bash
git clone https://github.com/agync/tendril && cd tendril/examples/python
python3 -m venv .venv && . .venv/bin/activate
pip install tendril-sdk

python host.py                          # terminal 1: prints URI, ADDRESS and CODE
python client.py 'tendril://pair?...'   # terminal 2, same directory and venv: the host's URI
```

Examples on `main` can be ahead of the latest release: check out the tag of the version you
installed (`git checkout v<version>`). Releases after 0.5.0 carry them; with 0.5.0, stay on `main`.

Both sides print a check string. Answer `y` on the host, then on the client, when they match. The
host then grants on the open session, the client keeps the grant, and the two exchange a message.
The state directory each side creates holds its private key: do not commit or share it.

```mermaid
sequenceDiagram
  participant C as Client
  participant H as Host
  C->>H: Pair from the URI or a typed code
  Note over C,H: Compare the check string
  C->>H: Open a session
  H->>C: Grant, chosen by the peer id
  Note over H: authorize("notes.sync") is true
  C->>H: Send and receive
  C->>H: Later sessions present the kept grant
```

The same pair in Python, Node, Go, Rust, Kotlin, Swift and the browser is in the
[quick starts](docs/usage/quick-start.md). A host and a client can use different languages. A browser
is always the client, and only the Node sample host serves the relay it needs. For a phone paired by
QR code, see the [example Android app](examples/android).

## Repository layout

| Path | Contents |
|---|---|
| `crates/` | Rust workspace (`tendril-core`, `tendril-relay`, `tendril-runtime`, `tendril-cli`, `tendril-ffi`, `tendril-wasm`) |
| `bindings/` | Thin host-language packages (Go, Python, TypeScript, Swift, Kotlin) |
| `spec/` | Normative wire, pairing, grant, and relay specifications plus `vectors/` |
| `examples/` | Runnable host and client quick starts, and an example Android app |
| `deploy/` | Deploy templates for Cloudflare Workers (`Deploy to Cloudflare`), Fly.io, Render, Railway, and Oracle Cloud |
| `docs/` | OKF v0.2 documentation bundle |

## Development

Requires Rust (2024 edition), GNU `make`, [pre-commit](https://pre-commit.com), and [okf](https://github.com/okfcli/okf) for documentation checks.

```bash
make setup    # install git hooks, local scratch dirs, and git-ignored tool shims
make check    # run all lints, format checks, docs validation, and tests
make help     # list all targets
```

## Documentation

The [documentation bundle](docs/index.md) is kept as an OKF v0.2 wiki:

- [Quick starts](docs/usage/quick-start.md): pairing, grants and messages in each language
- [Starter templates](docs/usage/starters.md): 50-line MCP phone approval and expiring-grant CRDT browser sync
- [Seamless pairing defaults](docs/usage/seamless-pairing.md): one signed QR code, optional `exp`, route fallback and updates
- [Revocable share links](docs/usage/share-links.md): temporary or scoped `tendril://share` links without pairing
- [HTTP over a paired session](docs/usage/http.md): serve an HTTP app you already have to a paired device
- [Overview](docs/overview.md): goals, non-goals, and design boundaries
- [Architecture](docs/architecture/index.md): layered trust boundary and module responsibilities
- [Private relay hosting](docs/usage/relay-hosting.md): one-click Cloudflare Workers, PaaS containers, Always Free VMs, and home tunnels
- [Decisions](docs/adr/index.md): architecture decision records
- [Contribution](docs/contribution/index.md): workflow, conventions, and review gates

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). AI coding agents also follow [AGENTS.md](AGENTS.md).

## Security

Tendril has not had a third-party security audit yet.

Report security issues privately. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
