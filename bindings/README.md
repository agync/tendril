# Language Bindings

Thin host-language wrappers over the single Rust core (`crates/tendril-core`).

## Contract

- Bindings translate types, memory ownership, and errors only.
- Bindings never reimplement the wire protocol, pairing checks, roster state, or grant evaluation.
- Bindings never add language-specific policy checks; behavior must be identical across languages.
- Target languages: Go, Python, TypeScript (Node and Web/WASM), Swift, and Kotlin.
- Every binding must pass the full conformance suite driven from `spec/vectors/`.

## Quick starts

A host and a client in each language, under [`examples/`](../examples), with the walkthrough in
[docs/usage/quick-start.md](../docs/usage/quick-start.md). `make examples/check` runs them.

| Language | README |
|---|---|
| Python | [bindings/python](python/README.md) |
| Node.js | [bindings/node](node/README.md) |
| Go | [bindings/go](go/README.md) |
| Swift | [bindings/swift](swift/README.md) |
| Kotlin | [bindings/kotlin](kotlin/README.md) |
| Browser | [bindings/web](web/README.md) |
