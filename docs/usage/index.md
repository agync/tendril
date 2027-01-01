# Usage

Guides for pairing and reconnecting with default routes, operating Tendril endpoints, deploying a stateless relay, and driving conformance tests:

- [Quick starts](quick-start.md) - Both halves of a paired session in Python, Node, Go, Rust, Kotlin, Swift and the browser: pairing by QR or typed code, the grant hand-over, send and receive.
- [Starter templates](starters.md) - Two copy-paste 50-line templates: MCP/local-agent phone approval over QR and zero-account CRDT browser sync with an expiring grant.
- [HTTP over a paired session](http.md) - Serve an existing HTTP app to a paired device: `serve --expose` with `pipe`, or an HTTP library over a byte stream in Go, Node and Kotlin.
- [Reference CLI, relay deployment, and conformance peer](cli-demo.md) - Walkthrough of `tendril` pair/confirm/mint/dial/revoke and `route` workflows, running `tendril-relay`, and using `tendril-conformance-peer` over JSON stdio.
- [Private relay hosting and deployment](relay-hosting.md) - Single-entry guide for developers and app end users covering one-click Cloudflare Workers, PaaS containers, Oracle Cloud Always Free, home tunnels, and typed-code meeting tickets.
- [Seamless pairing defaults](seamless-pairing.md) - One signed QR code, automatic LAN, overlay and relay fallback, route policies, signed route updates, relay credential origins, endpoint-free connect, typed-code pairing, and recovery by a fresh QR.
- [Layering CRDT, sync, and group engines](layering-sync-engines.md) - Run transport-agnostic sync and group-encryption libraries such as p2panda, Automerge, or Yjs over Tendril sessions without duplicating network stacks or exceeding frame ceilings.
- [Revocable share links](share-links.md) - Create, share, dial, and withdraw temporary or scoped `tendril://share` links (`any`, `claim`, `device`, `anchor`) via CLI and browser without pairing or permanent device revocation.
