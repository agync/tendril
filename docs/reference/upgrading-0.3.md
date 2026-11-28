---
type: Reference
title: Upgrading to 0.3
description: Breaking changes between 0.2 and 0.3 and what callers need to change.
status: stable
tags: [reference, upgrade, breaking-changes, release]
---

# Upgrading to 0.3

Each item below changes behaviour or a default that a 0.2 caller may depend on.

- **Dialer P2P port mapping off by default.** Outbound P2P dialers (`P2pOptions::for_dialer`, `HintDialerConfig::p2p_port_mapping`, CLI `dial`, `pair`, `enroll`, `group sync`, and `group broadcast`, C ABI `tendril_endpoint_configure_transports_json`, Go `ConfigureTransportsJSON`, Python `configure_transports_json`, Node `configureTransportsJson`, Swift `configureP2p`, and Kotlin `configureP2p`) now default `port_mapping` (`p2p_port_mapping`) to `false` so clients do not send UPnP, NAT-PMP, or PCP lease requests to the local router. Opt in with `P2pOptions::with_port_mapping(true)` (`HintDialerConfig { p2p_port_mapping: true, .. }`), `--p2p-port-mapping`, JSON `{"p2p_port_mapping": true}` (or `"p2pPortMapping": true` in Node), Swift `configureP2p(portMapping: true)`, or Kotlin `configureP2p(portMapping = true)`.
- **Mobile listener P2P port mapping off by default.** P2P listeners on iOS and Android (`P2pOptions::for_listener`, `P2pOptions::for_ephemeral_listener`, `P2pOptions::for_v2_listener`, `tendril_endpoint_serve_p2p`, and `tendril_endpoint_serve_p2p_v2`) now default `port_mapping` to `false`; desktop and server standard listeners keep `true`. Opt in with JSON `{"p2p_port_mapping": true}`, Swift `configureP2p(portMapping: true)`, or Kotlin `configureP2p(portMapping = true)` before serving.
- **Wire v2 connects suppress stored signed and committed v1 routes when v2 routes exist.** Day-2 Wire v2 connects (`tendril dial --wire-v2`, `tendril_session_connect_v2`, `connect_with_options` with `"wire": 2`, and `connect_v2` / `connectV2` across bindings) suppress stored `signed` and `committed` Wire v1 `iroh://<id>` routes (and same-origin `/v1/relay` routes) with `superseded_by_v2_route` whenever an authorized `iroh://v2` (or `/v2/relay`) candidate survives, and `min_wire_version >= 2` groups suppress v1 `iroh://<id>` sibling manifest hints when `iroh://v2` is present. Stored `operator` routes (`tendril route set`, `set_peer_routes` / `setPeerRoutes`) and fresh recovery URIs remain dialable when a host's v2 listener is not running yet.
