---
type: Log Entry
title: "Gate OCI manifest publish and clean up release workflows"
description: "Gate OCI manifest publish and clean up release workflows"
tags: [log, update]
kind: Update
status: stable
---

Gate OCI manifest publish and clean up release workflows

Gate `publish-oci` on `sign-and-attest` in `.github/workflows/release.yml` so failed releases never push or sign multi-arch `vX.Y.Z` or `latest` manifests in GHCR. Remove the `npm_only` rescue path and redundant `plan.outputs.build` output now that failed publish jobs can be retried natively, and extract the pinned `wasm-bindgen-cli` installer into `.github/actions/wasm-bindgen` shared by `ci.yml` and `release.yml`.

Updated [CI, releases, and registry publishing](../../contribution/release.md).
