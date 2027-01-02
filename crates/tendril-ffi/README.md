# tendril-ffi

C ABI over [Tendril](https://tendril.agync.dev), used by the Go, Swift and Kotlin bindings. Events
are polled. The one callback is the optional external signer.

The header is `include/tendril.h`. Release archives named
`tendril-ffi-<version>-<platform>.tar.gz` on
[GitHub Releases](https://github.com/agync/tendril/releases) hold the header and the shared library.
Verify an archive before you unpack it:

<!-- x-release-please-start-version -->
```bash
gh attestation verify tendril-ffi-0.10.0-<platform>.tar.gz --repo agync/tendril \
  --signer-workflow agync/tendril/.github/workflows/release.yml --source-ref refs/tags/v0.10.0
# or, with tendril-ffi-0.10.0-<platform>.tar.gz.sigstore.json from the same release
cosign verify-blob --bundle tendril-ffi-0.10.0-<platform>.tar.gz.sigstore.json \
  --certificate-identity https://github.com/agync/tendril/.github/workflows/release.yml@refs/tags/v0.10.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  tendril-ffi-0.10.0-<platform>.tar.gz
```
<!-- x-release-please-end -->

```bash
cargo build -p tendril-ffi --release
```

Ownership and error rules: [FFI ABI and cross-language bindings](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md).
For runnable host and client programs, see the [quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

License: Apache-2.0
