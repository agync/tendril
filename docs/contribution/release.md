---
type: Guide
title: CI, releases, and registry publishing
description: Operational guide to path-filtered CI lanes, release-please automation, GitHub Environments, OIDC Trusted Publishing, Cloudflare site verification, and repository lockdown.
status: stable
tags: [contribution, ci, release, supply-chain]
---

# CI, releases, and registry publishing

## Continuous integration (`.github/workflows/ci.yml`)

Every pull request and push to `main` runs the required `gate` check. On pull requests, the `changes` job invokes `scripts/ci-areas.sh` on `ubuntu-slim` to skip language lanes whose transitive inputs were not modified; pushes to `main`, `workflow_dispatch`, and changes to workflow definitions, `Makefile`, or `rust-toolchain.toml` run every lane:

| Job | Runner | Scope |
|---|---|---|
| `hygiene` | `ubuntu-24.04` | Pinned `okf` (`0.5.2`), `actionlint` (`1.7.12`), `pre-commit` hooks, and `zizmor` (`online-audits: false`) |
| `scripts` | `ubuntu-24.04` | Unit tests for the helper scripts, the `gate` check and the [machines of the release workflows](#rented-macs) |
| `rust` | `ubuntu-24.04` | `cargo fmt`, `clippy --all-targets --all-features -D warnings`, `tendril-ffi --no-default-features`, and the Rust and pipe examples |
| `rust-tests` | `ubuntu-24.04` | The workspace tests with the default features and with all features, each in two parts that `scripts/test-shard.py` splits by test program |
| `vectors-go` | `ubuntu-24.04` | `make vectors/check bindings/go` (`github.com/agync/tendril/bindings/go`) |
| `bindings-python` | `ubuntu-24.04` | PyO3 `rustfmt`, `clippy`, and `make bindings/python` |
| `bindings-node` | `ubuntu-24.04` | N-API `rustfmt`, `clippy`, and `make bindings/node` |
| `bindings-web` | `ubuntu-24.04` | `wasm32-unknown-unknown`, pinned `wasm-bindgen` (`0.2.130`), headless Chrome E2E (`make bindings/web`) |
| `bindings-android` | `ubuntu-24.04` | NDK 27 + CMake 3.22.1, `make bindings/jni bindings/android`, Gradle `assembleDebugAndroidTest testDebugUnitTest lint publishReleasePublicationToStagingRepository`, the manifest merge check in `bindings/kotlin/consumer-check`, and the example app (`make examples/android`) |
| `bindings-apple` | [Mac](#rented-macs) | Subpath `bindings/swift` `swift test`, root `Package.swift` remote `dump-package` (zero `unsafeFlags`, plus `release-please--*` PR version/checksum merge gate), root `TENDRIL_LOCAL_FFI=1 swift test` |
| `apple-xcframework` | [Mac](#rented-macs), twice | `scripts/build-xcframework.sh` without caches, on pull requests only when its inputs changed. The first build also runs the SwiftPM `CTendril` link smoke and, on `release-please--*` PRs, compares its SHA-256 with `tendrilXCFrameworkChecksum`. The second uses another `CARGO_TARGET_DIR` |
| `apple-reproducible` | `ubuntu-slim` | Both builds have the same SHA-256 |
| `rust-platforms` | Linux ARM64, [Mac](#rented-macs), Windows | Cross-OS tests (`ubuntu-24.04-arm` and Mac: full workspace; `windows-2022` runs the `tendril-runtime` suite and tests platform-independent `tendril-core` and `tendril-relay`) |
| `site` | `ubuntu-24.04` | Strict `okf validate docs`, `make site PODMAN=/nonexistent`, and Playwright/axe `site/scripts/check.mjs` |
| `container` | `ubuntu-24.04` | Unsigned `buildah` build validation of root `Containerfile` |

`.github/actions/rust-toolchain` installs the toolchain pinned in `rust-toolchain.toml` (`1.97.1`) and strips extra preinstalled runner toolchains so `Swatinem/rust-cache` keys remain deterministic. `.github/actions/wasm-bindgen` installs the pinned `wasm-bindgen-cli` binary (`0.2.130`) with SHA-256 verification for both CI and release builds. `.github/workflows/cache-prune.yml` runs `scripts/prune_caches.py` on a 6-hourly schedule and `workflow_dispatch` to retain only the newest cache generation per job family on `main`.

### Rented Macs

GitHub often has no Mac for hours, so some jobs use a rented one (`avrea-macos-26-8-vcpu`). All Mac jobs name the same Xcode in `DEVELOPER_DIR`.

| Run | Mac |
|---|---|
| CI on `main` and on branches of this repository | Rented |
| CI on a pull request from a fork | GitHub |
| Checksum for the release PR (`apple-release-pr`) | Rented |
| `release.yml` by hand without a tag (a trial) | Rented, or GitHub with `-f github-macs=true` |
| `release.yml` for a tag | GitHub, always |

- **Why a tag never uses one:** every job of a run can upload artifacts, so one bad machine would reach every file that is signed. `check-machines` stops the signing when a build ran elsewhere. The checksum in `Package.swift` comes from the rented Mac and the release file from GitHub's, so each confirms the other.
- **No Mac at GitHub:** GitHub cancels a job that waits too long. Rerun the failed jobs of the release.
- **Switch back:** set the repository variable `CI_RUNNERS` to `github`. It moves every Mac job of all workflows.
- **Mirrors and caches:** rented machines point package managers and compilers at mirrors and shared caches. Jobs that build release files or their checksum run `.github/actions/official-sources`, which drops these settings and fails when one is left. The other CI jobs keep them; lock files still apply.

## Automated releases (`release-please.yml` and `release.yml`)

```mermaid
flowchart LR
  M["Push to main"] --> RP["release-please (env: release-app)"]
  RP -->|"PR created"| AP["apple-release-pr (rented Mac)"]
  AP -->|"apple-checksum"| CM["commit-apple-manifest (env: release-app)"]
  RP -->|"Release PR merged"| TAG["Tag vX.Y.Z + bindings/go/vX.Y.Z"]
  TAG --> PL["plan (verify tag on main)"]
  PL --> B["Unprivileged build jobs (contents: read)"]
  B --> CH["check-machines (all from GitHub)"]
  CH --> S["sign-and-attest (env: release-signing)"]
  S --> GH["publish-gh-release + OCI"]
  S --> REG["publish-maven-gh / maven-central / pypi / crates / npm / npm-node"]
```

1. **Release PRs and tags:** `.github/workflows/release-please.yml` uses the `agync` Release GitHub App (`RELEASE_APP_ID`, `RELEASE_APP_PRIVATE_KEY`) scoped to the `release-app` environment so release tags trigger `release.yml`. It synchronizes versions across `Cargo.toml`, internal workspace dependency specs, `bindings/python/{Cargo.toml,pyproject.toml}`, `bindings/node/{Cargo.toml,package.json}`, `bindings/web/package.json`, `bindings/kotlin/build.gradle.kts`, the [install lines](#version-markers), refreshes Cargo lockfiles on the release PR, and creates the Go submodule tag `bindings/go/vX.Y.Z`. When a release PR is opened or updated (`prs_created == 'true'`), an unprivileged `apple-release-pr` job (`contents: read`) runs `scripts/build-xcframework.sh` to produce a deterministic `TendrilFFI.xcframework-<version>.zip`, verifies its SHA-256 via `swift package compute-checksum`, and uploads the `apple-checksum` artifact; `commit-apple-manifest` (`ubuntu-24.04`, `environment: release-app`) then validates the version and 64-hex checksum, updates `tendrilReleaseVersion` and `tendrilXCFrameworkChecksum` in root `Package.swift` on the PR branch, and commits using the Release App token before merge. To prevent merging a release PR with a stale version or checksum, `ci.yml` always runs the Apple jobs on `release-please--*` PRs and fails closed until `Package.swift` matches `.release-please-manifest.json`, carries a non-zero 64-hex `tendrilXCFrameworkChecksum`, and matches the freshly built XCFramework zip SHA-256 on the PR merge tree (catching stale checksums if dependencies advance on `main`, and turning `gate` green once `commit-apple-manifest` triggers `synchronize`).
2. **Unprivileged builds (zero caches or secrets):** `build-binaries` (`linux-x86_64`, `linux-arm64`, `darwin-arm64`, `windows-x86_64`), `build-node` (`linux-x86_64`, `linux-arm64`, `darwin-arm64`, `windows-x86_64` N-API tarballs), `build-python-wheels` (ABI3 wheels; sdist deferred until crates.io publication), `build-web`, `build-android` (both AAR ABIs, `aarch64-linux-android` and `x86_64-linux-android`), `build-apple`, and `pack-node-npm` (packs the [npm packages](#node-packages-on-npm) from the `build-node` tarballs) run with `contents: read` and zero caches, signing keys, or registry credentials. `build-apple` calls `scripts/build-xcframework.sh` (building `aarch64-apple-darwin`, `aarch64-apple-ios`, and `aarch64-apple-ios-sim` with `--remap-path-prefix` for the checkout and `CARGO_HOME`, `-C debuginfo=0`, `ZERO_AR_DATE=1`, the SDK of the chosen Xcode, macOS 13 and iOS 16 as the oldest systems (`scripts/check_min_os.py` checks every object), `strip -S`, an `Info.plist` rewritten by Python `plistlib` with `AvailableLibraries` sorted by `LibraryIdentifier` because `xcodebuild -create-xcframework` emits that array in a different order on every run, and deterministic Python `zipfile` packing) and fails closed on tagged releases if the rebuilt archive SHA-256 differs from `tendrilXCFrameworkChecksum` in root `Package.swift`.
3. **Signing and provenance (`release-signing`):** `sign-and-attest` runs only for tagged releases (`needs.plan.outputs.tag != ''`; unsigned `workflow_dispatch` dry runs skip the `release-signing` environment and upload only the unprivileged `dist-*` build artifacts). It generates `SHA256SUMS` for every release asset first, and when the repository is public (`!github.event.repository.private`), runs `actions/attest-build-provenance` over the built assets and `SHA256SUMS` before attaching keyless Sigstore Cosign `.sigstore.json` bundles (`cosign sign-blob --yes --bundle`) so provenance attests only the build outputs and checksums rather than signature bundles. `publish-oci` depends on `sign-and-attest` before creating, pushing, signing, and attesting the multi-arch `ghcr.io/agync/tendril-relay` manifests (`vX.Y.Z` and `latest`) so failed releases never move `:latest`.
4. **Package coordinates and publishing:**

| Ecosystem | Coordinate | Publish Trigger / Gate | Environment |
|---|---|---|---|
| crates.io | `tendril-{core,relay,runtime,cli,ffi,wasm}` | `vars.PUBLISH_CRATES == 'true'` + public repo | `crates-io` (OIDC) |
| PyPI | `tendril-sdk` (`import tendril`) | `vars.PUBLISH_PYPI == 'true'` + public repo | `pypi` (OIDC + PEP 740) |
| npm | `@tendril-sdk/web` | `vars.PUBLISH_NPM == 'true'` + public repo | `npm` (OIDC + provenance) |
| npm (Node) | `@tendril-sdk/node` and its [platform packages](#node-packages-on-npm) | `vars.PUBLISH_NPM_NODE == 'true'` + public repo | `npm` (OIDC + provenance) |
| Node.js tarball | `tendril-node-<version>-<platform>.tar.gz` (`@tendril-sdk/node`) | `vX.Y.Z` tag (GitHub Release) | `release-app` / `release-signing` |
| Go | `github.com/agync/tendril/bindings/go` (links `tendril-ffi-<version>-<platform>.tar.gz`) | Submodule tag `bindings/go/vX.Y.Z` | `release-app` |
| Apple (SwiftPM) | Root `Package.swift` + `TendrilFFI.xcframework-<version>.zip` | Release PR updates `Package.swift`; `vX.Y.Z` tag attaches zip to GitHub Release | `release-app` / `release-signing` |
| Android Maven (GitHub Packages) | `dev.agync:tendril-android` | `vars.PUBLISH_MAVEN_GH != 'false'` | Job `packages: write` |
| [Maven Central](#maven-central) | `dev.agync:tendril-android` | `vars.PUBLISH_MAVEN_CENTRAL == 'true'` + public repo, then a person publishes | `maven-central` |
| OCI container | `ghcr.io/agync/tendril-relay` | `vX.Y.Z` tag | `release-signing` |

A registry job that fails marks the run failed and leaves the GitHub Release as it is, because `publish-gh-release` does not depend on any of them. `pack-node-npm` is not a registry job: the release assets include its packages, so a failure there stops the release.

The wheel jobs download maturin themselves and check it against a SHA-256 in `release.yml` before it runs. A new maturin version needs that version and one digest per platform there. The Linux wheels are built in manylinux images pinned by digest there, so a newer image needs its dated tag and both digests updated by hand.

## Before merging a release PR

Run `release.yml` by `workflow_dispatch` on the release PR branch with an empty tag (`gh workflow run release.yml --ref <release PR branch>`). It builds every artifact, including the npm packages with their glibc limit and both Android ABIs, while no tag exists yet. It signs and publishes nothing. Add `-f github-macs=true` to use GitHub's Macs, as the real release does.

## Registry bootstrap for OIDC Trusted Publishing

- **PyPI (`tendril-sdk`):** PyPI supports Pending Publishers before the first upload. Create a Pending Publisher in PyPI account settings bound to owner `agync`, repo `tendril`, workflow `release.yml`, and environment `pypi` before the first release, then set repository variable `PUBLISH_PYPI=true`.
- **crates.io (`tendril-core` .. `tendril-wasm`):** crates.io requires each crate to exist before configuring Trusted Publishing. Leave `PUBLISH_CRATES` unset for `v0.1.0`, check out the `v0.1.0` tag after release creation, perform one manual `cargo publish --workspace --locked` with a short-lived scoped token, revoke that token, attach `agync/tendril` + `release.yml` + environment `crates-io` in crates.io settings for each of the 6 crates, and then set `PUBLISH_CRATES=true` for subsequent tags.
- **npm (`@tendril-sdk/web`):** npm requires the package to exist before configuring Trusted Publishing, and expires unused newly created Trusted Publisher configs after 48 hours. Leave `PUBLISH_NPM` unset for `v0.1.0`, download and Cosign-verify `tendril-sdk-web-0.1.0.tgz` from the `v0.1.0` release, run `npm publish tendril-sdk-web-0.1.0.tgz --access public`, then bind the Trusted Publisher (`agync/tendril`, `release.yml`, environment `npm`, without `registry-url` in `actions/setup-node` so no empty `_authToken` blocks OIDC) right before cutting the next release and set `PUBLISH_NPM=true`. A new Trusted Publisher allows only `npm stage publish` until `npm publish` is selected among its allowed actions, and the workflow uses `npm publish`.
- **GHCR (`ghcr.io/agync/tendril-relay`):** Organization container packages default to Private; switch `tendril-relay` visibility to Public under organization package settings after the first tag push so unauthenticated pulls work.

## Node packages on npm

`@tendril-sdk/node` carries the loader and types. Each prebuilt addon is its own package, listed in the main package's `optionalDependencies` and filtered by `os`, `cpu` and `libc`. `bindings/node/npm/platforms.json` is the list and has to match the `build-node` matrix, which a test checks:

| Package | `build-node` label |
|---|---|
| `@tendril-sdk/node-linux-x64-gnu` | `linux-x86_64` |
| `@tendril-sdk/node-linux-arm64-gnu` | `linux-arm64` |
| `@tendril-sdk/node-darwin-arm64` | `darwin-arm64` |
| `@tendril-sdk/node-win32-x64-msvc` | `windows-x86_64` |

musl and Intel Mac have no package. The Linux addons support glibc 2.34 or later. `--max-glibc 2.34` makes the assembly read the `GLIBC_x.y` version names in each Linux addon and fail on a higher one, and the release packaging job passes it. It is off by default because an addon built on a newer distribution can need more. The released `0.5.0` x64 and arm64 addons both need at most `GLIBC_2.34`.

`bindings/node/scripts/assemble-npm.mjs` turns one directory holding the four `build-node` tarballs into the five package directories. It fails when a tarball is missing or when `Cargo.toml`, `package.json`, a tarball or `--version` disagree on the version. Publish the platform packages before the main package, so that no published main package points at a missing addon. Never publish `bindings/node` itself or a `tendril-node-*.tar.gz` release tarball: either one would put a single platform's addon in the main package.

### Dry run

From a checkout of the release tag, with the signed release assets:

```bash
VERSION=X.Y.Z
gh release download "v${VERSION}" --repo agync/tendril --pattern 'tendril-node-*' --dir dist-node
node bindings/node/scripts/assemble-npm.mjs --tarballs dist-node --out dist-npm --version "${VERSION}" --max-glibc 2.34
for dir in dist-npm/node-* dist-npm/node; do
  npm publish "./${dir}" --access public --dry-run
done
```

Before a release exists, the `dist-node-*` artifacts of a `workflow_dispatch` run with an empty tag work the same way: move their tarballs into one directory and leave out `--version`.

### First npm publish (owner)

The names are `@tendril-sdk/node` and the four platform packages above. The `@tendril-sdk` scope already holds `@tendril-sdk/web`. A Trusted Publisher is set in the settings of an existing package, so the first release that ships these packages is published by hand. In order:

1. Leave `PUBLISH_NPM_NODE` unset and let the release finish.
2. Download the five `tendril-sdk-node*-X.Y.Z.tgz` assets and verify each with `cosign verify-blob` (see below). `pack-node-npm` built them.
3. `npm login`, then publish the four platform tarballs, then the main one, each as `npm publish ./<file>.tgz --access public`.
4. Right before the next release, add a Trusted Publisher to each of the five packages: repository `agync/tendril`, workflow `release.yml`, environment `npm`, with `npm publish` among the allowed actions. A new configuration expires if nothing is published through it within 2 days.
5. Set the repository variable `PUBLISH_NPM_NODE=true`.

**Irreversible:** a published `name@version` can never be used again, even after an unpublish, and unpublishing is limited by npm policy.

`publish-npm-node` first checks with `gh attestation verify` that `release.yml` attested every tarball, then publishes the platform packages before the main package and skips a version that the registry already has, so it can be run again. The `npm` environment is the one `@tendril-sdk/web` uses, restricted to tags `v*.*.*`. A package added to the list later needs the same first publish and Trusted Publisher.

## Maven Central

`publish-maven-central` takes the signed and attested AAR of the release, builds the sources jar, javadoc jar and POM from the tag, signs them, and checks and zips the bundle with `scripts/central_bundle.py`. It uploads the bundle to the Central Portal Publisher API as a `USER_MANAGED` deployment and waits for validation. Nothing is public until a person publishes the deployment.

### First-time setup (owner)

In order:

1. Sign in at `central.sonatype.com`.
2. Add the namespace `dev.agync`. Put the verification key it shows in a DNS TXT record on `agync.dev`, and ask for verification only once the record resolves.
3. Make a signing key without a signing subkey, which Central cannot verify: `gpg --quick-generate-key '<name> <address>' rsa4096 sign 2y`. Publish its public half with `gpg --keyserver keyserver.ubuntu.com --send-keys <fingerprint>`. Keep a backup and a revocation certificate offline.
4. Generate a user token at `central.sonatype.com/usertoken`. It is shown once and has an expiry date.
5. Create the GitHub environment `maven-central`, restricted to tags `v*.*.*`, with the secrets `MAVEN_SIGNING_KEY` (the ASCII-armored private key), `MAVEN_SIGNING_PASSWORD`, `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD`.
6. Set the repository variable `PUBLISH_MAVEN_CENTRAL=true`.

After each release, open the deployment in the Portal and choose Publish, or Drop it.

A rerun of `publish-maven-central` uploads another deployment. Drop the older one first, and do not rerun the job once the version is published.

**Irreversible:** Central never changes or removes a published version. A public key sent to a keyserver stays there.

### Local check

With a release AAR and a throwaway key in `ORG_GRADLE_PROJECT_signingKey`:

```bash
VERSION=X.Y.Z
AAR="$PWD/tendril-android-${VERSION}.aar"
gradle -p bindings/kotlin -PtendrilVersion="$VERSION" -PprebuiltAar="$AAR" \
  publishPrebuiltReleasePublicationToStagingRepository
python3 scripts/central_bundle.py --staging bindings/kotlin/build/staging-repo \
  --version "$VERSION" --aar "$AAR" --out central-bundle.zip
```

Start from an empty `bindings/kotlin/build/staging-repo`.

## Version markers

release-please updates the lines that name the latest release in the READMEs, the quick start, the example files and the site pages. They are listed as `generic` files in `release-please-config.json`. A line is updated if it carries `x-release-please-version` or sits between `x-release-please-start-version` and `x-release-please-end` comments. Only the first version on a line changes. Keep sentences about past releases outside the markers.

## Verifying release signatures and provenance

```bash
# Verify a GitHub Release archive, wheel, AAR, or tarball against its Cosign v3 bundle
cosign verify-blob \
  --bundle tendril-0.1.0-linux-x86_64.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/agync/tendril/\.github/workflows/release\.yml@refs/tags/v0\.1\.0$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  tendril-0.1.0-linux-x86_64.tar.gz

# Verify GitHub SLSA build provenance for a release asset
gh attestation verify tendril-0.1.0-linux-x86_64.tar.gz --repo agync/tendril

# Verify the GHCR OCI manifest signature and SLSA attestation
cosign verify \
  --certificate-identity-regexp '^https://github\.com/agync/tendril/\.github/workflows/release\.yml@refs/tags/v0\.1\.0$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/agync/tendril-relay:v0.1.0

gh attestation verify oci://ghcr.io/agync/tendril-relay:v0.1.0 --owner agync
```

## Public website and docs (`tendril.agync.dev`)

Cloudflare Workers Builds deploys `site/dist` (landing pages, assets, `_headers`, and themed `docs/` rendered at `/docs/`) using `site/wrangler.jsonc`. CI validates the exact same `make site PODMAN=/nonexistent` build path (`site/toolchain.sh` verified against `site/okf-wiki.sha256`) and runs Playwright and axe accessibility checks in the `site` job. See [Website](website.md) for layout, build, and Cloudflare deployment settings.

## Repository lockdown and environment setup

Apply these repository settings with `gh api` (note that branch rulesets and public Cosign / Attestations require `agync/tendril` to be Public):

```bash
# 1. Restrict default token and forbid Actions PR approvals
gh api -X PUT repos/agync/tendril/actions/permissions/workflow \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false

# 2. Enforce selected actions + immutable SHA pinning
gh api -X PUT repos/agync/tendril/actions/permissions \
  -F enabled=true -f allowed_actions=selected -F sha_pinning_required=true

gh api -X PUT repos/agync/tendril/actions/permissions/selected-actions \
  -F github_owned_allowed=true -F verified_allowed=true \
  -f 'patterns_allowed[]=Swatinem/rust-cache@*' \
  -f 'patterns_allowed[]=googleapis/release-please-action@*' \
  -f 'patterns_allowed[]=sigstore/cosign-installer@*' \
  -f 'patterns_allowed[]=rust-lang/crates-io-auth-action@*' \
  -f 'patterns_allowed[]=pypa/gh-action-pypi-publish@*' \
  -f 'patterns_allowed[]=zizmorcore/zizmor-action@*' \
  -f 'patterns_allowed[]=gradle/actions/*' \
  -f 'patterns_allowed[]=redhat-actions/*'
```

Create separate GitHub Environments with strict branch/tag deployment policies:
- `release-app`: restrict to branch `main` and tags `v*.*.*`; store `RELEASE_APP_ID` and `RELEASE_APP_PRIVATE_KEY`.
- `release-signing`, `crates-io`, `pypi`, `npm`, `maven-central`: restrict to tags `v*.*.*` (optionally add required reviewers on publishing environments).
