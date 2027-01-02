#!/bin/sh
# Downloads the tendril-ffi release archive for this machine, verifies it, unpacks
# the library and header, and prints the cgo flags.
#
#   eval "$(sh fetch-ffi.sh DIR)"                  # download the release
#   eval "$(sh fetch-ffi.sh DIR ARCHIVE.tar.gz)"   # use a local archive
#
# Nothing is unpacked unless the archive passes one of these, tried in this order:
#   TENDRIL_SHA256=<hex>  the SHA-256 you expect, pinned by you
#   cosign                the archive's .sigstore.json bundle, signed by the release workflow
#   gh                    the build provenance attestation (needs `gh auth login`)
# The release also has a SHA256SUMS file. It is not used: whoever can replace the
# archive can replace it too.
set -eu

version="${TENDRIL_VERSION:-0.10.0}" # x-release-please-version
dir="${1:?usage: fetch-ffi.sh DIR [ARCHIVE]}"
source="${2:-}"
repo=agync/tendril
workflow="$repo/.github/workflows/release.yml"
work=

# On failure print `false`, so that `eval "$(...)"` fails too.
finish() {
  status=$?
  if [ -n "$work" ]; then rm -rf "$work"; fi
  if [ "$status" -ne 0 ]; then echo false; fi
}
trap finish EXIT

fail() {
  echo "fetch-ffi.sh: $*" >&2
  exit 1
}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) label=linux-x86_64 library=libtendril_ffi.so ;;
  Linux-aarch64) label=linux-arm64 library=libtendril_ffi.so ;;
  Darwin-arm64) label=darwin-arm64 library=libtendril_ffi.dylib ;;
  *) fail "no release archive for $(uname -s) $(uname -m)" ;;
esac

name="tendril-ffi-$version-$label.tar.gz"
url="https://github.com/$repo/releases/download/v$version/$name"

mkdir -p -- "$dir"
dir=$(CDPATH='' cd -- "$dir" && pwd)
# The path goes into quoted `export` lines and into cgo flags, which split on spaces and commas.
case "$dir" in
  *[!A-Za-z0-9._/+@-]*) fail "unsafe characters in $dir: use letters, digits and . _ / + @ -" ;;
esac
work=$(mktemp -d "$dir/.fetch.XXXXXX")
if [ -n "$source" ]; then
  cp "$source" "$work/$name"
else
  curl -fsSL -o "$work/$name" "$url"
fi

if [ -n "${TENDRIL_SHA256:-}" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$work/$name")
  else
    actual=$(shasum -a 256 "$work/$name")
  fi
  [ "${actual%% *}" = "$TENDRIL_SHA256" ] || fail "SHA-256 of $name is not TENDRIL_SHA256"
elif command -v cosign >/dev/null 2>&1; then
  if [ -n "$source" ]; then
    cp "$source.sigstore.json" "$work/$name.sigstore.json"
  else
    curl -fsSL -o "$work/$name.sigstore.json" "$url.sigstore.json"
  fi
  cosign verify-blob \
    --bundle "$work/$name.sigstore.json" \
    --certificate-identity "https://github.com/$workflow@refs/tags/v$version" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/$name" >&2 || fail "cosign rejected $name"
elif command -v gh >/dev/null 2>&1; then
  gh attestation verify "$work/$name" \
    --repo "$repo" \
    --signer-workflow "$workflow" \
    --source-ref "refs/tags/v$version" >&2 || fail "gh could not verify $name"
else
  fail "cannot verify $name: install cosign or gh, or set TENDRIL_SHA256"
fi

mv "$work/$name" "$dir/$name"
tar -xzf "$dir/$name" -C "$dir" "./$library" ./tendril.h
if [ "$label" = darwin-arm64 ]; then
  install_name_tool -id "@rpath/$library" "$dir/$library"
fi

printf "export CGO_CFLAGS='-I%s'\n" "$dir"
printf "export CGO_LDFLAGS='-L%s -Wl,-rpath,%s'\n" "$dir" "$dir"
