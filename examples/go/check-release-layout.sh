#!/bin/sh
# Builds the quick start the way a module consumer does: no workspace beside the Go
# module, and the native library taken from an archive with the release layout.
# Uses the locally built library. Run from the repository root.
set -eu

work="$PWD/target/examples-go-release"
rm -rf "$work"
mkdir -p "$work/module/go" "$work/stage"
cp bindings/go/*.go bindings/go/go.mod "$work/module/go/"
cp -R examples/go "$work/app"
cp target/debug/libtendril_ffi.so crates/tendril-ffi/include/tendril.h "$work/stage/"
tar -czf "$work/ffi.tar.gz" -C "$work/stage" .

digest=$(sha256sum "$work/ffi.tar.gz")
eval "$(TENDRIL_SHA256=${digest%% *} sh examples/go/fetch-ffi.sh "$work/ffi" "$work/ffi.tar.gz")"
(
  cd "$work/app"
  go mod edit -replace "github.com/agync/tendril/bindings/go=$work/module/go"
  go build -o "$work/bin/" ./host ./client
)
python3 examples/run-pair.py uri "$work/bin/host" -- "$work/bin/client"
rm -rf "$work"
