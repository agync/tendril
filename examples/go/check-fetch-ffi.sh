#!/bin/sh
# fetch-ffi.sh must not unpack an archive it cannot verify, or into a directory whose
# name would break its output. Offline. Run from the repository root.
set -eu

script="$PWD/examples/go/fetch-ffi.sh"
work="$PWD/target/examples-go-fetch"
rm -rf "$work"
mkdir -p "$work/stage" "$work/tools" "$work/rejecting"
echo planted >"$work/stage/libtendril_ffi.so"
echo planted >"$work/stage/libtendril_ffi.dylib"
echo planted >"$work/stage/tendril.h"
tar -czf "$work/wrong.tar.gz" -C "$work/stage" .
echo '{}' >"$work/wrong.tar.gz.sigstore.json"

# A PATH with what the script needs and neither cosign nor gh.
for tool in uname mkdir mktemp cp mv rm tar gzip sha256sum shasum; do
  path=$(command -v "$tool") && ln -s "$path" "$work/tools/$tool"
done
for tool in cosign gh; do
  printf '#!/bin/sh\nexit 1\n' >"$work/rejecting/$tool"
  chmod +x "$work/rejecting/$tool"
done

# refused NAME MESSAGE [VAR=VALUE]...: the script fails with MESSAGE and unpacks nothing.
refused() {
  name=$1 message=$2
  shift 2
  if env "$@" /bin/sh "$script" "$work/$name" "$work/wrong.tar.gz" >"$work/out" 2>"$work/err"; then
    echo "check-fetch-ffi: $name: accepted a wrong archive" >&2
    exit 1
  fi
  grep -q "$message" "$work/err" || { cat "$work/err" >&2; exit 1; }
  [ "$(cat "$work/out")" = false ] || { echo "check-fetch-ffi: $name: eval would succeed" >&2; exit 1; }
  if [ -n "$(ls -A "$work/$name" 2>/dev/null)" ]; then
    echo "check-fetch-ffi: $name: left files behind" >&2
    exit 1
  fi
}

refused wrong-digest 'is not TENDRIL_SHA256' TENDRIL_SHA256=0000
refused no-tool 'cannot verify' PATH="$work/tools"
refused cosign-rejects 'cosign rejected' PATH="$work/rejecting:$work/tools"
rm "$work/rejecting/cosign"
refused gh-rejects 'gh could not verify' PATH="$work/rejecting:$work/tools"
# A directory that cannot go into the cgo flags or an `eval` is refused, even for a good archive.
digest=$(sha256sum "$work/wrong.tar.gz" 2>/dev/null || shasum -a 256 "$work/wrong.tar.gz")
refused "with space" 'unsafe characters' TENDRIL_SHA256="${digest%% *}"
refused "quote'mark" 'unsafe characters' TENDRIL_SHA256="${digest%% *}"
echo "check-fetch-ffi: 4 wrong archives and 2 unsafe directories refused"
rm -rf "$work"
