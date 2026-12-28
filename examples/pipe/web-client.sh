#!/bin/sh
# Client: run curl against the app of the paired host "my-host". Needs ncat.
# usage: web-client.sh HOST:PORT GRANT_FILE CURL_ARGS...
set -eu
state=${TENDRIL_STATE:-./client-state}
endpoint=$1 grant=$2
shift 2

# curl needs a socket. A Unix socket in a new directory of mode 0700 is out of reach of other
# users; a TCP port on 127.0.0.1 would not be.
dir=$(mktemp -d)
bridge=
trap '[ -z "$bridge" ] || kill "$bridge" 2>/dev/null || true; rm -rf "$dir"' EXIT
# dash, the /bin/sh of many systems, skips the EXIT trap when a signal ends the script.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
ncat -lkU "$dir/web.sock" -c "exec tendril --state-dir '$state' pipe --target my-host \
  --endpoint '$endpoint' --grant '@$grant' web" &
bridge=$!
until [ -S "$dir/web.sock" ]; do
  kill -0 "$bridge" # fails the script when ncat did not start
  sleep 0.1
done

curl --unix-socket "$dir/web.sock" "$@"
