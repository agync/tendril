#!/bin/sh
# Host: let one paired device reach the app on a loopback port, under the name "web".
# usage: web-host.sh CLIENT_DEVICE_ID
set -eu
state=${TENDRIL_STATE:-./host-state}
# Prints a grant of one day as JSON: send it to that device.
tendril --state-dir "$state" mint "$1" --cap pipe.open:web --ttl-secs 86400
exec tendril --state-dir "$state" serve --listen "${TENDRIL_LISTEN:-0.0.0.0:7000}" \
  --expose "web=${APP:-127.0.0.1:3000}"
