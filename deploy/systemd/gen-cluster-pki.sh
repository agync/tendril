#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 [--force] <out-dir> <node-id> [node-id...]" >&2
  echo "Generates a private ECDSA P-256 CA and per-node mTLS certs for tendril-relay HA clusters." >&2
  echo "Node IDs must be lowercase ASCII DNS names (for example: node-1 node-2 node-3)." >&2
  echo "Append :IP (for example: node-1:10.0.0.11) to add an IP SAN alongside DNS:<node-id>." >&2
}

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
  shift
fi

if [[ $# -lt 2 ]]; then
  usage
  exit 2
fi

OUT_DIR="$1"
shift

command -v openssl >/dev/null 2>&1 || {
  echo "error: openssl is required" >&2
  exit 1
}

validate_node_id() {
  local id="$1"
  if [[ -z "$id" || ! "$id" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
    echo "error: invalid node-id '$id' (expected lowercase ASCII letters, digits, dots, or hyphens)" >&2
    exit 2
  fi
}

mkdir -p "$OUT_DIR"
umask 077

TMP_DIR="$(mktemp -d "${OUT_DIR}/.pki-tmp.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

CA_KEY="$OUT_DIR/ca.key"
CA_CERT="$OUT_DIR/ca.crt"

if [[ -e "$CA_KEY" || -e "$CA_CERT" ]]; then
  if [[ "$FORCE" -ne 1 ]]; then
    echo "error: $CA_KEY or $CA_CERT already exists (pass --force to overwrite)" >&2
    exit 1
  fi
fi

cat > "$TMP_DIR/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY"
chmod 0600 "$CA_KEY"
openssl req -new -sha256 \
  -key "$CA_KEY" \
  -subj "/CN=tendril-relay-cluster-ca" \
  -out "$TMP_DIR/ca.csr"
openssl x509 -req -sha256 -days 3650 \
  -in "$TMP_DIR/ca.csr" \
  -signkey "$CA_KEY" \
  -extfile "$TMP_DIR/ca.ext" \
  -out "$CA_CERT"
chmod 0644 "$CA_CERT"

for spec in "$@"; do
  if [[ "$spec" == *:* ]]; then
    node_id="${spec%%:*}"
    san_ip="${spec#*:}"
  else
    node_id="$spec"
    san_ip=""
  fi
  validate_node_id "$node_id"

  key_path="$OUT_DIR/${node_id}.key"
  cert_path="$OUT_DIR/${node_id}.crt"
  csr_path="$TMP_DIR/${node_id}.csr"
  ext_path="$TMP_DIR/${node_id}.ext"

  if [[ -e "$key_path" || -e "$cert_path" ]]; then
    if [[ "$FORCE" -ne 1 ]]; then
      echo "error: $key_path or $cert_path already exists (pass --force to overwrite)" >&2
      exit 1
    fi
  fi

  san="DNS:${node_id}"
  if [[ -n "$san_ip" ]]; then
    san="${san},IP:${san_ip}"
  fi

  cat > "$ext_path" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${san}
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

  openssl ecparam -name prime256v1 -genkey -noout -out "$key_path"
  chmod 0600 "$key_path"
  openssl req -new -sha256 \
    -key "$key_path" \
    -subj "/CN=${node_id}" \
    -out "$csr_path"
  openssl x509 -req -sha256 -days 397 \
    -in "$csr_path" \
    -CA "$CA_CERT" \
    -CAkey "$CA_KEY" \
    -CAcreateserial \
    -CAserial "$TMP_DIR/ca.srl" \
    -extfile "$ext_path" \
    -out "$cert_path"
  chmod 0644 "$cert_path"
done

echo "Generated cluster CA and leaf certificates in $OUT_DIR"
