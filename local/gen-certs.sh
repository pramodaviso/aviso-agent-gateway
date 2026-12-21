#!/usr/bin/env bash
# Local-only certificates for the agentgateway -> gateway-authz mTLS hop.
# Writes local/certs/ (git-ignored), or the directory given as $1. Deployed environments
# use cluster-issued certs.
set -euo pipefail
OUT="${1:-$(dirname "$0")/certs}"
mkdir -p "$OUT/authz-server" "$OUT/authz-client"
cd "$OUT"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=agent-gateway-local-ca" \
  -keyout ca.key -out ca.crt 2>/dev/null
issue() {  # name cn san
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1/tls.key" -out "$1/tls.csr" 2>/dev/null
  printf "subjectAltName=%s\n" "$3" > "$1/ext.cnf"
  openssl x509 -req -in "$1/tls.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile "$1/ext.cnf" -out "$1/tls.crt" 2>/dev/null
  cp ca.crt "$1/ca.crt"
  rm "$1/tls.csr" "$1/ext.cnf"
}
issue authz-server gateway-authz "DNS:gateway-authz"
issue authz-client agent-gateway "DNS:agent-gateway"
chmod 644 */tls.key  # read by non-root container users; local only
echo "certs written to $OUT"
