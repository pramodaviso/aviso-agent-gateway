#!/usr/bin/env bash
# Validate every gateway config (scripts/render_gateway_configs.sh) with the pinned
# agentgateway binary (--validate-only).
# Validation fetches the JWKS, so a throwaway issuer serves a test JWKS on a private
# Docker network. Usage: scripts/validate_with_agentgateway.sh [version]
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(grep '^appVersion:' deploy/charts/agent-gateway/Chart.yaml | tr -d '" ' | cut -d: -f2)}"
WORK=$(mktemp -d)
NET="agw-validate-$$"
cleanup() { docker rm -f "$NET-issuer" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

mkdir -p "$WORK/issuer/.well-known" "$WORK/tls"
(unset VIRTUAL_ENV; uv run -q --no-project --with "pyjwt[crypto]" python e2e/keys.py "$WORK" >/dev/null)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=validate" \
  -keyout "$WORK/tls/tls.key" -out "$WORK/tls/tls.crt" 2>/dev/null
cp "$WORK/tls/tls.crt" "$WORK/tls/ca.crt"

scripts/render_gateway_configs.sh "$WORK/configs" >/dev/null
chmod -R a+rX "$WORK"
docker network create "$NET" >/dev/null
docker run -d --name "$NET-issuer" --network "$NET" --network-alias issuer \
  -v "$WORK/issuer:/srv:ro" python:3.12-slim-bookworm \
  python -m http.server 9000 --directory /srv >/dev/null
sleep 2

status=0
for f in $(scripts/render_gateway_configs.sh "$WORK/configs"); do
  case "$f" in /*) src="$f" ;; *) src="$PWD/$f" ;; esac
  if docker run --rm --network "$NET" \
      -e AGW_SESSION_KEY="$(openssl rand -hex 32)" \
      -e AUTH_ISSUER=http://issuer:9000 -e AUTH_JWKS_URL=http://issuer:9000/.well-known/jwks.json \
      -e MCP_RESOURCE_URL=https://agents.example/mcp -e MCP_LEGACY_RESOURCE_URL=https://old.example/mcp \
      -e MCP_SERVER_URL=http://mcp.example/mcp -e GATEWAY_AUTHZ_HOST=authz.example:8443 \
      -e GATEWAY_AUTHZ_TLS_NAME=authz.example \
      -e A2A_RESOURCE_URL=https://agents.example/a2a -e A2A_LEGACY_RESOURCE_URL=https://old.example/a2a \
      -e A2A_SERVER_HOST=a2a.example:80 -e EGRESS_AUDIENCE=https://agents.example/egress \
      -v "$src:/config.yaml:ro" -v "$WORK/tls:/etc/agent-gateway/authz-tls:ro" \
      "cr.agentgateway.dev/agentgateway:$VERSION" --validate-only -f /config.yaml; then
    echo "$f: valid (agentgateway $VERSION)"
  else
    echo "$f: INVALID (agentgateway $VERSION)"; status=1
  fi
done
exit $status
