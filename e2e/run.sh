#!/usr/bin/env bash
# End-to-end test of the Agent Gateway. Needs Docker. Leaves nothing running.
#   e2e/run.sh            enforce suite, then report-mode suite
set -euo pipefail
cd "$(dirname "$0")"
unset VIRTUAL_ENV
STATE=state
rm -rf "$STATE" && mkdir -p "$STATE/switches"
PY="uv run -q --no-project --with pyjwt[crypto] --with httpx --with pytest"
$PY python keys.py "$STATE"
../local/gen-certs.sh "$STATE/certs" >/dev/null
chmod 755 "$STATE/certs" "$STATE/certs"/*
echo '{}' > "$STATE/switches/kill-switches.json"
export AGW_SESSION_KEY=$(openssl rand -hex 32)

cleanup() { docker compose down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_ready() {
  for _ in $(seq 1 60); do
    if curl -fs localhost:15021/healthz/ready >/dev/null && curl -fs localhost:19100/ready >/dev/null; then return 0; fi
    sleep 1
  done
  docker compose logs --tail 60; return 1
}

echo "== enforce mode"
GATEWAY_AUTHZ_MODE=enforce docker compose up -d --build --quiet-pull 2>&1 | tail -2
wait_ready
E2E_MODE=enforce $PY pytest -q -p no:cacheprovider test_e2e.py -m "not report"

echo "== report mode"
GATEWAY_AUTHZ_MODE=report docker compose up -d --no-deps --force-recreate gateway-authz 2>&1 | tail -1
wait_ready
E2E_MODE=report $PY pytest -q -p no:cacheprovider test_e2e.py -m report
