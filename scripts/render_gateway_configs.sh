#!/usr/bin/env bash
# Every agentgateway config as deployed: the static files, plus the egress pool rendered
# by Helm with scripts/ci-egress-values.yaml. Prints the paths. Needs helm and uv.
#   scripts/render_gateway_configs.sh <out dir>
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$1"
mkdir -p "$OUT"
helm template agw deploy/charts/agent-gateway -f deploy/helm-values/dev.yaml \
  -f scripts/ci-egress-values.yaml > "$OUT/rendered.yaml"
(unset VIRTUAL_ENV; uv run -q --no-project --with pyyaml \
  python scripts/extract_gateway_configs.py "$OUT/rendered.yaml" "$OUT/rendered" >/dev/null)
for f in deploy/charts/agent-gateway/files/*.yaml; do
  case "$f" in */egress.yaml) ;; *) echo "$f" ;; esac
done
echo "$OUT/rendered/egress.yaml"
