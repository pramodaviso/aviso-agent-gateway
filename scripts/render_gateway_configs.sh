#!/usr/bin/env bash
# Every agentgateway config: the static files, plus the pools rendered by Helm with the
# dev values and scripts/ci-egress-values.yaml. Prints the paths. Needs helm and uv.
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
# As deployed: with log shipping on (dev values), agentgateway's config gains the OTLP
# access-log export, so the rendered mcp pool is checked too.
echo "$OUT/rendered/mcp.yaml"
echo "$OUT/rendered/egress.yaml"
