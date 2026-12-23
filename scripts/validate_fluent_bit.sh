#!/usr/bin/env bash
# Check the fluent-bit sidecar configs (logs to Splunk) with the pinned fluent-bit image's
# own --dry-run, as rendered from the dev values. Needs helm, uv and Docker.
#   scripts/validate_fluent_bit.sh
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
helm template agw deploy/charts/agent-gateway -f deploy/helm-values/dev.yaml \
  -f scripts/ci-egress-values.yaml > "$WORK/rendered.yaml"
IMAGE=$( (unset VIRTUAL_ENV; uv run -q --no-project --with pyyaml python - "$WORK" <<'PY'
import sys
from pathlib import Path

import yaml

work = Path(sys.argv[1])
image = None
for doc in yaml.safe_load_all((work / "rendered.yaml").read_text()):
    if not doc:
        continue
    if doc["kind"] == "ConfigMap" and doc["metadata"]["name"] == "agent-gateway-fluent-bit":
        for name, text in doc["data"].items():
            (work / name).write_text(text)
    if doc["kind"] == "Deployment":
        for container in doc["spec"]["template"]["spec"]["containers"]:
            if container["name"] == "fluent-bit":
                image = container["image"]
if image is None:
    sys.exit("no fluent-bit sidecar rendered")
print(image)
PY
) )
chmod -R a+rX "$WORK"
status=0
for config in gateway-authz.yaml agentgateway.yaml; do
  if docker run --rm -e SPLUNK_HEC_TOKEN=dry-run -e POD_NAME=dry-run \
      -v "$WORK:/fluent-bit/etc:ro" "$IMAGE" -c "/fluent-bit/etc/$config" --dry-run; then
    echo "$config: valid"
  else
    echo "$config: INVALID"; status=1
  fi
done
exit $status
