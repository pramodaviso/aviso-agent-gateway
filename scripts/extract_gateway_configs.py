"""Write each agent-gateway pool's rendered config.yaml out of `helm template` output.

The egress pool's config is a Helm template, so CI validates what Helm renders:
    helm template ... > rendered.yaml
    uv run --with pyyaml python scripts/extract_gateway_configs.py rendered.yaml out/
    uv run --with jsonschema --with pyyaml python scripts/validate_gateway_config.py \\
        --schema config.json out/*.yaml
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


def main() -> int:
    manifest, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for doc in yaml.safe_load_all(manifest.read_text(encoding="utf-8")):
        if not doc or doc.get("kind") != "ConfigMap":
            continue
        name = doc["metadata"]["name"]
        config = (doc.get("data") or {}).get("config.yaml")
        if name.startswith("agent-gateway-") and config:
            (out / f"{name.removeprefix('agent-gateway-')}.yaml").write_text(config)
            written += 1
    print(f"wrote {written} gateway config(s) to {out}")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
