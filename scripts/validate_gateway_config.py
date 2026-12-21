"""Validate the agentgateway config files against the pinned release's JSON schema.

    uv run --with jsonschema --with pyyaml python scripts/validate_gateway_config.py \
        --schema path/to/config.json deploy/charts/agent-gateway/files/*.yaml

The schema is agentgateway's ``schema/config.json`` at the tag in
``deploy/charts/agent-gateway/Chart.yaml`` (appVersion). CI downloads it from that tag.
``${VAR}`` references are filled with placeholders first, as agentgateway expands them
from the environment when it reads the file.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import jsonschema
import yaml

_VAR = re.compile(r"\$\{([A-Z0-9_]+)\}")
_PLACEHOLDERS = {
    "MCP_SERVER_URL": "http://aviso-mcp-service.svc/mcp",
    "A2A_SERVER_HOST": "a2a-server.svc:80",
    "GATEWAY_AUTHZ_HOST": "gateway-authz.svc:8443",
}


def _expand(text: str) -> str:
    return _VAR.sub(lambda m: _PLACEHOLDERS.get(m.group(1), f"https://placeholder/{m.group(1)}"), text)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema", required=True)
    parser.add_argument("configs", nargs="+")
    args = parser.parse_args()
    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    failed = False
    for name in args.configs:
        text = Path(name).read_text(encoding="utf-8")
        # agentgateway expands environment references even inside comments, so a
        # dollar-brace in a comment stops it at startup.
        for number, line in enumerate(text.splitlines(), 1):
            if "#" in line and "${" in line.split("#", 1)[1]:
                print(f"{name}:{number}: environment reference inside a comment")
                failed = True
        document = yaml.safe_load(_expand(text))
        errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
        for error in errors:
            path = "/".join(str(p) for p in error.absolute_path)
            print(f"{name}: {path}: {error.message[:300]}")
        failed = failed or bool(errors)
        if not errors:
            print(f"{name}: valid")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
