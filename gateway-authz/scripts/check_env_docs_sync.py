#!/usr/bin/env python
"""Every ``Settings`` field is documented in ``.env.example``, and nothing else is.

The same rule mcp-server enforces: fails (exit 1) on a field with no entry (config
read silently) or an entry with no field (a stale doc).

Run: ``uv run python scripts/check_env_docs_sync.py``
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "src"))

from infrastructure.settings import Settings  # noqa: E402

_KEY = re.compile(r"^([A-Z0-9_]+)=", re.MULTILINE)


def main() -> int:
    prefix = Settings.model_config.get("env_prefix", "")
    expected = {f"{prefix}{name}".upper() for name in Settings.model_fields}
    documented = set(_KEY.findall((_ROOT / ".env.example").read_text(encoding="utf-8")))
    missing = sorted(expected - documented)
    orphans = sorted(documented - expected)
    for key in missing:
        print(f"missing from .env.example: {key}")
    for key in orphans:
        print(f"in .env.example but not a setting: {key}")
    if missing or orphans:
        return 1
    print(f".env.example matches Settings ({len(expected)} variables)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
