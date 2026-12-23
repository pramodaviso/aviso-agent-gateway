"""Egress targets from a reviewed JSON file (a ConfigMap rendered from Helm values).

The registry (step 1.43) replaces this file; ``EgressTargetSource`` is the seam. The
same values render agentgateway's egress routes, so a target gateway-authz does not
know has no route either, and a route without a target here is refused.

SSRF guard at load: a deployed target must be https on a public DNS name. IP literals,
localhost and internal names are refused; the egress NetworkPolicy also blocks private
ranges. Any invalid entry makes the whole file invalid: egress is refused, not guessed.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import TypeAdapter, ValidationError

from domain.egress import EgressTarget
from domain.ports import EgressTargetUnavailableError

__all__ = ["FileEgressTargetSource", "NoEgressTargets", "check_target_url"]

_TARGETS = TypeAdapter(list[EgressTarget])
_INTERNAL_SUFFIXES = (".local", ".internal", ".cluster.local", ".svc", ".localhost")


def check_target_url(url: str, *, allow_internal: bool) -> None:
    """Raise ValueError unless ``url`` is a public https MCP endpoint."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host or parts.username or parts.password or parts.fragment:
        raise ValueError("target url must be an absolute URL without credentials")
    if allow_internal:
        return
    if parts.scheme != "https":
        raise ValueError("target url must be https")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("target url must use a DNS name, not an IP address")
    if host == "localhost" or "." not in host or host.endswith(_INTERNAL_SUFFIXES):
        raise ValueError("target url must be a public host")


class FileEgressTargetSource:
    def __init__(self, path: str, *, allow_internal: bool = False) -> None:
        self._targets: dict[str, EgressTarget] | None = None
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
            targets = _TARGETS.validate_python(raw)
            for target in targets:
                check_target_url(target.url, allow_internal=allow_internal)
        except (OSError, ValueError, ValidationError):
            return
        ids = [t.id for t in targets]
        if len(ids) != len(set(ids)):
            return
        self._targets = {t.id: t for t in targets}

    def ready(self) -> bool:
        return self._targets is not None

    def get(self, target_id: str) -> EgressTarget | None:
        if self._targets is None:
            raise EgressTargetUnavailableError("egress targets file is invalid")
        return self._targets.get(target_id)


class NoEgressTargets:
    def ready(self) -> bool:
        return True

    def get(self, target_id: str) -> EgressTarget | None:
        return None
