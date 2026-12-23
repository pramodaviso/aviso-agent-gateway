"""Where gateway-authz reads tenant MCP policy.

Deployed: mcp-server's internal tenant API, ``GET /internal/tenants/{tenant}/mcp-policy``,
the same document mcp-server enforces, so the report-only comparison compares rules, not
data. gateway-authz never reads tenant databases itself. At M3 the registry's catalog
API replaces this source (step 3.2).

Answers are cached per tenant for a short time. A failed read is not cached and is not
answered from an older copy: the request is denied (fail closed).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

import httpx
from pydantic import ValidationError

from domain.policy import TenantPolicy
from domain.ports import TenantPolicyUnavailableError

__all__ = ["CachedTenantPolicySource", "FileTenantPolicySource", "McpServerTenantPolicySource"]

_logger = logging.getLogger(__name__)
# A registry tenant name, as mcp-server's internal API accepts it.
_TENANT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")


class _TokenProvider(Protocol):
    async def token(self) -> str: ...

    def invalidate(self) -> None: ...


class _Source(Protocol):
    async def load(self, tenant: str) -> TenantPolicy | None: ...


class McpServerTenantPolicySource:
    def __init__(self, *, base_url: str, http: httpx.AsyncClient, tokens: _TokenProvider) -> None:
        self._base_url = base_url.rstrip("/")
        self._http = http
        self._tokens = tokens

    async def load(self, tenant: str) -> TenantPolicy | None:
        if not _TENANT_NAME.fullmatch(tenant):
            return None
        response = await self._get(tenant)
        if response.status_code == 401:
            # The service token may have been revoked or rotated: one fresh try.
            self._tokens.invalidate()
            response = await self._get(tenant)
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            _logger.error(
                "tenant policy read failed",
                extra={"tenant": tenant, "status": response.status_code},
            )
            raise TenantPolicyUnavailableError(f"mcp-server answered {response.status_code}")
        try:
            document = response.json().get("policy")
        except (ValueError, AttributeError) as exc:
            raise TenantPolicyUnavailableError("mcp-server answered without JSON") from exc
        if document is None:
            return None
        return _parse(tenant, document)

    async def _get(self, tenant: str) -> httpx.Response:
        try:
            token = await self._tokens.token()
        except Exception as exc:
            raise TenantPolicyUnavailableError("no service token") from exc
        try:
            return await self._http.get(
                f"{self._base_url}/internal/tenants/{tenant}/mcp-policy",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise TenantPolicyUnavailableError(type(exc).__name__) from exc


class FileTenantPolicySource:
    """``{"policies": {"<tenant>": {...}}}`` from a file. Local development and tests."""

    def __init__(self, path: str) -> None:
        self._path = Path(path)

    async def load(self, tenant: str) -> TenantPolicy | None:
        try:
            catalog = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TenantPolicyUnavailableError("policy file unreadable") from exc
        document = (catalog.get("policies") or {}).get(tenant)
        if document is None:
            return None
        return _parse(tenant, document)


class CachedTenantPolicySource:
    """Caches each tenant's answer, including "no policy", for ``ttl_seconds``.

    One read per tenant at a time: concurrent requests for a tenant whose entry expired
    wait for the same read instead of each calling mcp-server. A failed read is
    remembered for ``failure_seconds``, so during an outage the requests queued behind
    it are refused at once instead of retrying one after another; a failure is never
    served as a policy.
    """

    def __init__(
        self,
        inner: _Source,
        *,
        ttl_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = 10_000,
        failure_seconds: float = 1.0,
    ) -> None:
        self._inner = inner
        self._ttl = ttl_seconds
        self._clock = clock
        self._max_entries = max_entries
        self._failure_seconds = failure_seconds
        self._entries: dict[str, tuple[float, TenantPolicy | None]] = {}
        self._failed_until: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def load(self, tenant: str) -> TenantPolicy | None:
        cached = self._fresh(tenant)
        if cached is not None:
            return cached[1]
        self._raise_if_recently_failed(tenant)
        lock = self._locks.setdefault(tenant, asyncio.Lock())
        async with lock:
            cached = self._fresh(tenant)
            if cached is not None:
                return cached[1]
            self._raise_if_recently_failed(tenant)
            try:
                policy = await self._inner.load(tenant)
            except TenantPolicyUnavailableError:
                if self._failure_seconds > 0:
                    if len(self._failed_until) >= self._max_entries:
                        self._failed_until.clear()
                    self._failed_until[tenant] = self._clock() + self._failure_seconds
                raise
            self._failed_until.pop(tenant, None)
            if self._ttl > 0:
                if len(self._entries) >= self._max_entries:
                    self._entries.clear()
                self._entries[tenant] = (self._clock() + self._ttl, policy)
            return policy

    def _raise_if_recently_failed(self, tenant: str) -> None:
        until = self._failed_until.get(tenant)
        if until is not None and until > self._clock():
            raise TenantPolicyUnavailableError("tenant policy read failed moments ago")

    def _fresh(self, tenant: str) -> tuple[float, TenantPolicy | None] | None:
        entry = self._entries.get(tenant)
        if entry is None or entry[0] <= self._clock():
            return None
        return entry


def _parse(tenant: str, document: object) -> TenantPolicy:
    # mcp-server's GET strips only _id; its own reader (policy_from_document) drops every
    # key starting with "_" (bookkeeping such as _updated_at). Read it the same way, so a
    # bookkeeping field never makes a tenant's policy unreadable.
    if isinstance(document, dict):
        document = {k: v for k, v in document.items() if not str(k).startswith("_")}
    try:
        return TenantPolicy.model_validate(document)
    except ValidationError as exc:
        _logger.error(
            "tenant policy does not validate",
            extra={"tenant": tenant, "errors": exc.error_count()},
        )
        raise TenantPolicyUnavailableError("tenant policy does not validate") from exc
