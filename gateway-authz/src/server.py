"""Composition root and entry point for gateway-authz.

The only place concrete adapters are chosen and wired into the use case.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from collections.abc import Callable
from contextlib import AsyncExitStack
from pathlib import Path

import httpx
import uvicorn
from prometheus_client import CollectorRegistry

from application.authorize import Authorizer
from domain.ports import TenantPolicySource
from infrastructure.audit import FanOutAuditSink, JsonLogAuditSink, MetricsAuditSink
from infrastructure.jwt_verifier import JwksTokenVerifier
from infrastructure.kill_switch import FileKillSwitchSource, NoKillSwitches
from infrastructure.service_token import PrivateKeyJwtTokenProvider
from infrastructure.settings import Settings
from infrastructure.tenant_policy import (
    CachedTenantPolicySource,
    FileTenantPolicySource,
    McpServerTenantPolicySource,
)
from presentation.app import build_authz_app, build_ops_app

__all__ = ["main", "serve"]


async def serve(settings: Settings) -> None:
    logging.basicConfig(level=settings.log_level.upper())
    registry = CollectorRegistry()
    async with AsyncExitStack() as stack:
        http = await stack.enter_async_context(
            httpx.AsyncClient(timeout=settings.policy_timeout_seconds, follow_redirects=False)
        )
        verifier = JwksTokenVerifier(
            jwks_url=settings.jwks_url,
            issuer=settings.auth_issuer,
            audiences=settings.audiences,
            algorithms=settings.algorithms,
            leeway_seconds=settings.token_leeway_seconds,
        )
        switches = (
            FileKillSwitchSource(settings.kill_switch_file)
            if settings.kill_switch_file
            else NoKillSwitches()
        )
        authorizer = Authorizer(
            verifier=verifier,
            policies=_policy_source(settings, http),
            switches=switches,
            audit=FanOutAuditSink([JsonLogAuditSink(), MetricsAuditSink(registry)]),
            mode=settings.mode,
        )
        ready_checks: dict[str, Callable[[], bool]] = {
            "jwks": verifier.ready,
            "kill_switches": switches.ready,
        }
        authz = uvicorn.Server(_authz_config(settings, authorizer))
        ops = uvicorn.Server(
            uvicorn.Config(
                build_ops_app(registry, ready_checks),
                host=settings.host,
                port=settings.ops_port,
                log_level="warning",
                access_log=False,
            )
        )
        await asyncio.gather(authz.serve(), ops.serve())


def _policy_source(settings: Settings, http: httpx.AsyncClient) -> TenantPolicySource:
    inner: McpServerTenantPolicySource | FileTenantPolicySource
    if settings.policy_source == "file":
        inner = FileTenantPolicySource(settings.policy_file)
    else:
        tokens = PrivateKeyJwtTokenProvider(
            token_url=settings.token_url,
            client_id=settings.client_id,
            private_key_pem=Path(settings.client_key_file).read_text(encoding="utf-8"),
            key_id=settings.client_key_id,
            scope=settings.token_scope,
            http=http,
        )
        inner = McpServerTenantPolicySource(
            base_url=settings.mcp_server_internal_url, http=http, tokens=tokens
        )
    return CachedTenantPolicySource(inner, ttl_seconds=settings.policy_cache_seconds)


def _authz_config(settings: Settings, authorizer: Authorizer) -> uvicorn.Config:
    tls: dict[str, object] = {}
    if settings.tls_enabled:
        tls = {
            "ssl_certfile": settings.tls_cert_file,
            "ssl_keyfile": settings.tls_key_file,
            "ssl_ca_certs": settings.tls_client_ca_file,
            # mTLS: a caller without a certificate from this CA cannot connect.
            "ssl_cert_reqs": ssl.CERT_REQUIRED,
        }
    return uvicorn.Config(
        build_authz_app(authorizer),
        host=settings.host,
        port=settings.port,
        log_level="warning",
        access_log=False,
        **tls,  # type: ignore[arg-type]
    )


def main() -> None:  # pragma: no cover - process entry point
    asyncio.run(serve(Settings()))


if __name__ == "__main__":  # pragma: no cover
    main()
