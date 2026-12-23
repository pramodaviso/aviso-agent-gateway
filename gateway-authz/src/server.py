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
from application.egress import EgressAuthorizer
from domain.ports import AuditSink, KillSwitchSource, TenantPolicySource
from infrastructure.audit import FanOutAuditSink, JsonLogAuditSink, MetricsAuditSink
from infrastructure.credentials import BrokerClient, BrokerCredentialSource, TokenExchangeClient
from infrastructure.egress_targets import FileEgressTargetSource
from infrastructure.jwt_verifier import JwksTokenVerifier
from infrastructure.kill_switch import FileKillSwitchSource, NoKillSwitches
from infrastructure.logging_setup import configure_logging
from infrastructure.service_token import PrivateKeyJwtTokenProvider
from infrastructure.settings import Settings
from infrastructure.tenant_policy import (
    CachedTenantPolicySource,
    FileTenantPolicySource,
    McpServerTenantPolicySource,
)
from presentation.app import build_authz_app, build_ops_app

__all__ = ["main", "serve"]

_logger = logging.getLogger(__name__)


async def serve(settings: Settings) -> None:
    configure_logging(
        level=settings.log_level,
        service="gateway-authz",
        environment=settings.environment,
        log_file=settings.log_file,
        max_bytes=settings.log_file_max_mb * 1024 * 1024,
    )
    _logger.info(
        "gateway-authz starting",
        extra={
            "event_type": "service.start",
            "mode": settings.mode.value,
            "policy_source": settings.policy_source,
            "egress_enabled": settings.egress_enabled,
            "tls_enabled": settings.tls_enabled,
        },
    )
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
        audit = FanOutAuditSink([JsonLogAuditSink(), MetricsAuditSink(registry)])
        authorizer = Authorizer(
            verifier=verifier,
            policies=_policy_source(settings, http),
            switches=switches,
            audit=audit,
            mode=settings.mode,
        )
        ready_checks: dict[str, Callable[[], bool]] = {
            "jwks": verifier.ready,
            "kill_switches": switches.ready,
        }
        egress: EgressAuthorizer | None = None
        if settings.egress_enabled:
            egress_http = await stack.enter_async_context(_egress_http(settings))
            egress, targets = _egress(settings, egress_http, switches, audit)
            ready_checks["egress_targets"] = targets.ready
        authz = uvicorn.Server(_authz_config(settings, authorizer, egress))
        ops = uvicorn.Server(
            uvicorn.Config(
                build_ops_app(registry, ready_checks),
                host=settings.host,
                port=settings.ops_port,
                log_level="warning",
                # Keep uvicorn from installing its own handlers: its lines go through
                # the JSON formatter like every other.
                log_config=None,
                access_log=False,
            )
        )
        try:
            await asyncio.gather(authz.serve(), ops.serve())
        finally:
            _logger.info("gateway-authz stopped", extra={"event_type": "service.stop"})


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


def _egress_http(settings: Settings) -> httpx.AsyncClient:
    """One client for the exchange and the broker; the broker's mTLS cert when https."""
    verify: ssl.SSLContext | bool = True
    if settings.broker_tls:
        context = ssl.create_default_context(cafile=settings.broker_tls_ca_file)
        context.load_cert_chain(settings.broker_tls_cert_file, settings.broker_tls_key_file)
        verify = context
    return httpx.AsyncClient(
        timeout=settings.egress_timeout_seconds, follow_redirects=False, verify=verify
    )


def _egress(
    settings: Settings,
    http: httpx.AsyncClient,
    switches: KillSwitchSource,
    audit: AuditSink,
) -> tuple[EgressAuthorizer, FileEgressTargetSource]:
    targets = FileEgressTargetSource(
        settings.egress_targets_file, allow_internal=settings.egress_allow_internal_targets
    )
    verifier = JwksTokenVerifier(
        jwks_url=settings.jwks_url,
        issuer=settings.auth_issuer,
        audiences=(settings.egress_audience,),
        algorithms=settings.algorithms,
        leeway_seconds=settings.token_leeway_seconds,
    )
    credentials = BrokerCredentialSource(
        exchange=TokenExchangeClient(
            exchange_url=settings.token_exchange_url,
            assertion_audience=settings.assertion_audience,
            client_id=settings.client_id,
            private_key_pem=Path(settings.client_key_file).read_text(encoding="utf-8"),
            key_id=settings.client_key_id,
            broker_audience=settings.broker_audience,
            http=http,
        ),
        broker=BrokerClient(broker_url=settings.broker_url, http=http),
    )
    egress = EgressAuthorizer(
        verifier=verifier,
        targets=targets,
        switches=switches,
        credentials=credentials,
        audit=audit,
    )
    return egress, targets


def _authz_config(
    settings: Settings, authorizer: Authorizer, egress: EgressAuthorizer | None = None
) -> uvicorn.Config:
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
        build_authz_app(authorizer, egress),
        host=settings.host,
        port=settings.port,
        log_level="warning",
        log_config=None,
        access_log=False,
        **tls,  # type: ignore[arg-type]
    )


def main() -> None:  # pragma: no cover - process entry point
    # JSON from the first line: a settings error is logged like everything else.
    configure_logging(level="INFO", service="gateway-authz", environment="unknown")
    try:
        settings = Settings()
    except ValueError:
        _logger.exception("invalid settings", extra={"event_type": "service.start_failed"})
        raise SystemExit(2) from None
    try:
        asyncio.run(serve(settings))
    except Exception:
        _logger.exception("gateway-authz failed", extra={"event_type": "service.crashed"})
        raise


if __name__ == "__main__":  # pragma: no cover
    main()
