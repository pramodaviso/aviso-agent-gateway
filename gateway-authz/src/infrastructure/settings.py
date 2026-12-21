"""gateway-authz settings, from ``GATEWAY_AUTHZ_*`` environment variables.

``.env.example`` documents every variable; keep them in step.
"""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from application.authorize import Mode

__all__ = ["Settings"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GATEWAY_AUTHZ_", extra="ignore", frozen=True)

    # report: record decisions, refuse nothing (step 1.38, at most 30 days). enforce: refuse.
    mode: Mode = Mode.REPORT

    # Token verification, the same issuer and JWKS agentgateway uses.
    auth_issuer: Annotated[str, Field(min_length=1)]
    # Empty derives {auth_issuer}/.well-known/jwks.json, as mcp-server does.
    auth_jwks_url: str = ""
    # Comma-separated. The gateway's new resource URLs and, until the old paths close,
    # the old ones (step 1.39).
    accepted_audiences: Annotated[str, Field(min_length=1)]
    token_algorithms: str = "RS256"
    token_leeway_seconds: Annotated[int, Field(ge=0, le=120)] = 30

    # Where tenant MCP policy comes from: mcp-server's internal tenant API (deployed), or
    # a JSON file (local development and tests only).
    policy_source: Literal["mcp-server", "file"] = "mcp-server"
    mcp_server_internal_url: str = ""
    # A revoked user or suspended tenant is refused within this many seconds plus the
    # time mcp-server takes to store the change. The design asks for 60 s (step 1.38).
    policy_cache_seconds: Annotated[int, Field(ge=0, le=60)] = 30
    policy_timeout_seconds: Annotated[float, Field(gt=0, le=5)] = 2.0
    policy_file: str = ""

    # gateway-authz's own service token for mcp-server's internal API: client
    # credentials at auth-service-ms, authenticated with private_key_jwt.
    token_url: str = ""
    client_id: str = "gateway-authz"
    client_key_file: str = ""
    client_key_id: str = ""
    token_scope: str = "tenants:read"

    # JSON file of platform kill switches (a mounted ConfigMap). Empty: none.
    kill_switch_file: str = ""

    # The authorization listener. mTLS: only agentgateway's client certificate is accepted.
    host: str = "0.0.0.0"  # noqa: S104 (inside the pod; the Service and NetworkPolicy limit it)
    port: Annotated[int, Field(gt=0, lt=65536)] = 8443
    tls_enabled: bool = True
    tls_cert_file: str = ""
    tls_key_file: str = ""
    tls_client_ca_file: str = ""
    # Health, readiness and metrics, plain HTTP, never in the Service.
    ops_port: Annotated[int, Field(gt=0, lt=65536)] = 9100

    log_level: str = "INFO"

    @property
    def audiences(self) -> tuple[str, ...]:
        return tuple(a.strip() for a in self.accepted_audiences.split(",") if a.strip())

    @property
    def algorithms(self) -> tuple[str, ...]:
        return tuple(a.strip() for a in self.token_algorithms.split(",") if a.strip())

    @property
    def jwks_url(self) -> str:
        return self.auth_jwks_url or f"{self.auth_issuer.rstrip('/')}/.well-known/jwks.json"

    @model_validator(mode="after")
    def _complete(self) -> Self:
        missing: list[str] = []
        if self.policy_source == "mcp-server":
            for name in ("mcp_server_internal_url", "token_url", "client_key_file"):
                if not getattr(self, name):
                    missing.append(name)
        if self.policy_source == "file" and not self.policy_file:
            missing.append("policy_file")
        if self.tls_enabled:
            for name in ("tls_cert_file", "tls_key_file", "tls_client_ca_file"):
                if not getattr(self, name):
                    missing.append(name)
        if missing:
            names = ", ".join(f"GATEWAY_AUTHZ_{n.upper()}" for n in missing)
            raise ValueError(f"missing settings: {names}")
        if "none" in {a.lower() for a in self.algorithms}:
            raise ValueError("GATEWAY_AUTHZ_TOKEN_ALGORITHMS must not include none")
        return self
