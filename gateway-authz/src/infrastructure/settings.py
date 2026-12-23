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

    # Required, so no deployment ends up in report mode by omission.
    # report: record decisions and apply only kill switches (step 1.38, at most 30 days).
    # enforce: refuse.
    mode: Mode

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

    # Egress to customer targets as the user (steps 1.17, 1.19, 1.20). Off by default.
    egress_enabled: bool = False
    # aud of the user-context tokens the egress route accepts (auth-service-ms exchange).
    egress_audience: str = ""
    # Reviewed targets, the same list that renders agentgateway's egress routes.
    egress_targets_file: str = ""
    # Local development and e2e only: allow http and internal hosts as targets.
    egress_allow_internal_targets: bool = False
    # auth-service-ms's RFC 8693 exchange on its internal listener.
    token_exchange_url: str = ""
    # aud of gateway-authz's client assertion. Empty: {auth_issuer}/oauth/token.
    exchange_assertion_audience: str = ""
    # The credential broker's internal listener and the aud of tokens it accepts.
    broker_url: str = ""
    broker_audience: str = ""
    # gateway-authz's client certificate for the broker's mTLS listener.
    broker_tls_cert_file: str = ""
    broker_tls_key_file: str = ""
    broker_tls_ca_file: str = ""
    egress_timeout_seconds: Annotated[float, Field(gt=0, le=10)] = 3.0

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

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # Also write every log line here, for the fluent-bit sidecar that ships it to Splunk
    # (the chart sets it with logShipping.enabled). Empty: stdout only.
    log_file: str = ""
    log_file_max_mb: Annotated[int, Field(ge=1, le=1024)] = 50
    # Named on every log line, so Splunk can tell dev, qa and prod apart.
    environment: str = "development"

    @property
    def audiences(self) -> tuple[str, ...]:
        return tuple(a.strip() for a in self.accepted_audiences.split(",") if a.strip())

    @property
    def algorithms(self) -> tuple[str, ...]:
        return tuple(a.strip() for a in self.token_algorithms.split(",") if a.strip())

    @property
    def jwks_url(self) -> str:
        return self.auth_jwks_url or f"{self.auth_issuer.rstrip('/')}/.well-known/jwks.json"

    @property
    def assertion_audience(self) -> str:
        return self.exchange_assertion_audience or f"{self.auth_issuer.rstrip('/')}/oauth/token"

    @property
    def broker_tls(self) -> bool:
        return self.broker_url.startswith("https://")

    def _egress_missing(self) -> list[str]:
        if not self.egress_enabled:
            return []
        names = [
            "egress_audience",
            "egress_targets_file",
            "token_exchange_url",
            "broker_url",
            "broker_audience",
            "client_key_file",
        ]
        if self.broker_tls:
            names += ["broker_tls_cert_file", "broker_tls_key_file", "broker_tls_ca_file"]
        elif self.broker_url and not self.egress_allow_internal_targets:
            raise ValueError("GATEWAY_AUTHZ_BROKER_URL must be https (mTLS)")
        return [name for name in names if not getattr(self, name)]

    @model_validator(mode="after")
    def _complete(self) -> Self:
        missing: list[str] = self._egress_missing()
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
