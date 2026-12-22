from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

import httpx
import pytest

from infrastructure.settings import Settings
from infrastructure.tenant_policy import CachedTenantPolicySource
from server import _authz_config, _policy_source


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "auth_issuer": "https://auth.test/",
        "accepted_audiences": "https://agents.test/mcp, https://api-gateway.test/mcp",
        "policy_source": "file",
        "policy_file": "/tmp/p.json",
        "tls_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


class TestSettings:
    def test_derived_values(self) -> None:
        settings = _settings()
        assert settings.audiences == ("https://agents.test/mcp", "https://api-gateway.test/mcp")
        assert settings.algorithms == ("RS256",)
        assert settings.jwks_url == "https://auth.test/.well-known/jwks.json"
        assert _settings(auth_jwks_url="https://k/jwks").jwks_url == "https://k/jwks"
        assert settings.mode.value == "report"

    def test_missing_settings_are_named(self) -> None:
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_MCP_SERVER_INTERNAL_URL"):
            _settings(policy_source="mcp-server")
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_POLICY_FILE"):
            _settings(policy_file="")
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_TLS_CERT_FILE"):
            _settings(tls_enabled=True)

    def test_alg_none_refused(self) -> None:
        with pytest.raises(ValueError, match="none"):
            _settings(token_algorithms="RS256,none")

    def test_from_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GATEWAY_AUTHZ_AUTH_ISSUER", "https://auth.test")
        monkeypatch.setenv("GATEWAY_AUTHZ_ACCEPTED_AUDIENCES", "https://agents.test/mcp")
        monkeypatch.setenv("GATEWAY_AUTHZ_POLICY_SOURCE", "file")
        monkeypatch.setenv("GATEWAY_AUTHZ_POLICY_FILE", "/tmp/p.json")
        monkeypatch.setenv("GATEWAY_AUTHZ_TLS_ENABLED", "false")
        monkeypatch.setenv("GATEWAY_AUTHZ_MODE", "enforce")
        assert Settings().mode.value == "enforce"  # type: ignore[call-arg]


async def test_policy_sources(tmp_path: Path, private_pem: str) -> None:
    key = tmp_path / "key.pem"
    key.write_text(private_pem)
    async with httpx.AsyncClient() as http:
        file_source = _policy_source(_settings(), http)
        remote = _policy_source(
            _settings(
                policy_source="mcp-server",
                mcp_server_internal_url="http://mcp",
                token_url="https://auth.test/oauth/token",
                client_key_file=str(key),
            ),
            http,
        )
    assert isinstance(file_source, CachedTenantPolicySource)
    assert isinstance(remote, CachedTenantPolicySource)


def test_authz_config_requires_client_certificates() -> None:
    from application.authorize import Authorizer, Mode
    from conftest import FakePolicies, FakeSwitches, RecordingAudit
    from infrastructure.jwt_verifier import StaticKeyTokenVerifier

    authorizer = Authorizer(
        verifier=StaticKeyTokenVerifier(key="k", issuer="i", audiences=("a",)),
        policies=FakePolicies(),
        switches=FakeSwitches(),
        audit=RecordingAudit(),
        mode=Mode.REPORT,
    )
    plain = _authz_config(_settings(), authorizer)
    assert plain.ssl_certfile is None
    tls = _authz_config(
        _settings(
            tls_enabled=True,
            tls_cert_file="/c.crt",
            tls_key_file="/c.key",
            tls_client_ca_file="/ca.crt",
        ),
        authorizer,
    )
    assert tls.ssl_cert_reqs == ssl.CERT_REQUIRED
    assert tls.ssl_ca_certs == "/ca.crt"


async def test_serve_wires_both_listeners(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    import server

    started: list[int] = []

    async def fake_serve(self: uvicorn.Server, sockets: Any = None) -> None:
        started.append(self.config.port)

    monkeypatch.setattr(uvicorn.Server, "serve", fake_serve)
    switches = tmp_path / "k.json"
    switches.write_text("{}")
    await server.serve(_settings(kill_switch_file=str(switches), port=18443, ops_port=19101))
    assert sorted(started) == [18443, 19101]
    started.clear()
    await server.serve(_settings(port=18444, ops_port=19102))
    assert sorted(started) == [18444, 19102]
