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
        "mode": "enforce",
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
        assert _settings(mode="report").mode.value == "report"

    def test_missing_settings_are_named(self) -> None:
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_MCP_SERVER_INTERNAL_URL"):
            _settings(policy_source="mcp-server")
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_POLICY_FILE"):
            _settings(policy_file="")
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_TLS_CERT_FILE"):
            _settings(tls_enabled=True)

    def test_mode_is_required(self) -> None:
        values = {
            "auth_issuer": "https://auth.test/",
            "accepted_audiences": "https://agents.test/mcp",
            "policy_source": "file",
            "policy_file": "/tmp/p.json",
            "tls_enabled": False,
        }
        with pytest.raises(ValueError, match="mode"):
            Settings(**values)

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


def _egress_settings(tmp_path: Path, private_pem: str, **overrides: Any) -> Settings:
    key = tmp_path / "key.pem"
    key.write_text(private_pem)
    targets = tmp_path / "targets.json"
    targets.write_text("[]")
    values: dict[str, Any] = {
        "egress_enabled": True,
        "egress_audience": "https://agents.test/egress",
        "egress_targets_file": str(targets),
        "token_exchange_url": "http://auth-internal/internal/tokens/exchange",
        "broker_url": "http://broker:8443",
        "broker_audience": "https://broker.test",
        "client_key_file": str(key),
        "egress_allow_internal_targets": True,
    }
    values.update(overrides)
    return _settings(**values)


class TestEgressSettings:
    def test_off_needs_nothing(self) -> None:
        assert not _settings().egress_enabled

    def test_on_names_what_is_missing(self) -> None:
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_EGRESS_AUDIENCE") as caught:
            _settings(egress_enabled=True)
        assert "GATEWAY_AUTHZ_BROKER_URL" in str(caught.value)

    def test_broker_must_be_mtls_when_deployed(self, tmp_path: Path, private_pem: str) -> None:
        with pytest.raises(ValueError, match="must be https"):
            _egress_settings(tmp_path, private_pem, egress_allow_internal_targets=False)
        with pytest.raises(ValueError, match="GATEWAY_AUTHZ_BROKER_TLS_CERT_FILE"):
            _egress_settings(tmp_path, private_pem, broker_url="https://broker:8443")

    def test_assertion_audience(self, tmp_path: Path, private_pem: str) -> None:
        settings = _egress_settings(tmp_path, private_pem)
        assert settings.assertion_audience == "https://auth.test/oauth/token"
        assert not settings.broker_tls
        other = _egress_settings(tmp_path, private_pem, exchange_assertion_audience="https://a/t")
        assert other.assertion_audience == "https://a/t"


async def test_serve_wires_egress(
    tmp_path: Path, private_pem: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    import server

    apps: list[Any] = []

    async def fake_serve(self: uvicorn.Server, sockets: Any = None) -> None:
        apps.append(self.config.app)

    monkeypatch.setattr(uvicorn.Server, "serve", fake_serve)
    await server.serve(_egress_settings(tmp_path, private_pem, port=18445, ops_port=19103))
    paths = {getattr(r, "path", None) for app in apps for r in getattr(app, "routes", [])}
    assert "/authz/egress" in paths


def test_egress_http_uses_the_broker_client_certificate(
    tmp_path: Path, private_pem: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import server

    loaded: list[tuple[str, str]] = []

    class Context:
        def load_cert_chain(self, cert: str, key: str) -> None:
            loaded.append((cert, key))

    monkeypatch.setattr(server.ssl, "create_default_context", lambda cafile: Context())
    settings = _egress_settings(
        tmp_path,
        private_pem,
        broker_url="https://broker:8443",
        broker_tls_cert_file="/c.crt",
        broker_tls_key_file="/c.key",
        broker_tls_ca_file="/ca",
    )
    monkeypatch.setattr(server.httpx, "AsyncClient", lambda **kwargs: kwargs)
    client: Any = server._egress_http(settings)
    assert isinstance(client["verify"], Context)
    assert loaded == [("/c.crt", "/c.key")]
