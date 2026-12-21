from __future__ import annotations

import json
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from prometheus_client import CollectorRegistry
from starlette.testclient import TestClient

from application.authorize import Authorizer, Mode
from conftest import AUDIENCE, ISSUER, FakePolicies, FakeSwitches
from infrastructure.audit import FanOutAuditSink, MetricsAuditSink
from infrastructure.jwt_verifier import StaticKeyTokenVerifier
from presentation.app import build_authz_app, build_ops_app


@pytest.fixture
def registry() -> CollectorRegistry:
    return CollectorRegistry()


@pytest.fixture
def client(rsa_key: rsa.RSAPrivateKey, registry: CollectorRegistry) -> TestClient:
    authorizer = Authorizer(
        verifier=StaticKeyTokenVerifier(
            key=rsa_key.public_key(), issuer=ISSUER, audiences=(AUDIENCE,)
        ),
        policies=FakePolicies(),
        switches=FakeSwitches(),
        audit=FanOutAuditSink([MetricsAuditSink(registry)]),
        mode=Mode.ENFORCE,
    )
    return TestClient(build_authz_app(authorizer))


def _headers(token: str, **extra: str) -> dict[str, str]:
    return {
        "authorization": f"Bearer {token}",
        "x-aviso-original-path": "/mcp",
        "x-aviso-original-method": "POST",
        **extra,
    }


def test_allow_body_is_what_agentgateway_metadata_reads(
    client: TestClient, make_token: Callable[..., str]
) -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    response = client.post(
        "/authz/mcp",
        content=body,
        headers=_headers(
            make_token(),
            **{
                "mcp-session-id": "s1",
                "traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            },
        ),
    )
    assert response.status_code == 200
    assert response.json() == {
        "filter": True,
        "tools": ["forecast_summary", "get_deal", "list_deals"],
    }
    assert response.headers["cache-control"] == "no-store"


def test_get_stream_and_delete_are_authorized_without_a_body(
    client: TestClient, make_token: Callable[..., str]
) -> None:
    assert client.get("/authz/mcp", headers=_headers(make_token())).status_code == 200
    assert client.delete("/authz/mcp", headers=_headers(make_token())).status_code == 200


def test_deny_is_returned_for_agentgateway_to_pass_on(
    client: TestClient, make_token: Callable[..., str]
) -> None:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "update_stage"}}
    )
    response = client.post("/authz/mcp", content=body, headers=_headers(make_token()))
    assert response.status_code == 403
    assert response.json() == {"error": "access_denied", "error_description": "tool_not_allowed"}


def test_401_carries_a_bearer_challenge(client: TestClient) -> None:
    response = client.post("/authz/mcp", headers={"x-aviso-original-path": "/mcp"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'


def test_bad_body_is_400(client: TestClient, make_token: Callable[..., str]) -> None:
    response = client.post("/authz/mcp", content=b"{", headers=_headers(make_token()))
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_body_too_large(client: TestClient, make_token: Callable[..., str]) -> None:
    response = client.post("/authz/mcp", content=b" " * 262_145, headers=_headers(make_token()))
    assert response.status_code == 413


def test_a2a_route(client: TestClient, make_token: Callable[..., str]) -> None:
    headers = _headers(make_token())
    headers["x-aviso-original-path"] = "/a2a/tenants/other.com/agents/x"
    response = client.post("/authz/a2a", headers=headers)
    assert response.status_code == 403
    headers["x-aviso-original-path"] = "/a2a/tenants/acme.com/agents/x"
    allowed = client.post("/authz/a2a", headers=headers)
    assert allowed.json() == {"filter": False, "tools": None}


def test_unknown_traceparent_shape_is_ignored(
    client: TestClient, make_token: Callable[..., str]
) -> None:
    response = client.get("/authz/mcp", headers=_headers(make_token(), traceparent="junk"))
    assert response.status_code == 200


def test_ops_app(
    registry: CollectorRegistry, client: TestClient, make_token: Callable[..., str]
) -> None:
    client.get("/authz/mcp", headers=_headers(make_token()))
    state = {"ok": True}
    ops = TestClient(build_ops_app(registry, {"jwks": lambda: state["ok"]}))
    assert ops.get("/health").json() == {"status": "ok"}
    assert ops.get("/ready").status_code == 200
    state["ok"] = False
    not_ready = ops.get("/ready")
    assert not_ready.status_code == 503
    assert not_ready.json() == {"ready": False, "checks": {"jwks": False}}
    metrics = ops.get("/metrics").text
    assert (
        'gateway_authz_decisions_total{allowed="true",mode="enforce",reason="ok",route="mcp"}'
        in metrics
    )
    assert "gateway_authz_decision_seconds_bucket" in metrics
