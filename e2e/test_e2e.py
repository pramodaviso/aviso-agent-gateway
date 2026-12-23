"""Scenarios through the running Agent Gateway (see run.sh). Real MCP over Streamable HTTP."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest

HERE = Path(__file__).parent
GATEWAY = "http://localhost:18080"
RESOURCE = f"{GATEWAY}/mcp"
LEGACY = "https://api-gateway-dev.aviso.com/mcp"
ISSUER = "http://issuer:9000"
SWITCHES = HERE / "state" / "switches" / "kill-switches.json"
KEY = (HERE / "state" / "signing-key.pem").read_text()
MODE = os.environ.get("E2E_MODE", "enforce")


def token(**overrides: Any) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": RESOURCE,
        "sub": "rep@acme.com",
        "tenant": "acme.com",
        "client_id": "claude",
        "token_use": "access",
        "scope": "mcp:read mcp:tools",
        "jti": f"jti-{now}",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "e2e-1"})


def _message(response: httpx.Response) -> dict[str, Any] | None:
    """The JSON-RPC message in a JSON or SSE response."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        for line in response.text.splitlines():
            if line.startswith("data:") and line[5:].strip():
                return json.loads(line[5:])
        return None
    try:
        return response.json()
    except ValueError:
        return None


class Mcp:
    def __init__(self, bearer: str | None) -> None:
        self.http = httpx.Client(base_url=GATEWAY, timeout=15)
        self.bearer = bearer
        self.session: str | None = None
        self.next_id = 0

    def post(self, method: str, params: dict[str, Any] | None = None, notify: bool = False) -> httpx.Response:
        headers = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
        if self.bearer:
            headers["authorization"] = f"Bearer {self.bearer}"
        if self.session:
            headers["mcp-session-id"] = self.session
            headers["mcp-protocol-version"] = "2025-06-18"
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            self.next_id += 1
            body["id"] = self.next_id
        return self.http.post("/mcp", json=body, headers=headers)

    def initialize(self) -> httpx.Response:
        response = self.post(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}},
        )
        if response.status_code == 200:
            self.session = response.headers.get("mcp-session-id")
            self.post("notifications/initialized", notify=True)
        return response

    def tools(self) -> set[str]:
        response = self.post("tools/list", {})
        assert response.status_code == 200, response.text
        message = _message(response)
        assert message is not None and "result" in message, response.text
        return {t["name"] for t in message["result"]["tools"]}

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        response = self.post("tools/call", {"name": name, "arguments": arguments})
        return response.status_code, _message(response)


def connected(**claims: Any) -> Mcp:
    client = Mcp(token(**claims))
    response = client.initialize()
    assert response.status_code == 200, response.text
    return client


def _succeeded(status: int, message: dict[str, Any] | None) -> bool:
    return status == 200 and message is not None and "result" in message and not message["result"].get("isError")


def set_switches(document: dict[str, Any]) -> None:
    SWITCHES.write_text(json.dumps(document))
    time.sleep(6)  # gateway-authz checks the file every 5 s


def audit_lines() -> list[dict[str, Any]]:
    out = subprocess.run(
        ["docker", "compose", "logs", "--no-log-prefix", "gateway-authz"],
        cwd=HERE, capture_output=True, text=True, check=True,
    ).stdout
    lines = []
    for line in out.splitlines():
        if line.startswith("{") and "gateway_authz.decision" in line:
            lines.append(json.loads(line))
    return lines


# --- discovery and authentication (agentgateway) -------------------------------------


def test_protected_resource_metadata_names_auth_service() -> None:
    response = httpx.get(f"{GATEWAY}/.well-known/oauth-protected-resource/mcp")
    assert response.status_code == 200
    body = response.json()
    assert body["resource"] == RESOURCE
    assert ISSUER in body["authorization_servers"]


@pytest.mark.parametrize(
    "path", ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]
)
def test_metadata_paths_carry_no_mcp_traffic(path: str) -> None:
    # The metadata route has an MCP backend but no gateway-authz: only GET may match it.
    headers = {
        "authorization": f"Bearer {token()}",
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
    }
    for method, params in (
        ("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "e2e", "version": "1"}}),
        ("tools/call", {"name": "get_deal", "arguments": {}}),
    ):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        response = httpx.post(f"{GATEWAY}{path}", json=body, headers=headers, timeout=15)
        assert response.status_code != 200, (method, response.status_code, response.text[:200])
        assert not _succeeded(response.status_code, _message(response))


def test_no_token_gets_a_challenge_pointing_at_the_metadata() -> None:
    response = Mcp(None).initialize()
    assert response.status_code == 401
    assert "resource_metadata" in response.headers.get("www-authenticate", "")


@pytest.mark.parametrize(
    "claims",
    [{"aud": "https://elsewhere/mcp"}, {"iss": "http://evil"}, {"exp": int(time.time()) - 60}],
    ids=["wrong-audience", "wrong-issuer", "expired"],
)
def test_bad_tokens_are_refused(claims: dict[str, Any]) -> None:
    assert Mcp(token(**claims)).initialize().status_code == 401


def test_token_signed_by_another_key_is_refused() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    now = int(time.time())
    forged = jwt.encode(
        {"iss": ISSUER, "aud": RESOURCE, "sub": "x", "tenant": "acme.com", "client_id": "c",
         "token_use": "access", "iat": now, "exp": now + 300},
        other, algorithm="RS256", headers={"kid": "e2e-1"},
    )
    assert Mcp(forged).initialize().status_code == 401


def test_legacy_audience_still_works() -> None:
    assert "list_deals" in connected(aud=LEGACY).tools()


# --- gateway-authz decisions, enforced ------------------------------------------------


@pytest.mark.skipif(MODE != "enforce", reason="enforce suite")
class TestEnforce:
    def test_tools_list_is_cut_per_tenant(self) -> None:
        assert connected().tools() == {"get_deal", "list_deals"}
        assert connected(tenant="beta.com", sub="rep@beta.com").tools() == {"list_deals"}

    def test_allowed_call_reaches_mcp_server_with_the_callers_token(self) -> None:
        status, message = connected().call("get_deal", {"deal_id": "D1"})
        assert _succeeded(status, message), message
        assert message is not None
        result = message["result"]
        payload = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        assert payload["bearer_forwarded"] is True
        assert payload["aud"] == RESOURCE

    def test_tool_outside_allow_list_is_refused(self) -> None:
        status, message = connected().call("update_stage", {"deal_id": "D1", "stage": "won"})
        assert not _succeeded(status, message)
        assert status in (403, 200), status

    @pytest.mark.parametrize(
        ("claims", "status"),
        [
            ({"tenant": "frozen.com"}, 403),
            ({"tenant": "unknown.com"}, 403),
            ({"tenant": None}, 403),
            ({"token_use": "id"}, 401),
        ],
        ids=["suspended-tenant", "unknown-tenant", "no-tenant-claim", "id-token"],
    )
    def test_refused_at_connect(self, claims: dict[str, Any], status: int) -> None:
        response = Mcp(token(**claims)).initialize()
        assert response.status_code == status, response.text

    def test_kill_switches(self) -> None:
        try:
            set_switches({"tools": ["get_deal"]})
            client = connected()
            assert client.tools() == {"list_deals"}
            assert not _succeeded(*client.call("get_deal", {"deal_id": "D1"}))
            set_switches({"tenants": ["acme.com"]})
            assert Mcp(token()).initialize().status_code == 403
            set_switches({"all_traffic": True})
            assert Mcp(token(tenant="beta.com")).initialize().status_code == 403
        finally:
            set_switches({})
        assert "get_deal" in connected().tools()

    def test_decisions_are_audited_without_tokens_or_arguments(self) -> None:
        lines = audit_lines()
        denied = [line for line in lines if line["reason"] == "tool_not_allowed"]
        assert denied, "no tool_not_allowed audit line"
        line = denied[-1]
        assert line["tenant"] == "acme.com"
        assert line["rpc"][0]["tool"] == "update_stage"
        assert len(line["rpc"][0]["arguments_sha256"]) == 64
        raw = json.dumps(lines)
        assert "eyJ" not in raw  # no JWT anywhere
        assert '"won"' not in raw  # no tool arguments

    def test_metrics(self) -> None:
        metrics = httpx.get("http://localhost:19100/metrics").text
        assert 'reason="tool_not_allowed"' in metrics
        assert "gateway_authz_decision_seconds_bucket" in metrics

    def test_zz_gateway_authz_down_fails_closed(self) -> None:
        subprocess.run(["docker", "compose", "stop", "gateway-authz"], cwd=HERE, check=True, capture_output=True)
        try:
            response = Mcp(token()).initialize()
            assert response.status_code == 503, response.text
        finally:
            subprocess.run(["docker", "compose", "start", "gateway-authz"], cwd=HERE, check=True, capture_output=True)
            for _ in range(30):
                try:
                    if httpx.get("http://localhost:19100/ready").status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(1)
        assert connected().tools() == {"get_deal", "list_deals"}


# --- report mode ------------------------------------------------------------------------


@pytest.mark.report
@pytest.mark.skipif(MODE != "report", reason="report suite")
class TestReport:
    def test_nothing_refused_nothing_filtered_but_recorded(self) -> None:
        client = connected()
        assert client.tools() == {"get_deal", "list_deals", "update_stage"}
        assert _succeeded(*client.call("update_stage", {"deal_id": "D1", "stage": "won"}))
        frozen = Mcp(token(tenant="frozen.com"))
        assert frozen.initialize().status_code == 200
        lines = audit_lines()
        would = [line for line in lines if line["would_deny"]]
        reasons = {line["reason"] for line in would}
        assert {"tool_not_allowed", "tenant_suspended"} <= reasons
        assert all(line["mode"] == "report" and not line["enforced"] for line in would)

    def test_kill_switches_still_refuse(self) -> None:
        # mcp-server has no kill switches of its own, so report mode applies them.
        try:
            set_switches({"all_traffic": True})
            assert Mcp(token()).initialize().status_code == 403
        finally:
            set_switches({})
        assert Mcp(token()).initialize().status_code == 200
