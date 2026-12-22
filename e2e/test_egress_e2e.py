"""Egress scenarios through the running egress pool (see run.sh): real MCP over HTTP.

Aviso chat's back end calls /egress/mcp/<target> with a user-context token; the
upstream (mock LM) must see only the user's LM token from the broker.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import httpx
import jwt
import pytest

from test_e2e import ISSUER, KEY, _message

EGRESS = "http://localhost:18090"
AUDIENCE = f"{EGRESS}/egress"
UPSTREAMS = "http://localhost:19110"


def egress_token(**overrides: Any) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "pat@logicmonitor.com",
        "target_username": "pat@logicmonitor.com",
        "tenant": "logicmonitor.com",
        "act": {"client_id": "aviso-web"},
        "token_use": "user_context",
        "grant_id": "g1",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "e2e-1"})


class Egress:
    def __init__(self, bearer: str, target: str = "lm-okta") -> None:
        self.http = httpx.Client(base_url=EGRESS, timeout=20)
        self.path = f"/egress/mcp/{target}"
        self.bearer = bearer
        self.session: str | None = None
        self.next_id = 0

    def post(self, method: str, params: dict[str, Any] | None = None,
             notify: bool = False) -> httpx.Response:
        headers = {"accept": "application/json, text/event-stream",
                   "content-type": "application/json",
                   "authorization": f"Bearer {self.bearer}"}
        if self.session:
            headers["mcp-session-id"] = self.session
            headers["mcp-protocol-version"] = "2025-06-18"
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            self.next_id += 1
            body["id"] = self.next_id
        return self.http.post(self.path, json=body, headers=headers)

    def connect(self) -> httpx.Response:
        response = self.post("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "e2e", "version": "1"}})
        if response.status_code == 200:
            self.session = response.headers.get("mcp-session-id")
            self.post("notifications/initialized", notify=True)
        return response

    def call(self, tool: str, arguments: dict[str, Any] | None = None) -> httpx.Response:
        return self.post("tools/call", {"name": tool, "arguments": arguments or {}})


def _seen() -> list[dict[str, Any]]:
    return httpx.get(f"{UPSTREAMS}/requests", timeout=5).json()


def _result(response: httpx.Response) -> dict[str, Any]:
    message = _message(response)
    assert message is not None, response.text
    assert "result" in message, message
    content = message["result"].get("structuredContent")
    if content is None:
        content = json.loads(message["result"]["content"][0]["text"])
    return content


def test_tools_list_is_cut_to_the_reviewed_read_tools() -> None:
    client = Egress(egress_token())
    assert client.connect().status_code == 200
    message = _message(client.post("tools/list"))
    assert message is not None
    names = sorted(t["name"] for t in message["result"]["tools"])
    assert names == ["get_device", "list_alerts"]


def test_a_read_reaches_the_customer_with_only_the_users_own_token() -> None:
    token = egress_token()
    client = Egress(token)
    client.connect()
    response = client.call("get_device", {"device_id": "D7"})
    assert response.status_code == 200, response.text
    result = _result(response)
    assert result["device_id"] == "D7"
    # The broker's token for this user, never the Aviso user-context token.
    assert result["bearer"] == "lm-token-for:pat@logicmonitor.com"
    assert token not in json.dumps(result)
    assert response.headers.get("x-aviso-untrusted") == "true"


def test_exchange_once_per_egress_token_release_per_call() -> None:
    before = len(_seen())
    client = Egress(egress_token())
    client.connect()
    client.call("list_alerts")
    client.call("list_alerts")
    seen = _seen()[before:]
    exchanges = [s for s in seen if s["kind"] == "exchange"]
    releases = [s for s in seen if s["kind"] == "release"]
    assert len(exchanges) == 1
    assert exchanges[0] == {"kind": "exchange", "audience": "https://broker.e2e",
                            "client": "gateway-authz", "sub": "pat@logicmonitor.com",
                            "subject_aud": AUDIENCE}
    assert len(releases) >= 3  # initialize, notification, two calls (each request)
    assert {r["target_id"] for r in releases} == {"lm-okta"}
    assert len({r["decision_id"] for r in releases}) == len(releases)


def test_a_write_is_refused_before_it_leaves() -> None:
    client = Egress(egress_token())
    client.connect()
    before = len(_seen())
    response = client.call("ack_alert", {"alert_id": "A1"})
    assert response.status_code == 403
    assert response.json()["error_description"] == "tool_not_allowed"
    assert all(s["kind"] != "release" for s in _seen()[before:])


def test_a_user_who_has_not_connected_gets_connect_required() -> None:
    client = Egress(egress_token(sub="not-connected@logicmonitor.com",
                                 target_username="not-connected@logicmonitor.com"))
    response = client.connect()
    assert response.status_code == 403
    body = response.json()
    assert (body["error"], body["target_id"]) == ("connect_required", "lm-okta")
    assert body["decision_id"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "http://localhost:18080/mcp"},   # an inbound /mcp token
        {"token_use": "access"},
        {"tenant": "acme.com"},                   # another tenant's target
        {"act": None},
    ],
)
def test_wrong_tokens_never_reach_the_broker(overrides: dict[str, Any]) -> None:
    before = len(_seen())
    response = Egress(egress_token(**overrides)).connect()
    assert response.status_code in (401, 403), response.text
    assert all(s["kind"] != "release" for s in _seen()[before:])


def test_an_unknown_target_has_no_route() -> None:
    response = Egress(egress_token(), target="someone-else").connect()
    assert response.status_code == 404


def test_no_token_is_refused_by_the_gateway() -> None:
    response = httpx.post(f"{EGRESS}/egress/mcp/lm-okta", json={"jsonrpc": "2.0",
                          "method": "ping", "id": 1}, timeout=10)
    assert response.status_code in (401, 403)


@pytest.mark.report
def test_egress_enforces_even_in_report_mode() -> None:
    client = Egress(egress_token())
    client.connect()
    assert client.call("ack_alert", {"alert_id": "A1"}).status_code == 403
