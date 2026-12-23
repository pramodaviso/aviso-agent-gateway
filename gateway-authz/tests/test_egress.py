"""Egress to customer targets as the user: domain, use case, adapters, HTTP and wiring."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from application.authorize import AuthorizationRequest, Authorizer, Mode
from application.egress import EgressAuthorizer
from conftest import ISSUER, FakePolicies, FakeSwitches, RecordingAudit
from domain.egress import (
    EgressCaller,
    EgressCallerError,
    EgressTarget,
    egress_caller_from_claims,
    evaluate_egress,
    target_id_from_path,
)
from domain.evaluation import RpcCall
from domain.policy import KillSwitches
from domain.ports import (
    ConnectRequiredError,
    CredentialRefusedError,
    CredentialUnavailableError,
    EgressTargetUnavailableError,
)
from infrastructure.audit import audit_record
from infrastructure.credentials import BrokerClient, BrokerCredentialSource, TokenExchangeClient
from infrastructure.egress_targets import (
    FileEgressTargetSource,
    NoEgressTargets,
    check_target_url,
)
from infrastructure.jwt_verifier import StaticKeyTokenVerifier
from presentation.app import build_authz_app

EGRESS_AUD = "https://agents.test/egress"
LM = EgressTarget(
    id="lm-okta",
    tenant="logicmonitor.com",
    connection="lm-okta",
    url="https://lm.okta.example/mcp",
    read_tools=frozenset({"list_alerts", "get_device"}),
)


def egress_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": EGRESS_AUD,
        "sub": "Pat@LogicMonitor.com",
        "target_username": "Pat@LogicMonitor.com",
        "tenant": "logicmonitor.com",
        "act": {"client_id": "aviso-web"},
        "token_use": "user_context",
        "grant_id": "g1",
        "jti": "egress-1",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def caller(**overrides: Any) -> EgressCaller:
    return egress_caller_from_claims(egress_claims(**overrides))


def rpc(method: str, tool: str | None = None, request_id: int = 1) -> bytes:
    body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "id": request_id}
    if tool is not None:
        body["params"] = {"name": tool, "arguments": {"id": 1}}
    return json.dumps(body).encode()


# ------------------------------------------------------------------ domain


class TestCaller:
    def test_reads_the_user_context_token(self) -> None:
        got = caller()
        assert (got.tenant, got.user, got.client_id, got.token_id, got.grant_id) == (
            "logicmonitor.com",
            "pat@logicmonitor.com",
            "aviso-web",
            "egress-1",
            "g1",
        )

    def test_sub_when_no_target_username(self) -> None:
        assert caller(target_username=None).user == "pat@logicmonitor.com"

    @pytest.mark.parametrize(
        ("overrides", "reason"),
        [
            ({"token_use": "access"}, "invalid_token_use"),
            ({"sub": None, "target_username": None}, "missing_subject"),
            ({"tenant": " "}, "missing_tenant_claim"),
            ({"act": None}, "missing_actor"),
            ({"act": {"sub": "x"}}, "missing_actor"),
            ({"act": "aviso-web"}, "missing_actor"),
            ({"act": {"client_id": "a", "act": {"client_id": "b"}}}, "delegation_not_allowed"),
            ({"jti": None}, "missing_token_id"),
            ({"exp": "soon"}, "missing_token_id"),
        ],
    )
    def test_refusals(self, overrides: dict[str, Any], reason: str) -> None:
        with pytest.raises(EgressCallerError) as caught:
            caller(**overrides)
        assert caught.value.reason == reason


def test_target_id_from_path() -> None:
    assert target_id_from_path("/egress/mcp/lm-okta") == "lm-okta"
    assert target_id_from_path("/egress/mcp/lm-okta/?x=1") == "lm-okta"
    for path in ("/egress/mcp/", "/egress/mcp/LM", "/egress/mcp/a/b", "/mcp", ""):
        assert target_id_from_path(path) is None


class TestEvaluate:
    def _decide(
        self,
        calls: tuple[RpcCall, ...] = (),
        target: EgressTarget | None = LM,
        switches: KillSwitches | None = None,
        who: EgressCaller | None = None,
    ) -> Any:
        return evaluate_egress(who or caller(), target, switches or KillSwitches(), calls)

    def test_read_tools_allowed_and_listed(self) -> None:
        decision = self._decide(
            (RpcCall(method="initialize"), RpcCall(method="tools/call", tool="list_alerts"))
        )
        assert decision.allowed
        assert decision.tools == LM.read_tools

    @pytest.mark.parametrize(
        ("calls", "reason"),
        [
            ((RpcCall(method="tools/call", tool="ack_alert"),), "tool_not_allowed"),
            ((RpcCall(method="tools/call"),), "missing_tool_name"),
            ((RpcCall(method="resources/read"),), "method_not_allowed"),
            ((RpcCall(method="sampling/createMessage"),), "method_not_allowed"),
        ],
    )
    def test_minimum_policy(self, calls: tuple[RpcCall, ...], reason: str) -> None:
        assert self._decide(calls).reason == reason

    def test_target_rules(self) -> None:
        assert self._decide(target=None).reason == "target_not_allowed"
        other = LM.model_copy(update={"tenant": "acme.com"})
        assert self._decide(target=other).reason == "target_not_allowed"
        off = LM.model_copy(update={"enabled": False})
        assert self._decide(target=off).reason == "target_disabled"

    @pytest.mark.parametrize(
        ("switches", "reason"),
        [
            (KillSwitches(all_traffic=True), "killed_all"),
            (KillSwitches(tenants=frozenset({"logicmonitor.com"})), "killed_tenant"),
            (KillSwitches(clients=frozenset({"aviso-web"})), "killed_client"),
            (KillSwitches(users=frozenset({"pat@logicmonitor.com"})), "killed_user"),
            (KillSwitches(targets=frozenset({"lm-okta"})), "killed_target"),
        ],
    )
    def test_kill_switches(self, switches: KillSwitches, reason: str) -> None:
        assert self._decide(switches=switches).reason == reason

    def test_killed_tool_is_hidden_and_refused(self) -> None:
        switches = KillSwitches(tools=frozenset({"get_device"}))
        assert self._decide(switches=switches).tools == frozenset({"list_alerts"})
        call = (RpcCall(method="tools/call", tool="get_device"),)
        assert self._decide(call, switches=switches).reason == "killed_tool"

    def test_user_switch_matches_however_it_is_spelled(self) -> None:
        # The same entry stops inbound and egress: both compare lower-cased.
        switches = KillSwitches(users=frozenset({"Pat@LogicMonitor.COM"}))
        assert self._decide(switches=switches).reason == "killed_user"

    def test_user_switch_matches_sub_when_target_username_differs(self) -> None:
        who = caller(sub="Pat@Aviso-Tenant.example", target_username="pat@lm.example")
        assert who.subject == "pat@aviso-tenant.example"
        switches = KillSwitches(users=frozenset({"pat@aviso-tenant.example"}))
        assert evaluate_egress(who, LM, switches, ()).reason == "killed_user"
        assert caller().subject is None

    def test_no_target_is_not_killed_by_target_switch(self) -> None:
        switches = KillSwitches(targets=frozenset({"lm-okta"}))
        assert self._decide(target=None, switches=switches).reason == "target_not_allowed"


# ------------------------------------------------------------------ use case


class FakeTargets:
    def __init__(self) -> None:
        self.unavailable = False

    def get(self, target_id: str) -> EgressTarget | None:
        if self.unavailable:
            raise EgressTargetUnavailableError("broken")
        return LM if target_id == LM.id else None


class FakeCredentials:
    def __init__(self) -> None:
        self.error: Exception | None = None
        self.calls: list[tuple[str, str, str]] = []

    async def access_token(
        self, egress_token: str, who: EgressCaller, target: EgressTarget, decision_id: str
    ) -> str:
        self.calls.append((who.user, target.id, decision_id))
        if self.error is not None:
            raise self.error
        return "lm-access-token"


class World:
    def __init__(self, key: rsa.RSAPrivateKey) -> None:
        self.key = key
        self.targets = FakeTargets()
        self.switches = FakeSwitches()
        self.credentials = FakeCredentials()
        self.audit = RecordingAudit()
        self.egress = EgressAuthorizer(
            verifier=StaticKeyTokenVerifier(
                key=key.public_key(), issuer=ISSUER, audiences=(EGRESS_AUD,)
            ),
            targets=self.targets,
            switches=self.switches,
            credentials=self.credentials,
            audit=self.audit,
            new_id=lambda: "decision-1",
        )

    def token(self, **overrides: Any) -> str:
        return jwt.encode(egress_claims(**overrides), self.key, algorithm="RS256")

    async def call(
        self,
        body: bytes = b"",
        path: str = "/egress/mcp/lm-okta",
        authorization: str | None = "",
        **overrides: Any,
    ) -> Any:
        if authorization == "":
            authorization = f"Bearer {self.token(**overrides)}"
        return await self.egress.authorize(
            AuthorizationRequest(
                route="egress",
                http_method="POST",
                path=path,
                authorization=authorization,
                body=body,
            )
        )


@pytest.fixture
def world(rsa_key: rsa.RSAPrivateKey) -> World:
    return World(rsa_key)


class TestEgressAuthorizer:
    async def test_allowed_read_gets_the_users_token(self, world: World) -> None:
        outcome = await world.call(rpc("tools/call", "list_alerts"))
        assert outcome.decision.allowed
        assert outcome.upstream_token == "lm-access-token"
        assert world.credentials.calls == [("pat@logicmonitor.com", "lm-okta", "decision-1")]
        event = world.audit.events[0]
        assert (event.route, event.target_id, event.decision_id, event.enforced) == (
            "egress",
            "lm-okta",
            "decision-1",
            True,
        )
        record = audit_record(event)
        assert record["user"] == "pat@logicmonitor.com"
        assert record["grant_id"] == "g1"
        assert "lm-access-token" not in json.dumps(record)

    async def test_connect_required(self, world: World) -> None:
        world.credentials.error = ConnectRequiredError("not_connected")
        outcome = await world.call(rpc("initialize"))
        assert (outcome.decision.reason, outcome.decision.status) == ("connect_required", 403)
        assert outcome.upstream_token is None

    @pytest.mark.parametrize(
        ("error", "reason", "status"),
        [
            (CredentialRefusedError("broker_refused"), "credential_refused", 403),
            (CredentialUnavailableError("broker_unreachable"), "credential_unavailable", 503),
        ],
    )
    async def test_credential_failures(
        self, world: World, error: Exception, reason: str, status: int
    ) -> None:
        world.credentials.error = error
        outcome = await world.call(rpc("tools/list"))
        assert (outcome.decision.reason, outcome.decision.status) == (reason, status)

    async def test_refusal_reason_is_fixed_and_upstream_text_is_audited(self, world: World) -> None:
        world.credentials.error = CredentialRefusedError("broker_" + "x" * 100)
        outcome = await world.call(rpc("tools/list"))
        assert outcome.decision.reason == "credential_refused"
        record = audit_record(world.audit.events[-1])
        assert record["reason"] == "credential_refused"
        assert record["reason_detail"] == ("broker_" + "x" * 100)[:64]

    async def test_unexpected_errors_fail_closed_and_are_audited(self, world: World) -> None:
        world.credentials.error = RuntimeError("bug")
        outcome = await world.call(rpc("tools/list"))
        assert (outcome.decision.reason, outcome.decision.status) == ("internal_error", 503)
        assert outcome.upstream_token is None
        assert world.audit.events[-1].decision.reason == "internal_error"

    async def test_refusals_never_reach_the_broker(self, world: World) -> None:
        cases = [
            (await world.call(authorization=None), "missing_token", 401),
            (await world.call(authorization="Basic x"), "missing_token", 401),
            (await world.call(authorization="Bearer nope"), "invalid_token", 401),
            (await world.call(token_use="access"), "invalid_token_use", 401),
            (await world.call(act=None), "missing_actor", 403),
            (await world.call(b"{"), "invalid_jsonrpc", 400),
            (await world.call(path="/egress/mcp/unknown"), "target_not_allowed", 403),
            (await world.call(path="/elsewhere"), "target_not_allowed", 403),
            (await world.call(rpc("tools/call", "ack_alert")), "tool_not_allowed", 403),
        ]
        for outcome, reason, status in cases:
            assert (outcome.decision.reason, outcome.decision.status) == (reason, status)
        assert world.credentials.calls == []

    async def test_stores_unavailable_fail_closed(self, world: World) -> None:
        world.targets.unavailable = True
        assert (await world.call()).decision.reason == "target_store_unavailable"
        world.targets.unavailable = False
        world.switches.unavailable = True
        assert (await world.call()).decision.reason == "kill_switch_unavailable"
        assert world.credentials.calls == []


# ------------------------------------------------------------------ adapters


def _write(tmp_path: Path, content: Any) -> str:
    path = tmp_path / "targets.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return str(path)


class TestTargets:
    def test_loads_reviewed_targets(self, tmp_path: Path) -> None:
        source = FileEgressTargetSource(_write(tmp_path, [LM.model_dump(mode="json")]))
        assert source.ready()
        assert source.get("lm-okta") == LM
        assert source.get("other") is None

    @pytest.mark.parametrize(
        "content",
        [
            "not json",
            [{"id": "lm-okta"}],
            [dict(LM.model_dump(mode="json"), url="http://lm.okta.example/mcp")],
            [LM.model_dump(mode="json"), LM.model_dump(mode="json")],
        ],
    )
    def test_any_bad_entry_refuses_all(self, tmp_path: Path, content: Any) -> None:
        source = FileEgressTargetSource(_write(tmp_path, content))
        assert not source.ready()
        with pytest.raises(EgressTargetUnavailableError):
            source.get("lm-okta")

    def test_missing_file(self, tmp_path: Path) -> None:
        assert not FileEgressTargetSource(str(tmp_path / "none.json")).ready()

    def test_internal_allowed_for_local(self, tmp_path: Path) -> None:
        local = dict(LM.model_dump(mode="json"), url="http://mock-lm:8000/mcp")
        assert FileEgressTargetSource(_write(tmp_path, [local]), allow_internal=True).ready()

    @pytest.mark.parametrize(
        "url",
        [
            "http://lm.example/mcp",
            "https://10.0.0.5/mcp",
            "https://[::1]/mcp",
            "https://localhost/mcp",
            "https://intranet/mcp",
            "https://svc.ns.svc.cluster.local/mcp",
            "https://metadata.internal/x",
            "https://user:pw@lm.example/mcp",
            "https://lm.example/mcp#frag",
            "mcp",
        ],
    )
    def test_ssrf_guard(self, url: str) -> None:
        with pytest.raises(ValueError, match="target url"):
            check_target_url(url, allow_internal=False)

    def test_public_host_passes(self) -> None:
        check_target_url("https://logicmonitor.okta.com/mcp", allow_internal=False)

    def test_no_targets(self) -> None:
        assert NoEgressTargets().ready()
        assert NoEgressTargets().get("lm-okta") is None


EXCHANGE_URL = "http://auth-internal/internal/tokens/exchange"
BROKER_URL = "https://broker:8443"


class Upstreams:
    """auth-service-ms's exchange and the broker, as an httpx transport."""

    def __init__(self) -> None:
        self.exchange: httpx.Response | Exception = httpx.Response(
            200, json={"access_token": "broker-token", "expires_in": 300}
        )
        self.release: httpx.Response | Exception = httpx.Response(
            200, json={"access_token": "lm-at", "token_type": "Bearer", "expires_in": 3600}
        )
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.exchange if request.url.path.endswith("/exchange") else self.release
        if isinstance(answer, Exception):
            raise answer
        return answer


def _source(upstreams: Upstreams, private_pem: str, now: list[float]) -> BrokerCredentialSource:
    http = httpx.AsyncClient(transport=httpx.MockTransport(upstreams.handler))
    return BrokerCredentialSource(
        exchange=TokenExchangeClient(
            exchange_url=EXCHANGE_URL,
            assertion_audience="https://auth.test/oauth/token",
            client_id="gateway-authz",
            private_key_pem=private_pem,
            key_id="gw-1",
            broker_audience="https://broker.test",
            http=http,
            clock=lambda: now[0],
        ),
        broker=BrokerClient(broker_url=BROKER_URL, http=http),
        clock=lambda: now[0],
    )


class TestCredentials:
    async def test_exchange_once_per_egress_token_release_every_call(
        self, private_pem: str
    ) -> None:
        upstreams, now = Upstreams(), [time.time()]
        source = _source(upstreams, private_pem, now)
        who = caller()
        assert await source.access_token("egress", who, LM, "d1") == "lm-at"
        assert await source.access_token("egress", who, LM, "d2") == "lm-at"
        exchanges = [r for r in upstreams.requests if r.url.path.endswith("/exchange")]
        releases = [r for r in upstreams.requests if r.url.path == "/v1/release"]
        assert (len(exchanges), len(releases)) == (1, 2)
        form = dict(httpx.QueryParams(exchanges[0].content.decode()))
        assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
        assert (form["subject_token"], form["audience"]) == ("egress", "https://broker.test")
        assert form["subject_token_type"].endswith(":access_token")
        assertion = jwt.decode(form["client_assertion"], options={"verify_signature": False})
        assert (assertion["iss"], assertion["aud"]) == (
            "gateway-authz",
            "https://auth.test/oauth/token",
        )
        assert jwt.get_unverified_header(form["client_assertion"])["kid"] == "gw-1"
        assert json.loads(releases[1].content) == {"target_id": "lm-okta", "decision_id": "d2"}
        assert releases[1].headers["authorization"] == "Bearer broker-token"

    async def test_another_egress_token_exchanges_again(self, private_pem: str) -> None:
        upstreams, now = Upstreams(), [time.time()]
        source = _source(upstreams, private_pem, now)
        await source.access_token("e1", caller(), LM, "d1")
        await source.access_token("e2", caller(jti="egress-2"), LM, "d2")
        assert sum(r.url.path.endswith("/exchange") for r in upstreams.requests) == 2

    async def test_broker_token_dies_with_the_egress_token(self, private_pem: str) -> None:
        upstreams, now = Upstreams(), [time.time()]
        source = _source(upstreams, private_pem, now)
        who = caller(exp=int(now[0]) + 30)
        await source.access_token("e", who, LM, "d1")
        now[0] += 21
        await source.access_token("e", who, LM, "d2")
        assert sum(r.url.path.endswith("/exchange") for r in upstreams.requests) == 2

    async def test_nearly_expired_egress_token_is_not_cached(self, private_pem: str) -> None:
        upstreams, now = Upstreams(), [time.time()]
        source = _source(upstreams, private_pem, now)
        who = caller(exp=int(now[0]) + 5)
        await source.access_token("e", who, LM, "d1")
        await source.access_token("e", who, LM, "d2")
        assert sum(r.url.path.endswith("/exchange") for r in upstreams.requests) == 2

    async def test_cache_is_bounded(
        self, private_pem: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from infrastructure import credentials

        monkeypatch.setattr(credentials, "_MAX_CACHED", 2)
        upstreams, now = Upstreams(), [time.time()]
        source = _source(upstreams, private_pem, now)
        for n in range(3):
            await source.access_token("e", caller(jti=f"j{n}"), LM, "d")
        await source.access_token("e", caller(jti="j0"), LM, "d")
        assert sum(r.url.path.endswith("/exchange") for r in upstreams.requests) == 4

    @pytest.mark.parametrize(
        ("exchange", "error", "reason"),
        [
            (httpx.ConnectError("down"), CredentialUnavailableError, "exchange_unreachable"),
            (
                httpx.Response(400, json={"error": "invalid_grant"}),
                CredentialRefusedError,
                "exchange_invalid_grant",
            ),
            (httpx.Response(403, text="no"), CredentialRefusedError, "exchange_refused"),
            (
                httpx.Response(401, json={"error": "bad client!"}),
                CredentialRefusedError,
                "exchange_refused",
            ),
            (httpx.Response(500), CredentialUnavailableError, "exchange_status_500"),
            (
                httpx.Response(200, json={"access_token": "t"}),
                CredentialUnavailableError,
                "exchange_bad_response",
            ),
            (httpx.Response(200, json=["x"]), CredentialUnavailableError, "exchange_bad_response"),
        ],
    )
    async def test_exchange_failures(
        self, private_pem: str, exchange: Any, error: type[Exception], reason: str
    ) -> None:
        upstreams = Upstreams()
        upstreams.exchange = exchange
        with pytest.raises(error) as caught:
            await _source(upstreams, private_pem, [time.time()]).access_token(
                "e", caller(), LM, "d"
            )
        assert caught.value.reason == reason  # type: ignore[attr-defined]

    @pytest.mark.parametrize(
        ("release", "error", "reason"),
        [
            (
                httpx.Response(409, json={"error": "connect_required", "reason": "expired"}),
                ConnectRequiredError,
                "expired",
            ),
            (httpx.Response(409, text="?"), ConnectRequiredError, "not_connected"),
            (
                httpx.Response(403, json={"error": "refused", "reason": "not_gateway"}),
                CredentialRefusedError,
                "broker_not_gateway",
            ),
            (
                httpx.Response(401, json={"reason": "bad token!"}),
                CredentialRefusedError,
                "broker_401",
            ),
            (httpx.Response(503), CredentialUnavailableError, "broker_status_503"),
            (httpx.Response(200, json={}), CredentialUnavailableError, "broker_bad_response"),
            (httpx.ReadTimeout("slow"), CredentialUnavailableError, "broker_unreachable"),
        ],
    )
    async def test_release_failures(
        self, private_pem: str, release: Any, error: type[Exception], reason: str
    ) -> None:
        upstreams = Upstreams()
        upstreams.release = release
        with pytest.raises(error) as caught:
            await _source(upstreams, private_pem, [time.time()]).access_token(
                "e", caller(), LM, "d"
            )
        assert caught.value.reason == reason  # type: ignore[attr-defined]


# ------------------------------------------------------------------ HTTP


def _client(world: World) -> TestClient:
    inbound = Authorizer(
        verifier=StaticKeyTokenVerifier(
            key=world.key.public_key(), issuer=ISSUER, audiences=("https://agents.test/mcp",)
        ),
        policies=FakePolicies(),
        switches=FakeSwitches(),
        audit=RecordingAudit(),
        mode=Mode.ENFORCE,
    )
    return TestClient(build_authz_app(inbound, world.egress))


def _headers(world: World, **overrides: Any) -> dict[str, str]:
    return {
        "authorization": f"Bearer {world.token(**overrides)}",
        "x-aviso-original-path": "/egress/mcp/lm-okta",
        "x-aviso-original-method": "POST",
    }


class TestHttp:
    def test_allow_carries_the_upstream_token_for_agentgateway(self, world: World) -> None:
        response = _client(world).post(
            "/authz/egress", content=rpc("tools/list"), headers=_headers(world)
        )
        assert response.status_code == 200
        assert response.json() == {"filter": True, "tools": ["get_device", "list_alerts"]}
        assert response.headers["authorization"] == "Bearer lm-access-token"
        assert response.headers["x-aviso-decision-id"] == "decision-1"
        assert response.headers["cache-control"] == "no-store"

    def test_connect_required_is_a_fixed_reason(self, world: World) -> None:
        world.credentials.error = ConnectRequiredError("not_connected")
        response = _client(world).post(
            "/authz/egress", content=rpc("initialize"), headers=_headers(world)
        )
        assert response.status_code == 403
        assert response.json() == {
            "error": "connect_required",
            "error_description": "connect_required",
            "target_id": "lm-okta",
            "decision_id": "decision-1",
        }
        assert response.headers["x-aviso-refusal"] == "connect_required"
        assert "authorization" not in response.headers

    def test_other_refusals(self, world: World) -> None:
        client = _client(world)
        bad = client.post("/authz/egress", headers={"x-aviso-original-path": "/egress/mcp/x"})
        assert bad.status_code == 401
        assert bad.headers["www-authenticate"] == 'Bearer error="invalid_token"'
        tool = client.post(
            "/authz/egress", content=rpc("tools/call", "ack_alert"), headers=_headers(world)
        )
        assert (tool.status_code, tool.json()["error"]) == (403, "access_denied")
        big = client.post("/authz/egress", content=b"x" * 300_000, headers=_headers(world))
        assert big.status_code == 413

    def test_an_allow_without_a_token_is_never_sent(
        self, world: World, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def no_token(*_: Any) -> str:
            return ""

        monkeypatch.setattr(world.credentials, "access_token", no_token)
        response = _client(world).post(
            "/authz/egress", content=rpc("tools/list"), headers=_headers(world)
        )
        assert response.status_code == 503
        assert response.headers["x-aviso-refusal"] == "credential_unavailable"

    def test_egress_route_absent_when_off(self, world: World) -> None:
        inbound = _client(world).app
        assert any(getattr(r, "path", "") == "/authz/egress" for r in inbound.routes)
        off = TestClient(
            build_authz_app(
                Authorizer(
                    verifier=StaticKeyTokenVerifier(key="k", issuer="i", audiences=("a",)),
                    policies=FakePolicies(),
                    switches=FakeSwitches(),
                    audit=RecordingAudit(),
                    mode=Mode.ENFORCE,
                )
            )
        )
        assert off.post("/authz/egress").status_code == 404


def test_new_ids_are_uuids(world: World) -> None:
    egress = EgressAuthorizer(
        verifier=world.egress._verifier,
        targets=world.targets,
        switches=world.switches,
        credentials=world.credentials,
        audit=world.audit,
    )
    assert uuid.UUID(egress._new_id())
