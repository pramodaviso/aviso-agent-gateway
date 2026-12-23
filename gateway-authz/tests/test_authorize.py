from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from application.authorize import (
    AuthorizationRequest,
    Authorizer,
    InvalidRpcBodyError,
    Mode,
    _call,
    parse_rpc_calls,
)
from conftest import AUDIENCE, ISSUER, LEGACY_AUDIENCE, FakePolicies, FakeSwitches, RecordingAudit
from domain.policy import KillSwitches
from infrastructure.jwt_verifier import StaticKeyTokenVerifier


def _body(*messages: dict[str, Any]) -> bytes:
    payload: Any = messages[0] if len(messages) == 1 else list(messages)
    return json.dumps(payload).encode()


def _tool_call(name: str, arguments: Any = None) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


@pytest.fixture
def audit() -> RecordingAudit:
    return RecordingAudit()


@pytest.fixture
def policies() -> FakePolicies:
    return FakePolicies()


@pytest.fixture
def switches() -> FakeSwitches:
    return FakeSwitches()


@pytest.fixture
def build(
    rsa_key: rsa.RSAPrivateKey,
    policies: FakePolicies,
    switches: FakeSwitches,
    audit: RecordingAudit,
) -> Callable[[Mode], Authorizer]:
    def _build(mode: Mode) -> Authorizer:
        return Authorizer(
            verifier=StaticKeyTokenVerifier(
                key=rsa_key.public_key(), issuer=ISSUER, audiences=(AUDIENCE, LEGACY_AUDIENCE)
            ),
            policies=policies,
            switches=switches,
            audit=audit,
            mode=mode,
        )

    return _build


def _request(
    token: str | None, body: bytes = b"", route: str = "mcp", path: str = "/mcp"
) -> AuthorizationRequest:
    return AuthorizationRequest(
        route=route,  # type: ignore[arg-type]
        http_method="POST",
        path=path,
        authorization=f"Bearer {token}" if token else None,
        body=body,
    )


class TestEnforce:
    async def test_allows_and_returns_tools(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        audit: RecordingAudit,
    ) -> None:
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token()))
        assert outcome.answer.allowed
        assert outcome.filter_tools
        assert outcome.answer.tools == {"get_deal", "list_deals", "forecast_summary"}
        event = audit.events[-1]
        assert event.enforced
        assert event.caller is not None
        assert event.caller.tenant == "acme.com"

    async def test_legacy_audience_still_accepted(
        self, build: Callable[[Mode], Authorizer], make_token: Callable[..., str]
    ) -> None:
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token(aud=LEGACY_AUDIENCE)))
        assert outcome.answer.allowed

    async def test_refuses_tool_outside_allow_list_and_audits_digest(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        audit: RecordingAudit,
    ) -> None:
        body = _body(_tool_call("update_stage", {"deal": "D1", "stage": "won"}))
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token(), body))
        assert (outcome.answer.allowed, outcome.answer.reason) == (False, "tool_not_allowed")
        call = audit.events[-1].calls[0]
        assert call.tool == "update_stage"
        assert call.arguments_sha256 is not None
        assert len(call.arguments_sha256) == 64

    @pytest.mark.parametrize(
        ("authorization", "reason"),
        [(None, "missing_token"), ("Basic abc", "missing_token"), ("Bearer  ", "missing_token")],
    )
    async def test_missing_token(
        self, build: Callable[[Mode], Authorizer], authorization: str | None, reason: str
    ) -> None:
        request = AuthorizationRequest(
            route="mcp", http_method="GET", path="/mcp", authorization=authorization
        )
        outcome = await build(Mode.ENFORCE).authorize(request)
        assert (outcome.answer.status, outcome.answer.reason) == (401, reason)

    @pytest.mark.parametrize(
        ("overrides", "reason"),
        [
            ({"aud": "https://other/mcp"}, "wrong_audience"),
            ({"iss": "https://evil"}, "wrong_issuer"),
            ({"exp": 1}, "token_expired"),
        ],
    )
    async def test_bad_tokens(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        overrides: dict[str, Any],
        reason: str,
    ) -> None:
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token(**overrides)))
        assert (outcome.answer.status, outcome.answer.reason) == (401, reason)

    async def test_garbage_token(self, build: Callable[[Mode], Authorizer]) -> None:
        outcome = await build(Mode.ENFORCE).authorize(_request("not-a-jwt"))
        assert (outcome.answer.status, outcome.answer.reason) == (401, "invalid_token")

    async def test_id_token_is_401_missing_tenant_is_403(
        self, build: Callable[[Mode], Authorizer], make_token: Callable[..., str]
    ) -> None:
        authorizer = build(Mode.ENFORCE)
        id_token = await authorizer.authorize(_request(make_token(token_use="id")))
        assert (id_token.answer.status, id_token.answer.reason) == (401, "invalid_token_use")
        no_tenant = await authorizer.authorize(_request(make_token(tenant=None)))
        assert (no_tenant.answer.status, no_tenant.answer.reason) == (403, "missing_tenant_claim")

    async def test_policy_store_down_fails_closed(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        policies: FakePolicies,
    ) -> None:
        policies.unavailable = True
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token()))
        assert (outcome.answer.status, outcome.answer.reason) == (503, "tenant_store_unavailable")

    async def test_kill_switch_unreadable_fails_closed(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        switches: FakeSwitches,
    ) -> None:
        switches.unavailable = True
        authorizer = build(Mode.ENFORCE)
        mcp = await authorizer.authorize(_request(make_token()))
        a2a = await authorizer.authorize(_request(make_token(), route="a2a", path="/a2a/x"))
        assert mcp.answer.reason == a2a.answer.reason == "kill_switch_unavailable"
        assert mcp.answer.status == 503

    async def test_invalid_body(
        self, build: Callable[[Mode], Authorizer], make_token: Callable[..., str]
    ) -> None:
        outcome = await build(Mode.ENFORCE).authorize(_request(make_token(), b"{not json"))
        assert (outcome.answer.status, outcome.answer.reason) == (400, "invalid_jsonrpc")

    async def test_a2a_tenant_mismatch(
        self, build: Callable[[Mode], Authorizer], make_token: Callable[..., str]
    ) -> None:
        request = _request(make_token(), route="a2a", path="/a2a/tenants/other.com/agents/x")
        outcome = await build(Mode.ENFORCE).authorize(request)
        assert outcome.answer.reason == "tenant_mismatch"
        assert not outcome.filter_tools


class TestReport:
    async def test_records_deny_but_allows_and_does_not_filter(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        audit: RecordingAudit,
    ) -> None:
        body = _body(_tool_call("update_stage"))
        outcome = await build(Mode.REPORT).authorize(_request(make_token(), body))
        assert outcome.answer.allowed
        assert not outcome.filter_tools
        assert (outcome.evaluated.allowed, outcome.evaluated.reason) == (False, "tool_not_allowed")
        assert not audit.events[-1].enforced

    async def test_records_missing_token(
        self, build: Callable[[Mode], Authorizer], audit: RecordingAudit
    ) -> None:
        outcome = await build(Mode.REPORT).authorize(_request(None))
        assert outcome.answer.allowed
        assert audit.events[-1].decision.reason == "missing_token"
        assert build(Mode.REPORT).mode is Mode.REPORT

    @pytest.mark.parametrize(
        ("switches_on", "reason"),
        [
            (KillSwitches(all_traffic=True), "killed_all"),
            (KillSwitches(tenants=frozenset({"acme.com"})), "killed_tenant"),
            (KillSwitches(clients=frozenset({"claude"})), "killed_client"),
            (KillSwitches(users=frozenset({"REP@ACME.COM"})), "killed_user"),
            (KillSwitches(tools=frozenset({"get_deal"})), "killed_tool"),
        ],
    )
    async def test_kill_switches_apply_in_report_mode(
        self,
        *,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        switches: FakeSwitches,
        audit: RecordingAudit,
        switches_on: KillSwitches,
        reason: str,
    ) -> None:
        # mcp-server has no kill switches: recording them without refusing would leave none.
        switches.switches = switches_on
        outcome = await build(Mode.REPORT).authorize(
            _request(make_token(), _body(_tool_call("get_deal")))
        )
        assert (outcome.answer.allowed, outcome.answer.reason) == (False, reason)
        assert audit.events[-1].enforced

    async def test_unreadable_kill_switches_refuse_in_report_mode(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        switches: FakeSwitches,
    ) -> None:
        switches.unavailable = True
        for route, path in (("mcp", "/mcp"), ("a2a", "/a2a/tenants/acme.com/agents/x")):
            outcome = await build(Mode.REPORT).authorize(
                _request(make_token(), route=route, path=path)
            )
            assert (outcome.answer.allowed, outcome.answer.reason) == (
                False,
                "kill_switch_unavailable",
            )


class TestUnexpectedErrors:
    async def test_fail_closed_and_audited(
        self,
        build: Callable[[Mode], Authorizer],
        make_token: Callable[..., str],
        policies: FakePolicies,
        audit: RecordingAudit,
    ) -> None:
        async def broken(tenant: str) -> None:
            raise RuntimeError("bug")

        policies.load = broken  # type: ignore[method-assign]
        body = _body(_tool_call("x"))
        enforced = await build(Mode.ENFORCE).authorize(_request(make_token(), body))
        assert (enforced.answer.allowed, enforced.answer.reason, enforced.answer.status) == (
            False,
            "internal_error",
            503,
        )
        assert audit.events[-1].decision.reason == "internal_error"
        reported = await build(Mode.REPORT).authorize(_request(make_token(), body))
        assert (reported.answer.allowed, reported.evaluated.reason) == (True, "internal_error")


class TestParseRpcCalls:
    def test_empty_body(self) -> None:
        assert parse_rpc_calls(b"  ") == ()

    def test_batch_and_responses(self) -> None:
        body = _body(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 9, "result": {}},
            _tool_call("get_deal", {"b": 2, "a": 1}),
        )
        calls = parse_rpc_calls(body)
        assert [c.method for c in calls] == ["tools/list", "tools/call"]
        same = parse_rpc_calls(_body(_tool_call("get_deal", {"a": 1, "b": 2})))
        assert calls[1].arguments_sha256 == same[0].arguments_sha256

    def test_tools_call_without_params_or_name(self) -> None:
        bare = parse_rpc_calls(_body({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}))
        assert bare[0].tool is None
        nameless = parse_rpc_calls(
            _body({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}})
        )
        assert nameless[0].tool is None
        assert nameless[0].arguments_sha256 is None

    @pytest.mark.parametrize(
        "body",
        [
            b"[]",
            b"\xff",
            b'{"id": 1, "method": "x"}',
            b'{"jsonrpc": "2.0", "method": 5}',
            b'["x"]',
            b"[" * 100_000,
        ],
    )
    def test_invalid(self, body: bytes) -> None:
        with pytest.raises(InvalidRpcBodyError):
            parse_rpc_calls(body)

    def test_arguments_too_deep_to_hash(self) -> None:
        deep: Any = []
        for _ in range(50_000):
            deep = [deep]
        with pytest.raises(InvalidRpcBodyError):
            _call("tools/call", {"name": "get_deal", "arguments": deep})
