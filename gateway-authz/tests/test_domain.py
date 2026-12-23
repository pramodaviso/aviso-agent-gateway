from __future__ import annotations

from typing import Any

import pytest

from conftest import policy, user_claims
from domain.caller import Caller, CallerError, caller_from_claims, is_service_account
from domain.evaluation import RpcCall, evaluate_a2a, evaluate_mcp
from domain.policy import ClientPolicy, KillSwitches


def _caller(**overrides: Any) -> Caller:
    return caller_from_claims(user_claims(**overrides))


def _call(tool: str) -> tuple[RpcCall, ...]:
    return (RpcCall(method="tools/call", tool=tool),)


class TestCaller:
    def test_user_token(self) -> None:
        caller = _caller()
        assert caller.tenant == "acme.com"
        assert caller.client_id == "claude"
        assert caller.channel == "user_oauth"
        assert caller.user == "rep@acme.com"
        assert caller.token_id == "jti-1"

    def test_service_token_has_no_user(self) -> None:
        caller = _caller(token_use="service", sub="lm-gateway", client_id="lm-gateway")
        assert caller.channel == "service_account"
        assert caller.user is None

    def test_azp_names_the_client_when_client_id_is_absent(self) -> None:
        assert _caller(client_id=None, azp="okta-gw").client_id == "okta-gw"

    @pytest.mark.parametrize(
        ("overrides", "reason"),
        [
            ({"token_use": "id"}, "invalid_token_use"),
            ({"nonce": "n"}, "invalid_token_use"),
            ({"sub": " "}, "missing_subject"),
            ({"tenant": None}, "missing_tenant_claim"),
            ({"client_id": None}, "missing_client"),
        ],
    )
    def test_refusals(self, overrides: dict[str, Any], reason: str) -> None:
        with pytest.raises(CallerError) as exc:
            caller_from_claims(user_claims(**overrides))
        assert exc.value.reason == reason

    @pytest.mark.parametrize(
        ("claims", "client", "expected"),
        [
            ({"channel_mode": "service_account"}, None, True),
            ({"gty": "client-credentials", "sub": "x"}, None, True),
            ({"typ": "client_credentials", "sub": "x"}, None, True),
            ({}, None, True),
            ({"sub": "svc", "azp": "svc"}, None, True),
            ({"sub": "svc"}, "svc", True),
            ({"sub": "rep", "client_id": "claude"}, "claude", False),
            ({"token_use": "user_assertion", "sub": "x"}, "x", False),
        ],
    )
    def test_service_account_rule(
        self, claims: dict[str, Any], client: str | None, expected: bool
    ) -> None:
        assert is_service_account(claims, client) is expected


class TestEvaluateMcp:
    def test_allows_and_lists_tools(self) -> None:
        decision = evaluate_mcp(_caller(), policy(), KillSwitches(), ())
        assert decision.allowed
        assert decision.tools == {"get_deal", "list_deals", "forecast_summary"}

    def test_allowed_tool_call(self) -> None:
        assert evaluate_mcp(_caller(), policy(), KillSwitches(), _call("get_deal")).allowed

    def test_tool_outside_allow_list(self) -> None:
        decision = evaluate_mcp(_caller(), policy(), KillSwitches(), _call("update_stage"))
        assert (decision.allowed, decision.reason, decision.status) == (
            False,
            "tool_not_allowed",
            403,
        )

    def test_tool_call_without_name(self) -> None:
        calls = (RpcCall(method="tools/call"),)
        assert (
            evaluate_mcp(_caller(), policy(), KillSwitches(), calls).reason == "missing_tool_name"
        )

    def test_other_methods_are_not_tool_checked(self) -> None:
        calls = (RpcCall(method="tools/list"), RpcCall(method="initialize"))
        assert evaluate_mcp(_caller(), policy(), KillSwitches(), calls).allowed

    def test_client_tools_intersect_tenant_tools(self) -> None:
        tenant = policy(clients={"claude": ClientPolicy(tools=frozenset({"get_deal", "other"}))})
        decision = evaluate_mcp(_caller(), tenant, KillSwitches(), ())
        assert decision.tools == {"get_deal"}

    def test_star_client_row_applies(self) -> None:
        tenant = policy(clients={"*": ClientPolicy(tools=frozenset({"list_deals"}))})
        assert evaluate_mcp(_caller(), tenant, KillSwitches(), ()).tools == {"list_deals"}

    @pytest.mark.parametrize(
        ("tenant_overrides", "reason"),
        [
            ({"suspended": True}, "tenant_suspended"),
            ({"channels": ["service_account"]}, "channel_not_allowed"),
            ({"suspended_clients": ["claude"]}, "client_suspended"),
            ({"clients": {"okta": {}}}, "client_not_allowed"),
            ({"clients": {"claude": {"suspended": True}}}, "client_suspended"),
            ({"clients": {"claude": {"channels": ["service_account"]}}}, "channel_not_allowed"),
            ({"suspended_users": ["rep@acme.com"]}, "user_suspended"),
        ],
    )
    def test_tenant_refusals(self, tenant_overrides: dict[str, Any], reason: str) -> None:
        decision = evaluate_mcp(_caller(), policy(**tenant_overrides), KillSwitches(), ())
        assert (decision.allowed, decision.reason) == (False, reason)

    def test_missing_policy(self) -> None:
        assert evaluate_mcp(_caller(), None, KillSwitches(), ()).reason == "missing_tenant_policy"

    @pytest.mark.parametrize(
        ("switches", "reason"),
        [
            (KillSwitches(all_traffic=True), "killed_all"),
            (KillSwitches(tenants=frozenset({"acme.com"})), "killed_tenant"),
            (KillSwitches(clients=frozenset({"claude"})), "killed_client"),
            (KillSwitches(users=frozenset({"rep@acme.com"})), "killed_user"),
        ],
    )
    def test_kill_switches_come_first(self, switches: KillSwitches, reason: str) -> None:
        assert evaluate_mcp(_caller(), policy(), switches, ()).reason == reason

    def test_killed_tool_is_hidden_and_refused(self) -> None:
        switches = KillSwitches(tools=frozenset({"get_deal"}))
        listed = evaluate_mcp(_caller(), policy(), switches, ())
        assert listed.tools is not None
        assert "get_deal" not in listed.tools
        assert (
            evaluate_mcp(_caller(), policy(), switches, _call("get_deal")).reason == "killed_tool"
        )


class TestEvaluateA2a:
    def test_same_tenant_path(self) -> None:
        assert evaluate_a2a(_caller(), KillSwitches(), "/a2a/tenants/acme.com/agents/x").allowed

    def test_other_tenant_path(self) -> None:
        decision = evaluate_a2a(_caller(), KillSwitches(), "/a2a/tenants/other.com/agents/x")
        assert decision.reason == "tenant_mismatch"

    @pytest.mark.parametrize(
        "path",
        [
            "/a2a/v1/tenants/other.com/settings",
            "/a2a/tenants/other.com",
            "/a2a/tenants/other.com?x=1",
        ],
    )
    def test_other_tenant_through_every_path_form(self, path: str) -> None:
        assert evaluate_a2a(_caller(), KillSwitches(), path).reason == "tenant_mismatch"

    def test_v1_alias_same_tenant(self) -> None:
        assert evaluate_a2a(_caller(), KillSwitches(), "/a2a/v1/tenants/acme.com/agents").allowed

    @pytest.mark.parametrize(
        "path",
        [
            "/a2a/.well-known/agent-card.json",
            "/a2a/v1/.well-known/jwks.json",
            "/a2a/openapi.json",
            "/a2a/debug/whoami",
            "/a2a/demo",
            "/a2a/demo/fonts/x.woff2",
            "/a2a/tenants/acme.com/",
            "/a2a/tenants/acme.com/agents/x?y=1",
        ],
    )
    def test_known_paths_without_a_tenant_are_allowed(self, path: str) -> None:
        assert evaluate_a2a(_caller(), KillSwitches(), path).allowed

    def test_unknown_path_without_a_tenant_is_refused(self) -> None:
        decision = evaluate_a2a(_caller(), KillSwitches(), "/a2a/agents/x")
        assert (decision.allowed, decision.reason, decision.status) == (
            False,
            "path_not_allowed",
            403,
        )

    @pytest.mark.parametrize(
        "path",
        [
            "/a2a/%74enants/other.com/agents/x",
            "/a2a/tenants/other%2Ecom/agents/x",
            "/a2a/tenants%2Fother.com/agents/x",
            "/a2a//tenants/other.com/agents/x",
            "/a2a/tenants/acme.com/../other.com/agents/x",
            "/a2a/./tenants/other.com",
            "/a2a/tenants/acme.com/..",
            "/a2a/tenants\\other.com",
            "/other/tenants/other.com",
        ],
    )
    def test_paths_it_cannot_read_are_refused(self, path: str) -> None:
        decision = evaluate_a2a(_caller(), KillSwitches(), path)
        assert (decision.allowed, decision.reason, decision.status) == (
            False,
            "invalid_path",
            400,
        )

    def test_kill_switch(self) -> None:
        switches = KillSwitches(tenants=frozenset({"acme.com"}))
        assert evaluate_a2a(_caller(), switches, "/a2a/x").reason == "killed_tenant"
