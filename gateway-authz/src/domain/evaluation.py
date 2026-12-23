"""The authorization decision for one request through the Agent Gateway.

Pure functions over verified inputs: no I/O. The MCP rules are mcp-server's
``TenantAccessService.require``, ``tool_names`` and ``CallGate.authorize_tool_call``,
plus the platform kill switches, in that order. Quotas, node scope and in-flight slots
stay in mcp-server in M1.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from domain.caller import Caller
from domain.policy import KillSwitches, TenantPolicy

__all__ = [
    "Decision",
    "RpcCall",
    "evaluate_a2a",
    "evaluate_mcp",
    "kill_switch_reason",
]

Route = Literal["mcp", "a2a"]

# /a2a/tenants/<tenant>/... and its /a2a/v1/tenants/<tenant>/... alias (a2a-server's
# presentation/paths.py and api_v1.py): the tenant this request is addressed to.
_A2A_TENANT_PATH = re.compile(r"^/a2a/(?:v1/)?tenants/(?P<tenant>[^/]+)(?:/|$)")
# a2a-server's public routes that name no tenant (cards.py, system.py, openapi.py,
# demo.py), with their /a2a/v1 aliases. Any other /a2a path that does not name a tenant
# is refused: a path this check cannot read must not reach a2a-server unchecked.
_A2A_TENANTLESS_PATH = re.compile(
    r"^/a2a/(?:v1/)?(?:\.well-known/agent-card\.json|\.well-known/jwks\.json|openapi\.json"
    r"|debug/whoami|demo(?:/[^/]+)*)$"
)


class RpcCall(BaseModel):
    """One JSON-RPC request in the body: its method and, for tools/call, the tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: Annotated[str, Field(min_length=1)]
    tool: str | None = None
    # SHA-256 of the canonical JSON arguments. Audited instead of the arguments.
    arguments_sha256: str | None = None


class Decision(BaseModel):
    """Allow or deny, why, and on allow the tools the caller may see."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason: Annotated[str, Field(min_length=1)]
    # HTTP status agentgateway returns on deny: 401 bad token, 403 refused, 503 unknown.
    status: int = 200
    # MCP only: the tools the caller may see, after kill switches. None for A2A.
    tools: frozenset[str] | None = None
    # Audit only, never sent to the client or used as a metric label: what an upstream
    # said when it refused (bounded text), behind the fixed ``reason``.
    detail: Annotated[str, Field(max_length=64)] | None = None

    @classmethod
    def allow(cls, tools: frozenset[str] | None = None) -> Decision:
        return cls(allowed=True, reason="ok", tools=tools)

    @classmethod
    def deny(cls, reason: str, status: int = 403, detail: str | None = None) -> Decision:
        return cls(allowed=False, reason=reason, status=status, detail=detail)


def kill_switch_reason(caller: Caller, switches: KillSwitches) -> str | None:
    """The first kill switch that covers this caller, if any."""
    if switches.all_traffic:
        return "killed_all"
    if caller.tenant in switches.tenants:
        return "killed_tenant"
    if caller.client_id in switches.clients:
        return "killed_client"
    if caller.user is not None and caller.user.lower() in switches.users:
        return "killed_user"
    return None


def evaluate_mcp(
    caller: Caller,
    policy: TenantPolicy | None,
    switches: KillSwitches,
    calls: tuple[RpcCall, ...],
) -> Decision:
    """Decide one MCP HTTP request. ``calls`` is empty for GET (stream) and DELETE."""
    killed = kill_switch_reason(caller, switches)
    if killed is not None:
        return Decision.deny(killed)
    if policy is None:
        return Decision.deny("missing_tenant_policy")
    refused = _tenant_refusal(caller, policy)
    if refused is not None:
        return Decision.deny(refused)
    visible = _tool_names(policy, caller) - switches.tools
    for call in calls:
        if call.method != "tools/call":
            continue
        if call.tool is None:
            return Decision.deny("missing_tool_name")
        if call.tool in switches.tools:
            return Decision.deny("killed_tool")
        if call.tool not in visible:
            return Decision.deny("tool_not_allowed")
    return Decision.allow(visible)


def evaluate_a2a(caller: Caller, switches: KillSwitches, path: str) -> Decision:
    """Decide one A2A request: kill switches, then the path's tenant must be the token's.

    The agent allow-list per tenant comes from the registry's catalog at M3 (step 3.2);
    until then a2a-server's own checks decide which agents a tenant may run.
    """
    killed = kill_switch_reason(caller, switches)
    if killed is not None:
        return Decision.deny(killed)
    route = path.split("?", 1)[0]
    if not _plain_path(route):
        return Decision.deny("invalid_path", status=400)
    match = _A2A_TENANT_PATH.match(route)
    if match is None:
        if _A2A_TENANTLESS_PATH.match(route):
            return Decision.allow()
        return Decision.deny("path_not_allowed")
    if match.group("tenant") != caller.tenant:
        return Decision.deny("tenant_mismatch")
    return Decision.allow()


def _plain_path(path: str) -> bool:
    """No encoding, empty or dot segments: the path a2a-server routes is the one checked.

    Percent-encoding is refused outright rather than decoded: a server that decodes once
    more than this check would otherwise route a different path (``%74enants``, ``%2F``).
    """
    if not path.startswith("/a2a/") or "%" in path or "\\" in path:
        return False
    segments = path.split("/")[1:]
    # A trailing slash leaves one empty last segment; an empty one anywhere else is "//".
    return "" not in segments[:-1] and not {".", ".."} & set(segments)


def _tenant_refusal(caller: Caller, policy: TenantPolicy) -> str | None:
    if policy.suspended:
        return "tenant_suspended"
    if caller.channel not in policy.channels:
        return "channel_not_allowed"
    if caller.client_id in policy.suspended_clients:
        return "client_suspended"
    client = policy.client(caller.client_id)
    if policy.clients and client is None:
        return "client_not_allowed"
    if client is not None and client.suspended:
        return "client_suspended"
    if client is not None and client.channels is not None and caller.channel not in client.channels:
        return "channel_not_allowed"
    if caller.user is not None and caller.user in policy.suspended_users:
        return "user_suspended"
    return None


def _tool_names(policy: TenantPolicy, caller: Caller) -> frozenset[str]:
    client = policy.client(caller.client_id)
    if client is not None and client.tools is not None:
        return policy.tools & client.tools
    return policy.tools
