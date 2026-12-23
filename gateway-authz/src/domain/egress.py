"""Outbound calls to a customer's MCP server, as the user (target design S5, step 1.17).

Aviso chat (through the web app's back end) calls the Agent Gateway's egress route for
one customer target with a **user-context token** from auth-service-ms's exchange
(step 1.4): five minutes, aud = the gateway's egress, ``token_use`` user_context,
``act`` naming the product that asked. gateway-authz decides the call here, then gets
the user's own token for that target from the credential broker.

M1's minimum policy (step 1.19): read tools only, from the target's reviewed list;
writes are off; nothing but the MCP methods a read needs. Pure functions, no I/O.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from domain.evaluation import Decision, RpcCall
from domain.policy import KillSwitches

__all__ = [
    "EGRESS_PATH",
    "USER_CONTEXT",
    "EgressCaller",
    "EgressCallerError",
    "EgressTarget",
    "egress_caller_from_claims",
    "evaluate_egress",
    "target_id_from_path",
]

USER_CONTEXT = "user_context"
EGRESS_PATH = re.compile(r"^/egress/mcp/(?P<target>[a-z0-9][a-z0-9-]{0,62})/?$")
_TARGET_ID = r"^[a-z0-9][a-z0-9-]{0,62}$"

# What a read needs. Everything else (resources, prompts, sampling, completion, logging
# levels, tasks) stays off until a target is reviewed for it.
_ALWAYS_ALLOWED = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "notifications/initialized",
        "notifications/cancelled",
    }
)


class EgressTarget(BaseModel):
    """One customer MCP target, as reviewed (later served by the registry, step 1.43)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: Annotated[str, Field(pattern=_TARGET_ID)]
    tenant: Annotated[str, Field(min_length=1)]
    # The credential broker's id for the IdP connection that holds the user's token.
    connection: Annotated[str, Field(pattern=_TARGET_ID)]
    url: Annotated[str, Field(pattern=r"^https?://")]
    # Read tools the target's owner and Aviso reviewed. Writes are off in M1.
    read_tools: frozenset[str]
    enabled: bool = True
    timeout_seconds: Annotated[int, Field(ge=1, le=120)] = 60


class EgressCaller(BaseModel):
    """The verified user behind one egress call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant: Annotated[str, Field(min_length=1)]
    user: Annotated[str, Field(min_length=1)]
    # The product that asked (act.client_id), e.g. the web app's back end.
    client_id: Annotated[str, Field(min_length=1)]
    token_id: Annotated[str, Field(min_length=1)]
    expires_at: int
    grant_id: str | None = None
    # The token's sub, lower-cased, when it differs from ``user`` (target_username).
    # A user kill switch matches either, as it matches sub on the inbound routes.
    subject: str | None = None


class EgressCallerError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def egress_caller_from_claims(claims: Mapping[str, Any]) -> EgressCaller:
    """Only a user-context token, for one user of one tenant, with a direct actor."""
    if claims.get("token_use") != USER_CONTEXT:
        raise EgressCallerError("invalid_token_use")
    subject = _text(claims.get("sub"))
    user = _text(claims.get("target_username")) or subject
    tenant = _text(claims.get("tenant"))
    act = claims.get("act")
    actor = _text(act.get("client_id")) if isinstance(act, Mapping) else None
    token_id = _text(claims.get("jti"))
    expires_at = claims.get("exp")
    if user is None:
        raise EgressCallerError("missing_subject")
    if tenant is None:
        raise EgressCallerError("missing_tenant_claim")
    if actor is None:
        raise EgressCallerError("missing_actor")
    if isinstance(act, Mapping) and "act" in act:
        # Egress tokens come straight from a product. A chain arrives in M2 (2.8).
        raise EgressCallerError("delegation_not_allowed")
    if token_id is None or not isinstance(expires_at, int):
        raise EgressCallerError("missing_token_id")
    return EgressCaller(
        tenant=tenant,
        user=user.lower(),
        client_id=actor,
        token_id=token_id,
        expires_at=expires_at,
        grant_id=_text(claims.get("grant_id")),
        subject=subject.lower() if subject and subject.lower() != user.lower() else None,
    )


def target_id_from_path(path: str) -> str | None:
    match = EGRESS_PATH.match(path.split("?", 1)[0])
    return match.group("target") if match else None


def evaluate_egress(
    caller: EgressCaller,
    target: EgressTarget | None,
    switches: KillSwitches,
    calls: tuple[RpcCall, ...],
) -> Decision:
    """Decide one egress request. ``calls`` is empty for GET (stream) and DELETE."""
    killed = _killed(caller, target, switches)
    if killed is not None:
        return Decision.deny(killed)
    if target is None or target.tenant != caller.tenant:
        # Another tenant's target is indistinguishable from none.
        return Decision.deny("target_not_allowed")
    if not target.enabled:
        return Decision.deny("target_disabled")
    visible = target.read_tools - switches.tools
    for call in calls:
        if call.method == "tools/call":
            if call.tool is None:
                return Decision.deny("missing_tool_name")
            if call.tool in switches.tools:
                return Decision.deny("killed_tool")
            if call.tool not in visible:
                return Decision.deny("tool_not_allowed")
        elif call.method not in _ALWAYS_ALLOWED:
            return Decision.deny("method_not_allowed")
    return Decision.allow(visible)


def _killed(
    caller: EgressCaller, target: EgressTarget | None, switches: KillSwitches
) -> str | None:
    if switches.all_traffic:
        return "killed_all"
    if caller.tenant in switches.tenants:
        return "killed_tenant"
    if caller.client_id in switches.clients:
        return "killed_client"
    if caller.user in switches.users or (
        caller.subject is not None and caller.subject in switches.users
    ):
        return "killed_user"
    if target is not None and target.id in switches.targets:
        return "killed_target"
    return None


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
