"""Authorize one request that agentgateway sends to gateway-authz.

agentgateway calls gateway-authz before every request on an Agent Gateway route
(external authorization). This use case verifies the bearer token, works out the
caller, applies kill switches and the tenant's policy, and records the decision.

In ``report`` mode every decision is recorded and tools/list is not cut, but only the
denies in ``ALWAYS_ENFORCED`` are applied: the kill switches, which exist only here and
must work from day one. That is the design's report-only period (step 1.38): at most
30 days of comparing gateway-authz's decisions with mcp-server's own checks, then
``enforce``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from application._warnings import DependencyWarnings
from domain.caller import Caller, CallerError, caller_from_claims
from domain.evaluation import Decision, RpcCall, evaluate_a2a, evaluate_mcp
from domain.policy import KillSwitches
from domain.ports import (
    AuditEvent,
    AuditSink,
    KillSwitchSource,
    KillSwitchUnavailableError,
    TenantPolicySource,
    TenantPolicyUnavailableError,
    TokenInvalidError,
    TokenVerifier,
    TokenVerifierUnavailableError,
)

__all__ = [
    "ALWAYS_ENFORCED",
    "AuthorizationRequest",
    "Authorizer",
    "InvalidRpcBodyError",
    "Mode",
    "Outcome",
    "bearer_token",
    "parse_rpc_calls",
    "unavailable_decision",
]

Route = Literal["mcp", "a2a", "egress"]

_logger = logging.getLogger(__name__)

# Denies applied in report mode too. mcp-server and a2a-server have no kill switches of
# their own, so recording these without refusing would leave the platform with none.
ALWAYS_ENFORCED = frozenset(
    {
        "killed_all",
        "killed_tenant",
        "killed_client",
        "killed_user",
        "killed_tool",
        "killed_target",
        "kill_switch_unavailable",
    }
)


class Mode(StrEnum):
    ENFORCE = "enforce"
    REPORT = "report"


class AuthorizationRequest(BaseModel):
    """What agentgateway forwarded about the original request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    route: Route
    http_method: str
    path: str
    authorization: str | None = None
    body: bytes = b""
    session_present: bool = False
    trace_id: str | None = None


class Outcome(BaseModel):
    """What to answer agentgateway, and what was decided (they differ in report mode)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    answer: Decision
    evaluated: Decision
    enforced: bool

    @property
    def filter_tools(self) -> bool:
        """Whether agentgateway should cut tools/list to ``answer.tools``."""
        return self.enforced and self.answer.tools is not None


class InvalidRpcBodyError(Exception):
    """The body is not a JSON-RPC request, notification, response or batch of them."""


class _Refused(Exception):
    def __init__(self, decision: Decision, caller: Caller | None = None) -> None:
        super().__init__(decision.reason)
        self.decision = decision
        self.caller = caller


class Authorizer:
    """One decision per request; fails closed on every error it can name."""

    def __init__(
        self,
        *,
        verifier: TokenVerifier,
        policies: TenantPolicySource,
        switches: KillSwitchSource,
        audit: AuditSink,
        mode: Mode,
    ) -> None:
        self._verifier = verifier
        self._policies = policies
        self._switches = switches
        self._audit = audit
        self._mode = mode
        self._warnings = DependencyWarnings(_logger)

    @property
    def mode(self) -> Mode:
        return self._mode

    async def authorize(self, request: AuthorizationRequest) -> Outcome:
        started = time.perf_counter()
        caller: Caller | None = None
        calls: tuple[RpcCall, ...] = ()
        try:
            caller = await self._caller(request.authorization)
            if request.route == "mcp":
                calls = _calls_or_refuse(request.body)
                decision = await self._decide_mcp(caller, calls)
            else:
                decision = evaluate_a2a(caller, self._current_switches(), request.path)
        except _Refused as refused:
            decision = refused.decision
            caller = caller or refused.caller
            if decision.status == 503:
                self._warnings.unavailable(
                    route=request.route, reason=decision.reason, detail=decision.detail or ""
                )
        except Exception:
            _logger.exception(
                "authorization failed unexpectedly",
                extra={"event_type": "authz.internal_error", "route": request.route},
            )
            decision = Decision.deny("internal_error", status=503)
        enforced = self._mode is Mode.ENFORCE or (
            not decision.allowed and decision.reason in ALWAYS_ENFORCED
        )
        answer = decision if enforced else Decision.allow(decision.tools)
        self._audit.record(
            AuditEvent(
                route=request.route,
                mode=self._mode.value,
                decision=decision,
                enforced=enforced,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                http_method=request.http_method,
                path=request.path,
                caller=caller,
                calls=calls,
                session_present=request.session_present,
                trace_id=request.trace_id,
            )
        )
        return Outcome(answer=answer, evaluated=decision, enforced=enforced)

    async def _caller(self, authorization: str | None) -> Caller:
        token = bearer_token(authorization)
        if token is None:
            raise _Refused(Decision.deny("missing_token", status=401))
        try:
            # A key-set refresh is a blocking HTTP fetch; keep it off the event loop.
            claims = await asyncio.to_thread(self._verifier.verify, token)
        except TokenInvalidError as exc:
            raise _Refused(Decision.deny(exc.reason, status=401)) from exc
        except TokenVerifierUnavailableError as exc:
            raise _Refused(unavailable_decision("jwks_unavailable", exc)) from exc
        try:
            return caller_from_claims(claims)
        except CallerError as exc:
            status = 401 if exc.reason == "invalid_token_use" else 403
            raise _Refused(Decision.deny(exc.reason, status=status)) from exc

    async def _decide_mcp(self, caller: Caller, calls: tuple[RpcCall, ...]) -> Decision:
        switches = self._current_switches()
        try:
            policy = await self._policies.load(caller.tenant)
        except TenantPolicyUnavailableError as exc:
            raise _Refused(unavailable_decision("tenant_store_unavailable", exc)) from exc
        return evaluate_mcp(caller, policy, switches, calls)

    def _current_switches(self) -> KillSwitches:
        try:
            return self._switches.current()
        except KillSwitchUnavailableError as exc:
            raise _Refused(unavailable_decision("kill_switch_unavailable", exc)) from exc


def unavailable_decision(reason: str, exc: Exception) -> Decision:
    """503 with the cause kept for the audit line and the warning, never for the client."""
    return Decision.deny(reason, status=503, detail=(str(exc) or type(exc).__name__)[:64])


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _calls_or_refuse(body: bytes) -> tuple[RpcCall, ...]:
    try:
        return parse_rpc_calls(body)
    except InvalidRpcBodyError as exc:
        raise _Refused(Decision.deny("invalid_jsonrpc", status=400)) from exc


def parse_rpc_calls(body: bytes) -> tuple[RpcCall, ...]:
    """The JSON-RPC requests in an MCP POST body. Empty for GET and DELETE.

    Responses and notifications carry no method we authorize beyond the connection
    itself; they yield nothing. A batch (allowed before MCP 2025-06-18) yields each
    request, and one refused request refuses the batch.
    """
    if not body.strip():
        return ()
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InvalidRpcBodyError("body is not JSON") from exc
    messages = payload if isinstance(payload, list) else [payload]
    if not messages:
        raise InvalidRpcBodyError("empty batch")
    calls: list[RpcCall] = []
    for message in messages:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise InvalidRpcBodyError("not a JSON-RPC 2.0 message")
        method = message.get("method")
        if method is None:
            continue  # a response from the client, e.g. to an elicitation
        if not isinstance(method, str) or not method:
            raise InvalidRpcBodyError("method must be a string")
        calls.append(_call(method, message.get("params")))
    return tuple(calls)


def _call(method: str, params: Any) -> RpcCall:
    if method != "tools/call":
        return RpcCall(method=method)
    if not isinstance(params, dict):
        return RpcCall(method=method)
    name = params.get("name")
    tool = name if isinstance(name, str) and name else None
    arguments = params.get("arguments")
    digest = None
    if arguments is not None:
        try:
            canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
        except (RecursionError, ValueError) as exc:
            raise InvalidRpcBodyError("arguments cannot be serialised") from exc
        digest = hashlib.sha256(canonical.encode()).hexdigest()
    return RpcCall(method=method, tool=tool, arguments_sha256=digest)
