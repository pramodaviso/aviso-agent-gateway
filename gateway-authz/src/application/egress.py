"""Authorize one outbound call to a customer target and attach the user's own token.

agentgateway's egress route calls ``/authz/egress`` before every request. This use case:

1. verifies the user-context token (aud = the gateway's egress) and reads the caller;
2. finds the target from the path and applies kill switches and the minimum policy;
3. asks the credential source for the user's token for that target, for this one
   decision (auth-service-ms exchange for aud = broker, then the broker's release);
4. records the decision with its id. The broker records the same id.

Egress always enforces: report-only (step 1.38) applies to inbound routes only, because
an outbound call that should have been refused cannot be taken back.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Callable

from pydantic import BaseModel, ConfigDict

from application._warnings import DependencyWarnings
from application.authorize import (
    AuthorizationRequest,
    InvalidRpcBodyError,
    bearer_token,
    parse_rpc_calls,
    unavailable_decision,
)
from domain.egress import (
    EgressCaller,
    EgressCallerError,
    EgressTarget,
    egress_caller_from_claims,
    evaluate_egress,
    target_id_from_path,
)
from domain.evaluation import Decision, RpcCall
from domain.policy import KillSwitches
from domain.ports import (
    AuditEvent,
    AuditSink,
    ConnectRequiredError,
    CredentialRefusedError,
    CredentialSource,
    CredentialUnavailableError,
    EgressTargetSource,
    EgressTargetUnavailableError,
    KillSwitchSource,
    KillSwitchUnavailableError,
    TokenInvalidError,
    TokenVerifier,
    TokenVerifierUnavailableError,
)

__all__ = ["CREDENTIAL_REFUSALS", "EgressAuthorizer", "EgressOutcome"]

_logger = logging.getLogger(__name__)

# The only refusal reasons a credential error may surface to clients and metrics. The
# upstream's own wording goes to the audit line (``Decision.detail``), length-capped.
CREDENTIAL_REFUSALS = frozenset({"credential_refused"})


class EgressOutcome(BaseModel):
    """The decision, its id, and on allow the token for the upstream request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: Decision
    decision_id: str
    target_id: str | None = None
    upstream_token: str | None = None


class _Refused(Exception):
    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class EgressAuthorizer:
    def __init__(
        self,
        *,
        verifier: TokenVerifier,
        targets: EgressTargetSource,
        switches: KillSwitchSource,
        credentials: CredentialSource,
        audit: AuditSink,
        new_id: Callable[[], str] = lambda: str(uuid.uuid4()),
    ) -> None:
        self._verifier = verifier
        self._targets = targets
        self._switches = switches
        self._credentials = credentials
        self._audit = audit
        self._new_id = new_id
        self._warnings = DependencyWarnings(_logger)

    async def authorize(self, request: AuthorizationRequest) -> EgressOutcome:
        started = time.perf_counter()
        decision_id = self._new_id()
        target_id = target_id_from_path(request.path)
        caller: EgressCaller | None = None
        calls: tuple[RpcCall, ...] = ()
        upstream: str | None = None
        try:
            token = bearer_token(request.authorization)
            if token is None:
                raise _Refused(Decision.deny("missing_token", status=401))
            caller = await self._caller(token)
            try:
                calls = parse_rpc_calls(request.body)
            except InvalidRpcBodyError as exc:
                raise _Refused(Decision.deny("invalid_jsonrpc", status=400)) from exc
            target = self._target(target_id)
            decision = evaluate_egress(caller, target, self._current_switches(), calls)
            if decision.allowed and target is not None:
                upstream = await self._release(token, caller, target, decision_id)
        except _Refused as refused:
            decision = refused.decision
            upstream = None
            if decision.status == 503:
                self._warnings.unavailable(
                    route="egress", reason=decision.reason, detail=decision.detail or ""
                )
        except Exception:
            _logger.exception(
                "egress authorization failed unexpectedly",
                extra={"event_type": "authz.internal_error", "route": "egress"},
            )
            decision = Decision.deny("internal_error", status=503)
            upstream = None
        self._audit.record(
            AuditEvent(
                route="egress",
                mode="enforce",
                decision=decision,
                enforced=True,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                http_method=request.http_method,
                path=request.path,
                calls=calls,
                session_present=request.session_present,
                trace_id=request.trace_id,
                egress_caller=caller,
                target_id=target_id,
                decision_id=decision_id,
            )
        )
        return EgressOutcome(
            decision=decision,
            decision_id=decision_id,
            target_id=target_id,
            upstream_token=upstream if decision.allowed else None,
        )

    async def _caller(self, token: str) -> EgressCaller:
        try:
            claims = await asyncio.to_thread(self._verifier.verify, token)
        except TokenInvalidError as exc:
            raise _Refused(Decision.deny(exc.reason, status=401)) from exc
        except TokenVerifierUnavailableError as exc:
            raise _Refused(unavailable_decision("jwks_unavailable", exc)) from exc
        try:
            return egress_caller_from_claims(claims)
        except EgressCallerError as exc:
            status = 401 if exc.reason == "invalid_token_use" else 403
            raise _Refused(Decision.deny(exc.reason, status=status)) from exc

    def _target(self, target_id: str | None) -> EgressTarget | None:
        if target_id is None:
            return None
        try:
            return self._targets.get(target_id)
        except EgressTargetUnavailableError as exc:
            raise _Refused(unavailable_decision("target_store_unavailable", exc)) from exc

    def _current_switches(self) -> KillSwitches:
        try:
            return self._switches.current()
        except KillSwitchUnavailableError as exc:
            raise _Refused(unavailable_decision("kill_switch_unavailable", exc)) from exc

    async def _release(
        self, token: str, caller: EgressCaller, target: EgressTarget, decision_id: str
    ) -> str:
        try:
            return await self._credentials.access_token(token, caller, target, decision_id)
        except ConnectRequiredError as exc:
            # The fixed reason the web app turns into "Connect <target>" (step 1.20).
            raise _Refused(Decision.deny("connect_required", status=403)) from exc
        except CredentialRefusedError as exc:
            raise _Refused(Decision.deny("credential_refused", detail=exc.reason[:64])) from exc
        except CredentialUnavailableError as exc:
            raise _Refused(unavailable_decision("credential_unavailable", exc)) from exc
