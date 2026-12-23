"""What the authorizer needs from the outside world. Adapters live in ``infrastructure``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict

from domain.caller import Caller
from domain.egress import EgressCaller, EgressTarget
from domain.evaluation import Decision, RpcCall
from domain.policy import KillSwitches, TenantPolicy

__all__ = [
    "AuditEvent",
    "AuditSink",
    "ConnectRequiredError",
    "CredentialRefusedError",
    "CredentialSource",
    "CredentialUnavailableError",
    "EgressTargetSource",
    "EgressTargetUnavailableError",
    "KillSwitchSource",
    "KillSwitchUnavailableError",
    "TenantPolicySource",
    "TenantPolicyUnavailableError",
    "TokenInvalidError",
    "TokenVerifier",
    "TokenVerifierUnavailableError",
]


class TokenInvalidError(Exception):
    """The bearer token failed verification. ``reason`` is audited, never the token."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TokenVerifierUnavailableError(Exception):
    """The signing keys could not be fetched. Refused as unavailable (503), not as a bad token."""


class TenantPolicyUnavailableError(Exception):
    """The policy store could not answer. The request is denied, not guessed."""


class KillSwitchUnavailableError(Exception):
    """The kill-switch list could not be read. Every request is denied until it can."""


class TokenVerifier(Protocol):
    def verify(self, token: str) -> Mapping[str, Any]:
        """Return the verified claims or raise :class:`TokenInvalidError`."""
        ...


class TenantPolicySource(Protocol):
    async def load(self, tenant: str) -> TenantPolicy | None:
        """The tenant's policy, ``None`` when it has none, or raise unavailable."""
        ...


class KillSwitchSource(Protocol):
    def current(self) -> KillSwitches:
        """The switches in force now, or raise :class:`KillSwitchUnavailableError`."""
        ...


class EgressTargetUnavailableError(Exception):
    """The target list could not be read. Egress is refused until it can."""


class EgressTargetSource(Protocol):
    def get(self, target_id: str) -> EgressTarget | None:
        """The target, ``None`` when unknown, or raise unavailable."""
        ...


class ConnectRequiredError(Exception):
    """The user has no live connection for the target: they must connect (again)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class CredentialRefusedError(Exception):
    """The exchange or the broker refused this caller. ``reason`` is audited."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class CredentialUnavailableError(Exception):
    """The exchange or the broker could not answer. The call is refused, never guessed."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class CredentialSource(Protocol):
    async def access_token(
        self, egress_token: str, caller: EgressCaller, target: EgressTarget, decision_id: str
    ) -> str:
        """The user's own access token for the target, released for this one call."""
        ...


class AuditEvent(BaseModel):
    """One decision, as written to the audit trail. Never holds a token or arguments."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    route: str
    mode: str
    decision: Decision
    enforced: bool
    latency_ms: float
    http_method: str
    path: str
    caller: Caller | None = None
    calls: tuple[RpcCall, ...] = ()
    session_present: bool = False
    trace_id: str | None = None
    # Egress only.
    egress_caller: EgressCaller | None = None
    target_id: str | None = None
    decision_id: str | None = None


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None: ...
