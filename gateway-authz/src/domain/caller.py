"""Who is calling, read from verified token claims.

These rules are a port of mcp-server's (``shared/auth/principal.py``,
``auth_token_map_client.channel_mode_for_bearer`` and the registrar's
``_client_id_from``). Keep them in step: report-only compares gateway-authz's
decisions with mcp-server's, and a rule that differs shows up there as a change.

mcp-server also asks auth-service-ms's token map who the caller is, which can change
the client, user or channel. gateway-authz does not, yet; see docs/architecture.md.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "ACCEPTED_TOKEN_USES",
    "Caller",
    "CallerError",
    "ChannelMode",
    "caller_from_claims",
    "is_access_token",
    "is_service_account",
]

ChannelMode = Literal["service_account", "user_oauth"]

ACCEPTED_TOKEN_USES = frozenset({"access", "service", "user_assertion"})


class Caller(BaseModel):
    """The verified caller of one request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant: Annotated[str, Field(min_length=1)]
    client_id: Annotated[str, Field(min_length=1)]
    user: str | None = None
    channel: ChannelMode
    subject: Annotated[str, Field(min_length=1)]
    token_id: str | None = None


class CallerError(Exception):
    """The claims do not describe a caller this gateway accepts. ``reason`` is audited."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def is_access_token(claims: Mapping[str, Any]) -> bool:
    """A token auth-service-ms issued for a resource server: not an ID token."""
    return claims.get("token_use") in ACCEPTED_TOKEN_USES and "nonce" not in claims


def is_service_account(claims: Mapping[str, Any], client_id: str | None) -> bool:
    """The rule A2A and MCP share for "is this a service, not a user"."""
    token_use = claims.get("token_use")
    if token_use == "service":
        return True
    if token_use in ("access", "user_assertion"):
        return False
    if claims.get("channel_mode") == "service_account":
        return True
    for name in ("gty", "typ"):
        if claims.get(name) in ("client-credentials", "client_credentials"):
            return True
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        return True
    clients = {client_id, claims.get("client_id"), claims.get("azp")}
    return subject in {c for c in clients if isinstance(c, str) and c}


def caller_from_claims(claims: Mapping[str, Any]) -> Caller:
    """Build the caller, or raise :class:`CallerError` naming what is missing."""
    if not is_access_token(claims):
        raise CallerError("invalid_token_use")
    subject = _text(claims.get("sub"))
    if subject is None:
        raise CallerError("missing_subject")
    tenant = _text(claims.get("tenant"))
    if tenant is None:
        raise CallerError("missing_tenant_claim")
    client_id = _text(claims.get("client_id")) or _text(claims.get("azp"))
    if client_id is None:
        raise CallerError("missing_client")
    channel: ChannelMode = (
        "service_account" if is_service_account(claims, client_id) else "user_oauth"
    )
    return Caller(
        tenant=tenant,
        client_id=client_id,
        user=subject if channel == "user_oauth" else None,
        channel=channel,
        subject=subject,
        token_id=_text(claims.get("jti")),
    )


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
