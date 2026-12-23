"""Tenant MCP policy and kill switches.

``TenantPolicy`` has the same shape as mcp-server's ``mcp_policy`` document (its
``domain/value_objects/tenant_policy.py``), which gateway-authz reads through
mcp-server's internal tenant API. ``extra="forbid"``: a field this code does not know,
such as a new kind of suspension, makes the policy unreadable, and an unreadable policy
is denied rather than half applied.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator

from domain.caller import ChannelMode

__all__ = ["ClientPolicy", "KillSwitches", "TenantPolicy"]


class ClientPolicy(BaseModel):
    """Per-client overrides. Omitted tools or channels inherit the tenant row."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tools: frozenset[str] | None = None
    channels: frozenset[ChannelMode] | None = None
    suspended: bool = False


class TenantPolicy(BaseModel):
    """One tenant's channels, tools and quotas. Quotas are enforced by mcp-server in M1."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    channels: frozenset[ChannelMode]
    suspended: bool = False
    tools: frozenset[str] = Field(default_factory=frozenset)
    clients: dict[str, ClientPolicy] = Field(default_factory=dict)
    suspended_users: frozenset[str] = Field(default_factory=frozenset)
    suspended_clients: frozenset[str] = Field(default_factory=frozenset)
    per_tenant_rpm: Annotated[int, Field(ge=0)] | None = None
    per_client_rpm: Annotated[int, Field(ge=0)] | None = None
    per_user_rpm: Annotated[int, Field(ge=0)] | None = None
    per_tool_rpm: Annotated[int, Field(ge=0)] | None = None
    max_in_flight: Annotated[int, Field(ge=0)] | None = None

    def client(self, client_id: str) -> ClientPolicy | None:
        """The client's row, else the ``*`` row, else none."""
        if client_id in self.clients:
            return self.clients[client_id]
        return self.clients.get("*")


class KillSwitches(BaseModel):
    """Platform-wide cut-offs, applied before any tenant policy.

    Each list turns something off everywhere at once (target design, S17 "Someone pulls
    the plug"). Tools are matched by the name the client sees.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    all_traffic: bool = False
    tenants: frozenset[str] = Field(default_factory=frozenset)
    clients: frozenset[str] = Field(default_factory=frozenset)
    users: frozenset[str] = Field(default_factory=frozenset)
    tools: frozenset[str] = Field(default_factory=frozenset)
    # Egress: customer targets (registry ids) turned off for everyone.
    targets: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("users")
    @classmethod
    def _users_lower_case(cls, users: frozenset[str]) -> frozenset[str]:
        # Usernames are email addresses: one user, however the operator or the token
        # spells it. Inbound and egress both compare lower-cased.
        return frozenset(user.strip().lower() for user in users)
