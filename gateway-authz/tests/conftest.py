from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from domain.policy import KillSwitches, TenantPolicy
from domain.ports import AuditEvent, KillSwitchUnavailableError, TenantPolicyUnavailableError

ISSUER = "https://auth.test"
AUDIENCE = "https://agents.test/mcp"
LEGACY_AUDIENCE = "https://api-gateway.test/mcp"


@pytest.fixture(scope="session")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def private_pem(rsa_key: rsa.RSAPrivateKey) -> str:
    return rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def user_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "rep@acme.com",
        "tenant": "acme.com",
        "client_id": "claude",
        "token_use": "access",
        "scope": "mcp:read mcp:tools",
        "jti": "jti-1",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


@pytest.fixture
def make_token(rsa_key: rsa.RSAPrivateKey) -> Callable[..., str]:
    def _make(**overrides: Any) -> str:
        return jwt.encode(user_claims(**overrides), rsa_key, algorithm="RS256")

    return _make


def policy(**overrides: Any) -> TenantPolicy:
    document: dict[str, Any] = {
        "channels": ["user_oauth", "service_account"],
        "tools": ["get_deal", "list_deals", "forecast_summary"],
    }
    document.update(overrides)
    return TenantPolicy.model_validate(document)


class FakePolicies:
    def __init__(self, policies: dict[str, TenantPolicy] | None = None) -> None:
        self.policies = policies if policies is not None else {"acme.com": policy()}
        self.unavailable = False
        self.calls = 0

    async def load(self, tenant: str) -> TenantPolicy | None:
        self.calls += 1
        if self.unavailable:
            raise TenantPolicyUnavailableError("down")
        return self.policies.get(tenant)


class FakeSwitches:
    def __init__(self, switches: KillSwitches | None = None) -> None:
        self.switches = switches or KillSwitches()
        self.unavailable = False

    def current(self) -> KillSwitches:
        if self.unavailable:
            raise KillSwitchUnavailableError("broken")
        return self.switches


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)
