from __future__ import annotations

import asyncio
import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import AUDIENCE, ISSUER, policy
from domain.caller import caller_from_claims
from domain.evaluation import Decision, RpcCall
from domain.policy import KillSwitches, TenantPolicy
from domain.ports import (
    AuditEvent,
    KillSwitchUnavailableError,
    TenantPolicyUnavailableError,
    TokenInvalidError,
)
from infrastructure.audit import FanOutAuditSink, JsonLogAuditSink, audit_record
from infrastructure.jwt_verifier import JwksTokenVerifier, StaticKeyTokenVerifier
from infrastructure.kill_switch import FileKillSwitchSource, NoKillSwitches
from infrastructure.service_token import PrivateKeyJwtTokenProvider, ServiceTokenError
from infrastructure.tenant_policy import (
    CachedTenantPolicySource,
    FileTenantPolicySource,
    McpServerTenantPolicySource,
)

TOKEN_URL = "https://auth.test/oauth/token"
MCP = "http://mcp.internal"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class FakeTokens:
    def __init__(self) -> None:
        self.invalidated = 0
        self.fail = False

    async def token(self) -> str:
        if self.fail:
            raise ServiceTokenError("no")
        return f"svc-{self.invalidated}"

    def invalidate(self) -> None:
        self.invalidated += 1


# --- service token -------------------------------------------------------------------


class TestPrivateKeyJwtTokenProvider:
    @respx.mock
    async def test_fetches_with_a_signed_assertion_and_caches(
        self, private_pem: str, rsa_key: rsa.RSAPrivateKey
    ) -> None:
        route = respx.post(TOKEN_URL).respond(200, json={"access_token": "t1", "expires_in": 300})
        clock = Clock()
        async with httpx.AsyncClient() as http:
            provider = PrivateKeyJwtTokenProvider(
                token_url=TOKEN_URL,
                client_id="gateway-authz",
                private_key_pem=private_pem,
                scope="tenants:read",
                key_id="k1",
                http=http,
                clock=clock,
            )
            assert await provider.token() == "t1"
            assert await provider.token() == "t1"
            assert route.call_count == 1
            form = dict(x.split("=", 1) for x in route.calls[0].request.content.decode().split("&"))
            assert form["grant_type"] == "client_credentials"
            assert form["scope"] == "tenants%3Aread"
            assertion = jwt.decode(
                form["client_assertion"],
                rsa_key.public_key(),
                algorithms=["RS256"],
                audience=TOKEN_URL,
                options={"verify_exp": False, "verify_iat": False},
            )
            assert assertion["exp"] - assertion["iat"] == 60
            assert assertion["iss"] == assertion["sub"] == "gateway-authz"
            assert jwt.get_unverified_header(form["client_assertion"])["kid"] == "k1"
            clock.now += 241  # within the refresh margin of a 300 s token
            await provider.token()
            assert route.call_count == 2
            provider.invalidate()
            await provider.token()
            assert route.call_count == 3

    @respx.mock
    @pytest.mark.parametrize(
        "response",
        [
            httpx.Response(401),
            httpx.Response(200, text="nope"),
            httpx.Response(200, json={"expires_in": 5}),
            httpx.Response(200, json={"access_token": ""}),
        ],
    )
    async def test_errors(self, private_pem: str, response: httpx.Response) -> None:
        respx.post(TOKEN_URL).mock(return_value=response)
        async with httpx.AsyncClient() as http:
            provider = PrivateKeyJwtTokenProvider(
                token_url=TOKEN_URL, client_id="c", private_key_pem=private_pem, scope="", http=http
            )
            with pytest.raises(ServiceTokenError):
                await provider.token()

    @respx.mock
    async def test_unreachable(self, private_pem: str) -> None:
        respx.post(TOKEN_URL).mock(side_effect=httpx.ConnectError("down"))
        async with httpx.AsyncClient() as http:
            provider = PrivateKeyJwtTokenProvider(
                token_url=TOKEN_URL, client_id="c", private_key_pem=private_pem, scope="", http=http
            )
            with pytest.raises(ServiceTokenError, match="ConnectError"):
                await provider.token()


# --- tenant policy -------------------------------------------------------------------


def _url(tenant: str) -> str:
    return f"{MCP}/internal/tenants/{tenant}/mcp-policy"


class TestMcpServerTenantPolicySource:
    @respx.mock
    async def test_reads_policy_with_service_token(self) -> None:
        route = respx.get(_url("acme.com")).respond(
            200, json={"tenant": "acme.com", "policy": {"channels": ["user_oauth"], "tools": ["t"]}}
        )
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP + "/", http=http, tokens=FakeTokens())
            loaded = await source.load("acme.com")
        assert loaded == TenantPolicy(channels=frozenset({"user_oauth"}), tools=frozenset({"t"}))
        assert route.calls[0].request.headers["authorization"] == "Bearer svc-0"

    @respx.mock
    async def test_bookkeeping_keys_are_ignored_as_mcp_server_does(self) -> None:
        doc = {"channels": ["user_oauth"], "_updated_at": "2026-12-22", "_seeded_by": "x"}
        respx.get(_url("acme.com")).respond(200, json={"tenant": "acme.com", "policy": doc})
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=FakeTokens())
            assert await source.load("acme.com") == TenantPolicy(channels=frozenset({"user_oauth"}))

    @respx.mock
    @pytest.mark.parametrize("doc", [{"channels": ["user_oauth"], "new_field": 1}, ["x"]])
    async def test_unknown_field_or_non_object_fails_closed(self, doc: object) -> None:
        respx.get(_url("acme.com")).respond(200, json={"tenant": "acme.com", "policy": doc})
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=FakeTokens())
            with pytest.raises(TenantPolicyUnavailableError):
                await source.load("acme.com")

    @respx.mock
    async def test_no_policy_and_unknown_tenant_are_none(self) -> None:
        respx.get(_url("a.com")).respond(404, json={"tenant": "a.com", "policy": None})
        respx.get(_url("b.com")).respond(200, json={"tenant": "b.com", "policy": None})
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=FakeTokens())
            assert await source.load("a.com") is None
            assert await source.load("b.com") is None
            assert await source.load("../etc") is None

    @respx.mock
    async def test_retries_once_on_401_with_a_fresh_token(self) -> None:
        route = respx.get(_url("acme.com")).mock(
            side_effect=[
                httpx.Response(401),
                httpx.Response(200, json={"policy": {"channels": []}}),
            ]
        )
        tokens = FakeTokens()
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=tokens)
            assert await source.load("acme.com") is not None
        assert tokens.invalidated == 1
        assert route.calls[1].request.headers["authorization"] == "Bearer svc-1"

    @respx.mock
    @pytest.mark.parametrize(
        "response",
        [
            httpx.Response(503),
            httpx.Response(403),
            httpx.Response(200, text="<html>"),
            httpx.Response(200, json={"policy": {"channels": [], "new_field": 1}}),
        ],
    )
    async def test_unavailable(self, response: httpx.Response) -> None:
        respx.get(_url("acme.com")).mock(return_value=response)
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=FakeTokens())
            with pytest.raises(TenantPolicyUnavailableError):
                await source.load("acme.com")

    @respx.mock
    async def test_unreachable_or_no_token(self) -> None:
        respx.get(_url("acme.com")).mock(side_effect=httpx.ReadTimeout("slow"))
        tokens = FakeTokens()
        async with httpx.AsyncClient() as http:
            source = McpServerTenantPolicySource(base_url=MCP, http=http, tokens=tokens)
            with pytest.raises(TenantPolicyUnavailableError, match="ReadTimeout"):
                await source.load("acme.com")
            tokens.fail = True
            with pytest.raises(TenantPolicyUnavailableError, match="no service token"):
                await source.load("acme.com")


class TestFileTenantPolicySource:
    async def test_reads(self, tmp_path: Path) -> None:
        path = tmp_path / "p.json"
        path.write_text(json.dumps({"policies": {"acme.com": {"channels": ["user_oauth"]}}}))
        source = FileTenantPolicySource(str(path))
        assert await source.load("acme.com") is not None
        assert await source.load("other.com") is None

    async def test_unreadable(self, tmp_path: Path) -> None:
        with pytest.raises(TenantPolicyUnavailableError):
            await FileTenantPolicySource(str(tmp_path / "missing.json")).load("acme.com")


class CountingSource:
    def __init__(self) -> None:
        self.calls = 0
        self.fail = False

    async def load(self, tenant: str) -> TenantPolicy | None:
        self.calls += 1
        if self.fail:
            raise TenantPolicyUnavailableError("down")
        return policy() if tenant == "acme.com" else None


class TestCachedTenantPolicySource:
    async def test_caches_answers_including_none_until_ttl(self) -> None:
        inner, clock = CountingSource(), Clock()
        cached = CachedTenantPolicySource(inner, ttl_seconds=30, clock=clock)
        assert await cached.load("acme.com") is not None
        assert await cached.load("acme.com") is not None
        assert await cached.load("none.com") is None
        assert await cached.load("none.com") is None
        assert inner.calls == 2
        clock.now += 30
        await cached.load("acme.com")
        assert inner.calls == 3

    async def test_failures_are_not_cached_or_served_stale(self) -> None:
        inner, clock = CountingSource(), Clock()
        cached = CachedTenantPolicySource(inner, ttl_seconds=30, clock=clock)
        await cached.load("acme.com")
        clock.now += 31
        inner.fail = True
        with pytest.raises(TenantPolicyUnavailableError):
            await cached.load("acme.com")
        inner.fail = False
        clock.now += 1
        assert await cached.load("acme.com") is not None

    async def test_a_failure_refuses_the_queue_at_once(self) -> None:
        # During an outage the requests behind a failed read do not each retry it.
        inner, clock = CountingSource(), Clock()
        cached = CachedTenantPolicySource(inner, ttl_seconds=30, clock=clock)
        inner.fail = True
        results = await asyncio.gather(
            *(cached.load("acme.com") for _ in range(20)), return_exceptions=True
        )
        assert all(isinstance(r, TenantPolicyUnavailableError) for r in results)
        assert inner.calls == 1
        clock.now += 0.5
        with pytest.raises(TenantPolicyUnavailableError):
            await cached.load("acme.com")
        assert inner.calls == 1
        # Another tenant is unaffected, and the failure is never served as a policy.
        inner.fail = False
        assert await cached.load("none.com") is None
        clock.now += 1
        assert await cached.load("acme.com") is not None
        assert inner.calls == 3

    async def test_failure_memory_can_be_off_and_is_bounded(self) -> None:
        inner, clock = CountingSource(), Clock()
        off = CachedTenantPolicySource(inner, ttl_seconds=30, clock=clock, failure_seconds=0)
        inner.fail = True
        for _ in range(2):
            with pytest.raises(TenantPolicyUnavailableError):
                await off.load("acme.com")
        assert inner.calls == 2
        small = CachedTenantPolicySource(inner, ttl_seconds=30, clock=clock, max_entries=1)
        for tenant in ("a.com", "b.com"):
            with pytest.raises(TenantPolicyUnavailableError):
                await small.load(tenant)
        assert inner.calls == 4

    async def test_zero_ttl_and_bounded_size(self) -> None:
        inner = CountingSource()
        uncached = CachedTenantPolicySource(inner, ttl_seconds=0)
        await uncached.load("acme.com")
        await uncached.load("acme.com")
        assert inner.calls == 2
        small = CachedTenantPolicySource(inner, ttl_seconds=30, max_entries=1)
        await small.load("a.com")
        await small.load("b.com")
        await small.load("a.com")
        assert inner.calls == 5


# --- kill switches -------------------------------------------------------------------


class TestKillSwitches:
    def test_no_file(self) -> None:
        none = NoKillSwitches()
        assert none.current() == KillSwitches()
        assert none.ready()

    def test_reload_on_change_and_fail_closed(self, tmp_path: Path) -> None:
        path, clock = tmp_path / "k.json", Clock()
        source = FileKillSwitchSource(str(path), check_interval_seconds=5, clock=clock)
        with pytest.raises(KillSwitchUnavailableError):
            source.current()
        assert not source.ready()
        path.write_text(json.dumps({"tenants": ["acme.com"]}))
        clock.now += 5
        assert source.current().tenants == {"acme.com"}
        path.write_text(json.dumps({"tools": ["get_deal"]}))
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
        assert source.current().tenants == {"acme.com"}  # not checked again yet
        clock.now += 5
        assert source.current().tools == {"get_deal"}
        assert source.ready()
        path.write_text("{bad")
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000))
        clock.now += 5
        with pytest.raises(KillSwitchUnavailableError, match="invalid"):
            source.current()
        path.write_text(json.dumps({}))
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 3_000_000))
        clock.now += 5
        assert source.current() == KillSwitches()


# --- token verification --------------------------------------------------------------


class TestVerifiers:
    def test_requires_an_audience(self, rsa_key: rsa.RSAPrivateKey) -> None:
        with pytest.raises(ValueError, match="audience"):
            StaticKeyTokenVerifier(key=rsa_key.public_key(), issuer=ISSUER, audiences=())

    def test_missing_required_claim(
        self, rsa_key: rsa.RSAPrivateKey, make_token: Callable[..., str]
    ) -> None:
        verifier = StaticKeyTokenVerifier(
            key=rsa_key.public_key(), issuer=ISSUER, audiences=(AUDIENCE,)
        )
        assert verifier.ready()
        with pytest.raises(TokenInvalidError) as exc:
            verifier.verify(make_token(sub=None))
        assert exc.value.reason == "invalid_token"

    def test_jwks_verifier(
        self, rsa_key: rsa.RSAPrivateKey, make_token: Callable[..., str]
    ) -> None:
        verifier = JwksTokenVerifier(
            jwks_url="https://auth.test/.well-known/jwks.json",
            issuer=ISSUER,
            audiences=(AUDIENCE,),
            algorithms=("RS256",),
            leeway_seconds=0,
        )

        class FakeKey:
            key = rsa_key.public_key()

        class FakeClient:
            fail = False

            def get_signing_key_from_jwt(self, token: str) -> Any:
                if self.fail:
                    raise jwt.PyJWKClientError("no kid")
                return FakeKey()

            def get_signing_keys(self) -> list[Any]:
                if self.fail:
                    raise jwt.PyJWKClientError("down")
                return [FakeKey()]

        fake = FakeClient()
        verifier._client = fake  # type: ignore[assignment]
        assert verifier.verify(make_token())["tenant"] == "acme.com"
        assert verifier.ready()
        fake.fail = True
        assert not verifier.ready()
        with pytest.raises(TokenInvalidError) as exc:
            verifier.verify(make_token())
        assert exc.value.reason == "unknown_signing_key"


# --- audit -----------------------------------------------------------------------------


def _event(**overrides: Any) -> AuditEvent:
    from conftest import user_claims

    fields: dict[str, Any] = {
        "route": "mcp",
        "mode": "report",
        "decision": Decision.deny("tool_not_allowed"),
        "enforced": False,
        "latency_ms": 1.5,
        "http_method": "POST",
        "path": "/mcp",
        "caller": caller_from_claims(user_claims()),
        "calls": (RpcCall(method="tools/call", tool="x", arguments_sha256="ab"),),
    }
    fields.update(overrides)
    return AuditEvent(**fields)


class TestAudit:
    def test_record_fields(self) -> None:
        record = audit_record(_event())
        assert record["would_deny"] is True
        assert record["tenant"] == "acme.com"
        assert record["rpc"] == [{"method": "tools/call", "tool": "x", "arguments_sha256": "ab"}]
        assert audit_record(_event(caller=None))["tenant"] is None

    def test_json_line_sink(self) -> None:
        stream = io.StringIO()
        FanOutAuditSink([JsonLogAuditSink(stream)]).record(_event())
        assert json.loads(stream.getvalue())["reason"] == "tool_not_allowed"

    def test_write_failure_is_swallowed(self, caplog: pytest.LogCaptureFixture) -> None:
        class Broken(io.StringIO):
            def write(self, s: str) -> int:
                raise OSError("disk full")

        JsonLogAuditSink(Broken()).record(_event())
        assert "audit write failed" in caplog.text


class TestCoverageEdges:
    def test_unchanged_kill_switch_file_is_not_reread(self, tmp_path: Path) -> None:
        path, clock = tmp_path / "k.json", Clock()
        path.write_text(json.dumps({"users": ["u"]}))
        source = FileKillSwitchSource(str(path), check_interval_seconds=1, clock=clock)
        first = source.current()
        clock.now += 1
        assert source.current() is first

    async def test_concurrent_loads_share_one_read(self) -> None:
        import asyncio

        class Slow(CountingSource):
            async def load(self, tenant: str) -> TenantPolicy | None:
                await asyncio.sleep(0.01)
                return await super().load(tenant)

        inner = Slow()
        cached = CachedTenantPolicySource(inner, ttl_seconds=30)
        results = await asyncio.gather(*(cached.load("acme.com") for _ in range(5)))
        assert all(r is not None for r in results)
        assert inner.calls == 1
