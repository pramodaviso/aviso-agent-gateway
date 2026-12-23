"""Logging: JSON lines for Splunk, masked tokens, the shipped file, throttled warnings."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from application._warnings import DependencyWarnings
from application.authorize import AuthorizationRequest, Authorizer, Mode
from conftest import AUDIENCE, ISSUER, FakePolicies, FakeSwitches, RecordingAudit
from domain.evaluation import Decision
from domain.ports import AuditEvent, KillSwitchUnavailableError, TokenVerifierUnavailableError
from infrastructure.audit import JsonLogAuditSink, audit_record
from infrastructure.jwt_verifier import JwksTokenVerifier
from infrastructure.kill_switch import FileKillSwitchSource
from infrastructure.logging_setup import AUDIT_LINE, JsonFormatter, configure_logging, redact

TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwYXQifQ.c2lnbmF0dXJlLXZhbHVl"


@pytest.fixture
def restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    for handler in handlers:
        root.addHandler(handler)
    root.setLevel(level)


def _format(record: logging.LogRecord) -> dict[str, Any]:
    line = JsonFormatter(service="gateway-authz", environment="test").format(record)
    parsed: dict[str, Any] = json.loads(line)
    return parsed


def _record(msg: str, *args: Any, exc_info: Any = None, **extra: Any) -> logging.LogRecord:
    record = logging.LogRecord("gateway_authz.x", logging.WARNING, __file__, 1, msg, args, exc_info)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


class TestFormatter:
    def test_flat_json_with_stable_names_and_extras(self) -> None:
        line = _format(_record("read %s", "failed", tenant="acme.com", status=500))
        assert line["level"] == "WARNING"
        assert line["logger"] == "gateway_authz.x"
        assert line["message"] == "read failed"
        assert (line["service"], line["environment"]) == ("gateway-authz", "test")
        assert (line["tenant"], line["status"]) == ("acme.com", 500)
        assert line["time"].endswith("+00:00")

    def test_exception_block(self) -> None:
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            import sys

            line = _format(_record("failed", exc_info=sys.exc_info()))
        assert line["exception"]["type"] == "RuntimeError"
        assert line["exception"]["message"] == "boom"
        assert "Traceback" in line["exception"]["traceback"]

    def test_tokens_are_masked_everywhere(self) -> None:
        try:
            raise ValueError(f"bad token {TOKEN}")
        except ValueError:
            import sys

            record = _record(
                "Authorization: Bearer %s", TOKEN, exc_info=sys.exc_info(), header=f"Bearer {TOKEN}"
            )
            text = JsonFormatter(service="s", environment="e").format(record)
        assert TOKEN not in text
        assert "eyJ" not in text
        assert "[redacted" in text

    def test_audit_lines_pass_through(self) -> None:
        line = _record("decision", **{AUDIT_LINE: '{"event":"gateway_authz.decision"}'})
        assert JsonFormatter(service="s", environment="e").format(line) == (
            '{"event":"gateway_authz.decision"}'
        )

    def test_redact(self) -> None:
        assert redact("bearer abc.def") == "bearer [redacted]"
        assert redact("no secrets here") == "no secrets here"


class TestConfigure:
    def test_stdout_and_file_with_uvicorn_and_audit(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], restore_logging: None
    ) -> None:
        log_file = tmp_path / "app.log"
        configure_logging(
            level="WARNING", service="gateway-authz", environment="dev", log_file=str(log_file)
        )
        logging.getLogger("uvicorn.error").error("listener failed")
        logging.getLogger("gateway_authz.y").info("not at WARNING")
        JsonLogAuditSink().record(_event())
        for handler in logging.getLogger().handlers:
            handler.flush()
        lines = [json.loads(x) for x in log_file.read_text().splitlines()]
        assert [x.get("message") or x.get("event") for x in lines] == [
            "listener failed",
            "gateway_authz.decision",
        ]
        assert lines[0]["environment"] == "dev"
        assert lines[1]["service"] == "gateway-authz"
        assert capsys.readouterr().out.count("\n") == 2

    def test_stdout_only(self, capsys: pytest.CaptureFixture[str], restore_logging: None) -> None:
        configure_logging(level="info", service="gateway-authz", environment="dev")
        logging.getLogger("gateway_authz.z").info("hello", extra={"event_type": "t"})
        assert json.loads(capsys.readouterr().out)["event_type"] == "t"


def _event() -> AuditEvent:
    return AuditEvent(
        route="mcp",
        mode="enforce",
        decision=Decision.deny("tenant_store_unavailable", status=503, detail="ConnectTimeout"),
        enforced=True,
        latency_ms=1.0,
        http_method="POST",
        path="/mcp",
    )


class TestAuditRecord:
    def test_time_service_and_detail(self) -> None:
        record = audit_record(_event())
        assert record["service"] == "gateway-authz"
        assert record["reason_detail"] == "ConnectTimeout"
        assert "time" in record


class TestDependencyWarnings:
    def test_once_per_interval_per_cause(self, caplog: pytest.LogCaptureFixture) -> None:
        now = [0.0]
        warnings = DependencyWarnings(
            logging.getLogger("t"), interval_seconds=30, clock=lambda: now[0]
        )
        with caplog.at_level(logging.WARNING):
            for _ in range(5):
                warnings.unavailable(route="mcp", reason="tenant_store_unavailable", detail="x")
            warnings.unavailable(route="mcp", reason="kill_switch_unavailable", detail="y")
            now[0] = 31
            warnings.unavailable(route="mcp", reason="tenant_store_unavailable", detail="x")
        records = [r for r in caplog.records if r.getMessage().startswith("dependency")]
        assert [(r.reason, r.suppressed_since_last) for r in records] == [  # type: ignore[attr-defined]
            ("tenant_store_unavailable", 0),
            ("kill_switch_unavailable", 0),
            ("tenant_store_unavailable", 4),
        ]


class TestUnavailable:
    async def test_policy_outage_is_warned_and_detailed(
        self,
        rsa_key: rsa.RSAPrivateKey,
        make_token: Callable[..., str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        from infrastructure.jwt_verifier import StaticKeyTokenVerifier

        policies, audit = FakePolicies(), RecordingAudit()
        policies.unavailable = True
        authorizer = Authorizer(
            verifier=StaticKeyTokenVerifier(
                key=rsa_key.public_key(), issuer=ISSUER, audiences=(AUDIENCE,)
            ),
            policies=policies,
            switches=FakeSwitches(),
            audit=audit,
            mode=Mode.ENFORCE,
        )
        request = AuthorizationRequest(
            route="mcp", http_method="POST", path="/mcp", authorization=f"Bearer {make_token()}"
        )
        with caplog.at_level(logging.WARNING):
            outcome = await authorizer.authorize(request)
            await authorizer.authorize(request)
        assert (outcome.answer.reason, outcome.answer.status) == ("tenant_store_unavailable", 503)
        assert audit.events[-1].decision.detail
        warned = [r for r in caplog.records if r.getMessage().startswith("dependency")]
        assert len(warned) == 1

    async def test_jwks_outage_is_503_not_a_bad_token(
        self, rsa_key: rsa.RSAPrivateKey, make_token: Callable[..., str]
    ) -> None:
        verifier = JwksTokenVerifier(
            jwks_url="https://auth.test/.well-known/jwks.json",
            issuer=ISSUER,
            audiences=(AUDIENCE,),
            algorithms=("RS256",),
            leeway_seconds=0,
        )

        class Down:
            def get_signing_key_from_jwt(self, token: str) -> Any:
                try:
                    raise TimeoutError("timed out")
                except TimeoutError as exc:
                    raise jwt.PyJWKClientConnectionError("fetch failed") from exc

        verifier._client = Down()  # type: ignore[assignment]
        with pytest.raises(TokenVerifierUnavailableError, match="TimeoutError"):
            verifier.verify(make_token())
        audit = RecordingAudit()
        authorizer = Authorizer(
            verifier=verifier,
            policies=FakePolicies(),
            switches=FakeSwitches(),
            audit=audit,
            mode=Mode.ENFORCE,
        )
        outcome = await authorizer.authorize(
            AuthorizationRequest(
                route="mcp", http_method="POST", path="/mcp", authorization=f"Bearer {make_token()}"
            )
        )
        assert (outcome.answer.reason, outcome.answer.status) == ("jwks_unavailable", 503)
        assert audit.events[-1].decision.detail == "TimeoutError"


class TestKillSwitchLogs:
    def test_changes_and_failures_logged_once(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path, now = tmp_path / "k.json", [0.0]
        source = FileKillSwitchSource(str(path), check_interval_seconds=1, clock=lambda: now[0])
        with caplog.at_level(logging.INFO, logger="infrastructure.kill_switch"):
            for _ in range(2):
                with pytest.raises(KillSwitchUnavailableError):
                    source.current()
                now[0] += 2
            path.write_text("{}")
            source.current()
            now[0] += 2
            path.write_text(json.dumps({"tenants": ["acme.com"]}))
            import os

            os.utime(path, ns=(1, 10**18))
            source.current()
            now[0] += 2
            source.current()
        events = [(r.levelname, r.event_type) for r in caplog.records]  # type: ignore[attr-defined]
        assert events == [
            ("ERROR", "kill_switches.unavailable"),
            ("INFO", "kill_switches.loaded"),
            ("WARNING", "kill_switches.loaded"),
        ]


class _DownVerifier:
    def verify(self, token: str) -> Any:
        raise TokenVerifierUnavailableError("ConnectError")


async def test_egress_jwks_outage_is_503() -> None:
    from application.egress import EgressAuthorizer
    from infrastructure.egress_targets import FileEgressTargetSource

    class NoCredentials:
        async def access_token(self, *args: Any) -> str:
            raise AssertionError("never reached")

    egress = EgressAuthorizer(
        verifier=_DownVerifier(),
        targets=FileEgressTargetSource.__new__(FileEgressTargetSource),
        switches=FakeSwitches(),
        credentials=NoCredentials(),
        audit=RecordingAudit(),
    )
    outcome = await egress.authorize(
        AuthorizationRequest(
            route="egress", http_method="POST", path="/egress/mcp/x", authorization="Bearer t"
        )
    )
    assert (outcome.decision.reason, outcome.decision.status) == ("jwks_unavailable", 503)


def test_rewriting_the_same_switches_logs_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import os

    path, now = tmp_path / "k.json", [0.0]
    path.write_text("{}")
    source = FileKillSwitchSource(str(path), check_interval_seconds=1, clock=lambda: now[0])
    source.current()
    with caplog.at_level(logging.INFO, logger="infrastructure.kill_switch"):
        path.write_text("{ }")
        os.utime(path, ns=(1, 10**18))
        now[0] += 2
        source.current()
    assert caplog.records == []
