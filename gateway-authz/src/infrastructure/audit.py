"""Where decisions go: a JSON audit line per decision, and Prometheus metrics.

The audit line goes through the process's logging (``logging_setup``): stdout, and the
file the fluent-bit sidecar ships to Splunk. It names the caller and the tool, never the
token or the tool arguments (only their SHA-256, so a later investigation can match a
known payload).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Histogram

from domain.ports import AuditEvent, AuditSink
from infrastructure.logging_setup import AUDIT_LINE

__all__ = ["FanOutAuditSink", "JsonLogAuditSink", "MetricsAuditSink", "audit_record"]

_logger = logging.getLogger(__name__)
_audit_logger = logging.getLogger("gateway_authz.audit")


def audit_record(event: AuditEvent) -> dict[str, Any]:
    """The audit line's fields. Stable names: Splunk searches and alerts use them."""
    caller = event.caller
    egress = event.egress_caller
    record: dict[str, Any] = {
        "time": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "service": "gateway-authz",
        "event": "gateway_authz.decision",
        "route": event.route,
        "mode": event.mode,
        "allowed": event.decision.allowed,
        "enforced": event.enforced,
        # In report mode a deny is recorded but not applied.
        "would_deny": (not event.decision.allowed) and not event.enforced,
        "reason": event.decision.reason,
        "reason_detail": event.decision.detail,
        "status": event.decision.status,
        "latency_ms": event.latency_ms,
        "http_method": event.http_method,
        "path": event.path,
        "session_present": event.session_present,
        "trace_id": event.trace_id,
        "tenant": caller.tenant if caller else None,
        "client_id": caller.client_id if caller else None,
        "user": caller.user if caller else None,
        "channel": caller.channel if caller else None,
        "token_id": caller.token_id if caller else None,
        "rpc": [
            {"method": c.method, "tool": c.tool, "arguments_sha256": c.arguments_sha256}
            for c in event.calls
        ],
    }
    if event.route == "egress":
        record.update(
            {
                "tenant": egress.tenant if egress else None,
                "client_id": egress.client_id if egress else None,
                "user": egress.user if egress else None,
                "channel": "user_oauth" if egress else None,
                "token_id": egress.token_id if egress else None,
                "grant_id": egress.grant_id if egress else None,
                "target_id": event.target_id,
                "decision_id": event.decision_id,
            }
        )
    return record


class JsonLogAuditSink:
    """One JSON line per decision. ``stream`` writes there instead of to logging (tests)."""

    def __init__(self, stream: Any = None) -> None:
        self._stream = stream

    def record(self, event: AuditEvent) -> None:
        try:
            line = json.dumps(audit_record(event), separators=(",", ":"), default=str)
            if self._stream is None:
                _audit_logger.info("decision", extra={AUDIT_LINE: line})
                return
            self._stream.write(line + "\n")
            self._stream.flush()
        except (OSError, ValueError, TypeError):
            # Losing an audit line must not turn into an allow or a crash; it is logged.
            _logger.exception(
                "audit write failed",
                extra={"event_type": "audit.write_failed", "route": event.route},
            )


class MetricsAuditSink:
    """Decision counts and latency. Labels stay low-cardinality: no tenant or user."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self._decisions = Counter(
            "gateway_authz_decisions",
            "Authorization decisions by route, outcome and reason.",
            ["route", "mode", "allowed", "reason"],
            registry=registry,
        )
        self._latency = Histogram(
            "gateway_authz_decision_seconds",
            "Time to decide one request, inside gateway-authz.",
            ["route"],
            buckets=(0.001, 0.0025, 0.005, 0.01, 0.015, 0.025, 0.05, 0.1, 0.25, 1.0),
            registry=registry,
        )

    def record(self, event: AuditEvent) -> None:
        self._decisions.labels(
            event.route,
            event.mode,
            "true" if event.decision.allowed else "false",
            event.decision.reason,
        ).inc()
        self._latency.labels(event.route).observe(event.latency_ms / 1000)


class FanOutAuditSink:
    def __init__(self, sinks: Iterable[AuditSink]) -> None:
        self._sinks = tuple(sinks)

    def record(self, event: AuditEvent) -> None:
        for sink in self._sinks:
            sink.record(event)
