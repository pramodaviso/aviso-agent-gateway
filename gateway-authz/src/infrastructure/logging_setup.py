"""Process logging: one JSON object per line, for Splunk.

Every record (application logs, uvicorn's, and the audit lines) goes to stdout and, when
``GATEWAY_AUTHZ_LOG_FILE`` is set, to that file as well. In the cluster the chart sets
the file on a volume shared with a fluent-bit sidecar, which tails it and sends each line
to Splunk HEC (``logShipping`` in the chart). stdout stays for ``kubectl logs``.

Lines are flat JSON with stable names (``time``, ``level``, ``logger``, ``message``,
``service``, ``environment``, then the record's ``extra`` fields), so Splunk extracts
them without a custom sourcetype. Audit lines are already JSON and pass through as is.
Bearer tokens and JWTs are masked in every line, whatever the caller logged.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import re
import sys
import traceback
from datetime import UTC, datetime
from typing import Any

__all__ = ["AUDIT_LINE", "JsonFormatter", "configure_logging", "redact"]

# Set on a record whose message is an audit line already serialised as JSON.
AUDIT_LINE = "audit_line"

_JWT = re.compile(r"eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*")
_BEARER = re.compile(r"(?i)\b(bearer)\s+[^\s\"',]+")
# LogRecord's own attributes: anything else on a record came from ``extra``.
_STANDARD = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {
    "message",
    "asctime",
    "taskName",
    AUDIT_LINE,
}


def redact(text: str) -> str:
    """Mask JWTs and bearer credentials."""
    return _BEARER.sub(r"\1 [redacted]", _JWT.sub("[redacted-jwt]", text))


class JsonFormatter(logging.Formatter):
    def __init__(self, *, service: str, environment: str) -> None:
        super().__init__()
        self._service = service
        self._environment = environment

    def format(self, record: logging.LogRecord) -> str:
        line = getattr(record, AUDIT_LINE, None)
        if isinstance(line, str):
            return redact(line)
        payload: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "service": self._service,
            "environment": self._environment,
        }
        for key, value in vars(record).items():
            if key not in _STANDARD and key not in payload:
                payload[key] = value
        if record.exc_info and record.exc_info[0] is not None:
            kind, error, trace = record.exc_info
            payload["exception"] = {
                "type": kind.__name__,
                "message": str(error),
                "traceback": "".join(traceback.format_exception(kind, error, trace)),
            }
        return redact(json.dumps(payload, default=str, separators=(",", ":")))


def configure_logging(
    *,
    level: str,
    service: str,
    environment: str,
    log_file: str = "",
    max_bytes: int = 50 * 1024 * 1024,
    backups: int = 2,
) -> None:
    """Route every logger through the JSON formatter, to stdout and the optional file."""
    formatter = JsonFormatter(service=service, environment=environment)
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        # Rotated by size; fluent-bit's tail input follows the rotation.
        handlers.append(
            logging.handlers.RotatingFileHandler(
                log_file, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"
            )
        )
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    for handler in handlers:
        handler.setFormatter(formatter)
        root.addHandler(handler)
    root.setLevel(level.upper())
    # uvicorn's loggers keep their levels but write through the root's handlers.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        named = logging.getLogger(name)
        named.handlers.clear()
        named.propagate = True
    # The audit trail is written at INFO whatever the level of the rest.
    logging.getLogger("gateway_authz.audit").setLevel(logging.INFO)
