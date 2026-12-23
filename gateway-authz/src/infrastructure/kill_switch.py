"""Platform kill switches from a JSON file, normally a mounted ConfigMap.

Editing the ConfigMap turns a tenant, client, user, tool or all traffic off on every
replica once the kubelet syncs the file (about a minute) and the next check here sees
the new modification time. A file that is configured but missing or invalid makes every
request fail closed until it is fixed.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from domain.policy import KillSwitches
from domain.ports import KillSwitchUnavailableError

__all__ = ["FileKillSwitchSource", "NoKillSwitches"]

_logger = logging.getLogger(__name__)


class NoKillSwitches:
    """No kill-switch file configured."""

    def current(self) -> KillSwitches:
        return KillSwitches()

    def ready(self) -> bool:
        return True


class FileKillSwitchSource:
    def __init__(
        self,
        path: str,
        *,
        check_interval_seconds: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = Path(path)
        self._interval = check_interval_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._next_check = 0.0
        self._mtime_ns: int | None = None
        self._switches: KillSwitches | None = None
        self._error: str | None = None

    def current(self) -> KillSwitches:
        with self._lock:
            now = self._clock()
            if now >= self._next_check:
                self._next_check = now + self._interval
                self._reload()
            if self._error is not None or self._switches is None:
                raise KillSwitchUnavailableError(self._error or "kill switches not loaded")
            return self._switches

    def ready(self) -> bool:
        try:
            self.current()
        except KillSwitchUnavailableError:
            return False
        return True

    def _reload(self) -> None:
        try:
            mtime_ns = self._path.stat().st_mtime_ns
        except OSError:
            self._fail("kill switch file missing")
            return
        if mtime_ns == self._mtime_ns and self._error is None:
            return
        try:
            switches = KillSwitches.model_validate(
                json.loads(self._path.read_text(encoding="utf-8"))
            )
        except (OSError, ValueError, ValidationError):
            self._fail("kill switch file invalid")
            return
        if switches != self._switches or self._error is not None:
            # Who is switched off is operational history: log every change, once. A
            # warning while anything is switched off, so it stands out.
            active = switches != KillSwitches()
            _logger.log(
                logging.WARNING if active else logging.INFO,
                "kill switches loaded",
                extra={
                    "event_type": "kill_switches.loaded",
                    "all_traffic": switches.all_traffic,
                    "tenants": len(switches.tenants),
                    "clients": len(switches.clients),
                    "users": len(switches.users),
                    "tools": len(switches.tools),
                    "targets": len(switches.targets),
                },
            )
        self._switches = switches
        self._mtime_ns = mtime_ns
        self._error = None

    def _fail(self, error: str) -> None:
        if error != self._error:
            # Logged once per change; every refused request is in the audit trail.
            _logger.error(
                "kill switches unreadable; every request is refused",
                extra={"event_type": "kill_switches.unavailable", "detail": error},
            )
        self._error = error
