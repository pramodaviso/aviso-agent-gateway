"""Warnings for dependencies that stop answering, at most one per cause per interval.

Every refused request already has its own audit line (with ``reason_detail``). These
warnings are what alerts key on: an outage logs once every ``interval`` seconds per
cause instead of once per request.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

__all__ = ["DependencyWarnings"]


class DependencyWarnings:
    def __init__(
        self,
        logger: logging.Logger,
        *,
        interval_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._logger = logger
        self._interval = interval_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}
        self._suppressed: dict[str, int] = {}

    def unavailable(self, *, route: str, reason: str, detail: str) -> None:
        key = f"{route}:{reason}"
        now = self._clock()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self._interval:
                self._suppressed[key] = self._suppressed.get(key, 0) + 1
                return
            self._last[key] = now
            suppressed = self._suppressed.pop(key, 0)
        self._logger.warning(
            "dependency unavailable; requests refused",
            extra={
                "event_type": "dependency.unavailable",
                "route": route,
                "reason": reason,
                "detail": detail,
                "suppressed_since_last": suppressed,
            },
        )
