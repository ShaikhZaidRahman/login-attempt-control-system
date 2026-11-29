"""Security audit trail: one JSON object per line, append-only, rotated by size.

Passwords and other secrets are never accepted by this API, so they cannot be logged.
JSON encoding neutralises log-injection via crafted usernames (newlines, quotes, ANSI).
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Protocol

_MAX_FIELD = 256


class EventType(str, Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    ATTEMPT_THROTTLED = "ATTEMPT_THROTTLED"
    ATTEMPT_BLOCKED = "ATTEMPT_BLOCKED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    IP_LOCKED = "IP_LOCKED"
    ADMIN_UNLOCK = "ADMIN_UNLOCK"


SEVERITY = {
    EventType.LOGIN_SUCCESS: "INFO",
    EventType.LOGIN_FAILURE: "INFO",
    EventType.ATTEMPT_THROTTLED: "WARNING",
    EventType.ATTEMPT_BLOCKED: "WARNING",
    EventType.ACCOUNT_LOCKED: "ALERT",
    EventType.IP_LOCKED: "ALERT",
    EventType.ADMIN_UNLOCK: "NOTICE",
}


@dataclass(frozen=True, slots=True)
class AuditEvent:
    ts: float
    event: EventType
    username: str | None = None
    ip: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": datetime.fromtimestamp(self.ts, tz=timezone.utc).isoformat(),
            "event": self.event.value,
            "severity": SEVERITY[self.event],
            "username": _clip(self.username),
            "ip": self.ip,
            "detail": {k: _clip(v) for k, v in self.detail.items()},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True, default=str)


def _clip(value: Any) -> Any:
    return value[:_MAX_FIELD] if isinstance(value, str) else value


class AuditSink(Protocol):
    def emit(self, event: AuditEvent) -> None: ...


class NullAuditSink:
    def emit(self, event: AuditEvent) -> None:
        return None


class MemoryAuditSink:
    """Collects events in a list; intended for tests and short-lived tools."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def emit(self, event: AuditEvent) -> None:
        with self._lock:
            self.events.append(event)

    def of_type(self, *types: EventType) -> list[AuditEvent]:
        return [e for e in self.events if e.event in types]


class JsonlAuditSink:
    """Rotating JSON-lines file. ``RotatingFileHandler`` serialises writes across threads."""

    def __init__(
        self, path: str | Path, max_bytes: int = 10 * 1024 * 1024, backup_count: int = 10
    ) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self._logger = logging.getLogger(f"login_guard.audit.{p.resolve()}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        if not self._logger.handlers:
            handler = RotatingFileHandler(
                p, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def emit(self, event: AuditEvent) -> None:
        self._logger.info(event.to_json())

    def close(self) -> None:
        for h in list(self._logger.handlers):
            h.close()
            self._logger.removeHandler(h)


class MultiSink:
    def __init__(self, *sinks: AuditSink) -> None:
        self._sinks = sinks

    def emit(self, event: AuditEvent) -> None:
        for s in self._sinks:
            s.emit(event)
