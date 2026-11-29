"""login_guard: brute-force protection for authentication endpoints."""

from .audit import (
    AuditEvent,
    AuditSink,
    EventType,
    JsonlAuditSink,
    MemoryAuditSink,
    MultiSink,
    NullAuditSink,
)
from .config import GuardConfig
from .guard import LoginGuard
from .models import AttemptResult, Decision, Status
from .store import MemoryStore, SQLiteStore, Store

__all__ = [
    "AttemptResult", "AuditEvent", "AuditSink", "Decision", "EventType", "GuardConfig",
    "JsonlAuditSink", "LoginGuard", "MemoryAuditSink", "MemoryStore", "MultiSink",
    "NullAuditSink", "SQLiteStore", "Status", "Store",
]  # fmt: skip
__version__ = "1.0.0"
