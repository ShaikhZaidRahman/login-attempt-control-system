"""State stores. ``MemoryStore`` is the default; ``SQLiteStore`` survives restarts.

Both are individually thread-safe. Cross-key atomicity is provided by ``LoginGuard``'s lock,
so a store never needs transactions spanning several keys. Deployments with several
application processes should implement the :class:`Store` protocol on top of a shared
service (e.g. Redis) -- the protocol is deliberately tiny.
"""

from __future__ import annotations

import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import replace
from typing import Protocol

from .models import Record

_EVICTION_SCAN = 32


class Store(Protocol):
    def get(self, key: str) -> Record | None: ...
    def put(self, key: str, record: Record) -> None: ...
    def delete(self, key: str) -> bool: ...
    def purge(self, cutoff: float) -> int:
        """Drop records whose last activity is older than ``cutoff``; return count."""
        ...

    def locked(self, now: float) -> list[tuple[str, Record]]: ...
    def __len__(self) -> int: ...


class MemoryStore:
    """Bounded LRU map. Locked records are evicted last so a flood of junk usernames
    cannot be used to push a genuine lockout out of memory."""

    def __init__(self, max_entries: int = 100_000) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be > 0")
        self._max = max_entries
        self._data: OrderedDict[str, Record] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Record | None:
        with self._lock:
            rec = self._data.get(key)
            return None if rec is None else replace(rec)

    def put(self, key: str, record: Record) -> None:
        with self._lock:
            self._data[key] = replace(record)
            self._data.move_to_end(key)
            if len(self._data) > self._max:
                self._evict_one(record.last_failure)

    def _evict_one(self, now: float) -> None:
        for i, (k, v) in enumerate(self._data.items()):
            if v.locked_until <= now or i >= _EVICTION_SCAN:
                del self._data[k]
                return

    def delete(self, key: str) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def purge(self, cutoff: float) -> int:
        with self._lock:
            stale = [k for k, v in self._data.items() if v.last_activity < cutoff]
            for k in stale:
                del self._data[k]
            return len(stale)

    def locked(self, now: float) -> list[tuple[str, Record]]:
        with self._lock:
            return [(k, replace(v)) for k, v in self._data.items() if v.locked_until > now]

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS attempt_state (
    key          TEXT PRIMARY KEY,
    count        INTEGER NOT NULL,
    window_start REAL NOT NULL,
    last_failure REAL NOT NULL,
    locked_until REAL NOT NULL,
    next_allowed REAL NOT NULL,
    strikes      INTEGER NOT NULL,
    last_strike  REAL NOT NULL,
    activity     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempt_state_activity ON attempt_state(activity);
CREATE INDEX IF NOT EXISTS idx_attempt_state_locked ON attempt_state(locked_until);
"""


class SQLiteStore:
    """Durable single-host store so lockouts survive process restarts."""

    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)

    def get(self, key: str) -> Record | None:
        with self._lock:
            row = self._db.execute(
                "SELECT count, window_start, last_failure, locked_until, next_allowed, strikes,"
                " last_strike FROM attempt_state WHERE key = ?",
                (key,),
            ).fetchone()
        return None if row is None else Record(*row)

    def put(self, key: str, record: Record) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO attempt_state VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET count=excluded.count,"
                " window_start=excluded.window_start, last_failure=excluded.last_failure,"
                " locked_until=excluded.locked_until, next_allowed=excluded.next_allowed,"
                " strikes=excluded.strikes, last_strike=excluded.last_strike,"
                " activity=excluded.activity",
                (key, record.count, record.window_start, record.last_failure,
                 record.locked_until, record.next_allowed, record.strikes, record.last_strike,
                 record.last_activity),
            )  # fmt: skip

    def delete(self, key: str) -> bool:
        with self._lock:
            return self._db.execute("DELETE FROM attempt_state WHERE key = ?", (key,)).rowcount > 0

    def purge(self, cutoff: float) -> int:
        with self._lock:
            return self._db.execute(
                "DELETE FROM attempt_state WHERE activity < ?", (cutoff,)
            ).rowcount

    def locked(self, now: float) -> list[tuple[str, Record]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT key, count, window_start, last_failure, locked_until, next_allowed,"
                " strikes, last_strike FROM attempt_state WHERE locked_until > ?",
                (now,),
            ).fetchall()
        return [(r[0], Record(*r[1:])) for r in rows]

    def __len__(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM attempt_state").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __iter__(self) -> Iterator[str]:  # pragma: no cover - debugging aid
        with self._lock:
            return iter([r[0] for r in self._db.execute("SELECT key FROM attempt_state")])
