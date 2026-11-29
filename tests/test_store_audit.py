import json

import pytest
from conftest import fail, ok

from login_guard import (
    EventType,
    GuardConfig,
    JsonlAuditSink,
    LoginGuard,
    MemoryStore,
    SQLiteStore,
    Status,
)
from login_guard.audit import AuditEvent
from login_guard.models import Record


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        yield MemoryStore(100)
    else:
        with SQLiteStore(str(tmp_path / "s.db")) as s:
            yield s


def test_store_roundtrip_and_delete(store):
    rec = Record(count=3, last_failure=5.0, locked_until=50.0, strikes=2, last_strike=5.0)
    store.put("u:a", rec)
    got = store.get("u:a")
    assert got == rec and got is not rec
    assert [k for k, _ in store.locked(10.0)] == ["u:a"]
    assert store.locked(60.0) == []
    assert store.delete("u:a") and not store.delete("u:a")
    assert store.get("u:a") is None


def test_store_purge(store):
    store.put("old", Record(last_failure=1.0))
    store.put("new", Record(last_failure=100.0))
    assert store.purge(50.0) == 1 and len(store) == 1


def test_memory_store_bounded_and_protects_locked():
    s = MemoryStore(3)
    s.put("lock", Record(last_failure=1.0, locked_until=10_000.0))
    for i in range(50):
        s.put(f"junk{i}", Record(last_failure=float(i + 2)))
    assert len(s) <= 3
    assert s.get("lock") is not None


def test_sqlite_lockout_survives_restart(tmp_path, clock):
    path = str(tmp_path / "state.db")
    with SQLiteStore(path) as first:
        g1 = LoginGuard(store=first, clock=clock)
        for _ in range(5):
            g1.attempt("alice", "10.0.0.1", fail)
            clock.advance(30)
    with SQLiteStore(path) as second:  # "restart": brand-new process state, same file
        g2 = LoginGuard(store=second, clock=clock)
        assert g2.attempt("alice", "10.0.0.1", ok).status is Status.LOCKED


def test_guard_works_with_sqlite_store(clock):
    with SQLiteStore() as db:
        g = LoginGuard(GuardConfig(), store=db, clock=clock)
        assert g.attempt("a", "10.0.0.1", fail).attempts_remaining == 4


def test_jsonl_audit_file_contents(tmp_path, clock):
    path = tmp_path / "logs" / "audit.jsonl"
    sink = JsonlAuditSink(path)
    g = LoginGuard(audit=sink, clock=clock)
    for _ in range(6):
        g.attempt("eve", "203.0.113.5", fail, user_agent="curl/8")
        clock.advance(30)
    sink.close()
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    kinds = [r["event"] for r in rows]
    assert kinds.count("ACCOUNT_LOCKED") == 1
    assert "ATTEMPT_BLOCKED" in kinds
    locked = next(r for r in rows if r["event"] == "ACCOUNT_LOCKED")
    assert locked["severity"] == "ALERT"
    assert locked["username"] == "eve" and locked["ip"] == "203.0.113.5"
    assert locked["detail"]["user_agent"] == "curl/8"
    assert locked["timestamp"].endswith("+00:00")


def test_audit_neutralises_log_injection(tmp_path):
    ev = AuditEvent(0.0, EventType.LOGIN_FAILURE, username='bob"\n{"event":"FAKE"}' + "x" * 1000)
    line = ev.to_json()
    assert "\n" not in line
    assert json.loads(line)["event"] == "LOGIN_FAILURE"
    assert len(json.loads(line)["username"]) == 256


def test_empty_store_is_not_replaced_by_default(clock):
    """Regression: an empty store is falsy (__len__ == 0) and must still be honoured."""
    with SQLiteStore() as custom:
        g = LoginGuard(store=custom, clock=clock)
        g.attempt("a", "10.0.0.1", fail)
        assert len(custom) == 2
