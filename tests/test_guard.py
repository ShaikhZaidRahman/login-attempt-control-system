import threading

import pytest
from conftest import fail, ok

from login_guard import EventType, GuardConfig, LoginGuard, Status
from login_guard.simulation import ManualClock

U, IP = "alice", "203.0.113.9"


def burn(guard, clock, n, user=U, ip=IP, wait=30.0):
    res = []
    for _ in range(n):
        res.append(guard.attempt(user, ip, fail))
        clock.advance(wait)
    return res


def test_locks_after_exactly_five_consecutive_failures(guard, clock):
    res = burn(guard, clock, 5)
    assert [r.status for r in res[:4]] == [Status.INVALID_CREDENTIALS] * 4
    assert [r.attempts_remaining for r in res[:4]] == [4, 3, 2, 1]
    assert res[4].status is Status.LOCKED
    assert res[4].retry_after == 900


def test_lockout_is_fifteen_minutes(guard, clock, sink):
    burn(guard, clock, 5, wait=0.0 + 30)
    ev = sink.of_type(EventType.ACCOUNT_LOCKED)[0]
    assert ev.detail["lockout_seconds"] == 900
    clock.advance(900 - 30 - 1)
    assert guard.attempt(U, IP, ok).status is Status.LOCKED
    clock.advance(2)
    assert guard.attempt(U, IP, ok).ok


def test_authenticator_not_called_while_locked(guard, clock):
    burn(guard, clock, 5)
    calls = []
    r = guard.attempt(U, IP, lambda: calls.append(1) or True)
    assert r.status is Status.LOCKED and not calls


def test_lock_follows_account_across_ips(guard, clock):
    burn(guard, clock, 5)
    assert guard.attempt(U, "198.51.100.2", ok).status is Status.LOCKED


def test_username_is_normalised(guard, clock):
    for name in ("Alice", "ALICE", " alice ", "alice", "ALICE"):
        guard.attempt(name, IP, fail)
        clock.advance(30)
    assert guard.attempt("aLiCe", IP, ok).status is Status.LOCKED


def test_success_resets_consecutive_counter(guard, clock):
    burn(guard, clock, 4)
    assert guard.attempt(U, IP, ok).ok
    clock.advance(30)
    r = guard.attempt(U, IP, fail)
    assert r.attempts_remaining == 4


def test_counter_expires_after_idle_ttl(guard, clock):
    burn(guard, clock, 4)
    clock.advance(GuardConfig().failure_ttl_seconds + 1)
    assert guard.attempt(U, IP, fail).attempts_remaining == 4


def test_progressive_delay_throttles_rapid_retries(guard, clock):
    guard.attempt(U, IP, fail)  # 1s delay
    r = guard.attempt(U, IP, ok)
    assert r.status is Status.THROTTLED and 0 < r.retry_after <= 1
    clock.advance(1.01)
    assert guard.attempt(U, IP, ok).ok


def test_delay_doubles_and_is_capped(clock):
    g = LoginGuard(GuardConfig(max_failures=50, delay_max_seconds=8), clock=clock)
    delays = []
    for _ in range(6):
        delays.append(g.attempt(U, IP, fail).retry_after)
        clock.advance(100)
    assert delays == [1, 2, 4, 8, 8, 8]


def test_progressive_delay_can_be_disabled(clock):
    g = LoginGuard(GuardConfig(progressive_delay=False), clock=clock)
    assert [g.attempt(U, IP, fail).status for _ in range(4)] == [Status.INVALID_CREDENTIALS] * 4


def test_repeat_lockouts_escalate_then_cap(clock, sink):
    g = LoginGuard(GuardConfig(max_lockout_seconds=3600), audit=sink, clock=clock)
    for _ in range(5):
        burn(g, clock, 5)
        clock.advance(4000)
    durations = [e.detail["lockout_seconds"] for e in sink.of_type(EventType.ACCOUNT_LOCKED)]
    assert durations == [900, 1800, 3600, 3600, 3600]


def test_strikes_decay_after_quiet_period(guard, clock, sink):
    burn(guard, clock, 5)
    clock.advance(GuardConfig().strike_decay_seconds + 1)
    burn(guard, clock, 5)
    durations = [e.detail["lockout_seconds"] for e in sink.of_type(EventType.ACCOUNT_LOCKED)]
    assert durations == [900, 900]


def test_ip_lock_catches_password_spraying(guard, clock, sink):
    statuses = []
    for n in range(30):
        statuses.append(guard.attempt(f"user{n}", "192.0.2.7", fail).status)
        clock.advance(1)
    assert len(sink.of_type(EventType.IP_LOCKED)) == 1
    assert statuses[19] is Status.LOCKED
    assert all(s is Status.LOCKED for s in statuses[20:])
    assert guard.attempt("user0", "192.0.2.8", ok).ok


def test_ip_success_does_not_reset_ip_counter(guard, clock):
    """Attacker with one valid account must not be able to reset the IP counter."""
    for n in range(19):
        guard.attempt(f"victim{n}", "192.0.2.7", fail)
        clock.advance(1)
        guard.attempt("mine", "192.0.2.7", ok)
    assert guard.attempt("victim99", "192.0.2.7", fail).status is Status.LOCKED


def test_unknown_and_known_users_are_treated_identically(guard, clock):
    a = burn(guard, clock, 6, user="does-not-exist", ip="10.0.0.1")
    b = burn(guard, clock, 6, user="real-user", ip="10.0.0.2")
    assert a == b


def test_ipv6_is_bucketed_by_slash_64(guard, clock):
    for i in range(20):
        guard.attempt(f"u{i}", f"2001:db8::{i:x}", fail)
        clock.advance(1)
    assert guard.attempt("x", "2001:db8::ffff", ok).status is Status.LOCKED
    assert guard.attempt("x", "2001:db9::1", ok).ok


def test_invalid_ip_rejected(guard):
    with pytest.raises(ValueError):
        guard.attempt(U, "not-an-ip", ok)


def test_admin_unlock_audited(guard, clock, sink):
    burn(guard, clock, 5)
    assert guard.locked_entries()[0]["key"] == U
    assert guard.unlock(username=U, admin="sec-admin")
    assert guard.attempt(U, IP, ok).ok
    ev = sink.of_type(EventType.ADMIN_UNLOCK)[0]
    assert ev.detail["admin"] == "sec-admin"


def test_exception_in_authenticator_releases_slot(guard):
    def boom() -> bool:
        raise RuntimeError("db down")

    with pytest.raises(RuntimeError):
        guard.attempt(U, IP, boom)
    assert guard.attempt(U, IP, ok).ok  # not stuck throttled, nothing counted


def test_audit_sink_failure_does_not_break_auth(clock):
    class Broken:
        def emit(self, event):
            raise OSError("disk full")

    g = LoginGuard(audit=Broken(), clock=clock)
    assert g.attempt(U, IP, ok).ok


def test_concurrent_guesses_cannot_exceed_budget():
    g = LoginGuard(GuardConfig(progressive_delay=False, ip_max_failures=10_000))
    reached = []
    lock = threading.Lock()
    barrier = threading.Barrier(40)

    def authenticate() -> bool:
        with lock:
            reached.append(1)
        threading.Event().wait(0.02)  # simulate slow password hashing
        return False

    def worker() -> None:
        barrier.wait()
        g.attempt(U, IP, authenticate)

    threads = [threading.Thread(target=worker) for _ in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(reached) <= 5
    assert g.attempt(U, IP, ok).status is Status.LOCKED


def test_config_validation():
    for bad in (
        {"max_failures": 0},
        {"lockout_multiplier": 0.5},
        {"max_lockout_seconds": 1.0},
        {"lockout_seconds": -1},
    ):
        with pytest.raises(ValueError):
            GuardConfig(**bad)


def test_purge_removes_idle_records(clock):
    g = LoginGuard(GuardConfig(purge_interval_seconds=10), clock=clock)
    g.attempt(U, IP, fail)
    assert len(g._store) == 2
    clock.advance(GuardConfig().retention_seconds + 100)
    g.check("someone", "10.9.9.9")
    assert len(g._store) == 0


def test_clock_is_injected_not_global():
    c = ManualClock()
    assert LoginGuard(clock=c).check(U, IP).allowed
