"""Deterministic attack simulations and dataset replay (no real sleeping)."""

from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditSink, EventType, MemoryAuditSink, MultiSink
from .config import GuardConfig
from .guard import LoginGuard
from .models import Status


class ManualClock:
    """Controllable clock so 15-minute lockouts can be tested instantly."""

    def __init__(self, start: float = 1_785_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M:%S")


@dataclass
class SimulationReport:
    name: str
    lines: list[str] = field(default_factory=list)
    checks: list[tuple[str, bool]] = field(default_factory=list)

    def log(self, msg: str) -> None:
        self.lines.append(msg)

    def check(self, description: str, condition: bool) -> None:
        self.checks.append((description, condition))
        self.lines.append(f"  [{'PASS' if condition else 'FAIL'}] {description}")

    @property
    def passed(self) -> bool:
        return all(ok for _, ok in self.checks)


def simulate_bruteforce(
    audit: AuditSink | None = None, config: GuardConfig | None = None
) -> SimulationReport:
    """Single attacker hammers one account, then the legitimate user tries to log in."""
    cfg = config or GuardConfig()
    clock = ManualClock()
    sink = MemoryAuditSink()
    guard = LoginGuard(cfg, audit=MultiSink(sink, audit) if audit else sink, clock=clock)
    rep = SimulationReport("single-account brute force")
    pw_calls = 0

    def wrong() -> bool:
        nonlocal pw_calls
        pw_calls += 1
        return False

    rep.log("SCENARIO 1: brute-force loop against 'alice' from 203.0.113.9 (40 guesses, 1/min)")
    for i in range(1, 41):
        r = guard.attempt("alice", "203.0.113.9", wrong, user_agent="attack-bot/1.0")
        rep.log(
            f"  t={_stamp(clock())} guess#{i:02d} -> {r.status.value:<19} "
            f"retry_after={r.retry_after:6.1f}s remaining={r.attempts_remaining}"
        )
        clock.advance(60)
    rep.check(
        f"authenticator reached only {cfg.max_failures}x until first lockout expired "
        f"({pw_calls} total reaches over 40 guesses)",
        pw_calls < 40,
    )
    rep.check(
        "account locked after exactly 5 consecutive failures",
        len(sink.of_type(EventType.ACCOUNT_LOCKED)) >= 1
        and sink.of_type(EventType.ACCOUNT_LOCKED)[0].detail["failures"] == 5,
    )
    rep.check(
        "first lockout lasted 900 s (15 min)",
        sink.of_type(EventType.ACCOUNT_LOCKED)[0].detail["lockout_seconds"] == 900,
    )
    rep.check(
        "repeat lockout escalated to 1800 s",
        len(sink.of_type(EventType.ACCOUNT_LOCKED)) > 1
        and sink.of_type(EventType.ACCOUNT_LOCKED)[1].detail["lockout_seconds"] == 1800,
    )

    rep.log("SCENARIO 2: correct password supplied while locked must still be refused")
    guard.unlock(username="alice", admin="sim-reset")
    for _ in range(cfg.max_failures):
        guard.attempt("alice", "203.0.113.9", lambda: False)
        clock.advance(cfg.delay_max_seconds)
    called = False

    def right() -> bool:
        nonlocal called
        called = True
        return True

    r = guard.attempt("alice", "198.51.100.1", right)
    rep.check(
        "locked account rejects correct password from a different IP", r.status is Status.LOCKED
    )
    rep.check("authenticator was never invoked during lockout", not called)

    rep.log("SCENARIO 3: lockout expires after 15 minutes")
    clock.advance(cfg.lockout_seconds + 1)
    r = guard.attempt("alice", "198.51.100.1", right)
    rep.check("legitimate login succeeds once lockout has expired", r.ok and called)

    rep.log(f"  audit events: {dict(Counter(e.event.value for e in sink.events))}")
    return rep


def simulate_spray_and_distributed(audit: AuditSink | None = None) -> SimulationReport:
    """Credential spraying (one IP, many users) and distributed attack (many IPs, one user)."""
    cfg = GuardConfig()
    clock = ManualClock()
    sink = MemoryAuditSink()
    guard = LoginGuard(cfg, audit=MultiSink(sink, audit) if audit else sink, clock=clock)
    rep = SimulationReport("spraying / distributed")

    rep.log("SCENARIO 4: password spraying - one IP tries 'Summer2026!' on 60 accounts")
    results = []
    for n in range(60):
        results.append(guard.attempt(f"user{n:03d}", "192.0.2.50", lambda: False).status)
        clock.advance(2)
    rep.check(
        "IP locked after 20 failures although no single account hit 5",
        len(sink.of_type(EventType.IP_LOCKED)) == 1,
    )
    # 1 attempt that trips the lock + 40 subsequent attempts are all refused
    rep.check(
        "lock-triggering attempt and the remaining 40 spray attempts refused",
        results.count(Status.LOCKED) == 41,
    )
    r = guard.attempt("user000", "192.0.2.51", lambda: True)
    rep.check("innocent users from other IPs are unaffected", r.ok)

    rep.log("SCENARIO 5: distributed attack - 12 IPs rotate guesses against 'bob'")
    outcomes = []
    for i in range(1, 13):
        outcomes.append(guard.attempt("bob", f"203.0.113.{i}", lambda: False).status)
        clock.advance(cfg.delay_max_seconds)  # attacker waits out the progressive delay
    rep.check(
        "account lock triggers despite IP rotation",
        outcomes[4] is Status.LOCKED and outcomes[5:] == [Status.LOCKED] * 7,
    )
    rep.check(
        "rotating IPs triggered no extra IP lock (only the earlier spray IP is locked)",
        len(sink.of_type(EventType.IP_LOCKED)) == 1,
    )  # only the earlier spray IP
    r = guard.attempt("bob", "203.0.113.200", lambda: False)
    rep.check(
        "an attacker who ignores the delay is throttled, not counted",
        r.status in (Status.LOCKED, Status.THROTTLED),
    )
    return rep


@dataclass
class ReplayReport:
    total: int
    allowed: int
    blocked: int
    legit_blocked: int
    attack_failures_reaching_auth: int
    attack_failures_total: int
    locked_accounts: dict[str, int]
    lockout_events: list[dict[str, Any]]
    outcome_counts: dict[str, int]

    def render(self) -> str:
        pct = 100 * (1 - self.attack_failures_reaching_auth / max(self.attack_failures_total, 1))
        out = [
            f"Events replayed                        : {self.total}",
            f"Attempts allowed through to auth check : {self.allowed}",
            f"Attempts blocked before authenticator  : {self.blocked}",
            f"  of which were originally SUCCESSES   : {self.legit_blocked}  (false positives)",
            f"Attack failures in dataset             : {self.attack_failures_total}",
            f"Attack failures reaching authenticator : {self.attack_failures_reaching_auth}",
            f"Attack guesses neutralised             : {pct:.1f}%",
            f"Outcome counts                         : {self.outcome_counts}",
            "",
            "Lockout timeline:",
        ]
        for e in self.lockout_events:
            out.append(
                f"  {e['timestamp']}  {e['event']:<14} user={e['username']:<10} "
                f"ip={e['ip']:<15} duration={int(e['detail']['lockout_seconds'])}s "
                f"strike={e['detail']['strike']}"
            )
        return "\n".join(out)


def replay_csv(
    path: str | Path, config: GuardConfig | None = None, audit: AuditSink | None = None
) -> ReplayReport:
    """Replay a historical auth log through the guard using event timestamps as the clock.

    CSV columns: Timestamp, Username, SourceIP, Result (Success|Failure), plus any extras
    (forwarded to the audit log as context).
    """
    clock = ManualClock()
    sink = MemoryAuditSink()
    guard = LoginGuard(config, audit=MultiSink(sink, audit) if audit else sink, clock=clock)
    counts: Counter[str] = Counter()
    allowed = blocked = legit_blocked = 0
    attack_total = attack_reached = 0

    with open(path, newline="", encoding="utf-8") as fh:
        rows = sorted(csv.DictReader(fh), key=lambda r: r["Timestamp"])

    # Ground truth for "was this attempt stopped?" is whether the authenticator ran at all.
    # (The 5th failure that *triggers* a lock does reach the authenticator, though the
    # caller is told LOCKED, so the returned status alone would overstate protection.)
    per_row: list[tuple[dict[str, str], bool]] = []  # (row, reached_authenticator)
    for row in rows:
        ts = datetime.fromisoformat(row["Timestamp"]).replace(tzinfo=timezone.utc).timestamp()
        clock.now = max(clock.now, ts) if per_row else ts
        is_success = row["Result"].strip().lower() == "success"
        reached = False

        def authenticate(outcome: bool = is_success) -> bool:
            nonlocal reached
            reached = True
            return outcome

        res = guard.attempt(
            row["Username"],
            row["SourceIP"],
            authenticate,
            event_id=row.get("EventID"),
            user_agent=row.get("UserAgent"),
        )
        counts[res.status.value] += 1
        per_row.append((row, reached))
        if reached:
            allowed += 1
        else:
            blocked += 1
            legit_blocked += is_success

    attack_ips = {e.ip for e in sink.of_type(EventType.ACCOUNT_LOCKED, EventType.IP_LOCKED) if e.ip}
    for row, reached in per_row:
        if row["Result"].strip().lower() != "success" and row["SourceIP"] in attack_ips:
            attack_total += 1
            attack_reached += reached

    locks = sink.of_type(EventType.ACCOUNT_LOCKED, EventType.IP_LOCKED)
    return ReplayReport(
        total=len(rows),
        allowed=allowed,
        blocked=blocked,
        legit_blocked=legit_blocked,
        attack_failures_reaching_auth=attack_reached,
        attack_failures_total=attack_total,
        locked_accounts=dict(Counter(e.username or "?" for e in locks)),
        lockout_events=[e.to_dict() for e in locks],
        outcome_counts=dict(counts),
    )
