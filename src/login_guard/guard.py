"""Core brute-force protection engine."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from .audit import AuditEvent, AuditSink, EventType, NullAuditSink
from .config import GuardConfig
from .models import (
    AttemptResult,
    Decision,
    Record,
    Status,
    normalize_ip,
    normalize_username,
)
from .store import MemoryStore, Store

log = logging.getLogger(__name__)

_USER, _IP = "u:", "i:"
_MAX_STRIKE_EXP = 32  # avoids float overflow in multiplier ** strikes


class LoginGuard:
    """Tracks failures per username *and* per source IP and enforces back-off/lockouts.

    Typical use::

        guard = LoginGuard(audit=JsonlAuditSink("audit.jsonl"))
        result = guard.attempt(username, ip, lambda: verify_password(username, password))

    The ``authenticate`` callable is **never invoked** while the account or IP is locked,
    so a correct password cannot be confirmed during a lockout.
    """

    def __init__(
        self,
        config: GuardConfig | None = None,
        store: Store | None = None,
        audit: AuditSink | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config if config is not None else GuardConfig()
        # `is not None`, never truthiness: an empty store defines __len__ and would be falsy.
        self._store: Store = (
            store if store is not None else MemoryStore(self.config.max_tracked_keys)
        )
        self._audit: AuditSink = audit if audit is not None else NullAuditSink()
        self._clock = clock
        self._lock = threading.RLock()
        self._inflight: defaultdict[str, int] = defaultdict(int)
        self._last_purge = clock()

    # ------------------------------------------------------------------ public API

    def check(self, username: str, ip: str) -> Decision:
        """Pre-authentication gate. Call before verifying credentials."""
        user, ipk = self._keys(username, ip)
        with self._lock:
            now = self._clock()
            self._maybe_purge(now)
            return self._decide(user, ipk, now)

    def record_failure(self, username: str, ip: str, **context: Any) -> int | None:
        """Register a failed credential check. Returns attempts remaining for the account
        before lockout, or ``None`` if this failure just caused (or occurred during) a lockout."""
        user, ipk = self._keys(username, ip)
        with self._lock:
            return self._register_failure(user, ipk, self._clock(), context)

    def record_success(self, username: str, ip: str, **context: Any) -> None:
        """Register a successful login: resets the account's consecutive-failure counter."""
        user, ipk = self._keys(username, ip)
        with self._lock:
            now = self._clock()
            rec = self._load(user, now)
            if rec.count or rec.next_allowed:
                rec.count, rec.window_start, rec.last_failure, rec.next_allowed = 0, 0.0, 0.0, 0.0
                self._save(user, rec)
            self._emit(now, EventType.LOGIN_SUCCESS, user, ipk, context)

    def attempt(
        self, username: str, ip: str, authenticate: Callable[[], bool], **context: Any
    ) -> AttemptResult:
        """Gate, authenticate and account for one login attempt, safely under concurrency.

        A slot is reserved before ``authenticate`` runs (outside the lock, since password
        hashing is slow), so N parallel guesses can never exceed the failure budget.
        """
        user, ipk = self._keys(username, ip)
        with self._lock:
            now = self._clock()
            self._maybe_purge(now)
            decision = self._decide(user, ipk, now)
            if not decision.allowed:
                self._emit(
                    now,
                    EventType.ATTEMPT_BLOCKED if decision.status is Status.LOCKED
                    else EventType.ATTEMPT_THROTTLED,
                    user, ipk,
                    {**context, "retry_after": round(decision.retry_after, 1),
                     "reasons": list(decision.reasons)},
                )  # fmt: skip
                return AttemptResult(decision.status, decision.retry_after)
            self._inflight[user] += 1
            self._inflight[ipk] += 1

        try:
            ok = bool(authenticate())
        except BaseException:
            with self._lock:
                self._release(user, ipk)
            raise

        with self._lock:
            self._release(user, ipk)
            if ok:
                self.record_success(username, ip, **context)
                return AttemptResult(Status.SUCCESS)
            remaining = self._register_failure(user, ipk, self._clock(), context)
            now = self._clock()
            urec, irec = self._load(user, now), self._load(ipk, now)
            retry = max(
                urec.locked_until - now, irec.locked_until - now, urec.next_allowed - now, 0.0
            )
            status = Status.INVALID_CREDENTIALS
            if remaining is None:
                status = Status.LOCKED
            return AttemptResult(status, retry, remaining)

    def unlock(
        self, *, username: str | None = None, ip: str | None = None, admin: str = "unknown"
    ) -> bool:
        """Administrative reset of an account and/or IP. Audited."""
        removed = False
        with self._lock:
            now = self._clock()
            if username is not None:
                key = _USER + normalize_username(username)
                removed |= self._store.delete(key)
                self._emit(
                    now,
                    EventType.ADMIN_UNLOCK,
                    key[2:],
                    None,
                    {"admin": admin, "target": "account"},
                )
            if ip is not None:
                key = _IP + normalize_ip(ip)
                removed |= self._store.delete(key)
                self._emit(
                    now, EventType.ADMIN_UNLOCK, None, key[2:], {"admin": admin, "target": "ip"}
                )
        return removed

    def locked_entries(self) -> list[dict[str, Any]]:
        """Currently locked accounts/IPs for an admin dashboard."""
        with self._lock:
            now = self._clock()
            return [
                {
                    "type": "account" if k.startswith(_USER) else "ip",
                    "key": k[2:],
                    "remaining_seconds": round(r.locked_until - now, 1),
                    "strikes": r.strikes,
                }
                for k, r in self._store.locked(now)
            ]

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _keys(username: str, ip: str) -> tuple[str, str]:
        return _USER + normalize_username(username), _IP + normalize_ip(ip)

    def _release(self, *keys: str) -> None:
        for k in keys:
            if self._inflight[k] <= 1:
                self._inflight.pop(k, None)
            else:
                self._inflight[k] -= 1

    def _load(self, key: str, now: float) -> Record:
        """Fetch a record and lazily apply time-based decay."""
        cfg = self.config
        rec = self._store.get(key) or Record()
        if (
            rec.strikes
            and rec.locked_until <= now
            and now - rec.last_strike > cfg.strike_decay_seconds
        ):
            rec.strikes = 0
        if rec.count:
            if key.startswith(_USER):
                if now - rec.last_failure > cfg.failure_ttl_seconds:
                    rec.count, rec.next_allowed = 0, 0.0
            elif now - rec.window_start > cfg.ip_window_seconds:
                rec.count = 0
        return rec

    def _save(self, key: str, rec: Record) -> None:
        self._store.put(key, rec)

    def _decide(self, user: str, ipk: str, now: float) -> Decision:
        cfg = self.config
        urec, irec = self._load(user, now), self._load(ipk, now)
        locked: list[tuple[str, float]] = []
        throttled: list[tuple[str, float]] = []

        for label, rec, key, limit in (
            ("account", urec, user, cfg.max_failures),
            ("ip", irec, ipk, cfg.ip_max_failures),
        ):
            if rec.locked_until > now:
                locked.append((label, rec.locked_until - now))
            elif rec.next_allowed > now:
                throttled.append((label, rec.next_allowed - now))
            elif rec.count + self._inflight.get(key, 0) >= limit and self._inflight.get(key, 0):
                # Budget is exhausted by concurrent in-flight guesses; ask caller to retry.
                throttled.append((label, 1.0))

        if locked:
            return Decision(
                False, Status.LOCKED, max(t for _, t in locked), tuple(n for n, _ in locked)
            )
        if throttled:
            return Decision(
                False,
                Status.THROTTLED,
                max(t for _, t in throttled),
                tuple(n for n, _ in throttled),
            )
        return Decision(True, Status.SUCCESS)

    def _register_failure(self, user: str, ipk: str, now: float, ctx: dict[str, Any]) -> int | None:
        cfg = self.config
        urec, irec = self._load(user, now), self._load(ipk, now)
        user_locked_now = ip_locked_now = False

        if urec.locked_until <= now:
            if urec.count == 0:
                urec.window_start = now
            urec.count += 1
            urec.last_failure = now
            if urec.count >= cfg.max_failures:
                dur = self._lockout(urec, now, cfg.lockout_seconds)
                user_locked_now = True
                self._emit(now, EventType.ACCOUNT_LOCKED, user, ipk,
                           {**ctx, "failures": cfg.max_failures, "lockout_seconds": dur,
                            "strike": urec.strikes})  # fmt: skip
            elif cfg.progressive_delay:
                delay = min(cfg.delay_base_seconds * 2 ** (urec.count - 1), cfg.delay_max_seconds)
                urec.next_allowed = now + delay
            self._save(user, urec)

        if irec.locked_until <= now:
            if irec.count == 0:
                irec.window_start = now
            irec.count += 1
            irec.last_failure = now
            if irec.count >= cfg.ip_max_failures:
                dur = self._lockout(irec, now, cfg.ip_lockout_seconds)
                ip_locked_now = True
                self._emit(now, EventType.IP_LOCKED, user, ipk,
                           {**ctx, "failures": cfg.ip_max_failures, "lockout_seconds": dur,
                            "strike": irec.strikes})  # fmt: skip
            self._save(ipk, irec)

        self._emit(
            now,
            EventType.LOGIN_FAILURE,
            user,
            ipk,
            {**ctx, "consecutive_failures": urec.count, "ip_failures": irec.count},
        )
        if user_locked_now or ip_locked_now or urec.locked_until > now:
            return None
        return max(cfg.max_failures - urec.count, 0)

    def _lockout(self, rec: Record, now: float, base: float) -> float:
        cfg = self.config
        dur = min(
            base * cfg.lockout_multiplier ** min(rec.strikes, _MAX_STRIKE_EXP),
            cfg.max_lockout_seconds,
        )
        rec.locked_until = now + dur
        rec.strikes += 1
        rec.last_strike = now
        rec.count, rec.next_allowed, rec.window_start = 0, 0.0, 0.0
        return dur

    def _maybe_purge(self, now: float) -> None:
        if now - self._last_purge >= self.config.purge_interval_seconds:
            self._last_purge = now
            self._store.purge(now - self.config.retention_seconds)

    def _emit(
        self,
        now: float,
        event: EventType,
        user: str | None,
        ipk: str | None,
        detail: dict[str, Any],
    ) -> None:
        ev = AuditEvent(
            ts=now,
            event=event,
            username=user[2:] if user and user.startswith(_USER) else user,
            ip=ipk[2:] if ipk and ipk.startswith(_IP) else ipk,
            detail=detail,
        )
        try:
            self._audit.emit(ev)
        except Exception:  # an audit outage must never take authentication down
            log.exception("audit sink failure while emitting %s", event.value)
