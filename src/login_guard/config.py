"""Validated, immutable policy configuration."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class GuardConfig:
    """Tunable policy. Defaults implement: 5 consecutive failures -> 15 minute lockout.

    Account (username) policy
        max_failures            consecutive failures that trigger a lockout.
        lockout_seconds         base lockout duration (default 15 min).
        lockout_multiplier      each repeat lockout (a "strike") multiplies the duration.
        max_lockout_seconds     ceiling for escalated lockouts.
        strike_decay_seconds    quiet period after which strike history is forgotten.
        failure_ttl_seconds     idle time after which the consecutive-failure counter resets.

    Progressive delay (applies before the lockout threshold is reached)
        progressive_delay       enable exponential back-off between attempts.
        delay_base_seconds      delay after the 1st failure; doubles with each further failure.
        delay_max_seconds       ceiling for the per-attempt delay.

    Source-IP policy (catches credential spraying across many usernames)
        ip_max_failures         failures from one IP inside the window that trigger an IP lockout.
        ip_window_seconds       counting window for IP failures.
        ip_lockout_seconds      base IP lockout duration (also escalates with strikes).

    Housekeeping
        max_tracked_keys        upper bound on in-memory records (memory-exhaustion defence).
        purge_interval_seconds  how often idle records are garbage-collected.
    """

    max_failures: int = 5
    lockout_seconds: float = 15 * 60
    lockout_multiplier: float = 2.0
    max_lockout_seconds: float = 24 * 3600
    strike_decay_seconds: float = 24 * 3600
    failure_ttl_seconds: float = 15 * 60

    progressive_delay: bool = True
    delay_base_seconds: float = 1.0
    delay_max_seconds: float = 30.0

    ip_max_failures: int = 20
    ip_window_seconds: float = 15 * 60
    ip_lockout_seconds: float = 15 * 60

    max_tracked_keys: int = 100_000
    purge_interval_seconds: float = 60.0

    def __post_init__(self) -> None:
        positive = (
            "max_failures", "lockout_seconds", "max_lockout_seconds", "strike_decay_seconds",
            "failure_ttl_seconds", "delay_base_seconds", "delay_max_seconds", "ip_max_failures",
            "ip_window_seconds", "ip_lockout_seconds", "max_tracked_keys",
            "purge_interval_seconds",
        )  # fmt: skip
        for name in positive:
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be > 0")
        if self.lockout_multiplier < 1:
            raise ValueError("lockout_multiplier must be >= 1")
        if self.max_lockout_seconds < self.lockout_seconds:
            raise ValueError("max_lockout_seconds must be >= lockout_seconds")

    @property
    def retention_seconds(self) -> float:
        """How long an idle record must be kept before it is equivalent to a fresh one."""
        return max(self.failure_ttl_seconds, self.ip_window_seconds, self.strike_decay_seconds)
