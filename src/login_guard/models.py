"""Plain data types shared across the package."""

from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass
from enum import Enum

MAX_USERNAME_LEN = 256


class Status(str, Enum):
    """Outcome of a login attempt as seen by the caller."""

    SUCCESS = "success"
    INVALID_CREDENTIALS = "invalid_credentials"
    LOCKED = "locked"
    THROTTLED = "throttled"


@dataclass(slots=True)
class Record:
    """Mutable counter state for one key (a username or a source IP)."""

    count: int = 0  # consecutive failures (user) / failures in window (ip)
    window_start: float = 0.0  # first failure of the current window
    last_failure: float = 0.0
    locked_until: float = 0.0
    next_allowed: float = 0.0  # progressive-delay gate
    strikes: int = 0  # number of lockouts incurred (drives escalation)
    last_strike: float = 0.0

    @property
    def last_activity(self) -> float:
        return max(self.last_failure, self.locked_until, self.last_strike)


@dataclass(frozen=True, slots=True)
class Decision:
    """Pre-authentication verdict from :meth:`LoginGuard.check`."""

    allowed: bool
    status: Status
    retry_after: float = 0.0
    reasons: tuple[str, ...] = ()  # internal only: ("account", "ip"); never show to end users


@dataclass(frozen=True, slots=True)
class AttemptResult:
    """Result returned by :meth:`LoginGuard.attempt`."""

    status: Status
    retry_after: float = 0.0
    attempts_remaining: int | None = None

    @property
    def ok(self) -> bool:
        return self.status is Status.SUCCESS


def normalize_username(username: str) -> str:
    """Canonicalise so ``Alice``, ``alice`` and ``ALICE `` share one counter."""
    return unicodedata.normalize("NFKC", username).strip().casefold()[:MAX_USERNAME_LEN]


def normalize_ip(ip: str) -> str:
    """Parse and canonicalise an IP; IPv6 is bucketed by /64 (one subscriber allocation)."""
    addr = ipaddress.ip_address(ip.strip())
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)
