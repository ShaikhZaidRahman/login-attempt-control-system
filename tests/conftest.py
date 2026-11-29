import pytest

from login_guard import GuardConfig, LoginGuard, MemoryAuditSink
from login_guard.simulation import ManualClock


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def sink() -> MemoryAuditSink:
    return MemoryAuditSink()


@pytest.fixture
def guard(clock: ManualClock, sink: MemoryAuditSink) -> LoginGuard:
    return LoginGuard(GuardConfig(), audit=sink, clock=clock)


def fail() -> bool:
    return False


def ok() -> bool:
    return True
