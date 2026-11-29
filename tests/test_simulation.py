from pathlib import Path

from login_guard.cli import main
from login_guard.simulation import replay_csv, simulate_bruteforce, simulate_spray_and_distributed

DATA = Path(__file__).parent.parent / "data" / "cyber_login_attempts.csv"


def test_bruteforce_simulation_passes():
    rep = simulate_bruteforce()
    assert rep.passed, "\n".join(rep.lines)


def test_spray_and_distributed_simulation_passes():
    rep = simulate_spray_and_distributed()
    assert rep.passed, "\n".join(rep.lines)


def test_replay_provided_dataset_blocks_attacker_without_false_positives():
    rep = replay_csv(DATA)
    assert rep.total == 500
    assert rep.legit_blocked == 0
    assert rep.attack_failures_total == 56
    # 4 lock cycles x 5 guesses reach the authenticator; the other 36 are stopped before it.
    assert rep.attack_failures_reaching_auth == 20
    assert rep.blocked == 36
    assert set(rep.locked_accounts) == {"target007"}
    assert [e["detail"]["lockout_seconds"] for e in rep.lockout_events] == [900, 1800, 3600, 7200]


def test_cli_end_to_end(tmp_path, capsys):
    log = tmp_path / "a.jsonl"
    assert main(["simulate", "--audit-log", str(log)]) == 0
    assert main(["replay", str(DATA), "--audit-log", str(tmp_path / "r.jsonl")]) == 0
    assert main(["report", str(log)]) == 0
    assert "ACCOUNT_LOCKED" in capsys.readouterr().out
