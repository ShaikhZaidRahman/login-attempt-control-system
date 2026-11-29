"""Command-line tools: attack simulation, dataset replay and audit-log reporting."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .audit import JsonlAuditSink
from .simulation import replay_csv, simulate_bruteforce, simulate_spray_and_distributed


def _cmd_simulate(args: argparse.Namespace) -> int:
    sink = JsonlAuditSink(args.audit_log) if args.audit_log else None
    reports = [simulate_bruteforce(sink), simulate_spray_and_distributed(sink)]
    for rep in reports:
        print(f"=== {rep.name} ===")
        print("\n".join(rep.lines))
        print()
    total = sum(len(r.checks) for r in reports)
    passed = sum(ok for r in reports for _, ok in r.checks)
    print(f"RESULT: {passed}/{total} checks passed")
    return 0 if passed == total else 1


def _cmd_replay(args: argparse.Namespace) -> int:
    sink = JsonlAuditSink(args.audit_log) if args.audit_log else None
    rep = replay_csv(args.csv, audit=sink)
    print(rep.render())
    return 0 if rep.legit_blocked == 0 else 1


def _cmd_report(args: argparse.Namespace) -> int:
    events = []
    with open(args.audit_log, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    by_type = Counter(e["event"] for e in events)
    print(f"Audit events: {len(events)}")
    for k, v in sorted(by_type.items()):
        print(f"  {k:<18}{v}")
    print("\nLockouts:")
    for e in events:
        if e["event"] in ("ACCOUNT_LOCKED", "IP_LOCKED"):
            d = e["detail"]
            print(
                f"  {e['timestamp']} {e['event']:<14} user={e['username']} ip={e['ip']} "
                f"duration={d.get('lockout_seconds')}s strike={d.get('strike')}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="login-guard", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate", help="run simulated brute-force attacks")
    s.add_argument("--audit-log", type=Path, help="also write JSONL audit events here")
    s.set_defaults(fn=_cmd_simulate)

    r = sub.add_parser("replay", help="replay a login-attempt CSV through the guard")
    r.add_argument("csv", type=Path)
    r.add_argument("--audit-log", type=Path)
    r.set_defaults(fn=_cmd_replay)

    a = sub.add_parser("report", help="summarise a JSONL audit log")
    a.add_argument("audit_log", type=Path)
    a.set_defaults(fn=_cmd_report)

    args = p.parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    sys.exit(main())
