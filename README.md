# login-guard — Login Attempt Control System

Brute-force protection for authentication endpoints: per-account and per-IP failed-login
counters, progressive delay, **15-minute lockout after 5 consecutive failures** (escalating on
repeat offences), and a tamper-resistant JSON audit trail. Zero runtime dependencies, Python ≥ 3.10,
fully typed, 97 % test coverage.

## Requirement → implementation

| Requirement | Where |
|---|---|
| 1. Track failures by IP / username, in memory or database | `MemoryStore` (bounded LRU) and `SQLiteStore` (survives restarts); keys `u:<username>` and `i:<ip>` |
| 2. Progressive delay **and** 15-min lockout after 5 consecutive failures | `GuardConfig(max_failures=5, lockout_seconds=900, progressive_delay=True)`; delay 1 s → 2 → 4 → 8 s (cap 30 s) |
| 3. Log lockout events for admin audit | `JsonlAuditSink` → `ACCOUNT_LOCKED`, `IP_LOCKED`, `ATTEMPT_BLOCKED`, `ADMIN_UNLOCK`, … |
| 4. Test against simulated brute-force loop | `tests/`, `login-guard simulate`, `login-guard replay data/cyber_login_attempts.csv`; output in `logs/` |

## Quick start

```bash
pip install -e ".[dev]"
make test                 # 38 tests, coverage
login-guard simulate      # scripted brute-force / spraying / distributed attacks
login-guard replay data/cyber_login_attempts.csv --audit-log audit.jsonl
login-guard report audit.jsonl
```

```python
from login_guard import LoginGuard, GuardConfig, JsonlAuditSink, SQLiteStore, Status

guard = LoginGuard(
    GuardConfig(), store=SQLiteStore("guard.db"), audit=JsonlAuditSink("audit.jsonl")
)

result = guard.attempt(
    username, client_ip, lambda: verify_password(username, password), user_agent=ua
)
if result.ok:
    ...  # log the user in
elif result.status in (Status.LOCKED, Status.THROTTLED):
    ...  # HTTP 429 + Retry-After: result.retry_after
else:
    ...  # HTTP 401, generic message
```
A complete Flask handler is in `examples/flask_integration.py`.
Lower-level `check()` / `record_failure()` / `record_success()` are available if you cannot use `attempt()`.

## Behaviour

* **Account lockout** — 5 consecutive failures lock the account for 15 min. The lock follows the
  *username*, not the IP, so rotating IPs does not help an attacker.
* **Escalation** — each repeat lockout doubles the duration (15 m → 30 m → 1 h → … cap 24 h);
  history is forgotten after 24 h of quiet.
* **Progressive delay** — attempts made sooner than 1/2/4/8 s after failures 1–4 are rejected
  as `THROTTLED` without being verified or counted.
* **IP lockout** — 20 failures from one IP in 15 min (any usernames) locks the IP: stops password
  spraying where no single account reaches 5. Successes do **not** reset the IP counter, so an
  attacker cannot interleave logins to their own account to dodge it. IPv6 is bucketed per /64.
* **Locked means locked** — the authenticator is never called, so a correct password cannot be
  confirmed during a lockout, and the same response is given for existing and unknown usernames.
* **Concurrency-safe** — a slot is reserved before the (slow) password check, so 40 parallel
  guesses cannot exceed the 5-attempt budget (tested).
* **Audit failures never break logins**; usernames are JSON-encoded and truncated (log-injection safe).

## Configuration (`GuardConfig`)

| Field | Default | Meaning |
|---|---|---|
| `max_failures` | 5 | consecutive failures before lockout |
| `lockout_seconds` | 900 | base lockout |
| `lockout_multiplier` / `max_lockout_seconds` | 2.0 / 86400 | escalation and ceiling |
| `strike_decay_seconds` | 86400 | quiet time that clears escalation |
| `failure_ttl_seconds` | 900 | idle time that resets the failure counter |
| `progressive_delay`, `delay_base_seconds`, `delay_max_seconds` | True, 1, 30 | back-off |
| `ip_max_failures`, `ip_window_seconds`, `ip_lockout_seconds` | 20, 900, 900 | per-IP policy |
| `max_tracked_keys` | 100 000 | memory bound for `MemoryStore` |

## Audit log format

One JSON object per line (rotating, 10 MB × 10):

```json
{"detail":{"failures":5,"lockout_seconds":900.0,"strike":1,"user_agent":"Firefox"},"event":"ACCOUNT_LOCKED","ip":"198.51.100.77","severity":"ALERT","timestamp":"2026-08-01T09:02:28+00:00","username":"target007"}
```
Forward to your SIEM and alert on `severity == "ALERT"`. Admins unlock with
`guard.unlock(username=..., admin="your-id")` (audited as `ADMIN_UNLOCK`);
`guard.locked_entries()` lists current locks.

## Test evidence (`logs/`)

| File | Content |
|---|---|
| `test_results.log` | 38 passing tests + coverage |
| `simulation_bruteforce.log` | step-by-step attack loop: lockout at the 5th failure, 900 s then 1800 s, correct password refused during lock, login OK after expiry — 13/13 checks |
| `simulation_audit.jsonl` | audit events produced by the simulation |
| `dataset_replay.log`, `replay_audit.jsonl`, `audit_report.log` | the supplied `cyber_login_attempts.csv` (500 events) replayed with its own timestamps |
| `static_analysis.log` | ruff + strict mypy clean |

**Dataset replay result.** The file contains one attacker (`198.51.100.77` → `target007`, 56 failures,
one guess every 37 s, no successes) among 444 benign events. Outcome: 4 lockouts (900 s, 1800 s, 3600 s,
7200 s); **0 legitimate successes blocked**; 36 attack guesses stopped before reaching the authenticator
and 20 (4 cycles × 5) allowed through, i.e. 64.3 % of that slow attack neutralised. The attack
rate is deliberately below the per-window limits, so only escalation holds it back — cut
`lockout_seconds` or raise `lockout_multiplier` for stricter behaviour. (Status `locked` appears 40 times
because the 5th failure of each cycle both reaches the authenticator and returns `LOCKED`.)

## Proof of execution (screenshots)

Captured on **Windows / Python 3.14.10 / pytest 9.2.0**, run from a clean virtualenv.
The project is also verified on Python 3.12 and 3.14 on Linux (see `logs/`).
Files are in [`screenshots/`](screenshots/).

### Required proof: account lockout enforcement

**Brute-force loop against one account.** Guesses 1-4 are rejected with growing delays
(1, 2, 4, 8 s). The 5th consecutive failure locks the account for 900 s (15 min), and every
later guess is refused without the password being checked. After expiry the next lockout
escalates to 1800 s.

![Brute-force simulation, part 1](screenshots/02_bruteforce_simulation_part1.png)

Correct password refused during lockout, login works after expiry, password spraying and
rotating-IP attacks stopped, 13/13 checks passed.

![Brute-force simulation, part 2](screenshots/03_bruteforce_simulation_part2.png)

### Test suite

![38 tests passed](screenshots/01_pytest_all_38_passed.png)

### Task steps, one by one

| Step | Evidence |
|---|---|
| 1. Track failures by IP / username (memory or database) | ![Step 1](screenshots/06_step1_tracking_by_ip_and_username.png) |
| 2. Progressive delay and 15-minute lockout after 5 failures | ![Step 2](screenshots/07_step2_delay_and_15min_lockout.png) |
| 3. Lockout events logged for administrative audit | ![Step 3](screenshots/08_step3_audit_log_lockout_events.png) |
| 4. Simulated brute-force attempt loop | ![Step 4](screenshots/09_step4_bruteforce_loop.png) |

### Code quality and durability

**Static analysis:** `ruff check .` and strict `mypy` report no issues.

![ruff and mypy clean](screenshots/10_static_analysis_ruff_mypy_clean.png)

**Persistence:** with `SQLiteStore`, an account lockout is still enforced after a simulated
process restart.

![SQLite lockout survives restart](screenshots/11_sqlite_lockout_survives_restart.png)

**Coverage:** 97 % line and branch coverage ![Coverage report](screenshots/12_coverage_97_percent.png);
the full report is in [`logs/test_results.log`](logs/test_results.log).

### Replay of the supplied dataset and audit report

![Dataset replay](screenshots/04_dataset_replay.png)

![Audit report](screenshots/05_audit_report.png)

## Security notes and limitations

* **Lockout-as-DoS.** Anyone can lock a known username by failing against it. Mitigations: IP lock
  fires first on a single source; pair this with MFA/CAPTCHA, and offer a self-service unlock
  or step-up path to the real user. Escalation caps at 24 h.
* **Client IP.** Pass the *real* client IP (trusted proxy / `ProxyFix`); never an unvalidated
  `X-Forwarded-For`. Shared NATs can reach the IP threshold — tune `ip_max_failures`.
* **Single process.** In-process locking; `SQLiteStore` is single-host. For several app
  instances implement the 6-method `Store` protocol on Redis/Postgres (counter updates should be atomic there).
* Rate limiting is per login endpoint; add a general request limiter at the edge for volumetric abuse.
* Lockouts address online guessing only; keep salted slow password hashing (argon2/bcrypt).
