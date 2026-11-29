.PHONY: install test lint typecheck simulate replay logs build
install:
	pip install -e ".[dev]"
test:
	python -m pytest --cov --cov-report=term-missing
lint:
	ruff check . && ruff format --check .
typecheck:
	mypy
simulate:
	login-guard simulate
replay:
	login-guard replay data/cyber_login_attempts.csv
logs:
	python -m pytest -v --cov > logs/test_results.log 2>&1
	login-guard simulate --audit-log logs/simulation_audit.jsonl > logs/simulation_bruteforce.log
	login-guard replay data/cyber_login_attempts.csv --audit-log logs/replay_audit.jsonl > logs/dataset_replay.log
build:
	python -m build
