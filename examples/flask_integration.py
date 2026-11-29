"""Illustrative Flask integration (not part of the package; requires `pip install flask`).

Run behind a trusted reverse proxy and configure ProxyFix so ``request.remote_addr`` is the
real client IP -- never trust a raw X-Forwarded-For header supplied by the client.
"""

from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

from login_guard import GuardConfig, JsonlAuditSink, LoginGuard, SQLiteStore, Status

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)  # exactly one trusted proxy hop

guard = LoginGuard(
    GuardConfig(),
    store=SQLiteStore("/var/lib/myapp/login_guard.sqlite3"),
    audit=JsonlAuditSink("/var/log/myapp/auth_audit.jsonl"),
)


def verify_password(username: str, password: str) -> bool:
    """Replace with your credential check. Run a dummy hash for unknown users too."""
    raise NotImplementedError


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    username, password = str(body.get("username", "")), str(body.get("password", ""))
    result = guard.attempt(
        username,
        request.remote_addr or "0.0.0.0",  # noqa: S104
        lambda: verify_password(username, password),
        user_agent=request.headers.get("User-Agent", ""),
    )
    if result.ok:
        return jsonify(status="ok")
    if result.status in (Status.LOCKED, Status.THROTTLED):
        # Same generic message for every cause: do not reveal which factor triggered it.
        resp = jsonify(error="Too many attempts. Try again later.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(int(result.retry_after) + 1)
        return resp
    return jsonify(error="Invalid username or password."), 401
