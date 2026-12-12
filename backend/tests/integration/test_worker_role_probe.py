"""#453 · the grading worker proves it can take `db_app_role` before it claims a row or pays for a judge call.

Every write-back runs inside the org's walls (`auth._scope_org`: the GUC, then `SET LOCAL ROLE <db_app_role>`, #420).
At a119db6a nothing asked first, so on a deployment whose login role cannot take that role every attempt claimed the
row, paid for its judge call on the customer's own key, failed at the write-back and put the row back to `pending`,
up to `grading_max_attempts` times a row (iris-b9 S2: one pass, one judge call, the row back at `pending`).

Now each pass (`worker._grading_pass`) asks first (`auth.probe_app_role`, the same role step `_scope_org` runs, in a
transaction of its own that is rolled back). On a no it claims nothing, calls no judge, writes no heartbeat (so
/health/ready reports the worker stale) and logs one error naming both roles. The purges run in their own thread
(`usage_loop`) and are not touched.

The role here is one this login cannot take because it does not exist: the test database logs in as a superuser,
which can take any role that does.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging

from sqlalchemy import select, text

from app import usage
from app import worker as workermod
from app.auth import probe_app_role
from app.config import get_settings
from app.db import SessionLocal, engine
from app.models import AuthHandoffToken, User
from app.schemas import Verdict

CLEAN = Verdict(policy_breach=False, decision="clean", reason="ok", risk_score=1)
UNTAKEABLE = "foxy_b9_role_that_does_not_exist"


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ingest(client, org, seed: str) -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"), "token_count": 42, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202


def _judge_calls(monkeypatch) -> list:
    calls: list = []
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: (calls.append(1), CLEAN)[1])
    for mod, name in ((workermod.org_notifications, "enqueue_breach_notice"),
                      (workermod.user_notifications, "enqueue_breach_alert"),
                      (workermod.webhook_delivery, "enqueue_grading")):
        monkeypatch.setattr(mod, name, lambda *a, **k: True)
    return calls


def _one_pass() -> list:
    s = get_settings()
    db = SessionLocal()
    try:
        return workermod._grading_pass(db, s, workermod.CircuitBreaker(s.grading_breaker_threshold,
                                                                        s.grading_breaker_cooldown))
    finally:
        db.close()


def _rows() -> list:
    with engine.begin() as conn:
        return [tuple(r) for r in conn.execute(text("SELECT grading_status, grading_attempts FROM audit_logs"))]


def _beat():
    with engine.begin() as conn:
        return conn.execute(text("SELECT beat_at FROM worker_heartbeat WHERE id = 1")).scalar_one_or_none()


def test_a_role_it_cannot_take_claims_nothing_and_pays_for_no_judge_call(client, make_org, monkeypatch):
    _ingest(client, make_org(access="demo"), "a")
    calls = _judge_calls(monkeypatch)
    monkeypatch.setattr(get_settings(), "db_app_role", UNTAKEABLE)
    assert _one_pass() == []
    assert calls == [], "a judge call was paid for on a role the write-back cannot take"
    assert _rows() == [("pending", 0)], "the row was claimed"
    assert _beat() is None, "the heartbeat said the worker was fine"


def test_the_error_names_both_roles(client, make_org, monkeypatch, caplog):
    _ingest(client, make_org(access="demo"), "b")
    _judge_calls(monkeypatch)
    monkeypatch.setattr(get_settings(), "db_app_role", UNTAKEABLE)
    with caplog.at_level(logging.ERROR, logger="foxy.worker"):
        _one_pass()
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1, errors
    assert UNTAKEABLE in errors[0] and "'foxy'" in errors[0] and "grading PAUSED" in errors[0], errors[0]


def test_with_the_right_role_grading_proceeds(client, make_org, monkeypatch):
    _ingest(client, make_org(access="demo"), "c")
    calls = _judge_calls(monkeypatch)
    rows = _one_pass()
    assert len(rows) == 1 and calls == [1]
    assert _rows() == [("graded", 1)]
    assert _beat() is not None


def test_the_probe_leaves_nothing_open_and_nothing_scoped():
    db = SessionLocal()
    try:
        probe_app_role(db)
        assert not db.in_transaction(), "the probe left its transaction open"
        assert db.execute(text("SELECT current_user")).scalar_one() == "foxy"
    finally:
        db.close()


def test_the_purges_run_either_way(make_org, monkeypatch):
    """The maintenance pass is `usage.run_once`, in its own thread: an expired handoff token still goes."""
    org = make_org()
    db = SessionLocal()
    try:
        admin = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
        db.add(AuthHandoffToken(token_hash=_h("old-token"), user_id=admin.id, org_id=admin.org_id,
                                expires_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)))
        db.commit()
        monkeypatch.setattr(get_settings(), "db_app_role", UNTAKEABLE)
        usage.run_once(db)
        left = db.execute(select(AuthHandoffToken.id)).scalars().all()
    finally:
        db.close()
    assert left == [], "the purges stopped with the grading"
