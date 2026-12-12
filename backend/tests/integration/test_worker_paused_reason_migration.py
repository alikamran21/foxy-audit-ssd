"""#472 item 3 · migration 0089: a paused grading worker says why, where staff read health.

Since #453 a grading pass first asks whether the login role can take `db_app_role` (`worker._grading_role_ready`); on
a no it claims nothing and withholds the heartbeat, so the admin console's health page could only show "stale". 0089
adds `worker_heartbeat.paused_reason`: the probe writes why (the two roles and the exception's type, never its
message), the next heartbeat clears it, and `/admin/v1/health` hands it to the health page.

The role is one this login cannot take because it does not exist (the test database logs in as a superuser, which
can take any role that does), as in test_worker_role_probe.py.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text

from app import worker as workermod
from app.config import get_settings
from app.db import SessionLocal, engine
from app.schemas import Verdict

BACKEND = Path(__file__).resolve().parents[2]
UNTAKEABLE = "foxy_b12_role_that_does_not_exist"
CLEAN = Verdict(policy_breach=False, decision="clean", reason="ok", risk_score=1)


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL", "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa")
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, capture_output=True, text=True, env=env)


def _head() -> str:
    revisions, parents = set(), set()
    for path in (BACKEND / "migrations" / "versions").glob("*.py"):
        found = {}
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("revision", "down_revision"):
                        found[target.id] = node.value.value
        revisions.add(found["revision"])
        if found.get("down_revision"):
            parents.add(found["down_revision"])
    (head,) = revisions - parents
    return head


def _scalar(statement: str):
    with engine.begin() as conn:
        return conn.execute(text(statement)).scalar_one_or_none()


def _column():
    with engine.begin() as conn:
        return conn.execute(text("SELECT data_type, is_nullable FROM information_schema.columns "
                                 "WHERE table_name = 'worker_heartbeat' AND column_name = 'paused_reason'")).one_or_none()


@pytest.fixture
def at_the_tip():
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the lane database is not at the tip"
    yield
    if _scalar("SELECT version_num FROM alembic_version") != _head():
        _alembic("upgrade", "head")


def _one_pass() -> list:
    s = get_settings()
    db = SessionLocal()
    try:
        return workermod._grading_pass(db, s, workermod.CircuitBreaker(s.grading_breaker_threshold,
                                                                        s.grading_breaker_cooldown))
    finally:
        db.close()


def test_0089_revises_0088():
    # 0089 was the head until 0090 (cutover-security S1); test_handoff_refusals.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0089_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0088"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0089_adds_one_nullable_text_column_and_round_trips(at_the_tip):
    assert tuple(_column()) == ("text", "YES")
    down = _alembic("downgrade", "0088")
    assert down.returncode == 0, down.stderr[-800:]
    assert _column() is None, "the downgrade left the column behind"
    assert _scalar("SELECT count(*) FROM worker_heartbeat") == 1, "the downgrade touched the row"
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert tuple(_column()) == ("text", "YES")


def test_a_failed_probe_says_why_and_the_next_heartbeat_clears_it(monkeypatch):
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: CLEAN)
    monkeypatch.setattr(get_settings(), "db_app_role", UNTAKEABLE)
    assert _one_pass() == []
    reason = _scalar("SELECT paused_reason FROM worker_heartbeat WHERE id = 1")
    assert reason and reason.startswith("grading paused: the login role ") and repr(UNTAKEABLE) in reason, reason
    assert "does not exist" not in reason, "the driver's message reached the reason"
    assert _scalar("SELECT beat_at FROM worker_heartbeat WHERE id = 1") is None, "a paused pass beat"
    monkeypatch.undo()
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: CLEAN)
    _one_pass()
    assert _scalar("SELECT paused_reason FROM worker_heartbeat WHERE id = 1") is None
    assert _scalar("SELECT beat_at FROM worker_heartbeat WHERE id = 1") is not None


def test_the_health_page_is_handed_the_reason(make_staff, staff_login, monkeypatch):
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    assert c.get("/admin/v1/health").json()["worker"]["paused_reason"] is None
    monkeypatch.setattr(get_settings(), "db_app_role", UNTAKEABLE)
    _one_pass()
    monkeypatch.undo()
    worker = c.get("/admin/v1/health").json()["worker"]
    assert worker["paused_reason"].startswith("grading paused:") and UNTAKEABLE in worker["paused_reason"], worker
