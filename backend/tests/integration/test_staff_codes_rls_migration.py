"""#468 item 2 · migration 0088: row-level security on `staff_verification_codes`, platform-wide, on 0075's pattern.

ENABLE + FORCE ROW LEVEL SECURITY and one policy, `staff_verification_codes_platform_wide` (USING true, WITH CHECK
true). The staff routes that read and write the table keep working as whatever role they run as: the superuser
here, a confined console's role elsewhere, which `SET LOCAL ROLE foxy_app` stands in for below.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0087 and back, as `test_login_challenge_migration.py` does.
The fixture requires the tip at the start and restores it however the test ended.
"""

from __future__ import annotations

import ast
import datetime as dt
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import SessionLocal, engine

BACKEND = Path(__file__).resolve().parents[2]
TABLE, POLICY = "staff_verification_codes", "staff_verification_codes_platform_wide"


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


def _one(statement: str, **params):
    with engine.begin() as conn:
        return conn.execute(text(statement), params).one()


def _version() -> str:
    return _one("SELECT version_num FROM alembic_version")[0]


def _posture():
    rls, force = _one("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t", t=TABLE)
    (policies,) = _one("SELECT count(*) FROM pg_policies WHERE tablename = :t AND policyname = :p", t=TABLE, p=POLICY)
    return rls, force, policies


@pytest.fixture
def at_the_tip():
    assert _version() == _head(), f"the lane database is at {_version()}, not the tip {_head()}"
    yield
    if _version() != _head():
        _alembic("upgrade", "head")


def test_0088_revises_0087_and_imports_nothing_from_app():
    # 0088 was the head until 0089 (#472 item 3); test_worker_paused_reason_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0088_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0087"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0088_forces_rls_with_one_platform_wide_policy_and_round_trips(at_the_tip):
    assert _posture() == (True, True, 1)
    down = _alembic("downgrade", "0087")
    assert down.returncode == 0, down.stderr[-800:]
    assert _posture() == (False, False, 0), "the downgrade left RLS or the policy behind"
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert _posture() == (True, True, 1)


def test_a_confined_role_writes_and_reads_a_staff_code(make_staff):
    """The WITH CHECK half and the USING half, as `foxy_app`, under FORCE: a row written is a row read back."""
    staff = make_staff()
    db = SessionLocal()
    try:
        db.execute(text('SET LOCAL ROLE "foxy_app"'))
        assert db.execute(text(f"SELECT row_security_active('{TABLE}')")).scalar_one() is True
        rid = uuid.uuid4()
        db.execute(text(f"INSERT INTO {TABLE} (id, staff_user_id, purpose, code_hash, expires_at, failed_codes) "
                        "VALUES (:id, :sid, 'step_up', :h, :exp, 0)"),
                   {"id": rid, "sid": staff["id"], "h": "0" * 64,
                    "exp": dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5)})
        assert db.execute(text(f"SELECT count(*) FROM {TABLE} WHERE id = :id"), {"id": rid}).scalar_one() == 1
    finally:
        db.rollback()
        db.close()
