"""#458 · #448 · migration 0086: a guess counter on every emailed code, and staff codes in a table of their own.
EXPAND only.

`users.mfa_failed_codes` and `staff_users.mfa_failed_codes` count wrong guesses at the pending LOGIN code, the only
code left on the account; `verification_codes.failed_codes` counts them per row, for the step-up, key-regeneration
and MFA-enrolment codes. `staff_verification_codes` holds the staff step-up and MFA-enrolment codes, which lived in
the staff login slot: no org and no RLS, like `staff_users`, and gone with its staff member. Every counter is
SMALLINT NOT NULL DEFAULT 0, and nothing is backfilled: an existing row takes 0.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0085 and back, the way `test_handoff_reverify_migration.py`
does. The fixture requires the tip at the start and restores it however the test ended.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import engine

BACKEND = Path(__file__).resolve().parents[2]
COUNTERS = (("users", "mfa_failed_codes"), ("staff_users", "mfa_failed_codes"), ("verification_codes", "failed_codes"))
TABLE, INDEX = "staff_verification_codes", "ix_staff_verification_codes_staff_user_id"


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


def _sql(statement: str, **params):
    with engine.begin() as conn:
        result = conn.execute(text(statement), params)
        return result.mappings().all() if result.returns_rows else None


def _version() -> str:
    return _sql("SELECT version_num FROM alembic_version")[0]["version_num"]


def _column(table: str, name: str):
    rows = _sql("SELECT is_nullable, data_type, column_default FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = :c", t=table, c=name)
    return rows[0] if rows else None


def _table(name: str):
    """(row security on, forced) for the table, or None when there is no such table."""
    rows = _sql("SELECT relrowsecurity, relforcerowsecurity FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname = :t AND c.relkind = 'r'", t=name)
    return (rows[0]["relrowsecurity"], rows[0]["relforcerowsecurity"]) if rows else None


def _index(name: str):
    rows = _sql("SELECT indexdef FROM pg_indexes WHERE tablename = :t AND indexname = :n", t=TABLE, n=name)
    return rows[0]["indexdef"] if rows else None


@pytest.fixture
def at_the_tip():
    assert _version() == _head(), (
        f"the lane database is at {_version()}, not the tip {_head()}; "
        "conftest migrates to head at session start, so something moved it")
    yield
    if _version() != _head():
        _alembic("upgrade", "head")


def test_0086_revises_0085_and_imports_nothing_from_app():
    # 0086 was the head until 0087 (#467); test_login_challenge_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0086_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0085"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def _gone():
    for table, name in COUNTERS:
        assert _column(table, name) is None, f"{table}.{name} outlived the downgrade"
    assert _table(TABLE) is None, "the downgrade left staff_verification_codes"


def test_0086_adds_three_counters_and_a_table_backfills_nothing_and_downgrades(at_the_tip, make_org, make_staff,
                                                                                 login):
    org = make_org()
    make_staff()
    session = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert session.post("/v1/auth/step-up/request").status_code == 200     # an existing verification_codes row

    down = _alembic("downgrade", "0085")
    assert down.returncode == 0, down.stderr[-800:]
    _gone()

    up = _alembic("upgrade", "0086")
    assert up.returncode == 0, up.stderr[-800:]
    for table, name in COUNTERS:
        column = _column(table, name)
        assert column is not None, f"0086 did not add {table}.{name}"
        assert (column["is_nullable"], column["data_type"]) == ("NO", "smallint"), (table, name, column)
        assert column["column_default"] in ("0", "'0'::smallint"), (table, name, column)
        assert {r["n"] for r in _sql(f"SELECT {name} AS n FROM {table}")} == {0}, f"{table}.{name} was backfilled"
    assert _table(TABLE) == (False, False), "staff_verification_codes has no org, and no RLS, like staff_users"
    for name, nullable, kind in (("staff_user_id", "NO", "uuid"), ("purpose", "NO", "character varying"),
                                 ("code_hash", "NO", "character varying"),
                                 ("created_at", "NO", "timestamp with time zone"),
                                 ("expires_at", "NO", "timestamp with time zone"),
                                 ("consumed_at", "YES", "timestamp with time zone"),
                                 ("failed_codes", "NO", "smallint")):
        column = _column(TABLE, name)
        assert column is not None and (column["is_nullable"], column["data_type"]) == (nullable, kind), (name, column)
    assert _sql("SELECT count(*) AS n FROM staff_verification_codes")[0]["n"] == 0, "0086 backfilled a staff code"
    assert "(staff_user_id)" in (_index(INDEX) or ""), "0086 built no index for the per-staff lookup"
    cascade = _sql("SELECT confdeltype FROM pg_constraint WHERE conrelid = 'staff_verification_codes'::regclass "
                   "AND contype = 'f'")
    assert [r["confdeltype"] for r in cascade] == ["c"], "a staff member's codes go with them (ON DELETE CASCADE)"

    down = _alembic("downgrade", "0085")
    assert down.returncode == 0, down.stderr[-800:]
    _gone()
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
