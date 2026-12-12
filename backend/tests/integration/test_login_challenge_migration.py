"""#467 · migration 0087: `users.mfa_challenge_hash` and `staff_users.mfa_challenge_hash`, EXPAND only.

Each is VARCHAR(64) NULL, the SHA-256 of the login challenge the password step returns with a pending code. Nothing
is backfilled: a code pending at the deploy has no challenge, so the person signs in again.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0086 and back, the way `test_code_caps_migration.py`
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
COLUMNS = (("users", "mfa_challenge_hash"), ("staff_users", "mfa_challenge_hash"))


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
    rows = _sql("SELECT is_nullable, data_type, character_maximum_length FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = :c", t=table, c=name)
    return rows[0] if rows else None


@pytest.fixture
def at_the_tip():
    assert _version() == _head(), (
        f"the lane database is at {_version()}, not the tip {_head()}; "
        "conftest migrates to head at session start, so something moved it")
    yield
    if _version() != _head():
        _alembic("upgrade", "head")


def test_0087_revises_0086_and_imports_nothing_from_app():
    # 0087 was the head until 0088 (#468 item 2); test_staff_codes_rls_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0087_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0086"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0087_adds_two_nullable_columns_backfills_nothing_and_downgrades(at_the_tip, make_org, make_staff):
    make_org()
    make_staff()

    down = _alembic("downgrade", "0086")
    assert down.returncode == 0, down.stderr[-800:]
    for table, name in COLUMNS:
        assert _column(table, name) is None, f"{table}.{name} outlived the downgrade"

    up = _alembic("upgrade", "0087")
    assert up.returncode == 0, up.stderr[-800:]
    for table, name in COLUMNS:
        column = _column(table, name)
        assert column is not None, f"0087 did not add {table}.{name}"
        assert (column["is_nullable"], column["data_type"], column["character_maximum_length"]) == (
            "YES", "character varying", 64), (table, column)
        assert {r["h"] for r in _sql(f"SELECT {name} AS h FROM {table}")} == {None}, f"{table}.{name} was backfilled"

    down = _alembic("downgrade", "0086")
    assert down.returncode == 0, down.stderr[-800:]
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
