"""#439 (IR-18) · migration 0084: four nullable columns on `login_events`, and NO backfill.

`ip_hash`, `ua_hash`, `ip_class` and `ua_family` (VARCHAR(64), NULL). The migration fills none of them: the
migrate container has no pepper, and a migration imports nothing from `app.*`. Existing rows move with
`python -m app.hash_login_events`, or age out of the 30-day window.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0083 and back, the way
`test_stored_secrets_migration.py` does. The fixture requires the tip at the start and restores it however
the test ended. It FAILS rather than skips when the lane database is elsewhere.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import engine

BACKEND = Path(__file__).resolve().parents[2]
NEW = {"ip_hash", "ua_hash", "ip_class", "ua_family"}
PLAIN_IP = "192.0.2.77"
PLAIN_UA = "Mozilla/5.0 (Windows NT 10.0) Chrome/128.0 Safari/537.36"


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


def _columns() -> dict:
    return {r["column_name"]: r for r in _sql(
        "SELECT column_name, is_nullable, data_type, character_maximum_length "
        "FROM information_schema.columns WHERE table_name = 'login_events'")}


def _clear_plain() -> None:
    """#423 · #443 · 0094 refuses to drop the plain columns while any of them holds a value, so before this file
    climbs back to the tip it empties them: every value there is a row this file wrote."""
    for table, columns in (("sso_connections", ("client_secret",)), ("webhook_subscriptions", ("secret",)),
                           ("login_events", ("ip", "user_agent"))):
        present = [c for c in columns if _sql(
            "SELECT 1 FROM information_schema.columns WHERE table_name = :t AND column_name = :c", t=table, c=c)]
        if present:
            _sql(f"UPDATE {table} SET " + ", ".join(f"{c} = NULL" for c in present))


@pytest.fixture
def at_the_tip():
    assert _version() == _head(), (
        f"the lane database is at {_version()}, not the tip {_head()}; "
        "conftest migrates to head at session start, so something moved it")
    yield
    if _version() != _head():
        _clear_plain()
        up = _alembic("upgrade", "head")
        assert up.returncode == 0, up.stderr[-800:]


def test_0084_revises_0083_and_imports_nothing_from_app():
    # 0084 was the head until 0085 (#421); test_handoff_reverify_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0084_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0083"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0084_adds_four_nullable_columns_backfills_nothing_and_downgrades(at_the_tip):
    down = _alembic("downgrade", "0083")
    assert down.returncode == 0, down.stderr[-800:]
    assert not (NEW & set(_columns())), "0083 still has the new columns"
    row_id = str(uuid.uuid4())
    _sql("INSERT INTO login_events (id, email, ip, user_agent, success) "
         "VALUES (:i, 'legacy@example.test', :ip, :ua, false)", i=row_id, ip=PLAIN_IP, ua=PLAIN_UA)

    up = _alembic("upgrade", "0084")
    assert up.returncode == 0, up.stderr[-800:]
    cols = _columns()
    for name in NEW:
        assert name in cols, f"0084 did not add {name}"
        assert cols[name]["is_nullable"] == "YES", name
        assert cols[name]["data_type"] == "character varying" and cols[name]["character_maximum_length"] == 64, name
    row = _sql("SELECT ip, user_agent, ip_hash, ua_hash, ip_class, ua_family FROM login_events WHERE id = :i",
               i=row_id)[0]
    assert row["ip"] == PLAIN_IP and row["user_agent"] == PLAIN_UA, "the migration touched the plain values"
    assert all(row[c] is None for c in NEW), f"0084 backfilled something it cannot compute: {dict(row)}"

    down = _alembic("downgrade", "0083")
    assert down.returncode == 0, down.stderr[-800:]
    assert not (NEW & set(_columns()))
    _clear_plain()
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
