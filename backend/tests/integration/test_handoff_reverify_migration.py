"""#421 · migration 0085: `users.last_verified_login_at` and `auth_handoff_tokens.failed_codes`, EXPAND only.

`last_verified_login_at` (TIMESTAMPTZ NULL) is the admin's last PROVED sign-in, which the handoff's 7-day rule
reads. It is not backfilled: NULL reads as "never", so each admin's first handoff after the deploy asks for the
emailed code once — the safe reading. `failed_codes` (SMALLINT NOT NULL DEFAULT 0) counts wrong codes against one
handoff token; the fifth burns it. An existing token row takes 0. Rework 1 added the handoff's own code
(`code_hash`, `code_expires_at`); rework 2 added `ix_auth_handoff_tokens_user_code`, built concurrently, for the
per-admin lookup of the newest code.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0084 and back, the way `test_login_events_migration.py`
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


def _index(name: str):
    """The index's definition as Postgres holds it, or None when there is no such index."""
    rows = _sql("SELECT indexdef FROM pg_indexes WHERE tablename = 'auth_handoff_tokens' AND indexname = :n", n=name)
    return rows[0]["indexdef"] if rows else None


def _version() -> str:
    return _sql("SELECT version_num FROM alembic_version")[0]["version_num"]


def _column(table: str, name: str):
    rows = _sql("SELECT is_nullable, data_type, column_default, character_maximum_length FROM information_schema.columns "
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


def test_0085_revises_0084_and_imports_nothing_from_app():
    # 0085 was the head until 0086 (#458); test_code_caps_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0085_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0084"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0085_adds_four_columns_backfills_nothing_and_downgrades(at_the_tip, make_org, client):
    org = make_org()
    assert client.post("/v1/auth/handoff", headers=org["auth"]).status_code == 200   # an existing token row

    down = _alembic("downgrade", "0084")
    assert down.returncode == 0, down.stderr[-800:]
    assert _column("users", "last_verified_login_at") is None
    for name in ("code_hash", "code_expires_at", "failed_codes"):
        assert _column("auth_handoff_tokens", name) is None, name
    assert _index("ix_auth_handoff_tokens_user_code") is None, "the downgrade left the per-admin index"

    up = _alembic("upgrade", "0085")
    assert up.returncode == 0, up.stderr[-800:]
    stamp = _column("users", "last_verified_login_at")
    assert stamp is not None and stamp["is_nullable"] == "YES", stamp
    assert stamp["data_type"] == "timestamp with time zone", stamp
    codes = _column("auth_handoff_tokens", "failed_codes")
    assert codes is not None and codes["is_nullable"] == "NO" and codes["data_type"] == "smallint", codes
    code_hash = _column("auth_handoff_tokens", "code_hash")      # rework 1 · the handoff's own code
    assert code_hash is not None and code_hash["is_nullable"] == "YES", code_hash
    assert (code_hash["data_type"], code_hash["character_maximum_length"]) == ("character varying", 64), code_hash
    code_expiry = _column("auth_handoff_tokens", "code_expires_at")
    assert code_expiry is not None and code_expiry["is_nullable"] == "YES", code_expiry
    assert code_expiry["data_type"] == "timestamp with time zone", code_expiry
    index = _index("ix_auth_handoff_tokens_user_code")        # rework 2 · the per-admin lookup's index
    assert index is not None, "0085 built no index for the per-admin lookup"
    assert "(user_id, code_expires_at)" in index and "WHERE (code_expires_at IS NOT NULL)" in index, index
    assert [(r["code_hash"], r["code_expires_at"]) for r in _sql(
        "SELECT code_hash, code_expires_at FROM auth_handoff_tokens")] == [(None, None)], "an existing token got a code"
    assert _sql("SELECT last_verified_login_at FROM users WHERE email = :e",
                e=org["admin_email"])[0]["last_verified_login_at"] is None, "0085 backfilled a proof it never saw"
    assert [r["failed_codes"] for r in _sql("SELECT failed_codes FROM auth_handoff_tokens")] == [0]

    down = _alembic("downgrade", "0084")
    assert down.returncode == 0, down.stderr[-800:]
    assert _column("users", "last_verified_login_at") is None
    assert _column("auth_handoff_tokens", "code_hash") is None
    assert _index("ix_auth_handoff_tokens_user_code") is None
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
