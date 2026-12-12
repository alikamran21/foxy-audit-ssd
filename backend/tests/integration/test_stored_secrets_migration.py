"""#419 (IR-7) · migration 0083, the EXPAND half: new columns, the plaintext
columns made nullable, `secret_prefix` backfilled in plain SQL — and a
downgrade that refuses rather than lose a credential.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST, down to 0082 and back, the way
`test_concurrent_index_replay.py` does. The fixture requires the tip at the
start and restores it however the test ended. It FAILS rather than skips when
the lane database is elsewhere: a new skip would be one `test_skip_inventory`
has to be told about, and `conftest` migrates to head at the start of every
session anyway.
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
PLAIN_SSO = "fake-idp-secret-written-before-0083"
PLAIN_HOOK = "whsec_fake-key-written-before-0083"


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL",
                   "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa")
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, capture_output=True, text=True, env=env)


def _head() -> str:
    """Derived from the revision files, as the replay test does."""
    revisions, parents = set(), set()
    for path in (BACKEND / "migrations" / "versions").glob("*.py"):
        found = {}
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("revision",
                                                                      "down_revision"):
                        found[target.id] = node.value.value
        revisions.add(found["revision"])
        if found.get("down_revision"):
            parents.add(found["down_revision"])
    (head,) = revisions - parents
    return head


def _sql(statement: str, **params):
    with engine.begin() as conn:                     # the superuser: past RLS
        result = conn.execute(text(statement), params)
        return result.mappings().all() if result.returns_rows else None


def _version() -> str:
    return _sql("SELECT version_num FROM alembic_version")[0]["version_num"]


def _columns(table: str) -> dict[str, str]:
    """{column: is_nullable}."""
    return {r["column_name"]: r["is_nullable"] for r in _sql(
        "SELECT column_name, is_nullable FROM information_schema.columns "
        "WHERE table_name = :t", t=table)}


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


def test_8_the_migration_backfills_the_prefix_and_downgrades_only_while_every_plaintext_is_there(
        make_org, at_the_tip):
    org = make_org()
    down = _alembic("downgrade", "0082")
    assert down.returncode == 0, down.stderr[-800:]
    hook_id, sso_id = str(uuid.uuid4()), str(uuid.uuid4())
    _sql("INSERT INTO webhook_subscriptions (id, org_id, url, secret, events, active) "
         "VALUES (:i, :o, 'https://ex.test/hook', :s, 'breach', true)",
         i=hook_id, o=org["org_id"], s=PLAIN_HOOK)
    _sql("INSERT INTO sso_connections (id, org_id, email_domain, issuer, client_id, "
         "client_secret, active) VALUES (:i, :o, 'acme.com', 'https://idp.acme.com', "
         "'cid-123', :s, true)", i=sso_id, o=org["org_id"], s=PLAIN_SSO)

    # ── upgrade: the columns, nullable plaintext, the prefix backfilled ──────
    up = _alembic("upgrade", "0083")
    assert up.returncode == 0, up.stderr[-800:]
    hooks, sso = _columns("webhook_subscriptions"), _columns("sso_connections")
    assert hooks["secret"] == "YES" and sso["client_secret"] == "YES"
    assert {"signing_key_enc", "secret_prefix"} <= set(hooks)
    assert "client_secret_key_enc" in sso
    row = _sql("SELECT secret, secret_prefix, signing_key_enc FROM webhook_subscriptions "
               "WHERE id = :i", i=hook_id)[0]
    assert row["secret"] == PLAIN_HOOK, "the migration touched the plaintext"
    assert row["secret_prefix"] == PLAIN_HOOK[:11]
    assert row["signing_key_enc"] is None, "a migration has no KEK and must encrypt nothing"

    # ── downgrade while every plaintext is there: NOT NULL comes back ────────
    down = _alembic("downgrade", "0082")
    assert down.returncode == 0, down.stderr[-800:]
    hooks, sso = _columns("webhook_subscriptions"), _columns("sso_connections")
    assert hooks["secret"] == "NO" and sso["client_secret"] == "NO"
    assert not ({"signing_key_enc", "secret_prefix"} & set(hooks))
    assert "client_secret_key_enc" not in sso
    up = _alembic("upgrade", "0083")
    assert up.returncode == 0, up.stderr[-800:]

    # ── any NULL plaintext: the downgrade refuses, and changes nothing ───────
    for table, column, key_column, row_id, plain in (
            ("sso_connections", "client_secret", "client_secret_key_enc", sso_id, PLAIN_SSO),
            ("webhook_subscriptions", "secret", "signing_key_enc", hook_id, PLAIN_HOOK)):
        _sql(f"UPDATE {table} SET {key_column} = 'a-ciphertext-stand-in', {column} = NULL "
             "WHERE id = :i", i=row_id)
        down = _alembic("downgrade", "0082")
        assert down.returncode != 0, f"0083 downgraded with a NULL {table}.{column}"
        assert "refusing" in down.stderr.lower(), down.stderr[-800:]
        assert _version() == "0083"
        assert key_column in _columns(table), "the refused downgrade dropped a column"
        _sql(f"UPDATE {table} SET {key_column} = NULL, {column} = :p WHERE id = :i",
             i=row_id, p=plain)
