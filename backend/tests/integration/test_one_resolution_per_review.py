"""#524 · "one resolution event per review" is held by the schema, not by a row lock alone (migration 0093).

`resolve_review` takes a row lock on the review before it appends its `human_review_resolved` event, so two
reviewers clicking at once write one decision. Nothing in `audit_events` held that: a second writer that skipped the
lock (a new route, a script, a repair) could append a second, contradictory human decision to the evidence, and the
append-only record cannot take one back. 0093 adds a partial unique index on `audit_events (audit_log_id)` for the
resolution events only (a regrade still appends a second `verdict`), built concurrently. Before it builds, it stops and
names any review that already has two resolution events, and deletes nothing: which decision stands is the owner's.
RLS posture A is unchanged (`audit_event_isolation`, ENABLE and FORCE): an index adds no policy.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.db import engine

BACKEND = Path(__file__).resolve().parents[2]
INDEX = "uq_audit_events_review_resolution"
RESOLVED = "human_review_resolved"


def _ledger_row(client, org) -> str:
    body = {"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 42, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202
    with engine.begin() as conn:
        return str(conn.execute(text("SELECT id FROM audit_logs WHERE org_id = :o"),
                                {"o": org["org_id"]}).scalar_one())


def _append(org_id: str, log_id: str, event_type: str) -> None:
    """An event written straight to the table, as a writer that skipped `resolve_review`'s lock would."""
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO audit_events (id, org_id, audit_log_id, event_type, payload, event_hash) "
            "VALUES (:id, :o, :l, :t, CAST(:p AS jsonb), :h)"),
            {"id": str(uuid.uuid4()), "o": org_id, "l": log_id, "t": event_type,
             "p": json.dumps({"by": "test"}), "h": uuid.uuid4().hex + uuid.uuid4().hex})


def _count(log_id: str, event_type: str) -> int:
    with engine.begin() as conn:
        return conn.execute(text("SELECT count(*) FROM audit_events WHERE audit_log_id = :l AND event_type = :t"),
                            {"l": log_id, "t": event_type}).scalar_one()


def _scalar(statement: str, **params):
    with engine.begin() as conn:
        return conn.execute(text(statement), params).scalar_one_or_none()


# ── the constraint ──────────────────────────────────────────────────────────────

def test_a_second_resolution_event_for_one_review_cannot_land(make_org, client):
    org = make_org(access="demo")
    log_id = _ledger_row(client, org)
    _append(org["org_id"], log_id, RESOLVED)
    with pytest.raises(IntegrityError, match=INDEX):
        _append(org["org_id"], log_id, RESOLVED)
    assert _count(log_id, RESOLVED) == 1, "two contradictory human decisions about one determination"


def test_a_regrade_still_appends_a_second_verdict(make_org, client):
    """Partial on purpose: the worker's retry path appends a second `verdict` for the same row."""
    org = make_org(access="demo")
    log_id = _ledger_row(client, org)
    _append(org["org_id"], log_id, "verdict")
    _append(org["org_id"], log_id, "verdict")
    _append(org["org_id"], log_id, RESOLVED)
    assert (_count(log_id, "verdict"), _count(log_id, RESOLVED)) == (2, 1)


def test_the_index_is_unique_valid_and_only_for_resolutions():
    with engine.begin() as conn:
        row = conn.execute(text(
            "SELECT i.indisunique, i.indisvalid, pg_get_expr(i.indpred, i.indrelid) AS pred, "
            "       pg_get_indexdef(i.indexrelid) AS def "
            "  FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = :n"),
            {"n": INDEX}).mappings().one()
    assert row["indisunique"] and row["indisvalid"], row
    assert RESOLVED in row["pred"] and "(audit_log_id)" in row["def"], row


def test_the_table_keeps_posture_a():
    with engine.begin() as conn:
        rel = conn.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname = 'audit_events'")).one()
        policies = conn.execute(text("SELECT policyname FROM pg_policies WHERE tablename = 'audit_events'")).scalars()
        assert tuple(rel) == (True, True)
        assert list(policies) == ["audit_event_isolation"]


# ── the migration ───────────────────────────────────────────────────────────────

def _alembic(*args):
    # The integration conftest has set DATABASE_URL by now (#584: no lane's database name as a fallback).
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, capture_output=True, text=True, env=dict(os.environ))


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


def _index_exists() -> bool:
    return _scalar("SELECT to_regclass(:n)", n=f"public.{INDEX}") is not None


def test_0093_revises_0092_and_imports_nothing_from_app():
    src = next((BACKEND / "migrations" / "versions").glob("0093_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0092"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0093_round_trips():
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the lane database is not at the tip"
    try:
        down = _alembic("downgrade", "0092")
        assert down.returncode == 0, down.stderr[-800:]
        assert not _index_exists(), "the downgrade left the index"
    finally:
        up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert _index_exists()


def _load_0093():
    import importlib.util
    path = next((BACKEND / "migrations" / "versions").glob("0093_*.py"))
    spec = importlib.util.spec_from_file_location("_rev_0093_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upgrade_as(role: str | None, monkeypatch) -> list:
    """0093's upgrade on one FRESH connection, as alembic opens one, as `role` (None: the login role), with the index
    build stood in. Fresh matters: on a pooled connection that once scoped a workspace, `app.current_org` reads as ''
    and the policy's cast errors; on a new one it reads as NULL and the policy simply hides every row."""
    import os
    from types import SimpleNamespace

    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool
    module = _load_0093()
    built = []
    monkeypatch.setattr(module, "create_index_concurrently", lambda *a, **k: built.append((a, k)))
    fresh = create_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    with fresh.connect() as conn:
        tx = conn.begin()
        try:
            if role:
                conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            monkeypatch.setattr(module, "op", SimpleNamespace(get_bind=lambda: conn))
            module.upgrade()
        finally:
            tx.rollback()
    return built


def test_0093_check_fails_loudly_for_a_role_that_cannot_bypass_rls(make_org, client, monkeypatch):
    """MAIN's gate of 5cd83def: `audit_events` is under FORCE RLS, and the check ran with no workspace set, so a role
    without BYPASSRLS saw no row, passed vacuously, and the build then failed on a raw unique violation (or built over
    nothing it had judged). The check now turns `row_security` off first: such a role is refused outright, before
    any DDL, with PostgreSQL's own words."""
    from sqlalchemy.exc import DBAPIError

    from app.config import get_settings
    org = make_org(access="demo")
    log_id = _ledger_row(client, org)
    _append(org["org_id"], log_id, RESOLVED)
    with pytest.raises(DBAPIError, match="row-level security"):
        _upgrade_as(get_settings().db_app_role, monkeypatch)


def test_0093_check_runs_for_the_role_migrations_use(make_org, client, monkeypatch):
    """The control: the login role the migrations run as (a superuser here, BYPASSRLS in production) passes the check
    and reaches the build."""
    org = make_org(access="demo")
    _append(org["org_id"], _ledger_row(client, org), RESOLVED)
    built = _upgrade_as(None, monkeypatch)
    assert len(built) == 1 and built[0][1] == {"unique": True}, built


def test_0093_stops_and_names_a_review_with_two_resolutions_and_deletes_neither(make_org, client):
    org = make_org(access="demo")
    log_id = _ledger_row(client, org)
    try:
        down = _alembic("downgrade", "0092")
        assert down.returncode == 0, down.stderr[-800:]
        _append(org["org_id"], log_id, RESOLVED)
        _append(org["org_id"], log_id, RESOLVED)      # what a writer that skipped the lock could leave

        refused = _alembic("upgrade", "head")
        assert refused.returncode != 0, "0093 built its index over two resolutions of one review"
        assert log_id in refused.stderr, refused.stderr[-800:]
        assert _count(log_id, RESOLVED) == 2, "the migration deleted a recorded decision"
        assert _scalar("SELECT version_num FROM alembic_version") == "0092"
        assert not _index_exists()
    finally:
        with engine.begin() as conn:                   # the test's own rows, so the lane database goes back to head
            conn.execute(text("DELETE FROM audit_events WHERE audit_log_id = :l"), {"l": log_id})
        up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert _index_exists()
