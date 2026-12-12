"""L54 · migration 0096: Live proof's three tables (foxy-extras `plans/features-2027/f5-live-proof.md`, Amendment 1, 1).

`chain_checkpoints` and `proof_checks` are posture A (ENABLE, FORCE, one `org_isolation` policy; cascading from
`organizations`), so a workspace's own request reads its own rows as `foxy_app` and no other's. `platform_proof_checks`
is posture C: no `org_id`, no row-level security, readable by every workspace's role (its evidence names no workspace).
The rosters (`POSTURE_A`, `_DATA_TABLES`) are edited by hand beside this file.
"""

from __future__ import annotations

import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.db import SessionLocal, engine

BACKEND = Path(__file__).resolve().parents[2]


def _scalar(sql, **p):
    with engine.connect() as conn:
        return conn.execute(text(sql), p).scalar()


def _alembic(*args):
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, capture_output=True, text=True)


def test_0096_revises_0095_and_imports_nothing_from_app():
    src = next((BACKEND / "migrations" / "versions").glob("0096_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0095"' in src and 'revision = "0096"' in src
    assert "from app" not in src and "import app" not in src


def test_the_two_workspace_tables_are_posture_a_and_the_platform_table_has_no_rls():
    rows = {}
    with engine.connect() as conn:
        for name, rls, force in conn.execute(text(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname IN ('chain_checkpoints', 'proof_checks', 'platform_proof_checks')")):
            rows[name] = (rls, force)
        fks = dict(conn.execute(text(
            "SELECT conrelid::regclass::text, confdeltype FROM pg_constraint WHERE contype = 'f' "
            "AND confrelid = 'organizations'::regclass "
            "AND conrelid::regclass::text IN ('chain_checkpoints', 'proof_checks')")).all())
        cols = {r[0] for r in conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'platform_proof_checks'"))}
    assert rows == {"chain_checkpoints": (True, True), "proof_checks": (True, True),
                    "platform_proof_checks": (False, False)}, rows
    assert fks == {"chain_checkpoints": "c", "proof_checks": "c"}, fks          # ON DELETE CASCADE
    assert "org_id" not in cols, cols


@pytest.mark.parametrize("table", ["proof_checks", "platform_proof_checks"])
def test_a_result_outside_the_four_is_refused(table, make_org):
    org = make_org()
    cols, vals = ("org_id, ", ":o, ") if table == "proof_checks" else ("", "")
    with pytest.raises(IntegrityError, match="ck_"):
        with engine.begin() as conn:
            conn.execute(text(f"INSERT INTO {table} (id, {cols}check_name, result, ran_at, evidence, evidence_hash) "
                              f"VALUES (:i, {vals}'chain', 'ok', now(), '{{}}', :h)"),
                         {"i": uuid.uuid4(), "o": org["org_id"], "h": "0" * 64})


def test_a_workspace_reads_only_its_own_proof_rows_and_every_platform_row(make_org):
    a, b = make_org(), make_org()
    with engine.begin() as conn:
        for org in (a, b):
            conn.execute(text("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, evidence, "
                              "evidence_hash) VALUES (:i, :o, 'grading', 'pass', now(), '{}', :h)"),
                         {"i": uuid.uuid4(), "o": org["org_id"], "h": "1" * 64})
            conn.execute(text("INSERT INTO chain_checkpoints (id, org_id, lineage_id, seq, chain_hash, method, "
                              "from_seq, rows_recomputed, genesis_at) VALUES (:i, :o, :l, 1, :h, 'genesis', 0, 1, "
                              "now())"), {"i": uuid.uuid4(), "o": org["org_id"], "l": uuid.uuid4(), "h": "2" * 64})
        conn.execute(text("INSERT INTO platform_proof_checks (id, check_name, result, ran_at, evidence, "
                          "evidence_hash) VALUES (:i, 'restore', 'fail', now(), '{}', :h)"),
                     {"i": uuid.uuid4(), "h": "3" * 64})
    db = SessionLocal()
    try:
        from app.auth import _scope_org
        _scope_org(db, a["org_id"])
        assert db.execute(text("SELECT current_user")).scalar() == "foxy_app"
        seen = {str(r[0]) for r in db.execute(text("SELECT org_id FROM proof_checks"))}
        cps = {str(r[0]) for r in db.execute(text("SELECT org_id FROM chain_checkpoints"))}
        platform = db.execute(text("SELECT count(*) FROM platform_proof_checks")).scalar()
    finally:
        db.rollback()
        db.close()
    assert seen == {a["org_id"]} and cps == {a["org_id"]}, (seen, cps)
    assert platform == 1


def test_0096_round_trips():
    # L55 · from the head, not from a pinned "0096": 0097 is above it now (#584, a test does not pin the head)
    head = _scalar("SELECT version_num FROM alembic_version")
    assert head >= "0096", head
    try:
        down = _alembic("downgrade", "0095")
        assert down.returncode == 0, down.stderr[-800:]
        for t in ("chain_checkpoints", "proof_checks", "platform_proof_checks"):
            assert _scalar(f"SELECT to_regclass('public.{t}')") is None, f"the downgrade left {t}"
    finally:
        up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    for t in ("chain_checkpoints", "proof_checks", "platform_proof_checks"):
        assert _scalar(f"SELECT to_regclass('public.{t}')") == t
    assert _scalar("SELECT version_num FROM alembic_version") == head
