"""L63 · migration 0100: `proof_digests` (f5-live-proof.md, section 10.4, 1).

One row per workspace and UTC day: the day, the previous digest, the digest, the four list roots and counts, when it
was made, and the publication's chain, contract, transaction, block, status, times and detail. Posture A (ENABLE,
FORCE, one `org_isolation` policy), cascading from `organizations`, so a workspace's request reads its own rows and no
other's, and the digests go with the workspace. Hashes and counts only: nothing about a person.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from sqlalchemy import text

from app.db import SessionLocal, engine

BACKEND = Path(__file__).resolve().parents[2]
ROW = ("INSERT INTO proof_digests (org_id, day, prev, digest, results_root, platform_root, receipts_root, staff_root, "
       "results_count, platform_count, receipts_count, staff_count, made_at) VALUES (:o, :d, NULL, :h, :h, :h, :h, "
       ":h, 0, 0, 0, 0, now())")


def test_0100_revises_0099_and_imports_nothing_from_app():
    src = next((BACKEND / "migrations" / "versions").glob("0100_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0099"' in src and 'revision = "0100"' in src
    assert "from app" not in src and "import app" not in src


def test_the_table_is_posture_a_cascading_from_organizations():
    with engine.connect() as conn:
        rls = conn.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname = 'proof_digests'")).one()
        policies = conn.execute(text("SELECT policyname FROM pg_policies WHERE tablename = 'proof_digests'")).all()
        fk = conn.execute(text("SELECT confdeltype FROM pg_constraint WHERE contype = 'f' "
                               "AND conrelid = 'proof_digests'::regclass "
                               "AND confrelid = 'organizations'::regclass")).scalar()
        pk = conn.execute(text("SELECT array_agg(a.attname ORDER BY a.attname) FROM pg_index i JOIN pg_attribute a "
                               "ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
                               "WHERE i.indrelid = 'proof_digests'::regclass AND i.indisprimary")).scalar()
    assert tuple(rls) == (True, True) and [p[0] for p in policies] == ["org_isolation"], (rls, policies)
    assert fk == "c" and sorted(pk) == ["day", "org_id"], (fk, pk)


def test_a_workspace_reads_only_its_own_digests(make_org):
    a, b = make_org(), make_org()
    with engine.begin() as conn:
        for org in (a, b):
            conn.execute(text(ROW), {"o": org["org_id"], "d": date(2026, 11, 12), "h": "0" * 64})
    from app.auth import _scope_org
    db = SessionLocal()
    try:
        _scope_org(db, a["org_id"])
        seen = {str(r[0]) for r in db.execute(text("SELECT org_id FROM proof_digests"))}
    finally:
        db.rollback()
        db.close()
    assert seen == {a["org_id"]}, seen


def test_a_publication_status_outside_the_two_is_refused(make_org):
    import pytest
    from sqlalchemy.exc import IntegrityError
    org = make_org()
    with pytest.raises(IntegrityError, match="ck_proof_digests_published_status"):
        with engine.begin() as conn:
            conn.execute(text(ROW), {"o": org["org_id"], "d": date(2026, 11, 12), "h": "0" * 64})
            conn.execute(text("UPDATE proof_digests SET published_status = 'pending' WHERE org_id = :o"),
                         {"o": org["org_id"]})


def test_the_account_export_carries_the_digests(make_org, login):
    org = make_org(access="demo")
    with engine.begin() as conn:
        conn.execute(text(ROW), {"o": org["org_id"], "d": date(2026, 11, 12), "h": "a" * 64})
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/account/export").json()
    assert "proof_digests" in body["export_scope"]["included_tables"]
    (d,) = body["proof_digests"]
    assert d["day"] == "2026-11-12" and d["digest"] == "a" * 64 and d["prev"] is None, d
    assert set(d) >= {"roots", "counts", "made_at", "publication"} and "detail" not in str(d.get("publication")), d
