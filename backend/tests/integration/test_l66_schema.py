"""L66 · migration 0101: `profile_versions` and `users.profile_editor` (plans/l66-company-profile.md, Amendment 1,
M1, M2, M7).

`profile_versions` is the Company profile's only store: one row per saved version, hash-chained per workspace.
Posture A (ENABLE, FORCE, one `org_isolation` policy), cascading from `organizations`. The confined role may read
and append, never rewrite or remove: a history the app can edit is not a history. `users.profile_editor` is the
per-member edit right, false for everyone at the upgrade.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db import SessionLocal, engine

BACKEND = Path(__file__).resolve().parents[2]
ROW = ("INSERT INTO profile_versions (id, org_id, version, scope, system_id, body, actor_email, created_at, "
       "prev_hash, version_hash) VALUES (gen_random_uuid(), :o, :v, :s, :sid, CAST(:b AS jsonb), 'a@b.co', now(), "
       ":p, :h)")


def _row(org_id, version=1, scope="company", system_id=None):
    return {"o": org_id, "v": version, "s": scope, "sid": system_id, "b": "{}", "p": "0" * 64, "h": "1" * 64}


def test_0101_revises_0100_and_imports_nothing_from_app():
    src = next((BACKEND / "migrations" / "versions").glob("0101_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0100"' in src and 'revision = "0101"' in src
    assert "from app" not in src and "import app" not in src


def test_the_table_is_posture_a_cascading_from_organizations():
    with engine.connect() as conn:
        rls = conn.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname = 'profile_versions'")).one()
        policies = conn.execute(text("SELECT policyname FROM pg_policies WHERE tablename = 'profile_versions'")).all()
        fk = conn.execute(text("SELECT confdeltype FROM pg_constraint WHERE contype = 'f' "
                               "AND conrelid = 'profile_versions'::regclass "
                               "AND confrelid = 'organizations'::regclass")).scalar()
        other_fks = conn.execute(text("SELECT count(*) FROM pg_constraint WHERE contype = 'f' "
                                      "AND conrelid = 'profile_versions'::regclass "
                                      "AND confrelid <> 'organizations'::regclass")).scalar()
    assert tuple(rls) == (True, True) and [p[0] for p in policies] == ["org_isolation"], (rls, policies)
    # `system_id` is a bare id, hashed into the version: nothing may null or cascade it away.
    assert fk == "c" and other_fks == 0, (fk, other_fks)


def test_one_version_number_per_workspace(make_org):
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text(ROW), _row(org["org_id"]))
    with pytest.raises(IntegrityError, match="uq_profile_versions_org_version"):
        with engine.begin() as conn:
            conn.execute(text(ROW), _row(org["org_id"]))


@pytest.mark.parametrize("scope,system_id,constraint", [
    ("company", str(uuid.uuid4()), "ck_profile_versions_system_scope"),
    ("system", None, "ck_profile_versions_system_scope"),
    ("team", None, "ck_profile_versions_scope"),
])
def test_scope_and_system_id_agree(make_org, scope, system_id, constraint):
    org = make_org()
    with pytest.raises(IntegrityError, match=constraint):
        with engine.begin() as conn:
            conn.execute(text(ROW), _row(org["org_id"], scope=scope, system_id=system_id))


def test_a_version_number_starts_at_one(make_org):
    org = make_org()
    with pytest.raises(IntegrityError, match="ck_profile_versions_version"):
        with engine.begin() as conn:
            conn.execute(text(ROW), _row(org["org_id"], version=0))


def _confined(org_id):
    from app.auth import _scope_org
    db = SessionLocal()
    _scope_org(db, org_id)
    return db


def test_the_confined_role_reads_and_appends_its_own_versions_only(make_org):
    a, b = make_org(), make_org()
    with engine.begin() as conn:
        conn.execute(text(ROW), _row(b["org_id"]))
    db = _confined(a["org_id"])
    try:
        db.execute(text(ROW), _row(a["org_id"]))
        seen = {str(r[0]) for r in db.execute(text("SELECT org_id FROM profile_versions"))}
        assert seen == {a["org_id"]}, seen
        with pytest.raises(DBAPIError):
            db.execute(text(ROW), _row(b["org_id"], version=2))
    finally:
        db.rollback()
        db.close()


@pytest.mark.parametrize("statement", [
    "UPDATE profile_versions SET body = CAST('{\"x\": 1}' AS jsonb)",
    "DELETE FROM profile_versions",
])
def test_the_confined_role_cannot_rewrite_or_remove_a_version(make_org, statement):
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text(ROW), _row(org["org_id"]))
    db = _confined(org["org_id"])
    try:
        with pytest.raises(DBAPIError, match="permission denied"):
            db.execute(text(statement))
    finally:
        db.rollback()
        db.close()


def test_users_profile_editor_is_false_unless_granted(make_org):
    org = make_org()
    with engine.connect() as conn:
        col = conn.execute(text("SELECT is_nullable, column_default FROM information_schema.columns "
                                "WHERE table_name = 'users' AND column_name = 'profile_editor'")).one()
        flags = conn.execute(text("SELECT profile_editor FROM users WHERE org_id = :o"),
                             {"o": org["org_id"]}).scalars().all()
    assert col[0] == "NO" and col[1] == "false", col
    assert flags == [False]
