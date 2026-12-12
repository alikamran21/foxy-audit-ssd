"""L66 rework 1 (plans/l66-company-profile.md, Amendment 2): RW1, RW2, RW3, RW5, RW6 and RW7.

The overlaps (RW1, RW6) are forced through hooks in `app.company_profile`, never a sleep: `_between_reads` runs
between the chain check's two reads, `_before_insert` between a save's read and its insert.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app import account_audit
from app import company_profile as cp
from app.auth import _scope_org
from app.db import SessionLocal, engine
from app.models import ProfileVersion

COMPANY = {"industry": "healthcare", "rules": ["HIPAA"], "regions": ["us"]}


def _org(make_org, login):
    org = make_org(access="demo")
    return org, login(org["admin_email"], org["admin_password"])


def _save(admin, version, **kw):
    return admin.put("/v1/profile", json=dict(COMPANY, expected_version=version, **kw))


def _save_aside(org_id, expected, industry):
    """A whole save in its own session, as a second request would make it: the version and its action, committed."""
    db = SessionLocal()
    try:
        _scope_org(db, org_id)
        body = cp.clean_company(dict(COMPANY, industry=industry))
        version, _ = cp.save(db, org_id=uuid.UUID(org_id), actor_email="other@test.dev", scope="company",
                             system_id=None, body=body, expected_version=expected)
        account_audit.record_account_action(db, org_id=uuid.UUID(org_id), actor_email="other@test.dev",
                                            action="profile.update", target="company",
                                            detail={"version": version, "scope": "company"})
        db.commit()
        return version
    finally:
        db.close()


# ── RW1 · no false "chain broken" ──────────────────────────────────────────────

def test_a_save_between_the_two_reads_does_not_break_an_intact_chain(make_org, login, monkeypatch):
    org, admin = _org(make_org, login)
    assert _save(admin, 0).status_code == 200
    fired = []
    monkeypatch.setattr(cp, "_between_reads", lambda: fired.append(_save_aside(org["org_id"], 1, "legal")))

    def check():
        db = SessionLocal()                       # the caller's session, scoped as a request is (RW11)
        try:
            _scope_org(db, org["org_id"])
            return cp.chain_status(db, uuid.UUID(org["org_id"]))
        finally:
            db.rollback()
            db.close()
    status = check()
    assert fired == [2], "the hook must have committed version 2 inside the check"
    assert status == {"ok": True, "first_broken_version": None, "versions": 1}, status
    monkeypatch.setattr(cp, "_between_reads", None)
    assert check() == {"ok": True, "first_broken_version": None, "versions": 2}


# ── RW2 · each version is named by exactly one action ─────────────────────────

def test_a_chained_version_no_action_names_is_found(make_org, login):
    org, admin = _org(make_org, login)
    assert _save(admin, 0).status_code == 200
    oid = uuid.UUID(org["org_id"])
    db = SessionLocal()
    try:
        _scope_org(db, oid)
        prev = db.execute(text("SELECT version_hash FROM profile_versions WHERE version = 1")).scalar()
        body = cp.clean_company(dict(COMPANY, industry="retail"))
        now = datetime.now(timezone.utc)
        db.add(ProfileVersion(org_id=oid, version=2, scope="company", system_id=None, body=body,
                              actor_email="x@test.dev", created_at=now, prev_hash=prev, recipe=1,
                              version_hash=cp.version_hash(org_id=oid, version=2, scope="company", system_id=None,
                                                           body=body, actor_email="x@test.dev", created_at=now,
                                                           prev_hash=prev)))
        db.commit()
    finally:
        db.close()
    chain = admin.get("/v1/profile/history").json()["chain"]
    assert chain == {"ok": False, "first_broken_version": 2, "versions": 2}, chain


# ── RW3 · the key read is codes only, whatever is stored ──────────────────────

def test_the_key_read_drops_anything_off_the_lists(make_org, client):
    org = make_org(access="demo")
    sid = str(uuid.uuid4())
    bodies = [("company", None, {"industry": "Acme Secret Holdings", "industry_other": None,
                                 "rules": ["HIPAA", "jane@acme.example"], "rules_other": [],
                                 "regions": ["us", "Room 101"], "regions_other": []}),
              ("system", sid, {"use": "Diagnose Jane Doe", "use_other": None,
                               "data_kinds": ["names", "Patient Jane Doe"], "data_kinds_other": [],
                               "eu_ai_act_level": "my own words"})]
    with engine.begin() as conn:
        for v, (scope, system_id, body) in enumerate(bodies, start=1):
            conn.execute(text(
                "INSERT INTO profile_versions (id, org_id, version, scope, system_id, body, actor_email, created_at, "
                "prev_hash, version_hash) VALUES (gen_random_uuid(), :o, :v, :s, :sid, CAST(:b AS jsonb), "
                "'a@b.co', now(), :p, :p)"), {"o": org["org_id"], "v": v, "s": scope, "sid": system_id,
                                              "b": json.dumps(body), "p": "0" * 64})
    got = client.get("/v1/profile", headers=org["auth"]).json()
    assert got == {"version": 2, "company": {"industry": None, "rules": ["HIPAA"], "regions": ["us"]},
                   "systems": [{"system_id": sid, "use": None, "data_kinds": ["names"], "eu_ai_act_level": None}]}


# ── RW5 · a demotion that clears the right is recorded ────────────────────────

def test_a_demotion_that_clears_the_right_records_its_revoke(make_org, add_user, login):
    org, admin = _org(make_org, login)
    add_user(org["org_id"], "member@test.dev", "memberpass123")
    uid = {u["email"]: u["id"] for u in admin.get("/v1/auth/users").json()}["member@test.dev"]
    assert admin.post(f"/v1/auth/users/{uid}/profile-editor", json={"editor": True}).status_code == 200
    assert admin.post(f"/v1/auth/users/{uid}/role", json={"role": "admin"}).status_code == 200
    assert admin.post(f"/v1/auth/users/{uid}/role", json={"role": "member"}).status_code == 200
    bundle = admin.get("/v1/account/export").json()
    trail = [a["action"] for a in bundle["account_actions"]
             if a["target"] == "member@test.dev" and a["action"].startswith("member.profile_editor")]
    assert trail == ["member.profile_editor_grant", "member.profile_editor_revoke"], trail
    held = {u["email"]: u["profile_editor"] for u in bundle["users"]}
    assert held["member@test.dev"] is False


def test_a_demotion_of_an_admin_who_never_held_the_flag_records_no_revoke(make_org, add_user, login):
    org, admin = _org(make_org, login)
    add_user(org["org_id"], "second@test.dev", "secondpass123", role="admin")
    uid = {u["email"]: u["id"] for u in admin.get("/v1/auth/users").json()}["second@test.dev"]
    assert admin.post(f"/v1/auth/users/{uid}/role", json={"role": "member"}).status_code == 200
    with engine.connect() as conn:
        n = conn.execute(text("SELECT count(*) FROM account_actions WHERE org_id = :o "
                              "AND action LIKE 'member.profile_editor%'"), {"o": org["org_id"]}).scalar()
    assert n == 0


# ── RW6 · only a race is "profile_changed" ─────────────────────────────────────

def test_the_loser_of_a_race_is_told_the_winners_version_and_its_retry_succeeds(make_org, login, monkeypatch):
    org, admin = _org(make_org, login)
    fired, started = [], []

    def winner():
        if not started:                 # the winner's own saves pass through this hook too
            started.append(True)
            fired.append(_save_aside(org["org_id"], 0, "legal"))
            fired.append(_save_aside(org["org_id"], 1, "retail"))
    monkeypatch.setattr(cp, "_before_insert", winner)
    r = _save(admin, 0)
    assert fired == [1, 2], fired
    assert r.status_code == 409 and r.json()["detail"]["code"] == "profile_changed", r.text
    assert r.json()["detail"]["version"] == 2, "the 409 names the workspace's actual newest version"
    monkeypatch.setattr(cp, "_before_insert", None)
    r = _save(admin, 2)
    assert r.status_code == 200 and r.json()["version"] == 3, r.text


def test_any_other_integrity_error_surfaces_as_itself(make_org):
    org = make_org(access="demo")
    db = SessionLocal()
    try:
        _scope_org(db, org["org_id"])
        with pytest.raises(IntegrityError, match="ck_profile_versions_scope"):
            cp.save(db, org_id=uuid.UUID(org["org_id"]), actor_email="a@test.dev", scope="team", system_id=None,
                    body={"x": 1}, expected_version=0)
    finally:
        db.rollback()
        db.close()


# ── RW7 · one reader ───────────────────────────────────────────────────────────

def test_the_profile_router_uses_the_systems_reader():
    from app.routers import company_profile as router, systems
    assert router._reader is systems._reader
