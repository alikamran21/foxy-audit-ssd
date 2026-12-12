"""L66 rework 2 (plans/l66-company-profile.md, Amendment 3): RW10, RW11, RW12 and RW14.

RW10's race runs scoped as the confined role, as a real request does, so a rollback that drops the scope shows.
"""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import text

from app import account_audit
from app import company_profile as cp
from app.auth import _scope_org
from app.db import SessionLocal, engine

COMPANY = {"industry": "healthcare", "rules": ["HIPAA"], "regions": ["us"]}


def _save_aside(org_id, expected, industry):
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


# ── RW10 · a lost race keeps the request's scope ───────────────────────────────

def test_a_lost_race_keeps_the_confined_role_and_the_workspace(make_org, monkeypatch):
    org = make_org(access="demo")
    started = []

    def winner():
        if not started:
            started.append(True)
            _save_aside(org["org_id"], 0, "legal")
            _save_aside(org["org_id"], 1, "retail")
    monkeypatch.setattr(cp, "_before_insert", winner)
    db = SessionLocal()
    try:
        _scope_org(db, org["org_id"])
        with pytest.raises(cp.Changed) as lost:
            cp.save(db, org_id=uuid.UUID(org["org_id"]), actor_email="a@test.dev", scope="company", system_id=None,
                    body=cp.clean_company(COMPANY), expected_version=0)
        assert lost.value.version == 2
        role, scope = db.execute(text("SELECT current_user, current_setting('app.current_org', true)")).one()
        assert (role, scope) == ("foxy_app", org["org_id"]), "the rollback dropped the request's scope"
    finally:
        db.rollback()
        db.close()


# ── RW11 · the chain is read on the caller's connection ───────────────────────

def test_the_chain_check_opens_no_session_of_its_own(make_org, login, monkeypatch):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.put("/v1/profile", json=dict(COMPANY, expected_version=0)).status_code == 200
    db = SessionLocal()
    try:
        _scope_org(db, org["org_id"])

        def refuse(*a, **k):
            raise AssertionError("chain_status opened a session of its own")
        import app.db
        monkeypatch.setattr(app.db, "SessionLocal", refuse)
        assert cp.chain_status(db, uuid.UUID(org["org_id"])) == {"ok": True, "first_broken_version": None,
                                                                   "versions": 1}
    finally:
        db.rollback()
        db.close()


# ── RW12 · the staff read computes the chain once ─────────────────────────────

def test_the_staff_read_checks_the_chain_once(make_org, login, make_staff, staff_login, monkeypatch):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.put("/v1/profile", json=dict(COMPANY, expected_version=0)).status_code == 200
    calls, real = [], cp.chain_status
    monkeypatch.setattr(cp, "chain_status", lambda *a, **k: calls.append(1) or real(*a, **k))
    viewer = make_staff(role="viewer")
    r = staff_login(viewer["email"], viewer["password"]).get(f"/admin/v1/organizations/{org['org_id']}/profile")
    assert r.status_code == 200 and r.json()["chain"]["ok"] is True, r.text
    assert len(calls) == 1, calls


# ── RW14 · a stored body of any shape never crashes the key read ─────────────

def test_a_body_of_any_shape_reads_as_empty_on_the_key(make_org, client):
    org = make_org(access="demo")
    sid = str(uuid.uuid4())
    with engine.begin() as conn:
        for v, scope, system_id, body in ((1, "company", None, ["Acme Secret", 1]),
                                          (2, "system", sid, "Patient Jane Doe")):
            conn.execute(text(
                "INSERT INTO profile_versions (id, org_id, version, scope, system_id, body, actor_email, created_at, "
                "prev_hash, version_hash) VALUES (gen_random_uuid(), :o, :v, :s, :sid, CAST(:b AS jsonb), "
                "'a@b.co', now(), :p, :p)"), {"o": org["org_id"], "v": v, "s": scope, "sid": system_id,
                                              "b": json.dumps(body), "p": "0" * 64})
    r = client.get("/v1/profile", headers=org["auth"])
    assert r.status_code == 200, r.text
    assert r.json() == {"version": 2, "company": {"industry": None, "rules": [], "regions": []},
                        "systems": [{"system_id": sid, "use": None, "data_kinds": [], "eu_ai_act_level": None}]}
