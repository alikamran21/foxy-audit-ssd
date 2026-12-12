"""L55 · the Proof page's share link (f5-live-proof.md, section 6.1, 1 and Amendment 3, 3 and 11).

Migration 0097 adds `organizations.public_proof_token`, the link's own token (never the badge's). An admin mints it
(`POST /v1/account/proof-link`, the existing one if set) and revokes it (`DELETE`, with step-up). The public routes,
`GET /proof/{token}` (a page with no script) and `GET /v1/proof/shared/{token}` (JSON), show results only: the
workspace's name and, per check, its result, when it ran and its `evidence_hash`; never evidence. They look the token
up as the login role, then read under `_scope_org`, the confined role scoped to that workspace. `no-store`, `noindex`,
120 a minute, and one 404 for a revoked token and an unknown one.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import text

from app.db import SessionLocal, engine
from app.models import Organization

BACKEND = Path(__file__).resolve().parents[2]
CANARY = 987654321


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _scalar(sql, **p):
    with engine.connect() as conn:
        return conn.execute(text(sql), p).scalar()


def _record(org_id, check, result, at, evidence=None):
    from app import proof
    db = SessionLocal()
    try:
        proof.record(db, check, None if org_id is None else uuid.UUID(str(org_id)),
                     proof.Outcome(result, evidence if evidence is not None else {"rows_recomputed": CANARY}), at)
        db.commit()
    finally:
        db.close()


def _set_token(org_id, token):
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(str(org_id))).public_proof_token = token
        db.commit()
    finally:
        db.close()


# ── migration 0097 ────────────────────────────────────────────────────────────────────────────────────────────────

def test_0097_adds_the_proof_links_own_unique_token():
    src = (BACKEND / "migrations" / "versions" / "0097_proof_link_token.py").read_text(encoding="utf-8")
    assert 'down_revision = "0096"' in src and 'revision = "0097"' in src
    col = _scalar("SELECT data_type || ':' || character_maximum_length || ':' || is_nullable "
                  "FROM information_schema.columns WHERE table_name = 'organizations' "
                  "AND column_name = 'public_proof_token'")
    assert col == "character varying:64:YES", col
    assert _scalar("SELECT count(*) FROM pg_constraint WHERE conname = 'uq_org_public_proof_token' "
                   "AND contype = 'u'") == 1


def _alembic(*args):
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, env=os.environ,
                          capture_output=True, text=True)


def test_0097_round_trips():
    before = _scalar("SELECT version_num FROM alembic_version")
    try:
        down = _alembic("downgrade", "0096")
        assert down.returncode == 0, down.stderr[-800:]
        assert _scalar("SELECT count(*) FROM information_schema.columns WHERE table_name = 'organizations' "
                       "AND column_name = 'public_proof_token'") == 0
    finally:
        up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert _scalar("SELECT version_num FROM alembic_version") == before


# ── mint, read, revoke ────────────────────────────────────────────────────────────────────────────────────────────

def test_only_an_admin_mints_and_the_token_is_its_own(make_org, login, add_user):
    org = make_org(access="demo")
    add_user(org["org_id"], "member@test.dev", "memberpass123")
    member = login("member@test.dev", "memberpass123")
    assert member.post("/v1/account/proof-link").status_code == 403
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.get("/v1/account/proof-link").json() == {"active": False, "token": None, "url": None,
                                                         "json_url": None}
    first = admin.post("/v1/account/proof-link")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["url"] == f"/proof/{body['token']}" and body["json_url"] == f"/v1/proof/shared/{body['token']}"
    assert admin.post("/v1/account/proof-link").json()["token"] == body["token"]      # the existing one
    assert admin.get("/v1/account/proof-link").json()["active"] is True
    badge = admin.post("/v1/account/badge").json()["token"]
    assert badge != body["token"]
    assert org["org_id"] not in str(body)


def test_the_account_export_leaves_the_link_token_out(make_org, login):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    token = admin.post("/v1/account/proof-link").json()["token"]
    r = admin.get("/v1/account/export")
    assert r.status_code == 200, r.text
    assert token not in r.content.decode("utf-8") and "public_proof_token" not in r.content.decode("utf-8")


def test_revoking_needs_step_up_and_a_revoked_link_answers_as_an_unknown_one(make_org, login, client):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    token = admin.post("/v1/account/proof-link").json()["token"]
    assert client.get(f"/proof/{token}").status_code == 200
    plain = login(org["admin_email"], org["admin_password"], with_step_up=False)
    refused = plain.delete("/v1/account/proof-link")
    assert refused.status_code == 403, refused.text
    assert client.get(f"/proof/{token}").status_code == 200
    assert admin.delete("/v1/account/proof-link").json() == {"status": "revoked"}
    gone, never = client.get(f"/proof/{token}"), client.get("/proof/never-minted-token-0000")
    assert gone.status_code == never.status_code == 404
    assert gone.text == never.text and "not active" in gone.text
    assert client.get(f"/v1/proof/shared/{token}").json() == client.get("/v1/proof/shared/never").json()
    assert client.get(f"/v1/proof/shared/{token}").status_code == 404
    again = admin.post("/v1/account/proof-link").json()["token"]
    assert again != token


# ── the public answer: results only ───────────────────────────────────────────────────────────────────────────────

def test_the_json_shows_results_only(make_org, client):
    from app import proof
    org = make_org(name="Acme Health")
    _set_token(org["org_id"], "tok-json-results-only")
    now = _now()
    _record(org["org_id"], "chain", "pass", now)
    _record(org["org_id"], "grading", "fail", now - timedelta(minutes=5))
    _record(None, "restore", "pass", now)
    r = client.get("/v1/proof/shared/tok-json-results-only")
    assert r.status_code == 200, r.text
    assert "no-store" in r.headers["cache-control"] and "noindex" in r.headers["x-robots-tag"]
    d = r.json()
    assert set(d) == {"workspace", "generated_at", "checks"} and d["workspace"] == "Acme Health"
    assert [c["check"] for c in d["checks"]] == list(proof.CHECKS)
    for c in d["checks"]:
        assert set(c) == {"check", "scope", "result", "ran_at", "evidence_hash"}, c
    by = {c["check"]: c for c in d["checks"]}
    assert by["chain"]["result"] == "pass" and len(by["chain"]["evidence_hash"]) == 64
    assert by["grading"]["result"] == "fail" and by["restore"]["scope"] == "platform"
    assert by["anchor"] == {"check": "anchor", "scope": "workspace", "result": "not_run", "ran_at": None,
                            "evidence_hash": None}
    assert str(CANARY) not in r.text and org["org_id"] not in r.text


def test_the_page_shows_the_name_escaped_each_result_and_hash_and_no_script(make_org, client):
    org = make_org(name="<b>Acme</b> & Co")
    _set_token(org["org_id"], "tok-page-results")
    now = _now()
    _record(org["org_id"], "chain", "pass", now)
    _record(org["org_id"], "anchor", "fail", now)
    h = _scalar("SELECT evidence_hash FROM proof_checks WHERE org_id = :o AND check_name = 'chain'",
                o=org["org_id"])
    r = client.get("/proof/tok-page-results")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    body = r.text
    assert "&lt;b&gt;Acme&lt;/b&gt; &amp; Co" in body and "<b>Acme" not in body
    assert h in body and "<script" not in body.lower()
    assert '<meta name="robots" content="noindex">' in body and "no-store" in r.headers["cache-control"]
    assert "Records cannot be changed without it showing" in body
    assert str(CANARY) not in body and org["org_id"] not in body
    # times in words, as the dashboard says them, never the canonical form with a second UTC after its Z
    assert re.search(r"Checked \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", body) and "Z UTC" not in body, body


def test_the_public_reads_run_as_the_confined_role_scoped_to_the_links_workspace(make_org, client, monkeypatch):
    from app.routers import proof as proof_router
    org, other = make_org(), make_org()
    _set_token(org["org_id"], "tok-confined")
    _record(other["org_id"], "chain", "fail", _now())
    seen = {}
    real = proof_router._scope_org

    def spy(db, org_id):
        real(db, org_id)
        seen["user"] = db.execute(text("SELECT current_user")).scalar()
        seen["org"] = str(org_id)

    monkeypatch.setattr(proof_router, "_scope_org", spy)
    d = client.get("/v1/proof/shared/tok-confined").json()
    assert seen == {"user": "foxy_app", "org": org["org_id"]}, seen
    assert {c["result"] for c in d["checks"] if c["scope"] == "workspace"} == {"not_run"}, d


def test_a_deleted_workspaces_link_is_not_active(make_org, client):
    org = make_org()
    _set_token(org["org_id"], "tok-deleted-ws")
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() WHERE id = :o"), {"o": org["org_id"]})
    assert client.get("/proof/tok-deleted-ws").status_code == 404


def test_the_public_routes_are_limited_to_120_a_minute(make_org, client):
    org = make_org()
    _set_token(org["org_id"], "tok-limited")
    codes = [client.get("/v1/proof/shared/tok-limited").status_code for _ in range(121)]
    assert codes[:120] == [200] * 120 and codes[120] == 429, codes[-3:]
