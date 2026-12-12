"""#549 · the welcome page's terms tick is recorded as a terms acceptance, not as a cookie choice.

Ticking "I agree to the Terms of Service and Privacy Policy" on welcome.html posted `POST /v1/consent` with
`functional: true`: a Functional cookie consent the visitor never gave, on a row with no account and no terms version,
so it was neither evidence of the acceptance nor a true cookie record. The owner (2026-10-15): build it properly, a
terms-acceptance record in its own table.

`POST /v1/terms/accept` takes the API key signup just issued (the page holds it, shown once), so the record names the
workspace without trusting anything the browser says about it. The versions are the server's (the documents this
deployment serves), the time is the database's, and the source is the route's. Nothing about a device is kept: no IP
address, no user agent. Posture A, exported with the account, erased with the workspace.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import engine
from app.routers.terms import PRIVACY_VERSION, TERMS_VERSION

BACKEND = Path(__file__).resolve().parents[2]
URL = "/v1/terms/accept"


def _rows(org_id=None) -> list[dict]:
    sql = "SELECT * FROM terms_acceptances" + (" WHERE org_id = :o" if org_id else "") + " ORDER BY accepted_at"
    with engine.begin() as conn:
        return [dict(r) for r in conn.execute(text(sql), {"o": org_id} if org_id else {}).mappings()]


def _scalar(statement: str, **params):
    with engine.begin() as conn:
        return conn.execute(text(statement), params).scalar_one_or_none()


# ── the record ────────────────────────────────────────────────────────────────

def test_the_tick_records_the_workspace_the_versions_the_time_and_the_page(make_org, client, login):
    org = make_org()                                   # locked, as every new signup is
    assert login(org["admin_email"], org["admin_password"]).get("/v1/logs").status_code == 402
    before = datetime.now(timezone.utc)
    consents = _scalar("SELECT count(*) FROM consent_events")      # not reset between tests
    r = client.post(URL, headers=org["auth"])
    assert r.status_code == 201, r.text
    assert r.json() == {"status": "recorded", "terms_version": TERMS_VERSION, "privacy_version": PRIVACY_VERSION}
    (row,) = _rows()
    assert str(row["org_id"]) == org["org_id"]
    assert (row["terms_version"], row["privacy_version"], row["source"]) == (TERMS_VERSION, PRIVACY_VERSION, "welcome")
    assert before - timedelta(seconds=5) <= row["accepted_at"] <= datetime.now(timezone.utc) + timedelta(seconds=5)
    assert set(row) == {"id", "org_id", "terms_version", "privacy_version", "source", "accepted_at"}, (
        "the record gained a column: nothing about the person or the device belongs on it")
    assert _scalar("SELECT count(*) FROM consent_events") == consents, "a cookie consent was written for a terms tick"


def test_an_acceptance_is_not_a_use_of_the_key(make_org, client):
    """The key pages say "used N minutes ago" from `last_used_at`; the welcome tick is not an SDK call."""
    org = make_org()
    assert _scalar("SELECT last_used_at FROM api_keys WHERE org_id = :o", o=org["org_id"]) is None
    assert client.post(URL, headers=org["auth"]).status_code == 201
    assert _scalar("SELECT last_used_at FROM api_keys WHERE org_id = :o", o=org["org_id"]) is None, (
        "the terms acceptance marked the new key as used")


def test_the_browser_cannot_choose_the_versions_or_the_source(make_org, client):
    org = make_org()
    r = client.post(URL, headers=org["auth"],
                    json={"terms_version": "9.9", "privacy_version": "9.9", "source": "dashboard",
                          "org_id": str(uuid.uuid4())})
    assert r.status_code == 201, r.text
    (row,) = _rows()
    assert (str(row["org_id"]), row["terms_version"], row["privacy_version"], row["source"]) == (
        org["org_id"], TERMS_VERSION, PRIVACY_VERSION, "welcome")


def test_without_the_workspaces_key_nothing_is_recorded(make_org, client):
    make_org()
    assert client.post(URL).status_code == 401
    assert client.post(URL, headers={"Authorization": "Bearer foxy_sk_not_a_key"}).status_code == 401
    assert _rows() == []


def test_a_revoked_key_records_nothing(make_org, client):
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text("UPDATE api_keys SET status = 'revoked', revoked_at = now() WHERE org_id = :o"),
                     {"o": org["org_id"]})
    assert client.post(URL, headers=org["auth"]).status_code == 401
    assert _rows() == []


def test_a_pair_of_versions_is_recorded_once_and_a_new_version_again(make_org, client, monkeypatch):
    """The first acceptance of a pair is the evidence; repeating it adds nothing, so a
    key holder looping on the route cannot grow the table. A new version is a new row."""
    from app.routers import terms
    org = make_org()
    assert client.post(URL, headers=org["auth"]).status_code == 201
    again = client.post(URL, headers=org["auth"])
    assert again.status_code == 200 and again.json()["status"] == "already_recorded", again.text
    assert len(_rows(org["org_id"])) == 1
    monkeypatch.setattr(terms, "TERMS_VERSION", "99.0")
    r = client.post(URL, headers=org["auth"])
    assert r.status_code == 201 and r.json()["terms_version"] == "99.0", r.text
    assert sorted(row["terms_version"] for row in _rows(org["org_id"])) == sorted([TERMS_VERSION, "99.0"])


# ── whose it is ───────────────────────────────────────────────────────────────

def test_another_workspace_cannot_see_or_write_it(make_org, client):
    """Posture A, observed as the confined role: scoped to B, A's row is out of sight, and a row naming A is refused."""
    a, b = make_org(), make_org()
    assert client.post(URL, headers=a["auth"]).status_code == 201
    with engine.connect() as conn, conn.begin():
        conn.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": b["org_id"]})
        conn.execute(text('SET LOCAL ROLE "foxy_app"'))
        assert conn.execute(text("SELECT count(*) FROM terms_acceptances")).scalar_one() == 0
        conn.execute(text("SAVEPOINT s"))
        with pytest.raises(Exception, match="row-level security"):
            conn.execute(text("INSERT INTO terms_acceptances (id, org_id, terms_version, privacy_version, source) "
                              "VALUES (:i, :o, '1', '1', 'welcome')"), {"i": uuid.uuid4(), "o": a["org_id"]})
        conn.execute(text("ROLLBACK TO SAVEPOINT s"))


def test_the_account_export_carries_it(make_org, client, login):
    org = make_org(access="demo")
    assert client.post(URL, headers=org["auth"]).status_code == 201
    c = login(org["admin_email"], org["admin_password"])
    bundle = c.get("/v1/account/export").json()
    (row,) = bundle["terms_acceptances"]
    assert (row["terms_version"], row["privacy_version"], row["source"]) == (TERMS_VERSION, PRIVACY_VERSION, "welcome")
    assert row["accepted_at"]
    assert "terms_acceptances" in bundle["export_scope"]["included_tables"]


def test_it_goes_with_the_workspace(make_org, client):
    """Erased by the workspace purge (privacy.html §9: "every record kept under the workspace"), not kept past it."""
    import pathlib

    from app import usage
    from app.config import get_settings
    from app.db import SessionLocal

    pathlib.Path(get_settings().avatar_dir).mkdir(parents=True, exist_ok=True)   # the purge needs to see it
    org = make_org()
    assert client.post(URL, headers=org["auth"]).status_code == 201
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() - make_interval(days => 31) WHERE id = :o"),
                     {"o": org["org_id"]})
    with SessionLocal() as db:
        assert usage.purge_deleted_workspaces(db, 30) == 1
    assert _rows() == []


# ── the migration ─────────────────────────────────────────────────────────────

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


def test_0092_revises_0091():
    # #584: no head and no file count here, so the next migration does not fail a terms test;
    # test_stated_migration_head.py holds the head.
    src = next((BACKEND / "migrations" / "versions").glob("0092_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0091"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_0092_round_trips():
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the lane database is not at the tip"
    try:
        down = _alembic("downgrade", "0091")
        assert down.returncode == 0, down.stderr[-800:]
        assert _scalar("SELECT to_regclass('public.terms_acceptances')") is None, "the downgrade left the table"
    finally:
        up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    assert _scalar("SELECT to_regclass('public.terms_acceptances')") == "terms_acceptances"


# ── #584 · the stamp is skipped at the dependency, not undone in the route ──────

def test_the_route_takes_the_unstamped_dependency_and_undoes_nothing_by_hand():
    """`accept_terms` expired `require_org`'s `last_used_at` stamp on whatever ApiKey rows were dirty. The
    dependency now has a form that never stamps (`auth.require_org_unstamped`), so the route holds no such code."""
    import inspect

    from app import auth
    from app.routers import terms
    dep = inspect.signature(terms.accept_terms).parameters["org"].default
    assert dep.dependency is auth.require_org_unstamped
    src = inspect.getsource(terms.accept_terms)
    assert "expire(" not in src and "db.dirty" not in src


def test_the_unstamped_key_still_moves_onto_the_current_pepper(make_org, client, monkeypatch):
    """Everything but the stamp is `require_org`'s: a key under the previous pepper is re-hashed under the current
    one on this route too (#417), and the stamp stays empty."""
    import hashlib
    import hmac

    from app.config import get_settings
    org = make_org()
    key = org["auth"]["Authorization"].split(" ", 1)[1]
    monkeypatch.setenv("API_KEY_PEPPER", "rotated-test-pepper")
    monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", "testpepper")
    get_settings.cache_clear()
    try:
        assert client.post(URL, headers=org["auth"]).status_code == 201
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()
    row = _scalar("SELECT key_hash FROM api_keys WHERE org_id = :o AND name = 'primary'", o=org["org_id"])
    assert row == hmac.new(b"rotated-test-pepper", key.encode(), hashlib.sha256).hexdigest()
    assert _scalar("SELECT last_used_at FROM api_keys WHERE org_id = :o", o=org["org_id"]) is None


def test_the_sdk_dependency_still_stamps_the_key(make_org):
    """The control: the SDK's dependency, unchanged, still records a use of the key. #586 · asked of the dependency
    itself, in a session that never commits: it went through `GET /v1/policies`, and passed only because that GET
    committed (it creates the default policy row), not because of the stamp."""
    from starlette.requests import Request

    from app import auth
    from app.db import SessionLocal
    from app.models import ApiKey
    org = make_org(access="demo")
    db = SessionLocal()
    try:
        auth.require_org(Request({"type": "http", "headers": []}), authorization=org["auth"]["Authorization"], db=db)
        stamped = [k for k in db.identity_map.values() if isinstance(k, ApiKey) and k.last_used_at is not None]
        assert len(stamped) == 1 and stamped[0] in db.dirty, "require_org did not stamp the key it matched"
    finally:
        db.rollback()
        db.close()
    assert _scalar("SELECT last_used_at FROM api_keys WHERE org_id = :o", o=org["org_id"]) is None, \
        "the stamp reached the database without a commit"
