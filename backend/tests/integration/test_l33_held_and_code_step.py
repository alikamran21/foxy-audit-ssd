"""L33 · #618 · a held workspace's reason through the page gate, the SSO callback's 429 in words, and a code step
that keeps only what its check needs.

* A suspended or deleted workspace with a live session: the cookie reads (`resolve_org`) answered `session_gone`
  ("Not authenticated"), so a member landed on a bare sign-in with no word why; `require_user` answered the hold.
  Both now answer 403 with the hold's sentence and `"code": "workspace_held"`; the dashboard keys on the code and the
  sign-in says the sentence. The page itself still goes to the sign-in.
* The SSO callback is limited by slowapi before the route runs, so a limited person saw JSON. The customer app's 429
  handler sends that one route to the sign-in, which reads the limit's words from `/v1/auth/sso/pending`.
* The code step a sign-in leaves in the signed (readable) session kept the raw challenge beside the Google link's
  hash of it. It keeps the hash only; the sign-in sends its code without a challenge and the code step reads the
  hash from the session. The check compares hashes, so the hash is all it needs.
"""
from __future__ import annotations

import base64
import json
import types
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.db import SessionLocal
from app.main import app
from app.models import User

HELD = "workspace_held"


def _sql(q: str, **kw) -> None:
    with SessionLocal() as db:
        db.execute(text(q), kw)
        db.commit()


def _session(client) -> dict:
    """The customer session cookie's JSON: signed, not secret, so anyone holding the cookie reads this."""
    raw = client.cookies.get("session")
    return json.loads(base64.b64decode(raw.split(".")[0] + "=="))


# ── the hold, through the page gate ──────────────────────────────────────────────────────────────────────────────

def test_a_suspended_workspace_answers_its_hold_on_every_cookie_read(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    _sql("UPDATE organizations SET suspended = true WHERE id = cast(:o as uuid)", o=org["org_id"])
    for path in ("/v1/stats", "/v1/logs", "/v1/auth/me", "/v1/usage"):
        r = c.get(path)
        assert (r.status_code, r.json()) == (403, {"detail": "This workspace is suspended", "code": HELD}), (path, r.text)
    page = c.get("/dashboard", follow_redirects=False)
    assert page.status_code == 302 and "/login" in page.headers["location"], page.headers


def test_a_deleted_workspace_says_so_with_the_code(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    _sql("UPDATE organizations SET deleted_at = now() WHERE id = cast(:o as uuid)", o=org["org_id"])
    r = c.get("/v1/stats")
    assert (r.status_code, r.json()) == (403, {"detail": "This workspace has been deleted", "code": HELD})


def test_a_key_read_of_a_held_workspace_keeps_its_sentence_for_old_clients(make_org, client):
    """The SDK and the desktop read `detail` verbatim (`foxy_client.WORKSPACE_403_DETAILS`): unchanged, and the code
    is beside it."""
    org = make_org(access="demo")
    _sql("UPDATE organizations SET suspended = true WHERE id = cast(:o as uuid)", o=org["org_id"])
    r = client.get("/v1/stats", headers=org["auth"])
    assert r.status_code == 403 and r.json()["detail"] == "This workspace is suspended"


# ── the SSO callback's 429 ───────────────────────────────────────────────────────────────────────────────────────

def test_a_rate_limited_sso_callback_goes_to_the_sign_in_in_words(client):
    from app.routers import sso
    last = None
    for _ in range(61):                                  # 60 a minute from one address, then the limit
        last = client.get("/v1/auth/sso/callback", follow_redirects=False)
    assert last.status_code == 303, last.text
    assert "sso=error" in last.headers["location"] and "/login" in last.headers["location"]
    p = client.get("/v1/auth/sso/pending")
    assert (p.status_code, p.json()["detail"]) == (429, sso.LIMITED_DETAIL)


def test_another_routes_429_is_slowapis_as_before(client):
    for _ in range(6):
        r = client.post("/v1/auth/forgot-password", json={"email": "nobody@test.dev"})
    assert r.status_code == 429 and "error" in r.json(), r.text


# ── the code step keeps the hash ─────────────────────────────────────────────────────────────────────────────────

def _google(monkeypatch, claims: dict) -> None:
    from app import mfa as mfamod
    from app.routers import auth_google
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: True)
    monkeypatch.setattr(mfamod, "new_otp", lambda: "246810")
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)


def _mfa_on(email: str) -> None:
    with SessionLocal() as db:
        for u in db.execute(select(User).where(User.email == email)).scalars():
            u.mfa_enabled = True
        db.commit()


def test_the_session_keeps_the_challenges_hash_and_the_code_step_finishes_on_it(make_org, client, monkeypatch):
    """Google for an unlinked MFA account: the link waits for the code. The cookie holds neither the challenge the
    response carried nor any other copy of it; the code step, sent with no challenge, finishes and writes the link."""
    org = make_org(access="demo")
    _mfa_on(org["admin_email"])
    _google(monkeypatch, {"sub": "g-l33-hash", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    challenge = r.json()["challenge"]
    kept = _session(client)
    assert challenge not in json.dumps(kept), kept
    assert set(kept["sso_mfa"]) == {"email", "challenge_hash", "at"}
    done = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "246810"})
    assert done.status_code == 200, done.text
    with SessionLocal() as db:
        u = db.execute(select(User).where(User.email == org["admin_email"])).scalar_one()
        assert u.google_sub == "g-l33-hash" and u.mfa_challenge_hash is None


def test_without_the_session_a_code_with_no_challenge_signs_no_one_in(make_org, client, monkeypatch):
    """The session is the proof the first step happened: another browser with the right code and no challenge gets
    the 401 that says the challenge is missing, as before."""
    from app import mfa as mfamod
    org = make_org(access="demo")
    _mfa_on(org["admin_email"])
    _google(monkeypatch, {"sub": "g-l33-other", "email": org["admin_email"], "email_verified": True})
    assert client.post("/v1/auth/google", json={"credential": "tok"}).json()["mfa_required"]
    r = TestClient(app).post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "246810"})
    assert (r.status_code, r.json()["detail"]) == (401, mfamod.CHALLENGE_MISSING_DETAIL)


def test_a_code_step_older_than_its_code_is_not_read(make_org, client, monkeypatch):
    from app import mfa as mfamod
    org = make_org(access="demo")
    _mfa_on(org["admin_email"])
    _google(monkeypatch, {"sub": "g-l33-old", "email": org["admin_email"], "email_verified": True})
    assert client.post("/v1/auth/google", json={"credential": "tok"}).json()["mfa_required"]
    monkeypatch.setattr(mfamod, "TTL", timedelta(0))
    r = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "246810"})
    assert r.status_code == 401


def test_a_code_step_staged_before_the_deploy_still_finishes(make_org, client, monkeypatch):
    """A step in flight at the deploy holds the challenge itself (the old shape); it is hashed when read."""
    from app.routers import auth_human
    org = make_org(access="demo")
    _mfa_on(org["admin_email"])
    _google(monkeypatch, {"sub": "g-l33-old-shape", "email": org["admin_email"], "email_verified": True})
    challenge = client.post("/v1/auth/google", json={"credential": "tok"}).json()["challenge"]
    req = types.SimpleNamespace(session={auth_human.PENDING_CODE_STEP: {
        "email": org["admin_email"], "challenge": challenge, "at": _session(client)["sso_mfa"]["at"]}})
    from app import mfa as mfamod
    assert auth_human.pending_code_step_hash(req, org["admin_email"]) == mfamod.hash_code(challenge)
    assert auth_human.pending_code_step_hash(req, "someone@else.dev") is None
