"""L27 · #614 · Google with MFA on keeps its code step when it starts on the homepage, not the sign-in.

The sale site's homepage signs in with Google too (`foxy-sale-page/index.html`, `onCred`). With MFA on, the answer is
`mfa_required` and a challenge only that response carries, so the homepage, which has no code step of its own, went
to the dashboard with no session, and the gate sent it to the sign-in, where the code that had been emailed could not
be used. MAIN's D5 (a): the Google step leaves its code step in the signed session as company SSO does (#501), and the
homepage sends the person to `/login?sso=code`, which reads it from `/v1/auth/sso/pending` and finishes it.
"""
from __future__ import annotations

import types

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User


def _google(monkeypatch, claims: dict) -> list:
    from app import mfa as mfamod
    from app.routers import auth_google
    sent: list = []
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: (sent.append(kw), True)[1])
    monkeypatch.setattr(mfamod, "new_otp", lambda: "246810")
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)
    return sent


def _mfa_on(email: str) -> None:
    db = SessionLocal()
    try:
        for u in db.execute(select(User).where(User.email == email)).scalars():
            u.mfa_enabled = True
        db.commit()
    finally:
        db.close()


def test_the_google_code_step_waits_in_the_session_for_the_sign_in(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _mfa_on(org["admin_email"])
    sent = _google(monkeypatch, {"sub": "g-l27-cs", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 200 and r.json()["mfa_required"], r.text
    assert len(sent) == 1
    p = client.get("/v1/auth/sso/pending")
    assert p.status_code == 200, p.text
    # L33 · #618 · the session keeps the challenge's hash only, so the sign-in gets none and sends none
    assert p.json() == {"mfa_required": True, "email": org["admin_email"]}
    done = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "246810"})

    assert done.status_code == 200, done.text
    assert client.get("/v1/auth/me").status_code == 200
    assert client.get("/v1/auth/sso/pending").status_code == 404, "the code step outlived its session"


def test_google_without_mfa_leaves_no_code_step(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _google(monkeypatch, {"sub": "g-l27-cs2", "email": org["admin_email"], "email_verified": True})
    assert client.post("/v1/auth/google", json={"credential": "tok"}).status_code == 200
    assert client.get("/v1/auth/sso/pending").status_code == 404


def test_the_code_step_keeps_its_session_key():
    """L27 rework 1 · the code step moved to `auth_human` under a neutral name; its session key keeps the value the SSO
    callback has always written, so a code step in flight across the deploy still finishes."""
    from app.routers import auth_human
    assert auth_human.PENDING_CODE_STEP == "sso_mfa"
