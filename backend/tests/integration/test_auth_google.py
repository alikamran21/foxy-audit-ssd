"""Google sign-in / sign-up (SSO) — POST /v1/auth/google.

Unified login-or-provision: a verified Google identity logs into an existing
account (linked by google_sub or email) or provisions a fresh free-tier org. No
email OTP (Google is already a strong identity). Token verification is stubbed
here (like the email mocks) so no real Google network call is needed.
"""

from __future__ import annotations

import types

import pytest
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Organization, User


def _configure(monkeypatch, claims: dict):
    """Turn the feature on + stub Google token verification to return `claims`."""
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id",
                                                      trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token",
                        lambda credential, client_id: claims)


def test_unconfigured_returns_503(client, monkeypatch):
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id=""))
    r = client.post("/v1/auth/google", json={"credential": "x"})
    assert r.status_code == 503


def test_config_endpoint_exposes_client_id(client, monkeypatch):
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="abc.apps.googleusercontent.com"))
    r = client.get("/v1/auth/google/config")
    assert r.status_code == 200 and r.json()["client_id"] == "abc.apps.googleusercontent.com"


def test_new_user_provisions_org_and_logs_in(client, monkeypatch):
    _configure(monkeypatch, {"sub": "g-new-1", "email": "Founder@Startup.io",
                             "email_verified": True, "name": "Founder"})
    r = client.post("/v1/auth/google", json={"credential": "tok", "terms_accepted": True})
    assert r.status_code == 200
    body = r.json()
    assert body["email"] == "founder@startup.io" and body["role"] == "admin"
    assert client.cookies.get("session")                 # session established, no OTP
    db = SessionLocal()
    try:
        u = db.execute(select(User).where(User.email == "founder@startup.io")).scalar_one()
        assert u.google_sub == "g-new-1"
        org = db.get(Organization, u.org_id)
        assert org is not None and org.plan_tier == "free"
        assert org.monthly_log_quota == 500
        # pre-paddle P2: created locked, and no 7-day clock until staff approve.
        assert org.approval_status is None and org.trial_ends_at is None
    finally:
        db.close()


def test_existing_user_links_and_logs_in(make_org, client, monkeypatch,
                                         revealed_org_id):
    org = make_org(access="demo")
    _configure(monkeypatch, {"sub": "g-existing-1", "email": org["admin_email"],
                             "email_verified": True, "name": "Admin"})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 200
    # SSO drops org_id from its response like every other sign-in path (§7.1);
    # the reveal still proves it landed in the EXISTING org, not a new one.
    assert "org_id" not in r.json()
    assert revealed_org_id(client) == org["org_id"]
    db = SessionLocal()
    try:
        rows = db.execute(select(User).where(User.email == org["admin_email"])).scalars().all()
        assert len(rows) == 1                            # no duplicate provisioned
        assert rows[0].google_sub == "g-existing-1"      # linked
    finally:
        db.close()


def test_unverified_email_rejected(client, monkeypatch):
    _configure(monkeypatch, {"sub": "g-x", "email": "spoof@x.com", "email_verified": False})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 401


def test_580_a_missing_workspace_row_is_refused_as_at_the_other_doors(make_org, client, monkeypatch):
    """Code review of #580: the SSO callback now refuses a workspace whose row is gone, as the code step does; Google
    sign-in still skipped its deleted and suspended checks when the row was missing and went on toward a session."""
    from sqlalchemy import text

    from app.db import engine
    org = make_org(access="demo")
    with engine.begin() as conn:            # the row gone, as no foreign key allows: the triggers held off for it
        conn.execute(text("SET LOCAL session_replication_role = replica"))
        conn.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": org["org_id"]})
    _configure(monkeypatch, {"sub": "g-orphan", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 403 and r.json()["detail"] == "This workspace has been deleted", r.text
    assert client.get("/v1/auth/me").status_code == 401


@pytest.mark.parametrize("value", [1, 1.0, "1", "True"], ids=["one", "one-point-oh", "the-string-1", "True-string"])
def test_580_only_the_json_true_or_the_string_true_is_verified(client, monkeypatch, value):
    """#580 · `verified not in (True, "true")` let `1` and `1.0` through (`1 == True`), where SSO refused them. Both
    doors now ask `oidc.email_verified`, and the refusal provisions nothing."""
    _configure(monkeypatch, {"sub": f"g-{value!r}", "email": "loose@x.com", "email_verified": value})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 401, r.text
    db = SessionLocal()
    try:
        assert db.execute(select(User).where(User.email == "loose@x.com")).scalar_one_or_none() is None
    finally:
        db.close()


def test_invalid_token_rejected(client, monkeypatch):
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id"))

    def boom(credential, client_id):
        raise ValueError("bad signature")
    monkeypatch.setattr(auth_google, "_verify_google_token", boom)
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 401


# ── #502 · linking stays, safely: never over a different link, and MFA users give their code ──
# The owner, 2026-10-15: keep linking on a verified Google email; never replace a different Google link; a user with
# MFA on gives their code. No sign-in-first rule.

def _set_user(email: str, **fields) -> None:
    db = SessionLocal()
    try:
        u = db.execute(select(User).where(User.email == email)).scalar_one()
        for k, v in fields.items():
            setattr(u, k, v)
        db.commit()
    finally:
        db.close()


def _sub_of(email: str):
    db = SessionLocal()
    try:
        return db.execute(select(User.google_sub).where(User.email == email)).scalar_one()
    finally:
        db.close()


def _codes(monkeypatch, code: str = "123456") -> None:
    from app import mfa as mfamod
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: True)
    monkeypatch.setattr(mfamod, "new_otp", lambda: code)


def test_a_different_google_link_is_never_replaced(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _set_user(org["admin_email"], google_sub="g-original")
    _configure(monkeypatch, {"sub": "g-other", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 403
    assert "different Google account" in r.json()["detail"]
    assert _sub_of(org["admin_email"]) == "g-original"
    assert client.get("/v1/auth/me").status_code == 401


def test_an_mfa_user_gives_the_code_and_only_then_is_linked(make_org, client, monkeypatch):
    _codes(monkeypatch)
    org = make_org(access="demo")
    _set_user(org["admin_email"], mfa_enabled=True)
    _configure(monkeypatch, {"sub": "g-mfa-1", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mfa_required"] is True and body["email"] == org["admin_email"] and body["challenge"]
    assert client.get("/v1/auth/me").status_code == 401           # no session before the code
    assert _sub_of(org["admin_email"]) is None                     # and no link: a Google account that never
                                                                   # passes the code cannot take the slot
    r2 = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "123456",
                                           "challenge": body["challenge"]})
    assert r2.status_code == 200, r2.text
    assert client.get("/v1/auth/me").json()["email"] == org["admin_email"]
    assert _sub_of(org["admin_email"]) == "g-mfa-1"


def test_an_already_linked_mfa_user_gives_the_code_too(make_org, client, monkeypatch):
    _codes(monkeypatch)
    org = make_org(access="demo")
    _set_user(org["admin_email"], mfa_enabled=True, google_sub="g-linked")
    _configure(monkeypatch, {"sub": "g-linked", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    assert client.get("/v1/auth/me").status_code == 401


def test_a_pending_link_needs_the_code_that_came_with_it(make_org, client, monkeypatch):
    """The link rides with the Google step's own challenge: a password sign-in finished in the same browser
    afterwards makes a session, and links nothing."""
    _codes(monkeypatch)
    org = make_org(access="demo")
    _set_user(org["admin_email"], mfa_enabled=True)
    _configure(monkeypatch, {"sub": "g-pending", "email": org["admin_email"], "email_verified": True})
    assert client.post("/v1/auth/google", json={"credential": "tok"}).json()["mfa_required"] is True
    r = client.post("/v1/auth/login", json={"email": org["admin_email"], "password": org["admin_password"]})
    assert r.json()["mfa_required"] is True
    r2 = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": "123456",
                                           "challenge": r.json()["challenge"]})
    assert r2.status_code == 200, r2.text
    assert _sub_of(org["admin_email"]) is None
