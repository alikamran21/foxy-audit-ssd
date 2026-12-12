"""L33 · D3 (the owner, 2026-10-28; #580) · a signed-in person unlinks their own Google sign-in.

`POST /v1/auth/google/unlink`, asked as Settings asks for 2FA's off: the emailed step-up and the account's password.
Refused when it would leave no way in: nothing on the row says whether a password was ever set (a Google sign-up
stores a random placeholder), so the password is checked, and a person who never set one is told to set one first.
After it, linking a new Google account works as a first link does; another person's link is untouched; the
account's activity records it; `/v1/auth/me` says whether a link exists, as a boolean.
"""
from __future__ import annotations

import types

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.db import SessionLocal
from app.main import app
from app.models import User
from app.routers.auth_google import UNLINK_NEEDS_PASSWORD, UNLINK_NOT_LINKED


def _link(email: str, sub: str) -> None:
    with SessionLocal() as db:
        db.execute(text("UPDATE users SET google_sub = :s WHERE email = :e"), {"s": sub, "e": email})
        db.commit()


def _sub(email: str):
    with SessionLocal() as db:
        return db.execute(select(User.google_sub).where(User.email == email)).scalar_one()


def _google(monkeypatch, claims: dict) -> None:
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)


def test_unlink_clears_the_link_says_so_on_me_and_records_it(make_org, login):
    org = make_org(access="demo")
    _link(org["admin_email"], "g-l33-a")
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/auth/me").json()["google_linked"] is True
    r = c.post("/v1/auth/google/unlink", json={"password": org["admin_password"]})
    assert (r.status_code, r.json()) == (200, {"status": "google_unlinked"}), r.text
    assert _sub(org["admin_email"]) is None
    assert c.get("/v1/auth/me").json()["google_linked"] is False
    actions = [a["action"] for a in c.get("/v1/account/audit").json()]
    assert "google.unlink" in actions, actions


def test_a_password_that_is_not_the_accounts_is_refused_and_says_how_to_set_one(make_org, login):
    """The same answer for a wrong password and for one never set: either way no known password would remain."""
    org = make_org(access="demo")
    _link(org["admin_email"], "g-l33-b")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/auth/google/unlink", json={"password": "not-the-password"})
    assert (r.status_code, r.json()["detail"]) == (403, UNLINK_NEEDS_PASSWORD)
    assert "Don't know your current password?" in UNLINK_NEEDS_PASSWORD
    assert _sub(org["admin_email"]) == "g-l33-b"


def test_a_google_sign_up_with_no_password_cannot_unlink_its_only_way_in(client, monkeypatch, step_up_user):
    """A workspace made by Google sign-up holds a random placeholder hash nobody knows: no password it can give
    matches, so the link stays."""
    _google(monkeypatch, {"sub": "g-l33-signup", "email": "newcomer@l33.dev", "email_verified": True,
                          "name": "Newcomer"})
    assert client.post("/v1/auth/google", json={"credential": "tok", "terms_accepted": True}).status_code == 200
    csrf = client.cookies.get("foxy_csrf")
    if csrf:
        client.headers.update({"X-CSRF-Token": csrf})
    step_up_user(client)
    assert client.get("/v1/auth/me").json()["google_linked"] is True
    r = client.post("/v1/auth/google/unlink", json={"password": ""})
    assert (r.status_code, r.json()["detail"]) == (403, UNLINK_NEEDS_PASSWORD)
    assert _sub("newcomer@l33.dev") == "g-l33-signup"


def test_nothing_linked_and_no_step_up_are_refused(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/auth/google/unlink", json={"password": org["admin_password"]})
    assert (r.status_code, r.json()["detail"]) == (409, UNLINK_NOT_LINKED)
    _link(org["admin_email"], "g-l33-c")
    bare = login(org["admin_email"], org["admin_password"], with_step_up=False)
    r = bare.post("/v1/auth/google/unlink", json={"password": org["admin_password"]})
    assert (r.status_code, r.json()["detail"]) == (403, "step_up_required")
    assert _sub(org["admin_email"]) == "g-l33-c"


def test_after_unlinking_a_new_google_account_links_as_a_first_link_does(make_org, login, monkeypatch):
    org = make_org(access="demo")
    _link(org["admin_email"], "g-l33-old")
    c = login(org["admin_email"], org["admin_password"])
    assert c.post("/v1/auth/google/unlink", json={"password": org["admin_password"]}).status_code == 200
    _google(monkeypatch, {"sub": "g-l33-new", "email": org["admin_email"], "email_verified": True})
    r = TestClient(app).post("/v1/auth/google", json={"credential": "tok"})
    assert r.status_code == 200, r.text
    assert _sub(org["admin_email"]) == "g-l33-new"


def test_another_persons_link_is_untouched(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "colleague@l33.dev", "colleaguepass1", role="member")
    _link(org["admin_email"], "g-l33-mine")
    _link("colleague@l33.dev", "g-l33-theirs")
    c = login(org["admin_email"], org["admin_password"])
    assert c.post("/v1/auth/google/unlink", json={"password": org["admin_password"]}).status_code == 200
    assert _sub(org["admin_email"]) is None and _sub("colleague@l33.dev") == "g-l33-theirs"
