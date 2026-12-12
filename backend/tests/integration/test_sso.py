"""P3 · §H — enterprise SSO (OIDC): admin config, domain discovery, and the
callback (with the IdP HTTP round-trip mocked). SSO is inert until configured."""
from __future__ import annotations

import time
import uuid
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app import oidc, urlsafety
from app.db import SessionLocal
from app.main import app
from app.models import SsoConnection, User


_CONN = {"email_domain": "acme.com", "issuer": "https://idp.acme.com",
         "client_id": "cid-123", "client_secret": "shh-secret", "active": True}


def _configure(login, org, **over):
    c = login(org["admin_email"], org["admin_password"])
    r = c.put("/v1/auth/sso/connection", json={**_CONN, **over})
    assert r.status_code == 200, r.text
    return c


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """#367: the issuer and the endpoints its discovery document names are
    destination-checked at write time and at each fetch, and a name that does
    not resolve is refused. `idp.acme.com` is not ours to resolve, so resolution
    is pinned to a public address here; the check itself is exercised in
    test_ssrf_outbound.py."""
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])


# ── admin config ──────────────────────────────────────────────────────────────

def test_config_crud_masks_secret(make_org, login):
    org = make_org()
    c = _configure(login, org)
    got = c.get("/v1/auth/sso/connection").json()
    assert got["configured"] and got["issuer"] == "https://idp.acme.com"
    assert got["has_secret"] is True and "client_secret" not in got
    assert c.delete("/v1/auth/sso/connection").status_code == 200
    assert c.get("/v1/auth/sso/connection").json()["configured"] is False


def test_config_validation(make_org, login):
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    assert c.put("/v1/auth/sso/connection", json={**_CONN, "email_domain": "not a domain"}).status_code == 422
    assert c.put("/v1/auth/sso/connection", json={**_CONN, "issuer": "http://insecure"}).status_code == 422


def test_config_admin_only(make_org, add_user, login):
    org = make_org()
    add_user(org["org_id"], "m@corp.com", "memberpass1", role="member")
    c = login("m@corp.com", "memberpass1")
    assert c.put("/v1/auth/sso/connection", json=_CONN).status_code == 403


def test_domain_cannot_be_hijacked(make_org, login):
    a, b = make_org(), make_org()
    _configure(login, a)                                  # org A claims acme.com
    cb = login(b["admin_email"], b["admin_password"])
    assert cb.put("/v1/auth/sso/connection", json=_CONN).status_code == 409


# ── discovery ─────────────────────────────────────────────────────────────────

def test_discover_no_sso_for_unknown_domain(client):
    assert client.post("/v1/auth/sso/discover", json={"email": "x@nowhere.com"}).json()["sso"] is False


def test_discover_returns_authorize_url(make_org, login, client, monkeypatch):
    org = make_org()
    _configure(login, org)
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize",
        "token_endpoint": "https://idp.acme.com/token"})
    d = client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"}).json()
    assert d["sso"] is True
    q = parse_qs(urlparse(d["authorize_url"]).query)
    assert q["client_id"] == ["cid-123"] and q["response_type"] == ["code"] and q["state"]


# ── callback ──────────────────────────────────────────────────────────────────

def _drive_discover(client, monkeypatch, email="alice@acme.com"):
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize",
        "token_endpoint": "https://idp.acme.com/token"})
    d = client.post("/v1/auth/sso/discover", json={"email": email}).json()
    return parse_qs(urlparse(d["authorize_url"]).query)["state"][0]


def _refused(client, r) -> tuple:
    """L27 · #614 · a refused callback, as the person meets it: a 303 back to the sign-in (`?sso=error`), which reads
    the refusal once from `/v1/auth/sso/pending`, its status and its sentence (D2; it showed raw JSON before)."""
    assert r.status_code == 303, (r.status_code, r.text)
    assert "sso=error" in r.headers["location"], r.headers["location"]
    p = client.get("/v1/auth/sso/pending")
    return p.status_code, p.json()["detail"]


def test_callback_provisions_and_logs_in(make_org, login, client, monkeypatch):
    org = make_org()
    _configure(login, org)
    state = _drive_discover(client, monkeypatch)
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "decode_id_token",
                        lambda t: {"email": "alice@acme.com", "email_verified": True})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    r = client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    assert r.status_code == 303
    # the SSO user now exists in the SSO org as a member, and the session works
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == "alice@acme.com", User.org_id == org["org_id"]).one()
        assert u.role == "member"
    finally:
        db.close()
    assert client.get("/v1/auth/me").json()["email"] == "alice@acme.com"


def test_callback_rejects_bad_state(make_org, login, client, monkeypatch):
    org = make_org()
    _configure(login, org)
    _drive_discover(client, monkeypatch)
    r = client.get("/v1/auth/sso/callback?code=abc&state=WRONG", follow_redirects=False)
    assert _refused(client, r)[0] == 400


def test_callback_rejects_domain_mismatch(make_org, login, client, monkeypatch):
    org = make_org()
    _configure(login, org)
    state = _drive_discover(client, monkeypatch)
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "decode_id_token", lambda t: {"email": "eve@evil.com", "email_verified": True})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    r = client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    assert _refused(client, r) == (401, "SSO email domain mismatch")


# ── #501 · a verified email, and the code step for a user with MFA on ────────

def _callback(client, monkeypatch, claims: dict):
    """Discover, then come back from the IdP with these claims (the exchange stubbed, as above)."""
    state = _drive_discover(client, monkeypatch, email=claims["email"])
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "decode_id_token", lambda t: claims)
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    return client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)


def _mfa_on(email: str) -> None:
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == email).one()
        u.mfa_enabled = True
        db.commit()
    finally:
        db.close()


def _codes(monkeypatch, code: str = "123456") -> dict:
    from app import mfa as mfamod
    sent: dict = {}
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: (sent.update(kw), True)[1])
    monkeypatch.setattr(mfamod, "new_otp", lambda: code)
    return sent


@pytest.mark.parametrize("claims", [
    {"email": "alice@acme.com"},
    {"email": "alice@acme.com", "email_verified": False},
    {"email": "alice@acme.com", "email_verified": "false"},
    {"email": "alice@acme.com", "email_verified": 1},
], ids=["absent", "false", "the-string-false", "one"])
def test_callback_refuses_an_email_the_idp_has_not_verified(make_org, login, client, monkeypatch, claims):
    """At an IdP that lets a user set an unverified address on the org's domain, that user became any member or
    admin of the org. Only `email_verified: true` signs in, and the refusal makes no account and no session."""
    org = make_org(access="demo")
    _configure(login, org)
    r = _callback(client, monkeypatch, claims)
    status, detail = _refused(client, r)
    assert status == 401 and "verified" in detail
    assert client.get("/v1/auth/me").status_code == 401
    db = SessionLocal()
    try:
        assert db.query(User).filter(User.email == "alice@acme.com").count() == 0
    finally:
        db.close()


def test_callback_takes_the_string_true_as_google_does(make_org, add_user, login, client, monkeypatch):
    """Rework 1, item 3: the JSON `true` or the string "true" (some IdPs send a string), the rule `auth_google.py`
    already applies; anything else, a missing claim included, is refused (above)."""
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "dana@acme.com", "danapass123", role="member")
    r = _callback(client, monkeypatch, {"email": "dana@acme.com", "email_verified": "true"})
    assert r.status_code == 303, r.text
    assert client.get("/v1/auth/me").json()["email"] == "dana@acme.com"


def test_580_a_missing_workspace_row_is_refused_first_and_provisions_no_one(make_org, login, client, monkeypatch):
    """#580 · the callback refused a deleted or suspended workspace only when its row was there; with the row gone it
    went on to provision a member and failed on the users foreign key (a 500). It now answers as the code step does
    (`auth_human.mfa_verify`): 403 "This workspace has been deleted", before any account, code or session."""
    from sqlalchemy import text

    from app.db import engine
    sent = _codes(monkeypatch)
    org = make_org(access="demo")
    _configure(login, org)
    with engine.begin() as conn:            # the row gone, as no foreign key allows: the triggers held off for it
        conn.execute(text("SET LOCAL session_replication_role = replica"))
        conn.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": org["org_id"]})
    sent.clear()
    r = _callback(client, monkeypatch, {"email": "alice@acme.com", "email_verified": True})
    assert _refused(client, r) == (403, "This workspace has been deleted")
    assert not sent, "a code went out for a workspace that is not there"
    assert client.get("/v1/auth/me").status_code == 401
    db = SessionLocal()
    try:
        assert db.query(User).filter(User.email == "alice@acme.com").count() == 0
    finally:
        db.close()


@pytest.mark.parametrize("mfa", [True, False], ids=["mfa-on", "mfa-off"])
def test_the_callback_refuses_a_suspended_workspace_before_any_code_or_session(
        make_org, add_user, login, client, monkeypatch, mfa):
    """Rework 1, item 4: the password, Google and code steps refuse a suspended workspace; the SSO callback issued
    a code (MFA on) or a session (MFA off) for one."""
    from app.models import Organization
    sent = _codes(monkeypatch)
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "bob@acme.com", "bobpass1234", role="admin")
    if mfa:
        _mfa_on("bob@acme.com")
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(org["org_id"])).suspended = True
        db.commit()
    finally:
        db.close()
    sent.clear()                    # the admin's step-up code from `_configure` is not the sign-in's
    r = _callback(client, monkeypatch, {"email": "bob@acme.com", "email_verified": True})
    assert _refused(client, r) == (403, "This workspace is suspended")
    assert not sent, "a code went out for a suspended workspace"
    p = client.get("/v1/auth/sso/pending")              # no code step: the refusal, read again (L27)
    assert (p.status_code, p.json()["detail"]) == (403, "This workspace is suspended"), p.text
    assert client.get("/v1/auth/me").status_code == 401


def test_an_mfa_user_finishes_sso_with_the_emailed_code(make_org, add_user, login, client, monkeypatch):
    """The owner, 2026-10-15: a user who turned on Foxy MFA is asked for the code at SSO sign-in too. The callback
    is a redirect, so the challenge waits in the signed session cookie, never in the URL; the dashboard reads it
    once from `GET /v1/auth/sso/pending` and finishes through the same `POST /v1/auth/mfa` as a password sign-in."""
    sent = _codes(monkeypatch)
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "bob@acme.com", "bobpass1234", role="admin")
    _mfa_on("bob@acme.com")

    r = _callback(client, monkeypatch, {"email": "bob@acme.com", "email_verified": True})
    assert r.status_code == 303
    location = r.headers["location"]
    assert "sso=code" in location
    assert sent and "bob@acme.com" in str(sent.get("to"))
    assert client.get("/v1/auth/me").status_code == 401          # no session before the code

    p = client.get("/v1/auth/sso/pending")
    assert p.status_code == 200, p.text
    pending = p.json()
    assert pending["mfa_required"] is True and pending["email"] == "bob@acme.com"
    # L33 · #618 · no challenge leaves the server after the callback: the session keeps its hash, the code step reads it
    assert "challenge" not in pending and "challenge" not in location
    # a read changes nothing (code-review): a reload, or a navigation from another site, does not spend it
    assert client.get("/v1/auth/sso/pending").json() == pending

    r2 = client.post("/v1/auth/mfa", json={"email": "bob@acme.com", "code": "123456"})

    assert r2.status_code == 200, r2.text
    assert client.get("/v1/auth/me").json()["email"] == "bob@acme.com"
    # the session the code made ends it
    assert client.get("/v1/auth/sso/pending").status_code == 404


def test_the_pending_code_step_belongs_to_the_browser_that_came_back(make_org, add_user, login, client,
                                                                      monkeypatch):
    _codes(monkeypatch)
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "bob@acme.com", "bobpass1234", role="admin")
    _mfa_on("bob@acme.com")
    assert _callback(client, monkeypatch, {"email": "bob@acme.com", "email_verified": True}).status_code == 303
    assert TestClient(app).get("/v1/auth/sso/pending").status_code == 404


def test_a_pending_code_step_older_than_its_code_is_over(make_org, add_user, login, client, monkeypatch):
    from datetime import timedelta
    from app import mfa as mfamod
    _codes(monkeypatch)
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "bob@acme.com", "bobpass1234", role="admin")
    _mfa_on("bob@acme.com")
    assert _callback(client, monkeypatch, {"email": "bob@acme.com", "email_verified": True}).status_code == 303
    monkeypatch.setattr(mfamod, "TTL", timedelta(0))
    r = client.get("/v1/auth/sso/pending")
    assert r.status_code == 404 and r.json()["detail"] == mfamod.CHALLENGE_WRONG_DETAIL


def test_a_user_without_mfa_still_signs_straight_in(make_org, add_user, login, client, monkeypatch):
    org = make_org(access="demo")
    _configure(login, org)
    add_user(org["org_id"], "carol@acme.com", "carolpass12", role="admin")
    r = _callback(client, monkeypatch, {"email": "carol@acme.com", "email_verified": True})
    assert r.status_code == 303 and "sso=code" not in r.headers["location"]
    assert client.get("/v1/auth/me").json()["email"] == "carol@acme.com"


# ── #505 · pointing the workspace at another identity provider needs step-up ─

def test_saving_the_sso_connection_needs_step_up(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    r = c.put("/v1/auth/sso/connection", json=_CONN)
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    db = SessionLocal()
    try:
        assert db.query(SsoConnection).count() == 0
    finally:
        db.close()


def test_removing_the_sso_connection_needs_step_up(make_org, login):
    org = make_org(access="demo")
    _configure(login, org)
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    r = c.delete("/v1/auth/sso/connection")
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    db = SessionLocal()
    try:
        assert db.query(SsoConnection).count() == 1
    finally:
        db.close()


# ── claim validation unit ─────────────────────────────────────────────────────

def test_valid_claims_checks_iss_aud_exp_nonce():
    base = {"iss": "https://idp.acme.com", "aud": "cid-123",
            "exp": int(time.time()) + 300, "nonce": "n1"}
    ok = dict(base)
    assert oidc.valid_claims(ok, issuer="https://idp.acme.com", client_id="cid-123", nonce="n1")
    assert not oidc.valid_claims({**base, "aud": "other"}, issuer="https://idp.acme.com", client_id="cid-123", nonce="n1")
    assert not oidc.valid_claims({**base, "nonce": "bad"}, issuer="https://idp.acme.com", client_id="cid-123", nonce="n1")
    assert not oidc.valid_claims({**base, "exp": int(time.time()) - 3600}, issuer="https://idp.acme.com", client_id="cid-123", nonce="n1")


def test_blank_secret_keeps_existing_or_422_when_new(make_org, login):
    org = make_org()
    c = _configure(login, org)
    r = c.put("/v1/auth/sso/connection", json={**_CONN, "client_secret": "", "active": False})
    assert r.status_code == 200 and r.json()["active"] is False and r.json()["has_secret"] is True
    org2 = make_org()
    c2 = login(org2["admin_email"], org2["admin_password"])
    assert c2.put("/v1/auth/sso/connection",
                  json={**_CONN, "email_domain": "brandnew.com", "client_secret": ""}).status_code == 422
