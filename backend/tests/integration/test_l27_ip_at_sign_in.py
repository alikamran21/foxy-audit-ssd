"""L27 · #614 · the workspace's IP allow-list is applied at sign-in, not only on the reads after it.

Before L27 the allow-list lived only in `auth.require_user` and `resolve_org`'s cookie path, so a member signing in
from an address the workspace refuses got a session, and then a 403 on every read. MAIN's call (D1 (a), 2026-10-27):
every door that makes a customer session (the password, its emailed code, Google, company SSO, the desktop handoff)
refuses it after the credential is checked, in the words the 403 already uses, and makes nothing: no session, no
email, no spent token, no Google link and no new member. The password step treats a refusing workspace as it treats a
held one: the same address in another workspace that allows it still signs in. `_establish_session` asks again, so no
door can make a session from a refused address.

L27 rework 1 · D1 (b) (MAIN, on the review of `7f8c4fb2`): a sign-in refused by the allow-list after the credential
passed writes one failed sign-in row for the member, from that address (the row a wrong password writes): before L27
it was recorded as a success, and with no row the trace of a password used from a blocked address was gone. A held
workspace still writes none.

Driven through the public endpoints, the address given as `X-Forwarded-For`, which uvicorn's proxy rule resolves
for the trusted test peer (edge_helpers.py, L46 · #485) and `ip_allow.client_ip` reads, as test_ip_allowlist.py
does. Brevo, Google's token check and the IdP round trip are stubbed.
"""
from __future__ import annotations

import types
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text
from starlette.requests import Request

from app import oidc, urlsafety
from app.db import SessionLocal
from app.main import app
from app.models import AuthHandoffToken, LoginEvent, User, UserSession
from fastapi.testclient import TestClient

REFUSED = "Access from this IP is not allowed"
IN, OUT = "9.9.9.9", "1.2.3.4"          # the allow-list holds IN; OUT is any other address
AT_IN, AT_OUT = {"X-Forwarded-For": IN}, {"X-Forwarded-For": OUT}


def _allow_only(org_id: str, raw: str = IN) -> None:
    db = SessionLocal()
    try:
        db.execute(text("UPDATE organizations SET ip_allowlist = :v WHERE id = cast(:o as uuid)"),
                   {"v": raw, "o": org_id})
        db.commit()
    finally:
        db.close()


def _user(email: str, org_id: str | None = None) -> User | None:
    db = SessionLocal()
    try:
        q = select(User).where(User.email == email)
        if org_id:
            q = q.where(User.org_id == uuid.UUID(org_id))
        return db.execute(q).scalars().first()
    finally:
        db.close()


def _set(email: str, **cols) -> None:
    db = SessionLocal()
    try:
        for u in db.execute(select(User).where(User.email == email)).scalars():
            for k, v in cols.items():
                setattr(u, k, v)
        db.commit()
    finally:
        db.close()


def _sessions(email: str) -> list[UserSession]:
    db = SessionLocal()
    try:
        return list(db.execute(select(UserSession).join(User, User.id == UserSession.user_id)
                               .where(User.email == email)).scalars())
    finally:
        db.close()


def _mail(monkeypatch, code: str = "246810") -> list:
    from app import mfa as mfamod
    sent: list = []
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: (sent.append(kw), True)[1])
    monkeypatch.setattr(mfamod, "new_otp", lambda: code)
    return sent


def _refused(r) -> None:
    assert r.status_code == 403, (r.status_code, r.text)
    assert r.json()["detail"] == REFUSED, r.text


def _rows(email: str) -> list[tuple]:
    """(success, user_id, org_id) of every sign-in row for `email`."""
    db = SessionLocal()
    try:
        return [(e.success, e.user_id, e.org_id) for e in
                db.execute(select(LoginEvent).where(LoginEvent.email == email)).scalars()]
    finally:
        db.close()


def _no_session(client, email: str) -> None:
    """Nothing minted, and (rework 1, D1 (b)) one failed sign-in row for the member, from the refused address."""
    assert _sessions(email) == [], "a refused sign-in made a session row"
    assert client.get("/v1/auth/me", headers=AT_IN).status_code == 401, "a refused sign-in left a live cookie"
    u = _user(email)
    rows = _rows(email)
    if u is not None:
        assert rows == [(False, u.id, u.org_id)], f"not one failed row for the member: {rows}"
    else:                                   # an SSO member not made: the row names the workspace, no user
        assert len(rows) == 1 and rows[0][:2] == (False, None) and rows[0][2] is not None, rows


# ── the password step ─────────────────────────────────────────────────────────

def test_a_password_from_a_refused_address_makes_no_session(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    sent = _mail(monkeypatch)
    _refused(client.post("/v1/auth/login", headers=AT_OUT,
                         json={"email": org["admin_email"], "password": org["admin_password"]}))
    _no_session(client, org["admin_email"])
    assert sent == []


def test_a_password_from_an_allowed_address_still_signs_in(make_org, client):
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    r = client.post("/v1/auth/login", headers=AT_IN,
                    json={"email": org["admin_email"], "password": org["admin_password"]})
    assert r.status_code == 200, r.text
    assert client.get("/v1/auth/me", headers=AT_IN).status_code == 200
    assert len(_sessions(org["admin_email"])) == 1, "the session reader sees no rows: every no-session check is blind"


def test_a_wrong_password_from_a_refused_address_is_still_a_wrong_password(make_org, client):
    """After the credential: a refused address learns nothing about the workspace from a wrong password."""
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    r = client.post("/v1/auth/login", headers=AT_OUT, json={"email": org["admin_email"], "password": "not-it-1"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


def test_mfa_on_a_refused_address_is_sent_no_code(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    _set(org["admin_email"], mfa_enabled=True)
    sent = _mail(monkeypatch)
    _refused(client.post("/v1/auth/login", headers=AT_OUT,
                         json={"email": org["admin_email"], "password": org["admin_password"]}))
    assert sent == [], "a code was emailed to a sign-in the workspace refuses"
    u = _user(org["admin_email"])
    assert u.mfa_code_hash is None and u.mfa_challenge_hash is None
    _no_session(client, org["admin_email"])


@pytest.mark.parametrize("refusing_first", [True, False], ids=["refusing-first", "allowing-first"])
def test_the_same_email_signs_into_the_workspace_that_allows_it(make_org, add_user, client, refusing_first):
    """A refusing workspace never shadows an allowing one on the same address and password, whichever comes first."""
    a, b = make_org(access="demo"), make_org(access="demo")
    email, pw = "shared@corp.dev", "sharedpass123"
    first, second = (a, b) if refusing_first else (b, a)
    add_user(first["org_id"], email, pw, role="admin")
    add_user(second["org_id"], email, pw, role="admin")
    _allow_only(a["org_id"])                       # `a` refuses OUT; `b` has no list
    r = client.post("/v1/auth/login", headers=AT_OUT, json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    rows = _sessions(email)
    assert [str(s.org_id) for s in rows] == [b["org_id"]], "the session is not the allowing workspace's"
    # rework 2 · the person signed into `b`, so `a` gains no failed row, whichever account the loop read first
    got = sorted((ok, str(org)) for ok, _uid, org in _rows(email))
    assert got == [(True, b["org_id"])], got


def test_with_nothing_signing_in_the_refusing_workspace_gets_its_row(make_org, add_user, client):
    """Rework 2 · the refusing workspace's row is written when no workspace signs the person in: here `b` has another
    password, so the 403 is `a`'s refusal and `a` has one failed row."""
    a, b = make_org(access="demo"), make_org(access="demo")
    email = "shared2@corp.dev"
    add_user(a["org_id"], email, "sharedpass123", role="admin")
    add_user(b["org_id"], email, "anotherpass456", role="admin")
    _allow_only(a["org_id"])
    _refused(client.post("/v1/auth/login", headers=AT_OUT, json={"email": email, "password": "sharedpass123"}))
    assert [(ok, str(org)) for ok, _uid, org in _rows(email)] == [(False, a["org_id"])]


def test_a_held_workspace_still_writes_no_row(make_org, client):
    """Only the allow-list's refusal is recorded (D1 (b)); a suspended workspace answers as it did, with no row."""
    org = make_org(access="demo")
    db = SessionLocal()
    try:
        db.execute(text("UPDATE organizations SET suspended = true WHERE id = cast(:o as uuid)"), {"o": org["org_id"]})
        db.commit()
    finally:
        db.close()
    r = client.post("/v1/auth/login", headers=AT_OUT,
                    json={"email": org["admin_email"], "password": org["admin_password"]})
    assert (r.status_code, r.json()["detail"]) == (403, "This workspace is suspended"), r.text
    assert _rows(org["admin_email"]) == []


# ── the emailed code step ─────────────────────────────────────────────────────

def test_a_refused_code_step_does_not_spend_the_right_code(make_org, client, monkeypatch):
    """Rework 2 · the refusal's row is written after the code step's own pending changes are rolled back: a right code
    from a refused address leaves the code live and its failed count as it was, so the same code from an allowed
    address still signs in."""
    org = make_org(access="demo")
    _set(org["admin_email"], mfa_enabled=True)
    _mail(monkeypatch, "112233")
    r = client.post("/v1/auth/login", headers=AT_IN,
                    json={"email": org["admin_email"], "password": org["admin_password"]})
    challenge = r.json()["challenge"]
    _allow_only(org["org_id"], f"{IN}, 5.6.7.8")
    body = {"email": org["admin_email"], "code": "112233", "challenge": challenge}
    _refused(client.post("/v1/auth/mfa", headers=AT_OUT, json=body))
    u = _user(org["admin_email"])
    assert u.mfa_code_hash is not None and (u.mfa_failed_codes or 0) == 0, "the refusal spent the code"
    assert client.post("/v1/auth/mfa", headers=AT_IN, json=body).status_code == 200
    assert client.get("/v1/auth/me", headers=AT_IN).status_code == 200


def test_the_code_step_from_a_refused_address_makes_no_session(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _set(org["admin_email"], mfa_enabled=True)
    sent = _mail(monkeypatch, "112233")
    r = client.post("/v1/auth/login", headers=AT_IN,
                    json={"email": org["admin_email"], "password": org["admin_password"]})
    assert r.status_code == 200 and r.json()["mfa_required"], r.text
    challenge = r.json()["challenge"]
    _allow_only(org["org_id"])                     # the list arrives between the two steps
    _refused(client.post("/v1/auth/mfa", headers=AT_OUT,
                         json={"email": org["admin_email"], "code": "112233", "challenge": challenge}))
    assert len(sent) == 1
    _no_session(client, org["admin_email"])


# ── Google ────────────────────────────────────────────────────────────────────

def _google(monkeypatch, claims: dict) -> None:
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)


@pytest.mark.parametrize("mfa", [False, True], ids=["mfa-off", "mfa-on"])
def test_google_from_a_refused_address_writes_no_link_and_sends_no_code(make_org, client, monkeypatch, mfa):
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    _set(org["admin_email"], mfa_enabled=mfa)
    sent = _mail(monkeypatch)
    _google(monkeypatch, {"sub": "g-l27-1", "email": org["admin_email"], "email_verified": True})
    _refused(client.post("/v1/auth/google", headers=AT_OUT, json={"credential": "tok"}))
    assert _user(org["admin_email"]).google_sub is None, "a refused Google sign-in linked the account"
    assert sent == []
    _no_session(client, org["admin_email"])


def test_the_code_step_from_a_refused_address_writes_no_pending_google_link(make_org, client, monkeypatch):
    """Google with MFA on waits for the code to write its link (#502). The code step refused from an address the
    workspace refuses writes nothing: the link that waited is not written before the session is refused."""
    org = make_org(access="demo")
    _set(org["admin_email"], mfa_enabled=True)
    _mail(monkeypatch, "112233")
    _google(monkeypatch, {"sub": "g-l27-3", "email": org["admin_email"], "email_verified": True})
    r = client.post("/v1/auth/google", headers=AT_IN, json={"credential": "tok"})
    assert r.status_code == 200 and r.json()["mfa_required"], r.text
    _allow_only(org["org_id"])
    _refused(client.post("/v1/auth/mfa", headers=AT_OUT, json={
        "email": org["admin_email"], "code": "112233", "challenge": r.json()["challenge"]}))
    assert _user(org["admin_email"]).google_sub is None, "a refused code step wrote the Google link that waited"
    _no_session(client, org["admin_email"])


def test_google_from_an_allowed_address_still_signs_in(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    _google(monkeypatch, {"sub": "g-l27-2", "email": org["admin_email"], "email_verified": True})
    assert client.post("/v1/auth/google", headers=AT_IN, json={"credential": "tok"}).status_code == 200
    assert _user(org["admin_email"]).google_sub == "g-l27-2"
    assert client.get("/v1/auth/me", headers=AT_IN).status_code == 200


# ── company SSO ───────────────────────────────────────────────────────────────

_CONN = {"email_domain": "acme.com", "issuer": "https://idp.acme.com",
         "client_id": "cid-123", "client_secret": "shh-secret", "active": True}


@pytest.fixture
def sso(monkeypatch, login):
    """Company SSO configured for `org` on acme.com; `back(client, email, headers)` comes back from the IdP."""
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize", "token_endpoint": "https://idp.acme.com/token"})
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)

    def configure(org):
        c = login(org["admin_email"], org["admin_password"])
        assert c.put("/v1/auth/sso/connection", json=_CONN).status_code == 200

    def back(client, email, headers):
        d = client.post("/v1/auth/sso/discover", json={"email": email}).json()
        state = parse_qs(urlparse(d["authorize_url"]).query)["state"][0]
        monkeypatch.setattr(oidc, "decode_id_token", lambda t: {"email": email, "email_verified": True})
        return client.get(f"/v1/auth/sso/callback?code=abc&state={state}", headers=headers, follow_redirects=False)

    return types.SimpleNamespace(configure=configure, back=back)


def _sso_refused(client, r) -> None:
    """An SSO refusal, as the person meets it (item 2): back to the sign-in, which reads the refusal once."""
    assert r.status_code == 303 and "sso=error" in r.headers["location"], (r.status_code, r.text)
    _refused(client.get("/v1/auth/sso/pending"))


def test_sso_from_a_refused_address_creates_no_member(make_org, client, sso):
    org = make_org(access="demo")
    sso.configure(org)
    _allow_only(org["org_id"])
    _sso_refused(client, sso.back(client, "newbie@acme.com", AT_OUT))
    assert _user("newbie@acme.com") is None, "a refused SSO sign-in provisioned a member"
    _no_session(client, "newbie@acme.com")


def test_sso_with_mfa_from_a_refused_address_sends_no_code(make_org, add_user, client, sso, monkeypatch):
    org = make_org(access="demo")
    sso.configure(org)
    add_user(org["org_id"], "dana@acme.com", "danapass123")
    _set("dana@acme.com", mfa_enabled=True)
    _allow_only(org["org_id"])
    sent = _mail(monkeypatch)
    _sso_refused(client, sso.back(client, "dana@acme.com", AT_OUT))
    assert sent == []
    _no_session(client, "dana@acme.com")


def test_sso_from_an_allowed_address_still_signs_in(make_org, client, sso):
    org = make_org(access="demo")
    sso.configure(org)
    _allow_only(org["org_id"])
    assert sso.back(client, "alice@acme.com", AT_IN).status_code == 303
    assert client.get("/v1/auth/me", headers=AT_IN).json()["email"] == "alice@acme.com"


# ── the desktop handoff ───────────────────────────────────────────────────────

def _mint(org) -> str:
    r = TestClient(app).post("/v1/auth/handoff", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _token_row(org) -> AuthHandoffToken:
    db = SessionLocal()
    try:
        return db.execute(select(AuthHandoffToken).where(
            AuthHandoffToken.org_id == uuid.UUID(org["org_id"]))).scalar_one()
    finally:
        db.close()


@pytest.mark.parametrize("needs_code", [False, True], ids=["no-code", "code-step"])
def test_a_handoff_from_a_refused_address_spends_nothing(make_org, client, monkeypatch, needs_code):
    org = make_org(access="demo")
    _set(org["admin_email"], mfa_enabled=needs_code,
         last_verified_login_at=None if needs_code else datetime.now(timezone.utc))
    token = _mint(org)
    _allow_only(org["org_id"])
    sent = _mail(monkeypatch)
    _refused(client.post("/v1/auth/handoff/redeem", headers=AT_OUT, json={"token": token, "accepts_code": True}))
    row = _token_row(org)
    assert row.used_at is None and row.code_hash is None, "a refused handoff spent its token or sent its code"
    assert sent == []
    _no_session(client, org["admin_email"])


def test_a_handoff_code_from_a_refused_address_makes_no_session(make_org, client, monkeypatch):
    """The code step after the first step went out from an allowed address."""
    org = make_org(access="demo")
    _set(org["admin_email"], mfa_enabled=True)
    token = _mint(org)
    _mail(monkeypatch, "445566")
    r = client.post("/v1/auth/handoff/redeem", headers=AT_IN, json={"token": token, "accepts_code": True})
    assert r.status_code == 200 and r.json()["code_required"], r.text
    _allow_only(org["org_id"])
    _refused(client.post("/v1/auth/handoff/redeem", headers=AT_OUT,
                         json={"token": token, "code": "445566", "accepts_code": True}))
    assert _token_row(org).used_at is None
    _no_session(client, org["admin_email"])


def test_refused_handoffs_from_one_address_fold_into_one_row(make_org, client, monkeypatch):
    """Rework 2 · a handoff refused by the allow-list folds its row as an old app's refusal does
    (`handoff_refusals`): one row per address a day, its `attempts` counting, under the per-workspace bound."""
    org = make_org(access="demo")
    _set(org["admin_email"], last_verified_login_at=datetime.now(timezone.utc))
    token = _mint(org)
    _allow_only(org["org_id"])
    for _ in range(10):
        _refused(client.post("/v1/auth/handoff/redeem", headers=AT_OUT, json={"token": token, "accepts_code": True}))
    db = SessionLocal()
    try:
        rows = list(db.execute(select(LoginEvent).where(LoginEvent.email == org["admin_email"])).scalars())
    finally:
        db.close()
    assert len(rows) == 1 and rows[0].success is False and rows[0].attempts == 10, [(r.success, r.attempts) for r in rows]


def test_a_handoff_from_an_allowed_address_still_signs_in(make_org, client):
    org = make_org(access="demo")
    _set(org["admin_email"], last_verified_login_at=datetime.now(timezone.utc))
    token = _mint(org)
    _allow_only(org["org_id"])
    assert client.post("/v1/auth/handoff/redeem", headers=AT_IN, json={"token": token}).status_code == 200
    assert client.get("/v1/auth/me", headers=AT_IN).status_code == 200


# ── the backstop ──────────────────────────────────────────────────────────────

def test_establish_session_itself_refuses_a_refused_address(make_org):
    """Whatever a door forgets, `_establish_session` makes no session from an address the workspace refuses."""
    from app.routers.auth_human import _establish_session
    org = make_org(access="demo")
    _allow_only(org["org_id"])
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": [], "client": (OUT, 1),
                       "session": {}})
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.email == org["admin_email"])).scalar_one()
        with pytest.raises(HTTPException) as e:
            _establish_session(request, user, db, proved=True)
        assert e.value.status_code == 403 and e.value.detail == REFUSED
        db.rollback()
        assert db.execute(select(func.count()).select_from(UserSession)).scalar_one() == 0
        assert "session_token" not in request.session
        assert _rows(org["admin_email"]) == [(False, user.id, user.org_id)]
    finally:
        db.close()
