"""L27 · #614 · company SSO keeps `next`, and its refusals reach the person as words on the sign-in.

Before L27 the callback always went to the dashboard (its code step to `/login?sso=code`), so an evaluation link
(`/redeem?offer=`) was lost on the SSO path only; and every refusal of the callback, a top-level navigation, showed the
browser a raw JSON body. MAIN's D2 (a), 2026-10-27:
  * the sign-in sends `next` to `discover`; it passes `page_gate.safe_next` there and again at the callback, so only
    an app page on this site is ever the way on;
  * a refusal is kept in the signed session and the callback goes to `/login?sso=error` (with `next`); the sign-in
    reads it once through `/v1/auth/sso/pending`, which answers it with its own status and sentence;
  * only "invalid SSO state" is reworded, into a sentence a person can act on.

L27 rework 1 (MAIN's gate of `7f8c4fb2`): reading the refusal does not spend it (`/v1/auth/sso/pending` is a read
that changes nothing, as its code step is); it ends when a new SSO starts (`discover`), at a code step, and with the
session a sign-in makes. An over-long `next` falls back home, as `safe_next` decides, instead of a 422.
"""
from __future__ import annotations

import base64
import json
import types
from urllib.parse import parse_qs, urlsplit

import itsdangerous
import pytest

from app import oidc, urlsafety
from app.config import get_settings
from app.db import SessionLocal
from app.models import User

OFFER = "/redeem?offer=OFF-L27"
STATE_LOST = "Your company sign-in timed out or was started in another browser. Sign in again."
_CONN = {"email_domain": "acme.com", "issuer": "https://idp.acme.com",
         "client_id": "cid-123", "client_secret": "shh-secret", "active": True}


@pytest.fixture
def idp(monkeypatch, make_org, login):
    """acme.com's SSO configured; `go(client, email, next=..., state=None)` discovers and comes back."""
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize", "token_endpoint": "https://idp.acme.com/token"})
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert c.put("/v1/auth/sso/connection", json=_CONN).status_code == 200

    def go(client, email, *, next=None, state=None, claims=None, before_callback=None):
        _csrf(client)
        body = {"email": email} if next is None else {"email": email, "next": next}
        d = client.post("/v1/auth/sso/discover", json=body).json()
        state = state or parse_qs(urlsplit(d["authorize_url"]).query)["state"][0]
        monkeypatch.setattr(oidc, "decode_id_token", lambda t: claims or {"email": email, "email_verified": True})
        if before_callback:
            before_callback(client)
        return client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)

    return types.SimpleNamespace(org=org, go=go)


def _csrf(client) -> None:
    """Echo the double-submit token once a cookie carries one, as the sign-in page does on every POST."""
    if client.cookies.get("foxy_csrf"):
        client.headers.update({"X-CSRF-Token": client.cookies.get("foxy_csrf")})


def _app(path: str) -> str:
    """`path` on the dashboard's site, as the callback writes it."""
    p = urlsplit(get_settings().dashboard_url or "/dashboard")
    return (f"{p.scheme}://{p.netloc}" if p.netloc else "") + path


def _query(location: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


def _mfa_on(email: str) -> None:
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == email).one()
        u.mfa_enabled = True
        db.commit()
    finally:
        db.close()


# ── next ──────────────────────────────────────────────────────────────────────

def test_an_offer_link_survives_company_sso(idp, client):
    r = idp.go(client, "alice@acme.com", next=OFFER)
    assert r.status_code == 303, r.text
    assert r.headers["location"] == _app(OFFER)
    assert client.get("/v1/auth/me").json()["email"] == "alice@acme.com"


def test_an_offer_link_survives_the_sso_code_step(idp, add_user, client, monkeypatch):
    from app import mfa as mfamod
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: True)
    add_user(idp.org["org_id"], "bob@acme.com", "bobpass12345")
    _mfa_on("bob@acme.com")
    r = idp.go(client, "bob@acme.com", next=OFFER)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert urlsplit(loc).path == "/login" and _query(loc) == {"sso": "code", "next": OFFER}, loc


def test_without_next_the_callback_goes_where_it_always_went(idp, client):
    r = idp.go(client, "alice@acme.com")
    assert r.headers["location"] == (get_settings().dashboard_url or "/dashboard")


@pytest.mark.parametrize("nxt", ["//evil.example/x", "https://evil.example/", "/login", "/v1/logs/export",
                                 "/dashboard\\@evil.example"])
def test_a_next_that_is_not_an_app_page_goes_home(idp, client, nxt):
    r = idp.go(client, "alice@acme.com", next=nxt)
    assert r.headers["location"] == _app("/dashboard"), r.headers["location"]


def _plant(client, key: str, value) -> None:
    """Rewrite the signed session cookie with `key` set, as a cookie forged with the secret (or kept from before
    this rule) could carry it. Starlette's SessionMiddleware: base64 JSON, signed by itsdangerous."""
    signer = itsdangerous.TimestampSigner(str(get_settings().session_secret))
    raw = client.cookies.get("session")
    data = json.loads(base64.b64decode(signer.unsign(raw.encode())))
    data[key] = value
    client.cookies.set("session", signer.sign(base64.b64encode(json.dumps(data).encode())).decode())


def _session(client) -> dict:
    signer = itsdangerous.TimestampSigner(str(get_settings().session_secret))
    return json.loads(base64.b64decode(signer.unsign(client.cookies.get("session").encode())))


@pytest.mark.parametrize("nxt,kept", [(OFFER, OFFER), ("https://evil.example/", "/dashboard"), (None, "/dashboard")])
def test_discover_keeps_only_an_app_page(idp, client, nxt, kept):
    """`next` passes `safe_next` at `discover`: the session never holds an address the sign-in may not go to."""
    body = {"email": "alice@acme.com"} if nxt is None else {"email": "alice@acme.com", "next": nxt}
    assert client.post("/v1/auth/sso/discover", json=body).json()["sso"] is True
    assert _session(client)["sso_next"] == kept


def test_the_callback_checks_next_again(idp, client):
    """`next` passes `safe_next` at the callback too: one planted in the session after `discover` goes home."""
    r = idp.go(client, "alice@acme.com", next=OFFER,
               before_callback=lambda c: _plant(c, "sso_next", "https://evil.example/"))
    assert r.headers["location"] == _app("/dashboard"), r.headers["location"]


# ── refusals, in words ────────────────────────────────────────────────────────

def _words(client, r) -> tuple:
    """What the sign-in shows for a refused callback: the redirect, then the one read of `/v1/auth/sso/pending`."""
    assert r.status_code == 303, (r.status_code, r.text)
    loc = r.headers["location"]
    assert urlsplit(loc).path == "/login" and _query(loc).get("sso") == "error", loc
    p = client.get("/v1/auth/sso/pending")
    return p.status_code, p.json()["detail"], _query(loc).get("next")


def test_a_refusal_comes_back_to_the_sign_in_in_words(idp, client):
    r = idp.go(client, "alice@acme.com", next=OFFER, claims={"email": "eve@evil.example", "email_verified": True})
    assert _words(client, r) == (401, "SSO email domain mismatch", OFFER)
    assert client.get("/v1/auth/me").status_code == 401


def test_reading_the_refusal_does_not_spend_it_and_a_new_sso_ends_it(idp, client):
    r = idp.go(client, "alice@acme.com", claims={"email": "eve@evil.example", "email_verified": True})
    first = _words(client, r)
    again = client.get("/v1/auth/sso/pending")
    assert (again.status_code, again.json()["detail"]) == first[:2], "a read spent the refusal"
    _csrf(client)
    assert client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"}).json()["sso"] is True
    assert client.get("/v1/auth/sso/pending").status_code == 404, "a new company sign-in kept the old refusal"


def test_an_old_refusal_is_not_shown(idp, client):
    """Rework 2 · a refusal ages out with the code step's TTL (`mfa.TTL`): kept in the cookie, it was answered ahead of
    any later code step until a new company sign-in, a code step or a session."""
    from datetime import datetime, timedelta, timezone
    from app import mfa
    r = idp.go(client, "alice@acme.com", claims={"email": "eve@evil.example", "email_verified": True})
    assert _words(client, r)[0] == 401
    old = (datetime.now(timezone.utc) - mfa.TTL - timedelta(minutes=1)).isoformat()
    _plant(client, "sso_refused", {"status": 401, "detail": "SSO email domain mismatch", "at": old})
    assert client.get("/v1/auth/sso/pending").status_code == 404


def test_a_sign_in_ends_a_waiting_refusal(idp, client):
    r = idp.go(client, "alice@acme.com", claims={"email": "eve@evil.example", "email_verified": True})
    assert _words(client, r)[0] == 401
    assert idp.go(client, "alice@acme.com").status_code == 303
    assert client.get("/v1/auth/sso/pending").status_code == 404


def test_an_over_long_next_discovers_and_lands_home(idp, client):
    nxt = "/redeem?offer=" + "x" * 100_000           # rework 2 · no length is a 422
    r = client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com", "next": nxt})
    assert r.status_code == 200 and r.json()["sso"] is True, r.text[:200]
    assert _session(client)["sso_next"] == "/dashboard"


def test_a_lost_state_says_what_to_do(idp, client):
    r = idp.go(client, "alice@acme.com", state="WRONG")
    assert _words(client, r)[:2] == (400, STATE_LOST)


def test_a_workspace_refusal_comes_back_in_its_own_words(idp, client):
    """The IP allow-list's refusal (item 1) reaches the person through the same path."""
    db = SessionLocal()
    try:
        from sqlalchemy import text
        db.execute(text("UPDATE organizations SET ip_allowlist = '9.9.9.9' WHERE id = cast(:o as uuid)"),
                   {"o": idp.org["org_id"]})
        db.commit()
    finally:
        db.close()
    client.headers.update({"X-Forwarded-For": "1.2.3.4"})
    r = idp.go(client, "alice@acme.com")
    assert _words(client, r)[:2] == (403, "Access from this IP is not allowed")
