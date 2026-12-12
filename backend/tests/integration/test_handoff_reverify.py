"""#421 · the desktop handoff asks for the emailed code: always under MFA, and after 7 days without a proved sign-in.

The org's SDK key mints a single-use token that signs a browser in as the org's first admin
(`POST /v1/auth/handoff`, `/redeem`). Before #421 the redeem made a full admin session with no code at all, so
whoever held the SDK key held an admin session. The owner's rule (2026-09-29):

* R1 — redeem asks for the emailed 6-digit code before it makes a session: every time when the admin has MFA
  on; when MFA is off, if the admin's last PROVED sign-in is more than 7 days old, or there has never been one.
* R2 — a proved sign-in is a password login (after its code under MFA), Google, company SSO, or a handoff that
  passed the code. A handoff that did not need the code proves nothing and does not count, or the key could keep
  itself fresh forever.
* R3 — seven days is one constant, `HANDOFF_REVERIFY_AFTER`.
* R4 — nothing else changes: the same first active admin, a single-use token, minted only by the SDK key.

Rework 1 · the handoff's code is its TOKEN's own (`auth_handoff_tokens.code_hash` / `code_expires_at`), never the
admin's login code (`users.mfa_code_*`). At 5296521 it lived in the admin's own MFA slot, so whoever held the SDK
key could burn the login code the admin was about to type, and `/v1/auth/mfa` accepted a handoff code.

Driven through the public endpoints only. Brevo is stubbed and the OTP pinned; the admin's `mfa_enabled` and
`last_verified_login_at` are set straight in the database, and a code's age by moving its expiry (`_age`).
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuthHandoffToken, User, UserSession

RIGHT, WRONG = "246810", "135791"
LOGIN, HANDOFF = "112233", "445566"          # two different codes, when a test holds both at once
#: The wire text of the 429 for a fresh token within a minute of another token's live code.
PENDING = "A code went out for another sign-in less than a minute ago. Try again in a minute."
#: The wire text of the burn's 429. The desktop shows it as sent, so a change to it is a deliberate one.
BURNED = "Too many wrong codes. Try again in a minute."


def _mail(monkeypatch, *codes) -> list:
    """Brevo stubbed and every email recorded. `new_otp` pinned: to RIGHT, or to `codes` in turn (the last one
    repeats)."""
    from app import mfa as mfamod
    sent: list = []
    queue = list(codes)
    monkeypatch.setattr(mfamod.email, "send_email", lambda **kw: (sent.append(kw), True)[1])
    monkeypatch.setattr(mfamod, "new_otp",
                        lambda: (queue.pop(0) if len(queue) > 1 else queue[0]) if queue else RIGHT)
    return sent


def _age(org, seconds: int) -> None:
    """Every handoff code of the org's admin went out `seconds` earlier: the once-a-minute record is read from the
    admin's tokens."""
    db = SessionLocal()
    try:
        uid = db.execute(select(User.id).where(User.email == org["admin_email"])).scalar_one()
        for row in db.execute(select(AuthHandoffToken).where(
                AuthHandoffToken.user_id == uid, AuthHandoffToken.code_expires_at.is_not(None))).scalars():
            row.code_expires_at -= timedelta(seconds=seconds)
        db.commit()
    finally:
        db.close()


def _slot(org) -> tuple:
    """The admin's LOGIN code, where the password sign-in's MFA step keeps it."""
    user = _admin(org)
    return user.mfa_code_hash, user.mfa_code_expires_at


def _password_step(client, org) -> str:
    """The password sign-in's first step; the challenge its code step needs (#467)."""
    r = client.post("/v1/auth/login", json={"email": org["admin_email"], "password": org["admin_password"]})
    assert r.status_code == 200 and r.json().get("mfa_required") is True, r.text
    return r.json()["challenge"]


def _admin(org) -> User:
    db = SessionLocal()
    try:
        return db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
    finally:
        db.close()


def _set(org, **fields) -> None:
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
        for name, value in fields.items():
            setattr(user, name, value)
        db.commit()
    finally:
        db.close()


def _ago(**delta) -> datetime:
    return datetime.now(timezone.utc) - timedelta(**delta)


def _mint(client, org) -> str:
    r = client.post("/v1/auth/handoff", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _sessions(org) -> int:
    db = SessionLocal()
    try:
        return len(db.execute(select(UserSession).where(UserSession.user_id == _admin(org).id)).scalars().all())
    finally:
        db.close()


def _redeem(client, token, code=None):
    """D5 · the first step says it can take the code, as the 1.18.0 desktop and the dashboard do; the step without
    the marker is `test_handoff_old_app.py`'s."""
    body = {"token": token, "accepts_code": True} if code is None else {"token": token, "code": code}
    return client.post("/v1/auth/handoff/redeem", json=body)


# ── R1 · MFA on: always the code ──────────────────────────────────────────────────────────────────────────

def test_under_mfa_the_first_step_asks_for_the_code_and_makes_no_session(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True, last_verified_login_at=_ago(hours=1))   # a fresh proof does not excuse MFA

    r = _redeem(client, _mint(client, org))

    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("code_required") is True, body
    assert "role" not in body, f"the first step answered like a sign-in: {body}"
    assert client.get("/v1/auth/me").status_code == 401, "a session exists before the code"
    assert _sessions(org) == 0
    assert len(sent) == 1 and sent[0]["to"] == org["admin_email"], sent


def test_the_first_step_shows_the_address_masked(make_org, client, monkeypatch):
    """S3 · the key already reaches the admin's full address only through a completed sign-in; the code step
    names the mailbox without handing it to the key holder."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    shown = _redeem(client, _mint(client, org)).json()["email"]
    local, domain = org["admin_email"].split("@")
    assert shown != org["admin_email"] and shown.endswith("@" + domain) and shown[0] == local[0], shown
    assert local not in shown, shown


def test_under_mfa_a_wrong_code_fails_and_the_right_code_signs_in_and_stamps(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).json()["code_required"] is True

    assert _redeem(client, token, WRONG).status_code == 401
    assert client.get("/v1/auth/me").status_code == 401

    r = _redeem(client, token, RIGHT)
    assert r.status_code == 200, r.text
    assert r.json()["email"] == org["admin_email"], "the completed sign-in names the admin in full, as before"
    assert client.get("/v1/auth/me").json()["email"] == org["admin_email"]
    stamp = _admin(org).last_verified_login_at
    assert stamp is not None and stamp > _ago(minutes=1), "a handoff that passed the code is a proved sign-in (R2)"


def test_589_the_token_keeps_a_keyed_hash_of_its_code_never_a_plain_sha256(make_org, client, monkeypatch):
    """#589 · the handoff's code is six digits too: its row keeps HMAC-SHA-256 under API_KEY_PEPPER with `mfa`'s
    label, and the right code still signs in."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).json()["code_required"] is True
    db = SessionLocal()
    try:
        stored = db.execute(select(AuthHandoffToken.code_hash).where(
            AuthHandoffToken.user_id == _admin(org).id, AuthHandoffToken.code_hash.is_not(None))).scalar_one()
    finally:
        db.close()
    assert stored != hashlib.sha256(RIGHT.encode("utf-8")).hexdigest(), "the handoff code is a plain SHA-256"
    assert stored == hmac.new(get_settings().api_key_pepper.encode("utf-8"),
                              b"\xfffoxy-audit emailed code v1:" + RIGHT.encode(), hashlib.sha256).hexdigest()
    assert _redeem(client, token, RIGHT).status_code == 200


def test_the_token_cannot_be_used_twice(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    _redeem(client, token)
    assert _redeem(client, token, RIGHT).status_code == 200
    assert _redeem(client, token, RIGHT).status_code == 401
    assert _redeem(client, token).status_code == 401


# ── R1 · MFA off: the 7-day rule ──────────────────────────────────────────────────────────────────────────

def test_mfa_off_with_a_proved_sign_in_three_days_ago_is_one_step_and_not_stamped(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    before = _ago(days=3)
    _set(org, mfa_enabled=False, last_verified_login_at=before)

    r = _redeem(client, _mint(client, org))

    assert r.status_code == 200, r.text
    assert r.json().get("code_required") is not True and r.json()["email"] == org["admin_email"]
    assert client.get("/v1/auth/me").status_code == 200
    assert sent == [], "no code is sent when none is needed"
    assert _admin(org).last_verified_login_at == before, "a code-less handoff refreshed the stamp (R2)"


@pytest.mark.parametrize("last", [timedelta(days=8), None], ids=["eight-days-ago", "never"])
def test_mfa_off_after_seven_days_or_never_asks_for_the_code(make_org, client, monkeypatch, last):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=False, last_verified_login_at=None if last is None else _ago(**{"days": last.days}))
    r = _redeem(client, _mint(client, org))
    assert r.status_code == 200 and r.json().get("code_required") is True, r.text
    assert client.get("/v1/auth/me").status_code == 401


def test_the_boundary_is_the_named_constant(make_org, client, monkeypatch):
    """R3 · just inside the window is one step; just outside asks for the code."""
    from app.routers import auth_human
    assert auth_human.HANDOFF_REVERIFY_AFTER == timedelta(days=7)
    _mail(monkeypatch)
    inside = make_org()
    _set(inside, last_verified_login_at=_ago(days=7) + timedelta(minutes=5))
    assert _redeem(client, _mint(client, inside)).json().get("code_required") is not True
    outside = make_org()
    _set(outside, last_verified_login_at=_ago(days=7) - timedelta(minutes=5))
    assert _redeem(client, _mint(client, outside)).json().get("code_required") is True


# ── R2 · what stamps, and what does not ───────────────────────────────────────────────────────────────────

def test_a_code_less_handoff_never_refreshes_the_stamp(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    before = _ago(days=6, hours=23)
    _set(org, last_verified_login_at=before)
    for _ in range(3):
        assert _redeem(client, _mint(client, org)).status_code == 200
    assert _admin(org).last_verified_login_at == before


def test_a_password_login_stamps_the_proved_sign_in(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    assert client.post("/v1/auth/login", json={"email": org["admin_email"],
                                                "password": org["admin_password"]}).status_code == 200
    assert _admin(org).last_verified_login_at > _ago(minutes=1)


def test_a_password_login_under_mfa_stamps_only_after_its_code(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    r = client.post("/v1/auth/login", json={"email": org["admin_email"], "password": org["admin_password"]})
    assert r.json().get("mfa_required") is True
    assert _admin(org).last_verified_login_at is None, "the password alone stamped an MFA account"
    assert client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": RIGHT,
                                             "challenge": r.json()["challenge"]}).status_code == 200
    assert _admin(org).last_verified_login_at > _ago(minutes=1)


def test_a_google_sign_in_stamps_the_proved_sign_in(make_org, client, monkeypatch):
    import types

    from app.routers import auth_google
    org = make_org()
    monkeypatch.setattr(auth_google, "get_settings", lambda: types.SimpleNamespace(
        google_oauth_client_id="test-client-id", trial_days=7,
        quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: {
        "sub": "g-421-stamp", "email": org["admin_email"], "email_verified": True, "name": "Admin"})
    assert client.post("/v1/auth/google", json={"credential": "tok"}).status_code == 200
    assert _admin(org).last_verified_login_at > _ago(minutes=1)


def test_a_company_sso_sign_in_stamps_the_proved_sign_in(make_org, login, client, monkeypatch):
    from urllib.parse import parse_qs, urlparse

    from app import oidc, urlsafety
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])
    org = make_org()
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.put("/v1/auth/sso/connection", json={
        "email_domain": "sso421.example.test", "issuer": "https://idp.sso421.example.test",
        "client_id": "cid-421", "client_secret": "shh-421", "active": True}).status_code == 200
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.sso421.example.test/authorize",
        "token_endpoint": "https://idp.sso421.example.test/token"})
    d = client.post("/v1/auth/sso/discover", json={"email": "sso-user@sso421.example.test"}).json()
    state = parse_qs(urlparse(d["authorize_url"]).query)["state"][0]
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "decode_id_token", lambda t: {"email": "sso-user@sso421.example.test",
                                                            "email_verified": True})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    r = client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    assert r.status_code == 303, r.text
    db = SessionLocal()
    try:
        u = db.execute(select(User).where(User.email == "sso-user@sso421.example.test")).scalars().one()
        assert u.last_verified_login_at is not None and u.last_verified_login_at > _ago(minutes=1)
    finally:
        db.close()


# ── the code's limits ─────────────────────────────────────────────────────────────────────────────────────

def test_five_wrong_codes_burn_the_token(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    _redeem(client, token)
    for _ in range(4):
        assert _redeem(client, token, WRONG).status_code == 401
    fifth = _redeem(client, token, WRONG)
    assert fifth.status_code == 429 and fifth.json()["detail"] == BURNED, fifth.text   # the client leaves the step
    assert _redeem(client, token, RIGHT).status_code == 401, "the right code still worked after five wrong ones"
    assert client.get("/v1/auth/me").status_code == 401 and _sessions(org) == 0


def test_a_burn_also_ends_the_code_so_a_fresh_token_buys_no_more_guesses(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    first = _mint(client, org)
    _redeem(client, first)
    for _ in range(5):
        _redeem(client, first, WRONG)
    second = _mint(client, org)
    r = _redeem(client, second)                             # within the minute no code is live and none is sent,
    assert r.status_code == 429 and r.json()["detail"] == BURNED, r.text   # and the first step says so
    assert len(sent) == 1, f"a burn bought {len(sent) - 1} fresh code(s) inside the minute"
    assert _redeem(client, second, RIGHT).status_code == 401, "the burned code still opened a second token"


def test_a_minute_after_a_burn_a_fresh_token_gets_a_fresh_code(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    first = _mint(client, org)
    _redeem(client, first)
    for _ in range(5):
        _redeem(client, first, WRONG)
    _age(org, 90)                                            # the burned code went out 90 s ago
    token = _mint(client, org)
    assert _redeem(client, token).json().get("code_required") is True
    assert len(sent) == 2, "no fresh code a minute after the burn"
    assert _redeem(client, token, RIGHT).status_code == 200


def test_a_repeated_first_step_sends_at_most_one_code_a_minute(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    _redeem(client, token)
    _redeem(client, token)
    assert len(sent) == 1, f"{len(sent)} codes in the same minute"
    _age(org, 90)                                            # the code went out 90 s ago
    _redeem(client, token)
    assert len(sent) == 2, "no second code after a minute"
    assert _redeem(client, token, RIGHT).status_code == 200


def test_the_first_step_keeps_the_token_alive_for_the_code(make_org, client, monkeypatch):
    """The token lives 120 s; a person reading an email needs the code's five minutes."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    _redeem(client, token)
    db = SessionLocal()
    try:
        row = db.execute(select(AuthHandoffToken)).scalars().one()
        assert row.used_at is None, "the first step spent the token"
        assert row.expires_at > datetime.now(timezone.utc) + timedelta(minutes=4), row.expires_at
    finally:
        db.close()


# ── rework 1 · the handoff's code is its token's own, never the admin's login code ──────────────────────────

def test_a_key_holder_cannot_burn_the_admins_login_code(make_org, client, monkeypatch):
    """The flaw MAIN found at 5296521. The handoff's code lived in the admin's own MFA slot, and the burn cleared
    it. So while the admin signed in with password + MFA, a key-holder sending five wrong handoff codes destroyed the
    login code the admin was about to type. Done again and again, it kept an MFA admin out of the dashboard: the
    sign-in they need to regenerate the leaked key."""
    _mail(monkeypatch, LOGIN, HANDOFF)
    org = make_org()
    _set(org, mfa_enabled=True)
    challenge = _password_step(client, org)                  # the admin's login code is on its way
    login_code = _slot(org)
    token = _mint(client, org)                               # meanwhile, whoever holds the SDK key
    assert _redeem(client, token).json().get("code_required") is True
    for _ in range(4):
        assert _redeem(client, token, WRONG).status_code == 401
    assert _redeem(client, token, WRONG).status_code == 429          # the handoff's code is burned
    assert _redeem(client, _mint(client, org)).status_code == 429    # and so is the minute after
    assert _slot(org) == login_code, "the handoff wrote to the admin's login code"
    r = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": LOGIN, "challenge": challenge})
    assert r.status_code == 200, f"the admin's login code did not survive the key-holder: {r.text}"


def test_the_mfa_step_refuses_a_handoff_code(make_org, client, monkeypatch):
    _mail(monkeypatch, HANDOFF)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).json().get("code_required") is True
    assert _slot(org) == (None, None), "the handoff's code went into the admin's login-code slot"
    r = client.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": HANDOFF})
    assert r.status_code == 401, f"/v1/auth/mfa took a handoff code: {r.text}"
    assert client.get("/v1/auth/me").status_code == 401
    assert _redeem(client, token, HANDOFF).status_code == 200        # it is the handoff's, and good there


def test_the_handoff_refuses_a_login_code(make_org, client, monkeypatch):
    _mail(monkeypatch, LOGIN, HANDOFF)
    org = make_org()
    _set(org, mfa_enabled=True)
    _password_step(client, org)
    token = _mint(client, org)
    _redeem(client, token)
    r = _redeem(client, token, LOGIN)
    assert r.status_code == 401, f"the handoff took the admin's login code: {r.text}"
    assert client.get("/v1/auth/me").status_code == 401
    assert _redeem(client, token, HANDOFF).status_code == 200


def test_the_guess_budget_holds_across_many_tokens(make_org, client, monkeypatch):
    """At most five guesses per emailed code, and at most one code per admin per minute, however many tokens the
    key mints: three minutes of a key-holder minting a token every few seconds and guessing every code five times.
    A code is its token's alone, so a token without one cannot be used to guess at another's. The redeem's own
    30/minute limit is reset with each simulated minute: this counts what the code step allows, not the limiter."""
    from app.routers import logs
    codes = ["100001", "100002", "100003"]
    sent = _mail(monkeypatch, *codes)
    org = make_org()
    _set(org, mfa_enabled=True)
    for minute, code in enumerate(codes):
        holder = _mint(client, org)
        assert _redeem(client, holder).json().get("code_required") is True, f"minute {minute}: no code"
        assert len(sent) == minute + 1, f"minute {minute}: {len(sent)} codes emailed"
        for _ in range(3):                                   # more tokens in the same minute: no code for any
            other = _mint(client, org)
            assert _redeem(client, other).status_code == 429, f"minute {minute}: a second code in the minute"
            assert _redeem(client, other, code).status_code == 401, "a code worked on a token it was not sent to"
        guesses = [_redeem(client, holder, WRONG).status_code for _ in range(5)]
        assert guesses == [401, 401, 401, 401, 429], guesses        # five, and the fifth burns it
        assert _redeem(client, holder, code).status_code == 401, "a code still worked after five wrong guesses"
        _age(org, 61)
        logs.limiter.reset()                                 # a minute on, for the rate limiter too
    assert len(sent) == len(codes)
    assert client.get("/v1/auth/me").status_code == 401 and _sessions(org) == 0


def test_a_second_token_within_the_minute_of_a_live_code_is_told_to_wait(make_org, client, monkeypatch):
    """A double-clicked fox mints two tokens. Codes are not shared, so the second gets none, and a 429 that says a
    code is already out; the first token's code still works."""
    sent = _mail(monkeypatch, HANDOFF)
    org = make_org()
    _set(org, mfa_enabled=True)
    first, second = _mint(client, org), _mint(client, org)
    assert _redeem(client, first).json().get("code_required") is True
    r = _redeem(client, second)
    assert r.status_code == 429 and r.json()["detail"] == PENDING, r.text
    assert len(sent) == 1
    assert _redeem(client, second, HANDOFF).status_code == 401, "the second token took the first token's code"
    assert _redeem(client, first, HANDOFF).status_code == 200


# ── rework 1 · R2 · the handoff's email says what it is ───────────────────────────────────────────────────

def test_the_handoffs_email_names_the_desktop_app_the_key_and_what_to_do(make_org, client, monkeypatch):
    """A handoff code nobody asked for means someone is using the workspace's SDK key, so the login email's "ignore
    this email" is the wrong advice. The handoff's own email says where the request came from, and to regenerate
    the key, and where."""
    sent = _mail(monkeypatch, HANDOFF)
    org = make_org()
    _set(org, mfa_enabled=True)
    _redeem(client, _mint(client, org))
    (mail,) = sent
    assert mail["to"] == org["admin_email"]
    assert "desktop app" in mail["subject"] and "SDK key" in mail["subject"], mail["subject"]
    for part in (mail["text"], mail["html"]):
        assert HANDOFF in part
        assert "desktop app" in part and "SDK key" in part
        assert "Regenerate API key" in part and "Access" in part, "it does not say where to regenerate the key"
    assert "ignore this email" not in mail["text"]


def test_the_password_logins_code_email_is_unchanged(make_org, client, monkeypatch):
    """R2 is the handoff's alone: the password sign-in's MFA step sends the email it always has (a guard; it holds
    at 5296521 by design)."""
    sent = _mail(monkeypatch, LOGIN)
    org = make_org()
    _set(org, mfa_enabled=True)
    _password_step(client, org)
    (mail,) = sent
    assert mail["subject"] == "Your Foxy Audit sign-in code"
    assert "Use this one-time code to finish signing in to Foxy Audit." in mail["text"]
    assert "It expires in 5 minutes. If you didn't try to sign in, ignore this email." in mail["text"]
    assert "desktop" not in mail["text"] and "SDK key" not in mail["text"]

# ── the attack: the SDK key alone, no mailbox ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("state", ["mfa-on", "mfa-off-away-eight-days"])
def test_the_sdk_key_alone_cannot_make_an_admin_session(make_org, client, monkeypatch, state):
    _mail(monkeypatch)
    org = make_org()
    if state == "mfa-on":
        _set(org, mfa_enabled=True, last_verified_login_at=_ago(hours=1))
    else:
        _set(org, mfa_enabled=False, last_verified_login_at=_ago(days=8))
    for _ in range(3):                                      # fresh tokens, fresh guesses
        token = _mint(client, org)
        _redeem(client, token)
        for guess in ("000000", "111111", "123456", "999999", "654321"):
            assert _redeem(client, token, guess).status_code in (401, 429)   # 429: the fifth burns the token
    assert client.get("/v1/auth/me").status_code == 401
    assert _sessions(org) == 0
