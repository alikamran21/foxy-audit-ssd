"""D5 (cutover-prep A2) · a desktop app older than 1.18.0 is told to update when its key sign-in needs the code.

Since #421 the handoff redeem answers 200 `{"code_required": true, ...}` when the org's admin has MFA on, or has not
proved a sign-in for seven days, and emails the token a code. An app older than 1.18.0 knows nothing of that answer:
it reads the 200 as a sign-in and carries on with no session, and the email it caused tells the admin that someone
else holds the workspace's SDK key and to regenerate it. Right after the cut-over that is every admin, because
migration 0085 backfills no proved sign-in.

So the 1.18.0 desktop and the dashboard say they can take the code step: their first redeem carries
`"accepts_code": true`. A redeem without it, when a code would be required, answers 401 with a sentence of its own
(`auth_human.HANDOFF_OLD_APP_DETAIL`, rework 1 A-R8), mints no code, stores nothing on the token and sends no email.
The token is left exactly as it was, as the refusals before it leave theirs (a used or expired token, a disabled
admin, a deleted workspace): unspent and uncounted, until its two minutes run out. When no code is required, nothing
changes, marker or not.

Rework 1 · A-R2: the refusal is a failed sign-in in the admin's history, written as the password path writes one.

Cutover-security S1 (D5 as the owner amended it, 2026-10-07): the refusal keeps a tripwire, at most once a day. The
day's first refused try stages an email for each of the workspace's admins in the notifications outbox, which the
worker sends (rework 1 SR4: the request itself sends nothing), the history keeps one row per address a day with a count, and the
dashboard shows the admins a notice; test_handoff_refusals.py holds all of that. Here, what D5 itself promises
still holds: no CODE is minted, stored or sent to an app that cannot use one.

Driven through the public endpoints. Brevo is stubbed and every email recorded; the admin's `mfa_enabled` and
`last_verified_login_at` are set straight in the database.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import mfa, user_notifications
from app.db import SessionLocal
from app.models import AuthHandoffToken, LoginEvent, User, UserSession
from app.routers import auth_human

CODE = "246810"


def _codes(sent) -> list:
    """The emails that carry a code: every one but S1's once-a-day tripwire about refused tries."""
    return [m for m in sent if m["subject"] != user_notifications.HANDOFF_REFUSED_SUBJECT]


def _tripwires(sent) -> list:
    return [m for m in sent if m["subject"] == user_notifications.HANDOFF_REFUSED_SUBJECT]


def _mail(monkeypatch) -> list:
    sent: list = []
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: (sent.append(kw), True)[1])
    monkeypatch.setattr(mfa, "new_otp", lambda: CODE)
    return sent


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


def _token_row(token) -> AuthHandoffToken:
    db = SessionLocal()
    try:
        return db.execute(select(AuthHandoffToken).where(
            AuthHandoffToken.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest())).scalars().one()
    finally:
        db.close()


def _sessions(org) -> int:
    db = SessionLocal()
    try:
        uid = db.execute(select(User.id).where(User.email == org["admin_email"])).scalar_one()
        return len(db.execute(select(UserSession).where(UserSession.user_id == uid)).scalars().all())
    finally:
        db.close()


def _redeem(client, token, **extra):
    return client.post("/v1/auth/handoff/redeem", json={"token": token, **extra})


#: The three ways a code is required (#421, R1): MFA on; MFA off and no proved sign-in for more than seven days;
#: MFA off and none ever, which is every admin right after the cut-over.
CODE_REQUIRED = {
    "mfa-on": dict(mfa_enabled=True, last_verified_login_at=_ago(hours=1)),
    "mfa-off-eight-days": dict(mfa_enabled=False, last_verified_login_at=_ago(days=8)),
    "mfa-off-never": dict(mfa_enabled=False, last_verified_login_at=None),
}


@pytest.mark.parametrize("admin", sorted(CODE_REQUIRED))
@pytest.mark.parametrize("marker", [{}, {"accepts_code": False}], ids=["no-marker", "marker-false"])
def test_an_old_app_is_told_to_update_and_nothing_is_minted_or_sent(make_org, client, monkeypatch, admin, marker):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, **CODE_REQUIRED[admin])
    token = _mint(client, org)

    r = _redeem(client, token, **marker)

    assert (r.status_code, r.json().get("detail")) == (401, auth_human.HANDOFF_OLD_APP_DETAIL), r.text
    assert _codes(sent) == [], "a code went out for an app that cannot use it"
    assert _tripwires(sent) == [], "rework 1 SR4: the request sends nothing; the worker sends the staged email"
    row = _token_row(token)
    assert (row.code_hash, row.code_expires_at, row.failed_codes) == (None, None, 0), "a code was minted"
    assert row.used_at is None, "the refusal spent the token; every other refused redeem leaves it as it was"
    assert client.get("/v1/auth/me").status_code == 401 and _sessions(org) == 0


def test_the_refusal_comes_before_the_once_a_minute_rule(make_org, client, monkeypatch):
    """Another token's code went out under a minute ago, which answers a fresh token's first step with a 429. An old
    app is told to update instead: a wait would only bring it back to the same answer."""
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    assert _redeem(client, _mint(client, org), accepts_code=True).json().get("code_required") is True
    assert len(sent) == 1

    r = _redeem(client, _mint(client, org))

    assert (r.status_code, r.json().get("detail")) == (401, auth_human.HANDOFF_OLD_APP_DETAIL), r.text
    assert len(_codes(sent)) == 1, "the old app's redeem sent a second code"


def test_the_refused_token_still_works_for_an_app_that_takes_the_code(make_org, client, monkeypatch):
    """Left as it was: the same token, redeemed by an app that sends the marker, gets the code step as today."""
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).status_code == 401

    asked = _redeem(client, token, accepts_code=True)
    assert asked.status_code == 200 and asked.json().get("code_required") is True, asked.text
    assert len(_codes(sent)) == 1
    assert _redeem(client, token, code=CODE).status_code == 200
    assert client.get("/v1/auth/me").json()["email"] == org["admin_email"]


@pytest.mark.parametrize("admin", sorted(CODE_REQUIRED))
def test_an_app_that_takes_the_code_gets_todays_code_step(make_org, client, monkeypatch, admin):
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, **CODE_REQUIRED[admin])
    token = _mint(client, org)

    r = _redeem(client, token, accepts_code=True)

    assert r.status_code == 200, r.text
    assert r.json().get("code_required") is True and "role" not in r.json(), r.json()
    assert len(sent) == 1 and sent[0]["to"] == org["admin_email"], sent
    assert _token_row(token).code_hash == mfa.hash_code(CODE)
    assert _sessions(org) == 0


@pytest.mark.parametrize("marker", [{}, {"accepts_code": True}, {"accepts_code": False}],
                         ids=["no-marker", "marker-true", "marker-false"])
def test_with_no_code_required_the_marker_changes_nothing(make_org, client, monkeypatch, marker):
    """MFA off and a proved sign-in an hour ago: one step, a session, no email, whatever the client says."""
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=False, last_verified_login_at=_ago(hours=1))

    r = _redeem(client, _mint(client, org), **marker)

    assert r.status_code == 200, r.text
    assert r.json()["email"] == org["admin_email"] and r.json().get("code_required") is not True
    assert client.get("/v1/auth/me").status_code == 200
    assert sent == []

# -- rework 1 --------------------------------------------------------------------------------------------------


def _failed_sign_ins(org) -> list:
    db = SessionLocal()
    try:
        return [(e.email, e.success, e.user_id, e.org_id) for e in db.execute(
            select(LoginEvent).where(LoginEvent.email == org["admin_email"])).scalars()]
    finally:
        db.close()


def _admin_ids(org) -> tuple:
    db = SessionLocal()
    try:
        u = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
        return u.id, u.org_id
    finally:
        db.close()


@pytest.mark.parametrize("admin", sorted(CODE_REQUIRED))
def test_the_refusal_is_a_failed_sign_in_in_the_admins_history(make_org, client, monkeypatch, admin):
    """A-R2 · one failed row for that admin, written as the password path writes one, and no code email (the
    day's tripwire email is S1's, held in test_handoff_refusals.py)."""
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, **CODE_REQUIRED[admin])
    before = _failed_sign_ins(org)

    assert _redeem(client, _mint(client, org)).status_code == 401

    uid, oid = _admin_ids(org)
    assert _failed_sign_ins(org)[len(before):] == [(org["admin_email"], False, uid, oid)], _failed_sign_ins(org)
    assert _codes(sent) == []


def test_a_redeem_that_signs_in_writes_no_failed_row(make_org, client, monkeypatch):
    """The trace is the refusal's alone: the code step asks and records nothing failed."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    assert _redeem(client, _mint(client, org), accepts_code=True).json().get("code_required") is True
    assert [row for row in _failed_sign_ins(org) if row[1] is False] == []


def test_the_refusal_reads_whole_on_both_desktop_apps():
    """A-R8 (owner, 2026-10-06) · its own sentence, not the MFA path's.
    * A 1.11.0 app shows a key sign-in's error whole only when it holds "workspace", "suspended" or "deleted";
      anything else gets " - check the key and the backend URL in Settings" after it, and the key field is marked
      bad (`8e6a083:desktop/auth_windows.py`, `_on_key_err`, lines 855-862).
    * The 1.18.0 app and the dashboard read a sentence ending "sign in again." as the sign-in being over (#469
      item 1, `mfa.SIGN_IN_AGAIN`)."""
    detail = auth_human.HANDOFF_OLD_APP_DETAIL
    assert "workspace" in detail.lower()
    assert detail.lower().endswith(mfa.SIGN_IN_AGAIN)
    assert detail != mfa.CHALLENGE_MISSING_DETAIL, "the MFA path keeps its own sentence"
    assert mfa.CHALLENGE_MISSING_DETAIL.startswith("This sign-in needs the latest version of the app.")


# -- rework 2 --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", ["", "   "], ids=["empty", "blank"])
def test_an_empty_code_on_the_code_step_is_a_code_attempt(make_org, client, monkeypatch, blank):
    """A2-R1 · the dashboard's code step sends `{token, code}` with no marker, the field trimmed, so an empty submit
    sends `code: ""`. That is the code step, not a first step: 401 "Invalid or expired code", as a code it cannot
    use, never the old-app sentence. Nothing is weighed, so no guess is counted, no failed sign-in is written and
    nothing is sent; the token and its code live on."""
    sent = _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token, accepts_code=True).json().get("code_required") is True
    before = _failed_sign_ins(org)

    r = _redeem(client, token, code=blank)

    assert (r.status_code, r.json().get("detail")) == (401, "Invalid or expired code"), r.text
    row = _token_row(token)
    assert (row.failed_codes, row.used_at, row.code_hash) == (0, None, mfa.hash_code(CODE)), "the blank was weighed"
    assert _failed_sign_ins(org) == before and len(sent) == 1
    assert _redeem(client, token, code=CODE).status_code == 200, "the token did not live on"


def test_only_a_redeem_with_no_code_key_is_a_first_step(make_org, client, monkeypatch):
    """A2-R1 · the old app's first redeem carries no `code` key at all, and still gets the old-app sentence."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    r = client.post("/v1/auth/handoff/redeem", json={"token": _mint(client, org)})
    assert (r.status_code, r.json().get("detail")) == (401, auth_human.HANDOFF_OLD_APP_DETAIL), r.text

