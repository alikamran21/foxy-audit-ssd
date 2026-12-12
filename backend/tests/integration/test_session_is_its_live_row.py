"""#418 · a dashboard cookie is only as good as its live session row.

The session cookie is SIGNED, not SECRET-bearing: it carries `user_id` (and,
since P3, an opaque `session_token` whose hash is a `user_sessions` row). Before
this batch only `require_user` looked for the row — and only when the cookie
happened to carry a token. `resolve_org`, which answers 21 endpoints including
`/v1/logs/export` and `/v1/passport`, read `user_id` and nothing else, and the
handoff mint trusted it. MAIN reproduced each row below at `6484b25`:

  * a member's cookie minted a handoff that logged in as the org's ADMIN;
  * a cookie revoked by `logout-all` still read `/v1/logs` and its export, and
    still minted a new admin session;
  * a 12-hour session past its `expires_at` still read `/v1/logs`;
  * a cookie FORGED with `SESSION_SECRET` — no token, or an unknown one — read
    everything, and a forged STAFF cookie was a superadmin.

The rule now, in one place (`auth.session_user`): a cookie is somebody only if it
carries BOTH `user_id` and `session_token`, the user exists and is enabled, and a
row matches the token's hash, the user, `revoked_at IS NULL`, and an
`expires_at` that is NULL or ahead. The staff realm requires its token too.

⚠ `SESSION_SECRET` is NOT exported here: conftest sets it with `setdefault`, and
`test_login_rotates_the_session` depends on that.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import sys
import uuid

import itsdangerous
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import User, UserSession

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


# ── how a cookie is made: Starlette's own format, signed with the realm's secret ──

def _sign(secret: str, payload: dict) -> str:
    raw = base64.b64encode(json.dumps(payload).encode("utf-8"))
    return itsdangerous.TimestampSigner(str(secret)).sign(raw).decode("utf-8")


def _forge_customer(client: TestClient, payload: dict) -> None:
    client.cookies.set("session", _sign(get_settings().session_secret, payload))


def _forge_staff(client: TestClient, payload: dict) -> None:
    client.cookies.set("foxy_staff_session",
                       _sign(get_settings().staff_session_secret, payload))


def _user_id(email: str) -> str:
    db = SessionLocal()
    try:
        return str(db.execute(select(User.id).where(User.email == email)).scalar_one())
    finally:
        db.close()


def _stolen(victim: TestClient) -> TestClient:
    """A second browser holding a copy of the victim's cookies — and the CSRF pair,
    so a refusal below is authentication's, never the CSRF middleware's."""
    thief = TestClient(app)
    thief.cookies.set("session", victim.cookies.get("session"))
    csrf = victim.cookies.get("foxy_csrf")
    if csrf:
        thief.cookies.set("foxy_csrf", csrf)
        thief.headers.update({"X-CSRF-Token": csrf})
    return thief


def _set_expiry(email: str, expires_at: dt.datetime) -> None:
    db = SessionLocal()                   # the superuser, past user_sessions' RLS
    try:
        uid = uuid.UUID(_user_id(email))
        db.execute(update(UserSession).where(UserSession.user_id == uid)
                   .values(expires_at=expires_at))
        db.commit()
    finally:
        db.close()


def _ingest(org, n: int = 2) -> None:
    rows = [{"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"),
             "token_count": 10 + i, "policy_tag": "chat"} for i in range(n)]
    with TestClient(app) as c:
        assert c.post("/v1/logs/batch", headers=org["auth"], json=rows).status_code == 202


def _stub_renderer(monkeypatch) -> dict:
    """The passport route renders a PDF; this records the HTML handed to the
    renderer instead (test_passport_document.py's pattern)."""
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7\nstub\n%%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    return captured


# ══ the attacks — each failed at the base (419962e) ═══════════════════════════

def test_a_members_cookie_cannot_mint_an_admin_handoff(make_org, add_user, login):
    """A2 · the mint answered `resolve_org`, so a member's own cookie bought a
    token that `redeem` turned into a session as the org's first ADMIN."""
    org = make_org()
    add_user(org["org_id"], "member@test.dev", "memberpass123", role="member")
    member = login("member@test.dev", "memberpass123", with_step_up=False)
    r = member.post("/v1/auth/handoff")
    assert r.status_code == 401, r.text


def test_a_cookie_revoked_by_logout_all_reads_nothing_and_mints_nothing(make_org, login):
    """A1 · `logout-all` revoked the rows, `/me` said 401 — and the same stolen
    cookie went on reading the ledger and its export, and minted a new admin
    session through the handoff."""
    org = make_org(access="demo")
    _ingest(org)
    victim = login(org["admin_email"], org["admin_password"], with_step_up=False)
    thief = _stolen(victim)
    assert thief.get("/v1/logs").status_code == 200          # the copy worked, once
    assert victim.post("/v1/auth/logout-all").status_code == 200

    assert thief.get("/v1/auth/me").status_code == 401
    for path in ("/v1/logs", "/v1/logs/export"):
        assert thief.get(path).status_code == 401, path
    assert thief.post("/v1/auth/handoff").status_code == 401


def test_a_session_past_its_expiry_reads_nothing(make_org, login):
    """A1 · `expires_at` is the 12-hour gate. `/me` enforced it; `/v1/logs` did not."""
    org = make_org(access="demo")
    _ingest(org)
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    _set_expiry(org["admin_email"], dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1))
    assert c.get("/v1/auth/me").status_code == 401
    assert c.get("/v1/logs").status_code == 401


@pytest.mark.parametrize("token", [None, "an-unknown-session-token"],
                         ids=["no-token", "unknown-token"])
def test_a_forged_customer_cookie_is_nobody(token, make_org, client):
    """A1 · the secret alone forged a customer: without a token it read `/me` and
    `/v1/logs`; with an unknown token `/me` said 401 and `/v1/logs` still 200."""
    org = make_org()
    payload = {"user_id": _user_id(org["admin_email"])}
    if token:
        payload["session_token"] = token
    _forge_customer(client, payload)
    assert client.get("/v1/auth/me").status_code == 401
    assert client.get("/v1/logs").status_code == 401


def test_a_forged_staff_cookie_without_a_token_is_nobody(make_staff, client):
    """A4 · a staff cookie forged with STAFF_SESSION_SECRET and no token was a
    superadmin on `/admin/v1/auth/me`."""
    staff = make_staff(role="superadmin")
    _forge_staff(client, {"staff_user_id": staff["id"]})
    assert client.get("/admin/v1/auth/me").status_code == 401


def _payload(cookie: str, secret: str) -> dict:
    """What a real cookie carries: unsigned with the realm's secret, base64 JSON."""
    return json.loads(base64.b64decode(itsdangerous.TimestampSigner(str(secret)).unsign(cookie)))


def test_a_members_live_token_under_the_admins_id_is_nobody(make_org, add_user, login, client):
    """R1 · the row's OWNER clause (`UserSession.user_id == user.id`). With the
    secret, a member's own live token beside the ADMIN's user_id was the admin on
    `/v1/auth/me` and read `/v1/logs` once that clause was deleted (MAIN, by
    mutation at b110897). A live row proves a session only for its own person."""
    org = make_org(access="demo")
    _ingest(org)
    add_user(org["org_id"], "member@test.dev", "memberpass123", role="member")
    member = login("member@test.dev", "memberpass123", with_step_up=False)
    secret = get_settings().session_secret
    payload = _payload(member.cookies.get("session"), secret)
    assert payload.get("session_token"), payload
    assert member.get("/v1/auth/me").status_code == 200       # the token is live
    payload["user_id"] = _user_id(org["admin_email"])
    _forge_customer(client, payload)
    assert client.get("/v1/auth/me").status_code == 401
    assert client.get("/v1/logs").status_code == 401


def test_a_viewers_live_staff_token_under_a_superadmins_id_is_nobody(make_staff, staff_login,
                                                                     client):
    """R1 · the staff owner clause (`StaffSession.staff_user_id == staff.id`): a
    viewer's live token beside a SUPERADMIN's staff_user_id was a superadmin
    once that clause was deleted (MAIN, by mutation at b110897)."""
    viewer = make_staff(role="viewer")
    boss = make_staff(role="superadmin")
    c = staff_login(viewer["email"], viewer["password"], with_step_up=False)
    secret = get_settings().staff_session_secret
    payload = _payload(c.cookies.get("foxy_staff_session"), secret)
    assert payload.get("staff_session_token"), payload
    assert c.get("/admin/v1/auth/me").status_code == 200      # the token is live
    payload["staff_user_id"] = boss["id"]
    _forge_staff(client, payload)
    assert client.get("/admin/v1/auth/me").status_code == 401


def test_a_bearer_request_carrying_a_revoked_cookie_is_the_key_not_the_person(
        make_org, login, monkeypatch):
    """A3 · the passport named whoever the cookie said, validated or not — so a
    Bearer request with a revoked admin cookie riding along was "issued to" that
    admin. A Bearer request is the key, whatever cookie comes with it."""
    org = make_org(access="demo")
    _ingest(org)
    victim = login(org["admin_email"], org["admin_password"], with_step_up=False)
    thief = _stolen(victim)
    assert victim.post("/v1/auth/logout-all").status_code == 200

    captured = _stub_renderer(monkeypatch)
    r = thief.post("/v1/passport", headers=org["auth"])
    assert r.status_code == 200, r.text
    doc = captured["html"]
    assert "API key (SDK)" in doc
    assert org["admin_email"] not in doc


# ══ the controls — true before and after ══════════════════════════════════════

def test_a_fresh_login_reads_through_both_doors(make_org, login):
    org = make_org(access="demo")
    _ingest(org)
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert c.get("/v1/auth/me").status_code == 200           # require_user
    assert c.get("/v1/logs").status_code == 200              # resolve_org
    assert c.get("/v1/logs/export").status_code == 200


def test_a_remember_me_session_works_until_its_expiry(make_org):
    org = make_org(access="demo")
    c = TestClient(app)
    r = c.post("/v1/auth/login", json={"email": org["admin_email"],
                                       "password": org["admin_password"],
                                       "remember_me": True})
    assert r.status_code == 200, r.text
    db = SessionLocal()
    try:
        row = db.execute(select(UserSession).where(
            UserSession.user_id == uuid.UUID(_user_id(org["admin_email"])))).scalar_one()
        assert row.expires_at - dt.datetime.now(dt.timezone.utc) > dt.timedelta(days=29)
    finally:
        db.close()
    assert c.get("/v1/logs").status_code == 200
    _set_expiry(org["admin_email"], dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5))
    assert c.get("/v1/logs").status_code == 200
    _set_expiry(org["admin_email"], dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1))
    assert c.get("/v1/logs").status_code == 401


def test_the_sdk_bearer_path_is_unchanged(make_org, client, monkeypatch):
    """`resolve_org`'s Bearer path is untouched, and never card-gated: the key
    reads, ingests and issues a passport as the key — a cookie riding along,
    even a forged one, changes nothing."""
    org = make_org(access="demo")
    _ingest(org)
    assert client.get("/v1/logs", headers=org["auth"]).status_code == 200
    _forge_customer(client, {"user_id": _user_id(org["admin_email"])})
    assert client.get("/v1/logs", headers=org["auth"]).status_code == 200
    captured = _stub_renderer(monkeypatch)
    plain = TestClient(app)
    assert plain.post("/v1/passport", headers=org["auth"]).status_code == 200
    assert "API key (SDK)" in captured["html"]


def test_a_staff_login_still_works(make_staff, staff_login):
    staff = make_staff(role="operator")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    me = c.get("/admin/v1/auth/me")
    assert me.status_code == 200, me.text


def test_a_forged_staff_cookie_with_an_unknown_token_is_nobody(make_staff, client):
    """A control: the row check already refused this one at the base."""
    staff = make_staff(role="superadmin")
    _forge_staff(client, {"staff_user_id": staff["id"], "staff_session_token": "unknown"})
    assert client.get("/admin/v1/auth/me").status_code == 401


# ══ the runbook's claims about the session secrets ════════════════════════════
# deploy/SECRET_ROTATION_RUNBOOK.md: rotating SESSION_SECRET or
# STAFF_SESSION_SECRET signs out everyone in that realm at once. The middleware
# holds ONE secret, so a cookie for a LIVE session, signed with the secret it held
# before the rotation, is nobody — there is no grace period.

def _re_sign(cookie: str, secret: str, other: str) -> str:
    """The same cookie — the same live session — signed with another secret."""
    value = itsdangerous.TimestampSigner(str(secret)).unsign(cookie)
    return itsdangerous.TimestampSigner(other).sign(value).decode("utf-8")


def test_a_rotated_session_secret_signs_every_customer_out_at_once(make_org, login):
    org = make_org()
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    before = TestClient(app)
    before.cookies.set("session", _re_sign(c.cookies.get("session"),
                                           get_settings().session_secret,
                                           "the-session-secret-before-a-rotation"))
    assert before.get("/v1/auth/me").status_code == 401
    assert before.get("/v1/logs").status_code == 401
    assert c.get("/v1/auth/me").status_code == 200, "the session row itself is still live"


def test_a_rotated_staff_session_secret_signs_every_staff_member_out_at_once(make_staff,
                                                                            staff_login):
    staff = make_staff(role="operator")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    before = TestClient(app)
    before.cookies.set("foxy_staff_session", _re_sign(c.cookies.get("foxy_staff_session"),
                                                      get_settings().staff_session_secret,
                                                      "the-staff-secret-before-a-rotation"))
    assert before.get("/admin/v1/auth/me").status_code == 401
    assert c.get("/admin/v1/auth/me").status_code == 200, "the session row itself is still live"
