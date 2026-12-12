"""#503 · a password reset, a password change and re-enabling an account end the account's other sessions.

Each path wrote `password_hash` (or `disabled = False`) and committed, and none touched the session rows, so the usual
answer to a compromise, resetting the password, left the intruder signed in; and disabling only held sessions while
the flag was set, so re-enabling brought them back. Now a reset and a re-enable revoke every session of the account,
and a change revokes every one but the session that made it. Customer and staff alike.
"""

from __future__ import annotations

import re
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import SessionLocal
from app.main import app
from app.models import User


def _mail(monkeypatch) -> dict:
    from app import email as emailmod
    sent: dict = {}
    monkeypatch.setattr(emailmod, "send_email", lambda **kw: (sent.update(kw), True)[1])
    return sent


def _reset_token(sent: dict) -> str:
    m = re.search(r"reset_token=([A-Za-z0-9_\-]+)", (sent.get("html") or "") + (sent.get("text") or ""))
    assert m, f"no reset link in {sent}"
    return m.group(1)


def _device(email: str, password: str, prefix: str = "") -> TestClient:
    """One signed-in browser: its own cookie jar, and the CSRF echo for its writes."""
    c = TestClient(app)
    r = c.post(f"{prefix}/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200 and "mfa_required" not in r.json(), r.text
    csrf = c.cookies.get("foxy_csrf")
    if csrf:
        c.headers.update({"X-CSRF-Token": csrf})
    return c


# ── customer ──────────────────────────────────────────────────────────────────

def test_a_password_reset_signs_out_every_device(make_org, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org(access="demo")
    a, b = _device(org["admin_email"], org["admin_password"]), _device(org["admin_email"], org["admin_password"])
    anon = TestClient(app)
    assert anon.post("/v1/auth/forgot-password", json={"email": org["admin_email"]}).status_code == 200
    r = anon.post("/v1/auth/reset-password", json={"token": _reset_token(sent), "new_password": "newpass12345"})
    assert r.status_code == 200, r.text
    assert a.get("/v1/auth/me").status_code == 401
    assert b.get("/v1/auth/me").status_code == 401


def test_a_password_change_signs_out_every_other_device(make_org, step_up_user):
    org = make_org(access="demo")
    here, there = _device(org["admin_email"], org["admin_password"]), _device(org["admin_email"], org["admin_password"])
    step_up_user(here)
    r = here.post("/v1/auth/change-password",
                  json={"current_password": org["admin_password"], "new_password": "newpass12345"})
    assert r.status_code == 200, r.text
    assert there.get("/v1/auth/me").status_code == 401
    assert here.get("/v1/auth/me").status_code == 200       # the session that changed it stays


def test_re_enabling_a_member_does_not_bring_back_their_old_sessions(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "member503@test.dev", "memberpass1")
    member = _device("member503@test.dev", "memberpass1")
    db = SessionLocal()
    try:
        mid = db.execute(select(User.id).where(User.email == "member503@test.dev")).scalar_one()
    finally:
        db.close()
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.post(f"/v1/auth/users/{mid}/disable").status_code == 200
    assert member.get("/v1/auth/me").status_code == 401
    assert admin.post(f"/v1/auth/users/{mid}/enable").status_code == 200
    assert member.get("/v1/auth/me").status_code == 401
    _device("member503@test.dev", "memberpass1")            # a fresh sign-in works


# ── staff ─────────────────────────────────────────────────────────────────────

def test_a_staff_password_reset_signs_out_every_session(make_staff, monkeypatch):
    sent = _mail(monkeypatch)
    s = make_staff()
    console = _device(s["email"], s["password"], prefix="/admin")
    anon = TestClient(app)
    assert anon.post("/admin/v1/auth/forgot-password", json={"email": s["email"]}).status_code == 200
    r = anon.post("/admin/v1/auth/reset-password",
                  json={"token": _reset_token(sent), "new_password": "newstaff1234"})
    assert r.status_code == 200, r.text
    assert console.get("/admin/v1/auth/me").status_code == 401


def test_a_staff_password_change_signs_out_every_other_session(make_staff, staff_login):
    s = make_staff()
    here = staff_login(s["email"], s["password"])
    there = staff_login(s["email"], s["password"], with_step_up=False)
    r = here.post("/admin/v1/auth/change-password",
                  json={"current_password": s["password"], "new_password": "newstaff1234"})
    assert r.status_code == 200, r.text
    assert there.get("/admin/v1/auth/me").status_code == 401
    assert here.get("/admin/v1/auth/me").status_code == 200


def test_re_enabling_staff_does_not_bring_back_their_old_sessions(make_staff, staff_login):
    boss, target = make_staff(), make_staff(role="operator")
    theirs = staff_login(target["email"], target["password"], with_step_up=False)
    console = staff_login(boss["email"], boss["password"])
    tid = uuid.UUID(target["id"])
    assert console.post(f"/admin/v1/staff/{tid}/disable").status_code == 200
    assert theirs.get("/admin/v1/auth/me").status_code == 401
    assert console.post(f"/admin/v1/staff/{tid}/enable").status_code == 200
    assert theirs.get("/admin/v1/auth/me").status_code == 401
