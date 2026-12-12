"""#504 · a staff member turns off MFA or changes their password only after step-up.

Both needed a staff session and the current password, while their siblings (revoke a session, log out everywhere,
the staff admin routes) need the emailed step-up code. So a stolen staff session that knew the password could remove
the second factor. `step_up_required` is what the console's `api()` already answers with the code prompt and a retry.
"""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import StaffUser


def test_changing_the_staff_password_needs_step_up(make_staff, staff_login):
    s = make_staff()
    c = staff_login(s["email"], s["password"], with_step_up=False)
    r = c.post("/admin/v1/auth/change-password",
               json={"current_password": s["password"], "new_password": "brandnew1234"})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    # nothing changed: the old password still signs in
    assert TestClient(app).post("/admin/v1/auth/login",
                                json={"email": s["email"], "password": s["password"]}).status_code == 200


def test_turning_off_staff_mfa_needs_step_up(make_staff, staff_login):
    s = make_staff()
    c = staff_login(s["email"], s["password"], with_step_up=False)
    db = SessionLocal()
    try:
        db.get(StaffUser, uuid.UUID(s["id"])).mfa_enabled = True
        db.commit()
    finally:
        db.close()
    r = c.post("/admin/v1/auth/mfa/disable", json={"password": s["password"]})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    db = SessionLocal()
    try:
        assert db.get(StaffUser, uuid.UUID(s["id"])).mfa_enabled is True
    finally:
        db.close()
