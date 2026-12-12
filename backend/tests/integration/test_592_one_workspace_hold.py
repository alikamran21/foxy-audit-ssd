"""#592 · one workspace-hold rule for every sign-in door: `auth.workspace_hold`.

The check (the workspace row gone, deleted or suspended) was written out by hand in five doors: the password step,
the code step, the desktop hand-off redeem, Google and company SSO. Two of them differed: the redeem had no suspended
check, so a suspended workspace's desktop hand-off made a session every later request refused with a bare 401, and
the password step let a workspace whose row had gone (the purge, between its two reads) through to a session.
"""
from __future__ import annotations

import ast
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.main import app
from app.models import Organization

ROUTERS = Path(__file__).resolve().parents[2] / "app" / "routers"
DOORS = {"auth_human.py": ("login", "mfa_verify", "redeem_handoff"),
         "auth_google.py": ("google_auth",), "sso.py": ("_sso_sign_in",)}   # L27 · the callback's sign-in, which sso_callback wraps


def _set(org, **cols) -> None:
    db = SessionLocal()
    try:
        row = db.get(Organization, uuid.UUID(org["org_id"]))
        for k, v in cols.items():
            setattr(row, k, v)
        db.commit()
    finally:
        db.close()


def test_a_suspended_workspaces_handoff_is_refused_at_the_redeem(make_org, client):
    org = make_org()
    r = client.post("/v1/auth/handoff", headers=org["auth"])
    assert r.status_code == 200, r.text
    _set(org, suspended=True)
    r = TestClient(app).post("/v1/auth/handoff/redeem", json={"token": r.json()["token"], "accepts_code": True})
    assert (r.status_code, r.json()["detail"]) == (403, "This workspace is suspended"), r.text


def test_a_password_sign_in_whose_workspace_row_is_gone_is_refused(make_org, monkeypatch):
    """The foreign key keeps a user's workspace row while the user exists, so the row is gone only in a race with
    the purge, between the step's two reads. Simulated: the workspace read finds nothing."""
    org = make_org()
    real_get = Session.get

    def gone(self, entity, ident, *a, **kw):
        return None if entity is Organization else real_get(self, entity, ident, *a, **kw)
    monkeypatch.setattr(Session, "get", gone)
    r = TestClient(app).post("/v1/auth/login", json={"email": org["admin_email"], "password": org["admin_password"]})
    assert (r.status_code, r.json()["detail"]) == (403, "This workspace has been deleted"), r.text


def test_every_sign_in_door_reads_the_one_rule():
    """Each door reads the one rule and none spells it out again: the four that refuse at once call
    `auth_human._refuse_closed_sign_in` (the 403 with the rule's words; code review of L22: they wrote that raise out
    by hand), and the password step, which must go on to the address's other accounts, calls `sign_in_refusal` itself.
    L27 · #614 · the rule is `auth.sign_in_refusal` now (the hold, then the IP allow-list), so no door may go back to
    the hold alone (`workspace_hold`, `_ensure_org_access`). L27 rework 1 · the four call it through
    `auth_human._refuse_closed_sign_in`, which writes the allow-list refusal's failed row (D1 (b)) before the 403."""
    for name, functions in DOORS.items():
        tree = ast.parse((ROUTERS / name).read_text(encoding="utf-8"))
        found = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name in functions}
        assert set(found) == set(functions), (name, set(functions) - set(found))
        for fn in found.values():
            calls = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
                     for n in ast.walk(fn) if isinstance(n, ast.Call)}
            rule = "sign_in_refusal" if fn.name == "login" else "_refuse_closed_sign_in"   # rework 1 · it records
            assert rule in calls, f"{name}:{fn.name} does not call auth.{rule}"
            assert fn.name == "login" or "sign_in_refusal" not in calls, f"{name}:{fn.name} spells the 403 out"
            assert not {"workspace_hold", "_ensure_org_access"} & calls,                 f"{name}:{fn.name} reads the hold alone, or refuses without the allow-list's row"
            spelled = [n.lineno for n in ast.walk(fn)
                       if isinstance(n, ast.Attribute) and n.attr in ("suspended", "deleted_at")]
            assert spelled == [], f"{name}:{fn.name} spells the hold out again at lines {spelled}"
