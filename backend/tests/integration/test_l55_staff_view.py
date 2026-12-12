"""L55 · the staff console's view of Live proof (f5-live-proof.md, Amendment 3, 8).

`GET /admin/v1/proof` (viewer and above; staff routes run as the login role, never scoped) answers the platform's three
checks and every live workspace's seven, each the newest result, failing workspaces first. A workspace with no result
yet is listed with `not_run`, so a silent proof job shows, and a deleted one is not listed.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.db import SessionLocal, engine


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _record(org_id, check, result, at):
    from app import proof
    db = SessionLocal()
    try:
        proof.record(db, check, None if org_id is None else uuid.UUID(str(org_id)),
                     proof.Outcome(result, {"n": 1}), at)
        db.commit()
    finally:
        db.close()


def test_the_staff_view_needs_a_staff_session(client):
    assert client.get("/admin/v1/proof").status_code in (401, 403)


def test_the_staff_view_lists_every_live_workspace_failing_first_with_the_platforms_checks(
        make_org, make_staff, staff_login):
    from app import proof
    calm, failing, quiet, gone = (make_org(name=n) for n in ("Calm", "Failing", "Quiet", "Gone"))
    now = _now()
    for check in proof.WORKSPACE_CHECKS:
        _record(calm["org_id"], check, "pass", now)
    _record(failing["org_id"], "chain", "pass", now - timedelta(hours=2))
    _record(failing["org_id"], "grading", "pass", now - timedelta(hours=2))
    _record(failing["org_id"], "grading", "fail", now)            # the newest result counts
    _record(gone["org_id"], "chain", "fail", now)
    _record(None, "restore", "fail", now)
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() WHERE id = :o"), {"o": gone["org_id"]})
    staff = make_staff("viewer")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    r = c.get("/admin/v1/proof")
    assert r.status_code == 200, r.text
    d = r.json()
    assert [p["check"] for p in d["platform"]] == list(proof.PLATFORM_CHECKS)
    assert {p["check"]: p["result"] for p in d["platform"]}["restore"] == "fail"
    names = [w["name"] for w in d["workspaces"]]
    assert names[0] == "Failing" and "Gone" not in names and set(names) == {"Calm", "Failing", "Quiet"}, names
    by = {w["name"]: w for w in d["workspaces"]}
    assert list(by["Calm"]["checks"]) == list(proof.WORKSPACE_CHECKS)
    assert by["Failing"]["checks"]["grading"]["result"] == "fail" and by["Failing"]["failing"] == 1
    assert by["Quiet"]["checks"]["chain"] == {"result": "not_run", "ran_at": None, "evidence": None,
                                             "evidence_hash": None}
    assert by["Calm"]["failing"] == 0 and by["Calm"]["checks"]["keys"]["result"] == "pass"
    assert by["Calm"]["org_id"] == calm["org_id"]
    assert d["visibility"] in ("ok", "blind", "unknown")
