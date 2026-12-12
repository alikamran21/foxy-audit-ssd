"""L55 · staff access shown to the customer (f5-live-proof.md, section 6.1, 2 and Amendment 3, 9, D3 and D4).

`GET /v1/proof/staff-access` lists the staff actions recorded on the workspace (`admin_actions.target_org_id`) that
`app.staff_access.LISTED` names, newest first: "Foxy staff (<role>)", what was changed, what it touched, when. Never
the address, the staff member's id, name or email, `target_id` or `detail`. The role is the one held at the time, from
the staff chain, or none where the record does not reach back. The data browser records the workspace for `users`,
`org_policies` and `usage_daily` (D4). Under `/v1/proof`, GET-exempt: a locked workspace still sees it.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.db import SessionLocal, engine
from app.models import User

CANARY_IP = "203.0.113.77"


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _action(staff_id, action, *, org_id=None, at=None, target_type="organization", target_id=None, detail=None):
    """A staff action row as it predates the chain (seq and hashes NULL), at a chosen time."""
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO admin_actions (id, staff_user_id, action, target_org_id, target_type, target_id, detail, "
            "ip, created_at) VALUES (:i, :s, :a, :o, :tt, :ti, CAST(:d AS jsonb), :ip, :at)"),
            {"i": uuid.uuid4(), "s": staff_id, "a": action, "o": org_id, "tt": target_type,
             "ti": target_id or (str(org_id) if org_id else None), "d": json.dumps(detail or {"note": "canary-detail"}),
             "ip": CANARY_IP, "at": at or _now()})


def _list(login, org, **params):
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    r = c.get("/v1/proof/staff-access", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_a_listed_action_shows_the_role_held_then_the_words_the_target_and_the_time(make_org, make_staff, login):
    org = make_org(access="demo")
    staff = make_staff("superadmin")
    t0 = _now() - timedelta(days=3)
    _action(staff["id"], "staff.role", at=t0, target_type="staff_user", target_id=staff["id"],
            detail={"email": staff["email"], "from": "viewer", "to": "operator"})
    _action(staff["id"], "org.ip_allowlist.set", org_id=org["org_id"], at=t0 + timedelta(hours=1))
    d = _list(login, org)
    (item,) = d["items"]
    assert item == {"who": "Foxy staff (operator)", "role": "operator", "action": "org.ip_allowlist.set",
                    "what": "Changed the IP allow-list", "target": "workspace",
                    "at": (t0 + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}, item
    assert d["total"] == 1 and d["shows"] == "changes" and d["record_starts"], d


def test_the_role_is_the_one_held_at_the_time_never_todays(make_org, make_staff, login):
    org = make_org(access="demo")
    staff = make_staff("superadmin")                         # today's role: superadmin
    t0 = _now() - timedelta(days=10)
    _action(staff["id"], "org.plan.set", org_id=org["org_id"], at=t0)                       # before the change
    _action(staff["id"], "staff.role", at=t0 + timedelta(days=1), target_type="staff_user", target_id=staff["id"],
            detail={"email": staff["email"], "from": "operator", "to": "superadmin"})
    _action(staff["id"], "org.trial.extend", org_id=org["org_id"], at=t0 + timedelta(days=2))  # after it
    by = {i["action"]: i for i in _list(login, org)["items"]}
    assert by["org.plan.set"]["role"] == "operator" and by["org.trial.extend"]["role"] == "superadmin", by


def test_the_role_from_the_accounts_creation_and_none_where_the_record_does_not_reach_back(
        make_org, make_staff, login):
    org = make_org(access="demo")
    created, unknown = make_staff("operator"), make_staff("operator")
    t0 = _now() - timedelta(days=5)
    _action(unknown["id"], "staff.create", at=t0 - timedelta(days=1), target_type="staff_user",
            detail={"email": created["email"], "platform_role": "operator"})
    _action(created["id"], "org.approve", org_id=org["org_id"], at=t0)
    _action(unknown["id"], "org.enable", org_id=org["org_id"], at=t0 + timedelta(hours=1))
    by = {i["action"]: i for i in _list(login, org)["items"]}
    assert by["org.approve"]["who"] == "Foxy staff (operator)", by
    assert by["org.enable"]["who"] == "Foxy staff" and by["org.enable"]["role"] is None, by


def test_only_listed_actions_on_this_workspace_are_shown_and_nothing_that_names_staff(make_org, make_staff, login):
    org, other = make_org(access="demo"), make_org(access="demo")
    staff = make_staff("operator")
    for action in ("alert.ack", "lead.status", "staff.login", "config.update", "data.edit.marketing_leads"):
        _action(staff["id"], action, org_id=org["org_id"])
    _action(staff["id"], "org.suspend", org_id=other["org_id"])
    _action(staff["id"], "org.key.revoke", org_id=org["org_id"], target_type="api_key", target_id=str(uuid.uuid4()),
            detail={"name": "canary-key-name"})
    d = _list(login, org)
    assert [i["action"] for i in d["items"]] == ["org.key.revoke"], d
    blob = json.dumps(d)
    for banned in (CANARY_IP, staff["email"], staff["id"], "canary-key-name", "canary-detail", other["org_id"]):
        assert banned not in blob, banned


def test_newest_first_and_paged(make_org, make_staff, login):
    org = make_org(access="demo")
    staff = make_staff("operator")
    t0 = _now() - timedelta(hours=10)
    for n in range(5):
        _action(staff["id"], "grading.requeue", org_id=org["org_id"], at=t0 + timedelta(hours=n),
                target_type="audit_log")
    first = _list(login, org, limit=2, page=1)
    second = _list(login, org, limit=2, page=3)
    assert first["total"] == 5 and len(first["items"]) == 2 and len(second["items"]) == 1
    assert first["items"][0]["at"] > first["items"][1]["at"] > second["items"][0]["at"]


def test_a_locked_workspace_still_sees_it(make_org, make_staff, login):
    org = make_org()                                        # awaiting approval: the dashboard is locked
    staff = make_staff("operator")
    _action(staff["id"], "org.trial.extend", org_id=org["org_id"])
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert c.get("/v1/logs").status_code == 402
    r = c.get("/v1/proof/staff-access")
    assert r.status_code == 200 and r.json()["total"] == 1, r.text


def test_the_data_browser_records_the_workspace_for_its_tables_and_the_edit_is_listed(
        make_org, make_staff, staff_login, login, add_user):
    org = make_org(access="demo")
    add_user(org["org_id"], "member@test.dev", "pass12345678")
    staff = make_staff("operator")
    c = staff_login(staff["email"], staff["password"])
    db = SessionLocal()
    try:
        uid = str(db.query(User).filter(User.email == "member@test.dev").one().id)
    finally:
        db.close()
    r = c.patch(f"/admin/v1/data/users/{uid}", json={"fields": {"disabled": True}})
    assert r.status_code == 200, r.text
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT action, target_org_id FROM admin_actions WHERE action LIKE 'data.%'")).all()
    assert [(a, str(o)) for a, o in rows] == [("data.edit.users", org["org_id"])], rows
    items = _list(login, org)["items"]
    assert [(i["action"], i["what"]) for i in items] == [("data.edit.users", "Changed a member's role or access")]
    assert uid not in json.dumps(items) and "member@test.dev" not in json.dumps(items)


def test_a_lead_edit_in_the_data_browser_records_no_workspace(make_org, make_staff, staff_login):
    staff = make_staff("operator")
    lead = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO marketing_leads (id, email, source, status) VALUES (:i, :e, 'contact', 'new')"),
                     {"i": lead, "e": "lead@test.dev"})
    c = staff_login(staff["email"], staff["password"])
    assert c.patch(f"/admin/v1/data/marketing_leads/{lead}", json={"fields": {"company": "X"}}).status_code == 200
    with engine.connect() as conn:
        assert conn.execute(text("SELECT target_org_id FROM admin_actions WHERE action = 'data.edit.marketing_leads'")
                            ).scalar() is None


def test_r4_a_page_looks_up_each_role_history_once_not_per_item(make_org, make_staff):
    """R4 (Amendment 4) · two or three queries per listed item, and the `staff.create` fallback read every
    `staff.create` row for each one. A page of 30 items by two staff members reads the role histories once per page,
    and the roles stay the ones held at the time (D3)."""
    from sqlalchemy import event
    from app.staff_access import staff_access
    org = make_org(access="demo")
    changed, created = make_staff("superadmin"), make_staff("operator")
    t0 = _now() - timedelta(days=20)
    _action(changed["id"], "staff.role", at=t0 + timedelta(days=10), target_type="staff_user",
            target_id=changed["id"], detail={"email": changed["email"], "from": "viewer", "to": "superadmin"})
    _action(changed["id"], "staff.create", at=t0 - timedelta(days=1), target_type="staff_user",
            detail={"email": created["email"], "platform_role": "operator"})
    want = {}
    for n in range(30):
        at = t0 + timedelta(days=n * 0.6)
        _action((changed if n % 2 else created)["id"], "org.plan.set", org_id=org["org_id"], at=at)
        role = ("superadmin" if at >= t0 + timedelta(days=10) else "viewer") if n % 2 else "operator"
        want[at.strftime("%Y-%m-%dT%H:%M:%SZ")] = role
    statements: list[str] = []

    def count(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    db = SessionLocal()
    event.listen(engine, "before_cursor_execute", count)
    try:
        d = staff_access(db, uuid.UUID(org["org_id"]), limit=30)
    finally:
        event.remove(engine, "before_cursor_execute", count)
        db.close()
    assert len(d["items"]) == 30, d
    assert len(statements) <= 8, f"{len(statements)} statements for one page of 30 items"
    assert {i["at"]: i["role"] for i in d["items"]} == want
