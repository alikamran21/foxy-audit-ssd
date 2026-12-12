"""#402 (2) · the security e-mails that did not go are counted, and can be sent again.

A new-device marker walks `email_pending` → `email_sent`, or → `email_failed`
after ONE attempt. The single attempt is deliberate — parity with the
in-process queue #398 replaced, which consumed a failed item too — but nothing
read `email_failed` back. A sixty-second mail outage silently threw away the
alert #361 spent a migration protecting, and no surface said so.

Both tables stage one, and they are different tables with different owners:
customers in `notifications`, staff in `staff_notifications`. A count that reads
one of them is a count that misses half the outage, so every test here plants
both.

The re-stage IS the flip back to `email_pending`, because that is the sweep's
own probe. These tests do not assert "an e-mail was sent" — they assert that the
rows the sweep looks for are the rows the resend produced, and then run the real
sweep over them to show it picks them up.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.db import SessionLocal
from app.models import Notification, StaffNotification
from app.user_notifications import (
    EMAIL_FAILED, EMAIL_PENDING, EMAIL_SENT, NEW_DEVICE_KIND,
    STAFF_NEW_DEVICE_KIND,
)


def _ago(**kw) -> datetime:
    """Taken INSIDE the test, never at import (#400/#401)."""
    return datetime.now(timezone.utc) - timedelta(**kw)


def _admin_user_id(org):
    """make_org returns the admin's e-mail, not its id; the marker needs the id."""
    db = SessionLocal()
    try:
        return str(db.execute(
            text("SELECT id FROM users WHERE email = :e"),
            {"e": org["admin_email"]}).scalar_one())
    finally:
        db.close()


def _plant_customer(org_id, user_id, when, state=EMAIL_FAILED):
    db = SessionLocal()
    try:
        row = Notification(
            org_id=uuid.UUID(str(org_id)), user_id=uuid.UUID(str(user_id)),
            kind=NEW_DEVICE_KIND, level="info",
            title="New sign-in from an unfamiliar device",
            body="someone@example.test signed in from a device not seen before.",
            target_type=state, target_id=str(uuid.uuid4()), created_at=when)
        db.add(row)
        db.commit()
        return str(row.id)
    finally:
        db.close()


def _plant_staff(staff_id, when, state=EMAIL_FAILED):
    db = SessionLocal()
    try:
        row = StaffNotification(
            staff_user_id=uuid.UUID(str(staff_id)), kind=STAFF_NEW_DEVICE_KIND,
            level="info", title="New sign-in to your staff account",
            body="signed in to the staff console from a new device.",
            target_type=state, target_id=str(uuid.uuid4()), created_at=when)
        db.add(row)
        db.commit()
        return str(row.id)
    finally:
        db.close()


def _state(model, row_id):
    db = SessionLocal()
    try:
        return db.get(model, uuid.UUID(row_id)).target_type
    finally:
        db.close()


def _day(when):
    return when.astimezone(timezone.utc).date().isoformat()


def _staff_client(make_staff, staff_login):
    s = make_staff()
    return staff_login(s["email"], s["password"])


# ── the count ───────────────────────────────────────────────────────────────
def test_a_clean_fortnight_reads_as_zeroes_not_as_an_empty_list(make_staff, staff_login):
    """An empty list and a quiet window are different facts, and a page cannot
    tell them apart. Zero-filled, like /health/trends."""
    c = _staff_client(make_staff, staff_login)
    d = c.get("/admin/v1/health/email-failures?days=14").json()
    assert len(d["items"]) == 14, d
    assert d["total"] == 0
    assert all(i["total"] == 0 for i in d["items"])
    assert d["items"][0]["day"] < d["items"][-1]["day"], "oldest first"


def test_both_tables_are_counted_and_kept_apart(make_org, make_staff, staff_login):
    """Customers and staff fail separately and are fixed separately, so the
    figures stay separate — and `total` is their sum, not one of them."""
    org = make_org()
    staff = make_staff()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _plant_staff(staff["id"], when)

    c = _staff_client(make_staff, staff_login)
    d = c.get("/admin/v1/health/email-failures?days=3").json()
    today = [i for i in d["items"] if i["day"] == _day(when)]
    assert len(today) == 1, d
    assert today[0]["customer"] == 2, today
    assert today[0]["staff"] == 1, today
    assert today[0]["total"] == 3
    assert d["total"] == 3


def test_only_failed_markers_are_counted(make_org, make_staff, staff_login):
    """A pending marker has not failed — it has not been tried. A sent one
    succeeded. Counting either would report an outage that did not happen."""
    org = make_org()
    when = _ago(hours=1)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_PENDING)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_SENT)
    c = _staff_client(make_staff, staff_login)
    assert c.get("/admin/v1/health/email-failures?days=2").json()["total"] == 0


def test_a_failure_outside_the_window_is_not_counted(make_org, make_staff, staff_login):
    org = make_org()
    _plant_customer(org["org_id"], _admin_user_id(org), _ago(days=20))
    c = _staff_client(make_staff, staff_login)
    assert c.get("/admin/v1/health/email-failures?days=3").json()["total"] == 0
    assert c.get("/admin/v1/health/email-failures?days=30").json()["total"] == 1


# ── the resend ──────────────────────────────────────────────────────────────
def test_the_resend_restages_both_tables_for_that_day(make_org, make_staff, staff_login):
    """Re-staged means `email_pending` — the sweep's own probe — not a new row
    and not a second marker."""
    org = make_org()
    staff = make_staff()
    when = _ago(hours=3)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    sid = _plant_staff(staff["id"], when)

    c = _staff_client(make_staff, staff_login)
    r = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["customer"] == 1 and body["staff"] == 1 and body["restaged"] == 2

    assert _state(Notification, cid) == EMAIL_PENDING
    assert _state(StaffNotification, sid) == EMAIL_PENDING
    # and the count for that day is now zero, because nothing there has failed
    d = c.get("/admin/v1/health/email-failures?days=3").json()
    assert all(i["total"] == 0 for i in d["items"]), d


def test_the_resend_leaves_other_days_alone(make_org, make_staff, staff_login):
    """One day at a time, on purpose: "resend everything that ever failed" would
    mail a year-old sign-in alert to someone who has forgotten the laptop."""
    org = make_org()
    old = _ago(days=4)
    recent = _ago(hours=2)
    old_id = _plant_customer(org["org_id"], _admin_user_id(org), old)
    new_id = _plant_customer(org["org_id"], _admin_user_id(org), recent)

    c = _staff_client(make_staff, staff_login)
    c.post("/admin/v1/health/email-failures/resend?day=" + _day(recent))
    assert _state(Notification, new_id) == EMAIL_PENDING
    assert _state(Notification, old_id) == EMAIL_FAILED, \
        "a day nobody asked about was re-staged"


def test_the_resend_does_not_touch_a_marker_that_already_sent(make_org, make_staff, staff_login):
    org = make_org()
    when = _ago(hours=2)
    sent = _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_SENT)
    c = _staff_client(make_staff, staff_login)
    body = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when)).json()
    assert body["restaged"] == 0
    assert _state(Notification, sent) == EMAIL_SENT


def test_the_sweep_actually_picks_up_what_the_resend_staged(make_org, make_staff,
                                                            staff_login, monkeypatch):
    """THE POINT OF THE WHOLE THING. A flip that the worker's probe does not see
    is a button that reports success and changes nothing."""
    from app import email as email_mod
    from app import user_notifications as un

    org = make_org()
    when = _ago(hours=1)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)

    # the staff sign-in sends its own code e-mail, so the client is built BEFORE
    # send_email is captured — otherwise that code lands in `sent` and this test
    # counts it as the alert it is waiting for
    c = _staff_client(make_staff, staff_login)

    sent = []
    monkeypatch.setattr(email_mod, "send_email", lambda **kw: sent.append(kw) or True)

    db = SessionLocal()
    try:
        assert un.send_new_device_alerts(db) == 0, \
            "a FAILED marker must not be swept — only a pending one is"
    finally:
        db.close()

    assert c.post("/admin/v1/health/email-failures/resend?day="
                  + _day(when)).json()["restaged"] == 1

    db = SessionLocal()
    try:
        assert un.send_new_device_alerts(db) == 1, "the re-staged marker was not swept"
    finally:
        db.close()
    assert len(sent) == 1, sent
    assert _state(Notification, cid) == EMAIL_SENT


def test_one_more_attempt_is_all_it_is(make_org, make_staff, staff_login, monkeypatch):
    """No retry loop is introduced and none is implied. A send that fails again
    lands back on email_failed and stays there until a person presses again."""
    from app import email as email_mod
    from app import user_notifications as un

    org = make_org()
    when = _ago(hours=1)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    monkeypatch.setattr(email_mod, "send_email", lambda **kw: False)

    c = _staff_client(make_staff, staff_login)
    c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))
    db = SessionLocal()
    try:
        un.send_new_device_alerts(db)
    finally:
        db.close()
    assert _state(Notification, cid) == EMAIL_FAILED
    # still exactly one row, and it is counted again rather than lost
    assert c.get("/admin/v1/health/email-failures?days=2").json()["total"] == 1


def test_a_malformed_day_is_refused_rather_than_guessed(make_staff, staff_login):
    c = _staff_client(make_staff, staff_login)
    assert c.post("/admin/v1/health/email-failures/resend?day=yesterday").status_code == 422
    assert c.post("/admin/v1/health/email-failures/resend").status_code == 422


def test_the_resend_is_recorded_on_the_admin_chain(make_org, make_staff, staff_login):
    """Every staff write is chained. A resend mails real people; it is not a
    read."""
    org = make_org()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    c = _staff_client(make_staff, staff_login)
    c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))

    db = SessionLocal()
    try:
        row = db.execute(text(
            "SELECT action, target_type, target_id FROM admin_actions"
            " WHERE action = 'notifications.email_resend'"
            " ORDER BY created_at DESC LIMIT 1")).first()
    finally:
        db.close()
    assert row is not None, "the resend left no admin action"
    assert row[1] == "email_failed" and row[2] == _day(when)
# ── the security contract ───────────────────────────────────────────────────
# Review of tail-b4: this is the first mutating route on the health router, and
# the only one anywhere that makes the platform MAIL END USERS ACROSS EVERY
# TENANT. Acknowledging an alert already needs a step-up grant; sending mail on
# a customer's behalf is at least that dangerous.
def test_the_resend_needs_a_step_up_grant(make_org, make_staff, staff_login):
    """403 `step_up_required`, which the console's api() turns into a prompt and
    one retry. Without this the operator role alone could mail every tenant."""
    org = make_org()
    when = _ago(hours=2)
    row = _plant_customer(org["org_id"], _admin_user_id(org), when)
    s = make_staff(role="operator")
    c = staff_login(s["email"], s["password"], with_step_up=False)

    r = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "step_up_required", r.text
    assert _state(Notification, row) == EMAIL_FAILED, "a refused resend re-staged anyway"


def test_the_count_does_not_need_one(make_staff, staff_login):
    """Reading is not mailing. The gate belongs on the write, and putting it on
    the read would only train people to grant it."""
    s = make_staff(role="viewer")
    c = staff_login(s["email"], s["password"], with_step_up=False)
    assert c.get("/admin/v1/health/email-failures?days=14").status_code == 200


def test_a_viewer_cannot_resend(make_org, make_staff, staff_login):
    org = make_org()
    when = _ago(hours=2)
    row = _plant_customer(org["org_id"], _admin_user_id(org), when)
    s = make_staff(role="viewer")
    c = staff_login(s["email"], s["password"])
    r = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))
    assert r.status_code == 403, r.text
    assert _state(Notification, row) == EMAIL_FAILED


def test_an_operator_with_a_grant_can(make_org, make_staff, staff_login):
    """The other side of the two tests above — the gate must not be a wall."""
    org = make_org()
    when = _ago(hours=2)
    row = _plant_customer(org["org_id"], _admin_user_id(org), when)
    s = make_staff(role="operator")
    c = staff_login(s["email"], s["password"])
    r = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))
    assert r.status_code == 200, r.text
    assert _state(Notification, row) == EMAIL_PENDING


# ── the window is enforced, not just described ──────────────────────────────
# The docstring's reason for being per-day — "we do not mail a year-old alert
# about a forgotten laptop" — was a sentence and not a rule: the read side
# capped at 90 days and the resend accepted any date at all.
def test_a_day_older_than_the_window_is_refused(make_org, make_staff, staff_login):
    org = make_org()
    old = _ago(days=120)
    row = _plant_customer(org["org_id"], _admin_user_id(org), old)
    c = _staff_client(make_staff, staff_login)
    r = c.post("/admin/v1/health/email-failures/resend?day=" + _day(old))
    assert r.status_code == 422, r.text
    assert "90" in r.json()["detail"], r.text
    assert _state(Notification, row) == EMAIL_FAILED, \
        "a day the count cannot even show was re-staged"


def test_a_future_day_is_refused(make_staff, staff_login):
    """Nothing has failed tomorrow."""
    c = _staff_client(make_staff, staff_login)
    ahead = (datetime.now(timezone.utc) + timedelta(days=1)).date().isoformat()
    r = c.post("/admin/v1/health/email-failures/resend?day=" + ahead)
    assert r.status_code == 422 and "future" in r.json()["detail"], r.text


def test_the_edges_of_the_window_are_the_edges(make_org, make_staff, staff_login):
    """89 days is inside, 90 is not — pinned so the bound cannot drift by one
    without someone deciding to move it."""
    org = make_org()
    inside, outside = _ago(days=89), _ago(days=90)
    keep = _plant_customer(org["org_id"], _admin_user_id(org), inside)
    drop = _plant_customer(org["org_id"], _admin_user_id(org), outside)
    c = _staff_client(make_staff, staff_login)
    assert c.post("/admin/v1/health/email-failures/resend?day="
                  + _day(inside)).status_code == 200
    assert c.post("/admin/v1/health/email-failures/resend?day="
                  + _day(outside)).status_code == 422
    assert _state(Notification, keep) == EMAIL_PENDING
    assert _state(Notification, drop) == EMAIL_FAILED


def test_the_resend_window_is_the_count_window(make_staff, staff_login):
    """One constant, so the two cannot drift apart again: you must not be able
    to re-stage a day the count is unable to show you."""
    from app.routers import admin_health

    c = _staff_client(make_staff, staff_login)
    assert admin_health._FAILURE_WINDOW_DAYS == 90
    over = c.get("/admin/v1/health/email-failures?days="
                 + str(admin_health._FAILURE_WINDOW_DAYS + 1))
    assert over.status_code == 422, "the count's cap moved off the constant"


# ── the audit row ───────────────────────────────────────────────────────────
def test_the_audit_row_records_where_it_came_from(make_org, make_staff, staff_login):
    """41 of 43 record_admin_action call sites pass client_ip. For the one route
    that mails end users, "who" without "from where" is half a record."""
    org = make_org()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    c = _staff_client(make_staff, staff_login)
    c.post("/admin/v1/health/email-failures/resend?day=" + _day(when),
           headers={"X-Forwarded-For": "203.0.113.42"})   # nginx overwrites it with the one client (L46 · #485)

    db = SessionLocal()
    try:
        row = db.execute(text(
            "SELECT ip, detail FROM admin_actions"
            " WHERE action = 'notifications.email_resend'"
            " ORDER BY created_at DESC LIMIT 1")).first()
    finally:
        db.close()
    assert row is not None
    assert row[0] == "203.0.113.42", \
        f"the client nginx named, as uvicorn resolved it, is the row's address; got {row[0]!r}"
    assert row[1]["restaged"] == 1
