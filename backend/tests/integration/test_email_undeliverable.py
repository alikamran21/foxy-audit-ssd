"""#405 · an e-mail that can NEVER be sent is not the same fact as one that
failed this time, and the difference is now a word.

`send_new_device_alert` refuses to send when there is nobody to send to: the
org row is gone, suspended or soft-deleted, or the user row is gone or
disabled. It used to return a bare 0 for that, exactly as it does for a mail
outage, so the sweep wrote `email_failed` either way. The admin console counted
those days, offered a resend, the resend flipped the marker back to
`email_pending`, the sweep re-failed it within five seconds and the day never
cleared — an operator re-failing the same marker forever, unable to tell it
from the sixty-second outage the card exists for.

The sender now returns the STATE it earned rather than a count, and the
terminal one has its own word:

    email_pending -> email_sent          the mailer took it
                  -> email_failed        retryable: it was tried and did not go
                  -> email_undeliverable terminal: there is no mailbox

⚠ THE ALERT IS NOT LOST in the terminal case. The in-app `notifications` row
stands and the workspace still lists it; it is the E-MAIL that stops. Every
test below that asserts `email_undeliverable` also asserts the row is still
there.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_email_undeliverable.py -q
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app import user_notifications as un
from app.db import SessionLocal
from app.models import Notification, StaffNotification
from app.user_notifications import (
    EMAIL_FAILED, EMAIL_PENDING, EMAIL_SENT, EMAIL_UNDELIVERABLE,
    NEW_DEVICE_KIND, STAFF_NEW_DEVICE_KIND,
)


def _ago(**kw) -> datetime:
    """Taken INSIDE the test, never at import (#400/#401)."""
    return datetime.now(timezone.utc) - timedelta(**kw)


def _admin_user_id(org):
    db = SessionLocal()
    try:
        return str(db.execute(
            text("SELECT id FROM users WHERE email = :e"),
            {"e": org["admin_email"]}).scalar_one())
    finally:
        db.close()


def _plant_customer(org_id, user_id, when, state=EMAIL_PENDING):
    """A marker with no session row behind it — `target_id` names a session that
    was purged, which the sweep already handles by saying "not recorded". What
    is under test here is the RECIPIENT, not the device details."""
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


def _plant_staff(staff_id, when, state=EMAIL_PENDING):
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


def _sql(stmt, **params):
    db = SessionLocal()
    try:
        db.execute(text(stmt), params)
        db.commit()
    finally:
        db.close()


def _day(when):
    return when.astimezone(timezone.utc).date().isoformat()


def _staff_client(make_staff, staff_login):
    s = make_staff()
    return staff_login(s["email"], s["password"])


def _sweep(monkeypatch, *, staff=False, mailer=True):
    """Run one sweep with the mailer stubbed. Returns the calls it made."""
    calls = []
    monkeypatch.setattr(un.email_mod, "send_email",
                        lambda **kw: (calls.append(kw), mailer)[1])
    db = SessionLocal()
    try:
        (un.send_staff_device_alerts if staff else un.send_new_device_alerts)(db)
    finally:
        db.close()
    return calls


# ── the four ways a customer alert has nobody to reach ──────────────────────
def test_a_suspended_org_is_undeliverable_not_failed(make_org, monkeypatch):
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))
    _sql("UPDATE organizations SET suspended = true WHERE id = CAST(:i AS uuid)",
         i=org["org_id"])

    assert _sweep(monkeypatch) == [], "a suspended org must not be mailed"
    assert _state(Notification, mid) == EMAIL_UNDELIVERABLE


def test_a_soft_deleted_org_is_undeliverable_not_failed(make_org, monkeypatch):
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))
    _sql("UPDATE organizations SET deleted_at = now() WHERE id = CAST(:i AS uuid)",
         i=org["org_id"])

    assert _sweep(monkeypatch) == []
    assert _state(Notification, mid) == EMAIL_UNDELIVERABLE


def test_a_disabled_user_is_undeliverable_not_failed(make_org, monkeypatch):
    org = make_org()
    uid = _admin_user_id(org)
    mid = _plant_customer(org["org_id"], uid, _ago(hours=1))
    _sql("UPDATE users SET disabled = true WHERE id = CAST(:i AS uuid)", i=uid)

    assert _sweep(monkeypatch) == []
    assert _state(Notification, mid) == EMAIL_UNDELIVERABLE


def test_a_disabled_staff_account_is_undeliverable_not_failed(make_staff, monkeypatch):
    s = make_staff(role="operator")
    mid = _plant_staff(s["id"], _ago(hours=1))
    _sql("UPDATE staff_users SET disabled = true WHERE id = CAST(:i AS uuid)", i=s["id"])

    assert _sweep(monkeypatch, staff=True) == []
    assert _state(StaffNotification, mid) == EMAIL_UNDELIVERABLE


# ── THE DISCRIMINATION. Without this the new word is decoration ─────────────
def test_a_mail_outage_stays_retryable(make_org, monkeypatch):
    """The whole point. A live org whose mailer refuses the message earns
    `email_failed` and a resend, exactly as before — the terminal word must not
    swallow the case the card was built for."""
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))

    calls = _sweep(monkeypatch, mailer=False)
    assert len(calls) == 1, "a live recipient must still be attempted"
    assert _state(Notification, mid) == EMAIL_FAILED


def test_an_exception_in_the_sender_stays_retryable(make_org, monkeypatch):
    """The sender never reached its verdict, so the marker cannot claim there is
    nobody to send to."""
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))

    def _down(**kw):
        raise RuntimeError("mail provider is down")
    monkeypatch.setattr(un.email_mod, "send_email", _down)
    db = SessionLocal()
    try:
        un.send_new_device_alerts(db)
    finally:
        db.close()
    assert _state(Notification, mid) == EMAIL_FAILED


def test_a_live_org_still_sends(make_org, monkeypatch):
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))
    assert len(_sweep(monkeypatch)) == 1
    assert _state(Notification, mid) == EMAIL_SENT


# ── the in-app alert is not what stopped ────────────────────────────────────
def test_the_in_app_notification_row_survives_an_undeliverable_email(make_org, monkeypatch):
    """`email_undeliverable` is a fact about the E-MAIL. The workspace's own
    notification is the same row and is still listed."""
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1))
    _sql("UPDATE users SET disabled = true WHERE id = CAST(:i AS uuid)",
         i=_admin_user_id(org))
    _sweep(monkeypatch)

    db = SessionLocal()
    try:
        row = db.get(Notification, uuid.UUID(mid))
        assert row is not None, "the alert row was deleted, not just un-mailed"
        assert row.kind == NEW_DEVICE_KIND
        assert row.title == "New sign-in from an unfamiliar device"
    finally:
        db.close()


# ── the sweep never reads a terminal marker again ───────────────────────────
def test_an_undeliverable_marker_is_never_swept_again(make_org, monkeypatch):
    org = make_org()
    mid = _plant_customer(org["org_id"], _admin_user_id(org), _ago(hours=1),
                          state=EMAIL_UNDELIVERABLE)
    assert _sweep(monkeypatch) == [], "a terminal marker was picked up by the sweep"
    assert _state(Notification, mid) == EMAIL_UNDELIVERABLE


# ── the count keeps them apart ──────────────────────────────────────────────
def test_the_count_reports_undeliverable_beside_failed_not_inside_it(
        make_org, make_staff, staff_login):
    """`total` keeps meaning what the resend acts on. If the terminal ones were
    added into it, the card would go on offering a button that cannot work."""
    org = make_org()
    staff = make_staff()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_FAILED)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_UNDELIVERABLE)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_UNDELIVERABLE)
    _plant_staff(staff["id"], when, state=EMAIL_UNDELIVERABLE)

    c = _staff_client(make_staff, staff_login)
    d = c.get("/admin/v1/health/email-failures?days=3").json()
    day, = [i for i in d["items"] if i["day"] == _day(when)]
    assert day["customer"] == 1 and day["staff"] == 0
    assert day["total"] == 1, "a terminal marker was counted as retryable"
    assert day["customer_undeliverable"] == 2
    assert day["staff_undeliverable"] == 1
    assert day["undeliverable"] == 3
    assert d["total"] == 1
    assert d["undeliverable_total"] == 3


def test_a_pending_or_sent_marker_is_neither(make_org, make_staff, staff_login):
    """Only the two outcomes that did not go are on this card."""
    org = make_org()
    when = _ago(hours=1)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_PENDING)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_SENT)

    c = _staff_client(make_staff, staff_login)
    d = c.get("/admin/v1/health/email-failures?days=2").json()
    assert d["total"] == 0 and d["undeliverable_total"] == 0, d


# ── the resend never re-stages a terminal marker, and says so ───────────────
def test_the_resend_leaves_an_undeliverable_marker_alone(make_org, make_staff, staff_login):
    """THE LOOP THIS ENTRY EXISTS TO END. Flipping it back to pending only
    re-fails it five seconds later."""
    org = make_org()
    staff = make_staff()
    when = _ago(hours=2)
    dead = _plant_customer(org["org_id"], _admin_user_id(org), when,
                           state=EMAIL_UNDELIVERABLE)
    dead_staff = _plant_staff(staff["id"], when, state=EMAIL_UNDELIVERABLE)
    live = _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_FAILED)

    c = _staff_client(make_staff, staff_login)
    body = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when)).json()

    assert body["restaged"] == 1, body
    assert body["undeliverable"] == 2, "the skipped terminal markers are not reported"
    assert _state(Notification, dead) == EMAIL_UNDELIVERABLE
    assert _state(StaffNotification, dead_staff) == EMAIL_UNDELIVERABLE
    assert _state(Notification, live) == EMAIL_PENDING


def test_a_day_with_only_undeliverable_markers_says_so_rather_than_nothing(
        make_org, make_staff, staff_login):
    """Pressing resend on such a day must not report a cheerful zero that reads
    as "another operator got there first"."""
    org = make_org()
    when = _ago(hours=3)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_UNDELIVERABLE)

    c = _staff_client(make_staff, staff_login)
    body = c.post("/admin/v1/health/email-failures/resend?day=" + _day(when)).json()
    assert body["restaged"] == 0
    assert body["undeliverable"] == 1


def test_the_resend_records_what_it_skipped_on_the_admin_chain(
        make_org, make_staff, staff_login):
    """Every staff write is chained, and "I pressed it and nothing moved" is
    exactly the record an operator later needs."""
    org = make_org()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when, state=EMAIL_UNDELIVERABLE)

    c = _staff_client(make_staff, staff_login)
    c.post("/admin/v1/health/email-failures/resend?day=" + _day(when))

    db = SessionLocal()
    try:
        detail = db.execute(text(
            "SELECT detail FROM admin_actions WHERE action = 'notifications.email_resend' "
            "ORDER BY created_at DESC LIMIT 1")).scalar_one()
    finally:
        db.close()
    assert detail["restaged"] == 0
    assert detail["undeliverable"] == 1
