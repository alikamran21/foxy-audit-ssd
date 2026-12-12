"""#408 · `email_undeliverable` is terminal for five causes; two of them are a
switch somebody can throw, and an operator can now send those anyway.

⚠ THE SPEC WAS MAIN'S, NOT THE EXECUTOR'S. [[#405]]'s prompt asked for "a
distinct TERMINAL state" and lumped the five together. Three are final — the org
row is gone, the org is soft-deleted, the user row is gone — and there is no
address left to type. Two are not: an org `suspended` for billing can be
un-suspended, and a `disabled` user can be re-enabled. For those the mailbox
still exists; the platform simply decided not to write to it, and until now no
human could decide otherwise. The old `email_failed` was at least retryable.

⚠ AND ONE CORRECTION TO THAT COUNT, MEASURED HERE. Of the three finals, only
the SOFT-DELETED org is reachable while a marker exists. `notifications.org_id`
and `.user_id` are plain foreign keys with no `ON DELETE` action, and
`purge_deleted_workspaces` deletes `notifications` in the same transaction as
the `organizations` row — so a marker cannot outlive either parent. In practice
the card's final class is one cause plus a marker whose `user_id` is NULL. The
senders' two `is None` refusals stay, because they are a public function's
argument checks and a hard-delete path added later would need them;
`test_a_recipient_row_cannot_outlive_its_marker` pins the schema fact they rest
on, so a migration that adds a cascade is not a silent change to what this card
calls final.

WHAT DID NOT CHANGE, AND SHOULD NOT. The automatic path still refuses both. A
new-device alert e-mailed five days late, after a suspension ends, has lost most
of its value, and the in-app `notifications` row is already waiting in the
workspace when the user next signs in — so nothing is auto-sent on un-suspend
and no sixth marker word was minted. What was missing was an operator with the
facts being able to act, and being able to see which case they were looking at.

TWO SHAPES WORTH STATING, because either could have gone the other way:

1 · THE DISTINCTION IS DERIVED, NOT STORED. Reversibility is a property of NOW.
    A workspace un-suspended an hour ago is sendable today, and a word written
    by last Tuesday's sweep would still be saying it is not. `forceable_*` joins
    the marker to the org and user rows at read time, so it needs no migration,
    no change to 0081's index predicate, and it cannot go stale.

2 · THE OVERRIDE SENDS; IT DOES NOT RE-STAGE. Flipping these back to
    `email_pending` hands them to a sweep that re-derives the same refusal five
    seconds later — the forever-loop #405 closed. And a forced send the mailer
    refuses stays `email_undeliverable` rather than becoming `email_failed`,
    because that word promises a resend button that would never work.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_email_force_send.py -q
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


def _plant_customer(org_id, user_id, when, state=EMAIL_UNDELIVERABLE):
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


def _plant_staff(staff_id, when, state=EMAIL_UNDELIVERABLE):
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


def _mailer(monkeypatch, ok=True):
    """Stub the mailer and return the calls it took."""
    calls = []
    monkeypatch.setattr(un.email_mod, "send_email",
                        lambda **kw: (calls.append(kw), ok)[1])
    return calls


def _row_for(client, when, days=3):
    d = client.get(f"/admin/v1/health/email-failures?days={days}").json()
    rows = [i for i in d["items"] if i["day"] == _day(when)]
    assert len(rows) == 1, d
    return rows[0], d


# ── which of the five causes a human can still reach ────────────────────────
def test_a_suspended_org_is_terminal_but_reachable(make_org, make_staff, staff_login):
    """The billing switch. The mailbox is there; nobody was going to write to
    it again."""
    org = make_org()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    row, d = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["customer_undeliverable"] == 1, row
    assert row["customer_forceable"] == 1, "a suspension is reversible and was not offered"
    assert row["forceable"] == 1 and d["forceable_total"] == 1


def test_a_disabled_user_is_terminal_but_reachable(make_org, make_staff, staff_login):
    org = make_org()
    when = _ago(hours=2)
    uid = _admin_user_id(org)
    _plant_customer(org["org_id"], uid, when)
    _sql("UPDATE users SET disabled = true WHERE id = :i", i=uid)

    row, _ = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["customer_undeliverable"] == 1 and row["customer_forceable"] == 1


def test_a_disabled_staff_account_is_terminal_but_reachable(make_staff, staff_login):
    victim = make_staff()
    when = _ago(hours=2)
    _plant_staff(victim["id"], when)
    _sql("UPDATE staff_users SET disabled = true WHERE id = :i", i=victim["id"])

    row, _ = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["staff_undeliverable"] == 1 and row["staff_forceable"] == 1


def test_a_soft_deleted_org_is_final(make_org, make_staff, staff_login):
    """The workspace asked to be deleted and is on its way to purge. There is a
    row and an address, and sending to it anyway is not an override, it is a
    breach of what the deletion meant."""
    org = make_org()
    when = _ago(hours=2)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET deleted_at = now() WHERE id = :i", i=org["org_id"])

    row, d = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["customer_undeliverable"] == 1, row
    assert row["customer_forceable"] == 0, "a soft-deleted workspace was offered a send"
    assert d["forceable_total"] == 0


def test_a_marker_with_no_recipient_at_all_is_final(make_org, make_staff, staff_login):
    """`notifications.user_id` is nullable, and a marker pointing at nobody has
    no address. The INNER JOIN is what makes it final, and it has to, because
    the sender would raise on `uuid.UUID(str(None))` rather than refuse."""
    org = make_org()
    when = _ago(hours=2)
    mid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE notifications SET user_id = NULL WHERE id = :i", i=mid)

    row, _ = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["customer_undeliverable"] == 1, row
    assert row["customer_forceable"] == 0, "a marker with no recipient was offered a send"


def test_a_recipient_row_cannot_outlive_its_marker(make_org):
    """⚠ MEASURED, AND IT CORRECTS #408's OWN FRAMING.

    The entry lists three final causes — the org row is gone, the org is
    soft-deleted, the user row is gone. Only the middle one is REACHABLE while
    the marker exists. `notifications.org_id` and `notifications.user_id` both
    carry a plain foreign key with no `ON DELETE` action, so the row cannot be
    repointed at a stranger and the parent cannot be deleted out from under it;
    and `purge_deleted_workspaces` deletes every `org_id`-bearing table —
    `notifications` among them — inside the same transaction as the
    `organizations` row, so the marker goes WITH the workspace rather than
    outliving it.

    The two `is None` refusals in the senders are therefore defensive rather
    than live: `send_new_device_alert` is a public function that takes an item
    dict, and a hard-delete path added later would need them. They are kept and
    tested at the unit level above (`test_force_moves_the_two_reversible...`,
    which calls the sender directly). This test pins the SCHEMA fact those
    refusals rest on, so a migration that adds `ON DELETE SET NULL` or drops the
    keys — which 0078 did to six other references onto `organizations` — is not
    a silent change to what "final" means on this card.
    """
    db = SessionLocal()
    try:
        defs = dict(db.execute(text(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid = 'notifications'::regclass AND contype = 'f'")).all())
    finally:
        db.close()
    assert "notifications_org_id_fkey" in defs, (
        "the org reference is no longer a foreign key, so a marker CAN outlive "
        "its workspace and the sender's `org is None` refusal is now live")
    assert "notifications_user_id_fkey" in defs, (
        "the user reference is no longer a foreign key")
    for name, ddl in defs.items():
        assert "ON DELETE" not in ddl, (
            f"{name} gained an ON DELETE action: {ddl}. A cascade or a SET NULL "
            "changes which markers this card can reach, and the reasoning in "
            "`forceable_customer_alerts` has to be re-read.")

    from app.usage import WORKSPACE_PURGE_KEEPS
    assert "notifications" not in WORKSPACE_PURGE_KEEPS, (
        "notifications are now kept past a workspace purge, so a marker CAN "
        "outlive its org row")


def test_a_condition_that_has_since_cleared_reads_as_reachable(
        make_org, make_staff, staff_login):
    """THE REASON THIS IS DERIVED AND NOT STORED. The sweep wrote the marker
    while the workspace was suspended; the workspace has since come back. A word
    frozen at sweep time would still say "no mailbox", and nothing would ever
    send that alert. The join answers for TODAY."""
    org = make_org()
    when = _ago(hours=2)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = false WHERE id = :i", i=org["org_id"])

    row, _ = _row_for(_staff_client(make_staff, staff_login), when)
    assert row["customer_forceable"] == 1, (
        "an un-suspended workspace still reads as unreachable")


# ── the automatic path is unchanged ─────────────────────────────────────────
def test_the_sweep_still_refuses_every_one_of_the_five(make_org, make_staff, monkeypatch):
    """`force` defaults off, and nothing on the automatic path passes it. The
    default is the #405 behaviour, byte for byte."""
    org = make_org()
    uid = _admin_user_id(org)
    calls = _mailer(monkeypatch)

    db = SessionLocal()
    try:
        _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid}) == EMAIL_UNDELIVERABLE
        _sql("UPDATE organizations SET suspended = false, deleted_at = now() "
             "WHERE id = :i", i=org["org_id"])
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid}) == EMAIL_UNDELIVERABLE
        _sql("UPDATE organizations SET deleted_at = NULL WHERE id = :i", i=org["org_id"])
        _sql("UPDATE users SET disabled = true WHERE id = :i", i=uid)
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid}) == EMAIL_UNDELIVERABLE
        assert un.send_new_device_alert(
            db, {"org_id": str(uuid.uuid4()), "user_id": uid}) == EMAIL_UNDELIVERABLE
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": str(uuid.uuid4())}
        ) == EMAIL_UNDELIVERABLE
    finally:
        db.close()
    assert calls == [], "the automatic path sent an e-mail it should have refused"


def test_the_SWEEP_does_not_force_even_though_the_sender_can(
        make_org, make_staff, monkeypatch):
    """⚠ THROUGH THE SWEEP, NOT THROUGH THE SENDER.

    The test above calls `send_new_device_alert` directly, which proves the
    DEFAULT of one keyword argument and nothing about who passes it. Adding
    `force=True` to the sweep's own call site left that test, and every other
    test in this file, green — measured by planting exactly that mutation. The
    same shape as register #246: a guard structurally unable to see the path it
    claims to guard. This one runs the real sweep.
    """
    org = make_org()
    when = _ago(hours=1)
    mid = _plant_customer(org["org_id"], _admin_user_id(org), when,
                          state=EMAIL_PENDING)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])
    calls = _mailer(monkeypatch)

    db = SessionLocal()
    try:
        assert un.send_new_device_alerts(db) == 0
    finally:
        db.close()
    assert calls == [], (
        "the automatic sweep e-mailed a suspended workspace. The override is "
        "an OPERATOR's decision; auto-sending on un-suspend is the burst of "
        "stale security mail #408 declined")
    assert _state(Notification, mid) == EMAIL_UNDELIVERABLE


def test_the_STAFF_SWEEP_does_not_force_either(make_staff, monkeypatch):
    """The staff twin, for the same reason and against the same mutation."""
    victim = make_staff()
    when = _ago(hours=1)
    mid = _plant_staff(victim["id"], when, state=EMAIL_PENDING)
    _sql("UPDATE staff_users SET disabled = true WHERE id = :i", i=victim["id"])
    calls = _mailer(monkeypatch)

    db = SessionLocal()
    try:
        assert un.send_staff_device_alerts(db) == 0
    finally:
        db.close()
    assert calls == [], "the staff sweep e-mailed a disabled account"
    assert _state(StaffNotification, mid) == EMAIL_UNDELIVERABLE


def test_force_moves_the_two_reversible_refusals_and_no_others(
        make_org, make_staff, monkeypatch):
    """The override can never conjure a recipient. A missing row and a
    soft-deleted workspace refuse under force too."""
    org = make_org()
    uid = _admin_user_id(org)
    calls = _mailer(monkeypatch)

    db = SessionLocal()
    try:
        _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid}, force=True) == EMAIL_SENT
        _sql("UPDATE organizations SET suspended = false WHERE id = :i", i=org["org_id"])
        _sql("UPDATE users SET disabled = true WHERE id = :i", i=uid)
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid}, force=True) == EMAIL_SENT
        _sql("UPDATE users SET disabled = false WHERE id = :i", i=uid)

        _sql("UPDATE organizations SET deleted_at = now() WHERE id = :i", i=org["org_id"])
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": uid},
            force=True) == EMAIL_UNDELIVERABLE, "a soft-deleted org was e-mailed"
        _sql("UPDATE organizations SET deleted_at = NULL WHERE id = :i", i=org["org_id"])
        assert un.send_new_device_alert(
            db, {"org_id": str(uuid.uuid4()), "user_id": uid},
            force=True) == EMAIL_UNDELIVERABLE
        assert un.send_new_device_alert(
            db, {"org_id": org["org_id"], "user_id": str(uuid.uuid4())},
            force=True) == EMAIL_UNDELIVERABLE
    finally:
        db.close()
    assert len(calls) == 2, calls


def test_force_moves_only_the_disabled_staff_refusal(make_staff, monkeypatch):
    victim = make_staff()
    calls = _mailer(monkeypatch)
    db = SessionLocal()
    try:
        _sql("UPDATE staff_users SET disabled = true WHERE id = :i", i=victim["id"])
        assert un.send_staff_device_alert(
            db, {"staff_user_id": victim["id"]}) == EMAIL_UNDELIVERABLE
        assert un.send_staff_device_alert(
            db, {"staff_user_id": victim["id"]}, force=True) == EMAIL_SENT
        assert un.send_staff_device_alert(
            db, {"staff_user_id": str(uuid.uuid4())}, force=True) == EMAIL_UNDELIVERABLE
    finally:
        db.close()
    assert len(calls) == 1, calls


# ── the route ───────────────────────────────────────────────────────────────
def test_send_anyway_sends_both_tables_and_flips_the_markers(
        make_org, make_staff, staff_login, monkeypatch):
    org = make_org()
    victim = make_staff()
    when = _ago(hours=3)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    sid = _plant_staff(victim["id"], when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])
    _sql("UPDATE staff_users SET disabled = true WHERE id = :i", i=victim["id"])

    # built BEFORE the mailer is captured: the staff sign-in mails its own code
    c = _staff_client(make_staff, staff_login)
    calls = _mailer(monkeypatch)

    r = c.post("/admin/v1/health/email-failures/force-send?day=" + _day(when))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["customer"] == 1 and body["staff"] == 1, body
    assert body["sent"] == 2 and body["failed"] == 0 and body["remaining"] == 0

    assert _state(Notification, cid) == EMAIL_SENT
    assert _state(StaffNotification, sid) == EMAIL_SENT
    assert len(calls) == 2, calls
    # and the day is clear: nothing terminal is left to report
    row, _ = _row_for(c, when)
    assert row["undeliverable"] == 0 and row["forceable"] == 0, row


def test_a_forced_send_the_mailer_refuses_stays_terminal(
        make_org, make_staff, staff_login, monkeypatch):
    """NOT `email_failed`. That word means "the automatic path will try again if
    an operator asks" — and for a suspended workspace it never will, so the
    resend button it would earn is a button that cannot work."""
    org = make_org()
    when = _ago(hours=3)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    _mailer(monkeypatch, ok=False)

    body = c.post("/admin/v1/health/email-failures/force-send?day="
                  + _day(when)).json()
    assert body["sent"] == 0 and body["failed"] == 1, body
    assert _state(Notification, cid) == EMAIL_UNDELIVERABLE, (
        "a refused forced send became retryable, which offers a resend that "
        "the sweep will refuse all over again")


def test_send_anyway_never_reaches_a_final_marker(
        make_org, make_staff, staff_login, monkeypatch):
    """The console hides the button; this is why hiding it is enough."""
    org = make_org()
    when = _ago(hours=3)
    cid = _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET deleted_at = now() WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    calls = _mailer(monkeypatch)
    body = c.post("/admin/v1/health/email-failures/force-send?day="
                  + _day(when)).json()
    assert body["sent"] == 0 and body["failed"] == 0, body
    assert _state(Notification, cid) == EMAIL_UNDELIVERABLE
    assert calls == [], "a soft-deleted workspace was e-mailed by the override"


def test_send_anyway_leaves_the_retryable_markers_to_the_resend(
        make_org, make_staff, staff_login, monkeypatch):
    """Two buttons, two filters, no overlap. `email_failed` is the resend's."""
    org = make_org()
    when = _ago(hours=3)
    failed = _plant_customer(org["org_id"], _admin_user_id(org), when,
                             state=EMAIL_FAILED)
    pending = _plant_customer(org["org_id"], _admin_user_id(org), when,
                              state=EMAIL_PENDING)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    _mailer(monkeypatch)
    body = c.post("/admin/v1/health/email-failures/force-send?day="
                  + _day(when)).json()
    assert body["sent"] == 0, body
    assert _state(Notification, failed) == EMAIL_FAILED
    assert _state(Notification, pending) == EMAIL_PENDING


def test_send_anyway_leaves_other_days_alone(make_org, make_staff, staff_login,
                                             monkeypatch):
    org = make_org()
    old, recent = _ago(days=4), _ago(hours=2)
    old_id = _plant_customer(org["org_id"], _admin_user_id(org), old)
    new_id = _plant_customer(org["org_id"], _admin_user_id(org), recent)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    _mailer(monkeypatch)
    c.post("/admin/v1/health/email-failures/force-send?day=" + _day(recent))
    assert _state(Notification, new_id) == EMAIL_SENT
    assert _state(Notification, old_id) == EMAIL_UNDELIVERABLE, \
        "a day nobody asked about was sent"


def test_the_day_window_is_the_same_one_the_resend_enforces(make_staff, staff_login):
    """One rule, one constant. You cannot send a day the count cannot show you,
    and nothing has failed tomorrow."""
    c = _staff_client(make_staff, staff_login)
    base = "/admin/v1/health/email-failures/force-send?day="
    tomorrow = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
    assert c.post(base + tomorrow).status_code == 422
    assert c.post(base + "not-a-date").status_code == 422
    old = (datetime.now(timezone.utc).date() - timedelta(days=200)).isoformat()
    assert c.post(base + old).status_code == 422


def test_send_anyway_needs_step_up_and_the_operator_role(make_staff, staff_login):
    """The same grant as the resend: this mails end users across every tenant,
    and it does so past a refusal the platform itself wrote down."""
    day = datetime.now(timezone.utc).date().isoformat()
    path = "/admin/v1/health/email-failures/force-send?day=" + day

    s = make_staff()
    no_grant = staff_login(s["email"], s["password"], with_step_up=False)
    r = no_grant.post(path)
    assert r.status_code == 403 and "step_up" in r.text, r.text

    viewer = make_staff(role="viewer")
    c = staff_login(viewer["email"], viewer["password"])
    assert c.post(path).status_code == 403


def _actions(action=None):
    db = SessionLocal()
    try:
        sql = ("SELECT seq, action, target_type, target_id, detail, ip "
               "FROM admin_actions WHERE action LIKE 'notifications.email_force%' ")
        if action:
            sql = sql.replace("LIKE 'notifications.email_force%'", "= :a")
        rows = db.execute(text(sql + "ORDER BY seq"),
                          {"a": action} if action else {}).mappings().all()
    finally:
        db.close()
    return [dict(r) for r in rows]


def test_the_override_is_recorded_as_a_forced_send_on_the_admin_chain(
        make_org, make_staff, staff_login, monkeypatch):
    """An override that reads on the chain as an ordinary resend is an override
    nobody can review afterwards — and one that is recorded only AFTER the mail
    has gone is one a chain timeout can erase entirely.

    TWO ROWS, in order: the INTENT (what is about to be attempted) and the
    RESULT (what happened). See the route's docstring for why it cannot be one.
    """
    org = make_org()
    when = _ago(hours=3)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    _mailer(monkeypatch)
    c.post("/admin/v1/health/email-failures/force-send?day=" + _day(when))

    rows = _actions()
    assert [r["action"] for r in rows] == ["notifications.email_force_send",
                                           "notifications.email_force_send_result"], rows
    intent, outcome = rows
    assert intent["seq"] < outcome["seq"], "the outcome chained before the intent"
    for row in rows:
        assert row["target_type"] == EMAIL_UNDELIVERABLE
        assert row["target_id"] == _day(when)
        assert row["detail"]["forced"] is True, row["detail"]
        assert row["ip"], "the one route that mails end users recorded no client IP"
    assert intent["detail"]["phase"] == "intent"
    assert intent["detail"]["planned"] == 1 and intent["detail"]["customer"] == 1
    assert outcome["detail"]["phase"] == "result"
    assert outcome["detail"]["sent"] == 1 and outcome["detail"]["customer"] == 1


def test_the_intent_row_is_already_durable_when_the_first_e_mail_leaves(
        make_org, make_staff, staff_login, monkeypatch):
    """⚠ THE POINT OF THE ORDERING, DRIVEN RATHER THAN READ.

    `_flip` commits per marker because an e-mail cannot be rolled back. That
    makes every send a commit, and `record_admin_action`'s contract is that
    nothing has committed before it runs — its timeout answers \"Nothing was
    changed; try again\", which is a lie once a marker has moved. The first
    draft of this route recorded after the sends and broke exactly that.

    A source scan (`test_nothing_commits_before_it_records`) catches the
    ordering. This catches the PROPERTY: at the instant the mailer is called,
    the audit row must already be visible to a SEPARATE connection — i.e.
    committed, not merely staged in the route's session.
    """
    org = make_org()
    when = _ago(hours=3)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)

    seen = []

    def _send(**kw):
        # another connection entirely: it can only see COMMITTED rows
        seen.append([r["action"] for r in _actions()])
        return True

    monkeypatch.setattr(un.email_mod, "send_email", _send)
    c.post("/admin/v1/health/email-failures/force-send?day=" + _day(when))

    assert seen, "the mailer was never called, so this proves nothing"
    assert seen[0] == ["notifications.email_force_send"], (
        "the audit row was not committed before the first e-mail left: another "
        "connection saw %r. A crash here leaves mail sent with no record of who "
        "sent it." % (seen[0],))


def test_the_chain_lock_is_not_held_across_the_sends(
        make_org, make_staff, staff_login, monkeypatch):
    """⚠ THE SECOND REASON THE INTENT COMMIT IS NOT OPTIONAL.

    `record_admin_action` serialises the platform chain until the CALLER's
    transaction ends, so slow work between the record and the commit blocks
    every staff action and every staff sign-in — the lesson
    `admin_anchors.reanchor` learned holding it across a 180-second receipt
    wait. Up to FORCE_SEND_LIMIT network sends is exactly that shape.

    Driven: while the mailer is running, a SECOND writer must be able to append
    to the chain. If the route still held the lock it would block until the
    route finished.
    """
    org = make_org()
    when = _ago(hours=3)
    _plant_customer(org["org_id"], _admin_user_id(org), when)
    _sql("UPDATE organizations SET suspended = true WHERE id = :i", i=org["org_id"])

    c = _staff_client(make_staff, staff_login)
    bystander = make_staff()
    wrote = []

    def _send(**kw):
        from app.admin_audit import record_admin_action
        from app.models import StaffUser
        db = SessionLocal()
        try:
            db.execute(text("SET LOCAL lock_timeout = '3000ms'"))
            record_admin_action(
                db, db.get(StaffUser, uuid.UUID(bystander["id"])), "test.bystander")
            db.commit()
            wrote.append(True)
        except Exception as exc:                # noqa: BLE001
            db.rollback()
            wrote.append(exc)
        finally:
            db.close()
        return True

    monkeypatch.setattr(un.email_mod, "send_email", _send)
    r = c.post("/admin/v1/health/email-failures/force-send?day=" + _day(when))
    assert r.status_code == 200, r.text
    assert wrote and wrote[0] is True, (
        "another staff action could not reach the admin chain while this route "
        "was sending: %r. The route is holding the chain lock across its network "
        "sends, which queues every staff sign-in behind it." % (wrote,))


