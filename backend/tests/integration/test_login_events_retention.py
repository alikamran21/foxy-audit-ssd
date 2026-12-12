"""login_events retention — the sign-in history is purged past a 30-day window so
it doesn't keep plaintext email addresses, IPs and user agents forever (vault
register #358).

Modelled on test_admin_actions_retention.py: same plain age-based DELETE, run by
the worker's maintenance pass, system/superuser only.

⚠ THE THIRD TEST IS THE POINT. `login_events.org_id` and `.user_id` are both
nullable — a failed login on an unknown email has no org — so a row can describe
someone who is not a customer and never was: a mistyped address, or an address
used in a credential-stuffing attempt. A purge that only reached customer rows
would leave exactly the data with the weakest lawful basis behind.
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select

from app.db import SessionLocal
from app.login_history import coarse_fields
from app.models import LoginEvent


def _add(db, email, age_days, *, org_id=None, user_id=None, success=False, hours=0):
    # Boundary rows sit 2h either side of the cutoff, not 1h: CI pins Postgres to
    # America/Los_Angeles, and `now() - make_interval(days => N)` keeps wall-clock
    # time across a DST change, so the cutoff is N*24h +/- 1h for a week each
    # spring and autumn. A 1h row lands on it; a 2h row clears it.
    db.add(LoginEvent(
        org_id=org_id, user_id=user_id, email=email,
        success=success, **coarse_fields("203.0.113.7", "pytest/1.0"),   # what a sign-in writes (#443)
        created_at=dt.datetime.now(dt.timezone.utc)
        - dt.timedelta(days=age_days, hours=hours),
    ))


def _emails(db):
    return db.execute(select(LoginEvent.email)).scalars().all()


def test_purge_login_events_removes_old_keeps_recent(make_org):
    from app import usage
    org = make_org()
    oid = uuid.UUID(org["org_id"])
    db = SessionLocal()
    try:
        _add(db, "old@test.dev", 40, org_id=oid, success=True)
        _add(db, "recent@test.dev", 10, org_id=oid, success=True)
        db.commit()

        removed = usage.purge_login_events(db, 30)
        assert removed == 1
        left = _emails(db)
        assert "recent@test.dev" in left and "old@test.dev" not in left
    finally:
        db.close()


def test_run_once_wires_in_the_purge_with_the_published_window(make_org):
    """⚠ THIS TEST PINS THE VALUE THE CALL SITE PASSES, TO WITHIN TWO HOURS.

    An earlier version planted rows at 45 and 20 days, which only pinned the
    wired window to `(20, 45]` — it ruled out `admin_actions_retention_days`
    (365) and `traffic_retention_days` (90), but a hardcoded
    `purge_login_events(db, 40)` at the call site would have stayed green while
    `privacy.html` §9's published 30 days was false.

    Straddling the boundary by two hours closes that: only a window within about
    two hours of 30 days removes the first row and keeps the second. That rules
    out 365, 90, 40 and every other plausible wrong number.

    ⚠ Distinct from `test_the_window_is_thirty_days_to_within_two_hours`, which calls
    `purge_login_events` DIRECTLY with 30. This one goes through `run_once`, so
    it is the setting-resolution at the call site that is under test, not the
    SQL — the two fail for different reasons and both are worth having.
    """
    from app import usage
    org = make_org()
    oid = uuid.UUID(org["org_id"])
    db = SessionLocal()
    try:
        _add(db, "two-hours-past-thirty@test.dev", 30, hours=2, org_id=oid, success=True)
        _add(db, "two-hours-inside-thirty@test.dev", 29, hours=22, org_id=oid, success=True)
        db.commit()
        usage.run_once(db)                      # the worker's maintenance pass
        left = _emails(db)
        assert "two-hours-past-thirty@test.dev" not in left
        assert "two-hours-inside-thirty@test.dev" in left
    finally:
        db.close()


def test_the_window_is_thirty_days_to_within_two_hours(make_org):
    """⚠ Item 4: ages of 31 and 29 days would pass for ANY window in (29, 31] —
    a `days => :days + 1` slip would hold data for 31 days against a page
    promising 30, and no test would notice. Two hours either side of the boundary
    closes that to (29.92, 30.08] days. The margin is ~7200x the sub-second gap
    between the test computing `created_at` and the DELETE evaluating `now()`,
    so it is tight without being a clock race."""
    from app import usage
    org = make_org()
    oid = uuid.UUID(org["org_id"])
    db = SessionLocal()
    try:
        _add(db, "just-over@test.dev", 30, hours=2, org_id=oid, success=True)
        _add(db, "just-under@test.dev", 29, hours=22, org_id=oid, success=True)
        db.commit()

        removed = usage.purge_login_events(db, 30)
        assert removed == 1
        left = _emails(db)
        assert "just-over@test.dev" not in left
        assert "just-under@test.dev" in left
    finally:
        db.close()


def test_orphan_rows_with_no_org_or_user_are_purged_too(make_org):
    """The failed-login-on-an-unknown-email case: org_id and user_id are both
    NULL, so this row describes a person who never became a customer. It is the
    reason #358 is red, and it must go on the same schedule as everyone else's.
    A customer row of the same age is kept alongside it, so a purge that simply
    emptied the table would not pass either."""
    from app import usage
    org = make_org()
    db = SessionLocal()
    try:
        _add(db, "mistyped@nowhere.invalid", 45)                 # org_id=None, user_id=None
        _add(db, "stuffing@nowhere.invalid", 30, hours=2)        # ditto, two hours over
        _add(db, "keep-me@nowhere.invalid", 29, hours=22)        # ditto, two hours inside
        _add(db, "customer@test.dev", 10, org_id=uuid.UUID(org["org_id"]), success=True)
        db.commit()

        removed = usage.purge_login_events(db, 30)
        assert removed == 2
        left = _emails(db)
        assert "mistyped@nowhere.invalid" not in left
        assert "stuffing@nowhere.invalid" not in left
        assert "keep-me@nowhere.invalid" in left
        assert "customer@test.dev" in left

        orphans = db.execute(
            select(LoginEvent.email).where(LoginEvent.org_id.is_(None))
        ).scalars().all()
        assert orphans == ["keep-me@nowhere.invalid"]
    finally:
        db.close()


def test_the_security_monitor_cannot_render_a_purged_period_as_zero(make_staff, staff_login):
    """⚠ The retention purge gave `/admin/v1/security/logins` a way to lie. It
    accepted `days` up to 90 and zero-filled every day with no rows, so past the
    retention window the chart drew `failed: 0, success: 0` — "the data was
    deleted" and "nobody signed in" rendered identically, on a login monitor.

    The window is now clamped to what can still be answered, and the response
    says so rather than quietly returning less than was asked for.

    ⚠ `top_offenders` is the half that was live: it carried NO date filter, so it
    read as "all time" and the purge silently made it "last 30 days" under the
    same label. It is now bounded explicitly, which is why the 40-day row below
    must not be counted — a row that age survives only until the worker's next
    pass, and an answer that changes with how recently cron ran is not an answer.
    """
    db = SessionLocal()
    try:
        _add(db, "old-offender@nowhere.invalid", 40)     # pre-purge leftover
        _add(db, "new-offender@nowhere.invalid", 1)
        db.commit()
    finally:
        db.close()

    s = make_staff()
    c = staff_login(s["email"], s["password"])
    d = c.get("/admin/v1/security/logins?days=90").json()

    assert d["days_requested"] == 90
    assert d["retention_days"] == 30
    assert d["days"] == 30, "the effective window must not exceed retention"
    assert d["capped_to_retention_window"] is True
    assert len(d["series"]) == 30, "no day beyond retention may appear at all"

    assert d["top_offenders_window_days"] == 30
    ips = {o["ip"] for o in d["top_offenders"]}      # #439: the /24, never the address
    assert "203.0.113.0/24" in ips, "the 1-day-old failure is inside every window"
    counted = next(o["failed"] for o in d["top_offenders"] if o["ip"] == "203.0.113.0/24")
    assert counted == 1, "the 40-day row is outside the window and must not be counted"


def test_a_request_inside_the_window_is_not_clamped(make_staff, staff_login):
    """The clamp must not fire on the range the console actually asks for — it
    hardcodes `days=7` — or every ordinary call would report itself truncated."""
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    d = c.get("/admin/v1/security/logins?days=7").json()
    assert d["days"] == 7 and d["days_requested"] == 7
    assert d["capped_to_retention_window"] is False
    assert len(d["series"]) == 7
