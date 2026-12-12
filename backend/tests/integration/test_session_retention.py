"""Session-record retention — `user_sessions` (customers, vault register #363) and
`staff_sessions` (Foxy's own staff, #362). Both tables hold a plaintext `ip` and
`user_agent` per row and, until this, nothing deleted from either: every
mutation was a soft `revoked_at` / `last_seen_at` flag. Same defect as
`login_events` had (#358), twice; same fix shape, modelled on
test_login_events_retention.py.

⚠ THE TWO TABLES DO NOT SHARE A PREDICATE, AND THAT IS THE POINT OF THIS FILE.

`staff_sessions` is the plain `created_at` form at 365 days — deliberately the
same number as `admin_actions_retention_days`, so the `staff.login` audit row and
the session row it belongs to expire together.

`user_sessions` measures from the moment the session DIED — `revoked_at`, or
`expires_at` once it has passed — never from `created_at`. The owner's words
were "a short window after expiry/revocation"; 7 days is the number under
"short". ⚠ `test_a_live_user_session_older_than_the_window_survives` is the test
that keeps the next reader from "simplifying" the predicate to `created_at`:
a 30-day remember-me session on day 29 is a live login, and a purge that took it
would sign the customer out of a session the product promised them.
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select

from app.db import SessionLocal
from app.models import StaffSession, User, UserSession


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _ago(days, hours=0):
    # Boundary rows sit 2h either side of the cutoff, not 1h: CI pins Postgres to
    # America/Los_Angeles, and `now() - make_interval(days => N)` keeps wall-clock
    # time across a DST change, so the cutoff is N*24h +/- 1h for a week each
    # spring and autumn. A 1h row lands on it; a 2h row clears it.
    return _now() - dt.timedelta(days=days, hours=hours)


def _ahead(days, hours=0):
    return _now() + dt.timedelta(days=days, hours=hours)


# ── user_sessions ──────────────────────────────────────────────────────────────

def _customer(db, org):
    """The admin user make_org created, as (user_id, org_id)."""
    oid = uuid.UUID(org["org_id"])
    uid = db.execute(select(User.id).where(User.org_id == oid)).scalar_one()
    return uid, oid


def _add_user_session(db, uid, oid, label, *, created, expires, revoked=None):
    """`label` is smuggled through `user_agent` so assertions can name rows."""
    db.add(UserSession(
        user_id=uid, org_id=oid, token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        ip="203.0.113.7", user_agent=label,
        created_at=created, expires_at=expires, revoked_at=revoked,
    ))


def _user_labels(db, oid):
    return set(db.execute(
        select(UserSession.user_agent).where(UserSession.org_id == oid)).scalars())


def test_purge_dead_user_sessions_removes_long_dead_keeps_recently_dead(make_org):
    from app import usage
    org = make_org()
    db = SessionLocal()
    try:
        uid, oid = _customer(db, org)
        # Expired 40 days ago (a 12h session from 41 days back): gone.
        _add_user_session(db, uid, oid, "expired-long-ago",
                          created=_ago(41), expires=_ago(40))
        # Revoked 40 days ago, even though its expiry was still 20 days out: gone —
        # the window runs from the revocation, the earlier of the two.
        _add_user_session(db, uid, oid, "revoked-long-ago",
                          created=_ago(41), expires=_ago(11), revoked=_ago(40))
        # Expired 2 days ago: dead, but inside the 7-day window — kept.
        _add_user_session(db, uid, oid, "expired-recently",
                          created=_ago(3), expires=_ago(2))
        # Revoked yesterday: kept.
        _add_user_session(db, uid, oid, "revoked-yesterday",
                          created=_ago(2), expires=_ahead(28), revoked=_ago(1))
        db.commit()

        removed = usage.purge_dead_user_sessions(db, 7)
        assert removed == 2
        assert _user_labels(db, oid) == {"expired-recently", "revoked-yesterday"}
    finally:
        db.close()


def test_a_live_user_session_older_than_the_window_survives(make_org):
    """⚠ THE ROW THAT MAKES THE PREDICATE `died_at`, NOT `created_at`.

    A remember-me session lives 30 days (`session_remember_max_age`). On day 29
    it is a customer's working login. It is 22 days older than the 7-day window,
    and a `created_at`-based purge — the shape `purge_login_events` and
    `purge_staff_sessions` both use, and the shape the next reader will assume —
    would delete it and sign the customer out mid-session. The retention promise
    is about DEAD sessions keeping an IP; a live one is not the promise's subject.

    Two live rows, both far older than 7 days: one still inside its 30-day
    expiry, one whose `revoked_at` is NULL and whose expiry is still ahead by an
    hour. Neither may go, whatever the window."""
    from app import usage
    org = make_org()
    db = SessionLocal()
    try:
        uid, oid = _customer(db, org)
        _add_user_session(db, uid, oid, "live-remember-me-day-29",
                          created=_ago(29), expires=_ahead(1))
        _add_user_session(db, uid, oid, "live-expires-in-an-hour",
                          created=_ago(29, hours=23), expires=_ahead(0, hours=1))
        # And one genuinely dead, so a purge that deleted nothing would not pass.
        _add_user_session(db, uid, oid, "dead-control",
                          created=_ago(30), expires=_ago(29))
        db.commit()

        removed = usage.purge_dead_user_sessions(db, 7)
        assert removed == 1
        assert _user_labels(db, oid) == {"live-remember-me-day-29",
                                         "live-expires-in-an-hour"}
        # Even a one-day window keeps the live ones: liveness, not age, is the gate.
        assert usage.purge_dead_user_sessions(db, 1) == 0
        assert _user_labels(db, oid) == {"live-remember-me-day-29",
                                         "live-expires-in-an-hour"}
    finally:
        db.close()


def test_the_dead_window_is_seven_days_to_within_two_hours(make_org):
    """Boundary two hours either side of 7 days AFTER DEATH — `created_at` is the
    same for all four rows, so a purge keyed on it could not tell them apart and
    would either take all four or none. Two shapes of death, each straddled:
    expiry and revocation."""
    from app import usage
    org = make_org()
    db = SessionLocal()
    try:
        uid, oid = _customer(db, org)
        born = _ago(60)
        _add_user_session(db, uid, oid, "expired-7d+2h",
                          created=born, expires=_ago(7, hours=2))
        _add_user_session(db, uid, oid, "expired-7d-2h",
                          created=born, expires=_ago(6, hours=22))
        _add_user_session(db, uid, oid, "revoked-7d+2h",
                          created=born, expires=_ago(1), revoked=_ago(7, hours=2))
        _add_user_session(db, uid, oid, "revoked-7d-2h",
                          created=born, expires=_ago(1), revoked=_ago(6, hours=22))
        db.commit()

        removed = usage.purge_dead_user_sessions(db, 7)
        assert removed == 2
        assert _user_labels(db, oid) == {"expired-7d-2h", "revoked-7d-2h"}
    finally:
        db.close()


def test_run_once_wires_the_user_session_purge_with_the_published_window(make_org):
    """⚠ Pins the value the call site passes, not the SQL — ages sit inside
    every other retention window in `config.py` (30, 90, 365) and either side
    of 7 by 2h (see `_ago`), so `run_once` passing `login_events_retention_days`
    or any hardcoded number stays red while `privacy.html` §9's 7 days would be
    false."""
    from app import usage
    org = make_org()
    db = SessionLocal()
    try:
        uid, oid = _customer(db, org)
        born = _ago(60)
        _add_user_session(db, uid, oid, "dead-7d+2h",
                          created=born, expires=_ago(7, hours=2))
        _add_user_session(db, uid, oid, "dead-7d-2h",
                          created=born, expires=_ago(6, hours=22))
        _add_user_session(db, uid, oid, "dead-20d",          # inside 30/90/365
                          created=born, expires=_ago(20))
        _add_user_session(db, uid, oid, "live-day-29",       # older than 7, alive
                          created=_ago(29), expires=_ahead(1))
        db.commit()

        usage.run_once(db)                      # the worker's maintenance pass
        assert _user_labels(db, oid) == {"dead-7d-2h", "live-day-29"}
    finally:
        db.close()


# ── staff_sessions ─────────────────────────────────────────────────────────────

def _add_staff_session(db, staff_id, label, age_days, *, hours=0, revoked=None):
    db.add(StaffSession(
        staff_user_id=staff_id, token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        ip="203.0.113.8", user_agent=label,
        created_at=_ago(age_days, hours), revoked_at=revoked,
    ))


def _staff_labels(db, staff_id):
    return set(db.execute(
        select(StaffSession.user_agent)
        .where(StaffSession.staff_user_id == staff_id)).scalars())


def test_purge_staff_sessions_removes_old_keeps_recent(make_staff):
    """Plain `created_at` form: a revoked-but-recent row stays, an unrevoked
    year-old row goes. Revocation is not the clock here — staff sessions live
    2 hours, so age and death are the same thing to within the cookie TTL."""
    from app import usage
    sid = uuid.UUID(make_staff()["id"])
    db = SessionLocal()
    try:
        _add_staff_session(db, sid, "four-hundred-days", 400)
        _add_staff_session(db, sid, "ten-days-revoked", 10, revoked=_ago(9))
        db.commit()

        removed = usage.purge_staff_sessions(db, 365)
        assert removed == 1
        assert _staff_labels(db, sid) == {"ten-days-revoked"}
    finally:
        db.close()


def test_the_staff_window_is_365_days_to_within_two_hours(make_staff):
    from app import usage
    sid = uuid.UUID(make_staff()["id"])
    db = SessionLocal()
    try:
        _add_staff_session(db, sid, "365d+2h", 365, hours=2)
        _add_staff_session(db, sid, "365d-2h", 364, hours=22)
        db.commit()

        removed = usage.purge_staff_sessions(db, 365)
        assert removed == 1
        assert _staff_labels(db, sid) == {"365d-2h"}
    finally:
        db.close()


def test_run_once_wires_the_staff_session_purge_at_365_days(make_staff):
    """Pins the call site to `staff_sessions_retention_days`: rows at 100 days
    (inside 365, outside 7/30/90) and 365d±2h. Passing `traffic_retention_days`
    (90), `login_events_retention_days` (30) or the user-sessions 7 would take
    the 100-day row; a hardcoded 366 would keep the 365d+2h one."""
    from app import usage
    sid = uuid.UUID(make_staff()["id"])
    db = SessionLocal()
    try:
        _add_staff_session(db, sid, "365d+2h", 365, hours=2)
        _add_staff_session(db, sid, "365d-2h", 364, hours=22)
        _add_staff_session(db, sid, "100d", 100)
        db.commit()

        usage.run_once(db)
        assert _staff_labels(db, sid) == {"365d-2h", "100d"}
    finally:
        db.close()
