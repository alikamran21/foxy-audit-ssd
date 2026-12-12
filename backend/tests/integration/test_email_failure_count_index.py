"""#406 · the polled per-day count is an index touch, and the rewrite that
makes it one did not change the answer.

`admin_health.py` counts the new-device security e-mails that did not go, per
UTC day, across both tables. The admin console POLLS that page, so whatever it
costs, it costs again every few seconds for as long as an operator has it open.

Two defects, and neither fix works alone (measured in 0081's docstring, on a
400,000-row fixture):

  * nothing indexed `target_type` — 0079 and 0080 are partial on
    `email_pending`, and a partial index serves only a query that IMPLIES its
    predicate, so a count of what FAILED could use neither;
  * the day filter cast every row, `CAST(timezone('UTC', created_at) AS date)
    >= <day>`, which is not sargable — with or without an index the date could
    only ever be a recheck Filter, never an Index Cond.

So this file asserts both halves, and then asserts the half that matters more
than either: that the sargable rewrite returns exactly what the cast returned,
including across a UTC midnight, on a cluster whose own zone is not UTC (#123 —
this one is Asia/Karachi, which is +05, so "today" locally and "today" in UTC
disagree for five hours of every day).

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_email_failure_count_index.py -q
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import Date, cast, func, select, text

from app.db import SessionLocal, engine
from app.models import Notification, StaffNotification
from app.routers import admin_health as ah
from app.user_notifications import (
    EMAIL_FAILED, EMAIL_SENT, EMAIL_UNDELIVERABLE, NEW_DEVICE_KIND,
    STAFF_NEW_DEVICE_KIND,
)

_INDEXES = {
    "notifications": "ix_notifications_email_undelivered",
    "staff_notifications": "ix_staff_notifications_email_undelivered",
}


def _index_defs(table: str) -> dict:
    with engine.begin() as conn:
        return {r[0]: r[1] for r in conn.execute(text(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = :t"),
            {"t": table})}


def _plan(query) -> str:
    """EXPLAIN the REAL query the route builds, with seq scans discouraged.

    The test tables are nearly empty, so the planner would rightly scan them
    whatever indexes exist; `enable_seqscan = off` asks the question this file
    actually cares about — CAN the index serve this predicate — which is the
    same question 0080's guard asks in test_new_device_alert_durable.py."""
    sql = str(query.compile(engine, compile_kwargs={"literal_binds": True}))
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL enable_seqscan = off"))
        return " | ".join(r[0] for r in conn.execute(text("EXPLAIN " + sql)))


def _plant(model, when, state, **extra):
    db = SessionLocal()
    try:
        row = model(kind=extra.pop("kind"), level="info", title="row",
                    target_type=state, target_id=str(uuid.uuid4()),
                    created_at=when, **extra)
        db.add(row)
        db.commit()
        return str(row.id)
    finally:
        db.close()


# ── half one · the indexes exist and say what they are for ──────────────────
def test_both_tables_have_the_partial_index():
    for table, name in _INDEXES.items():
        defs = _index_defs(table)
        assert name in defs, f"{table}: {sorted(defs)}"
        d = defs[name]
        assert "(kind, created_at)" in d, d
        # partial on BOTH states that did not go: one index serves either
        # query, because a single-state filter implies the list
        assert "email_failed" in d and "email_undeliverable" in d, d


def test_the_pending_indexes_could_not_have_served_this_count():
    """The reason 0081 exists at all. 0079 and 0080 are partial on
    `email_pending`; a partial index serves only a query that implies its
    predicate, and nothing that failed is pending."""
    defs = _index_defs("notifications")
    for older in ("ix_notifications_email_pending", "ix_notifications_email_pending_user"):
        assert "email_pending" in defs[older]
        assert "email_failed" not in defs[older]


# ── half two · the predicate can actually use them ──────────────────────────
def test_the_count_query_is_an_index_touch_on_both_tables():
    since = ah._utc_midnight(datetime.now(timezone.utc).date() - timedelta(days=13))
    for (model, kind, day_expr), table in zip(ah._SIDES, _INDEXES):
        plan = _plan(ah._count_query(model, kind, day_expr, since))
        assert _INDEXES[table] in plan, (table, plan)


def test_the_day_is_carried_IN_the_index_condition_not_rechecked_after_it():
    """THE POINT OF THE REWRITE. With the cast the index could still be chosen
    — the partial predicate alone makes it small — but `created_at` landed in a
    recheck Filter and every indexed row was read and thrown away. Measured on
    the 400,000-row fixture: 135 buffers that way, 6 this way."""
    since = ah._utc_midnight(datetime.now(timezone.utc).date() - timedelta(days=13))
    plan = _plan(ah._count_query(Notification, NEW_DEVICE_KIND, ah._CUSTOMER_DAY, since))
    cond = [p for p in plan.split("|") if "Index Cond" in p]
    assert cond, plan
    assert "created_at" in " ".join(cond), (
        "the day is not in the Index Cond, so it is a recheck Filter over "
        "every row the index returned: " + plan)


def test_the_resend_probe_is_an_index_touch_too():
    """It runs on a button press rather than a poll, but it is the same table
    and the same cast, and it was the same sequential scan."""
    target = datetime.now(timezone.utc).date() - timedelta(days=3)
    q = (select(func.count()).select_from(Notification)
         .where(Notification.kind == NEW_DEVICE_KIND,
                Notification.target_type == EMAIL_FAILED,
                *ah._in_utc_day(Notification, target)))
    plan = _plan(q)
    assert _INDEXES["notifications"] in plan, plan
    assert "created_at" in " ".join(p for p in plan.split("|") if "Index Cond" in p), plan


# ── the half that matters · the rewrite did not change the answer ───────────
def test_the_range_and_the_cast_select_exactly_the_same_rows(make_org):
    """A faster query that answers a different question is not an improvement.

    The rows below straddle a UTC midnight deliberately. This cluster runs
    Asia/Karachi (+05), so for five hours of every day the local date and the
    UTC date disagree — which is exactly where a hand-rolled range goes wrong.
    """
    org = make_org()
    db = SessionLocal()
    try:
        user_id = db.execute(text("SELECT id FROM users WHERE email = :e"),
                             {"e": org["admin_email"]}).scalar_one()
    finally:
        db.close()

    target = datetime.now(timezone.utc).date() - timedelta(days=4)
    midnight = ah._utc_midnight(target)
    planted = {
        "one second after midnight UTC": midnight + timedelta(seconds=1),
        "midday UTC": midnight + timedelta(hours=12),
        "one second before the next midnight UTC": midnight + timedelta(days=1, seconds=-1),
        "one second BEFORE the day starts": midnight - timedelta(seconds=1),
        "exactly the next midnight UTC": midnight + timedelta(days=1),
    }
    for when in planted.values():
        _plant(Notification, when, EMAIL_FAILED, kind=NEW_DEVICE_KIND,
               org_id=uuid.UUID(org["org_id"]), user_id=user_id)
    # a sent marker on the same day, which neither form may count
    _plant(Notification, midnight + timedelta(hours=3), EMAIL_SENT,
           kind=NEW_DEVICE_KIND, org_id=uuid.UUID(org["org_id"]), user_id=user_id)

    day = cast(func.timezone("UTC", Notification.created_at), Date)
    base = (Notification.kind == NEW_DEVICE_KIND,
            Notification.target_type == EMAIL_FAILED)
    db = SessionLocal()
    try:
        by_cast = db.execute(select(func.count()).select_from(Notification)
                             .where(*base, day == target)).scalar_one()
        by_range = db.execute(select(func.count()).select_from(Notification)
                              .where(*base, *ah._in_utc_day(Notification, target))).scalar_one()
    finally:
        db.close()
    assert by_cast == 3, f"the fixture is wrong, not the query: {by_cast}"
    assert by_range == by_cast, (
        "the sargable range and the cast disagree about which rows are in the "
        f"UTC day {target}: {by_range} vs {by_cast}")


def test_the_windowed_count_and_the_cast_agree_over_a_fortnight(make_org, make_staff, staff_login):
    """The same equivalence for the endpoint's own lower bound, through the
    route, with both tables populated."""
    org = make_org()
    staff = make_staff()
    db = SessionLocal()
    try:
        user_id = db.execute(text("SELECT id FROM users WHERE email = :e"),
                             {"e": org["admin_email"]}).scalar_one()
    finally:
        db.close()
    today = datetime.now(timezone.utc).date()
    for back, state in ((0, EMAIL_FAILED), (1, EMAIL_UNDELIVERABLE), (13, EMAIL_FAILED),
                        (14, EMAIL_FAILED)):          # 14 is OUTSIDE a 14-day window
        when = ah._utc_midnight(today - timedelta(days=back)) + timedelta(hours=6)
        _plant(Notification, when, state, kind=NEW_DEVICE_KIND,
               org_id=uuid.UUID(org["org_id"]), user_id=user_id)
        _plant(StaffNotification, when, state, kind=STAFF_NEW_DEVICE_KIND,
               staff_user_id=uuid.UUID(staff["id"]))

    s = make_staff()
    d = staff_login(s["email"], s["password"]).get(
        "/admin/v1/health/email-failures?days=14").json()
    assert d["total"] == 4, d           # two failed days x two tables
    assert d["undeliverable_total"] == 2
    assert len(d["items"]) == 14
    assert d["items"][0]["day"] == (today - timedelta(days=13)).isoformat()

    # the 14-day-old pair is excluded by BOTH forms, not just by the new one
    db = SessionLocal()
    try:
        since_day = today - timedelta(days=13)
        day = cast(func.timezone("UTC", Notification.created_at), Date)
        by_cast = db.execute(
            select(func.count()).select_from(Notification)
            .where(Notification.kind == NEW_DEVICE_KIND,
                   Notification.target_type.in_(ah._COUNTED),
                   day >= since_day)).scalar_one()
        by_range = db.execute(
            select(func.count()).select_from(Notification)
            .where(Notification.kind == NEW_DEVICE_KIND,
                   Notification.target_type.in_(ah._COUNTED),
                   Notification.created_at >= ah._utc_midnight(since_day))).scalar_one()
    finally:
        db.close()
    assert by_cast == 3 and by_range == 3, (by_cast, by_range)
