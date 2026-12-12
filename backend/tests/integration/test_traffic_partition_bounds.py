"""#135 · traffic_events partition bounds no longer depend on the session timezone.

`usage.maintain_partitions` used a DO block whose month came from
`date_trunc('month', now())` and whose bounds were bare date literals -- both
resolved in the SESSION timezone. Measured on this UTC+5 cluster before the
fix: every partition began at `19:00:00+00` the day before the month, and at
2026-09-30 22:00Z the sweep named `traffic_events_2026_11` where UTC says
`2026_10`. The month is now chosen and its bounds written in UTC, from an
instant a test can pin.

The arithmetic is asserted against the instant itself (a pure function), and
the CREATE is driven under three session zones with the bound read back from
`pg_get_expr(relpartbound)` rendered in UTC -- the same query the register
hands the owner for production.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import text

from app import usage
from app.db import SessionLocal

ZONES = ("UTC", "America/Los_Angeles", "Asia/Karachi")
#: An instant in the last two hours of a UTC month -- already "October" east of
#: UTC, still "September" in UTC. The old expression named 2026_11 here.
EDGE = datetime(2026, 9, 30, 22, 0, tzinfo=timezone.utc)
#: A far-future instant whose partition no test or migration has created.
FAR = datetime(2031, 12, 31, 23, 30, tzinfo=timezone.utc)


def test_the_month_is_chosen_in_utc_at_the_edge() -> None:
    name, lo, hi = usage.next_traffic_partition(EDGE)
    assert name == "traffic_events_2026_10", name
    assert lo == datetime(2026, 10, 1, tzinfo=timezone.utc)
    assert hi == datetime(2026, 11, 1, tzinfo=timezone.utc)
    # and the same instant spelled in a local zone changes nothing
    from zoneinfo import ZoneInfo
    assert usage.next_traffic_partition(EDGE.astimezone(ZoneInfo("Asia/Karachi")))[0] == name
    assert usage.next_traffic_partition(FAR)[0] == "traffic_events_2032_01"
    with pytest.raises(ValueError):
        usage.next_traffic_partition(datetime(2026, 9, 30, 22, 0))


@pytest.fixture
def drop_far_partition():
    name = usage.next_traffic_partition(FAR)[0]
    db = SessionLocal()
    try:
        db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.commit()
        yield name
        db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize("zone", ZONES)
def test_the_partition_created_under_any_session_zone_starts_at_utc_midnight(
        zone, drop_far_partition) -> None:
    """Driven, not reasoned: CREATE under the zone, then read the bound back
    the way an operator would, rendered in UTC. Before the fix the same block
    under Asia/Karachi produced `... FROM ('2031-12-31 19:00:00+00')`."""
    name = drop_far_partition
    db = SessionLocal()
    try:
        assert zone in ZONES
        db.execute(text(f"SET LOCAL TimeZone = '{zone}'"))
        assert db.execute(text("SHOW TimeZone")).scalar_one() == zone
        created = usage.ensure_next_traffic_partition(db, at=FAR)
        assert created == name
        db.execute(text("SET LOCAL TimeZone = 'UTC'"))
        bound = db.execute(text("""
            SELECT pg_get_expr(c.relpartbound, c.oid) FROM pg_class c
            WHERE c.relname = :n"""), {"n": name}).scalar_one()
        db.rollback()
    finally:
        db.close()
    assert bound == ("FOR VALUES FROM ('2032-01-01 00:00:00+00') "
                     "TO ('2032-02-01 00:00:00+00')"), (
        f"under {zone} the partition bound is {bound}")


def test_maintain_partitions_still_runs_end_to_end() -> None:
    """The sweep the worker calls, unchanged in shape: creates (or finds) next
    month's partition and drops nothing inside a generous retention."""
    db = SessionLocal()
    try:
        usage.maintain_partitions(db, retention_days=3650)
        expected = usage.next_traffic_partition()[0]
        names = db.execute(usage._LIST_PARTITIONS_SQL).scalars().all()
        assert expected in names, (expected, names)
    finally:
        db.close()


# ── #375 · adjacent to an old-style neighbour, and a UTC drop cutoff ─────────
#: A month whose partition no test or migration creates, and the month after.
OLD = "traffic_events_2031_11"
NEW = "traffic_events_2031_12"
MID_NOVEMBER = datetime(2031, 11, 15, tzinfo=timezone.utc)


def _bound(db, name: str) -> str:
    db.execute(text("SET LOCAL TimeZone = 'UTC'"))
    return db.execute(text(
        "SELECT pg_get_expr(c.relpartbound, c.oid) FROM pg_class c WHERE c.relname = :n"
    ), {"n": name}).scalar_one()


@pytest.fixture
def clean_2031():
    db = SessionLocal()
    try:
        for name in (OLD, NEW):
            db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.commit()
        yield
        for name in (OLD, NEW):
            db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize("zone,old_end", [
    ("America/Los_Angeles", "2031-12-01 08:00:00+00"),   # ends AFTER UTC midnight
    ("Asia/Karachi", "2031-11-30 19:00:00+00"),          # ends BEFORE UTC midnight
])
def test_the_next_partition_begins_where_an_old_style_neighbour_ends(zone, old_end, clean_2031) -> None:
    """#375(a). A partition created before #135 has session-zone bounds. West
    of UTC it ends after UTC midnight, so a UTC-midnight lower bound for the
    month after OVERLAPS it and Postgres refuses the CREATE -- measured on the
    parent: `partition "traffic_events_2031_12" would overlap partition
    "traffic_events_2031_11"`; IF NOT EXISTS does not apply to a new name, and
    maintain_partitions runs first in run_once, so every pass aborted. East of
    UTC it ends before midnight and the gap fell to the DEFAULT partition.
    Either way the new month now begins exactly where the old one ends."""
    db = SessionLocal()
    try:
        db.execute(text(f"SET LOCAL TimeZone = '{zone}'"))
        # the OLD expression's shape: bare dates, resolved in the session zone
        db.execute(text(
            f'CREATE TABLE "{OLD}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2031-11-01') TO ('2031-12-01')"))
        db.commit()
        assert _bound(db, OLD).endswith(f"TO ('{old_end}')"), _bound(db, OLD)
        db.rollback()

        created = usage.ensure_next_traffic_partition(db, at=MID_NOVEMBER)
        db.commit()
        assert created == NEW
        assert _bound(db, NEW) == (f"FOR VALUES FROM ('{old_end}') "
                                   "TO ('2032-01-01 00:00:00+00')"), _bound(db, NEW)
    finally:
        db.rollback()
        db.close()


def test_maintain_partitions_survives_an_old_style_neighbour(clean_2031) -> None:
    """The worker's entry point, on the west-of-UTC shape that aborted it."""
    db = SessionLocal()
    try:
        db.execute(text("SET LOCAL TimeZone = 'America/Los_Angeles'"))
        db.execute(text(
            f'CREATE TABLE "{OLD}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2031-11-01') TO ('2031-12-01')"))
        db.commit()
        usage.maintain_partitions(db, retention_days=3650, now=MID_NOVEMBER)
        assert NEW in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all()
    finally:
        db.rollback()
        db.close()


def test_a_row_stranded_in_the_default_partition_is_moved_into_the_new_month(clean_2031) -> None:
    """#375 review (2). East of UTC the old-style November ends at 19:00Z on
    the 30th; a request at 20:00Z has no partition and lands in
    traffic_events_default. The sweep then cannot CREATE December over that
    range: "updated partition constraint for default partition
    traffic_events_default would be violated by some row" (measured) -- and
    since nothing else removes the row, every later pass would abort too.
    The new partition is now built standalone, the stranded rows are moved
    into it, and it is attached: the row ends up in December, the default
    holds nothing in the range, and the sweep survives."""
    import uuid

    db = SessionLocal()
    try:
        db.execute(text("SET LOCAL TimeZone = 'Asia/Karachi'"))
        db.execute(text(
            f'CREATE TABLE "{OLD}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2031-11-01') TO ('2031-12-01')"))
        db.commit()
        assert _bound(db, OLD).endswith("TO ('2031-11-30 19:00:00+00')")
        db.rollback()
        db.execute(text(
            "INSERT INTO traffic_events (id, site, path, method, status_code, created_at) "
            "VALUES (:i, 'app', '/stranded', 'GET', 200, '2031-11-30T20:00:00+00:00')"),
            {"i": uuid.uuid4()})
        db.commit()
        assert db.execute(text(
            "SELECT tableoid::regclass::text FROM traffic_events WHERE path = '/stranded'"
        )).scalar_one() == "traffic_events_default", "the premise was never established"

        usage.maintain_partitions(db, retention_days=3650, now=MID_NOVEMBER)

        assert db.execute(text(
            "SELECT tableoid::regclass::text FROM traffic_events WHERE path = '/stranded'"
        )).scalar_one() == NEW, "the stranded row was not moved into the new month"
        assert db.execute(text(
            "SELECT count(*) FROM traffic_events_default "
            "WHERE created_at >= '2031-11-30T19:00:00+00:00'")).scalar_one() == 0
        assert _bound(db, NEW) == ("FOR VALUES FROM ('2031-11-30 19:00:00+00') "
                                   "TO ('2032-01-01 00:00:00+00')")
        db.rollback()
        # idempotent: a second sweep finds it and changes nothing
        usage.maintain_partitions(db, retention_days=3650, now=MID_NOVEMBER)
    finally:
        db.rollback()
        db.execute(text("DELETE FROM traffic_events WHERE path = '/stranded'"))
        db.commit()
        db.close()


def test_a_row_written_during_the_sweep_waits_and_lands_in_the_new_month(clean_2031) -> None:
    """#378 · two sessions. The sweep counts the default's stranded rows, and
    a request row lands in the default between that count and the CREATE:
    the count said none, the CREATE re-validates the default, finds the row
    and fails -- "updated partition constraint for default partition
    traffic_events_default would be violated by some row" (measured) -- and
    every later pass fails the same way until it wins the race. The parent is
    now locked SHARE ROW EXCLUSIVE before the count, so the writer QUEUES: it
    is still blocked after the count, and once the sweep commits its row
    routes into the month the sweep just created. (Locking the default
    partition instead deadlocks -- the writer already holds the parent -- and
    this test fails on that too, with DeadlockDetected.)"""
    import threading
    import uuid

    db = SessionLocal()
    writer: dict = {}

    def write_during_sweep() -> None:
        b = SessionLocal()
        try:
            b.execute(text(
                "INSERT INTO traffic_events (id, site, path, method, status_code, created_at) "
                "VALUES (:i, 'app', '/race-378', 'GET', 200, '2031-11-30T20:00:00+00:00')"),
                {"i": uuid.uuid4()})
            b.commit()
            writer["landed_in"] = b.execute(text(
                "SELECT tableoid::regclass::text FROM traffic_events WHERE path = '/race-378'"
            )).scalar_one()
        except Exception as exc:  # noqa: BLE001 - reported by the assertions below
            b.rollback()
            writer["error"] = repr(exc)
        finally:
            b.close()

    thread = threading.Thread(target=write_during_sweep)
    real_execute = db.execute

    def execute_then_race(stmt, *args, **kwargs):
        result = real_execute(stmt, *args, **kwargs)
        if "SELECT count(*) FROM traffic_events_default" in str(stmt) and not thread.is_alive()                 and "started" not in writer:
            writer["started"] = True
            thread.start()
            thread.join(timeout=1.0)
            writer["blocked_after_count"] = thread.is_alive()
        return result

    try:
        db.execute(text("SET LOCAL TimeZone = 'Asia/Karachi'"))
        db.execute(text(
            f'CREATE TABLE "{OLD}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2031-11-01') TO ('2031-12-01')"))
        db.commit()
        db.execute = execute_then_race
        created = usage.ensure_next_traffic_partition(db, at=MID_NOVEMBER)
        db.commit()
        db.execute = real_execute
        thread.join(timeout=10)
        assert created == NEW
        assert "started" in writer, "the interleave never fired: the count statement changed"
        assert writer.get("blocked_after_count") is True, (
            "the writer got through between the count and the CREATE -- the lock is gone")
        assert writer.get("landed_in") == NEW, writer
    finally:
        db.execute = real_execute
        db.rollback()
        db.execute(text("DELETE FROM traffic_events WHERE path = '/race-378'"))
        db.commit()
        db.close()


def test_an_old_style_west_of_utc_partition_is_not_dropped_before_its_real_end() -> None:
    """#375 review (3). The DROP derived a partition's end from its NAME
    (first of next month, 00:00Z). A partition created under
    America/Los_Angeles really ends at 08:00Z on the 1st, so the name-derived
    end dropped it eight hours before its last row could arrive. The real
    bound is read from the catalog: at 2026-01-01 00:00Z with zero retention
    December survives (its real end, 08:00Z, is after the cutoff instant); the
    cutoff is a UTC date, so it goes with the 2026-01-02 sweep - never early,
    at most a day late."""
    name = "traffic_events_2025_12"
    db = SessionLocal()
    try:
        db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.commit()
        db.execute(text("SET LOCAL TimeZone = 'America/Los_Angeles'"))
        db.execute(text(
            f'CREATE TABLE "{name}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2025-12-01') TO ('2026-01-01')"))
        db.commit()
        assert _bound(db, name).endswith("TO ('2026-01-01 08:00:00+00')"), _bound(db, name)
        db.rollback()
        usage.maintain_partitions(db, retention_days=0,
                                  now=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc))
        assert name in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all(), (
            "December (real end 08:00Z) was dropped at 00:00Z - the name-derived end again")
        usage.maintain_partitions(db, retention_days=0,
                                  now=datetime(2026, 1, 2, 0, 0, tzinfo=timezone.utc))
        assert name not in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all()
    finally:
        db.rollback()
        for n in (name, "traffic_events_2026_01", "traffic_events_2026_02"):
            db.execute(text(f'DROP TABLE IF EXISTS "{n}"'))
        db.commit()
        db.close()


def test_the_retention_cutoff_is_a_utc_date() -> None:
    """#375(b). `date.today()` was the process's LOCAL date. At 22:00Z on the
    last day of a month it is already the next day east of UTC, so a
    partition whose UTC window had two hours left was dropped. The cutoff is
    the UTC date of the instant, whatever zone the host runs in."""
    from zoneinfo import ZoneInfo

    late = datetime(2025, 12, 31, 22, 0, tzinfo=timezone.utc)
    assert usage.retention_cutoff(0, late) == date(2025, 12, 31)
    # the same instant spelled in a zone where it is already January
    assert usage.retention_cutoff(0, late.astimezone(ZoneInfo("Asia/Karachi"))) == date(2025, 12, 31)
    assert usage.retention_cutoff(30, late) == date(2025, 12, 1)


def test_a_partition_is_not_dropped_before_its_utc_window_closes() -> None:
    """Driven through maintain_partitions: at 22:00Z on 2025-12-31, with zero
    retention, December's partition (upper bound 2026-01-01 00:00Z) is two
    hours from closing and must survive; at 00:00Z on 2026-01-01 it goes."""
    name = "traffic_events_2025_12"
    db = SessionLocal()
    try:
        db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        db.execute(text(
            f'CREATE TABLE "{name}" PARTITION OF traffic_events '
            "FOR VALUES FROM ('2025-12-01T00:00:00+00:00') TO ('2026-01-01T00:00:00+00:00')"))
        db.commit()
        usage.maintain_partitions(db, retention_days=0,
                                  now=datetime(2025, 12, 31, 22, 0, tzinfo=timezone.utc))
        assert name in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all(), (
            "December was dropped two hours before its UTC window closed")
        usage.maintain_partitions(db, retention_days=0,
                                  now=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc))
        assert name not in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all()
    finally:
        db.rollback()
        db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
        # the two next-month partitions the two sweeps created
        db.execute(text('DROP TABLE IF EXISTS "traffic_events_2026_01"'))
        db.execute(text('DROP TABLE IF EXISTS "traffic_events_2026_02"'))
        db.commit()
        db.close()
