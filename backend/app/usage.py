"""Per-org daily usage rollups + traffic-partition maintenance (Phase 4 #1).

Runs in the worker (a superuser/BYPASSRLS role) so its cross-org aggregate over
audit_logs sees every tenant. Two jobs, both cheap and idempotent:

* ``rollup_recent`` — recompute the last WHOLE DAYS into usage_daily via an
  upsert. audit_logs is append-only and grading settles within minutes, so a
  short window is O(recent rows) rather than O(all rows) each pass, and the
  always-upsert shape makes re-running safe.
* ``backfill`` — the same aggregate with no lower bound, chunked by month. For
  repairing history written by the pre-R3 window; see below.
* ``maintain_partitions`` — pre-create next month's traffic_events partition and
  DROP partitions whose entire range is past the retention window (an instant DROP,
  not a vacuum-storming DELETE on a hot table).
"""

from __future__ import annotations

import json
import logging
import pathlib
import time
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from . import email, email_templates as et
from .verdicts import BREACH_SQL
from .admin_chain import ADMIN_CHAIN_PURGED_KEY, ChainPoint, take_admin_chain_lock, walk_admin_chain
from .config import Settings, get_settings
from .db import SessionLocal

log = logging.getLogger("foxy.usage")

# R3 · Incremental upsert of the last whole days. Reuses the breach expression +
# date_trunc grouping from routers/logs.py. Under the superuser worker role
# app.current_org is unset, so the SELECT sees all orgs and the INSERT's WITH
# CHECK is bypassed.
#
# ⛔ THE WINDOW IS WHOLE DAYS, AND THAT IS THE WHOLE FIX (register #121).
# It used to be `created_at >= now() - interval '2 days'` — a ROLLING window. A
# rolling 48h spans THREE calendar days and its oldest day is a partial slice,
# so every pass wrote a partial count OVER a complete row via ON CONFLICT DO
# UPDATE. At a 300s cadence the FINAL value stored for a day was whatever was
# true in its last few minutes. usage_daily was accurate for today and yesterday
# and badly understated everything older; three readers escaped this table
# rather than fix it (worker._org_history, /v1/usage, and the admin quota
# meter). Anchoring to date_trunc('day', ...) means a day is only ever written
# from a complete day, so a partial can never overwrite a complete row.
#
# ⚠ `- interval '2 days'` is the same NUMBER the broken version used and none of
# its meaning. The fix is `date_trunc('day', ...)`; do not "simplify" the
# boundary back to a bare now().
#
# WIDTH: 2 whole days back = a 3-calendar-day window. One day back is the
# minimum that is correct while the worker runs — a day leaves the window ~5
# minutes after the pass that finalises it. Two days back buys ~48h of worker
# downtime for a measured +4ms per pass (14.8ms -> 18.9ms over 1.5M events,
# every 300s). Beyond that the marginal value falls off: an outage longer than
# 48h is a visible incident (heartbeat, health page, dead-letter alert) and
# `backfill` below is the right remedy, not a permanently wider window.
#
# ⚠ EVERY TIMESTAMP EXPRESSION IS PINNED TO UTC, and it was not before.
# `date_trunc('day', created_at)` evaluates in the SESSION timezone, so the
# stored `day` was whatever calendar day the DB server happened to be in — this
# machine is Asia/Karachi, where an event at 22:30 UTC on the 7th was bucketed
# into the 8th. Nothing pins TimeZone in the app, the engine or compose, while
# ALL SIX readers compute their bounds with datetime.now(timezone.utc).date().
# `AT TIME ZONE 'UTC'` makes the bucket and the window session-invariant and
# makes the readers' assumption true. Verified under two session timezones.
# L33 · #619 · D2 · `breach_count` is the breach the Breach badge names (`verdicts.BREACH_SQL`): a row the host
# blocked or redacted is not one. Days already stored keep the count they were written with until this window
# rewrites them (the last 48 hours) or `backfill` is run over them.
_ROLLUP_SQL = text(
    f"""
    INSERT INTO usage_daily
        (org_id, day, logs_count, tokens_sum, breach_count,
         graded_count, failed_count, pending_count)
    SELECT
        org_id,
        date_trunc('day', created_at AT TIME ZONE 'UTC')::date AS day,
        count(*),
        coalesce(sum(token_count), 0),
        count(*) FILTER (WHERE {BREACH_SQL}),
        count(*) FILTER (WHERE grading_status = 'graded'),
        count(*) FILTER (WHERE grading_status = 'failed'),
        count(*) FILTER (WHERE grading_status = 'pending')
    FROM audit_logs
    WHERE created_at >= (date_trunc('day', now() AT TIME ZONE 'UTC')
                         - interval '2 days') AT TIME ZONE 'UTC'
    GROUP BY org_id, date_trunc('day', created_at AT TIME ZONE 'UTC')::date
    ON CONFLICT (org_id, day) DO UPDATE SET
        logs_count   = EXCLUDED.logs_count,
        tokens_sum   = EXCLUDED.tokens_sum,
        breach_count = EXCLUDED.breach_count,
        graded_count = EXCLUDED.graded_count,
        failed_count = EXCLUDED.failed_count,
        pending_count= EXCLUDED.pending_count,
        computed_at  = now();
    """
)

def next_traffic_partition(at: datetime | None = None) -> tuple[str, datetime, datetime]:
    """Name and UTC bounds of the month AFTER the one ``at`` falls in.

    ⚠ IN UTC, END TO END (#135). This used to be a DO block:
    ``date_trunc('month', now())`` and ``FOR VALUES FROM ('2026-10-01')`` — both
    resolved in the SESSION timezone. East of UTC an instant in the last hours
    of a month already reads as the next month, so the sweep created the month
    AFTER the one it should have (measured: at 2026-09-30 22:00Z under
    Asia/Karachi it named ``2026_11``); and a bare date literal on a timestamptz
    column becomes midnight LOCAL, so every partition this cluster created
    began at ``19:00:00+00`` the day before. Rows around the month edge landed
    in the wrong partition, and the retention DROP later took them a day early.

    Computed here from an aware instant and written as literals that carry
    their own offset, the bounds mean the same instant on every session and
    every cluster zone. ``at`` is a parameter so the arithmetic can be pinned
    at the edge in a test; production passes nothing and gets the clock.
    """
    at = (at or datetime.now(timezone.utc))
    if at.tzinfo is None:
        raise ValueError("next_traffic_partition needs an aware datetime")
    at = at.astimezone(timezone.utc)
    first = datetime(at.year + (at.month == 12), at.month % 12 + 1, 1, tzinfo=timezone.utc)
    end = datetime(first.year + (first.month == 12), first.month % 12 + 1, 1, tzinfo=timezone.utc)
    return f"traffic_events_{first:%Y_%m}", first, end


def ensure_next_traffic_partition(db: Session, at: datetime | None = None) -> str:
    """Create next month's traffic partition if it is missing; returns its name.

    The name is built from two integers and the bounds are ISO instants with an
    explicit ``+00:00``, so the interpolation carries nothing a caller typed.
    ``IF NOT EXISTS``: a partition that already exists is left exactly as it
    is, bounds included — repairing one created under the old expression is a
    detach/re-attach with a data move, and that is an operator's decision made
    against what ``pg_get_expr(relpartbound)`` actually shows on that cluster.
    """
    name, lo, hi = next_traffic_partition(at)
    if partition_bounds(db, name) is not None:
        return name                             # exists: left exactly as it is
    # NO ROW MAY LAND IN THE DEFAULT PARTITION BETWEEN THE COUNT BELOW AND THE
    # CREATE / ATTACH (#378). The count is read under ACCESS SHARE, which stops
    # nothing: a request written in the gap sits in traffic_events_default,
    # the CREATE then fails the default's re-validation ("updated partition
    # constraint for default partition would be violated by some row",
    # measured with two sessions), and every later pass fails the same way
    # until the sweep happens to win the race. SHARE ROW EXCLUSIVE conflicts
    # with the ROW EXCLUSIVE an INSERT takes, so writers queue until this
    # transaction commits and then route into the partition it created.
    # ⚠ THE PARENT, NOT traffic_events_default. Locking the default alone
    # DEADLOCKS (measured): an INSERT holds ROW EXCLUSIVE on the parent while
    # it waits for the default, and CREATE ... PARTITION OF then waits for
    # ACCESS EXCLUSIVE on the parent. Every writer takes the parent's lock
    # first, so that is the one to hold. Held until the caller's commit.
    db.execute(text("LOCK TABLE traffic_events IN SHARE ROW EXCLUSIVE MODE"))
    # ADJACENT TO THE PREVIOUS MONTH'S PARTITION, NEVER OVERLAPPING IT (#375).
    # Every partition created before #135 has bounds resolved in the session
    # zone of the cluster that created it: west of UTC the previous month ENDS
    # after UTC midnight, so a UTC-midnight lower bound here overlaps it and
    # Postgres refuses the CREATE -- and IF NOT EXISTS does not help, the name
    # is new. maintain_partitions runs first in run_once, so every worker pass
    # then aborted before the retention purges. East of UTC the previous month
    # ends BEFORE UTC midnight, and rows in the gap fell to the DEFAULT
    # partition. When the previous month exists, this one begins exactly where
    # it ends; when it does not (a fresh cluster, or a gap in the sequence),
    # UTC midnight. The upper bound stays UTC midnight of the month after.
    previous = partition_bounds(db, _previous_partition_name(lo))
    if previous is not None:
        lo = previous[1]
    # ROWS ALREADY IN THE DEFAULT PARTITION FOR THIS RANGE ARE MOVED IN (#375
    # review). East of UTC the gap between the old month's end (19:00Z) and
    # UTC midnight is live traffic time; a row written then sits in
    # traffic_events_default, and Postgres refuses to CREATE a partition whose
    # range covers a row the default already holds ("updated partition
    # constraint for default partition would be violated by some row") -- for
    # ever, since nothing else removes it, so every sweep would abort. The rows
    # are real traffic that belongs to this month: left in DEFAULT they would
    # never prune and never expire with it. So when any exist, the partition is
    # built standalone, the rows are moved into it, and it is ATTACHed -- one
    # transaction, and ATTACH re-validates the default afterwards. Moving rather
    # than starting the range after them: a lower bound after the last stray
    # row would leave a hole in the month that the next stray row would land in.
    stranded = db.execute(text(
        "SELECT count(*) FROM traffic_events_default "
        "WHERE created_at >= :lo AND created_at < :hi"), {"lo": lo, "hi": hi}).scalar_one()
    if not stranded:
        db.execute(text(
            f'CREATE TABLE IF NOT EXISTS "{name}" PARTITION OF traffic_events '
            f"FOR VALUES FROM ('{lo.isoformat()}') TO ('{hi.isoformat()}')"))
        return name
    db.execute(text(f'CREATE TABLE "{name}" (LIKE traffic_events INCLUDING ALL)'))
    db.execute(text(
        f"WITH moved AS (DELETE FROM traffic_events_default "
        f"WHERE created_at >= :lo AND created_at < :hi RETURNING *) "
        f'INSERT INTO "{name}" SELECT * FROM moved'), {"lo": lo, "hi": hi})
    db.execute(text(
        f'ALTER TABLE traffic_events ATTACH PARTITION "{name}" '
        f"FOR VALUES FROM ('{lo.isoformat()}') TO ('{hi.isoformat()}')"))
    log.info("traffic partition %s created around %d row(s) moved out of the default partition",
             name, stranded)
    return name


def partition_bounds(db: Session, name: str) -> tuple[datetime, datetime] | None:
    """The REAL ``[lower, upper)`` bounds of a monthly traffic partition, in UTC,
    read from the catalog; ``None`` when no such partition exists.

    The one place a bound is read. The create path uses it to sit adjacent to
    the previous month, and the retention drop uses it instead of deriving the
    end from the name -- a partition created under a session zone ends hours
    away from the UTC midnight its name implies, and a name-derived end dropped
    a west-of-UTC month up to eight hours before its last row could arrive.
    """
    row = db.execute(text("""
        SELECT (regexp_match(pg_get_expr(c.relpartbound, c.oid),
                             'FROM [(]''([^'']+)''[)]'))[1]::timestamptz,
               (regexp_match(pg_get_expr(c.relpartbound, c.oid),
                             'TO [(]''([^'']+)''[)]'))[1]::timestamptz
        FROM pg_class c JOIN pg_inherits i ON i.inhrelid = c.oid
        WHERE i.inhparent = 'traffic_events'::regclass AND c.relname = :name
    """), {"name": name}).one_or_none()
    if row is None or row[0] is None or row[1] is None:
        return None
    return row[0].astimezone(timezone.utc), row[1].astimezone(timezone.utc)


def _previous_partition_name(first: datetime) -> str:
    """``traffic_events_YYYY_MM`` for the month before the one starting at ``first``."""
    year, month = (first.year - 1, 12) if first.month == 1 else (first.year, first.month - 1)
    return f"traffic_events_{year:04d}_{month:02d}"


def retention_cutoff(retention_days: int, now: datetime | None = None) -> date:
    """The UTC date before which a whole month's partition may be dropped (#375).

    ``date.today()`` was the process's LOCAL date: east of UTC a partition whose
    UTC window had hours left was dropped early, and the answer changed with
    the host's zone. The partitions are bounded in UTC, so the cutoff is too.
    """
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return now.date() - timedelta(days=retention_days)

# Existing monthly partitions (excludes the DEFAULT partition), strictly named.
_LIST_PARTITIONS_SQL = text(
    """
    SELECT c.relname
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_class p ON p.oid = i.inhparent
    WHERE p.relname = 'traffic_events'
      AND c.relname ~ '^traffic_events_[0-9]{4}_[0-9]{2}$'
    """
)


def rollup_recent(db: Session) -> None:
    db.execute(_ROLLUP_SQL)
    db.commit()


# R3 · the same aggregate over an ARBITRARY closed range. One statement, one
# month at a time, for repairing the history the rolling window wrote wrong.
# Deliberately the same shape as _ROLLUP_SQL — same columns, same breach
# expression, same UTC bucketing, same ON CONFLICT — so a future change to what
# a "day" contains cannot fix one and miss the other.
_BACKFILL_SQL = text(
    f"""
    INSERT INTO usage_daily
        (org_id, day, logs_count, tokens_sum, breach_count,
         graded_count, failed_count, pending_count)
    SELECT
        org_id,
        date_trunc('day', created_at AT TIME ZONE 'UTC')::date AS day,
        count(*),
        coalesce(sum(token_count), 0),
        count(*) FILTER (WHERE {BREACH_SQL}),
        count(*) FILTER (WHERE grading_status = 'graded'),
        count(*) FILTER (WHERE grading_status = 'failed'),
        count(*) FILTER (WHERE grading_status = 'pending')
    FROM audit_logs
    WHERE created_at >= :lo AND created_at < :hi
    GROUP BY org_id, date_trunc('day', created_at AT TIME ZONE 'UTC')::date
    ON CONFLICT (org_id, day) DO UPDATE SET
        logs_count   = EXCLUDED.logs_count,
        tokens_sum   = EXCLUDED.tokens_sum,
        breach_count = EXCLUDED.breach_count,
        graded_count = EXCLUDED.graded_count,
        failed_count = EXCLUDED.failed_count,
        pending_count= EXCLUDED.pending_count,
        computed_at  = now();
    """
)


# R3 · rows whose (org_id, day) has no ledger events behind it at all.
#
# An upsert can only correct days it recomputes, so it cannot touch a row that
# should not exist. Two ways one appears: the pre-R3 bucketing resolved in the
# SESSION timezone, so re-bucketing to UTC moves an event to the previous day
# and STRANDS the old row; and any row written by hand or by an older shape.
# `platform_stats` sums this table with NO date filter, so one stranded row
# inflates "Audited interactions" on the console forever.
#
# Safe because usage_daily is by definition a projection of audit_logs, and
# audit_logs is append-only — "no events on that day" cannot become false later.
_ORPHAN_SQL = text(
    """
    DELETE FROM usage_daily u
    WHERE NOT EXISTS (
        SELECT 1 FROM audit_logs a
        WHERE a.org_id = u.org_id
          AND date_trunc('day', a.created_at AT TIME ZONE 'UTC')::date = u.day
    );
    """
)


def _month_starts(first: datetime, last: datetime) -> list[datetime]:
    """UTC month boundaries covering [first, last], oldest first."""
    # #475 · psycopg hands a timestamptz back in the SESSION's zone, so its
    # `.month` was the session's month. West of UTC, 05:00Z on the 1st read as
    # the month before and the ledger's newest UTC month was never recomputed
    # (CI, at America/Los_Angeles, on 2026-10-01 and 10-02); east of it, 22:00Z
    # on a month's last day skipped the oldest. In UTC, every zone agrees.
    first, last = first.astimezone(timezone.utc), last.astimezone(timezone.utc)
    out, cur = [], datetime(first.year, first.month, 1, tzinfo=timezone.utc)
    last = datetime(last.year, last.month, 1, tzinfo=timezone.utc)
    while cur <= last:
        out.append(cur)
        cur = datetime(cur.year + (cur.month == 12), (cur.month % 12) + 1, 1,
                       tzinfo=timezone.utc)
    return out


def backfill(db: Session, *, commit_each: bool = True) -> int:
    """Recompute EVERY usage_daily row from the ledger. Returns months processed.

    Why this exists: fixing the window repairs the future and nothing else. Six
    consumers read this table and two of them read all of history — the platform
    totals behind "Audited interactions" and "Policy breaches" (admin_stats
    lines 75-80) have no date filter at all — so the console's two headline
    numbers stay wrong until the stored rows are recomputed.

    audit_logs is append-only, so every damaged row is exactly recomputable and
    this is idempotent: running it twice writes the same values.

    ⚠ MUST RUN AFTER THE WINDOW FIX IS DEPLOYED. Under the old rolling window
    the worker would re-damage each repaired day the moment it left the window.

    CHUNKED BY UTC MONTH so the work is bounded and observable rather than one
    statement over the whole ledger. Measured on 1.5M events across 120 days and
    40 orgs: 188ms per month, 660ms for the lot, Index Only Scan with
    Heap Fetches: 0 on ix_audit_logs_org_created throughout.
    """
    bounds = db.execute(
        text("SELECT min(created_at), max(created_at) FROM audit_logs")
    ).first()
    if not bounds or bounds[0] is None:
        return 0
    months = _month_starts(bounds[0], bounds[1])
    for i, lo in enumerate(months):
        hi = months[i + 1] if i + 1 < len(months) else (
            datetime(lo.year + (lo.month == 12), (lo.month % 12) + 1, 1,
                     tzinfo=timezone.utc))
        db.execute(_BACKFILL_SQL, {"lo": lo, "hi": hi})
        if commit_each:
            db.commit()
        log.info("usage backfill: %s recomputed", lo.date().isoformat())
    # Last, and only after every month is correct: a row is an orphan relative
    # to the WHOLE ledger, so deleting per-chunk would drop days the next chunk
    # was about to write.
    dropped = db.execute(_ORPHAN_SQL).rowcount or 0
    db.commit()
    if dropped:
        log.info("usage backfill: dropped %d row(s) with no ledger behind them",
                 dropped)
    return len(months)


def maintain_partitions(db: Session, retention_days: int,
                        now: datetime | None = None) -> None:
    ensure_next_traffic_partition(db, at=now)
    db.commit()

    # The cutoff as an INSTANT - UTC midnight of the cutoff date - compared with
    # each partition's REAL upper bound from the catalog, never with an end
    # derived from its name (#375 review). A partition created under a session
    # zone ends hours away from the UTC midnight its name implies: a
    # west-of-UTC month ends at 08:00Z on the 1st, and the name-derived end
    # dropped it at 00:00Z, eight hours before its last row could arrive.
    cutoff_at = datetime.combine(retention_cutoff(retention_days, now),
                                 datetime.min.time(), tzinfo=timezone.utc)
    names = db.execute(_LIST_PARTITIONS_SQL).scalars().all()
    for name in names:
        bounds = partition_bounds(db, name)
        if bounds is None:                          # pragma: no cover - listed, so it exists
            continue
        if bounds[1] <= cutoff_at:
            # name is regex-validated in SQL above, so the interpolation is safe.
            # L62 · each workspace's rows in it are counted into its receipt first, in the drop's own transaction.
            db.execute(text(f"""
                WITH c AS (SELECT org_id, count(*) AS n FROM "{name}" WHERE org_id IS NOT NULL GROUP BY org_id)
                INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at)
                SELECT c.org_id, 'traffic_events', CAST(now() AT TIME ZONE 'UTC' AS date), c.n, :days, :cutoff, now()
                  FROM c JOIN organizations o ON o.id = c.org_id
                {_RECEIPT_UPSERT}"""), {"days": retention_days, "cutoff": cutoff_at})
            db.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
            db.commit()
            log.info("dropped expired traffic partition %s", name)
    db.commit()


# ── L62 · deletion receipts (f5-live-proof.md, section 8.2, 3 and Amendment 10, 4) ─────────────────────────────────
#
# Each purge that removes a live workspace's rows leaves, in the delete's own transaction, a receipt per workspace
# whose rows it removed, one per kind and UTC day (rework 1: later passes of the day add to it): the kind, how many,
# the day, and the period, cutoff and time of the newest pass. None for a run that removed
# nothing of a workspace, none for rows with no workspace (a failed sign-in on an unknown address), none for a
# workspace already gone (a staff action's `target_org_id` may name one). The DELETE itself is the purge's own, with
# its own predicate, wrapped so it RETURNS each removed row's workspace: the same rows go, and the counts come from
# them (`_delete_with_receipts`). Shown on the Proof page as a list (`GET /v1/proof/deletion-receipts`).

#: The kinds a receipt names (migration 0099's CHECK), one per purge of a live workspace's rows.
RECEIPT_KINDS = ("login_events", "dead_sessions", "known_devices", "handoff_tokens", "proof_results", "checkpoints",
                 "staff_actions", "traffic_events", "judge_payload_counts")

#: Rework 1 (Amendment 11, 1) · the purges run every 300 seconds, so a receipt is one per workspace, kind and UTC day
#: (0099's unique key): each pass adds what it removed, and the period, cutoff and time are the newest pass's.
_RECEIPT_UPSERT = """ON CONFLICT (org_id, kind, day) DO UPDATE
                   SET removed = deletion_receipts.removed + EXCLUDED.removed, period_days = EXCLUDED.period_days,
                       cutoff = EXCLUDED.cutoff, purged_at = EXCLUDED.purged_at"""

_RECEIPT_INSERT = f"""INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at)
                   SELECT c.org_id, :receipt_kind, CAST(now() AT TIME ZONE 'UTC' AS date), c.n,
                          CAST(:receipt_days AS integer),
                          CASE WHEN CAST(:receipt_days AS integer) IS NULL THEN NULL
                               ELSE now() - make_interval(days => CAST(:receipt_days AS integer)) END, now()
                     FROM c JOIN organizations o ON o.id = c.org_id
                   {_RECEIPT_UPSERT}"""


def _delete_with_receipts(db: Session, kind: str, delete_sql: str, params: dict, *, period_days: int | None,
                          org_column: str = "org_id") -> int:
    """Run `delete_sql` (one purge's own DELETE, unchanged) and, in the same statement, add to the day's receipt of
    each workspace it removed rows of. Returns the rows removed. No commit: the purge commits, receipts with rows."""
    assert kind in RECEIPT_KINDS
    sql = text(f"""
        WITH d AS ({delete_sql} RETURNING {org_column} AS org_id),
             c AS (SELECT org_id, count(*) AS n FROM d WHERE org_id IS NOT NULL GROUP BY org_id),
             r AS ({_RECEIPT_INSERT} RETURNING 1)
        SELECT count(*) FROM d""")
    return int(db.execute(sql, {**params, "receipt_kind": kind, "receipt_days": period_days}).scalar_one())


def purge_admin_actions(db: Session, retention_days: int) -> int:
    """Delete admin_actions rows older than the retention window (the table is
    append-only and would otherwise grow unbounded; Privacy §9 says "up to 365
    days"). System-only — runs in the worker under a superuser role; staff can
    never DELETE from it. Returns the number of rows removed.

    #498 · CHAINED ROWS GO ONLY AS A PREFIX, AND THE PURGE SAYS WHERE IT STOPPED. A
    plain age DELETE removed the start of the staff audit chain, and both walks start
    at seq 1, so the verifier answered "entry 1 is missing" for good, which reads as
    tampering, and anchoring (which refuses an unverified chain) stopped with it. Now,
    under the chain's own lock so no staff action is half-written meanwhile, the
    chained rows before the first one still inside the window go, and the last of
    them is recorded (seq and hash, `admin_chain.ADMIN_CHAIN_PURGED_KEY`) in the same
    transaction. Rows written before the chain (no seq) go by age, as before. `now()`
    is the transaction's start, so every statement of the chained part shares one
    cutoff.

    Rework 1 (MAIN's gate). The chain's lock serialises every staff action and staff
    sign-in, so it is taken only when a chained row is past the window (checked
    without it first, then again under it), and for no longer than a writer waits
    (`ADMIN_CHAIN_LOCK_TIMEOUT_MS`): a busy chain leaves the chained rows to the next
    pass. And the purge never takes a break away with the rows: the prefix is walked
    first (`admin_chain.walk_admin_chain`), and one that does not verify keeps every
    chained row and writes no record. That is logged at ERROR in the worker's log
    (`foxy-worker`), and the break itself stays in the console's chain check.

    #579 · A PASS IS BOUNDED, AND A BREAK IS ALERTED ONCE. The walk runs under the lock every staff action waits on,
    so one pass walks and removes at most ADMIN_CHAIN_PURGE_BATCH chained rows (from the start of what is left), and
    the next pass goes on from the record; the walk stays under the lock, so nothing can change a row between the
    walk and the delete. While a break stands the purge keeps refusing (the owner, 2026-10-17: option a), and the
    operators hear of it once per distinct break (`_alert_admin_chain_break`), not at ERROR every five minutes. Until
    the break is mended, chained rows older than the window are kept: Privacy §9's "up to 365 days" is not met for
    them while it stands."""
    params = {"days": retention_days}
    # L62 · each part leaves its receipts, `target_org_id` as the receipt's workspace.
    removed = _delete_with_receipts(
        db, "staff_actions",
        "DELETE FROM admin_actions WHERE seq IS NULL AND created_at < now() - make_interval(days => :days)",
        params, period_days=retention_days, org_column="target_org_id")
    db.commit()
    past = text("SELECT 1 FROM admin_actions WHERE seq IS NOT NULL "
                "AND created_at < now() - make_interval(days => :days) LIMIT 1")
    if db.execute(past, params).first() is None:
        _clear_mended_break(db)
        db.commit()
        return removed
    held, _ = take_admin_chain_lock(db)
    if not held:
        db.rollback()
        log.warning("staff audit chain busy: the retention purge left its chained rows for the next pass")
        return removed
    last = db.execute(
        text("SELECT seq, chain_hash FROM admin_actions WHERE seq IS NOT NULL AND seq < coalesce("
             "  (SELECT min(seq) FROM admin_actions WHERE seq IS NOT NULL"
             "     AND created_at >= now() - make_interval(days => :days)),"
             "  (SELECT max(seq) + 1 FROM admin_actions)) "
             "AND seq < (SELECT min(seq) FROM admin_actions WHERE seq IS NOT NULL) + :batch "
             "ORDER BY seq DESC LIMIT 1"),
        {**params, "batch": int(ADMIN_CHAIN_PURGE_BATCH)},
    ).first()
    if last is not None:
        walk = walk_admin_chain(db, upto_seq=last.seq)
        if walk.broken is not None or walk.head != ChainPoint(last.seq, last.chain_hash):
            db.rollback()
            if walk.broken is not None:
                key, why = f"{walk.broken[0]}:{walk.broken[1]}", walk.broken[2]
            else:
                key = f"short:{walk.head.seq if walk.head else 0}"
                why = f"the walk did not reach entry {last.seq}"
            _alert_admin_chain_break(db, key, last.seq, why, retention_days)
            return removed
        removed += _delete_with_receipts(
            db, "staff_actions", "DELETE FROM admin_actions WHERE seq IS NOT NULL AND seq <= :k",
            {"k": last.seq}, period_days=retention_days, org_column="target_org_id")
        db.execute(
            text("INSERT INTO platform_config (key, value) VALUES (:key, CAST(:value AS jsonb)) "
                 "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()"),
            {"key": ADMIN_CHAIN_PURGED_KEY,
             "value": json.dumps({"seq": last.seq, "chain_hash": last.chain_hash})},
        )
        from .platform_config import get_marker
        if get_marker(db, ADMIN_CHAIN_BREAK_MARKER):
            _forget_break(db)                                  # mended: a later break is news again
    db.commit()
    return removed


#: #579 · the most chained rows one purge pass walks and removes under the chain's lock.
ADMIN_CHAIN_PURGE_BATCH = 5000
#: #579 · the `ops.` marker (platform_config.set_marker) holding the break the purge last alerted on.
ADMIN_CHAIN_BREAK_MARKER = "ops.admin_chain_break"
#: #592 · the marker `_clear_mended_break` last found still broken, and when: `<break marker>|<ISO time>`.
ADMIN_CHAIN_MEND_CHECKED_MARKER = "ops.admin_chain_break_checked"
#: #592 · how long a clearing walk that found the break still standing is not repeated for that break.
ADMIN_CHAIN_MEND_CHECK_EVERY = timedelta(hours=1)


#: #586 · the break kinds a walk reports (`walk_admin_chain`'s `broken`), and so the only markers a walk can clear.
_WALK_BREAKS = ("missing", "out_of_order", "modified")


def _forget_break(db: Session) -> None:
    """A mended break: its marker cleared, and with it the walk it remembered (L27 · #616: that record outlived the
    break, naming one that was gone). Both clears do it, the deleting pass's and `_clear_mended_break`'s."""
    from .platform_config import set_marker
    set_marker(db, ADMIN_CHAIN_BREAK_MARKER, "")
    set_marker(db, ADMIN_CHAIN_MEND_CHECKED_MARKER, "")


def _clear_mended_break(db: Session) -> None:
    """#586 · a break the purge alerted on is cleared when the chain verifies again, also on a pass with nothing past
    the window (the deleting pass clears it too). Without this, a break mended while nothing was past the window kept
    its marker, and the same break at the same entry later was not alerted again. Code review: the walk goes no
    further than the entry the marker names (`kind:seq`), and only a kind a walk reports is cleared this way; a
    `short:` marker (the walk fell short of an entry) waits for a pass that deletes.

    #592 · it walked that prefix again on every pass (the worker's purge, every five minutes) while the break stood.
    A walk that finds it still broken is remembered with the marker it walked for, and that break is not walked
    again for `ADMIN_CHAIN_MEND_CHECK_EVERY`: a mend made meanwhile clears within the hour, or at once on a pass
    that deletes. A different break is walked at once. Does not commit."""
    from .platform_config import get_marker, set_marker
    marker = get_marker(db, ADMIN_CHAIN_BREAK_MARKER) or ""
    kind, _, seq = marker.partition(":")
    if kind not in _WALK_BREAKS or not seq.isdigit():
        return
    now = datetime.now(timezone.utc)
    checked_for, _, checked_at = (get_marker(db, ADMIN_CHAIN_MEND_CHECKED_MARKER) or "").partition("|")
    if checked_for == marker:
        try:
            if now - datetime.fromisoformat(checked_at) < ADMIN_CHAIN_MEND_CHECK_EVERY:
                return
        except ValueError:
            pass                                # an unreadable time: walk, and write a good one
    # It must REACH the entry too: a walk stopped at a still-missing entry N ends cleanly at N - 1.
    walk = walk_admin_chain(db, upto_seq=int(seq))
    if walk.broken is None and walk.head is not None and walk.head.seq == int(seq):
        _forget_break(db)
    else:
        set_marker(db, ADMIN_CHAIN_MEND_CHECKED_MARKER, f"{marker}|{now.isoformat()}")


def _alert_admin_chain_break(db: Session, key: str, upto: int, why: str, retention_days: int) -> bool:
    """#579 · once per distinct break: an ERROR in the worker's log, a staff "system" notice and the ALERT_EMAIL
    message, the operator path the anchoring-stall and backup checks use (`anchor.notify_if_anchoring_stalled`,
    `backup_check.notify_if_backup_stale`). The break's identity is its kind and entry, held in a durable marker
    written in the same commit as the notice, so a later pass or a restarted worker does not alert again; a
    different break does. #590 · it names the window the purge was given (`retention_days`). #586 · the notice, the
    marker and the email are `notify.alert_operators_once`'s; this keeps the words and the log line. Returns True
    iff it alerted."""
    from .notify import alert_operators_once
    body = (f"The retention purge refused to remove staff actions up to entry {upto}, because {why}. Nothing "
            f"chained was removed and no purge record was written. Every pass refuses until the chain verifies, "
            f"so staff actions older than {retention_days} days are kept past the retention window meanwhile. The "
            f"console's chain check shows the break. This is sent once per break.")
    alerted = alert_operators_once(
        db, get_settings().alert_email, marker=ADMIN_CHAIN_BREAK_MARKER, key=key, title="Staff audit chain break",
        body=body, preheader=f"The retention purge refused: {why}.",
        subject="[Foxy Audit] staff audit chain break: purge refused", target_type="admin_chain",
        announce=lambda: log.error(
            "STAFF AUDIT CHAIN: the retention purge refused to remove entries up to %s, because %s. Nothing "
            "chained was removed and no purge record was written; the console's chain check shows the break. "
            "Investigate it: every pass will refuse until the chain verifies.", upto, why))
    if not alerted:
        log.warning("staff audit chain: the retention purge still refuses (%s); already alerted", why)
    return alerted


def purge_login_events(db: Session, retention_days: int) -> int:
    """Delete login_events rows older than the retention window. This is the ONLY
    table holding plaintext personal data about people who may never have been
    customers — org_id and user_id are both nullable, because a failed login on an
    unknown email has no org — so the window is a storage-limitation obligation,
    not housekeeping. `created_at` is indexed, so the predicate is cheap.

    ⚠ THE FIRST RUN IS THE BACKFILL. The DELETE is unbounded below: it takes
    everything older than the window, including the whole pre-existing history.
    Do NOT write a separate backfill script — there is nothing left for one to do.

    System-only — runs in the worker under a superuser role. Returns the number of
    rows removed. Vault register #358.
    """
    removed = _delete_with_receipts(
        db, "login_events", "DELETE FROM login_events WHERE created_at < now() - make_interval(days => :days)",
        {"days": retention_days}, period_days=retention_days)
    db.commit()
    return removed


def purge_handoff_tokens(db: Session, retention_days: int) -> int:
    """#449 · delete `auth_handoff_tokens` rows whose `expires_at` passed more than `retention_days` ago.

    A token lives two minutes, or as long as its emailed code; past its expiry it can neither be redeemed nor
    hold the handoff's once-a-minute record (`auth_human._last_handoff_code` looks back a minute), and nothing
    deleted it before. The grace keeps a just-expired token for anyone looking into a failed desktop sign-in.
    System-only, in the worker's pass. Returns the number of rows removed."""
    removed = _delete_with_receipts(
        db, "handoff_tokens",
        "DELETE FROM auth_handoff_tokens WHERE expires_at < now() - make_interval(days => :days)",
        {"days": retention_days}, period_days=retention_days)
    db.commit()
    return removed


def purge_dead_user_sessions(db: Session, retention_days: int) -> int:
    """Delete customer `user_sessions` rows that have been DEAD for longer than the
    retention window. Each row holds a plaintext `ip` and `user_agent`, and until
    this purge nothing deleted from the table — every mutation was a soft flag.

    ⚠ THE WINDOW RUNS FROM THE MOMENT THE SESSION DIED, NOT FROM `created_at`.
    A session is dead when it has been revoked (`revoked_at IS NOT NULL`) or its
    `expires_at` has passed; the row is purged once that moment is more than
    `retention_days` ago. A LIVE session is never touched, however old — a 30-day
    remember-me session on day 29 survives, because deleting it would sign the
    customer out. The next reader will assume `created_at`; it is not.

    ⚠ THE FIRST RUN IS THE BACKFILL. The DELETE is unbounded below, so the whole
    pre-existing dead history goes on the first pass. Do NOT write a separate
    backfill script — there is nothing left for one to do.

    System-only — runs in the worker under a superuser role, which is also why it
    is not stopped by the table's org_isolation RLS. Returns the number of rows
    removed. Vault register #363; period stated in privacy.html §9.
    """
    # "Died at" = whichever came first of revocation and expiry. Postgres LEAST
    # skips NULLs, so an unrevoked row's died-at is its expires_at. The first
    # clause is implied by the second and kept because it says what the
    # predicate means: only a dead session is a candidate.
    removed = _delete_with_receipts(
        db, "dead_sessions",
        "DELETE FROM user_sessions WHERE (revoked_at IS NOT NULL OR expires_at < now()) "
        "AND LEAST(revoked_at, expires_at) < now() - make_interval(days => :days)",
        {"days": retention_days}, period_days=retention_days)
    db.commit()
    return removed


def purge_known_devices(db: Session, retention_days: int) -> int:
    """#361 · delete `known_devices` rows not seen for `retention_days` (365 — owner
    decision 2026-09-20, option A). The window runs from `last_seen`, which every
    matching sign-in bumps, so a device in use is never forgotten and one that
    is not is forgotten a year after its last use — after which the next sign-in
    from it reads as first-ever (no alert, row re-created; stated in
    login_history). Unconditional, like `purge_login_events`: the period is
    published in privacy.html §9. `last_seen` is indexed."""
    removed = _delete_with_receipts(
        db, "known_devices", "DELETE FROM known_devices WHERE last_seen < now() - make_interval(days => :days)",
        {"days": retention_days}, period_days=retention_days)
    db.commit()
    return removed


def purge_staff_sessions(db: Session, retention_days: int) -> int:
    """Delete `staff_sessions` rows older than the retention window — the plain
    `created_at` form, like `purge_admin_actions`, and on purpose the SAME 365 days
    as `admin_actions`: a staff sign-in writes a `staff.login` row there and a
    session row here, and the two halves of that evidence now expire together
    instead of at 365 days and never. The rows hold plaintext `ip` and
    `user_agent` for Foxy's own staff; nothing deleted them before this.

    ⚠ THE FIRST RUN IS THE BACKFILL — same as `purge_login_events`; no script.

    ⚠ Second-order effect, closed by #361 (2026-09-21): `is_new_staff_device` no
    longer answers from this table — it reads `known_devices`, whose 12-month
    window is its own (`purge_known_devices` below) — and consults this one
    only once, for a staff user with no fingerprint yet (a row that predates
    migration 0077). Vault registers #361, #362.

    System-only — runs in the worker under a superuser role. Returns the number of
    rows removed.
    """
    result = db.execute(
        text("DELETE FROM staff_sessions "
             "WHERE created_at < now() - make_interval(days => :days)"),
        {"days": retention_days},
    )
    db.commit()
    return result.rowcount or 0


#: Tables in the org_id census that a workspace purge KEEPS, with the reason —
#: the `EXPORT_EXCLUSIONS` shape (#252): every org-scoped table is either purged
#: or named here, and `test_workspace_purge` refuses a third state. The rows
#: stay exactly as they are (no scrubbing — a scrubbed row is placeholder data),
#: keyed by an org id that no longer resolves; migration 0078 dropped the FKs so
#: they can. Each period is stated in docs/compliance/record-of-processing.md.
WORKSPACE_PURGE_KEEPS = {
    # B4 — financial records, held under a legal obligation (tax and accounting
    # record-keeping) for their own period, not the workspace's.
    "invoices": "financial record: legal obligation for tax and accounting record-keeping (RoPA B4)",
    "stripe_events": "processor event, financial record (RoPA B4)",
    "payment_events": "processor event, financial record (RoPA B4)",
    # Anti-abuse. `billing._claim_database_campaign` refuses a second redemption
    # of the same offer by the same (hashed) email by finding THIS row, and
    # `admin_campaigns` counts these against max_redemptions. Delete it with the
    # workspace and the offer is re-armed 30 days after every deletion.
    "evaluation_redemptions": "anti-abuse: one redemption per email per offer must outlive the workspace (RoPA B4)",
}


class WorkspacePurgeRefused(RuntimeError):
    """L54 · #667 · the workspace purge refused to run (its message says why); no row was touched. Raised, not
    logged and returned as 0, so `_step` records the run as failed and Live proof's `retention` check sees it."""


class WorkspacePurgeFailed(RuntimeError):
    """L54 rework 1, R5 · #667's other half: a due workspace's purge failed and was rolled back, whole. Raised once
    the other due workspaces are done, with the count and no workspace named, so `_step` records the run as
    failed."""


def purge_deleted_workspaces(db: Session, retention_days: int, *,
                             avatar_dir: str | None = None) -> int:
    """#23 / #24 · HARD-PURGE every workspace soft-deleted more than `retention_days`
    ago (30 — owner decision 2026-09-21; privacy.html §9's reversal window). Inside
    the window nothing is touched: `POST /v1/account/delete` and the staff
    offboard set `organizations.deleted_at` and keep every row, so a mistaken
    deletion is undone by clearing that one column, and this purge is what
    finally makes the deletion true.

    What goes, per workspace, in ONE transaction: every row in every table that
    carries an `org_id` column — the list is the model registry's own census,
    the same one `test_account_export_scope` walks, so a table added tomorrow is
    purged the day it lands rather than the day someone remembers — EXCEPT the
    tables `WORKSPACE_PURGE_KEEPS` names with a reason (financial records under
    a legal obligation; the redemption anti-abuse row) — then the organizations
    row, then each user's avatar PNG (`{avatar_dir}/{user_id}.png`, the path
    `account._avatar_path_for` writes) and any temporary file an upload stopped
    between its write and its move left (`{user_id}.*.tmp`). The kept rows, and the two pointers that
    reference a workspace from OUTSIDE the census (`admin_actions.target_org_id`,
    hashed into the admin chain; `marketing_leads.converted_org_id`, Foxy's own
    record), are not foreign keys since 0078 and are left exactly as they are.
    Backup tarballs are not reached; they roll off on `deploy/backup.sh`'s own
    RETENTION_DAYS.

    ⚠ THE AVATAR DIRECTORY MUST BE VISIBLE, OR NOTHING IS PURGED. The PNGs are
    unlinked BEFORE the commit and a missing directory aborts the pass, raising
    `WorkspacePurgeRefused` (L54, #667: it used to log and return 0, which
    `_step` recorded as a run that succeeded): this runs in the worker, which reaches `/data/avatars` only through
    the `foxy_avatars` mount the compose files give it (#24). A worker that
    could not see the volume would otherwise delete the rows, report success,
    and leave the photo on disk forever — the orphan #23 was filed about — with
    nothing left to retry. Refusing is the loud failure that gets the mount
    fixed. A commit that fails AFTER an unlink loses at most a photo already
    30 days past its deletion; the rows stay whole and the next pass finishes.

    System-only — runs in the worker under a superuser role, which is also why
    the tenant RLS policies do not stop it. Returns the number of workspaces
    purged; when any due workspace's purge failed, it finishes the others and
    then raises `WorkspacePurgeFailed` (L54 rework 1, R5).
    """
    from . import models  # noqa: F401 — the census below reads the registry, so populate it
    from .db import Base

    org_ids = db.execute(
        text("SELECT id FROM organizations WHERE deleted_at IS NOT NULL "
             "AND deleted_at < now() - make_interval(days => :days)"),
        {"days": retention_days},
    ).scalars().all()
    if not org_ids:
        return 0
    avatars = pathlib.Path(avatar_dir or get_settings().avatar_dir)
    if not avatars.is_dir():
        raise WorkspacePurgeRefused(
            f"workspace purge: {len(org_ids)} workspace(s) are due but avatar_dir {avatars} is not a "
            f"directory here (is the foxy_avatars volume mounted?); nothing purged")
    # Children before parents: sorted_tables is dependency order, and every table
    # that references a workspace's users or ledger rows carries org_id itself.
    tables = [t.name for t in reversed(Base.metadata.sorted_tables)
              if "org_id" in t.columns and t.name not in WORKSPACE_PURGE_KEEPS]
    purged = failed = mail_failed = 0
    for oid in org_ids:
        try:
            # L62 · the erasure mail's facts, read before anything is deleted: who the deletion notice reached, the
            # workspace's name, and which kept tables hold its rows. Held in this frame only, never written.
            # Rework 2 (Amendment 12, 4) · read in a savepoint: a read that fails rolls back to it, so the erasure
            # goes on with no mail. Logged by its type only; counted with the mails not sent once the purge commits.
            erasure = None
            try:
                with db.begin_nested():
                    erasure = _erasure_facts(db, oid)
            except Exception as exc:           # noqa: BLE001 (a courtesy mail's facts must never stop the erasure)
                log.warning("workspace %s erasure mail facts not read (%s; no mail)", oid, type(exc).__name__)
            user_ids = db.execute(
                text("SELECT id FROM users WHERE org_id = :o"), {"o": oid}).scalars().all()
            for name in tables:
                # names come from the model registry, not from input
                db.execute(text(f'DELETE FROM "{name}" WHERE org_id = :o'), {"o": oid})
            db.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": oid})
            for uid in user_ids:
                (avatars / f"{uid}.png").unlink(missing_ok=True)
                # L17 rework 1 · an upload stopped between its write and its move
                # leaves `<uid>.<uuid>.png.tmp` (the old name `<uid>.png.tmp`).
                for stray in avatars.glob(f"{uid}.*.tmp"):
                    stray.unlink(missing_ok=True)
            db.commit()
        except Exception:                      # noqa: BLE001 — one bad workspace must not stop the rest
            db.rollback()
            log.exception("workspace purge failed for org %s; its rows are left whole", oid)
            failed += 1
            continue
        purged += 1
        log.info("purged workspace %s (%d user avatar path(s) checked)", oid, len(user_ids))
        # Rework 1 (Amendment 11, 2) · the purge has committed: nothing about its mail may stop the pass. An error
        # building or sending it is logged by its type only and counted; the next due workspace goes on.
        if erasure is None:
            mail_failed += 1                   # rework 2 · its facts could not be read, so nothing was sent
            continue
        try:
            _send_erasure_mail(oid, erasure)
        except Exception as exc:               # noqa: BLE001 (the mail must never stop the purge pass)
            mail_failed += 1
            log.warning("workspace %s erasure mail not sent (%s; not retried)", oid, type(exc).__name__)
    if mail_failed:
        log.warning("workspace purge: %d erasure mail(s) not sent this pass", mail_failed)
    if failed:
        raise WorkspacePurgeFailed(f"workspace purge: {failed} of {len(org_ids)} due workspace(s) failed and were "
                                   f"left whole; {purged} purged")
    return purged


def _erasure_facts(db: Session, oid) -> dict:
    """L62 · what the erasure mail says, read inside the purge's transaction before the deletes: the addresses of the
    members the deletion notice reached (`user_notifications.WORKSPACE_DELETED_KIND`, sent by email), the workspace's
    name, and each table of `WORKSPACE_PURGE_KEEPS` holding its rows, with its reason. The caller reads it in a
    savepoint (rework 2, Amendment 12, 4), so a read that fails costs the mail, never the erasure."""
    from .user_notifications import WORKSPACE_DELETED_KIND
    recipients = db.execute(text(
        "SELECT DISTINCT u.email FROM notifications n JOIN users u ON u.id = n.user_id "
        "WHERE n.org_id = :o AND n.kind = :k AND n.target_type = 'email'"),
        {"o": oid, "k": WORKSPACE_DELETED_KIND}).scalars().all()
    name = db.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": oid}).scalar()
    kept = [(table, reason) for table, reason in WORKSPACE_PURGE_KEEPS.items()
            # names come from WORKSPACE_PURGE_KEEPS, not from input
            if db.execute(text(f'SELECT 1 FROM "{table}" WHERE org_id = :o LIMIT 1'), {"o": oid}).first()]
    return {"recipients": list(recipients), "name": name, "kept": kept}


def _send_erasure_mail(oid, erasure: dict) -> None:
    """L62 · after the purge's commit, the members the deletion notice reached are told the workspace's data was
    erased: once, never retried (their addresses are gone with the rows), not preference-gated (like the deletion
    notice). Failures are counted in the log; no address is logged or stored."""
    from .user_notifications import workspace_erased_email
    if not erasure["recipients"]:
        return
    erased_on = datetime.now(timezone.utc)
    subject, html, plain = workspace_erased_email(erasure["name"] or "", erased_on, erasure["kept"])
    sent = failed = 0
    for address in erasure["recipients"]:
        try:
            ok = email.send_email(to=address, subject=subject, html=html, text=plain)
        except Exception:                      # noqa: BLE001 (one member's mail must not stop the others)
            ok = False
        sent, failed = (sent + 1, failed) if ok else (sent, failed + 1)
    if failed:
        log.warning("workspace %s erasure mail: %d sent, %d not sent (not retried)", oid, sent, failed)
    else:
        log.info("workspace %s erasure mail: %d sent", oid, sent)


#: L54 · how long Live proof's results are kept (Amendment 1, 2), in `proof_checks` and `platform_proof_checks`.
PROOF_CHECKS_KEEP_DAYS = 400
#: L54 · the checkpoints of this many newest lineages per workspace are kept; older lineages go.
PROOF_CHECKPOINT_LINEAGES_KEPT = 2


def purge_proof_checks(db: Session, keep_days: int) -> int:
    """L54 · Live proof's results older than `keep_days`, both tables, and every workspace's checkpoints outside its
    newest `PROOF_CHECKPOINT_LINEAGES_KEPT` lineages (newest by the lineage's recompute from genesis). The worker
    runs it as the login role, so row-level security does not narrow it. Returns the rows removed.

    L62 · a workspace's results and checkpoints leave receipts (`proof_results`, `checkpoints`); the platform's results
    have no workspace. Deletion receipts older than `keep_days` go here too, and leave no receipt.

    Rework 1 (Amendment 11, 8) · check 12's counts (`judge_payload_daily`) older than `keep_days` UTC days go here too,
    with receipts of the kind `judge_payload_counts`."""
    removed = _delete_with_receipts(
        db, "proof_results", "DELETE FROM proof_checks WHERE ran_at < now() - make_interval(days => :d)",
        {"d": keep_days}, period_days=keep_days)
    removed += db.execute(text("DELETE FROM platform_proof_checks WHERE ran_at < now() - make_interval(days => :d)"),
                          {"d": keep_days}).rowcount or 0
    removed += _delete_with_receipts(db, "checkpoints", """
        DELETE FROM chain_checkpoints WHERE lineage_id NOT IN (
            SELECT lineage_id FROM (
                SELECT lineage_id, row_number() OVER (PARTITION BY org_id ORDER BY max(genesis_at) DESC) AS n
                  FROM chain_checkpoints GROUP BY org_id, lineage_id) ranked
             WHERE n <= :kept)""", {"kept": PROOF_CHECKPOINT_LINEAGES_KEPT}, period_days=None)
    removed += _delete_with_receipts(
        db, "judge_payload_counts",
        "DELETE FROM judge_payload_daily WHERE day < CAST(now() AT TIME ZONE 'UTC' AS date) - CAST(:d AS integer)",
        {"d": keep_days}, period_days=keep_days)
    removed += db.execute(text("DELETE FROM deletion_receipts WHERE purged_at < now() - make_interval(days => :d)"),
                          {"d": keep_days}).rowcount or 0
    db.commit()
    return removed


#: Lane intern part B · how long an internship application is kept (the privacy policy's section 9 says 6 months).
INTERNSHIP_APPLICATIONS_KEEP = "6 months"


def purge_internship_applications(db: Session) -> int:
    """Lane intern part B (D10) · delete every internship application older than 6 calendar months, files and all.
    Every pass (300 s), like every purge here: each one is due the moment it crosses, and the step is idempotent. The
    table has no workspace, so no deletion receipt is written; the step's marker is Live proof's evidence that it runs
    (`RETENTION_STEPS`). Returns the rows removed."""
    removed = db.execute(text(
        f"DELETE FROM internship_applications WHERE created_at < now() - interval '{INTERNSHIP_APPLICATIONS_KEEP}'"
    )).rowcount or 0
    db.commit()
    return removed


# In-memory last-alert clock for the grading dead-letter check (per worker process).
_ALERT_STATE: dict = {}


def alert_on_grading_failures(db: Session, settings, state: dict, *,
                              now: float | None = None) -> bool:
    """If failed (dead-letter) grading rows are at/over the threshold, log a
    WARNING and — at most once per cooldown — email settings.alert_email. Returns
    True iff an email was sent. `state` carries the last-alert time across calls."""
    now = time.time() if now is None else now
    count = db.execute(
        text("SELECT count(*) FROM audit_logs WHERE grading_status = 'failed'")
    ).scalar() or 0
    if count < settings.grading_failure_alert_threshold:
        return False
    log.warning("grading dead-letter: %d row(s) parked in grading_status='failed'", count)
    last = state.get("last_alert")   # None = never alerted → don't apply cooldown
    if not settings.alert_email or (
            last is not None and (now - last) < settings.grading_failure_alert_cooldown):
        return False
    html, plain = et.layout(
        title="Grading failures need attention",
        preheader=f"{count} interaction(s) are parked in the grading dead-letter.",
        blocks=[
            et.paragraph(f"{count} interaction(s) are parked in grading_status='failed': the "
                         "Gemini judge exhausted all retries."),
            et.muted("Check the worker logs and the affected org's policy/config."),
        ],
        surface="staff", variant="compact",
    )
    ok = email.send_email(
        to=settings.alert_email,
        subject=f"[Foxy Audit] {count} grading failure(s) need attention",
        html=html, text=plain,
    )
    if ok:
        state["last_alert"] = now
    return ok


#: L54 · each step's last run, in a platform_config marker `ops.step.<name>` (`step_slug`): {"ok_at", "failed_at",
#: "error"}, the times in UTC ISO 8601 and the error the exception's type only (a message can name a workspace).
STEP_MARKER_PREFIX = "ops.step."
#: L54 · the purges Live proof's `retention` check holds to 48 hours, by the name each runs under in `run_once`.
RETENTION_STEPS = ("staff audit chain retention purge", "login events purge", "dead user sessions purge",
                   "staff sessions purge", "handoff tokens purge", "known devices purge",
                   "deleted workspaces purge", "proof checks purge", "internship applications purge")
#: L54 · held by `retention` too, when traffic tracking is on (only then does `run_once` run it).
TRAFFIC_STEP = "traffic partition maintenance"


def step_slug(what: str) -> str:
    return what.replace(" ", "-")


def _record_step(db: Session, what: str, error: str | None) -> None:
    """Write the step's marker and commit. A marker that cannot be written is logged and the pass goes on."""
    from .models import PlatformConfig
    try:
        key = STEP_MARKER_PREFIX + step_slug(what)
        row = db.get(PlatformConfig, key)
        value = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
        stamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        if error is None:
            value["ok_at"] = stamp
        else:
            value.update(failed_at=stamp, error=error)
        if row is None:
            db.add(PlatformConfig(key=key, value=value))
        else:
            row.value = value
        db.commit()
    except Exception as exc:                   # noqa: BLE001 (a marker must not stop the pass)
        db.rollback()
        log.warning("the run of %s was not recorded (%s)", what, type(exc).__name__)


def _step(db: Session, what: str, run) -> None:
    """#586 · one step of a pass, on its own: an error is logged with its traceback and rolled back, and the pass goes
    on. #579 guarded the staff purge alone, so a rollup or a login-events purge that raised still skipped every step
    after it, a purge whose period Privacy §9 publishes among them. L54 · and each run is recorded (`_record_step`)."""
    try:
        run()
    except Exception as exc:                   # noqa: BLE001 (a bad step must not skip the others)
        db.rollback()
        log.exception("%s failed; the other steps of this pass run on", what)
        _record_step(db, what, type(exc).__name__)
        return
    _record_step(db, what, None)


def run_once(db: Session, settings: Settings | None = None) -> None:
    """One rollup + partition-maintenance + retention + dead-letter-alert pass. #586 · each step in `_step`."""
    settings = settings or get_settings()
    _step(db, "usage rollup", lambda: rollup_recent(db))
    if settings.traffic_tracking_enabled:
        _step(db, "traffic partition maintenance",
              lambda: maintain_partitions(db, settings.traffic_retention_days))
    _step(db, "staff audit chain retention purge",
          lambda: purge_admin_actions(db, settings.admin_actions_retention_days))
    # UNCONDITIONAL, unlike maintain_partitions above: a purge you can switch off
    # is the defect this fixes, and the period is published in privacy.html §9.
    _step(db, "login events purge", lambda: purge_login_events(db, settings.login_events_retention_days))
    # Same posture for the two session tables (#362, #363). The user_sessions one
    # measures from the session's death, not its birth — see its docstring.
    _step(db, "dead user sessions purge",
          lambda: purge_dead_user_sessions(db, settings.user_sessions_dead_retention_days))
    _step(db, "staff sessions purge", lambda: purge_staff_sessions(db, settings.staff_sessions_retention_days))
    # #449 · the desktop's handoff tokens, a day past their expiry.
    _step(db, "handoff tokens purge", lambda: purge_handoff_tokens(db, settings.handoff_tokens_retention_days))
    # #361 · the device fingerprint's own lifetime, 12 months from last seen.
    _step(db, "known devices purge", lambda: purge_known_devices(db, settings.known_devices_retention_days))
    # #23 / #24 · soft-deleted workspaces are hard-purged 30 days after deleted_at:
    # rows by census, the org row, the avatar PNGs through the worker's mount.
    _step(db, "deleted workspaces purge", lambda: purge_deleted_workspaces(db, settings.workspaces_purge_days))
    # L54 · Live proof's results after 400 days, and checkpoints outside each workspace's newest two lineages.
    _step(db, "proof checks purge", lambda: purge_proof_checks(db, PROOF_CHECKS_KEEP_DAYS))
    # Lane intern part B (D10) · each internship application 6 calendar months after it came.
    _step(db, "internship applications purge", lambda: purge_internship_applications(db))
    _step(db, "grading dead-letter alert", lambda: alert_on_grading_failures(db, settings, _ALERT_STATE))


def usage_loop(stopping: dict, s: Settings) -> None:
    """Rollup + partition maintenance on an interval, in its OWN thread + session
    (kept off the grading poll so neither can stall the other). Mirrors
    worker._anchor_loop."""
    log.info("Usage rollup ON (interval=%ss retention=%sd)",
             s.usage_rollup_interval, s.traffic_retention_days)
    while not stopping["flag"]:
        db = SessionLocal()
        try:
            run_once(db, s)
        except Exception as exc:               # noqa: BLE001 — a bad pass must not kill the thread
            log.warning("usage loop error: %s", exc)
        finally:
            db.close()
        waited = 0.0
        while waited < s.usage_rollup_interval and not stopping["flag"]:
            time.sleep(min(1.0, s.usage_rollup_interval - waited))
            waited += 1.0
