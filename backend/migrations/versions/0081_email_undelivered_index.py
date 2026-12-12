"""Partial indexes for the admin console's per-day count of e-mails that did not go (#406)

`routers/admin_health.py` counts, per UTC day, the new-device security e-mails
that never reached anybody — on `notifications` for customers and on
`staff_notifications` for staff. The admin console POLLS that page, so the
cost repeats for as long as anyone has it open.

Two things were wrong with the shape, and both are fixed together because
neither alone is enough (measured, below):

  1. Nothing indexed `target_type`. The only indexes on `notifications` are
     `(org_id)`, `(created_at)` and 0079/0080's two partials on
     `target_type = 'email_pending'` — and a partial index serves only a query
     that IMPLIES its predicate, so a count of the markers that FAILED could
     use none of them. `staff_notifications` had no partial at all.
  2. The day filter cast every row: `CAST(timezone('UTC', created_at) AS date)
     >= <day>`. An expression over the column is not sargable, so even with an
     index the date could only ever be a recheck Filter, never an Index Cond.
     The predicate is now a half-open range on `created_at` itself, which is
     exactly equivalent — `created_at` is `timestamptz` and the day expression
     is UTC-based, so `utc_day(created_at) >= D` iff `created_at >= D 00:00Z`.

Partial on the two states that "did not go", not on one: `email_failed` is
retryable and `email_undeliverable` (#405) is terminal, the card reads both,
and one index whose predicate is the IN-list serves either query, because each
single-state filter implies the list. A marker leaves the index the moment it
is sent or re-staged, and every other notification row costs nothing: on the
400,000-row fixture below the index is 48 kB against a 64 MB table.

MEASURED, 2026-09-23, PostgreSQL 17 on :5433 — `notifications` 400,000 rows
(79,867 `new_device` markers of which 80 failed and 53 terminal),
`staff_notifications` 40,000, EXPLAIN (ANALYZE, BUFFERS), third run of each:

    BEFORE  the count, cast filter, no index     Parallel Seq Scan
                                                 8,246 buffers · 49.3 ms
            the same query with the RANGE only   Parallel Seq Scan
            (no index)                           8,246 buffers · 54.1 ms
            the resend's per-day probe, cast     Parallel Seq Scan
                                                 8,164 buffers · 44.9 ms

    AFTER   the cast filter WITH the index       Index Scan, Index Cond on
            (index alone, rewrite not applied)   `kind` only, date as a Filter
                                                 135 buffers · 0.171 ms
            the range filter WITH the index      Index Scan, Index Cond on
                                                 `kind` AND `created_at`
                                                 6 buffers · 0.027 ms
            the resend's per-day probe, range    Index Scan, both bounds in the
                                                 Index Cond
                                                 2 buffers · 0.015 ms

Read honestly: the INDEX is what ends the sequential scan, and the planner
chooses it either way — the partial predicate alone makes it small enough that
scanning it beats the table. The RANGE REWRITE is what moves the date out of
the recheck Filter and into the Index Cond, 135 buffers to 6. The rewrite alone
buys nothing at all (54 ms, still a seq scan), which is why this migration and
that rewrite ship together.

RLS postures are untouched: `notifications` keeps org_isolation,
`staff_notifications` is platform-only.

⚠ #407 · THIS INDEX IS BUILT CONCURRENTLY, AND THE BODY BELOW WAS EDITED
AFTER THIS REVISION SHIPPED. The original `op.create_index` took a SHARE lock
on `notifications` for the build, which blocks every INSERT — and
`stage_new_device_alert` inserts on the INLINE SIGN-IN PATH, so the deploy did
not slow sign-ins down, it hung them.

Editing a shipped revision rather than adding one that rebuilds, deliberately,
and the reasoning is the same for 0079, 0080 and 0081:

  · CONCURRENTLY changes HOW an index is built, never WHAT exists afterwards.
    Measured on Postgres 18: `pg_get_indexdef` for the two forms of this
    index is character-for-character identical. So no database can end up
    with a different schema depending on which version of this file it ran.
  · A database that has already applied this revision does not re-run it, so
    the edit is invisible there — and it is also unnecessary, because the
    index is already built.
  · The database where it MATTERS is the one that has NOT applied it yet, and
    a new revision that dropped and rebuilt would not help that one at all:
    the blocking build in this file would still happen first, and the rebuild
    would only add two more table scans afterwards.

See `migrations/concurrent_index.py` for the two constraints CONCURRENTLY
brings — it cannot run in a transaction, and an interrupted build leaves an
INVALID index that a plain re-run cannot replace — and how both are handled.
"""

from __future__ import annotations

from migrations.concurrent_index import (create_index_concurrently,
                                         drop_index_concurrently)

revision = "0081"
down_revision = "0080"
branch_labels = None
depends_on = None

#: `email_failed` is retryable, `email_undeliverable` is terminal (#405). Both
#: are "the e-mail did not go", both are on the card, and a query filtering on
#: either one alone still implies this predicate.
_WHERE = "target_type IN ('email_failed', 'email_undeliverable')"

_CUSTOMER = "ix_notifications_email_undelivered"
_STAFF = "ix_staff_notifications_email_undelivered"


def upgrade() -> None:
    create_index_concurrently(
        _CUSTOMER, "notifications", '"kind", "created_at"', _WHERE)
    create_index_concurrently(
        _STAFF, "staff_notifications", '"kind", "created_at"', _WHERE)


def downgrade() -> None:
    drop_index_concurrently(_STAFF)
    drop_index_concurrently(_CUSTOMER)
