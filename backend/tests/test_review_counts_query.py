"""#428, iris-b3a rework 1 · the not-queued counter stays on the index that bounds it.

`GET /v1/reviews` answers `escalations_not_queued_24h`, and the dashboard's
review badge calls that route on every page load. The first cut counted
`audit_events`, which is indexed on `org_id` alone and gains a `verdict` row per
graded event, so every dashboard load read the org's whole history. The count
now reads `audit_logs` inside `ix_audit_logs_org_created` (0054): an `org_id =`
and a `created_at >=` on the outer query. This compiles the statement, with no
database, and pins exactly that, so a later tidy-up cannot bring the scan back.

It says nothing about the plan Postgres picks, which needs a database and real
volumes; it holds the query to the shape that index serves.
"""

from __future__ import annotations

import uuid

from sqlalchemy.dialects import postgresql

from app.review_counts import escalations_not_queued_24h


def _sql() -> str:
    compiled = escalations_not_queued_24h(uuid.uuid4()).compile(dialect=postgresql.dialect())
    return " ".join(str(compiled).split())


def test_the_count_never_reads_audit_events():
    assert "audit_events" not in _sql(), _sql()


def test_the_count_reads_audit_logs_by_org():
    assert "FROM audit_logs WHERE audit_logs.org_id = " in _sql(), _sql()


def test_the_count_is_bounded_below_by_ingest_time():
    assert "audit_logs.created_at >= now() - " in _sql(), _sql()
