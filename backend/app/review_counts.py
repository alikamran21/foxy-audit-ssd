"""#428 · the escalations the review-queue cap left off the worklist, counted.

Its own module, not a helper in `routers/reviews.py`, so a hermetic guard
(`tests/test_review_counts_query.py`) can compile the statement: the routers
import FastAPI, and CI's hermetic job does not install it. Only `models` and
SQLAlchemy here, which that job already imports (`judge_routing` does).
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import exists, func, select

from .models import AuditLog, HumanReview


def escalations_not_queued_24h(org_id):
    """The statement behind `GET /v1/reviews`' `escalations_not_queued_24h`.

    Ledger rows of this org INGESTED in the last 24 hours whose stored verdict
    is `human_review` and that have no `human_reviews` row of any age: past
    `worker.REVIEW_QUEUE_DAILY_CAP`, or an insert that failed. One count per
    ledger row, so a regrade (a second `verdict` event) counts once by
    construction.

    ⚠ THE WINDOW IS INGEST TIME, NOT GRADING TIME. A row ingested earlier and
    graded late, after a worker outage, is not in it. The cap itself counts
    `human_reviews` by THEIR `created_at` (filing time), so the two windows can
    disagree across an outage; this count can under-report, never over-report.

    ⚠ AND IT READS `audit_logs`, NEVER `audit_events`, which is the point.
    `audit_events` is indexed on `org_id` alone and gains a `verdict` row per
    graded event, so a count over it read the org's whole history on every
    dashboard load (the review badge calls `GET /v1/reviews`). The `org_id` and
    `created_at` clauses below are what `ix_audit_logs_org_created` (0054)
    bounds; the guard pins both and refuses `audit_events`.
    """
    queued = exists().where(HumanReview.audit_log_id == AuditLog.id,
                            HumanReview.org_id == org_id)
    return (select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.org_id == org_id,
                   AuditLog.created_at >= func.now() - timedelta(hours=24),
                   AuditLog.gemini_verdict["decision"].astext == "human_review",
                   ~queued))
