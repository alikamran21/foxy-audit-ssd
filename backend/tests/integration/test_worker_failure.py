"""Worker retry / dead-letter transitions (Phase 5 · 5H).

_handle_failure returns a row to 'pending' (retry) until grading_attempts reaches
grading_max_attempts, after which it parks the row in 'failed' — the dead-letter
that 5E.1 alerts on. The happy path (_grade_one → 'graded') is covered elsewhere.

#472 item 1 · both land only on the claim the failing pass holds: still
'in_progress', at the attempt it claimed, as the write-back does (#454). A pass
that lost its claim (the row reclaimed or graded meanwhile) and then errored
writes nothing.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.db import SessionLocal, engine


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ingest(client, org) -> None:
    assert client.post("/v1/logs/batch", json=[{
        "prompt_hash": _h("p"), "response_hash": _h("r"),
        "token_count": 10, "policy_tag": "chat"}], headers=org["auth"]).status_code == 202


def _row() -> tuple:
    with engine.begin() as conn:
        return tuple(conn.execute(text("SELECT grading_status, grading_attempts FROM audit_logs")).one())


def test_handle_failure_retries_then_dead_letters(make_org, client):
    from app import worker
    _ingest(client, make_org(access="demo"))

    db = SessionLocal()
    try:
        (row,) = worker._claim_batch(db, 10, 300)      # marks the row in_progress, attempt 1

        # attempts below max → retry (back to pending for another claim)
        worker._handle_failure(db, row, max_attempts=5, exc=Exception("gemini down"))
        assert _row() == ("pending", 1)

        # claimed again until its fifth attempt: at max → dead-letter
        db.execute(text("UPDATE audit_logs SET grading_attempts = 4"))
        db.commit()
        (row,) = worker._claim_batch(db, 10, 300)
        assert row["grading_attempts"] == 5
        worker._handle_failure(db, row, max_attempts=5, exc=Exception("gemini down"))
        assert _row() == ("failed", 5)
    finally:
        db.close()


#: What another pass did to the row while this pass's grade was out, and what that leaves in the row.
_MEANWHILE = {
    "reclaimed": ("UPDATE audit_logs SET grading_attempts = grading_attempts + 1, grading_started_at = now()",
                  ("in_progress", 2)),
    "graded": ("UPDATE audit_logs SET grading_status = 'graded', graded_at = now()",
               ("graded", 1)),
}


@pytest.mark.parametrize("meanwhile", sorted(_MEANWHILE))
@pytest.mark.parametrize("max_attempts", [5, 1], ids=["retry", "park"])
def test_a_pass_that_lost_its_claim_and_then_failed_leaves_the_row_as_the_other_pass_left_it(
        make_org, client, monkeypatch, meanwhile, max_attempts):
    """#472 item 1 · this pass claimed attempt 1. While its grade was out, another pass reclaimed the row (stuck
    past `grading_stuck_seconds`) or graded it, and then this pass's grade raised. By `id` alone, its retry sent
    the row back to 'pending' and its park marked it 'failed': under the other pass's claim, or over its grade.
    Driven through `_grading_pass`, the one place that calls `_handle_failure`."""
    from app import worker
    _ingest(client, make_org(access="demo"))
    sql, left = _MEANWHILE[meanwhile]

    def grade(db, row):
        with engine.begin() as other:
            other.execute(text(sql))
        raise RuntimeError("the judge timed out")

    monkeypatch.setattr(worker, "_grade_one", grade)
    s = SimpleNamespace(grading_batch_size=10, grading_stuck_seconds=300, grading_max_attempts=max_attempts)
    db = SessionLocal()
    try:
        assert len(worker._grading_pass(db, s, worker.CircuitBreaker(3, 60))) == 1
    finally:
        db.close()
    assert _row() == left
