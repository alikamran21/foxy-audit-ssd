"""#420 (IriusRisk IR-10) · the grading worker's write-back, and its human-review filing, run inside the per-customer
walls.

The worker connects as the superuser, because its cross-org claim needs to see every org's rows, and a superuser
bypasses even FORCE row-level security. Until #420 its write-back and its review filing set only the
`app.current_org` GUC, so RLS never applied to them: a write made under one org's GUC could reach another org's
rows. Both now go through the API's own `auth._scope_org` (the GUC and `SET LOCAL ROLE foxy_app`). A write-back that
matches no row under its org's scope writes nothing and parks the row (`_refuse_write_back`).

Observed from inside the transaction, at the moment the worker writes. Each test wraps the grading session's
`execute`, so a probe runs on the worker's own connection just before `_MARK_GRADED_SQL` (or the review insert) goes
out. The judge is stubbed at `worker._judge_verdict`; everything after it is the worker's own code.
"""

from __future__ import annotations

import hashlib
import logging

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import worker as workermod
from app.db import SessionLocal, engine
from app.schemas import Verdict

BREACH = Verdict(policy_breach=True, decision="breach", reason="tripped", risk_score=88)
ESCALATE = Verdict(policy_breach=False, decision="human_review", reason="a person should look at this",
                   risk_score=55)
ROLE = text("SELECT current_user, row_security_active(:t)")


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _judge(monkeypatch, verdict: Verdict) -> None:
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: verdict)


def _notices(monkeypatch) -> list:
    """Every notice a grade can send, recorded instead of queued."""
    fired: list = []
    for mod, name in ((workermod.org_notifications, "enqueue_breach_notice"),
                      (workermod.user_notifications, "enqueue_breach_alert"),
                      (workermod.org_notifications, "enqueue_escalation_notice"),
                      (workermod.webhook_delivery, "enqueue_grading")):
        monkeypatch.setattr(mod, name, lambda *a, _n=name, **k: (fired.append(_n), True)[1])
    return fired


def _ingest(client, org, seed: str) -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
            "token_count": 42, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202


def _claim(db) -> list[dict]:
    return [dict(r) for r in workermod._claim_batch(db, 25, 300)]


def _probe(db, statement, probe) -> list:
    """Run `probe(execute)` on the grading session just before it executes `statement`; its answers, in order."""
    real = db.execute
    seen: list = []

    def execute(sql, *args, **kwargs):
        if sql is statement:
            seen.append(probe(real))
        return real(sql, *args, **kwargs)
    db.execute = execute
    return seen


def _row(row_id) -> dict:
    with engine.begin() as conn:
        return dict(conn.execute(text("SELECT org_id, grading_status, gemini_verdict FROM audit_logs WHERE id = :i"),
                                 {"i": str(row_id)}).mappings().one())


def _events(row_id) -> int:
    with engine.begin() as conn:
        return conn.execute(text("SELECT count(*) FROM audit_events WHERE audit_log_id = :i"),
                            {"i": str(row_id)}).scalar_one()


def _refused(real, db, statement: str, **params) -> bool:
    """Try `statement` inside a savepoint on the worker's own connection: True when row-level security refuses it.
    Any other error is raised, so a statement that is merely wrong cannot pass for a refusal."""
    try:
        with db.begin_nested():
            real(text(statement), params)
    except DBAPIError as exc:
        if "row-level security" not in str(exc.orig):
            raise
        return True
    return False


# ── the role really switches ──────────────────────────────────────────────────────────────────────────────

def test_the_write_back_runs_as_foxy_app_under_rls_and_the_grade_still_lands(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _judge(monkeypatch, BREACH)
    fired = _notices(monkeypatch)
    _ingest(client, org, "a")
    db = SessionLocal()
    try:
        seen = _probe(db, workermod._MARK_GRADED_SQL,
                      lambda ex: tuple(ex(ROLE, {"t": "audit_logs"}).one()))
        (row,) = _claim(db)
        workermod._grade_one(db, row)
    finally:
        db.close()
    assert seen == [("foxy_app", True)], f"the write-back ran as {seen}: RLS did not apply to it"
    stored = _row(row["id"])
    assert stored["grading_status"] == "graded" and stored["gemini_verdict"]["decision"] == "breach", stored
    assert _events(row["id"]) == 1
    assert {"enqueue_breach_notice", "enqueue_breach_alert", "enqueue_grading"} <= set(fired), fired


def test_the_review_filing_runs_as_foxy_app_under_rls(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _judge(monkeypatch, ESCALATE)
    _notices(monkeypatch)
    _ingest(client, org, "a")
    db = SessionLocal()
    try:
        seen = _probe(db, workermod._QUEUE_REVIEW_SQL,
                      lambda ex: tuple(ex(ROLE, {"t": "human_reviews"}).one()))
        (row,) = _claim(db)
        workermod._grade_one(db, row)
    finally:
        db.close()
    assert seen == [("foxy_app", True)], f"the review filing ran as {seen}: RLS did not apply to it"
    with engine.begin() as conn:
        assert conn.execute(text("SELECT count(*) FROM human_reviews WHERE audit_log_id = :i"),
                            {"i": str(row["id"])}).scalar_one() == 1


# ── another org's rows are out of reach ───────────────────────────────────────────────────────────────────

def test_inside_the_write_back_another_orgs_ledger_is_out_of_reach(make_org, client, monkeypatch):
    """The attack, from inside org A's write-back: org B's ledger row cannot be changed, and an event cannot be
    written for org B. At the base the superuser did both."""
    a, b = make_org(access="demo"), make_org(access="demo")
    _judge(monkeypatch, BREACH)
    _notices(monkeypatch)
    _ingest(client, b, "b")
    db = SessionLocal()
    try:
        (b_row,) = _claim(db)
    finally:
        db.close()
    _ingest(client, a, "a")
    db = SessionLocal()
    try:
        def attack(ex):
            changed = ex(text("UPDATE audit_logs SET graded_at = now() WHERE id = :b"), {"b": str(b_row["id"])})
            forged = _refused(ex, db, "INSERT INTO audit_events (id, org_id, audit_log_id, event_type, payload, "
                                      "event_hash) VALUES (gen_random_uuid(), :o, :l, 'verdict', '{}'::jsonb, 'x')",
                              o=str(b["org_id"]), l=str(b_row["id"]))
            return changed.rowcount, forged
        seen = _probe(db, workermod._MARK_GRADED_SQL, attack)
        (a_row,) = _claim(db)
        workermod._grade_one(db, a_row)
    finally:
        db.close()
    assert seen == [(0, True)], (
        f"inside org A's write-back: org B's row updated {seen[0][0]} time(s), an event for org B "
        f"{'refused' if seen[0][1] else 'WRITTEN'}")
    assert _row(b_row["id"])["gemini_verdict"] is None and _events(b_row["id"]) == 0
    assert _row(a_row["id"])["grading_status"] == "graded", "org A's own grade did not land"


def test_inside_the_review_filing_another_orgs_reviews_are_out_of_reach(make_org, client, monkeypatch):
    a, b = make_org(access="demo"), make_org(access="demo")
    _judge(monkeypatch, ESCALATE)
    _notices(monkeypatch)
    _ingest(client, b, "b1")
    db = SessionLocal()
    try:
        (b1,) = _claim(db)
        workermod._grade_one(db, b1)                         # org B's own review is filed
    finally:
        db.close()
    _ingest(client, b, "b2")
    _ingest(client, a, "a")
    db = SessionLocal()
    try:
        def attack(ex):
            changed = ex(text("UPDATE human_reviews SET risk_score = 1 WHERE org_id = :b"), {"b": str(b["org_id"])})
            forged = _refused(ex, db, "INSERT INTO human_reviews (id, org_id, audit_log_id, status, reason, "
                                      "risk_score) VALUES (gen_random_uuid(), :o, :l, 'pending', 'forged', 1)",
                              o=str(b["org_id"]), l=str(b2["id"]))
            return changed.rowcount, forged
        seen = _probe(db, workermod._QUEUE_REVIEW_SQL, attack)
        claimed = {str(r["org_id"]): r for r in _claim(db)}
        b2 = claimed[str(b["org_id"])]
        workermod._grade_one(db, claimed[str(a["org_id"])])
    finally:
        db.close()
    assert seen == [(0, True)], (
        f"inside org A's review filing: org B's review updated {seen[0][0]} time(s), a review for org B "
        f"{'refused' if seen[0][1] else 'WRITTEN'}")
    with engine.begin() as conn:
        assert conn.execute(text("SELECT risk_score FROM human_reviews WHERE org_id = :b"),
                            {"b": str(b["org_id"])}).scalars().all() == [55]


# ── a mismatched org_id on a claimed row ──────────────────────────────────────────────────────────────────

def test_a_claimed_row_under_another_orgs_id_writes_nothing_and_is_parked(make_org, client, monkeypatch, caplog):
    """Zero rows under the scope is an error: no verdict anywhere, no event, no notice, and the refusal is
    recorded. At the base the superuser wrote org A's row under org B's GUC, with an event filed to org B."""
    a, b = make_org(access="demo"), make_org(access="demo")
    _judge(monkeypatch, BREACH)
    fired = _notices(monkeypatch)
    _ingest(client, a, "a")
    db = SessionLocal()
    try:
        (row,) = _claim(db)
        mismatched = dict(row, org_id=b["org_id"])
        with caplog.at_level(logging.ERROR, logger="foxy.worker"):
            workermod._grade_one(db, mismatched)
    finally:
        db.close()
    stored = _row(row["id"])
    assert stored["gemini_verdict"] is None, "a verdict landed on a row the claimed org does not own"
    assert _events(row["id"]) == 0, "an event was written for it"
    assert fired == [], f"notices went out for it: {fired}"
    assert stored["grading_status"] == "failed", "the row was not parked where operators look"
    assert any("REFUSED" in r.getMessage() and str(row["id"]) in r.getMessage() for r in caplog.records), \
        "the refusal was not recorded"


def test_a_park_that_cannot_be_written_reaches_the_failure_handler(make_org, client, monkeypatch):
    """If the park itself fails, the refusal is raised, so the poller's `_handle_failure` (and its attempt cap)
    takes the row, rather than it being left claimed and silently re-graded."""
    a, b = make_org(access="demo"), make_org(access="demo")
    _judge(monkeypatch, BREACH)
    fired = _notices(monkeypatch)
    _ingest(client, a, "a")
    monkeypatch.setattr(workermod, "_MARK_FAILED_SQL", text("UPDATE no_such_table SET x = 1"))
    db = SessionLocal()
    try:
        (row,) = _claim(db)
        with pytest.raises(Exception):
            workermod._grade_one(db, dict(row, org_id=b["org_id"]))
        db.rollback()
    finally:
        db.close()
    assert _row(row["id"])["gemini_verdict"] is None and _events(row["id"]) == 0 and fired == []
