"""#454 · no transaction stays open across the judge call, and the write-back lands only on the claim it holds.

At a119db6a `_grade_one` read the org's policy and history, then called the judge with that read transaction still
open: the worker's connection sat `idle in transaction` for the whole network call (iris-b9 S3: its last query
`_org_history`'s aggregate), holding back VACUUM, and any `idle_in_transaction_session_timeout` would have killed
grades mid-flight. Inside `_judge_verdict` the routing read (and the BYOK decrypt) came first, but the prior-review
lookup for an agentic judge ran BETWEEN two provider calls.

Now `_judge_inputs` reads everything the judge needs, the read transaction ends, and only then is any provider
called; the write-back begins its own. And the write-back's UPDATE re-checks the claim (`grading_status =
'in_progress'` and the attempt the claim counted): a row reclaimed, graded or parked meanwhile is left to whoever
holds it, with nothing written and nothing parked (`worker._claim_lost`).

Observed from another connection, in `pg_stat_activity`, at the moment the stub stands where the network call is.
"""

from __future__ import annotations

import hashlib

from sqlalchemy import text

from app import gemini, judge_routing, qwen_judge
from app import worker as workermod
from app.db import SessionLocal, engine
from app.schemas import Verdict

CLEAN = Verdict(policy_breach=False, decision="clean", reason="ok", risk_score=1)
BREACH = Verdict(policy_breach=True, decision="breach", reason="tripped", risk_score=90)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ingest(client, org, seed: str) -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"), "token_count": 42, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202


def _quiet(monkeypatch) -> list:
    fired: list = []
    for mod, name in ((workermod.org_notifications, "enqueue_breach_notice"),
                      (workermod.user_notifications, "enqueue_breach_alert"),
                      (workermod.org_notifications, "enqueue_escalation_notice"),
                      (workermod.webhook_delivery, "enqueue_grading")):
        monkeypatch.setattr(mod, name, lambda *a, _n=name, **k: (fired.append(_n), True)[1])
    return fired


def _idle_in_transaction() -> list:
    """Every connection to this database, other than the asking one, idle inside an open transaction."""
    with engine.connect() as other:
        return [tuple(r) for r in other.execute(text(
            "SELECT pid, left(query, 60) FROM pg_stat_activity WHERE datname = current_database() "
            "AND state = 'idle in transaction' AND pid <> pg_backend_pid()"))]


def _grade_all() -> None:
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 25, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def _row():
    with engine.begin() as conn:
        return conn.execute(text("SELECT id, grading_status, grading_attempts, gemini_verdict FROM audit_logs")).one()


def _events() -> int:
    with engine.begin() as conn:
        return conn.execute(text("SELECT count(*) FROM audit_events WHERE event_type = 'verdict'")).scalar_one()


def test_the_judge_is_called_with_no_transaction_open(client, make_org, monkeypatch):
    _ingest(client, make_org(access="demo"), "a")
    _quiet(monkeypatch)
    seen: list = []
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: (seen.append(_idle_in_transaction()), CLEAN)[1])
    _grade_all()
    assert seen == [[]], f"the worker's connection was idle in a transaction during the judge call: {seen}"
    assert _row()[1] == "graded"


def test_no_provider_call_runs_inside_a_transaction_and_the_lookup_comes_first(client, make_org, monkeypatch):
    """Inside `_judge_verdict` too: two providers routed (gemini and the agentic qwen), each stubbed at its own
    `evaluate`. The routing read and the prior-review lookup both happen before the first provider call."""
    _ingest(client, make_org(access="demo"), "b")
    _quiet(monkeypatch)
    order: list = []
    routing = judge_routing.JudgeRouting(provider="gemini+qwen", key_mode="own", gemini_key="k-gemini",
                                         qwen_key="k-qwen", gemini_model="gemini-2.5-flash", qwen_model="qwen-plus")
    monkeypatch.setattr(judge_routing, "resolve_judge_routing", lambda db, org_id: (order.append("routing"), routing)[1])
    real_prior = workermod._prior_reviews
    monkeypatch.setattr(workermod, "_prior_reviews",
                        lambda *a, **k: (order.append("prior-reviews"), real_prior(*a, **k))[1])

    def provider(name):
        def evaluate(*a, **k):
            order.append(name)
            assert _idle_in_transaction() == [], f"{name} was called inside an open transaction"
            return CLEAN
        return evaluate

    monkeypatch.setattr(gemini, "evaluate", provider("gemini"))
    monkeypatch.setattr(qwen_judge, "evaluate", provider("qwen"))
    _grade_all()
    assert order == ["routing", "prior-reviews", "gemini", "qwen"], order
    assert _row()[1] == "graded"


def test_a_write_back_leaves_a_row_reclaimed_meanwhile_to_its_new_claim(client, make_org, monkeypatch):
    """Another pass reclaims the row (stuck past `grading_stuck_seconds`) while the judge is out: this pass's
    verdict does not land, no event is written, nothing is announced, and the row is not parked."""
    _ingest(client, make_org(access="demo"), "c")
    fired = _quiet(monkeypatch)

    def judge(*a, **k):
        with engine.begin() as other:
            other.execute(text("UPDATE audit_logs SET grading_attempts = grading_attempts + 1, "
                               "grading_started_at = now()"))
        return BREACH

    monkeypatch.setattr(workermod, "_judge_verdict", judge)
    _grade_all()
    _, status, attempts, verdict = _row()
    assert (status, attempts, verdict) == ("in_progress", 2, None), (status, attempts, verdict)
    assert _events() == 0 and fired == [], fired


def test_a_write_back_leaves_a_row_graded_meanwhile_as_it_was(client, make_org, monkeypatch):
    _ingest(client, make_org(access="demo"), "d")
    fired = _quiet(monkeypatch)
    theirs = '{"decision": "clean", "reason": "graded by the other pass", "policy_breach": false, "risk_score": 2}'

    def judge(*a, **k):
        with engine.begin() as other:
            other.execute(text("UPDATE audit_logs SET grading_status = 'graded', graded_at = now(), "
                               "gemini_verdict = CAST(:v AS jsonb)"), {"v": theirs})
        return BREACH

    monkeypatch.setattr(workermod, "_judge_verdict", judge)
    _grade_all()
    _, status, _, verdict = _row()
    assert status == "graded" and verdict["reason"] == "graded by the other pass", verdict
    assert _events() == 0 and fired == [], fired
