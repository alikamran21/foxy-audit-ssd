"""#428 (IriusRisk IR-11) · a per-org 24 h cap on NEW review-queue rows.

Every `human_review` verdict files a worklist row, and until #428 nothing bounded
how many one workspace could file. A tenant whose traffic makes the judge
escalate (the Qwen agent's `flag_for_human_review`, IR-11) could bury the
worklist, and a real escalation with it.

The cap bounds the WORKLIST, never the evidence. The escalation is already
durable before the queue is touched: `worker._grade_one` writes it to
`audit_logs.gemini_verdict` and appends the `verdict` AuditEvent, then commits,
and only then files the row. So the 51st escalation in a day keeps its verdict
and its event, gets no queue row, and is counted where a reviewer looks:
`GET /v1/reviews` answers `escalations_not_queued_24h`.

A row the cap refuses is never filed, so it is never announced either: the cap
bounds the "A review is waiting" notices too (asserted below at the queue).

Driven the way tests/integration/test_human_review_queue.py drives a real
escalation: the org is routed to Qwen and `qwen_judge.evaluate` runs for real,
stubbed at the socket.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import threading
import uuid

import pytest
from sqlalchemy import text

from app import org_notifications, qwen_judge
from app import worker as workermod
from app.db import SessionLocal, engine

from tests.integration.judge_helpers import give_judge_key

CAP = 50                      # worker.REVIEW_QUEUE_DAILY_CAP, MAIN's number
REASON = "cap-probe escalation reason"
MARK = "review queue cap"      # the phrase the cap's one log line carries

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _drain_notices() -> None:
    while True:
        try:
            org_notifications._NOTICE_QUEUE.get_nowait()
        except queue.Empty:
            return


@pytest.fixture(autouse=True)
def _no_notices_left_behind():
    """The notice queue is module-level: start empty, and leave nothing for the
    next test to count."""
    _drain_notices()
    yield
    _drain_notices()


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


@pytest.fixture
def escalating_qwen(monkeypatch):
    """Every Qwen call asks for a person."""
    message = {"tool_calls": [{"type": "function", "function": {
        "name": "flag_for_human_review",
        "arguments": json.dumps({"reason": REASON, "risk_score": 55})}}]}
    monkeypatch.setattr(qwen_judge.urllib_request, "urlopen",
                        lambda *_a, **_k: _Response({"choices": [{"message": message}]}))


def _qwen_org(make_org) -> dict:
    org = make_org(access="demo")
    give_judge_key(org["org_id"], provider="qwen", key_mode="own",
                   gemini_key=None, qwen_key="sk-TENANT-OWN-QWEN")
    return org


def _ingest(client, org, n: int) -> None:
    batch = [{"prompt_hash": _h(f"p-{uuid.uuid4()}"), "response_hash": _h(f"r-{uuid.uuid4()}"),
              "token_count": 42, "policy_tag": "chat"} for _ in range(n)]
    assert client.post("/v1/logs/batch", headers=org["auth"], json=batch).status_code == 202


def _grade_all() -> None:
    db = SessionLocal()
    try:
        while rows := workermod._claim_batch(db, 25, 300):
            for row in rows:
                workermod._grade_one(db, row)
    finally:
        db.close()


def _escalate(client, org, n: int) -> None:
    _ingest(client, org, n)
    _grade_all()


def _sql(query: str, **params):
    with engine.begin() as conn:
        return conn.execute(text(query), params)


def _queued(org) -> int:
    return _sql("SELECT count(*) FROM human_reviews WHERE org_id = :o",
                o=org["org_id"]).scalar_one()


def _latest_row(org) -> str:
    return str(_sql("SELECT id FROM audit_logs WHERE org_id = :o ORDER BY seq DESC LIMIT 1",
                    o=org["org_id"]).scalar_one())


def _not_queued(session) -> int:
    response = session.get("/v1/reviews", params={"status": "pending", "limit": 10})
    assert response.status_code == 200, response.text
    return response.json()["escalations_not_queued_24h"]


def _requeue(**where) -> None:
    """What `worker._MARK_RETRY_SQL` does after a failure: back to 'pending'."""
    column, value = next(iter(where.items()))
    _sql(f"UPDATE audit_logs SET grading_status = 'pending' WHERE {column} = :v", v=value)


def _backdate(org, hours: int) -> None:
    """Everything the org did, `hours` earlier: ingested, graded and filed. The
    counter's window is ingest time (`audit_logs`), the cap's is filing time
    (`human_reviews`), so a row that is wholly in the past moves all three."""
    for table in ("audit_logs", "human_reviews", "audit_events"):
        _sql(f"UPDATE {table} SET created_at = created_at - make_interval(hours => :h) "
             "WHERE org_id = :o", h=hours, o=org["org_id"])


def test_two_graders_at_the_boundary_cannot_both_file_past_the_cap(make_org, client, escalating_qwen, monkeypatch):
    """#431 · the cap was counted, not locked, so two graders at the boundary could each count CAP - 1 and each
    file one row. Made certain rather than raced: a session of the test's own takes the org's lock and files one
    row without committing, as a second grader between its count and its commit would. The worker's filing must
    wait for it, count it once it commits, and refuse."""
    monkeypatch.setattr(workermod, "REVIEW_QUEUE_DAILY_CAP", 1)
    org = _qwen_org(make_org)
    _ingest(client, org, 2)
    first, second = [str(r) for r in _sql("SELECT id FROM audit_logs WHERE org_id = :o ORDER BY seq",
                                         o=org["org_id"]).scalars()]
    _sql("UPDATE audit_logs SET grading_status = 'graded' WHERE id = :i", i=first)   # the other grader's row

    other = engine.connect()
    held = other.begin()
    other.execute(workermod._REVIEW_CAP_LOCK_SQL, {"org_id": str(org["org_id"])})
    other.execute(workermod._QUEUE_REVIEW_SQL, {"id": uuid.uuid4(), "org_id": org["org_id"], "audit_log_id": first,
                                                "reason": REASON, "risk_score": 55})
    done = threading.Event()
    worker = threading.Thread(target=lambda: (_grade_all(), done.set()), daemon=True)
    worker.start()
    try:
        assert not done.wait(1.5), "the worker filed without waiting for the other grader's filing"
    finally:
        held.commit()
        other.close()
    worker.join(30)
    assert done.is_set(), "the worker never finished once the other grader committed"
    assert _queued(org) == 1, "two graders at the boundary both filed a row: the cap leaked"
    assert _sql("SELECT grading_status FROM audit_logs WHERE id = :i", i=second).scalar_one() == "graded"


def test_the_51st_escalation_in_a_day_files_no_queue_row_but_keeps_its_verdict(
        make_org, client, escalating_qwen, caplog):
    org = _qwen_org(make_org)
    _escalate(client, org, CAP)
    assert _queued(org) == CAP
    assert org_notifications.queue_depth() == CAP, "each filed row is announced once"
    _drain_notices()

    caplog.set_level(logging.WARNING, logger="foxy.worker")
    _escalate(client, org, 1)
    row = _latest_row(org)

    assert _queued(org) == CAP, "the 51st escalation in 24 h was queued"
    verdict = _sql("SELECT gemini_verdict FROM audit_logs WHERE id = :i", i=row).scalar_one()
    assert verdict["decision"] == "human_review", "the cap touched the verdict"
    events = _sql("SELECT payload FROM audit_events WHERE audit_log_id = :i "
                  "AND event_type = 'verdict'", i=row).scalars().all()
    assert [e["decision"] for e in events] == ["human_review"], "the verdict event is gone"
    assert org_notifications.queue_depth() == 0, "an escalation with no queue row was announced"

    lines = [r for r in caplog.records if r.name == "foxy.worker" and MARK in r.getMessage()]
    assert len(lines) == 1, [r.getMessage() for r in lines]
    assert tuple(str(a) for a in lines[0].args) == (org["org_id"], str(CAP)), (
        "the cap's log line carries the org id and the count, and nothing else")
    assert REASON not in caplog.text, "the escalation's reason reached a log line"


def test_the_counter_reports_the_escalation_that_was_not_queued(
        make_org, client, login, escalating_qwen):
    org = _qwen_org(make_org)
    session = login(org["admin_email"], org["admin_password"])
    _escalate(client, org, CAP)
    assert _not_queued(session) == 0
    _escalate(client, org, 1)
    assert _not_queued(session) == 1
    # the field rides every read of the list, not only the pending filter
    assert session.get("/v1/reviews").json()["escalations_not_queued_24h"] == 1


def test_another_org_is_unaffected(make_org, client, login, escalating_qwen):
    full, other = _qwen_org(make_org), _qwen_org(make_org)
    _escalate(client, full, CAP + 1)
    _escalate(client, other, 1)
    assert (_queued(full), _queued(other)) == (CAP, 1)
    assert _not_queued(login(full["admin_email"], full["admin_password"])) == 1
    assert _not_queued(login(other["admin_email"], other["admin_password"])) == 0


def test_a_row_escalated_25_hours_ago_no_longer_counts(make_org, client, login, escalating_qwen):
    org = _qwen_org(make_org)
    session = login(org["admin_email"], org["admin_password"])
    _escalate(client, org, CAP + 1)
    assert (_queued(org), _not_queued(session)) == (CAP, 1)

    _backdate(org, 25)
    assert _not_queued(session) == 0, "an escalation from yesterday is still counted"
    _escalate(client, org, 1)
    assert _queued(org) == CAP + 1, "yesterday's rows still hold today's queue shut"


def test_a_row_ingested_25_hours_ago_and_escalated_now_is_not_counted(
        make_org, client, login, escalating_qwen):
    """The counter's window is INGEST time (rework 1: it reads `audit_logs` on
    `ix_audit_logs_org_created`, not the org's whole `audit_events` history). A
    row that sat ungraded for a day, a worker outage, and escalated past the cap
    today is refused a queue row and is still NOT counted. The documented
    under-report, pinned so it is a decision and not a surprise."""
    org = _qwen_org(make_org)
    session = login(org["admin_email"], org["admin_password"])
    _escalate(client, org, CAP)
    _ingest(client, org, 1)
    late = _latest_row(org)
    _sql("UPDATE audit_logs SET created_at = created_at - make_interval(hours => 25) "
         "WHERE id = :i", i=late)
    _grade_all()

    verdict = _sql("SELECT gemini_verdict FROM audit_logs WHERE id = :i", i=late).scalar_one()
    assert verdict["decision"] == "human_review", "the late row did not escalate"
    assert _queued(org) == CAP, "the late escalation was queued past the cap"
    assert _not_queued(session) == 0, "a row ingested yesterday was counted"


def test_a_retried_refile_is_neither_counted_twice_nor_blocked_by_the_cap(
        make_org, client, login, escalating_qwen, caplog):
    """The retry path. `_handle_failure` puts a row back to 'pending' and
    `_grade_one` runs again: a second `verdict` event, and a re-file that
    `ON CONFLICT DO NOTHING` absorbs. At the cap that re-file is not a NEW row,
    so it still takes the conflict path, including announcing an escalation
    whose notice was lost. And the counter counts an escalation, not a grade."""
    org = _qwen_org(make_org)
    session = login(org["admin_email"], org["admin_password"])
    _escalate(client, org, CAP)
    _drain_notices()
    _sql("UPDATE human_reviews SET notified_at = NULL WHERE org_id = :o", o=org["org_id"])

    caplog.set_level(logging.WARNING, logger="foxy.worker")
    _requeue(org_id=org["org_id"])
    _grade_all()
    assert _queued(org) == CAP
    assert org_notifications.queue_depth() == CAP, "the cap blocked a re-file's recovery"
    assert not [r for r in caplog.records if MARK in r.getMessage()], "a re-file hit the cap"
    assert _not_queued(session) == 0
    _drain_notices()

    _escalate(client, org, 1)
    refused = _latest_row(org)
    _requeue(id=refused)
    _grade_all()
    assert _sql("SELECT count(*) FROM audit_events WHERE audit_log_id = :i "
                "AND event_type = 'verdict'", i=refused).scalar_one() == 2
    assert _queued(org) == CAP
    assert _not_queued(session) == 1, "a regraded escalation was counted twice"
