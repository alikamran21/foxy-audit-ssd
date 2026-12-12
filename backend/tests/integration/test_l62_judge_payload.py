"""L62 · check 12, `judge_payload` (f5-live-proof.md, section 8.2, 1 and Amendment 10, 1 to 3).

The worker counts every grading it hands to an AI judge, per workspace and UTC day (`judge_payload_daily`), at its one
boundary: after `judge.content_blind_meta` and before any provider, in its own committed transaction, so no
transaction is open across the call (#454). A handing that holds a field outside the allowed lists is counted with
the record's seq. An enforcement row is counted as never sent. A count that cannot be written hands nothing: the row
goes back to pending through the failed-grading path, and the log names the error's type only.

Check 12 reads the last 7 UTC days of counts: `fail` on any unlisted handing, `not_configured` while a grading by a
judge in the period predates the count, `not_run` with nothing handed, else `pass`. Rows are labels and counts only.

Rework 2 (Amendment 12, 2): a grading the rules engine made because no judge could be called (its stored reason one of
`proof.NO_CALL_REASONS`) was handed to no judge, so it is not a judge's grading from before the count. A grading made
after a call that failed (its reason the error's type) was handed, and still counts.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import gemini
from app import worker as workermod
from app.config import get_settings
from app.db import SessionLocal, engine
from app.schemas import Verdict
from tests.integration.l54_helpers import seed_chain

CLEAN = Verdict(policy_breach=False, decision="clean", reason="ok", risk_score=1)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _ingest(client, org, seed: str) -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"), "token_count": 42, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202


def _quiet(monkeypatch) -> None:
    """Notices off, and the workspace routed to Gemini on a stored key, as the boundary tests route it."""
    from app import judge_routing
    routing = judge_routing.JudgeRouting(provider="gemini", key_mode="own", gemini_key="k-gemini",
                                         gemini_model="gemini-2.5-flash")
    monkeypatch.setattr(judge_routing, "resolve_judge_routing", lambda db, org_id: routing)
    for mod, name in ((workermod.org_notifications, "enqueue_breach_notice"),
                      (workermod.user_notifications, "enqueue_breach_alert"),
                      (workermod.org_notifications, "enqueue_escalation_notice"),
                      (workermod.webhook_delivery, "enqueue_grading")):
        monkeypatch.setattr(mod, name, lambda *a, **k: True)


def _pass() -> None:
    """One grading pass as `_grading_pass` runs it: each claimed row graded, a raise sent to `_handle_failure`."""
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 25, 300):
            try:
                workermod._grade_one(db, row)
            except Exception as exc:     # noqa: BLE001
                workermod._handle_failure(db, row, 5, exc)
    finally:
        db.close()


def _counts(org_id) -> dict:
    with engine.connect() as conn:
        row = conn.execute(text("SELECT coalesce(sum(handed), 0), coalesce(sum(unlisted), 0), max(newest_unlisted_seq), "
                                "coalesce(sum(never_sent), 0) FROM judge_payload_daily WHERE org_id = :o"),
                           {"o": str(org_id)}).one()
    return {"handed": int(row[0]), "unlisted": int(row[1]), "newest_unlisted_seq": row[2], "never_sent": int(row[3])}


def _idle_in_transaction() -> list:
    with engine.connect() as other:
        return [tuple(r) for r in other.execute(text(
            "SELECT pid, left(query, 60) FROM pg_stat_activity WHERE datname = current_database() "
            "AND state = 'idle in transaction' AND pid <> pg_backend_pid()"))]


def _marker():
    with engine.connect() as conn:
        return conn.execute(text("SELECT value FROM platform_config WHERE key = :k"),
                            {"k": workermod.JUDGE_COUNT_BEGAN_MARKER}).scalar()


# ── the count at the boundary ────────────────────────────────────────────────────────────────────────────────────

def test_a_handing_is_counted_and_committed_before_the_judge_is_called(client, make_org, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, "a")
    _quiet(monkeypatch)
    seen = []

    def evaluate(*a, **k):
        seen.append((_counts(org["org_id"])["handed"], _idle_in_transaction()))
        return CLEAN

    monkeypatch.setattr(gemini, "evaluate", evaluate)
    _pass()
    assert seen == [(1, [])], f"the count was not committed before the call, or a transaction was open: {seen}"
    assert _counts(org["org_id"]) == {"handed": 1, "unlisted": 0, "newest_unlisted_seq": None, "never_sent": 0}
    assert isinstance(_marker(), str) and _marker().endswith("Z")


def test_a_row_graded_twice_is_two_handings(client, make_org, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, "b")
    _quiet(monkeypatch)
    calls = []

    def evaluate(*a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("provider timed out")
        return CLEAN

    monkeypatch.setattr(gemini, "evaluate", evaluate)
    _pass()
    _pass()
    assert len(calls) == 2 and _counts(org["org_id"])["handed"] == 2


def test_a_field_outside_the_lists_is_counted_with_the_records_seq(client, make_org, monkeypatch):
    """A history that grew a field nobody listed: the handing is counted as unlisted, with the record's seq."""
    org = make_org(access="demo")
    _ingest(client, org, "c")
    _ingest(client, org, "d")
    _quiet(monkeypatch)
    real = workermod._org_history
    monkeypatch.setattr(workermod, "_org_history", lambda db, oid: dict(real(db, oid), recent_topics=3))
    monkeypatch.setattr(gemini, "evaluate", lambda *a, **k: CLEAN)
    _pass()
    assert _counts(org["org_id"]) == {"handed": 2, "unlisted": 2, "newest_unlisted_seq": 2, "never_sent": 0}


def test_an_enforcement_row_is_never_sent_and_counted_so(make_org, monkeypatch):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 1, event_type=lambda s: "blocked", grading_status="pending",
               meta=lambda s: {"decision": "blocked", "policy_rules": ["pii.email"]})
    _quiet(monkeypatch)
    called = []
    monkeypatch.setattr(gemini, "evaluate", lambda *a, **k: called.append(1) or CLEAN)
    _pass()
    assert called == []
    assert _counts(org["org_id"]) == {"handed": 0, "unlisted": 0, "newest_unlisted_seq": None, "never_sent": 1}


def test_a_count_that_cannot_be_written_hands_nothing_and_logs_the_type_only(client, make_org, monkeypatch, caplog):
    org = make_org(access="demo")
    _ingest(client, org, "e")
    _quiet(monkeypatch)
    called = []
    monkeypatch.setattr(gemini, "evaluate", lambda *a, **k: called.append(1) or CLEAN)
    monkeypatch.setattr(workermod, "_COUNT_HANDED_SQL", text("SELECT 1 / 0 WHERE CAST(:o AS uuid) IS NOT NULL "
                                                             "AND CAST(:u AS int) >= 0 AND :seq IS NULL"))
    with caplog.at_level(logging.WARNING):
        _pass()
    assert called == [], "a provider was called although the count was not written"
    with engine.connect() as conn:
        status = conn.execute(text("SELECT grading_status FROM audit_logs WHERE org_id = :o"),
                              {"o": org["org_id"]}).scalar_one()
    assert status == "pending"
    assert "the judge payload count was not written (" in caplog.text
    assert "division" not in caplog.text.lower() and "SELECT" not in caplog.text, caplog.text
    assert _counts(org["org_id"])["handed"] == 0


def test_no_count_when_no_chosen_judge_can_be_called(client, make_org, monkeypatch):
    """Own keys, none stored: the judge is skipped (`can_call` is False), so nothing is handed or counted."""
    from app import judge_routing
    org = make_org(access="demo")
    _ingest(client, org, "f")
    _quiet(monkeypatch)
    routing = judge_routing.JudgeRouting(provider="gemini", key_mode="own")
    monkeypatch.setattr(judge_routing, "resolve_judge_routing", lambda db, org_id: routing)
    _pass()
    assert _counts(org["org_id"])["handed"] == 0


def test_history_keys_are_what_org_history_hands(make_org):
    org = make_org(access="demo")
    db = SessionLocal()
    try:
        assert tuple(workermod._org_history(db, org["org_id"])) == workermod.HISTORY_KEYS
    finally:
        db.close()


# ── check 12 ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _run(org_id, now=None):
    from app import proof
    db = SessionLocal()
    try:
        out = proof.check_judge_payload(db, uuid.UUID(str(org_id)), get_settings(), now or _now())
        db.commit()
        return out
    finally:
        db.close()


def _count_row(org_id, day, **counts):
    cols = {"handed": 0, "unlisted": 0, "newest_unlisted_seq": None, "never_sent": 0} | counts
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO judge_payload_daily (org_id, day, handed, unlisted, newest_unlisted_seq, "
                          "never_sent) VALUES (:o, :d, :handed, :unlisted, :newest_unlisted_seq, :never_sent)"),
                     {"o": str(org_id), "d": day, **cols})


def _began(at):
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb)) "
                          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"),
                     {"k": workermod.JUDGE_COUNT_BEGAN_MARKER, "v": json.dumps(at.strftime("%Y-%m-%dT%H:%M:%SZ"))})


def _graded(org_id, at, *, event_type="interaction", verdict=None):
    seed_chain(org_id, 1, event_type=lambda s: event_type, created_at=at - timedelta(minutes=1))
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET graded_at = :t, gemini_verdict = CAST(:v AS jsonb) WHERE org_id = :o"),
                     {"t": at, "o": str(org_id), "v": json.dumps(verdict) if verdict is not None else None})


def test_check_fails_on_an_unlisted_handing_with_the_count_and_the_seq(make_org):
    org = make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=30))
    _count_row(org["org_id"], (now - timedelta(days=2)).date(), handed=5, unlisted=2, newest_unlisted_seq=41)
    _count_row(org["org_id"], (now - timedelta(days=20)).date(), handed=9, unlisted=9, newest_unlisted_seq=7)
    out = _run(org["org_id"], now)
    assert out.result == "fail", out
    assert (out.evidence["handed"], out.evidence["unlisted"], out.evidence["newest_unlisted_seq"]) == (5, 2, 41)
    assert out.evidence["unit"] == "handing" and out.evidence["window_days"] == 7
    assert out.evidence["lists"] == ["judge.content_blind_meta safe_keys", "judge.SAFE_EVENT_METADATA",
                                     "worker.HISTORY_KEYS", "policy_snapshot.JUDGE_POLICY_KEYS"]


def test_check_is_not_configured_while_a_judge_grading_predates_the_count(make_org):
    org = make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=1))
    _graded(org["org_id"], now - timedelta(days=2))
    _count_row(org["org_id"], now.date(), handed=3)
    out = _run(org["org_id"], now)
    assert out.result == "not_configured" and out.evidence["graded_before_count"] == 1, out


def test_check_ignores_enforcement_gradings_before_the_count(make_org):
    org = make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=1))
    _graded(org["org_id"], now - timedelta(days=2), event_type="blocked")
    _count_row(org["org_id"], now.date(), handed=3)
    assert _run(org["org_id"], now).result == "pass"


def test_check_is_not_run_when_nothing_was_handed(make_org):
    org = make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=30))
    _count_row(org["org_id"], now.date(), never_sent=4)
    out = _run(org["org_id"], now)
    assert out.result == "not_run" and out.evidence["never_sent"] == 4, out


def test_check_passes_when_every_handing_held_only_listed_fields(make_org):
    org = make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=30))
    _graded(org["org_id"], now - timedelta(days=2))
    _count_row(org["org_id"], (now - timedelta(days=2)).date(), handed=3)
    out = _run(org["org_id"], now)
    assert out.result == "pass" and out.evidence["handed"] == 3 and out.evidence["unlisted"] == 0, out


@pytest.mark.parametrize("other_first", [True, False])
def test_check_reads_only_its_own_workspace(make_org, other_first):
    a, b = make_org(access="demo"), make_org(access="demo")
    now = _now()
    _began(now - timedelta(days=30))
    _count_row((b if other_first else a)["org_id"], now.date(), handed=1, unlisted=1, newest_unlisted_seq=3)
    out = _run((a if other_first else b)["org_id"], now)
    assert out.result == "not_run", out


def test_check_12_reads_seven_utc_days_today_included(make_org):
    """Rework 1, 7: at 00:30 UTC the window is the six days before and today. The day 7 days back is outside it, for
    the counts and for a grading by a judge from before the count began."""
    org = make_org(access="demo")
    today = _now().date()
    now = datetime(today.year, today.month, today.day, 0, 30, tzinfo=timezone.utc)
    first = today - timedelta(days=6)
    _began(now - timedelta(hours=1))
    _graded(org["org_id"], datetime(first.year, first.month, first.day, tzinfo=timezone.utc) - timedelta(hours=12))
    _count_row(org["org_id"], today - timedelta(days=7), handed=9, unlisted=9, newest_unlisted_seq=7)
    _count_row(org["org_id"], first, handed=2)
    out = _run(org["org_id"], now)
    assert out.result == "pass" and out.evidence["handed"] == 2 and out.evidence["graded_before_count"] == 0, out
    assert out.period_start == datetime(first.year, first.month, first.day, tzinfo=timezone.utc), out.period_start
    assert out.evidence["window_days"] == 7


# ── rework 2 (Amendment 12, 2): "graded before the count began" counts only gradings a judge was handed ──────────

def _stored_verdict(org_id) -> dict:
    with engine.connect() as conn:
        return conn.execute(text("SELECT gemini_verdict FROM audit_logs WHERE org_id = :o"),
                            {"o": str(org_id)}).scalar_one()


def _as_if_before_the_count(org_id) -> None:
    """The grading stands as one made before counting began: the marker after it, and no count of it."""
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM judge_payload_daily WHERE org_id = :o"), {"o": str(org_id)})
    _began(_now() + timedelta(minutes=1))


def test_rules_gradings_for_want_of_a_key_with_no_marker_are_not_run(client, make_org, monkeypatch):
    """No judge could be called (own keys, none stored): the rules engine graded the row and nothing was handed, so
    nothing marks counting as begun. No AI judge ran, so the check must not say one graded before the count."""
    from app import judge_routing
    org = make_org(access="demo")
    _ingest(client, org, "g")
    _quiet(monkeypatch)
    routing = judge_routing.JudgeRouting(provider="gemini", key_mode="own", problems={"gemini": "no_byok_key"})
    monkeypatch.setattr(judge_routing, "resolve_judge_routing", lambda db, org_id: routing)
    _pass()
    stored = _stored_verdict(org["org_id"])
    assert (stored["graded_by"], stored["evaluator_unavailable_reason"]) == ("rules", "no_byok_key"), stored
    assert _marker() is None
    out = _run(org["org_id"], _now() + timedelta(minutes=1))
    assert out.result == "not_run" and out.evidence["graded_before_count"] == 0, out


def test_an_ai_grading_before_the_marker_is_still_not_configured(client, make_org, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, "h")
    _quiet(monkeypatch)
    graded = CLEAN.model_copy(update={"graded_by": "ai", "judge_provider": "gemini",
                                      "reason": "no rule in the policy is met by this metadata"})
    monkeypatch.setattr(gemini, "evaluate", lambda *a, **k: graded)
    _pass()
    assert _stored_verdict(org["org_id"])["graded_by"] == "ai"
    _as_if_before_the_count(org["org_id"])
    out = _run(org["org_id"], _now() + timedelta(minutes=2))
    assert out.result == "not_configured" and out.evidence["graded_before_count"] == 1, out


def test_a_rules_grading_after_a_failed_call_before_the_marker_is_not_configured(client, make_org, monkeypatch):
    """The judge was called and failed (its reason is the error's type): the metadata was handed, so it counts."""
    org = make_org(access="demo")
    _ingest(client, org, "i")
    _quiet(monkeypatch)
    monkeypatch.setattr(gemini, "evaluate", lambda *a, **k: gemini._fallback("ReadTimeout"))
    _pass()
    stored = _stored_verdict(org["org_id"])
    assert (stored["graded_by"], stored["evaluator_unavailable_reason"]) == ("rules", "ReadTimeout"), stored
    _as_if_before_the_count(org["org_id"])
    out = _run(org["org_id"], _now() + timedelta(minutes=2))
    assert out.result == "not_configured" and out.evidence["graded_before_count"] == 1, out


#: Each reason the code stores when no judge could be called, as stored (`proof.NO_CALL_REASONS`, held to the code by
#: `test_l62_proof_hermetic.py`; the last is a prefix with the routing word after it).
STORED_NO_CALL = ["no_byok_key", "byok_encryption_unavailable", "byok_key_undecryptable", "no_api_key",
                  "no_dispatchable_judge:gemini+openai"]


@pytest.mark.parametrize("reason", STORED_NO_CALL)
def test_each_no_call_reason_is_left_out_of_graded_before_the_count(make_org, reason):
    org = make_org(access="demo")
    now = _now()
    _graded(org["org_id"], now - timedelta(days=1),
            verdict={"graded_by": "rules", "decision": "clean", "evaluator_unavailable_reason": reason})
    out = _run(org["org_id"], now)
    assert out.result == "not_run" and out.evidence["graded_before_count"] == 0, out
    from app import proof
    assert any(reason == r or (r.endswith(":") and reason.startswith(r)) for r in proof.NO_CALL_REASONS)
