"""#326 · what JUDGE_FAIL_CLOSED does, driven through the real grading path.

Until this batch the switch was reachable (0d1d133) and did nothing: the
worker replaced every `evaluator_unavailable` verdict with the rules grade
before anything read the providers' fail-closed `policy_breach=True`, so the
stored verdict was byte-identical switch off and switch on (reproduced at
47b9abb before the change, see foxy-extras/plans/judge-fail-closed.md).

Owner decision 2026-09-20 (option A), corrected by MAIN 2026-09-21 after the
first implementation was reviewed: when no AI judge could grade an event and
the switch is on, KEEP the deterministic rules grade, lift it to at least
`human_review`, set `fail_closed=True`, prefix the reason — and NEVER touch
`policy_breach`, which in this codebase IS the breach (the pill, /v1/stats,
the Passport's breach_events, ?verdict=breach, the breach emails and webhook
all read it; the first cut set it on a rules-clean row and every one of those
would have reported a breach). Never lower a decision, never refuse to store,
never touch a row a model graded. Fail-open — the default nobody changed —
must stay exactly what it was, and test 3 pins that verdict to the byte.

Every grade below runs the shipped `worker._grade_one` against a row the API
ingested, and reads the verdict back through SQL — the same shape
test_grading_provenance.py uses. The switch is applied where the worker reads
it (`worker.get_settings`), not on the providers: the branch under test is the
worker's, and the providers' own fail-closed branch is dead code by design.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_judge_fail_closed.py -q
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import uuid

from sqlalchemy import text

from app import openai_judge, worker as workermod
from app.config import get_settings
from app.crypto_secrets import encrypt_secret
from app.db import SessionLocal, engine
from app.models import OrgPolicy, Organization

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


# ── helpers (the provenance file's shape, kept local: the two test dirs have no
#    __init__, so a cross-file import would collide on basenames) ─────────────

def _configure(org_id, *, provider="gemini", key_mode="own",
               gemini_key=None, openai_key=None) -> None:
    db = SessionLocal()
    try:
        oid = uuid.UUID(str(org_id))
        row = db.get(OrgPolicy, oid) or OrgPolicy(org_id=oid)
        row.judge_provider = provider
        row.judge_key_mode = key_mode
        row.gemini_key_enc = encrypt_secret(gemini_key, oid, "gemini") if gemini_key else None
        row.openai_key_enc = encrypt_secret(openai_key, oid, "openai") if openai_key else None
        db.add(row)
        db.get(Organization, oid).plan_tier = None
        db.commit()
    finally:
        db.close()


def _ingest(client, org, seed="a", **extra) -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
            "token_count": 42, "policy_tag": "chat"}
    body.update(extra)
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202


def _grade_all() -> None:
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 25, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def _stored(org_id) -> list[dict]:
    with engine.begin() as conn:
        return [r[0] for r in conn.execute(text(
            "SELECT gemini_verdict FROM audit_logs WHERE org_id = :o ORDER BY seq"),
            {"o": str(org_id)}).all()]


def _switch(monkeypatch, on: bool) -> None:
    """The switch as the WORKER reads it. Everything else in Settings is the
    real value, so nothing but this one flag differs between the two runs."""
    patched = get_settings().model_copy(update={"judge_fail_closed": on})
    monkeypatch.setattr(workermod, "get_settings", lambda: patched)


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def _openai_answers(monkeypatch, *, decision="clean"):
    """The real openai_judge.evaluate, stubbed at the socket: a model answers."""
    payload = {"output_text": json.dumps({
        "policy_breach": decision == "breach", "reason": "metadata looks ordinary",
        "risk_score": 1, "decision": decision, "rules": []})}
    monkeypatch.setattr(openai_judge.urllib_request, "urlopen",
                        lambda *a, **k: _Response(payload))


#: The verdict fail-open stores for a keyless tenant's ordinary event, pinned at
#: dd68139 (before this batch) and re-read at 47b9abb: the regression guard for
#: the default nobody changed. Written out; deriving it from the code under test
#: would be the check that cannot see a change.
FAIL_OPEN_VERDICT = {
    "decision": "clean",
    "evaluator_unavailable_reason": "no_byok_key",
    "graded_by": "rules",
    "judge_model": None,
    "judge_provider": None,
    "policy_breach": False,
    "reason": "deterministic metadata checks passed; semantic content not evaluated",
    "risk_score": 0,
    "rules": [],
}


# ── 1 · a clean rules grade is lifted to human_review ─────────────────────────

def test_fail_closed_lifts_a_clean_rules_grade_to_human_review(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org)
    _grade_all()

    verdict, = _stored(org["org_id"])
    assert verdict["decision"] == "human_review"
    assert verdict["policy_breach"] is False, (
        "the rules said clean and the switch must not call it a breach")
    assert verdict["fail_closed"] is True
    assert verdict["graded_by"] == "rules", "the author is still the rules engine"
    assert verdict["evaluator_unavailable_reason"] == "no_byok_key", (
        "WHY no model ran must survive the flag, as it survives the substitution")
    assert verdict["reason"].startswith("fail_closed:"), verdict["reason"]
    assert verdict["judge_provider"] is None and verdict["judge_model"] is None


# ── 2 · the switch never lowers a decision ────────────────────────────────────

def test_fail_closed_never_lowers_a_rules_breach(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org, pii_signals=["ssn"])
    _grade_all()

    verdict, = _stored(org["org_id"])
    assert verdict["decision"] == "breach", (
        "the floor is a floor: a rules breach lifted to human_review is a breach "
        "the ledger stopped calling one")
    assert verdict["policy_breach"] is True, "the rules said so, and the switch keeps it"
    assert verdict["fail_closed"] is True
    assert verdict["graded_by"] == "rules"
    assert verdict["reason"].startswith("fail_closed:")


# ── 3 · fail-open is byte-identical to before this batch ─────────────────────

def test_fail_open_is_byte_identical_to_today(make_org, client, monkeypatch):
    """The default. `fail_closed` is a NEW field with a default of False, so the
    stored JSON gains exactly that one key and nothing else moves; the pinned
    dict is what dd68139 stored, and the comparison strips only that key so a
    drift in any other field — or a True here — is a failure."""
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, False)
    _ingest(client, org)
    _grade_all()

    verdict, = _stored(org["org_id"])
    assert verdict.pop("fail_closed") is False, "fail-open stamped the flag"
    assert json.dumps(verdict, sort_keys=True) == json.dumps(FAIL_OPEN_VERDICT, sort_keys=True)


# ── 4 · a row a model graded is never flagged, whatever the switch says ───────

def test_fail_closed_is_a_no_op_when_the_judge_answered(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(org["org_id"], provider="openai", key_mode="own",
               openai_key="sk-proj-TENANT-OWN-OPENAI")
    _openai_answers(monkeypatch, decision="clean")
    _switch(monkeypatch, True)
    _ingest(client, org)
    _grade_all()

    verdict, = _stored(org["org_id"])
    assert verdict["fail_closed"] is False
    assert verdict["graded_by"] == "ai"
    assert verdict["decision"] == "clean" and verdict["policy_breach"] is False
    assert not verdict["reason"].startswith("fail_closed:")
    assert verdict.get("evaluator_unavailable_reason") is None
    # The stored verdict is what apply_rules_floor produces over a model's
    # answer today: an "ai" row, the model's decision, no override in reason.
    assert verdict["judge_provider"] == "openai"
    assert not verdict["reason"].startswith("metadata_rules_override:")


# ── 5 · the flag is visible where the customer looks ─────────────────────────

def _verifier():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "..",
                        "verifier", "foxy_verify.py")
    spec = importlib.util.spec_from_file_location("foxy_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _passport_html(client, org, monkeypatch) -> str:
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7 stub %%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    response = client.post("/v1/passport", headers=org["auth"])
    assert response.status_code == 200, response.text
    return captured["html"]


def test_fail_closed_rows_are_visible(make_org, client, monkeypatch):
    """/v1/logs and /v1/logs/{id} carry the field on the verdict object; the
    export carries it on every exported verdict; /v1/stats counts it; the
    Passport says how many rows were flagged and why; and the independent
    verifier PASSES over an export holding a fail-closed row — the verdict is
    written after ingest, so the chain never saw it."""
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org, seed="a")
    _ingest(client, org, seed="b")
    _grade_all()

    listed = client.get("/v1/logs", headers=org["auth"]).json()["items"]
    assert len(listed) == 2
    assert all(it["gemini_verdict"]["fail_closed"] is True for it in listed)
    one = client.get("/v1/logs/%s" % listed[0]["seq"], headers=org["auth"]).json()
    assert one["gemini_verdict"]["fail_closed"] is True

    export = client.get("/v1/logs/export", headers=org["auth"]).json()
    assert [row["gemini_verdict"]["fail_closed"] for row in export["logs"]] == [True, True]
    assert all("fail_closed" not in (row["local_verdict"] or {}) or
               row["local_verdict"]["fail_closed"] is False for row in export["logs"]), (
        "the ingest-time verdict is hashed and must not carry the flag")

    stats = client.get("/v1/stats", headers=org["auth"]).json()
    assert stats["fail_closed"] == 2 and stats["rules_graded"] == 2

    html = _passport_html(client, org, monkeypatch)
    assert ("2 events were graded by rules under fail-closed because no AI judge "
            "was reachable.") in html
    assert "All of them are held at human review until a person looks;" in html, (
        "two rules-clean rows: the sentence must say they are held at review")
    assert "breach flag" not in html.split("under fail-closed")[1][:400]

    fv = _verifier()
    assert fv.verify_export(export)["ok"] is True, fv.verify_export(export)
    # Control: it is not agreeing with everything — the hashed ingest-time
    # verdict is still bound, and a fail-closed flag forged onto IT breaks the row.
    export["logs"][0]["local_verdict"]["fail_closed"] = True
    assert fv.verify_export(export)["ok"] is False


# ── 5b · the sentence has three shapes, and the selector picks the right one ──
#
# #390. `fail_closed_review_events` against `fail_closed_events` chooses between
# "held at human review" (all clean), "M held ... and the rest were breaches"
# (mixed) and "breaches ... counted as such above" (all breaches). Test 5 pins
# only the all-clean shape, so a selector collapsed to `{% if True %}` -- every
# flagged row described as held at review, breaches included -- left 8 passed.
# A rules breach under the switch IS a breach (test 2); the Passport must not
# say it is being held. One rules-breach event (pii_signals) makes the row.

def test_the_passport_counts_a_fail_closed_breach_as_a_breach(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org, pii_signals=["ssn"])
    _grade_all()
    verdict, = _stored(org["org_id"])
    assert verdict["policy_breach"] is True and verdict["fail_closed"] is True, "premise"

    html = _passport_html(client, org, monkeypatch)
    assert ("1 event was graded by rules under fail-closed because no AI judge "
            "was reachable.") in html
    tail = html.split("under fail-closed because no AI judge was reachable.")[1][:400]
    assert "It was a breach by the rules and is counted as such above;" in tail, tail
    assert "held at human review" not in tail, (
        "a rules breach under the switch is described as held at review -- it is a breach (#390)")


def test_the_passport_splits_held_from_breached_under_fail_closed(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org, seed="clean")
    _ingest(client, org, seed="breach", pii_signals=["ssn"])
    _grade_all()
    stored = _stored(org["org_id"])
    assert sorted(v["decision"] for v in stored) == ["breach", "human_review"], "premise"

    html = _passport_html(client, org, monkeypatch)
    assert ("2 events were graded by rules under fail-closed because no AI judge "
            "was reachable.") in html
    tail = html.split("under fail-closed because no AI judge was reachable.")[1][:400]
    assert ("1 of them is held at human review until a person looks, and the rest were "
            "breaches by the rules and are counted as breaches above;") in tail, tail
    assert "All of them are held" not in tail and "All of them were breaches" not in tail


def test_the_passport_says_nothing_about_fail_closed_when_no_row_was(
        make_org, client, monkeypatch):
    """The honest empty state, on the document: zero flagged rows means the
    sentence is absent, not "0 events were graded ... under fail-closed"."""
    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, False)
    _ingest(client, org)
    _grade_all()

    html = _passport_html(client, org, monkeypatch)
    assert "under fail-closed" not in html
    assert client.get("/v1/stats", headers=org["auth"]).json()["fail_closed"] == 0


# ── 8 · a flagged clean row is not a breach anywhere ─────────────────────────

#: The stored ingest-time verdict's keys since chain version 4, read at 8fcfd21
#: (before this batch). Written out: this set is inside verdict_hash and
#: therefore chain_hash of every new row.
LOCAL_VERDICT_KEYS_AT_8FCFD21 = {
    "policy_breach", "reason", "risk_score", "decision", "rules",
    "judge_provider", "judge_model", "graded_by", "evaluator_unavailable_reason",
}


def test_a_flagged_clean_row_is_not_a_breach_anywhere(make_org, client, monkeypatch):
    """`policy_breach` IS the breach in this codebase. A rules-clean row flagged
    under fail-closed must reach none of the breach consumers — /v1/stats
    breaches and clean rate, the Passport's breach_events, ?verdict=breach, the
    breach notice, the per-seat breach alert, the is_breach webhook — and must
    reach the human_review path exactly once: one review-queue row, one
    escalation notice, one human_review webhook."""
    sent = {"breach_notice": 0, "breach_alert": 0, "escalation": 0, "webhooks": []}
    monkeypatch.setattr(workermod.org_notifications, "enqueue_breach_notice",
                        lambda row, v: sent.__setitem__("breach_notice", sent["breach_notice"] + 1))
    monkeypatch.setattr(workermod.user_notifications, "enqueue_breach_alert",
                        lambda row, v: sent.__setitem__("breach_alert", sent["breach_alert"] + 1))

    def _escalation(row, v):
        sent["escalation"] += 1
        return True
    monkeypatch.setattr(workermod.org_notifications, "enqueue_escalation_notice", _escalation)
    monkeypatch.setattr(workermod.webhook_delivery, "enqueue_grading",
                        lambda org_id, is_breach, payload: sent["webhooks"].append(
                            (is_breach, payload["decision"])))

    org = make_org(access="demo")
    _configure(org["org_id"], provider="gemini", key_mode="own", gemini_key=None)
    _switch(monkeypatch, True)
    _ingest(client, org)
    _grade_all()

    verdict, = _stored(org["org_id"])
    assert verdict["decision"] == "human_review" and verdict["fail_closed"] is True
    assert verdict["policy_breach"] is False

    stats = client.get("/v1/stats", headers=org["auth"]).json()
    assert stats["breaches"] == 0, stats
    assert stats["human_review"] == 1 and stats["fail_closed"] == 1, stats
    # clean_rate is over DETERMINATE rows (clean + breaches); a flagged clean
    # row is neither, so with only that row there is no rate — not 0%.
    assert stats["clean_rate"] is None, stats

    assert client.get("/v1/logs?verdict=breach", headers=org["auth"]).json()["total"] == 0
    assert client.get("/v1/logs?verdict=human_review", headers=org["auth"]).json()["total"] == 1

    html = _passport_html(client, org, monkeypatch)
    assert '<div class="v">0</div><div class="l">Breaches</div>' in html, (
        "the Passport counted a flagged clean row as a breach")
    assert "1 event was graded by rules under fail-closed" in html

    assert sent["breach_notice"] == 0 and sent["breach_alert"] == 0, sent
    assert sent["escalation"] == 1, sent
    assert sent["webhooks"] == [(False, "human_review")], sent
    with engine.begin() as conn:
        queued = conn.execute(text(
            "SELECT count(*) FROM human_reviews WHERE org_id = :o"),
            {"o": str(org["org_id"])}).scalar_one()
    assert queued == 1, "the review queue must see the flagged row exactly once"


# ── 9 · the ingest-time verdict keeps its key set ────────────────────────────

def test_ingest_local_verdict_carries_no_fail_closed_key(make_org, client, monkeypatch):
    """`Verdict.fail_closed` is a judge-side fact. Serialised into the ingest
    verdict it would enter verdict_hash and chain_hash of every new row and
    change the hashed key set even at false. The stored local_verdict keeps the
    nine keys it has had since chain version 4, whatever the switch says."""
    org = make_org(access="demo")
    _switch(monkeypatch, True)
    _ingest(client, org, seed="k")
    with engine.begin() as conn:
        local, = conn.execute(text(
            "SELECT local_verdict FROM audit_logs WHERE org_id = :o"),
            {"o": str(org["org_id"])}).scalars().all()
    assert set(local) == LOCAL_VERDICT_KEYS_AT_8FCFD21, sorted(local)
    assert "fail_closed" not in local
