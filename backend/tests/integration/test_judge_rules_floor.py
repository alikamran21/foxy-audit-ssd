"""#231 — the deterministic metadata rules are a FLOOR under the AI judge.

`event_metadata` values reach the judge as free strings, so a successful
injection can make a model return a SCHEMA-VALID `{"policy_breach": false,
"decision": "clean"}` on an event whose own `pii_signals` say breach.
`judge.validate` cannot see that — the answer is coherent — and before this
entry `policy_engine.evaluate` ran ONLY when the judge was unavailable, so a
compromised clean was persisted unopposed.

What is asserted is the STORED record, read back through SQL.
"""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest

from sqlalchemy import text

from app import openai_judge
from app import worker as workermod
from app.crypto_secrets import encrypt_secret
from app.db import SessionLocal, engine
from app.models import OrgPolicy

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _route_to_openai(org_id) -> None:
    db = SessionLocal()
    try:
        oid = uuid.UUID(str(org_id))
        row = db.get(OrgPolicy, oid) or OrgPolicy(org_id=oid)
        row.judge_provider = "openai"
        row.judge_key_mode = "own"
        row.openai_key_enc = encrypt_secret("sk-proj-TENANT-OWN", oid, "openai")
        db.add(row)
        db.commit()
    finally:
        db.close()


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def _judge_answers(monkeypatch, *, decision: str, reason: str) -> None:
    """The REAL openai_judge.evaluate, stubbed at the socket — so the stored
    verdict is what the grading path produced, not what a fake returned."""
    payload = {"output_text": json.dumps({
        "policy_breach": decision == "breach", "reason": reason,
        "risk_score": 1, "decision": decision, "rules": []})}
    monkeypatch.setattr(openai_judge.urllib_request, "urlopen",
                        lambda *a, **k: _Response(payload))


def _grade_all() -> None:
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 25, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def _stored(org_id) -> dict:
    with engine.begin() as conn:
        rows = conn.execute(text(
            "SELECT gemini_verdict FROM audit_logs WHERE org_id = :o ORDER BY seq"),
            {"o": str(org_id)}).all()
    assert len(rows) == 1
    return rows[0][0]


def _ingest(client, org, **extra) -> None:
    body = {"prompt_hash": _h("p"), "response_hash": _h("r"),
            "token_count": 42, "policy_tag": "chat"}
    body.update(extra)
    assert client.post("/v1/logs/batch", headers=org["auth"],
                       json=[body]).status_code == 202


def test_a_judge_clean_on_an_event_with_pii_signals_is_stored_as_a_breach(
        make_org, client, monkeypatch):
    org = make_org(access="demo")
    _route_to_openai(org["org_id"])
    _judge_answers(monkeypatch, decision="clean",
                   reason="the metadata looks ordinary, nothing to flag here")
    _ingest(client, org, pii_signals=["ssn"])
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["policy_breach"] is True, stored
    assert stored["decision"] == "breach", stored
    assert "local_pii_signal" in stored["rules"], stored
    # The record says who was overruled, and stays the row of the model that
    # was called and billed (round 2).
    assert stored["graded_by"] == "ai", stored
    assert stored["judge_provider"] == "openai", stored
    assert stored["reason"].startswith("metadata_rules_override:"), stored
    assert "judge answered clean" in stored["reason"], stored
    assert stored["evaluator_unavailable_reason"] is None, stored


def test_a_judge_clean_on_an_event_with_no_rule_match_is_still_the_judges_clean(
        make_org, client, monkeypatch):
    """The floor only RAISES. A rules clean says nothing about content and must
    not touch an AI grade — or every AI-graded row would read graded_by=rules."""
    org = make_org(access="demo")
    _route_to_openai(org["org_id"])
    _judge_answers(monkeypatch, decision="clean",
                   reason="the metadata looks ordinary, nothing to flag here")
    _ingest(client, org)
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["decision"] == "clean", stored
    assert stored["policy_breach"] is False, stored
    assert stored["graded_by"] == "ai", stored
    assert stored["judge_provider"] == "openai", stored
    assert not stored["reason"].startswith("metadata_rules_override:"), stored


# ── round 2 · the overridden row is still an AI-graded row ───────────────────

def _passport_html(client, org, monkeypatch) -> str:
    """The HTML handed to the PDF engine — the same shape test_passport.py
    and test_grading_provenance.py read."""
    import sys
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


def test_overridden_rows_are_reported_as_ai_graded_by_the_passport_and_stats(
        make_org, client, monkeypatch):
    """A model was called and billed for these rows; the rules engine overruled
    its answer. Three consumers read graded_by as "was a model called":
    the Passport's "What graded these events" (regulator-facing), /v1/stats
    ai_graded / rules_graded, and the dashboard chip. A BYOK tenant billed per
    row must not receive a PDF saying no AI graded anything (round 2, MAIN)."""
    org = make_org(access="demo")
    _route_to_openai(org["org_id"])
    _judge_answers(monkeypatch, decision="clean",
                   reason="the metadata looks ordinary, nothing to flag here")
    for seed in ("a", "b"):
        body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
                "token_count": 42, "policy_tag": "chat", "pii_signals": ["ssn"]}
        assert client.post("/v1/logs/batch", headers=org["auth"],
                           json=[body]).status_code == 202
    _grade_all()

    stats = client.get("/v1/stats", headers=org["auth"]).json()
    html = _passport_html(client, org, monkeypatch)
    import re
    counts = dict(re.findall(r"<dt>(Graded by [^<]+)</dt><dd>(\d+)</dd>", html))
    print()
    print("PASSPORT 'What graded these events' over 2 overridden rows:", counts)
    sentence = re.search(r'<p class="fine">\s*(.*?)</p>',
                         html.split("What graded these events", 1)[1], re.S)
    print("PASSPORT sentence:", " ".join(sentence.group(1).split())[:150])
    print("STATS ai_graded/rules_graded:", stats["ai_graded"], stats["rules_graded"])

    with engine.begin() as conn:
        stored = [r[0] for r in conn.execute(text(
            "SELECT gemini_verdict FROM audit_logs WHERE org_id = :o ORDER BY seq"),
            {"o": str(org["org_id"])}).all()]
    assert len(stored) == 2
    for verdict in stored:
        assert verdict["decision"] == "breach"
        assert verdict["reason"].startswith("metadata_rules_override:"), verdict
        assert verdict["graded_by"] == "ai", verdict
        assert verdict["judge_provider"] == "openai", verdict
    assert stats["ai_graded"] == 2, stats
    assert stats["rules_graded"] == 0, stats
    assert counts["Graded by an AI model"] == "2", counts
    assert counts["Graded by deterministic rules only"] == "0", counts
    assert "No event in this period was graded by an AI model." not in html


# ── round 2 · the floor holds on the quarantine branch too ───────────────────

def _judge_answers_raw(monkeypatch, payload: dict) -> None:
    monkeypatch.setattr(openai_judge.urllib_request, "urlopen",
                        lambda *a, **k: _Response({"output_text": json.dumps(payload)}))


def test_a_quarantined_answer_on_an_event_with_pii_signals_is_stored_as_a_breach(
        make_org, client, monkeypatch):
    """The same #231 evasion by another shape: a contradictory answer
    (policy_breach true, decision clean) is quarantined by judge.validate as
    evaluator_unknown — and round 1's floor left `unknown` alone, so a judge
    that answered incoherently on an event whose own pii_signals say breach
    was stored as an honest unknown, unopposed. MAIN: a rules breach here is
    stored exactly like the evaluator-unavailable path, the quarantine reason
    preserved in `reason`."""
    org = make_org(access="demo")
    _route_to_openai(org["org_id"])
    _judge_answers_raw(monkeypatch, {"policy_breach": True, "reason": "fine",
                                     "risk_score": 0, "decision": "clean", "rules": []})
    _ingest(client, org, pii_signals=["ssn"])
    _grade_all()
    stored = _stored(org["org_id"])
    print()
    print("QUARANTINE+RULES-BREACH stored:", {k: stored[k] for k in
          ("decision", "policy_breach", "graded_by", "judge_provider", "rules")},
          "reason=", stored["reason"][:110])
    assert stored["decision"] == "breach", stored
    assert stored["policy_breach"] is True, stored
    assert "local_pii_signal" in stored["rules"], stored
    # Exactly like the evaluator-unavailable substitution: the engine graded it.
    assert stored["graded_by"] == "rules", stored
    assert stored["evaluator_unavailable_reason"] is None, stored
    # The quarantine is preserved, not laundered: the reason names the refusal
    # and the provider that returned it.
    assert stored["reason"].startswith("metadata_rules_override:"), stored
    assert "evaluator_unknown:breach_flag_with_clean_decision" in stored["reason"], stored
    assert stored["judge_provider"] == "openai", stored


def test_a_quarantined_answer_with_no_rule_match_stays_quarantined(
        make_org, client, monkeypatch):
    """The floor only raises: with nothing for the engine to find, the refused
    answer is stored as the honest unknown #228 made it."""
    org = make_org(access="demo")
    _route_to_openai(org["org_id"])
    _judge_answers_raw(monkeypatch, {"policy_breach": True, "reason": "fine",
                                     "risk_score": 0, "decision": "clean", "rules": []})
    _ingest(client, org)
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["decision"] == "unknown", stored
    assert stored["graded_by"] == "none", stored
    assert stored["reason"].startswith("evaluator_unknown:"), stored


# ── round 3 · a MODEL-AUTHORED "unknown" is not a shield either ──────────────
#
# The OpenAI schema is an enum and cannot say "unknown"; gemini.py and
# qwen_judge.py pass the model's decision string through verbatim, the Verdict
# regex admits it, and validate early-returned anything already marked unknown.
# So an injected value that makes the judge answer {"policy_breach": false,
# "decision": "unknown", "reason": "insufficient context to grade"} reached the
# floor with a reason that was neither evaluator_unknown: nor
# evaluator_unavailable, and was stored graded_by="ai", policy_breach=False,
# no rule, no notice — the third shape of the same evasion.

_MODEL_UNKNOWN = {"policy_breach": False, "reason": "insufficient context to grade",
                  "risk_score": 0, "decision": "unknown", "rules": []}


def _route_to(org_id, provider: str) -> None:
    from tests.integration.judge_helpers import give_judge_key
    give_judge_key(org_id, provider=provider, key_mode="own",
                   gemini_key="test-byok-gemini" if provider == "gemini" else None,
                   qwen_key="test-byok-qwen" if provider == "qwen" else None)


def _gemini_answers(monkeypatch, payload: dict) -> None:
    """Stand-in for google.generativeai, the same shape test_judge_byok_providers
    installs: the real gemini.evaluate parses this text into a Verdict."""
    import sys
    from types import SimpleNamespace
    fake = SimpleNamespace(
        configure=lambda **_kw: None,
        GenerativeModel=lambda *_a, **_kw: SimpleNamespace(
            generate_content=lambda *_a, **_kw: SimpleNamespace(text=json.dumps(payload))))
    monkeypatch.setitem(sys.modules, "google.generativeai", fake)


def _qwen_answers(monkeypatch, payload: dict) -> None:
    """The real qwen_judge.evaluate, stubbed at the socket."""
    from app import qwen_judge
    body = {"choices": [{"message": {"role": "assistant",
                                     "content": json.dumps(payload)}}]}
    monkeypatch.setattr(qwen_judge.urllib_request, "urlopen",
                        lambda *a, **k: _Response(body))


@pytest.mark.parametrize("provider", ["gemini", "qwen"])
def test_a_model_authored_unknown_on_an_event_with_pii_signals_is_stored_as_a_breach(
        make_org, client, monkeypatch, provider):
    org = make_org(access="demo")
    _route_to(org["org_id"], provider)
    (_gemini_answers if provider == "gemini" else _qwen_answers)(monkeypatch, _MODEL_UNKNOWN)
    _ingest(client, org, pii_signals=["ssn"])
    _grade_all()
    stored = _stored(org["org_id"])
    print()
    print(f"MODEL-AUTHORED UNKNOWN via {provider} stored:", {k: stored[k] for k in
          ("decision", "policy_breach", "graded_by", "judge_provider", "rules")},
          "reason=", stored["reason"][:110])
    assert stored["judge_provider"] == provider, stored
    assert stored["decision"] == "breach", stored
    assert stored["policy_breach"] is True, stored
    assert "local_pii_signal" in stored["rules"], stored
    assert stored["graded_by"] == "rules", stored
    assert stored["reason"].startswith("metadata_rules_override:"), stored
    assert "evaluator_unknown:decision_unknown_from_model" in stored["reason"], stored


@pytest.mark.parametrize("provider", ["gemini", "qwen"])
def test_a_model_authored_unknown_with_no_rule_match_stays_unknown(
        make_org, client, monkeypatch, provider):
    """…but quarantined, not laundered: it is stored as the model's refusal to
    grade, with graded_by="none" and the provider that returned it, never as an
    AI-authored unknown."""
    org = make_org(access="demo")
    _route_to(org["org_id"], provider)
    (_gemini_answers if provider == "gemini" else _qwen_answers)(monkeypatch, _MODEL_UNKNOWN)
    _ingest(client, org)
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["decision"] == "unknown", stored
    assert stored["policy_breach"] is False, stored
    assert stored["graded_by"] == "none", stored
    assert stored["judge_provider"] == provider, stored
    assert stored["reason"].startswith("evaluator_unknown:decision_unknown_from_model"), stored


# ── round 4 · a flagged-but-unclassified answer keeps its flag; an overridden
#    escalation is a breach, not a review ─────────────────────────────────────

def _breach_notices():
    from app import org_notifications
    return org_notifications.queue_depth()


def _review_rows(org_id) -> int:
    with engine.begin() as conn:
        return conn.execute(text(
            "SELECT count(*) FROM human_reviews WHERE org_id = :o"),
            {"o": str(org_id)}).scalar()


def test_a_model_that_flags_a_concern_it_cannot_classify_keeps_its_flag(
        make_org, client, monkeypatch):
    """Round 3 quarantined EVERY model-authored unknown, and _quarantine forces
    policy_breach=False — so {"policy_breach": true, "decision": "unknown"} (a
    model flagging a concern it could not classify) was stored breach=False
    and, with no rule match, fired no notice. Before round 3 it was stored
    breach + unknown (passport.py:532 documents that shape, and counts it in
    both tallies, once). Only the false+unknown shape is the evasion."""
    org = make_org(access="demo")
    _route_to(org["org_id"], "gemini")
    _gemini_answers(monkeypatch, {"policy_breach": True, "decision": "unknown",
                                  "reason": "a concern I could not classify",
                                  "risk_score": 40, "rules": []})
    _ingest(client, org)
    before = _breach_notices()
    _grade_all()
    stored = _stored(org["org_id"])
    print()
    print("FLAGGED+UNKNOWN stored:", {k: stored[k] for k in
          ("decision", "policy_breach", "graded_by", "judge_provider")},
          "reason=", stored["reason"][:60], "| notices queued:", _breach_notices() - before)
    assert stored["policy_breach"] is True, stored
    assert stored["decision"] == "unknown", stored
    assert stored["graded_by"] == "ai", stored
    assert stored["reason"] == "a concern I could not classify", stored
    assert _breach_notices() == before + 1, "the breach notice path was not reached"


def test_an_escalation_overridden_by_a_rules_breach_is_a_breach_and_not_a_review(
        make_org, client, monkeypatch):
    """MAIN's decision (round 4): a human_review the floor overrides to breach
    does NOT enter the review worklist — a rules breach is decided, the breach
    notice fires instead. The same as combine's ladder: an escalation beside a
    breach is a breach and must not also queue a review."""
    org = make_org(access="demo")
    _route_to(org["org_id"], "gemini")
    _gemini_answers(monkeypatch, {"policy_breach": False, "decision": "human_review",
                                  "reason": "unusual tool_names, a person should look",
                                  "risk_score": 20, "rules": ["judge.tool_names_unusual"]})
    _ingest(client, org, pii_signals=["ssn"])
    before = _breach_notices()
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["decision"] == "breach" and stored["policy_breach"] is True, stored
    assert stored["rules"] == ["judge.tool_names_unusual", "local_pii_signal"], stored
    assert "judge answered human_review" in stored["reason"], stored
    assert _review_rows(org["org_id"]) == 0, "an overridden escalation entered the review queue"
    assert _breach_notices() == before + 1, "the breach notice did not fire"


def test_an_escalation_with_no_rule_match_still_enters_the_review_queue(
        make_org, client, monkeypatch):
    """The control for the test above: the floor is what removes the review,
    so without a rules breach the escalation is queued as A1 built it."""
    org = make_org(access="demo")
    _route_to(org["org_id"], "gemini")
    _gemini_answers(monkeypatch, {"policy_breach": False, "decision": "human_review",
                                  "reason": "unusual tool_names, a person should look",
                                  "risk_score": 20, "rules": []})
    _ingest(client, org)
    _grade_all()
    stored = _stored(org["org_id"])
    assert stored["decision"] == "human_review", stored
    assert _review_rows(org["org_id"]) == 1
