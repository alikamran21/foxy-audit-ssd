"""#231 — `judge.apply_rules_floor`, hermetically: the rules engine can only
raise a judge's grade, and the overriding record names both halves."""

from __future__ import annotations

from app import judge, policy_engine
from app.schemas import Verdict

_RULES_BREACH = policy_engine.evaluate({"token_count": 1, "pii_signals": ["ssn"]})
_RULES_CLEAN = policy_engine.evaluate({"token_count": 1})


def _ai(decision: str, **extra) -> Verdict:
    return Verdict(policy_breach=decision == "breach", decision=decision,
                   reason="a coherent answer from the model", risk_score=3,
                   judge_provider="openai", judge_model="gpt-5.6",
                   graded_by="ai", **extra)


def test_a_rules_breach_overrules_a_judge_clean():
    out = judge.apply_rules_floor(_ai("clean"), _RULES_BREACH)
    assert out.decision == "breach" and out.policy_breach is True
    assert out.rules == ["local_pii_signal"]
    # round 2: a model was called and billed, so the row stays an AI row.
    assert out.graded_by == "ai"
    assert out.judge_provider == "openai" and out.judge_model == "gpt-5.6"
    assert out.reason.startswith("metadata_rules_override: ")
    assert "judge answered clean: a coherent answer from the model" in out.reason
    assert out.evaluator_unavailable_reason is None
    assert out.risk_score == max(3, _RULES_BREACH.risk_score)


def test_a_rules_breach_overrules_a_judge_human_review():
    """breach > human_review on the ladder, exactly as `combine` ranks it."""
    out = judge.apply_rules_floor(_ai("human_review"), _RULES_BREACH)
    assert out.decision == "breach" and out.policy_breach is True
    assert "judge answered human_review" in out.reason


def test_the_rules_the_model_cited_survive_the_override():
    """Round 2: a human_review carrying model-cited rules keeps them, ahead of
    the engine's, deduped — the merge `combine` does, not a replacement."""
    ai = _ai("human_review", rules=["judge.retrieval_unverified", "local_pii_signal"])
    out = judge.apply_rules_floor(ai, _RULES_BREACH)
    assert out.rules == ["judge.retrieval_unverified", "local_pii_signal"], out.rules
    ai = _ai("clean", rules=["judge.tool_names_unusual"])
    out = judge.apply_rules_floor(ai, _RULES_BREACH)
    assert out.rules == ["judge.tool_names_unusual", "local_pii_signal"], out.rules


def test_a_rules_clean_never_lowers_anything():
    for decision in ("clean", "human_review", "breach"):
        ai = _ai(decision)
        assert judge.apply_rules_floor(ai, _RULES_CLEAN) is ai


def test_a_judge_breach_is_already_the_top_of_the_ladder():
    ai = _ai("breach")
    assert judge.apply_rules_floor(ai, _RULES_BREACH) is ai


def test_an_unreachable_judge_is_left_to_the_worker():
    """The worker substitutes an unreachable judge itself (#228); the floor
    does not touch that verdict."""
    ai = Verdict(decision="unknown", reason="evaluator_unavailable:no_api_key",
                 graded_by="none", evaluator_unavailable_reason="no_api_key")
    assert judge.apply_rules_floor(ai, _RULES_BREACH) is ai


def test_a_quarantined_answer_is_overruled_by_a_rules_breach():
    """Round 2: the same evasion by another shape. Stored exactly like the
    evaluator-unavailable substitution, quarantine and provider preserved."""
    ai = Verdict(decision="unknown", reason="evaluator_unknown:breach_flag_with_clean_decision",
                 graded_by="none", judge_provider="openai", judge_model="gpt-5.6")
    out = judge.apply_rules_floor(ai, _RULES_BREACH)
    assert out.decision == "breach" and out.policy_breach is True
    assert out.graded_by == "rules"
    assert out.rules == ["local_pii_signal"]
    assert out.reason.startswith("metadata_rules_override: ")
    assert "judge answer quarantined: evaluator_unknown:breach_flag_with_clean_decision" in out.reason
    assert out.judge_provider == "openai" and out.judge_model == "gpt-5.6"
    assert out.evaluator_unavailable_reason is None


def test_a_quarantined_answer_with_no_rule_match_stays_quarantined():
    ai = Verdict(decision="unknown", reason="evaluator_unknown:empty_or_low_confidence_reason",
                 graded_by="none", judge_provider="openai")
    assert judge.apply_rules_floor(ai, _RULES_CLEAN) is ai


def test_the_overriding_verdict_passes_validate_unchanged():
    out = judge.apply_rules_floor(_ai("clean"), _RULES_BREACH)
    assert judge.validate(out) == out


# ── round 3 · a model-authored "unknown" ─────────────────────────────────────

def _model_unknown(provider: str = "gemini") -> Verdict:
    return Verdict(policy_breach=False, decision="unknown",
                   reason="insufficient context to grade", risk_score=0,
                   judge_provider=provider, judge_model="m", graded_by="ai")


def test_validate_quarantines_a_model_authored_unknown():
    """The provider paths pass the model's decision through verbatim and the
    regex admits "unknown"; validate used to early-return it. Now it is an
    unusable answer like any other, and the record says whose it was."""
    out = judge.validate(_model_unknown("qwen"))
    assert out.decision == "unknown" and out.policy_breach is False
    assert out.graded_by == "none"
    assert out.reason == "evaluator_unknown:decision_unknown_from_model"
    assert out.judge_provider == "qwen" and out.judge_model == "m"
    assert out.evaluator_unavailable_reason is None


def test_validate_still_passes_our_own_unknowns_through():
    for v in (Verdict(decision="unknown", reason="evaluator_unavailable:no_api_key",
                      graded_by="none", evaluator_unavailable_reason="no_api_key"),
              Verdict(decision="unknown", reason="evaluator_unknown:x", graded_by="none"),
              Verdict(decision="unknown", reason="pre-#228 row", graded_by=None)):
        assert judge.validate(v) is v


def test_a_model_authored_unknown_is_overruled_by_a_rules_breach_after_validate():
    """The worker's order: validate, then the floor. Direct to the floor the
    model-authored unknown still bypasses it (it is not our verdict to treat);
    through validate it is a quarantine and meets the quarantine branch."""
    raw = _model_unknown()
    assert judge.apply_rules_floor(raw, _RULES_BREACH) is raw
    out = judge.apply_rules_floor(judge.validate(raw), _RULES_BREACH)
    assert out.decision == "breach" and out.policy_breach is True
    assert out.graded_by == "rules" and out.rules == ["local_pii_signal"]
    assert "judge answer quarantined: evaluator_unknown:decision_unknown_from_model" in out.reason
    assert out.judge_provider == "gemini"


def test_a_model_authored_unknown_with_no_rule_match_stays_a_quarantined_unknown():
    out = judge.apply_rules_floor(judge.validate(_model_unknown()), _RULES_CLEAN)
    assert out.decision == "unknown" and out.graded_by == "none"
    assert out.reason.startswith("evaluator_unknown:decision_unknown_from_model")


# ── round 4 ─────────────────────────────────────────────────────────────────────

def test_validate_keeps_a_flagged_unknown_and_its_flag():
    """Round 3 regression: {"policy_breach": true, "decision": "unknown"} is a
    model flagging a concern it could not classify. It is not quarantined —
    _quarantine would force the flag off — and is stored as it came."""
    flagged = Verdict(policy_breach=True, decision="unknown",
                      reason="a concern I could not classify", risk_score=40,
                      judge_provider="gemini", judge_model="m", graded_by="ai")
    assert judge.validate(flagged) is flagged
    # the evasion shape is still quarantined
    assert judge.validate(_model_unknown()).reason.startswith("evaluator_unknown:")


def test_the_floor_leaves_a_flagged_unknown_alone():
    """It is already a breach by flag; the engine has nothing to raise."""
    flagged = Verdict(policy_breach=True, decision="unknown",
                      reason="a concern I could not classify", graded_by="ai")
    assert judge.apply_rules_floor(flagged, _RULES_BREACH) is flagged
    assert judge.apply_rules_floor(flagged, _RULES_CLEAN) is flagged
