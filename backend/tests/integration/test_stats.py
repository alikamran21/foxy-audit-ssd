"""/v1/stats — truthful dashboard fields (Phase 7 · 7A-3).

The web dashboard showed a hardcoded "Gemini 1.5 Pro" model label and a fabricated
"42ms judge latency". /v1/stats now surfaces the real judge model and a real average
time-to-verdict so the dashboard can render them instead of static fibs.
"""

from __future__ import annotations

import hashlib

from sqlalchemy import text

from app.db import SessionLocal


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ingest(client, org, n):
    rows = [{"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"),
             "token_count": 100, "policy_tag": "chat"} for i in range(n)]
    assert client.post("/v1/logs/batch", json=rows, headers=org["auth"]).status_code == 202


def test_stats_exposes_real_judge_model(make_org, client):
    org = make_org(access="demo")
    _ingest(client, org, 1)
    s = client.get("/v1/stats", headers=org["auth"]).json()
    assert s["judge_model"] == "local-policy"           # no provider key in CI


def test_stats_time_to_verdict_is_measured(make_org, client):
    org = make_org(access="demo")
    _ingest(client, org, 3)
    db = SessionLocal()
    try:
        db.execute(text("UPDATE audit_logs SET grading_status='graded', "
                        "graded_at = created_at + interval '2 seconds'"))
        db.commit()
    finally:
        db.close()
    s = client.get("/v1/stats", headers=org["auth"]).json()
    assert s["avg_seconds_to_verdict"] == 2.0


def test_stats_time_to_verdict_null_when_nothing_graded(make_org, client):
    org = make_org(access="demo")
    _ingest(client, org, 2)                              # all still pending
    s = client.get("/v1/stats", headers=org["auth"]).json()
    assert s["avg_seconds_to_verdict"] is None


# ── #274 · judge_model is derived from this org's graded rows, not from config ──

def _grade(org_id: str, n: int, *, graded_by: str, judge_model=None) -> None:
    """Stamp the org's first n pending rows as graded, the way the worker stores a
    verdict: gemini_verdict JSON carrying graded_by and judge_model."""
    verdict = {"policy_breach": False, "decision": "clean", "risk_score": 1,
               "reason": "ok", "graded_by": graded_by, "judge_model": judge_model}
    db = SessionLocal()
    try:
        db.execute(text("""
            UPDATE audit_logs SET grading_status = 'graded', graded_at = now(),
                   gemini_verdict = CAST(:v AS jsonb)
            WHERE id IN (SELECT id FROM audit_logs WHERE org_id = :o
                         AND grading_status <> 'graded' ORDER BY seq LIMIT :n)
        """), {"v": __import__("json").dumps(verdict), "o": org_id, "n": n})
        db.commit()
    finally:
        db.close()


def test_judge_model_names_the_models_that_graded_this_orgs_rows(make_org, client):
    """#274. `judge_model` was derived from the DEPLOYMENT's keyed providers,
    so it could name a model for an org none of whose events reached one, and
    read local-policy for a BYOK org whose rows a model DID grade. It is now
    what the graded rows say: the distinct judge_model over this org's AI-graded
    rows, or local-policy when no model graded any of them."""
    org = make_org(access="demo")
    _ingest(client, org, 3)
    _grade(org["org_id"], 2, graded_by="ai", judge_model="gpt-5.6")
    # a quarantined answer (#231): a model WAS called and refused, stored as
    # graded_by="rules" with its judge_model kept -- ai_graded excludes it, so
    # judge_model must not name it either
    _grade(org["org_id"], 1, graded_by="rules", judge_model="quarantined-model")
    s = client.get("/v1/stats", headers=org["auth"]).json()
    assert s["ai_graded"] == 2 and s["rules_graded"] == 1
    assert s["judge_model"] == "gpt-5.6", (
        "a model graded this org's rows and stats says %r" % s["judge_model"])

    other = make_org(access="demo")                       # a second org: its stats are its own
    _ingest(client, other, 1)
    assert client.get("/v1/stats", headers=other["auth"]).json()["judge_model"] == "local-policy"


def test_judge_model_ignores_a_platform_key_no_event_of_this_org_reached(
        make_org, client, monkeypatch):
    """The other direction: a configured platform key is not evidence that any
    of THIS org's events reached a model. With a Gemini key set and nothing
    AI-graded, the answer is still local-policy; two models across the rows are
    both named."""
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "gemini_api_key", "not-a-real-key")
    org = make_org(access="demo")
    _ingest(client, org, 3)
    _grade(org["org_id"], 1, graded_by="rules")
    assert client.get("/v1/stats", headers=org["auth"]).json()["judge_model"] == "local-policy"
    _grade(org["org_id"], 1, graded_by="ai", judge_model="gemini-2.5-pro")
    _grade(org["org_id"], 1, graded_by="ai", judge_model="qwen-max")
    assert client.get("/v1/stats", headers=org["auth"]).json()["judge_model"] == "gemini-2.5-pro + qwen-max"


def test_a_dual_judge_row_contributes_each_model_once(make_org, client):
    """judge.combine stores a dual-judge verdict's models comma-joined
    ("gemini-2.5-pro,gpt-5.6"). Read as one string, an org with a few
    single-judge rows beside its dual rows would report
    "gemini-2.5-pro + gemini-2.5-pro,gpt-5.6"; each stored string is split
    before the set is built, so every model appears once."""
    org = make_org(access="demo")
    _ingest(client, org, 3)
    _grade(org["org_id"], 2, graded_by="ai", judge_model="gemini-2.5-pro,gpt-5.6")
    _grade(org["org_id"], 1, graded_by="ai", judge_model="gemini-2.5-pro")   # OpenAI timed out
    assert client.get("/v1/stats", headers=org["auth"]).json()["judge_model"] == "gemini-2.5-pro + gpt-5.6"
