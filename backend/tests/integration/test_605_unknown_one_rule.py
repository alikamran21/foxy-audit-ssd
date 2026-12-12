"""#605 · the ledger's unknown is `verdicts.is_unknown`, the rule the card, the Passport and both ledgers' badges read:
the stats count it as such; the filter lists the rows the badge calls unknown, which leaves out what the owner's order
ranks above it (an enforcement row, a breach).

`logs._UNKNOWN` (the stats' count) tested the decision and `evaluator_unavailable` reasons but not
`evaluator_unknown:`, and the ledger's Unknown filter tested the decision alone. A row the badge calls unknown
could then be counted as known, or be missing from the filter that exists to find it. No row the code writes
today reaches the gap (`judge._quarantine` always writes `decision="unknown"`), so the rows here are crafted.
"""
from __future__ import annotations

import hashlib
import json

from sqlalchemy import text

from app import verdicts
from app.db import engine

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731

VERDICTS = [
    {"decision": "clean", "policy_breach": False, "reason": "evaluator_unknown:empty_or_low_confidence_reason"},
    {"decision": "clean", "policy_breach": False, "reason": "evaluator_unavailable: timeout"},
    {"decision": "unknown", "policy_breach": False, "reason": "could not tell"},
    {"decision": "clean", "policy_breach": False, "reason": "metadata looks normal"},
]


def _seed(client, org):
    rows = [{"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"), "token_count": 5, "policy_tag": "chat"}
            for i in range(len(VERDICTS))]
    assert client.post("/v1/logs/batch", json=rows, headers=org["auth"]).status_code == 202
    items = sorted(client.get("/v1/logs?limit=50", headers=org["auth"]).json()["items"], key=lambda x: x["seq"])
    with engine.begin() as conn:
        for item, verdict in zip(items, VERDICTS):
            conn.execute(text("UPDATE audit_logs SET grading_status = 'graded', gemini_verdict = CAST(:v AS jsonb) "
                              "WHERE org_id = :o AND seq = :q"),
                         {"v": json.dumps(verdict), "o": org["org_id"], "q": item["seq"]})
    return items


def test_the_stats_count_an_unknown_by_the_one_rule(make_org, client):
    org = make_org(access="demo")
    _seed(client, org)
    want = sum(verdicts.is_unknown(v) for v in VERDICTS)
    got = client.get("/v1/stats", headers=org["auth"]).json()["evaluator_unknown"]
    assert got == want == 3, (got, want)


def test_the_unknown_filter_finds_every_row_the_badge_calls_unknown(make_org, client):
    org = make_org(access="demo")
    items = _seed(client, org)
    want = {item["seq"] for item, v in zip(items, VERDICTS) if verdicts.is_unknown(v)}
    got = {i["seq"] for i in client.get("/v1/logs?limit=50&verdict=unknown", headers=org["auth"]).json()["items"]}
    assert got == want, (got, want)


def test_the_unknown_filter_leaves_out_a_row_the_badge_ranks_above_unknown(make_org, client):
    """Code review of L22: the owner's order puts enforcement and breach above unknown, so a row that is both
    undetermined and a breach badges "breach", and a blocked row badges "blocked"; the filter listed both under
    Unknown. It lists what the badge calls unknown, and nothing it calls something else."""
    import uuid as _uuid
    org = make_org(access="demo")
    blocked = {"event_id": str(_uuid.uuid4()), "prompt_hash": _h("pb"), "response_hash": _h("rb"), "token_count": 0,
               "policy_tag": "hipaa", "event_type": "blocked", "pii_signals": ["phi"],
               "event_metadata": {"decision": "blocked", "blocked_reason": "phi", "policy_rules": ["phi.x"]}}
    plain = [{"prompt_hash": _h(f"q{i}"), "response_hash": _h(f"s{i}"), "token_count": 5, "policy_tag": "chat"}
             for i in range(2)]
    assert client.post("/v1/logs/batch", json=[blocked, *plain], headers=org["auth"]).status_code == 202
    items = sorted(client.get("/v1/logs?limit=50", headers=org["auth"]).json()["items"], key=lambda x: x["seq"])
    graded = {
        items[0]["seq"]: {"decision": "unknown", "policy_breach": False, "reason": "could not tell"},   # blocked
        items[1]["seq"]: {"decision": "unknown", "policy_breach": True, "reason": "evaluator_unavailable: t"},
        items[2]["seq"]: {"decision": "unknown", "policy_breach": False, "reason": "could not tell"},
    }
    with engine.begin() as conn:
        for seq, verdict in graded.items():
            conn.execute(text("UPDATE audit_logs SET grading_status = 'graded', gemini_verdict = CAST(:v AS jsonb) "
                              "WHERE org_id = :o AND seq = :q"),
                         {"v": json.dumps(verdict), "o": org["org_id"], "q": seq})
    got = {i["seq"] for i in client.get("/v1/logs?limit=50&verdict=unknown", headers=org["auth"]).json()["items"]}
    assert got == {items[2]["seq"]}, (got, [i["seq"] for i in items])
