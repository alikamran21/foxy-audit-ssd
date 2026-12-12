"""GET /v1/verify/hash/{hash} — single-entry ledger lookup by chain hash (Phase 2).

Backs the dashboard "paste any hash to check status" card with real data instead of
the old client-side mockLedger. Covers hit / miss / org-isolation / tamper.
"""
from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from sqlalchemy import text

from app.db import engine

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _rows(n):
    return [{"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"),
             "token_count": 10 * i + 5, "policy_tag": "chat"} for i in range(1, n + 1)]


def _seed(client, org, n=3):
    assert client.post("/v1/logs/batch", json=_rows(n), headers=org["auth"]).status_code == 202
    return sorted(client.get("/v1/logs?limit=50", headers=org["auth"]).json()["items"],
                  key=lambda x: x["seq"])


def test_hash_lookup_hit(make_org, client):
    org = make_org(access="demo")
    items = _seed(client, org, 3)
    h = items[1]["chain_hash"]
    r = client.get(f"/v1/verify/hash/{h}", headers=org["auth"])
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["found"] is True
    assert d["seq"] == items[1]["seq"]
    assert d["chain_hash"] == h
    assert d["verified"] is True
    assert d["status"] in ("safe", "pending", "breach", "flag")


def test_hash_lookup_miss(make_org, client):
    org = make_org(access="demo")
    _seed(client, org, 2)
    r = client.get(f"/v1/verify/hash/{_h('does-not-exist')}", headers=org["auth"])
    assert r.status_code == 200, r.text
    assert r.json()["found"] is False


def test_hash_lookup_is_org_scoped(make_org, client):
    """Org B cannot resolve org A's hash (org filter + RLS)."""
    a = make_org(access="demo")
    b = make_org(access="demo")
    h = _seed(client, a, 2)[0]["chain_hash"]
    assert client.get(f"/v1/verify/hash/{h}", headers=a["auth"]).json()["found"] is True
    assert client.get(f"/v1/verify/hash/{h}", headers=b["auth"]).json()["found"] is False


def test_hash_lookup_reports_tampered(make_org, client):
    """A tampered row is still found by its (unchanged) hash but reports verified=False."""
    org = make_org(access="demo")
    items = _seed(client, org, 3)
    h = items[1]["chain_hash"]
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE audit_logs SET token_count = 999 "
                 "WHERE org_id = :o AND chain_hash = :h"),
            {"o": org["org_id"], "h": h})
    d = client.get(f"/v1/verify/hash/{h}", headers=org["auth"]).json()
    assert d["found"] is True
    assert d["verified"] is False
    assert d["status"] == "tampered"


# -- #545 · the status says what the Passport counts: unknown and escalated are not "safe" ----------------------------


def _grade(org, seq, verdict, status="graded"):
    """The worker's write-back, by hand: `gemini_verdict` and `grading_status` are not in the chain hash."""
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET grading_status = :s, gemini_verdict = CAST(:v AS jsonb) "
                          "WHERE org_id = :o AND seq = :q"),
                     {"s": status, "v": None if verdict is None else json.dumps(verdict),
                      "o": org["org_id"], "q": seq})


@pytest.mark.parametrize("verdict,grading,status", [
    ({"decision": "clean", "policy_breach": False, "reason": "metadata looks normal"}, "graded", "safe"),
    ({"decision": "unknown", "policy_breach": False, "reason": "could not tell"}, "graded", "unknown"),
    ({"decision": "clean", "policy_breach": False, "reason": "evaluator_unavailable: timeout"}, "graded", "unknown"),
    ({"decision": "clean", "policy_breach": False, "reason": "evaluator_unknown: quarantined"}, "graded", "unknown"),
    ({"decision": "human_review", "policy_breach": False, "reason": "escalated"}, "graded", "human_review"),
    ({"decision": "unknown", "policy_breach": True, "reason": "a concern it could not settle"}, "graded", "breach"),
    (None, "failed", "flag"),
    (None, "pending", "pending"),
], ids=["safe", "unknown-decision", "evaluator-unavailable", "evaluator-unknown", "escalated",
        "breach-keeps-first-place", "failed", "pending"])
def test_the_status_reports_the_decision_as_the_passport_counts_it(make_org, client, verdict, grading, status):
    """`verify_hash` called every graded row without `policy_breach` "safe", an undetermined or escalated one
    included, which the Passport excludes from compliant. It now names them by the Passport's own rule
    (`app.verdicts`); a breach keeps first place, as the card already said."""
    org = make_org(access="demo")
    item = _seed(client, org, 1)[0]
    _grade(org, item["seq"], verdict, grading)
    d = client.get(f"/v1/verify/hash/{item['chain_hash']}", headers=org["auth"]).json()
    assert (d["verified"], d["status"]) == (True, status), d


def test_an_enforcement_row_says_blocked_as_the_ledger_does(make_org, client):
    """#545 · a prompt the host blocked was "safe" on this card while the ledger row said "blocked"."""
    org = make_org(access="demo")
    event = {"event_id": str(uuid.uuid4()), "prompt_hash": "a" * 64, "response_hash": "c" * 64, "token_count": 0,
             "policy_tag": "hipaa", "event_type": "blocked", "pii_signals": ["phi"],
             "event_metadata": {"decision": "blocked", "blocked_reason": "phi", "policy_rules": ["phi.ssn_pattern"]}}
    assert client.post("/v1/logs/batch", json=[event], headers=org["auth"]).status_code == 202
    (item,) = client.get("/v1/logs?limit=5", headers=org["auth"]).json()["items"]
    _grade(org, item["seq"], {"decision": "blocked", "policy_breach": False, "graded_by": "host_enforcement",
                              "reason": "host_blocked_egress:phi"})
    d = client.get(f"/v1/verify/hash/{item['chain_hash']}", headers=org["auth"]).json()
    assert (d["verified"], d["status"]) == (True, "blocked"), d


# -- #605 · the owner (2026-10-24): enforcement first, on the card as in the ledger --------------------------------


def _enforced(client, org, event_type):
    event = {"event_id": str(uuid.uuid4()), "prompt_hash": "a" * 64, "response_hash": "c" * 64, "token_count": 0,
             "policy_tag": "hipaa", "event_type": event_type, "pii_signals": ["phi"],
             "event_metadata": {"decision": event_type, "blocked_reason": "phi", "policy_rules": ["phi.ssn_pattern"]}}
    assert client.post("/v1/logs/batch", json=[event], headers=org["auth"]).status_code == 202
    (item,) = client.get("/v1/logs?limit=5", headers=org["auth"]).json()["items"]
    return item


@pytest.mark.parametrize("event_type,verdict,grading,status", [
    ("blocked", {"decision": "breach", "policy_breach": True, "reason": "phi"}, "graded", "blocked"),
    ("redacted", {"decision": "breach", "policy_breach": True, "reason": "phi"}, "graded", "redacted"),
    ("response_blocked", {"decision": "unknown", "policy_breach": True, "reason": "x"}, "graded", "blocked"),
    ("blocked", None, "pending", "blocked"),
    ("redacted", None, "pending", "redacted"),
    ("blocked", None, "failed", "blocked"),
], ids=["blocked-over-breach", "redacted-over-breach", "response-blocked-over-breach", "blocked-not-yet-graded",
        "redacted-not-yet-graded", "blocked-grading-failed"])
def test_an_enforcement_row_reads_as_its_enforcement_whatever_its_grade(make_org, client, event_type, verdict,
                                                                        grading, status):
    """The ledger (`verdictOf`, the desktop's `verdict_of`) names an enforcement row by what Foxy did to the data
    before any grade; the card put a breach first and called an ungraded blocked row "pending", so one record read
    two ways. The owner's order: enforcement, then breach, unknown, review, safe."""
    org = make_org(access="demo")
    item = _enforced(client, org, event_type)
    _grade(org, item["seq"], verdict, grading)
    d = client.get(f"/v1/verify/hash/{item['chain_hash']}", headers=org["auth"]).json()
    assert (d["verified"], d["status"]) == (True, status), d


def test_a_tampered_enforcement_row_still_says_tampered(make_org, client):
    """Integrity outranks everything, the enforcement order included."""
    org = make_org(access="demo")
    item = _enforced(client, org, "blocked")
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET token_count = 999 WHERE org_id = :o AND seq = :q"),
                     {"o": org["org_id"], "q": item["seq"]})
    d = client.get(f"/v1/verify/hash/{item['chain_hash']}", headers=org["auth"]).json()
    assert (d["verified"], d["status"]) == (False, "tampered"), d


# -- L28 · #613 · D2 (a): the card reads the verdict as both ledgers' badges do, whatever the grading status ----------

@pytest.mark.parametrize("verdict,grading,status", [
    ({"decision": "breach", "policy_breach": True, "reason": "phi"}, "pending", "breach"),
    ({"decision": "unknown", "policy_breach": False, "reason": "could not tell"}, "failed", "unknown"),
    ({"decision": "human_review", "policy_breach": False, "reason": "escalated"}, "in_progress", "human_review"),
], ids=["breach-pending", "unknown-failed", "escalated-in-progress"])
def test_a_verdict_names_the_row_whatever_its_grading_status(make_org, client, verdict, grading, status):
    """`verdictOf` and `verdict_of` badge a row from its verdict before they look at its grading status; the card
    asked for `graded` first, so a row keeping a verdict while not graded read pending or flag here and breach,
    unknown or human review in both ledgers. No path writes such a row today (the worker writes a verdict only with
    `graded`, and a dead-letter re-queue takes only failed rows, which have none): one rule, so none ever splits."""
    org = make_org(access="demo")
    item = _seed(client, org, 1)[0]
    _grade(org, item["seq"], verdict, grading)
    d = client.get(f"/v1/verify/hash/{item['chain_hash']}", headers=org["auth"]).json()
    assert (d["verified"], d["status"]) == (True, status), d
