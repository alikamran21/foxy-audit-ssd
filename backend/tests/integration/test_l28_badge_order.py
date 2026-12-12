"""L28 · #613 · one badge order for every Ledger filter and every `/v1/stats` count, and `verdict_mix`.

Both ledgers badge a row by one order (the dashboard's `verdictOf`, the desktop's `verdict_of`): enforcement event
types first (blocked, redacted, a withheld response), then a breach, then an unknown, then an escalation, then any
other graded row as safe, a failed one as flag, the rest as pending. The Unknown filter already followed it (#605); the
Breach, Clean and Human review filters and the stats' `evaluator_unknown` and `human_review` did not, so a filter and
a badge could disagree about one row, and the Ledger's donut, which derives Clean by subtracting overlapping counts,
totalled 8 for 6 records. MAIN's amendment (2026-10-27): one classification in `logs.py` used by every filter and
count; `verdict_mix`, one category per row, summing to the records; `evaluator_unknown` and `human_review` keep their
names and become one category per row.

The fixture is crafted to hold every overlap at once, and `_badge` below is `verdictOf` in Python, the oracle.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import uuid

import pytest
from sqlalchemy import text

from app.db import engine

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731

_ENF = {"blocked": "blocked", "redacted": "redacted", "response_blocked": "blocked"}

#: (event_type, grading_status, gemini_verdict): every overlap the review named, and one of each plain kind
ROWS = [
    (None, "graded", {"decision": "clean", "policy_breach": False, "reason": "ok"}),                       # clean
    (None, "graded", {"decision": "breach", "policy_breach": True, "reason": "phi"}),                      # breach
    (None, "graded", {"decision": "unknown", "policy_breach": True, "reason": "evaluator_unavailable: t"}),  # breach, unknown reason
    (None, "graded", {"decision": "clean", "policy_breach": True, "reason": "rules said so"}),             # breach, clean decision
    (None, "graded", {"decision": "unknown", "policy_breach": False, "reason": "could not tell"}),         # unknown
    (None, "graded", {"decision": "human_review", "policy_breach": False, "reason": "ask a person"}),      # human review
    (None, "graded", {"decision": "human_review", "policy_breach": False, "reason": "evaluator_unknown:x"}),  # unknown, escalated
    ("blocked", "pending", None),                                                                         # blocked, still pending
    ("blocked", "graded", {"decision": "blocked", "policy_breach": False, "reason": "host_blocked:phi"}),   # blocked, graded
    ("redacted", "graded", {"decision": "redacted", "policy_breach": False, "reason": "host_redacted:pii"}),  # redacted
    ("redacted", "graded", {"decision": "breach", "policy_breach": True, "reason": "phi"}),                # redacted, breach verdict
    ("response_blocked", "pending", None),                                                                # withheld response
    (None, "pending", None),                                                                              # pending
    (None, "failed", None),                                                                               # failed
]


def _badge(event_type, status, verdict) -> str:
    """`verdictOf` (foxy-dashboard/foxy-audit-premium.html), with `safe` named `clean` and `flag` named `failed`."""
    if event_type in _ENF:
        return _ENF[event_type]
    v = verdict or {}
    if v.get("policy_breach"):
        return "breach"
    reason = str(v.get("reason") or "")
    if reason.startswith("evaluator_unavailable") or reason.startswith("evaluator_unknown") or v.get("decision") == "unknown":
        return "unknown"
    if v.get("decision") == "human_review":
        return "human_review"
    if status == "graded":
        return "clean"
    return "failed" if status == "failed" else "pending"


def _seed(client, org) -> dict:
    """The fixture's rows, ingested then set as listed; {seq: badge}."""
    batch = []
    for i, (event_type, _status, _verdict) in enumerate(ROWS):
        item = {"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"), "token_count": 5, "policy_tag": "chat"}
        if event_type:
            item.update(event_id=str(uuid.uuid4()), event_type=event_type, pii_signals=["phi"],
                        event_metadata={"decision": event_type, "blocked_reason": "phi", "policy_rules": ["phi.x"]})
        batch.append(item)
    assert client.post("/v1/logs/batch", json=batch, headers=org["auth"]).status_code == 202
    items = sorted(client.get("/v1/logs?limit=100", headers=org["auth"]).json()["items"], key=lambda x: x["seq"])
    assert len(items) == len(ROWS)
    with engine.begin() as conn:
        for item, (_et, status, verdict) in zip(items, ROWS):
            conn.execute(text("UPDATE audit_logs SET grading_status = :s, gemini_verdict = CAST(:v AS jsonb), "
                              "graded_at = CASE WHEN :g THEN now() END WHERE org_id = :o AND seq = :q"),
                         {"s": status, "g": status == "graded", "v": json.dumps(verdict) if verdict is not None else None,
                          "o": org["org_id"], "q": item["seq"]})
    return {item["seq"]: _badge(*row) for item, row in zip(items, ROWS)}


@pytest.fixture
def seeded(make_org, client):
    org = make_org(access="demo")
    return org, _seed(client, org)


@pytest.mark.parametrize("name", ["breach", "clean", "human_review", "unknown", "blocked", "redacted"])
def test_each_filter_returns_exactly_the_rows_the_badge_names(client, seeded, name):
    org, badges = seeded
    got = {i["seq"] for i in client.get(f"/v1/logs?limit=100&verdict={name}", headers=org["auth"]).json()["items"]}
    assert got == {s for s, b in badges.items() if b == name}, (name, got)


def test_the_pending_filter_returns_the_unfinished_rows_the_badge_does_not_name_otherwise(client, seeded):
    """Pending keeps the failed rows (their badge, flag, has no filter of its own) and loses the enforcement rows,
    which the badge names blocked whatever their grading."""
    org, badges = seeded
    got = {i["seq"] for i in client.get("/v1/logs?limit=100&verdict=pending", headers=org["auth"]).json()["items"]}
    assert got == {s for s, b in badges.items() if b in ("pending", "failed")}, got


def test_verdict_mix_has_one_category_per_row_and_sums_to_the_records(client, seeded):
    org, badges = seeded
    s = client.get("/v1/stats", headers=org["auth"]).json()
    want = {k: list(badges.values()).count(k) for k in
            ("clean", "blocked", "breach", "redacted", "pending", "failed", "unknown", "human_review")}
    assert s["verdict_mix"] == want, s["verdict_mix"]
    assert sum(s["verdict_mix"].values()) == s["total_logged"] == len(ROWS)


def test_a_workspace_with_no_rows_gets_all_eight_categories_at_zero(client, make_org):
    """L28 rework 1 · what `schemas.StatsResponse.verdict_mix` says: never `{}`, always the eight keys."""
    org = make_org(access="demo")
    mix = client.get("/v1/stats", headers=org["auth"]).json()["verdict_mix"]
    assert mix == dict.fromkeys(("clean", "blocked", "breach", "redacted", "pending", "failed", "unknown",
                                 "human_review"), 0), mix


def test_evaluator_unknown_and_human_review_are_one_category_per_row(client, seeded):
    org, badges = seeded
    s = client.get("/v1/stats", headers=org["auth"]).json()
    assert (s["evaluator_unknown"], s["human_review"]) == (s["verdict_mix"]["unknown"], s["verdict_mix"]["human_review"])


def test_breaches_and_each_days_breaches_are_the_breach_badge(client, seeded):
    """L28 rework 1 (MAIN's gate): `breaches` and `activity_7d`'s per-day `breaches` counted `graded AND
    policy_breach`, so the Breaches tile and the day's bar counted the graded redacted row with a breach verdict
    that the Breach slice, the Breach filter and its badge (redacted) leave out. All four now say one number."""
    org, badges = seeded
    s = client.get("/v1/stats", headers=org["auth"]).json()
    filtered = client.get("/v1/logs?limit=100&verdict=breach", headers=org["auth"]).json()["items"]
    want = list(badges.values()).count("breach")
    assert s["breaches"] == s["verdict_mix"]["breach"] == len(filtered) == want, (s["breaches"], s["verdict_mix"])
    # every fixture row was written today and every breach-badged row in it is graded: one bar holds them all
    assert sum(d["breaches"] for d in s["activity_7d"]) == want, s["activity_7d"]


def test_the_old_subtraction_on_the_new_numbers_never_paints_more_than_mix_clean(client, seeded):
    """The web's derivation before L28 and desktop 1.18.0's (`ledger_data.verdict_slices`): Clean by subtraction,
    clamped at 0. On the new one-category numbers it can only fall short of the true clean, never exceed it: no
    non-pass row is painted green on an old desktop."""
    org, _ = seeded
    s = client.get("/v1/stats", headers=org["auth"]).json()
    g = s["grading"]
    old = max(0, g["graded"] - s["breaches"] - (s["blocked"] + s["response_blocked"]) - s["redacted"]
              - s["evaluator_unknown"] - s["human_review"])
    assert old <= s["verdict_mix"]["clean"], (old, s["verdict_mix"])


def test_the_passports_compliant_events_are_mix_clean_plus_graded_enforcement(client, seeded, monkeypatch):
    """The Passport counts a graded row compliant unless it is a breach, an unknown or an escalation
    (`passport.generate_passport`), so a graded blocked or redacted row, a control that worked, is compliant there,
    while the badge, and `verdict_mix`, name it blocked or redacted. The two agree up to exactly those rows. L33 ·
    #619 · D2 (the badge wins everywhere): an enforcement row whose verdict is a breach is no breach in the Passport
    either (`verdicts.is_breach`), so it is one of those rows; before L33 the Passport counted it a breach."""
    org, _ = seeded
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7 stub %%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    compliant = int(re.search(r'<div class="v">(\d+)</div><div class="l">Compliant</div>', captured["html"]).group(1))
    # a graded enforcement row the Passport counts compliant: one that is no breach, unknown or escalation
    from app import verdicts
    graded_enforcement = sum(1 for et, st, v in ROWS if et in _ENF and st == "graded" and not (
        verdicts.is_breach(v, et) or verdicts.is_unknown(v or {}) or verdicts.is_escalated(v or {})))
    assert graded_enforcement == 3   # the redacted row with a breach verdict is one of them (L33)

    mix = client.get("/v1/stats", headers=org["auth"]).json()["verdict_mix"]
    assert compliant == mix["clean"] + graded_enforcement, (compliant, mix, graded_enforcement)
