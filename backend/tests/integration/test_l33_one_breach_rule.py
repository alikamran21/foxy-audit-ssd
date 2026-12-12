"""L33 · #619 · one breach rule in every count: the owner's D2 (2026-10-28), the badge wins everywhere.

A row the host blocked or redacted is not a breach in any count, whatever its verdict says, as both ledgers' badges
read it (`logs._CATEGORY`). Since L28 `/v1/stats` counted that way while the Threats analytics, `/v1/usage`, the bell,
the breach feed, the staff console's tenant counts, the usage rollup, the weekly digest, the judge's 7-day history and
the Passport counted `policy_breach` alone, so one row read N on the Overview tile and N+1 elsewhere.

The fixture holds one plain breach and three enforcement rows whose verdicts say breach (blocked, redacted, a withheld
response), beside a clean row and a blocked row with its own verdict: every surface must say 1.

Also here: `total_logged` is the mix's sum, and each day of `activity_7d` carries its rows by the badge's category,
so the 7-day bar's tone is the badges' word for the day (a day of blocked rows is not "clean").
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import usage, verdicts, worker
from app.db import SessionLocal, engine
from app.user_notifications import _WEEK_TOTALS_SQL

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731
_BREACH = {"decision": "breach", "policy_breach": True, "reason": "phi", "risk_score": 80}

#: (event_type, gemini_verdict), every row graded
ROWS = [
    (None, _BREACH),                                                                           # the one breach
    ("redacted", _BREACH),                                                                     # redacted, breach verdict
    ("blocked", _BREACH),                                                                      # blocked, breach verdict
    ("response_blocked", _BREACH),                                                             # withheld, breach verdict
    (None, {"decision": "clean", "policy_breach": False, "reason": "ok", "risk_score": 0}),     # clean
    ("blocked", {"decision": "blocked", "policy_breach": False, "reason": "host_blocked:phi", "risk_score": 0}),
]


def _seed(client, org) -> None:
    batch = []
    for i, (event_type, _v) in enumerate(ROWS):
        item = {"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"), "token_count": 5, "policy_tag": "chat",
                "agent": "gpt-x"}
        if event_type:
            item.update(event_id=str(uuid.uuid4()), event_type=event_type, pii_signals=["phi"],
                        event_metadata={"decision": event_type, "blocked_reason": "phi", "policy_rules": ["phi.x"]})
        batch.append(item)
    assert client.post("/v1/logs/batch", json=batch, headers=org["auth"]).status_code == 202
    items = sorted(client.get("/v1/logs?limit=100", headers=org["auth"]).json()["items"], key=lambda x: x["seq"])
    assert len(items) == len(ROWS)
    with engine.begin() as conn:
        for item, (_et, verdict) in zip(items, ROWS):
            conn.execute(text("UPDATE audit_logs SET grading_status = 'graded', gemini_verdict = CAST(:v AS jsonb), "
                              "graded_at = now() WHERE org_id = :o AND seq = :q"),
                         {"v": json.dumps(verdict), "o": org["org_id"], "q": item["seq"]})


@pytest.fixture
def seeded(make_org, client):
    org = make_org(access="demo")
    _seed(client, org)
    return org


def test_the_rule_in_python_and_in_sql(seeded):
    """`verdicts.is_breach` and `verdicts.BREACH_SQL` name the same rows; a NULL event type is no enforcement."""
    assert [verdicts.is_breach(v, et) for et, v in ROWS] == [True, False, False, False, False, False]
    assert verdicts.is_breach(_BREACH, None) and not verdicts.is_breach(None, None)
    with engine.connect() as conn:
        n = conn.execute(text(f"SELECT count(*) FILTER (WHERE {verdicts.BREACH_SQL}) FROM audit_logs "
                              "WHERE org_id = :o"), {"o": seeded["org_id"]}).scalar_one()
    assert n == 1


def test_stats_says_one_and_its_total_is_the_mix(client, seeded):
    s = client.get("/v1/stats", headers=seeded["auth"]).json()
    assert s["breaches"] == s["verdict_mix"]["breach"] == 1
    assert s["total_logged"] == sum(s["verdict_mix"].values()) == len(ROWS)
    assert (s["blocked"], s["redacted"], s["response_blocked"]) == (2, 1, 1)


def test_each_day_carries_its_rows_by_the_badges_category(client, seeded):
    """The bar's tone reads these: today holds one breach, three blocked (a withheld response is badged blocked),
    one redacted and one clean, out of six graded rows."""
    days = client.get("/v1/stats", headers=seeded["auth"]).json()["activity_7d"]
    assert len(days) == 1, days
    d = days[0]
    assert {k: d[k] for k in ("count", "breaches", "blocked", "redacted", "unknown", "human_review", "clean")} == \
        {"count": 6, "breaches": 1, "blocked": 3, "redacted": 1, "unknown": 0, "human_review": 0, "clean": 1}


def test_the_threats_analytics_say_one(client, seeded):
    auth = seeded["auth"]
    t = client.get("/v1/analytics/threats", headers=auth).json()
    assert t["total_threats"] == 1 and [p["count"] for p in t["top_policies"]] == [1]
    assert len(t["recent_high_risk"]) == 1
    assert sum(d["total"] for d in client.get("/v1/analytics/timeseries?days=7", headers=auth).json()["days"]) == 1
    assert [a["count"] for a in client.get("/v1/analytics/by-agent", headers=auth).json()["agents"]] == [1]


def test_usage_the_feed_and_the_bell_say_one(client, seeded, login):
    auth = seeded["auth"]
    assert sum(d["breach_count"] for d in client.get("/v1/usage?days=7", headers=auth).json()["days"]) == 1
    assert len(client.get("/v1/logs/breaches", headers=auth).json()) == 1
    c = login(seeded["admin_email"], seeded["admin_password"], with_step_up=False)
    bell = c.get("/v1/notifications?kind=breach").json()
    assert bell["total"] == 1, bell


def test_the_judges_history_the_rollup_and_the_digest_say_one(seeded):
    with SessionLocal() as db:
        assert worker._org_history(db, seeded["org_id"])["recent_breaches"] == 1
        usage.rollup_recent(db)
        assert db.execute(text("SELECT sum(breach_count) FROM usage_daily WHERE org_id = :o"),
                          {"o": seeded["org_id"]}).scalar_one() == 1
        now = datetime.now(timezone.utc)
        row = db.execute(_WEEK_TOTALS_SQL, {"oid": uuid.UUID(seeded["org_id"]), "start": now - timedelta(days=1),
                                            "end": now + timedelta(days=1)}).mappings().first()
        assert row["breaches"] == 1


def test_the_staff_console_says_one(client, seeded, make_staff, staff_login):
    staff = make_staff("viewer")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    oid = seeded["org_id"]
    with SessionLocal() as db:
        usage.rollup_recent(db)
    assert c.get(f"/admin/v1/organizations/{oid}").json()["breaches"] == 1
    over = c.get(f"/admin/v1/organizations/{oid}/overview").json()
    assert over["breaches"] == 1 and sum(p["breaches"] for p in over["usage"]) == 1
    assert c.get(f"/admin/v1/organizations/{oid}/breaches").json()["total"] == 1
    page = c.get(f"/admin/v1/organizations/{oid}/logs?limit=50").json()
    assert sum(1 for i in page["items"] if i["breach"]) == 1
    assert c.get(f"/admin/v1/organizations/{oid}/logs?breaches_only=true").json()["total"] == 1


def test_the_passport_says_one_and_counts_the_controls_compliant(client, seeded, monkeypatch):
    """Section 02 already said a prevented egress is never a breach; the figures now agree with it."""
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7 stub %%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    assert client.post("/v1/passport", headers=seeded["auth"]).status_code == 200
    html = captured["html"]
    assert re.search(r"<dt>Breaches</dt><dd>(\d+)</dd>", html).group(1) == "1"
    assert re.search(r'<div class="v">(\d+)</div><div class="l">Compliant</div>', html).group(1) == "5"
