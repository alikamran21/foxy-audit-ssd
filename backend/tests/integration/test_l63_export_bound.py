"""L63 · #670, the account export's `proof_checks` bound (f5-live-proof.md, Amendment 14).

`GET /v1/account/export` carried every Live proof result the workspace holds, up to 400 days (about 86,400 rows and
46 MB of JSON, built in memory in the request). It now carries the last 30 days of results, each still recomputable;
its scope says so and names the evidence pack and its route for the rest. `judge_payload_daily` and
`deletion_receipts` stay whole: one row per day, and one per kind per day.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app import proof
from tests.integration.l63_helpers import add_receipt, add_result


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def test_the_export_holds_the_last_thirty_days_of_results_and_says_where_the_rest_are(make_org, login):
    org = make_org(access="demo")
    old = add_result(org["org_id"], "chain", _now() - timedelta(days=31))
    kept = add_result(org["org_id"], "grading", _now() - timedelta(days=29))
    add_receipt(org["org_id"], "login_events", _now() - timedelta(days=100))
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/account/export").json()
    hashes = [p["evidence_hash"] for p in body["proof_checks"]]
    assert kept in hashes and old not in hashes, hashes
    (row,) = body["proof_checks"]
    assert row["evidence_hash"] == proof.evidence_hash(
        check=row["check"], org_id=uuid.UUID(org["org_id"]), result=row["result"], ran_at=row["ran_at"],
        period_start=row["period_start"], period_end=row["period_end"], evidence=row["evidence"])
    note = body["export_scope"]["proof_checks_note"]
    assert "30 days" in note and "evidence pack" in note and "/v1/proof/evidence-pack" in note, note
    assert body["export_scope"]["proof_checks_days"] == 30
    assert len(body["deletion_receipts"]) == 1, "receipts stay whole"
    assert "proof_checks" in body["export_scope"]["statement"]
