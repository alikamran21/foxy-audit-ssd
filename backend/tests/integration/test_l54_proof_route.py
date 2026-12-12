"""L54 · `GET /v1/proof` and the staff alert on a `fail` (f5-live-proof.md, Amendment 1, 9).

`GET /v1/proof` answers the latest result of each of the ten checks, in a fixed order, each with its evidence and
`evidence_hash` and the fields that hash is taken over, so a reader can recompute it. A check that never ran is
`not_run` with nulls; a workspace with no records gets its six record checks as `not_run` with `{"records": 0}`. It
is in `auth._GATE_EXEMPT_READS` (GET only): a locked workspace still reads the proof of the records it holds. No
sentence comes from
the API; the words are L55's.

The staff alert: one `alert_operators_once` marker per check, `ops.proof_fail.<check>`, keyed on the failing count and
a hash of the failing workspaces (or `platform`), cleared on a clean pass, so a new set of failures alerts again.
Each notice's `target_type` is `proof.<check>`.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain

ORDER = ["chain", "anchor", "local_checks", "grading", "capture", "retention", "restore", "isolation", "keys",
         "egress", "judge_payload", "deletion", "site_security", "evidence_pack"]   # L56 `egress`, L62 three, L63 one
ENTRY = ["check", "scope", "workspace", "result", "ran_at", "period_start", "period_end", "evidence", "evidence_hash"]


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


_TICK = iter(range(1, 10_000))


def _pass(now=None):
    """One pass, each a second later than the last: production's are an hour apart, and two results of one check
    made in the same second would tie on `ran_at`."""
    from app import proof
    proof._GENESIS_DONE.clear()
    proof.run_pass(get_settings(), now or _now() + timedelta(seconds=next(_TICK)))


def test_before_any_pass_every_check_is_not_run_with_nulls(make_org, client):
    org = make_org(access="demo")
    body = client.get("/v1/proof", headers=org["auth"]).json()
    assert list(body) == ["records", "generated_at", "checks"] and body["records"] == 0, body
    assert [c["check"] for c in body["checks"]] == ORDER
    for c in body["checks"]:
        assert list(c) == ENTRY and c["result"] == "not_run" and c["ran_at"] is None, c
        assert c["evidence_hash"] is None
        record_check = c["check"] in ("chain", "anchor", "local_checks", "grading", "capture", "egress",
                                      "judge_payload")                                       # L56, L62
        assert c["evidence"] == ({"records": 0} if record_check else None), c
        assert c["scope"] == ("platform" if c["check"] in ("retention", "restore", "isolation", "site_security")
                              else "workspace")


@pytest.mark.parametrize("offset", [timedelta(minutes=-30), timedelta(hours=1)],
                         ids=["before_the_evidence_pack_hour", "after_the_evidence_pack_hour"])
def test_after_a_pass_each_entry_is_the_latest_and_its_hash_recomputes(make_org, client, offset):
    """#732 (L70) · the pass ran at the wall clock, and check 16 (`evidence_pack`) records nothing before
    `EVIDENCE_PACK_HOUR` UTC by design, so this failed between 00:00 and 02:00 UTC. It runs at a fixed instant of
    today, 30 minutes before that hour or one hour after, with the records seeded 5 minutes before the pass and the
    older row 2 hours before it, as they stand at the wall clock (L70's Step 0 measured every other check's result
    and evidence there as at the wall clock). Before the hour `evidence_pack` answers `not_run` with nulls."""
    from app import proof
    at = datetime.now(timezone.utc).replace(hour=proof.EVIDENCE_PACK_HOUR, minute=0, second=0, microsecond=0) + offset
    org = make_org(access="demo")
    seed_chain(org["org_id"], 3, created_at=at - timedelta(minutes=5))
    _pass(at)
    with engine.begin() as conn:                      # an older row must not be the one answered
        conn.execute(text("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, evidence, "
                          "evidence_hash) VALUES (:i, :o, 'grading', 'fail', :at, '{}', :h)"),
                     {"i": uuid.uuid4(), "o": org["org_id"], "at": at - timedelta(hours=2), "h": "0" * 64})
    body = client.get("/v1/proof", headers=org["auth"]).json()
    assert body["records"] == 3
    by = {c["check"]: c for c in body["checks"]}
    assert by["chain"]["result"] == "pass" and by["grading"]["result"] == "pass", body
    for c in body["checks"]:
        assert c["workspace"] == (None if c["scope"] == "platform" else org["org_id"]), c
        if c["check"] == "evidence_pack" and offset < timedelta(0):
            assert c["result"] == "not_run" and c["ran_at"] is None and c["evidence_hash"] is None, c
            assert c["evidence"] is None and c["period_start"] is None and c["period_end"] is None, c
            continue
        assert c["ran_at"] == proof.canonical_time(at), c
        want = proof.evidence_hash(check=c["check"], org_id=c["workspace"], result=c["result"], ran_at=c["ran_at"],
                                   period_start=c["period_start"], period_end=c["period_end"],
                                   evidence=c["evidence"])
        assert c["evidence_hash"] == want, c


def test_a_workspace_reads_only_its_own_results(make_org, client):
    a, b = make_org(access="demo"), make_org(access="demo")
    seed_chain(a["org_id"], 2)
    _pass()
    by = {c["check"]: c for c in client.get("/v1/proof", headers=b["auth"]).json()["checks"]}
    assert by["chain"]["result"] == "not_run" and by["chain"]["evidence"] == {"records": 0}, by["chain"]
    assert by["keys"]["workspace"] == b["org_id"], by["keys"]


def _lock(org_id):
    """An evaluation whose window shut is as locked as a workspace gets (test_lock_scope_and_audit.py's fixture,
    written out here)."""
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET plan_tier = 'premium', evaluation_offer_id = 'offer-l54', "
                          "evaluation_credit_limit = 10, evaluation_ends_at = now() - interval '1 day' "
                          "WHERE id = :o"), {"o": org_id})


def test_a_locked_workspace_still_reads_its_proof(make_org, login):
    """The dashboard's lock (`auth._enforce_dashboard_gates`) answers a signed-in session."""
    org = make_org()
    _lock(org["org_id"])
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/logs").status_code == 402, "the fixture is not locked, so this proves nothing"
    assert c.get("/v1/proof").status_code == 200


def test_v1_proof_is_exempt_from_the_lock_for_get_only(make_org):
    """Rework 1, R7: `/v1/proof` is in `auth._GATE_EXEMPT_READS` (#251's list, checked against the method), not the
    bare-prefix `_GATE_EXEMPT`, so a later route under `/v1/proof` that writes is not exempt by its prefix."""
    from types import SimpleNamespace

    from fastapi import HTTPException

    from app import auth
    from app.models import Organization
    org = make_org()
    _lock(org["org_id"])
    db = SessionLocal()
    try:
        o = db.get(Organization, uuid.UUID(org["org_id"]))
        auth._enforce_dashboard_gates(SimpleNamespace(method="GET", scope={"path": "/v1/proof"}), o)
        for method, path in (("POST", "/v1/proof"), ("PUT", "/v1/proof/x"), ("DELETE", "/v1/proof")):
            with pytest.raises(HTTPException) as locked:
                auth._enforce_dashboard_gates(SimpleNamespace(method=method, scope={"path": path}), o)
            assert locked.value.status_code == 402, (method, path)
    finally:
        db.close()


def test_the_export_shows_a_proof_time_to_the_second_as_the_route_does(make_org, login):
    """Rework 1, R6: a row whose times are not to the second (written by anything but the proof job) is shown to the
    second by the account export as by `GET /v1/proof`, through one helper, never a 500."""
    from app import proof
    org = make_org(access="demo")
    at = datetime.now(timezone.utc).replace(microsecond=654321)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, period_start, evidence, "
                          "evidence_hash) VALUES (:i, :o, 'grading', 'pass', :at, :st, '{}', :h)"),
                     {"i": uuid.uuid4(), "o": org["org_id"], "at": at, "st": at - timedelta(hours=1),
                      "h": "0" * 64})
    c = login(org["admin_email"], org["admin_password"])
    shown = {x["check"]: x for x in c.get("/v1/proof").json()["checks"]}["grading"]
    r = c.get("/v1/account/export")
    assert r.status_code == 200, r.text[:300]
    (row,) = r.json()["proof_checks"]
    assert row["ran_at"] == shown["ran_at"] == proof.canonical_time(at.replace(microsecond=0)), (row, shown)
    assert row["period_start"] == shown["period_start"] and row["period_start"].endswith("Z"), (row, shown)
    assert row["period_end"] is None and shown["period_end"] is None


def test_the_route_needs_a_key(client):
    assert client.get("/v1/proof").status_code == 401


# ── the staff alert ──────────────────────────────────────────────────────────────────────────────────────────────

def _notices():
    with engine.connect() as conn:
        return conn.execute(text("SELECT target_id FROM staff_notifications WHERE target_type = 'proof.grading' "
                                 "ORDER BY created_at")).scalars().all()


def _marker(check):
    with engine.connect() as conn:
        return conn.execute(text("SELECT value FROM platform_config WHERE key = :k"),
                            {"k": f"ops.proof_fail.{check}"}).scalar()


def _fail_grading(org_id):
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET grading_status = 'failed' WHERE org_id = :o AND seq = 1"),
                     {"o": org_id})


def _fix_grading(org_id):
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET grading_status = 'graded' WHERE org_id = :o"), {"o": org_id})


def test_a_failing_check_alerts_staff_once_per_set_and_again_after_it_clears(make_org, make_staff):
    make_staff()
    a, b = make_org(), make_org()
    seed_chain(a["org_id"], 2)
    seed_chain(b["org_id"], 2)
    _fail_grading(a["org_id"])
    _pass()
    first = _marker("grading")
    assert first and first.startswith("1:"), first
    assert _notices() == [first]
    _pass()
    assert _notices() == [first], "the same failing set alerted twice"
    _fail_grading(b["org_id"])
    _pass()
    second = _marker("grading")
    assert second.startswith("2:") and _notices() == [first, second]
    _fix_grading(a["org_id"])
    _fix_grading(b["org_id"])
    _pass()
    assert _marker("grading") == ""
    _fail_grading(a["org_id"])
    _pass()
    assert _notices() == [first, second, first], "a failure after a clean pass did not alert again"


def test_the_alert_names_no_workspace_and_no_content(make_org, make_staff):
    make_staff()
    org = make_org()
    seed_chain(org["org_id"], 2)
    _fail_grading(org["org_id"])
    _pass()
    with engine.connect() as conn:
        title, body = conn.execute(text("SELECT title, body FROM staff_notifications "
                                        "WHERE target_type = 'proof.grading'")).one()
    assert org["org_id"] not in title + body and "grading" in title, (title, body)
    assert chr(0x2014) not in title + body and chr(0x2013) not in title + body   # no em or en dash
