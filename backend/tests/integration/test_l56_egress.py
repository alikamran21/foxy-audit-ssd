"""L56 · the SDK's egress marks on the ledger, check 11 (`egress`) and check 3's mode (f5-live-proof.md, Amendment 6).

Ingest takes `egress_checked`, `egress_stopped` and `guard_mode` as event metadata (no migration); a resend the SDK's
degrade ladder stripped of them is the same event, as for `system_id` (A4). Check 11 reads the last 7 days of records
(A6): a stop reported in the period fails it with the count; a period where any record lacks the mark is not set up;
a period with no record is not run; otherwise it passes. Check 3 fails on a record made under `block` or `redact`
without its decision (A7). Every row here is seeded with labels and counts only, never text.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.config import get_settings
from app.db import SessionLocal
from tests.integration.l54_helpers import seed_chain

CHECKED = {"egress_checked": "compared"}


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _run(name, org_id, now=None):
    from app import proof
    db = SessionLocal()
    try:
        out = getattr(proof, f"check_{name}")(db, uuid.UUID(str(org_id)), get_settings(), now or _now())
        db.commit()
        return out
    finally:
        db.close()


def _event(**meta):
    return {"event_id": str(uuid.uuid4()), "client_id": "c" * 32, "client_seq": 1, "event_type": "interaction",
            "commitment_alg": "hmac-sha256", "prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3,
            "policy_tag": "default", "pii_signals": [], "event_metadata": meta}


# ── ingest ───────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_record_carrying_the_marks_ingests_and_exports_them(make_org, client):
    org = make_org(access="demo")
    marks = {"egress_checked": "compared", "egress_stopped": 3, "guard_mode": "redact"}
    event = _event(**marks)
    response = client.post("/v1/logs/batch", headers=org["auth"], json=[event])
    assert response.status_code == 202, response.text
    assert response.json()["receipts"][0]["status"] == "accepted"
    logs = client.get("/v1/logs/export?format=json", headers=org["auth"]).json()["logs"]
    [row] = [r for r in logs if r["event_id"] == event["event_id"]]
    assert {k: row["event_metadata"][k] for k in marks} == marks


@pytest.mark.parametrize("first,second", [
    ({"egress_checked": "compared", "egress_stopped": 2, "guard_mode": "block"}, {}),
    ({}, {"egress_checked": "compared", "egress_stopped": 2, "guard_mode": "block"}),
], ids=["stripped-on-resend", "degraded-then-recovered"])
def test_a_resend_with_the_marks_on_one_side_only_is_the_same_event(make_org, client, first, second):
    org = make_org(access="demo")
    event = _event(**first)
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[event]).status_code == 202
    again = client.post("/v1/logs/batch", headers=org["auth"], json=[dict(event, event_metadata=second)])
    assert again.status_code == 202, again.text
    assert again.json()["receipts"][0]["status"] == "duplicate"


def test_a_resend_with_another_count_is_a_conflict(make_org, client):
    org = make_org(access="demo")
    event = _event(egress_checked="compared", egress_stopped=2)
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[event]).status_code == 202
    other = dict(event, event_metadata={"egress_checked": "compared", "egress_stopped": 5})
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[other]).status_code == 409


def test_a_refused_mark_is_answered_without_its_value(make_org, client):
    """The 422 names the refusal in the degrade probe's phrase and never echoes what was sent."""
    org = make_org(access="demo")
    planted = "zq-planted-value-zq"
    response = client.post("/v1/logs/batch", headers=org["auth"], json=[_event(egress_checked=planted)])
    assert response.status_code == 422, response.text
    assert "unsupported fields" in response.text and planted not in response.text


# ── check 11 · egress ────────────────────────────────────────────────────────────────────────────────────────────

def test_egress_passes_when_every_record_of_the_period_was_checked(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 3, meta=lambda s: CHECKED if s != 2 else {"egress_checked": "nothing_to_compare"})
    now = _now()
    out = _run("egress", oid, now)
    assert out.result == "pass", out
    e = out.evidence
    assert (e["records"], e["checked"], e["unchecked"], e["compared"], e["nothing_to_compare"]) == (3, 3, 0, 2, 1)
    assert (e["stopped"], e["records_with_stops"], e["window_days"]) == (0, 0, 7), e
    assert (out.period_start, out.period_end) == (now - timedelta(days=7), now), out


def test_egress_fails_with_the_count_when_a_stop_was_reported(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 4, meta=lambda s: dict(CHECKED, egress_stopped=s) if s in (2, 3) else CHECKED)
    out = _run("egress", oid)
    assert out.result == "fail", out
    assert (out.evidence["stopped"], out.evidence["records_with_stops"], out.evidence["newest_stop_seq"]) == (5, 2, 3)


def test_egress_a_mixed_period_is_not_set_up_and_says_how_many(make_org):
    """A6: `pass` needs every record of the period checked; an older SDK anywhere never reads "Passed"."""
    oid = make_org()["org_id"]
    seed_chain(oid, 3, meta=lambda s: CHECKED if s == 1 else {"provider": "openai"})
    out = _run("egress", oid)
    assert out.result == "not_configured", out
    assert (out.evidence["checked"], out.evidence["unchecked"]) == (1, 2), out


def test_egress_no_mark_at_all_is_not_set_up(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 2)
    out = _run("egress", oid)
    assert out.result == "not_configured" and out.evidence["checked"] == 0, out


def test_egress_a_stop_reported_by_an_older_sdks_neighbour_still_fails(make_org):
    """A stop is judged first: a mixed period that reported one is `fail`, not `not_configured`."""
    oid = make_org()["org_id"]
    seed_chain(oid, 2, meta=lambda s: dict(CHECKED, egress_stopped=1) if s == 2 else {"provider": "openai"})
    assert _run("egress", oid).result == "fail"


def test_egress_reads_only_the_last_seven_days(make_org):
    """A stop older than the window no longer fails the check, so a fixed leak turns green within a week."""
    oid = make_org()["org_id"]
    now = _now()
    head = seed_chain(oid, 2, created_at=now - timedelta(days=8), meta=lambda s: dict(CHECKED, egress_stopped=4))
    seed_chain(oid, 2, start_seq=3, prev=head, created_at=now - timedelta(days=1), meta=lambda s: CHECKED)
    out = _run("egress", oid, now)
    assert out.result == "pass" and out.evidence["records"] == 2 and out.evidence["stopped"] == 0, out


def test_egress_a_period_without_records_is_not_run(make_org):
    oid = make_org()["org_id"]
    now = _now()
    seed_chain(oid, 2, created_at=now - timedelta(days=9), meta=lambda s: CHECKED)
    out = _run("egress", oid, now)
    assert out.result == "not_run" and out.evidence["records"] == 0, out


def _doctor_record():
    """What `foxy doctor` posts (sdk/src/foxy_audit/cli.py): no metadata, the tag `foxy_doctor`."""
    return {"event_id": str(uuid.uuid4()), "prompt_hash": "c" * 64, "response_hash": "d" * 64, "token_count": 8,
            "policy_tag": "foxy_doctor"}


def test_egress_leaves_out_foxy_doctors_test_record_and_counts_it(make_org, client):
    """Rework 2 (R12) · one `foxy doctor` run after an upgrade does not read "Not set up here" for 7 days: its
    record, posted without marks, is left out and counted as `doctor_records`."""
    org = make_org(access="demo")
    for event in (_event(**CHECKED), _doctor_record()):
        assert client.post("/v1/logs/batch", headers=org["auth"], json=[event]).status_code == 202
    out = _run("egress", org["org_id"], _now() + timedelta(seconds=2))
    assert out.result == "pass", out
    e = out.evidence
    assert (e["records"], e["checked"], e["unchecked"], e["doctor_records"]) == (1, 1, 0, 1), e


def test_egress_a_period_with_only_foxy_doctors_record_is_not_run(make_org, client):
    org = make_org(access="demo")
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[_doctor_record()]).status_code == 202
    out = _run("egress", org["org_id"], _now() + timedelta(seconds=2))
    assert out.result == "not_run" and (out.evidence["records"], out.evidence["doctor_records"]) == (0, 1), out


def test_egress_evidence_is_numbers_only(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 2, meta=lambda s: dict(CHECKED, egress_stopped=1, session_id="sess-zq-planted"))
    out = _run("egress", oid)
    assert all(isinstance(v, int) or v is None for v in out.evidence.values()), out.evidence


# ── check 3 · local_checks reads the mode ────────────────────────────────────────────────────────────────────────

def test_local_checks_fails_on_a_guarded_record_without_its_decision(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 4, meta=lambda s: {"guard_mode": "block"} if s == 3 else
               ({"guard_mode": "redact", "decision": "allowed", "policy_rules": []} if s == 2 else
                {"guard_mode": "observe"} if s == 1 else {"provider": "openai"}))
    out = _run("local_checks", oid)
    e = out.evidence
    assert out.result == "fail", out
    assert (e["guarded_without_decision"], e["guarded_without_decision_newest_seq"]) == (1, 3), e
    assert (e["with_mode"], e["guarded"], e["without_mode"]) == (3, 2, 1), e
    assert "guarded_without_decision" in e["judged"] and "sdk_states_mode" not in e, e


def test_local_checks_a_workspace_whose_only_guarded_records_lack_their_decision_fails(make_org):
    """A guarded record shows a local check by its mode alone, so such a workspace is `fail`, not "not set up"."""
    oid = make_org()["org_id"]
    seed_chain(oid, 2, meta=lambda s: {"guard_mode": "redact", "provider": "openai"})
    out = _run("local_checks", oid)
    assert out.result == "fail" and out.evidence["guarded_without_decision"] == 2, out


def test_local_checks_passes_when_every_guarded_record_carries_its_decision(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 2, meta=lambda s: {"guard_mode": "block", "decision": "allowed", "policy_rules": []})
    out = _run("local_checks", oid)
    assert out.result == "pass" and out.evidence["guarded"] == 2, out


# ── rework 1 (Amendment 7) ───────────────────────────────────────────────────────────────────────────────────────

def _sdk_exception_record(tmp_path, monkeypatch, mode):
    """R1 · what the real SDK (sdk/src) records for a guarded call whose model raised: captured at `dispatch.submit`,
    so nothing is spooled or sent anywhere but the test's own POST."""
    sdk_src = pathlib.Path(__file__).resolve().parents[3] / "sdk" / "src"
    if str(sdk_src) not in sys.path:
        sys.path.insert(0, str(sdk_src))
    from foxy_audit import client as sdk_client
    from foxy_audit import dispatch as sdk_dispatch
    captured = []
    monkeypatch.setattr(sdk_dispatch, "submit",
                        lambda cfg, payload, wait=False: captured.append(json.loads(json.dumps(payload))))
    foxy = sdk_client.FoxyClient(api_key="", desktop_ping=False, client_id="c" * 32,
                                 commitment_key="ck_" + "e" * 40)
    foxy.cfg = dataclasses.replace(foxy.cfg, api_key="foxy_sk_test", salt_sidecar_path="", org_policy_enabled=False)

    @foxy.audit(policy="default", mode=mode)
    def call(prompt):
        raise TimeoutError("the model timed out")

    with pytest.raises(TimeoutError):
        call("what is the weather like on the coast")
    (record,) = captured
    return record


@pytest.mark.parametrize("mode", ["block", "redact"])
def test_local_checks_passes_over_a_guarded_call_whose_model_raised(make_org, client, tmp_path, monkeypatch, mode):
    """R1 · check 3 reads every record, so one timed-out call under block or redact must not turn it red for good:
    the SDK's exception record carries the guard's decision, ingests, and the check passes over it."""
    org = make_org(access="demo")
    record = _sdk_exception_record(tmp_path, monkeypatch, mode)
    assert record["event_type"] == "exception" and record["event_metadata"]["guard_mode"] == mode, record
    response = client.post("/v1/logs/batch", headers=org["auth"], json=[record])
    assert response.status_code == 202, response.text
    out = _run("local_checks", org["org_id"])
    assert out.result == "pass", out
    assert (out.evidence["guarded"], out.evidence["guarded_without_decision"]) == (1, 0), out.evidence
