"""L55 · register #671, Live proof's four fixes before its surfaces (f5-live-proof.md, Amendment 3, 1).

1. A failed run does not hide a break again: `/v1/verify` reads the newest `chain` result that is `pass` or `fail`.
2. `retention`: a step never recorded is `not_run` only while the first recorded `retention` result is under 48
   hours old, `fail` after that.
3. `local_checks`' evidence names the rules it judged by and no SDK version.
4. `restore`: a well-formed pass line holding an impossible date is `fail` (`malformed`), not `not_run`.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app import usage
from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain, tamper

SKIPPED_DETAIL = "chain too long for full verify"


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _insert(table, *, check, result, at, org_id=None, evidence=None):
    cols = "id, check_name, result, ran_at, evidence, evidence_hash" + (", org_id" if org_id else "")
    vals = ":i, :c, :r, :at, CAST(:e AS jsonb), :h" + (", :o" if org_id else "")
    params = {"i": uuid.uuid4(), "c": check, "r": result, "at": at, "e": json.dumps(evidence or {}), "h": "0" * 64}
    if org_id:
        params["o"] = org_id
    with engine.begin() as conn:
        conn.execute(text(f"INSERT INTO {table} ({cols}) VALUES ({vals})"), params)


# ── 1 · the break the proof job found stays a break after a run that did not decide ────────────────────────────

def test_a_newer_not_run_chain_result_does_not_hide_the_break(make_org, client, monkeypatch):
    from app import proof
    from app.routers import verify
    monkeypatch.setattr(verify, "VERIFY_LIMIT", 5)
    org = make_org(access="demo")
    oid = uuid.UUID(org["org_id"])
    seed_chain(oid, 8)
    tamper(oid, 2)
    now = _now()
    db = SessionLocal()
    try:
        out = proof.check_chain(db, oid, get_settings(), now)
        proof.record(db, "chain", oid, out, now)
        db.commit()
    finally:
        db.close()
    assert out.result == "fail" and out.evidence["first_broken_seq"] == 2, out
    # the next pass's recompute raised (a timeout, a dropped connection): recorded not_run, an hour later
    _insert("proof_checks", check="chain", result="not_run", at=now + timedelta(hours=1), org_id=oid,
            evidence={"error": "OperationalError"})
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is False and body["first_broken_seq"] == 2, body
    assert "proof job" in body["detail"], body
    # a decisive pass after it gives the skip back
    _insert("proof_checks", check="chain", result="pass", at=now + timedelta(hours=2), org_id=oid)
    assert client.get("/v1/verify", headers=org["auth"]).json()["detail"] == SKIPPED_DETAIL


# ── 2 · retention: an unrecorded step is not_run for the first 48 hours only ───────────────────────────────────────

def _retention(now):
    from app import proof
    db = SessionLocal()
    try:
        return proof.check_retention(db, get_settings(), now)
    finally:
        db.close()


def _record_every_step_but(slug_missing):
    db = SessionLocal()
    try:
        for what in usage.RETENTION_STEPS:
            usage._step(db, what, lambda: 0)
    finally:
        db.close()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM platform_config WHERE key = :k"),
                     {"k": usage.STEP_MARKER_PREFIX + slug_missing})


def test_an_unrecorded_step_is_not_run_while_the_first_retention_result_is_under_48_hours_old():
    now = _now()
    _record_every_step_but("known-devices-purge")
    out = _retention(now)                           # no retention result recorded yet
    assert out.result == "not_run", out
    _insert("platform_proof_checks", check="retention", result="not_run", at=now - timedelta(hours=47))
    out = _retention(now)
    step = out.evidence["steps"]["known-devices-purge"]
    assert out.result == "not_run" and step["result"] == "not_run" and step["recorded"] is False, out


def test_an_unrecorded_step_fails_once_the_first_retention_result_is_48_hours_old():
    """#671 (2): without a time limit a usage loop that never runs, or never records, kept `retention` grey for good
    and paged no one."""
    now = _now()
    _record_every_step_but("known-devices-purge")
    _insert("platform_proof_checks", check="retention", result="not_run", at=now - timedelta(hours=49))
    _insert("platform_proof_checks", check="retention", result="not_run", at=now - timedelta(hours=1))
    out = _retention(now)
    step = out.evidence["steps"]["known-devices-purge"]
    assert out.result == "fail" and step["result"] == "fail" and step["recorded"] is False, out
    assert out.evidence["first_result_at"] is not None, out
    recorded = out.evidence["steps"]["login-events-purge"]
    assert recorded["result"] == "pass" and recorded["recorded"] is True, out


# ── 3 · local_checks names the rules it judged by, never an SDK version ──────────────────────────────────────────

_VERSION = re.compile(r"\b\d+\.\d+\.\d+\b")


def test_local_checks_evidence_names_the_rules_it_judged_by_and_no_sdk_version(make_org):
    from app import proof
    oid = make_org()["org_id"]
    seed_chain(oid, 3, event_type=lambda s: "interaction" if s == 2 else "blocked",
               meta=lambda s: {"decision": "allowed", "policy_rules": ["response_scan.degraded"]} if s == 2
               else {"decision": "blocked", "policy_rules": ["pii.email"], "ruleset_version": "r",
                     "ruleset_hash": "c" * 64})
    db = SessionLocal()
    try:
        out = proof.check_local_checks(db, uuid.UUID(oid), get_settings(), _now())
    finally:
        db.close()
    assert out.result == "pass" and out.evidence["rules_without_ruleset"] == 1, out
    # L56 (A7) · and a record made under block or redact without its decision.
    assert out.evidence["judged"] == ["acted_without_decision", "acted_without_rules", "guarded_without_decision"], out
    blob = json.dumps(out.evidence)
    assert not _VERSION.search(blob) and "since" not in blob and "sdk_version" not in blob, blob


# ── 4 · restore: an impossible date in a well-formed line fails, it is not a check that did not run ───────────────

def test_an_impossible_date_in_the_drills_pass_line_is_a_failed_restore_check(monkeypatch, tmp_path):
    from app import proof
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    (tmp_path / proof.RESTORE_MARKER).write_text(
        "2026-02-30T02:00:00Z passed foxy_20261103T020000Z.sql.gz.gpg 0123456789abcdef\n", encoding="utf-8")
    db = SessionLocal()
    try:
        out = proof._run_one(db, "restore", None, get_settings(), _now())
    finally:
        db.close()
    assert out.result == "fail" and out.evidence["marker"] == "malformed", out
