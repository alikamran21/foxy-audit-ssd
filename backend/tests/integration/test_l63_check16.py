"""L63 · check 16, `evidence_pack` (f5-live-proof.md, section 10.4, 5 and Amendment 13, 3).

Once a day, on the first pass after 02:00 UTC (other passes record nothing for it), Foxy builds the workspace's pack
for the days kept and runs the bundled verifier on it in a subprocess (`sys.executable`, the pack in a temp file
deleted after, `--json`, 120 seconds). Exit 0 is `pass`; exit 1 is `fail`, with the first day that does not verify;
a timeout, a crash or any other exit is `not_run`, with the type or the exit code only. `not_run` before the first
digest. The evidence: the days checked, the first and the last, the newest published day, the lists checked by root.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import text

from app import proof
from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l63_helpers import add_result, at, digests, make, today


def _check(org_id, now):
    db = SessionLocal()
    try:
        return proof._run_one(db, "evidence_pack", uuid.UUID(str(org_id)), get_settings(), now)
    finally:
        db.close()


def _results(org_id):
    with engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(text(
            "SELECT result, ran_at, evidence FROM proof_checks WHERE org_id = :o AND check_name = 'evidence_pack' "
            "ORDER BY ran_at"), {"o": str(org_id)})]


def _sealed(org, days=3):
    d0 = today() - timedelta(days=days)
    for i in range(days):
        add_result(org["org_id"], "chain", at(d0 + timedelta(days=i)))
    make(at(today(), 1, 30))
    return d0


def test_it_passes_on_a_whole_pack_once_a_day_after_two(make_org):
    org = make_org(access="demo")
    d0 = _sealed(org)
    assert _check(org["org_id"], at(today(), 1, 59, 59)) is None, "before 02:00 nothing is recorded"
    out = _check(org["org_id"], at(today(), 2, 0, 5))
    assert out is not None and out.result == "pass", out
    assert out.evidence == {"days_checked": 3, "first_day": d0.isoformat(),
                            "last_day": (today() - timedelta(days=1)).isoformat(), "newest_published_day": None,
                            "lists_by_root": 0, "verifier": "bundled foxy_verify.py --json"}, out.evidence
    assert _check(org["org_id"], at(today(), 3, 0, 5)) is None, "one result a day"
    assert [r["result"] for r in _results(org["org_id"])] == ["pass"]


def test_it_is_not_run_before_the_first_digest(make_org):
    org = make_org(access="demo")
    out = _check(org["org_id"], at(today(), 2, 30))
    assert out.result == "not_run" and out.evidence == {"digests": 0}, out


def test_a_result_changed_after_its_day_was_sealed_fails_naming_the_day(make_org):
    org = make_org(access="demo")
    d0 = _sealed(org)
    with engine.begin() as conn:
        conn.execute(text("UPDATE proof_checks SET evidence = '{\"n\": 2}' WHERE org_id = :o AND ran_at < :b"),
                     {"o": org["org_id"], "b": at(d0 + timedelta(days=1), 0, 0, 0)})
    out = _check(org["org_id"], at(today(), 2, 30))
    assert out.result == "fail" and out.evidence["first_failed_day"] == d0.isoformat(), out


def test_a_deleted_result_fails_too(make_org):
    org = make_org(access="demo")
    d0 = _sealed(org)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM proof_checks WHERE org_id = :o AND ran_at >= :a AND ran_at < :b"),
                     {"o": org["org_id"], "a": at(d0 + timedelta(days=1), 0, 0, 0),
                      "b": at(d0 + timedelta(days=2), 0, 0, 0)})
    out = _check(org["org_id"], at(today(), 2, 30))
    assert out.result == "fail" and out.evidence["first_failed_day"] == (d0 + timedelta(days=1)).isoformat(), out


@pytest.mark.parametrize("answer, evidence", [
    (subprocess.TimeoutExpired(cmd="x", timeout=120), {"error": "TimeoutExpired"}),
    (subprocess.CompletedProcess(args="x", returncode=2, stdout="", stderr=""), {"error": "exit_code",
                                                                                 "exit_code": 2}),
    (subprocess.CompletedProcess(args="x", returncode=4, stdout="", stderr="words"), {"error": "exit_code",
                                                                                      "exit_code": 4}),
    (OSError("no python"), {"error": "OSError"}),
])
def test_anything_but_zero_or_one_is_not_run_with_the_type_or_code_only(make_org, monkeypatch, answer, evidence):
    org = make_org(access="demo")
    _sealed(org)
    calls = []

    def fake_run(args, **kw):
        calls.append((args, kw))
        assert os.path.exists(args[-2]), "the pack is on disk while the verifier runs"
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(proof.subprocess, "run", fake_run)
    out = _check(org["org_id"], at(today(), 2, 30))
    assert out.result == "not_run" and out.evidence == evidence, out
    (args, kw), = calls
    assert args[0] == proof.sys.executable and args[-1] == "--json" and kw["timeout"] == 120
    assert args[-3].endswith("foxy_verify.py") and "bundled" in args[-3]
    assert not os.path.exists(args[-2]), "the temp file is deleted after"


def test_a_daily_pass_records_it_for_every_live_workspace_records_or_not(make_org, monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    busy, empty = make_org(access="demo"), make_org(access="demo")
    _sealed(busy)
    proof.run_pass(get_settings(), at(today(), 2, 10))
    assert [r["result"] for r in _results(busy["org_id"])] == ["pass"]
    assert [r["result"] for r in _results(empty["org_id"])] == ["not_run"]
    proof.run_pass(get_settings(), at(today(), 3, 10))
    assert len(_results(busy["org_id"])) == 1 and len(_results(empty["org_id"])) == 1
    assert len(digests(busy["org_id"])) == 3
