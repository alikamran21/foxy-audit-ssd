"""L54 · check 6, `retention`: old data is removed on schedule, read from the purge steps' recorded runs.

`usage._step` records every run of every step of `run_once` in a platform_config marker, `ops.step.<name>`: the time
of the last success, the time of the last failure and the failure's exception type (never its message). `retention`
passes when every purge (`usage.RETENTION_STEPS`, and traffic partition maintenance when traffic tracking is on) has
succeeded in the last 48 hours. `purge_deleted_workspaces` now raises when it refuses (#667), so a refusal is a failed
run, not a success that purged nothing.
"""

from __future__ import annotations

import ast
import inspect
import logging
import textwrap
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import usage
from app.config import get_settings
from app.db import SessionLocal, engine


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _marker(what):
    with engine.connect() as conn:
        return conn.execute(text("SELECT value FROM platform_config WHERE key = :k"),
                            {"k": usage.STEP_MARKER_PREFIX + usage.step_slug(what)}).scalar()


def _retention(now=None):
    from app import proof
    db = SessionLocal()
    try:
        return proof.check_retention(db, get_settings(), now or _now())
    finally:
        db.close()


def _step(what, run):
    db = SessionLocal()
    try:
        usage._step(db, what, run)
    finally:
        db.close()


def test_a_step_records_its_success_and_its_failure_by_type_only(caplog):
    _step("login events purge", lambda: 0)
    ok = _marker("login events purge")
    assert ok["ok_at"] and "failed_at" not in ok, ok

    def boom():
        raise ValueError("a message that names a workspace")

    with caplog.at_level(logging.ERROR, logger="foxy.usage"):
        _step("login events purge", boom)
    failed = _marker("login events purge")
    assert failed["ok_at"] == ok["ok_at"] and failed["failed_at"] and failed["error"] == "ValueError", failed
    assert "workspace" not in str(failed)


def test_run_once_names_every_purge_it_runs_in_retention_steps():
    """Every `_step(db, "...purge...", ...)` in `run_once` is in `RETENTION_STEPS`, and every name there is run."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(usage.run_once)))
    names = {n.args[1].value for n in ast.walk(tree)
             if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "_step"
             and isinstance(n.args[1], ast.Constant)}
    purges = {n for n in names if "purge" in n}
    assert purges == set(usage.RETENTION_STEPS), (purges, usage.RETENTION_STEPS)
    assert usage.TRAFFIC_STEP in names


def test_retention_passes_when_every_purge_ran_within_48_hours_and_is_not_run_on_one_never_recorded():
    for what in usage.RETENTION_STEPS:
        _step(what, lambda: 0)
    out = _retention()
    assert out.result == "pass", out
    assert set(out.evidence["steps"]) == {usage.step_slug(w) for w in usage.RETENTION_STEPS}, out
    late = _retention(_now() + timedelta(hours=48, minutes=1))
    assert late.result == "fail", late
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM platform_config WHERE key = :k"),
                     {"k": usage.STEP_MARKER_PREFIX + usage.step_slug("known devices purge")})
    gone = _retention()
    step = gone.evidence["steps"]["known-devices-purge"]
    assert gone.result == "not_run" and step["result"] == "not_run" and step["last_ok_at"] is None, gone


def test_retention_before_any_step_ran_is_not_run_and_a_recorded_step_without_a_success_in_48_hours_fails():
    """Rework 1, R4: the first pass after the first deploy runs before `run_once` has written any marker; a step
    with no marker yet is `not_run`, not stale. A recorded step with no success in 48 hours fails the check."""
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM platform_config WHERE key LIKE 'ops.step.%'"))
    out = _retention()
    assert out.result == "not_run", out
    assert {s["result"] for s in out.evidence["steps"].values()} == {"not_run"}, out
    _step("login events purge", lambda: 0)
    out = _retention()
    assert out.result == "not_run" and out.evidence["steps"]["login-events-purge"]["result"] == "pass", out
    late = _retention(_now() + timedelta(hours=48, minutes=1))
    assert late.result == "fail" and late.evidence["steps"]["login-events-purge"]["result"] == "fail", late


def test_retention_fails_when_a_purge_only_fails():
    for what in usage.RETENTION_STEPS:
        _step(what, lambda: 0)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM platform_config WHERE key LIKE 'ops.step.%'"))

    def boom():
        raise RuntimeError("x")

    for what in usage.RETENTION_STEPS:
        _step(what, (lambda: 0) if what != "login events purge" else boom)
    out = _retention()
    assert out.result == "fail" and out.evidence["steps"]["login-events-purge"]["last_error"] == "RuntimeError", out


def test_retention_holds_traffic_maintenance_only_when_traffic_tracking_is_on(monkeypatch):
    for what in usage.RETENTION_STEPS:
        _step(what, lambda: 0)
    assert _retention().result == "pass"
    monkeypatch.setattr(get_settings(), "traffic_tracking_enabled", True)
    out = _retention()
    assert out.result == "not_run" and "traffic-partition-maintenance" in out.evidence["steps"], out
    _step(usage.TRAFFIC_STEP, lambda: 0)
    assert _retention().result == "pass"


def test_a_refused_workspace_purge_raises_and_is_recorded_as_a_failure(make_org, tmp_path):
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() - interval '31 days' WHERE id = :o"),
                     {"o": org["org_id"]})
    missing = str(tmp_path / "not-mounted")
    db = SessionLocal()
    try:
        with pytest.raises(usage.WorkspacePurgeRefused, match="foxy_avatars"):
            usage.purge_deleted_workspaces(db, 30, avatar_dir=missing)
    finally:
        db.rollback()
        db.close()
    db = SessionLocal()
    try:
        usage._step(db, "deleted workspaces purge",
                    lambda: usage.purge_deleted_workspaces(db, 30, avatar_dir=missing))
    finally:
        db.close()
    assert _marker("deleted workspaces purge")["error"] == "WorkspacePurgeRefused"
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM organizations WHERE id = :o"), {"o": org["org_id"]}).scalar()


def test_the_proof_purge_keeps_400_days_and_the_newest_two_lineages(make_org):
    import uuid
    oid = make_org()["org_id"]
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        for age in (401, 399):
            conn.execute(text("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, evidence, "
                              "evidence_hash) VALUES (:i, :o, 'grading', 'pass', :at, '{}', :h)"),
                         {"i": uuid.uuid4(), "o": oid, "at": now - timedelta(days=age), "h": "0" * 64})
            conn.execute(text("INSERT INTO platform_proof_checks (id, check_name, result, ran_at, evidence, "
                              "evidence_hash) VALUES (:i, 'restore', 'pass', :at, '{}', :h)"),
                         {"i": uuid.uuid4(), "at": now - timedelta(days=age), "h": "0" * 64})
        lineages = [uuid.uuid4() for _ in range(3)]
        for n, lineage in enumerate(lineages):
            for seq in (1, 2):
                conn.execute(text("INSERT INTO chain_checkpoints (id, org_id, lineage_id, seq, chain_hash, method, "
                                  "from_seq, rows_recomputed, genesis_at) VALUES (:i, :o, :l, :s, :h, 'checkpoint', "
                                  "0, 1, :g)"),
                             {"i": uuid.uuid4(), "o": oid, "l": lineage, "s": seq, "h": "1" * 64,
                              "g": now - timedelta(days=7 * (3 - n))})
    db = SessionLocal()
    try:
        usage.purge_proof_checks(db, usage.PROOF_CHECKS_KEEP_DAYS)
    finally:
        db.close()
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM proof_checks")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM platform_proof_checks")).scalar() == 1
        kept = {r[0] for r in conn.execute(text("SELECT DISTINCT lineage_id FROM chain_checkpoints"))}
    assert kept == set(lineages[1:]), kept
    assert usage.PROOF_CHECKS_KEEP_DAYS == 400
    assert "proof checks purge" in usage.RETENTION_STEPS
