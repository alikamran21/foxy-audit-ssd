"""L54 · check 8, `isolation`: another customer cannot read your data, by a probe that can fail (Amendment 1, D).

The probe, in one transaction always rolled back: as the login role it finds, per posture-A table, one workspace that
has rows; then it scopes the transaction to a fresh random workspace and takes the confined role the way every request
does (`auth._take_app_role`); it checks the role is `foxy_app` and row-level security is active on each table, and
that neither "any row" nor "that workspace's rows" comes back. It writes nothing and changes no grant or policy.

Shown failing three ways on the lane database: a permissive policy added to `audit_logs`, row-level security switched
off on it, and the role step skipped. Each change is made and undone around the probe, committed so the probe's own
session sees it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain


def _probe():
    from app import proof
    db = SessionLocal()
    try:
        return proof.check_isolation(db, get_settings(), datetime.now(timezone.utc))
    finally:
        db.rollback()
        db.close()


@pytest.fixture
def two_workspaces(make_org):
    a, b = make_org(), make_org()
    seed_chain(a["org_id"], 2)
    seed_chain(b["org_id"], 2)
    return a, b


def test_the_probe_passes_names_tables_only_and_leaves_nothing_behind(two_workspaces):
    a, b = two_workspaces
    out = _probe()
    assert out.result == "pass", out
    assert out.evidence["tables"]["audit_logs"] == "clean" and out.evidence["role_confined"] is True, out
    assert out.evidence["tables"]["webhook_subscriptions"] == "untested", out
    blob = json.dumps(out.evidence)
    assert a["org_id"] not in blob and b["org_id"] not in blob, blob
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_logs")).scalar() == 4


def test_without_ledger_rows_anywhere_the_probe_has_not_run():
    out = _probe()
    assert out.result == "not_run" and out.evidence["tables"]["audit_logs"] == "untested", out


def test_the_probe_fails_on_a_permissive_policy(two_workspaces):
    with engine.begin() as conn:
        conn.execute(text("CREATE POLICY l54_leak ON audit_logs FOR SELECT USING (true)"))
    try:
        out = _probe()
    finally:
        with engine.begin() as conn:
            conn.execute(text("DROP POLICY IF EXISTS l54_leak ON audit_logs"))
    assert out.result == "fail" and out.evidence["tables"]["audit_logs"] == "leak", out


def test_the_probe_fails_with_row_level_security_off(two_workspaces):
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_logs DISABLE ROW LEVEL SECURITY"))
    try:
        out = _probe()
    finally:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY"))
    assert out.result == "fail" and out.evidence["tables"]["audit_logs"] == "rls_off", out


def test_the_probe_fails_when_the_role_step_is_skipped(two_workspaces, monkeypatch):
    from app import auth
    monkeypatch.setattr(auth, "_take_app_role", lambda db: None)
    out = _probe()
    assert out.result == "fail" and out.evidence["role_confined"] is False, out


def test_the_probe_fails_with_no_confined_role_configured(two_workspaces, monkeypatch):
    monkeypatch.setattr(get_settings(), "db_app_role", "")
    out = _probe()
    assert out.result == "fail" and out.evidence["role_confined"] is False, out
