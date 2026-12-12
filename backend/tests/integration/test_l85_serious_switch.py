"""L85 · the switch "Treat every one as serious": `org_policies.inspector_all_serious` (foxy-extras
plans/features-2027/f7-answer-safety.md, section 14, X1 and X2; Amendment 59, D7).

* X1 · migration 0102: a boolean, NOT NULL, server default false, so every workspace reads false until an admin
  turns it on (and an older image that never names it still inserts); its downgrade drops it.
* X2 · `GET /v1/policies` returns it to a session and to an API key alike; `PUT` writes it only when sent (#510),
  admin only as every other field; the account activity's `policy.update` names what was stored. It governs no call,
  so the policy snapshot the evidence chain records never holds it: no hash, record or evidence export changes.
* D7 · the account export's `policy` section carries it (test_account_export_scope.py holds that).

⚠ ONE TEST HERE MOVES THE DATABASE IT RUNS AGAINST, down to 0101 and back, as test_code_caps_migration.py does; its
fixture requires the tip at the start and restores it however the test ended.

FALSIFICATION (14.6; foxy-extras evidence/l85/falsify/, falsify_l85.py). 9 mutants of X1, X2 and D7 at ea50c5d5, each
run alone in the detached worktree wt-l85-fz3 (LF line ends) against this file, test_account_export_scope.py's
configuration case and test_sdk_enforcement.py, on foxy_pytest_exb, the file restored by bytes, the baseline green
first; the two migration mutants with the database run down to 0101 before and back to the tip after (the column's
default read false each time). All 9 killed by their designed tests (the whole failure set's size in brackets):
  X1a  the model's default true: test_every_workspace_reads_false_until_an_admin_turns_it_on (1).
  X1b  the column's server default true: test_the_column_is_a_boolean_not_null_with_a_server_default_of_false,
       test_a_row_an_older_image_inserts_reads_false (3).
  X1c  the downgrade drops nothing: test_the_downgrade_drops_it_and_the_upgrade_brings_it_back_false (1).
  X2a  the PUT never writes it: test_every_workspace_reads_false_until_an_admin_turns_it_on,
       test_an_api_key_reads_it_as_a_session_does (4).
  X2b  the PUT writes false when it is absent: test_a_put_without_it_keeps_what_is_stored (2).
  X2c  the GET does not return it: test_every_workspace_reads_false_until_an_admin_turns_it_on,
       test_an_api_key_reads_it_as_a_session_does (3).
  X2d  the account activity does not name it: test_the_account_activity_names_what_was_stored (1).
  X2e  the setting put into the policy snapshot: test_the_policy_snapshot_never_holds_it (2).
  X2f  the account export drops it (D7): test_account_export_scope.py's
       test_the_workspaces_own_configuration_comes_back (1).
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import SessionLocal, engine
from app.models import OrgPolicy

BACKEND = Path(__file__).resolve().parents[2]
FIELD = "inspector_all_serious"


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL", "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exb")
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, capture_output=True, text=True,
                          env=env)


def _head() -> str:
    revisions, parents = set(), set()
    for path in (BACKEND / "migrations" / "versions").glob("*.py"):
        found = {}
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("revision", "down_revision"):
                        found[target.id] = node.value.value
        revisions.add(found["revision"])
        if found.get("down_revision"):
            parents.add(found["down_revision"])
    (head,) = revisions - parents
    return head


def _version() -> str:
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def _column():
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT is_nullable, data_type, column_default FROM information_schema.columns "
            "WHERE table_name = 'org_policies' AND column_name = :c"), {"c": FIELD}).mappings().first()
    return dict(row) if row else None


def _stored(org_id) -> bool | None:
    with engine.connect() as conn:
        return conn.execute(text(f"SELECT {FIELD} FROM org_policies WHERE org_id = :o"), {"o": org_id}).scalar()


def _admin(make_org, login):
    org = make_org(access="demo")
    return org, login(org["admin_email"], org["admin_password"])


def _put(client, **fields):
    r = client.put("/v1/policies", json=fields)
    assert r.status_code == 200, r.text
    return r.json()


# ── X1 · the column ─────────────────────────────────────────────────────────────────────────────────────────────

def test_0102_revises_0101_and_imports_nothing_from_app():
    src = next((BACKEND / "migrations" / "versions").glob("0102_*.py")).read_text(encoding="utf-8")
    assert 'revision = "0102"' in src and 'down_revision = "0101"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_the_column_is_a_boolean_not_null_with_a_server_default_of_false():
    assert _column() == {"is_nullable": "NO", "data_type": "boolean", "column_default": "false"}, _column()


def test_a_row_an_older_image_inserts_reads_false(make_org):
    """An image that never names the column still inserts a policy row (the rollback's rule), and it reads false."""
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO org_policies (org_id, pii_detection, prompt_injection, regulated_data_mode, "
                          "max_token_threshold) VALUES (:o, true, true, false, 50000)"), {"o": org["org_id"]})
    assert _stored(org["org_id"]) is False


@pytest.fixture
def at_the_tip():
    assert _version() == _head(), f"the lane database is at {_version()}, not the tip {_head()}"
    yield
    if _version() != _head():
        _alembic("upgrade", "head")


def test_the_downgrade_drops_it_and_the_upgrade_brings_it_back_false(at_the_tip, make_org):
    assert _column() is not None, "no column to drop"
    down = _alembic("downgrade", "0101")
    assert down.returncode == 0, down.stderr[-2000:]
    assert _column() is None, "the downgrade left the column"
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO org_policies (org_id, pii_detection, prompt_injection, regulated_data_mode, "
                          "max_token_threshold) VALUES (:o, true, true, false, 50000)"), {"o": org["org_id"]})
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-2000:]
    assert _stored(org["org_id"]) is False, "a row made before the upgrade does not read false"


# ── X2 · the routes ─────────────────────────────────────────────────────────────────────────────────────────────

def test_every_workspace_reads_false_until_an_admin_turns_it_on(make_org, login):
    org, c = _admin(make_org, login)
    got = c.get("/v1/policies")
    assert got.status_code == 200 and got.json()[FIELD] is False, got.text
    assert _put(c, **{FIELD: True})[FIELD] is True
    assert c.get("/v1/policies").json()[FIELD] is True
    assert _stored(org["org_id"]) is True
    assert _put(c, **{FIELD: False})[FIELD] is False
    assert _stored(org["org_id"]) is False


def test_an_api_key_reads_it_as_a_session_does(make_org, login, client):
    org, c = _admin(make_org, login)
    _put(c, **{FIELD: True})
    got = client.get("/v1/policies", headers=org["auth"])
    assert got.status_code == 200 and got.json()[FIELD] is True, got.text


def test_a_put_without_it_keeps_what_is_stored(make_org, login):
    """#510 · the desktop's save and an older dashboard's never name it: absent keeps the workspace's choice."""
    org, c = _admin(make_org, login)
    _put(c, **{FIELD: True})
    assert _put(c, enforcement_mode="monitor", regulated_data_mode=True)[FIELD] is True
    assert _stored(org["org_id"]) is True


def test_a_member_cannot_change_it(make_org, login, add_user):
    """A control at 4fa79a66: the PUT is admin only, as for every other field."""
    org, _ = _admin(make_org, login)
    add_user(org["org_id"], "member-l85@test.dev", "memberpass123", role="member")
    m = login("member-l85@test.dev", "memberpass123")
    r = m.put("/v1/policies", json={FIELD: True})
    assert r.status_code == 403, r.text


def test_an_api_key_cannot_change_it(make_org, client):
    """A control at 4fa79a66: a bare SDK key never writes the policy."""
    org = make_org(access="demo")
    r = client.put("/v1/policies", json={FIELD: True}, headers=org["auth"])
    assert r.status_code in (401, 403), r.text


def test_the_account_activity_names_what_was_stored(make_org, login):
    org, c = _admin(make_org, login)
    _put(c, **{FIELD: True})
    _put(c, enforcement_mode="block")                     # absent: what was kept is what the record says
    with engine.connect() as conn:
        detail = conn.execute(text(
            "SELECT detail FROM account_actions WHERE org_id = :o AND action = 'policy.update' "
            "ORDER BY created_at DESC LIMIT 1"), {"o": org["org_id"]}).scalar_one()
    assert detail[FIELD] is True, detail


def test_the_policy_snapshot_never_holds_it(make_org, login):
    """A control at 4fa79a66: the evidence chain's snapshot is the same, switch on or off, key for key and hash for
    hash."""
    from app.policy_snapshot import capture_policy_snapshot, policy_snapshot_hash
    org, c = _admin(make_org, login)

    def snap():
        db = SessionLocal()
        try:
            return capture_policy_snapshot(db.get(OrgPolicy, uuid.UUID(org["org_id"])))
        finally:
            db.close()

    _put(c, **{FIELD: False})
    off = snap()
    _put(c, **{FIELD: True})
    on = snap()
    assert FIELD not in on and set(on) == {"schema", "pii_detection", "prompt_injection", "regulated_data_mode",
                                           "max_token_threshold", "enforcement_mode", "confidence_threshold",
                                           "notify_on_breach"}, on
    assert on == off and policy_snapshot_hash(on) == policy_snapshot_hash(off)
