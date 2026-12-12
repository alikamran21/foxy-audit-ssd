"""Cut-over proof B3: rolled back to production's code, the migrated database still serves it.

The cut-over's rollback is code-only (foxy-extras/plans/cutover-plan.md, W6): production's image goes back up on the
database this tree has migrated, and nothing migrates down. So production's code at 8e6a083 must still find every
table and column it maps, and its writes must still pass. This file checks that on the test database, which the
integration conftest brings to this tree's head (0089 when written): the state the window reaches before
`encrypt_stored_secrets` and `hash_login_events` run. Those change data, not the schema, and the test database never
runs them.

What production's code maps is read from its own models.py (vendored, sha256-pinned) with `ast`; nothing of it is
imported. Its reads are checked the way production makes them: the 23 tables that hold a workspace's rows as
`foxy_app` with `app.current_org` set to a seeded workspace (grants and row-level security both apply), every table as
the login role. Its writes are production's ingest statements, issued as production issues them: confined to
`foxy_app` with `app.current_org` set, which since 0076 includes FORCE ROW LEVEL SECURITY on `org_policies`. A NOT
NULL column production's models do not map must have a default, or every INSERT production makes there fails.

⚠ THE KNOWN LIMIT. A CHECK constraint added since 8e6a083 can refuse a value production writes, and nothing here sees
it: the tables production writes are not all exercised with production's values, and telling which constraints are new
needs a database at production's head (0067), which this suite never builds. The two INSERTs production's ingest makes
(`org_policies`, `audit_logs`) do run here, so their constraints are met. The end-to-end proof is the old image's boot,
backend and worker, against the migrated copy of production's database: the practice run (Phase 3, on the VM, where
that image exists).

    python -m pytest tests/integration/test_rollback_to_8e6a083_schema.py -q

#423 · #443 · 0094 (L22, 2026-10-24) is the CONTRACT half of 0083 and 0084: it drops the four plain columns
(`sso_connections.client_secret`, `webhook_subscriptions.secret`, `login_events.ip`, `.user_agent`) that production's
code maps. From 0094 on, a code-only rollback to a release that maps them needs `alembic downgrade 0093` first (0094's
docstring), so those four, read from 0094's own list, are the one exception here; every other column still holds.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import engine
from tests.integration.cutover_helpers import (
    PROD_INGEST_AUDITLOG_KWARGS, PROD_MODELS, PROD_MODELS_SHA256, ingest_like_8e6a083, org_like_production,
    prod_tables, prod_verifier, sdk_1_11_0_posts, sha256_of,
)

#: Production's tables with no `org_id`: no workspace's rows, no tenant policy. 8e6a083 reads them only on paths that
#: never call `auth._scope_org`, so as the login role: the staff console (`auth_staff`, `admin_*`), the worker, signup
#: and Google provisioning before a session exists, the Paddle webhook, and the public lead and consent endpoints.
#: Every other table of production's is a workspace table and is read as `foxy_app` below.
PLATFORM_TABLES = frozenset({
    "admin_actions", "admin_chain_anchors", "consent_events", "evaluation_campaigns", "marketing_leads",
    "platform_announcements", "platform_config", "staff_notifications", "staff_sessions", "staff_users",
    "worker_heartbeat"})


def _contracted() -> dict[str, set[str]]:
    """The columns 0094 drops, read from its `_PLAIN` with `ast`: never a second copy of the list."""
    path = next((Path(__file__).resolve().parents[2] / "migrations" / "versions").glob("0094_*.py"))
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "_PLAIN":
            out: dict[str, set[str]] = {}
            for entry in node.value.elts:
                out.setdefault(entry.elts[0].value, set()).add(entry.elts[1].value)
            return out
    raise AssertionError("0094 no longer names its dropped columns in _PLAIN")


def _select(table: str) -> str:
    """`select_all_sql`, less the columns 0094 contracted."""
    gone = _contracted().get(table, set())
    columns = [c for c in prod_tables()[table] if c not in gone]
    return f'SELECT {", ".join(chr(34) + c + chr(34) for c in columns)} FROM "{table}"'


def _workspace_tables() -> list[str]:
    """Production's tables that hold a workspace's rows: an `org_id` in its model, and `organizations` itself."""
    return sorted(t for t, cols in prod_tables().items() if "org_id" in cols or t == "organizations")


def _db_columns() -> dict[str, dict[str, dict]]:
    with engine.connect() as conn:
        out: dict[str, dict[str, dict]] = {}
        for r in conn.execute(text(
                "SELECT table_name, column_name, is_nullable, column_default, character_maximum_length, "
                "is_identity, is_generated FROM information_schema.columns WHERE table_schema = 'public'")).mappings():
            out.setdefault(r["table_name"], {})[r["column_name"]] = dict(r)
    return out


# ══ the reader reads production's whole model ═══════════════════════════════════════════════════════════════

def test_the_vendored_models_are_production_s_and_are_read_whole():
    assert sha256_of(PROD_MODELS) == PROD_MODELS_SHA256, (
        "fixtures/prod_8e6a083_models.py is not 8e6a083:backend/app/models.py; restore it, never edit it")
    tables = prod_tables()
    # Counted from the file itself: one per __tablename__, one per mapped_column(.
    src = PROD_MODELS.read_text(encoding="utf-8")
    declared = sum(isinstance(n, ast.Assign) and any(getattr(t, "id", None) == "__tablename__" for t in n.targets)
                   for n in ast.walk(ast.parse(src)))
    assert len(tables) == declared == 34, (len(tables), declared)
    assert sum(len(c) for c in tables.values()) == src.count("mapped_column(") == 375
    assert {"chain_hash", "verdict_hash", "local_verdict"} <= set(tables["audit_logs"])
    assert tables["org_policies"]["sdk_enforcement"].nullable is True
    assert tables["audit_logs"]["id"].primary_key and not tables["audit_logs"]["seq"].nullable


# ══ every table and column ══════════════════════════════════════════════════════════════════════════════════

def test_every_table_and_column_production_maps_exists():
    db = _db_columns()
    gone = _contracted()
    assert gone == {"sso_connections": {"client_secret"}, "webhook_subscriptions": {"secret"},
                    "login_events": {"ip", "user_agent"}}, gone
    missing = {t: sorted(set(cols) - set(db.get(t, {})) - gone.get(t, set())) for t, cols in prod_tables().items()}
    missing = {t: m for t, m in missing.items() if m or t not in db}
    assert not missing, f"production's code maps what this schema no longer has: {missing}"


def test_a_select_of_every_column_production_maps_succeeds_as_the_login_role():
    """How production's unscoped paths read: `require_org`'s key and org lookups, the staff console, the worker, the
    webhooks and the public endpoints. The workspace reads are the next test's."""
    with engine.connect() as conn:
        for table in sorted(prod_tables()):
            conn.execute(text(_select(table) + " LIMIT 1")).fetchall()


def test_production_s_workspace_reads_pass_as_foxy_app_in_a_seeded_workspace():
    """Every column production maps, on each of its 23 workspace tables, read as production reads them inside a
    request: after `_scope_org`, as `foxy_app` with `app.current_org` set. So a grant revoked from `foxy_app`, on a
    table or on one column, or a policy that no longer admits the workspace, fails here. The platform tables stay
    with the login role (PLATFORM_TABLES says why)."""
    tables = prod_tables()
    workspace = _workspace_tables()
    assert set(tables) - set(workspace) == PLATFORM_TABLES, sorted(set(tables) - set(workspace))
    assert len(workspace) == 23

    # The seed: the five tables production's ingest writes now hold this workspace's rows, and another's.
    org, other = org_like_production(), org_like_production("Another workspace")
    ingest_like_8e6a083(org, json.loads(sdk_1_11_0_posts(("observe_default_policy_no_agent",))[0]["body"]))
    ingest_like_8e6a083(other, json.loads(sdk_1_11_0_posts(("block_mode_blocked",))[0]["body"]))

    failures = []
    with engine.connect() as conn, conn.begin():
        conn.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": org["org_id"]})
        conn.execute(text('SET LOCAL ROLE "foxy_app"'))
        assert conn.execute(text("SELECT current_user")).scalar_one() == "foxy_app"
        for table in workspace:
            with conn.begin_nested() as savepoint:
                try:
                    conn.execute(text(_select(table) + " LIMIT 1")).fetchall()
                except DBAPIError as exc:
                    failures.append(f"{table}: {str(exc.orig).splitlines()[0]}")
                    savepoint.rollback()
        assert not failures, failures

        def seen(table: str, key: str, org_id: str) -> int:
            return conn.execute(text(f'SELECT count(*) FROM "{table}" WHERE "{key}" = :o'), {"o": org_id}).scalar_one()
        # the policies admit the workspace's own rows...
        for table, key in (("organizations", "id"), ("api_keys", "org_id"), ("org_policies", "org_id"),
                           ("org_sequences", "org_id"), ("audit_logs", "org_id")):
            assert seen(table, key, org["org_id"]) >= 1, f"{table}: the seeded workspace cannot see its own rows"
        # ...and this session really is confined: the other workspace's ledger is out of sight.
        assert seen("audit_logs", "org_id", other["org_id"]) == 0, "foxy_app sees another workspace's ledger"


def test_production_s_writes_still_fit_every_column_it_maps():
    """Two ways a schema change breaks old code's INSERTs and UPDATEs without dropping a column: a column it may
    write NULL to became NOT NULL, or a String(n) it writes became narrower."""
    db = _db_columns()
    problems = []
    for table, cols in prod_tables().items():
        for name, col in cols.items():
            live = db.get(table, {}).get(name)
            if live is None:
                continue                  # missing altogether: test_every_table_and_column_production_maps_exists
            if col.nullable and live["is_nullable"] == "NO":
                problems.append(f"{table}.{name} is NOT NULL now")
            if col.length and live["character_maximum_length"] and live["character_maximum_length"] < col.length:
                problems.append(f"{table}.{name} narrowed {col.length} -> {live['character_maximum_length']}")
    assert not problems, problems


def test_every_not_null_column_production_does_not_map_has_a_default():
    """Production's INSERTs name only the columns its models map (cutover_helpers.old_orm_insert), so a NOT NULL
    column it does not map must be filled by the database: a server default (a sequence's `nextval` is one), an
    identity, or a generated column. Otherwise every INSERT production makes into that table fails. Checked on all
    34 of production's tables, a superset of the ones it writes."""
    db = _db_columns()
    unmapped, problems = [], []
    for table, cols in prod_tables().items():
        assert db.get(table), f"{table}: the catalog read returned nothing, so nothing here would be checked"
        for name, live in db[table].items():
            if name in cols or live["is_nullable"] != "NO":
                continue
            unmapped.append(f"{table}.{name}")
            if live["column_default"] is None and live["is_identity"] == "NO" and live["is_generated"] == "NEVER":
                problems.append(f"{table}.{name} is NOT NULL, production never names it, and it has no default")
    assert not problems, f"{problems} (the unmapped NOT NULL columns: {sorted(unmapped)})"


# ══ production's ingest, under foxy_app and FORCE RLS ═══════════════════════════════════════════════════════

def _force_rls(table: str) -> tuple[bool, bool]:
    with engine.connect() as conn:
        return tuple(conn.execute(text(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t"), {"t": table}).one())


def test_production_s_ingest_writes_pass_confined_to_foxy_app(client):
    with engine.connect() as conn:
        assert conn.execute(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'foxy_app'")).scalar_one() \
            is False, "foxy_app bypasses RLS, so nothing below is confined"
    assert _force_rls("org_policies") == (True, True), "0076's FORCE RLS on org_policies is not in force"
    assert _force_rls("audit_logs") == (True, True)

    org = org_like_production()
    events = [e for p in sdk_1_11_0_posts(("observe_default_policy_no_agent", "block_mode_blocked"))
              for e in json.loads(p["body"])]
    report = ingest_like_8e6a083(org, events)
    assert report["current_user"] == "foxy_app"
    assert report["policy_inserted"] is True, "the org_policies INSERT never ran, so FORCE RLS was never met"
    assert [r["seq"] for r in report["rows"]] == [1, 2]
    # the INSERT carried production's columns only, and every one of them
    assert set(report["rows"][0]["columns"]) == (
        set(PROD_INGEST_AUDITLOG_KWARGS) | {"id", "grading_started_at", "graded_at"})

    with engine.connect() as conn:
        policy = conn.execute(text("SELECT * FROM org_policies WHERE org_id = :o"), {"o": org["org_id"]}).mappings().one()
        stamp = conn.execute(text("SELECT last_used_at FROM api_keys WHERE id = :i"),
                             {"i": org["api_key_id"]}).scalar_one()
        next_seq = conn.execute(text("SELECT next_seq FROM org_sequences WHERE org_id = :o"),
                                {"o": org["org_id"]}).scalar_one()
    assert (policy["pii_detection"], policy["max_token_threshold"], policy["enforcement_mode"]) == (True, 50000, "flag")
    assert policy["sdk_enforcement"] is None and stamp is not None and next_seq == 3

    # this tree reads what production wrote: its own recompute and both verifiers
    v = client.get("/v1/verify", headers=org["auth"]).json()
    assert v["ok"] is True and v["count"] == 2, v
    body = client.get("/v1/logs/export?format=json", headers=org["auth"]).json()
    assert [r["chain_version"] for r in body["logs"]] == [4, 4]
    assert prod_verifier().verify_export(body)["ok"] is True


def test_the_control_production_s_ingest_scoped_to_another_workspace_is_refused():
    """The anti-vacuity half: the same statements, scoped to a different workspace, must be stopped by row-level
    security. If they passed, the test above would prove nothing about confinement."""
    org, other = org_like_production(), org_like_production("Another workspace")
    events = json.loads(sdk_1_11_0_posts(("observe_default_policy_no_agent",))[0]["body"])
    with pytest.raises(DBAPIError, match="row-level security"):
        ingest_like_8e6a083(org, events, scope_org=other["org_id"])
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_logs WHERE org_id = :o"),
                            {"o": org["org_id"]}).scalar_one() == 0
