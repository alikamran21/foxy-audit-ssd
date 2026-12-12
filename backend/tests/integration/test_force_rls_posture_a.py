"""#250 · the FORCE-RLS negative test that CAN fail, on every posture-A table.

THE GUARD THAT COULD NOT FAIL
-----------------------------
The obvious negative test for FORCE ROW LEVEL SECURITY — "run with no
`app.current_org` and assert the row is denied" — observes an error, not a
policy decision: `set_config(…, true)` is transaction-local and a custom GUC's
reset value is `''`, not NULL, so on a recycled connection
`current_setting('app.current_org', true)::uuid` raises
`invalid input syntax for type uuid: ""`. It would raise exactly the same with
the policy dropped. Green for the wrong reason, on every posture-A table.

WHY FORCE IS INVISIBLE TO EVERY BEHAVIOURAL GUARD IN THIS SUITE
---------------------------------------------------------------
ENABLE makes the policy apply to everyone but the table's OWNER (and
superusers / BYPASSRLS); FORCE is the one thing that extends it to the owner.
Every table here is owned by `foxy`, a superuser, and the only role a policy
ever filters is `foxy_app`, which owns nothing. So the confined-role guards
(`test_ai_systems::test_rls_posture_a_hides_the_row_from_the_confined_role`,
the R1 pattern) prove ENABLE + policy and say nothing about FORCE: drop FORCE
on any of these tables and they all stay green. Measured at 278ef23 with
`ALTER TABLE audit_logs NO FORCE ROW LEVEL SECURITY`: the only thing that
tripped was `test_rls_visibility::test_the_answer_covers_every_force_table…`,
and only because #254's comparison happens to filter one side on
`relforcerowsecurity` and the other on `row_security_active()` — a
coincidence its docstring does not claim and a rewrite would lose.

WHAT THIS DOES INSTEAD
----------------------
1. The census, against a WRITTEN roster. Every posture-A table has ENABLE,
   FORCE, and exactly one FOR ALL policy whose USING *and* WITH CHECK are the
   tenant predicate — by name, so the failure says which table. Both sides:
   USING filters reads, WITH CHECK refuses a write that names another org,
   and `ALTER POLICY … WITH CHECK (true)` leaves every read-side guard green
   (the review of ba17f43 planted exactly that; 17 passed). The roster is spelled
   out rather than derived (#254: derived counts go stale silently; a roster
   has to be edited by hand when a migration adds or drops a tenant table, and
   the test fails in both directions until it is).
2. FORCE observed as a POLICY DECISION, per table, without seeding a row: in
   a transaction that is rolled back, the table is handed to `foxy_app` and
   `row_security_active(oid)` is asked as that owner. It is Postgres's own
   answer to "will a policy filter me here" and it accounts for ownership and
   FORCE together (rls.py's argument). The premise is established first, the
   R1 way — the measurement must be able to say NO: with FORCE switched off
   inside the same transaction the owner is exempt and the answer is false,
   so a true answer with FORCE on is FORCE's doing and not ENABLE's.
   Nothing here touches an application row, so an empty database passes and
   a policy that was dropped fails.

Falsified on 2026-09-20 with `ALTER TABLE audit_logs NO FORCE ROW LEVEL
SECURITY` committed and again inside a scratch transaction: both tests name
`audit_logs`; restored, both pass. A `DISABLE ROW LEVEL SECURITY` on
`usage_daily` fails the census too (ENABLE gone, policy still there), and so
does `ALTER POLICY org_isolation ON audit_logs WITH CHECK (true)` (2026-09-21).
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.db import SessionLocal

#: Posture A — ENABLE + FORCE + one FOR ALL `org_isolation`-shaped policy on
#: `org_id = current_setting('app.current_org', true)::uuid`. Sixteen at 278ef23
#: (the register entry counted thirteen on 2026-08-26; 0068 `ai_systems` and two
#: more arrived since); seventeen at 0077 (`known_devices`, #361 — its staff
#: rows carry org_id NULL and are reachable only by BYPASSRLS roles, which is
#: every reader they have); eighteen at 0090 (`handoff_refusals`, cutover-security
#: S1); nineteen at 0092 (`terms_acceptances`, #549); twenty-one at 0096 (L54, Live proof:
#: `chain_checkpoints` and `proof_checks`; `app.proof.ISOLATION_TABLES` is held equal to this); twenty-three at 0099
#: (L62: `deletion_receipts` and `judge_payload_daily`); twenty-four at 0100 (L63: `proof_digests`); twenty-five at 0101 (L66:
#: `profile_versions`).
#: Edit this by hand when a migration changes it.
POSTURE_A = (
    "account_actions", "ai_systems", "audit_events", "audit_logs", "chain_anchors", "chain_checkpoints",
    "deletion_receipts", "export_jobs", "handoff_refusals", "human_reviews", "invoices", "judge_payload_daily",
    "known_devices", "notifications", "org_policies", "org_sequences", "profile_versions", "proof_checks",
    "proof_digests",
    "sso_connections", "terms_acceptances", "usage_daily", "user_sessions", "verification_codes",
    "webhook_subscriptions",
)
TENANT_PREDICATE = "(org_id = (current_setting('app.current_org'::text, true))::uuid)"

_CENSUS = text("""
    SELECT c.relname,
           c.relrowsecurity,
           c.relforcerowsecurity,
           (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)            AS policies,
           (SELECT string_agg(p.polcmd::text, ',') FROM pg_policy p
             WHERE p.polrelid = c.oid)                                             AS commands,
           (SELECT string_agg(pg_get_expr(p.polqual, p.polrelid), ' || ')
              FROM pg_policy p WHERE p.polrelid = c.oid)                           AS quals,
           (SELECT string_agg(pg_get_expr(p.polwithcheck, p.polrelid), ' || ')
              FROM pg_policy p WHERE p.polrelid = c.oid)                           AS checks
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
     ORDER BY 1
""")


def _census() -> dict[str, dict]:
    db = SessionLocal()
    try:
        rows = db.execute(_CENSUS).mappings().all()
    finally:
        db.close()
    return {r["relname"]: dict(r) for r in rows}


def test_every_posture_a_table_carries_enable_force_and_the_tenant_policy() -> None:
    """The census, table by table, against the written roster — both ways."""
    census = _census()
    missing = [t for t in POSTURE_A if t not in census]
    assert not missing, f"roster names tables the schema no longer has: {missing}"

    faults = []
    for table in POSTURE_A:
        c = census[table]
        if not c["relrowsecurity"]:
            faults.append(f"{table}: ROW LEVEL SECURITY is not ENABLED")
        if not c["relforcerowsecurity"]:
            faults.append(f"{table}: ROW LEVEL SECURITY is not FORCED — the owner is exempt")
        if c["policies"] != 1 or c["commands"] != "*":
            faults.append(f"{table}: expected one FOR ALL policy, found {c['policies']} ({c['commands']})")
        if c["quals"] != TENANT_PREDICATE:
            faults.append(f"{table}: USING predicate is {c['quals']!r}")
        # The write side. USING alone filters reads; WITH CHECK is what refuses
        # an INSERT/UPDATE that names another org, and a policy regressed to
        # `WITH CHECK (true)` passes every read-side guard (review of ba17f43).
        # All sixteen carry the tenant predicate explicitly, so it is pinned.
        if c["checks"] != TENANT_PREDICATE:
            faults.append(f"{table}: WITH CHECK predicate is {c['checks']!r} — a confined "
                          f"session could write rows into another org")
    assert not faults, "\n".join(faults)

    # The other direction: a tenant-predicated table the roster does not name is
    # a new posture-A table nobody wrote down, or one that lost its way here.
    tenant_tables = sorted(t for t, c in census.items()
                           if c["quals"] and "app.current_org" in c["quals"])
    assert tenant_tables == sorted(POSTURE_A), (
        "posture-A roster and catalog disagree: not in roster %s, not in catalog %s"
        % (sorted(set(tenant_tables) - set(POSTURE_A)),
           sorted(set(POSTURE_A) - set(tenant_tables))))


@pytest.mark.parametrize("table", POSTURE_A)
def test_force_keeps_the_tables_owner_under_the_policy(table: str) -> None:
    """FORCE as a policy decision, measured as the OWNER, in a transaction that
    is rolled back. Premise first (the R1 way): the superuser is never filtered,
    and with FORCE off the owner is exempt — so the measurement can say no."""
    db = SessionLocal()
    try:
        active = text("SELECT row_security_active(CAST(:t AS regclass))")
        assert db.execute(active, {"t": table}).scalar_one() is False, (
            f"{table}: the superuser is reported as filtered — the measurement is broken")
        # Hand the table to the confined role and ask as that owner.
        db.execute(text(f'ALTER TABLE "{table}" OWNER TO "foxy_app"'))
        db.execute(text('SET LOCAL ROLE "foxy_app"'))
        as_owner = db.execute(active, {"t": table}).scalar_one()
        # The premise that makes the answer above mean something: the owner can
        # switch FORCE off on its own table, and is then exempt. Still inside the
        # transaction; nothing of this survives the rollback below.
        db.execute(text(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY'))
        without_force = db.execute(active, {"t": table}).scalar_one()
        assert without_force is False, (
            f"{table}: the owner is filtered even without FORCE, so this cannot measure FORCE")
        assert as_owner is True, (
            f"{table}: FORCE ROW LEVEL SECURITY is not what the catalog says — "
            f"the owner reads this table unfiltered")
    finally:
        db.rollback()
        db.close()
