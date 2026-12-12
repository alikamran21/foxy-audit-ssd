"""org_policies joins the tenant-isolated tables (#6)

`org_policies` was the one org-scoped table with no row-level security and no
note saying why. Its `org_id` is the PRIMARY KEY -- as purely org-scoped as a
table gets -- and its closest sibling `org_sequences` (also org-id keyed, also
written during ingest) has carried the tenant policy since 0035. Not
exploitable today: every read is `db.get(OrgPolicy, <an authenticated org
id>)`, so a caller only ever fetches its own row. But it was the one table
where a future `select(OrgPolicy)` that forgot a filter would silently read
across tenants, while the identical mistake on the thirteen policy-bearing
tables is caught by the policy. On a product selling tenant isolation that
asymmetry is a decision, and this is it.

Every consumer was read before this shipped, and each already satisfies the
predicate: `routers/policies` and `routers/logs` (which creates the row on
first ingest, so WITH CHECK is exercised) run inside `_scope_org`;
`routers/account` under `require_role`; the worker, `judge_routing`,
`org_notifications` and `user_notifications` read it on the BYPASSRLS
connection without setting the org first, so the policy does not filter them
(corrected in #420: this said they `set_config` the org before reading, and
none of them does); the admin routers read as the superuser. The standard
policy, same text as 0035 and 0072.

Revision ID: 0076
Revises: 0075
"""

from alembic import op

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE org_policies ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE org_policies FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS org_policy_isolation ON org_policies")
    op.execute("""
        CREATE POLICY org_policy_isolation ON org_policies
        USING (org_id = current_setting('app.current_org', true)::uuid)
        WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_policy_isolation ON org_policies")
    op.execute("ALTER TABLE org_policies NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE org_policies DISABLE ROW LEVEL SECURITY")
