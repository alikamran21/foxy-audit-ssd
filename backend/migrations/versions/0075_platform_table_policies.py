"""policies for the four platform tables that had FORCE RLS and no policy (#134)

Measured on the migrated test database: seventeen tables carry ENABLE + FORCE
ROW LEVEL SECURITY; thirteen have the tenant policy, and FOUR have no policy at
all -- `staff_sessions` (0044), `staff_notifications` (0043), `platform_config`
and `platform_announcements` (0041). Zero policies under FORCE is DENY-ALL to
any role that is neither superuser nor BYPASSRLS.

Nothing is broken today only because every staff path runs on the `foxy`
superuser connection without `SET LOCAL ROLE`, and no customer path touches
these tables. It is the blocker for confining the staff path, and it fails
LOUDLY rather than quietly: `require_staff` reads `staff_sessions`, so a
confined console dies on its first request. After that, in order:
`platform_config` silently serves `get_int` fallbacks, the notification bell
empties, then the cross-org zeros `rls.cross_org_visibility` exists to name.

These are PLATFORM tables. They have no `org_id` and no tenant; the isolation
boundary this schema draws is the per-tenant policy on the thirteen, never the
grants (0021 grants DML across the schema on purpose), and their siblings
`staff_users`, `admin_actions`, `stripe_events` carry no RLS at all. So the
policy each gets says exactly that -- every row, every direction -- rather than
leaving the deny-all as an accident of an ENABLE/FORCE pair that was never
followed by a CREATE POLICY. FORCE stays: `rls.cross_org_visibility` counts
tables whose policies would filter a confined role, and a table whose policy is
`true` is still one whose posture was decided.

⚠ NOT a tenant-scoped predicate. `current_setting('app.current_org') IS NULL`
would have been tidier on paper and wrong in practice: an admin route that
`_scope_org`s an organisation and then reads platform_config in the same
transaction would be blinded, and the staff path has no GUC of its own to
test for. The decision this migration takes is "platform-wide"; a stricter
one is a later decision with its own guard.

Revision ID: 0075
Revises: 0074
"""

from alembic import op

revision = "0075"
down_revision = "0074"
branch_labels = None
depends_on = None

PLATFORM_TABLES = ("staff_sessions", "staff_notifications",
                   "platform_config", "platform_announcements")


def upgrade() -> None:
    for table in PLATFORM_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_platform_wide ON {table}")
        op.execute(f"""
            CREATE POLICY {table}_platform_wide ON {table}
            USING (true)
            WITH CHECK (true)
        """)


def downgrade() -> None:
    # Back to the deny-all-under-FORCE the four tables shipped with. Safe on
    # the superuser connection the staff path uses today; a confined staff
    # role loses the console on its first request, which is #134 restated.
    for table in PLATFORM_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_platform_wide ON {table}")
