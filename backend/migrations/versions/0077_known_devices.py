"""known_devices — the new-device fingerprint with its own lifetime (#361)

`is_new_device` answered "have we seen this browser before?" from `login_events`,
and #358 purges that table at 30 days, so a single-device customer returning
after a month got NO "New sign-in" email — attacker or not (measured 1 -> 0,
register #361). Staff had the same shape at 365 days through `staff_sessions`.

Owner decision 2026-09-20 (option A): a device fingerprint with its own
retention, independent of the sign-in log — 12 months from last seen — holding
NO raw IP and NO raw user-agent. One table closes both halves:

    fingerprint   sha256(pepper || ua_family || ip_class), hex. ua_family is the
                  bounded user-agent the old answer already compared; ip_class
                  is the /24 (v4) or /48 (v6) — never the address. The pepper
                  is DEVICE_PEPPER (falls back to API_KEY_PEPPER), so a stolen
                  table cannot be brute-forced across the small UA x /24 space.
    user_id/org_id  the customer half; staff_user_id the staff half, with
                  org_id NULL — the two halves never share a row.
    first_seen / last_seen   retention keys off last_seen (usage.purge_known_devices).

Posture A, like `user_sessions`: ENABLE + FORCE + one FOR ALL `org_isolation`
policy on `org_id = current_setting('app.current_org', true)::uuid`. The
customer login path asks the question as the superuser after its scoped
transaction has committed, the staff path never scopes, and the purge runs in
the worker — every consumer of the staff rows (org_id NULL, which the tenant
predicate can never match) is a BYPASSRLS role, and a confined session sees
exactly its own tenant's rows, as the roster in
test_force_rls_posture_a.py now requires.

Revision ID: 0077
Revises: 0076
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0077"
down_revision = "0076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "known_devices",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", UUID(as_uuid=True),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True),
        sa.Column("user_id", UUID(as_uuid=True),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("staff_user_id", UUID(as_uuid=True),
                  sa.ForeignKey("staff_users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        # exactly one owner: a customer user or a staff user, never both, never neither
        sa.CheckConstraint(
            "(user_id IS NOT NULL AND org_id IS NOT NULL AND staff_user_id IS NULL) OR "
            "(user_id IS NULL AND org_id IS NULL AND staff_user_id IS NOT NULL)",
            name="ck_known_devices_one_owner"),
    )
    op.create_index("ix_known_devices_user", "known_devices", ["user_id", "last_seen"])
    op.create_index("ix_known_devices_staff", "known_devices", ["staff_user_id", "last_seen"])
    op.create_index("ix_known_devices_last_seen", "known_devices", ["last_seen"])
    # one row per (owner, device): two overlapping sign-ins from one new device
    # would otherwise both insert and both alert (review of 1286afa). Partial,
    # because each owner column is NULL on the other half of the table.
    op.execute("CREATE UNIQUE INDEX uq_known_devices_user_fp ON known_devices (user_id, fingerprint) "
               "WHERE user_id IS NOT NULL")
    op.execute("CREATE UNIQUE INDEX uq_known_devices_staff_fp ON known_devices (staff_user_id, fingerprint) "
               "WHERE staff_user_id IS NOT NULL")
    op.execute("ALTER TABLE known_devices ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE known_devices FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY org_isolation ON known_devices
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_isolation ON known_devices")
    op.execute("DROP INDEX IF EXISTS uq_known_devices_staff_fp")
    op.execute("DROP INDEX IF EXISTS uq_known_devices_user_fp")
    op.drop_index("ix_known_devices_last_seen", table_name="known_devices")
    op.drop_index("ix_known_devices_staff", table_name="known_devices")
    op.drop_index("ix_known_devices_user", table_name="known_devices")
    op.drop_table("known_devices")
