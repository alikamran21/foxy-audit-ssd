"""row-level security on staff_verification_codes, platform-wide (#468 item 2)

`staff_verification_codes` (0086, #458) holds each staff member's step-up and MFA-enrolment code rows: a hash, an
expiry, a guess count. It was created with row-level security off and no policy, the posture of `staff_users`,
while its sibling `staff_sessions` has carried ENABLE + FORCE since 0044 and a platform-wide policy since 0075.

This revision gives it 0075's posture exactly:

  * ENABLE and FORCE ROW LEVEL SECURITY, so the table's posture is decided and counted with the others;
  * `staff_verification_codes_platform_wide`: USING (true) WITH CHECK (true), every row, every direction.

A platform table has no `org_id` and no tenant. The policy says so rather than inventing a predicate, for the
reason 0075 gives: a stricter one (posture B, deny the app role) would lock out a confined staff console, which
reads and writes this table from four staff routes (step-up request and confirm, MFA enable and confirm) as
whatever role it logs in as. dev2's `foxy_dev` is such a console. Grants are unchanged: 0021's default privileges
already give `foxy_app` its DML here.

No data changes. The downgrade drops the policy and turns RLS back off.

Revision ID: 0088
Revises: 0087
"""

from alembic import op

revision = "0088"
down_revision = "0087"
branch_labels = None
depends_on = None

TABLE = "staff_verification_codes"
POLICY = f"{TABLE}_platform_wide"


def upgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"DROP POLICY IF EXISTS {POLICY} ON {TABLE}")
    op.execute(f"""
        CREATE POLICY {POLICY} ON {TABLE}
        USING (true)
        WITH CHECK (true)
    """)


def downgrade() -> None:
    op.execute(f"DROP POLICY IF EXISTS {POLICY} ON {TABLE}")
    op.execute(f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} DISABLE ROW LEVEL SECURITY")
