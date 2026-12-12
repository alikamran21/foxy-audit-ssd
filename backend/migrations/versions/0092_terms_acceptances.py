"""terms_acceptances: the welcome page's terms tick, recorded as what it is (#549)

Ticking "I agree to the Terms of Service and Privacy Policy" on welcome.html posted a Functional cookie consent to
`consent_events`, a row with no account and no terms version: no evidence of the acceptance, and a cookie choice the
visitor never made. The owner (2026-10-15): a real terms-acceptance record, in a table of its own.

* `terms_acceptances`, one row per workspace per pair of versions accepted (UNIQUE on the three): the first
  acceptance of a pair is the evidence, a later tick of the same pair adds nothing, and a key holder looping on the
  route cannot grow the table. A new version of either document is a new row.
    org_id            the workspace that accepted, named by the API key signup issued (`POST /v1/terms/accept`);
    terms_version     the Terms of Service version this deployment serves;
    privacy_version   the Privacy Policy version this deployment serves;
    source            where it was given: "welcome";
    accepted_at       the database's time.
  Nothing about the person or the device: no user, no IP address, no user agent. The key proves the workspace, not
  which person ticked.
  Posture A: ENABLE + FORCE + one FOR ALL `org_isolation` policy. The route writes it as `foxy_app` inside the
  workspace `require_org` scopes. Grants come from 0021's default privileges. `ON DELETE CASCADE` from
  `organizations`: it goes with the workspace, and the purge's model-registry sweep reaches it.

* #564's backfill, corrected (MAIN's round 2). 0091 set `organizations.staff_grant` on every workspace that was ever
  granted; at runtime a purchase clears it (`billing_state.end_trial`). This clears it where a purchase followed the
  grant. A PURCHASE is a paid invoice from a processor (`invoices.provider` stripe or paddle, `status` paid): what
  Stripe's invoice webhook and Paddle's receipt write. Set plan's own receipt is `manual`, and that is the grant, not
  a purchase; a subscription id alone has no date and exempts from the card gate on its own anyway. It FOLLOWED the
  grant when it is later than the workspace's last grant record: an `org.plan.set` or `org.approve` action, an
  `org.trial.extend` that approved (`detail.approved`), or its evaluation redemption. A workspace whose only grant
  mark is `approval_status` (`seed_org`) has no dated grant, so any such payment follows it. The date is the invoice
  row's `created_at`: Paddle's receipt is written when the payment completes, while a Stripe row is written when the
  invoice is finalized and updated when paid, so a Stripe invoice finalized before a grant and paid after it is
  missed. No Stripe account exists, so no deployment holds such a row.

A new table, and that one correction of a flag. The downgrade drops the table and leaves the flag as corrected.

Revision ID: 0092
Revises: 0091
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0092"
down_revision = "0091"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "terms_acceptances",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", UUID(as_uuid=True),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("terms_version", sa.String(16), nullable=False),
        sa.Column("privacy_version", sa.String(16), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("org_id", "terms_version", "privacy_version", name="uq_terms_acceptance_versions"),
    )
    op.execute("ALTER TABLE terms_acceptances ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE terms_acceptances FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY org_isolation ON terms_acceptances
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)
    op.execute("""
        UPDATE organizations o SET staff_grant = false
         WHERE o.staff_grant
           AND EXISTS (
               SELECT 1 FROM invoices i
                WHERE i.org_id = o.id AND i.provider IN ('stripe', 'paddle') AND i.status = 'paid'
                  AND i.created_at > COALESCE(GREATEST(
                      (SELECT max(a.created_at) FROM admin_actions a
                        WHERE a.target_org_id = o.id
                          AND (a.action IN ('org.plan.set', 'org.approve')
                               OR (a.action = 'org.trial.extend' AND a.detail->>'approved' = 'true'))),
                      (SELECT max(r.created_at) FROM evaluation_redemptions r WHERE r.org_id = o.id)),
                    '-infinity'::timestamptz))
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_isolation ON terms_acceptances")
    op.drop_table("terms_acceptances")
