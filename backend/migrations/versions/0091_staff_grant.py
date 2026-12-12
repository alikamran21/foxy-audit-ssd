"""organizations.staff_grant: a workspace Foxy granted access without a payment is not card-gated (#564)

`billing_state.grandfathered` exempted a workspace from the card gate only for a processor subscription id, an unset
cutoff, or a creation date before the cutoff. Every staff grant writes a plan or a window and no subscription id, so
with the gate armed, a workspace created after the cutoff that staff activated by invoice, approved for a demo or gave
more days, and a new evaluation, were all locked for a card nobody asked them for (register #564; #95's invoice case).
The owner's decision, 2026-10-15: a flag every grant sets, which the gate exempts.

* `organizations.staff_grant`, boolean, NOT NULL, server default false (so an older image that never names it still
  inserts). Set by Set plan, Approve demo, Extend trial on a locked workspace (it approves), and an evaluation offer at
  signup and at redeem; cleared by a purchase, which replaces the grant.

THE BACKFILL reads only what a grant itself wrote, so a cutoff set in the past cannot lock a workspace staff already
granted:
  * `approval_status = 'approved'`: written by `billing_state.approve_demo` (Approve demo, Set plan "free", Extend
    trial on a locked workspace) and by `scripts/seed_org.py`, a staff tool;
  * an evaluation offer: `evaluation_offer_id` set, or a row in `evaluation_redemptions` (one per workspace, ever,
    kept when the offer ends);
  * a staff action on the workspace that grants: `org.plan.set` or `org.approve` in `admin_actions`. Not
    `org.trial.extend`: an extend that granted approved the workspace (above), and one that moved an open
    workspace's date, or shortened it, granted nothing.
Every other row keeps false. Nothing else is changed.

Revision ID: 0091
Revises: 0090
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0091"
down_revision = "0090"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("staff_grant", sa.Boolean(), nullable=False,
                                             server_default=sa.text("false")))
    op.execute("""
        UPDATE organizations o SET staff_grant = true
         WHERE o.approval_status = 'approved'
            OR o.evaluation_offer_id IS NOT NULL
            OR EXISTS (SELECT 1 FROM evaluation_redemptions r WHERE r.org_id = o.id)
            OR EXISTS (SELECT 1 FROM admin_actions a
                        WHERE a.target_org_id = o.id
                          AND a.action IN ('org.plan.set', 'org.approve'))
    """)


def downgrade() -> None:
    op.drop_column("organizations", "staff_grant")
