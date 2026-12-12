"""L49 · organizations.subscription_cancel_at and paddle_state_at: a Paddle subscription's scheduled end, and the time
of the last Paddle subscription event applied

`POST /v1/billing/cancel` cancels a Paddle subscription at the end of the period already paid for
(`effective_from: next_billing_period`). Paddle keeps the subscription `active` until that date and holds the date in
`scheduled_change.effective_at`; nothing here held it, so a reload of the dashboard offered Cancel again and could not
say when access ends. `subscription_cancel_at` keeps it: written from Paddle's answer to the cancel and by every
subscription state webhook, cleared by a state webhook with no scheduled cancel and by a new purchase (foxy-extras
`plans/paddle.md`, Amendment 2).

`paddle_state_at` (rework 1, R2, folded into this revision before it was merged or deployed anywhere) is the
`occurred_at` of the last `subscription.*` event applied. Paddle delivers at least once and out of order, so a state
event older than it changes nothing: a late event cannot set a cancel date the customer already undid in Paddle's
portal, nor move the status backwards. Plumbing, not account state: not in the export.

`organizations` is an existing table: its RLS posture and the purge do not change. The account export carries
`subscription_cancel_at` in its `organization` section; the staff data browser filters on neither. Both nullable with
no default, so the upgrade rewrites no row and a rollback to 0094 loses only scheduled dates and stamps, which the
next Paddle state event or Cancel press writes again.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0095"
down_revision = "0094"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations",
                  sa.Column("subscription_cancel_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("organizations",
                  sa.Column("paddle_state_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("organizations", "paddle_state_at")
    op.drop_column("organizations", "subscription_cancel_at")
