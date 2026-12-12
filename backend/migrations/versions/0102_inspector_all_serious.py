"""org_policies.inspector_all_serious: the workspace's "Treat every one as serious" (L85)

foxy-extras plans/features-2027/f7-answer-safety.md, section 14 (X1) and Amendment 59. A workspace admin's switch on
the dashboard's Policy page: when on, the Inspector rates every finding about what goes into an AI as high on the
machines that run an app with the workspace's API key (INP-001, RUN-201 and RUN-204 are raised; the other four
already are). The SDK reads it from the copy of the policy it keeps beside its spool; it governs no call, so it
stays out of the policy snapshot the evidence chain records.

* `org_policies.inspector_all_serious`, boolean, NOT NULL, server default false: every workspace reads false until an
  admin turns it on, and an older image that never names it still inserts a policy row. Nothing is backfilled.

Revision ID: 0102
Revises: 0101
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0102"
down_revision = "0101"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("org_policies", sa.Column("inspector_all_serious", sa.Boolean(), nullable=False,
                                            server_default=sa.text("false")))


def downgrade() -> None:
    op.drop_column("org_policies", "inspector_all_serious")
