"""worker_heartbeat.paused_reason: why grading is paused, for the admin health page (#472 item 3)

Since #453 each grading pass asks first whether the login role can take `db_app_role` (`worker._grading_role_ready`).
On a no it claims nothing, pays for no judge call and withholds the heartbeat, so the admin console's health page
could only say the worker was stale: the reason was in the worker's log alone.

This revision adds one nullable text column to the single-row liveness table. The worker writes why it paused, and
clears it with its next heartbeat; the health page shows it. Additive: no default, no backfill, no data changes, and
the table's grants and posture are unchanged (the worker already writes this row as its login role).

The downgrade drops the column.

Revision ID: 0089
Revises: 0088
"""

import sqlalchemy as sa
from alembic import op

revision = "0089"
down_revision = "0088"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("worker_heartbeat", sa.Column("paused_reason", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("worker_heartbeat", "paused_reason")
