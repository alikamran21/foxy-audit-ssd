"""handoff_refusals and login_events.attempts: refused old-app sign-ins keep a tripwire (cutover-security S1)

D5 refuses an org-key handoff from a desktop app older than 1.18.0 with no code and no email. Before D5 every such
try emailed the admin, and that email was the only sign that someone held the workspace's SDK key. The owner amended
D5 on 2026-10-07: at most one email a day per workspace, a notice in the dashboard for its admins, and the sign-in
history keeps one row per address per day with a count rather than one row per try.

Amended in place twice (rework 1 and rework 2 of the security batch); 0090 had reached no shared database. A database
that ran an earlier 0090 goes back to 0089 with THAT file, then up with this one.

* `handoff_refusals`, one row per workspace, written by the refusal and read by the notice:
    window_started_at   when the current 24-hour email window opened: the day's emails were staged then. NULL until
                        a refusal stages one (none is while user notifications are switched off, rework 2 SR10);
    unseen              refused tries since an admin last dismissed the notice;
    last_at             the latest refused try;
    dismissed_at        when an admin last dismissed the notice.
  Posture A, like `known_devices`: ENABLE + FORCE + one FOR ALL `org_isolation` policy. The refusal scopes the
  workspace first (`auth._scope_org`, rework 1 SR5) and writes it as `foxy_app`, so it works under a login role
  without BYPASSRLS; the notice reads and dismisses it as `foxy_app` under the admin's own workspace. Grants come
  from 0021's default privileges.
* `login_events.attempts`: how many tries one row stands for. 1 for every row written so far and every row any
  other path writes (a server default, so an older image that never names the column still inserts).
* `login_events.last_attempt_at`: the latest try of a refused-handoff row, set from its first try (rework 2 SR12),
  so it also marks the rows a refusal writes; NULL on every row other paths write, whose `created_at` is their one
  try. A refusal folds into its workspace's row for the same address from the last 24 hours (rework 2 SR11). The
  staff views and the sign-in history order and window by it.
* `notifications.send_tries`, `next_send_at`, `claimed_at` (rework 2 SR8): the delivery state of the outbox markers
  that are retried (`handoff_refused`): how many sends were tried, when the next may run, and when the last was
  claimed (on a sent marker, when it went). `send_tries` defaults to 0 and the other two are nullable, so every
  other writer, an older image included, inserts as before.

Additive: a new table and five columns, two defaulted, three nullable; no backfill, no data change. The downgrade
drops all of it.

Revision ID: 0090
Revises: 0089
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0090"
down_revision = "0089"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("login_events", sa.Column("attempts", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("login_events", sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("notifications", sa.Column("send_tries", sa.SmallInteger(), nullable=False, server_default="0"))
    op.add_column("notifications", sa.Column("next_send_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("notifications", sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "handoff_refusals",
        sa.Column("org_id", UUID(as_uuid=True),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("unseen", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dismissed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("ALTER TABLE handoff_refusals ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE handoff_refusals FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY org_isolation ON handoff_refusals
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_isolation ON handoff_refusals")
    op.drop_table("handoff_refusals")
    op.drop_column("notifications", "claimed_at")
    op.drop_column("notifications", "next_send_at")
    op.drop_column("notifications", "send_tries")
    op.drop_column("login_events", "last_attempt_at")
    op.drop_column("login_events", "attempts")
