"""L62 · Live proof's last checks: the judge payload counts and the deletion receipts (foxy-extras
`plans/features-2027/f5-live-proof.md`, section 8 and Amendment 10)

* `judge_payload_daily`: per workspace and UTC day, how many gradings the worker handed to an AI judge (`handed`, a
  handing: a row graded twice is counted twice), how many of those held a field outside the allowed lists
  (`unlisted`) and the newest such record's seq, and how many enforcement rows were never sent to a judge
  (`never_sent`). Counts only, never a field's value. Written by `worker._count_handing` before the first provider
  call and by the enforcement write-back; read by check 12 (`proof.check_judge_payload`). Primary key
  (`org_id`, `day`). Rows older than 400 days go with `usage.purge_proof_checks`, with a receipt of the kind
  `judge_payload_counts` (rework 1, Amendment 11, 8).
* `deletion_receipts`: one row per workspace, kind and UTC day of the purge (`day`, unique with `org_id` and `kind`;
  rework 1, Amendment 11, 1): how many rows the day's passes removed, added up, and the newest pass's period, cutoff
  and time. Never an id of a removed row. Written by the purges in `app.usage`, in the delete's own transaction, as
  an upsert on that key; read by `GET /v1/proof/deletion-receipts`; receipts older than 400 days go with
  `usage.purge_proof_checks`, which writes no receipt for them.

Both posture A (ENABLE, FORCE, `org_isolation`), cascading from `organizations`, exported with the account. Grants to
`foxy_app` come from 0021's default privileges and are also given here by name. The downgrade drops both tables.

Revision ID: 0099
Revises: 0098
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0099"
down_revision = "0098"
branch_labels = None
depends_on = None

ROLE = "foxy_app"
#: The kinds a receipt may name, each one purge's rows (`usage.RECEIPT_KINDS`).
KINDS = ("login_events", "dead_sessions", "known_devices", "handoff_tokens", "proof_results", "checkpoints",
         "staff_actions", "traffic_events", "judge_payload_counts")


def _org_isolation(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"""
        CREATE POLICY org_isolation ON {table}
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {ROLE}")


def upgrade() -> None:
    op.create_table(
        "judge_payload_daily",
        sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("handed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unlisted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("newest_unlisted_seq", sa.BigInteger(), nullable=True),
        sa.Column("never_sent", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    _org_isolation("judge_payload_daily")

    kinds = ", ".join(f"'{k}'" for k in KINDS)
    op.create_table(
        "deletion_receipts",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("removed", sa.BigInteger(), nullable=False),
        sa.Column("period_days", sa.Integer(), nullable=True),
        sa.Column("cutoff", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint(f"kind IN ({kinds})", name="ck_deletion_receipts_kind"),
        sa.CheckConstraint("removed > 0", name="ck_deletion_receipts_removed"),
        sa.UniqueConstraint("org_id", "kind", "day", name="uq_deletion_receipts_org_kind_day"),
    )
    op.create_index("ix_deletion_receipts_org_purged", "deletion_receipts", ["org_id", "purged_at"])
    op.create_index("ix_deletion_receipts_purged", "deletion_receipts", ["purged_at"])
    _org_isolation("deletion_receipts")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_isolation ON deletion_receipts")
    op.drop_table("deletion_receipts")
    op.execute("DROP POLICY IF EXISTS org_isolation ON judge_payload_daily")
    op.drop_table("judge_payload_daily")
