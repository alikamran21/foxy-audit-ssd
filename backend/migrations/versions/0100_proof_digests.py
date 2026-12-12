"""L63 · Live proof's day digests (foxy-extras `plans/features-2027/f5-live-proof.md`, section 10 and Amendment 13)

* `proof_digests`: one row per workspace and UTC day. The day's four lists (the workspace's results, the platform's
  results, the deletion receipts and the listed staff actions) each have a root, the SHA-256 of the list's canonical
  JSON, and a count; the digest is the SHA-256 of the canonical JSON of the format, the workspace, the day, the
  previous day's digest (`prev`, null for the workspace's first day), the roots and the counts (`app.proof_digest`).
  `made_at` is when the proof pass sealed the day. When the digest was published, the publication's chain, contract,
  transaction, block, status (`confirmed` or `failed`), times and detail (the detail never leaves the server).
  Primary key (`org_id`, `day`). Written by the proof pass (`proof_digest.make_digests`) and the anchor thread
  (`proof_digest.publish_due`); read by the evidence pack (`GET /v1/proof/evidence-pack`) and check 16.

Posture A (ENABLE, FORCE, `org_isolation`), cascading from `organizations`, exported with the account. Kept for the
workspace's life: hashes and counts only, nothing about a person. Grants to `foxy_app` come from 0021's default
privileges and are also given here by name. The downgrade drops the table.

Revision ID: 0100
Revises: 0099
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0100"
down_revision = "0099"
branch_labels = None
depends_on = None

ROLE = "foxy_app"
LISTS = ("results", "platform", "receipts", "staff")


def upgrade() -> None:
    cols = [sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                      primary_key=True),
            sa.Column("day", sa.Date(), primary_key=True),
            sa.Column("prev", sa.String(64), nullable=True),
            sa.Column("digest", sa.String(64), nullable=False)]
    cols += [sa.Column(f"{name}_root", sa.String(64), nullable=False) for name in LISTS]
    cols += [sa.Column(f"{name}_count", sa.Integer(), nullable=False) for name in LISTS]
    cols += [sa.Column("made_at", sa.DateTime(timezone=True), nullable=False),
             sa.Column("published_status", sa.String(16), nullable=True),
             sa.Column("published_chain", sa.String(32), nullable=True),
             sa.Column("published_contract", sa.String(64), nullable=True),
             sa.Column("published_tx", sa.String(128), nullable=True),
             sa.Column("published_block", sa.BigInteger(), nullable=True),
             sa.Column("published_attempted_at", sa.DateTime(timezone=True), nullable=True),
             sa.Column("published_confirmed_at", sa.DateTime(timezone=True), nullable=True),
             sa.Column("published_detail", sa.String(500), nullable=True),
             sa.CheckConstraint("published_status IS NULL OR published_status IN ('confirmed', 'failed')",
                                name="ck_proof_digests_published_status")]
    op.create_table("proof_digests", *cols)
    op.execute("ALTER TABLE proof_digests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE proof_digests FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY org_isolation ON proof_digests
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON proof_digests TO {ROLE}")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_isolation ON proof_digests")
    op.drop_table("proof_digests")
