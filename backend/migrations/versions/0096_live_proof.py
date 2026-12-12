"""L54 · Live proof's tables: chain checkpoints and the proof checks' results (foxy-extras
`plans/features-2027/f5-live-proof.md`, Amendment 1)

* `chain_checkpoints`: the proof job's record that it recomputed a workspace's chain up to `seq` and found
  `chain_hash` there. `GET /v1/verify` above 50,000 rows recomputes only the rows after the newest checkpoint of the
  newest lineage, a lineage being one recompute from genesis (`method` `genesis`, `from_seq` 0) and the checkpoints
  later passes made from it (`method` `checkpoint`, `from_seq` the checkpoint they started from), all carrying that
  recompute's `lineage_id` and time (`genesis_at`). `retired_at` is set on every checkpoint of a workspace when a
  recompute from genesis fails, so none is trusted again. Posture A (ENABLE, FORCE, `org_isolation`), cascading from
  `organizations`; not exported (each row is one of the ledger's own seqs and hashes).
* `proof_checks`: one row per check per pass per workspace: the check, the result (`pass`, `fail`, `not_run`,
  `not_configured`; a CHECK constraint), when it ran, the period it judged, its evidence (counts, seqs and times,
  never content or a key) and `evidence_hash`, SHA-256 of the canonical form (`app.proof.evidence_hash`). Posture A,
  cascading from `organizations`; exported with the account.
* `platform_proof_checks`: the same for the three platform checks (`retention`, `restore`, `isolation`), with no
  `org_id` and no row-level security, so every workspace's confined role reads it: its evidence names no workspace.
  Posture C, like `admin_chain_anchors`.

Rows of both result tables are kept 400 days and checkpoints for the newest two lineages per workspace, removed by
`usage.purge_proof_checks`. Grants come from 0021's default privileges. The downgrade drops the three tables.

Revision ID: 0096
Revises: 0095
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0096"
down_revision = "0095"
branch_labels = None
depends_on = None

RESULTS = "result IN ('pass', 'fail', 'not_run', 'not_configured')"


def _org_isolation(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"""
        CREATE POLICY org_isolation ON {table}
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)


def upgrade() -> None:
    op.create_table(
        "chain_checkpoints",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("lineage_id", UUID(as_uuid=True), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("chain_hash", sa.String(64), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("from_seq", sa.BigInteger(), nullable=False),
        sa.Column("rows_recomputed", sa.BigInteger(), nullable=False),
        sa.Column("genesis_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("made_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("method IN ('genesis', 'checkpoint')", name="ck_chain_checkpoints_method"),
    )
    op.create_index("ix_chain_checkpoints_org_seq", "chain_checkpoints", ["org_id", "seq"])
    _org_isolation("chain_checkpoints")

    op.create_table(
        "proof_checks",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("check_name", sa.String(32), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("ran_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence", JSONB(), nullable=False),
        sa.Column("evidence_hash", sa.String(64), nullable=False),
        sa.CheckConstraint(RESULTS, name="ck_proof_checks_result"),
    )
    op.create_index("ix_proof_checks_org_check_ran", "proof_checks", ["org_id", "check_name", "ran_at"])
    op.create_index("ix_proof_checks_ran", "proof_checks", ["ran_at"])
    _org_isolation("proof_checks")

    op.create_table(
        "platform_proof_checks",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("check_name", sa.String(32), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("ran_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence", JSONB(), nullable=False),
        sa.Column("evidence_hash", sa.String(64), nullable=False),
        sa.CheckConstraint(RESULTS, name="ck_platform_proof_checks_result"),
    )
    op.create_index("ix_platform_proof_checks_check_ran", "platform_proof_checks", ["check_name", "ran_at"])


def downgrade() -> None:
    op.drop_table("platform_proof_checks")
    op.execute("DROP POLICY IF EXISTS org_isolation ON proof_checks")
    op.drop_table("proof_checks")
    op.execute("DROP POLICY IF EXISTS org_isolation ON chain_checkpoints")
    op.drop_table("chain_checkpoints")
