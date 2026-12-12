"""L66 · the Company profile (F9-1; foxy-extras `plans/l66-company-profile.md`, Amendment 1, M1, M2 and M7)

* `profile_versions`: the Company profile's only store. One row per saved version of one part, the company's
  (`scope` 'company', no `system_id`) or one AI system's (`scope` 'system', its `ai_systems` id as a bare id, never a
  foreign key: it is hashed into the version, so nothing may null or cascade it away). `body` is that part's whole
  state after the change; `version` counts the workspace's saves from 1, one number per save across both scopes.
  Each version is chained: `version_hash` is the SHA-256 of the canonical JSON of the version's fields and the one
  before it (`prev_hash`, 64 zeros for the first; `recipe` 1, `app.company_profile.version_hash`). Independent of the
  ledger chain, whose recipe does not change.
* `users.profile_editor`: the per-member edit right an admin grants. Admins hold the right whatever it says. False
  for everyone at the upgrade.

Posture A (ENABLE, FORCE, `org_isolation`), cascading from `organizations`, exported with the account. The confined
role may read and append versions but not rewrite or remove one: UPDATE and DELETE, which 0021's default privileges
give it, are revoked here. The workspace purge runs as the login role and is not affected. The downgrade drops the
table with its versions and the column.

Revision ID: 0101
Revises: 0100
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0101"
down_revision = "0100"
branch_labels = None
depends_on = None

ROLE = "foxy_app"
SCOPES = ("company", "system")


def upgrade() -> None:
    op.create_table(
        "profile_versions",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("system_id", UUID(as_uuid=True), nullable=True),
        sa.Column("body", JSONB(), nullable=False),
        sa.Column("actor_email", sa.String(320), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("version_hash", sa.String(64), nullable=False),
        sa.Column("recipe", sa.SmallInteger(), nullable=False, server_default="1"),
        sa.UniqueConstraint("org_id", "version", name="uq_profile_versions_org_version"),
        sa.CheckConstraint("scope IN ('company', 'system')", name="ck_profile_versions_scope"),
        sa.CheckConstraint("(scope = 'system') = (system_id IS NOT NULL)", name="ck_profile_versions_system_scope"),
        sa.CheckConstraint("version >= 1", name="ck_profile_versions_version"),
    )
    op.execute("ALTER TABLE profile_versions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE profile_versions FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY org_isolation ON profile_versions
            USING      (org_id = current_setting('app.current_org', true)::uuid)
            WITH CHECK (org_id = current_setting('app.current_org', true)::uuid)
    """)
    op.execute(f"GRANT SELECT, INSERT ON profile_versions TO {ROLE}")
    op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON profile_versions FROM {ROLE}")
    op.add_column("users", sa.Column("profile_editor", sa.Boolean(), nullable=False, server_default=sa.text("false")))


def downgrade() -> None:
    op.drop_column("users", "profile_editor")
    op.execute("DROP POLICY IF EXISTS org_isolation ON profile_versions")
    op.drop_table("profile_versions")
