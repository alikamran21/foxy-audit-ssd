"""internship_applications: the internships page's applications, answers and files (lane intern part B)

foxy-extras plans/sale-page-internships.md, section 5's B5 and Amendment 1 (D11: the files as bytea in the table, 5 MB
each, 200 MB in all). One row per application from `POST /v1/internships` (routers/internships.py), each file checked
by app.file_checks before the row is written.

* Platform-only, as `marketing_leads`: no org_id, so no workspace's export reaches it, and no row-level security.
  0021's default privileges would give the confined customer role `foxy_app` every right on a new table; this table
  holds CVs and no customer path has any use for it, so they are revoked here. The app's own login role reads and
  writes it (the route, the staff console, the worker's purge).
* The database holds the form's rules too (B2): one to three areas from ux, cy and mk; a cyber research side exactly
  when cy is chosen; marketing roles from the page's four, only with mk; 2 to 40 hours; the page's three Monday
  answers and two places; a letter as a file or as written words (at most 4,000 characters), never both; each file a
  pdf or docx of 1 byte to 5 MiB whose size is its bytes'. Lengths are the columns'.
* `created_at` is indexed: the console lists newest first, and the worker deletes each row 6 calendar months after it
  (usage.purge_internship_applications).
* deploy/backup.sh dumps the table's definition but never its rows (`--exclude-table-data`): every nightly dump would
  otherwise carry every live file, and a deleted application would outlive its 6 months in the dumps.

Revision ID: 0103
Revises: 0102
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0103"
down_revision = "0102"
branch_labels = None
depends_on = None

ROLE = "foxy_app"


def upgrade() -> None:
    op.create_table(
        "internship_applications",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("full_name", sa.String(120), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("phone", sa.String(24), nullable=False),
        sa.Column("university", sa.String(160), nullable=False),
        sa.Column("degree_year", sa.String(120), nullable=False),
        sa.Column("city", sa.String(80), nullable=True),
        sa.Column("link", sa.String(500), nullable=True),
        sa.Column("areas", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("cyber_side", sa.String(16), nullable=True),
        sa.Column("marketing_roles", postgresql.ARRAY(sa.Text()), nullable=False,
                  server_default=sa.text("'{}'::text[]")),
        sa.Column("hours_per_week", sa.SmallInteger(), nullable=False),
        sa.Column("mondays", sa.String(24), nullable=False),
        sa.Column("join_from", sa.String(24), nullable=False),
        sa.Column("cover_letter_text", sa.Text(), nullable=True),
        sa.Column("cv_bytes", postgresql.BYTEA(), nullable=False),
        sa.Column("cv_name", sa.String(255), nullable=False),
        sa.Column("cv_kind", sa.String(8), nullable=False),
        sa.Column("cv_size", sa.Integer(), nullable=False),
        sa.Column("cv_sha256", sa.CHAR(64), nullable=False),
        sa.Column("letter_bytes", postgresql.BYTEA(), nullable=True),
        sa.Column("letter_name", sa.String(255), nullable=True),
        sa.Column("letter_kind", sa.String(8), nullable=True),
        sa.Column("letter_size", sa.Integer(), nullable=True),
        sa.Column("letter_sha256", sa.CHAR(64), nullable=True),
        sa.Column("consent_words", sa.String(64), nullable=False),
        sa.CheckConstraint("cardinality(areas) BETWEEN 1 AND 3 AND areas <@ ARRAY['ux', 'cy', 'mk']::text[]",
                           name="ck_internship_areas"),
        sa.CheckConstraint("CASE WHEN 'cy' = ANY (areas) THEN cyber_side IS NOT NULL AND cyber_side IN ('problem', 'solution') "
                           "ELSE cyber_side IS NULL END", name="ck_internship_cyber_side"),
        sa.CheckConstraint("marketing_roles <@ ARRAY['Video generation', 'Video editing', 'Running campaigns', "
                           "'Keeping our pages active']::text[] AND (cardinality(marketing_roles) = 0 "
                           "OR 'mk' = ANY (areas))", name="ck_internship_marketing_roles"),
        sa.CheckConstraint("hours_per_week BETWEEN 2 AND 40", name="ck_internship_hours"),
        sa.CheckConstraint("mondays IN ('Every Monday', 'Most Mondays', 'Mondays don''t work')",
                           name="ck_internship_mondays"),
        sa.CheckConstraint("join_from IN ('In person at GIKI', 'Online')", name="ck_internship_join_from"),
        sa.CheckConstraint("(letter_bytes IS NULL) <> (cover_letter_text IS NULL) "
                           "AND char_length(cover_letter_text) <= 4000", name="ck_internship_letter"),
        sa.CheckConstraint("cv_kind IN ('pdf', 'docx') AND cv_size BETWEEN 1 AND 5242880 "
                           "AND cv_size = octet_length(cv_bytes)", name="ck_internship_cv_file"),
        sa.CheckConstraint("(letter_bytes IS NULL AND letter_name IS NULL AND letter_kind IS NULL "
                           "AND letter_size IS NULL AND letter_sha256 IS NULL) OR (letter_name IS NOT NULL "
                           "AND letter_kind IN ('pdf', 'docx') AND letter_size BETWEEN 1 AND 5242880 "
                           "AND letter_size = octet_length(letter_bytes) AND letter_sha256 IS NOT NULL)",
                           name="ck_internship_letter_file"),
    )
    op.create_index("ix_internship_applications_created_at", "internship_applications", ["created_at"])
    op.execute(f"REVOKE ALL ON internship_applications FROM {ROLE}")


def downgrade() -> None:
    op.drop_index("ix_internship_applications_created_at", table_name="internship_applications")
    op.drop_table("internship_applications")
