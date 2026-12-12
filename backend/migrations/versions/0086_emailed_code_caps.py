"""Every emailed code gets a guess counter, and staff codes a table of their own — EXPAND (#458, #448)

Until this revision nothing capped the guesses at an emailed 6-digit code, and four purposes a signed-in session can
reach (key regeneration, the customer MFA enrolment, the staff step-up and the staff MFA enrolment) shared the
login slot. From here the fifth wrong guess at a code burns it (`mfa.check_code`), and each code has its own place:

  * `users.mfa_failed_codes` and `staff_users.mfa_failed_codes` (SMALLINT NOT NULL DEFAULT 0) — wrong guesses
    against the pending LOGIN code, the only code left in `mfa_code_*`. Issuing a login code resets it.
  * `verification_codes.failed_codes` (SMALLINT NOT NULL DEFAULT 0) — the same, per row. The table now holds
    `key_regen` and `mfa_enable` codes beside `step_up`, so a session's codes never touch the login slot.
  * `staff_verification_codes` — the staff twin, for `step_up` and `mfa_enable`. It has no org and no RLS, like
    `staff_users`: staff paths run as the superuser. Its one index, on `staff_user_id`, is built with the table it
    is on, so nothing that already exists is locked (#407's rule is about existing tables).

⚠ NOTHING IS BACKFILLED. Every existing count starts at 0. A code pending in the old slot for a key regeneration or
a staff step-up when this deploys is simply gone, and the person asks for a new one: the cut-over note, a one-time
five-minute window. Adding a NOT NULL column with a constant default is a catalogue change in Postgres 11 and
later, not a table rewrite.

The downgrade drops the table and the three columns. Nothing durable is lost: the rows are five-minute codes, and a
count means nothing without its code.

Revision ID: 0086
Revises: 0085
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0086"
down_revision = "0085"
branch_labels = None
depends_on = None

_INDEX = "ix_staff_verification_codes_staff_user_id"


def upgrade() -> None:
    op.add_column("users",
                  sa.Column("mfa_failed_codes", sa.SmallInteger(), nullable=False, server_default="0"))
    op.add_column("staff_users",
                  sa.Column("mfa_failed_codes", sa.SmallInteger(), nullable=False, server_default="0"))
    op.add_column("verification_codes",
                  sa.Column("failed_codes", sa.SmallInteger(), nullable=False, server_default="0"))
    op.create_table(
        "staff_verification_codes",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("staff_user_id", UUID(as_uuid=True),
                  sa.ForeignKey("staff_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failed_codes", sa.SmallInteger(), nullable=False, server_default="0"),
    )
    op.create_index(_INDEX, "staff_verification_codes", ["staff_user_id"])


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="staff_verification_codes")
    op.drop_table("staff_verification_codes")
    op.drop_column("verification_codes", "failed_codes")
    op.drop_column("staff_users", "mfa_failed_codes")
    op.drop_column("users", "mfa_failed_codes")
