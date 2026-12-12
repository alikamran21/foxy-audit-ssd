"""The login code step's challenge — EXPAND (#467)

Until this revision the login code step (`POST /v1/auth/mfa`, `POST /admin/v1/auth/mfa`) took an email and a
code and nothing else, so while a code was pending anyone who read it (a shared mailbox, a leaked hash) could
finish the sign-in without the password, and anyone who knew the email could burn it with five wrong guesses.
From here the password step issues a random challenge with the code and returns it once; the code step needs
both, and finds the account by its challenge before any code is weighed.

  * `users.mfa_challenge_hash` and `staff_users.mfa_challenge_hash` (VARCHAR(64) NULL) — the SHA-256 of that
    challenge, beside `mfa_code_hash`. Spent with the code, replaced by the next one. Never serialised.

No index: the code step reads the few accounts on one email and compares each in constant time.

⚠ NOTHING IS BACKFILLED. A login code pending at the deploy has no challenge, so it cannot finish, and the person
signs in again: the cut-over line. An installed desktop app older than this release cannot finish an MFA sign-in
until it is updated. Adding a nullable column is a catalogue change, not a table rewrite.

The downgrade drops both columns. Nothing durable is lost: a challenge lives as long as its five-minute code.

Revision ID: 0087
Revises: 0086
"""

import sqlalchemy as sa
from alembic import op

revision = "0087"
down_revision = "0086"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("mfa_challenge_hash", sa.String(length=64), nullable=True))
    op.add_column("staff_users", sa.Column("mfa_challenge_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("staff_users", "mfa_challenge_hash")
    op.drop_column("users", "mfa_challenge_hash")
