"""The desktop handoff asks for the emailed code after seven days without a proved sign-in — EXPAND (#421)

The org's SDK key mints a token that signs a browser in as the org's first admin. From this revision the redeem
asks for the emailed 6-digit code every time when that admin has MFA on, and, when MFA is off, when the admin's
last PROVED sign-in (a password, Google, company SSO, or a handoff that passed the code) is more than seven days
old or has never happened. Four columns carry it:

  * `users.last_verified_login_at` (TIMESTAMPTZ NULL) — the last proved sign-in. A handoff that did not need the
    code never moves it, or the key could keep its own admin fresh forever.
  * `auth_handoff_tokens.code_hash` (VARCHAR(64) NULL) and `code_expires_at` (TIMESTAMPTZ NULL) — the handoff's
    OWN code. Rework 1 moved it out of the admin's `mfa_code_*`: there, whoever held the SDK key could burn the
    login code the admin was about to type (five wrong handoff codes), and `/v1/auth/mfa` accepted a handoff code.
  * `auth_handoff_tokens.failed_codes` (SMALLINT NOT NULL DEFAULT 0) — wrong codes against one token's code; the
    fifth burns the token and its code.

And one index (rework 2): `ix_auth_handoff_tokens_user_code` on `auth_handoff_tokens (user_id, code_expires_at)
WHERE code_expires_at IS NOT NULL`, for the redeem's per-admin lookup of the newest code, on a table that is never
purged. ⚠ It is built CONCURRENTLY, through migrations/concurrent_index.py (#407): a plain CREATE INDEX would lock
the table against the handoff's own inserts. That helper's autocommit block COMMITS the columns above before the
build, so an upgrade that fails in the build leaves them in place; running it again finishes it (IF NOT EXISTS).

⚠ NOTHING IS BACKFILLED, deliberately. No proof was ever recorded before this revision, and inventing one would
be the lie the rule exists to refuse. NULL reads as "never", so each admin's first handoff after the deploy asks
for the code once. That is the cut-over note. An existing token row takes `failed_codes = 0`; tokens live 120 s.

The downgrade drops the index (concurrently, IF EXISTS) and then all four columns. It has nothing to refuse over:
the stamp is re-earned by the next proved sign-in, and a token's code and count die with its token.

Revision ID: 0085
Revises: 0084
"""

import sqlalchemy as sa
from alembic import op

from migrations.concurrent_index import create_index_concurrently, drop_index_concurrently

revision = "0085"
down_revision = "0084"
branch_labels = None
depends_on = None

_INDEX = "ix_auth_handoff_tokens_user_code"


def upgrade() -> None:
    op.add_column("users", sa.Column("last_verified_login_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("auth_handoff_tokens", sa.Column("code_hash", sa.String(64), nullable=True))
    op.add_column("auth_handoff_tokens", sa.Column("code_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("auth_handoff_tokens",
                  sa.Column("failed_codes", sa.SmallInteger(), nullable=False, server_default="0"))
    create_index_concurrently(_INDEX, "auth_handoff_tokens", '"user_id", "code_expires_at"',
                              "code_expires_at IS NOT NULL")


def downgrade() -> None:
    drop_index_concurrently(_INDEX)
    op.drop_column("auth_handoff_tokens", "failed_codes")
    op.drop_column("auth_handoff_tokens", "code_expires_at")
    op.drop_column("auth_handoff_tokens", "code_hash")
    op.drop_column("users", "last_verified_login_at")
