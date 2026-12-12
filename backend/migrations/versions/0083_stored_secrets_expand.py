"""The OIDC client secret and the webhook signing keys get ciphertext columns — EXPAND (#419, IR-7)

`sso_connections.client_secret` and `webhook_subscriptions.secret` were plain
columns: a backup or any SQL read handed over working IdP credentials and the
keys customers use to authenticate Foxy's webhooks. They move under the BYOK
envelope (`crypto_secrets.encrypt_secret`), bound to `(org_id, "sso")` and to
`(org_id, "webhook:<subscription id>")`.

This revision is the EXPAND half, and all it may do:

  * `sso_connections.client_secret_key_enc` and
    `webhook_subscriptions.signing_key_enc` (TEXT, NULL) — the ciphertext. The
    `_key_enc` suffix is deliberate: the staff browser's shape rule, the export
    registry walk and the hard rule "never serialize `*_key_enc`" then cover the
    new columns with no list to forget. A Fernet token is ~57 bytes longer than
    its input before base64, so it could never have lived in `String(80)`.
  * `webhook_subscriptions.secret_prefix` (VARCHAR(16), NULL) — what the list
    shows (`whsec_1a2b3…`), which could not stay `secret[:11]` once `secret`
    holds nothing.
  * the two plaintext columns become NULLABLE, so a row can hold ciphertext only.
  * `secret_prefix` is backfilled from the plaintext in plain SQL — the one
    backfill that needs no key.

⚠ NO SECRET IS ENCRYPTED HERE, deliberately. `foxy-migrate` has no KEK in any
compose file, and a migration imports nothing from `app.*` (0065: a migration
is a historical record and must keep doing what it did on the day it ran). The
existing rows move with `python -m app.encrypt_stored_secrets`, run in the
backend container straight after migrate. Dropping the plaintext columns is a
later CONTRACT revision, once that command has run everywhere.

⚠ THE DOWNGRADE REFUSES rather than lose a credential. Restoring NOT NULL needs a
plaintext in every row, and dropping the ciphertext column from a row that has
nothing else would destroy the only copy. So it restores NOT NULL and drops the
new columns only when no row has a NULL plaintext, and otherwise raises and
says which table and how many rows.

Revision ID: 0083
Revises: 0082
"""

import sqlalchemy as sa
from alembic import op

revision = "0083"
down_revision = "0082"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sso_connections",
                  sa.Column("client_secret_key_enc", sa.Text(), nullable=True))
    op.add_column("webhook_subscriptions",
                  sa.Column("signing_key_enc", sa.Text(), nullable=True))
    op.add_column("webhook_subscriptions",
                  sa.Column("secret_prefix", sa.String(length=16), nullable=True))
    op.alter_column("sso_connections", "client_secret",
                    existing_type=sa.String(length=512), nullable=True)
    op.alter_column("webhook_subscriptions", "secret",
                    existing_type=sa.String(length=80), nullable=True)
    op.execute("UPDATE webhook_subscriptions SET secret_prefix = left(secret, 11) "
               "WHERE secret IS NOT NULL AND secret_prefix IS NULL")


def downgrade() -> None:
    bind = op.get_bind()
    held_only_encrypted = {
        table: bind.execute(sa.text(f"SELECT count(*) FROM {table} WHERE {column} IS NULL")).scalar()
        for table, column in (("sso_connections", "client_secret"),
                              ("webhook_subscriptions", "secret"))
    }
    blocked = {table: n for table, n in held_only_encrypted.items() if n}
    if blocked:
        raise RuntimeError(
            "refusing to downgrade 0083: "
            + ", ".join(f"{n} {table} row(s)" for table, n in blocked.items())
            + " hold their secret only as ciphertext. Restoring NOT NULL needs the "
            "plaintext, and dropping the ciphertext column would destroy the only copy "
            "of a live credential. Re-enter those secrets (or decrypt them back with the "
            "application's KEK) before downgrading.")
    op.alter_column("webhook_subscriptions", "secret",
                    existing_type=sa.String(length=80), nullable=False)
    op.alter_column("sso_connections", "client_secret",
                    existing_type=sa.String(length=512), nullable=False)
    op.drop_column("webhook_subscriptions", "secret_prefix")
    op.drop_column("webhook_subscriptions", "signing_key_enc")
    op.drop_column("sso_connections", "client_secret_key_enc")
