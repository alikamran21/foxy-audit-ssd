"""api_keys.pepper_id — which API-key pepper a key's hash was made under (#417, IR-12)

`api_keys.key_hash` is HMAC-SHA-256(API_KEY_PEPPER, key). Until this revision
the pepper had exactly one value, so rotating it — the cut-over's "rotate every
secret" — was an outage for every customer key. The app now accepts ONE
previous pepper (`PREVIOUS_API_KEY_PEPPER`), matches a presented key by its
candidate hashes, and re-hashes the row under the current pepper when it is
used. This column records which pepper a row is under, so an operator can SEE
what retiring the previous pepper would end (`python -m app.pepper_status`)
rather than guess.

It holds `auth.pepper_id(pepper)` — HMAC-SHA-256(pepper, a fixed label), first
16 hex characters: a name for the pepper, never the pepper and never a plain
hash of it. Withheld wherever `key_hash` is (the GDPR export, the staff data
browser).

⚠ NO BACKFILL AND NO DEFAULT, deliberately. The migrate container has no
pepper — compose gives it DATABASE_URL only — and a migration imports nothing
from `app.*` (0065: a migration is a historical record and must keep doing what
it did on the day it ran). NULL says "hashed before versioning", which is true,
and the key's first authentication after the upgrade stamps it.

Nullable, no index: the status command reads the table whole, and
authentication matches on `key_hash`, which is already unique and indexed.

Revision ID: 0082
Revises: 0081
"""

import sqlalchemy as sa
from alembic import op

revision = "0082"
down_revision = "0081"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("api_keys", sa.Column("pepper_id", sa.String(length=16), nullable=True))


def downgrade() -> None:
    # Loses only the record of which pepper each key is under. The hashes are
    # untouched, so every key under the CURRENT pepper still authenticates on
    # the code this downgrade goes back to.
    op.drop_column("api_keys", "pepper_id")
