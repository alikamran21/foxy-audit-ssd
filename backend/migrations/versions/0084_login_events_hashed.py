"""The sign-in log keeps a keyed hash and a coarse class instead of the plain IP and user agent — EXPAND (#439, IR-18)

`login_events` held `ip` and `user_agent` in plaintext for its 30 days, for people who need not be customers at
all: a failed sign-in on an unknown email is recorded too. From this revision a sign-in stores, and every reader
shows, only:

  * `ip_hash`, `ua_hash` (VARCHAR(64), NULL) — `auth.hash_key`, HMAC-SHA256 under the server pepper, the same
    pseudonym `traffic_events` uses. It lets the offender list group repeat attempts from one address without
    holding the address. A pepper rotation starts new pseudonyms; the runbook already says so.
  * `ip_class` (VARCHAR(64), NULL) — the /24 (IPv4) or /48 (IPv6) the address sits in.
  * `ua_family` (VARCHAR(64), NULL) — browser + OS with no versions, e.g. "Chrome on Windows".

⚠ NOTHING IS BACKFILLED HERE, deliberately. The hash needs the pepper, `foxy-migrate` has none in any compose
file, and a migration imports nothing from `app.*` (0065: a migration is a historical record and must keep
doing what it did on the day it ran). Existing rows move with `python -m app.hash_login_events`, run in the
backend container after migrate; otherwise they age out of the 30-day window. Until then every reader derives
the class and the family from a plain row itself, so no screen shows an address. Dropping `ip` and
`user_agent` is a later CONTRACT revision, once that command has run everywhere.

The downgrade drops the four columns. Unlike 0083's it has nothing to refuse over: these are 30-day security
telemetry, and a converted row's pseudonyms are recomputable from nothing — the plain values they came from are
gone by design.

Revision ID: 0084
Revises: 0083
"""

import sqlalchemy as sa
from alembic import op

revision = "0084"
down_revision = "0083"
branch_labels = None
depends_on = None

_COLUMNS = ("ip_hash", "ua_hash", "ip_class", "ua_family")


def upgrade() -> None:
    for name in _COLUMNS:
        op.add_column("login_events", sa.Column(name, sa.String(length=64), nullable=True))


def downgrade() -> None:
    for name in reversed(_COLUMNS):
        op.drop_column("login_events", name)
