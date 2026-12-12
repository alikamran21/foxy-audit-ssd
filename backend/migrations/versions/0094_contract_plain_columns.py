"""The contract half of #423 and #443, and the refused-sign-in fold's index (#485 4b)

Two things, the transactional one first, then the index (MAIN's amendment to L22, 2026-10-24):

* #423 / #443 · CONTRACT. 0083 and 0084 were the EXPAND halves: they added the encrypted and hashed columns and left
  the plain ones (`sso_connections.client_secret`, `webhook_subscriptions.secret`, `login_events.ip`,
  `login_events.user_agent`) for `python -m app.encrypt_stored_secrets` and `python -m app.hash_login_events` to
  empty. Every deployment has run both: production and dev2 answered `--check` with 0 plain rows on 2026-10-24 (the
  owner's read-only check, `foxy-extras/evidence/vm/l22-contract-check-20261024.log`). The four columns are dropped,
  with the readers' fallbacks and the two commands. Before anything changes, the upgrade REFUSES while any plain value
  remains, naming the command to run: a deployment that missed it stops at migrate instead of losing a credential. The
  commands are gone from this release, so they run on the backend still serving the previous one. A secret row that
  holds BOTH its plain value and its ciphertext is counted apart: `encrypt_stored_secrets` skips such a row ("not ours
  to guess"), and the readers have used the ciphertext since 0083, so the operator checks that it decrypts (the
  settings page, a test sign-in or delivery) and NULLs the plain copy by hand.
* #580 is NOT here (MAIN's gate of L22): `organizations.api_key_hash` still holds a usable plain SHA-256 for keys
  minted before L17, but a migration knows neither pepper (0082), so it cannot tell a key row the current pepper finds
  from one under a RETIRED pepper, whose only way in is that column. `auth._rehash` clears it at request time, once
  the key has authenticated by its row.
* #485 4b · `ix_login_events_refused_fold`: `handoff_refusals.record` folds an old desktop app's refused sign-ins into
  one row per workspace, address and day, found by org, address hash and a `created_at` range among the failed rows
  that carry `last_attempt_at`. `login_events` had single-column indexes only. The predicate says
  `success IS FALSE`, as the queries do (`LoginEvent.success.is_(False)`): PostgreSQL cannot prove `NOT success`
  from `success IS FALSE`, so an index spelled that way is never chosen for them. Built CONCURRENTLY
  (`migrations/concurrent_index.py`, #407): every sign-in inserts a row here. Its autocommit block commits the steps
  above first (that file's docstring).

A re-run is safe (code review of L22): the index build's autocommit block commits the steps before it, so a build
that fails leaves the columns dropped and alembic at 0093; the re-run checks and drops only the columns still there.

`row_security` is off for the checks, as in 0093: `sso_connections` and `webhook_subscriptions` are
under FORCE RLS, so a role that would see none of their rows is refused outright instead of passing vacuously.

⚠ ROLLBACK. A code-only rollback to a release before this one (its images, on this database) maps the four dropped
columns, so its sign-in records, SSO and webhook reads fail. Run `alembic downgrade 0093` with THIS release's image
first: it puts the four columns back (empty, nullable) and drops the index. If this upgrade stopped in its index build
(the columns already dropped, alembic still at 0093), that downgrade has nothing to undo: run `alembic upgrade head`
first, then the downgrade (code review of L22).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from migrations.concurrent_index import create_index_concurrently, drop_index_concurrently

revision = "0094"
down_revision = "0093"
branch_labels = None
depends_on = None

_FOLD_INDEX = "ix_login_events_refused_fold"

#: (table, column, the command that empties it, its type for the downgrade).
_PLAIN = (
    ("sso_connections", "client_secret", "app.encrypt_stored_secrets", sa.String(length=512)),
    ("webhook_subscriptions", "secret", "app.encrypt_stored_secrets", sa.String(length=80)),
    ("login_events", "ip", "app.hash_login_events", sa.String(length=64)),
    ("login_events", "user_agent", "app.hash_login_events", sa.String(length=256)),
)

#: The ciphertext column beside each secret's plain one: a row with both is one `encrypt_stored_secrets` skips.
_CIPHER = {"sso_connections": "client_secret_key_enc", "webhook_subscriptions": "signing_key_enc"}


def _present(bind) -> list[tuple]:
    """The `_PLAIN` columns this database still has. A re-run after the index build failed (its autocommit block had
    already committed the drops, and alembic still says 0093) finds none, and goes straight on to the index."""
    have = {tuple(r) for r in bind.execute(sa.text(
        "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()"))}
    return [entry for entry in _PLAIN if (entry[0], entry[1]) in have]


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL row_security = off"))
    present = _present(bind)
    plain = []
    for table, column, command, _ in present:
        cipher = _CIPHER.get(table)
        # L28 · #613 · both counts from ONE statement (one snapshot: two SELECTs could see a row written between them),
        # and an empty ciphertext is no ciphertext: `encrypt_stored_secrets` encrypted any row whose ciphertext was
        # falsy, so a `''` row counted as "both" was told to lose its only copy by hand. The hand `UPDATE` the message
        # quotes takes the same predicate (L28 rework 1), so run as written it never reaches a `''` row. Changes
        # nothing 0094 writes.
        encrypted = f"{cipher} IS NOT NULL AND {cipher} <> ''" if cipher else "false"
        only, both = bind.execute(sa.text(
            f"SELECT count(*) FILTER (WHERE NOT ({encrypted})), count(*) FILTER (WHERE {encrypted}) "
            f"FROM {table} WHERE {column} IS NOT NULL")).one()
        if only:
            plain.append(f"{only} {table} row(s) with a plain {column} (run `python -m {command}`)")
        if both:
            plain.append(f"{both} {table} row(s) hold both a plain {column} and its {cipher}: the command skips "
                         f"them; check the ciphertext works, then NULL the plain copy by hand, as the role migrations "
                         f"run as, after `SET row_security = off` (the table is under FORCE RLS): `UPDATE {table} "
                         f"SET {column} = NULL WHERE {column} IS NOT NULL AND {encrypted}`")
    if plain:
        raise RuntimeError(
            "0094 stopped before dropping the plain columns: " + "; ".join(plain) + ". Nothing was changed. Run "
            "each command named in the backend still serving the previous release (this release has no such "
            "command) and clear by hand the rows it skips, as said above, then run `alembic upgrade head` again.")
    for table, column, _, _ in present:
        op.drop_column(table, column)
    create_index_concurrently(_FOLD_INDEX, "login_events", '"org_id", "ip_hash", "created_at" DESC',
                              "success IS FALSE AND last_attempt_at IS NOT NULL")


def downgrade() -> None:
    drop_index_concurrently(_FOLD_INDEX)
    for table, column, _, type_ in reversed(_PLAIN):
        op.add_column(table, sa.Column(column, type_, nullable=True))
