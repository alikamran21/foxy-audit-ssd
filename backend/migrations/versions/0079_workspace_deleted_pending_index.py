"""A partial index for the workspace-deleted email sweep (#396, review 3)

`user_notifications.send_workspace_deleted_notices` runs on the worker's
5-second drain tick and asks `notifications` for the org-wide markers still
owed emails:

    WHERE kind = 'workspace_deleted' AND user_id IS NULL
      AND target_type = 'email_pending'
    ORDER BY created_at

The table's only index is `(org_id, created_at)`, so without this the probe
is a sequential scan of every tenant's notifications, every 5 seconds, for
the life of the deployment — for a set that is empty almost always. The
alternative was to move the sweep to the hourly tick, which would make a
member wait up to an hour to hear their workspace is gone; the owner's word
was "an email afterwards", so the sweep stays fast and the probe becomes an
index touch.

Partial on `target_type = 'email_pending'`: only the rows still owed an
email are indexed, a marker leaves the index the moment the sweep flips it
to `email_sent`, and every other notification row costs nothing. RLS
postures are untouched.

⚠ #407 · THIS INDEX IS BUILT CONCURRENTLY, AND THE BODY BELOW WAS EDITED
AFTER THIS REVISION SHIPPED. The original `op.create_index` took a SHARE lock
on `notifications` for the build, which blocks every INSERT — and
`stage_new_device_alert` inserts on the INLINE SIGN-IN PATH, so the deploy did
not slow sign-ins down, it hung them.

Editing a shipped revision rather than adding one that rebuilds, deliberately,
and the reasoning is the same for 0079, 0080 and 0081:

  · CONCURRENTLY changes HOW an index is built, never WHAT exists afterwards.
    Measured on Postgres 18: `pg_get_indexdef` for the two forms of this
    index is character-for-character identical. So no database can end up
    with a different schema depending on which version of this file it ran.
  · A database that has already applied this revision does not re-run it, so
    the edit is invisible there — and it is also unnecessary, because the
    index is already built.
  · The database where it MATTERS is the one that has NOT applied it yet, and
    a new revision that dropped and rebuilt would not help that one at all:
    the blocking build in this file would still happen first, and the rebuild
    would only add two more table scans afterwards.

See `migrations/concurrent_index.py` for the two constraints CONCURRENTLY
brings — it cannot run in a transaction, and an interrupted build leaves an
INVALID index that a plain re-run cannot replace — and how both are handled.
"""

from __future__ import annotations

from migrations.concurrent_index import (create_index_concurrently,
                                         drop_index_concurrently)

revision = "0079"
down_revision = "0078"
branch_labels = None
depends_on = None

_INDEX = "ix_notifications_email_pending"


def upgrade() -> None:
    create_index_concurrently(
        _INDEX, "notifications", '"kind", "created_at"',
        "target_type = 'email_pending' AND user_id IS NULL")


def downgrade() -> None:
    drop_index_concurrently(_INDEX)
