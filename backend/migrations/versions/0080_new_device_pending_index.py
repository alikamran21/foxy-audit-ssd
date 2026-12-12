"""A partial index for the new-device e-mail sweep (#398)

The new-device sign-in alert used to ride a process-local `queue.Queue` from
the API container to a drain that only the WORKER container ran, so it was
never sent from the deployed topology. It is now a `notifications` marker row
the sign-in writes and the worker's 5-second tick reads:

    WHERE kind = 'new_device' AND target_type = 'email_pending'
      AND user_id IS NOT NULL
    ORDER BY created_at

The table's only index is `(org_id, created_at)`, so without this the probe
is a sequential scan of every tenant's notifications, every 5 seconds, for
the life of the deployment — for a set that is empty almost always (the b9
review's finding for the org-wide `workspace_deleted` twin, whose index, 0079,
is partial on `user_id IS NULL` and so cannot serve a per-user marker).

Partial on `target_type = 'email_pending'`: a marker leaves the index the
moment the sweep flips it to `email_sent` / `email_failed`, and every other
notification row costs nothing. RLS postures are untouched.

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

revision = "0080"
down_revision = "0079"
branch_labels = None
depends_on = None

_INDEX = "ix_notifications_email_pending_user"


def upgrade() -> None:
    create_index_concurrently(
        _INDEX, "notifications", '"kind", "created_at"',
        "target_type = 'email_pending' AND user_id IS NOT NULL")


def downgrade() -> None:
    drop_index_concurrently(_INDEX)
