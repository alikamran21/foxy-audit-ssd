"""Build and drop an index without blocking the table (#407).

⚠ WHY THIS EXISTS.

`op.create_index(...)` issues a plain `CREATE INDEX`, which takes a SHARE lock
on the table for the whole build. A SHARE lock blocks every `INSERT` — and
`user_notifications.stage_new_device_alert` inserts into `notifications` on the
INLINE SIGN-IN PATH. So a migration that adds an index there does not make
sign-ins slower, it makes them HANG, for as long as the build takes. Migrations
0079, 0080 and 0081 all did exactly that.

`CREATE INDEX CONCURRENTLY` takes no lock that blocks writes. It costs two table
scans and it brings two constraints that the plain form does not, both handled
here so no caller has to remember them:

1 · IT CANNOT RUN INSIDE A TRANSACTION. Alembic wraps a whole run in one, so
    these helpers open `op.get_context().autocommit_block()`. ⚠ THAT BLOCK
    COMMITS. `migrations/env.py` uses a single transaction for the entire run
    (no `transaction_per_migration`), so entering the block commits every
    migration that ran before it in the same `alembic upgrade`. An upgrade that
    fails AFTER this point no longer rolls the earlier ones back; it stops at
    the revision it reached, which is what alembic's version table will say.
    That is the ordinary behaviour of every project that uses this pattern, and
    it is the price of not hanging authentication.

2 · A FAILED BUILD LEAVES AN INVALID INDEX BEHIND. If the build is interrupted
    — the deploy is killed, the connection drops, a deadlock is detected —
    Postgres keeps the index but marks `pg_index.indisvalid = false`. It is
    never used by the planner and it is not cleaned up on its own, and a plain
    re-run then fails with "relation already exists" while the useless index
    still costs every write. So `create_index_concurrently` looks for an
    INVALID index of that name first and drops it (concurrently) before
    building. A VALID one of the same name is left alone and the create is
    skipped: that is the migration having already succeeded, and rebuilding it
    would be two more table scans for nothing.

    ⚠ THE OPERATOR STEP THIS REPLACES, written down because the recovery is
    what usually is not: without the check, somebody has to notice the invalid
    index (`SELECT c.relname FROM pg_class c JOIN pg_index i ON
    i.indexrelid = c.oid WHERE NOT i.indisvalid`), drop it by hand, and re-run.
    The check does that, which is why it is here rather than in a runbook.

⚠ POSTGRES ONLY, DELIBERATELY. `CONCURRENTLY` is not portable and this product
runs on Postgres — the chain, the RLS postures and the partial indexes are all
Postgres. A silent fallback to a blocking build on another dialect would be the
opposite of what this file is for, so there is none.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


def _invalid_index_exists(bind, name: str) -> bool:
    """Is there an index of this name that a previous build left unusable?"""
    return bind.execute(
        sa.text("SELECT 1 FROM pg_class c "
                "JOIN pg_index i ON i.indexrelid = c.oid "
                "WHERE c.relname = :name AND NOT i.indisvalid"),
        {"name": name},
    ).scalar() is not None


def create_index_concurrently(name: str, table: str, columns: str,
                              where: str, unique: bool = False) -> None:
    """`CREATE [UNIQUE] INDEX CONCURRENTLY name ON table (columns) WHERE where`.

    `columns` and `where` are SQL fragments written by the migration itself —
    never input — and are interpolated as such; the identifiers are quoted.

    #524 · `unique` builds a UNIQUE index (0093). A row that breaks it fails the
    build and leaves an INVALID index, which the next run drops as above, so a
    unique revision looks for such rows itself before it calls this.
    """
    kind = "UNIQUE INDEX" if unique else "INDEX"
    with op.get_context().autocommit_block():
        bind = op.get_bind()
        if _invalid_index_exists(bind, name):
            bind.exec_driver_sql(f'DROP INDEX CONCURRENTLY IF EXISTS "{name}"')
        bind.exec_driver_sql(
            f'CREATE {kind} CONCURRENTLY IF NOT EXISTS "{name}" '
            f'ON "{table}" ({columns}) WHERE {where}')


def drop_index_concurrently(name: str) -> None:
    """`DROP INDEX CONCURRENTLY IF EXISTS name`.

    A downgrade is an operator action rather than a deploy, but a plain
    `DROP INDEX` takes an ACCESS EXCLUSIVE lock on the table — strictly worse
    than the SHARE lock this file exists to avoid — so it gets the same
    treatment. `IF EXISTS` because a downgrade after a failed upgrade is the
    ordinary case, and the index may never have been built.
    """
    with op.get_context().autocommit_block():
        op.get_bind().exec_driver_sql(
            f'DROP INDEX CONCURRENTLY IF EXISTS "{name}"')
