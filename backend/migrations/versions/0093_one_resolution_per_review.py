"""audit_events: one human_review_resolved event per review, in the schema (#524)

A reviewer's decision about an escalation is the append-only `audit_events` row `routers/reviews.resolve_review`
writes (`event_type = 'human_review_resolved'`). One decision per review was held only by that route's row lock on the
`human_reviews` row: a second writer that skipped the lock (a new route, a script, a repair) could append a second,
contradictory human decision to the evidence, and an append-only record cannot take one back. This moves the rule into
the schema, where a reader does not have to reason about locks.

* `uq_audit_events_review_resolution`: UNIQUE on `audit_events (audit_log_id)` WHERE
  `event_type = 'human_review_resolved'`. Partial on purpose: the worker's retry path legitimately appends a second
  `verdict` event for the same ledger row. The key is a ledger row's id; a review is unique per ledger row
  (`human_reviews.uq_human_review_audit_log`), so this is one resolution per review.
* Built CONCURRENTLY through `migrations/concurrent_index.py` (#407): the worker inserts into `audit_events` on every
  grade, and a plain CREATE INDEX would hold those inserts for the whole build. The helper's autocommit block commits
  every revision this run applied before it (its docstring).
* FIRST, the rows that would break it. A review that already has two resolution events stops the upgrade here, with
  the ledger rows named, before any DDL, and nothing is deleted: which recorded decision stands is the owner's call,
  never a migration's. Run the check by hand before a deploy:
      SELECT audit_log_id, count(*) FROM audit_events
       WHERE event_type = 'human_review_resolved' GROUP BY 1 HAVING count(*) > 1;
  The check must SEE every row (MAIN's gate of the first build): `audit_events` is under FORCE RLS, and with no
  workspace set a role without BYPASSRLS sees none, so its check passed vacuously. `row_security` is turned off for
  the check first, so such a role is refused outright ("query would be affected by row-level security policy"), and
  a role that may see everything (the superuser or the BYPASSRLS login role migrations run as) is unchanged.
* RLS posture A is unchanged (ENABLE, FORCE, `audit_event_isolation` from 0035): an index adds no policy, so no
  roster, export or record-of-processing change. Uniqueness is enforced across the policy, but the key belongs to one
  workspace's ledger row, so a refusal says nothing about another workspace.
* Downgrade drops the index concurrently; the events are untouched either way.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from migrations.concurrent_index import create_index_concurrently, drop_index_concurrently

revision = "0093"
down_revision = "0092"
branch_labels = None
depends_on = None

_INDEX = "uq_audit_events_review_resolution"
_RESOLUTIONS = "event_type = 'human_review_resolved'"

#: One string naming every ledger row with more than one resolution event, or NULL when there is none.
_TWICE_RESOLVED = sa.text(
    "SELECT string_agg(audit_log_id::text || ' (' || n || ' events)', ', ' ORDER BY audit_log_id) FROM ("
    "  SELECT audit_log_id, count(*) AS n FROM audit_events WHERE event_type = 'human_review_resolved'"
    "   GROUP BY audit_log_id HAVING count(*) > 1) AS twice")


def upgrade() -> None:
    bind = op.get_bind()
    # Every row, or a loud refusal: see the module docstring. LOCAL ends with the transaction, which the index build's
    # autocommit block ends straight after the check.
    bind.execute(sa.text("SET LOCAL row_security = off"))
    twice = bind.execute(_TWICE_RESOLVED).scalar()
    if twice:
        raise RuntimeError(
            "0093 stopped before building uq_audit_events_review_resolution: these ledger rows (audit_log_id) "
            f"already carry more than one human_review_resolved event: {twice}. Nothing was changed or deleted. "
            "Which decision stands is the owner's call; once each row has one, run `alembic upgrade head` again.")
    create_index_concurrently(_INDEX, "audit_events", '"audit_log_id"', _RESOLUTIONS, unique=True)


def downgrade() -> None:
    drop_index_concurrently(_INDEX)
