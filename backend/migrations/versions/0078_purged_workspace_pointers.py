"""Let a soft-deleted workspace be hard-purged: six pointers stop being FKs (#23)

Owner decision 2026-09-21: a workspace is hard-purged 30 days after
`organizations.deleted_at` — every row in every org_id-keyed table except the
ones `usage.WORKSPACE_PURGE_KEEPS` names, the organizations row itself and the
users' avatar PNGs (`usage.purge_deleted_workspaces`, on every run_once pass).
Six columns point AT the organizations row without an ON DELETE action that
could be allowed to fire, and each blocked the delete:

  outside the org_id census — rows about the workspace, not the workspace's:
    admin_actions.target_org_id       (0010)  the staff audit trail
    marketing_leads.converted_org_id  (0013)  the lead that became this workspace
  inside the census, but KEPT by the purge (record-of-processing B4):
    invoices.org_id                   (0015)  financial record — legal obligation
    stripe_events.org_id              (0014)  processor event, financial record
    payment_events.org_id             (0062)  processor event, financial record
    evaluation_redemptions.org_id     (0051)  anti-abuse: one redemption per
                                              email per offer must outlive the org

None may be SET NULL, none may cascade, none may go. `target_org_id` is an
input of `compute_admin_chain_hash` (admin_chain.py), so nulling it would break
the tamper-evident staff chain over exactly the rows that record the
offboarding — a retention purge that reads as tampering. The lead is Foxy's own
controller record (B5). The financial rows are held under a legal obligation
with their own period (B4) and must stay keyed to the workspace they bill. The
redemption row is what stops the same email redeeming the same offer twice
(billing._claim_database_campaign) — cascade it and a purge re-arms the offer.
And a scrubbed tombstone organizations row would be placeholder data, which
this repo forbids.

So the six constraints are dropped and the columns stay as bare UUIDs. After a
purge they name a workspace that no longer exists: the staff trail keeps its
bytes and still verifies; `admin_leads` reports the lead's workspace as purged
(`converted_org_purged`); `admin_billing`'s per-plan revenue breakdown outer-
joins and files such invoices under "none". RLS postures are untouched — no
policy is created, altered or dropped here.

⚠ DOWNGRADE RE-ADDS THE CONSTRAINTS AS `NOT VALID`. A database that has run the
purge already holds dangling pointers, and a validated FK would refuse to be
created over them; NOT VALID enforces the reference for new rows and leaves the
existing ones alone, which is the only downgrade that can succeed on a
production database. `VALIDATE CONSTRAINT` afterwards is the operator's call.
`evaluation_redemptions` comes back with its original ON DELETE CASCADE.

Revision ID: 0078
Revises: 0077
"""

from __future__ import annotations

from alembic import op

revision = "0078"
down_revision = "0077"
branch_labels = None
depends_on = None

# (constraint name, table, column, ON DELETE clause for the downgrade)
_POINTERS = (
    ("admin_actions_target_org_id_fkey", "admin_actions", "target_org_id", ""),
    ("marketing_leads_converted_org_id_fkey", "marketing_leads", "converted_org_id", ""),
    ("invoices_org_id_fkey", "invoices", "org_id", ""),
    ("stripe_events_org_id_fkey", "stripe_events", "org_id", ""),
    ("payment_events_org_id_fkey", "payment_events", "org_id", ""),
    ("evaluation_redemptions_org_id_fkey", "evaluation_redemptions", "org_id",
     " ON DELETE CASCADE"),
)


def upgrade() -> None:
    for name, table, _column, _on_delete in _POINTERS:
        op.drop_constraint(name, table, type_="foreignkey")


def downgrade() -> None:
    # NOT VALID — see the module docstring: rows purged under 0078 dangle, and a
    # validated constraint could not be created over them.
    for name, table, column, on_delete in _POINTERS:
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {name} "
                   f"FOREIGN KEY ({column}) REFERENCES organizations (id){on_delete} NOT VALID")
