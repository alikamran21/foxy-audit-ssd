"""L57 · D1 · invoices.status may read `refunded` (foxy-extras `plans/l57-paddle-receipts.md`, D1 and Amendment 1; #655)

The owner, 2026-11-10: "A Paddle receipt refunded in full shows Refunded, and no total that reads `paid` counts it."
`ck_invoice_status` (0015) held the status to `draft, open, paid, void, uncollectible`; it is replaced by the same
list plus `refunded`. Nothing else in the table changes and no row is written: `app.refund_receipts` marks receipts,
the webhook from this release on and its `--apply` for the refunds stored before it (D4). Every money total reads
`status = 'paid'`, so a refunded receipt leaves them with no change to their queries.

The DOWNGRADE REFUSES while any receipt is `refunded`: the older check does not allow the word, and turning those rows
back to `paid` would count refunded money as paid. Nothing is changed then; the operator decides what each row becomes.
It counts after `SET LOCAL row_security = off`, as 0093 and 0094 do: `invoices` is under FORCE RLS, so a role that
would see none of its rows is refused outright instead of counting none.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0098"
down_revision = "0097"
branch_labels = None
depends_on = None

_NAME = "ck_invoice_status"
#: The two vocabularies, each written once, so the upgrade and the downgrade cannot drift into other ideas of the list.
_BEFORE = "status IN ('draft', 'open', 'paid', 'void', 'uncollectible')"
_AFTER = "status IN ('draft', 'open', 'paid', 'refunded', 'void', 'uncollectible')"


def upgrade() -> None:
    op.drop_constraint(_NAME, "invoices", type_="check")
    op.create_check_constraint(_NAME, "invoices", _AFTER)


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL row_security = off"))
    refunded = bind.execute(sa.text("SELECT count(*) FROM invoices WHERE status = 'refunded'")).scalar_one()
    if refunded:
        raise RuntimeError(
            f"0098's downgrade stopped: {refunded} receipt(s) are refunded, a status the older check does not allow, "
            "and making them paid would count refunded money as paid. Nothing was changed.")
    op.drop_constraint(_NAME, "invoices", type_="check")
    op.create_check_constraint(_NAME, "invoices", _BEFORE)
