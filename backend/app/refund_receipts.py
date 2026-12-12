"""L57 · D2, D3, D4 · #655 · a Paddle receipt refunded in full reads `refunded`, and no total that reads `paid` counts it.

The owner, 2026-11-10 (foxy-extras `plans/l57-paddle-receipts.md`, section 1 and Amendment 1): "A Paddle receipt
refunded in full shows Refunded, and no total that reads `paid` counts it." Every money total reads
`Invoice.status == "paid"` (`admin_billing.revenue`, `admin_stats`'s revenue series), so a `refunded` receipt leaves
them with no change to their queries; the customer's `/v1/invoices` lists it as `refunded`.

ONE RULE, FOUR CALLERS. An approved, full `refund` (`paddle.refunded_transaction`) marks the Paddle receipt of its
transaction, `paid` to `refunded`:
* the webhook, `routers/billing._paddle_apply_adjustment`, in the same transaction as the event's row (D2);
* staff Replay of an `adjustment.*` row, `admin_billing.replay_payment_event`, before `refund_cancels.cancel_for` and
  in its transaction, so a cancel that raises undoes the mark and the row keeps its status (L52 rework 1, R2). The
  worker's sweep, `cancel_for` and `refund_to_cancel` are not touched (Amendment 1);
* the receipt's own writer, `routers/billing._record_paddle_payment`: Paddle does not order `transaction.*` against
  `adjustment.*`, so a refund stored before its receipt writes the receipt `refunded` (D3, `refund_stored_for`);
* `python -m app.refund_receipts`, for the refunds stored before this release (D4, `walk`).

THE WORKSPACE RULE (Amendment 1, i). The receipt is marked unless the adjustment's workspace is KNOWN and is not the
receipt's; then the ids are logged and the receipt is left. Unknown is fine: Paddle's transaction ids are unique in the
account and the webhook's signature proves Paddle sent the refund. The adjustment's workspace is the webhook's
`_adjustment_org` (its subscription, else its customer), and for a stored row its `org_id`, which the webhook stamped
with that same answer.

IDEMPOTENT. Only a `paid` receipt changes, in one UPDATE whose WHERE says so: a receipt already `refunded` or `void` is
left as it is, a replayed refund marks nothing more, and staff voiding the same receipt at the same moment either goes
first (this updates no row) or waits for this. `record_payment` never rewrites a receipt it finds, so a replayed
`transaction.completed` cannot turn a refunded receipt back to paid.

Logs carry Paddle's ids and ours, never the adjustment's `reason` (Paddle's text, typed by a person), never a payload.
"""

from __future__ import annotations

import argparse
import logging
import sys
import uuid

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from . import paddle
from .models import Invoice, PaymentEvent

log = logging.getLogger("foxy.refund_receipts")

PROVIDER = "paddle"
REFUNDED = "refunded"

#: `mark_refunded`'s outcomes, for the log and the tests.
MARKED = "marked"
NOT_A_FULL_REFUND = "not_a_full_refund"
NO_RECEIPT = "no_receipt"
OTHER_WORKSPACE = "other_workspace"
LEFT = "left"


def _workspace(org_id) -> uuid.UUID | None:
    """The adjustment's workspace as a UUID, or None when it is unknown."""
    if org_id is None or org_id == "":
        return None
    return org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))


def _paid_receipt(txn: str, org: uuid.UUID | None) -> list:
    """THE predicate, shared by the mark and the walk's dry run so the two cannot disagree: the Paddle receipt of `txn`,
    still `paid`, in `org` when the adjustment's workspace is known."""
    where = [Invoice.provider == PROVIDER, Invoice.provider_ref == txn, Invoice.status == "paid"]
    if org is not None:
        where.append(Invoice.org_id == org)
    return where


def mark_refunded(db: Session, data: dict, org_id) -> str:
    """D2 · mark the receipt an approved full refund gives back. Stages the change and never commits: the caller's
    transaction holds it with the event's row. Returns an outcome word (`MARKED`, ...); never raises for a missing or
    a foreign receipt.

    What cannot be found (Amendment 1, ii; F1): a webhook row whose workspace cannot be found and whose refund is not
    queued for a cancel keeps ids only (#23, `routers/billing._event_stamp`), so its `transaction_id` is gone. Of the
    approved full refunds, that is only one that names no subscription from a workspace no id finds. This product sells
    subscriptions only, and an approved full refund that names a subscription is `cancel_queued` and keeps its payload.
    """
    txn = paddle.refunded_transaction(data)
    if not txn:
        return NOT_A_FULL_REFUND
    adj = str((data or {}).get("id") or "").strip()
    org = _workspace(org_id)
    if org is not None:
        # as `billing_state.record_payment` does: a no-op under the superuser these paths run as, and what a confined
        # role would need to see this workspace's receipt (`invoices` is under FORCE RLS)
        db.execute(text("SELECT set_config('app.current_org', :oid, true)"), {"oid": str(org)})
    marked = db.execute(update(Invoice).where(*_paid_receipt(txn, org)).values(status=REFUNDED)
                        .returning(Invoice.id).execution_options(synchronize_session="fetch")).scalars().all()
    if marked:
        log.info("paddle refund %s: receipt %s of %s marked refunded", adj, marked[0], txn)
        return MARKED
    found = db.execute(select(Invoice.id, Invoice.org_id, Invoice.status)
                       .where(Invoice.provider == PROVIDER, Invoice.provider_ref == txn)).first()
    if found is None:
        log.info("paddle refund %s: no receipt of %s here; nothing marked", adj, txn)
        return NO_RECEIPT
    if org is not None and found.org_id != org:
        log.warning("paddle refund %s for workspace %s: receipt %s of %s is workspace %s's; left as it is",
                    adj, org, found.id, txn, found.org_id)
        return OTHER_WORKSPACE
    log.info("paddle refund %s: receipt %s of %s is already %s; left as it is", adj, found.id, txn, found.status)
    return LEFT


def refund_stored_for(db: Session, txn: str, org_id) -> bool:
    """D3 · is an approved full refund of `txn` already stored, for this workspace or an unknown one? The receipt's
    writer then writes it `refunded`. Any stored row counts, whatever its status: a refund Paddle approved gave the
    money back whether or not this side finished handling it. A refund whose workspace is known and is another's is
    logged and does not count (the workspace rule). Reads the adjustment rows of this transaction only; a row #23 cut
    to ids names no transaction (F1, `mark_refunded`)."""
    org = _workspace(org_id)
    rows = db.execute(select(PaymentEvent.org_id, PaymentEvent.payload).where(
        PaymentEvent.provider == PROVIDER, PaymentEvent.type.in_(paddle.ADJUSTMENT_EVENTS),
        PaymentEvent.payload["data"]["transaction_id"].astext == txn)).all()
    for row_org, payload in rows:
        data = payload.get("data") if isinstance(payload, dict) else None
        if paddle.refunded_transaction(data if isinstance(data, dict) else {}) != txn:
            continue
        if row_org is not None and org is not None and row_org != org:
            log.warning("paddle refund of %s is workspace %s's, not %s's; the receipt is written paid", txn, row_org,
                        org)
            continue
        return True
    return False


def walk(db: Session, *, apply: bool) -> list[dict]:
    """D4 · every stored `adjustment.*` row, any status, oldest first: the receipts an approved full refund names that
    still read `paid`, under the one rule. With `apply`, each is marked (`mark_refunded`, so the same rule and the same
    UPDATE); the caller commits. Returns one dict per receipt: its id, its workspace, the transaction, the amount and
    the currency, nothing else. A second `--apply` finds none. A row #23 cut to ids names no transaction and is passed
    over (F1, `mark_refunded`): this product sells subscriptions only, and every approved full refund that names one
    keeps its payload.

    `row_security` is off for the walk, as 0093 and 0094 do: `invoices` is under FORCE RLS, so a role that would see
    none of its rows is refused outright instead of reporting nothing to do."""
    db.execute(text("SET LOCAL row_security = off"))
    rows = db.execute(select(PaymentEvent).where(
        PaymentEvent.provider == PROVIDER, PaymentEvent.type.in_(paddle.ADJUSTMENT_EVENTS))
        .order_by(PaymentEvent.received_at, PaymentEvent.id)).scalars().all()
    found: dict = {}
    for row in rows:
        payload = row.payload if isinstance(row.payload, dict) else {}
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        txn = paddle.refunded_transaction(data)
        if not txn:
            continue
        for inv in db.execute(select(Invoice).where(*_paid_receipt(txn, row.org_id))).scalars().all():
            found.setdefault(inv.id, {"receipt": str(inv.id), "workspace": str(inv.org_id) if inv.org_id else None,
                                      "transaction": txn, "amount_cents": inv.amount_cents,
                                      "currency": inv.currency})
        if apply:
            mark_refunded(db, data, row.org_id)
    return list(found.values())


def _report(found: list[dict], *, apply: bool) -> list[str]:
    lines = [f"refund_receipts{' --apply' if apply else ''}: "
             + ("marking" if apply else "a dry run, nothing is changed; with --apply it would mark")
             + " the Paddle receipts a stored full refund names"]
    for f in found:
        amount = "not stated" if f["amount_cents"] is None else str(f["amount_cents"])
        lines.append(f"  receipt {f['receipt']}  workspace {f['workspace'] or 'none'}  {f['transaction']}  "
                     f"{amount} {str(f['currency'] or '').upper()} (minor units)")
    lines.append(f"{len(found)} receipt(s) {'marked' if apply else 'would be marked'} refunded")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.refund_receipts",
        description="L57 · D4: mark refunded the Paddle receipts that a stored, approved full refund names. With no "
                    "flag, a dry run: it lists them and changes nothing.")
    parser.add_argument("--apply", action="store_true", help="mark them refunded, and list the same")
    args = parser.parse_args(argv)
    from .db import SessionLocal
    db = SessionLocal()
    try:
        found = walk(db, apply=args.apply)
        if args.apply:
            db.commit()
        else:
            db.rollback()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    for line in _report(found, apply=args.apply):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
