"""L52 · C · #650 · a refund ends the subscription it paid for: the worker's half.

The Refund Policy 1.4 says "A refund ends the subscription it paid for", and Paddle does not do that by itself. The
webhook (`routers/billing.py`, `_paddle_apply_adjustment`) makes no Paddle call: it decides, and for an approved full
refund that names a subscription (`paddle.refund_to_cancel`) it commits the `adjustment.*` row `received` with its
workspace. That row is the marker this module acts on (the vault's rule: work for the worker goes through the
database, never through the API process's memory). Why not in the webhook: it is `async` on one uvicorn process,
`paddle._request` blocks (timeout 20 s, up to three calls when a period-end cancel must be cleared first), and Paddle
wants an answer within five seconds (foxy-extras plans/paddle-live.md, Amendment 1, answer 2).

Every 30 s (`refund_cancel_loop`, a thread of `worker.run_forever`) each marker is taken FOR UPDATE SKIP LOCKED, one
transaction each, oldest first:
* the rule is read again from the stored payload; an adjustment already acted on (another `processed` row for the
  same `adj_` that qualifies) is not cancelled twice;
* `billing_processor.cancel_subscription("paddle", sub)` cancels it now, clearing a scheduled period-end cancel first
  (L49 D2). "cancelled" or "already cancelled" stamps the row `processed`; a cancel this worker made also writes a
  `billing.cancel` account-activity row (`{processor: paddle, after: refund}`, no actor: nobody pressed anything);
* a failure leaves the row `received` with the failure's type in `error`, tried again on the next pass; once the row
  is 48 hours old (Paddle's own retry span) it turns `failed` and the operators are alerted once (key: the `adj_`
  id), in words that say the subscription is still running and must be cancelled in Paddle by hand. Any exception
  counts, not only Paddle's, and the pass goes on to the next marker (rework 1 · R4).

Staff Replay (`admin_billing.replay_payment_event`) runs `cancel_for` too. Logs carry types and Paddle's ids, never
Paddle's text (the adjustment's `reason`). The worker needs `PADDLE_API_KEY` and `PADDLE_ENV` and no other Paddle
setting (both `deploy/` compose files; `tests/integration/test_deploy_env_passthrough.py`).
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import billing_processor, paddle
from .account_audit import record_account_action
from .models import PaymentEvent

log = logging.getLogger("foxy.refund_cancels")

#: How often the worker looks for markers.
SWEEP_EVERY = 30.0
#: A marker this old whose cancel still fails turns `failed` and pages the operators.
GIVE_UP_AFTER = timedelta(hours=48)
#: The once-per-adjustment operator alert (`notify.alert_operators_once`).
FAILED_MARKER = "ops.paddle_refund_cancel_failed"
#: Markers handled per pass at most; the rest wait 30 s.
_PER_PASS = 20


def _data(row: PaymentEvent) -> dict:
    payload = row.payload if isinstance(row.payload, dict) else {}
    data = payload.get("data")
    return data if isinstance(data, dict) else {}


def _acted_before(db: Session, row: PaymentEvent, adj: str) -> bool:
    """Has another row for this `adj_` already been acted on? An adjustment Paddle created approved and then also
    reported approved by `adjustment.updated` would otherwise be cancelled twice. Only a `processed` row that
    qualifies counts: the `pending_approval` row before it is `processed` too, and did nothing."""
    if not adj:
        return False
    others = db.execute(select(PaymentEvent.payload).where(
        PaymentEvent.provider == "paddle", PaymentEvent.id != row.id, PaymentEvent.status == "processed",
        PaymentEvent.type.in_(paddle.ADJUSTMENT_EVENTS),
        PaymentEvent.payload["data"]["id"].astext == adj)).scalars().all()
    return any(paddle.refund_to_cancel((p or {}).get("data") or {}) for p in others)


def cancel_for(db: Session, row: PaymentEvent) -> dict:
    """The one cancel, for the sweep and for staff Replay alike. Stages the activity row and never commits. Raises
    `billing_processor.ProcessorError` when Paddle did not confirm the cancel."""
    data = _data(row)
    adj = str(data.get("id") or "").strip()
    sub = paddle.refund_to_cancel(data)
    if not sub:
        return {"status": "nothing_to_cancel", "adjustment": adj}
    if _acted_before(db, row, adj):
        log.info("paddle refund %s: already acted on; not cancelled again", adj)
        return {"status": "already_handled", "adjustment": adj}
    outcome = billing_processor.cancel_subscription("paddle", sub)
    if outcome == billing_processor.RESULT_CANCELLED and row.org_id is not None:
        record_account_action(db, org_id=row.org_id, actor_email=None, action="billing.cancel",
                              target=str(row.org_id), detail={"processor": "paddle", "after": "refund"})
    log.info("paddle refund %s: subscription %s %s", adj, sub, outcome)
    return {"status": outcome, "adjustment": adj, "subscription": sub}


def _alert_cancel_failed(db: Session, row: PaymentEvent, kind: str) -> None:
    """The row is `failed` and committed; tell the operators once. Best effort: an alert that fails is logged."""
    from . import notify
    from .config import get_settings
    data = _data(row)
    adj = str(data.get("id") or "").strip()
    sub = str(data.get("subscription_id") or "").strip()
    where = f"workspace {row.org_id}" if row.org_id else "no workspace"
    body = (f"Paddle approved a full refund, {adj}, and the subscription it paid for, {sub} ({where}), could not be "
            f"cancelled for 48 hours ({kind}). It is still running and will bill again: cancel it in Paddle by hand "
            "(Customers, the customer, the subscription, Cancel subscription). The event is failed on the Payment "
            "events page, where Replay tries the cancel once more.")
    try:
        notify.alert_operators_once(
            db, get_settings().alert_email, marker=FAILED_MARKER, key=adj, title="A refunded subscription is still "
            "running", body=body, preheader=f"{sub} was not cancelled after its refund",
            subject="[Foxy Audit] a refunded subscription is still running", target_type="payment_event",
            announce=lambda: log.error("paddle refund %s: subscription %s not cancelled after 48 hours (%s); "
                                       "operators alerted", adj, sub, kind))
    except Exception as exc:                        # noqa: BLE001 - the row is failed and committed already
        db.rollback()
        log.error("paddle refund %s: the operator alert failed (%s)", adj, type(exc).__name__)


def _keep_or_give_up(db: Session, row: PaymentEvent, kind: str, now: datetime) -> bool:
    """The marker was not cancelled this pass. It keeps `received` with `kind` in `error` and is tried on the next
    pass; 48 hours after it arrived it turns `failed` and the operators are alerted once. Commits. True when it turned
    `failed`."""
    row.error = kind[:500]
    if now - (row.received_at or now) >= GIVE_UP_AFTER:
        row.status = "failed"
        db.commit()
        _alert_cancel_failed(db, row, row.error)
        return True
    db.commit()
    log.warning("paddle refund %s: not cancelled (%s); tried again in %d s", str(_data(row).get("id") or "").strip(),
                row.error, int(SWEEP_EVERY))
    return False


def sweep(db: Session, *, now: datetime | None = None) -> int:
    """One pass over the markers, oldest first, each in its own transaction. Returns how many were settled (cancelled,
    found already ended, skipped as already acted on, or turned `failed`); a row kept for another try is not counted.

    Rework 1 · R4 · ANY exception on one marker, not only Paddle's `ProcessorError`, is that marker's: its transaction
    is rolled back, the row is taken again, locked, and its `error` recorded in a transaction of its own (the 48-hour
    rule and the alert apply), and the pass goes on. Markers are taken oldest first, so one that failed the same
    unexpected way every time used to end every pass before the refunds behind it, and never reach its alert. If that
    record fails too, the pass logs and ends."""
    now = now or datetime.now(timezone.utc)
    settled = 0
    tried: list = []
    for _ in range(_PER_PASS):
        query = (select(PaymentEvent)
                 .where(PaymentEvent.provider == "paddle", PaymentEvent.status == "received",
                        PaymentEvent.type.in_(paddle.ADJUSTMENT_EVENTS))
                 .order_by(PaymentEvent.received_at).limit(1).with_for_update(skip_locked=True))
        if tried:
            query = query.where(PaymentEvent.id.notin_(tried))
        row = db.execute(query).scalars().first()
        if row is None:
            break
        row_id = row.id
        tried.append(row_id)
        try:
            cancel_for(db, row)
            row.status, row.error, row.processed_at = "processed", None, datetime.now(timezone.utc)
            db.commit()
            settled += 1
            continue
        except billing_processor.ProcessorError as exc:
            kind = exc.cause_type
        except Exception as exc:                    # noqa: BLE001 - R4 · one marker's error must not stop the pass
            kind = type(exc).__name__
        db.rollback()
        try:
            row = db.execute(select(PaymentEvent)
                             .where(PaymentEvent.id == row_id, PaymentEvent.status == "received")
                             .with_for_update(skip_locked=True)).scalars().first()
            if row is not None and _keep_or_give_up(db, row, kind, now):
                settled += 1
        except Exception as exc:                    # noqa: BLE001 - the pass ends; the loop runs the next one
            db.rollback()
            log.warning("refund cancel pass ended: marker %s's failure (%s) was not recorded (%s)", row_id, kind,
                        type(exc).__name__)
            break
    return settled


def refund_cancel_loop(stopping: dict, s) -> None:
    """The worker's thread: a sweep every `SWEEP_EVERY` seconds, own session. A Paddle call can take seconds, so it
    never runs on the grading loop."""
    from .db import SessionLocal
    log.info("Refund cancels ON (every %d s)", int(SWEEP_EVERY))
    while not stopping["flag"]:
        db = SessionLocal()
        try:
            sweep(db)
        except Exception as exc:                    # noqa: BLE001 - a bad pass must not kill the thread
            db.rollback()
            log.warning("refund cancel pass error: %s", type(exc).__name__)
        finally:
            db.close()
        waited = 0.0
        while waited < SWEEP_EVERY and not stopping["flag"]:
            time.sleep(min(1.0, SWEEP_EVERY - waited))
            waited += 1.0


__all__ = ["cancel_for", "sweep", "refund_cancel_loop", "SWEEP_EVERY", "GIVE_UP_AFTER", "FAILED_MARKER"]
