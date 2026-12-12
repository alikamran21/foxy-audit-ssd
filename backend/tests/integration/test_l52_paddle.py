"""L52 · Paddle live: the code before the switch (foxy-extras `plans/paddle-live.md` section 4 and its Amendment 1).

* F · a Paddle retry of an event this webhook stored `failed` (any error but `integrity:`) claims the row with one
  conditional UPDATE (`failed` to `received`) and runs the handler again, so a transient failure is repaired by
  Paddle's own retry. `processed`, `ignored`, `integrity:` failures and `received` rows (C's markers included) still
  answer "duplicate". Until L52 every retry of a stored event was a duplicate, so a 500 was never retried at all.
* C · #650 · a refund ends the subscription it paid for. The webhook makes no Paddle call: an approved FULL refund
  (`type: full`, or every item `full`) that names a subscription leaves its `adjustment.*` row `received` with its
  workspace (the marker). The worker (`refund_cancels.sweep`) cancels that subscription immediately through
  `billing_processor` (a scheduled period-end cancel cleared first), once, records `processed` and a `billing.cancel`
  account-activity row; a failure keeps the row `received` with the failure's type and is tried again, and after
  48 hours the row turns `failed` and the operators are alerted once. Replay runs the same function. Pending,
  rejected, partial, credits and chargebacks change nothing here (logged; a person decides).
* D4 · #662 item 4 · a purchase whose price no tier matches records its receipt (money was taken), changes no plan,
  is stored `failed` "no matching price" (answered 200, so Paddle stops) and alerts the operators once.

Rework 1 (Amendment 2): R1 `GET /v1/billing/plan` lists this workspace's purchases that applied no plan
(`unapplied_payments`), which the dashboard's D4 line reads; R2 a Replay whose cancel raises leaves a refund marker to
the worker; R3 a late failure record never overwrites a marker; R4 one marker's unexpected error does not stop the
sweep.

Every test drives the real webhook; Paddle is faked at `paddle._request`, as `test_paddle.py` does. No network.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.config import get_settings
from app.db import SessionLocal
from app.models import AdminAction, Invoice, PaymentEvent, StaffNotification
from app.platform_config import get_marker
from app.routers import billing as billing_router

from test_admin_payment_events import _staff
from test_l49_paddle import LOCKED, _actions, _http_error, _plant, _subscriber, _subscription
from test_l50_paddle import _is_blocked_by
from test_paddle import _configure, _envelope, _org_row, _patch_org, _post, _txn_completed


# ── helpers ──────────────────────────────────────────────────────────────────

def _uid() -> str:
    return uuid.uuid4().hex[:12]


def _purchase(org_id: str) -> dict:
    """A first purchase (origin `api`, as this product's own checkouts are) with ids no other test holds."""
    return {**_txn_completed(org_id, customer="ctm_l52_" + _uid(), subscription="sub_l52_" + _uid()),
            "origin": "api", "details": {"totals": {"grand_total": "4900"}}, "currency_code": "USD"}


def _row(event_id: str) -> PaymentEvent | None:
    with SessionLocal() as db:
        row = db.execute(select(PaymentEvent).where(PaymentEvent.provider_event_id == event_id)).scalar_one_or_none()
        if row is not None:
            db.expunge(row)
        return row


def _store(body: bytes, *, status: str, error: str | None = None) -> str:
    """The row the webhook would have left for this delivery, planted as it is stored."""
    envelope = json.loads(body)
    with SessionLocal() as db:
        db.add(PaymentEvent(provider="paddle", provider_event_id=envelope["event_id"], type=envelope["event_type"],
                            payload=envelope, status=status, error=error))
        db.commit()
    return envelope["event_id"]


def _receipts(txn: str) -> int:
    with SessionLocal() as db:
        return len(db.execute(select(Invoice.id).where(Invoice.provider_ref == txn)).scalars().all())


def _count_purchases(monkeypatch, *, fail_first: bool = False, during=None) -> list:
    """Wrap the purchase handler at its call site (the webhook's module global). `fail_first` raises once, as a lock
    timeout or a dropped connection would; `during` runs inside the first call, with that call's session."""
    real = billing_router._paddle_apply_purchase
    calls: list = []

    def _wrapped(db, data, occurred=None):
        calls.append(data.get("id"))
        if len(calls) == 1:
            if during is not None:
                during(db)
            if fail_first:
                raise RuntimeError("a transient failure")
        return real(db, data, occurred)

    monkeypatch.setattr(billing_router, "_paddle_apply_purchase", _wrapped)
    return calls


# ── F · a retry of an event that failed here runs again ─────────────────────

def test_a_retry_of_a_transient_failure_applies_the_purchase(client, make_org, monkeypatch):
    """The first delivery fails (500, stored `failed`); Paddle's retry of the same event claims the row and the
    purchase is applied, once, with one receipt."""
    _configure(monkeypatch)
    org = make_org()
    _patch_org(org["org_id"], plan_tier="free")
    calls = _count_purchases(monkeypatch, fail_first=True)
    data = _purchase(org["org_id"])
    body = _envelope("transaction.completed", data, event_id="evt_l52_f_" + _uid())
    event_id = json.loads(body)["event_id"]

    first = _post(client, body)
    assert first.status_code == 500, first.text
    stored = _row(event_id)
    assert (stored.status, stored.error) == ("failed", "RuntimeError"), (stored.status, stored.error)

    second = _post(client, body)
    assert second.status_code == 200 and second.json()["status"] == "upgraded", second.text
    row = _row(event_id)
    assert (row.status, row.error) == ("processed", None), (row.status, row.error)
    assert str(row.org_id) == org["org_id"]
    assert _org_row(org["org_id"]).plan_tier == "pro"
    assert _receipts(data["id"]) == 1
    assert len(calls) == 2


@pytest.mark.parametrize("status,error", [
    ("processed", None),
    ("ignored", None),
    ("failed", "integrity:uq_organizations_paddle_customer_id"),
    ("received", None),
])
def test_a_retry_of_a_row_that_is_not_a_transient_failure_stays_a_duplicate(client, make_org, monkeypatch,
                                                                             status, error):
    """Only a `failed` row whose error is not a constraint's is run again. A constraint fails the same way every
    time; `processed` and `ignored` did their job; `received` is a row being handled (or C's marker)."""
    _configure(monkeypatch)
    org = make_org()
    calls = _count_purchases(monkeypatch)
    body = _envelope("transaction.completed", _purchase(org["org_id"]), event_id="evt_l52_d_" + _uid())
    event_id = _store(body, status=status, error=error)

    r = _post(client, body)
    assert r.status_code == 200 and r.json() == {"status": "duplicate", "type": "transaction.completed"}, r.text
    assert calls == []
    row = _row(event_id)
    assert (row.status, row.error) == (status, error)


def test_a_processed_events_retry_is_a_duplicate(client, make_org, monkeypatch):
    """Driven end to end: delivered and applied, then delivered again."""
    _configure(monkeypatch)
    org = make_org()
    calls = _count_purchases(monkeypatch)
    body = _envelope("transaction.completed", _purchase(org["org_id"]), event_id="evt_l52_p_" + _uid())
    assert _post(client, body).json()["status"] == "upgraded"
    again = _post(client, body)
    assert again.json() == {"status": "duplicate", "type": "transaction.completed"}, again.text
    assert len(calls) == 1


def test_two_retries_at_once_apply_the_event_once(client, make_org, monkeypatch):
    """Force the overlap (memory `concurrency-tests-must-force-the-overlap`): the first retry has claimed the failed
    row and is inside the handler; the second retry must be WAITING on that row before the first goes on. When the
    first commits, the second finds the row no longer `failed` and answers "duplicate". A claim that read the status
    and then updated by id would run the handler twice."""
    _configure(monkeypatch)
    org = make_org()
    _patch_org(org["org_id"], plan_tier="free")
    data = _purchase(org["org_id"])
    body = _envelope("transaction.completed", data, event_id="evt_l52_c_" + _uid())
    event_id = _store(body, status="failed", error="RuntimeError")
    out: dict = {}

    def _second_retry_waits(db):
        pid = db.execute(text("SELECT pg_backend_pid()")).scalar_one()
        second = threading.Thread(target=lambda: out.__setitem__("second", _post(client, body)))
        out["thread"] = second
        second.start()
        deadline = time.monotonic() + 30
        while not _is_blocked_by(pid):
            assert second.is_alive(), "the second retry finished without waiting on the claimed row"
            assert time.monotonic() < deadline, "the second retry never waited on the claimed row: no overlap"
            time.sleep(0.05)

    calls = _count_purchases(monkeypatch, during=_second_retry_waits)
    first = _post(client, body)
    assert "thread" in out, f"the first retry never ran the handler: {first.text}"
    out["thread"].join(timeout=30)
    assert not out["thread"].is_alive(), "the second retry never returned"
    assert first.status_code == 200 and first.json()["status"] == "upgraded", first.text
    assert out["second"].json() == {"status": "duplicate", "type": "transaction.completed"}, out["second"].text
    assert len(calls) == 1, "two retries at once ran the handler twice"
    assert _receipts(data["id"]) == 1
    assert _row(event_id).status == "processed"


def test_a_late_failure_record_never_overwrites_a_newer_outcome(make_org):
    """With F a delivery can fail while another retry succeeds; the failed one's record, written after its rollback,
    must not turn the row the other committed back to `failed`."""
    org = make_org()
    body = _envelope("transaction.completed", _purchase(org["org_id"]), event_id="evt_l52_l_" + _uid())
    event_id = _store(body, status="processed")
    with SessionLocal() as db:
        billing_router._paddle_record_failure(db, json.loads(body), event_id, "transaction.completed",
                                              "RuntimeError")
    row = _row(event_id)
    assert (row.status, row.error) == ("processed", None), (row.status, row.error)


def test_a_late_failure_record_never_overwrites_a_refund_marker(client, make_org, monkeypatch):
    """R3 · two deliveries of one approved full refund overlap. The first fails inside the handler while the second
    is WAITING on the first's uncommitted row (memory `concurrency-tests-must-force-the-overlap`); after the first's
    rollback the second stores the marker, `received`, and commits; only then does the first write its failure
    record. That record must leave the marker alone: turned `failed`, the sweep would never cancel and nobody would be
    told, while the subscription billed on."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]
    real_apply, real_record = billing_router._paddle_apply_adjustment, billing_router._paddle_record_failure
    out: dict = {}

    def _first_fails_while_the_second_waits(db, data):
        if "thread" in out:
            return real_apply(db, data)
        pid = db.execute(text("SELECT pg_backend_pid()")).scalar_one()
        out["thread"] = threading.Thread(target=lambda: out.__setitem__("second", _post(client, body)))
        out["thread"].start()
        deadline = time.monotonic() + 30
        while not _is_blocked_by(pid):
            assert out["thread"].is_alive(), "the second delivery finished without waiting on the first's row"
            assert time.monotonic() < deadline, "the second delivery never waited on the first's row: no overlap"
            time.sleep(0.05)
        raise RuntimeError("a transient failure")

    def _record_after_the_second_committed(*args, **kwargs):
        out["thread"].join(timeout=30)
        out["before"] = _row(event_id).status
        return real_record(*args, **kwargs)

    monkeypatch.setattr(billing_router, "_paddle_apply_adjustment", _first_fails_while_the_second_waits)
    monkeypatch.setattr(billing_router, "_paddle_record_failure", _record_after_the_second_committed)
    first = _post(client, body)
    assert first.status_code == 500, first.text
    assert not out["thread"].is_alive(), "the second delivery never returned"
    assert out["second"].status_code == 200 and out["second"].json()["status"] == "cancel_queued", out["second"].text
    assert out["before"] == "received", "the overlap was not forced: no marker stood before the late record"
    row = _row(event_id)
    assert (row.status, row.error) == ("received", None), f"the late failure record overwrote the marker: {row.status}"
    assert _sweep() == 1 and calls == [_now_cancel(sub)], calls


# ── C · #650 · a refund ends the subscription it paid for ────────────────────

#: Words a person typed into Paddle's refund form. They are Paddle's text, so no log line may carry them.
REASON = "Refund l52-reason-marker: asked within 14 days"
REFUND_FAILED_MARKER = "ops.paddle_refund_cancel_failed"


def _refund(sub: str | None, *, adj: str | None = None, action: str = "refund", status: str = "approved",
            kind: str | None = "full", items: list | None = None, customer: str | None = None) -> dict:
    """An adjustment entity as Paddle's `adjustment.*` webhooks carry it."""
    return {"id": adj or "adj_l52_" + _uid(), "action": action, "type": kind, "status": status,
            "transaction_id": "txn_l52_" + _uid(), "subscription_id": sub,
            "customer_id": customer or "ctm_l52_" + _uid(), "reason": REASON, "currency_code": "USD",
            "items": items if items is not None else [
                {"item_id": "txnitm_l52_" + _uid(), "type": "full" if kind in (None, "full") else kind,
                 "amount": "4900"}],
            "totals": {"subtotal": "4900", "tax": "0", "total": "4900", "fee": "0", "earnings": "4900",
                       "currency_code": "USD"}}


def _sweep(**kw) -> int:
    from app import refund_cancels
    with SessionLocal() as db:
        return refund_cancels.sweep(db, **kw)


def _refund_subscriber(make_org):
    sub, ctm = "sub_l52_" + _uid(), "ctm_l52_" + _uid()
    return _subscriber(make_org, sub=sub, customer=ctm), sub, ctm


def _now_cancel(sub: str) -> tuple:
    return ("POST", f"/subscriptions/{sub}/cancel", {"effective_from": "immediately"})


def test_an_approved_full_refund_cancels_its_subscription_once(client, make_org, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]

    r = _post(client, body)
    assert r.status_code == 200 and r.json()["status"] == "cancel_queued", r.text
    marker = _row(event_id)
    assert marker.status == "received" and str(marker.org_id) == org["org_id"], (marker.status, marker.org_id)
    assert calls == [], "the webhook called Paddle: the cancel belongs to the worker"

    assert _sweep() == 1
    assert calls == [_now_cancel(sub)], calls
    row = _row(event_id)
    assert (row.status, row.error) == ("processed", None), (row.status, row.error)
    acts = _actions(org["org_id"], "billing.cancel")
    assert [(a.detail, a.actor_email) for a in acts] == [({"processor": "paddle", "after": "refund"}, None)]

    assert _sweep() == 0 and len(calls) == 1, "the cancel ran twice"
    assert REASON not in caplog.text, "a log line carried Paddle's text"


def test_paddle_delivering_the_refund_twice_cancels_once(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    assert _post(client, body).json()["status"] == "cancel_queued"
    assert _post(client, body).json() == {"status": "duplicate", "type": "adjustment.created"}
    _sweep()
    _sweep()
    assert calls == [_now_cancel(sub)], calls


def test_a_refund_pending_approval_cancels_when_paddle_approves_it(client, make_org, monkeypatch):
    """Live refunds are mostly created `pending_approval`; `adjustment.updated` says `approved` later."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    pending = _refund(sub, customer=ctm, status="pending_approval")
    first = _envelope("adjustment.created", pending)
    assert _post(client, first).status_code == 200
    assert _row(json.loads(first)["event_id"]).status == "processed"
    assert _sweep() == 0 and calls == []

    approved = _envelope("adjustment.updated", {**pending, "status": "approved"})
    assert _post(client, approved).json()["status"] == "cancel_queued"
    assert _sweep() == 1
    assert calls == [_now_cancel(sub)], calls


def test_a_rejected_refund_changes_nothing(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    pending = _refund(sub, customer=ctm, status="pending_approval")
    _post(client, _envelope("adjustment.created", pending))
    rejected = _envelope("adjustment.updated", {**pending, "status": "rejected"})
    assert _post(client, rejected).status_code == 200
    assert _row(json.loads(rejected)["event_id"]).status == "processed"
    assert _sweep() == 0 and calls == []
    after = _org_row(org["org_id"])
    assert (after.plan_tier, after.subscription_status) == ("pro", "active")


@pytest.mark.parametrize("code,error", [
    (400, "subscription_is_canceled_action_invalid"),
    (404, "not_found"),
])
def test_a_subscription_already_cancelled_or_gone_is_recorded_and_not_tried_again(client, make_org, monkeypatch,
                                                                                    code, error):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    answer = _http_error(code, {"error": {"type": "request_error", "code": error}})
    calls = _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): answer})
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    _post(client, body)
    assert _sweep() == 1
    assert _row(json.loads(body)["event_id"]).status == "processed"
    assert _actions(org["org_id"], "billing.cancel") == [], "an activity row claims a cancel Paddle says was not ours"
    _sweep()
    assert len(calls) == 1, calls


def test_a_scheduled_period_end_cancel_is_cleared_first(client, make_org, monkeypatch):
    """L49 D2: Paddle refuses an immediate cancel on top of a scheduled one; the scheduled change is removed first."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch, {
        ("POST", f"/subscriptions/{sub}/cancel"): [_http_error(400, LOCKED),
                                                   {"data": _subscription(sub, action=None, status="canceled")}],
        ("PATCH", f"/subscriptions/{sub}"): {"data": _subscription(sub, action=None)}})
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    _post(client, body)
    assert _sweep() == 1
    assert calls == [_now_cancel(sub), ("PATCH", f"/subscriptions/{sub}", {"scheduled_change": None}),
                     _now_cancel(sub)], calls
    assert _row(json.loads(body)["event_id"]).status == "processed"
    assert len(_actions(org["org_id"], "billing.cancel")) == 1


def test_a_failed_cancel_is_kept_and_tried_again(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): [_http_error(500), {"data": {}}]})
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]
    _post(client, body)
    _sweep()
    kept = _row(event_id)
    assert (kept.status, kept.error) == ("received", "HTTPError"), (kept.status, kept.error)
    _sweep()
    done = _row(event_id)
    assert (done.status, done.error) == ("processed", None), (done.status, done.error)
    assert calls == [_now_cancel(sub), _now_cancel(sub)], calls


def test_a_cancel_failing_for_48_hours_turns_failed_and_alerts_once(client, make_org, make_staff, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    make_staff(role="operator")
    calls = _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): _http_error(500)})
    data = _refund(sub, customer=ctm)
    body = _envelope("adjustment.created", data)
    event_id = json.loads(body)["event_id"]
    _post(client, body)
    with SessionLocal() as db:
        db.execute(text("UPDATE payment_events SET received_at = :t WHERE provider_event_id = :e"),
                   {"t": datetime.now(timezone.utc) - timedelta(hours=49), "e": event_id})
        db.commit()

    _sweep()
    row = _row(event_id)
    assert (row.status, row.error) == ("failed", "HTTPError"), (row.status, row.error)
    with SessionLocal() as db:
        assert get_marker(db, REFUND_FAILED_MARKER) == data["id"]
        notices = db.execute(select(StaffNotification).where(
            StaffNotification.target_id == data["id"])).scalars().all()
        assert len(notices) == 1 and notices[0].level == "critical", [(n.title, n.level) for n in notices]
        assert sub in (notices[0].body or ""), "the notice does not name the subscription to cancel by hand"
    _sweep()
    assert len(calls) == 1, "a failed row was tried again"
    with SessionLocal() as db:
        assert len(db.execute(select(StaffNotification).where(
            StaffNotification.target_id == data["id"])).scalars().all()) == 1, "alerted twice"


def _age(event_id: str, *, hours: float) -> None:
    with SessionLocal() as db:
        db.execute(text("UPDATE payment_events SET received_at = :t WHERE provider_event_id = :e"),
                   {"t": datetime.now(timezone.utc) - timedelta(hours=hours), "e": event_id})
        db.commit()


def test_one_markers_unexpected_error_does_not_stop_the_sweep(client, make_org, make_staff, monkeypatch):
    """R4 · markers are taken oldest first, so one whose handling raises something other than `ProcessorError` every
    time must not end the pass: the refund behind it is cancelled in the same pass, it keeps `received` with the type
    in `error`, and at 48 hours it turns `failed` and alerts once. The error is a database error inside `cancel_for`
    (`_acted_before`'s query), which aborts the transaction: nothing can be recorded until it is rolled back."""
    from app import refund_cancels
    _configure(monkeypatch)
    make_staff(role="operator")
    (_, old_sub, old_ctm), (_, new_sub, new_ctm) = _refund_subscriber(make_org), _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    old, new = _refund(old_sub, customer=old_ctm), _refund(new_sub, customer=new_ctm)
    old_body, new_body = _envelope("adjustment.created", old), _envelope("adjustment.created", new)
    assert _post(client, old_body).json()["status"] == "cancel_queued"
    assert _post(client, new_body).json()["status"] == "cancel_queued"
    old_id, new_id = json.loads(old_body)["event_id"], json.loads(new_body)["event_id"]
    _age(old_id, hours=1)
    real = refund_cancels._acted_before

    def _broken_for_the_old_one(db, row, adj):
        if adj == old["id"]:
            db.execute(text("SELECT l52_no_such_column FROM payment_events"))
        return real(db, row, adj)

    monkeypatch.setattr(refund_cancels, "_acted_before", _broken_for_the_old_one)
    try:
        settled = _sweep()
    except Exception as exc:                            # noqa: BLE001
        pytest.fail(f"one marker's unexpected error ({type(exc).__name__}) ended the pass: every refund behind it "
                    "waits")
    assert calls == [_now_cancel(new_sub)], calls
    assert _row(new_id).status == "processed"
    kept = _row(old_id)
    assert (kept.status, kept.error) == ("received", "ProgrammingError"), (kept.status, kept.error)
    assert settled == 1, settled

    _age(old_id, hours=49)
    _sweep()
    gone = _row(old_id)
    assert (gone.status, gone.error) == ("failed", "ProgrammingError"), (gone.status, gone.error)
    _sweep()
    with SessionLocal() as db:
        assert get_marker(db, REFUND_FAILED_MARKER) == old["id"]
        notices = db.execute(select(StaffNotification).where(
            StaffNotification.target_id == old["id"])).scalars().all()
        assert len(notices) == 1 and old_sub in (notices[0].body or ""), [(n.title, n.body) for n in notices]
    assert calls == [_now_cancel(new_sub)], calls


@pytest.mark.parametrize("data", [
    _refund(None),
    _refund("sub_l52_x", action="chargeback"),
    _refund("sub_l52_x", action="credit"),
    _refund("sub_l52_x", action="chargeback_warning"),
    _refund("sub_l52_x", kind="partial", items=[{"item_id": "txnitm_l52_p", "type": "partial", "amount": "900"}]),
], ids=["no-subscription", "chargeback", "credit", "chargeback-warning", "partial"])
def test_anything_but_an_approved_full_refund_on_a_subscription_cancels_nothing(client, monkeypatch, caplog, data):
    caplog.set_level(logging.DEBUG)
    _configure(monkeypatch)
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.created", data)
    r = _post(client, body)
    assert r.status_code == 200, r.text
    assert _row(json.loads(body)["event_id"]).status == "processed"
    assert _sweep() == 0 and calls == []
    if data["action"] in ("chargeback", "credit") or data["type"] == "partial":
        assert "a person decides" in caplog.text, caplog.text
    assert REASON not in caplog.text


@pytest.mark.parametrize("kind,item_types,cancels", [
    ("full", ["partial"], True),
    ("partial", ["full", "full"], True),
    (None, ["full"], True),
    ("partial", ["full", "partial"], False),
    ("partial", [], False),
])
def test_full_means_type_full_or_every_item_full(client, make_org, monkeypatch, kind, item_types, cancels):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    items = [{"item_id": f"txnitm_l52_{i}", "type": t, "amount": "100"} for i, t in enumerate(item_types)]
    _post(client, _envelope("adjustment.created", _refund(sub, customer=ctm, kind=kind, items=items)))
    _sweep()
    assert calls == ([_now_cancel(sub)] if cancels else []), calls


def test_an_adjustment_already_acted_on_is_skipped(client, make_org, monkeypatch):
    """Two events approving the same `adj_`: the first marker cancels, the second finds it done and calls nobody."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    data = _refund(sub, customer=ctm)
    created, updated = _envelope("adjustment.created", data), _envelope("adjustment.updated", data)
    assert _post(client, created).json()["status"] == "cancel_queued"
    assert _post(client, updated).json()["status"] == "cancel_queued"
    _sweep()
    _sweep()
    assert calls == [_now_cancel(sub)], calls
    assert {_row(json.loads(b)["event_id"]).status for b in (created, updated)} == {"processed"}


def test_a_refund_for_a_subscription_no_workspace_holds_is_still_cancelled(client, monkeypatch):
    _configure(monkeypatch)
    sub = "sub_l52_orphan_" + _uid()
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.created", _refund(sub))
    assert _post(client, body).json()["status"] == "cancel_queued"
    assert _row(json.loads(body)["event_id"]).org_id is None
    _sweep()
    assert calls == [_now_cancel(sub)], calls
    assert _row(json.loads(body)["event_id"]).status == "processed"


def _fail_row(event_id: str) -> str:
    with SessionLocal() as db:
        row = db.execute(select(PaymentEvent).where(PaymentEvent.provider_event_id == event_id)).scalar_one()
        row.status, row.error = "failed", "HTTPError"
        db.commit()
        return str(row.id)


def test_replay_of_a_failed_refund_runs_the_same_cancel(client, make_org, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch)
    body = _envelope("adjustment.updated", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]
    _post(client, body)
    row_id = _fail_row(event_id)
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row_id}/replay")
    assert r.status_code == 200 and r.json()["result"] == "cancelled", r.text
    assert calls == [_now_cancel(sub)], calls
    assert _row(event_id).status == "processed"
    assert len(_actions(org["org_id"], "billing.cancel")) == 1


def test_replay_of_a_cancel_that_fails_again_stays_failed(client, make_org, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): _http_error(500)})
    body = _envelope("adjustment.updated", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]
    _post(client, body)
    row_id = _fail_row(event_id)
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row_id}/replay")
    assert r.status_code == 500, r.text
    row = _row(event_id)
    assert (row.status, row.error) == ("failed", "ProcessorError"), (row.status, row.error)


def _replays(row_id) -> list:
    with SessionLocal() as db:
        return [a.detail for a in db.execute(select(AdminAction).where(
            AdminAction.action == "payment.replay", AdminAction.target_id == str(row_id))).scalars().all()]


def test_replay_of_a_refund_marker_while_paddle_fails_leaves_it_to_the_worker(client, make_org, make_staff,
                                                                               staff_login, monkeypatch):
    """R2 · a `received` marker is the worker's. A Replay whose cancel raises keeps it `received` with its clock,
    records the type, writes its admin row and answers 500; the next sweep, Paddle answering, cancels once. Stamped
    `failed`, the sweep would never take it again and the 48-hour alert would never fire, while the subscription
    billed on."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_subscriber(make_org)
    calls = _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): [_http_error(500), {"data": {}}]})
    body = _envelope("adjustment.created", _refund(sub, customer=ctm))
    event_id = json.loads(body)["event_id"]
    assert _post(client, body).json()["status"] == "cancel_queued"
    marker = _row(event_id)

    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{marker.id}/replay")
    assert r.status_code == 500 and r.json()["detail"] == "replay failed", r.text
    kept = _row(event_id)
    assert (kept.status, kept.error) == ("received", "ProcessorError"), (kept.status, kept.error)
    assert kept.received_at == marker.received_at, "the Replay moved the marker's 48-hour clock"
    assert [d.get("error") for d in _replays(marker.id)] == ["ProcessorError"], _replays(marker.id)

    assert _sweep() == 1
    assert calls == [_now_cancel(sub), _now_cancel(sub)], calls
    done = _row(event_id)
    assert (done.status, done.error) == ("processed", None), (done.status, done.error)
    assert len(_actions(org["org_id"], "billing.cancel")) == 1


def test_the_worker_starts_the_refund_cancel_loop(monkeypatch):
    """The sweep runs only if `run_forever` starts it: its thread is asked for, beside the others."""
    from app import worker
    started: list = []

    class _Thread:
        def __init__(self, target=None, args=(), name=None, daemon=None):
            self.target, self.name = target, name

        def start(self):
            started.append(getattr(self.target, "__name__", str(self.target)))

    monkeypatch.setattr(worker.threading, "Thread", _Thread)
    monkeypatch.setattr(worker, "_grading_loop", lambda stopping, s: None)
    monkeypatch.setattr(worker.signal, "signal", lambda *a: None)     # pytest keeps its own Ctrl+C handler
    worker.run_forever()
    assert "refund_cancel_loop" in started, started


# ── D4 · #662 item 4 · a purchase no price matches ──────────────────────────

UNPRICED_MARKER = "ops.paddle_unpriced_purchase"


def test_a_purchase_no_price_matches_records_its_receipt_and_fails_its_row(client, make_org, make_staff,
                                                                            monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _configure(monkeypatch)
    org = make_org()
    _patch_org(org["org_id"], plan_tier="free")
    before = _org_row(org["org_id"])
    make_staff(role="operator")
    data = {**_purchase(org["org_id"]), "items": [{"price": {"id": "pri_l52_unknown"}, "quantity": 1}]}
    body = _envelope("transaction.completed", data)
    event_id = json.loads(body)["event_id"]

    r = _post(client, body)
    assert r.status_code == 200, r.text
    row = _row(event_id)
    assert (row.status, row.error, str(row.org_id)) == ("failed", "no matching price", org["org_id"])
    assert _receipts(data["id"]) == 1, "money was taken and no receipt says so"
    after = _org_row(org["org_id"])
    assert (after.plan_tier, after.monthly_log_quota, after.subscription_status) == (
        before.plan_tier, before.monthly_log_quota, before.subscription_status)
    assert any(rec.levelno >= logging.ERROR and "no configured price" in rec.getMessage()
               for rec in caplog.records), caplog.text
    with SessionLocal() as db:
        assert get_marker(db, UNPRICED_MARKER) == data["id"]
        assert len(db.execute(select(StaffNotification).where(
            StaffNotification.target_id == data["id"])).scalars().all()) == 1


def test_a_purchase_no_price_matches_is_applied_by_replay_once_the_price_is_set(client, make_org, make_staff,
                                                                                staff_login, monkeypatch):
    _configure(monkeypatch)
    org = make_org()
    _patch_org(org["org_id"], plan_tier="free")
    data = {**_purchase(org["org_id"]), "items": [{"price": {"id": "pri_l52_late"}, "quantity": 1}]}
    body = _envelope("transaction.completed", data)
    _post(client, body)
    assert _plan(client, org).get("unapplied_payments") == [data["id"]]
    monkeypatch.setattr(get_settings(), "paddle_price_pro", "pri_test_pro_m2,pri_l52_late")
    with SessionLocal() as db:
        row_id = str(db.execute(select(PaymentEvent.id).where(
            PaymentEvent.provider_event_id == json.loads(body)["event_id"])).scalar_one())
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row_id}/replay")
    assert r.status_code == 200 and r.json()["result"] == "upgraded", r.text
    assert _org_row(org["org_id"]).plan_tier == "pro"
    assert _receipts(data["id"]) == 1
    assert _plan(client, org).get("unapplied_payments") == [], "R1 · a Replay that applied the plan left it listed"


def test_an_anonymous_purchase_no_price_matches_fails_its_row_and_alerts(client, monkeypatch):
    """The no-workspace door (a checkout made by hand in Paddle) goes the same way; there is no workspace to hold a
    receipt."""
    _configure(monkeypatch)
    data = {"id": "txn_l52_anon_" + _uid(), "status": "completed", "origin": "web",
            "customer_id": "ctm_l52_" + _uid(), "customer_email": "buyer-l52@anon.test",
            "subscription_id": "sub_l52_" + _uid(), "custom_data": {},
            "items": [{"price": {"id": "pri_l52_unknown"}, "quantity": 1}],
            "details": {"totals": {"grand_total": "4900"}}, "currency_code": "USD"}
    body = _envelope("transaction.completed", data)
    assert _post(client, body).status_code == 200
    row = _row(json.loads(body)["event_id"])
    assert (row.status, row.error) == ("failed", "no matching price")
    assert _receipts(data["id"]) == 0
    with SessionLocal() as db:
        assert get_marker(db, UNPRICED_MARKER) == data["id"]


# ── R1 · the plan read names the purchases that applied no plan ─────────────

def _plan(client, org) -> dict:
    r = client.get("/v1/billing/plan", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()


def _event(org_id, event_type: str, ref: str, *, status: str = "failed", error: str | None = "no matching price",
           at: datetime | None = None) -> None:
    """A stored Paddle event as the webhook leaves it, planted with its workspace and its time."""
    with SessionLocal() as db:
        db.add(PaymentEvent(provider="paddle", provider_event_id="evt_l52_r1_" + _uid(), type=event_type,
                            payload={"event_type": event_type, "data": {"id": ref}}, status=status, error=error,
                            org_id=uuid.UUID(str(org_id)) if org_id else None,
                            received_at=at or datetime.now(timezone.utc)))
        db.commit()


def test_the_plan_names_a_purchase_that_applied_no_plan_even_when_the_status_reads_active(client, make_org,
                                                                                           monkeypatch):
    """The dashboard's D4 line asks the server, not `subscription_status`: a workspace already `active` (a staff
    grant, or the unpriced purchase's own `subscription.*` event) still gets it."""
    _configure(monkeypatch)
    org = make_org()
    _patch_org(org["org_id"], plan_tier="free", subscription_status="active")
    assert _plan(client, org).get("unapplied_payments") == []
    data = {**_purchase(org["org_id"]), "items": [{"price": {"id": "pri_l52_unknown"}, "quantity": 1}]}
    assert _post(client, _envelope("transaction.completed", data)).status_code == 200
    plan = _plan(client, org)
    assert plan.get("unapplied_payments") == [data["id"]], plan
    assert plan["subscription_status"] == "active"


def test_the_list_holds_only_this_workspaces_failed_unpriced_transactions(client, make_org):
    org, other = make_org(), make_org()
    mine = "txn_l52_mine_" + _uid()
    _event(org["org_id"], "transaction.completed", mine)
    _event(other["org_id"], "transaction.completed", "txn_l52_other_" + _uid())
    _event(None, "transaction.completed", "txn_l52_anon_" + _uid())
    _event(org["org_id"], "subscription.created", "sub_l52_" + _uid())
    _event(org["org_id"], "transaction.completed", "txn_l52_transient_" + _uid(), error="RuntimeError")
    _event(org["org_id"], "transaction.completed", "txn_l52_applied_" + _uid(), status="processed")  # stale error
    _event(org["org_id"], "transaction.completed", "txn_l52_claimed_" + _uid(), status="received", error=None)
    assert _plan(client, org).get("unapplied_payments") == [mine]


def test_the_list_is_newest_first_and_at_most_five(client, make_org):
    org = make_org()
    now = datetime.now(timezone.utc)
    txns = {age: f"txn_l52_n{age}_{_uid()}" for age in range(6)}
    for age in (3, 0, 5, 1, 4, 2):                     # stored in an order that is not their time order
        _event(org["org_id"], "transaction.completed", txns[age], at=now - timedelta(minutes=age))
    assert _plan(client, org).get("unapplied_payments") == [txns[age] for age in range(5)]
