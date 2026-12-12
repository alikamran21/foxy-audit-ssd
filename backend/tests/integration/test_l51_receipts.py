"""L51 · F (#657) · one receipt per payment.

A Paddle purchase sends two purchase events, `subscription.created` and `transaction.completed`, in either order, and
both reach `_record_paddle_payment`. Only the transaction is a payment: a `txn_` id with an amount. At S3 (2026-11-06)
the subscription event wrote a second receipt keyed on the subscription with no amount, and the billing card showed it
as "None". These drive the real webhook route with real signatures, in both orders, and read the customer's own
`/v1/invoices`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.models import Invoice, Organization

SECRET = "pdl_ntfset_l51"
PRICE_MAX_YEAR = "pri_l51_max_year"


def _configure(monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "paddle_api_key", "sdbx_l51")
    monkeypatch.setattr(s, "paddle_webhook_secret", SECRET)
    monkeypatch.setattr(s, "paddle_price_max", PRICE_MAX_YEAR)


def _post(client, event_type: str, data: dict, occurred: datetime | None = None):
    body = json.dumps({
        "event_id": "evt_l51_" + uuid.uuid4().hex[:20], "event_type": event_type,
        "occurred_at": (occurred or datetime.now(timezone.utc)).isoformat(), "data": data,
    }).encode()
    ts = int(time.time())
    mac = hmac.new(SECRET.encode(), f"{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return client.post("/v1/webhooks/paddle", content=body,
                       headers={"paddle-signature": f"ts={ts};h1={mac}", "content-type": "application/json"})


def _ids() -> tuple[str, str, str]:
    """A purchase's transaction, subscription and customer ids, shaped as Paddle's (26 lowercase characters)."""
    tail = uuid.uuid4().hex[:24]
    return "txn_01" + tail, "sub_01" + tail, "ctm_01" + tail


def _transaction(org_id: str, txn: str, sub: str, ctm: str) -> dict:
    """`transaction.completed`'s object as S3 saw it: Max yearly, $1,990.00, a year's billing period."""
    return {
        "id": txn, "status": "completed", "origin": "web", "customer_id": ctm, "subscription_id": sub,
        "currency_code": "USD", "custom_data": {"foxy_org_id": str(org_id)},
        "items": [{"price": {"id": PRICE_MAX_YEAR}, "quantity": 1}],
        "details": {"totals": {"grand_total": "199000"}},
        "billing_period": {"starts_at": "2026-11-06T15:52:15Z", "ends_at": "2027-11-06T15:52:15Z"},
    }


def _subscription(org_id: str, sub: str, ctm: str) -> dict:
    """`subscription.created`'s object: a subscription, so a `sub_` id and no totals."""
    return {
        "id": sub, "status": "active", "customer_id": ctm, "currency_code": "USD",
        "custom_data": {"foxy_org_id": str(org_id)},
        "items": [{"price": {"id": PRICE_MAX_YEAR}, "quantity": 1}],
        "current_billing_period": {"starts_at": "2026-11-06T15:52:15Z", "ends_at": "2027-11-06T15:52:15Z"},
    }


def _receipts(org_id) -> list[Invoice]:
    db = SessionLocal()
    try:
        return list(db.execute(select(Invoice).where(Invoice.org_id == uuid.UUID(str(org_id)))).scalars().all())
    finally:
        db.close()


def _org(org_id) -> Organization:
    db = SessionLocal()
    try:
        return db.get(Organization, uuid.UUID(str(org_id)))
    finally:
        db.close()


def _one_receipt_with_the_money(login, org, txn: str) -> None:
    body = login(org["admin_email"], org["admin_password"]).get("/v1/invoices").json()
    assert len(body) == 1, body
    row = body[0]
    assert row["reference"] == txn, row
    assert row["amount_cents"] == 199000 and row["currency"] == "usd", row
    assert row["period_start"] and row["period_end"], row
    assert not any(r.provider_ref.startswith("sub_") for r in _receipts(org["org_id"]))


def test_subscription_created_then_transaction_completed_is_one_receipt(client, make_org, login, monkeypatch):
    _configure(monkeypatch)
    org = make_org()
    txn, sub, ctm = _ids()
    assert _post(client, "subscription.created", _subscription(org["org_id"], sub, ctm),
                 datetime.now(timezone.utc) - timedelta(seconds=2)).json()["status"] == "upgraded"
    assert _receipts(org["org_id"]) == [], "the subscription event wrote a receipt"
    assert _post(client, "transaction.completed", _transaction(org["org_id"], txn, sub, ctm)
                 ).json()["status"] == "upgraded"
    _one_receipt_with_the_money(login, org, txn)


def test_transaction_completed_then_subscription_created_is_one_receipt(client, make_org, login, monkeypatch):
    _configure(monkeypatch)
    org = make_org()
    txn, sub, ctm = _ids()
    assert _post(client, "transaction.completed", _transaction(org["org_id"], txn, sub, ctm)
                 ).json()["status"] == "upgraded"
    assert _post(client, "subscription.created", _subscription(org["org_id"], sub, ctm)
                 ).json()["status"] == "upgraded"
    _one_receipt_with_the_money(login, org, txn)


def test_a_subscription_event_writes_no_receipt_even_one_carrying_totals(client, make_org, monkeypatch):
    """The rule is the id, not the absence of a total: only a `txn_` is a payment. Paddle's subscription objects carry
    no `details.totals` today, so the amount check alone would hide a missing id check; this one carries totals."""
    _configure(monkeypatch)
    org = make_org()
    txn, sub, ctm = _ids()
    data = _subscription(org["org_id"], sub, ctm)
    data["details"] = {"totals": {"grand_total": "199000"}}
    assert _post(client, "subscription.created", data).json()["status"] == "upgraded"
    assert _receipts(org["org_id"]) == [], "a subscription event wrote a receipt"


def test_subscription_created_alone_still_sets_the_plan_and_the_ids(client, make_org, monkeypatch):
    """The purchase path is otherwise unchanged: the plan, the ids and the stamp come from either event."""
    _configure(monkeypatch)
    org = make_org()
    txn, sub, ctm = _ids()
    occurred = datetime.now(timezone.utc).replace(microsecond=0)
    assert _post(client, "subscription.created", _subscription(org["org_id"], sub, ctm), occurred
                 ).json()["status"] == "upgraded"
    row = _org(org["org_id"])
    assert (row.plan_tier, row.subscription_status) == ("max", "active")
    assert (row.paddle_subscription_id, row.paddle_customer_id) == (sub, ctm)
    assert row.paddle_state_at is not None and row.paddle_state_at == occurred
    assert _receipts(org["org_id"]) == []
