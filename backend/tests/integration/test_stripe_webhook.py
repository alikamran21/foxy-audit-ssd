"""Stripe webhook signature verification (Phase 5 · 5H).

The /v1/webhooks/stripe endpoint verifies the Stripe signature before trusting
the payload — the billing tests elsewhere call _handle_checkout directly and
bypass this. Missing config → 503, bad signature → 400, a validly-signed payload
is accepted and processed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time


def _signed_header(payload: str, secret: str) -> str:
    """Build a Stripe-style `t=…,v1=…` header the SDK's construct_event accepts."""
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.{payload}".encode(), hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def test_webhook_503_when_unconfigured(client):
    # STRIPE_WEBHOOK_SECRET defaults to "" in tests → endpoint reports not-configured
    r = client.post("/v1/webhooks/stripe", content="{}",
                    headers={"stripe-signature": "t=1,v1=x"})
    assert r.status_code == 503


def test_webhook_rejects_bad_signature(client, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "stripe_webhook_secret", "test-webhook-secret")
    r = client.post("/v1/webhooks/stripe", content='{"id":"evt_bad"}',
                    headers={"stripe-signature": "t=1,v1=deadbeef"})
    assert r.status_code == 400


def test_webhook_accepts_valid_signature(client, monkeypatch):
    from app.config import get_settings
    secret = "test-webhook-secret"
    monkeypatch.setattr(get_settings(), "stripe_webhook_secret", secret)
    # Real Stripe events carry a top-level "object":"event" — construct_event reads it.
    payload = json.dumps({"id": "evt_ok_5h", "object": "event", "type": "ping",
                          "data": {"object": {}}})
    r = client.post("/v1/webhooks/stripe", content=payload,
                    headers={"stripe-signature": _signed_header(payload, secret),
                             "content-type": "application/json"})
    assert r.status_code == 200


# ── #104 · a failed event keeps its row, and the row keeps no SQL ─────────────
# The Paddle path's defect (#99) was still on the Stripe one: the `received` row
# is inserted inside the dispatch transaction, the failure branch rolled that
# back, and its UPDATE then matched zero rows — a failed Stripe event left no
# record. And it stored `str(exc)`, which on a database error is the statement
# with its bound parameters, into a column the admin console shows to staff.
# Reproduced at 3b149c3 (origin/main before the fix): route 500, and
# `stripe_events` rows for the event: [].

def _post_failing_event(client, monkeypatch, event_id: str, exc: Exception):
    from app.config import get_settings
    from app.routers import billing
    secret = "test-webhook-secret"
    monkeypatch.setattr(get_settings(), "stripe_webhook_secret", secret)

    def planted(db, data_obj):
        raise exc
    monkeypatch.setattr(billing, "_handle_checkout", planted)
    payload = json.dumps({"id": event_id, "object": "event",
                          "type": "checkout.session.completed",
                          "data": {"object": {"mode": "payment"}}})
    return client.post("/v1/webhooks/stripe", content=payload,
                       headers={"stripe-signature": _signed_header(payload, secret),
                                "content-type": "application/json"})


def _event_rows(event_id: str) -> list[tuple]:
    from sqlalchemy import text
    from app.db import engine
    with engine.begin() as conn:
        return conn.execute(text("SELECT status, error FROM stripe_events "
                                 "WHERE stripe_event_id = :e"), {"e": event_id}).all()


def test_a_failed_event_keeps_a_failed_row(client, monkeypatch):
    """Asks the TABLE, not the response — the response was already a 500 before
    the fix, and the record was still dropped."""
    event_id = "evt_104_" + hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]
    r = _post_failing_event(client, monkeypatch, event_id, RuntimeError("planted"))
    assert r.status_code == 500
    rows = _event_rows(event_id)
    assert rows == [("failed", "RuntimeError")], rows


def test_the_stored_error_is_the_exception_type_never_its_text(client, monkeypatch):
    """The planted exception's text is the shape a database error's str() has —
    a statement and its bound parameters, with an email in them — and none of
    it may reach the column the admin console renders."""
    event_id = "evt_104_" + hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:12]
    leak = ("INSERT INTO organizations (name, contact_email) VALUES (%(name)s, %(email)s) "
            "[parameters: {'name': 'Acme', 'email': 'alice@example.com'}]")

    class ProviderExploded(Exception):
        pass
    r = _post_failing_event(client, monkeypatch, event_id, ProviderExploded(leak))
    assert r.status_code == 500
    rows = _event_rows(event_id)
    assert len(rows) == 1 and rows[0][0] == "failed"
    stored = rows[0][1]
    assert stored == "ProviderExploded", stored
    for fragment in ("INSERT", "parameters", "alice@example.com", "%(name)s"):
        assert fragment not in stored


def test_a_retry_of_a_failed_event_keeps_one_failed_row(client, monkeypatch):
    """The re-inserted failed row is keyed on stripe_event_id like the received
    one, so Stripe's own retry of the same event lands on the idempotency check
    and is answered `duplicate` — exactly the Paddle path's contract, where the
    failed row on the payment-events page is the human's cue, not a re-run.
    ON CONFLICT DO UPDATE keeps ONE row, still `failed`, still without the text."""
    event_id = "evt_104_" + hashlib.sha256(str(time.time_ns() + 1).encode()).hexdigest()[:12]
    _post_failing_event(client, monkeypatch, event_id, RuntimeError("first"))
    r = _post_failing_event(client, monkeypatch, event_id, RuntimeError("second"))
    assert r.status_code == 200 and r.json()["status"] == "duplicate"
    assert _event_rows(event_id) == [("failed", "RuntimeError")]


def test_a_failed_replay_stores_the_exception_type_in_row_audit_and_response(
        client, monkeypatch, make_staff, staff_login):
    """#104, the replay route (`admin_billing.replay_stripe_event`): the same
    `str(exc)` reached `stripe_events.error`, the `stripe.replay` audit row's
    detail AND the 500 body — three roads to the console. Type name on all
    three, as the Paddle replay already did."""
    import uuid
    from sqlalchemy import text
    from app.db import engine
    from app.routers import admin_billing

    event_id = "evt_104_replay_" + uuid.uuid4().hex[:10]
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO stripe_events (id, stripe_event_id, type, payload, status) "
            "VALUES (:i, :e, 'checkout.session.completed', :p, 'failed')"),
            {"i": uuid.uuid4(), "e": event_id,
             "p": json.dumps({"id": event_id, "type": "checkout.session.completed",
                              "data": {"object": {"mode": "payment"}}})})
        row_id = conn.execute(text("SELECT id FROM stripe_events WHERE stripe_event_id = :e"),
                              {"e": event_id}).scalar_one()
    leak = ("UPDATE organizations SET contact_email=%(email)s "
            "[parameters: {'email': 'alice@example.com'}]")

    class ProviderExploded(Exception):
        pass

    def planted(db, data_obj):
        raise ProviderExploded(leak)
    monkeypatch.setattr(admin_billing, "_handle_checkout", planted)

    staff = make_staff(role="operator")
    c = staff_login(staff["email"], staff["password"])
    r = c.post(f"/admin/v1/billing/stripe-events/{row_id}/replay")
    assert r.status_code == 500 and r.json()["detail"] == "replay failed", r.text
    assert "alice@example.com" not in r.text and "parameters" not in r.text

    with engine.begin() as conn:
        status, error = conn.execute(text("SELECT status, error FROM stripe_events WHERE id = :i"),
                                     {"i": row_id}).one()
        detail = conn.execute(text(
            "SELECT detail FROM admin_actions WHERE action = 'stripe.replay' AND target_id = :t "
            "ORDER BY created_at DESC LIMIT 1"), {"t": str(row_id)}).scalar_one()
    assert (status, error) == ("failed", "ProviderExploded"), (status, error)
    assert detail["error"] == "ProviderExploded", detail
    assert "alice@example.com" not in json.dumps(detail)
