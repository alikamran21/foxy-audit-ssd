"""L50 · Paddle, part 2: the six fixes MAIN's review of L49 sent here (foxy-extras `plans/paddle.md`, "Gate at
45361c55", Amendments 4 and 5).

* L50-a · `_paddle_says_ended` treats Paddle's 404 as ended: no subscription there, nothing to bill twice. After the
  sandbox run the owner's workspace holds a SANDBOX subscription id, which live Paddle answers 404, so without this
  the owner's own live purchase would get the 409.
* L50-b · `subscription.created` on the purchase path is ordered too: older than the workspace's stamp, it changes
  nothing and is recorded `ignored`, reason `stale`.
* L50-c · the stamp check is ONE conditional UPDATE before the state is applied, its row count deciding stale, so
  two deliveries handled at once cannot both pass and the stamp never moves back. Its row lock is the only lock the
  webhook takes; it never waits on the admin chain's advisory lock.
* L50-d · in `_cancel_paddle` (account delete), the put-back of the customer's period-end cancel also runs when the
  PATCH that removes the scheduled change itself fails without a "gone" answer (a timeout can hide a PATCH Paddle
  applied). Amendment 5: a put-back Paddle refuses with `subscription_locked_pending_changes` means the scheduled
  change is still in place, and the log says that, not "the subscription may renew".

Every test drives a real route; Paddle is faked at `paddle._request`, as `test_l49_paddle.py` does. No network.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime

from sqlalchemy import select, text

from app.admin_chain import ADMIN_CHAIN_LOCK
from app.db import SessionLocal, engine
from app.models import PaymentEvent

from test_l49_paddle import (CANCEL_INSTANT, LOCKED, T1, T2, _at, _cancel_at, _http_error, _org, _plant, _sandbox,
                             _stamp, _state, _subscriber, _subscription, _upgrade)
from test_paddle import PRICE_PRO, _post

SUB = "/subscriptions/sub_l49"
CANCEL = f"{SUB}/cancel"
NOW = ("POST", CANCEL, {"effective_from": "immediately"})
PATCH = ("PATCH", SUB, {"scheduled_change": None})
PUT_BACK = ("POST", CANCEL, {"effective_from": "next_billing_period"})


def _delete(login, org):
    admin = login(org["admin_email"], org["admin_password"])
    return admin.post("/v1/account/delete", json={"confirm_name": org["name"], "confirm_cancel": True})


def _event_status(event_id: str) -> str | None:
    with SessionLocal() as db:
        return db.execute(select(PaymentEvent.status).where(
            PaymentEvent.provider_event_id == event_id)).scalar_one_or_none()


# ── L50-a · Paddle's 404 is an ended subscription ───────────────────────────

def test_a_subscription_paddle_does_not_know_does_not_block_buying(make_org, login, monkeypatch):
    """The stored `active` names a subscription Paddle answers 404 for (a sandbox id on live Paddle): nothing there
    can bill, so the checkout opens."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("GET", SUB): _http_error(404, {"error": {"type": "request_error",
                                                                           "code": "not_found"}})})
    r = _upgrade(login, org)
    assert r.status_code == 200, r.text
    assert [c[:2] for c in calls] == [("GET", SUB), ("POST", "/transactions")], calls


def test_a_refusal_that_is_not_404_keeps_the_409(make_org, login, monkeypatch):
    """Only a 404 says "no subscription there". A 403 (a key without `subscription.read`) cannot tell, and an unknown
    answer must never open a second subscription."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("GET", SUB): _http_error(403, {"error": {"type": "request_error",
                                                                           "code": "forbidden"}})})
    r = _upgrade(login, org)
    assert r.status_code == 409, r.text
    assert [c[:2] for c in calls] == [("GET", SUB)], calls


# ── L50-b · a late `subscription.created` is stale too ──────────────────────

def test_a_late_subscription_created_changes_nothing(client, make_org, monkeypatch):
    """A cancel scheduled at T2 is on the workspace; Paddle then delivers the purchase's `subscription.created` of T1.
    It is older than the stamp, so it changes nothing: the date stays, the stamp stays, the event is `ignored`."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    assert _post(client, _at("subscription.updated", _state(org["org_id"], change="cancel"), T2)).status_code == 200
    assert _cancel_at(org["org_id"]) == CANCEL_INSTANT
    data = {**_state(org["org_id"]), "items": [{"price": {"id": PRICE_PRO}, "quantity": 1}], "origin": "api"}
    body = _at("subscription.created", data, T1)
    r = _post(client, body)
    assert r.status_code == 200 and r.json() == {"status": "ignored", "reason": "stale"}, r.json()
    assert _cancel_at(org["org_id"]) == CANCEL_INSTANT, "a late purchase event cleared the scheduled end"
    assert _stamp(org["org_id"]) == datetime.fromisoformat(T2), _stamp(org["org_id"])
    assert _event_status(json.loads(body)["event_id"]) == "ignored"


# ── L50-c · one conditional UPDATE decides stale, under the row's lock ──────

def _is_blocked_by(holder_pid: int) -> bool:
    """Is any backend waiting on `holder_pid`'s locks? `pg_blocking_pids`, never a count of waiters."""
    with engine.begin() as conn:
        return bool(conn.execute(text(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE :holder = ANY(pg_blocking_pids(pid)))"),
            {"holder": holder_pid}).scalar_one())


def test_two_deliveries_at_once_cannot_both_pass_the_stamp(client, make_org, monkeypatch):
    """Force the overlap (memory `concurrency-tests-must-force-the-overlap`): another transaction holds the workspace
    row, as a second delivery being applied would. The T1 delivery must be WAITING on it before that transaction
    moves the stamp to T2 (with no cancel) and commits. The T1 delivery is then stale: the date it carries is not
    applied and the stamp stays at T2. Read-then-compare passes the check on the old stamp, waits at its write, and
    then overwrites the newer state and moves the stamp back."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    body = _at("subscription.updated", _state(org["org_id"], change="cancel"), T1)
    holder = engine.connect()
    held = holder.begin()
    pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(text("SELECT id FROM organizations WHERE id = :o FOR NO KEY UPDATE"), {"o": org["org_id"]})
    out: dict = {}
    delivery = threading.Thread(target=lambda: out.__setitem__("r", _post(client, body)))
    delivery.start()
    try:
        deadline = time.monotonic() + 30
        while not _is_blocked_by(pid):
            assert delivery.is_alive(), "the delivery finished without waiting on the held row"
            assert time.monotonic() < deadline, "the delivery never waited on the held row: no overlap, no proof"
            time.sleep(0.05)
        holder.execute(text("UPDATE organizations SET paddle_state_at = :t, subscription_cancel_at = NULL "
                            "WHERE id = :o"), {"t": datetime.fromisoformat(T2), "o": org["org_id"]})
        held.commit()
    finally:
        holder.close()
        delivery.join(timeout=30)
        assert not delivery.is_alive(), "the delivery never returned"
    r = out["r"]
    assert r.status_code == 200 and r.json() == {"status": "ignored", "reason": "stale"}, r.json()
    assert _cancel_at(org["org_id"]) is None, "the older delivery's cancel was applied over the newer state"
    assert _stamp(org["org_id"]) == datetime.fromisoformat(T2), f"the stamp moved back to {_stamp(org['org_id'])}"


def test_the_webhook_never_waits_on_the_admin_chain(client, make_org, monkeypatch):
    """The lock order (memory `for-update-deadlocks-with-admin-chain`): the webhook holds the workspace row from its
    first statement to its commit, and staff actions lock that row FOR NO KEY UPDATE and then take the chain. That is
    deadlock-free only while the webhook never waits on the chain itself. Hold the chain's advisory lock elsewhere:
    a state event and a purchase both still complete."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    purchase = {**_state(org["org_id"]), "items": [{"price": {"id": PRICE_PRO}, "quantity": 1}], "origin": "api"}
    bodies = [_at("subscription.updated", _state(org["org_id"], change="cancel"), T1),
              _at("subscription.created", purchase, T2)]
    holder = engine.connect()
    held = holder.begin()
    holder.execute(text("SELECT pg_advisory_xact_lock(:c, :o)"),
                   {"c": ADMIN_CHAIN_LOCK[0], "o": ADMIN_CHAIN_LOCK[1]})
    out: list = []
    delivery = threading.Thread(target=lambda: out.extend(_post(client, b) for b in bodies))
    delivery.start()
    try:
        delivery.join(timeout=20)
        assert not delivery.is_alive(), "the webhook waited on the admin chain's lock"
    finally:
        held.rollback()
        holder.close()
        delivery.join(timeout=30)
    assert [r.json().get("status") for r in out] == ["updated", "upgraded"], [r.text for r in out]


# ── L50-d · the put-back also runs when the PATCH itself fails ──────────────

def test_delete_whose_clearing_times_out_puts_the_period_end_cancel_back(make_org, login, monkeypatch):
    """The PATCH that removes the customer's scheduled cancel times out: Paddle may have applied it, and then the
    subscription would renew. The period-end cancel is put back (best effort) and the delete still answers 502."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", CANCEL): [_http_error(400, LOCKED), {"data": _subscription("sub_l49")}],
                                 ("PATCH", SUB): TimeoutError("timed out")})
    r = _delete(login, org)
    assert r.status_code == 502, r.text
    assert calls == [NOW, PATCH, PUT_BACK], calls
    assert _org(org["org_id"]).deleted_at is None


def test_delete_whose_clearing_says_gone_restores_nothing(make_org, login, monkeypatch):
    """A PATCH answered 404 says the subscription is gone: nothing to put back, and the delete goes on."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", CANCEL): _http_error(400, LOCKED),
                                 ("PATCH", SUB): _http_error(404, {"error": {"code": "not_found"}})})
    r = _delete(login, org)
    assert r.status_code == 200, r.text
    assert calls == [NOW, PATCH], calls
    assert r.json()["subscriptions_cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_l49", "result": "already_cancelled"}]


def test_a_put_back_refused_as_locked_says_the_scheduled_change_is_still_there(make_org, login, monkeypatch,
                                                                                  caplog):
    """Amendment 5 · a put-back Paddle refuses with `subscription_locked_pending_changes` meets a scheduled change on
    the subscription, so the log says so; "the subscription may renew" would send a person chasing a renewal that is
    not coming. L51 (H1) · and only that, at error level: the PATCH may have returned 200 and the change may be a
    scheduled resume, so "the removal did not apply" is a cause the code cannot know."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", CANCEL): [_http_error(400, LOCKED),
                                                    _http_error(500, {"error": {"code": "internal"}}),
                                                    _http_error(400, LOCKED)],
                                 ("PATCH", SUB): {"data": _subscription("sub_l49", action=None)}})
    with caplog.at_level(logging.WARNING, logger="foxy.billing_processor"):
        r = _delete(login, org)
    assert r.status_code == 502, r.text
    assert calls == [NOW, PATCH, NOW, PUT_BACK], calls
    said = [rec.getMessage() for rec in caplog.records if rec.name == "foxy.billing_processor"]
    assert not any("may renew" in m for m in said), said
    locked = [rec for rec in caplog.records if rec.name == "foxy.billing_processor"
              and "a scheduled change is on the subscription; check it in Paddle" in rec.getMessage()]
    assert len(locked) == 1 and locked[0].levelno == logging.ERROR, said
    assert not any("did not apply" in m for m in said), said
