"""#396 · deleting a workspace cancels its subscription at the processor, behind
a second confirmation, and every member is told afterwards.

Owner decision 2026-09-21 (a): cancel AT DELETE, with a SECOND confirmation
before anything is cancelled, and an email to every member of the workspace
afterwards — subscription cancelled, 30-day reversal window, a restored
workspace comes back unsubscribed.

The processor is a planted double at its own transport (`paddle._request`,
the `stripe` module), so what is asserted is the method, the path and the body
each processor receives — and how many times. The emails are asserted from
the worker's sweep, because the route must send nothing itself: its process
never drains this module's queues (see user_notifications.py, a4).
"""

from __future__ import annotations

import io
import urllib.error
import uuid

import pytest
from sqlalchemy import select

from app import billing_processor, paddle
from app import user_notifications as un
from app.db import SessionLocal
from app.models import AccountAction, Notification, Organization, User


def _http_error(code: int, payload: dict | None = None) -> urllib.error.HTTPError:
    """What `paddle._request` raises on a non-2xx: urllib's HTTPError with the
    response body readable, exactly as the live client would see it."""
    body = io.BytesIO((__import__("json").dumps(payload) if payload else "").encode())
    return urllib.error.HTTPError("https://sandbox-api.paddle.com/x", code, "err", {}, body)


def _plant_paddle(monkeypatch, *, fail: Exception | None = None) -> list:
    """The double: records every call to Paddle; raises `fail` if given
    (a list of exceptions is raised in order, then answers succeed)."""
    calls: list = []
    fails = list(fail) if isinstance(fail, list) else ([fail] if fail else [])

    def _request(method, path, body=None):
        calls.append((method, path, body))
        if fails:
            raise fails.pop(0)
        return {"data": {"id": path.split("/")[2], "status": "canceled"}}

    monkeypatch.setattr(paddle, "_request", _request)
    monkeypatch.setattr(paddle, "configured", lambda: True)
    return calls


def _give_subscription(org_id, *, paddle_id=None, stripe_id=None, status="active") -> None:
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(org_id))
        org.paddle_subscription_id = paddle_id
        org.stripe_subscription_id = stripe_id
        org.subscription_status = status
        org.plan_tier = "pro"
        db.commit()


def _org(org_id) -> Organization:
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(org_id))
        db.expunge(org)
        return org


def _actions(org_id) -> list[AccountAction]:
    with SessionLocal() as db:
        rows = db.execute(select(AccountAction).where(
            AccountAction.org_id == uuid.UUID(org_id)).order_by(AccountAction.created_at)
        ).scalars().all()
        for r in rows:
            db.expunge(r)
        return rows


def _markers(org_id) -> list[Notification]:
    with SessionLocal() as db:
        rows = db.execute(select(Notification).where(
            Notification.org_id == uuid.UUID(org_id),
            Notification.kind == un.WORKSPACE_DELETED_KIND)).scalars().all()
        for r in rows:
            db.expunge(r)
        return rows


# ── the second confirmation ─────────────────────────────────────────────────

def test_a_subscribed_workspace_needs_the_second_confirmation(make_org, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    calls = _plant_paddle(monkeypatch)
    admin = login(org["admin_email"], org["admin_password"])

    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"]})
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "subscription_cancel_confirm_required"
    assert detail["processors"] == ["paddle"]
    assert "cancels it now" in detail["message"]
    assert "comes back without it" in detail["message"]
    # nothing was cancelled and nothing was deleted
    assert calls == []
    assert _org(org["org_id"]).deleted_at is None
    assert _org(org["org_id"]).subscription_status == "active"
    assert admin.get("/v1/auth/me").status_code == 200, "the admin is still signed in"


def test_with_the_second_confirmation_the_cancel_happens_exactly_once(make_org, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    calls = _plant_paddle(monkeypatch)
    admin = login(org["admin_email"], org["admin_password"])

    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "workspace_deleted"
    assert body["subscriptions_cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_01abc", "result": "cancelled"}]
    assert body["purge_after_days"] == 30

    # THE CALL: once, the org's own subscription id, immediate
    assert calls == [("POST", "/subscriptions/sub_01abc/cancel",
                      {"effective_from": "immediately"})]

    stored = _org(org["org_id"])
    assert stored.deleted_at is not None
    assert stored.subscription_status == "cancelled"
    assert stored.paddle_subscription_id == "sub_01abc", "the id is the record of what was cancelled"
    actions = {a.action: a for a in _actions(org["org_id"])}
    assert actions["billing.subscription_cancel"].target == "sub_01abc"
    assert actions["billing.subscription_cancel"].detail == {
        "processor": "paddle", "reason": "workspace_delete", "result": "cancelled"}
    assert actions["account.delete"].actor_email == org["admin_email"]
    assert actions["account.delete"].detail["subscriptions_cancelled"] == body["subscriptions_cancelled"]
    marker, = _markers(org["org_id"])
    assert marker.user_id is None and marker.target_type == un.EMAIL_PENDING
    assert marker.title == "Workspace deleted"
    assert f"Deleted by {org['admin_email']}" in marker.body
    assert "Paddle subscription was cancelled" in marker.body
    assert "comes back unsubscribed" in marker.body


def test_a_free_workspace_needs_no_second_confirmation_and_calls_nobody(make_org, login, monkeypatch):
    org = make_org(access="demo")
    calls = _plant_paddle(monkeypatch)
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"]})
    assert r.status_code == 200, r.text
    assert r.json()["subscriptions_cancelled"] == []
    assert calls == []
    stored = _org(org["org_id"])
    assert stored.deleted_at is not None
    assert stored.subscription_status is None, "no cancellation is recorded where none happened"
    assert "billing.subscription_cancel" not in {a.action for a in _actions(org["org_id"])}
    marker, = _markers(org["org_id"])
    assert "no subscription to cancel" in marker.body


def test_an_already_cancelled_subscription_is_not_cancelled_again(make_org, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc", status="cancelled")
    calls = _plant_paddle(monkeypatch)
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"]})
    assert r.status_code == 200, r.text
    assert calls == []


# ── a failed cancel leaves the deletion NOT done, and says so ───────────────

def test_a_failed_cancel_leaves_the_workspace_exactly_as_it_was(make_org, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    calls = _plant_paddle(monkeypatch, fail=TimeoutError("paddle unreachable"))
    admin = login(org["admin_email"], org["admin_password"])

    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "subscription_cancel_failed"
    assert detail["processor"] == "paddle"
    assert "was NOT deleted" in detail["message"]
    assert "paddle unreachable" not in r.text, "the processor's error text never reaches a client"
    assert len(calls) == 1, "one attempt, no retry loop"

    stored = _org(org["org_id"])
    assert stored.deleted_at is None
    assert stored.subscription_status == "active"
    assert _actions(org["org_id"]) == [] or all(
        a.action not in ("account.delete", "billing.subscription_cancel")
        for a in _actions(org["org_id"]))
    assert _markers(org["org_id"]) == []
    assert admin.get("/v1/auth/me").status_code == 200, "the admin is still signed in"
    # and a later, successful attempt still works from the same session
    calls.clear()
    monkeypatch.setattr(paddle, "_request",
                        lambda method, path, body=None: (calls.append((method, path, body)), {})[1])
    assert admin.post("/v1/account/delete",
                      json={"confirm_name": org["name"], "confirm_cancel": True}).status_code == 200
    assert len(calls) == 1


def test_a_missing_paddle_key_is_a_failed_cancel_not_a_silent_delete(make_org, login, monkeypatch):
    """An id with no key to act on it: the route must not say "cancelled"."""
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    monkeypatch.setattr(paddle, "configured", lambda: False)
    monkeypatch.setattr(paddle, "_request",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not be called")))
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502
    assert _org(org["org_id"]).deleted_at is None


# ── a subscription the processor says is already gone counts as cancelled ──
# (review of bf32ebe, finding 1: a missed webhook or a cancel made in Paddle's
# own dashboard left the org `active` here, both processors refuse to cancel
# twice, and every delete became a 502 forever)

@pytest.mark.parametrize("answer", [
    _http_error(404, {"error": {"code": "not_found"}}),
    _http_error(400, {"error": {"code": "subscription_is_canceled_action_invalid"}}),
], ids=["404 not found", "400 already canceled"])
def test_a_subscription_paddle_says_is_gone_counts_as_cancelled(make_org, login, monkeypatch, answer):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_gone")
    calls = _plant_paddle(monkeypatch, fail=answer)
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert r.json()["subscriptions_cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_gone", "result": "already_cancelled"}]
    assert len(calls) == 1
    stored = _org(org["org_id"])
    assert stored.deleted_at is not None and stored.subscription_status == "cancelled"
    actions = {a.action: a for a in _actions(org["org_id"])}
    assert actions["billing.subscription_cancel"].detail["result"] == "already_cancelled"
    marker, = _markers(org["org_id"])
    assert "Paddle reported the subscription already cancelled" in marker.body


@pytest.mark.parametrize("answer", [
    _http_error(500, {"error": {"code": "internal"}}),
    _http_error(400, {"error": {"code": "bad_request"}}),
    _http_error(401, {"error": {"code": "authentication_malformed"}}),
    _http_error(400, None),
], ids=["500", "400 other code", "401", "400 no body"])
def test_every_other_paddle_refusal_is_still_a_failed_cancel(make_org, login, monkeypatch, answer):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    _plant_paddle(monkeypatch, fail=answer)
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502, r.text
    assert _org(org["org_id"]).deleted_at is None


def test_a_subscription_stripe_says_is_gone_counts_as_cancelled(make_org, login, monkeypatch):
    import sys
    import types

    class InvalidRequestError(Exception):
        def __init__(self, message, code=None):
            super().__init__(message)
            self.code = code
            self.user_message = message

    def _cancel(sid):
        raise InvalidRequestError("No such subscription: 'sub_gone'", code="resource_missing")

    org = make_org()
    _give_subscription(org["org_id"], stripe_id="sub_gone")
    monkeypatch.setitem(sys.modules, "stripe", types.SimpleNamespace(
        api_key=None, Subscription=types.SimpleNamespace(cancel=_cancel)))
    monkeypatch.setattr(billing_processor, "get_settings",
                        lambda: types.SimpleNamespace(stripe_secret_key="sk_test_planted"))
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert r.json()["subscriptions_cancelled"][0]["result"] == "already_cancelled"


# ── two processors: the first cancel is kept when the second fails ──────────
# (finding 6: the rollback used to discard the successful cancel's audit row and
# the 502 said "nothing changed")

def test_a_second_processor_failing_keeps_the_first_cancel_on_record(make_org, login, monkeypatch):
    import sys
    import types

    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_pad", stripe_id="sub_str")
    # paddle succeeds the first time, then reports "already canceled" on the retry
    calls: list = []

    def _request(method, path, body=None):
        calls.append((method, path, body))
        if len(calls) > 1:
            raise _http_error(400, {"error": {"code": "subscription_is_canceled_action_invalid"}})
        return {"data": {}}

    monkeypatch.setattr(paddle, "_request", _request)
    monkeypatch.setattr(paddle, "configured", lambda: True)
    stripe_calls: list = []
    stripe_fail = {"on": True}

    def _stripe_cancel(sid):
        stripe_calls.append(sid)
        if stripe_fail["on"]:
            raise ConnectionError("stripe unreachable")

    monkeypatch.setitem(sys.modules, "stripe", types.SimpleNamespace(
        api_key=None, Subscription=types.SimpleNamespace(cancel=_stripe_cancel)))
    monkeypatch.setattr(billing_processor, "get_settings",
                        lambda: types.SimpleNamespace(stripe_secret_key="sk_test_planted"))
    admin = login(org["admin_email"], org["admin_password"])

    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502, r.text
    detail = r.json()["detail"]
    assert detail["processor"] == "stripe"
    assert detail["cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_pad", "result": "cancelled"}]
    assert "The Paddle subscription was cancelled, but the subscription could not be cancelled at Stripe" in detail["message"]
    assert "nothing changed" not in detail["message"]
    assert "Nothing else changed" in detail["message"]
    # the first cancel is on record; the workspace is not deleted
    rows = [a for a in _actions(org["org_id"]) if a.action == "billing.subscription_cancel"]
    assert [(a.target, a.detail["result"]) for a in rows] == [("sub_pad", "cancelled")]
    stored = _org(org["org_id"])
    assert stored.deleted_at is None and stored.subscription_status == "active"
    assert _markers(org["org_id"]) == []

    # the retry: Paddle says already cancelled (counts), Stripe now works
    stripe_fail["on"] = False
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert r.json()["subscriptions_cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_pad", "result": "already_cancelled"},
        {"processor": "stripe", "subscription_id": "sub_str", "result": "cancelled"}]
    assert stripe_calls == ["sub_str", "sub_str"]
    rows = [a for a in _actions(org["org_id"]) if a.action == "billing.subscription_cancel"]
    assert [(a.target, a.detail["result"]) for a in rows] == [
        ("sub_pad", "cancelled"), ("sub_pad", "already_cancelled"), ("sub_str", "cancelled")]
    assert _org(org["org_id"]).deleted_at is not None


# ── a long admin address cannot fail the commit after the cancel (finding 8) ─

def test_a_long_admin_address_does_not_fail_the_delete_after_the_cancel(make_org, login, monkeypatch):
    org = make_org()
    long_email = "a" * 60 + "@" + ".".join(["b" * 60] * 3) + ".dev"
    assert len(long_email) > 200
    with SessionLocal() as db:
        admin_row = db.execute(select(User).where(
            User.org_id == uuid.UUID(org["org_id"]), User.email == org["admin_email"])).scalar_one()
        admin_row.email = long_email
        db.commit()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    calls = _plant_paddle(monkeypatch)
    admin = login(long_email, org["admin_password"])
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert len(calls) == 1
    marker, = _markers(org["org_id"])
    assert marker.title == "Workspace deleted" and long_email in marker.body


# ── the Stripe twin ─────────────────────────────────────────────────────────

def test_the_stripe_twin_cancels_through_the_stripe_client(make_org, login, monkeypatch):
    import sys
    import types

    org = make_org()
    _give_subscription(org["org_id"], stripe_id="sub_stripe_9")
    cancelled: list = []
    fake_stripe = types.SimpleNamespace(
        api_key=None,
        Subscription=types.SimpleNamespace(cancel=lambda sid: cancelled.append(sid)))
    monkeypatch.setitem(sys.modules, "stripe", fake_stripe)
    real = billing_processor.get_settings()
    monkeypatch.setattr(billing_processor, "get_settings",
                        lambda: types.SimpleNamespace(stripe_secret_key="sk_test_planted"))
    admin = login(org["admin_email"], org["admin_password"])

    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"]})
    assert r.status_code == 409 and r.json()["detail"]["processors"] == ["stripe"]
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert cancelled == ["sub_stripe_9"]
    assert r.json()["subscriptions_cancelled"][0]["result"] == "cancelled"
    assert fake_stripe.api_key == "sk_test_planted"
    assert _org(org["org_id"]).subscription_status == "cancelled"
    assert real is not None


# ── every member is emailed, afterwards, from the worker ────────────────────

def _delete_with_members(make_org, add_user, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_01abc")
    _plant_paddle(monkeypatch)
    add_user(org["org_id"], "one@test.dev", "memberpass123", role="member")
    add_user(org["org_id"], "two@test.dev", "memberpass123", role="viewer")
    add_user(org["org_id"], "gone@test.dev", "memberpass123", role="member")
    with SessionLocal() as db:
        gone = db.execute(select(User).where(User.email == "gone@test.dev",
                                             User.org_id == uuid.UUID(org["org_id"]))).scalar_one()
        gone.disabled = True
        db.commit()
    admin = login(org["admin_email"], org["admin_password"])

    def _explode(**kw):
        raise AssertionError("send_email was called inside the delete request path")

    monkeypatch.setattr(un.email_mod, "send_email", _explode)
    r = admin.post("/v1/account/delete",
                   json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert r.json()["members_to_notify"] == 3
    return org


def test_every_member_is_emailed_once_by_the_sweep(make_org, add_user, login, monkeypatch):
    org = _delete_with_members(make_org, add_user, login, monkeypatch)
    sent: list = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])

    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 3
    assert sorted(m["to"] for m in sent) == sorted([org["admin_email"], "one@test.dev", "two@test.dev"])
    assert all(m["to"] != "gone@test.dev" for m in sent), "a disabled account is not a member"

    msg = sent[0]
    text = msg["text"]
    assert msg["subject"] == f"Your Foxy Audit workspace {org['name']} was deleted"
    assert org["name"] in text
    assert f"deleted by {org['admin_email']}" in text
    assert "Paddle subscription was cancelled" in text
    assert "no further charges" in text
    assert "kept for 30 days" in text
    assert "comes back WITHOUT a subscription" in text
    assert "support@foxyaudit.tech" in text
    assert "cannot be recovered" in text

    # once: a second sweep sends nothing, and the marker is finished
    sent.clear()
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 0
    assert sent == []
    org_wide = [m for m in _markers(org["org_id"]) if m.user_id is None]
    assert [m.target_type for m in org_wide] == [un.EMAIL_SENT]
    assert len([m for m in _markers(org["org_id"]) if m.user_id is not None]) == 3


def test_a_member_whose_email_failed_is_retried_and_nobody_else_is(make_org, add_user, login, monkeypatch):
    org = _delete_with_members(make_org, add_user, login, monkeypatch)
    sent: list = []
    monkeypatch.setattr(un.email_mod, "send_email",
                        lambda **kw: (sent.append(kw), kw["to"] != "two@test.dev")[1])
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 2
    org_wide = [m for m in _markers(org["org_id"]) if m.user_id is None]
    assert [m.target_type for m in org_wide] == [un.EMAIL_PENDING], "not finished: one member is owed an email"

    sent.clear()
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 1
    assert [m["to"] for m in sent] == ["two@test.dev"]
    org_wide = [m for m in _markers(org["org_id"]) if m.user_id is None]
    assert [m.target_type for m in org_wide] == [un.EMAIL_SENT]


def test_a_free_workspace_email_says_nothing_was_cancelled(make_org, login, monkeypatch):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.post("/v1/account/delete", json={"confirm_name": org["name"]}).status_code == 200
    sent: list = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 1
    text = sent[0]["text"]
    assert "had no subscription, so nothing was cancelled" in text
    assert "comes back on the free tier" in text
    assert "Paddle" not in text


def test_a_paid_tier_with_no_processor_email_says_the_tier_comes_back(make_org, login, monkeypatch):
    """A staff-activated paid plan (or an earned Premium) has no processor id:
    nothing to cancel, and a restore brings the tier back — not "the free
    tier, as it was" (review of bf32ebe, finding 7)."""
    org = make_org()
    with SessionLocal() as db:
        row = db.get(Organization, uuid.UUID(org["org_id"]))
        row.plan_tier = "pro"
        db.commit()
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"]})
    assert r.status_code == 200, r.text
    assert r.json()["subscriptions_cancelled"] == []
    sent: list = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 1
    text = sent[0]["text"]
    assert "pro plan was not billed through a payment processor" in text
    assert "comes back on the pro plan, as it was" in text
    assert "free tier" not in text and "cancelled" not in text.split("no subscription")[0]


def test_an_already_cancelled_answer_is_said_in_the_email(make_org, login, monkeypatch):
    org = make_org()
    _give_subscription(org["org_id"], paddle_id="sub_gone")
    _plant_paddle(monkeypatch, fail=_http_error(404, {"error": {"code": "not_found"}}))
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.post("/v1/account/delete",
                      json={"confirm_name": org["name"], "confirm_cancel": True}).status_code == 200
    sent: list = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_workspace_deleted_notices(db) == 1
    text = sent[0]["text"]
    assert "Paddle reported the subscription already cancelled, so no further charges are made" in text
    assert "comes back WITHOUT a subscription" in text


def test_the_sweep_runs_on_the_short_tick():
    """The loop drains it beside the device alerts, not on the hourly sweep —
    a member should not wait an hour to hear their workspace is gone."""
    import inspect
    loop = inspect.getsource(un.user_notifications_loop)
    assert "send_workspace_deleted_notices(db)" in loop
    assert loop.index("send_workspace_deleted_notices(db)") < loop.index("run_once(db)")


def test_the_sweeps_probe_has_its_partial_index():
    """Review of bf32ebe, finding 3: the 5-second probe over `notifications`
    must not be a seq scan of every tenant's rows. Migration 0079's partial
    index is checked in the live catalog, predicate included — measured:
    over 20,000 rows the planner chose `Index Scan using
    ix_notifications_email_pending` with it and `Seq Scan` without."""
    from sqlalchemy import text as sa_text
    from app.db import engine
    with engine.begin() as conn:
        indexdef = conn.execute(sa_text(
            "SELECT indexdef FROM pg_indexes WHERE tablename = 'notifications' "
            "AND indexname = 'ix_notifications_email_pending'")).scalar()
    assert indexdef, "0079 did not run: the sweep's partial index is missing"
    assert "email_pending" in indexdef and "user_id IS NULL" in indexdef
    assert "(kind, created_at)" in indexdef
