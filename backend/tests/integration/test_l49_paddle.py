"""L49 · Paddle: the sandbox allowlist, yearly prices, price changes, cancel at period end and Manage billing.

foxy-extras `plans/paddle.md` section 3 and its Amendment 2 (MAIN, 2026-11-05). Every test drives a real route; Paddle
is faked at its one transport, `paddle._request`, as `test_paddle.py` and `test_workspace_delete_cancels_subscription.py`
do, so the method, the path and the body Paddle receives are what is asserted. No network.

* A · `PADDLE_SANDBOX_ORGS`: while `PADDLE_ENV` is not `live`, only a listed workspace can open a checkout; everyone
  else is answered as an unconfigured deployment is (503 "billing not configured", "payments open soon"). `live`
  ignores the list. The anonymous checkout has no workspace, so in sandbox it is 503 (and since L52 · A in live too).
* B · yearly prices: `interval` on `upgrade-session` (month by default), the catalog's `price_usd_year` and
  `sellable_year`, and `plan_from` mapping a yearly price to its tier.
* C · a price setting is a comma list: the first id is sold, every id is recognised.
* D · `POST /v1/billing/cancel` cancels a Paddle subscription at the next billing period and keeps the date
  (`organizations.subscription_cancel_at`, migration 0095) until a state event says otherwise. D2 · account delete
  clears a scheduled change before its immediate cancel.
* E · `POST /v1/billing/portal` opens Paddle's customer portal; `has_billing_account` is true for a Paddle customer.
* The 409 guard (Amendment 2, Q3): a workspace that already holds a live Paddle subscription cannot open a second.
"""

from __future__ import annotations

import io
import json
import urllib.error
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app import paddle
from app.config import get_settings
from app.db import SessionLocal
from app.models import AccountAction, Organization

from test_paddle import PRICE_MAX, PRICE_PRO, _configure, _envelope, _post, _sub, _txn_completed

PRO_YEAR = "pri_test_pro_year_l49"
MAX_YEAR = "pri_test_max_year_l49"
PRO_OLD = "pri_test_pro_retired_l49"
CANCEL_AT = "2026-12-05T10:00:00Z"
CANCEL_INSTANT = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
CHECKOUT_URL = "https://checkout.foxyaudit.tech/?_ptxn=txn_l49"
PORTAL_URL = "https://customer-portal.paddle.com/cpl_l49?action=overview&token=tok_l49"


# ── helpers ──────────────────────────────────────────────────────────────────

def _set(monkeypatch, **values) -> None:
    """Set settings by name, whether or not the field exists yet (it does not at f4540542: the tests must be red
    there by assertion, not by a setup error)."""
    s = get_settings()
    for name, value in values.items():
        monkeypatch.setitem(vars(s), name, value)


def _sandbox(monkeypatch, *orgs: str, env: str = "sandbox") -> None:
    """A configured Paddle deployment with both monthly and both yearly prices, in `env`, listing `orgs`."""
    _configure(monkeypatch)
    _set(monkeypatch, paddle_env=env, paddle_sandbox_orgs=",".join(orgs),
         paddle_price_pro_yearly=PRO_YEAR, paddle_price_max_yearly=MAX_YEAR)


def _http_error(code: int, payload: dict | None = None) -> urllib.error.HTTPError:
    body = io.BytesIO(json.dumps(payload).encode() if payload else b"")
    return urllib.error.HTTPError("https://sandbox-api.paddle.com/x", code, "err", {}, body)


LOCKED = {"error": {"type": "request_error", "code": "subscription_locked_pending_changes",
                    "detail": "Cannot update subscription, pending scheduled changes."}}


def _subscription(sub_id: str, *, action: str | None = "cancel", at: str = CANCEL_AT,
                  status: str = "active") -> dict:
    """The subscription entity as Paddle returns it from cancel, GET and the state webhooks."""
    return {"id": sub_id, "status": status, "customer_id": "ctm_l49",
            "scheduled_change": ({"action": action, "effective_at": at, "resume_at": None}
                                 if action else None)}


def _plant(monkeypatch, answers: dict | None = None) -> list:
    """The transport double. `answers` maps (method, path) to a response dict, an exception, or a list of them
    (taken in order). Unlisted calls answer a checkout, so an upgrade that reaches Paddle gets a URL."""
    calls: list = []
    queue = {k: (list(v) if isinstance(v, list) else [v]) for k, v in (answers or {}).items()}

    def _request(method, path, body=None):
        calls.append((method, path, body))
        q = queue.get((method, path))
        if q:
            answer = q.pop(0) if len(q) > 1 else q[0]
            if isinstance(answer, BaseException):
                raise answer
            return answer
        return {"data": {"id": "txn_l49", "checkout": {"url": CHECKOUT_URL}}}

    monkeypatch.setattr(paddle, "_request", _request)
    return calls


def _patch_org(org_id, **fields) -> None:
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(str(org_id)))
        for k, v in fields.items():
            setattr(org, k, v)
        db.commit()


def _org(org_id) -> Organization:
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(str(org_id)))
        db.expunge(org)
        return org


def _subscriber(make_org, *, status: str = "active", sub: str = "sub_l49", customer: str = "ctm_l49") -> dict:
    org = make_org(access="pro")
    _patch_org(org["org_id"], paddle_subscription_id=sub, paddle_customer_id=customer,
               subscription_status=status, plan_tier="pro")
    return org


def _actions(org_id, action: str) -> list[AccountAction]:
    with SessionLocal() as db:
        rows = db.execute(select(AccountAction).where(AccountAction.org_id == uuid.UUID(str(org_id)),
                                                      AccountAction.action == action)).scalars().all()
        for r in rows:
            db.expunge(r)
        return list(rows)


def _instant(value) -> datetime | None:
    """An ISO timestamp as an instant: the database session's time zone decides the offset a stored value is
    written back with (this PC's is +05:00), so answers are compared as instants, never as strings."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def _cancel_at(org_id):
    return getattr(_org(org_id), "subscription_cancel_at", "no such column")


def _upgrade(login, org, **body):
    c = login(org["admin_email"], org["admin_password"])
    return c.post("/v1/billing/upgrade-session", json={"plan": "pro", **body})


# ── A · the sandbox allowlist ────────────────────────────────────────────────

def test_a_listed_workspace_opens_a_sandbox_checkout(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    r = _upgrade(login, org)
    assert r.status_code == 200, r.text
    assert r.json()["checkout_url"] == CHECKOUT_URL
    assert [c[:2] for c in calls] == [("POST", "/transactions")]


def test_a_workspace_not_listed_is_told_billing_is_not_configured_in_sandbox(make_org, login, monkeypatch):
    listed, other = make_org(), make_org()
    _sandbox(monkeypatch, listed["org_id"])
    calls = _plant(monkeypatch)
    r = _upgrade(login, other)
    assert r.status_code == 503, r.text
    assert r.json()["detail"] == "billing not configured"
    assert calls == [], "a workspace off the list reached Paddle"


def test_a_workspace_not_listed_sees_payments_open_soon(make_org, client, monkeypatch):
    listed, other = make_org(), make_org()
    _sandbox(monkeypatch, listed["org_id"])
    d = client.get("/v1/billing/plans", headers=other["auth"]).json()
    assert d["checkout_open"] is False and d["plans"] == [], d
    assert not any(p["sellable"] for p in d["catalog"]), d["catalog"]
    mine = client.get("/v1/billing/plans", headers=listed["auth"]).json()
    assert mine["checkout_open"] is True and {p["tier"] for p in mine["plans"]} == {"pro", "max"}, mine


def test_an_empty_list_in_sandbox_sells_to_nobody(make_org, login, client, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch)
    _plant(monkeypatch)
    assert _upgrade(login, org).status_code == 503
    assert client.get("/v1/billing/plans", headers=org["auth"]).json()["checkout_open"] is False


def test_live_ignores_the_list(make_org, login, client, monkeypatch):
    listed, other = make_org(), make_org()
    _sandbox(monkeypatch, listed["org_id"], env="live")
    _plant(monkeypatch)
    assert _upgrade(login, other).status_code == 200
    assert client.get("/v1/billing/plans", headers=other["auth"]).json()["checkout_open"] is True


def test_the_list_matches_an_id_whatever_its_case_and_spacing(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, "  " + org["org_id"].upper() + " ", "not-a-workspace")
    _plant(monkeypatch)
    assert _upgrade(login, org).status_code == 200


def test_the_anonymous_checkout_is_503_in_sandbox(client, monkeypatch):
    _sandbox(monkeypatch, str(uuid.uuid4()))
    calls = _plant(monkeypatch)
    r = client.post("/v1/billing/checkout-session", json={"email": "buyer@test.dev", "plan": "pro"})
    assert r.status_code == 503, r.text
    assert r.json()["detail"] == "billing not configured"
    assert calls == []


def test_the_anonymous_checkout_is_503_in_live_and_never_calls_paddle(client, monkeypatch):
    """L52 · A · #660 · a buyer with no workspace has nowhere for a purchase to land, so live answers exactly as the
    sandbox does, and no transaction is created at Paddle."""
    _sandbox(monkeypatch, env="live")
    calls = _plant(monkeypatch)
    r = client.post("/v1/billing/checkout-session", json={"email": "buyer@test.dev", "plan": "pro"})
    assert r.status_code == 503, r.text
    assert r.json()["detail"] == "billing not configured"
    assert calls == []


def test_open_to_keeps_its_documented_rule():
    """L52 · A · `open_to` is unchanged: live sells to everyone (the anonymous `None` included; the route above no
    longer asks it), the sandbox to a listed workspace only, never to `None`."""
    s = get_settings()
    keep = (s.paddle_env, getattr(s, "paddle_sandbox_orgs", ""))
    listed = str(uuid.uuid4())
    try:
        vars(s)["paddle_env"], vars(s)["paddle_sandbox_orgs"] = "live", ""
        assert paddle.open_to(None) is True and paddle.open_to(listed) is True
        vars(s)["paddle_env"], vars(s)["paddle_sandbox_orgs"] = "sandbox", listed
        assert paddle.open_to(listed) is True
        assert paddle.open_to(str(uuid.uuid4())) is False and paddle.open_to(None) is False
    finally:
        vars(s)["paddle_env"], vars(s)["paddle_sandbox_orgs"] = keep


# ── B · yearly prices ────────────────────────────────────────────────────────

def test_a_yearly_upgrade_sends_the_yearly_price(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    r = _upgrade(login, org, interval="year")
    assert r.status_code == 200, r.text
    (_, _, body), = calls
    assert body["items"] == [{"price_id": PRO_YEAR, "quantity": 1}], body


def test_an_upgrade_with_no_interval_stays_monthly(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    assert _upgrade(login, org).status_code == 200
    (_, _, body), = calls
    assert body["items"] == [{"price_id": PRICE_PRO, "quantity": 1}], body


def test_a_yearly_upgrade_with_no_yearly_price_is_422(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    _set(monkeypatch, paddle_price_pro_yearly="")
    calls = _plant(monkeypatch)
    r = _upgrade(login, org, interval="year")
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "unknown or unconfigured plan"
    assert calls == []


def test_an_unknown_interval_is_422(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    r = _upgrade(login, org, interval="fortnight")
    assert r.status_code == 422, r.text
    assert calls == []


def test_a_yearly_upgrade_on_the_stripe_branch_is_422(make_org, login, monkeypatch):
    org = make_org()
    s = get_settings()
    monkeypatch.setattr(s, "paddle_api_key", "")
    monkeypatch.setattr(s, "stripe_secret_key", "sk_test_l49")
    monkeypatch.setattr(s, "stripe_price_pro", "price_test_pro_l49")
    import stripe
    made: list = []

    def _create(**kw):                       # never the network: at f4540542 this branch ignores `interval`
        made.append(kw)
        return type("Session", (), {"url": "https://checkout.stripe.test/l49"})()

    monkeypatch.setattr(stripe.checkout.Session, "create", staticmethod(_create))
    r = _upgrade(login, org, interval="year")
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "unknown or unconfigured plan"
    assert made == [], "a monthly Stripe checkout was opened for a yearly request"


def test_the_catalog_reports_both_prices_and_both_intervals(make_org, client, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    _set(monkeypatch, paddle_price_max_yearly="")
    d = client.get("/v1/billing/plans", headers=org["auth"]).json()
    by_tier = {p["tier"]: p for p in d["catalog"]}
    assert (by_tier["pro"]["price_usd_month"], by_tier["pro"]["price_usd_year"]) == (49, 490)
    assert (by_tier["max"]["price_usd_month"], by_tier["max"]["price_usd_year"]) == (199, 1990)
    assert (by_tier["pro"]["sellable"], by_tier["pro"]["sellable_year"]) == (True, True)
    assert (by_tier["max"]["sellable"], by_tier["max"]["sellable_year"]) == (True, False)


def test_a_tier_sold_only_yearly_opens_checkout_but_is_not_in_plans(make_org, client, monkeypatch):
    """Rework 1 · R5: `plans[]` is what a client sending no interval can buy (the desktop's `plan_choices` reads it
    and posts no interval), so a tier on sale only yearly is not in it; `checkout_open` is any tier at any interval."""
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    _set(monkeypatch, paddle_price_pro="", paddle_price_max="", paddle_price_max_yearly="")
    d = client.get("/v1/billing/plans", headers=org["auth"]).json()
    assert d["plans"] == [] and d["checkout_open"] is True, d
    pro = {p["tier"]: p for p in d["catalog"]}["pro"]
    assert (pro["sellable"], pro["sellable_year"]) == (False, True)


def test_a_yearly_purchase_puts_the_workspace_on_its_tier(client, make_org, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    r = _post(client, _envelope("transaction.completed", _txn_completed(org["org_id"], MAX_YEAR)))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "upgraded" and r.json()["plan_tier"] == "max", r.json()
    assert _org(org["org_id"]).plan_tier == "max"


# ── C · price changes: the first id is sold, every id is recognised ─────────

def test_a_price_list_sells_its_first_id(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    _set(monkeypatch, paddle_price_pro=f"{PRICE_PRO}, {PRO_OLD}")
    calls = _plant(monkeypatch)
    assert _upgrade(login, org).status_code == 200
    (_, _, body), = calls
    assert body["items"] == [{"price_id": PRICE_PRO, "quantity": 1}], body


def test_a_retired_price_still_maps_to_its_tier(client, make_org, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    _set(monkeypatch, paddle_price_pro=f"{PRICE_PRO},{PRO_OLD}")
    r = _post(client, _envelope("transaction.completed", _txn_completed(org["org_id"], PRO_OLD)))
    assert r.status_code == 200, r.text
    assert r.json().get("plan_tier") == "pro", r.json()


# ── D · cancel at the end of the period ──────────────────────────────────────

def test_cancel_asks_paddle_for_the_next_billing_period_and_returns_its_date(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", "/subscriptions/sub_l49/cancel"): {"data": _subscription("sub_l49")}})
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/cancel")
    assert r.status_code == 200, r.text
    assert calls == [("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "next_billing_period"})]
    d = r.json()
    assert d["status"] == "cancelling" and d["cancel_at_period_end"] is True
    assert _instant(d["access_until"]) == CANCEL_INSTANT, d
    assert _actions(org["org_id"], "billing.cancel"), "the cancel is not in account activity"
    assert _org(org["org_id"]).subscription_status == "active", "access ends at the period's end, not now"


def test_cancel_still_needs_step_up(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    r = c.post("/v1/billing/cancel")
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    assert calls == []


def test_a_reload_still_shows_the_scheduled_end(make_org, login, client, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, {("POST", "/subscriptions/sub_l49/cancel"): {"data": _subscription("sub_l49")}})
    assert login(org["admin_email"], org["admin_password"]).post("/v1/billing/cancel").status_code == 200
    d = client.get("/v1/billing/plan", headers=org["auth"]).json()
    assert _instant(d.get("subscription_cancel_at")) == CANCEL_INSTANT, d


def test_a_second_press_answers_with_the_stored_date_and_calls_nobody(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", "/subscriptions/sub_l49/cancel"): [
        {"data": _subscription("sub_l49")}, _http_error(400, LOCKED)]})
    c = login(org["admin_email"], org["admin_password"])
    assert c.post("/v1/billing/cancel").status_code == 200
    r = c.post("/v1/billing/cancel")
    assert r.status_code == 200, r.text
    assert _instant(r.json()["access_until"]) == CANCEL_INSTANT, r.json()
    assert len(calls) == 1, calls


def test_a_cancel_already_scheduled_at_paddle_is_read_back_not_a_502(make_org, login, monkeypatch):
    """Cancelled in Paddle's portal, and the webhook has not landed: Paddle refuses a second change, and the route
    reads the subscription to find the date it already holds."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): _http_error(400, LOCKED),
        ("GET", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49")}})
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/cancel")
    assert r.status_code == 200, r.text
    assert _instant(r.json()["access_until"]) == CANCEL_INSTANT, r.json()
    assert [c[:2] for c in calls] == [("POST", "/subscriptions/sub_l49/cancel"), ("GET", "/subscriptions/sub_l49")]
    assert _cancel_at(org["org_id"]) is not None


def test_another_pending_change_is_a_409_in_words(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): _http_error(400, LOCKED),
        ("GET", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49", action="pause")}})
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/cancel")
    assert r.status_code == 409, r.text
    assert "support@foxyaudit.tech" in r.json()["detail"], r.json()
    assert _cancel_at(org["org_id"]) is None


def test_any_other_paddle_failure_is_a_502(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, {("POST", "/subscriptions/sub_l49/cancel"): _http_error(500, {"error": {"code": "x"}})})
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/cancel")
    assert r.status_code == 502, r.text
    assert _cancel_at(org["org_id"]) is None


def test_a_state_event_with_a_scheduled_cancel_stores_its_date(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    data = {**_sub(org["org_id"], "active", sub_id="sub_l49", customer="ctm_l49"),
            "scheduled_change": {"action": "cancel", "effective_at": CANCEL_AT, "resume_at": None}}
    assert _post(client, _envelope("subscription.updated", data)).status_code == 200
    stored = _cancel_at(org["org_id"])
    assert stored == CANCEL_INSTANT, stored


@pytest.mark.parametrize("event", ["subscription.updated", "subscription.resumed", "subscription.activated"])
def test_a_state_event_without_a_scheduled_cancel_clears_it(client, make_org, monkeypatch, event):
    """The customer resumed in Paddle's portal: the next state event carries no scheduled cancel."""
    org = _subscriber(make_org)
    _patch_org(org["org_id"], subscription_cancel_at=datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
    _sandbox(monkeypatch, org["org_id"])
    data = {**_sub(org["org_id"], "active", sub_id="sub_l49", customer="ctm_l49"), "scheduled_change": None}
    assert _post(client, _envelope(event, data)).status_code == 200
    assert _cancel_at(org["org_id"]) is None


def test_a_scheduled_pause_is_not_stored_as_a_cancel(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    data = {**_sub(org["org_id"], "active", sub_id="sub_l49", customer="ctm_l49"),
            "scheduled_change": {"action": "pause", "effective_at": CANCEL_AT, "resume_at": None}}
    assert _post(client, _envelope("subscription.updated", data)).status_code == 200
    assert _cancel_at(org["org_id"]) is None


def test_a_new_purchase_clears_the_scheduled_end(client, make_org, monkeypatch):
    org = _subscriber(make_org, status="cancelled")
    _patch_org(org["org_id"], subscription_cancel_at=datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
    _sandbox(monkeypatch, org["org_id"])
    txn = _txn_completed(org["org_id"], PRICE_PRO, customer="ctm_l49", subscription="sub_l49_new")
    assert _post(client, _envelope("transaction.completed", txn)).status_code == 200
    assert _cancel_at(org["org_id"]) is None


def test_the_export_carries_the_scheduled_end(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _patch_org(org["org_id"], subscription_cancel_at=datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
    c = login(org["admin_email"], org["admin_password"])
    r = c.get("/v1/account/export")
    assert r.status_code == 200, r.text
    bundle = json.loads(r.content)
    assert _instant(bundle["organization"].get("subscription_cancel_at")) == CANCEL_INSTANT, bundle["organization"]


# ── D2 · account delete clears a scheduled change before its immediate cancel ─

def test_delete_clears_a_scheduled_cancel_then_cancels_now(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): [_http_error(400, LOCKED),
                                                     {"data": _subscription("sub_l49", action=None,
                                                                            status="canceled")}],
        ("PATCH", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49", action=None)}})
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert calls == [("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "immediately"}),
                     ("PATCH", "/subscriptions/sub_l49", {"scheduled_change": None}),
                     ("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "immediately"})]
    assert r.json()["subscriptions_cancelled"] == [
        {"processor": "paddle", "subscription_id": "sub_l49", "result": "cancelled"}]
    assert _org(org["org_id"]).deleted_at is not None


def test_delete_whose_clearing_fails_is_still_a_failed_cancel(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): _http_error(400, LOCKED),
        ("PATCH", "/subscriptions/sub_l49"): _http_error(500, {"error": {"code": "internal"}})})
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502, r.text
    assert _org(org["org_id"]).deleted_at is None


# ── E · Manage billing opens Paddle's portal ─────────────────────────────────

def test_the_portal_returns_paddles_overview_url(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("POST", "/customers/ctm_l49/portal-sessions"): {"data": {
        "id": "cpls_l49", "customer_id": "ctm_l49",
        "urls": {"general": {"overview": PORTAL_URL}, "subscriptions": []}}}})
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/portal")
    assert r.status_code == 200, r.text
    assert r.json() == {"portal_url": PORTAL_URL}
    assert calls == [("POST", "/customers/ctm_l49/portal-sessions", {"subscription_ids": ["sub_l49"]})]


def test_the_portal_for_a_workspace_that_never_paid_is_a_400_not_a_503(make_org, login, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch)
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/portal")
    assert r.status_code == 400, r.text
    assert calls == []


def test_a_portal_failure_is_a_502(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, {("POST", "/customers/ctm_l49/portal-sessions"): _http_error(500, {"error": {}})})
    r = login(org["admin_email"], org["admin_password"]).post("/v1/billing/portal")
    assert r.status_code == 502, r.text


def test_a_paddle_customer_has_a_billing_account(make_org, client, monkeypatch):
    org = _subscriber(make_org)
    d = client.get("/v1/billing/plan", headers=org["auth"]).json()
    assert d["has_billing_account"] is True, d


# ── the 409: a workspace holding a live Paddle subscription cannot open a second ─

ALREADY = ("This workspace already has a subscription. To change plan or billing period, "
           "email support@foxyaudit.tech.")


GET_SUB = ("GET", "/subscriptions/sub_l49", None)


def _paddle_says(status):
    """Paddle's answer to `GET /subscriptions/sub_l49` (R3): the subscription with this status."""
    return {("GET", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49", action=None, status=status)}}


def test_an_active_subscriber_cannot_open_a_second_subscription(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, _paddle_says("active"))
    r = _upgrade(login, org, plan="max")
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == ALREADY
    assert calls == [GET_SUB], "a second subscription reached Paddle"


def test_a_subscriber_with_a_scheduled_end_is_told_the_date(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _patch_org(org["org_id"], subscription_cancel_at=datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch, _paddle_says("active"))
    r = _upgrade(login, org, interval="year")
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail.startswith("This workspace already has a subscription") and "2026-12-05" in detail, detail
    assert "support@foxyaudit.tech" in detail


WAITING = ("This workspace's subscription is waiting on a payment or paused. Open Manage billing, "
           "or email support@foxyaudit.tech.")


@pytest.mark.parametrize("at_paddle", ["past_due", "paused"])
def test_a_past_due_or_paused_subscriber_is_sent_to_manage_billing(make_org, login, monkeypatch, at_paddle):
    """Rework 1 · R7: `paddle.map_status` stores `paused` as `past_due`, so the sentence says both."""
    org = _subscriber(make_org, status="past_due")
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, _paddle_says(at_paddle))
    r = _upgrade(login, org)
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == WAITING
    assert calls == [GET_SUB]


def test_a_cancelled_subscriber_can_buy_again(make_org, login, monkeypatch):
    org = _subscriber(make_org, status="cancelled")
    _sandbox(monkeypatch, org["org_id"])
    _plant(monkeypatch)
    assert _upgrade(login, org).status_code == 200


# ── Rework 1 (foxy-extras plans/paddle.md, "Rework 1", 9acb5af) ──────────────

# R1 · D2 must not undo a customer's cancel
def test_delete_whose_second_cancel_fails_puts_the_period_end_cancel_back(make_org, login, monkeypatch):
    """The scheduled change was cleared, then the immediate cancel failed: the subscription would renew. The
    period-end cancel is put back (best effort) and the delete still answers its 502."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): [_http_error(400, LOCKED),
                                                     _http_error(500, {"error": {"code": "internal"}}),
                                                     {"data": _subscription("sub_l49")}],
        ("PATCH", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49", action=None)}})
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 502, r.text
    assert calls == [("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "immediately"}),
                     ("PATCH", "/subscriptions/sub_l49", {"scheduled_change": None}),
                     ("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "immediately"}),
                     ("POST", "/subscriptions/sub_l49/cancel", {"effective_from": "next_billing_period"})]
    assert _org(org["org_id"]).deleted_at is None


def test_delete_whose_second_cancel_says_gone_restores_nothing(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {
        ("POST", "/subscriptions/sub_l49/cancel"): [_http_error(400, LOCKED), _http_error(404, {"error": {
            "code": "not_found"}})],
        ("PATCH", "/subscriptions/sub_l49"): {"data": _subscription("sub_l49", action=None)}})
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/account/delete", json={"confirm_name": org["name"], "confirm_cancel": True})
    assert r.status_code == 200, r.text
    assert len(calls) == 3, calls


# R2 · subscription events are ordered by occurred_at
T1, T2 = "2026-11-05T10:00:00+00:00", "2026-11-05T11:00:00+00:00"


def _at(event_type: str, data: dict, occurred: str | None) -> bytes:
    """A signed-ready envelope whose `occurred_at` is `occurred` (absent when None)."""
    env = {"event_id": f"evt_{uuid.uuid4().hex[:24]}", "event_type": event_type,
           "notification_id": f"ntf_{uuid.uuid4().hex[:24]}", "data": data}
    if occurred is not None:
        env["occurred_at"] = occurred
    return json.dumps(env).encode()


def _state(org_id, status="active", change=None) -> dict:
    return {**_sub(org_id, status, sub_id="sub_l49", customer="ctm_l49"),
            "scheduled_change": ({"action": change, "effective_at": CANCEL_AT, "resume_at": None}
                                 if change else None)}


def _stamp(org_id):
    return getattr(_org(org_id), "paddle_state_at", "no such column")


def test_a_late_older_event_does_not_bring_back_a_cancel_the_customer_undid(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    assert _post(client, _at("subscription.updated", _state(org["org_id"]), T2)).status_code == 200
    r = _post(client, _at("subscription.updated", _state(org["org_id"], change="cancel"), T1))
    assert r.status_code == 200 and r.json() == {"status": "ignored", "reason": "stale"}, r.json()
    assert _cancel_at(org["org_id"]) is None, "an older event set a cancel the customer had undone"


def test_a_late_past_due_does_not_move_the_status_back(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    assert _post(client, _at("subscription.activated", _state(org["org_id"], "active"), T2)).status_code == 200
    assert _post(client, _at("subscription.past_due", _state(org["org_id"], "past_due"), T1)).status_code == 200
    row = _org(org["org_id"])
    assert row.subscription_status == "active" and row.past_due_since is None, row.subscription_status


def test_a_newer_event_applies_and_stamps_its_time(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    assert _post(client, _at("subscription.updated", _state(org["org_id"]), T1)).status_code == 200
    assert _post(client, _at("subscription.updated", _state(org["org_id"], change="cancel"), T2)).status_code == 200
    assert _cancel_at(org["org_id"]) == CANCEL_INSTANT
    assert _stamp(org["org_id"]) == datetime.fromisoformat(T2), _stamp(org["org_id"])


def test_an_event_without_occurred_at_applies_and_stamps_nothing(client, make_org, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    assert _post(client, _at("subscription.updated", _state(org["org_id"], "past_due"), None)).status_code == 200
    assert _org(org["org_id"]).subscription_status == "past_due"
    assert _stamp(org["org_id"]) is None, _stamp(org["org_id"])


def test_subscription_created_on_the_purchase_path_stamps_its_time(client, make_org, monkeypatch):
    org = make_org()
    _sandbox(monkeypatch, org["org_id"])
    data = {**_state(org["org_id"]), "items": [{"price": {"id": PRICE_PRO}, "quantity": 1}], "origin": "api"}
    assert _post(client, _at("subscription.created", data, T1)).status_code == 200
    assert _org(org["org_id"]).plan_tier == "pro"
    assert _stamp(org["org_id"]) == datetime.fromisoformat(T1), _stamp(org["org_id"])


def test_the_stamp_is_not_in_the_export(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    c = login(org["admin_email"], org["admin_password"])
    assert "paddle_state_at" not in json.loads(c.get("/v1/account/export").content)["organization"]


# R3 · an ended Paddle subscription never blocks buying again
def test_a_subscription_paddle_says_has_ended_does_not_block_buying(make_org, login, monkeypatch):
    """Staff Set plan writes `active` and keeps the old `paddle_subscription_id`: Paddle is asked, says canceled,
    and the checkout opens."""
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, _paddle_says("canceled"))
    r = _upgrade(login, org)
    assert r.status_code == 200, r.text
    assert [c[:2] for c in calls] == [("GET", "/subscriptions/sub_l49"), ("POST", "/transactions")], calls


def test_when_paddle_cannot_be_asked_the_409_stands(make_org, login, monkeypatch):
    org = _subscriber(make_org)
    _sandbox(monkeypatch, org["org_id"])
    calls = _plant(monkeypatch, {("GET", "/subscriptions/sub_l49"): _http_error(500, {"error": {}})})
    r = _upgrade(login, org)
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == ALREADY
    assert calls == [GET_SUB], "never two subscriptions: no checkout after a failed check"
