"""P1 · §E — current-plan view + billing-portal session.

The portal needs a live Stripe customer + keys, so the happy path isn't
reachable on the local stack; we assert the guards (auth, admin-only, and the
graceful 503/400 when billing isn't configured / no customer yet).
"""
from __future__ import annotations

from app.config import get_settings
from app.db import SessionLocal
from app.models import Organization


def test_plan_view_free_org(make_org, client):
    org = make_org()
    r = client.get("/v1/billing/plan", headers=org["auth"])
    assert r.status_code == 200, r.text
    d = r.json()
    assert set(d) == {"plan_tier", "subscription_status", "trial_ends_at",
                      "monthly_log_quota", "has_billing_account", "workspace_purge_days",
                      "subscription_cancel_at",   # L49 · D
                      "unapplied_payments"}       # L52 · rework 1 · R1
    assert d["has_billing_account"] is False
    assert d["unapplied_payments"] == []
    # #396 · the delete dialogs quote this, not a literal
    from app.config import get_settings
    assert d["workspace_purge_days"] == get_settings().workspaces_purge_days == 30


def test_plan_view_reflects_stripe_customer(make_org, client):
    org = make_org()
    db = SessionLocal()
    try:
        o = db.get(Organization, org["org_id"])
        o.plan_tier = "pro"
        o.stripe_customer_id = "cus_test123"
        o.subscription_status = "active"
        db.commit()
    finally:
        db.close()
    d = client.get("/v1/billing/plan", headers=org["auth"]).json()
    assert d["plan_tier"] == "pro" and d["has_billing_account"] is True
    assert d["subscription_status"] == "active"


def test_plan_requires_auth(client):
    assert client.get("/v1/billing/plan").status_code == 401


def test_portal_requires_admin(make_org, add_user, login):
    org = make_org()
    add_user(org["org_id"], "member@test.dev", "memberpass1", role="member")
    c = login("member@test.dev", "memberpass1")
    assert c.post("/v1/billing/portal").status_code == 403


def test_portal_requires_login(client):
    assert client.post("/v1/billing/portal").status_code == 401


def test_portal_graceful_without_billing(make_org, login):
    """Admin, but billing isn't configured locally (503) or there's no Stripe
    customer yet (400) — never a 500 and never a 200 with a bogus URL."""
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/portal")
    assert r.status_code in (400, 503), r.text


# ── the upgrade list must know about every processor, not just Stripe ────────
# Written by MAIN at the M3a deployment gate, not by an executor. The live
# deployment had working Paddle checkout and an upgrade page reading "No upgrade
# options available", because this endpoint decided sellability from
# `stripe_price_*` alone while `upgrade_session` had moved on to Paddle.

def _plans(client, org):
    r = client.get("/v1/billing/plans", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()["plans"]


def test_a_paddle_only_deployment_still_lists_its_plans(make_org, client, monkeypatch):
    """The regression itself: Paddle configured, Stripe not, list must not be empty.

    "Configured" is the key as well as the prices since pre-paddle-B rework 1: a
    price id with no `PADDLE_API_KEY` is a checkout that answers 503."""
    s = get_settings()
    monkeypatch.setattr(s, "stripe_price_pro", "")
    monkeypatch.setattr(s, "stripe_price_max", "")
    monkeypatch.setattr(s, "paddle_api_key", "pdl_test_key")
    monkeypatch.setattr(s, "paddle_price_pro", "pri_test_pro")
    monkeypatch.setattr(s, "paddle_price_max", "pri_test_max")
    # L49 · `live` ignores the sandbox allowlist (PADDLE_SANDBOX_ORGS, test_l49_paddle.py), as these tests need.
    monkeypatch.setattr(s, "paddle_env", "live")
    tiers = {p["tier"] for p in _plans(client, make_org())}
    assert "pro" in tiers, "a Paddle price alone must make a tier sellable"
    assert "max" in tiers


def test_a_tier_neither_processor_sells_is_still_hidden(make_org, client, monkeypatch):
    """The other direction — the guard must not simply list everything."""
    s = get_settings()
    for attr in ("stripe_price_pro", "stripe_price_max", "stripe_price_companion",
                 "stripe_price_guardian", "paddle_price_pro", "paddle_price_max"):
        monkeypatch.setattr(s, attr, "")
    assert _plans(client, make_org()) == [], "nothing configured sells nothing"


# ── sellable means "the checkout this deployment will use prices it" ─────────
# pre-paddle-B rework 1 (MAIN's gate, candidate 9). The fix above read EITHER
# processor's price, while `upgrade_session` takes Paddle whenever it has a key and
# Stripe only otherwise, and a price id with no key answers 503. Both listed a
# tier whose buy button cannot complete.

_PRICES = ("stripe_price_pro", "stripe_price_max", "stripe_price_companion",
           "stripe_price_guardian", "paddle_price_pro", "paddle_price_max")


def _deployment(monkeypatch, **values):
    s = get_settings()
    for attr in _PRICES + ("paddle_api_key", "stripe_secret_key"):
        monkeypatch.setattr(s, attr, values.get(attr, ""))
    # L49 · `live` ignores the sandbox allowlist (PADDLE_SANDBOX_ORGS, test_l49_paddle.py), as these tests need.
    monkeypatch.setattr(s, "paddle_env", "live")


def _catalog(client, org):
    r = client.get("/v1/billing/plans", headers=org["auth"])
    assert r.status_code == 200, r.text
    d = r.json()
    return d, {p["tier"]: p["sellable"] for p in d["catalog"]}


def test_on_a_paddle_deployment_only_paddles_prices_sell(make_org, client, login, monkeypatch):
    _deployment(monkeypatch, paddle_api_key="pdl_test_key", paddle_price_pro="pri_test_pro",
                stripe_secret_key="sk_test_unused", stripe_price_max="price_test_max")
    org = make_org()
    d, sellable = _catalog(client, org)
    assert {p["tier"] for p in d["plans"]} == {"pro"}, d["plans"]
    assert sellable == {"pro": True, "max": False}, (
        "a Stripe price was offered on a deployment whose checkout is Paddle")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/upgrade-session", json={"plan": "max"})
    assert r.status_code == 422, "the tier the listing now hides is the one checkout refuses"


def test_a_price_with_no_processor_key_does_not_sell(make_org, client, login, monkeypatch):
    _deployment(monkeypatch, stripe_price_pro="price_test_pro", paddle_price_max="pri_test_max")
    org = make_org()
    d, sellable = _catalog(client, org)
    assert d["plans"] == [] and d["checkout_open"] is False, d
    assert sellable == {"pro": False, "max": False}
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/upgrade-session", json={"plan": "pro"})
    assert r.status_code == 503, "what a buy button here would have met"


def test_stripe_sells_its_own_prices_when_it_is_the_processor(make_org, client, monkeypatch):
    _deployment(monkeypatch, stripe_secret_key="sk_test_x", stripe_price_pro="price_test_pro",
                paddle_price_max="pri_test_max")
    d, sellable = _catalog(client, make_org())
    assert {p["tier"] for p in d["plans"]} == {"pro"} and d["checkout_open"] is True
    assert sellable == {"pro": True, "max": False}
