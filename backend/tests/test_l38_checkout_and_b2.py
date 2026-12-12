"""L38 · #631 · "can a plan be bought" is one backend rule, and B2's plans line needs a person who can buy.

- `billing_state.checkout_open()` meant "a processor key is set": with a Paddle or Stripe key and no price for any tier,
  B2 ended "You can choose a plan now instead." while every column of the plan page said "Not on sale here yet". It is
  now true only when a processor is configured AND a tier is on sale through it (`billing_state.sellable`, the test
  `GET /v1/billing/plans` lists tiers by), so the listing's `checkout_open` is true exactly when its `plans` has one.
- B2's plans line reached members, who cannot buy (`upgrade-session` is `require_role(BUYER_ROLE)`). It is said only to a
  person who can buy: the dashboard's 402, `/v1/billing/access` and the demo press's 200 pass who is asking, and a
  caller who is no person (an SDK key, the ingest's 402) is told no plans line.

No database: settings are set on the real settings object, and the routes are called with stand-ins.
"""
from types import SimpleNamespace

import pytest

from app import auth
from app import billing_state as bs
from app.config import get_settings
from app.routers import billing as billing_router

#: through the app, not imported here: test_ci_hermetic_installs reads fastapi as reached through backend/app/
HTTPException = auth.HTTPException

PLANS_LINE = "You can choose a plan now instead."
_KEYS = ("paddle_api_key", "paddle_price_pro", "paddle_price_max", "stripe_secret_key", "stripe_price_pro",
         "stripe_price_max", "stripe_price_companion", "stripe_price_guardian",
         # L49 · the yearly prices and the sandbox allowlist
         "paddle_price_pro_yearly", "paddle_price_max_yearly", "paddle_sandbox_orgs")


@pytest.fixture
def deployment(monkeypatch):
    """Every processor setting empty, then the ones a test names. L49: Paddle in `live`, which ignores the sandbox
    allowlist (`PADDLE_SANDBOX_ORGS`, test_l49_paddle_rules.py): this file is about the switch, not the list."""
    s = get_settings()

    def set_(**values):
        for k in _KEYS:
            monkeypatch.setattr(s, k, "", raising=False)
        monkeypatch.setattr(s, "paddle_env", "live")
        for k, v in values.items():
            monkeypatch.setattr(s, k, v, raising=False)
    return set_


def _org(status="pending"):
    return SimpleNamespace(id="00000000-0000-0000-0000-000000000038", name="Acme", contact_email=None,
                           plan_tier="free", evaluation_offer_id=None, approval_status=status)


ADMIN = SimpleNamespace(role="admin", org_id=_org().id, email="owner@acme.test")
MEMBER = SimpleNamespace(role="member", org_id=_org().id, email="member@acme.test")


# ── the switch ───────────────────────────────────────────────────────────────
@pytest.mark.parametrize("keys", [
    {"stripe_secret_key": "sk_test_x"},
    {"paddle_api_key": "pdl_test_x"},
    # a Stripe price on a Paddle deployment is not on sale: Paddle is the processor upgrade-session uses
    {"paddle_api_key": "pdl_test_x", "stripe_secret_key": "sk_test_x", "stripe_price_pro": "price_test_pro"},
], ids=["stripe-key-no-price", "paddle-key-no-price", "paddle-key-stripe-price"])
def test_a_key_with_no_tier_on_sale_is_not_open(deployment, keys):
    deployment(**keys)
    assert bs.checkout_open() is False


@pytest.mark.parametrize("keys", [
    {"stripe_secret_key": "sk_test_x", "stripe_price_max": "price_test_max"},
    {"paddle_api_key": "pdl_test_x", "paddle_price_pro": "pri_test_pro"},
], ids=["stripe", "paddle"])
def test_a_key_and_a_tier_on_sale_is_open(deployment, keys):
    deployment(**keys)
    assert bs.checkout_open() is True


def test_a_price_with_no_key_is_not_open(deployment):
    deployment(stripe_price_pro="price_test_pro", paddle_price_max="pri_test_max")
    assert bs.checkout_open() is False


@pytest.mark.parametrize("keys", [
    {"stripe_secret_key": "sk_test_x"},
    {"stripe_secret_key": "sk_test_x", "stripe_price_pro": "price_test_pro"},
    {"paddle_api_key": "pdl_test_x", "paddle_price_max": "pri_test_max"},
    {},
], ids=["key-no-price", "stripe-pro", "paddle-max", "nothing"])
def test_the_plans_listing_is_open_exactly_when_it_lists_a_plan(deployment, keys):
    deployment(**keys)
    d = billing_router.billing_plans(org=SimpleNamespace(plan_tier="free"))
    assert d["checkout_open"] is bool(d["plans"]), d
    assert d["checkout_open"] is bs.checkout_open()


def test_the_listing_reads_billing_states_rule_not_a_copy(deployment, monkeypatch):
    """L38 rework 1 · R5: the router kept `_PLANS` and `_sellable` as aliases bound at import, so a patch of the rule
    split the listing from `checkout_open`. It reads `billing_state` directly."""
    deployment()
    monkeypatch.setattr(bs, "sellable", lambda tier, org=None, interval="month": tier == "max")   # L49 signature
    d = billing_router.billing_plans(org=SimpleNamespace(plan_tier="free"))
    assert [p["tier"] for p in d["plans"]] == ["max"] and d["checkout_open"] is True, d
    assert not hasattr(billing_router, "_sellable") and not hasattr(billing_router, "_PLANS")


# ── B2 for a person ──────────────────────────────────────────────────────────
OPEN = {"stripe_secret_key": "sk_test_x", "stripe_price_pro": "price_test_pro"}


def test_b2_offers_the_plans_to_a_person_who_can_buy(deployment):
    deployment(**OPEN)
    msg = bs.pending_lock(_org(), buyer=bs.can_buy(ADMIN)).message
    assert msg == bs._DEMO_REQUESTED_MESSAGE + " " + PLANS_LINE, msg


def test_b2_ends_at_once_we_open_your_demo_for_a_member(deployment):
    deployment(**OPEN)
    msg = bs.pending_lock(_org(), buyer=bs.can_buy(MEMBER)).message
    assert msg == bs._DEMO_REQUESTED_MESSAGE and msg.endswith("once we open your demo."), msg


def test_b2_says_no_plans_line_to_a_caller_who_is_no_person(deployment):
    """An SDK key, and the ingest's own 402 (`capture_block`): nobody there can press a buy button."""
    deployment(**OPEN)
    assert bs.pending_lock(_org()).message == bs._DEMO_REQUESTED_MESSAGE
    assert bs.capture_block(_org(), now=None).message == bs._DEMO_REQUESTED_MESSAGE


def test_b2_has_no_plans_line_for_anyone_while_nothing_is_on_sale(deployment):
    deployment(stripe_secret_key="sk_test_x")
    assert bs.pending_lock(_org(), buyer=True).message == bs._DEMO_REQUESTED_MESSAGE


def test_the_buyer_is_the_role_upgrade_session_accepts():
    assert bs.BUYER_ROLE == "admin" and bs.can_buy(ADMIN) and not bs.can_buy(MEMBER) and not bs.can_buy(None)
    route = next(r for r in billing_router.router.routes if getattr(r, "path", "") == "/v1/billing/upgrade-session")
    gate = next(d.call for d in route.dependant.dependencies if d.call.__qualname__.startswith("require_role"))
    assert gate(ADMIN) is ADMIN
    with pytest.raises(HTTPException):
        gate(MEMBER)


# ── the three places that say B2 pass the person ─────────────────────────────
def _request(user=None):
    return SimpleNamespace(scope={"path": "/v1/logs"}, method="GET", state=SimpleNamespace(session_user=user))


@pytest.mark.parametrize("user, line", [(ADMIN, True), (MEMBER, False)], ids=["admin", "member"])
def test_the_dashboards_402_says_b2_for_the_person_asking(deployment, user, line):
    deployment(**OPEN)
    with pytest.raises(HTTPException) as e:
        auth._enforce_dashboard_gates(_request(), _org(), user)
    assert e.value.status_code == 402
    assert e.value.detail["message"].endswith(PLANS_LINE) is line, e.value.detail


@pytest.mark.parametrize("user, line", [(ADMIN, True), (MEMBER, False), (None, False)],
                         ids=["admin", "member", "sdk-key"])
def test_billing_access_says_b2_for_the_person_asking(deployment, monkeypatch, user, line):
    deployment(**OPEN)
    monkeypatch.setattr(billing_router, "head_of", lambda db, oid: (None, 0))
    org = _org()
    for k in ("card_on_file", "card_brand", "card_last4", "card_added_at", "subscription_status", "trial_ends_at",
              "monthly_log_quota", "past_due_since", "stripe_customer_id", "card_required_override"):
        setattr(org, k, None)
    d = billing_router.billing_access(request=_request(user), org=org, db=None)
    assert d["locked"] is True and d["message"].endswith(PLANS_LINE) is line, d["message"]


class _Result:
    def __init__(self, org):
        self._org = org

    def scalar_one(self):
        return self._org


class _Session:
    def __init__(self, org):
        self.org = org

    def execute(self, _stmt):
        return _Result(self.org)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.mark.parametrize("user, line", [(ADMIN, True), (MEMBER, False)], ids=["admin", "member"])
@pytest.mark.parametrize("status", [None, "pending"], ids=["first-press", "second-press"])
def test_the_demo_press_answers_b2_for_the_person_who_pressed(deployment, monkeypatch, user, line, status):
    deployment(**OPEN)
    monkeypatch.setattr(billing_router, "SessionLocal", lambda: _Session(None))
    monkeypatch.setattr(billing_router, "upsert_lead", lambda *a, **k: None)
    route = billing_router.demo_request_create.__wrapped__
    body = route(request=None, background=None, user=user, db=_Session(_org(status)))
    assert body["message"].endswith(PLANS_LINE) is line, body
