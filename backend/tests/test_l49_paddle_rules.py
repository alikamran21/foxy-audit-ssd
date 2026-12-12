"""L49 · the parts of the Paddle lane a database adds nothing to (foxy-extras `plans/paddle.md` section 3, Amendment 2).

- A: `pending_lock`'s plans line ("You can choose a plan now instead.") reads `checkout_open` for THIS workspace, so
  in sandbox a workspace off `PADDLE_SANDBOX_ORGS` is never told it can choose a plan it cannot buy.
- C: `.env.example` carries the recipe for changing a price beside the settings it is about.

No database and no network: settings are set by name on the real settings object, and the workspace is a stand-in.
"""
from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import billing_state as bs
from app.config import get_settings

REPO = Path(__file__).resolve().parents[2]
PLANS_LINE = "You can choose a plan now instead."
LISTED = "00000000-0000-0000-0000-0000000000a1"
OTHER = "00000000-0000-0000-0000-0000000000b2"


def _requested(org_id: str) -> SimpleNamespace:
    """A free workspace with no grant whose admin pressed Book a demo: the one state whose sentence offers the plans."""
    return SimpleNamespace(id=org_id, name="Acme", contact_email=None, plan_tier="free",
                           evaluation_offer_id=None, approval_status="pending")


@pytest.fixture
def deployment(monkeypatch):
    """Paddle with a key and both monthly prices; Stripe off. `env` and `orgs` as given."""
    def _set(env: str, *orgs: str):
        s = get_settings()
        for name, value in {"paddle_api_key": "pdl_sdbx_l49", "paddle_price_pro": "pri_l49_pro",
                            "paddle_price_max": "pri_l49_max", "paddle_env": env,
                            "paddle_sandbox_orgs": ",".join(orgs), "stripe_secret_key": ""}.items():
            monkeypatch.setitem(vars(s), name, value)
    return _set


def test_a_listed_buyer_in_sandbox_is_offered_the_plans(deployment):
    deployment("sandbox", LISTED)
    msg = bs.pending_lock(_requested(LISTED), buyer=True).message
    assert msg.endswith(" " + PLANS_LINE), msg


def test_a_buyer_off_the_list_in_sandbox_is_not_offered_the_plans(deployment):
    deployment("sandbox", LISTED)
    msg = bs.pending_lock(_requested(OTHER), buyer=True).message
    assert PLANS_LINE not in msg, msg
    assert msg == bs._DEMO_REQUESTED_MESSAGE, msg


def test_in_live_every_buyer_is_offered_the_plans(deployment):
    deployment("live", LISTED)
    msg = bs.pending_lock(_requested(OTHER), buyer=True).message
    assert msg.endswith(" " + PLANS_LINE), msg


def test_the_dashboard_lock_and_describe_read_the_same_rule(deployment):
    """`auth.py`'s 402 and `/v1/billing/access` reach `pending_lock` through these two."""
    deployment("sandbox", LISTED)
    other, listed = _requested(OTHER), _requested(LISTED)
    assert PLANS_LINE not in bs.dashboard_lock(other, buyer=True).message
    assert PLANS_LINE not in bs.describe(other, buyer=True).message
    assert bs.dashboard_lock(listed, buyer=True).message.endswith(PLANS_LINE)


def test_the_env_example_says_how_to_change_a_price():
    text = (REPO / "deploy" / ".env.example").read_text(encoding="utf-8")
    for name in ("PADDLE_SANDBOX_ORGS", "PADDLE_PRICE_PRO_YEARLY", "PADDLE_PRICE_MAX_YEARLY"):
        assert re.search(rf"^{name}=$", text, re.M), f"{name} is not documented, empty, in .env.example"
    block = text[text.index("PADDLE_API_KEY="):text.index("PADDLE_SIGNATURE_TOLERANCE_SECONDS=")]
    assert re.search(r"first.*sold", block, re.I | re.S), "the price-change recipe (first id sold) is not there"
    assert re.search(r"old id", block, re.I), "the recipe does not say to keep the old id"
