"""L36 · after L35 (#630): the date once in the server, and the requested pair's plans line only when it is true.

- W1 (B3): the sign-up's locked `message` names no date; welcome.html's own `#sub` line says it, so the page says it
  once.
- W3 (B2): "You can choose a plan now instead." is said only while checkout is open (`billing_state.checkout_open`,
  the switch `GET /v1/billing/plans` reports as `checkout_open`); with no processor there is no plan to choose.
- C1: one constant, `DEMOS_RESTART`, composes B1 and B2, so the month is written once in the backend.
- F1: `POST /v1/billing/demo-request`'s 200 carries `message`, the sentence `pending_lock` gives from then on (B2), so
  the plan page can draw the heading pair at once, even when its re-read of `/v1/billing/access` fails.

No database: the route is called with a stand-in session; strings a customer reads are taken from the module (B1, B2)
or from the router's string literals with docstrings left out (B3), so a comment can neither satisfy nor fail a check.
"""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import billing_state as bs
from app.routers import billing as billing_router

BACKEND = Path(__file__).resolve().parents[1]
ROUTER = BACKEND / "app" / "routers" / "billing.py"

B3 = "Check your email to set your password. Then sign in and choose a plan, or request a demo."
PLANS_LINE = "You can choose a plan now instead."


def _strings(path: Path) -> list[str]:
    """Every string literal the module can hand out: docstrings and bare string statements left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bare = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in bare]


def _org(status: str | None) -> SimpleNamespace:
    """A free workspace with no grant: `pending` once somebody asked for a demo, None before."""
    return SimpleNamespace(id="00000000-0000-0000-0000-000000000036", name="Acme", contact_email=None,
                           plan_tier="free", evaluation_offer_id=None, approval_status=status)


@pytest.fixture
def checkout(monkeypatch):
    """Set the processor switch both ways: Paddle off, and a Stripe key with a price on sale, or neither. L38 (#631):
    a key alone no longer opens checkout (test_l38_checkout_and_b2.py), so "open" carries a price."""
    def set_open(is_open: bool):
        monkeypatch.setattr(bs.paddle, "configured", lambda: False)
        monkeypatch.setattr(bs, "get_settings", lambda: SimpleNamespace(stripe_secret_key="sk_x" if is_open else "",
                                                                       stripe_price_pro="price_x" if is_open else ""))
    return set_open


# ── W1 ──────────────────────────────────────────────────────────────────────
def test_w1_the_signups_locked_message_names_no_date():
    signup = [s for s in _strings(ROUTER) if s.startswith("Check your email to set your password. Then sign in")]
    assert signup == [B3], signup
    assert not [s for s in _strings(ROUTER) if "2027" in s], "the router still writes a date of its own"


# ── W3 ──────────────────────────────────────────────────────────────────────
def test_w3_with_checkout_open_the_requested_pair_offers_the_plans(checkout):
    checkout(True)
    assert bs.checkout_open() is True
    msg = bs.pending_lock(_org("pending"), buyer=True).message   # L38: said to a person who can buy
    assert msg.endswith(" " + PLANS_LINE), msg
    assert msg.count(PLANS_LINE) == 1, msg


def test_w3_with_checkout_closed_the_requested_pair_says_only_its_first_two_sentences(checkout):
    checkout(False)
    assert bs.checkout_open() is False
    msg = bs.pending_lock(_org("pending"), buyer=True).message
    assert PLANS_LINE not in msg and "choose a plan" not in msg.lower(), msg
    assert msg == bs._DEMO_REQUESTED_MESSAGE, msg
    assert msg.split(". ", 1)[0] == "Your demo request is with our team", "the heading changed"


def test_w3_paddle_alone_opens_checkout(monkeypatch):
    """Paddle with a price on sale, and no Stripe key (L38: a key alone opens nothing)."""
    monkeypatch.setattr(bs.paddle, "configured", lambda: True)
    monkeypatch.setattr(bs.paddle, "price_for", lambda tier, interval="month": "pri_x" if tier == "pro" else "")
    monkeypatch.setattr(bs.paddle, "is_live", lambda: True)   # L49: live ignores the sandbox allowlist
    monkeypatch.setattr(bs, "get_settings", lambda: SimpleNamespace(stripe_secret_key=""))
    assert bs.checkout_open() is True


def test_w3_the_plans_listing_reads_the_same_switch():
    """`GET /v1/billing/plans` reports `checkout_open` from `billing_state.checkout_open`, so the page's columns and the
    requested pair cannot disagree about whether checkout is open."""
    src = ROUTER.read_text(encoding="utf-8")
    assert '"checkout_open": billing_state.checkout_open(org)' in src   # L49: for the workspace asking
    assert "paddle.configured() or bool(s.stripe_secret_key)" not in src


def test_w3_the_choose_a_plan_pair_is_unchanged_either_way(checkout):
    for is_open in (True, False):
        checkout(is_open)
        assert bs.pending_lock(_org(None)).message == bs._CHOOSE_A_PLAN_MESSAGE


# ── C1 ──────────────────────────────────────────────────────────────────────
def test_c1_one_constant_composes_b1_and_b2(checkout):
    assert bs.DEMOS_RESTART == "March 2027"
    checkout(True)
    for msg in (bs.pending_lock(_org(None)).message, bs.pending_lock(_org("pending")).message):
        assert msg.count(bs.DEMOS_RESTART) == 1 and msg.count("2027") == 1, msg


def test_c1_the_month_is_written_once_in_the_module():
    """The constant is the one copy; B1 and B2 name it rather than repeating it."""
    literal = [s for s in _strings(BACKEND / "app" / "billing_state.py") if "2027" in s]
    assert literal == ["March 2027"], literal


# ── F1 ──────────────────────────────────────────────────────────────────────
class _Result:
    def __init__(self, org):
        self._org = org

    def scalar_one(self):
        return self._org


class _Session:
    """Just enough of a Session for the route: the locking SELECT answers the stand-in org."""
    def __init__(self, org):
        self.org, self.commits = org, 0

    def execute(self, _stmt):
        return _Result(self.org)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        pass


def _press(monkeypatch, org):
    monkeypatch.setattr(billing_router, "SessionLocal", lambda: _Session(None))
    monkeypatch.setattr(billing_router, "upsert_lead", lambda *a, **k: None)
    route = billing_router.demo_request_create.__wrapped__        # past the rate limiter
    return route(request=None, background=None, user=SimpleNamespace(org_id=org.id, email="m@acme.test"),
                 db=_Session(org))


@pytest.mark.parametrize("is_open", [True, False], ids=["checkout-open", "checkout-closed"])
def test_f1_the_200_carries_the_sentence_the_lock_gives_from_now_on(monkeypatch, checkout, is_open):
    checkout(is_open)
    org = _org(None)
    body = _press(monkeypatch, org)
    assert org.approval_status == "pending"
    assert body == {"demo_requested": True, "created": True, "message": bs.pending_lock(org).message}, body
    assert body["message"].startswith("Your demo request is with our team."), body


def test_f1_a_second_press_answers_the_same_sentence(monkeypatch, checkout):
    checkout(False)
    org = _org("pending")
    body = _press(monkeypatch, org)
    assert body == {"demo_requested": True, "created": False, "message": bs.pending_lock(org).message}, body
