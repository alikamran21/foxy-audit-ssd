"""The plan page and the pricing page quote one price (pre-paddle P1; L49 adds the yearly one).

`billing.LIST_PRICES_USD` is what `GET /v1/billing/plans` hands the dashboard's
plan page; pricing.html's price cards are the published promise. Two copies of a
price are how a customer is shown $49 in the app and $59 on the site, so this
holds them equal, tier by tier and interval by interval, in both directions. Read
from source, not imported: no database, no app start.

L49 (foxy-extras plans/paddle.md, O3): each tier carries a monthly and a yearly
price, the yearly one at two months free (12 months for the price of 10), and
pricing.html says it under each card as "or $490 a year (2 months free)".
"""

from __future__ import annotations

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _list_prices() -> dict[str, dict[str, int]]:
    tree = ast.parse((ROOT / "backend" / "app" / "routers" / "billing.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "LIST_PRICES_USD" for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("billing.py no longer defines LIST_PRICES_USD")


def _published() -> dict[str, dict[str, int]]:
    html = (ROOT / "foxy-sale-page" / "pricing.html").read_text(encoding="utf-8")
    cards = re.findall(
        r'<p class="price-name">([^<]+)</p>\s*<p class="price-amt">\$(\d+)<span>/mo</span></p>'
        r'(?:\s*<p class="price-year">or \$([\d,]+) a year \(2 months free\)</p>)?', html)
    return {name.strip().lower(): {"month": int(month), **({"year": int(year.replace(",", ""))} if year else {})}
            for name, month, year in cards}


def test_the_plan_page_quotes_the_pricing_pages_prices():
    published = _published()
    assert {"pro", "max"} <= set(published), f"pricing.html's price cards moved: {published}"
    listed = _list_prices()
    assert set(listed) == {"pro", "max"}, listed
    for tier, prices in listed.items():
        assert isinstance(prices, dict) and set(prices) == {"month", "year"}, (
            f"{tier}: LIST_PRICES_USD must carry both intervals: {prices}")
        assert published[tier] == prices, (
            f"{tier}: the plan page says {prices} and pricing.html says {published[tier]}")


def test_a_year_is_two_months_free():
    """O3 · the owner's discount, as MAIN picked it: 12 months for the price of 10."""
    for tier, prices in _list_prices().items():
        assert isinstance(prices, dict) and prices.get("year") == prices.get("month", 0) * 10, f"{tier}: {prices}"
