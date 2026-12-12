"""#592 · `org_notifications.looks_like_email` is "the one rule" for an address, and `routers/billing.py` wrote it out
three more times by hand (sign-up, the checkout session, the Paddle checkout). The copies matched it exactly, so the
swap changes no answer; this keeps a fourth copy from drifting away from the rule."""
from __future__ import annotations

import ast
from pathlib import Path

BILLING = Path(__file__).resolve().parents[1] / "app" / "routers" / "billing.py"


def _is_at_test(node: ast.AST) -> bool:
    """`"@" in x` or `"@" not in x`: the rule's first half, spelled out."""
    return (isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant) and node.left.value == "@"
            and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops))


def test_billing_reads_the_one_email_rule():
    tree = ast.parse(BILLING.read_text(encoding="utf-8"))
    spelled = [n.lineno for n in ast.walk(tree) if _is_at_test(n)]
    assert spelled == [], f"billing.py spells the address rule out again at lines {spelled}"
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and getattr(n.func, "attr", getattr(n.func, "id", None)) == "looks_like_email"]
    # L52 · A · #660 · the Paddle anonymous checkout went (`_paddle_checkout_session`), and with it its call: sign-up
    # and the Stripe checkout remain.
    assert len(calls) >= 2, f"sign-up and the Stripe checkout read looks_like_email: {len(calls)} calls"
