"""#565 · two sentences about the dormant payment gate that the code had moved past.

`billing_access`'s docstring listed six reasons the route reports and left out three that `billing_state.describe`
returns (an evaluation's two ends and the approval queue). The comment on `require_card_on_file` said turning it on
locks every current customer out, which the grandfather cutoff (`card_gate_grandfather_before`, two settings below)
made false. No database: the source is read.
"""
import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]

#: Every `reason` `/v1/billing/access` can carry: `describe`'s dashboard locks, the past-due warning, and the capture
#: block it renames (no ingest count reaches it, so the monthly quota's code never does).
REASONS = ("none", "card_required", "subscription_incomplete", "subscription_past_due", "subscription_cancelled",
           "trial_expired", "evaluation_expired", "evaluation_credits_exhausted", "account_pending")


def test_billing_access_names_every_reason_it_reports():
    tree = ast.parse((BACKEND / "app" / "routers" / "billing.py").read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "billing_access")
    doc = ast.get_docstring(fn)
    missing = [r for r in REASONS if f"`{r}`" not in doc]
    assert not missing, missing


def test_the_card_gate_comment_does_not_say_it_locks_every_customer_out():
    src = (BACKEND / "app" / "config.py").read_text(encoding="utf-8")
    block = src[:src.index("    require_card_on_file: bool")].rsplit("trial_days: int", 1)[1]
    assert "locks every current customer out" not in block, block
    assert "card_gate_grandfather_before" in block, "the comment says what keeps existing workspaces open"
