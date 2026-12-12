"""#586 · a processor's payment ends the evaluation, the trial and the staff grant in ONE helper.

The Paddle purchase, the Paddle renewal and the Stripe upgrade each called `end_evaluation_audited`, `end_trial` and
`end_grant` themselves, in a row; a new purchase path that forgot one would leave a paid workspace on a trial clock or
exempt from the card gate (#564). They now call `billing_state.on_processor_payment`. And the integration tests' own
grant helper (`access_grants.grant_access`) writes the grant through `grant_by_staff` and ends it with `end_grant`, as
the app does. This census reads the source; no database.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
PATHS = ["_paddle_renewal", "_paddle_apply_purchase", "_upgrade_existing_org"]
BY_HAND = {"end_evaluation_audited", "end_trial", "end_grant"}


def _functions(path: Path) -> dict[str, ast.FunctionDef]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


def _called(fn: ast.AST) -> list[str]:
    return [getattr(n.func, "attr", None) or getattr(n.func, "id", None)
            for n in ast.walk(fn) if isinstance(n, ast.Call)]


@pytest.mark.parametrize("name", PATHS)
def test_each_processor_payment_path_ends_the_three_through_the_one_helper(name):
    called = _called(_functions(BACKEND / "app" / "routers" / "billing.py")[name])
    assert called.count("on_processor_payment") == 1, f"billing.{name} does not call on_processor_payment once"
    assert not BY_HAND & set(called), f"billing.{name} still calls {sorted(BY_HAND & set(called))} by hand"


def test_the_helper_ends_all_three():
    called = set(_called(_functions(BACKEND / "app" / "billing_state.py")["on_processor_payment"]))
    assert BY_HAND <= called, sorted(BY_HAND - called)


def test_the_test_grant_helper_writes_the_grant_as_the_app_does():
    fn = _functions(BACKEND / "tests" / "integration" / "access_grants.py")["grant_access"]
    by_hand = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Assign)
               for t in n.targets if isinstance(t, ast.Attribute) and t.attr == "staff_grant"]
    assert not by_hand, f"access_grants.grant_access sets staff_grant by hand (line {by_hand})"
    called = _called(fn)
    assert "grant_by_staff" in called and "end_grant" in called, called
