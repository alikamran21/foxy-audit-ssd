"""#420 · the grading worker scopes its writes through `auth._scope_org`, never a bare GUC. Hermetic: `ast` only.

A bare `set_config('app.current_org', …)` on the worker's superuser connection sets the GUC and keeps the power to
bypass every policy, so RLS never applies: that was the write-back and the review filing until #420. `_scope_org`
also runs `SET LOCAL ROLE foxy_app`, which is what makes the policy bind. These pin that no SQL in `worker.py` sets
the org GUC by hand, and that both grading transactions scope through the API's helper BEFORE they write.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

WORKER = Path(__file__).resolve().parents[1] / "app" / "worker.py"


def _tree() -> ast.Module:
    return ast.parse(WORKER.read_text(encoding="utf-8"))


def _function(name: str) -> ast.FunctionDef:
    return next(n for n in ast.walk(_tree()) if isinstance(n, ast.FunctionDef) and n.name == name)


def _name(func) -> str | None:
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None


def _scope_calls(node) -> list[ast.Call]:
    return [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == "_scope_org" and isinstance(n.func.value, ast.Name) and n.func.value.id == "auth"]


def test_no_sql_in_the_worker_sets_the_org_guc_by_hand():
    """Every `text(...)` statement in worker.py, read for a bare `set_config` of `app.current_org`."""
    bare = []
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Call) and _name(node.func) == "text":
            for arg in node.args:
                if (isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                        and "set_config" in arg.value and "app.current_org" in arg.value):
                    bare.append(f"worker.py:{node.lineno}")
    assert not bare, f"a bare org GUC, which leaves the superuser's bypass in place: {bare}"


@pytest.mark.parametrize("name", ["_grade_one", "_queue_and_announce_human_review"])
def test_each_grading_transaction_scopes_through_the_apis_helper(name):
    calls = _scope_calls(_function(name))
    assert len(calls) == 1, f"{name} calls auth._scope_org {len(calls)} time(s)"


def test_the_write_back_is_scoped_before_it_writes():
    fn = _function("_grade_one")
    (scope,) = _scope_calls(fn)
    writes = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Call) and n.args
              and isinstance(n.args[0], ast.Name) and n.args[0].id == "_MARK_GRADED_SQL"]
    assert writes and all(scope.lineno < line for line in writes), (scope.lineno, writes)
