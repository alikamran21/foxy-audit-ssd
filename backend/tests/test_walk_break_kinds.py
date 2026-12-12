"""#586 · the break kinds a clearing pass may clear are exactly the kinds the staff chain's walk reports.

`usage._clear_mended_break` clears a marker only for a kind `admin_chain.walk_admin_chain` can return as `broken`
(code review: a `short:` marker is not one, so a walk cannot judge it). `_WALK_BREAKS` is that list, written by hand;
this reads both from the source, so a kind added to the walk and not to the list fails here, not by a marker that is
never cleared. No database, and nothing imported.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _function(rel: str, name: str) -> ast.FunctionDef:
    tree = ast.parse((APP / rel).read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def _walk_kinds() -> set[str]:
    """The first element of every (kind, seq, detail) tuple the walk hands `ChainWalk` as its break."""
    kinds = set()
    for call in ast.walk(_function("admin_chain.py", "walk_admin_chain")):
        if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "ChainWalk" and call.args:
            first = call.args[0]
            if isinstance(first, ast.Tuple) and isinstance(first.elts[0], ast.Constant):
                kinds.add(first.elts[0].value)
    return kinds


def _listed() -> set[str]:
    tree = ast.parse((APP / "usage.py").read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, "id", None) == "_WALK_BREAKS" for t in n.targets))
    return {e.value for e in node.value.elts}


def test_the_clearing_pass_knows_every_kind_the_walk_reports():
    kinds = _walk_kinds()
    assert kinds >= {"missing", "out_of_order", "modified"}, f"the scan no longer sees the walk's kinds: {kinds}"
    assert _listed() == kinds, f"usage._WALK_BREAKS {sorted(_listed())} is not the walk's {sorted(kinds)}"
