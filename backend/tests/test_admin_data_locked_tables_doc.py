"""Round 2 of L2 (#499): admin_data.py's module docstring names every table `_HARD_LOCKED` locks.

The docstring is where a reader learns which tables the data browser can never mutate, and why each. #499 added
`invoices` to the set while the docstring still said four tables; this holds the two together. Read with `ast`, not
imported, so this hermetic test reaches no third-party module (test_ci_hermetic_installs.py counts what tests reach).
"""

from __future__ import annotations

import ast
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "app" / "routers" / "admin_data.py"


def _module():
    return ast.parse(SOURCE.read_text(encoding="utf-8"))


def _hard_locked(tree) -> set[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "_HARD_LOCKED" for t in node.targets):
            (arg,) = node.value.args                       # frozenset({...})
            return {elt.value for elt in arg.elts}
    raise AssertionError("_HARD_LOCKED is no longer a module-level assignment")


def test_the_docstring_names_and_counts_every_hard_locked_table():
    tree = _module()
    doc = ast.get_docstring(tree) or ""
    locked = _hard_locked(tree)
    assert "invoices" in locked, locked
    missing = sorted(t for t in locked if f"  - {t} " not in doc)
    assert not missing, f"the docstring does not explain {missing}"
    words = {4: "Four", 5: "Five", 6: "Six", 7: "Seven"}
    assert f"{words[len(locked)]} tables are permanently locked" in doc
