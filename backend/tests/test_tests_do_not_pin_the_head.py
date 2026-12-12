"""#584 · a test that pins the migration head, or counts the revision files, fails at the next migration.

`test_terms_acceptance.py` asserted `_head() == "0092"` and 91 files, so the Database lane's first migration would have
failed a terms test that has nothing to do with it. `test_stated_migration_head.py` is the one place the head is held
(against the docs that state it); a test about one revision checks that revision. No database: the sources are read.
"""
import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def _pins(tree: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        sides = [node.left, *node.comparators]
        calls = [s for s in sides if isinstance(s, ast.Call)]
        consts = [s for s in sides if isinstance(s, ast.Constant)]
        for call in calls:
            name = getattr(call.func, "id", getattr(call.func, "attr", ""))
            if name == "_head" and any(isinstance(c.value, str) for c in consts):
                found.append(f"line {node.lineno}: the head pinned to a revision")
            if name == "len" and "glob" in ast.unparse(call) and any(isinstance(c.value, int) for c in consts):
                found.append(f"line {node.lineno}: the revision files counted")
    return found


def test_no_test_pins_the_head_or_counts_the_revisions():
    offenders = {}
    for path in TESTS.rglob("test_*.py"):
        if path.name == "test_stated_migration_head.py":
            continue
        pins = _pins(ast.parse(path.read_text(encoding="utf-8")))
        if pins:
            offenders[path.relative_to(TESTS).as_posix()] = pins
    assert not offenders, offenders


def test_the_terms_test_names_no_lane_database():
    src = (TESTS / "integration" / "test_terms_acceptance.py").read_text(encoding="utf-8")
    assert "foxy_pytest_" not in src, "the conftest sets DATABASE_URL; a lane's database name is not a default"


def test_billing_access_assigns_nothing_it_never_reads():
    tree = ast.parse((TESTS.parent / "app" / "routers" / "billing.py").read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "billing_access")
    stored = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    loaded = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    assert not stored - loaded, stored - loaded
