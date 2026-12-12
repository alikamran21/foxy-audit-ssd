"""#454 · no code path calls an AI judge inside a database transaction that is still open, held from the source.

The grading path reads, then calls a third party for seconds or a timeout, then writes. At a119db6a the read
transaction stayed open across the call: the worker's connection sat `idle in transaction` (iris-b9 S3). Now:

  * `worker._grade_one` ends its read transaction (`db.rollback()` / `db.commit()`) after the last read
    (`_policy_config`, `_org_history`, `_judge_inputs`) and before `_judge_verdict`, and hands the judge what it
    read (`inputs=`);
  * `worker._judge_verdict` touches `db` only to read its inputs itself when it is not given them (its direct
    callers in the tests), never between provider calls;
  * the provider modules import nothing that reaches the database.

AST only: nothing is imported, so this runs without a database. The behaviour is pinned by
`tests/integration/test_worker_judge_boundary.py`, which watches `pg_stat_activity` during the call.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"
READERS = {"_policy_config", "_org_history", "_judge_inputs"}
ENDS = {"rollback", "commit"}
PROVIDERS = ("gemini.py", "openai_judge.py", "qwen_judge.py")
DB_MODULES = {"db", "models", "sqlalchemy"}


def _function(path: Path, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    (fn,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name]
    return fn


def _calls(fn) -> list[tuple[int, str, ast.Call]]:
    out = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            out.append((node.lineno, name, node))
    return sorted(out, key=lambda c: c[0])


def test_grade_one_ends_its_read_transaction_before_the_judge_call():
    calls = _calls(_function(APP / "worker.py", "_grade_one"))
    judges = [c for c in calls if c[1] == "_judge_verdict"]
    assert len(judges) == 1, judges
    judge_line, _, judge_call = judges[0]
    reads = [line for line, name, _ in calls if name in READERS and line < judge_line]
    assert reads, "the census found none of the judge's reads before its call"
    ends = [line for line, name, node in calls
            if name in ENDS and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "db" and max(reads) < line < judge_line]
    assert ends, (f"_grade_one calls _judge_verdict (line {judge_line}) with the read transaction of line "
                  f"{max(reads)} still open: end it with db.rollback() or db.commit() in between")
    assert any(k.arg == "inputs" for k in judge_call.keywords), "_grade_one does not hand the judge what it read"


def test_judge_verdict_reads_the_database_only_when_not_handed_its_inputs():
    fn = _function(APP / "worker.py", "_judge_verdict")
    uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == "db" and isinstance(n.ctx, ast.Load)]
    fallback = [c for _, name, c in _calls(fn) if name == "_judge_inputs"]
    assert len(fallback) == 1 and len(uses) == 1 and uses[0] in fallback[0].args, (
        "_judge_verdict touches the database outside its `inputs is None` fallback: "
        f"{[ast.unparse(u) for u in uses]} at lines {[u.lineno for u in uses]}")


def test_the_providers_import_nothing_that_reaches_the_database():
    for name in PROVIDERS:
        tree = ast.parse((APP / name).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported |= {(node.module or "").split(".")[0]} | {a.name for a in node.names}
            elif isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
        assert not imported & DB_MODULES and "SessionLocal" not in imported and "Session" not in imported, (
            f"{name} imports {sorted(imported & (DB_MODULES | {'SessionLocal', 'Session'}))}")
