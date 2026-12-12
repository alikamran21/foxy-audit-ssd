"""L28 · #613 · 0094's refusal counts a table's plain rows and its rows with both forms in ONE statement.

The two counts came from two SELECTs, so a row written between them could be counted in neither or both. One
`SELECT count(*) FILTER (...), count(*) FILTER (...)` per table reads one snapshot. READ, not run (the integration file
test_0094_contract_migration.py runs the upgrade): the upgrade's own source is parsed for its count statements.

    python -m pytest backend/tests/test_l28_0094_one_snapshot.py -q
"""
from __future__ import annotations

import ast
import pathlib

SRC = (pathlib.Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0094_contract_plain_columns.py"
       ).read_text(encoding="utf-8")


def _upgrade_sql() -> list[str]:
    fn = next(n for n in ast.walk(ast.parse(SRC)) if isinstance(n, ast.FunctionDef) and n.name == "upgrade")
    return [ast.unparse(n.args[0]) for n in ast.walk(fn) if isinstance(n, ast.Call)
            and getattr(n.func, "attr", "") == "text" and n.args and "count(" in ast.unparse(n.args[0])]


def test_one_count_statement_per_table_with_both_filters():
    sql = _upgrade_sql()
    assert len(sql) == 1, sql
    assert sql[0].count("count(*) FILTER") == 2, sql


def test_an_empty_ciphertext_is_not_an_encrypted_one():
    """Behaviour: test_0094_contract_migration.py's `test_an_empty_ciphertext_is_counted_as_a_plain_row_not_both`."""
    fn = next(n for n in ast.walk(ast.parse(SRC)) if isinstance(n, ast.FunctionDef) and n.name == "upgrade")
    assert "IS NOT NULL AND {cipher} <> ''" in ast.unparse(fn), "an empty ciphertext counts as encrypted again"
