"""L28 rework 1 (MAIN's gate) · every count `/v1/stats` runs is one it answers with.

`known_graded` and `known_clean` were two per-org counts run on every stats poll whose results nothing read (the
clean rate reads `verdict_mix` since L28). READ, not run: `logs.stats`'s own source is parsed, and every name it binds
must be read again inside it. And the schema's word for `verdict_mix` matches what `stats` sends.

    python -m pytest backend/tests/test_l28_stats_no_dead_counts.py -q
"""
from __future__ import annotations

import ast
import pathlib

SRC = (pathlib.Path(__file__).resolve().parents[1] / "app" / "routers" / "logs.py").read_text(encoding="utf-8")


def test_every_name_stats_binds_is_read():
    fn = next(n for n in ast.walk(ast.parse(SRC)) if isinstance(n, ast.FunctionDef) and n.name == "stats")
    bound, read = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name):
            (bound if isinstance(n.ctx, ast.Store) else read).add(n.id)
    assert not bound - read, f"stats computes and never uses: {sorted(bound - read)}"


def test_the_schemas_verdict_mix_comment_says_what_the_server_sends():
    """L28 rework 1 (MAIN's gate): the comment said "Empty for a workspace with no rows", but `stats` starts from
    `dict.fromkeys(VERDICT_CATEGORIES, 0)`, so every answer carries all eight keys, zero where none (an empty
    workspace's answer is held in test_l28_badge_order.py)."""
    schemas = (pathlib.Path(__file__).resolve().parents[1] / "app" / "schemas.py").read_text(encoding="utf-8")
    above = schemas[:schemas.index("    verdict_mix: dict[str, int]")].rsplit("\n\n", 1)[-1]
    comment = " ".join(line.strip().lstrip("#").strip() for line in above.splitlines()[-4:]
                       if line.strip().startswith("#"))
    assert "Empty for a workspace" not in comment, comment
    assert "all eight keys" in comment and "zero where none" in comment, comment
    assert "dict.fromkeys(VERDICT_CATEGORIES, 0)" in SRC, "stats no longer starts every category at zero"
