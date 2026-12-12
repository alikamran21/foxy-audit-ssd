"""Rework 4 A4-R9 · the paused-reason vocabulary lives below the routers, and the worker imports no router.

The worker writes a `worker_heartbeat.paused_reason` from one of three stable prefixes, and the staff health API
names the kind from the same table (`paused_kind`). Rework 3 kept both in `routers/health.py`, so the grading worker
imported a router (FastAPI's included) to spell three words. They live in `app/paused_reasons.py` now; the worker
and `routers/admin_health.py` import them from there.

Hermetic: the sources are read with `ast`; nothing is imported.
"""
from __future__ import annotations

import ast
import pathlib

APP = pathlib.Path(__file__).resolve().parents[1] / "app"


def _tree(rel: str) -> ast.Module:
    return ast.parse((APP / rel).read_text(encoding="utf-8"))


def _imports(rel: str) -> list[tuple[str, set]]:
    """(module as written, names) for every `from ... import ...` in the file; level dots kept."""
    return [("." * n.level + (n.module or ""), {a.name for a in n.names})
            for n in ast.walk(_tree(rel)) if isinstance(n, ast.ImportFrom)]


def _defines(rel: str) -> set:
    tree = _tree(rel)
    names = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    names |= {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    return names


def test_the_vocabulary_is_defined_below_the_routers():
    assert {"PAUSED_REASON_PREFIXES", "paused_kind"} <= _defines("paused_reasons.py")
    assert not {"PAUSED_REASON_PREFIXES", "paused_kind"} & _defines("routers/health.py"), "a second copy in a router"


def test_the_worker_imports_no_router():
    routers = [m for m, names in _imports("worker.py") if "routers" in m or "routers" in names]
    assert routers == [], routers
    assert any(m == ".paused_reasons" and "PAUSED_REASON_PREFIXES" in names for m, names in _imports("worker.py"))


def test_the_staff_health_api_reads_the_kind_from_the_same_table():
    assert any(m == "..paused_reasons" and "paused_kind" in names for m, names in _imports("routers/admin_health.py"))
