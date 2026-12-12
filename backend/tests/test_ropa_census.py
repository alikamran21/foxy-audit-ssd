"""#584 · the record of processing names every table with an org_id, and quotes the registry's census figure.

docs/compliance/record-of-processing.md states how many org_id tables the workspace purge reaches ("N org_id tables =
P purged + K kept" in A4, "P of the N org_id-keyed tables by census" in §7). At d757519d it said 25 and 21 while the
registry held 27 and 23: #549's `terms_acceptances` and S1's `handoff_refusals` had landed with no word in the
record. Here the figures are derived the way `usage.purge_deleted_workspaces` derives them, and every census table
must be named in the record, so the next table with an org_id fails until the record has its row.

Hermetic: it imports the model registry and reads two files; no database. `WORKSPACE_PURGE_KEEPS` is read from
usage.py with `ast`, because importing usage pulls in modules this job does not install.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from app import models  # noqa: F401 (the census reads the registry, so populate it)
from app.db import Base

BACKEND = Path(__file__).resolve().parents[1]
ROPA = BACKEND.parent / "docs" / "compliance" / "record-of-processing.md"

#: Census tables the record does not name yet, each with why. The test fails once one is named, so its entry goes.
#: Empty since L13 (#585): `handoff_refusals` (S1, 0090) has its row, B10.
NOT_YET_NAMED: dict[str, str] = {}


def _census() -> set[str]:
    return {t.name for t in Base.metadata.sorted_tables if "org_id" in t.columns}


def _kept() -> set[str]:
    tree = ast.parse((BACKEND / "app" / "usage.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["WORKSPACE_PURGE_KEEPS"]:
            return set(ast.literal_eval(node.value))
    raise AssertionError("usage.py no longer assigns WORKSPACE_PURGE_KEEPS")


def test_the_census_figures_are_the_registrys():
    text = ROPA.read_text(encoding="utf-8")
    census, kept = _census(), _kept()
    assert kept <= census, sorted(kept - census)
    totals = {tuple(map(int, t)) for t in re.findall(r"(\d+) org_id tables = (\d+) purged \+ (\d+) kept", text)}
    shares = {tuple(map(int, s)) for s in re.findall(r"(\d+) of the (\d+) org_id-keyed tables by census", text)}
    assert totals and shares, "the record no longer states the census figure where this test reads it"
    want = (len(census), len(census - kept), len(kept))
    assert totals == {want}, f"the record says {sorted(totals)} (tables = purged + kept); the registry has {want}"
    assert shares == {(want[1], want[0])}, (
        f"the record says {sorted(shares)} (purged of tables); the registry has {(want[1], want[0])}")


def test_every_org_id_table_is_named_in_the_record():
    """Named in §4, the inventory of processing, not merely somewhere in the file: a §5 finding or a §7 control
    that mentions a table is not its row. A name in §4 is still not proof of a whole row; the review is."""
    text = ROPA.read_text(encoding="utf-8")
    inventory = re.search(r"^## 4 · .*?^## 5 · ", text, re.S | re.M)
    assert inventory, "the record's section 4 (categories of processing) is not where this test reads it"
    assert set(NOT_YET_NAMED) <= _census(), sorted(set(NOT_YET_NAMED) - _census())
    missing = sorted(t for t in _census() if f"`{t}`" not in inventory.group(0))
    assert missing == sorted(NOT_YET_NAMED), (
        f"census tables section 4 does not name: {missing}; named while still listed here: "
        f"{sorted(set(NOT_YET_NAMED) - set(missing))}")
