"""#455 · a line citation in prose drifts the first time the cited file changes, and nothing reads it.

`claims.yaml` cited `models.py:540` for a line that had become a comment, and nine comments in `dataset/`,
`demo/` and `e2e/` cited `worker.py` by numbers several batches old. iris-b13 replaced each with the function or
statement it meant (`worker._grade_one`, `_MARK_GRADED_SQL`, `FoxyConfig.resolve`, ...), which cannot drift. This
keeps them out: no `<file>.py:<line>` citation in those three directories' sources and notes, and none in a comment
of claims.yaml (its dated `established:` records cite the tree they were read from, and stay).

#597 · the incident-response plan cited `auth_human.py:160` and `:218` for two calls that had moved to 167 and 239,
and ten more line numbers the same way; it cites functions now, and is read here too.

Hermetic: it reads files and imports nothing.
"""
from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
_CITE = re.compile(r"\b[\w/]+\.py:\d+")
_DIRS = ("dataset", "demo", "e2e")


def _sources():
    for name in _DIRS:
        for path in sorted((ROOT / name).rglob("*")):
            if (path.suffix in (".py", ".md") and not path.name.startswith("test_")
                    and "__pycache__" not in path.parts):
                yield path


def test_the_three_directories_are_read():
    names = {p.relative_to(ROOT).as_posix() for p in _sources()}
    assert {"dataset/build_dataset.py", "dataset/README.md", "demo/agentic_demo.py", "e2e/run_e2e.py",
            "e2e/README.md"} <= names, sorted(names)


def test_no_note_in_dataset_demo_or_e2e_cites_a_python_file_by_line():
    found = [f"{p.relative_to(ROOT).as_posix()}:{n}: {m.group(0)}"
             for p in _sources()
             for n, line in enumerate(p.read_text(encoding="utf-8").split("\n"), 1)
             for m in _CITE.finditer(line)]
    assert not found, ("a line citation drifts the first time its file changes; cite the function or the "
                       "statement instead (#455):\n  " + "\n  ".join(found))


def test_the_incident_response_plan_cites_no_python_file_by_line():
    lines = (ROOT / "docs" / "compliance" / "incident-response.md").read_text(encoding="utf-8").split("\n")
    found = [f"incident-response.md:{n}: {m.group(0)}" for n, line in enumerate(lines, 1)
             for m in _CITE.finditer(line)]
    assert not found, "cite the function, not the line (#597):\n  " + "\n  ".join(found)


def test_no_comment_in_claims_yaml_cites_a_python_file_by_line():
    lines = (ROOT / "docs" / "compliance" / "claims.yaml").read_text(encoding="utf-8").split("\n")
    found = [f"claims.yaml:{n}: {m.group(0)}" for n, line in enumerate(lines, 1)
             if line.lstrip().startswith("#") for m in _CITE.finditer(line)]
    assert not found, "cite the function, not the line (#455):\n  " + "\n  ".join(found)


def test_the_rule_catches_a_citation():
    assert _CITE.search("see `worker.py:675`") and _CITE.search("backend/app/routers/logs.py:411-412")
    assert not _CITE.search("worker._grade_one") and not _CITE.search("the 3.76:1 ratio")
