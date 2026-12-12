"""L27 · #614 · no demo test writes the repository's VERSION file.

`test_offline_gate.py`'s banner test drove "the repo is ahead of the SDK" by writing "99.0.0" into the real VERSION and
writing the old text back in a `finally`. `write_text` on Windows turns the file's LF into CRLF, so every run there
left VERSION changed (a dirty tree, and `APP_VERSION` read from a file the test had rewritten); a run killed in between
left it at 99.0.0. It now points the demo at a VERSION of its own instead. READ, not grepped: each demo test is parsed,
and any write whose target is the repo's VERSION (built from `_REPO`, the tests' name for the repo root) is flagged;
a planted one proves the reading, and a test's own VERSION in `tmp_path` is not flagged.
"""
from __future__ import annotations

import ast
import pathlib

_DEMO = pathlib.Path(__file__).resolve().parent
_WRITES = {"write_text", "write_bytes"}


def _version_writes(src: str) -> list[int]:
    tree = ast.parse(src)
    names = {t.id: n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
             for t in n.targets if isinstance(t, ast.Name)}

    def names_version(e) -> bool:
        if isinstance(e, ast.Name) and e.id in names:
            e = names[e.id]
        text = ast.unparse(e)
        return "VERSION" in text and "_REPO" in text      # the repo's (the tests' name for its root), not a tmp one

    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        if isinstance(n.func, ast.Attribute) and n.func.attr in _WRITES and names_version(n.func.value):
            out.append(n.lineno)
        elif isinstance(n.func, ast.Name) and n.func.id == "open" and n.args and names_version(n.args[0]):
            mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
            if isinstance(mode, ast.Constant) and any(c in str(mode.value) for c in "wax+"):
                out.append(n.lineno)
    return out


def test_no_demo_test_writes_the_repos_version():
    found = {p.name: _version_writes(p.read_text(encoding="utf-8")) for p in sorted(_DEMO.glob("test_*.py"))
             if p.name != pathlib.Path(__file__).name}
    found = {k: v for k, v in found.items() if v}
    assert found == {}, "these demo tests write the repo's VERSION: %s" % found


def test_the_reading_catches_a_planted_write():
    planted = ('fake = _REPO / "VERSION"\nfake.write_text("99.0.0\\n")\n'
               'open(_REPO / "VERSION", "w")\nopen(_REPO / "VERSION")\n(tmp_path / "VERSION").write_text("x")\n')
    assert _version_writes(planted) == [2, 3]
