"""The alembic head stated in prose, re-derived from ``migrations/versions/``.

⚠ WHY THIS FILE EXISTS.

``docs/SETUP.md`` told a new operator the single head was ``0070``. It was
``0081`` — the row had been ten revisions stale before the batch that noticed
it, and SETUP.md is what somebody follows on a fresh box at a cut-over, so a
wrong head there sends them to a migration that is not the tip (register #409).
Correcting the line fixes it until the next revision lands; a hand-maintained
number in prose rots again the moment it is right.

So this does what ``sdk/tests/test_stated_figures.py`` does for the SDK's
figures: it DERIVES the head from the revision files and requires every prose
statement of it to match. It EXTRACTS the claims rather than listing them, so a
claim nobody remembered to register here still has to be true.

⚠ THE RULE THIS IMPOSES ON THE PROSE.

Not every ``0054`` written next to the word "head" is a claim about today: a
plan records "Repo state at planning time: ... Alembic head 0054" on purpose,
and rewriting that to 0081 would falsify it. Until 2026-10-06 such records
lived in this repository's two plan folders, which were exempt. They now live
in the private Foxy-Audit/foxy-extras repo (the owner's rule, held by
``test_no_plans_in_repo.py``), so the rule is one line long: EVERY head claim
in every tracked ``.md`` is checked (root ``CLAUDE.md``, ``docs/*.md`` and any
``.md`` added later), with no opt-in and no exemption. A new document
describing the repository as it is now is covered the day it is added, which
is the failure mode #409 was. A record of an older tree does not belong here.

ONE OPT-IN SURVIVES, in foxy-extras. A plan line carrying the
``<!-- current-head -->`` marker asserts the head NOW (the cut-over checklist's
deploy facts, which an operator reads as current and which was once three
revisions stale). When a foxy-extras clone sits beside this checkout, as on
MAIN's and the executors' machines, every such line in its ``plans/`` is held
to the derived head and file count. CI has no clone, so there it is unguarded.

``test_the_scan_actually_finds_the_claims`` is the control that stops the
extraction quietly matching nothing and passing forever.

A SECOND FIGURE rides along, because it rots identically and sits on the same
line: the COUNT of revision files ("80 files" in ``CLAUDE.md``). It is checked
only where it appears beside a checked head claim, so an unrelated "80 files"
elsewhere in the docs is not dragged in. Deliberately NOT checked: CLAUDE.md's
remark that "the number ``0023`` was never used" — that is a sentence about a
gap, and parsing English to re-derive it would be restating the prose rather
than the figure.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
VERSIONS = REPO / "backend" / "migrations" / "versions"

#: A head claim: the word "head" and a four-digit revision id close together, in
#: either order ("head **0081**", "0081 is the head"). Bounded to one line and a
#: short window so a paragraph mentioning both words a sentence apart is not
#: read as a claim.
_CLAIM = re.compile(
    r"head[^.\n]{0,40}?\b0(\d{3})\b|\b0(\d{3})\b[^.\n]{0,20}?head",
    re.IGNORECASE,
)

#: The revision-file count, checked only on a line that already carries a
#: checked head claim.
_FILE_COUNT = re.compile(r"\b(\d{1,4})\s+(?:files|revisions)\b", re.IGNORECASE)


def _revisions() -> dict[str, str | None]:
    """``{revision: down_revision}`` read out of the revision files themselves.

    Parsed with ``ast`` rather than imported: these modules import ``alembic``
    and ``sqlalchemy`` at module scope, and this suite is the hermetic one — it
    runs in CI with pytest, the SDK, pydantic and pyyaml installed and nothing
    else. Parsed rather than regexed because a revision id is a module-level
    assignment, and ``ast`` says so exactly.
    """
    out: dict[str, str | None] = {}
    for path in sorted(VERSIONS.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found: dict[str, str | None] = {}
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if not ({"revision", "down_revision"} & set(names)):
                continue
            if isinstance(node.value, ast.Constant) and (
                    node.value.value is None or isinstance(node.value.value, str)):
                for name in names:
                    found[name] = node.value.value
        assert "revision" in found, f"{path.name} declares no revision"
        assert found["revision"] not in out, f"duplicate revision {found['revision']}"
        out[found["revision"]] = found.get("down_revision")
    return out


def derived_head() -> str:
    """The one revision nothing else points down to."""
    revisions = _revisions()
    parents = {down for down in revisions.values() if down is not None}
    heads = sorted(set(revisions) - parents)
    assert len(heads) == 1, f"expected a single head, found {heads}"
    return heads[0]


def derived_file_count() -> int:
    return len(list(VERSIONS.glob("*.py")))


def _tracked_markdown() -> list[Path]:
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=REPO, capture_output=True, check=True,
    )
    return [REPO / name for name in proc.stdout.decode("utf-8").split("\0") if name]


def _claims() -> list[tuple[str, int, str, str]]:
    """``(relative path, line number, claimed head, line)`` for every claim."""
    out = []
    for path in _tracked_markdown():
        rel = path.relative_to(REPO).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            for match in _CLAIM.finditer(line):
                digits = match.group(1) or match.group(2)
                out.append((rel, number, "0" + digits, line))
    return out


needs_git = pytest.mark.skipif(
    shutil.which("git") is None or not (REPO / ".git").exists(),
    reason="scans the repository's tracked documentation via `git ls-files`. "
           "The derivation tests in this file still run.")


def test_the_revision_files_have_exactly_one_head():
    assert derived_head() == max(_revisions())


@needs_git
def test_every_current_statement_of_the_head_matches_the_revision_files():
    head = derived_head()
    wrong = [(rel, number, claimed)
             for rel, number, claimed, _ in _claims() if claimed != head]
    assert not wrong, (
        f"the head derived from {VERSIONS.relative_to(REPO).as_posix()} is {head}; "
        f"these lines say otherwise: {wrong}. Correct the prose. If the line is a "
        f"record of an older tree rather than a claim about today, it belongs in "
        f"foxy-extras, not here (see this module's docstring).")


@needs_git
def test_every_file_count_beside_a_head_claim_matches():
    expected = derived_file_count()
    wrong = [(rel, number, int(m.group(1)))
             for rel, number, _, line in _claims()
             for m in _FILE_COUNT.finditer(line)
             if int(m.group(1)) != expected]
    assert not wrong, (
        f"{VERSIONS.relative_to(REPO).as_posix()} holds {expected} revision files; "
        f"these lines say otherwise: {wrong}")


@needs_git
def test_the_scan_actually_finds_the_claims():
    """The control. An extraction that matches nothing passes every test above."""
    files = {rel for rel, _, _, _ in _claims()}
    assert "CLAUDE.md" in files, "the repository's own section map states the head"
    assert "docs/SETUP.md" in files, (
        "SETUP.md is what an operator follows on a fresh box — the document "
        "register #409 was filed about")
    # ⚠ NOT a count. An earlier draft asserted >= 3 claims, which pinned the
    # number of documents that happen to state the head today, so taking one
    # claim out failed the control rather than the check. The two files above
    # are the claim that matters.


#: foxy-extras, the private repo the plans moved to on 2026-10-06, and the
#: marker that opts one of its plan lines into the check (module docstring).
EXTRAS = Path(os.environ.get("FOXY_EXTRAS") or REPO.parent / "foxy-extras")
CURRENT_HEAD_MARKER = "<!-- current-head -->"


@pytest.mark.skipif(not (EXTRAS / "plans").is_dir(),
                    reason="no foxy-extras clone beside this checkout (CI never has one); "
                           "set FOXY_EXTRAS to point at one")
def test_the_marked_head_lines_in_foxy_extras_match():
    head, count = derived_head(), derived_file_count()
    wrong = []
    for path in sorted((EXTRAS / "plans").rglob("*.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            if CURRENT_HEAD_MARKER not in line:
                continue
            where = f"{path.relative_to(EXTRAS).as_posix()}:{number}"
            claims = ["0" + (m.group(1) or m.group(2)) for m in _CLAIM.finditer(line)]
            if not claims:
                wrong.append((where, "marked, but states no head"))
            wrong += [(where, claimed) for claimed in claims if claimed != head]
            wrong += [(where, int(m.group(1))) for m in _FILE_COUNT.finditer(line)
                      if int(m.group(1)) != count]
    assert not wrong, (
        f"the head is {head} with {count} revision files; these marked lines in {EXTRAS} "
        f"say otherwise: {wrong}. Correct them there.")
