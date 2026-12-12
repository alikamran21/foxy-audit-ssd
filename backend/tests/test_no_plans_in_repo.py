"""No plans in the product repository (the owner's rule, 2026-10-06).

Plans, executor prompts, censuses, review screenshots and collateral live in
the private repo Foxy-Audit/foxy-extras: live plans in ``plans/``, finished
ones in ``done/``. This repository keeps the docs its code, tests or builds
read (``docs/sdk/``, ``docs/compliance/``, ``docs/known-issues.md``,
``docs/SETUP.md``), plus the README's architecture diagram and its slide.

The two folders under ``docs`` that the plans used to live in are spelled in
halves below, so that this file does not name them and needs no exemption
from its own scan. What this file holds, and what it does not:

* Nothing is tracked under either folder, in any letter case (this laptop's
  filesystem ignores case). ``.gitignore`` lists both, so ``git add -A`` in a
  checkout that still has the untracked copies cannot bring them back: a push
  that touches only ``docs/**`` or ``*.md`` runs no CI, so the next check
  alone would see such a commit late.
* No tracked text file names a path inside them, as a path or as a relative
  link (Markdown inline or reference style, ``href``, ``src``): such a path
  leads nowhere now. A reference to a plan is spelled
  ``foxy-extras/plans/<name>`` or ``foxy-extras/done/<name>``, as plain text.
* When a foxy-extras clone sits beside this checkout (MAIN's and the
  executors' machines; never CI), every such reference must resolve in it. A
  plan that moves from ``plans/`` to ``done/`` breaks the references to it,
  which is how 35 of them were found already stale when the folders left.
* The controls: the same two patterns, pointed at things that DO exist here,
  find them. A scan that silently matches nothing would otherwise pass
  forever.

It does NOT find a plan written somewhere else in this repository under
another name; that half of the rule is the rule's, not this file's.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GONE = ("docs" + "/plans", "docs" + "/done")
EXTRAS = Path(os.environ.get("FOXY_EXTRAS") or REPO.parent / "foxy-extras")


def _path_pattern(folders: str) -> str:
    """A path ``docs/<folder>`` as a whole segment, either separator. Not when
    ``docs`` is itself inside another path (``prod/docs/...``, ``mkdocs/...``)."""
    return r"(^|[^A-Za-z0-9_./-])docs[/\\](" + folders + r")([^A-Za-z0-9_-]|$)"


def _link_pattern(folders: str) -> str:
    """A relative link to ``<folder>/`` (``./``, ``../``, ``docs/`` prefixes)."""
    return (r"(\]\(|\]:[[:space:]]*|href=|src=)<?[\"']?(\.{1,2}/)*(docs/)?("
            + folders + r")/")


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def _grep(*patterns: str) -> list[str]:
    """``path:line:text`` for every tracked text-file line matching any pattern,
    ignoring case. ``.gitignore`` is left out: it names both folders on purpose."""
    args = ["grep", "-n", "-I", "-i", "-E"]
    for pattern in patterns:
        args += ["-e", pattern]
    proc = _git(*args, "--", ".", ":(exclude).gitignore")
    assert proc.returncode in (0, 1), f"git grep failed: {proc.stderr}"
    return [line for line in proc.stdout.splitlines() if line]


needs_git = pytest.mark.skipif(
    shutil.which("git") is None or not (REPO / ".git").exists(),
    reason="reads the repository's tracked files via `git ls-files` and `git grep`.")


@needs_git
def test_nothing_is_tracked_under_the_old_plan_folders():
    proc = _git("ls-files", "-z", "--", *(f":(icase){g}" for g in GONE))
    assert proc.returncode == 0, proc.stderr
    tracked = [name for name in proc.stdout.split("\0") if name]
    assert not tracked, (
        f"{len(tracked)} file(s) are tracked under {GONE}, e.g. {tracked[:3]}. Plans and the "
        "archive live in Foxy-Audit/foxy-extras (plans/, done/), not in this repository.")


def test_gitignore_keeps_the_old_plan_folders_out():
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    for gone in GONE:
        assert f"/{gone}/" in lines, f".gitignore no longer lists /{gone}/"


@needs_git
def test_no_tracked_file_names_a_path_into_the_old_plan_folders():
    hits = _grep(_path_pattern("plans|done"), _link_pattern("plans|done"))
    assert not hits, (
        "these lines point into a plan folder this repository no longer has. Spell the "
        "reference foxy-extras/plans/<name> (or foxy-extras/done/<name>), as plain text:\n  "
        + "\n  ".join(hits[:20]))


@needs_git
def test_the_scan_finds_what_does_live_here():
    """The controls: each pattern's shape, pointed at something that exists, finds it."""
    paths = {line.split(":", 1)[0] for line in _grep(_path_pattern("sdk"))}
    assert len(paths) >= 10, f"the path pattern found docs/sdk in only {len(paths)} file(s)"
    links = {line.split(":", 1)[0] for line in _grep(_link_pattern("tests/sale_page"))}
    assert "docs/compliance/README.md" in links, (
        "the link pattern no longer finds docs/compliance/README.md's links to the sale page's tests")


_REFERENCE = re.compile(r"foxy-extras/((?:plans|done|prod|collateral|evidence|tools)/[A-Za-z0-9_./-]*"
                        r"[A-Za-z0-9_-]\.[A-Za-z0-9]+)")


@needs_git
@pytest.mark.skipif(not (EXTRAS / "plans").is_dir(),
                    reason="no foxy-extras clone beside this checkout (CI never has one); "
                           "set FOXY_EXTRAS to point at one")
def test_every_foxy_extras_reference_resolves_in_the_clone():
    refs = {}
    for line in _grep(r"foxy-extras/(plans|done|prod|collateral|evidence|tools)/"):
        where = ":".join(line.split(":", 2)[:2])
        for match in _REFERENCE.finditer(line.split(":", 2)[2]):
            refs.setdefault(match.group(1), where)
    assert refs, "no foxy-extras reference found: the scan is not reading the tree"
    missing = {ref: where for ref, where in refs.items() if not (EXTRAS / ref).is_file()}
    assert not missing, (
        f"these references name a file that is not in {EXTRAS} (a plan that moved from plans/ "
        f"to done/ takes its references with it): {missing}")
