"""`foxy inspect`'s code check: holes in the project's own code, found by Bandit in a process of its own.

L73 (foxy-extras plans/features-2027/f6-security-holes.md, section 4 and Amendments 2 and 3). Bandit is the `security`
add-on, ``pip install "foxy-audit[security]"``: without it the report names that one install and nothing else changes
(not an error, not a finding, not counted by ``--fail-on``). With it the check is on, unless ``--no-security`` (one
run) or FOXY_INSPECT_SECURITY (read as the SDK reads "off" for FOXY_ORG_POLICY: ``config._FALSEY``) turns it off.

HOW BANDIT RUNS (D-a). Its library, in a child process, ``sys.executable -I -S -c CHILD`` (``-S``, Amendment 5,
R10: no ``site``, so no ``.pth`` file and no editable-install finder runs in it), that:
  * starts in a fresh, empty temp folder, removed afterwards. Python 3.9 and 3.10 keep the script path on sys.path
    under ``-I`` (``-P`` is 3.11's), and for ``-c`` that path is the working folder; ``python -m bandit`` started in
    the project's folder was measured importing and running the project's own ``yaml.py`` (Step 0, item 3);
  * imports from the parent's sys.path by identity, and the running Python's library folders are the only exception
    (Amendment 6, R15), so no file of the project can stand in for a module Bandit imports:
      - on the project's line: an entry that is the scanned root, is inside it, holds it (a parent of the root), or
        is the working folder. "Is", "inside" and "holds" are each decided two ways, and either one is enough: by
        identity (``os.stat``'s ``st_dev`` and ``st_ino``, as ``os.path.samestat``, over the real path and each of
        its parents; an ``st_ino`` of 0 is ignored), and by real path (``realpath``, ``normcase``, with a leading
        ``\\\\?\\`` or ``\\\\?\\UNC\\`` taken off);
      - dropped: an entry on the project's line, unless it is one of the running Python's library folders or inside
        one, and that library folder neither is the scanned root nor holds it;
      - the library folders (:func:`library_folders`): ``sysconfig.get_paths(vars=...)``'s ``stdlib``, ``purelib`` and
        ``platlib``, with ``base``, ``platbase``, ``installed_base`` and ``installed_platbase`` taken from the current
        ``sys.prefix``, ``sys.exec_prefix``, ``sys.base_prefix`` and ``sys.base_exec_prefix``;
        ``site.getsitepackages()`` for those four prefixes; ``site.getusersitepackages()``; on Windows, ``DLLs``
        under ``sys.base_exec_prefix``. A prefix itself is never a library folder, even though
        ``site.getsitepackages()`` names it on Windows. ``platstdlib`` is left out: on Windows, in a venv, it is the
        venv's own ``Lib``, where a project's ``lib`` folder would merge;
      - off the project's line, nothing changes: a ``PYTHONPATH`` entry elsewhere, another project's editable
        install, a Nix-style path all stay.
    ``-I`` alone would also drop the user site, where ``pip install --user`` puts the add-on;
  * refuses every socket and every program start before Bandit is imported (an audit hook); and (L77, H11 (a), #767)
    writes no file: the same hook refuses every open for writing, creating or truncating (its flags) and every file
    or folder made, renamed, replaced or removed, so stevedore, which Bandit loads its checks through and which keeps
    a cache of the entry points it found in the user's own cache folder, passes on the ``OSError`` and keeps it in
    memory, and Python writes no bytecode;
  * reads exactly the files the scan selected, as absolute paths on stdin. Bandit's own command line cannot hold a
    large project's list on Windows (1161 files: 47,363 characters, WinError 206), and its default excludes match a
    substring of each path (``app/CVSexport.py`` dropped silently): Step 0;
  * writes only metadata to stdout: per result the file, line, test id, Bandit's severity, confidence and CWE; the
    silenced count per file; the files it could not read with Bandit's fixed reason. Its log is off and its stderr
    is read and dropped: Bandit's log repeats the words of a ``# nosec`` comment, measured.
A Bandit outside >=1.8.6,<2 is never started (D-f). One that fails, answers in a shape this module does not read, or
runs past :data:`TIMEOUT_SECONDS` "did not run": never a crash, and the rest of the report is written. L74 (#748,
rework 1, R17) · one version, read from the metadata beside the ``bandit`` package the import system finds first on
the child's path (:func:`bandit_version`), never from another copy's metadata earlier on it: the one held to the range
and the one the report shows. The child's own ``bandit.__version__`` is only held to a version's shape: Bandit sets it
from ``metadata.version("bandit")``, the first metadata on the path, which is the stale copy #748 is about.

LEFT OUT AND COUNTED (D3, D-b): Bandit's LOW-confidence results, and ``assert`` (B101) in a test file
(:func:`is_test_file`); ``--security-all`` takes both in. A result silenced by ``# nosec`` is Bandit's to skip and
is counted per file. ``files_checked`` is the files Bandit read: the scan's, minus those it could not (R2).
Identical raw results (file, line, test id, Bandit's severity, confidence, CWE) are merged before anything is
counted (Amendment 5, R11), so ``left_out``, ``results`` and the places follow one rule.

CONTENT-BLIND: the report keeps the file, line, enclosing function, test id, CWE, confidence and Bandit's severity.
Never Bandit's ``code``, its ``issue_text`` (which quotes a hard-coded password) or its log. What Bandit says reaches
the report only as fixed words (R12): a file it could not read carries one of :data:`KNOWN_REASONS` or
:data:`NOT_READ`, and its version is kept only in the shape :data:`_VERSION` reads.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from ..config import _FALSEY
from . import catalogue

INSTALL = 'pip install "foxy-audit[security]"'
#: The Bandit this version reads (Amendment 3, D-f): 1.8.6, the last for Python 3.9, up to the next major.
RANGE = ">=1.8.6,<2"
_LOWEST, _BELOW = (1, 8, 6), (2,)
TIMEOUT_SECONDS = 600
#: Audit events the child refuses besides every ``socket.*``: anything that starts a program.
_REFUSED = ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile", "os.fork")
#: L77, H11 (a): the audit events of a file or folder made, renamed or replaced (``os.rename``), removed (``os.remove``
#: is also ``os.unlink``'s), linked or truncated, refused by name; an ``open`` is refused by its flags (``CHILD``).
#: ``tempfile``'s two are refused before their loop: on Windows, a PermissionError on a folder that can be written is
#: read there as "that name exists" and tried again, ``os.TMP_MAX`` (2 147 483 647) times (measured: past 10 minutes).
#: L77 rework 1, R5: a file's times, mode, owner, flags and extended attributes (``os.lchmod``, ``os.lchown`` and
#: ``os.lchflags`` raise the same events), and a database opened, which can make its file.
_CHANGES = ("os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.link", "os.symlink", "os.truncate",
            "tempfile.mkstemp", "tempfile.mkdtemp",
            "os.utime", "os.chmod", "os.chown", "os.chflags", "os.setxattr", "os.removexattr", "sqlite3.connect")
_RESULT_SEVERITIES = ("LOW", "MEDIUM", "HIGH")
_TEST_ID = re.compile(r"B\d{3}")
#: Amendment 5, R12 · what Bandit says reaches the report only as fixed words: its two known reasons for a file it
#: could not read (anything else, an operating system's error text included, is :data:`NOT_READ`), and a version
#: of the shape :data:`_VERSION` reads.
KNOWN_REASONS = ("syntax error while parsing AST from file", "exception while scanning file")
NOT_READ = "Bandit could not read it"
_VERSION = re.compile(r"\d+(?:\.\d+){0,3}[0-9A-Za-z.+-]{0,16}")
#: L74 (#746) · every reason this module writes for a check that did not run, as a pattern: `foxy inspect --last`
#: prints a stored reason only when it is one of these.
_WRITTEN = re.compile("|".join((
    re.escape("Bandit did not answer as this foxy-audit reads it"),
    "Bandit " + _VERSION.pattern + re.escape(" is installed, and this foxy-audit reads Bandit " + RANGE),
    r"timed out: Bandit did not finish in [0-9]+ s",
    r"it could not be started \([A-Za-z]+\)",
    "Bandit " + _VERSION.pattern + re.escape(" did not answer as this foxy-audit reads it"),
    "Bandit " + _VERSION.pattern + re.escape(" is installed, but another copy's metadata comes first on the path, and "
                                             "Bandit takes its list of checks from that copy"),
    re.escape("Bandit's code is on the path without its metadata beside it, so this foxy-audit cannot tell its "
              "version"),
)))
#: L74 rework 2, R28 · Bandit's package found with no metadata beside it (its code in one folder, its metadata in
#: another, as an editable install through a `.pth` line): its version cannot be told.
NO_METADATA = "Bandit's code is on the path without its metadata beside it, so this foxy-audit cannot tell its version"


def written_why(why) -> bool:
    """L74 (#746) · whether ``why`` is a reason this version writes for a code check that did not run."""
    return isinstance(why, str) and bool(_WRITTEN.fullmatch(why))

#: The child. A string, so it is never imported into the command's process: it is checked as Python 3.9 source by
#: the tests, which also name every Bandit call it makes (BanditManager, get_issue_list, get_skipped, metrics.data).
CHILD = r'''
import json
import os
import sys

job = json.loads(sys.stdin.read())
sys.path[:] = job["path"]
REFUSED = tuple(job["refused"])
CHANGES = tuple(job["changes"])
WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | getattr(os, "O_TEMPORARY", 0)


def refuse(event, args):
    if event.startswith("socket.") or event.startswith(REFUSED):
        raise PermissionError("foxy inspect: the code check opens no socket and starts no program")
    if event in CHANGES or (event == "open" and isinstance(args[2], int) and args[2] & WRITES):
        raise PermissionError("foxy inspect: the code check writes no file")


sys.addaudithook(refuse)
import logging
logging.disable(logging.CRITICAL)
import bandit
from bandit.core import config, constants, manager

mgr = manager.BanditManager(config.BanditConfig(), "file", quiet=True)
mgr.files_list = list(job["files"])
mgr.run_tests()
results = [[i.fname, i.lineno, i.test_id, i.severity, i.confidence, i.cwe.id]
           for i in mgr.get_issue_list(sev_level=constants.LOW, conf_level=constants.LOW)]
silenced = {}
for name, counts in mgr.metrics.data.items():
    if name != "_totals" and (counts["nosec"] or counts["skipped_tests"]):
        silenced[name] = counts["nosec"] + counts["skipped_tests"]
not_read = [[name, reason] for name, reason in mgr.get_skipped()]
sys.stdout.write(json.dumps({"version": bandit.__version__, "results": results, "silenced": silenced,
                             "not_read": not_read}))
'''

#: Bandit test id -> the SEC- finding whose ``checks`` name it.
_BY_TEST = {test: f.id for f in catalogue.CATALOGUE for test in f.checks}


class ChildFailed(Exception):
    """The child exited with an error."""



def group_for(test_id: str, bandit_severity: str) -> str:
    """The SEC- finding a Bandit result belongs to. B602 and B605 at Bandit's LOW severity (a fixed command string,
    which Bandit itself does not read as injection) are SEC-015 (D-e); a test no group names is SEC-099."""
    if test_id in ("B602", "B605") and str(bandit_severity).upper() == "LOW":
        return "SEC-015"
    return _BY_TEST.get(test_id, "SEC-099")


def is_test_file(rel: str) -> bool:
    """D-b · ``test_*.py``, ``*_test.py`` or ``conftest.py``, or a folder named ``tests`` or ``test`` between the
    scanned root and the file (``rel`` is the scan's path, relative to that root). Amendment 4, R8 · and
    ``tests.py``, Django's and unittest's usual test module."""
    parts = rel.replace("\\", "/").split("/")
    name = parts[-1]
    return (name.startswith("test_") or name.endswith("_test.py") or name in ("conftest.py", "tests.py")
            or any(part in ("tests", "test") for part in parts[:-1]))


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _strip(path: str) -> str:
    """``path`` without Windows' extended-length prefix: ``\\\\?\\UNC\\server`` reads ``\\\\server``, ``\\\\?\\C:``
    reads ``C:``."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def _real(path: str) -> str:
    return os.path.normcase(_strip(os.path.realpath(path)))


def _identity(path: str):
    """``os.stat``'s (st_dev, st_ino), as ``os.path.samestat`` reads it; None when it cannot be read or st_ino is 0."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino) if st.st_ino else None


class _Folder:
    """A folder by real path and by identity, with the names and identities of it and each of its parents."""

    def __init__(self, path: str) -> None:
        self.real = _real(path)
        self.identity = _identity(self.real)
        self.names, self.identities = set(), set()
        here = self.real
        while True:
            self.names.add(here)
            found = _identity(here)
            if found:
                self.identities.add(found)
            parent = os.path.dirname(here)
            if parent == here:
                break
            here = parent

    def within(self, other: "_Folder") -> bool:
        """This folder is ``other`` or inside it: by real path or by identity, either one is enough. Two drives are
        never one inside the other."""
        return other.real in self.names or (other.identity is not None and other.identity in self.identities)

    def same(self, other: "_Folder") -> bool:
        return self.real == other.real or (self.identity is not None and self.identity == other.identity)


def library_folders() -> list:
    """The running Python's library folders (Amendment 6, R15): ``sysconfig.get_paths(vars=...)``'s ``stdlib``,
    ``purelib`` and ``platlib`` with ``base``, ``platbase``, ``installed_base`` and ``installed_platbase`` taken from
    ``sys.prefix``, ``sys.exec_prefix``, ``sys.base_prefix`` and ``sys.base_exec_prefix``; ``site.getsitepackages()``
    for those four prefixes; ``site.getusersitepackages()``; on Windows, ``DLLs`` under ``sys.base_exec_prefix``. A
    prefix itself is never one, though ``site.getsitepackages()`` names it on Windows; ``platstdlib`` is left out (on
    Windows, in a venv, it is the venv's own ``Lib``, where a project's ``lib`` folder would merge)."""
    import site
    import sysconfig
    prefixes = (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix)
    found: list = []
    try:
        paths = sysconfig.get_paths(vars={"base": sys.prefix, "platbase": sys.exec_prefix,
                                          "installed_base": sys.base_prefix,
                                          "installed_platbase": sys.base_exec_prefix})
        found += [paths[key] for key in ("stdlib", "purelib", "platlib") if paths.get(key)]
    except Exception:                                   # noqa: BLE001 · fewer library folders drop more, never less
        pass
    for source in (lambda: site.getsitepackages(list(prefixes)), lambda: [site.getusersitepackages()]):
        try:
            found += list(source())
        except Exception:                               # noqa: BLE001 · an old virtualenv's site lacks these
            pass
    if os.name == "nt":
        found.append(os.path.join(sys.base_exec_prefix, "DLLs"))
    never = {_real(p) for p in prefixes if p}
    out: list = []
    for folder in found:
        if folder and _real(folder) not in never and folder not in out:
            out.append(folder)
    return out


def import_path(entries, root: str, libraries) -> list:
    """The child's import path (Amendment 6, R15): ``entries`` (this process's sys.path) minus ``''`` and minus every
    entry on the project's line, in their order. On the project's line: an entry that is the scanned ``root``, is
    inside it, holds it (a parent of the root), or is the working folder, each decided by identity and by real path,
    either one being enough. An entry on the line stays only when it is one of ``libraries`` (the running Python's
    library folders, :func:`library_folders`) or inside one, and that library folder neither is the root nor holds
    it. Off the project's line nothing is dropped."""
    top, work = _Folder(root), _Folder(os.getcwd())
    keep = [lib for lib in (_Folder(f) for f in libraries) if not top.within(lib)]
    out = []
    for p in entries:
        if not isinstance(p, str) or not p:
            continue
        entry = _Folder(p)
        on_line = entry.within(top) or top.within(entry) or entry.same(work)
        if on_line and not any(entry.within(lib) for lib in keep):
            continue
        out.append(p)
    return out


def bandit_version(path) -> str | None:
    """The version of the Bandit the child would import, read from the metadata beside it; nothing is imported.

    L74 (#748) · the ``bandit`` package the import system finds first on ``path`` (``PathFinder``, the finder the
    child's ``-S`` import uses), and the metadata in the folder that holds it: never a ``bandit-*.dist-info`` left
    elsewhere on the path, which a half-finished uninstall leaves behind. None when no Bandit is found (rework 2, R28:
    a ``bandit`` folder with no ``__init__.py`` is a namespace package, not Bandit); ``""`` when the package has no
    metadata beside it (:data:`NO_METADATA`). Rework 2, R29 · a distribution whose metadata cannot be read is
    skipped (:func:`_named`)."""
    from importlib import metadata
    holder = _bandit_holder(path)
    if holder is None:
        return None
    if not holder:
        return ""
    for dist in metadata.distributions(path=[holder]):
        if _named(dist) == "bandit":
            return dist.version
    return ""


def _named(dist) -> str:
    """L74 rework 2, R29 · a distribution's name in lower case, or ``""`` when its metadata cannot be read (a
    METADATA that is not UTF-8, say): it is skipped, never taken for Bandit's, and never costs the report."""
    try:
        return (dist.metadata.get("Name") or "").lower()
    except Exception:                                   # noqa: BLE001 · as libraries.installed skips one
        return ""


def _bandit_holder(path) -> str | None:
    """The folder that holds the ``bandit`` package the child would import (``PathFinder`` on ``path``); None when
    there is none, or only a namespace package (rework 2, R28: no ``__init__.py``, which an unfinished uninstall can
    leave); ``""`` when it cannot be told."""
    from importlib import machinery
    try:
        spec = machinery.PathFinder.find_spec("bandit", list(path))
    except (ImportError, ValueError, OSError):
        spec = None
    if spec is None or spec.origin in (None, "namespace"):
        return None
    places = list(spec.submodule_search_locations or [])
    where = places[0] if places else spec.origin
    return os.path.dirname(where)


def metadata_comes_first(path) -> bool:
    """L74 rework 1 (measured with R17) · whether the first ``bandit`` metadata on ``path`` is the one beside the
    package. Bandit reads its own version and takes its list of checks (its entry points) from the first metadata
    named ``bandit`` on the path: with another copy's first, it loaded none of its checks when that copy had no
    ``entry_points.txt``, and that copy's list when it had one (MAIN, Amendment 10). Rework 2, R29 · a distribution
    whose metadata cannot be read is skipped."""
    from importlib import metadata
    holder = _bandit_holder(path)
    for dist in metadata.distributions(path=list(path)):
        if _named(dist) == "bandit":
            return bool(holder) and _real(str(dist.locate_file(""))) == _real(holder)
    return True


def in_range(version: str) -> bool:
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", version or "")
    return bool(m) and _LOWEST <= tuple(int(x or 0) for x in m.groups()) < _BELOW


def run_child(files: list, path: list, timeout: float) -> str:
    """Bandit's answer for ``files``, as the child writes it to stdout. Raises ``ChildFailed`` when the child exits
    with an error, ``subprocess.TimeoutExpired`` past ``timeout`` (the child is killed), ``OSError`` when it cannot
    start. Its stderr is read and dropped. Amendment 5, R10 · ``-S``: no ``site``, so no ``.pth`` file and no
    editable-install finder runs in the child before its audit hook; the job's path already holds every folder
    ``site`` would add."""
    folder = tempfile.mkdtemp(prefix="foxy-inspect-")
    try:
        job = json.dumps({"path": list(path), "files": list(files), "refused": list(_REFUSED),
                          "changes": list(_CHANGES)})
        done = subprocess.run([sys.executable, "-I", "-S", "-c", CHILD], cwd=folder, input=job.encode("utf-8"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if done.returncode != 0:
        raise ChildFailed(done.returncode)
    return done.stdout.decode("utf-8", "replace")


def _function(spans, line: int):
    """The innermost function whose lines (its decorators included) hold ``line``; None at module level."""
    best = None
    for start, end, name in spans or ():
        if start <= line <= end and (best is None or start >= best[0]):
            best = (start, name)
    return best[1] if best else None


def _setting_off() -> bool:
    value = os.environ.get("FOXY_INSPECT_SECURITY")
    return value is not None and value.strip().lower() in _FALSEY


def check(scan, on: bool = True, every: bool = False) -> tuple:
    """The code check over the files ``scan`` selected: (the report's ``code_check`` block, [(SEC- id, place)]).
    ``on`` is False for ``--no-security``; ``every`` is ``--security-all``."""
    block = {"state": "ran", "why": "", "checker": "Bandit", "version": None, "range": RANGE, "install": INSTALL,
             "files_checked": 0, "results": 0, "not_read": [], "left_out": {"assert_in_tests": 0, "low_confidence": 0},
             "silenced": {"results": 0, "files": []}, "all": bool(every)}
    if not on:
        return {**block, "state": "off", "why": "--no-security"}, []
    if _setting_off():
        return {**block, "state": "off", "why": "FOXY_INSPECT_SECURITY"}, []
    path = import_path(sys.path, scan.root, library_folders())
    version = bandit_version(path)
    if version is None:
        return {**block, "state": "needs_the_add_on"}, []
    if version == "":                                   # rework 2, R28 · no metadata beside the package
        return {**block, "state": "did_not_run", "why": NO_METADATA}, []
    if not _VERSION.fullmatch(version):                 # R12 · a version of another shape never reaches the report
        return {**block, "state": "did_not_run", "why": "Bandit did not answer as this foxy-audit reads it"}, []
    block["version"] = version
    if not in_range(version):
        return {**block, "state": "did_not_run",
                "why": f"Bandit {version} is installed, and this foxy-audit reads Bandit {RANGE}"}, []
    if not metadata_comes_first(path):                  # L74 rework 1, the words rework 2's R27
        return {**block, "state": "did_not_run",
                "why": (f"Bandit {version} is installed, but another copy's metadata comes first on the path, and "
                        "Bandit takes its list of checks from that copy")}, []
    if not scan.paths:
        return block, []
    try:
        return _read(scan, block, json.loads(run_child([full for _, full in scan.paths], path, TIMEOUT_SECONDS)))
    except subprocess.TimeoutExpired:
        why = f"timed out: Bandit did not finish in {TIMEOUT_SECONDS} s"
    except OSError as exc:
        why = f"it could not be started ({type(exc).__name__})"
    except Exception:                                   # noqa: BLE001 · a failed or unreadable child, never a crash
        why = f"Bandit {version} did not answer as this foxy-audit reads it"
    return {**block, "state": "did_not_run", "why": why}, []


def _read(scan, block: dict, answer: dict) -> tuple:
    """The child's answer as the report's block and places; raises on any shape this module does not read."""
    rel_of = {_norm(full): rel for rel, full in scan.paths}
    every = block["all"]
    left = dict(block["left_out"])
    places = []
    if not (isinstance(answer["version"], str) and _VERSION.fullmatch(answer["version"])):
        raise ValueError("a version this version does not read")                        # R12
    # Amendment 5, R11 · one count rule: identical raw results (file, line, test id, Bandit's severity, confidence,
    # CWE) are merged before anything is counted, so `left_out`, `results` and the places all follow it.
    merged = list(dict.fromkeys(tuple(r) for r in answer["results"]))
    for fname, line, test_id, severity, confidence, cwe in merged:
        rel = rel_of[_norm(fname)]
        if not (_TEST_ID.fullmatch(test_id) and severity in _RESULT_SEVERITIES
                and confidence in _RESULT_SEVERITIES and type(line) is int and type(cwe) is int):
            raise ValueError("a result this version does not read")
        if not every and confidence == "LOW":
            left["low_confidence"] += 1
            continue
        if not every and test_id == "B101" and is_test_file(rel):
            left["assert_in_tests"] += 1
            continue
        places.append((group_for(test_id, severity), {
            "file": rel, "line": line, "function": _function(scan.functions.get(rel), line), "test_id": test_id,
            "cwe": cwe, "confidence": confidence.lower(), "bandit_severity": severity.lower()}))
    places.sort(key=lambda p: (p[1]["file"], p[1]["line"], p[1]["test_id"]))
    silenced = sorted(({"file": rel_of[_norm(f)], "count": int(n)} for f, n in answer["silenced"].items()),
                      key=lambda s: s["file"])
    # R12 · a reason reaches the report only as one of Bandit's two known texts, or as NOT_READ.
    not_read = sorted(({"file": rel_of[_norm(f)], "reason": reason if reason in KNOWN_REASONS else NOT_READ}
                       for f, reason in answer["not_read"]), key=lambda s: s["file"])
    # R2 · the files Bandit read: those the scan selected, minus those it could not read. R17 · the version shown is
    # the block's, read beside the package (`bandit_version`), never the child's `bandit.__version__`.
    return {**block, "files_checked": len(scan.paths) - len(not_read),
            "results": len(places),
            "not_read": not_read, "left_out": left,
            "silenced": {"results": sum(s["count"] for s in silenced), "files": silenced}}, places
