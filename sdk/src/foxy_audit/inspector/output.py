"""The Inspector's output: `report.json` and `report.html` in the report folder, the summary line, and the run
report `run.json` (L59).

Named `output`, not `report` (L59, 6.7 A1.5): `foxy.inspector.report()` is the public call, and importing a submodule
named `report` would rebind the package's `report` to the module.

L58 (foxy-extras plans/features-2027/f1-inspector.md, 5.1 and A1.9). The HTML is one file: no script, no link, no
network fetch of any kind, every value escaped, light and dark by `prefers-color-scheme`, Foxy Audit's own colours
(the dashboard's tokens) and type (Poppins 600 and 700 for headings, from the subsets the dashboard embeds, the
system sans for prose). The fonts travel with the SIL Open Font License in `fonts/OFL.txt`; if they cannot be read,
the page falls back to the system face rather than failing.

Files are written owner-only, before they take their names (L59 rework 2, Q17): a folder the Inspector makes is
0700 on POSIX, each new file 0600 from the moment it is made, and on Windows the spool's one-owner access list is set
on the new file by its own name while this process holds it open, when no one can rename or delete it (measured).
Nothing is changed by a name after the file has taken it, since that name can have become a link. The folder holds
a `.gitignore` of `*`, so a report never lands in a commit.

Never through a link (L58 rework 1, R2). The folder is often inside the checkout being scanned, in CI a pull
request's, so a committed `.foxy-inspect` or `report.json` that links to `~/.ssh/authorized_keys` would have been
overwritten and made 0600. When the folder or any of its three files is a link, nothing is written and
:class:`NotWritten` names it. A link is a symbolic link, or on Windows a junction or any other reparse point that
names another place (a "name surrogate"); a cloud-storage placeholder is not one. Each file is written to a new
file beside it and renamed into place (L59 rework 1, Q7), and the same link test is asked again just before each
rename (rework 2, Q18), so a link made after the checks is refused, never followed and never replaced.

Never over what it did not make (rework 2, R11). ``FOXY_INSPECT_REPORT=.`` once replaced a project's own
`.gitignore` with `*`, and on POSIX an existing folder was narrowed to 0700 (``/tmp``, run as root). A folder the
command makes is made 0700; an existing one keeps its mode and its access list. Each of the three files must be
absent or the Inspector's own (a `.gitignore` of exactly `*` and a line break, a `report.json` that :func:`read`
accepts, a `report.html` carrying :data:`GENERATOR`); otherwise :class:`NotWritten` names it and nothing is written.
"""
from __future__ import annotations

import base64
import html
import json
import logging
import os
import stat
import sys
import time
from importlib import resources

from .catalogue import LEVELS_LABEL, REGIMES, SEVERITIES

#: The files the report folder holds, all three checked before any is written.
FILES = (".gitignore", "report.json", "report.html")
#: A Windows reparse tag with this bit names another place: symbolic links, junctions (IsReparseTagNameSurrogate).
_NAME_SURROGATE = 0x20000000
#: L59 rework 2, Q14 · how long a rename onto a file another program holds open on Windows is tried again.
REPLACE_WAIT_SECONDS = 1.0
_REPLACE_POLL_SECONDS = 0.02


#: The page's own mark, by which a later run knows a `report.html` is one it wrote (R11).
GENERATOR = '<meta name="generator" content="foxy inspect">'
#: Why a file is not written: the words after its path in the command's one line.
LINK = ("is a link, and foxy inspect never writes its report through one. Remove the link, or set "
        "FOXY_INSPECT_REPORT to another folder.")
FOREIGN = ("was not written by foxy inspect, and it never replaces a file it did not write. Move it, or set "
           "FOXY_INSPECT_REPORT to a folder of its own.")


class NotWritten(Exception):
    """The report was not written: ``path`` is a link (:data:`LINK`) or not the Inspector's own (:data:`FOREIGN`)."""

    def __init__(self, path: str, why: str = LINK) -> None:
        super().__init__(path)
        self.path, self.why = path, why


def summary_line(summary: dict) -> str:
    n = summary["findings"]
    if n == 0:
        return "0 findings."
    noun = "finding" if n == 1 else "findings"
    return f"{n} {noun}: " + ", ".join(f"{summary[s]} {s}" for s in SEVERITIES)


def location(where: dict) -> str:
    """A place: a file and line, or (L74) a library and the version asked about."""
    if "library" in where:
        return f"{where['library']} {where['version']}"
    return f"{where['file']}:{where['line']}"


# ── writing ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _is_link(path: str) -> bool:
    """A symbolic link, or a Windows reparse point that names another place (a junction among them)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                and getattr(st, "st_reparse_tag", 0) & _NAME_SURROGATE)


def _write_private(path: str, text: str) -> None:
    """Whole or not at all (L59 rework 1, Q7): the text goes to a new file in the same folder, which then takes the
    name in one step. A write that fails, a full disk, a process killed, leaves the old file as it was and the new
    one gone. The new file is made by ``tempfile.mkstemp``: 0600 on POSIX, never through a link, never an existing
    file. Owner-only before it takes the name, never by a name after (rework 2, Q17): on Windows the owner-only list
    is set, before a byte is written, by the new file's own name while this descriptor holds it open, and Windows
    lets no one rename or delete a file held open so (measured: WinError 32, from this process and another), so
    that name is still this file. A link made at ``path`` after the caller's checks (a race) is refused, never
    replaced and never followed (R2, Q18)."""
    import tempfile
    folder, name = os.path.split(path)
    fd, part = tempfile.mkstemp(prefix=f".{name}.", suffix=".part", dir=folder or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            if sys.platform == "win32":
                _owner_only(part)
            fh.write(text)
        _replace(part, path)
    except BaseException:
        try:
            os.unlink(part)
        except OSError:
            pass
        raise


def _owner_only(part: str) -> None:
    """The spool's one-owner access list on a new Windows file, best effort as the spool's own is: a filesystem with
    no access lists must not stop the write. Called directly, not through ``spool._restrict_to_owner``, whose cache
    is kept by path and would gain one entry for every new file's random name."""
    from .. import spool
    try:
        spool._restrict_to_owner_windows(part)
    except Exception as exc:                                  # noqa: BLE001 · never into the host
        logging.getLogger("foxy_audit").debug("foxy-audit: a report file was not made owner-only (%s)",
                                               type(exc).__name__)


def _replace(part: str, path: str) -> None:
    """The new file takes the name. The module's own link test is asked just before each try, so a link made after
    the caller's checks is refused (Q18): ``os.path.islink`` does not see a Windows junction. On Windows a rename onto
    a file another program holds open fails (measured at Q7, even when that program allowed deletion), so it is
    tried again for up to :data:`REPLACE_WAIT_SECONDS` (rework 2, Q14): `foxy inspect` or an editor reading
    ``run.json`` lets go in that time; one that holds it longer costs this write, and the caller's warning says so."""
    deadline = time.monotonic() + REPLACE_WAIT_SECONDS
    while True:
        if _is_link(path):
            raise NotWritten(path, LINK)
        try:
            os.replace(part, path)
            return
        except PermissionError:
            if sys.platform != "win32" or time.monotonic() >= deadline:
                raise
        time.sleep(_REPLACE_POLL_SECONDS)


def _own(folder: str, name: str) -> bool:
    """Is ``folder/name`` absent, or one this command wrote? (R11)"""
    path = os.path.join(folder, name)
    if not os.path.lexists(path):
        return True
    if name == "report.json":
        return read(folder) is not None
    if name == RUN_FILE:
        return read_run(folder) is not None
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return head == b"*\n" if name == ".gitignore" else GENERATOR.encode("ascii") in head


def write(report: dict, folder: str) -> tuple[str, str]:
    """Write the report into ``folder`` (made if missing). Returns the JSON and HTML paths.

    Raises :class:`NotWritten`, having written nothing, when the folder or one of its files is a link, or a file is
    not the Inspector's own. Any other failure is the ``OSError`` itself; the command answers both with exit 2."""
    for path in (folder, *(os.path.join(folder, name) for name in FILES)):
        if _is_link(path):
            raise NotWritten(path, LINK)
    for name in FILES:
        if not _own(folder, name):
            raise NotWritten(os.path.join(folder, name), FOREIGN)
    _make_folder(folder)
    ignore, json_path, html_path = (os.path.join(folder, name) for name in FILES)
    _write_private(ignore, "*\n")
    _write_private(json_path, json.dumps(report, indent=2) + "\n")
    _write_private(html_path, render(report))
    return json_path, html_path


def _make_folder(folder: str) -> None:
    """A folder the Inspector makes is 0700; an existing one keeps its mode and its access list (R11)."""
    made = not os.path.lexists(folder)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if made and sys.platform != "win32":
        os.chmod(folder, 0o700)                 # `makedirs`' mode passes through the umask


def read(folder: str) -> dict | None:
    """The last report in ``folder``, or None when there is none or it cannot be read."""
    try:
        with open(os.path.join(folder, "report.json"), encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) and report.get("schema") == "foxy-inspect-v1" else None


# ── the run report (L59, 6.7 A1.6) ──────────────────────────────────────────────────────────────────────────────

#: The file each process running FOXY_INSPECT=deep adds its entry to, beside the command's report.
RUN_FILE = "run.json"
RUN_SCHEMA = "foxy-inspect-run-v1"
#: The processes `run.json` keeps, newest last.
KEEP = 50


def read_run(folder: str) -> dict | None:
    """``run.json`` in ``folder``, or None when there is none, it cannot be read, or it is not the Inspector's."""
    try:
        with open(os.path.join(folder, RUN_FILE), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and data.get("schema") == RUN_SCHEMA and isinstance(data.get("processes"), list):
        # An entry that is not a dict is skipped, so one bad line never hides the rest (rework 1, Q11).
        data["processes"] = [p for p in data["processes"] if isinstance(p, dict)]
        return data
    return None


def write_run(entry: dict, folder: str) -> str:
    """Merge this process's ``entry`` into ``folder/run.json`` and return its path.

    Under the sidecar's lock (``sidecar._exclusive``, on ``run.json.lock``), so processes that exit at once each keep
    their entry; an entry from the same process (its pid and start) is replaced; the last :data:`KEEP` are kept. The
    command's rules hold (R2, R11): nothing through a link, nothing over a file the Inspector did not write, a
    folder it makes is 0700, every file 0600. Raises :class:`NotWritten` or ``OSError``, having written nothing.

    ``run.json`` is read under the lock (L59 rework 2, Q14). On Windows a process's read of it, before the lock,
    made another process's rename fail, and that entry was lost. It is read before the lock only when no lock file
    is beside it: every write takes the lock first, so with none there no process is renaming onto it, and a foreign
    ``run.json`` is still refused before anything is written. With the lock file there, the check is the one under
    the lock, and a foreign ``run.json`` is refused there, with nothing written either."""
    from .. import sidecar, spool
    path = os.path.join(folder, RUN_FILE)
    ignore = os.path.join(folder, ".gitignore")
    lock = path + ".lock"
    for p in (folder, ignore, path, lock):
        if _is_link(p):
            raise NotWritten(p, LINK)
    if not _own(folder, ".gitignore"):
        raise NotWritten(ignore, FOREIGN)
    if not os.path.lexists(lock) and not _own(folder, RUN_FILE):
        raise NotWritten(path, FOREIGN)
    _make_folder(folder)
    with sidecar._exclusive(path, nofollow=True):
        if not _own(folder, RUN_FILE):
            raise NotWritten(path, FOREIGN)
        if sys.platform == "win32":
            # By name while `_exclusive` holds the lock file open, when no one can rename it (Q17). On POSIX it was
            # made 0600, through no link (O_NOFOLLOW), and nothing is changed by its name.
            spool._restrict_to_owner(lock)
        if not os.path.lexists(ignore):
            _write_private(ignore, "*\n")
        kept = [p for p in ((read_run(folder) or {}).get("processes") or [])
                if not (isinstance(p, dict) and (p.get("pid"), p.get("started")) == (entry["pid"], entry["started"]))]
        kept.append(entry)
        _write_private(path, json.dumps({"schema": RUN_SCHEMA, "processes": kept[-KEEP:]}, indent=2) + "\n")
    return path


# ── the page ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _font_faces() -> str:
    faces = []
    for weight, name in (("600", "Poppins-SemiBold.woff2"), ("700", "Poppins-Bold.woff2")):
        try:
            data = resources.files(__package__).joinpath("fonts", name).read_bytes()
        except (OSError, ModuleNotFoundError, AttributeError, TypeError):
            continue
        faces.append("@font-face { font-family: \"Poppins\"; font-style: normal; font-weight: %s; "
                     "font-display: swap; src: url(data:font/woff2;base64,%s) format(\"woff2\"); }"
                     % (weight, base64.b64encode(data).decode("ascii")))
    return "\n".join(faces)


_CSS = """
:root {
  color-scheme: light dark;
  --bg: #eae7e4; --ink: #211f1c; --ink2: #4f4942; --muted: #6a6158; --line: #d2cbc4;
  --fox: #b14000; --high: #c42020; --medium: #8c5a06; --low: #4f4942;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --display: "Poppins", var(--sans);
  --mono: ui-monospace, "SFMono-Regular", "Cascadia Mono", Consolas, "Liberation Mono", monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121214; --ink: #f5ead6; --ink2: #c8c8c8; --muted: #a2a2a2; --line: #3a3a40;
    --fox: #ff7a2e; --high: #ff4d4d; --medium: #ffc83d; --low: #c8c8c8;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 1rem/1.55 var(--sans); }
.page { max-width: 72rem; margin: 0 auto; padding: 1.25rem clamp(1rem, 4vw, 3rem) 4rem; }
.top { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem;
  padding-bottom: 1rem; border-bottom: 1px solid var(--line); }
.brand { font: 700 1.0625rem/1 var(--display); color: var(--fox); letter-spacing: -0.01em; }
.kind { font: 0.875rem/1 var(--mono); color: var(--muted); }
h1, h2, h3 { font-family: var(--display); color: var(--ink); text-wrap: balance; }
h1 { font-weight: 700; font-size: clamp(1.75rem, 1.15rem + 2.6vw, 2.875rem); line-height: 1.12;
  letter-spacing: -0.025em; margin: 3rem 0 0.75rem; max-width: 30ch; }
h1 .n-high { color: var(--high); } h1 .n-medium { color: var(--medium); } h1 .n-low { color: var(--ink2); }
h2 { font-weight: 600; font-size: 1.5rem; line-height: 1.25; letter-spacing: -0.01em; margin: 3.5rem 0 1rem; }
h3 { font-weight: 600; font-size: 1.125rem; line-height: 1.35; margin: 0 0 0.5rem; }
p { margin: 0 0 0.75rem; max-width: 70ch; }
code, .mono { font-family: var(--mono); font-size: 0.875rem; }
.meta { color: var(--ink2); margin: 0; }
.meta code { color: var(--ink); overflow-wrap: anywhere; }
.finding { display: grid; grid-template-columns: 9.5rem minmax(0, 1fr); gap: 0 2rem;
  padding: 1.5rem 0; border-top: 1px solid var(--line); }
.finding:last-child { border-bottom: 1px solid var(--line); }
.gutter { display: flex; flex-direction: column; gap: 0.375rem; }
.fid { font: 700 1.125rem/1.2 var(--display); color: var(--fox); font-variant-numeric: tabular-nums;
  letter-spacing: 0.01em; }
.sev { display: inline-flex; align-items: center; gap: 0.5rem; font-weight: 600; font-size: 0.875rem; }
.sev::before { content: ""; width: 0.625rem; height: 0.625rem; border-radius: 50%; background: currentColor;
  forced-color-adjust: none; }
.sev.high { color: var(--high); } .sev.medium { color: var(--medium); } .sev.low { color: var(--low); }
.count { color: var(--muted); font-size: 0.875rem; }
.fix { color: var(--ink); }
.fix strong { font-weight: 650; }
.label { margin: 1rem 0 0.375rem; font-size: 0.875rem; font-weight: 600; color: var(--ink2); }
ul.plain { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 0.375rem 1.25rem; }
ul.plain li { color: var(--ink2); }
ul.plain code { color: var(--ink); overflow-wrap: anywhere; }
.empty { max-width: none; color: var(--ink2); padding: 1.25rem 0; border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line); }
ul.places { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.375rem; }
ul.places code { color: var(--ink); overflow-wrap: anywhere; }
ul.places .detail, ul.places .more { color: var(--ink2); font-size: 0.875rem; }
ul.places .detail code { font-size: inherit; }
ul.places.libs { gap: 0.875rem; }
code.nowrap { white-space: nowrap; }
.holes > :first-child { border-top: 0; }
.holes > .empty + .finding { border-top: 0; }
.scroll { overflow-x: auto; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }
.scroll:focus-visible { outline: 2px solid var(--fox); outline-offset: 3px; }
table { border-collapse: collapse; width: 100%; min-width: 56rem; font-size: 0.875rem; }
caption { text-align: left; color: var(--ink2); padding: 0.75rem 0; }
th, td { text-align: left; vertical-align: top; padding: 0.75rem 1rem 0.75rem 0; }
thead th { font-weight: 600; color: var(--ink2); letter-spacing: 0.02em;
  border-bottom: 1px solid var(--line); background: var(--bg); }
tbody tr + tr td, tbody tr + tr th { border-top: 1px solid var(--line); }
tbody th { font-weight: 600; }
tbody th code { display: block; font-weight: 400; color: var(--ink2); margin-top: 0.25rem; }
td .src { display: block; color: var(--ink2); }
.off { color: var(--high); font-weight: 600; }
dl.facts { display: grid; grid-template-columns: minmax(10rem, 16rem) minmax(0, 1fr); margin: 0;
  border-top: 1px solid var(--line); }
dl.facts dt, dl.facts dd { margin: 0; padding: 0.75rem 1rem 0.75rem 0; border-bottom: 1px solid var(--line); }
dl.facts dt { color: var(--ink2); font-weight: 600; font-size: 0.875rem; }
dl.facts dd { overflow-wrap: anywhere; }
.not { display: grid; gap: 0.25rem; }
.run { border-top: 1px solid var(--line); }
.run:last-of-type { border-bottom: 1px solid var(--line); }
.run > summary { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.25rem 1rem; padding: 1.125rem 0;
  cursor: pointer; list-style: none; }
.run > summary::-webkit-details-marker { display: none; }
.run > summary::before { content: ""; flex: none; width: 0.5rem; height: 0.5rem; margin-right: -0.25rem;
  border-right: 2px solid var(--muted); border-bottom: 2px solid var(--muted); transform: translateY(-0.125rem)
  rotate(-45deg); transition: transform 150ms ease-out; }
.run[open] > summary::before { transform: translateY(-0.25rem) rotate(45deg); }
.run > summary:focus-visible { outline: 2px solid var(--fox); outline-offset: 3px; }
@media (prefers-reduced-motion: reduce) { .run > summary::before { transition: none; } }
.run h3 { display: inline; margin: 0; font-variant-numeric: tabular-nums; }
.gist { color: var(--ink2); font-size: 0.875rem; font-variant-numeric: tabular-nums; }
.run-body { padding: 0 0 1.75rem; }
.run-body > .label:first-child { margin-top: 0; }
.fn { padding-top: 1.25rem; }
.fn + .fn { margin-top: 1.25rem; border-top: 1px solid var(--line); }
.fn h4 { font: 600 1rem/1.35 var(--display); color: var(--ink); margin: 0; overflow-wrap: anywhere; }
.fn .where { display: block; margin-top: 0.125rem; color: var(--ink2); font-size: 0.875rem;
  font-variant-numeric: tabular-nums; }
.fn .where code { overflow-wrap: anywhere; }
.hits { list-style: none; margin: 0.75rem 0 0; padding: 0; }
.hit { display: grid; grid-template-columns: 5.25rem 5.5rem minmax(0, 1fr) auto; gap: 0.125rem 1rem;
  align-items: baseline; padding: 0.375rem 0; }
.hit .fid { font-size: 1rem; }
.hit .n { color: var(--ink2); font-size: 0.875rem; font-variant-numeric: tabular-nums; white-space: nowrap; }
.hit .what { grid-column: 3 / -1; list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap;
  gap: 0.125rem 1.25rem; font-size: 0.875rem; color: var(--ink2); }
.hit .what code { color: var(--ink); overflow-wrap: anywhere; }
.fact { color: var(--ink2); font-size: 0.875rem; margin: 0.5rem 0 0; }
footer { margin-top: 4rem; padding-top: 1rem; border-top: 1px solid var(--line); color: var(--muted);
  font-size: 0.875rem; }
@media (max-width: 40rem) {
  .finding { grid-template-columns: minmax(0, 1fr); gap: 0.75rem; }
  .gutter { flex-direction: row; flex-wrap: wrap; align-items: baseline; gap: 0.5rem 1rem; }
  dl.facts { grid-template-columns: minmax(0, 1fr); }
  dl.facts dt { border-bottom: 0; padding-bottom: 0; }
  .hit { grid-template-columns: auto auto minmax(0, 1fr); }
  .hit .n, .hit .what { grid-column: 1 / -1; }
}
@media print {
  :root { --bg: #ffffff; --ink: #000000; --ink2: #333333; --muted: #4a4a4a; --line: #bbbbbb;
    --fox: #9a3800; --high: #a40000; --medium: #6f4700; --low: #333333; }
  .scroll { overflow: visible; }
  table { min-width: 0; }
}
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _summary_heading(summary: dict) -> str:
    n = summary["findings"]
    if n == 0:
        return "No findings"
    noun = "finding" if n == 1 else "findings"
    parts = ", ".join(f'<span class="n-{level}">{summary[level]} {level}</span>' for level in SEVERITIES)
    return f"{n} {noun}: {parts}"


#: L73 (f6-security-holes.md, Amendment 3, D-g) · the places a code-check finding lists on the page; the JSON keeps all.
PLACES_SHOWN = 20


def _place(w: dict) -> str:
    """A code-check place: where, then the function, Bandit's check and its CWE, and how sure Bandit is."""
    function = f'in <code>{_e(w["function"])}</code>, ' if w.get("function") else ""
    cwe = f' (CWE-{_e(w["cwe"])})' if w.get("cwe") else ""
    return (f'<li><code>{_e(location(w))}</code> <span class="detail">{function}{_e(w["test_id"])}{cwe}, '
            f'{_e(w["confidence"])} confidence</span></li>')


def _places(where: list) -> str:
    shown = "".join(_place(w) for w in where[:PLACES_SHOWN])
    more = len(where) - PLACES_SHOWN
    if more > 0:
        shown += f'<li class="more">and {more} more {"place" if more == 1 else "places"}, listed in report.json</li>'
    return f'<p class="label">Where</p><ul class="places">{shown}</ul>'


def _library_place(w: dict, fix_named: bool = False) -> str:
    """L74 · a library-check place: the library and the version asked about, then the advisory's ids, the versions
    that fix it, and its page at osv.dev as text (the report links to nothing). Rework 1, R19 · a LIB-001 place
    (``fix_named``: pypi.org named a fixed version) whose named versions are none in a shape this version reads never
    says that no version fixes it."""
    ids = ", ".join(f"<code>{_e(i)}</code>" for i in w["ids"]) or "no id in a known shape"
    if w["fixed_in"]:
        fixed = f'fixed in {", ".join(_e(v) for v in w["fixed_in"])}'
    elif fix_named:
        fixed = "a fixed version is named, in a form this foxy-audit does not read"
    else:
        fixed = "no released version fixes it"
    link = f', <code>{_e(w["link"])}</code>' if w.get("link") else ""
    return (f'<li><code>{_e(location(w))}</code> <span class="detail">{ids}; {fixed}{link}</span></li>')


def _answer_place(w: dict) -> str:
    """L75 (f7-answer-safety.md, 4.2 D and Amendment 2, item 7) · an OUT- place: where, the function holding it, and
    the AI call whose answer reached it. OUT-012 is a tool and names no call; module-level code names no function."""
    said = f'<code>{_e(location(w))}</code>'
    if w.get("function"):
        said += f' in <code>{_e(w["function"])}</code>'
    if "call_line" in w:
        said += f', the answer of the AI call at <code>{_e(w["call_file"])}:{_e(w["call_line"])}</code>'
    if w.get("seen_while_running"):          # L78 (7.3 R9) · a run saw an answer reach this line
        said += f', seen while the program ran ({_e(", ".join(map(str, w["seen_while_running"])))})'
    return f"<li>{said}</li>"


def _answer_places(where: list) -> str:
    """The first PLACES_SHOWN places, then the code check's line for the rest (Amendment 2, item 6)."""
    shown = "".join(_answer_place(w) for w in where[:PLACES_SHOWN])
    more = len(where) - PLACES_SHOWN
    if more > 0:
        shown += f'<li class="more">and {more} more {"place" if more == 1 else "places"}, listed in report.json</li>'
    return f'<p class="label">Where</p><ul class="places">{shown}</ul>'


#: L81 (f7-answer-safety.md, Amendment 33.3) · what each kind of source is called on the page, in the words of the
#: manual's Step 8; a kind this version does not know is shown as its own word.
INPUT_WORDS = {
    "web": "a web page or another system's answer", "email": "an email", "file": "an uploaded file or a document",
    "search": "a search result or a result from a document store", "another AI": "another AI's answer",
    "tool result": "a tool's result", "database": "text read from your database",
    "chat": "a message read from Slack, Discord or Telegram",
    "cloud or queue": "a file from cloud storage or a message from a queue",
    "speech or picture": "speech or a picture turned into text",
    "file named at run time": "a file opened by a name your code does not write out",
    "setting": "a setting whose name says it is a secret", "secrets store": "a value from a secrets store",
    "credential file": "a credential file", "written in the code": "text in your code shaped like a secret",
}


def _input_place(w: dict) -> str:
    """L81 · an INP- place: the prompt's line, the function holding it, and the source: its kind's words and line.
    Module-level code names no function."""
    said = f'<code>{_e(location(w))}</code>'
    if w.get("function"):
        said += f' in <code>{_e(w["function"])}</code>'
    if "source_line" in w:
        kind = INPUT_WORDS.get(w.get("source"), w.get("source"))
        # text, not an attribute: its apostrophes stay as they are, and <, > and & are escaped
        said += (f', {html.escape(str(kind), quote=False)} from '
                 f'<code>{_e(w["source_file"])}:{_e(w["source_line"])}</code>')
    if w.get("seen_while_running"):          # L84 (W8, R9's join) · a run saw this prompt's text or secret sent
        said += f', seen while the program ran ({_e(", ".join(map(str, w["seen_while_running"])))})'
    return f"<li>{said}</li>"


def _input_places(where: list) -> str:
    shown = "".join(_input_place(w) for w in where[:PLACES_SHOWN])
    more = len(where) - PLACES_SHOWN
    if more > 0:
        shown += f'<li class="more">and {more} more {"place" if more == 1 else "places"}, listed in report.json</li>'
    return f'<p class="label">Where</p><ul class="places">{shown}</ul>'


def _finding(f: dict) -> str:
    places = f["count"]
    count = f"{places} place" if places == 1 else f"{places} places"
    where = "".join(f"<li><code>{_e(location(w))}</code></li>" for w in f["where"])
    where_block = (f'<p class="label">Where</p><ul class="plain">{where}</ul>' if where else "")
    if f["where"] and "test_id" in f["where"][0]:
        where_block = _places(f["where"])
    if f["where"] and f["id"].startswith("OUT-"):
        where_block = _answer_places(f["where"])
    if f["where"] and f["id"].startswith("INP-"):
        where_block = _input_places(f["where"])
    if f["where"] and "library" in f["where"][0]:
        shown = "".join(_library_place(w, f["id"] == "LIB-001") for w in f["where"][:PLACES_SHOWN])
        more = len(f["where"]) - PLACES_SHOWN
        if more > 0:
            shown += (f'<li class="more">and {more} more {"hole" if more == 1 else "holes"}, listed in '
                      "report.json</li>")
        where_block = f'<p class="label">Where</p><ul class="places libs">{shown}</ul>'
    source = f'<p class="label">From</p><p>{_e(f["source"])}</p>' if f["source"] != "the code" else ""
    rows = "".join(f"<li>{_e(REGIMES.get(r['regime'], r['regime']))} {_e(r['clause'])} <code>{_e(r['id'])}</code></li>"
                   for r in f["rows"])
    return (f'<article class="finding" id="{_e(f["id"].lower())}">'
            f'<div class="gutter"><span class="fid">{_e(f["id"])}</span>'
            f'<span class="sev {_e(f["severity"])}">{_e(f["severity"])}</span>'
            f'<span class="count">{count}</span></div>'
            f'<div class="body"><h3>{_e(f["title"])}</h3><p>{_e(f["explanation"])}</p>'
            f'<p class="fix"><strong>Fix:</strong> {_e(f["fix"])}</p>{where_block}{source}'
            f'<p class="label">Puts at risk the evidence for</p><ul class="plain rows">{rows}</ul></div></article>')


#: A setting that is off, marked. A name, not a literal in the f-string below: before Python 3.12 an f-string's
#: expression part may hold no backslash (R1).
_OFF = ' class="off"'


def _value(v) -> str:
    return _e(v if isinstance(v, str) else ", ".join(v) if isinstance(v, list) else v)


def _policy_rows(functions: list) -> str:
    out = []
    for fn in functions:
        policy = fn["policy"]
        if isinstance(policy, dict):
            written = policy["written"]
            shown = _e(policy["in_force"]) + ("" if written in (None, policy["in_force"])
                                              else f'<span class="src">written {_e(written)}</span>')
        else:
            shown = _e(policy)
        mode = fn["mode"]
        came = mode["why"] if "why" in mode else f"from {mode['source']}"
        before = fn["checks_before_the_call"]
        before = "yes" if before is True else "no, observe records only" if before is False else before
        classifier = fn["injection_classifier"]
        scan = fn["response_scan"]
        out.append(
            "<tr>"
            f'<th scope="row">{_e(fn["function"])}<code>{_e(location(fn))}</code></th>'
            f"<td>{shown}</td>"
            f'<td>{_e(mode["value"])}<span class="src">{_e(came)}</span></td>'
            f'<td>{_value(fn["checks"])}<span class="src">before the call: {_e(before)}</span></td>'
            f"<td{_OFF if classifier == 'off' else ''}>{_e(classifier)}</td>"
            f"<td{_OFF if scan == 'off' else ''}>{_e(scan)}</td>"
            f"<td>{_e(fn['audit_required'])}</td>"
            f"<td>{_e(fn['system_id'])}</td>"
            f'<td>{_e(fn["client"])}<span class="src">ruleset {_e(fn["ruleset_version"])}</span></td>'
            "</tr>")
    return "".join(out)


def _facts(items: list) -> str:
    return "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in items)


# ── While it ran (L59, 6.7 A1.6): the entries programs here wrote to run.json with FOXY_INSPECT=deep ──────────────

def _times(n) -> str:
    return "once" if n == 1 else f"{n} times"


def _when(stamp) -> str:
    """``2026-11-12T14:03:09Z`` as ``12 Nov 2026, 14:03 UTC``; anything else as it is."""
    import time
    try:
        return time.strftime("%d %b %Y, %H:%M UTC", time.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ")).lstrip("0")
    except ValueError:
        return str(stamp)


#: How each `why` reads.
_WHY = {"exit": "written at exit", "report()": "written by report()"}


def _counted(summary: dict) -> str:
    n = summary.get("findings", 0)
    if not n:
        return "No findings"
    parts = ", ".join(f"{summary.get(s, 0)} {s}" for s in SEVERITIES if summary.get(s, 0))
    return f"{n} finding{'' if n == 1 else 's'}: {parts}"


def _shown(path, root) -> str:
    """A path under the inspected project, relative to it; any other as it is."""
    text = str(path)
    if root:
        try:
            rel = os.path.relpath(text, root)
        except ValueError:                          # another drive on Windows
            return text
        if not rel.startswith(".."):
            return rel
    return text


def _detail(d: dict, root) -> str:
    from .runtime import PROSE_DETAILS
    what = d["what"]
    if what in PROSE_DETAILS:
        shown = _e(what)
    else:
        shown = "<code>" + _e(_shown(what, root) if os.path.isabs(str(what)) else what) + "</code>"
    return f"<li>{shown} {_e(_times(d['count']))}</li>"


def _hit(f: dict, root=None) -> str:
    details = "".join(_detail(d, root) for d in f.get("details", []))
    what = f'<ul class="what">{details}</ul>' if details else ""
    return (f'<li class="hit"><span class="fid">{_e(f["id"])}</span>'
            f'<span class="sev {_e(f["severity"])}">{_e(f["severity"])}</span>'
            f'<span>{_e(f["title"])}</span><span class="n">{_e(_times(f["count"]))}</span>{what}</li>')


def _function_run(fn: dict, root=None) -> str:
    calls = fn.get("calls", 0)
    called = f"{calls} call" if calls == 1 else f"{calls} calls"
    hits = "".join(_hit(f, root) for f in fn.get("findings", []))
    facts = "".join(f'<p class="fact">{_e(x["fact"])} ({_e(_times(x["count"]))})</p>' for x in fn.get("facts", []))
    body = f'<ul class="hits">{hits}</ul>' if hits else ('<p class="fact">Nothing was raised.</p>' if not facts
                                                       else "")
    return (f'<div class="fn"><h4>{_e(fn.get("function"))}</h4>'
            f'<span class="where"><code>{_e(_shown(fn.get("file"), root))}:{_e(fn.get("line"))}</code>, '
            f'{_e(called)}</span>'
            f"{body}{facts}</div>")


def _watched(watching: dict) -> str:
    items = []
    for fid, state in watching.items():
        off = str(state).startswith("off")
        items.append(f"<li><code>{_e(fid)}</code> <span{_OFF if off else ''}>{_e(state)}</span></li>")
    return '<p class="label">Watched</p><ul class="plain watched">' + "".join(items) + "</ul>"


def _followed(answers) -> str:
    """L78 (7.4, 18.4) · the answers a process followed, R6's four counts; nothing for an entry an older SDK wrote."""
    if not isinstance(answers, dict):
        return ""
    return '<dl class="facts">' + _facts([
        ("Answers followed", _e(answers.get("followed", 0))),
        ("Forgotten after 30 quiet minutes", _e(answers.get("forgotten_quiet", 0))),
        ("Forgotten early, to stay under 32 MB", _e(answers.get("forgotten_early", 0))),
        ("Followed only in part, past 20,000 characters or 32 MB", _e(answers.get("cut", 0))),   # L79 rework 1, L4
    ]) + "</dl>"


def _inputs_followed(inputs) -> str:
    """L84 (13.4, 51.8) · what goes into the AI: W6's nine counts; nothing for an entry an older SDK wrote."""
    if not isinstance(inputs, dict):
        return ""
    return '<dl class="facts">' + _facts([(label, _e(inputs.get(key, 0))) for label, key in (
        ("Texts from outside followed", "texts_followed"), ("Secrets recognised", "secrets"),
        ("Texts from outside forgotten after 30 quiet minutes", "forgotten_quiet"),
        ("Forgotten early, to stay under 32 MB", "forgotten_early"),
        ("Texts followed in their first 50,000 characters only", "cut"), ("Prompts compared", "prompts_compared"),
        ("Prompts the watch could not read", "prompts_unread"), ("Prompts compared only in part", "prompts_cut"),
        ("Prompts checked in observe mode", "prompts_checked"))]) + "</dl>"


def _run_levels(levels) -> str:
    """L85 (D6) · the levels a process rated its findings by, as it recorded them; nothing for an older entry."""
    if not isinstance(levels, str):
        return ""
    return f'<dl class="facts">{_facts([(LEVELS_LABEL, _e(levels))])}</dl>'


def _while_it_ran(runs: list, root=None) -> str:
    if not runs:
        return ('<p class="empty">No program here has written a run report yet. Run your program or its tests with '
                "<code>FOXY_INSPECT=deep</code>, then run foxy inspect again: what each audited function did while "
                "it ran appears here.</p>")
    out = ['<p>What programs here recorded while they ran with <code>FOXY_INSPECT=deep</code>, newest first. '
           "They come from your program, not from the scan, so <code>--fail-on</code> does not count them.</p>"]
    for i, run in enumerate(runs):
        summary = run.get("summary") or {}
        functions = run.get("functions") or []
        gist = (f"Python {_e(run.get('python'))}, process {_e(run.get('pid'))}, "
                f"{_e(_WHY.get(run.get('why'), run.get('why')))}. {_e(_counted(summary))}")
        errors = run.get("hook_errors") or 0
        failed = (f"<p>The Inspector's own watch failed {_e(_times(errors))}, so those moments were not "
                  "watched.</p>") if errors else ""
        fns = "".join(_function_run(fn, root) for fn in functions) or (
            '<p class="fact">No audited function ran with the Inspector on.</p>')
        watched = _watched(run.get("watching") or {})
        followed = _run_levels(run.get("levels")) + _followed(run.get("answers")) + _inputs_followed(run.get("inputs"))
        opened = " open" if i == 0 else ""
        out.append(f'<details class="run"{opened}><summary><h3>{_e(_when(run.get("written")))}'
                   f'</h3><span class="gist">{gist}</span></summary><div class="run-body">'
                   f"{watched}{followed}{failed}{fns}</div></details>")
    return "".join(out)


def _security(block: dict | None, holes: list) -> str:
    """L73 · the section "Security holes in the code": what the code check did, then its SEC- findings."""
    if not block:
        return ""
    state = block["state"]
    if state == "off":
        said = ("It was turned off for this run with --no-security." if block["why"] == "--no-security" else
                "It was turned off by FOXY_INSPECT_SECURITY on this machine. Unset it to run the check.")
        body = f'<p class="empty">The code check did not run. {_e(said)}</p>'
    elif state == "needs_the_add_on":
        body = ('<p class="empty">The code check did not run: it needs one extra install, '
                f'<code>{_e(block["install"])}</code>, where you run foxy inspect. Then run foxy inspect '
                "again.</p>")
    elif state == "did_not_run":
        body = (f'<p class="empty">The code check did not run: {_e(block["why"])}. The rest of this report is '
                "complete.</p>")
    else:
        left = block["left_out"]
        if block["all"]:
            left_said = "none: --security-all shows every result"
        elif any(left.values()):
            low, asserts = left["low_confidence"], left["assert_in_tests"]
            parts = [f'{low} least-certain {"result" if low == 1 else "results"}' if low else "",
                     f'{asserts} {"assert" if asserts == 1 else "asserts"} in test files' if asserts else ""]
            left_said = (" and ".join(p for p in parts if p) + ". Run foxy inspect --security-all to show "
                         + ("it." if low + asserts == 1 else "them."))
        else:
            left_said = "none"
        silenced = block["silenced"]
        facts = _facts([
            ("Checker", _e(f'{block["checker"]} {block["version"]}')),
            ("Python files read", _e(block["files_checked"])),
            ("Results shown", _e(block["results"])),
            ("Left out", _e(left_said)),
            ("Silenced by # nosec", ", ".join(f'<code>{_e(s["file"])}</code> ({_e(s["count"])})'
                                              for s in silenced["files"]) or "none"),
            ("Not read", ", ".join(f'<code>{_e(x["file"])}</code> ({_e(x["reason"])})' for x in block["not_read"])
             or "none"),
        ])
        # Amendment 5, R14 · the exact words, "file" or "files" by the count, and a second sentence when something
        # was left out.
        n = block["files_checked"]
        read = f'the {_e(n)} Python {"file" if n == 1 else "files"} it read'
        found = "".join(_finding(f) for f in holes) or (
            f'<p class="empty">Bandit found no hole to show in {read}. What was left out is counted above.</p>'
            if not block["all"] and any(left.values()) else
            f'<p class="empty">Bandit found no hole in {read}.</p>')
        body = (f'<dl class="facts">{facts}</dl><div class="holes">{found}</div>')
    return ('<section aria-labelledby="h-security"><h2 id="h-security">Security holes in the code</h2>'
            "<p>What Bandit, a widely used checker, found in this project's own Python files, read on this machine. "
            "Nothing was run and nothing was sent. A clean result means Bandit found nothing; it is not proof that "
            f"the code is secure.</p>{body}</section>")


#: L74 · the switch, as the page names it: a flag that never breaks at its hyphens.
_FLAG = '<code class="nowrap">--libraries</code>'


def _sent_list(sent: list) -> str:
    """L74 · every name and version sent, behind a disclosure: a project can have hundreds."""
    if not sent:
        return ""
    items = "".join(
        f'<li><code>{_e(s["name"])} {_e(s["version"])}</code>'
        + (" (a local version part kept back)" if s.get("local_kept_back") else "") + "</li>" for s in sent)
    n = len(sent)
    what = "The 1 name and version sent" if n == 1 else f"The {_e(n)} names and versions sent"     # R23
    return (f'<details class="run"><summary><h3>{what}</h3>'
            '<span class="gist">to pypi.org, one request each</span></summary>'
            f'<div class="run-body"><ul class="plain">{items}</ul></div></details>')


def _libraries(block: dict | None, holes: list) -> str:
    """L74 (Amendment 8, B8) · the section "Known holes in your libraries": what the library check did, what it
    sent and what it never sends, then its LIB- findings."""
    if not block:
        return ""
    from . import libraries as words                    # rework 1, R23 · the words follow the count
    state, results = block["state"], block["results"]
    not_sent = ", ".join(f'<code>{_e(x["name"])}</code> ({_e(x["reason"])})' for x in block["not_sent"]) or "none"
    if state == "off":
        body = ('<p class="empty">The library check did not run: it runs only when you ask for it, with '
                f"{_FLAG}. "
                f'It would send {_e(words.names_and_versions_of(results["would_send"]))} to pypi.org, '
                "and nothing else.</p>"
                f'<dl class="facts">{_facts([("Never sent", not_sent)])}</dl>')
    elif state == "did_not_run":
        # Rework 2, R31 · asked for and stopped, it still says what is never sent, as the off and ran bodies do.
        body = (f'<p class="empty">The library check did not run: {_e(block["why"])}. The rest of this report is '
                f'complete.</p><dl class="facts">{_facts([("Never sent", not_sent)])}</dl>'
                + _sent_list(block["sent"]))
    else:
        asked = results["asked"]
        kept_back = ", ".join(f'<code>{_e(s["name"])}</code>' for s in block["sent"] if s.get("local_kept_back"))
        dropped = results["dropped"]
        # Rework 1, R21 · a 404 says pypi.org does not have that version: each entry names the version asked.
        asked_version = {s["name"]: s["version"] for s in block["sent"]}
        facts = _facts([
            ("Asked", f'pypi.org, at <code>{_e(block["address"])}</code>'),
            ("Libraries asked about", _e(asked)),
            ("Known holes", _e(f'{results["holes"]} in {words.installed_libraries(results["libraries_with_holes"])}'
                               if results["holes"] else "none")),
            ("Version not on pypi.org", ", ".join(f'<code>{_e(n)} {_e(asked_version.get(n, ""))}</code>'
                                                  for n in results["not_on_pypi"]) or "none"),
            ("Never sent", not_sent),
            ("Local version parts kept back", kept_back or "none"),
            ("Ids or versions dropped", _e(f'{dropped}, not in a shape this version reads' if dropped else "none")),
        ])
        found = "".join(_finding(f) for f in holes) or (
            f'<p class="empty">pypi.org knows of no hole in the {_e(words.installed_libraries(asked))} it was asked '
            "about.</p>")
        body = f'<dl class="facts">{facts}</dl><div class="holes">{found}</div>{_sent_list(block["sent"])}'
    return ('<section aria-labelledby="h-libraries"><h2 id="h-libraries">Known holes in your libraries</h2>'
            "<p>What pypi.org, where Python libraries are published, knows of holes in the libraries installed where "
            f"foxy inspect ran. Only with {_FLAG}, and only their names and versions are sent: never your code, "
            "your prompts or your data. A clean result means pypi.org knew of no hole for those versions; it is not "
            f"proof that they are safe.</p>{body}</section>")


#: L75 (f7-answer-safety.md, 4.2 D) · the section's sentences, exactly as the plan gives them.
ANSWERS_ABOVE = ("Foxy followed each AI call's answer through the code it read, to the places where a steered answer can "
                 "act: commands, code, database commands, pages, files, other systems and more. It followed it inside "
                 "the function that made the call, one step into a function of yours it was handed to, and one step "
                 "back to the code that called a function returning it.")
ANSWERS_NO_CALL = "No AI call was found, so no answer was followed."
ANSWERS_NO_PLACE = "No place takes an AI answer with no check on the way."
ANSWERS_LAST = "A clean result means Foxy found no such path in the code it read. It is not proof that none exists."


def _answers(block: dict | None, found: list) -> str:
    """L75 · the section "Where the AI's answers go": what the follower counted, then its OUT- findings."""
    if not block:
        return ""
    from .answers import STOPPED
    stopped = ", ".join(f"{_e(reason)} ({_e(block['stopped'][reason])})" for reason in STOPPED)
    facts = (f'<dt>AI calls followed</dt><dd>{_e(block["calls"])}</dd>'
             f'<dt>Places that take an answer with no check</dt><dd>{_e(block["reached"])}</dd>'
             f'<dt>Places that take it after a check</dt><dd>{_e(block["checked"])}</dd>'
             f'<dt>Lines marked <code># foxy: checked</code></dt><dd>{_e(block["marked"])}</dd>'
             f"<dt>Not followed further</dt><dd>{stopped}</dd>")
    said = (ANSWERS_NO_CALL if not block["calls"] else ANSWERS_NO_PLACE if not block["reached"] else "")
    holes = (f'<p class="empty">{said}</p>' if said else "") + "".join(_finding(f) for f in found)
    return ('<section aria-labelledby="h-answers"><h2 id="h-answers">Where the AI\'s answers go</h2>'
            f'<p>{ANSWERS_ABOVE}</p><dl class="facts">{facts}</dl><div class="holes">{holes}</div>'
            f"<p>{ANSWERS_LAST}</p></section>")


INPUTS_ABOVE = ("Foxy followed text from outside your app, and secrets from your settings, through the code it read to "
                "the prompts of your AI calls. It followed them as it follows an AI's answer: inside the function, one "
                "step into a function of yours, and one step back to the code that called it.")
INPUTS_NO_CALL = "No AI call was found, so nothing going into an AI was followed."
INPUTS_NO_PLACE = "No AI prompt takes text from outside or a secret with no check on the way."


def _inputs(block: dict | None, found: list) -> str:
    """L81 · the section "What goes into the AI": what the inputs follower counted, then its INP- findings."""
    if not block:
        return ""
    from .answers import STOPPED
    from .inputs import KINDS, SECRETS
    sources = ", ".join(f"{_e(k)} ({_e(block['sources'][k])})" for k in KINDS)
    secrets = ", ".join(f"{_e(k)} ({_e(block['secrets'][k])})" for k in SECRETS)
    stopped = ", ".join(f"{_e(reason)} ({_e(block['stopped'][reason])})" for reason in STOPPED)
    facts = (f'<dt>AI calls whose prompts were read</dt><dd>{_e(block["calls"])}</dd>'
             f"<dt>Text from outside followed</dt><dd>{sources}</dd>"
             f"<dt>Secrets followed</dt><dd>{secrets}</dd>"
             f'<dt>AI prompts that take one with no check</dt><dd>{_e(block["reached"])}</dd>'
             f'<dt>AI prompts that take one after a check</dt><dd>{_e(block["checked"])}</dd>'
             f'<dt>Lines marked <code># foxy: checked</code></dt><dd>{_e(block["marked"])}</dd>'
             f"<dt>Not followed further</dt><dd>{stopped}</dd>")
    said = (INPUTS_NO_CALL if not block["calls"] else INPUTS_NO_PLACE if not block["reached"] else "")
    holes = (f'<p class="empty">{said}</p>' if said else "") + "".join(_finding(f) for f in found)
    return ('<section aria-labelledby="h-inputs"><h2 id="h-inputs">What goes into the AI</h2>'
            f'<p>{INPUTS_ABOVE}</p><dl class="facts">{facts}</dl><div class="holes">{holes}</div>'
            f"<p>{ANSWERS_LAST}</p></section>")


def _what_left(block: dict | None) -> str:
    """L74 (B9) · the first line of "What this report is not": the library check is the one exception. Rework 1,
    R24 · with --libraries and nothing sent, the child had looked pypi.org up unless the proxy stopped the check (or
    the check was off, or had nothing to send): then it never says "It used no network"."""
    from . import libraries as words
    block = block or {}
    sent = block.get("sent") or []
    if sent:
        return (f"<p>With {_FLAG}, it sent {_e(words.names_and_versions_of(len(sent)))} to pypi.org, listed under "
                "Known holes in your libraries. Nothing else left this machine, and nothing in this report was sent "
                "anywhere.</p>")
    if block.get("state") == "did_not_run" and block.get("why") != words.PROXY:
        return (f"<p>With {_FLAG}, it looked up pypi.org and sent no library's name or version. Nothing else left this "
                "machine, and nothing in this report was sent anywhere.</p>")
    return "<p>It used no network. Nothing in it was sent anywhere, and nothing here left this machine.</p>"


def render(report: dict) -> str:
    """The report as one HTML page. Pure: the same report gives the same page."""
    summary, coverage, machine = report["summary"], report["coverage"], report["machine"]
    holes = [f for f in report["findings"] if f["id"].startswith("SEC-")]
    known = [f for f in report["findings"] if f["id"].startswith("LIB-")]
    paths = [f for f in report["findings"] if f["id"].startswith("OUT-")]       # L75 · their own section
    inputs = [f for f in report["findings"] if f["id"].startswith("INP-")]      # L81 · and these theirs
    others = [f for f in report["findings"] if not f["id"].startswith(("SEC-", "LIB-", "OUT-", "INP-"))]
    findings = "".join(_finding(f) for f in others) or (
        '<p class="empty">No finding about your evidence was raised. Security holes in the code are in the next '
        "section.</p>" if holes else
        '<p class="empty">No finding about your evidence was raised. Known holes in your libraries are in their '
        "section below.</p>" if known else
        '<p class="empty">No finding about your evidence was raised. Where the AI\'s answers go is in its section '
        "below.</p>" if paths else
        '<p class="empty">No finding about your evidence was raised. What goes into the AI is in its section '
        "below.</p>" if inputs else
        '<p class="empty">No finding was raised. Coverage and This machine below say what was looked at.</p>')
    security = (_security(report.get("code_check"), holes) + _libraries(report.get("library_check"), known)
                + _answers(report.get("answer_paths"), paths) + _inputs(report.get("inputs"), inputs))
    functions = report["audited_functions"]
    if functions:
        policy = ('<div class="scroll" role="region" aria-labelledby="h-policy" tabindex="0"><table>'
                  "<caption>What each audited function would run with on this machine.</caption>"
                  "<thead><tr><th scope=\"col\">Function</th><th scope=\"col\">Policy</th><th scope=\"col\">Mode</th>"
                  "<th scope=\"col\">Checks</th><th scope=\"col\">Injection classifier</th>"
                  "<th scope=\"col\">Response scan</th><th scope=\"col\">Delivery required</th>"
                  "<th scope=\"col\">AI system</th><th scope=\"col\">Client</th></tr></thead>"
                  f"<tbody>{_policy_rows(functions)}</tbody></table></div>")
    else:
        policy = f'<p class="empty">No function decorated with audit was found under <code>{_e(report["root"])}</code>.</p>'
    not_parsed = ", ".join(f"<code>{_e(x['file'])}</code> ({_e(x['reason'])})" for x in coverage["not_parsed"])
    skipped = ", ".join(f"<code>{_e(x['path'])}</code> ({_e(x['reason'])})" for x in coverage["skipped"])
    cover = _facts([
        ("Python files", _e(coverage["files_scanned"])),
        ("Not parsed", not_parsed or "none"),
        ("Skipped", skipped or "none"),
        ("AI calls found", _e(coverage["ai_calls"])),
        ("Not inside an audited function", _e(coverage["unaudited"])),
        ("Audited functions", _e(len(functions))),
    ])
    machine_facts = _facts([
        ("Workspace SDK enforcement", _e(machine["workspace_mode"])),
        # L85 (D5) · which levels this report used; none in a report an older SDK wrote.
        *([(LEVELS_LABEL, _e(machine["levels"]))] if isinstance(machine.get("levels"), str) else []),
        ("Commitment key", _e(machine["commitment_key"])),
        ("Spool", _e(machine["spool"])),
        ("Mode", _e(machine["mode"])),
        ("Response scan", _e(machine["response_scan"])),
        ("Injection classifier", _e(machine["injection_classifier"])),
        ("Delivery required", _e(machine["audit_required"])),
        ("AI system", _e(machine["system_id"])),
    ])
    ran = _while_it_ran(report.get("while_it_ran") or [], report.get("root"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
{GENERATOR}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Inspection report · Foxy Audit</title>
<style>
{_font_faces()}
{_CSS}
</style>
</head>
<body>
<div class="page">
<header class="top"><span class="brand">Foxy Audit</span><span class="kind">foxy inspect</span></header>
<main>
<h1>{_summary_heading(summary)}</h1>
<p class="meta">Project <code>{_e(report["root"])}</code>, inspected {_e(report["generated_at"])}
with foxy-audit {_e(report["sdk_version"])}, ruleset {_e(report["ruleset_version"])}.</p>

<section aria-labelledby="h-findings"><h2 id="h-findings">Findings</h2>{findings}</section>

{security}

<section aria-labelledby="h-ran"><h2 id="h-ran">While it ran</h2>{ran}</section>

<section aria-labelledby="h-policy"><h2 id="h-policy">Policy in force</h2>{policy}</section>

<section aria-labelledby="h-coverage"><h2 id="h-coverage">Coverage</h2>
<dl class="facts">{cover}</dl>
<p style="margin-top:1rem">{_e(coverage["limit"])}</p></section>

<section aria-labelledby="h-machine"><h2 id="h-machine">This machine</h2>
<p>What a program started here would use, read from this machine's settings and files.</p>
<dl class="facts">{machine_facts}</dl></section>

<section aria-labelledby="h-not"><h2 id="h-not">What this report is not</h2>
<div class="not">
{_what_left(report.get("library_check"))}
<p>It holds no prompt or response text: only file names, line numbers, function names and settings, and from
programs that ran with FOXY_INSPECT=deep, the host names, file paths, program names and error types they met. The
code check adds Bandit's check ids and CWE numbers, never a line of your code. The library check adds the names and
versions of installed libraries, and the ids of the advisories pypi.org lists for them.</p>
<p>It is not a compliance verdict. A finding names the evidence it puts at risk; it never says a law or a
standard is met or broken.</p>
</div></section>
</main>
<footer>Written by foxy inspect. Run it again after a change: the report is replaced.</footer>
</div>
</body>
</html>
"""
