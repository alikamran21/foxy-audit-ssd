"""`foxy inspect --libraries`: known holes in the libraries this Python runs, asked of pypi.org by Foxy itself.

L74 (foxy-extras plans/features-2027/f6-security-holes.md, section 7 and Amendment 8, B1 to B10). Off unless
``--libraries`` is given for the run, and no setting turns it on (D2). It is the one part of `foxy inspect` that uses
the network, and it uses Python's standard library alone: no pip-audit and nothing to install (the owner, 2026-11-22:
"Foxy asks itself", "PyPI").

WHAT IS READ (B2). The environment `foxy inspect` runs in: the running Python's library folders
(``security.library_folders()``) that are on this process's path, in the path's order. Measured at the build: the library folders also name the user site and the base install's
``site-packages``, which a virtual environment does not run (208 names where the venv held 118), so a folder off the
path is never read. Files only, with ``importlib.metadata``; nothing is imported. A name met twice counts once, the
first found, as an import would. Never sent, and listed with its reason:
  * a distribution with a ``direct_url.json`` (pip writes one only for a requirement given as a URL or a path):
    :data:`EDITABLE` when ``dir_info.editable`` is true, otherwise :data:`DIRECT`;
  * one whose METADATA or direct_url.json cannot be read or parsed: :data:`UNREADABLE`;
  * one whose name is not a PEP 508 name, or whose version's public part is not in PEP 440's canonical form (its
    Appendix B, the ``+local`` part taken off first): :data:`NOT_STANDARD`.
Sent: the name made canonical (PEP 503) and the version's public part. A local version part never leaves the
machine; the report says it was kept back.

WHAT IS SENT (B3). ``GET <BASE>/<name>/<version>/json``, one request per library, in name order and then version
(L77, H11 (b), #768: what is not sent is listed in name order too). A 404 is "not on pypi.org": the
name was sent, and the report says so. Of each answer only ``vulnerabilities[]``'s ``id``, ``aliases``,
``fixed_in`` and ``withdrawn`` are read, and the answer only up to :data:`MAX_BYTES`; the package's own text
(``info``) and an advisory's ``details``, ``summary`` and ``link`` are never kept. A name counts as sent once its
connection was made: a refused connection, or one whose certificate check failed, sent nothing.

THE CHILD (B4). ``sys.executable -I -S -c CHILD``, started in a fresh empty temp folder that is removed afterwards;
its path the running Python's standard library folders alone (:func:`standard_library`: no ``site-packages``,
nothing of the project); the list on stdin. An audit hook (:data:`GUARD`) is in place before ``urllib`` is imported:
every program start is refused; a lookup only of the job's host and port, which the hook resolves itself (guarded
against re-entry) and records; a connection only to a recorded address and that port; every other socket call
refused. Its opener has no proxy, follows no redirect, sends no ``.netrc`` login and no cookie, and checks
certificates against the system's store. It writes one JSON line per step on stdout, indexes and never a name; the
parent reads each again and keeps nothing else.

A PROXY (B5). Any ``https`` or ``all`` proxy this machine is set to use (``urllib.request.getproxies()``: the
environment, the Windows registry, macOS's settings): the check does not run and sends nothing.

ONE FAILURE STOPS IT (B6): pypi.org could not be reached, its certificate check failed, it did not answer in
:data:`REQUEST_SECONDS` or the whole check ran past :data:`TIMEOUT_SECONDS`, or it answered in a way this version
does not read. A stopped check reports no hole, only what was sent before it.

THE FINDINGS (B7). One place per hole. Entries that name each other are one hole: pypi.org lists most holes twice,
a GHSA and a PYSEC entry (measured at the build: 140 entries, 85 holes). LIB-001 when pypi.org names a fixed
version, LIB-002 when it names none. Ids are kept only as PYSEC, GHSA or CVE ids, fixed versions only in B2's version
shape; anything else is dropped and counted. The link is built by Foxy from the first id kept.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from . import security

SERVICE = "pypi.org"
#: The service's address. Tests point the child at a local fake through the job, by setting this per test; a test
#: holds its real value.
BASE = "https://pypi.org/pypi"
#: Measured at the build, one real run from the lane's venv (208 requests): 0.47 s at least, 1.24 s at the median,
#: 4.1 s at the 95th percentile, 16.7 s at most; 326 s in all. The largest answer was 236,256 bytes.
REQUEST_SECONDS = 30
#: Rework 1, R18 · the whole check may take the larger of these: 600 s, or 5 s for each library asked (the measured
#: 95th percentile was 4.1 s a request; 600 s alone leaves room for about 380 libraries at the measured rate).
TIMEOUT_SECONDS = 600
SECONDS_PER_LIBRARY = 5
MAX_BYTES = 4 * 1024 * 1024
#: Rework 1, R22 · the request's own header, the same on every machine: no version of Python or of foxy-audit.
USER_AGENT = "foxy-audit"
#: Audit events the child refuses besides every socket call it does not need: anything that starts a program.
REFUSED = ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile", "os.fork")

EDITABLE = "installed as editable"
DIRECT = "installed from a folder, a link or version control"
UNREADABLE = "its metadata could not be read"
NOT_STANDARD = "its name or version is not in the standard form"

#: B5 and B6 · why it did not run, in fixed words.
PROXY = "this machine is set to use a proxy, and the library check connects only directly; nothing was sent"
WHY = {"unreachable": "pypi.org could not be reached",
       "certificate": "the certificate check for pypi.org failed",
       "time": "pypi.org did not answer in time",
       "unreadable": "pypi.org answered in a way this foxy-audit does not read"}
#: The child itself failed, or wrote a line this version does not read: not pypi.org's answer.
STOPPED = "the library check stopped before it finished"


# Rework 1, R23 · the words follow the count: one reads in the singular, every other count keeps B6's and B8's words.
def installed_libraries(n: int) -> str:
    return "1 installed library" if n == 1 else f"{n} installed libraries"


def names_and_versions_of(n: int) -> str:
    return ("the name and version of 1 installed library" if n == 1
            else f"the names and versions of {n} installed libraries")


def known_holes(holes: int, hit: int) -> str:
    return f"{holes} known {'hole' if holes == 1 else 'holes'} in {hit} of them"


def sent_first(n: int) -> str:
    return " (1 name and version was sent first)" if n == 1 else f" ({n} names and versions were sent first)"

_NAME = re.compile(r"[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")
_VERSION = re.compile(r"(?:([1-9][0-9]*)!)?((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*)"
                      r"(?:(a|b|rc)(0|[1-9][0-9]*))?(?:\.post(0|[1-9][0-9]*))?(?:\.dev(0|[1-9][0-9]*))?")
_IDS = (re.compile(r"PYSEC-[0-9]{4}-[0-9]+"), re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}"),
        re.compile(r"CVE-[0-9]{4}-[0-9]{4,}"))
LINK = "https://osv.dev/vulnerability/"

#: The child's audit hook, a string so the child runs it as source and a test can run the same source.
GUARD = r'''
import socket


def make_guard(host, port, refused):
    """Every program start refused; a lookup only of host and port, resolved here and recorded; a connection only
    to a recorded address and that port; every other socket call refused."""
    refused = tuple(refused)
    allowed = set()
    inside = []

    def guard(event, args):
        if event.startswith(refused):
            raise PermissionError("foxy inspect: the library check starts no program")
        if not event.startswith("socket.") or inside or event == "socket.__new__":
            return
        if event == "socket.getaddrinfo" and args[0] == host and args[1] == port:
            inside.append(1)
            try:
                for info in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
                    allowed.add(info[4][0])
            finally:
                inside.pop()
            return
        address = args[1] if event == "socket.connect" and len(args) > 1 else None
        if isinstance(address, tuple) and len(address) >= 2 and address[0] in allowed and address[1] == port:
            return
        raise PermissionError("foxy inspect: the library check connects only to " + str(host))
    return guard, allowed
'''

#: The child. Python 3.9 source with no f-string (a test parses it so). It writes one JSON line per step:
#: {"asking": i} before a request, {"unsent": i} when its connection was never made, {"answer": i, "found": bool,
#: "holes": [[id, aliases, fixed_in], ...]}, then {"stop": why key} or {"done": true}.
CHILD = r'''
import json
import sys

job = json.loads(sys.stdin.read())
sys.path[:] = job["path"]
''' + GUARD + r'''
guard, allowed = make_guard(job["host"], job["port"], job["refused"])
sys.addaudithook(guard)
import http.client
import ssl
import urllib.error
import urllib.request

made = {"connections": 0}


class Http(http.client.HTTPConnection):
    def connect(self):
        http.client.HTTPConnection.connect(self)
        made["connections"] += 1


class Https(http.client.HTTPSConnection):
    def connect(self):
        http.client.HTTPSConnection.connect(self)
        made["connections"] += 1


class PlainHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(Http, req)


class TlsHandler(urllib.request.HTTPSHandler):
    def __init__(self, context):
        urllib.request.HTTPSHandler.__init__(self, context=context)
        self.tls = context

    def https_open(self, req):
        return self.do_open(Https, req, context=self.tls)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), PlainHandler(),
                                     TlsHandler(context=ssl.create_default_context()))
opener.addheaders = [("User-Agent", job["user_agent"])]


def say(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def kind(exc):
    reason = getattr(exc, "reason", exc)
    for one in (exc, reason):
        if isinstance(one, ssl.SSLCertVerificationError):
            return "certificate"
        if isinstance(one, (TimeoutError, socket.timeout)):
            return "time"
    if isinstance(exc, http.client.HTTPException) or isinstance(reason, http.client.HTTPException):
        return "unreadable"
    if isinstance(exc, (OSError, urllib.error.URLError)):
        return "unreachable"
    return "unreadable"


def holes(data):
    out = []
    for entry in data.get("vulnerabilities") or []:
        if isinstance(entry, dict) and entry.get("withdrawn") is None:
            out.append([entry.get("id"), entry.get("aliases"), entry.get("fixed_in")])
    return out


for index, (name, version) in enumerate(job["libraries"]):
    say({"asking": index})
    before = made["connections"]
    stop = None
    try:
        with opener.open(job["base"] + "/" + name + "/" + version + "/json", timeout=job["seconds"]) as reply:
            body = reply.read(job["max_bytes"] + 1)
        data = json.loads(body.decode("utf-8")) if len(body) <= job["max_bytes"] else None
        if isinstance(data, dict):
            say({"answer": index, "found": True, "holes": holes(data)})
        else:
            stop = "unreadable"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            say({"answer": index, "found": False, "holes": []})
        else:
            stop = "unreadable"
    except Exception as exc:
        stop = kind(exc)
    if stop:
        if made["connections"] == before:
            say({"unsent": index})
        say({"stop": stop})
        break
else:
    say({"done": True})
'''


def _canonical(name: str) -> str:
    """PEP 503: runs of `-`, `_` and `.` become one `-`, in lower case."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _folder_name(dist) -> str:
    """The distribution's folder name without its suffix, when its metadata gives no name: a file name."""
    path = getattr(dist, "_path", None)
    base = os.path.basename(str(path)) if path else ""
    return _canonical(re.split(r"[-.]", base, maxsplit=1)[0]) if base else "unknown"


def environment() -> list:
    """B2 · the library folders this check reads: the running Python's (``security.library_folders()``) that are on
    this process's path, in the path's order. It reads their files only and imports nothing."""
    libraries = [security._Folder(p) for p in security.library_folders()]
    out: list = []
    for entry in sys.path:
        if isinstance(entry, str) and entry and entry not in out:
            here = security._Folder(entry)
            if any(here.same(lib) for lib in libraries):
                out.append(entry)
    return out


def installed(folders) -> tuple:
    """B2 · ([(canonical name, public version, a local part kept back)], [{"name", "reason"}]): what would be sent,
    and what never is, with the reason. Reads files only."""
    from importlib import metadata
    seen: set = set()
    send: list = []
    not_sent: list = []
    for dist in metadata.distributions(path=list(folders)):
        try:
            fields = dist.metadata                      # .get(): a missing field is None, with no deprecation warning
            raw = fields.get("Name") or ""
            full = fields.get("Version")                # rework 2, R30 · no Version is unreadable metadata (None)
        except Exception:                               # noqa: BLE001 · unreadable metadata is a reason, never a crash
            raw, full = "", None
        shown = _canonical(raw) if _NAME.fullmatch(raw) else _folder_name(dist)
        if shown in seen:
            continue
        seen.add(shown)
        if full is None or not raw:
            not_sent.append({"name": shown, "reason": UNREADABLE})
            continue
        try:
            text = dist.read_text("direct_url.json")
            where = None if text is None else json.loads(text)
            if text is not None and not isinstance(where, dict):
                raise ValueError("direct_url.json is not an object")
        except Exception:                               # noqa: BLE001
            not_sent.append({"name": shown, "reason": UNREADABLE})
            continue
        if where is not None:
            info = where.get("dir_info")
            editable = isinstance(info, dict) and info.get("editable") is True
            not_sent.append({"name": shown, "reason": EDITABLE if editable else DIRECT})
            continue
        public, plus, _ = full.partition("+")
        if not (_NAME.fullmatch(raw) and _VERSION.fullmatch(public)):
            not_sent.append({"name": shown, "reason": NOT_STANDARD})
            continue
        send.append((shown, public, bool(plus)))
    # L77, H11 (b), #768: in name order, then version, whatever order the folders give (NTFS lists a folder
    # alphabetically, Linux in any order), so what a stopped check had sent is the same on every machine
    send.sort(key=lambda library: (library[0], library[1]))
    not_sent.sort(key=lambda library: library["name"])
    return send, not_sent


def standard_library(root: str) -> list:
    """B4 · the child's path: the entries of this process's path inside the running Python's standard library
    folders (``stdlib`` for the base install, and on Windows its ``DLLs``), none inside a ``site-packages`` or a
    user site, and none on the project's line (R15, ``security.import_path``)."""
    import site
    import sysconfig
    prefixes = (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix)
    base = {"base": sys.base_prefix, "platbase": sys.base_exec_prefix, "installed_base": sys.base_prefix,
            "installed_platbase": sys.base_exec_prefix}
    current = {"base": sys.prefix, "platbase": sys.exec_prefix, "installed_base": sys.base_prefix,
               "installed_platbase": sys.base_exec_prefix}
    std: list = []
    sites: list = []
    for values in (base, current):
        try:
            paths = sysconfig.get_paths(vars=values)
        except Exception:                               # noqa: BLE001 · fewer folders keep less, never more
            continue
        if values is base and paths.get("stdlib"):
            std.append(paths["stdlib"])
        sites += [paths[key] for key in ("purelib", "platlib") if paths.get(key)]
    if os.name == "nt":
        std.append(os.path.join(sys.base_exec_prefix, "DLLs"))
    for source in (lambda: site.getsitepackages(list(prefixes)), lambda: [site.getusersitepackages()]):
        try:
            sites += list(source())
        except Exception:                               # noqa: BLE001
            pass
    std_folders = [security._Folder(p) for p in std]
    # A prefix itself is never a site folder, though site.getsitepackages() names it on Windows (L73, Amendment 6):
    # as one, it would hold the standard library and keep nothing.
    never = {security._real(p) for p in prefixes if p}
    site_folders = [security._Folder(p) for p in sites if p and security._real(p) not in never]
    out: list = []
    for entry in security.import_path(sys.path, root, std):
        here = security._Folder(entry)
        parts = {p.lower() for p in re.split(r"[\\/]", here.real)}
        if (any(here.within(s) for s in std_folders) and not any(here.within(s) for s in site_folders)
                and not parts & {"site-packages", "dist-packages"} and entry not in out):
            out.append(entry)
    return out


def _proxy_set() -> bool:
    """B5 · an ``https`` or ``all`` proxy this machine is set to use. One that cannot be read counts as set."""
    import urllib.request
    try:
        proxies = urllib.request.getproxies()
    except Exception:                                   # noqa: BLE001
        return True
    return any(str(key).lower() in ("https", "all") and value for key, value in proxies.items())


def run_child(job: dict, timeout: float) -> tuple:
    """(the child's stdout, whether it ran past ``timeout`` and was stopped, its exit code). Its stderr is read and
    dropped; its folder is removed."""
    folder = tempfile.mkdtemp(prefix="foxy-inspect-")
    try:
        try:
            done = subprocess.run([sys.executable, "-I", "-S", "-c", CHILD], cwd=folder,
                                  input=json.dumps(job).encode("utf-8"), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            return (exc.stdout or b"").decode("utf-8", "replace"), True, None
        return done.stdout.decode("utf-8", "replace"), False, done.returncode
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _index(value, count: int) -> int:
    if type(value) is not int or not 0 <= value < count:
        raise ValueError("an index this version does not read")
    return value


def _read(count: int, text: str) -> tuple:
    """The child's lines, read again: (the indexes sent, {index: (found, holes)}, the stop's key or None, done, and
    whether every line was read). Reading stops at the first line of another shape."""
    sent: list = []
    answers: dict = {}
    stop, done = None, False
    for line in text.splitlines():
        try:
            message = json.loads(line)
            keys = set(message) if isinstance(message, dict) else set()
            if keys == {"asking"}:
                sent.append(_index(message["asking"], count))
            elif keys == {"unsent"}:
                if not sent or sent[-1] != _index(message["unsent"], count):
                    raise ValueError("unsent names no request")
                sent.pop()
            elif keys == {"answer", "found", "holes"}:
                found, holes = message["found"], message["holes"]
                if type(found) is not bool or not isinstance(holes, list) or not all(
                        isinstance(h, list) and len(h) == 3 for h in holes):
                    raise ValueError("an answer this version does not read")
                answers[_index(message["answer"], count)] = (found, holes)
            elif keys == {"stop"} and message["stop"] in WHY:
                stop = message["stop"]
            elif keys == {"done"} and message["done"] is True:
                done = True
            else:
                raise ValueError("a line this version does not read")
        except (ValueError, TypeError, KeyError):
            return sent, answers, stop, done, False
    return sent, answers, stop, done, True


def _version_key(version: str) -> tuple:
    """PEP 440's order for a version in the canonical shape: a dev release before a pre-release before the release
    before a post-release."""
    m = _VERSION.fullmatch(version)
    epoch, release, letter, number, post, dev = m.groups()
    parts = [int(x) for x in release.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    if letter is None and post is None and dev is not None:
        pre: tuple = (0,)
    elif letter is None:
        pre = (2,)
    else:
        pre = (1, ("a", "b", "rc").index(letter), int(number))
    return (int(epoch or 0), tuple(parts), pre, (0,) if post is None else (1, int(post)),
            (1,) if dev is None else (0, int(dev)))


def _places(name: str, version: str, entries: list) -> tuple:
    """One place per hole: entries whose ids meet are one. ([(finding id, place)], ids and versions dropped)."""
    groups: list = []                                   # [ids in order, fixed versions in order, a fix named]
    for vid, aliases, fixed in entries:
        ids = [vid] + (aliases if isinstance(aliases, list) else [])
        fixes = fixed if isinstance(fixed, list) else []
        key = {x for x in ids if isinstance(x, str)}
        group = [ids, list(fixes), bool(fixes)]
        for other in [g for g in groups if key & {x for x in g[0] if isinstance(x, str)}]:
            groups.remove(other)
            group = [other[0] + group[0], other[1] + group[1], other[2] or group[2]]
        groups.append(group)
    out, dropped = [], 0

    def keep(values: list, shaped) -> list:
        """The values in their shape, each once, in order; every other value is counted once as dropped."""
        nonlocal dropped
        kept, odd = [], set()
        for x in values:
            if not isinstance(x, str):
                dropped += 1
            elif shaped(x):
                if x not in kept:
                    kept.append(x)
            elif x not in odd:
                odd.add(x)
                dropped += 1
        return kept
    for ids, fixes, named in groups:
        kept_ids = keep(ids, lambda x: any(p.fullmatch(x) for p in _IDS))
        kept_fixes = keep(fixes, _VERSION.fullmatch)
        kept_fixes.sort(key=_version_key)
        out.append(("LIB-001" if named else "LIB-002", {
            "library": name, "version": version, "ids": tuple(kept_ids), "fixed_in": tuple(kept_fixes),
            "link": LINK + kept_ids[0] if kept_ids else None}))
    return out, dropped


def check(root: str, on: bool = False) -> tuple:
    """The library check: (the report's ``library_check`` block, [(LIB- id, place)]). ``on`` is ``--libraries``."""
    to_send, not_sent = installed(environment())
    base = BASE
    results = {"would_send": len(to_send), "asked": 0, "holes": 0, "libraries_with_holes": 0, "not_on_pypi": [],
               "dropped": 0}
    block = {"state": "off", "why": "", "service": SERVICE, "address": base, "sent": [], "not_sent": not_sent,
             "results": results}
    if not on:
        return block, []
    if _proxy_set():
        return {**block, "state": "did_not_run", "why": PROXY}, []
    if not to_send:
        return {**block, "state": "ran"}, []
    from ..spool import read_endpoint      # the SDK's one URL reader (test_one_function_in_the_sdk_parses_a_url)
    parts, _ = read_endpoint(base)
    if parts is None or parts.scheme not in ("https", "http") or not parts.host:
        return {**block, "state": "did_not_run", "why": STOPPED}, []
    job = {"path": standard_library(root), "host": parts.host,
           "port": parts.port or (443 if parts.scheme == "https" else 80), "base": base,
           "libraries": [[name, version] for name, version, _ in to_send], "seconds": REQUEST_SECONDS,
           "max_bytes": MAX_BYTES, "refused": list(REFUSED), "user_agent": USER_AGENT}
    try:
        text, timed_out, code = run_child(job, max(TIMEOUT_SECONDS, SECONDS_PER_LIBRARY * len(to_send)))  # R18
    except OSError:
        return {**block, "state": "did_not_run", "why": STOPPED}, []
    sent, answers, stop, done, whole = _read(len(to_send), text)
    block["sent"] = [{"name": to_send[i][0], "version": to_send[i][1], "local_kept_back": to_send[i][2]}
                     for i in sent]
    results["asked"] = len(sent)
    if timed_out or stop:
        return {**block, "state": "did_not_run", "why": WHY["time"] if timed_out else WHY[stop]}, []
    if not (whole and done and code == 0 and sent == list(range(len(to_send))) and len(answers) == len(to_send)):
        return {**block, "state": "did_not_run", "why": STOPPED}, []
    places: list = []
    for i, (name, version, _) in enumerate(to_send):
        found, holes = answers[i]
        if not found:
            results["not_on_pypi"].append(name)
            continue
        found_places, dropped = _places(name, version, holes)
        # R20 · places equal in every field (ids all dropped, the same fixed versions) are one hole, as the finding
        # shows them: the counts follow the places.
        for found_place in found_places:
            if found_place not in places:
                places.append(found_place)
        results["dropped"] += dropped
    results["holes"] = len(places)
    results["libraries_with_holes"] = len({place["library"] for _, place in places})
    return {**block, "state": "ran"}, places
